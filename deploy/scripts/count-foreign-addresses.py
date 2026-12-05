#!/usr/bin/env python3
"""Counts, per unit, the network addresses in journal entries that are not this host's.

    count-foreign-addresses.py --identity IDENTITY [--own ADDRESS]... [--note-only UNIT]...
                               [--context FILE] JOURNAL...

JOURNAL is `journalctl --output=json` output, such as `litepulse service logs
--output=json`; an entry that appears in more than one JOURNAL counts once. An
entry belongs to the unit that logged it (_SYSTEMD_USER_UNIT, else
_SYSTEMD_UNIT), or else to the unit it is about (USER_UNIT, else UNIT).
IDENTITY is lighthouse's answer to GET /eth/v1/node/identity on this host.

The forms counted are the ones the Install workflow checks its public log for:
IPv4 addresses, /ip4/ and /ip6/ multiaddresses, enode URLs and ENR records.
This host's own are the unspecified and loopback addresses (0.0.0.0,
127.0.0.0/8, ::, ::1), each --own ADDRESS (such as the output of
`hostname -I`), the addresses that IDENTITY lists or its ENR carries, and
every ENR with IDENTITY's ENR key. An ENR that does not decode counts as
another host's.

Prints one line with, per unit, the counts of other hosts' addresses by form
and the count of this host's, and never an address. With --context, it also
writes to FILE each entry that holds another host's address, as its unit and
its message with every address replaced by its class (such as <IPv4 global>
or <IPv4 this host>) and every ENR, enode, libp2p peer ID and long hex string
by a placeholder, so that the line says which program logged what without
saying where. Exits 1 when a unit not named by --note-only has another host's
address, 2 when it cannot read its input, and 0 otherwise.
"""

import argparse
import base64
import ipaddress
import json
import re
import sys

# A dotted quad that is not part of a longer dotted or word token, so that
# "v1.2.3.4" and "1.2.3.4.5" are not read as addresses.
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\w)")
MULTIADDR = re.compile(r"/ip([46])/([^/\s,;)\]]+)")
# An enode URL: 64 bytes of public key in hex, then the host.
ENODE = re.compile(r"enode://[0-9a-fA-F]{128}@(\[[^\]\s]*\]|[^:/?\s]+)\S*")
ENR = re.compile(r"enr:[A-Za-z0-9_-]+")
# A token of hex digits and colons; it is an address when it parses as IPv6.
IPV6_CANDIDATE = re.compile(r"(?<![\w:])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w:])")
# libp2p peer IDs: base58 multihashes of secp256k1 and ed25519 keys.
PEER_ID = re.compile(r"\b(?:16Uiu2|12D3Koo)[1-9A-HJ-NP-Za-km-z]+")
LONG_HEX = re.compile(r"\b0x[0-9A-Fa-f]{16,}\b|\b[0-9A-Fa-f]{32,}\b")
FORMS = ("ipv4", "multiaddr", "enode", "enr")


def rlp(data, start=0):
    """Decodes the RLP item at START; returns it and the offset after it."""
    if start >= len(data):
        raise ValueError("truncated")
    first = data[start]
    if first < 0x80:
        return data[start : start + 1], start + 1
    if first < 0xC0:
        short = first < 0xB8
        size_bytes = 0 if short else first - 0xB7
        size = first - 0x80 if short else int.from_bytes(data[start + 1 : start + 1 + size_bytes], "big")
        begin = start + 1 + size_bytes
        if begin + size > len(data):
            raise ValueError("truncated")
        return data[begin : begin + size], begin + size
    short = first < 0xF8
    size_bytes = 0 if short else first - 0xF7
    size = first - 0xC0 if short else int.from_bytes(data[start + 1 : start + 1 + size_bytes], "big")
    begin = start + 1 + size_bytes
    end = begin + size
    if end > len(data):
        raise ValueError("truncated")
    items, offset = [], begin
    while offset < end:
        item, offset = rlp(data, offset)
        items.append(item)
    if offset != end:
        raise ValueError("misaligned list")
    return items, end


def enr_pairs(text):
    """The key-value pairs of an ENR record (EIP-778)."""
    body = text[len("enr:") :]
    raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    record, end = rlp(raw)
    if end != len(raw) or not isinstance(record, list) or len(record) % 2:
        raise ValueError("not an ENR")
    return {bytes(key): value for key, value in zip(record[2::2], record[3::2])}


def parse(text):
    """The IP address TEXT names, or None."""
    try:
        return ipaddress.ip_address(text.strip("[]"))
    except ValueError:
        return None


class Host:
    """This host's addresses and ENR key."""

    def __init__(self, identity, extra):
        data = identity["data"]
        self.addresses = set()
        for multiaddr in data.get("p2p_addresses", []) + data.get("discovery_addresses", []):
            for match in MULTIADDR.finditer(multiaddr):
                self.add(match.group(2))
        pairs = enr_pairs(data["enr"])
        for key, kind in ((b"ip", ipaddress.IPv4Address), (b"ip6", ipaddress.IPv6Address)):
            if key in pairs:
                self.addresses.add(kind(bytes(pairs[key])))
        self.key = pairs.get(b"secp256k1")
        for item in extra:
            self.add(item)

    def add(self, text):
        found = parse(text)
        if found is not None:
            self.addresses.add(found)

    def owns(self, text):
        found = parse(text)
        return found is not None and (
            found.is_unspecified or found.is_loopback or found in self.addresses
        )

    def owns_enr(self, text):
        try:
            return self.key is not None and enr_pairs(text).get(b"secp256k1") == self.key
        except (ValueError, TypeError):
            return False

    def describe(self, text):
        """A placeholder naming the class of the address TEXT."""
        found = parse(text)
        if found is None:
            return "<not an address>"
        kind = f"IPv{found.version}"
        if self.owns(text):
            return f"<{kind} this host>"
        for name in ("multicast", "link_local", "private", "reserved", "global"):
            if getattr(found, f"is_{name}"):
                return f"<{kind} {name.replace('_', '-')}>"
        return f"<{kind} other>"


def count(text, host):
    """Counts the addresses in TEXT: other hosts' by form, and this host's."""
    other = dict.fromkeys(FORMS, 0)
    own = 0
    found = [("ipv4", match.group(0)) for match in IPV4.finditer(text)]
    found += [("multiaddr", match.group(2)) for match in MULTIADDR.finditer(text)]
    found += [("enode", match.group(1)) for match in ENODE.finditer(text)]
    for form, value in found:
        if form == "ipv4" and parse(value) is None:
            continue
        if host.owns(value):
            own += 1
        else:
            other[form] += 1
    for match in ENR.finditer(text):
        if host.owns_enr(match.group(0)):
            own += 1
        else:
            other["enr"] += 1
    return other, own


def redact(text, host):
    """TEXT with every address replaced by its class and every ID by a placeholder."""
    text = ENR.sub(lambda match: "<ENR this host>" if host.owns_enr(match.group(0)) else "<ENR>", text)
    text = ENODE.sub(lambda match: f"<enode at {host.describe(match.group(1))[1:-1]}>", text)
    text = MULTIADDR.sub(lambda match: f"/ip{match.group(1)}/{host.describe(match.group(2))}", text)
    text = PEER_ID.sub("<peer-id>", text)
    text = LONG_HEX.sub("<hex>", text)
    text = IPV6_CANDIDATE.sub(
        lambda match: host.describe(match.group(0)) if parse(match.group(0)) else match.group(0), text
    )
    return IPV4.sub(lambda match: host.describe(match.group(0)), text)


def message(entry):
    """An entry's MESSAGE as text; journalctl gives non-UTF-8 ones as byte lists."""
    value = entry.get("MESSAGE")
    if isinstance(value, list):
        return bytes(value).decode("utf-8", "replace")
    return value if isinstance(value, str) else ""


def unit(entry):
    """The litepulse unit an entry is from or about, else the unit that logged it."""
    for field in ("_SYSTEMD_USER_UNIT", "_SYSTEMD_UNIT", "USER_UNIT", "UNIT"):
        value = entry.get(field)
        if isinstance(value, str) and value.startswith("litepulse"):
            return value
    return entry.get("_SYSTEMD_USER_UNIT") or entry.get("_SYSTEMD_UNIT") or "unknown"


def main(argv):
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--identity", required=True)
    parser.add_argument("--own", action="append", default=[])
    parser.add_argument("--note-only", action="append", default=[])
    parser.add_argument("--context")
    parser.add_argument("journal", nargs="+")
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return 2
    try:
        with open(args.identity, encoding="utf-8") as file:
            host = Host(json.load(file), args.own)
        entries = {}
        for path in args.journal:
            with open(path, encoding="utf-8") as file:
                for line in file:
                    if line.strip():
                        entry = json.loads(line)
                        entries[entry.get("__CURSOR") or line] = entry
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        # The error's type only: its text could quote an address.
        print(f"cannot read the input ({type(error).__name__})", file=sys.stderr)
        return 2
    totals, context = {}, []
    for entry in entries.values():
        name, text = unit(entry), message(entry)
        other, own = count(text, host)
        total = totals.setdefault(name, [dict.fromkeys(FORMS, 0), 0])
        for form in FORMS:
            total[0][form] += other[form]
        total[1] += own
        if any(other.values()):
            context.append(f"{name}: {redact(text, host)}")
    if args.context:
        with open(args.context, "w", encoding="utf-8") as file:
            file.writelines(line + "\n" for line in context)
    print(
        "; ".join(
            f"{name}: other hosts "
            + " ".join(f"{form}={other[form]}" for form in FORMS)
            + f", this host {own}"
            for name, (other, own) in sorted(totals.items())
        )
        or "no entries"
    )
    failing = any(
        any(other.values()) for name, (other, _) in totals.items() if name not in args.note_only
    )
    return 1 if failing else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
