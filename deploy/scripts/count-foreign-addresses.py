#!/usr/bin/env python3
"""Counts the network addresses in some text that are not this host's own.

    count-foreign-addresses.py --identity IDENTITY [--own ADDRESS]... [--context FILE] TEXT...

TEXT is any text, such as the output of `litepulse service logs`; a line that
appears in more than one TEXT counts once. IDENTITY is lighthouse's answer to
GET /eth/v1/node/identity on this host. The forms counted are the ones the
Install workflow checks its public log for: IPv4 addresses, /ip4/ and /ip6/
multiaddresses, enode URLs and ENR records. This host's own are 0.0.0.0,
127.0.0.1, :: and ::1, each --own ADDRESS (such as the output of
`hostname -I`), the addresses that IDENTITY lists or its ENR carries, and every
ENR with IDENTITY's ENR key. An ENR that does not decode counts as another
host's.

Prints one line of counts, such as `ipv4=0 multiaddr=0 enode=0 enr=0`, and
never an address. With --context, it also writes to FILE each line that holds
another host's address, with every address, ENR, enode, peer ID and long hex
string replaced by a placeholder and the journal's date and host name removed,
so that the line says which program logged what without saying where. Exits 0
when every count is zero, 1 when one is not, and 2 when it cannot read its
input.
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
MULTIADDR = re.compile(r"/ip[46]/([^/\s,;)\]]+)")
# An enode URL: 64 bytes of public key in hex, then the host.
ENODE = re.compile(r"enode://[0-9a-fA-F]{128}@(\[[^\]\s]*\]|[^:/?\s]+)")
ENR = re.compile(r"enr:[A-Za-z0-9_-]+")
UNSPECIFIED_AND_LOOPBACK = {"0.0.0.0", "127.0.0.1", "::", "::1"}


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


def address(text):
    """The normal form of an IP address, or None when TEXT is not one."""
    try:
        return str(ipaddress.ip_address(text.strip("[]")))
    except ValueError:
        return None


def own(identity):
    """This host's addresses and ENR key, from lighthouse's identity answer."""
    data = identity["data"]
    addresses = set(UNSPECIFIED_AND_LOOPBACK)
    for multiaddr in data.get("p2p_addresses", []) + data.get("discovery_addresses", []):
        for match in MULTIADDR.finditer(multiaddr):
            if address(match.group(1)):
                addresses.add(address(match.group(1)))
    pairs = enr_pairs(data["enr"])
    for key, kind in ((b"ip", ipaddress.IPv4Address), (b"ip6", ipaddress.IPv6Address)):
        if key in pairs:
            addresses.add(str(kind(bytes(pairs[key]))))
    return addresses, pairs.get(b"secp256k1")


def foreign(text, addresses, key):
    """Counts each form's addresses in TEXT that are not this host's."""
    counts = {"ipv4": 0, "multiaddr": 0, "enode": 0, "enr": 0}
    for match in IPV4.finditer(text):
        found = address(match.group(0))
        counts["ipv4"] += found is not None and found not in addresses
    for match in MULTIADDR.finditer(text):
        counts["multiaddr"] += address(match.group(1)) not in addresses
    for match in ENODE.finditer(text):
        counts["enode"] += address(match.group(1)) not in addresses
    for match in ENR.finditer(text):
        try:
            other = key is None or enr_pairs(match.group(0)).get(b"secp256k1") != key
        except (ValueError, TypeError):
            other = True
        counts["enr"] += other
    return counts


# journalctl's short output starts with the date and the host name.
JOURNAL_PREFIX = re.compile(r"^[A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2} \S+ ")
# A token of hex digits and colons; it is redacted when it parses as IPv6.
IPV6_CANDIDATE = re.compile(r"(?<![\w:])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w:])")
REDACTIONS = (
    (ENR, lambda match: "<ENR>"),
    (re.compile(r"enode://\S+"), lambda match: "<enode>"),
    (re.compile(r"/ip([46])/[^/\s,;)\]]+"), lambda match: f"/ip{match.group(1)}/<address>"),
    # libp2p peer IDs: base58 multihashes of secp256k1 and ed25519 keys.
    (re.compile(r"\b(?:16Uiu2|12D3Koo)[1-9A-HJ-NP-Za-km-z]+"), lambda match: "<peer-id>"),
    (re.compile(r"\b0x[0-9A-Fa-f]{16,}\b|\b[0-9A-Fa-f]{32,}\b"), lambda match: "<hex>"),
    (IPV6_CANDIDATE, lambda match: "<IPv6>" if address(match.group(0)) else match.group(0)),
    (re.compile(r"\d{1,3}(?:\.\d{1,3}){3}"), lambda match: "<IPv4>"),
)


def redact(line):
    """LINE without the journal prefix and with every address replaced."""
    line = JOURNAL_PREFIX.sub("", line)
    for pattern, replace in REDACTIONS:
        line = pattern.sub(replace, line)
    return line


def main(argv):
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--identity", required=True)
    parser.add_argument("--own", action="append", default=[])
    parser.add_argument("--context")
    parser.add_argument("text", nargs="+")
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return 2
    try:
        with open(args.identity, encoding="utf-8") as file:
            addresses, key = own(json.load(file))
        addresses |= {address(item) or item for item in args.own}
        lines = {}
        for path in args.text:
            with open(path, encoding="utf-8", errors="replace") as file:
                lines.update(dict.fromkeys(file.read().splitlines()))
    except (OSError, ValueError, KeyError, TypeError) as error:
        # The error's type only: its text could quote an address.
        print(f"cannot read the input ({type(error).__name__})", file=sys.stderr)
        return 2
    counts = {"ipv4": 0, "multiaddr": 0, "enode": 0, "enr": 0}
    context = []
    for line in lines:
        found = foreign(line, addresses, key)
        if any(found.values()):
            context.append(redact(line))
        for kind, count in found.items():
            counts[kind] += count
    if args.context:
        with open(args.context, "w", encoding="utf-8") as file:
            file.writelines(line + "\n" for line in context)
    print(" ".join(f"{kind}={count}" for kind, count in counts.items()))
    return 1 if any(counts.values()) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
