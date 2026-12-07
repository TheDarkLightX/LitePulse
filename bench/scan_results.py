#!/usr/bin/env python3.12
"""Check a publication folder for machine identities, home paths and peer addresses."""

import argparse
from functools import lru_cache
import gzip
from ipaddress import ip_address
import os
from pathlib import Path
import pwd
import re
import socket
import sys
from urllib.parse import unquote
from zlib import error as GzipError


HOME_PATH = re.compile(r"(?i)(?:/(?:home|Users)/[^/\s\"'<>]+|/root(?=/|[\s\"'<>]|$)|(?<![\w~])~(?=/))")
ENODE = re.compile(r"(?i)enode://[^\s\"'<>]*")
# The IPv6 candidate admits compressed and IPv4-embedded forms. ip_address
# then enforces the actual grammar, including the widths of groups and octets.
ADDRESSES = re.compile(
    r"(?<![\w.])(?:[0-9a-fA-F]{0,4}:){2,8}[0-9a-fA-F:.]*(?![\w:]|\.[0-9])"
    r"|(?<![\w.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?!\w|\.[0-9])"
)
REQUEST_TRACE_FILE = "request-trace.jsonl"
JSON_ESCAPE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|(/))")


def addresses(text, *, include_loopback=False):
    for match in ADDRESSES.finditer(text):
        candidate = match[0].rstrip(".")
        try:
            value = ip_address(candidate)
        except ValueError:
            continue
        if value.version == 6 and value.ipv4_mapped is not None:
            value = value.ipv4_mapped
        if include_loopback or not value.is_loopback:
            yield match.start(), match.start() + len(candidate)


def literal_names(values):
    names = sorted(set(filter(None, values)), key=lambda name: (-len(name), name))
    if names:
        return re.compile(r"(?<![\w-])(?:" + "|".join(map(re.escape, names)) + r")(?![\w-])", re.I)
    return re.compile(r"(?!)")


@lru_cache(maxsize=1)
def local_patterns():
    # gethostname reads the local identity without resolving any DNS names.
    host = socket.gethostname()
    users = set()
    homes = {os.environ.get("HOME", "")}
    for uid in {os.getuid(), os.geteuid()}:
        try:
            entry = pwd.getpwuid(uid)
        except KeyError:
            continue
        users.add(entry.pw_name)
        homes.add(entry.pw_dir)
    return (
        ("home path", HOME_PATH),
        ("home path", literal_names(home for home in homes if home != "/")),
        ("host name", literal_names((host, host.split(".")[0]))),
        ("user name", literal_names(users)),
        ("enode URL", ENODE),
    )


def sanitize(text, omit=()):
    """Redact known local identities, non-loopback IPs and exact private values."""
    for value in sorted(set(filter(None, omit)), key=lambda item: (-len(item), item)):
        text = text.replace(value, "[redacted]")
    for name, pattern in local_patterns():
        text = pattern.sub(f"[{name}]", text)
    for start, end in reversed(list(addresses(text))):
        text = text[:start] + "[IP address]" + text[end:]
    return text


def categories(text, patterns, *, include_loopback=False):
    decoded = JSON_ESCAPE.sub(lambda match: chr(int(match[1], 16)) if match[1] else "/", unquote(text))
    spellings = (text,) if decoded == text else (text, decoded)
    found = {name for name, pattern in patterns if any(pattern.search(value) for value in spellings)}
    if any(next(addresses(value, include_loopback=include_loopback), None) is not None for value in spellings):
        found.add("IP address" if include_loopback else "non-loopback IP address")
    return found


def findings(directory, *, names=()):
    """Yield descriptions with relative, redacted paths and no matching text."""
    directory = Path(directory)
    if directory.is_symlink() or not directory.is_dir():
        yield "results directory is missing or is a symlink"
        return
    additional_names = literal_names(names)
    patterns = (*local_patterns(), ("supplied identity", additional_names))

    def label(path):
        relative = str(path.relative_to(directory))
        redacted = sanitize(relative)
        if categories(relative, patterns) or redacted != relative:
            return "[redacted path]"
        return repr(relative)

    for category in sorted(categories(directory.name, patterns)):
        yield f"results directory name contains {category}"

    walk_errors = []
    for parent, directories, files in os.walk(directory, onerror=walk_errors.append):
        parent = Path(parent)
        directories.sort()
        for name in sorted(directories + files):
            path = parent / name
            for category in sorted(categories(name, patterns)):
                yield f"{label(path)}: name contains {category}"
            if path.is_symlink():
                yield f"{label(path)}: symlink"
                if name in directories:
                    directories.remove(name)
            elif name in files:
                if not path.is_file():
                    yield f"{label(path)}: expected a regular file"
                    continue
                observed = set()
                try:
                    opener = gzip.open if path.suffix == ".gz" else open
                    with opener(path, "rt", encoding="utf-8") as file:
                        for line in file:
                            if "\x00" in line:
                                raise ValueError("binary input")
                            observed.update(categories(line, patterns, include_loopback=name == REQUEST_TRACE_FILE))
                except (OSError, EOFError, ValueError, GzipError):
                    yield f"{label(path)}: expected readable UTF-8 text"
                for category in sorted(observed):
                    yield f"{label(path)}: contents contain {category}"
    for _ in walk_errors:
        yield "could not read results subdirectory"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--name", action="append", default=[], help="also check this source host or user name")
    args = parser.parse_args()
    failed = False
    for finding in findings(args.directory, names=args.name):
        print(finding, file=sys.stderr)
        failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
