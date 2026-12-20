"""Extract, validate, and count IP addresses found in raw text files."""

from __future__ import annotations

import ipaddress
import re
from collections import Counter

IPV4 = r"(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}"
IPV6_COMPRESSED = r"(?<![\w:])[0-9A-Fa-f]*:[0-9A-Fa-f:]*::[0-9A-Fa-f:]*"
IPV6_FULL = r"(?<![\w:])(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}(?![\w:])"
IP_PATTERN = re.compile(rf"(?<![\w])(?:{IPV4}|{IPV6_COMPRESSED}|{IPV6_FULL})(?![\w])")


def parse_ip_log(raw_bytes: bytes) -> dict:
    text = raw_bytes.decode("utf-8-sig", errors="replace")
    counts: Counter[str] = Counter()
    skipped_private = 0
    skipped_invalid = 0

    for match in IP_PATTERN.findall(text):
        candidate = match.strip("[]")
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            skipped_invalid += 1
            continue
        if not address.is_global:
            skipped_private += 1
            continue
        counts[address.compressed] += 1

    return {
        "counts": dict(counts),
        "total_found": sum(counts.values()) + skipped_private + skipped_invalid,
        "unique_ips": len(counts),
        "total_hits": sum(counts.values()),
        "skipped_private": skipped_private,
        "skipped_invalid": skipped_invalid,
    }
