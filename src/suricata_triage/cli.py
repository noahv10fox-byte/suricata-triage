"""Command line interface for suricata-triage."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from suricata_triage import __version__
from suricata_triage.triage import (
    SEVERITIES,
    Filters,
    InputError,
    analyze_file,
    parse_time_filter,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="suricata-triage",
        description="Group Suricata eve.json alerts by signature, source and destination.",
    )
    parser.add_argument("path", type=Path, help="Path to the eve.json file")
    parser.add_argument("--signature", help="Substring match on the alert signature")
    parser.add_argument(
        "--severity", type=int, choices=list(SEVERITIES), help="Exact Suricata severity (1-4)"
    )
    parser.add_argument("--src", help="Source IP, CIDR network, or IP substring")
    parser.add_argument("--dst", help="Destination IP, CIDR network, or IP substring")
    parser.add_argument("--proto", help="Protocol name (tcp, udp, icmp, ...)")
    parser.add_argument("--since", help="Keep alerts at or after this ISO-8601 time")
    parser.add_argument("--until", help="Keep alerts at or before this ISO-8601 time")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        filters = Filters(
            signature=args.signature,
            severity=args.severity,
            src=args.src,
            dst=args.dst,
            proto=args.proto,
            since=parse_time_filter(args.since, "--since"),
            until=parse_time_filter(args.until, "--until"),
        )
        report = analyze_file(args.path, filters)
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 0
