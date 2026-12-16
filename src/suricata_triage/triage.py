"""Read Suricata eve.json alerts, filter them and aggregate a report."""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from suricata_triage import __version__

SEVERITIES = (1, 2, 3, 4)
_ISO_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})"
    r"(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?$"
)


class InputError(Exception):
    """Raised when input or filter values cannot be processed."""


@dataclass(frozen=True)
class Alert:
    """A normalized Suricata alert event."""

    timestamp: str | None
    signature: str
    signature_id: int | None
    severity: int | None
    category: str | None
    src_ip: str | None
    src_port: int | None
    dest_ip: str | None
    dest_port: int | None
    proto: str | None


@dataclass(frozen=True)
class Filters:
    """Optional alert filters."""

    signature: str | None = None
    severity: int | None = None
    src: str | None = None
    dst: str | None = None
    proto: str | None = None
    since: datetime | None = None
    until: datetime | None = None


def parse_timestamp(value: Any) -> datetime | None:
    """Parse an epoch number or ISO-8601 string into an aware UTC datetime."""

    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if not isinstance(value, str):
        return None
    match = _ISO_RE.match(value.strip())
    if match is None:
        return None
    year, month, day, hour, minute, second, fraction, zone = match.groups()
    micro = int((fraction or "0").ljust(6, "0")[:6])
    try:
        parsed = datetime(
            int(year), int(month), int(day), int(hour), int(minute), int(second), micro
        )
    except ValueError:
        return None
    offset = timezone.utc
    if zone and zone not in ("Z", "z"):
        sign = 1 if zone[0] == "+" else -1
        digits = zone[1:].replace(":", "")
        hours, minutes = int(digits[:2]), int(digits[2:4])
        if hours > 23 or minutes > 59:
            return None
        offset = timezone(sign * timedelta(hours=hours, minutes=minutes))
    return parsed.replace(tzinfo=offset).astimezone(timezone.utc)


def format_timestamp(moment: datetime) -> str:
    """Format a datetime as UTC with millisecond precision."""

    utc = moment.astimezone(timezone.utc)
    return utc.strftime("%Y-%m-%dT%H:%M:%S.") + f"{utc.microsecond // 1000:03d}Z"


def _to_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            return None
    return None


def _to_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _normalize_severity(value: Any) -> int | None:
    number = _to_int(value)
    return number if number in SEVERITIES else None


def load_alerts(path: Path) -> tuple[list[Alert], int, int, int]:
    """Load alert events from an NDJSON eve.json file.

    Returns ``(alerts, events_total, ignored_events, malformed_lines)``.
    """

    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise InputError(f"cannot read {path}: {exc}") from exc
    alerts: list[Alert] = []
    events_total = 0
    ignored_events = 0
    malformed_lines = 0
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            event = json.loads(stripped)
        except json.JSONDecodeError:
            malformed_lines += 1
            continue
        if not isinstance(event, dict):
            malformed_lines += 1
            continue
        events_total += 1
        if event.get("event_type") != "alert":
            ignored_events += 1
            continue
        alert = event.get("alert")
        if not isinstance(alert, dict):
            malformed_lines += 1
            events_total -= 1
            continue
        alerts.append(
            Alert(
                timestamp=_to_str(event.get("timestamp")),
                signature=_to_str(alert.get("signature")) or "unknown",
                signature_id=_to_int(alert.get("signature_id")),
                severity=_normalize_severity(alert.get("severity")),
                category=_to_str(alert.get("category")),
                src_ip=_to_str(event.get("src_ip")),
                src_port=_to_int(event.get("src_port")),
                dest_ip=_to_str(event.get("dest_ip")),
                dest_port=_to_int(event.get("dest_port")),
                proto=_to_str(event.get("proto")),
            )
        )
    return alerts, events_total, ignored_events, malformed_lines


def _matches_host(pattern: str, value: str | None) -> bool:
    if value is None:
        return False
    if "/" in pattern:
        try:
            network = ipaddress.ip_network(pattern, strict=False)
        except ValueError:
            return pattern.casefold() in value.casefold()
        try:
            return ipaddress.ip_address(value) in network
        except ValueError:
            return False
    try:
        address = ipaddress.ip_address(pattern)
    except ValueError:
        return pattern.casefold() in value.casefold()
    try:
        return ipaddress.ip_address(value) == address
    except ValueError:
        return False


def matches(alert: Alert, filters: Filters) -> bool:
    """Return True when the alert passes every active filter."""

    if filters.signature and filters.signature.casefold() not in alert.signature.casefold():
        return False
    if filters.severity is not None and alert.severity != filters.severity:
        return False
    if filters.proto and (alert.proto or "").casefold() != filters.proto.casefold():
        return False
    if filters.src and not _matches_host(filters.src, alert.src_ip):
        return False
    if filters.dst and not _matches_host(filters.dst, alert.dest_ip):
        return False
    if filters.since is not None or filters.until is not None:
        moment = parse_timestamp(alert.timestamp)
        if moment is None:
            return False
        if filters.since is not None and moment < filters.since:
            return False
        if filters.until is not None and moment > filters.until:
            return False
    return True


def build_report(
    alerts: list[Alert],
    filters: Filters,
    *,
    events_total: int,
    ignored_events: int,
    malformed_lines: int,
    path: str | None = None,
) -> dict[str, Any]:
    """Filter alerts and build the JSON report dictionary."""

    matched = [alert for alert in alerts if matches(alert, filters)]

    signatures: dict[tuple[str, int | None], dict[str, Any]] = {}
    sources: dict[str, dict[str, Any]] = {}
    destinations: dict[str, dict[str, Any]] = {}
    by_severity: dict[str, int] = {str(level): 0 for level in SEVERITIES}
    by_severity["unknown"] = 0

    for alert in matched:
        sev_key = str(alert.severity) if alert.severity is not None else "unknown"
        by_severity[sev_key] += 1

        key = (alert.signature, alert.signature_id)
        entry = signatures.setdefault(
            key,
            {
                "signature": alert.signature,
                "signature_id": alert.signature_id,
                "severity": alert.severity,
                "category": alert.category,
                "count": 0,
                "sources": set(),
                "destinations": set(),
            },
        )
        entry["count"] += 1
        if entry["category"] is None and alert.category is not None:
            entry["category"] = alert.category
        if alert.src_ip:
            entry["sources"].add(alert.src_ip)
        if alert.dest_ip:
            entry["destinations"].add(alert.dest_ip)

        src_key = alert.src_ip or "unknown"
        src_entry = sources.setdefault(
            src_key,
            {"src_ip": src_key, "count": 0, "signatures": set(), "destinations": set()},
        )
        src_entry["count"] += 1
        src_entry["signatures"].add(alert.signature)
        if alert.dest_ip:
            src_entry["destinations"].add(alert.dest_ip)

        dst_key = alert.dest_ip or "unknown"
        dst_entry = destinations.setdefault(
            dst_key,
            {"dest_ip": dst_key, "count": 0, "signatures": set(), "sources": set(), "ports": set()},
        )
        dst_entry["count"] += 1
        dst_entry["signatures"].add(alert.signature)
        if alert.src_ip:
            dst_entry["sources"].add(alert.src_ip)
        if alert.dest_port is not None:
            dst_entry["ports"].add(alert.dest_port)

    by_signature = [
        {
            "signature": entry["signature"],
            "signature_id": entry["signature_id"],
            "severity": entry["severity"],
            "category": entry["category"],
            "count": entry["count"],
            "sources": sorted(entry["sources"]),
            "destinations": sorted(entry["destinations"]),
        }
        for entry in sorted(
            signatures.values(), key=lambda item: (-item["count"], item["signature"])
        )
    ]
    by_source = [
        {
            "src_ip": entry["src_ip"],
            "count": entry["count"],
            "signatures": sorted(entry["signatures"]),
            "destinations": sorted(entry["destinations"]),
        }
        for entry in sorted(sources.values(), key=lambda item: (-item["count"], item["src_ip"]))
    ]
    by_destination = [
        {
            "dest_ip": entry["dest_ip"],
            "count": entry["count"],
            "signatures": sorted(entry["signatures"]),
            "sources": sorted(entry["sources"]),
            "ports": sorted(entry["ports"]),
        }
        for entry in sorted(
            destinations.values(), key=lambda item: (-item["count"], item["dest_ip"])
        )
    ]

    filter_view = {
        "signature": filters.signature,
        "severity": filters.severity,
        "src": filters.src,
        "dst": filters.dst,
        "proto": filters.proto,
        "since": format_timestamp(filters.since) if filters.since else None,
        "until": format_timestamp(filters.until) if filters.until else None,
    }
    return {
        "tool": "suricata-triage",
        "version": __version__,
        "input": {
            "path": path,
            "events_total": events_total,
            "alerts_total": len(alerts),
            "alerts_matched": len(matched),
            "ignored_events": ignored_events,
            "malformed_lines": malformed_lines,
        },
        "filters": filter_view,
        "by_signature": by_signature,
        "by_source": by_source,
        "by_destination": by_destination,
        "summary": {
            "alerts_matched": len(matched),
            "unique_signatures": len(signatures),
            "unique_sources": len(sources),
            "unique_destinations": len(destinations),
            "by_severity": by_severity,
        },
    }


def parse_time_filter(value: str | None, name: str) -> datetime | None:
    """Parse a CLI time filter or raise InputError."""

    if value is None:
        return None
    moment = parse_timestamp(value)
    if moment is None:
        raise InputError(f"invalid {name} timestamp: {value!r}")
    return moment


def analyze_file(path: Path, filters: Filters) -> dict[str, Any]:
    """Load, filter and report on an eve.json file."""

    alerts, events_total, ignored_events, malformed_lines = load_alerts(path)
    return build_report(
        alerts,
        filters,
        events_total=events_total,
        ignored_events=ignored_events,
        malformed_lines=malformed_lines,
        path=str(path),
    )
