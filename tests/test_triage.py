"""Tests for suricata_triage.triage."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from suricata_triage.triage import (
    Filters,
    InputError,
    analyze_file,
    build_report,
    format_timestamp,
    load_alerts,
    matches,
    parse_time_filter,
    parse_timestamp,
)


def make_event(
    *,
    timestamp: Any = "2026-12-15T21:00:00.123456+0000",
    signature: Any = "ET SCAN Potential SSH Scan",
    signature_id: Any = 2001219,
    severity: Any = 2,
    category: Any = "Attempted Information Leak",
    src_ip: Any = "203.0.113.5",
    src_port: Any = 51234,
    dest_ip: Any = "198.51.100.10",
    dest_port: Any = 22,
    proto: Any = "tcp",
) -> dict[str, Any]:
    return {
        "timestamp": timestamp,
        "flow_id": 12345,
        "event_type": "alert",
        "src_ip": src_ip,
        "src_port": src_port,
        "dest_ip": dest_ip,
        "dest_port": dest_port,
        "proto": proto,
        "alert": {
            "signature": signature,
            "signature_id": signature_id,
            "severity": severity,
            "category": category,
        },
    }


def write_eve(path: Path, lines: list[Any]) -> Path:
    path.write_text(
        "\n".join(line if isinstance(line, str) else json.dumps(line) for line in lines) + "\n",
        encoding="utf-8",
    )
    return path


def test_load_alerts_counts_malformed_and_ignored(tmp_path: Path) -> None:
    path = write_eve(
        tmp_path / "eve.json",
        [
            make_event(),
            "",
            "   ",
            "not json",
            "[1, 2, 3]",
            {"event_type": "dns", "src_ip": "192.0.2.1"},
            {"event_type": "alert", "alert": "bad"},
            make_event(
                signature=None,
                signature_id="bad",
                severity="high",
                category=None,
                src_ip=None,
                src_port="oops",
                dest_ip=None,
                dest_port=None,
                proto=None,
                timestamp=None,
            ),
        ],
    )
    alerts, events_total, ignored, malformed = load_alerts(path)
    assert events_total == 3
    assert ignored == 1
    assert malformed == 3
    assert len(alerts) == 2
    first, second = alerts
    assert first.signature == "ET SCAN Potential SSH Scan"
    assert first.signature_id == 2001219
    assert first.severity == 2
    assert second.signature == "unknown"
    assert second.signature_id is None
    assert second.severity is None
    assert second.src_ip is None
    assert second.src_port is None
    assert second.dest_port is None


def test_load_alerts_numeric_strings(tmp_path: Path) -> None:
    alert = make_event(signature_id="2001219", severity="3", src_port="1234", dest_port="443")
    path = write_eve(tmp_path / "numeric.json", [alert])
    alerts, _, _, _ = load_alerts(path)
    assert alerts[0].signature_id == 2001219
    assert alerts[0].severity == 3
    assert alerts[0].src_port == 1234
    assert alerts[0].dest_port == 443


def test_load_alerts_missing_file(tmp_path: Path) -> None:
    with pytest.raises(InputError, match="cannot read"):
        load_alerts(tmp_path / "missing.json")


def test_build_report_groups_and_sorts(tmp_path: Path) -> None:
    events = [
        make_event(),
        make_event(timestamp="2026-12-15T21:05:00Z", src_ip="203.0.113.5", dest_ip="198.51.100.10"),
        make_event(
            signature="ET POLICY Suspicious",
            signature_id=2000002,
            severity=1,
            category=None,
            src_ip="203.0.113.9",
            dest_ip="198.51.100.20",
            dest_port=443,
        ),
        make_event(
            signature="ET POLICY Suspicious",
            signature_id=2000002,
            severity=1,
            category="Policy",
            src_ip="203.0.113.9",
            dest_ip="198.51.100.20",
            dest_port=443,
            proto="udp",
        ),
        make_event(
            signature="ET INFO Generic",
            signature_id=2000003,
            severity=None,
            src_ip=None,
            dest_ip=None,
            dest_port=None,
        ),
    ]
    path = write_eve(tmp_path / "eve.json", events)
    alerts, events_total, ignored, malformed = load_alerts(path)
    report = build_report(
        alerts,
        Filters(),
        events_total=events_total,
        ignored_events=ignored,
        malformed_lines=malformed,
        path=str(path),
    )
    assert report["tool"] == "suricata-triage"
    assert report["version"] == "0.1.0"
    assert report["input"]["alerts_matched"] == 5
    assert report["input"]["events_total"] == 5
    assert report["summary"]["unique_signatures"] == 3
    assert report["summary"]["unique_sources"] == 3
    assert report["summary"]["by_severity"] == {"1": 2, "2": 2, "3": 0, "4": 0, "unknown": 1}

    by_signature = report["by_signature"]
    assert [item["count"] for item in by_signature] == [2, 2, 1]
    suspicious = next(item for item in by_signature if item["signature_id"] == 2000002)
    assert suspicious["category"] == "Policy"
    assert suspicious["sources"] == ["203.0.113.9"]
    assert suspicious["destinations"] == ["198.51.100.20"]

    by_source = report["by_source"]
    assert by_source[0]["src_ip"] == "203.0.113.5"
    assert by_source[0]["count"] == 2
    assert by_source[0]["signatures"] == ["ET SCAN Potential SSH Scan"]
    assert by_source[0]["destinations"] == ["198.51.100.10"]
    assert by_source[-1]["src_ip"] == "unknown"

    by_destination = {item["dest_ip"]: item for item in report["by_destination"]}
    assert by_destination["198.51.100.10"]["ports"] == [22]
    assert by_destination["198.51.100.10"]["sources"] == ["203.0.113.5"]
    assert by_destination["unknown"]["ports"] == []
    assert by_destination["198.51.100.20"]["count"] == 2


def test_build_report_empty() -> None:
    report = build_report(
        [], Filters(), events_total=0, ignored_events=0, malformed_lines=0, path="empty.json"
    )
    assert report["by_signature"] == []
    assert report["by_source"] == []
    assert report["by_destination"] == []
    assert report["summary"]["alerts_matched"] == 0
    assert report["summary"]["by_severity"]["unknown"] == 0
    assert report["filters"]["since"] is None


def test_filters(tmp_path: Path) -> None:
    events = [
        make_event(signature="ET SCAN SSH", severity=2, src_ip="203.0.113.5", proto="tcp"),
        make_event(
            signature="ET MALWARE Beacon",
            severity=1,
            src_ip="10.1.2.3",
            dest_ip="198.51.100.20",
            proto="udp",
            timestamp="2026-12-15T22:00:00Z",
        ),
        make_event(
            signature="ET INFO DNS",
            severity=3,
            src_ip="192.168.1.9",
            dest_ip="198.51.100.53",
            proto="udp",
            timestamp="not-a-time",
        ),
    ]
    path = write_eve(tmp_path / "eve.json", events)
    alerts, events_total, ignored, malformed = load_alerts(path)

    def select(filters: Filters) -> list[str]:
        report = build_report(
            alerts,
            filters,
            events_total=events_total,
            ignored_events=ignored,
            malformed_lines=malformed,
        )
        return [item["signature"] for item in report["by_signature"]]

    assert select(Filters(signature="malware")) == ["ET MALWARE Beacon"]
    assert select(Filters(severity=2)) == ["ET SCAN SSH"]
    assert select(Filters(proto="udp")) == ["ET INFO DNS", "ET MALWARE Beacon"]
    assert select(Filters(src="203.0.113.0/24")) == ["ET SCAN SSH"]
    assert select(Filters(src="203.0.113.5")) == ["ET SCAN SSH"]
    assert select(Filters(src="203.0")) == ["ET SCAN SSH"]
    assert select(Filters(dst="198.51.100.53")) == ["ET INFO DNS"]
    assert select(
        Filters(
            since=parse_timestamp("2026-12-15T21:30:00Z"),
            until=parse_timestamp("2026-12-15T22:00:00Z"),
        )
    ) == ["ET MALWARE Beacon"]
    assert select(Filters(since=parse_timestamp("2026-12-15T22:00:01Z"))) == []
    assert select(Filters(until=parse_timestamp("2026-12-15T20:00:00Z"))) == []


def test_matches_missing_fields(tmp_path: Path) -> None:
    path = write_eve(
        tmp_path / "missing.json",
        [
            {
                "event_type": "alert",
                "src_ip": None,
                "dest_ip": None,
                "proto": None,
                "alert": {"signature": "Custom", "severity": 4},
            }
        ],
    )
    alerts, _, _, _ = load_alerts(path)
    alert = alerts[0]
    assert matches(alert, Filters())
    assert not matches(alert, Filters(src="10.0.0.0/8"))
    assert not matches(alert, Filters(src="10.0.0.0/99"))
    assert not matches(alert, Filters(dst="example.com"))
    assert not matches(alert, Filters(signature="ssh"))
    assert not matches(alert, Filters(since=parse_timestamp("2026-01-01T00:00:00Z")))


def test_parse_timestamp_variants() -> None:
    utc = timezone.utc
    assert parse_timestamp("2026-12-15T21:00:00Z") == datetime(2026, 12, 15, 21, 0, 0, tzinfo=utc)
    assert parse_timestamp("2026-12-15 21:00:00.5") == datetime(
        2026, 12, 15, 21, 0, 0, 500000, tzinfo=utc
    )
    assert parse_timestamp("2026-12-15T23:00:00.123+02:00") == datetime(
        2026, 12, 15, 21, 0, 0, 123000, tzinfo=utc
    )
    assert parse_timestamp("2026-12-15T16:00:00-0500") == datetime(
        2026, 12, 15, 21, 0, 0, tzinfo=utc
    )
    assert parse_timestamp(1765832400) == datetime(2025, 12, 15, 21, 0, 0, tzinfo=utc)
    assert parse_timestamp(0.5) == datetime(1970, 1, 1, 0, 0, 0, 500000, tzinfo=utc)
    for bad in (
        None,
        True,
        [],
        "garbage",
        "2026-13-01T00:00:00Z",
        "2026-12-15T21:00:00+2500",
        "2026-12-15T21:00:00+02:60",
        1e30,
    ):
        assert parse_timestamp(bad) is None


def test_format_timestamp() -> None:
    moment = datetime(2026, 12, 15, 21, 0, 0, 123999, tzinfo=timezone.utc)
    assert format_timestamp(moment) == "2026-12-15T21:00:00.123Z"


def test_parse_time_filter() -> None:
    assert parse_time_filter(None, "--since") is None
    with pytest.raises(InputError, match="invalid --since timestamp"):
        parse_time_filter("nope", "--since")


def test_analyze_file(tmp_path: Path) -> None:
    path = write_eve(tmp_path / "eve.json", [make_event()])
    report = analyze_file(path, Filters(src="203.0.113.5"))
    assert report["input"]["path"] == str(path)
    assert report["input"]["alerts_total"] == 1
    assert report["filters"]["src"] == "203.0.113.5"
    assert report["summary"]["alerts_matched"] == 1
