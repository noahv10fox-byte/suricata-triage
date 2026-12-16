"""Tests for the suricata-triage command line interface."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from suricata_triage.cli import main


def _write_eve(path: Path) -> Path:
    lines = [
        {
            "timestamp": "2026-12-15T21:00:00.000000+0000",
            "event_type": "alert",
            "src_ip": "203.0.113.5",
            "src_port": 51234,
            "dest_ip": "198.51.100.10",
            "dest_port": 22,
            "proto": "tcp",
            "alert": {
                "signature": "ET SCAN Potential SSH Scan",
                "signature_id": 2001219,
                "severity": 2,
                "category": "Attempted Information Leak",
            },
        },
        {
            "timestamp": "2026-12-15T21:01:00.000000+0000",
            "event_type": "alert",
            "src_ip": "203.0.113.5",
            "src_port": 51235,
            "dest_ip": "198.51.100.10",
            "dest_port": 23,
            "proto": "tcp",
            "alert": {
                "signature": "ET SCAN Potential SSH Scan",
                "signature_id": 2001219,
                "severity": 2,
                "category": "Attempted Information Leak",
            },
        },
        {"timestamp": "2026-12-15T21:02:00.000000+0000", "event_type": "flow"},
    ]
    path.write_text("\n".join(json.dumps(line) for line in lines) + "\n", encoding="utf-8")
    return path


def test_cli_outputs_report(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = _write_eve(tmp_path / "eve.json")
    exit_code = main([str(path), "--src", "203.0.113.0/24", "--since", "2026-12-15T20:00:00Z"])
    captured = capsys.readouterr()
    assert exit_code == 0
    report = json.loads(captured.out)
    assert report["input"]["alerts_matched"] == 2
    assert report["input"]["ignored_events"] == 1
    assert report["filters"]["src"] == "203.0.113.0/24"
    assert report["filters"]["since"] == "2026-12-15T20:00:00.000Z"
    assert report["by_destination"][0]["ports"] == [22, 23]
    assert report["summary"]["by_severity"]["2"] == 2


def test_cli_signature_and_until_filter(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = _write_eve(tmp_path / "eve.json")
    exit_code = main([str(path), "--signature", "ssh", "--until", "2026-12-15T21:00:30Z"])
    captured = capsys.readouterr()
    assert exit_code == 0
    report = json.loads(captured.out)
    assert report["summary"]["alerts_matched"] == 1
    assert report["filters"]["until"] == "2026-12-15T21:00:30.000Z"


def test_cli_missing_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = main([str(tmp_path / "missing.json")])
    captured = capsys.readouterr()
    assert exit_code == 2
    assert captured.out == ""
    assert "error: cannot read" in captured.err


def test_cli_bad_timestamp(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = _write_eve(tmp_path / "eve.json")
    exit_code = main([str(path), "--since", "yesterday"])
    captured = capsys.readouterr()
    assert exit_code == 2
    assert "invalid --since timestamp" in captured.err
