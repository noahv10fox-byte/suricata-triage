# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-16

### Added

- Read Suricata `eve.json` (NDJSON) and keep only `event_type: alert` records.
- Group matched alerts by signature, source IP, and destination IP with ports.
- Filters for signature substring, severity, source, destination, protocol, and time range.
- JSON report with input counts, filters, grouped views, and a summary by severity.
- CLI entry point `suricata-triage`.

[0.1.0]: https://github.com/noahv10fox-byte/suricata-triage/releases/tag/v0.1.0
