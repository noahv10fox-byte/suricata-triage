# suricata-triage

`suricata-triage` is a small offline Python tool that reads a Suricata
`eve.json` export (NDJSON), keeps the alert records, and groups them by
signature, source address, and destination address. Version **0.1.0**.

It is defensive and analytical: it reads local files, never contacts the
network, and never modifies its inputs.

## What it does

- Reads newline-delimited JSON from `eve.json` and ignores blank lines.
- Keeps records with `event_type: "alert"` and a dictionary in `alert`.
- Counts non-alert events in `ignored_events` and invalid lines (broken JSON,
  non-object lines, or alert records without an `alert` object) in
  `malformed_lines`.
- Groups matched alerts by signature, by source IP, and by destination IP.
- Applies optional filters: signature substring (case-insensitive), exact
  severity (1-4), protocol, source, destination, and an inclusive time range.
- Source and destination filters accept an IPv4/IPv6 address, a CIDR network
  (for example `203.0.113.0/24`), or a plain substring such as `203.0.113`.
- Prints a JSON report with input counts, the active filters, the three grouped
  views, and a summary by severity (`1`, `2`, `3`, `4`, `unknown`).

Suricata severity values are kept as they appear in the event: `1` is the most
severe and `4` the least severe.

## Install

Python 3.10 or newer is required. The runtime has no third-party dependencies.

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e ".[dev]"
```

## Usage

```bash
suricata-triage eve.json
suricata-triage eve.json --severity 1
suricata-triage eve.json --signature beacon --src 10.0.0.0/8
suricata-triage eve.json --dst 203.0.113.99 --since 2026-12-15T21:00:00Z
python -m suricata_triage eve.json
```

Options:

| Option | Meaning |
| --- | --- |
| `--signature TEXT` | Keep alerts whose signature contains TEXT (case-insensitive) |
| `--severity N` | Keep alerts with this severity value exactly (`1`, `2`, `3` or `4`) |
| `--src VALUE` | Keep alerts from an IP, a CIDR network, or an IP substring |
| `--dst VALUE` | Keep alerts to an IP, a CIDR network, or an IP substring |
| `--proto NAME` | Keep alerts with this protocol (case-insensitive) |
| `--since TIME` | Keep alerts at or after TIME (ISO-8601, epoch, or UTC by default) |
| `--until TIME` | Keep alerts at or before TIME |

Alerts without a parsable timestamp are dropped only when `--since` or
`--until` is set.

Exit codes: `0` when the report is written (even with zero matches), `2` when
the input file cannot be read or a time filter is invalid. The report goes to
stdout as JSON; errors go to stderr.

### Real output example

Input `eve.json` contained 6 alert records (3x `ET SCAN Potential SSH Scan`,
2x `ET MALWARE Observed C2 Beacon`, 1x `ET POLICY Cleartext Telnet`), 1 DNS
record, and 1 malformed line.

Command:

```bash
suricata-triage eve.json
```

Real output:

```json
{
  "tool": "suricata-triage",
  "version": "0.1.0",
  "input": {
    "path": "eve.json",
    "events_total": 7,
    "alerts_total": 6,
    "alerts_matched": 6,
    "ignored_events": 1,
    "malformed_lines": 1
  },
  "filters": {
    "signature": null,
    "severity": null,
    "src": null,
    "dst": null,
    "proto": null,
    "since": null,
    "until": null
  },
  "by_signature": [
    {
      "signature": "ET SCAN Potential SSH Scan",
      "signature_id": 2001219,
      "severity": 2,
      "category": "Attempted Information Leak",
      "count": 3,
      "sources": [
        "203.0.113.5"
      ],
      "destinations": [
        "198.51.100.10",
        "198.51.100.11"
      ]
    },
    {
      "signature": "ET MALWARE Observed C2 Beacon",
      "signature_id": 2010001,
      "severity": 1,
      "category": "A Network Trojan was detected",
      "count": 2,
      "sources": [
        "10.0.0.8"
      ],
      "destinations": [
        "203.0.113.99"
      ]
    },
    {
      "signature": "ET POLICY Cleartext Telnet",
      "signature_id": 2000002,
      "severity": 3,
      "category": "Potentially Bad Traffic",
      "count": 1,
      "sources": [
        "203.0.113.5"
      ],
      "destinations": [
        "198.51.100.20"
      ]
    }
  ],
  "by_source": [
    {
      "src_ip": "203.0.113.5",
      "count": 4,
      "signatures": [
        "ET POLICY Cleartext Telnet",
        "ET SCAN Potential SSH Scan"
      ],
      "destinations": [
        "198.51.100.10",
        "198.51.100.11",
        "198.51.100.20"
      ]
    },
    {
      "src_ip": "10.0.0.8",
      "count": 2,
      "signatures": [
        "ET MALWARE Observed C2 Beacon"
      ],
      "destinations": [
        "203.0.113.99"
      ]
    }
  ],
  "by_destination": [
    {
      "dest_ip": "198.51.100.10",
      "count": 2,
      "signatures": [
        "ET SCAN Potential SSH Scan"
      ],
      "sources": [
        "203.0.113.5"
      ],
      "ports": [
        22
      ]
    },
    {
      "dest_ip": "203.0.113.99",
      "count": 2,
      "signatures": [
        "ET MALWARE Observed C2 Beacon"
      ],
      "sources": [
        "10.0.0.8"
      ],
      "ports": [
        443
      ]
    },
    {
      "dest_ip": "198.51.100.11",
      "count": 1,
      "signatures": [
        "ET SCAN Potential SSH Scan"
      ],
      "sources": [
        "203.0.113.5"
      ],
      "ports": [
        22
      ]
    },
    {
      "dest_ip": "198.51.100.20",
      "count": 1,
      "signatures": [
        "ET POLICY Cleartext Telnet"
      ],
      "sources": [
        "203.0.113.5"
      ],
      "ports": [
        23
      ]
    }
  ],
  "summary": {
    "alerts_matched": 6,
    "unique_signatures": 3,
    "unique_sources": 2,
    "unique_destinations": 4,
    "by_severity": {
      "1": 2,
      "2": 3,
      "3": 1,
      "4": 0,
      "unknown": 0
    }
  }
}
```

## Development and tests

```bash
python -m pytest
ruff check .
ruff format --check .
mypy src
```

The tests cover NDJSON loading, ignored and malformed records, grouping and
sorting, every filter (including CIDR and substring matching), timestamp edge
cases, empty input, and CLI output and error handling. CI runs Python 3.10,
3.11, and 3.12 with coverage gating at 85%.

## Honest limits

- This is a grouping and filtering helper for existing alerts, not a Suricata
  replacement and not an alert content parser. Payloads, HTTP/TLS metadata,
  and signature rule text are not inspected.
- Only `event_type: "alert"` records with the standard `alert` object are
  used. Anomaly, drop, or flow records are counted but not audited.
- Signatures are grouped by the `(signature, signature_id)` pair; the same
  text with different IDs is reported separately.
- The whole file is read into memory as text, so very large captures should be
  split by time before analysis.
- Filter timestamps must be ISO-8601 or epoch numbers; fuzzy values such as
  "yesterday" are rejected. Time comparisons are inclusive at both ends.
- Substring host filters can match more than intended if used with a short
  fragment; use a CIDR network for exact network matches.
- Grouping does not correlate alerts into incidents, deduct severity, or
  consult threat intelligence.
