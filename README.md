# ThreatLens

**A lightweight SIEM detection engine in pure Python** — parses multi-source security logs, runs MITRE ATT&CK-mapped detection rules, and produces SOC-style triage reports (console, JSON, and HTML).

Built to demonstrate, from first principles, what commercial SIEMs like Splunk ES and Microsoft Sentinel do under the hood: **log normalization → correlation/detection → severity-ranked triage**.

```
┌─────────────┐   ┌──────────────┐   ┌───────────────┐   ┌──────────────┐
│  Raw logs   │──▶│   Parsers    │──▶│   Detection   │──▶│   Reports    │
│ auth.log    │   │  normalize   │   │    engine     │   │ console      │
│ win events  │   │  to common   │   │  5 ATT&CK-    │   │ JSON (SOAR)  │
│ firewall    │   │  Event model │   │  mapped rules │   │ HTML triage  │
└─────────────┘   └──────────────┘   └───────────────┘   └──────────────┘
```

## Detections

| Rule | Name | MITRE ATT&CK | Severity |
|------|------|--------------|----------|
| TL-001 | Brute force / password spraying, with **success-after-failure escalation** | T1110, T1110.003 | High → Critical |
| TL-002 | Impossible travel (geo-velocity between logins) | T1078 | High |
| TL-003 | Privilege escalation: backdoor admin accounts, privileged group changes, suspicious sudo | T1136.001, T1078.002, T1548.003 | Medium → Critical |
| TL-004 | Suspicious PowerShell (weighted indicator scoring, not naive keyword matching) | T1059.001 | High → Critical |
| TL-005 | Port scans: vertical (many ports) and horizontal (one port, many hosts) | T1046 | Medium |

Every rule's logic, thresholds, tuning guidance, and false-positive analysis is documented in [`docs/detections.md`](docs/detections.md).

## Quick start

```bash
git clone <this repo> && cd threatlens
pip install -r requirements.txt

# Generate sample data (3 log sources, ~650 events, 7 planted attack scenarios)
python scripts/generate_sample_logs.py

# Run the engine
python -m threatlens \
    --auth data/samples/auth.log \
    --windows data/samples/windows_events.jsonl \
    --firewall data/samples/firewall.log \
    --json out/alerts.json --html out/report.html
```

Expected output: **13 alerts (3 critical, 6 high, 4 medium)**, every one traceable to a planted scenario — including a successful SSH brute force, a backdoor Domain Admin account, and an encoded PowerShell download cradle. The full attack narrative is documented in [`docs/attack_scenarios.md`](docs/attack_scenarios.md).

Run the test suite:

```bash
python -m pytest tests/ -v      # 33 tests: parsers, detections, end-to-end
```

## Design decisions

**Normalize first, detect second.** Every parser converts its source format into a common `Event` schema before any detection logic runs — the same pattern as Splunk CIM or Elastic ECS. Detections never care where an event came from, which is why brute-force detection works identically on Linux auth.log and Windows 4625 events.

**Detection content lives in YAML, not code.** Thresholds and tunables sit in `rules/*.yml`, separate from the engine — an analyst can tune a rule (or disable it) without touching Python, mirroring how SIEM detection content is managed in practice.

**Stateful, windowed detections.** Real attacks unfold over time. TL-001 uses a sliding time window with escalation state (a success after a brute-force sequence upgrades severity to critical); TL-003 correlates account creation with later group changes; TL-005 tracks per-source port fan-out. Single-event pattern matching can't catch these.

**Scoring beats keyword matching.** TL-004 weighs multiple PowerShell indicators and alerts only above a combined score, so `-NoProfile` in a legitimate scheduled backup script stays silent while an encoded, hidden-window download cradle fires as critical. The sample data includes exactly this benign-lookalike as a regression case.

**False positives are a design problem.** Alert volume over the sample data is deliberately kept triageable (< 25 alerts from ~650 events), and the tests enforce it. Building the sample data surfaced a real FP lesson: when benign users "logged in" from randomized cities, TL-002 flooded the queue with 50+ impossible-travel alerts — fixed by modeling realistic per-user locations, exactly the tuning loop SOC teams live in.

**Exit codes for automation.** The CLI returns non-zero when critical alerts fire, so it can gate a cron job or CI pipeline.

## Project structure

```
threatlens/
├── threatlens/
│   ├── models.py            # Event / Alert / Severity (common schema)
│   ├── engine.py            # rule loading + pipeline orchestration
│   ├── cli.py               # argparse CLI (python -m threatlens)
│   ├── parsers/             # linux_auth, windows_event, firewall
│   ├── detections/          # TL-001 … TL-005
│   └── reporting/           # console (rich), JSON, self-contained HTML
├── rules/                   # YAML detection configs (tunable thresholds)
├── data/
│   ├── geoip.csv            # bundled CIDR→city lookup for the demo
│   └── samples/             # generated logs with planted attacks
├── scripts/generate_sample_logs.py
├── tests/                   # pytest suite (33 tests)
└── docs/                    # detection docs + attack scenario walkthrough
```

## Extending

New log source: subclass `BaseParser`, add `@register("name")`, emit `Event`s.
New detection: subclass `BaseDetection`, add `@register("TL-0XX")`, drop a YAML file in `rules/`. The engine discovers both automatically.

## Limitations / roadmap

- GeoIP uses a bundled CSV for a self-contained demo; production would swap in MaxMind GeoIP2 (the `GeoIP` class is the seam).
- Batch processing only; a streaming/tail mode is the natural next step.
- Candidate future rules: DNS tunneling detection, Kerberoasting indicators (4769 volume), beaconing detection on firewall pass logs.

## License

MIT
