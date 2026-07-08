"""ThreatLens command-line interface.

Usage:
    python -m threatlens --auth data/samples/auth.log \\
                         --windows data/samples/windows_events.jsonl \\
                         --firewall data/samples/firewall.log \\
                         --json out/alerts.json --html out/report.html
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from threatlens.engine import Engine
from threatlens.reporting.console import print_report
from threatlens.reporting.html_report import write_html
from threatlens.reporting.json_report import write_json


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="threatlens",
        description="ThreatLens — lightweight SIEM detection engine. "
                    "Parses logs, runs MITRE ATT&CK-mapped detections, "
                    "and produces triage reports.")
    p.add_argument("--auth", nargs="+", metavar="FILE", default=[],
                   help="Linux auth.log file(s)")
    p.add_argument("--windows", nargs="+", metavar="FILE", default=[],
                   help="Windows Event Log JSONL file(s)")
    p.add_argument("--firewall", nargs="+", metavar="FILE", default=[],
                   help="Firewall (filterlog-style) file(s)")
    p.add_argument("--rules", metavar="DIR", default=None,
                   help="Rules directory (default: bundled rules/)")
    p.add_argument("--json", metavar="FILE", default=None,
                   help="Write JSON report to FILE")
    p.add_argument("--html", metavar="FILE", default=None,
                   help="Write HTML triage report to FILE")
    p.add_argument("--max-console-alerts", type=int, default=25,
                   help="Max alerts to print to console (default 25)")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    sources: dict[str, list[str]] = {}
    if args.auth:
        sources["linux_auth"] = args.auth
    if args.windows:
        sources["windows_event"] = args.windows
    if args.firewall:
        sources["firewall"] = args.firewall
    if not sources:
        build_parser().print_help()
        print("\nerror: provide at least one log source "
              "(--auth / --windows / --firewall)", file=sys.stderr)
        return 2

    engine = Engine(rules_dir=args.rules) if args.rules else Engine()
    alerts, stats = engine.run(sources)

    print_report(alerts, stats, max_alerts=args.max_console_alerts)

    if args.json:
        Path(args.json).parent.mkdir(parents=True, exist_ok=True)
        write_json(alerts, stats, args.json)
        print(f"JSON report written to {args.json}")
    if args.html:
        Path(args.html).parent.mkdir(parents=True, exist_ok=True)
        write_html(alerts, stats, args.html)
        print(f"HTML report written to {args.html}")

    # Exit code signals highest severity — usable in CI/cron pipelines.
    if any(a.severity.value == "critical" for a in alerts):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
