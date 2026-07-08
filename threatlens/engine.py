"""ThreatLens detection engine.

Pipeline:  parse -> normalize -> sort by time -> run detections -> report

Rule configuration is loaded from YAML files in the rules/ directory.
Each YAML file enables one detection and supplies its tunables, keeping
detection *content* separate from engine *code* (as SIEMs do).
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path

import yaml

# Importing the modules registers parsers/detections via decorators.
from threatlens.parsers import base as parser_base
from threatlens.parsers import linux_auth, windows_event, firewall  # noqa: F401
from threatlens.detections import base as detection_base
from threatlens.detections import (  # noqa: F401
    brute_force, impossible_travel, privilege_escalation,
    suspicious_powershell, port_scan,
)
from threatlens.models import Alert, Event

_DEFAULT_RULES_DIR = Path(__file__).resolve().parents[1] / "rules"


@dataclass
class RunStats:
    events_parsed: int = 0
    events_by_source: dict[str, int] = field(default_factory=dict)
    alerts_by_severity: dict[str, int] = field(default_factory=dict)
    rules_loaded: int = 0
    duration_seconds: float = 0.0


class Engine:
    def __init__(self, rules_dir: str | Path = _DEFAULT_RULES_DIR):
        self.rules_dir = Path(rules_dir)
        self.detections = self._load_rules()

    def _load_rules(self) -> list[detection_base.BaseDetection]:
        registry = detection_base.all_detections()
        loaded: list[detection_base.BaseDetection] = []
        for rule_file in sorted(self.rules_dir.glob("*.yml")):
            with open(rule_file, encoding="utf-8") as fh:
                spec = yaml.safe_load(fh) or {}
            rule_id = spec.get("rule_id")
            if not spec.get("enabled", True):
                continue
            cls = registry.get(rule_id)
            if cls is None:
                raise KeyError(
                    f"{rule_file.name}: no detection registered for "
                    f"rule_id '{rule_id}'")
            loaded.append(cls(config=spec.get("config", {})))
        return loaded

    def ingest(self, sources: dict[str, list[str | Path]]) -> list[Event]:
        """sources maps parser name -> list of file paths."""
        events: list[Event] = []
        self._by_source: dict[str, int] = {}
        for source_name, paths in sources.items():
            parser = parser_base.get_parser(source_name)
            count = 0
            for path in paths:
                for ev in parser.parse_file(path):
                    events.append(ev)
                    count += 1
            self._by_source[source_name] = count
        events.sort(key=lambda e: e.timestamp)
        return events

    def run(self, sources: dict[str, list[str | Path]]) -> tuple[list[Alert], RunStats]:
        start = time.perf_counter()
        events = self.ingest(sources)

        alerts: list[Alert] = []
        for det in self.detections:
            alerts.extend(det.analyze(events))

        # Triage order: severity first, then chronological.
        alerts.sort(key=lambda a: (-a.severity.rank, a.timestamp))

        stats = RunStats(
            events_parsed=len(events),
            events_by_source=dict(self._by_source),
            rules_loaded=len(self.detections),
            duration_seconds=round(time.perf_counter() - start, 3),
        )
        for a in alerts:
            stats.alerts_by_severity[a.severity.value] = (
                stats.alerts_by_severity.get(a.severity.value, 0) + 1)
        return alerts, stats
