"""Core data models for ThreatLens.

Every log line, regardless of source format, is normalized into an Event.
Detections consume Events and emit Alerts. This mirrors how commercial
SIEMs (Splunk CIM, Elastic ECS) normalize heterogeneous logs into a
common schema before detection logic runs.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Optional


class Severity(str, Enum):
    """Alert severity levels, ordered for triage."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        return order[self.value]


@dataclass
class Event:
    """A single normalized log event (analogous to a CIM/ECS record)."""

    timestamp: datetime
    source: str                       # e.g. "linux_auth", "windows_event", "firewall"
    event_type: str                   # e.g. "auth_failure", "auth_success", "process_create"
    host: str = ""
    user: str = ""
    src_ip: str = ""
    dst_ip: str = ""
    dst_port: Optional[int] = None
    process: str = ""
    command_line: str = ""
    raw: str = ""                     # original log line, preserved for triage
    fields: dict[str, Any] = field(default_factory=dict)  # source-specific extras


@dataclass
class Alert:
    """A detection finding, mapped to MITRE ATT&CK."""

    rule_id: str
    rule_name: str
    severity: Severity
    timestamp: datetime
    description: str
    mitre_tactic: str                 # e.g. "Credential Access"
    mitre_technique_id: str           # e.g. "T1110"
    mitre_technique_name: str         # e.g. "Brute Force"
    host: str = ""
    user: str = ""
    src_ip: str = ""
    events: list[Event] = field(default_factory=list)  # supporting evidence
    context: dict[str, Any] = field(default_factory=dict)

    @property
    def evidence_count(self) -> int:
        return len(self.events)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity.value,
            "timestamp": self.timestamp.isoformat(),
            "description": self.description,
            "mitre": {
                "tactic": self.mitre_tactic,
                "technique_id": self.mitre_technique_id,
                "technique_name": self.mitre_technique_name,
            },
            "host": self.host,
            "user": self.user,
            "src_ip": self.src_ip,
            "evidence_count": self.evidence_count,
            "context": self.context,
            "sample_evidence": [e.raw for e in self.events[:5]],
        }
