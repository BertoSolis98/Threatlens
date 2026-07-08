"""TL-004 — Suspicious PowerShell Execution (T1059.001).

Scores Windows 4688 process-creation events for PowerShell abuse
indicators. Scoring (rather than single-keyword matching) keeps false
positives down: legitimate admin scripts often use one indicator, while
offensive tradecraft stacks several (encoded + hidden + web download).

Indicator weights are tunable from the YAML rule file.
"""

from __future__ import annotations

from typing import Iterable

from threatlens.detections.base import BaseDetection, register
from threatlens.models import Alert, Event, Severity

# indicator -> (weight, human-readable reason)
_INDICATORS = {
    "-enc": (3, "Base64-encoded command"),
    "-encodedcommand": (3, "Base64-encoded command"),
    "-nop": (1, "profile bypass (-NoProfile)"),
    "-noprofile": (1, "profile bypass (-NoProfile)"),
    "-w hidden": (2, "hidden window"),
    "-windowstyle hidden": (2, "hidden window"),
    "downloadstring": (3, "in-memory web download (DownloadString)"),
    "downloadfile": (2, "file download"),
    "invoke-webrequest": (2, "web request from shell"),
    "iex": (3, "Invoke-Expression execution"),
    "invoke-expression": (3, "Invoke-Expression execution"),
    "invoke-mimikatz": (5, "credential dumping tool invocation"),
    "bypass": (2, "execution policy bypass"),
    "frombase64string": (3, "runtime Base64 decoding"),
    "net.webclient": (2, "WebClient object instantiation"),
    "reflection.assembly": (3, "reflective assembly loading"),
    "-noni": (1, "non-interactive flag"),
}


@register("TL-004")
class SuspiciousPowerShellDetection(BaseDetection):
    rule_name = "Suspicious PowerShell Execution"
    default_config = {
        "alert_score": 4,      # min combined score to alert
        "critical_score": 8,   # score at which severity becomes critical
    }

    def analyze(self, events: list[Event]) -> Iterable[Alert]:
        for ev in events:
            if ev.event_type != "process_create":
                continue
            proc = (ev.process or "").lower()
            if "powershell" not in proc and "pwsh" not in proc:
                continue

            cmd = (ev.command_line or "").lower()
            score = 0
            reasons: list[str] = []
            for indicator, (weight, why) in _INDICATORS.items():
                if indicator in cmd and why not in reasons:
                    score += weight
                    reasons.append(why)

            if score < self.config["alert_score"]:
                continue

            severity = (Severity.CRITICAL
                        if score >= self.config["critical_score"]
                        else Severity.HIGH)
            yield Alert(
                rule_id=self.rule_id,
                rule_name=self.rule_name,
                severity=severity,
                timestamp=ev.timestamp,
                description=(
                    f"PowerShell on {ev.host} (user '{ev.user}') scored "
                    f"{score} suspicion points: {'; '.join(reasons)}."
                ),
                mitre_tactic="Execution",
                mitre_technique_id="T1059.001",
                mitre_technique_name="Command and Scripting Interpreter: PowerShell",
                host=ev.host,
                user=ev.user,
                events=[ev],
                context={
                    "score": score,
                    "indicators": reasons,
                    "parent_process": ev.fields.get("parent_process", ""),
                    "command_line": ev.command_line[:500],
                },
            )
