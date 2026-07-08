"""TL-001 — Brute Force Detection (MITRE ATT&CK T1110).

Logic:
  * Sliding window over auth_failure events, grouped by source IP.
  * >= `threshold` failures within `window_minutes` -> HIGH alert.
  * If the same IP later achieves auth_success -> escalate to CRITICAL
    ("successful brute force"), the single most urgent SOC triage signal.

Also flags password spraying (T1110.003): one IP failing against many
distinct usernames, which per-account lockout policies miss.
"""

from __future__ import annotations

from collections import defaultdict, deque
from datetime import timedelta
from typing import Iterable

from threatlens.detections.base import BaseDetection, register
from threatlens.models import Alert, Event, Severity


@register("TL-001")
class BruteForceDetection(BaseDetection):
    rule_name = "Brute Force Authentication Attempts"
    default_config = {
        "threshold": 5,            # failures to trigger
        "window_minutes": 10,      # sliding window size
        "spray_user_threshold": 5, # distinct users for spray variant
    }

    def analyze(self, events: list[Event]) -> Iterable[Alert]:
        window = timedelta(minutes=self.config["window_minutes"])
        threshold = self.config["threshold"]
        spray_users = self.config["spray_user_threshold"]

        failures: dict[str, deque[Event]] = defaultdict(deque)
        alerted_ips: set[str] = set()
        brute_forced_ips: set[str] = set()

        for ev in events:
            if ev.event_type == "auth_failure" and ev.src_ip:
                q = failures[ev.src_ip]
                q.append(ev)
                while q and ev.timestamp - q[0].timestamp > window:
                    q.popleft()

                if len(q) >= threshold and ev.src_ip not in alerted_ips:
                    alerted_ips.add(ev.src_ip)
                    brute_forced_ips.add(ev.src_ip)
                    evidence = list(q)
                    users = {e.user for e in evidence if e.user}
                    is_spray = len(users) >= spray_users
                    yield Alert(
                        rule_id=self.rule_id,
                        rule_name=("Password Spraying" if is_spray
                                   else self.rule_name),
                        severity=Severity.HIGH,
                        timestamp=ev.timestamp,
                        description=(
                            f"{len(evidence)} failed logins from {ev.src_ip} "
                            f"within {self.config['window_minutes']} min "
                            f"against {len(users)} account(s): "
                            f"{', '.join(sorted(users)[:8])}"
                        ),
                        mitre_tactic="Credential Access",
                        mitre_technique_id="T1110.003" if is_spray else "T1110",
                        mitre_technique_name=("Brute Force: Password Spraying"
                                              if is_spray else "Brute Force"),
                        host=ev.host,
                        user=ev.user,
                        src_ip=ev.src_ip,
                        events=evidence,
                        context={"failure_count": len(evidence),
                                 "targeted_users": sorted(users)},
                    )

            elif ev.event_type == "auth_success" and ev.src_ip in brute_forced_ips:
                brute_forced_ips.discard(ev.src_ip)  # one escalation per IP
                yield Alert(
                    rule_id=self.rule_id,
                    rule_name="Successful Login After Brute Force",
                    severity=Severity.CRITICAL,
                    timestamp=ev.timestamp,
                    description=(
                        f"Account '{ev.user}' successfully authenticated from "
                        f"{ev.src_ip} AFTER that IP triggered brute-force "
                        f"detection — likely credential compromise."
                    ),
                    mitre_tactic="Credential Access",
                    mitre_technique_id="T1110",
                    mitre_technique_name="Brute Force",
                    host=ev.host,
                    user=ev.user,
                    src_ip=ev.src_ip,
                    events=[ev],
                    context={"recommended_action":
                             "Disable account, force credential reset, "
                             "review session activity from this IP."},
                )
