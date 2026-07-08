"""TL-003 — Privilege Escalation Indicators (T1078.002 / T1136 / T1548.003).

Covers three patterns SOC analysts triage constantly:

  1. New account created and added to a privileged group shortly after
     (classic persistence: attacker creates a backdoor admin).
  2. Addition to privileged groups (Domain Admins, Administrators, sudo).
  3. Suspicious sudo commands — shells spawned via sudo, world-writable
     permission grants, credential file access.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Iterable

from threatlens.detections.base import BaseDetection, register
from threatlens.models import Alert, Event, Severity

_PRIVILEGED_GROUPS = {
    "domain admins", "administrators", "enterprise admins",
    "schema admins", "remote desktop users", "sudo", "wheel",
}

_SUSPICIOUS_SUDO_PATTERNS = [
    ("/bin/bash", "interactive root shell via sudo"),
    ("/bin/sh", "interactive root shell via sudo"),
    ("chmod 777", "world-writable permission change as root"),
    ("/etc/shadow", "access to password hash file"),
    ("/etc/sudoers", "modification of sudo policy"),
    ("visudo", "modification of sudo policy"),
    ("passwd root", "root password change"),
    ("useradd", "account creation as root"),
    ("usermod -aG sudo", "user added to sudo group"),
    ("nc -", "netcat execution as root"),
    ("ncat", "netcat execution as root"),
]


@register("TL-003")
class PrivilegeEscalationDetection(BaseDetection):
    rule_name = "Privilege Escalation Indicators"
    default_config = {
        "backdoor_window_minutes": 30,  # account-create -> group-add window
    }

    def analyze(self, events: list[Event]) -> Iterable[Alert]:
        window = timedelta(minutes=self.config["backdoor_window_minutes"])
        created: dict[str, Event] = {}   # username -> creation event

        for ev in events:
            # --- Windows: account created ---
            if ev.event_type == "account_created":
                created[ev.user.lower()] = ev

            # --- Windows: added to privileged group ---
            elif ev.event_type == "group_membership_added":
                group = (ev.fields.get("group_name") or "").lower()
                if group in _PRIVILEGED_GROUPS:
                    creation = created.get(ev.user.lower())
                    is_backdoor = (creation is not None and
                                   ev.timestamp - creation.timestamp <= window)
                    yield Alert(
                        rule_id=self.rule_id,
                        rule_name=("Backdoor Admin Account Created"
                                   if is_backdoor else
                                   "Privileged Group Membership Change"),
                        severity=Severity.CRITICAL if is_backdoor else Severity.MEDIUM,
                        timestamp=ev.timestamp,
                        description=(
                            f"Account '{ev.user}' added to privileged group "
                            f"'{ev.fields.get('group_name')}' on {ev.host}"
                            + (f" only {(ev.timestamp - creation.timestamp).seconds // 60}"
                               f" min after the account was created — classic "
                               f"backdoor-admin persistence pattern."
                               if is_backdoor else
                               f" by '{ev.fields.get('subject_user', 'unknown')}'. "
                               f"Verify against an approved change ticket.")
                        ),
                        mitre_tactic="Persistence" if is_backdoor else "Privilege Escalation",
                        mitre_technique_id="T1136.001" if is_backdoor else "T1078.002",
                        mitre_technique_name=("Create Account: Local Account"
                                              if is_backdoor else
                                              "Valid Accounts: Domain Accounts"),
                        host=ev.host,
                        user=ev.user,
                        events=([creation, ev] if is_backdoor else [ev]),
                        context={"group": ev.fields.get("group_name"),
                                 "actor": ev.fields.get("subject_user", "")},
                    )

            # --- Linux: suspicious sudo usage ---
            elif ev.event_type == "sudo_command":
                cmd = ev.command_line.lower()
                for pattern, why in _SUSPICIOUS_SUDO_PATTERNS:
                    if pattern in cmd:
                        yield Alert(
                            rule_id=self.rule_id,
                            rule_name="Suspicious Sudo Command",
                            severity=Severity.MEDIUM,
                            timestamp=ev.timestamp,
                            description=(
                                f"User '{ev.user}' on {ev.host} ran "
                                f"'{ev.command_line}' — {why}."
                            ),
                            mitre_tactic="Privilege Escalation",
                            mitre_technique_id="T1548.003",
                            mitre_technique_name=("Abuse Elevation Control "
                                                  "Mechanism: Sudo"),
                            host=ev.host,
                            user=ev.user,
                            events=[ev],
                            context={"command": ev.command_line,
                                     "matched_pattern": pattern},
                        )
                        break
