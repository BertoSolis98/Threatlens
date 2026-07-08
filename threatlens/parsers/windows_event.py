"""Parser for Windows Event Logs exported as JSON lines.

Matches the shape produced by common forwarders (winlogbeat / NXLog style):

    {"TimeCreated": "2026-07-03T02:14:07", "EventID": 4625, "Computer": "DC-01",
     "TargetUserName": "svc_backup", "IpAddress": "203.0.113.7", ...}

Supported Event IDs:
    4624  Successful logon
    4625  Failed logon
    4672  Special privileges assigned to new logon (admin logon)
    4720  User account created
    4732  Member added to security-enabled local group
    4688  Process creation (includes CommandLine when auditing enabled)
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Optional

from threatlens.models import Event
from threatlens.parsers.base import BaseParser, register

_EVENT_TYPES = {
    4624: "auth_success",
    4625: "auth_failure",
    4672: "privileged_logon",
    4720: "account_created",
    4732: "group_membership_added",
    4688: "process_create",
}


@register("windows_event")
class WindowsEventParser(BaseParser):
    def parse_line(self, line: str) -> Optional[Event]:
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            return None

        event_id = rec.get("EventID")
        if event_id is None:
            return None

        try:
            ts = datetime.fromisoformat(rec.get("TimeCreated", ""))
        except ValueError:
            return None

        event_type = _EVENT_TYPES.get(event_id, "other")

        return Event(
            timestamp=ts,
            source=self.source_name,
            event_type=event_type,
            host=rec.get("Computer", ""),
            user=rec.get("TargetUserName", "") or rec.get("SubjectUserName", ""),
            src_ip=rec.get("IpAddress", "") if rec.get("IpAddress") not in ("-", None) else "",
            process=rec.get("NewProcessName", ""),
            command_line=rec.get("CommandLine", ""),
            raw=line,
            fields={
                "event_id": event_id,
                "logon_type": rec.get("LogonType"),
                "group_name": rec.get("GroupName", ""),
                "parent_process": rec.get("ParentProcessName", ""),
                "subject_user": rec.get("SubjectUserName", ""),
            },
        )
