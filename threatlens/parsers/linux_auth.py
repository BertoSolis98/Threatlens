"""Parser for Linux /var/log/auth.log (syslog format).

Handles the sshd and sudo messages relevant to authentication monitoring:

    Jul  3 02:14:07 web-01 sshd[1043]: Failed password for invalid user admin from 203.0.113.7 port 51122 ssh2
    Jul  3 02:14:12 web-01 sshd[1043]: Accepted password for deploy from 10.0.4.22 port 50122 ssh2
    Jul  3 02:15:01 web-01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Optional

from threatlens.models import Event
from threatlens.parsers.base import BaseParser, register

# syslog prefix: "Jul  3 02:14:07 web-01 sshd[1043]:"
_SYSLOG = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w\-/]+)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)

_FAILED = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+) port (?P<port>\d+)"
)
_ACCEPTED = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d.]+) port (?P<port>\d+)"
)
_INVALID_USER = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[\d.]+)")
_SUDO = re.compile(
    r"^\s*(?P<user>\S+)\s*:.*?USER=(?P<target>\S+)\s*;\s*COMMAND=(?P<cmd>.*)$"
)

_MONTHS = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}

# Sample data year — syslog omits the year, a real deployment infers it.
DEFAULT_YEAR = 2026


@register("linux_auth")
class LinuxAuthParser(BaseParser):
    def parse_line(self, line: str) -> Optional[Event]:
        m = _SYSLOG.match(line)
        if not m:
            return None

        ts = datetime(
            DEFAULT_YEAR,
            _MONTHS[m.group("month")],
            int(m.group("day")),
            *map(int, m.group("time").split(":")),
        )
        host, proc, msg = m.group("host"), m.group("proc"), m.group("msg")

        if proc == "sshd":
            fm = _FAILED.search(msg)
            if fm:
                return Event(
                    timestamp=ts, source=self.source_name, event_type="auth_failure",
                    host=host, user=fm.group("user"), src_ip=fm.group("ip"),
                    dst_port=22, process="sshd", raw=line,
                )
            am = _ACCEPTED.search(msg)
            if am:
                return Event(
                    timestamp=ts, source=self.source_name, event_type="auth_success",
                    host=host, user=am.group("user"), src_ip=am.group("ip"),
                    dst_port=22, process="sshd", raw=line,
                )
            im = _INVALID_USER.search(msg)
            if im:
                return Event(
                    timestamp=ts, source=self.source_name, event_type="invalid_user",
                    host=host, user=im.group("user"), src_ip=im.group("ip"),
                    dst_port=22, process="sshd", raw=line,
                )

        elif proc == "sudo":
            sm = _SUDO.match(msg)
            if sm:
                return Event(
                    timestamp=ts, source=self.source_name, event_type="sudo_command",
                    host=host, user=sm.group("user"), process="sudo",
                    command_line=sm.group("cmd").strip(), raw=line,
                    fields={"target_user": sm.group("target")},
                )

        # Unrecognized but valid syslog line — keep as generic event so
        # nothing is silently dropped (SIEM best practice).
        return Event(
            timestamp=ts, source=self.source_name, event_type="other",
            host=host, process=proc, raw=line,
        )
