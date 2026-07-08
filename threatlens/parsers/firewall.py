"""Parser for firewall logs in a simplified pfSense filterlog style.

Format (CSV after syslog prefix):

    Jul  3 02:14:07 fw-01 filterlog: block,wan,tcp,203.0.113.7,10.0.4.10,4444
    Jul  3 02:14:08 fw-01 filterlog: pass,lan,tcp,10.0.4.22,10.0.4.10,443

Fields: action, interface, protocol, src_ip, dst_ip, dst_port
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Optional

from threatlens.models import Event
from threatlens.parsers.base import BaseParser, register
from threatlens.parsers.linux_auth import _MONTHS, DEFAULT_YEAR

_LINE = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+filterlog:\s+(?P<csv>.*)$"
)


@register("firewall")
class FirewallParser(BaseParser):
    def parse_line(self, line: str) -> Optional[Event]:
        m = _LINE.match(line)
        if not m:
            return None

        parts = [p.strip() for p in m.group("csv").split(",")]
        if len(parts) < 6:
            return None
        action, iface, proto, src_ip, dst_ip, dst_port = parts[:6]

        try:
            port = int(dst_port)
        except ValueError:
            port = None

        ts = datetime(
            DEFAULT_YEAR,
            _MONTHS[m.group("month")],
            int(m.group("day")),
            *map(int, m.group("time").split(":")),
        )

        return Event(
            timestamp=ts,
            source=self.source_name,
            event_type=f"fw_{action}",       # fw_block / fw_pass
            host=m.group("host"),
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=port,
            raw=line,
            fields={"interface": iface, "protocol": proto, "action": action},
        )
