"""TL-005 — Port Scan Detection (T1046, Network Service Discovery).

Logic:
  * Over firewall block events, count distinct destination ports touched
    per source IP inside a sliding window.
  * >= `port_threshold` distinct ports -> vertical scan alert.
  * >= `host_threshold` distinct hosts on the same port -> horizontal
    sweep alert (attacker hunting one service across the network).
"""

from __future__ import annotations

from collections import defaultdict, deque
from datetime import timedelta
from typing import Iterable

from threatlens.detections.base import BaseDetection, register
from threatlens.models import Alert, Event, Severity


@register("TL-005")
class PortScanDetection(BaseDetection):
    rule_name = "Port Scan Activity"
    default_config = {
        "port_threshold": 15,    # distinct ports for vertical scan
        "host_threshold": 10,    # distinct hosts for horizontal sweep
        "window_minutes": 5,
    }

    def analyze(self, events: list[Event]) -> Iterable[Alert]:
        window = timedelta(minutes=self.config["window_minutes"])
        # src_ip -> deque of (timestamp, dst_ip, dst_port)
        traffic: dict[str, deque] = defaultdict(deque)
        alerted_vertical: set[str] = set()
        alerted_horizontal: set[tuple[str, int]] = set()

        for ev in events:
            if ev.event_type != "fw_block" or not ev.src_ip or ev.dst_port is None:
                continue

            q = traffic[ev.src_ip]
            q.append((ev.timestamp, ev.dst_ip, ev.dst_port, ev))
            while q and ev.timestamp - q[0][0] > window:
                q.popleft()

            ports = {p for _, _, p, _ in q}
            hosts_on_port = defaultdict(set)
            for _, dst, p, _ in q:
                hosts_on_port[p].add(dst)

            if (len(ports) >= self.config["port_threshold"]
                    and ev.src_ip not in alerted_vertical):
                alerted_vertical.add(ev.src_ip)
                evidence = [e for *_, e in list(q)[-20:]]
                yield Alert(
                    rule_id=self.rule_id,
                    rule_name="Vertical Port Scan",
                    severity=Severity.MEDIUM,
                    timestamp=ev.timestamp,
                    description=(
                        f"{ev.src_ip} probed {len(ports)} distinct ports on "
                        f"the network within {self.config['window_minutes']} "
                        f"min (all blocked). Sample ports: "
                        f"{', '.join(str(p) for p in sorted(ports)[:12])}…"
                    ),
                    mitre_tactic="Discovery",
                    mitre_technique_id="T1046",
                    mitre_technique_name="Network Service Discovery",
                    src_ip=ev.src_ip,
                    host=ev.host,
                    events=evidence,
                    context={"distinct_ports": len(ports),
                             "ports_sample": sorted(ports)[:25]},
                )

            for port, hosts in hosts_on_port.items():
                key = (ev.src_ip, port)
                if (len(hosts) >= self.config["host_threshold"]
                        and key not in alerted_horizontal):
                    alerted_horizontal.add(key)
                    evidence = [e for _, _, p, e in list(q) if p == port][-20:]
                    yield Alert(
                        rule_id=self.rule_id,
                        rule_name="Horizontal Port Sweep",
                        severity=Severity.MEDIUM,
                        timestamp=ev.timestamp,
                        description=(
                            f"{ev.src_ip} probed port {port} across "
                            f"{len(hosts)} distinct hosts within "
                            f"{self.config['window_minutes']} min — "
                            f"sweeping for a specific exposed service."
                        ),
                        mitre_tactic="Discovery",
                        mitre_technique_id="T1046",
                        mitre_technique_name="Network Service Discovery",
                        src_ip=ev.src_ip,
                        host=ev.host,
                        events=evidence,
                        context={"port": port, "distinct_hosts": len(hosts)},
                    )
