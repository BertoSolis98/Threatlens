"""TL-002 — Impossible Travel (MITRE ATT&CK T1078, Valid Accounts).

Logic:
  * Track successful logins per user with source-IP geolocation.
  * If consecutive logins imply a travel speed above `max_speed_kmh`
    (great-circle distance / time delta), alert.

Geolocation comes from a bundled CSV lookup (data/geoip.csv) so the demo
is self-contained. In production this would be a MaxMind GeoIP2 or cloud
provider lookup — the detection logic is identical.
"""

from __future__ import annotations

import csv
import ipaddress
import math
from pathlib import Path
from typing import Iterable, Optional

from threatlens.detections.base import BaseDetection, register
from threatlens.models import Alert, Event, Severity

_DEFAULT_GEOIP = Path(__file__).resolve().parents[2] / "data" / "geoip.csv"


def _haversine_km(lat1, lon1, lat2, lon2) -> float:
    """Great-circle distance between two points in km."""
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


class GeoIP:
    """CIDR -> (city, country, lat, lon) lookup from a CSV file."""

    def __init__(self, path: str | Path = _DEFAULT_GEOIP):
        self.networks: list[tuple[ipaddress.IPv4Network, dict]] = []
        path = Path(path)
        if path.exists():
            with open(path, newline="", encoding="utf-8") as fh:
                for row in csv.DictReader(fh):
                    self.networks.append((
                        ipaddress.ip_network(row["cidr"]),
                        {"city": row["city"], "country": row["country"],
                         "lat": float(row["lat"]), "lon": float(row["lon"])},
                    ))

    def lookup(self, ip: str) -> Optional[dict]:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for net, info in self.networks:
            if addr in net:
                return info
        return None


@register("TL-002")
class ImpossibleTravelDetection(BaseDetection):
    rule_name = "Impossible Travel"
    default_config = {
        "max_speed_kmh": 900,     # faster than a commercial flight
        "geoip_path": str(_DEFAULT_GEOIP),
        "min_distance_km": 100,   # ignore short hops (NAT / mobile networks)
    }

    def analyze(self, events: list[Event]) -> Iterable[Alert]:
        geo = GeoIP(self.config["geoip_path"])
        last_login: dict[str, tuple[Event, dict]] = {}

        for ev in events:
            if ev.event_type != "auth_success" or not ev.user or not ev.src_ip:
                continue
            loc = geo.lookup(ev.src_ip)
            if loc is None:
                continue

            prev = last_login.get(ev.user)
            last_login[ev.user] = (ev, loc)
            if prev is None:
                continue

            prev_ev, prev_loc = prev
            if prev_ev.src_ip == ev.src_ip:
                continue

            dist = _haversine_km(prev_loc["lat"], prev_loc["lon"],
                                 loc["lat"], loc["lon"])
            hours = (ev.timestamp - prev_ev.timestamp).total_seconds() / 3600
            if dist < self.config["min_distance_km"]:
                continue

            speed = dist / hours if hours > 0 else float("inf")
            if speed > self.config["max_speed_kmh"]:
                yield Alert(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    severity=Severity.HIGH,
                    timestamp=ev.timestamp,
                    description=(
                        f"User '{ev.user}' logged in from "
                        f"{prev_loc['city']}, {prev_loc['country']} "
                        f"({prev_ev.src_ip}) then "
                        f"{loc['city']}, {loc['country']} ({ev.src_ip}) "
                        f"{hours * 60:.0f} min apart — implied speed "
                        f"{speed:,.0f} km/h over {dist:,.0f} km."
                    ),
                    mitre_tactic="Initial Access",
                    mitre_technique_id="T1078",
                    mitre_technique_name="Valid Accounts",
                    host=ev.host,
                    user=ev.user,
                    src_ip=ev.src_ip,
                    events=[prev_ev, ev],
                    context={
                        "distance_km": round(dist, 1),
                        "elapsed_minutes": round(hours * 60, 1),
                        "implied_speed_kmh": round(speed, 1),
                        "locations": [
                            f"{prev_loc['city']}, {prev_loc['country']}",
                            f"{loc['city']}, {loc['country']}",
                        ],
                    },
                )
