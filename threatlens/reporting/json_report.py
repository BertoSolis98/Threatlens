"""JSON report writer — machine-readable output for SOAR/ticketing handoff."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from threatlens.engine import RunStats
from threatlens.models import Alert


def write_json(alerts: list[Alert], stats: RunStats,
               path: str | Path) -> Path:
    path = Path(path)
    payload = {
        "tool": "ThreatLens",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "stats": {
            "events_parsed": stats.events_parsed,
            "events_by_source": stats.events_by_source,
            "rules_loaded": stats.rules_loaded,
            "duration_seconds": stats.duration_seconds,
            "alerts_by_severity": stats.alerts_by_severity,
            "total_alerts": len(alerts),
        },
        "alerts": [a.to_dict() for a in alerts],
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path
