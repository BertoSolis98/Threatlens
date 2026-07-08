"""HTML report writer — a self-contained, offline SOC triage report.

Single file, no external assets, so it can be attached to a ticket or
emailed. Alerts render as triage cards with a severity rail, ATT&CK
technique chips, and expandable raw-log evidence.
"""

from __future__ import annotations

import html
from datetime import datetime, timezone
from pathlib import Path

from threatlens.engine import RunStats
from threatlens.models import Alert

_SEV_COLOR = {
    "critical": "#e5484d",
    "high": "#f76b15",
    "medium": "#f5d90a",
    "low": "#46a758",
    "info": "#8b8d98",
}

_CSS = """
:root {
  --bg: #16181d; --panel: #1e2128; --panel2: #262a33;
  --text: #e8eaed; --muted: #9aa0ab; --line: #333842;
  --mono: "SF Mono", "Cascadia Code", Consolas, Menlo, monospace;
}
* { box-sizing: border-box; margin: 0; }
body { background: var(--bg); color: var(--text);
  font: 15px/1.55 -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  padding: 32px 20px; }
.wrap { max-width: 980px; margin: 0 auto; }
header { border-bottom: 1px solid var(--line); padding-bottom: 20px; margin-bottom: 24px; }
header h1 { font-size: 22px; letter-spacing: .3px; }
header h1 span { color: var(--muted); font-weight: 400; }
header .meta { color: var(--muted); font-size: 13px; margin-top: 6px; font-family: var(--mono); }
.stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
  gap: 10px; margin-bottom: 28px; }
.stat { background: var(--panel); border: 1px solid var(--line);
  border-radius: 8px; padding: 12px 14px; }
.stat .n { font-size: 24px; font-weight: 700; font-family: var(--mono); }
.stat .l { color: var(--muted); font-size: 12px; text-transform: uppercase;
  letter-spacing: .8px; margin-top: 2px; }
.sevbar { display: flex; height: 10px; border-radius: 5px; overflow: hidden;
  margin-bottom: 28px; border: 1px solid var(--line); }
.sevbar div { height: 100%; }
.legend { display: flex; gap: 16px; flex-wrap: wrap; margin: -18px 0 26px;
  font-size: 12px; color: var(--muted); }
.legend i { display: inline-block; width: 10px; height: 10px; border-radius: 2px;
  margin-right: 5px; }
.alert { display: flex; background: var(--panel); border: 1px solid var(--line);
  border-radius: 10px; margin-bottom: 14px; overflow: hidden; }
.rail { width: 6px; flex: none; }
.body { padding: 14px 18px; width: 100%; }
.top { display: flex; align-items: baseline; gap: 10px; flex-wrap: wrap; }
.sev { font-size: 11px; font-weight: 800; letter-spacing: 1px;
  text-transform: uppercase; font-family: var(--mono); }
.rule { font-weight: 650; font-size: 16px; }
.rid, .chip { font-family: var(--mono); font-size: 11.5px; color: var(--muted);
  background: var(--panel2); border: 1px solid var(--line);
  padding: 1.5px 8px; border-radius: 20px; }
.chip.attack { color: #b9c7ff; }
.time { margin-left: auto; color: var(--muted); font-size: 12.5px;
  font-family: var(--mono); }
.desc { margin: 8px 0 6px; color: var(--text); }
.entities { color: var(--muted); font-size: 13px; font-family: var(--mono); }
details { margin-top: 10px; }
summary { cursor: pointer; color: var(--muted); font-size: 13px; }
pre { background: #101216; border: 1px solid var(--line); border-radius: 6px;
  padding: 10px 12px; margin-top: 8px; overflow-x: auto;
  font: 12px/1.6 var(--mono); color: #c7cdd8; white-space: pre-wrap; }
footer { color: var(--muted); font-size: 12px; margin-top: 30px;
  border-top: 1px solid var(--line); padding-top: 14px; }
"""


def _stat(n, label):
    return f'<div class="stat"><div class="n">{n}</div><div class="l">{label}</div></div>'


def write_html(alerts: list[Alert], stats: RunStats, path: str | Path) -> Path:
    path = Path(path)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    sev_counts = {s: stats.alerts_by_severity.get(s, 0)
                  for s in ("critical", "high", "medium", "low", "info")}
    total = max(len(alerts), 1)
    sevbar = "".join(
        f'<div style="width:{100 * n / total:.2f}%;background:{_SEV_COLOR[s]}"></div>'
        for s, n in sev_counts.items() if n)
    legend = "".join(
        f'<span><i style="background:{_SEV_COLOR[s]}"></i>{s} ({n})</span>'
        for s, n in sev_counts.items() if n)

    stat_cells = (
        _stat(f"{stats.events_parsed:,}", "events parsed")
        + _stat(len(alerts), "alerts")
        + _stat(sev_counts["critical"], "critical")
        + _stat(sev_counts["high"], "high")
        + _stat(stats.rules_loaded, "rules")
        + _stat(f"{stats.duration_seconds}s", "runtime")
    )

    cards = []
    for a in alerts:
        color = _SEV_COLOR[a.severity.value]
        entities = " · ".join(x for x in (
            f"user: {a.user}" if a.user else "",
            f"src: {a.src_ip}" if a.src_ip else "",
            f"host: {a.host}" if a.host else "") if x)
        evidence = html.escape("\n".join(e.raw for e in a.events[:8])) or "—"
        cards.append(f"""
<div class="alert">
  <div class="rail" style="background:{color}"></div>
  <div class="body">
    <div class="top">
      <span class="sev" style="color:{color}">{a.severity.value}</span>
      <span class="rule">{html.escape(a.rule_name)}</span>
      <span class="rid">{a.rule_id}</span>
      <span class="chip attack">{a.mitre_technique_id} · {html.escape(a.mitre_technique_name)}</span>
      <span class="time">{a.timestamp.strftime("%b %d %H:%M:%S")}</span>
    </div>
    <div class="desc">{html.escape(a.description)}</div>
    <div class="entities">{html.escape(entities)}</div>
    <details><summary>Evidence ({a.evidence_count} event{"s" if a.evidence_count != 1 else ""})</summary>
      <pre>{evidence}</pre></details>
  </div>
</div>""")

    doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ThreatLens Triage Report</title><style>{_CSS}</style></head>
<body><div class="wrap">
<header>
  <h1>ThreatLens <span>/ detection triage report</span></h1>
  <div class="meta">generated {now} · {stats.events_parsed:,} events ·
  {stats.rules_loaded} rules · {stats.duration_seconds}s</div>
</header>
<div class="stats">{stat_cells}</div>
<div class="sevbar">{sevbar}</div>
<div class="legend">{legend}</div>
{''.join(cards)}
<footer>ThreatLens — lightweight SIEM detection engine · alerts sorted by
severity, then time · MITRE ATT&CK mappings per rule docs</footer>
</div></body></html>"""

    path.write_text(doc, encoding="utf-8")
    return path
