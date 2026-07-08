"""Console reporter — renders alerts as a SOC triage queue in the terminal."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from threatlens.engine import RunStats
from threatlens.models import Alert

_SEV_STYLE = {
    "critical": "bold white on red",
    "high": "bold red",
    "medium": "bold yellow",
    "low": "cyan",
    "info": "dim",
}


def print_report(alerts: list[Alert], stats: RunStats,
                 max_alerts: int | None = None) -> None:
    console = Console()

    console.print(Panel.fit(
        Text("ThreatLens — Detection Run Summary", style="bold"),
        border_style="blue"))

    summary = Table(show_header=False, box=None, padding=(0, 2))
    summary.add_row("Events parsed", f"{stats.events_parsed:,}")
    for src, n in sorted(stats.events_by_source.items()):
        summary.add_row(f"  from {src}", f"{n:,}")
    summary.add_row("Detection rules loaded", str(stats.rules_loaded))
    summary.add_row("Runtime", f"{stats.duration_seconds}s")
    summary.add_row("Total alerts", str(len(alerts)))
    for sev in ("critical", "high", "medium", "low", "info"):
        n = stats.alerts_by_severity.get(sev, 0)
        if n:
            summary.add_row(f"  {sev}", str(n),)
    console.print(summary)
    console.print()

    shown = alerts if max_alerts is None else alerts[:max_alerts]
    table = Table(title="Alert Triage Queue (severity, then time)",
                  show_lines=True, expand=True)
    table.add_column("Sev", width=10)
    table.add_column("Time", width=17)
    table.add_column("Rule", width=26)
    table.add_column("ATT&CK", width=11)
    table.add_column("Entity", width=22)
    table.add_column("Description", ratio=1)

    for a in shown:
        entity = a.user or a.src_ip or a.host
        table.add_row(
            Text(a.severity.value.upper(), style=_SEV_STYLE[a.severity.value]),
            a.timestamp.strftime("%b %d %H:%M:%S"),
            f"{a.rule_id}\n{a.rule_name}",
            a.mitre_technique_id,
            entity,
            a.description,
        )
    console.print(table)
    if max_alerts is not None and len(alerts) > max_alerts:
        console.print(f"[dim]... and {len(alerts) - max_alerts} more "
                      f"(see JSON/HTML report for full list)[/dim]")
