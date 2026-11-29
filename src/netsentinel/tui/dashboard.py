"""Optional live terminal dashboard."""

from __future__ import annotations

import time
from pathlib import Path

from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.table import Table

from ..storage.db import Database

console = Console()


def build_dashboard_table(db: Database, limit: int = 20) -> Panel:
    counts = db.severity_counts()
    total_alerts = db.count_alerts()
    total_events = db.count_events()
    summary = "  ".join(
        f"{name.upper()}: {counts.get(name, 0)}"
        for name in ("critical", "high", "medium", "low")
    )

    table = Table(expand=True, show_lines=False)
    table.add_column("Time", style="dim", width=8)
    table.add_column("Severity", width=9)
    table.add_column("Detector", width=14)
    table.add_column("Source", width=18)
    table.add_column("Summary", overflow="ellipsis")

    rows = db.recent_alerts(limit)
    if not rows:
        table.add_row("—", "—", "—", "—", "No alerts yet")
    for row in rows:
        severity = str(row["final_severity"]).upper()
        color = {
            "LOW": "blue",
            "MEDIUM": "yellow",
            "HIGH": "bright_red",
            "CRITICAL": "red",
        }.get(severity, "white")
        timestamp = str(row["created_at"])
        table.add_row(
            timestamp[11:19] if len(timestamp) >= 19 else timestamp,
            f"[{color}]{severity}[/{color}]",
            str(row["detector"]),
            str(row["src_ip"] or "—"),
            str(row["summary"]),
        )

    title = f"NetSentinel-AI — {total_alerts} alerts / {total_events} events   {summary}"
    return Panel(table, title=title, border_style="cyan")


def run_dashboard(db_path: str | Path, refresh: float = 2.0) -> None:
    """Refresh the dashboard until Ctrl+C."""

    db = Database(db_path)
    try:
        with Live(
            build_dashboard_table(db),
            console=console,
            refresh_per_second=max(0.5, 1.0 / max(refresh, 0.1)),
            screen=False,
        ) as live:
            while True:
                time.sleep(max(refresh, 0.1))
                live.update(build_dashboard_table(db))
    except KeyboardInterrupt:
        console.print("\n[dim]Dashboard closed.[/dim]")
    finally:
        db.close()
