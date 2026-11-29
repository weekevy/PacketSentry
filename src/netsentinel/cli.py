"""Typer CLI: setup, run, validate, test-alert, replay, dashboard."""

from __future__ import annotations

import importlib.util
import json
import socket
import tempfile
from pathlib import Path
from typing import NoReturn

import typer
from rich.console import Console
from rich.table import Table

from . import __version__
from .alerts import build_channels, build_test_alert
from .alerts.desktop import DesktopChannel
from .capture.tshark_runner import tshark_available
from .config.loader import (
    load_all,
    load_config,
    resolve_storage_path,
)
from .config.models import AppConfig, Severity, severity_rank
from .detectors.registry import DetectorRegistry
from .errors import NetSentinelError
from .llm import build_llm_client
from .main import run_monitor
from .replay import replay_file
from .tui.dashboard import run_dashboard
from .tui.setup_wizard import run_setup_wizard

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="NetSentinel-AI — LLM-assisted network security monitoring.",
)
console = Console()


def _fail(exc: Exception) -> NoReturn:
    console.print(f"[bold red]Error:[/bold red] {exc}")
    raise typer.Exit(1)


@app.command("setup")
def setup(
    force: bool = typer.Option(False, "--force", "-f", help="Overwrite existing configuration."),
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to config.yaml."),
    env_file: Path | None = typer.Option(None, "--env-file", help="Path to .env."),
) -> None:
    """Run the interactive first-run setup wizard."""

    try:
        run_setup_wizard(
            config_path=config,
            env_path=env_file,
            force=force,
        )
    except KeyboardInterrupt:
        console.print("\n[dim]Setup cancelled.[/dim]")
        raise typer.Exit(130) from None
    except NetSentinelError as exc:
        _fail(exc)


@app.command("run")
def run(
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to config.yaml."),
    env_file: Path | None = typer.Option(None, "--env-file", help="Path to .env."),
    interface: str | None = typer.Option(None, "--interface", "-i", help="Override capture interface."),
    no_llm: bool = typer.Option(False, "--no-llm", help="Disable LLM analysis."),
    no_alerts: bool = typer.Option(False, "--no-alerts", help="Disable alert delivery."),
    log_level: str | None = typer.Option(None, "--log-level", help="DEBUG, INFO, WARNING, ERROR."),
) -> None:
    """Start capturing traffic and monitoring for suspicious behavior."""

    try:
        run_monitor(
            config_path=str(config) if config else None,
            env_path=str(env_file) if env_file else None,
            interface=interface,
            no_llm=no_llm,
            no_alerts=no_alerts,
            log_level=log_level,
        )
    except KeyboardInterrupt:
        raise typer.Exit(130) from None
    except NetSentinelError as exc:
        _fail(exc)


@app.command("validate")
def validate(
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to config.yaml."),
    env_file: Path | None = typer.Option(None, "--env-file", help="Path to .env."),
    offline: bool = typer.Option(False, "--offline", help="Skip the LLM connectivity check."),
    as_json: bool = typer.Option(False, "--json", help="Emit machine-readable JSON."),
) -> None:
    """Validate configuration, rules, dependencies, and LLM connectivity."""

    checks: list[dict[str, str | bool]] = []

    def add(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "ok": ok, "detail": detail})

    cfg: AppConfig | None = None
    try:
        cfg, rules = load_all(config, env_file)
        add("config", True, "configuration and rules parsed")
        try:
            detectors = DetectorRegistry.build(cfg, rules)
            add("detectors", True, ", ".join(detector.name for detector in detectors))
        except NetSentinelError as exc:
            add("detectors", False, str(exc))
    except NetSentinelError as exc:
        add("config", False, str(exc))

    if cfg is not None:
        add("tshark", tshark_available(), "tshark is installed" if tshark_available() else "tshark not found; Scapy fallback will be used")
        scapy_ok = importlib.util.find_spec("scapy") is not None
        add("scapy", scapy_ok, "Scapy fallback available" if scapy_ok else "Scapy is not installed")

        try:
            interfaces = {name for _, name in socket.if_nameindex()}
        except OSError:
            interfaces = set()
        iface = cfg.capture.interface
        iface_ok = iface in interfaces or iface in {"any", "*"}
        add("interface", iface_ok, f"{iface} is {'available' if iface_ok else 'not present on this host'}")

        missing = cfg.missing_required_settings()
        add("secrets", not missing, "all required secrets present" if not missing else "missing: " + ", ".join(missing))

        channel_issues: list[str] = []
        for name in cfg.alerts.enabled:
            if name == "telegram" and not (cfg.secrets.telegram_bot_token and cfg.secrets.telegram_chat_id):
                channel_issues.append("telegram credentials missing")
            elif name == "discord" and not cfg.secrets.discord_webhook_url:
                channel_issues.append("discord webhook missing")
            elif name == "desktop" and not DesktopChannel().is_configured():
                channel_issues.append("no desktop notification backend")
        add("alerts", not channel_issues, "; ".join(channel_issues) or "all enabled channels are configured")

        try:
            db_path = resolve_storage_path(cfg.storage.db_path)
            db_path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=db_path.parent, prefix=".netsentinel-write-"):
                pass
            add("storage", True, f"writable: {db_path.parent}")
        except OSError as exc:
            add("storage", False, f"not writable: {exc}")

        if not cfg.llm.enabled:
            add("llm", True, "LLM analysis disabled")
        elif offline:
            add("llm", True, "skipped (--offline)")
        else:
            try:
                client = build_llm_client(cfg)
                if client is None:
                    add("llm", True, "LLM analysis disabled")
                else:
                    try:
                        healthy = client.health_check()
                    finally:
                        client.close()
                    add("llm", healthy, "provider reachable" if healthy else "provider health check failed")
            except NetSentinelError as exc:
                add("llm", False, str(exc))

    if as_json:
        typer.echo(json.dumps(checks, indent=2))
    else:
        table = Table(title="NetSentinel-AI validation")
        table.add_column("Check")
        table.add_column("Status")
        table.add_column("Detail", overflow="fold")
        for check in checks:
            ok = bool(check["ok"])
            table.add_row(
                str(check["check"]),
                "[green]PASS[/green]" if ok else "[red]FAIL[/red]",
                str(check["detail"]),
            )
        console.print(table)

    if any(not bool(check["ok"]) for check in checks):
        raise typer.Exit(1)


@app.command("test-alert")
def test_alert(
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to config.yaml."),
    env_file: Path | None = typer.Option(None, "--env-file", help="Path to .env."),
    severity: Severity = typer.Option(Severity.HIGH, "--severity", help="Severity for the synthetic alert."),
) -> None:
    """Send a synthetic alert through every configured channel."""

    try:
        cfg = load_config(config, env_file)
        channels = build_channels(cfg)
        if not channels:
            console.print("[red]No deliverable alert channels are configured.[/red]")
            raise typer.Exit(1)

        alert = build_test_alert(severity)
        table = Table(title="Test alert delivery")
        table.add_column("Channel")
        table.add_column("Result")
        successes = 0
        for channel in channels:
            ok = channel.send(alert)
            successes += int(ok)
            table.add_row(channel.name, "[green]sent[/green]" if ok else "[red]failed[/red]")
            channel.close()
        console.print(table)
        if successes == 0:
            raise typer.Exit(1)
    except NetSentinelError as exc:
        _fail(exc)


@app.command("replay")
def replay(
    path: Path = typer.Argument(..., exists=True, dir_okay=False, readable=True, help="pcap, pcapng, JSON, or JSONL input."),
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to config.yaml."),
    env_file: Path | None = typer.Option(None, "--env-file", help="Path to .env."),
    no_llm: bool = typer.Option(False, "--no-llm", help="Use only the deterministic heuristic analysis."),
    mock_llm: bool = typer.Option(False, "--mock-llm", help="Force the offline mock LLM."),
    as_json: bool = typer.Option(False, "--json", help="Emit machine-readable JSON."),
) -> None:
    """Run detectors against a capture file without touching live storage."""

    try:
        result = replay_file(
            path,
            config_path=str(config) if config else None,
            env_path=str(env_file) if env_file else None,
            use_llm=not no_llm,
            mock_llm=mock_llm,
        )
    except NetSentinelError as exc:
        _fail(exc)

    if as_json:
        payload = {
            "source": str(result.source),
            "mode": result.mode,
            "packets": result.packet_count,
            "windows": result.window_count,
            "detectors": result.detectors,
            "events": [
                {
                    "event": item.event.model_dump(mode="json"),
                    "analysis": item.analysis.model_dump(mode="json"),
                    "final_severity": item.final_severity.value,
                }
                for item in result.items
            ],
        }
        typer.echo(json.dumps(payload, indent=2))
        return

    console.print(
        f"Replayed [bold]{result.packet_count}[/bold] packets in "
        f"[bold]{result.window_count}[/bold] window(s); analysis mode: [bold]{result.mode}[/bold]"
    )
    if not result.items:
        console.print("[yellow]No detector fired. Try a fixture with known-bad traffic.[/yellow]")
        return

    table = Table(title=f"Detected events ({len(result.items)})")
    table.add_column("Severity")
    table.add_column("Detector")
    table.add_column("Source")
    table.add_column("Destination")
    table.add_column("Summary", overflow="fold")
    for item in sorted(result.items, key=lambda entry: severity_rank(entry.final_severity), reverse=True):
        table.add_row(
            item.final_severity.value.upper(),
            item.event.detector,
            item.event.src_ip or "—",
            item.event.dst_ip or "—",
            item.analysis.summary,
        )
    console.print(table)


@app.command("dashboard")
def dashboard(
    db: Path | None = typer.Option(None, "--db", help="Path to netsentinel.db."),
    refresh: float = typer.Option(2.0, "--refresh", min=0.1, help="Refresh interval in seconds."),
) -> None:
    """Show a live view of recent alerts from SQLite."""

    db_path = db or Path("data/netsentinel.db")
    try:
        run_dashboard(db_path, refresh=refresh)
    except KeyboardInterrupt:
        raise typer.Exit(130) from None
    except OSError as exc:
        _fail(exc)


@app.command("version")
def version() -> None:
    """Print the installed version."""

    console.print(f"NetSentinel-AI {__version__}")


if __name__ == "__main__":
    app()
