"""Typer CLI: setup, config, run, validate, test-alert, replay, dashboard."""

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
    default_config_path,
    load_all,
    load_config,
    resolve_storage_path,
    write_config,
)
from .config.models import AppConfig, Severity, UITheme, severity_rank
from .detectors.registry import DetectorRegistry
from .errors import ConfigError, NetSentinelError
from .llm import build_llm_client
from .main import run_monitor
from .replay import replay_file
from .tui.config_menu import run_config_menu, set_theme, show_configuration
from .tui.dashboard import run_dashboard
from .tui.setup_wizard import run_setup_wizard
from .tui.theme import apply_theme, resolve_theme, theme_names

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="NetSentinel-AI — LLM-assisted network security monitoring.",
)
console = Console(theme=resolve_theme(UITheme.DEFAULT))


def _fail(exc: Exception) -> NoReturn:
    console.print(f"[error]Error:[/error] {exc}")
    raise typer.Exit(1)


def _apply_configured_theme(config: Path | None, env_file: Path | None) -> None:
    """Apply the saved theme when the configuration can be loaded."""

    try:
        cfg = load_config(config, env_file)
    except NetSentinelError:
        return
    apply_theme(console, cfg.ui.theme.value)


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

    _apply_configured_theme(config, env_file)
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
        apply_theme(console, cfg.ui.theme.value)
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
                "[success]PASS[/success]" if ok else "[error]FAIL[/error]",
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
        apply_theme(console, cfg.ui.theme.value)
        channels = build_channels(cfg)
        if not channels:
            console.print("[error]No deliverable alert channels are configured.[/error]")
            raise typer.Exit(1)

        alert = build_test_alert(severity)
        table = Table(title="Test alert delivery")
        table.add_column("Channel")
        table.add_column("Result")
        successes = 0
        for channel in channels:
            ok = channel.send(alert)
            successes += int(ok)
            table.add_row(
                channel.name,
                "[success]sent[/success]" if ok else "[error]failed[/error]",
            )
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

    _apply_configured_theme(config, env_file)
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
        console.print("[warning]No detector fired. Try a fixture with known-bad traffic.[/warning]")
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
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to config.yaml."),
    env_file: Path | None = typer.Option(None, "--env-file", help="Path to .env."),
) -> None:
    """Show a live view of recent alerts from SQLite."""

    cfg: AppConfig | None = None
    try:
        cfg = load_config(config, env_file)
        apply_theme(console, cfg.ui.theme.value)
    except NetSentinelError:
        pass

    db_path = db or (Path(cfg.storage.db_path) if cfg else Path("data/netsentinel.db"))
    theme = cfg.ui.theme if cfg else UITheme.DEFAULT
    try:
        run_dashboard(db_path, refresh=refresh, theme=theme)
    except KeyboardInterrupt:
        raise typer.Exit(130) from None
    except OSError as exc:
        _fail(exc)


@app.command("tui")
def tui(
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to config.yaml."),
    env_file: Path | None = typer.Option(None, "--env-file", help="Path to .env."),
) -> None:
    """Open the full-screen control center (configuration, run, restart, logs)."""

    try:
        from .tui.app import NetSentinelApp

        NetSentinelApp(
            config_path=config,
            env_path=env_file,
        ).run()
    except KeyboardInterrupt:
        raise typer.Exit(130) from None
    except NetSentinelError as exc:
        _fail(exc)


@app.command("config")
def config_command(
    show: bool = typer.Option(False, "--show", help="Print the effective configuration and exit."),
    as_json: bool = typer.Option(False, "--json", help="With --show, emit JSON."),
    theme: str | None = typer.Option(
        None,
        "--theme",
        help=f"Set and save the UI theme ({', '.join(theme_names())}).",
    ),
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to config.yaml."),
    env_file: Path | None = typer.Option(None, "--env-file", help="Path to .env."),
) -> None:
    """Open the interactive settings menu, or inspect the configuration."""

    try:
        cfg = load_config(config, env_file)
        apply_theme(console, cfg.ui.theme.value)

        if theme is not None:
            requested = theme.strip().lower()
            if requested not in theme_names():
                raise ConfigError(
                    f"unknown theme {theme!r}; choose from: {', '.join(theme_names())}"
                )
            cfg = set_theme(cfg, requested)
            cfg_path = Path(config).expanduser() if config else default_config_path()
            write_config(cfg_path, cfg)
            apply_theme(console, requested)
            console.print(f"[success]Theme set to {requested} in {cfg_path}[/success]")

        if show or as_json:
            show_configuration(cfg, as_json=as_json)
            return
        if theme is not None:
            return

        run_config_menu(config_path=config, env_path=env_file)
    except KeyboardInterrupt:
        console.print("\n[muted]Configuration cancelled.[/muted]")
        raise typer.Exit(130) from None
    except NetSentinelError as exc:
        _fail(exc)


@app.command("version")
def version() -> None:
    """Print the installed version."""

    console.print(f"NetSentinel-AI {__version__}")


if __name__ == "__main__":
    app()
