"""Full-screen Textual control center for NetSentinel-AI."""

from __future__ import annotations

import asyncio
import os
import sys
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any, ClassVar

from pydantic import ValidationError
from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, VerticalScroll
from textual.widgets import (
    Button,
    DataTable,
    Footer,
    Header,
    Input,
    Label,
    RichLog,
    Select,
    SelectionList,
    Static,
    Switch,
    TabbedContent,
    TabPane,
)
from textual.widgets.selection_list import Selection

from ..config.loader import (
    default_config_path,
    default_env_path,
    is_first_run,
    load_config,
    project_root,
    resolve_storage_path,
    write_config,
    write_env,
)
from ..config.models import (
    KNOWN_CHANNELS,
    KNOWN_DETECTORS,
    AppConfig,
    DetectionThresholds,
    LLMProvider,
    Secrets,
    Severity,
    UITheme,
)
from ..errors import ConfigError, NetSentinelError
from ..llm import build_llm_client
from ..llm.providers import PROVIDERS, provider_info
from ..storage.db import Database
from .setup_wizard import list_interfaces
from .theme import normalize_theme

TEXTUAL_THEMES: dict[str, str] = {
    UITheme.DEFAULT.value: "textual-dark",
    UITheme.DARK.value: "tokyo-night",
    UITheme.LIGHT.value: "textual-light",
    UITheme.MONO.value: "textual-ansi",
    UITheme.CYBER.value: "monokai",
}

SEVERITY_COLORS: dict[str, str] = {
    "low": "cyan",
    "medium": "yellow",
    "high": "bright_red",
    "critical": "bold red",
}


class NetSentinelApp(App[None]):
    """Tabbed terminal UI with configuration, live status, and run controls."""

    CSS_PATH = "app.tcss"
    TITLE = "NetSentinel-AI"
    SUB_TITLE = "LLM-assisted network security monitoring"

    BINDINGS: ClassVar[list[Any]] = [
        Binding("f5", "start_monitor", "Start"),
        Binding("f6", "stop_monitor", "Stop"),
        Binding("f7", "restart_monitor", "Restart"),
        Binding("ctrl+s", "save_config", "Save config"),
        Binding("1", "show_dashboard", "Dashboard", show=False),
        Binding("2", "show_config", "Config", show=False),
        Binding("3", "show_events", "Events", show=False),
        Binding("4", "show_logs", "Logs", show=False),
        Binding("q", "quit_app", "Quit"),
    ]

    def __init__(
        self,
        *,
        config_path: str | Path | None = None,
        env_path: str | Path | None = None,
    ) -> None:
        super().__init__()
        self.config_path = (
            Path(config_path).expanduser() if config_path else default_config_path()
        ).resolve()
        self.env_path = (
            Path(env_path).expanduser() if env_path else default_env_path()
        ).resolve()
        self.config_missing = False
        try:
            self.config = load_config(self.config_path, self.env_path)
        except ConfigError:
            self.config = AppConfig()
            self.config_missing = True

        self._process: asyncio.subprocess.Process | None = None
        self._output_task: asyncio.Task[None] | None = None
        self._watch_task: asyncio.Task[None] | None = None
        self._started_at: float | None = None
        self._state = "stopped"
        self._stopping = False
        self._last_counts = {"events": 0, "alerts": 0}

    # -- composition -------------------------------------------------------
    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with TabbedContent(initial="tab-dashboard", id="tabs"):
            with TabPane("Dashboard", id="tab-dashboard"):
                yield Static("", id="status-card", classes="status-card")
                with Horizontal(classes="button-row"):
                    yield Button("Start", id="start", variant="success")
                    yield Button("Stop", id="stop", variant="error")
                    yield Button("Restart", id="restart", variant="warning")
                    yield Button("Validate", id="validate", variant="primary")
                    yield Button("Configuration", id="open-config")
                yield DataTable(id="alerts-table")

            with TabPane("Configuration", id="tab-config"):
                with TabbedContent(initial="cfg-provider", id="config-tabs"):
                    with TabPane("Provider / API", id="cfg-provider"), VerticalScroll(
                        classes="config-form"
                    ):
                        yield from self._provider_form()
                    with TabPane("Capture", id="cfg-capture"), VerticalScroll(
                        classes="config-form"
                    ):
                        yield from self._capture_form()
                    with TabPane("Detection", id="cfg-detection"), VerticalScroll(
                        classes="config-form"
                    ):
                        yield from self._detection_form()
                    with TabPane("Alerts", id="cfg-alerts"), VerticalScroll(
                        classes="config-form"
                    ):
                        yield from self._alerts_form()
                    with TabPane("Storage", id="cfg-storage"), VerticalScroll(
                        classes="config-form"
                    ):
                        yield from self._storage_form()
                    with TabPane("Appearance", id="cfg-appearance"), VerticalScroll(
                        classes="config-form"
                    ):
                        yield from self._appearance_form()
                with Horizontal(classes="button-row", id="config-actions"):
                    yield Button("Save", id="save-config", variant="success")
                    yield Button("Reload", id="reload-config")
                    yield Button("Validate", id="validate-config", variant="primary")

            with TabPane("Events", id="tab-events"):
                with Horizontal(classes="button-row"):
                    yield Button("Refresh", id="refresh-events", variant="primary")
                yield DataTable(id="events-table")

            with TabPane("Logs", id="tab-logs"):
                with Horizontal(classes="button-row"):
                    yield Button("Clear", id="clear-log")
                    yield Button("Start", id="start-log", variant="success")
                    yield Button("Stop", id="stop-log", variant="error")
                yield RichLog(id="log-view", markup=False, wrap=True)

        yield Static("", id="status-bar")
        yield Footer()

    def _provider_form(self) -> Iterable[Any]:
        secrets = self.config.secrets
        _, base_url, model = secrets.provider_settings()
        yield Label("LLM analysis", classes="section-title")
        with Horizontal(classes="inline-field"):
            yield Label("Enabled", classes="inline-label")
            yield Switch(value=self.config.llm.enabled, id="llm-enabled")
        yield Label("Provider")
        yield Select(
            [(info.label, info.provider.value) for info in PROVIDERS],
            value=secrets.llm_provider.value,
            allow_blank=False,
            id="llm-provider",
        )
        yield Static("", id="provider-hint", classes="hint")
        yield Label("API key (blank keeps the stored key; unused for Ollama)")
        yield Input(
            value="",
            password=True,
            placeholder="paste a new key to replace the stored one",
            id="llm-api-key",
        )
        yield Label("Base URL")
        yield Input(value=base_url, id="llm-base-url")
        yield Label("Model")
        yield Input(value=model, id="llm-model")
        yield Label("Request timeout (seconds)")
        yield Input(value=str(self.config.llm.timeout_seconds), id="llm-timeout")
        yield Label("Minimum severity to analyze")
        yield Select(
            [(severity.value, severity.value) for severity in Severity],
            value=self.config.llm.min_severity_to_analyze.value,
            allow_blank=False,
            id="llm-min-severity",
        )
        with Horizontal(classes="button-row"):
            yield Button("Use provider defaults", id="provider-defaults")
            yield Button("Test connection", id="test-provider", variant="primary")

    def _capture_form(self) -> Iterable[Any]:
        interfaces = ", ".join(info.name for info in list_interfaces()) or "no interfaces detected"
        yield Label("Capture", classes="section-title")
        yield Label("Interface")
        yield Input(value=self.config.capture.interface, id="capture-interface")
        yield Static(f"Detected: {interfaces}", classes="hint")
        yield Label("BPF filter (blank disables it)")
        yield Input(value=self.config.capture.bpf_filter, id="capture-bpf")
        yield Label("Analysis window (seconds)")
        yield Input(value=str(self.config.capture.window_seconds), id="capture-window")
        yield Label("Packet buffer size")
        yield Input(value=str(self.config.capture.buffer_size), id="capture-buffer")

    def _detection_form(self) -> Iterable[Any]:
        yield Label("Detectors", classes="section-title")
        yield SelectionList(
            *[
                Selection(name, name, name in self.config.detection.enabled)
                for name in KNOWN_DETECTORS
            ],
            id="detectors",
        )
        yield Label("Alert cooldown (seconds)")
        yield Input(
            value=str(self.config.detection.cooldown_seconds),
            id="detection-cooldown",
        )
        yield Label("Thresholds", classes="section-title")
        for field_name in DetectionThresholds.model_fields:
            current = getattr(self.config.detection.thresholds, field_name)
            yield Label(field_name.replace("_", " "))
            yield Input(value=str(current), id=f"threshold-{field_name}")

    def _alerts_form(self) -> Iterable[Any]:
        yield Label("Alert channels", classes="section-title")
        yield SelectionList(
            *[
                Selection(name, name, name in self.config.alerts.enabled)
                for name in KNOWN_CHANNELS
            ],
            id="alert-channels",
        )
        yield Label("Minimum severity to dispatch")
        yield Select(
            [(severity.value, severity.value) for severity in Severity],
            value=self.config.alerts.min_severity.value,
            allow_blank=False,
            id="alert-severity",
        )
        yield Label("Telegram bot token (blank keeps the stored token)")
        yield Input(
            value="",
            password=True,
            placeholder="stored token is kept",
            id="telegram-token",
        )
        yield Label("Telegram chat id")
        yield Input(value=self.config.secrets.telegram_chat_id, id="telegram-chat")
        yield Label("Discord webhook URL (blank keeps the stored URL)")
        yield Input(
            value="",
            password=True,
            placeholder="stored webhook is kept",
            id="discord-webhook",
        )

    def _storage_form(self) -> Iterable[Any]:
        yield Label("Storage", classes="section-title")
        yield Label("SQLite database path")
        yield Input(value=self.config.storage.db_path, id="storage-db")
        yield Label("JSONL event log path")
        yield Input(value=self.config.storage.jsonl_path, id="storage-jsonl")
        yield Static(
            "Relative paths are resolved from the directory where the TUI is started.",
            classes="hint",
        )

    def _appearance_form(self) -> Iterable[Any]:
        yield Label("Appearance", classes="section-title")
        yield Label("Terminal theme")
        yield Select(
            [
                ("default - dark, cyan accents", UITheme.DEFAULT.value),
                ("dark - tokyo night", UITheme.DARK.value),
                ("light - light terminal", UITheme.LIGHT.value),
                ("mono - accessible, no color", UITheme.MONO.value),
                ("cyber - neon green/magenta", UITheme.CYBER.value),
            ],
            value=self.config.ui.theme.value,
            allow_blank=False,
            id="ui-theme",
        )
        yield Static(
            "The theme applies to this control center and is saved to config.yaml.",
            classes="hint",
        )

    # -- lifecycle ---------------------------------------------------------
    def on_mount(self) -> None:
        self._apply_textual_theme(self.config.ui.theme.value)
        alerts = self.query_one("#alerts-table", DataTable)
        alerts.add_columns("Time", "Severity", "Detector", "Source", "Destination", "Summary")
        alerts.cursor_type = "row"
        events = self.query_one("#events-table", DataTable)
        events.add_columns("Time", "Severity", "Detector", "Source", "Destination", "Summary")
        events.cursor_type = "row"
        self._sync_provider_fields(self.config.secrets.llm_provider)
        self._refresh_dashboard()
        self.set_interval(2.0, self._refresh_dashboard)
        if self.config_missing:
            self.notify(
                "No configuration found; defaults loaded. Review Configuration and save.",
                severity="warning",
                timeout=8,
            )
            self.query_one("#tabs", TabbedContent).active = "tab-config"

    async def on_unmount(self) -> None:
        process = self._process
        if process is not None and process.returncode is None:
            process.terminate()
            try:
                await asyncio.wait_for(process.wait(), timeout=3)
            except (TimeoutError, ProcessLookupError):
                process.kill()

    # -- actions -----------------------------------------------------------
    def action_show_dashboard(self) -> None:
        self.query_one("#tabs", TabbedContent).active = "tab-dashboard"

    def action_show_config(self) -> None:
        self.query_one("#tabs", TabbedContent).active = "tab-config"

    def action_show_events(self) -> None:
        self.query_one("#tabs", TabbedContent).active = "tab-events"

    def action_show_logs(self) -> None:
        self.query_one("#tabs", TabbedContent).active = "tab-logs"

    def action_save_config(self) -> None:
        self._save_config()

    async def action_start_monitor(self) -> None:
        if self._process is not None and self._process.returncode is None:
            self.notify("The monitor is already running.")
            return
        if not self._save_config(notify=False):
            return

        missing = self.config.missing_required_settings()
        if is_first_run(self.env_path):
            missing = [*missing, "LLM provider credentials"]
        if missing:
            self.notify(
                "Configure these first: " + ", ".join(dict.fromkeys(missing)),
                severity="error",
                timeout=8,
            )
            self.query_one("#tabs", TabbedContent).active = "tab-config"
            return

        command = [
            sys.executable,
            "-m",
            "netsentinel.cli",
            "run",
            "--config",
            str(self.config_path),
            "--env-file",
            str(self.env_path),
        ]
        env = os.environ.copy()
        env.setdefault("NETSENTINEL_LOG_LEVEL", "INFO")
        try:
            process = await asyncio.create_subprocess_exec(
                *command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                cwd=str(project_root()),
                env=env,
            )
        except OSError as exc:
            self._state = "error"
            self.notify(f"Could not start the monitor: {exc}", severity="error", timeout=8)
            self._refresh_status()
            return

        self._process = process
        self._started_at = time.monotonic()
        self._stopping = False
        self._state = "running"
        self._output_task = asyncio.create_task(self._pump_output(process))
        self._watch_task = asyncio.create_task(self._watch_process(process))
        self.notify("Monitor started.")
        self._refresh_status()

    async def action_stop_monitor(self) -> None:
        process = self._process
        if process is None or process.returncode is not None:
            self.notify("The monitor is not running.")
            return
        self._stopping = True
        process.terminate()
        try:
            await asyncio.wait_for(process.wait(), timeout=8)
        except TimeoutError:
            process.kill()
            await process.wait()
        self._process = None
        self._started_at = None
        self._state = "stopped"
        self.notify("Monitor stopped.")
        self._refresh_status()

    async def action_restart_monitor(self) -> None:
        if self._process is not None and self._process.returncode is None:
            await self.action_stop_monitor()
        await self.action_start_monitor()

    async def action_validate(self) -> None:
        command = [
            sys.executable,
            "-m",
            "netsentinel.cli",
            "validate",
            "--offline",
            "--config",
            str(self.config_path),
            "--env-file",
            str(self.env_path),
        ]
        log = self.query_one("#log-view", RichLog)
        try:
            process = await asyncio.create_subprocess_exec(
                *command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                cwd=str(project_root()),
            )
            output, _ = await process.communicate()
        except OSError as exc:
            self.notify(f"Validation failed to start: {exc}", severity="error")
            return
        log.write("$ netsentinel validate --offline")
        log.write(output.decode(errors="replace").rstrip())
        if process.returncode == 0:
            self.notify("Validation passed.")
        else:
            self.notify("Validation reported failures; see the Logs tab.", severity="warning")

    async def action_quit_app(self) -> None:
        await self.action_stop_monitor()
        self.exit()

    # -- events ------------------------------------------------------------
    async def on_button_pressed(self, event: Button.Pressed) -> None:
        button = event.button.id or ""
        if button == "start":
            await self.action_start_monitor()
        elif button == "stop":
            await self.action_stop_monitor()
        elif button == "restart":
            await self.action_restart_monitor()
        elif button in {"validate", "validate-config"}:
            await self.action_validate()
        elif button == "open-config":
            self.action_show_config()
        elif button == "save-config":
            self._save_config()
        elif button == "reload-config":
            self._reload_config()
        elif button == "provider-defaults":
            self._use_provider_defaults()
        elif button == "test-provider":
            await self._test_provider()
        elif button == "refresh-events":
            self._refresh_dashboard()
        elif button == "clear-log":
            self.query_one("#log-view", RichLog).clear()
        elif button == "start-log":
            await self.action_start_monitor()
        elif button == "stop-log":
            await self.action_stop_monitor()

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "llm-provider":
            try:
                provider = LLMProvider(str(event.value))
            except ValueError:
                return
            self._sync_provider_fields(provider)
        elif event.select.id == "ui-theme":
            self._apply_textual_theme(str(event.value))

    # -- configuration -----------------------------------------------------
    def _input(self, widget_id: str) -> str:
        return self.query_one(f"#{widget_id}", Input).value.strip()

    def _select(self, widget_id: str) -> str:
        value = self.query_one(f"#{widget_id}", Select).value
        if not isinstance(value, str):
            raise ValueError(f"select #{widget_id} has no value")
        return value

    def _selected(self, widget_id: str) -> list[str]:
        widget = self.query_one(f"#{widget_id}", SelectionList)
        return [str(item) for item in widget.selected]

    def _sync_provider_fields(self, provider: LLMProvider) -> None:
        info = provider_info(provider)
        probe = self.config.secrets.model_copy(update={"llm_provider": provider})
        _, base_url, model = probe.provider_settings()
        self.query_one("#llm-base-url", Input).value = base_url or info.base_url
        self.query_one("#llm-model", Input).value = model or info.model
        self.query_one("#llm-api-key", Input).value = ""
        requirement = "API key required" if info.requires_key else "API key optional"
        self.query_one("#provider-hint", Static).update(
            f"{info.label} · {info.api_style} API · {requirement}"
        )

    def _use_provider_defaults(self) -> None:
        try:
            provider = LLMProvider(self._select("llm-provider"))
        except ValueError:
            return
        info = provider_info(provider)
        self.query_one("#llm-base-url", Input).value = info.base_url
        self.query_one("#llm-model", Input).value = info.model
        self.notify(f"Loaded {info.label} defaults.")

    def _collect_config(self) -> AppConfig:
        provider = LLMProvider(self._select("llm-provider"))
        info = provider_info(provider)
        llm_enabled = self.query_one("#llm-enabled", Switch).value
        probe = self.config.secrets.model_copy(update={"llm_provider": provider})
        stored_key, _, _ = probe.provider_settings()
        api_key = self._input("llm-api-key") or stored_key

        secrets = self.config.secrets.with_provider_settings(
            provider,
            api_key=api_key,
            base_url=self._input("llm-base-url"),
            model=self._input("llm-model"),
        )
        secrets = Secrets.model_validate(
            {
                **secrets.model_dump(mode="json"),
                "telegram_bot_token": self._input("telegram-token")
                or self.config.secrets.telegram_bot_token,
                "telegram_chat_id": self._input("telegram-chat"),
                "discord_webhook_url": self._input("discord-webhook")
                or self.config.secrets.discord_webhook_url,
            }
        )

        thresholds: dict[str, Any] = {}
        for field_name in DetectionThresholds.model_fields:
            thresholds[field_name] = self._input(f"threshold-{field_name}")

        data = self.config.model_dump(mode="json", exclude={"secrets"})
        data["capture"] = {
            "interface": self._input("capture-interface"),
            "bpf_filter": self._input("capture-bpf"),
            "window_seconds": self._input("capture-window"),
            "buffer_size": self._input("capture-buffer"),
        }
        data["detection"] = {
            "enabled": self._selected("detectors"),
            "cooldown_seconds": self._input("detection-cooldown"),
            "thresholds": thresholds,
        }
        data["llm"] = {
            "enabled": llm_enabled,
            "min_severity_to_analyze": self._select("llm-min-severity"),
            "timeout_seconds": self._input("llm-timeout"),
        }
        data["alerts"] = {
            "enabled": self._selected("alert-channels"),
            "min_severity": self._select("alert-severity"),
        }
        data["storage"] = {
            "db_path": self._input("storage-db"),
            "jsonl_path": self._input("storage-jsonl"),
        }
        data["ui"] = {"theme": self._select("ui-theme")}
        data["secrets"] = secrets.model_dump(mode="json")
        if llm_enabled and info.requires_key and not api_key:
            raise ValueError(f"{info.label} requires an API key")
        return AppConfig.model_validate(data)

    def _save_config(self, *, notify: bool = True) -> bool:
        try:
            config = self._collect_config()
        except (ValidationError, ValueError) as exc:
            self.notify(f"Invalid configuration: {exc}", severity="error", timeout=8)
            return False
        try:
            write_env(self.env_path, config.secrets)
            write_config(self.config_path, config)
        except OSError as exc:
            self.notify(f"Could not save configuration: {exc}", severity="error")
            return False
        self.config = config
        self.config_missing = False
        self._apply_textual_theme(config.ui.theme.value)
        if notify:
            self.notify(f"Saved {self.config_path} and {self.env_path}.")
        self._refresh_dashboard()
        return True

    def _reload_config(self) -> None:
        try:
            config = load_config(self.config_path, self.env_path)
        except ConfigError as exc:
            self.notify(f"Could not reload: {exc}", severity="error")
            return
        self.config = config
        self._sync_provider_fields(config.secrets.llm_provider)
        self._apply_textual_theme(config.ui.theme.value)
        self.notify("Configuration reloaded. Reopen the app to reset every field.")
        self._refresh_dashboard()

    async def _test_provider(self) -> None:
        if not self._save_config(notify=False):
            return
        try:
            client = await asyncio.to_thread(build_llm_client, self.config)
        except NetSentinelError as exc:
            self.notify(str(exc), severity="error")
            return
        if client is None:
            self.notify("LLM analysis is disabled.")
            return
        self.notify("Checking provider...")
        try:
            healthy = await asyncio.to_thread(client.health_check)
        finally:
            client.close()
        if healthy:
            self.notify("Provider health check passed.")
        else:
            self.notify("Provider health check failed.", severity="warning")

    # -- dashboard ---------------------------------------------------------
    def _apply_textual_theme(self, name: str) -> None:
        theme = TEXTUAL_THEMES.get(normalize_theme(name), "textual-dark")
        try:
            self.theme = theme
        except Exception:
            self.theme = "textual-dark"

    def _refresh_dashboard(self) -> None:
        if not self.is_running:
            return
        db_path = resolve_storage_path(self.config.storage.db_path)
        events = 0
        alerts = 0
        rows: list[dict[str, Any]] = []
        try:
            db = Database(db_path)
            try:
                events = db.count_events()
                alerts = db.count_alerts()
                rows = db.recent_alerts(20)
            finally:
                db.close()
        except Exception:
            pass
        self._last_counts = {"events": events, "alerts": alerts}

        table = self.query_one("#alerts-table", DataTable)
        table.clear(columns=False)
        for row in rows:
            table.add_row(*self._row_cells(row))
        event_table = self.query_one("#events-table", DataTable)
        event_table.clear(columns=False)
        for row in rows:
            event_table.add_row(*self._row_cells(row))

        self._refresh_status()

    def _row_cells(self, row: dict[str, Any]) -> tuple[Text, ...]:
        timestamp = str(row.get("created_at", ""))
        severity = str(row.get("final_severity", "")).upper()
        summary = str(row.get("summary", ""))
        if len(summary) > 90:
            summary = summary[:87] + "..."
        return (
            Text(timestamp[11:19] if len(timestamp) >= 19 else timestamp),
            Text(severity, style=SEVERITY_COLORS.get(severity.lower(), "")),
            Text(str(row.get("detector", ""))),
            Text(str(row.get("src_ip") or "-")),
            Text(str(row.get("dst_ip") or "-")),
            Text(summary),
        )

    def _uptime(self) -> str:
        if self._started_at is None:
            return "-"
        seconds = int(time.monotonic() - self._started_at)
        minutes, seconds = divmod(seconds, 60)
        hours, minutes = divmod(minutes, 60)
        if hours:
            return f"{hours}h{minutes:02d}m"
        if minutes:
            return f"{minutes}m{seconds:02d}s"
        return f"{seconds}s"

    def _refresh_status(self) -> None:
        if not self.is_running:
            return
        state = self._state.upper()
        color = {"RUNNING": "green", "STOPPED": "yellow", "ERROR": "red"}.get(state, "white")
        provider = self.config.secrets.llm_provider.value
        model = self.config.secrets.provider_settings()[2]
        iface = self.config.capture.interface
        card = (
            f"[bold {color}]● {state}[/]   "
            f"uptime [bold]{self._uptime()}[/bold]   "
            f"pid [bold]{self._process.pid if self._process else '-'}[/bold]\n"
            f"provider [bold]{provider}[/bold] / {model}   "
            f"interface [bold]{iface}[/bold]   "
            f"events [bold]{self._last_counts['events']}[/bold]   "
            f"alerts [bold]{self._last_counts['alerts']}[/bold]"
        )
        self.query_one("#status-card", Static).update(card)
        self.query_one("#status-bar", Static).update(
            f" {state}  |  {provider}:{model}  |  iface {iface}  |  "
            f"events {self._last_counts['events']}  alerts {self._last_counts['alerts']}  |  "
            "F5 start  F6 stop  F7 restart  Ctrl+S save  q quit"
        )

    async def _pump_output(self, process: asyncio.subprocess.Process) -> None:
        if process.stdout is None:
            return
        log = self.query_one("#log-view", RichLog)
        while True:
            line = await process.stdout.readline()
            if not line:
                break
            log.write(line.decode(errors="replace").rstrip())

    async def _watch_process(self, process: asyncio.subprocess.Process) -> None:
        code = await process.wait()
        if self._process is not process:
            return
        self._process = None
        self._started_at = None
        if self._stopping:
            self._state = "stopped"
            self._stopping = False
        elif code == 0:
            self._state = "stopped"
            self.notify("Monitor exited.")
        else:
            self._state = "error"
            self.notify(
                f"Monitor exited with code {code}; see the Logs tab.",
                severity="error",
                timeout=8,
            )
        self._refresh_status()
