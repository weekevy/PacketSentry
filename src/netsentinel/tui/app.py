"""Full-screen Textual control center for NetSentinel-AI."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import sys
import time
from collections import deque
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path
from typing import Any, ClassVar, Literal

from pydantic import ValidationError
from rich.console import Group
from rich.table import Table
from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.theme import Theme
from textual.widgets import (
    Button,
    DataTable,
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

from ..analysis.flows import FLOW_REVIEW_THRESHOLD, FlowAggregator
from ..analysis.traffic import TrafficSnapshot, analyze_traffic
from ..capture.network import (
    interface_wireless_info,
    scan_access_points,
    set_channel,
    set_monitor_mode,
)
from ..capture.packet_parser import parse_ek_packet
from ..capture.tshark_runner import build_tshark_command, capture_permission_problem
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
    severity_rank,
)
from ..detectors.base import Event
from ..errors import ConfigError, NetSentinelError
from ..llm import PACKET_REVIEW_DETECTOR, build_llm_client
from ..llm.base import LLMAnalysis, LLMClient
from ..llm.diagnostics import check_all_providers
from ..llm.providers import PROVIDERS, provider_info
from ..storage.db import Database
from .setup_wizard import list_interfaces
from .theme import normalize_theme

OLED_THEME = Theme(
    name="netsentinel-oled",
    primary="#00e5ff",
    secondary="#8a7dff",
    warning="#ffd166",
    error="#ff5252",
    success="#00e676",
    accent="#00e5ff",
    foreground="#e8e8e8",
    background="#000000",
    surface="#000000",
    panel="#050505",
    boost="#111111",
    dark=True,
)

TEXTUAL_THEMES: dict[str, str] = {
    UITheme.DEFAULT.value: OLED_THEME.name,
    UITheme.DARK.value: "tokyo-night",
    UITheme.LIGHT.value: "textual-light",
    UITheme.MONO.value: "textual-ansi",
    UITheme.CYBER.value: "monokai",
}

SEVERITY_ROW_STYLES: dict[str, str] = {
    "LOW": "cyan",
    "MEDIUM": "yellow",
    "HIGH": "bold red",
    "CRITICAL": "bold white on red",
}


class PacketFilterScreen(ModalScreen[str | None]):
    """Popup for editing the packet-preview display filter."""

    CSS = """
    PacketFilterScreen {
        align: center middle;
        background: #000000;
    }

    #filter-dialog {
        width: 66;
        height: auto;
        padding: 1 2;
        background: #050505;
        border: round #00e5ff;
    }

    #filter-dialog Input {
        width: 100%;
        margin: 1 0;
    }

    #filter-actions {
        height: 1;
        align: right middle;
        margin-top: 1;
    }
    """

    def __init__(self, current: str = "") -> None:
        super().__init__()
        self._current = current

    def compose(self) -> ComposeResult:
        with Vertical(id="filter-dialog"):
            yield Static("Packet filter", classes="section-title")
            yield Static(
                "Only rows matching this text are shown. It matches source, "
                "destination, protocol, and the Wireshark info column.",
                classes="hint",
            )
            yield Input(
                value=self._current,
                placeholder="e.g. 192.168.1.1, http, GET, login, dns",
                id="filter-input",
            )
            with Horizontal(id="filter-actions"):
                yield Button("Apply", id="filter-apply", variant="primary")
                yield Button("Clear", id="filter-clear")
                yield Button("Cancel", id="filter-cancel")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "filter-apply":
            self.dismiss(self.query_one("#filter-input", Input).value.strip())
        elif event.button.id == "filter-clear":
            self.dismiss("")
        elif event.button.id == "filter-cancel":
            self.dismiss(None)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self.dismiss(event.value.strip())


class MonitorModeScreen(ModalScreen[str | None]):
    """Confirmation popup before toggling monitor mode."""

    CSS = """
    MonitorModeScreen {
        align: center middle;
        background: #000000;
    }

    #monitor-dialog {
        width: 72;
        height: auto;
        padding: 1 2;
        background: #050505;
        border: round #00e5ff;
    }

    #monitor-actions {
        height: 1;
        align: right middle;
        margin-top: 1;
    }
    """

    def __init__(self, interface: str, *, enable: bool) -> None:
        super().__init__()
        self._interface = interface
        self._enable = enable

    def compose(self) -> ComposeResult:
        if self._enable:
            title = "Enable monitor mode"
            body = (
                f"{self._interface} will be switched to monitor mode. "
                "If it is an RTL8188EUS adapter the driver is rebinded from "
                "rtl8xxxu to 8188eu, and the adapter is disconnected from its "
                "current Wi-Fi network. Full network visibility follows."
            )
        else:
            title = "Return to managed mode"
            body = (
                f"{self._interface} will be returned to managed (normal) mode "
                "so it can reconnect to Wi-Fi."
            )
        with Vertical(id="monitor-dialog"):
            yield Static(title, classes="section-title")
            yield Static(body, classes="hint")
            yield Static("Requires root privileges; sudo is used if available.", classes="hint")
            with Horizontal(id="monitor-actions"):
                yield Button("Confirm", id="monitor-confirm", variant="primary")
                yield Button("Cancel", id="monitor-cancel")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "monitor-confirm":
            self.dismiss("confirm")
        elif event.button.id == "monitor-cancel":
            self.dismiss(None)


class APSelectScreen(ModalScreen[str | None]):
    """Popup to pick a network and lock the monitor interface to its channel."""

    CSS = """
    APSelectScreen {
        align: center middle;
        background: #000000;
    }

    #ap-dialog {
        width: 76;
        height: auto;
        max-height: 80%;
        padding: 1 2;
        background: #050505;
        border: round #00e5ff;
    }

    #ap-list {
        width: 100%;
        height: auto;
        max-height: 18;
        margin: 1 0;
    }

    #ap-actions {
        height: 1;
        align: right middle;
        margin-top: 1;
    }
    """

    def __init__(self, interface: str, access_points: list[dict[str, object]]) -> None:
        super().__init__()
        self._interface = interface
        self._access_points = access_points

    def compose(self) -> ComposeResult:
        with Vertical(id="ap-dialog"):
            yield Static("Choose a network", classes="section-title")
            yield Static(
                f"{self._interface} is in monitor mode. Pick a network to lock "
                "the adapter to its channel, or skip to listen on the current one.",
                classes="hint",
            )
            yield SelectionList(
                *[
                    Selection(
                        str(ap.get("channel")),
                        self._label(ap),
                        initial_state=False,
                    )
                    for ap in self._access_points
                    if ap.get("channel") is not None
                ],
                id="ap-list",
            )
            with Horizontal(id="ap-actions"):
                yield Button("Lock channel", id="ap-lock", variant="primary")
                yield Button("Skip", id="ap-skip")

    @staticmethod
    def _label(ap: dict[str, object]) -> str:
        ssid = str(ap.get("ssid") or "<hidden>")
        channel = ap.get("channel")
        bssid = str(ap.get("bssid") or "")
        signal = ap.get("signal")
        bits = [ssid]
        if channel is not None:
            bits.append(f"ch {channel}")
        if bssid:
            bits.append(bssid)
        if isinstance(signal, (int, float)):
            bits.append(f"{signal:.0f} dBm")
        return " · ".join(bits)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "ap-lock":
            selected = self.query_one("#ap-list", SelectionList).selected
            if not selected:
                self.notify("Select a network first.", severity="warning")
                return
            self.dismiss(str(selected[0]))
        elif event.button.id == "ap-skip":
            self.dismiss(None)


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
        Binding("1", "show_dashboard", "Threats", show=False),
        Binding("2", "show_packets", "Packets", show=False),
        Binding("3", "show_review", "Review", show=False),
        Binding("4", "show_traffic", "Traffic", show=False),
        Binding("5", "show_config", "Config", show=False),
        Binding("6", "show_logs", "Logs", show=False),
        Binding("q", "quit_app", "Quit"),
    ]

    def __init__(
        self,
        *,
        config_path: str | Path | None = None,
        env_path: str | Path | None = None,
    ) -> None:
        super().__init__()
        self.animation_level = "none"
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
        self._state = "stopped"
        self._stopping = False
        self._last_counts = {"events": 0, "alerts": 0}
        self._last_alert_count = 0
        self._alerts_initialized = False
        self._last_event_count = 0
        self._events_initialized = False
        self._preview_process: asyncio.subprocess.Process | None = None
        self._preview_task: asyncio.Task[None] | None = None
        self._preview_count = 0
        self._preview_paused = False
        self._packet_filter = ""
        self._review_client: LLMClient | None = None
        self._flow_aggregator = FlowAggregator()
        self._review_busy = False
        self._review_count = 0
        self._traffic: deque[dict[str, Any]] = deque(maxlen=20_000)
        self._last_review_analysis: LLMAnalysis | None = None
        self._last_review_flows: list[dict[str, Any]] = []
        self._feedback_count = 0
        # Cached widget references so timer callbacks keep working while a modal
        # (e.g. the packet filter popup) temporarily unmounts the main screen.
        self._alerts_table: DataTable | None = None
        self._packets_table: DataTable | None = None
        self._review_table: DataTable | None = None
        self._review_detail: Static | None = None
        self._traffic_report: Static | None = None
        self._log_view: RichLog | None = None
        self._top_left: Static | None = None
        self._top_right: Static | None = None

    # -- composition -------------------------------------------------------
    def compose(self) -> ComposeResult:
        with Horizontal(id="top-bar"):
            yield Static("", id="top-left")
            yield Static("", id="top-right")
        with TabbedContent(initial="tab-packets", id="tabs"):
            with TabPane("Threats", id="tab-dashboard"):
                yield DataTable(id="alerts-table", show_cursor=False)

            with TabPane("Packets", id="tab-packets"):
                yield Static("", id="preview-status", classes="hint")
                yield DataTable(id="packets-table", show_cursor=False)

            with TabPane("Review", id="tab-review"):
                yield Static("", id="review-status", classes="hint")
                yield DataTable(id="review-table", show_cursor=False)
                yield Static("", id="review-detail")

            with TabPane("Traffic", id="tab-traffic"), VerticalScroll():
                yield Static("", id="traffic-report")

            with TabPane("Configuration", id="tab-config"), TabbedContent(
                initial="cfg-provider", id="config-tabs"
            ):
                    with TabPane("API", id="cfg-provider"), VerticalScroll(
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

            with TabPane("Logs", id="tab-logs"):
                yield RichLog(id="log-view", markup=False, wrap=True)

        with Horizontal(id="bottom-bar"):
            yield Static(
                "F5 Start  F6 Stop  F7 Restart  ^S Save  Q Quit",
                id="key-hints",
            )
            yield Horizontal(id="bottom-actions")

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
        yield Static("", id="provider-check")

    def _interface_options(self) -> list[tuple[str, str]]:
        options: list[tuple[str, str]] = []
        for info in list_interfaces():
            addresses = ", ".join(info.addresses) or "no address"
            label = f"{info.name} · {addresses}"
            if info.is_usb:
                label += f" · USB: {info.usb_name}"
            if info.is_default:
                label += " · default"
            options.append((label, info.name))
        return options

    def _interface_summary(self) -> str:
        options = self._interface_options()
        if not options:
            return "No network interfaces detected."
        return "Detected: " + " | ".join(label for label, _ in options)

    def _capture_form(self) -> Iterable[Any]:
        options = self._interface_options()
        detected = {value for _, value in options}
        yield Label("Capture", classes="section-title")
        yield Label("Interface")
        yield Select(
            options,
            value=self.config.capture.interface
            if self.config.capture.interface in detected
            else Select.BLANK,
            prompt="Select an interface",
            allow_blank=True,
            id="capture-interface",
        )
        yield Static(self._interface_summary(), id="capture-detected", classes="hint")
        yield Label("BPF filter (blank disables it)")
        yield Input(value=self.config.capture.bpf_filter, id="capture-bpf")
        if "wifi_deauth" in self.config.detection.enabled:
            yield Static(
                "Wi-Fi deauth detection requires a monitor-mode interface and "
                "a BPF filter that allows 802.11 management frames, or an empty filter.",
                classes="hint",
            )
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
    async def on_mount(self) -> None:
        self.register_theme(OLED_THEME)
        self._apply_textual_theme(self.config.ui.theme.value)
        alerts = self.query_one("#alerts-table", DataTable)
        alerts.add_columns("Time", "Severity", "Detector", "Source", "Destination", "Summary")
        alerts.cursor_type = "none"
        alerts.can_focus = False
        self._alerts_table = alerts
        packets = self.query_one("#packets-table", DataTable)
        packets.add_columns("Time", "Proto", "Source", "Destination", "Bytes", "Info")
        packets.cursor_type = "none"
        packets.can_focus = False
        self._packets_table = packets
        reviews = self.query_one("#review-table", DataTable)
        reviews.add_column("Time", width=8)
        reviews.add_column("Severity", width=8)
        reviews.add_column("Conf", width=5)
        reviews.add_column("Summary", width=38)
        reviews.add_column("Packets", width=45)
        reviews.cursor_type = "none"
        reviews.can_focus = False
        self._review_table = reviews
        self._review_detail = self.query_one("#review-detail", Static)
        self._traffic_report = self.query_one("#traffic-report", Static)
        self._log_view = self.query_one("#log-view", RichLog)
        self._top_left = self.query_one("#top-left", Static)
        self._top_right = self.query_one("#top-right", Static)
        self._sync_provider_fields(self.config.secrets.llm_provider)
        self._refresh_review_client()
        self.set_interval(5.0, self._review_tick)
        self._refresh_dashboard()
        self.set_interval(2.0, self._refresh_dashboard)
        self._refresh_traffic()
        self.set_interval(2.0, self._refresh_traffic)
        if self.config_missing:
            self.notify(
                "No configuration found; defaults loaded. Review Configuration and save.",
                severity="warning",
                timeout=8,
            )
            self.query_one("#tabs", TabbedContent).active = "tab-config"
        else:
            if "wifi_deauth" in self.config.detection.enabled:
                bpf = self.config.capture.bpf_filter.lower()
                if bpf and "wlan" not in bpf and "802.11" not in bpf:
                    self.notify(
                        "Wi-Fi deauth detection needs a monitor-mode interface and "
                        "a WLAN/empty BPF filter.",
                        severity="warning",
                        timeout=12,
                    )
            self._warn_if_managed_wifi(timeout=15)
            # Start the raw packet preview automatically so the first screen
            # shows real tshark data instead of an empty table.
            self.set_timer(0.4, lambda: self.run_worker(self.action_start_preview()))
        await self._rebuild_bottom_actions(
            self.query_one("#tabs", TabbedContent).active
        )

    def _action_specs(
        self, tab_id: str, config_tab_id: str | None = None
    ) -> list[tuple[str, str]]:
        if tab_id == "tab-packets":
            return [
                ("Start", "start-preview"),
                ("Stop", "stop-preview"),
                ("Pause", "pause-preview"),
                ("Filter", "filter-packets"),
                ("Clear", "clear-packets"),
            ]
        if tab_id == "tab-review":
            return [
                ("Review", "review-now"),
                ("Clear", "clear-review"),
                ("TP", "review-tp"),
                ("FP", "review-fp"),
            ]
        if tab_id == "tab-dashboard":
            return [
                ("Start", "start"),
                ("Stop", "stop"),
                ("Restart", "restart"),
                ("Check", "validate"),
                ("Clear", "clear-threats"),
            ]
        if tab_id == "tab-config":
            specs = [
                ("Save", "save-config"),
                ("Load", "reload-config"),
                ("Check", "validate-config"),
            ]
            if config_tab_id == "cfg-provider":
                specs.extend(
                    [
                        ("Def", "provider-defaults"),
                        ("Test", "test-provider"),
                        ("All", "test-all-providers"),
                    ]
                )
            elif config_tab_id == "cfg-capture":
                specs.append(("Scan", "rescan-interfaces"))
                specs.append(("Monitor", "toggle-monitor"))
            return specs
        if tab_id == "tab-logs":
            return [("Clear", "clear-log")]
        return [
            ("Start", "start"),
            ("Stop", "stop"),
            ("Restart", "restart"),
            ("Check", "validate"),
        ]

    def _set_action_disabled(self, button_id: str, disabled: bool) -> None:
        for widget in self.query(f"#{button_id}"):
            if isinstance(widget, Button):
                widget.disabled = disabled

    def _sync_action_states(self) -> None:
        running = self._state == "running"
        self._set_action_disabled("start", running)
        self._set_action_disabled("stop", not running)
        self._set_action_disabled("restart", not running)
        feedback_disabled = self._last_review_analysis is None
        self._set_action_disabled("review-tp", feedback_disabled)
        self._set_action_disabled("review-fp", feedback_disabled)

    async def _rebuild_bottom_actions(
        self, tab_id: str, config_tab_id: str | None = None
    ) -> None:
        if config_tab_id is None and tab_id == "tab-config":
            with contextlib.suppress(Exception):
                config_tab_id = self.query_one("#config-tabs", TabbedContent).active
        container = self.query_one("#bottom-actions", Horizontal)
        await container.remove_children()
        specs = self._action_specs(tab_id, config_tab_id)
        await container.mount(*[Button(label, id=action) for label, action in specs])
        self._sync_action_states()

    async def on_tabbed_content_tab_activated(
        self, event: TabbedContent.TabActivated
    ) -> None:
        if not self.is_running:
            return
        pane_id = event.pane.id or ""
        if event.tabbed_content.id == "tabs":
            config_tab = None
            if pane_id == "tab-config":
                config_tab = self.query_one("#config-tabs", TabbedContent).active
            await self._rebuild_bottom_actions(pane_id, config_tab)
        elif (
            event.tabbed_content.id == "config-tabs"
            and self.query_one("#tabs", TabbedContent).active == "tab-config"
        ):
            await self._rebuild_bottom_actions("tab-config", pane_id)

    async def on_unmount(self) -> None:
        if self._review_client is not None:
            with contextlib.suppress(Exception):
                self._review_client.close()
            self._review_client = None
        preview = self._preview_process
        if preview is not None and preview.returncode is None:
            preview.terminate()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(preview.wait(), timeout=3)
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

    def action_show_packets(self) -> None:
        self.query_one("#tabs", TabbedContent).active = "tab-packets"

    def action_show_review(self) -> None:
        self.query_one("#tabs", TabbedContent).active = "tab-review"

    def action_show_config(self) -> None:
        self.query_one("#tabs", TabbedContent).active = "tab-config"

    def action_show_traffic(self) -> None:
        self.query_one("#tabs", TabbedContent).active = "tab-traffic"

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

        permission_problem = capture_permission_problem()
        if permission_problem:
            self._state = "error"
            self.query_one("#log-view", RichLog).write(permission_problem)
            self.notify(permission_problem, severity="error", timeout=15)
            self._refresh_status()
            return

        self._warn_if_managed_wifi(timeout=15)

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
        self._stopping = False
        self._state = "running"
        self._output_task = asyncio.create_task(self._pump_output(process))
        self._watch_task = asyncio.create_task(self._watch_process(process))
        self.notify("Monitor started.")
        self._refresh_status()

    async def action_start_preview(self) -> None:
        if self._preview_process is not None and self._preview_process.returncode is None:
            self.notify("The packet preview is already running.")
            return
        problem = capture_permission_problem()
        if problem:
            self.notify(problem, severity="error", timeout=15)
            self._set_preview_status("preview blocked: capture permission")
            return

        command = build_tshark_command(
            interface=self.config.capture.interface,
            bpf_filter=self.config.capture.bpf_filter,
        )
        try:
            process = await asyncio.create_subprocess_exec(
                *command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                cwd=str(project_root()),
                env=os.environ.copy(),
            )
        except OSError as exc:
            self.notify(f"Could not start the packet preview: {exc}", severity="error")
            return

        self._preview_process = process
        self._preview_count = 0
        self._preview_paused = False
        self.query_one("#pause-preview", Button).label = "Pause"
        self.query_one("#packets-table", DataTable).clear(columns=False)
        self._set_preview_status(f"preview: {self.config.capture.interface}")
        self._preview_task = asyncio.create_task(self._pump_packet_preview(process))
        self.notify("Live tshark packet preview started.")

    async def action_stop_preview(self) -> None:
        process = self._preview_process
        if process is None or process.returncode is not None:
            self._set_preview_status("preview stopped")
            return
        process.terminate()
        try:
            await asyncio.wait_for(process.wait(), timeout=5)
        except TimeoutError:
            process.kill()
            await process.wait()
        self._preview_process = None
        self._set_preview_status("preview stopped")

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
        elif button == "save-config":
            self._save_config()
        elif button == "reload-config":
            self._reload_config()
        elif button == "provider-defaults":
            self._use_provider_defaults()
        elif button == "test-provider":
            await self._test_provider()
        elif button == "test-all-providers":
            await self._test_all_providers()
        elif button == "rescan-interfaces":
            self._rescan_interfaces()
        elif button == "toggle-monitor":
            self._toggle_monitor_mode()
        elif button == "start-preview":
            await self.action_start_preview()
        elif button == "stop-preview":
            await self.action_stop_preview()
        elif button == "pause-preview":
            self._preview_paused = not self._preview_paused
            event.button.label = "Resume" if self._preview_paused else "Pause"
            state = "paused (capture continues)" if self._preview_paused else "running"
            self._set_preview_status(f"preview {state}")
        elif button == "clear-packets":
            self.query_one("#packets-table", DataTable).clear(columns=False)
            self._preview_count = 0
            self._set_preview_status("preview cleared")
        elif button == "filter-packets":
            self._open_packet_filter()
        elif button == "clear-threats":
            self._clear_threats()
        elif button == "review-now":
            self._review_tick()
        elif button == "clear-review":
            self.query_one("#review-table", DataTable).clear(columns=False)
            self.query_one("#review-detail", Static).update("")
            self._review_count = 0
            self._last_review_analysis = None
            self._last_review_flows = []
            self._set_action_disabled("review-tp", True)
            self._set_action_disabled("review-fp", True)
            self._set_review_status("LLM review log cleared")
        elif button == "review-tp":
            self._save_review_feedback("true_positive")
        elif button == "review-fp":
            self._save_review_feedback("false_positive")
        elif button == "clear-log":
            self.query_one("#log-view", RichLog).clear()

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

    def _rescan_interfaces(self) -> None:
        select = self.query_one("#capture-interface", Select)
        current = select.value
        options = self._interface_options()
        select.set_options(options)
        if isinstance(current, str) and any(value == current for _, value in options):
            select.value = current
        self.query_one("#capture-detected", Static).update(self._interface_summary())
        self.notify("Adapter list refreshed.")

    def _toggle_monitor_mode(self) -> None:
        iface = self.config.capture.interface
        info = interface_wireless_info(iface)
        if not info["wireless"]:
            self.notify(f"{iface} is not a wireless interface.", severity="error", timeout=8)
            return
        enable = not info["monitor_mode"]

        def done(result: str | None) -> None:
            if result is not None:
                self.run_worker(self._apply_monitor_mode(iface, enable))

        self.push_screen(MonitorModeScreen(iface, enable=enable), done)

    async def _apply_monitor_mode(self, iface: str, enable: bool) -> None:
        verb = "Enabling" if enable else "Disabling"
        self.notify(f"{verb} monitor mode on {iface}...")
        ok, message = await asyncio.to_thread(set_monitor_mode, iface, enable=enable)
        if ok:
            self.notify(message, timeout=10)
            if enable:
                self.notify(
                    "Monitor mode enabled — set the Capture BPF filter to 'wlan' "
                    "or empty so 802.11 frames (deauth, probes) are captured.",
                    severity="warning",
                    timeout=15,
                )
                await self._choose_monitor_channel(iface)
        else:
            self.notify(message, severity="error", timeout=15)
            flag = "" if enable else " --off"
            self.notify(
                f"Run manually: sudo netsentinel monitor-mode {iface}{flag}",
                severity="warning",
                timeout=15,
            )
        self._rescan_interfaces()

    async def _choose_monitor_channel(self, iface: str) -> None:
        aps, error = await asyncio.to_thread(scan_access_points, iface)
        if error:
            self.notify(f"Could not scan networks: {error}", severity="error", timeout=15)
            self.notify(
                f"Lock the channel manually: sudo iw dev {iface} set channel <N>",
                severity="warning",
                timeout=15,
            )
            return
        if not aps:
            self.notify("No networks found on any channel.", severity="warning", timeout=10)
            return

        def done(channel: str | None) -> None:
            if channel is not None:
                self.run_worker(self._lock_channel(iface, int(channel)))

        self.push_screen(APSelectScreen(iface, aps), done)

    async def _lock_channel(self, iface: str, channel: int) -> None:
        ok, message = await asyncio.to_thread(set_channel, iface, channel)
        if ok:
            self.notify(message, timeout=10)
        else:
            self.notify(message, severity="error", timeout=15)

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
            "interface": self._select("capture-interface"),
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
        self._refresh_review_client()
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
        self._refresh_review_client()
        self.notify("Configuration reloaded. Reopen the app to reset every field.")
        self._refresh_dashboard()

    async def _test_all_providers(self) -> None:
        if not self._save_config(notify=False):
            return
        self.query_one("#provider-check", Static).update("Checking every provider...")
        results = await asyncio.to_thread(check_all_providers, self.config)
        output = Text()
        for result in results:
            style = "green" if result.ok else ("yellow" if not result.configured else "red")
            output.append(f"{result.label}: ", style="bold")
            output.append(result.status.upper(), style=style)
            output.append(f" — {result.detail}\n", style="dim")
        self.query_one("#provider-check", Static).update(output)
        self.notify("Provider checks complete.")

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
        self.refresh()

    def _refresh_dashboard(self) -> None:
        if not self.is_running:
            return
        db_path = resolve_storage_path(self.config.storage.db_path)
        events = 0
        detector_alerts = 0
        review_findings = 0
        rows: list[dict[str, Any]] = []
        event_rows: list[dict[str, Any]] = []
        loaded = False
        try:
            db = Database(db_path)
            try:
                events = db.count_events()
                detector_alerts = db.count_alerts()
                review_findings = db.count_review_findings()
                rows = db.recent_findings(30)
                event_rows = db.recent_events(5)
                loaded = True
            finally:
                db.close()
        except Exception:
            pass
        if not loaded:
            return
        self._last_counts = {
            "events": events,
            "alerts": detector_alerts + review_findings,
        }

        new_alert = (
            self._alerts_initialized
            and detector_alerts > self._last_alert_count
            and rows
        )
        new_event = self._events_initialized and events > self._last_event_count and event_rows
        if new_alert:
            self._announce_alert(rows[0])
        elif new_event:
            self._announce_event(event_rows[0])
        self._alerts_initialized = True
        self._last_alert_count = detector_alerts
        self._events_initialized = True
        self._last_event_count = events

        table = self._alerts_table
        if table is None:
            return
        table.clear(columns=False)
        for row in rows:
            table.add_row(*self._row_cells(row))
        self._refresh_status()

    @staticmethod
    def _human_bytes(value: float) -> str:
        for unit in ("B", "KB", "MB", "GB", "TB"):
            if abs(value) < 1024 or unit == "TB":
                return f"{int(value)} B" if unit == "B" else f"{value:.1f} {unit}"
            value /= 1024
        return f"{value:.1f} TB"

    def _traffic_table(
        self, title: str, columns: list[str], rows: list[tuple[Any, ...]]
    ) -> Table:
        table = Table(
            title=title,
            box=None,
            expand=True,
            show_edge=False,
            pad_edge=False,
            title_style="bold #00e5ff",
            header_style="#00e5ff",
        )
        for column in columns:
            table.add_column(column, overflow="fold")
        if rows:
            for row in rows:
                table.add_row(*(Text(str(value)) for value in row))
        else:
            table.add_row(*(Text("none", style="dim") for _ in columns))
        return table

    def _render_traffic(self, snapshot: TrafficSnapshot) -> Any:
        if snapshot.packet_count == 0:
            return Text(
                "Waiting for packets...\n"
                "Traffic analytics activate automatically with the live capture.",
                style="dim",
            )
        overview = Text()
        overview.append("last 120s   ", style="dim")
        overview.append(f"{snapshot.packet_count} packets", style="bold")
        overview.append("   ")
        overview.append(self._human_bytes(snapshot.byte_count), style="bold")
        overview.append("   ")
        overview.append(f"{snapshot.packets_per_second:.0f} pkt/s", style="bold #00e5ff")
        overview.append("   ")
        overview.append(f"{self._human_bytes(snapshot.bytes_per_second)}/s", style="bold #00e5ff")
        overview.append("   ")
        overview.append(f"{snapshot.flow_count} flows", style="bold")
        overview.append("   ")
        overview.append(f"{snapshot.dns_per_second:.1f} DNS/s", style="bold")
        overview.append("   ")
        overview.append(f"{snapshot.external_hosts} external", style="bold")

        talkers = self._traffic_table(
            "Top talkers",
            ["Host", "Packets", "Bytes", "Share"],
            [
                (
                    item["host"],
                    item["packets"],
                    self._human_bytes(item["bytes"]),
                    f"{item['share'] * 100:.1f}%",
                )
                for item in snapshot.top_talkers
            ],
        )
        protocols = self._traffic_table(
            "Protocols",
            ["Protocol", "Packets", "Bytes", "Share"],
            [
                (
                    item["protocol"],
                    item["packets"],
                    self._human_bytes(item["bytes"]),
                    f"{item['share'] * 100:.1f}%",
                )
                for item in snapshot.protocols
            ],
        )
        external = self._traffic_table(
            "External destinations",
            ["Host", "Ports", "Packets", "Bytes"],
            [
                (
                    item["host"],
                    ", ".join(str(port) for port in item["ports"]) or "-",
                    item["packets"],
                    self._human_bytes(item["bytes"]),
                )
                for item in snapshot.external_destinations
            ],
        )
        beacons = self._traffic_table(
            "Beaconing candidates",
            ["Flow", "Frames", "Interval", "Jitter"],
            [
                (
                    item["flow"],
                    item["frames"],
                    f"{item['interval_seconds']:.1f}s",
                    f"{item['jitter']:.0%}",
                )
                for item in snapshot.beacons
            ],
        )
        asymmetry = self._traffic_table(
            "Asymmetry",
            ["Flow", "Direction", "Up", "Down", "Ratio"],
            [
                (
                    item["flow"],
                    item["direction"],
                    self._human_bytes(item["up_bytes"]),
                    self._human_bytes(item["down_bytes"]),
                    f"{item['ratio']:.1f}x",
                )
                for item in snapshot.asymmetry
            ],
        )
        return Group(overview, talkers, protocols, external, beacons, asymmetry)

    def _refresh_traffic(self) -> None:
        if not self.is_running:
            return
        cutoff = time.time() - 120
        while self._traffic and float(self._traffic[0].get("timestamp") or 0) < cutoff:
            self._traffic.popleft()
        snapshot = analyze_traffic(list(self._traffic), window_seconds=120)
        if self._traffic_report is not None:
            self._traffic_report.update(self._render_traffic(snapshot))

    def _announce_alert(self, row: dict[str, Any]) -> None:
        severity = str(row.get("final_severity", "")).upper()
        summary = str(row.get("summary", ""))
        detector = str(row.get("detector", ""))
        src = str(row.get("src_ip") or "-")
        dst = str(row.get("dst_ip") or "-")
        level: Literal["warning", "error"] = (
            "error" if severity in {"HIGH", "CRITICAL"} else "warning"
        )
        self.bell()
        self.notify(
            f"{severity} {detector} {src} -> {dst}: {summary}",
            severity=level,
            timeout=10,
        )

    def _announce_event(self, row: dict[str, Any]) -> None:
        severity = str(row.get("severity_hint", "")).upper()
        detector = str(row.get("detector", ""))
        src = str(row.get("src_ip") or "-")
        dst = str(row.get("dst_ip") or "-")
        features = row.get("raw_features") or {}
        detail = ", ".join(
            f"{key}={value}"
            for key, value in features.items()
            if key != "rule" and not isinstance(value, (dict, list))
        )
        level: Literal["warning", "error"] = (
            "error" if severity in {"HIGH", "CRITICAL"} else "warning"
        )
        self.bell()
        self.notify(
            f"{severity} {detector} {src} -> {dst}: {detail or 'event recorded'}",
            severity=level,
            timeout=8,
        )

    @staticmethod
    def _local_time(value: Any) -> str:
        if isinstance(value, datetime):
            parsed = value
        else:
            text = str(value or "")
            try:
                parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
            except ValueError:
                return text[11:19] if len(text) >= 19 else text
        if parsed.tzinfo is not None:
            parsed = parsed.astimezone()
        return parsed.strftime("%H:%M:%S")

    def _row_cells(self, row: dict[str, Any]) -> tuple[Text, ...]:
        timestamp = self._local_time(row.get("created_at"))
        severity = str(row.get("final_severity", "")).upper()
        summary = str(row.get("summary", ""))
        if len(summary) > 90:
            summary = summary[:87] + "..."
        style = SEVERITY_ROW_STYLES.get(severity, "")
        detector = str(row.get("detector", ""))
        if row.get("kind") == "review":
            detector = "llm-review"
        values = (
            timestamp,
            severity,
            detector,
            str(row.get("src_ip") or "-"),
            str(row.get("dst_ip") or "-"),
            summary,
        )
        return tuple(Text(value, style=style) for value in values)

    def _refresh_status(self) -> None:
        if not self.is_running:
            return
        state = self._state.upper()
        color = {"RUNNING": "green", "STOPPED": "yellow", "ERROR": "red"}.get(state, "white")
        provider = self.config.secrets.llm_provider.value
        model = self.config.secrets.provider_settings()[2]
        iface = self.config.capture.interface
        separator = "  [dim]·[/dim]  "
        left = f"[bold {color}]● {state}[/]"
        alert_count = self._last_counts["alerts"]
        alert_value = f"[bold red]{alert_count}[/]" if alert_count else "[bold]0[/bold]"
        right = separator.join(
            [
                f"[bold]{provider}[/bold] / {model}",
                f"iface [bold]{iface}[/bold]",
                f"events [bold]{self._last_counts['events']}[/bold]",
                f"alerts {alert_value}",
            ]
        )
        if self._top_left is not None:
            self._top_left.update(left)
        if self._top_right is not None:
            self._top_right.update(right)

        self._sync_action_states()

    def _set_preview_status(self, text: str) -> None:
        if not self.is_running:
            return
        with contextlib.suppress(Exception):
            self.query_one("#preview-status", Static).update(text)

    def _warn_if_managed_wifi(self, *, timeout: int = 12) -> None:
        """Warn when the capture interface cannot see other hosts' traffic.

        A Wi-Fi adapter in managed mode only delivers its own unicast traffic
        plus broadcasts (ARP/DHCP). Detectors therefore only "see what you do"
        unless the interface is put into monitor mode or a wired/mirrored
        interface is used.
        """

        iface = self.config.capture.interface
        info = interface_wireless_info(iface)
        if info["wireless"] and not info["monitor_mode"]:
            self.notify(
                f"{iface} is a managed-mode Wi-Fi adapter, so you will only see "
                "your own traffic plus broadcasts (e.g. ARP). To watch other "
                "devices, put it into monitor mode (airmon-ng/iw) or capture on "
                "a wired/mirrored interface.",
                severity="warning",
                timeout=timeout,
            )

    def _set_review_status(self, text: str) -> None:
        if not self.is_running:
            return
        with contextlib.suppress(Exception):
            self.query_one("#review-status", Static).update(text)

    def _refresh_review_client(self) -> None:
        if self._review_client is not None:
            with contextlib.suppress(Exception):
                self._review_client.close()
            self._review_client = None
        if not self.config.llm.enabled:
            self._set_review_status("LLM review disabled in configuration")
            return
        try:
            self._review_client = build_llm_client(self.config)
        except NetSentinelError as exc:
            self._set_review_status(f"LLM review unavailable: {exc}")
            return
        if self._review_client is None:
            self._set_review_status("LLM review disabled")
            return
        provider = self.config.secrets.llm_provider.value
        model = self.config.secrets.provider_settings()[2]
        self._set_review_status(f"LLM review every 5s · {provider}/{model}")

    def _review_tick(self) -> None:
        if self._review_client is None:
            self._flow_aggregator.take()
            return
        if self._review_busy:
            return
        flows, top_score = self._flow_aggregator.take()
        if not flows:
            self._set_review_status("LLM review · no flagged flows (no token spend)")
            return
        if top_score < FLOW_REVIEW_THRESHOLD:
            self._set_review_status(
                f"LLM review · pre-filter clean · {len(flows)} flows · no token spend"
            )
            return
        self._review_busy = True
        self._set_review_status(
            f"LLM review · analyzing {len(flows)} scored flows (max score {top_score})..."
        )
        self.run_worker(self._review_batch(flows, top_score))

    async def _review_batch(self, flows: list[dict[str, Any]], top_score: int) -> None:
        client = self._review_client
        if client is None:
            self._review_busy = False
            return
        event = Event(
            detector=PACKET_REVIEW_DETECTOR,
            severity_hint=Severity.LOW,
            raw_features={
                "window_seconds": 5.0,
                "flow_count": len(flows),
                "max_score": top_score,
                "flows": flows,
            },
        )
        try:
            analysis = await asyncio.to_thread(client.analyze, event)
        except Exception as exc:
            self._set_review_status(f"LLM review error: {type(exc).__name__}")
            return
        finally:
            self._review_busy = False
        if self._is_suspicious(analysis):
            self._add_review_row(analysis, flows)
        else:
            stamp = time.strftime("%H:%M:%S")
            self._set_review_status(
                f"LLM review clean · {len(flows)} flows · max score {top_score} · {stamp}"
            )

    @staticmethod
    def _is_suspicious(analysis: LLMAnalysis) -> bool:
        summary = analysis.summary.lower()
        if any(
            phrase in summary
            for phrase in (
                "no suspicious",
                "nothing suspicious",
                "not suspicious",
                "no evidence",
            )
        ):
            return False
        if not analysis.evidence or analysis.confidence < 0.5:
            return False
        return (
            severity_rank(analysis.severity) >= severity_rank(Severity.MEDIUM)
            or analysis.confidence >= 0.7
        )

    def _add_review_row(
        self, analysis: LLMAnalysis, flows: list[dict[str, Any]]
    ) -> None:
        stamp = time.strftime("%H:%M:%S")
        severity = analysis.severity.value.upper()
        style = SEVERITY_ROW_STYLES.get(severity, "")
        flow_bits: list[str] = []
        for flow in flows[:6]:
            flow_bits.append(
                f"{flow.get('src_ip')}:{flow.get('src_port')} -> "
                f"{flow.get('dst_ip')}:{flow.get('dst_port')} "
                f"{flow.get('protocol')} {flow.get('packets')}pkt/"
                f"{flow.get('bytes')}B score {flow.get('score')}"
            )
        packets = " | ".join(flow_bits)
        if len(packets) > 500:
            packets = packets[:497] + "..."
        table = self._review_table
        if table is None:
            return
        values = (
            stamp,
            severity,
            f"{analysis.confidence:.0%}",
            analysis.summary,
            packets,
        )
        table.add_row(*(Text(value, style=style) for value in values))
        table.scroll_end(animate=False)

        detail = Text()
        detail.append(f"{severity} · {analysis.confidence:.0%}\n", style=style)
        detail.append(f"{analysis.summary}\n")
        if analysis.evidence:
            detail.append(
                "Evidence: " + " | ".join(analysis.evidence[:3]) + "\n",
                style="dim",
            )
        detail.append("Flows:\n", style="bold")
        for flow in flows[:6]:
            detail.append(
                f"  score {flow.get('score')} · {flow.get('src_ip')}:{flow.get('src_port')} "
                f"-> {flow.get('dst_ip')}:{flow.get('dst_port')} "
                f"{flow.get('protocol')} · {flow.get('packets')} pkts / "
                f"{flow.get('bytes')} B\n"
            )
            if flow.get("reasons"):
                detail.append(
                    "    reasons: " + "; ".join(flow["reasons"]) + "\n",
                    style="dim",
                )
            for sample in list(flow.get("samples") or [])[:2]:
                detail.append(
                    f"    {sample.get('time')} {sample.get('src')} -> "
                    f"{sample.get('dst')} {sample.get('protocol')} "
                    f"{str(sample.get('info', ''))[:90]}\n",
                    style="dim",
                )
        if analysis.recommended_action:
            detail.append("Action: " + analysis.recommended_action, style="dim")
        if self._review_detail is not None:
            self._review_detail.update(detail)
        self._last_review_analysis = analysis
        self._last_review_flows = flows
        self._set_action_disabled("review-tp", False)
        self._set_action_disabled("review-fp", False)
        self._review_count += 1
        level: Literal["warning", "error"] = (
            "error" if severity in {"HIGH", "CRITICAL"} else "warning"
        )
        self.bell()
        self.notify(
            f"LLM REVIEW [{severity}] {analysis.summary}",
            severity=level,
            timeout=12,
        )
        self._set_review_status(
            f"LLM review · {self._review_count} suspicious · last {stamp}"
        )
        self._persist_review_finding(analysis, flows)

    def _persist_review_finding(
        self, analysis: LLMAnalysis, flows: list[dict[str, Any]]
    ) -> None:
        first = flows[0] if flows else {}
        provider = self.config.secrets.llm_provider.value
        model = self.config.secrets.provider_settings()[2]
        try:
            db = Database(resolve_storage_path(self.config.storage.db_path))
            try:
                db.insert_review_finding(
                    severity=analysis.severity.value,
                    summary=analysis.summary,
                    confidence=analysis.confidence,
                    evidence=analysis.evidence,
                    flows=flows,
                    src_ip=first.get("src_ip"),
                    dst_ip=first.get("dst_ip"),
                    provider=provider,
                    model=model,
                )
            finally:
                db.close()
        except Exception as exc:
            self.notify(
                f"Could not persist the review finding: {exc}",
                severity="warning",
                timeout=6,
            )
            return
        self._refresh_dashboard()

    def _save_review_feedback(self, verdict: str) -> None:
        analysis = self._last_review_analysis
        if analysis is None:
            self.notify("No suspicious review selected yet.", severity="warning")
            return
        provider = self.config.secrets.llm_provider.value
        model = self.config.secrets.provider_settings()[2]
        try:
            db = Database(resolve_storage_path(self.config.storage.db_path))
            try:
                db.insert_review_feedback(
                    verdict=verdict,
                    severity=analysis.severity.value,
                    summary=analysis.summary,
                    flows=self._last_review_flows,
                    provider=provider,
                    model=model,
                )
            finally:
                db.close()
        except Exception as exc:
            self.notify(f"Could not save feedback: {exc}", severity="error")
            return
        self._feedback_count += 1
        label = "true positive" if verdict == "true_positive" else "false positive"
        self.notify(f"Recorded {label}.")
        self._set_review_status(
            f"LLM review · {self._review_count} suspicious · "
            f"{self._feedback_count} feedback labels"
        )

    def _packet_summary(self, packet: Any) -> dict[str, Any]:
        source = str(packet.src_ip or "-")
        destination = str(packet.dst_ip or "-")
        if packet.src_port is not None:
            source += f":{packet.src_port}"
        if packet.dst_port is not None:
            destination += f":{packet.dst_port}"
        return {
            "time": time.strftime("%H:%M:%S", time.localtime(packet.timestamp)),
            "src": source,
            "dst": destination,
            "src_ip": packet.src_ip,
            "dst_ip": packet.dst_ip,
            "src_port": packet.src_port,
            "dst_port": packet.dst_port,
            "src_mac": packet.src_mac,
            "protocol": packet.protocol or "?",
            "length": packet.length,
            "tcp_flags": packet.tcp_flags,
            "dns_query": packet.dns_query,
            "dns_query_type": packet.dns_query_type,
            "wlan_subtype": packet.wlan_subtype,
            "wlan_src": packet.wlan_src,
            "wlan_dst": packet.wlan_dst,
            "wlan_bssid": packet.wlan_bssid,
            "wlan_reason": packet.wlan_reason,
            "http_method": packet.http_method,
            "http_uri": packet.http_uri,
            "http_user_agent": packet.http_user_agent,
            "http_status": packet.http_status,
            "http_auth": packet.http_auth,
            "info": str(packet.info or "")[:200],
        }

    def _packet_cells(self, packet: Any) -> tuple[Text, ...]:
        timestamp = time.strftime("%H:%M:%S", time.localtime(packet.timestamp))
        source = str(packet.src_ip or "-")
        destination = str(packet.dst_ip or "-")
        if packet.src_port is not None:
            source += f":{packet.src_port}"
        if packet.dst_port is not None:
            destination += f":{packet.dst_port}"
        info = str(packet.info or "")
        if len(info) > 100:
            info = info[:97] + "..."
        return (
            Text(timestamp),
            Text(str(packet.protocol or "?")),
            Text(source),
            Text(destination),
            Text(str(packet.length or "-")),
            Text(info),
        )

    def _packet_matches_filter(self, packet: Any) -> bool:
        needle = self._packet_filter.lower()
        if not needle:
            return True
        haystack = " ".join(
            str(value or "")
            for value in (
                packet.src_ip,
                packet.dst_ip,
                packet.src_port,
                packet.dst_port,
                packet.src_mac,
                packet.protocol,
                packet.info,
                packet.http_method,
                packet.http_uri,
                packet.http_user_agent,
                packet.dns_query,
            )
        ).lower()
        return needle in haystack

    def _open_packet_filter(self) -> None:
        def done(result: str | None) -> None:
            if result is None:
                return
            self._packet_filter = result
            if result:
                self._set_preview_status(
                    f"preview filtered · matching {result!r} · "
                    f"{self._preview_count} packets"
                )
            else:
                self._set_preview_status(
                    f"preview: {self.config.capture.interface} · "
                    f"{self._preview_count} packets"
                )

        self.push_screen(PacketFilterScreen(self._packet_filter), done)

    def _clear_threats(self) -> None:
        db = Database(resolve_storage_path(self.config.storage.db_path))
        try:
            alerts = db.clear_alerts()
            findings = db.clear_review_findings()
        finally:
            db.close()
        self._last_alert_count = 0
        self._alerts_initialized = False
        self._refresh_dashboard()
        self.notify(
            f"Cleared {alerts} alert(s) and {findings} review finding(s).",
            timeout=5,
        )

    async def _pump_packet_preview(self, process: asyncio.subprocess.Process) -> None:
        if process.stdout is None:
            return
        table = self._packets_table
        log = self._log_view
        while True:
            line = await process.stdout.readline()
            if not line:
                break
            text = line.decode(errors="replace").strip()
            if not text:
                continue
            try:
                payload = json.loads(text)
            except json.JSONDecodeError:
                if log is not None:
                    log.write(text)
                continue
            packet = parse_ek_packet(payload)
            if packet is None:
                continue
            summary = self._packet_summary(packet)
            self._flow_aggregator.add(summary)
            if table is not None and not self._preview_paused and self._packet_matches_filter(packet):
                table.add_row(*self._packet_cells(packet))
                table.scroll_end(animate=False)
            self._preview_count += 1
            if table is not None and len(table.rows) > 500:
                table.clear(columns=False)
            if self._preview_count % 10 == 0:
                self._set_preview_status(
                    f"preview: {self.config.capture.interface} · {self._preview_count} packets"
                )
        if self._preview_process is process:
            self._preview_process = None
        self._set_preview_status("preview stopped")

    async def _pump_output(self, process: asyncio.subprocess.Process) -> None:
        if process.stdout is None:
            return
        log = self._log_view
        while True:
            line = await process.stdout.readline()
            if not line:
                break
            if log is not None:
                log.write(line.decode(errors="replace").rstrip())

    async def _watch_process(self, process: asyncio.subprocess.Process) -> None:
        code = await process.wait()
        if self._process is not process:
            return
        self._process = None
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
