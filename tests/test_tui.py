"""Textual control-center smoke tests (headless test harness)."""

from __future__ import annotations

import asyncio
from pathlib import Path

from textual.widgets import Input, Select, TabbedContent

from netsentinel.config.loader import load_config
from netsentinel.config.models import LLMProvider, UITheme
from netsentinel.tui.app import NetSentinelApp
from netsentinel.tui.setup_wizard import InterfaceInfo


def test_tui_mounts_switches_tabs_and_saves(tmp_path: Path) -> None:
    config_path = tmp_path / "config" / "config.yaml"
    env_path = tmp_path / ".env"

    async def scenario() -> None:
        app = NetSentinelApp(config_path=config_path, env_path=env_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            # A missing config opens the configuration tab automatically.
            assert app.query_one("#tabs", TabbedContent).active == "tab-config"
            assert app.theme == "netsentinel-oled"
            assert app.animation_level == "none"

            app.action_show_dashboard()
            await pilot.pause()
            assert app.query_one("#tabs", TabbedContent).active == "tab-dashboard"

            app.action_show_config()
            await pilot.pause()
            assert app.query_one("#tabs", TabbedContent).active == "tab-config"

            app.query_one("#llm-provider", Select).value = "anthropic"
            await pilot.pause()
            assert app.query_one("#llm-base-url", Input).value.startswith("https://api.anthropic.com")

            app.query_one("#llm-api-key", Input).value = "sk-ant-test"
            interface = app.query_one("#capture-interface", Select)
            interface.set_options([("Loopback", "lo")])
            interface.value = "lo"
            app.query_one("#ui-theme", Select).value = UITheme.CYBER.value
            await pilot.pause()
            assert app.theme == "monokai"
            assert app._save_config(notify=False) is True

    asyncio.run(scenario())

    config = load_config(config_path, env_path)
    assert config.secrets.llm_provider is LLMProvider.ANTHROPIC
    assert config.secrets.anthropic_api_key == "sk-ant-test"
    assert config.capture.interface == "lo"
    assert config.ui.theme is UITheme.CYBER
    assert env_path.exists()
    assert (env_path.stat().st_mode & 0o777) == 0o600


def test_alert_rows_use_full_row_severity_color(tmp_path: Path) -> None:
    app = NetSentinelApp(
        config_path=tmp_path / "config.yaml",
        env_path=tmp_path / ".env",
    )
    high = app._row_cells(
        {
            "created_at": "2026-11-30T12:00:00Z",
            "final_severity": "high",
            "detector": "port_scan",
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "summary": "many ports",
        }
    )
    critical = app._row_cells(
        {
            "created_at": "2026-11-30T12:00:00Z",
            "final_severity": "critical",
            "detector": "dns_tunnel",
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "summary": "tunnel",
        }
    )

    assert all(str(cell.style) == "bold red" for cell in high)
    assert all(str(cell.style) == "bold white on red" for cell in critical)


def test_interface_summary_includes_usb_adapter_names(
    tmp_path: Path, monkeypatch: object
) -> None:
    import netsentinel.tui.app as app_module

    app = NetSentinelApp(
        config_path=tmp_path / "config.yaml",
        env_path=tmp_path / ".env",
    )
    monkeypatch.setattr(
        app_module,
        "list_interfaces",
        lambda: [
            InterfaceInfo(
                "usb0",
                ("192.0.2.50/24",),
                False,
                True,
                "Realtek RTL8153 Gigabit Ethernet",
            )
        ],
    )

    summary = app._interface_summary()
    assert "usb0" in summary
    assert "USB: Realtek RTL8153 Gigabit Ethernet" in summary


def test_local_time_converts_utc_for_display(tmp_path: Path) -> None:
    from datetime import datetime

    app = NetSentinelApp(
        config_path=tmp_path / "config.yaml",
        env_path=tmp_path / ".env",
    )
    expected = (
        datetime.fromisoformat("2026-11-30T11:46:50+00:00")
        .astimezone()
        .strftime("%H:%M:%S")
    )
    assert app._local_time("2026-11-30T11:46:50Z") == expected
