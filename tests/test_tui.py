"""Textual control-center smoke tests (headless test harness)."""

from __future__ import annotations

import asyncio
from pathlib import Path

from textual.widgets import Input, Select, TabbedContent

from netsentinel.config.loader import load_config
from netsentinel.config.models import LLMProvider, UITheme
from netsentinel.tui.app import NetSentinelApp


def test_tui_mounts_switches_tabs_and_saves(tmp_path: Path) -> None:
    config_path = tmp_path / "config" / "config.yaml"
    env_path = tmp_path / ".env"

    async def scenario() -> None:
        app = NetSentinelApp(config_path=config_path, env_path=env_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            # A missing config opens the configuration tab automatically.
            assert app.query_one("#tabs", TabbedContent).active == "tab-config"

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
            app.query_one("#capture-interface", Input).value = "lo"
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
