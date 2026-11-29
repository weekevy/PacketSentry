"""Settings-menu persistence and secret-redaction tests."""

from __future__ import annotations

import json
import stat
from pathlib import Path

import yaml

from netsentinel.config.loader import load_config, redacted_config_dict
from netsentinel.config.models import AppConfig, Secrets, UIConfig, UITheme
from netsentinel.tui import config_menu
from netsentinel.tui.config_menu import run_config_menu, save_configuration

REPO = Path(__file__).resolve().parents[1]
CONFIG = REPO / "config" / "config.yaml"


def test_redacted_config_hides_secrets() -> None:
    config = AppConfig(
        secrets=Secrets(
            openai_api_key="sk-super-secret",
            telegram_bot_token="123:token",
            discord_webhook_url="https://discord.test/secret",
        )
    )

    data = redacted_config_dict(config)
    rendered = json.dumps(data)

    assert data["secrets"]["openai_api_key"] == "set"
    assert data["secrets"]["telegram_bot_token"] == "set"
    assert data["secrets"]["discord_webhook_url"] == "set"
    assert data["secrets"]["telegram_chat_id"] == "missing"
    assert data["ui"]["theme"] == "default"
    assert "sk-super-secret" not in rendered
    assert "123:token" not in rendered
    assert "discord.test" not in rendered


def test_save_configuration_round_trips_theme(tmp_path: Path) -> None:
    config = AppConfig(ui=UIConfig(theme=UITheme.CYBER))
    config_path = tmp_path / "config" / "config.yaml"
    env_path = tmp_path / ".env"

    written_config, written_env = save_configuration(
        config, config_path=config_path, env_path=env_path
    )

    assert written_config == config_path
    assert written_env == env_path
    assert stat.S_IMODE(env_path.stat().st_mode) == 0o600

    reloaded = load_config(config_path, env_path)
    assert reloaded.ui.theme is UITheme.CYBER
    raw = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    assert raw["ui"]["theme"] == "cyber"
    assert "secrets" not in raw


def test_menu_switches_theme_and_saves(tmp_path: Path, monkeypatch: object) -> None:
    config_path = tmp_path / "config" / "config.yaml"
    config_path.parent.mkdir()
    config_path.write_text(CONFIG.read_text(encoding="utf-8"), encoding="utf-8")
    env_path = tmp_path / ".env"

    main_answers = iter(["Appearance / theme", "Save and exit"])

    def fake_select(prompt: str, **kwargs: object) -> object:
        class Answer:
            def ask(self) -> str:
                if "Terminal theme" in prompt:
                    return "cyber"
                return next(main_answers)

        return Answer()

    monkeypatch.setattr(config_menu, "_require_tty", lambda: None)
    monkeypatch.setattr(config_menu.questionary, "select", fake_select)

    updated = run_config_menu(config_path=config_path, env_path=env_path)

    assert updated.ui.theme is UITheme.CYBER
    assert env_path.exists()
    assert stat.S_IMODE(env_path.stat().st_mode) == 0o600

    reloaded = load_config(config_path, env_path)
    assert reloaded.ui.theme is UITheme.CYBER
    raw = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    assert raw["ui"]["theme"] == "cyber"
