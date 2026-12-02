"""Setup wizard writes a runnable configuration without touching a real TTY."""

from __future__ import annotations

import stat
from pathlib import Path

import yaml

from netsentinel.config.loader import load_config
from netsentinel.tui import setup_wizard
from netsentinel.tui.setup_wizard import InterfaceInfo, run_setup_wizard


def test_wizard_writes_env_and_config(tmp_path: Path, monkeypatch: object) -> None:
    monkeypatch.setattr(setup_wizard, "_require_tty", lambda: None)
    monkeypatch.setattr(
        setup_wizard,
        "list_interfaces",
        lambda: [InterfaceInfo("eth0", ("192.0.2.10/24",), True)],
    )
    monkeypatch.setattr(
        setup_wizard,
        "_check_provider",
        lambda provider, *, api_key, base_url, model: True,
    )

    def fake_select(prompt: str, **kwargs: object) -> object:
        class Answer:
            def ask(self) -> str:
                if "interface" in prompt:
                    return "eth0  (192.0.2.10/24)"
                if "provider" in prompt:
                    return "ollama"
                if "theme" in prompt:
                    return "cyber"
                return "medium"

        return Answer()

    def fake_text(prompt: str, **kwargs: object) -> object:
        class Answer:
            def ask(self) -> str:
                if "base URL" in prompt:
                    return "http://localhost:11434"
                return "mistral"

        return Answer()

    def fake_checkbox(prompt: str, **kwargs: object) -> object:
        choices = kwargs["choices"]
        assert isinstance(choices, list)
        assert all(isinstance(choice, setup_wizard.questionary.Choice) for choice in choices)
        telegram = next(choice for choice in choices if choice.title == "telegram")
        assert telegram.checked is True

        class Answer:
            def ask(self) -> list[str]:
                return ["desktop"]

        return Answer()

    def fake_confirm(prompt: str, **kwargs: object) -> object:
        class Answer:
            def ask(self) -> bool:
                return False

        return Answer()

    monkeypatch.setattr(setup_wizard.questionary, "select", fake_select)
    monkeypatch.setattr(setup_wizard.questionary, "text", fake_text)
    monkeypatch.setattr(setup_wizard.questionary, "checkbox", fake_checkbox)
    monkeypatch.setattr(setup_wizard.questionary, "confirm", fake_confirm)

    config_path = tmp_path / "config" / "config.yaml"
    env_path = tmp_path / ".env"
    config = run_setup_wizard(config_path=config_path, env_path=env_path, force=True)

    assert config_path.exists()
    assert env_path.exists()
    assert stat.S_IMODE(env_path.stat().st_mode) == 0o600
    assert config.capture.interface == "eth0"
    assert config.alerts.enabled == ["desktop"]
    assert config.alerts.min_severity.value == "medium"
    assert config.ui.theme.value == "cyber"
    assert config.secrets.llm_provider.value == "ollama"

    reloaded = load_config(config_path, env_path)
    assert reloaded.capture.interface == "eth0"
    assert reloaded.secrets.ollama_model == "mistral"
    raw = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    assert "secrets" not in raw


def test_usb_adapter_name_from_sysfs(tmp_path: Path) -> None:
    from netsentinel.tui.setup_wizard import _usb_adapter_name

    sysfs = tmp_path / "net"
    usb_device = tmp_path / "usb" / "1-2"
    usb_device.mkdir(parents=True)
    (usb_device / "idVendor").write_text("0bda\n", encoding="utf-8")
    (usb_device / "idProduct").write_text("8153\n", encoding="utf-8")
    (usb_device / "manufacturer").write_text("Realtek\n", encoding="utf-8")
    (usb_device / "product").write_text("RTL8153 Gigabit Ethernet\n", encoding="utf-8")

    interface_dir = usb_device / "1-2:1.0"
    interface_dir.mkdir()
    interface = sysfs / "usb0"
    interface.mkdir(parents=True)
    (interface / "device").symlink_to(interface_dir)

    assert _usb_adapter_name("usb0", sysfs) == "Realtek RTL8153 Gigabit Ethernet"

    plain = sysfs / "eth0"
    plain.mkdir(parents=True)
    (plain / "device").mkdir()
    assert _usb_adapter_name("eth0", sysfs) == ""


def test_physical_interface_filtering(tmp_path: Path) -> None:
    from netsentinel.tui.setup_wizard import _is_physical_interface

    sysfs = tmp_path / "net"
    (sysfs / "eth0" / "device").mkdir(parents=True)
    (sysfs / "wlan0mon" / "phy80211").mkdir(parents=True)
    (sysfs / "docker0").mkdir(parents=True)
    (sysfs / "lo").mkdir(parents=True)

    assert _is_physical_interface("eth0", sysfs) is True
    assert _is_physical_interface("wlan0mon", sysfs) is True
    assert _is_physical_interface("docker0", sysfs) is False
    assert _is_physical_interface("lo", sysfs) is False
