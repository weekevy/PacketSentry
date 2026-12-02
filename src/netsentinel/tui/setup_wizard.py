"""First-run interactive setup wizard."""

from __future__ import annotations

import re
import socket
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import questionary
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from ..alerts import build_channels, build_test_alert
from ..config.loader import (
    default_config_path,
    default_env_path,
    load_config,
    write_config,
    write_env,
)
from ..config.models import AppConfig, LLMProvider, Secrets, Severity, UITheme
from ..errors import ConfigError, WizardError
from ..llm.anthropic_client import AnthropicClient
from ..llm.base import LLMClient
from ..llm.ollama_client import OllamaClient
from ..llm.openai_client import OpenAIClient
from ..llm.providers import PROVIDERS, provider_info
from .theme import apply_theme, resolve_theme, theme_specs

console = Console(theme=resolve_theme(UITheme.DEFAULT))


@dataclass(frozen=True, slots=True)
class InterfaceInfo:
    name: str
    addresses: tuple[str, ...]
    is_default: bool
    is_usb: bool = False
    usb_name: str = ""
    is_physical: bool = True


def _address_map() -> dict[str, tuple[str, ...]]:
    try:
        result = subprocess.run(
            ["ip", "-o", "addr", "show"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {}
    addresses: dict[str, list[str]] = {}
    for line in result.stdout.splitlines():
        match = re.match(r"^\d+:\s+(\S+)\s+inet6?\s+(\S+)", line)
        if match:
            addresses.setdefault(match.group(1), []).append(match.group(2))
    return {name: tuple(values) for name, values in addresses.items()}


def _default_interface() -> str | None:
    try:
        result = subprocess.run(
            ["ip", "route", "get", "1.1.1.1"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    match = re.search(r"\bdev\s+(\S+)", result.stdout)
    return match.group(1) if match else None


_VIRTUAL_PREFIXES = (
    "lo",
    "docker",
    "br-",
    "veth",
    "virbr",
    "vmnet",
    "tun",
    "tap",
    "wg",
    "tailscale",
    "zt",
    "utun",
    "awdl",
    "llw",
    "anpi",
    "ap",
    "bridge",
    "bond",
    "dummy",
    "ifb",
    "macvlan",
    "ipvlan",
    "gretap",
    "erspan",
    "nlmon",
    "vxlan",
    "geneve",
    "bareudp",
    "xfrm",
)


def _is_physical_interface(
    interface: str, sysfs: Path = Path("/sys/class/net")
) -> bool:
    """Return True for internal or USB-backed physical interfaces."""

    if interface == "lo":
        return False
    if sysfs.exists():
        path = sysfs / interface
        # PCI/USB devices expose a device symlink. Monitor-mode Wi-Fi
        # interfaces created by airmon-ng expose phy80211 instead.
        return (path / "device").exists() or (path / "phy80211").exists()
    return not interface.startswith(_VIRTUAL_PREFIXES)


def _usb_adapter_name(interface: str, sysfs: Path = Path("/sys/class/net")) -> str:
    """Return a USB adapter description for an interface, or an empty string."""

    device = sysfs / interface / "device"
    if not device.exists():
        return ""
    try:
        current = device.resolve()
    except OSError:
        return ""

    def read(path: Path) -> str:
        try:
            return path.read_text(encoding="utf-8").strip()
        except OSError:
            return ""

    for candidate in (current, *current.parents):
        if not (candidate / "idVendor").exists():
            continue
        manufacturer = read(candidate / "manufacturer")
        product = read(candidate / "product")
        label = " ".join(part for part in (manufacturer, product) if part)
        if label:
            return label
        vendor = read(candidate / "idVendor")
        product_id = read(candidate / "idProduct")
        if vendor and product_id:
            return f"USB {vendor}:{product_id}"
        return "USB network adapter"
    return ""


def list_interfaces(*, include_virtual: bool = False) -> list[InterfaceInfo]:
    """Enumerate physical/USB interfaces and their addresses.

    Loopback, Docker bridges, veth pairs, VPN tunnels, and other virtual
    interfaces are hidden unless ``include_virtual`` is true.
    """

    try:
        names = [name for _, name in socket.if_nameindex()]
    except OSError:
        names = []
    addresses = _address_map()
    default = _default_interface()
    result: list[InterfaceInfo] = []
    for name in names:
        usb_name = _usb_adapter_name(name)
        physical = _is_physical_interface(name)
        if not physical and not include_virtual:
            continue
        result.append(
            InterfaceInfo(
                name=name,
                addresses=addresses.get(name, ()),
                is_default=(name == default),
                is_usb=bool(usb_name),
                usb_name=usb_name,
                is_physical=physical,
            )
        )
    result.sort(key=lambda info: (not info.is_default, info.name))
    return result


def _require_tty() -> None:
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise WizardError(
            "the setup wizard needs an interactive terminal; "
            "run `netsentinel setup` from a TTY or create .env/config.yaml manually"
        )


def _ask_text(prompt: str, default: str) -> str:
    answer = questionary.text(prompt, default=default).ask()
    if answer is None:
        raise WizardError("setup cancelled")
    return answer.strip()


def _ask_secret(prompt: str) -> str:
    answer = questionary.password(prompt).ask()
    if answer is None:
        raise WizardError("setup cancelled")
    return answer.strip()


def _confirm(prompt: str, *, default: bool) -> bool:
    answer = questionary.confirm(prompt, default=default).ask()
    if answer is None:
        raise WizardError("setup cancelled")
    return bool(answer)


def _check_provider(
    provider: LLMProvider,
    *,
    api_key: str,
    base_url: str,
    model: str,
) -> bool:
    try:
        if provider is LLMProvider.OLLAMA:
            client: LLMClient = OllamaClient(base_url=base_url, model=model, timeout=5)
        elif provider is LLMProvider.ANTHROPIC:
            client = AnthropicClient(
                api_key=api_key, base_url=base_url, model=model, timeout=8
            )
        else:
            client = OpenAIClient(
                api_key=api_key or "not-needed",
                base_url=base_url,
                model=model,
                timeout=8,
            )
    except Exception:
        return False
    try:
        return client.health_check()
    finally:
        client.close()


def _select_interface(existing: AppConfig | None) -> str:
    interfaces = list_interfaces()
    preferred = _default_interface() or (existing.capture.interface if existing else "eth0")

    if not interfaces:
        return _ask_text("Capture interface", preferred)

    choices = [
        f"{info.name}  ({', '.join(info.addresses) if info.addresses else 'no address'})"
        + (f"  [USB: {info.usb_name}]" if info.is_usb else "")
        for info in interfaces
    ]
    default_choice = next((choice for choice in choices if choice.split()[0] == preferred), None)
    selected = questionary.select(
        "Which interface should NetSentinel-AI monitor?",
        choices=choices,
        default=default_choice,
    ).ask()
    if selected is None:
        raise WizardError("setup cancelled")
    return str(selected).split()[0]


def _configure_provider(existing: AppConfig | None, provider: LLMProvider) -> Secrets:
    info = provider_info(provider)
    base_secrets = existing.secrets if existing else Secrets()
    if existing is not None:
        probe = base_secrets.model_copy(update={"llm_provider": provider})
        current_key, current_base, current_model = probe.provider_settings()
    else:
        current_key, current_base, current_model = "", "", ""

    base_url = _ask_text(
        f"{info.label} base URL",
        current_base or info.base_url,
    )
    model = _ask_text(
        f"{info.label} model",
        current_model or info.model,
    )

    api_key = current_key
    if info.requires_key or provider is LLMProvider.CUSTOM:
        entered = _ask_secret(f"{info.label} API key (blank keeps the current value)")
        api_key = entered or current_key
    if info.requires_key and not api_key:
        raise WizardError(f"{info.label} requires a non-empty API key")

    if not _check_provider(provider, api_key=api_key, base_url=base_url, model=model):
        console.print(
            Panel(
                f"Could not verify [bold]{info.label}[/bold] at {base_url}.\n"
                "Check the key, base URL, and model; you can continue and fix it later.",
                title="Connection check failed",
                border_style="warning",
            )
        )
        if not _confirm(f"Continue with this {info.label} configuration?", default=True):
            raise WizardError("setup cancelled")

    return base_secrets.with_provider_settings(
        provider,
        api_key=api_key,
        base_url=base_url,
        model=model,
    )


def _configure_alerts(existing: AppConfig | None) -> tuple[list[str], str, str, str, Severity]:
    defaults = set(existing.alerts.enabled) if existing else {"telegram"}
    selected = questionary.checkbox(
        "Which alert channels should be enabled?",
        choices=[
            questionary.Choice(title=name, checked=name in defaults)
            for name in ("telegram", "discord", "desktop")
        ],
    ).ask()
    if selected is None:
        raise WizardError("setup cancelled")
    channels = list(selected)

    telegram_token = existing.secrets.telegram_bot_token if existing else ""
    telegram_chat = existing.secrets.telegram_chat_id if existing else ""
    discord_url = existing.secrets.discord_webhook_url if existing else ""

    if "telegram" in channels:
        token = _ask_secret("Telegram bot token (blank keeps the current value)")
        telegram_token = token or telegram_token
        telegram_chat = _ask_text("Telegram chat id", telegram_chat or "")
    if "discord" in channels:
        webhook = _ask_secret("Discord webhook URL (blank keeps the current value)")
        discord_url = webhook or discord_url

    severity_choice = questionary.select(
        "Minimum severity that triggers an alert",
        choices=["low", "medium", "high", "critical"],
        default=existing.alerts.min_severity.value if existing else "medium",
    ).ask()
    if severity_choice is None:
        raise WizardError("setup cancelled")

    return channels, telegram_token, telegram_chat, discord_url, Severity(str(severity_choice))


def _configure_theme(existing: AppConfig | None) -> UITheme:
    choices = [
        questionary.Choice(
            title=f"{spec.name:<8} {spec.description}",
            value=spec.name,
        )
        for spec in theme_specs()
    ]
    current = existing.ui.theme.value if existing else UITheme.DEFAULT.value
    selected = questionary.select("Terminal theme", choices=choices, default=current).ask()
    if selected is None:
        raise WizardError("setup cancelled")
    return UITheme(str(selected))


def run_setup_wizard(
    *,
    config_path: str | Path | None = None,
    env_path: str | Path | None = None,
    force: bool = False,
) -> AppConfig:
    """Interactively write .env and config.yaml, then offer a test alert."""

    _require_tty()
    cfg_path = Path(config_path).expanduser() if config_path else default_config_path()
    env_file = Path(env_path).expanduser() if env_path else default_env_path()

    existing: AppConfig | None = None
    if cfg_path.exists():
        try:
            existing = load_config(cfg_path, env_file)
        except ConfigError:
            existing = None
    if existing is not None:
        apply_theme(console, existing.ui.theme.value)

    if (
        (cfg_path.exists() or env_file.exists())
        and not force
        and not _confirm(
            f"{cfg_path} or {env_file} already exists. Overwrite it?",
            default=False,
        )
    ):
        raise WizardError("setup cancelled; existing configuration was left untouched")

    console.print(
        Panel(
            "NetSentinel-AI setup\n"
            "This wizard writes secrets to .env and runtime settings to config.yaml.",
            border_style="cyan",
        )
    )

    interface = _select_interface(existing)

    provider_choice = questionary.select(
        "Which LLM provider should be used?",
        choices=[
            questionary.Choice(title=info.label, value=info.provider.value)
            for info in PROVIDERS
        ],
        default=existing.secrets.llm_provider.value if existing else "ollama",
    ).ask()
    if provider_choice is None:
        raise WizardError("setup cancelled")
    provider = LLMProvider(str(provider_choice))
    secrets = _configure_provider(existing, provider)

    channels, telegram_token, telegram_chat, discord_url, min_severity = _configure_alerts(existing)
    if "telegram" in channels and not (telegram_token and telegram_chat):
        console.print(
            "[yellow]Telegram credentials are incomplete; Telegram will stay disabled "
            "until you add them to .env.[/yellow]"
        )
        channels = [channel for channel in channels if channel != "telegram"]
    if "discord" in channels and not discord_url:
        console.print(
            "[yellow]Discord webhook is missing; Discord will stay disabled until you "
            "add it to .env.[/yellow]"
        )
        channels = [channel for channel in channels if channel != "discord"]

    secrets = secrets.model_copy(
        update={
            "telegram_bot_token": telegram_token,
            "telegram_chat_id": telegram_chat,
            "discord_webhook_url": discord_url,
        }
    )

    theme = _configure_theme(existing)
    apply_theme(console, theme.value)

    base: dict[str, Any] = (
        existing.model_dump(mode="json", exclude={"secrets"}) if existing else AppConfig().model_dump(mode="json", exclude={"secrets"})
    )
    base["capture"]["interface"] = interface
    base["llm"]["enabled"] = True
    base["alerts"]["enabled"] = channels
    base["alerts"]["min_severity"] = min_severity.value
    base["ui"]["theme"] = theme.value
    base["secrets"] = secrets.model_dump(mode="json")
    config = AppConfig.model_validate(base)

    write_env(env_file, secrets)
    write_config(cfg_path, config)

    summary = Table(title="Configuration written", show_header=False, box=None)
    summary.add_row("Config", str(cfg_path))
    summary.add_row("Secrets", str(env_file))
    summary.add_row("Interface", interface)
    summary.add_row("LLM provider", secrets.llm_provider.value)
    summary.add_row(
        "Model",
        secrets.provider_settings()[2],
    )
    summary.add_row("Alert channels", ", ".join(channels) or "none")
    summary.add_row("Minimum alert severity", min_severity.value)
    summary.add_row("Theme", theme.value)
    console.print(summary)
    console.print("Next: [bold]netsentinel validate[/bold] then [bold]netsentinel run[/bold]")

    if _confirm("Send a test alert now?", default=False):
        built = build_channels(config)
        if not built:
            console.print("[yellow]No deliverable channels are configured.[/yellow]")
        else:
            alert = build_test_alert()
            results = Table(title="Test alert results")
            results.add_column("Channel")
            results.add_column("Result")
            for channel in built:
                ok = channel.send(alert)
                results.add_row(channel.name, "[green]sent[/green]" if ok else "[red]failed[/red]")
                channel.close()
            console.print(results)

    return config
