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
from ..config.models import AppConfig, LLMProvider, Secrets, Severity
from ..errors import ConfigError, WizardError
from ..llm.ollama_client import OllamaClient
from ..llm.openai_client import OpenAIClient

console = Console()


@dataclass(frozen=True, slots=True)
class InterfaceInfo:
    name: str
    addresses: tuple[str, ...]
    is_default: bool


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


def list_interfaces() -> list[InterfaceInfo]:
    """Enumerate interfaces and their addresses without extra dependencies."""

    try:
        names = [name for _, name in socket.if_nameindex()]
    except OSError:
        names = []
    addresses = _address_map()
    default = _default_interface()
    result = [
        InterfaceInfo(
            name=name,
            addresses=addresses.get(name, ()),
            is_default=(name == default),
        )
        for name in names
    ]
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


def _check_ollama(base_url: str, model: str) -> bool:
    client = OllamaClient(base_url=base_url, model=model, timeout=5)
    try:
        return client.health_check()
    finally:
        client.close()


def _check_openai(api_key: str, base_url: str, model: str) -> bool:
    if not api_key:
        return False
    client = OpenAIClient(api_key=api_key, base_url=base_url, model=model, timeout=8)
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


def _configure_ollama(existing: AppConfig | None) -> tuple[str, str]:
    base_url = _ask_text(
        "Ollama base URL",
        existing.secrets.ollama_base_url if existing else "http://localhost:11434",
    )
    model = _ask_text(
        "Ollama model",
        existing.secrets.ollama_model if existing else "mistral",
    )
    if not _check_ollama(base_url, model):
        console.print(
            Panel(
                f"Could not reach Ollama at [bold]{base_url}[/bold].\n"
                "Start it with `ollama serve` and pull the model, or continue and fix it later.",
                title="Connection check failed",
                border_style="yellow",
            )
        )
        if not _confirm("Continue with this Ollama configuration?", default=True):
            raise WizardError("setup cancelled")
    return base_url, model


def _configure_openai(existing: AppConfig | None) -> tuple[str, str, str]:
    current_key = existing.secrets.openai_api_key if existing else ""
    entered_key = _ask_secret("OpenAI API key (blank keeps the current value)")
    api_key = entered_key or current_key
    if not api_key:
        raise WizardError(
            "OpenAI requires a non-empty API key; re-run setup with a key or choose Ollama"
        )
    base_url = _ask_text(
        "OpenAI-compatible base URL",
        existing.secrets.openai_base_url if existing else "https://api.openai.com/v1",
    )
    model = _ask_text(
        "OpenAI model",
        existing.secrets.openai_model if existing else "gpt-4o-mini",
    )
    if not _check_openai(api_key, base_url, model):
        console.print(
            Panel(
                "The provider health check failed. Check the key, base URL, and model.\n"
                "You can continue and fix the values in .env later.",
                title="Connection check failed",
                border_style="yellow",
            )
        )
        if not _confirm("Continue with this OpenAI configuration?", default=True):
            raise WizardError("setup cancelled")
    return api_key, base_url, model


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

    provider = questionary.select(
        "Which LLM provider should be used?",
        choices=["ollama", "openai"],
        default=existing.secrets.llm_provider.value if existing else "ollama",
    ).ask()
    if provider is None:
        raise WizardError("setup cancelled")

    secrets = Secrets()
    if provider == "ollama":
        base_url, model = _configure_ollama(existing)
        secrets = Secrets(
            llm_provider=LLMProvider.OLLAMA,
            ollama_base_url=base_url,
            ollama_model=model,
            openai_api_key=existing.secrets.openai_api_key if existing else "",
            openai_base_url=existing.secrets.openai_base_url if existing else "https://api.openai.com/v1",
            openai_model=existing.secrets.openai_model if existing else "gpt-4o-mini",
        )
    else:
        api_key, base_url, model = _configure_openai(existing)
        secrets = Secrets(
            llm_provider=LLMProvider.OPENAI,
            openai_api_key=api_key,
            openai_base_url=base_url,
            openai_model=model,
            ollama_base_url=existing.secrets.ollama_base_url if existing else "http://localhost:11434",
            ollama_model=existing.secrets.ollama_model if existing else "mistral",
        )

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

    base: dict[str, Any] = (
        existing.model_dump(mode="json", exclude={"secrets"}) if existing else AppConfig().model_dump(mode="json", exclude={"secrets"})
    )
    base["capture"]["interface"] = interface
    base["llm"]["enabled"] = True
    base["alerts"]["enabled"] = channels
    base["alerts"]["min_severity"] = min_severity.value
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
        secrets.ollama_model if secrets.llm_provider is LLMProvider.OLLAMA else secrets.openai_model,
    )
    summary.add_row("Alert channels", ", ".join(channels) or "none")
    summary.add_row("Minimum alert severity", min_severity.value)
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
