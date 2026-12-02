"""Interactive settings menu for editing the runtime configuration."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import questionary
import yaml
from pydantic import ValidationError
from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table

from ..config.loader import (
    default_config_path,
    default_env_path,
    load_config,
    redacted_config_dict,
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
from ..errors import ConfigError, WizardError
from ..llm.providers import PROVIDERS, provider_info
from .setup_wizard import list_interfaces
from .theme import apply_theme, normalize_theme, resolve_theme, theme_specs

console = Console(theme=resolve_theme(UITheme.DEFAULT))

MENU_CHOICES: tuple[str, ...] = (
    "Capture",
    "Detection",
    "LLM analysis",
    "Alerts",
    "Storage",
    "Appearance / theme",
    "Show current settings",
    "Save and exit",
    "Exit without saving",
)


def _require_tty() -> None:
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise WizardError(
            "the settings menu needs an interactive terminal; "
            "use `netsentinel config --show` or edit config/config.yaml and .env directly"
        )


def _ask_text(prompt: str, default: str = "") -> str:
    answer = questionary.text(prompt, default=default).ask()
    if answer is None:
        raise WizardError("configuration cancelled")
    return answer.strip()


def _ask_secret(prompt: str) -> str:
    answer = questionary.password(prompt).ask()
    if answer is None:
        raise WizardError("configuration cancelled")
    return answer.strip()


def _confirm(prompt: str, *, default: bool = False) -> bool:
    answer = questionary.confirm(prompt, default=default).ask()
    if answer is None:
        raise WizardError("configuration cancelled")
    return bool(answer)


def _select(
    prompt: str,
    choices: list[str] | list[questionary.Choice],
    default: str | None = None,
) -> str:
    answer = questionary.select(prompt, choices=choices, default=default).ask()
    if answer is None:
        raise WizardError("configuration cancelled")
    return str(answer)


def _checkbox(prompt: str, choices: list[questionary.Choice]) -> list[str]:
    answer = questionary.checkbox(prompt, choices=choices).ask()
    if answer is None:
        raise WizardError("configuration cancelled")
    return [str(item) for item in answer]


def _ask_float(prompt: str, current: float, *, minimum: float, allow_minimum: bool) -> float:
    while True:
        raw = _ask_text(prompt, str(current))
        try:
            value = float(raw)
        except ValueError:
            console.print("[error]Enter a number.[/error]")
            continue
        if value < minimum or (value == minimum and not allow_minimum):
            qualifier = "greater than" if not allow_minimum else "at least"
            console.print(f"[error]Value must be {qualifier} {minimum}.[/error]")
            continue
        return value


def _ask_int(prompt: str, current: int, *, minimum: int) -> int:
    while True:
        raw = _ask_text(prompt, str(current))
        try:
            value = int(raw)
        except ValueError:
            console.print("[error]Enter a whole number.[/error]")
            continue
        if value < minimum:
            console.print(f"[error]Value must be at least {minimum}.[/error]")
            continue
        return value


def _ask_path(prompt: str, current: str) -> str:
    while True:
        value = _ask_text(prompt, current)
        if value:
            return value
        console.print("[error]Path cannot be empty.[/error]")


def _with_section(config: AppConfig, section: str, **changes: Any) -> AppConfig:
    data = config.model_dump(mode="json", exclude={"secrets"})
    data[section] = {**data[section], **changes}
    return AppConfig.model_validate({**data, "secrets": config.secrets.model_dump(mode="json")})


def _with_secrets(config: AppConfig, secrets: Secrets) -> AppConfig:
    data = config.model_dump(mode="json", exclude={"secrets"})
    return AppConfig.model_validate({**data, "secrets": secrets.model_dump(mode="json")})


def _edit_capture(config: AppConfig) -> AppConfig:
    interfaces = list_interfaces()
    if interfaces:
        choices = [
            f"{info.name}  ({', '.join(info.addresses) if info.addresses else 'no address'})"
            + (f"  [USB: {info.usb_name}]" if info.is_usb else "")
            for info in interfaces
        ]
        default = next(
            (choice for choice in choices if choice.split()[0] == config.capture.interface),
            choices[0],
        )
        interface = _select("Capture interface", choices, default=default).split()[0]
    else:
        interface = _ask_path("Capture interface", config.capture.interface)

    bpf_filter = _ask_text("BPF capture filter (blank disables it)", config.capture.bpf_filter)
    window_seconds = _ask_float(
        "Analysis window seconds", config.capture.window_seconds, minimum=0.0, allow_minimum=False
    )
    buffer_size = _ask_int("Packet buffer size", config.capture.buffer_size, minimum=1)
    return _with_section(
        config,
        "capture",
        interface=interface,
        bpf_filter=bpf_filter,
        window_seconds=window_seconds,
        buffer_size=buffer_size,
    )


def _edit_thresholds(thresholds: DetectionThresholds) -> DetectionThresholds:
    while True:
        names = list(DetectionThresholds.model_fields)
        choice = _select("Threshold to edit", [*names, "Back"], default="Back")
        if choice == "Back":
            return thresholds
        current = getattr(thresholds, choice)
        raw = _ask_text(choice, str(current))
        try:
            thresholds = DetectionThresholds.model_validate(
                {**thresholds.model_dump(mode="json"), choice: raw}
            )
        except ValidationError as exc:
            message = exc.errors()[0].get("msg", "invalid value")
            console.print(f"[error]{message}[/error]")
            continue
        console.print(f"[success]{choice} = {getattr(thresholds, choice)}[/success]")


def _edit_detection(config: AppConfig) -> AppConfig:
    enabled = _checkbox(
        "Enabled detectors",
        [
            questionary.Choice(title=name, checked=name in config.detection.enabled)
            for name in KNOWN_DETECTORS
        ],
    )
    if not enabled:
        console.print("[warning]No detectors selected; nothing will be flagged.[/warning]")

    cooldown = _ask_float(
        "Alert cooldown seconds", config.detection.cooldown_seconds, minimum=0.0, allow_minimum=True
    )
    console.print("[muted]Thresholds are shared by the detectors; press Enter to keep a value.[/muted]")
    thresholds = _edit_thresholds(config.detection.thresholds)
    return _with_section(
        config,
        "detection",
        enabled=enabled,
        cooldown_seconds=cooldown,
        thresholds=thresholds.model_dump(mode="json"),
    )


def _edit_llm(config: AppConfig) -> AppConfig:
    enabled = _confirm("Enable LLM analysis?", default=config.llm.enabled)
    provider_value = _select(
        "LLM provider",
        [
            questionary.Choice(title=info.label, value=info.provider.value)
            for info in PROVIDERS
        ],
        default=config.secrets.llm_provider.value,
    )
    provider = LLMProvider(provider_value)
    info = provider_info(provider)

    probe = config.secrets.model_copy(update={"llm_provider": provider})
    current_key, current_base, current_model = probe.provider_settings()
    base_url = _ask_text(f"{info.label} base URL", current_base or info.base_url)
    model = _ask_text(f"{info.label} model", current_model or info.model)

    api_key = current_key
    if info.requires_key or provider is LLMProvider.CUSTOM:
        entered = _ask_secret(f"{info.label} API key (blank keeps the current value)")
        api_key = entered or current_key
    if info.requires_key and not api_key:
        console.print(f"[warning]{info.label} requires an API key; validate will fail.[/warning]")

    secrets = config.secrets.with_provider_settings(
        provider,
        api_key=api_key,
        base_url=base_url,
        model=model,
    )

    min_severity = _select(
        "Minimum severity to analyze",
        [severity.value for severity in Severity],
        default=config.llm.min_severity_to_analyze.value,
    )
    timeout = _ask_float("LLM timeout seconds", config.llm.timeout_seconds, minimum=0.0, allow_minimum=False)
    config = _with_section(
        config,
        "llm",
        enabled=enabled,
        min_severity_to_analyze=min_severity,
        timeout_seconds=timeout,
    )
    return _with_secrets(config, secrets)


def _edit_alerts(config: AppConfig) -> AppConfig:
    enabled = _checkbox(
        "Enabled alert channels",
        [
            questionary.Choice(title=name, checked=name in config.alerts.enabled)
            for name in KNOWN_CHANNELS
        ],
    )
    min_severity = _select(
        "Minimum severity that triggers an alert",
        [severity.value for severity in Severity],
        default=config.alerts.min_severity.value,
    )

    secrets = config.secrets
    if "telegram" in enabled:
        token = _ask_secret("Telegram bot token (blank keeps the current value)")
        chat_id = _ask_text("Telegram chat id", secrets.telegram_chat_id)
        secrets = Secrets.model_validate(
            {
                **secrets.model_dump(mode="json"),
                "telegram_bot_token": token or secrets.telegram_bot_token,
                "telegram_chat_id": chat_id,
            }
        )
    if "discord" in enabled:
        webhook = _ask_secret("Discord webhook URL (blank keeps the current value)")
        secrets = Secrets.model_validate(
            {
                **secrets.model_dump(mode="json"),
                "discord_webhook_url": webhook or secrets.discord_webhook_url,
            }
        )

    missing = secrets.missing_for_run(llm_enabled=False, alert_channels=enabled)
    if missing:
        console.print(
            "[warning]Missing credentials: "
            + ", ".join(missing)
            + " (netsentinel validate will report them).[/warning]"
        )
    return _with_secrets(
        _with_section(config, "alerts", enabled=enabled, min_severity=min_severity),
        secrets,
    )


def _edit_storage(config: AppConfig) -> AppConfig:
    db_path = _ask_path("SQLite database path", config.storage.db_path)
    jsonl_path = _ask_path("JSONL event log path", config.storage.jsonl_path)
    return _with_section(config, "storage", db_path=db_path, jsonl_path=jsonl_path)


def _preview_theme(name: str) -> None:
    preview = Console(theme=resolve_theme(name))
    preview.print(
        Panel(
            "[accent]Accent[/accent]   [info]Info[/info]   [success]OK[/success]   "
            "[warning]Warning[/warning]   [error]Error[/error]\n"
            "[severity.low]LOW[/severity.low]  [severity.medium]MEDIUM[/severity.medium]  "
            "[severity.high]HIGH[/severity.high]  [severity.critical]CRITICAL[/severity.critical]",
            title=f"Theme preview: {name}",
            border_style="accent",
        )
    )


def _edit_appearance(config: AppConfig) -> AppConfig:
    choices = [
        questionary.Choice(
            title=f"{spec.name:<8} {spec.description}",
            value=spec.name,
        )
        for spec in theme_specs()
    ]
    selected = _select("Terminal theme", choices, default=config.ui.theme.value)
    apply_theme(console, selected)
    _preview_theme(selected)
    return _with_section(config, "ui", theme=selected)


def set_theme(config: AppConfig, name: str | UITheme) -> AppConfig:
    """Return a copy of ``config`` with the UI theme changed."""

    return _with_section(config, "ui", theme=normalize_theme(name))


def show_configuration(config: AppConfig, *, as_json: bool = False) -> None:
    """Print the effective configuration with secrets redacted."""

    data = redacted_config_dict(config)
    if as_json:
        print(json.dumps(data, indent=2))
        return
    body = yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
    console.print(Syntax(body, "yaml", background_color="default"))


def save_configuration(
    config: AppConfig,
    *,
    config_path: str | Path | None = None,
    env_path: str | Path | None = None,
) -> tuple[Path, Path]:
    """Write config.yaml and .env atomically and return both paths."""

    cfg_path = Path(config_path).expanduser() if config_path else default_config_path()
    env_file = Path(env_path).expanduser() if env_path else default_env_path()
    write_env(env_file, config.secrets)
    write_config(cfg_path, config)
    return cfg_path, env_file


def run_config_menu(
    *,
    config_path: str | Path | None = None,
    env_path: str | Path | None = None,
) -> AppConfig:
    """Open the interactive settings menu and return the edited config."""

    _require_tty()
    cfg_path = Path(config_path).expanduser() if config_path else default_config_path()
    env_file = Path(env_path).expanduser() if env_path else default_env_path()

    try:
        config = load_config(cfg_path, env_file)
    except ConfigError as exc:
        raise WizardError(f"cannot load configuration: {exc}") from exc

    apply_theme(console, config.ui.theme.value)
    dirty = False

    while True:
        console.print(
            Panel(
                "Edit runtime settings here. Secrets go to .env (mode 0600); "
                "everything else goes to config.yaml.",
                title="NetSentinel-AI settings",
                border_style="accent",
            )
        )
        choice = _select("What do you want to configure?", list(MENU_CHOICES))

        if choice == "Capture":
            config = _edit_capture(config)
            dirty = True
        elif choice == "Detection":
            config = _edit_detection(config)
            dirty = True
        elif choice == "LLM analysis":
            config = _edit_llm(config)
            dirty = True
        elif choice == "Alerts":
            config = _edit_alerts(config)
            dirty = True
        elif choice == "Storage":
            config = _edit_storage(config)
            dirty = True
        elif choice == "Appearance / theme":
            config = _edit_appearance(config)
            dirty = True
        elif choice == "Show current settings":
            show_configuration(config)
        elif choice == "Save and exit":
            written_cfg, written_env = save_configuration(
                config, config_path=cfg_path, env_path=env_file
            )
            summary = Table(title="Configuration saved", show_header=False, box=None)
            summary.add_row("Config", str(written_cfg))
            summary.add_row("Secrets", str(written_env))
            summary.add_row("Theme", config.ui.theme.value)
            console.print(summary)
            console.print("[muted]Next: netsentinel validate[/muted]")
            return config
        elif choice == "Exit without saving":
            if dirty and not _confirm("Discard unsaved changes?", default=False):
                continue
            console.print("[muted]No changes saved.[/muted]")
            return config
