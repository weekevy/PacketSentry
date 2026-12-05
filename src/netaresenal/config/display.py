"""Non-interactive configuration display helpers."""

from __future__ import annotations

import json

import yaml
from rich.console import Console
from rich.syntax import Syntax

from .loader import redacted_config_dict
from .models import AppConfig, UITheme

console = Console()


def set_theme(config: AppConfig, name: str | UITheme) -> AppConfig:
    """Return a copy of ``config`` with the UI theme changed."""

    value = name.value if isinstance(name, UITheme) else str(name).strip().lower()
    try:
        theme = UITheme(value)
    except ValueError:
        theme = UITheme.DEFAULT
    data = config.model_dump(mode="json", exclude={"secrets"})
    data["ui"]["theme"] = theme.value
    return AppConfig.model_validate(
        {**data, "secrets": config.secrets.model_dump(mode="json")}
    )


def show_configuration(config: AppConfig, *, as_json: bool = False) -> None:
    """Print the effective configuration with secrets redacted."""

    data = redacted_config_dict(config)
    if as_json:
        print(json.dumps(data, indent=2))
        return
    body = yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
    console.print(Syntax(body, "yaml", background_color="default"))
