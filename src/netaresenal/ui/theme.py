"""Terminal color themes shared by the CLI, shell, and dashboard."""

from __future__ import annotations

import contextlib
from dataclasses import dataclass

from rich.console import Console
from rich.theme import Theme

from ..config.models import UITheme


@dataclass(frozen=True, slots=True)
class ThemeSpec:
    """A named theme plus the human-readable description shown in menus."""

    name: str
    description: str
    styles: dict[str, str]


THEME_SPECS: tuple[ThemeSpec, ...] = (
    ThemeSpec(
        name=UITheme.DEFAULT.value,
        description="cyan accents; pure black OLED in the shell and dashboard",
        styles={
            "accent": "cyan",
            "title": "bold cyan",
            "muted": "dim",
            "info": "cyan",
            "success": "green",
            "warning": "yellow",
            "error": "bold red",
            "severity.low": "blue",
            "severity.medium": "yellow",
            "severity.high": "bright_red",
            "severity.critical": "bold red",
            "table.header": "bold cyan",
        },
    ),
    ThemeSpec(
        name=UITheme.DARK.value,
        description="violet accents, softer contrast for dark terminals",
        styles={
            "accent": "medium_purple1",
            "title": "bold medium_purple1",
            "muted": "grey62",
            "info": "medium_purple1",
            "success": "spring_green2",
            "warning": "gold1",
            "error": "bold red1",
            "severity.low": "sky_blue1",
            "severity.medium": "gold1",
            "severity.high": "dark_orange",
            "severity.critical": "bold red1",
            "table.header": "bold medium_purple1",
        },
    ),
    ThemeSpec(
        name=UITheme.LIGHT.value,
        description="blue accents, darker colors for light terminals",
        styles={
            "accent": "blue",
            "title": "bold blue",
            "muted": "grey42",
            "info": "blue",
            "success": "dark_green",
            "warning": "dark_orange3",
            "error": "bold red",
            "severity.low": "blue",
            "severity.medium": "dark_orange3",
            "severity.high": "red",
            "severity.critical": "bold red",
            "table.header": "bold blue",
        },
    ),
    ThemeSpec(
        name=UITheme.MONO.value,
        description="no color, bold/dim only (accessible and log-friendly)",
        styles={
            "accent": "bold",
            "title": "bold",
            "muted": "dim",
            "info": "bold",
            "success": "bold",
            "warning": "bold",
            "error": "bold reverse",
            "severity.low": "dim",
            "severity.medium": "bold",
            "severity.high": "bold",
            "severity.critical": "bold reverse",
            "table.header": "bold",
        },
    ),
    ThemeSpec(
        name=UITheme.CYBER.value,
        description="neon green and magenta, high-contrast cyberpunk",
        styles={
            "accent": "bright_green",
            "title": "bold bright_green",
            "muted": "grey50",
            "info": "bright_cyan",
            "success": "bright_green",
            "warning": "bright_yellow",
            "error": "bold bright_red",
            "severity.low": "bright_cyan",
            "severity.medium": "bright_yellow",
            "severity.high": "bright_magenta",
            "severity.critical": "bold bright_red",
            "table.header": "bold bright_magenta",
        },
    ),
)

_THEMES: dict[str, Theme] = {
    spec.name: Theme(spec.styles, inherit=True) for spec in THEME_SPECS
}
_THEME_NAMES = tuple(spec.name for spec in THEME_SPECS)


def theme_names() -> tuple[str, ...]:
    """Return the names of every built-in theme."""

    return _THEME_NAMES


def theme_specs() -> tuple[ThemeSpec, ...]:
    """Return the built-in theme metadata for menus and docs."""

    return THEME_SPECS


def resolve_theme(name: str | UITheme | None) -> Theme:
    """Resolve a theme name, falling back to the default theme."""

    key = name.value if isinstance(name, UITheme) else str(name or "").strip().lower()
    return _THEMES.get(key, _THEMES[UITheme.DEFAULT.value])


def normalize_theme(name: str | UITheme | None) -> str:
    """Return a valid theme name, falling back to ``default``."""

    key = name.value if isinstance(name, UITheme) else str(name or "").strip().lower()
    return key if key in _THEMES else UITheme.DEFAULT.value


def apply_theme(console: Console, name: str | UITheme | None) -> str:
    """Push a theme onto ``console`` and return the resolved theme name.

    Repeated calls replace the previously applied netaresenal theme instead of
    stacking them, so long-running menus can switch themes live.
    """

    key = normalize_theme(name)
    previous = getattr(console, "_netaresenal_theme_name", None)
    if previous is not None:
        with contextlib.suppress(Exception):
            console.pop_theme()
    console.push_theme(_THEMES[key], inherit=True)
    console._netaresenal_theme_name = key  # type: ignore[attr-defined]
    return key


def severity_style(value: str) -> str:
    """Return the theme style name for a severity string."""

    normalized = str(value).strip().lower()
    if normalized not in {"low", "medium", "high", "critical"}:
        normalized = "low"
    return f"severity.{normalized}"
