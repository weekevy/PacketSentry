"""Terminal user interface components."""

from __future__ import annotations

from .config_menu import (
    run_config_menu,
    save_configuration,
    set_theme,
    show_configuration,
)
from .dashboard import build_dashboard_table, run_dashboard
from .setup_wizard import InterfaceInfo, list_interfaces, run_setup_wizard
from .theme import (
    ThemeSpec,
    apply_theme,
    normalize_theme,
    resolve_theme,
    severity_style,
    theme_names,
    theme_specs,
)

__all__ = [
    "InterfaceInfo",
    "ThemeSpec",
    "apply_theme",
    "build_dashboard_table",
    "list_interfaces",
    "normalize_theme",
    "resolve_theme",
    "run_config_menu",
    "run_dashboard",
    "run_setup_wizard",
    "save_configuration",
    "set_theme",
    "severity_style",
    "show_configuration",
    "theme_names",
    "theme_specs",
]
