"""Terminal presentation helpers (themes and the read-only dashboard)."""

from __future__ import annotations

from .dashboard import build_dashboard_table, run_dashboard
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
    "ThemeSpec",
    "apply_theme",
    "build_dashboard_table",
    "normalize_theme",
    "resolve_theme",
    "run_dashboard",
    "severity_style",
    "theme_names",
    "theme_specs",
]
