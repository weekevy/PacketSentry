"""Theme resolution and rendering tests."""

from __future__ import annotations

from io import StringIO

from rich.console import Console

from netsentinel.config.models import UITheme
from netsentinel.tui.theme import (
    apply_theme,
    normalize_theme,
    resolve_theme,
    severity_style,
    theme_names,
    theme_specs,
)


def test_every_theme_renders_themed_markup() -> None:
    assert theme_names() == tuple(spec.name for spec in theme_specs())

    for name in theme_names():
        stream = StringIO()
        console = Console(file=stream, force_terminal=False, width=80)
        assert apply_theme(console, name) == name
        console.print("[accent]accent[/accent] [severity.critical]critical[/severity.critical]")
        output = stream.getvalue()
        assert "accent" in output
        assert "critical" in output


def test_unknown_theme_falls_back_to_default() -> None:
    assert normalize_theme("does-not-exist") == UITheme.DEFAULT.value
    assert normalize_theme(None) == UITheme.DEFAULT.value
    assert resolve_theme("does-not-exist") is resolve_theme(UITheme.DEFAULT)


def test_apply_theme_can_switch_repeatedly() -> None:
    console = Console(file=StringIO(), force_terminal=False, width=80)
    assert apply_theme(console, "cyber") == "cyber"
    assert apply_theme(console, "mono") == "mono"
    console.print("[accent]still works[/accent]")
    assert "still works" in console.file.getvalue()


def test_severity_styles_are_known() -> None:
    assert severity_style("LOW") == "severity.low"
    assert severity_style("critical") == "severity.critical"
    assert severity_style("nonsense") == "severity.low"
