"""bettercap-style interactive shell for netaresenal."""

from __future__ import annotations

from .context import (
    ShellContext,
    apply_set,
    get_value,
    known_keys,
    toggle_channel,
    toggle_detector,
)
from .shell import Shell

__all__ = [
    "Shell",
    "ShellContext",
    "apply_set",
    "get_value",
    "known_keys",
    "toggle_channel",
    "toggle_detector",
]
