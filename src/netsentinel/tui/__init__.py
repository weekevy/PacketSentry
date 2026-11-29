"""Terminal user interface components."""

from __future__ import annotations

from .dashboard import build_dashboard_table, run_dashboard
from .setup_wizard import InterfaceInfo, list_interfaces, run_setup_wizard

__all__ = [
    "InterfaceInfo",
    "build_dashboard_table",
    "list_interfaces",
    "run_dashboard",
    "run_setup_wizard",
]
