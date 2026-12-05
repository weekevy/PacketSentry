"""Environment variable lookup with legacy-name support.

Existing deployments may still export the old ``NETSENTINEL_*`` variables.
Prefer the new ``NETARESENAL_*`` name, then fall back to the legacy one.
"""

from __future__ import annotations

import os

_PREFIXES = ("NETARESENAL_", "NETSENTINEL_")


def env(name: str) -> str | None:
    """Return ``NETARESENAL_<name>``, falling back to ``NETSENTINEL_<name>``."""

    for prefix in _PREFIXES:
        value = os.getenv(prefix + name)
        if value is not None:
            return value
    return None
