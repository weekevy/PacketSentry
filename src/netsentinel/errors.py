"""Exception hierarchy used across NetSentinel-AI."""

from __future__ import annotations


class NetSentinelError(Exception):
    """Base class for all expected NetSentinel-AI failures."""


class ConfigError(NetSentinelError):
    """Configuration is missing, malformed, or inconsistent."""


class CaptureError(NetSentinelError):
    """Packet capture could not be started or failed unexpectedly."""


class LLMError(NetSentinelError):
    """An LLM provider request failed or returned an unusable response."""


class AlertError(NetSentinelError):
    """An alert could not be delivered."""


class WizardError(NetSentinelError):
    """The interactive setup wizard cannot continue."""
