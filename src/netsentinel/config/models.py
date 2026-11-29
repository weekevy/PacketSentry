"""Pydantic models for configuration and shared domain enums.

All configuration crosses a validation boundary here.  Secrets are kept in a
separate model so they can be excluded from serialization and logs.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

KNOWN_DETECTORS: tuple[str, ...] = ("port_scan", "dns_tunnel", "arp_spoof", "traffic_spike")
KNOWN_CHANNELS: tuple[str, ...] = ("telegram", "discord", "desktop")


class Severity(StrEnum):
    """Operational severity, ordered from least to most urgent."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 10,
    Severity.MEDIUM: 20,
    Severity.HIGH: 30,
    Severity.CRITICAL: 40,
}


def severity_rank(value: Severity | str) -> int:
    """Return the numeric rank of a severity, raising ValueError if invalid."""

    severity = value if isinstance(value, Severity) else Severity(str(value).lower())
    return _SEVERITY_RANK[severity]


def severity_at_least(value: Severity | str, threshold: Severity | str) -> bool:
    """Return True when ``value`` is at least as severe as ``threshold``."""

    return severity_rank(value) >= severity_rank(threshold)


def max_severity(*values: Severity | str) -> Severity:
    """Return the most severe value, defaulting to LOW for an empty input."""

    if not values:
        return Severity.LOW
    return max((v if isinstance(v, Severity) else Severity(str(v).lower()) for v in values), key=severity_rank)


class LLMProvider(StrEnum):
    OLLAMA = "ollama"
    OPENAI = "openai"


class CaptureConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    interface: str = Field(default="eth0", min_length=1)
    bpf_filter: str = "ip or arp"
    window_seconds: float = Field(default=10.0, gt=0, le=3600)
    buffer_size: int = Field(default=5000, ge=1, le=1_000_000)


class DetectionThresholds(BaseModel):
    """Thresholds shared by detectors.

    ``extra="allow"`` lets operators add parameters for custom detectors
    without changing this schema.
    """

    model_config = ConfigDict(extra="allow")

    port_scan_unique_ports: int = Field(default=20, ge=1)
    port_scan_window_seconds: float = Field(default=5.0, gt=0)
    dns_tunnel_entropy_threshold: float = Field(default=4.0, ge=0, le=8)
    dns_tunnel_min_queries: int = Field(default=10, ge=1)
    dns_tunnel_min_label_length: int = Field(default=20, ge=1)
    arp_spoof_window_seconds: float = Field(default=10.0, gt=0)
    arp_spoof_max_tracked_ips: int = Field(default=10_000, ge=1)
    traffic_spike_bytes_per_sec: float = Field(default=10_000_000, gt=0)
    traffic_spike_multiplier: float = Field(default=2.0, ge=1)
    traffic_spike_min_bytes: int = Field(default=100_000, ge=1)
    traffic_spike_baseline_windows: int = Field(default=5, ge=1, le=100)


class DetectionConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: list[str] = Field(default_factory=lambda: list(KNOWN_DETECTORS))
    cooldown_seconds: float = Field(default=60.0, ge=0, le=86_400)
    thresholds: DetectionThresholds = Field(default_factory=DetectionThresholds)

    @field_validator("enabled")
    @classmethod
    def _validate_enabled(cls, values: list[str]) -> list[str]:
        unknown = sorted(set(values) - set(KNOWN_DETECTORS))
        if unknown:
            raise ValueError(
                f"unknown detector(s) in detection.enabled: {', '.join(unknown)}; "
                f"known detectors: {', '.join(KNOWN_DETECTORS)}"
            )
        # Preserve order while removing duplicates.
        return list(dict.fromkeys(values))


class LLMConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    min_severity_to_analyze: Severity = Severity.LOW
    timeout_seconds: float = Field(default=30.0, gt=0, le=600)


class AlertsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: list[str] = Field(default_factory=lambda: ["telegram", "discord"])
    min_severity: Severity = Severity.MEDIUM

    @field_validator("enabled")
    @classmethod
    def _validate_enabled(cls, values: list[str]) -> list[str]:
        unknown = sorted(set(values) - set(KNOWN_CHANNELS))
        if unknown:
            raise ValueError(
                f"unknown alert channel(s) in alerts.enabled: {', '.join(unknown)}; "
                f"known channels: {', '.join(KNOWN_CHANNELS)}"
            )
        return list(dict.fromkeys(values))


class StorageConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    db_path: str = "data/netsentinel.db"
    jsonl_path: str = "data/events.jsonl"


class Secrets(BaseModel):
    """Values sourced exclusively from environment variables / .env."""

    model_config = ConfigDict(extra="ignore")

    llm_provider: LLMProvider = LLMProvider.OLLAMA
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "mistral"
    openai_api_key: str = ""
    openai_base_url: str = "https://api.openai.com/v1"
    openai_model: str = "gpt-4o-mini"
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    discord_webhook_url: str = ""

    def missing_for_run(self, *, llm_enabled: bool, alert_channels: list[str] | tuple[str, ...]) -> list[str]:
        """Return the names of required but empty settings."""

        missing: list[str] = []
        if llm_enabled:
            if self.llm_provider is LLMProvider.OPENAI:
                if not self.openai_api_key.strip():
                    missing.append("OPENAI_API_KEY")
                if not self.openai_base_url.strip():
                    missing.append("OPENAI_BASE_URL")
                if not self.openai_model.strip():
                    missing.append("OPENAI_MODEL")
            else:
                if not self.ollama_base_url.strip():
                    missing.append("OLLAMA_BASE_URL")
                if not self.ollama_model.strip():
                    missing.append("OLLAMA_MODEL")

        channels = set(alert_channels)
        if "telegram" in channels:
            if not self.telegram_bot_token.strip():
                missing.append("TELEGRAM_BOT_TOKEN")
            if not self.telegram_chat_id.strip():
                missing.append("TELEGRAM_CHAT_ID")
        if "discord" in channels and not self.discord_webhook_url.strip():
            missing.append("DISCORD_WEBHOOK_URL")
        return missing


class DetectionRule(BaseModel):
    """One entry from config/detection_rules.json."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=120)
    detector: str = Field(min_length=1)
    params: dict[str, Any] = Field(default_factory=dict)
    severity: Severity
    enabled: bool = True

    @field_validator("detector")
    @classmethod
    def _validate_detector(cls, value: str) -> str:
        if value not in KNOWN_DETECTORS:
            raise ValueError(
                f"unknown detector {value!r}; known detectors: {', '.join(KNOWN_DETECTORS)}"
            )
        return value


class AppConfig(BaseModel):
    """Fully validated runtime configuration."""

    model_config = ConfigDict(extra="forbid")

    capture: CaptureConfig = Field(default_factory=CaptureConfig)
    detection: DetectionConfig = Field(default_factory=DetectionConfig)
    llm: LLMConfig = Field(default_factory=LLMConfig)
    alerts: AlertsConfig = Field(default_factory=AlertsConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)
    secrets: Secrets = Field(default_factory=Secrets, exclude=True)

    def missing_required_settings(self) -> list[str]:
        return self.secrets.missing_for_run(
            llm_enabled=self.llm.enabled,
            alert_channels=self.alerts.enabled,
        )


Category = Literal["port_scan", "dns_tunnel", "arp_spoof", "traffic_spike", "other"]
