"""Alert delivery channels."""

from __future__ import annotations

import logging

from ..config.models import AppConfig
from .base import Alert, AlertChannel, build_test_alert, format_alert_html, format_alert_text
from .desktop import DesktopChannel
from .discord import DiscordChannel
from .telegram import TelegramChannel

logger = logging.getLogger(__name__)


def build_channels(config: AppConfig) -> list[AlertChannel]:
    """Instantiate every enabled and fully configured channel."""

    secrets = config.secrets
    channels: list[AlertChannel] = []

    for name in config.alerts.enabled:
        if name == "telegram":
            if secrets.telegram_bot_token and secrets.telegram_chat_id:
                channels.append(
                    TelegramChannel(
                        bot_token=secrets.telegram_bot_token,
                        chat_id=secrets.telegram_chat_id,
                    )
                )
            else:
                logger.warning("Telegram is enabled but TELEGRAM_BOT_TOKEN/TELEGRAM_CHAT_ID are missing")
        elif name == "discord":
            if secrets.discord_webhook_url:
                channels.append(DiscordChannel(webhook_url=secrets.discord_webhook_url))
            else:
                logger.warning("Discord is enabled but DISCORD_WEBHOOK_URL is missing")
        elif name == "desktop":
            channel = DesktopChannel()
            if channel.is_configured():
                channels.append(channel)
            else:
                logger.warning("Desktop alerts are enabled but no notification backend is available")
        else:  # pragma: no cover - validated by config model
            logger.warning("Unknown alert channel: %s", name)

    return channels


__all__ = [
    "Alert",
    "AlertChannel",
    "DesktopChannel",
    "DiscordChannel",
    "TelegramChannel",
    "build_channels",
    "build_test_alert",
    "format_alert_html",
    "format_alert_text",
]
