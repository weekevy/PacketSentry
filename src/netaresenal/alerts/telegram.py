"""Telegram Bot API alert channel."""

from __future__ import annotations

import logging

import httpx

from .base import Alert, AlertChannel, format_alert_html

logger = logging.getLogger(__name__)


class TelegramChannel(AlertChannel):
    name = "telegram"

    def __init__(
        self,
        *,
        bot_token: str,
        chat_id: str,
        timeout: float = 10.0,
        client: httpx.Client | None = None,
    ) -> None:
        super().__init__(timeout)
        self._bot_token = bot_token.strip()
        self._chat_id = chat_id.strip()
        self._url = f"https://api.telegram.org/bot{self._bot_token}/sendMessage"
        self._client = client or httpx.Client(timeout=timeout)

    def is_configured(self) -> bool:
        return bool(self._bot_token and self._chat_id)

    def send(self, alert: Alert) -> bool:
        if not self.is_configured():
            return False
        payload = {
            "chat_id": self._chat_id,
            "text": format_alert_html(alert),
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }
        try:
            response = self._client.post(self._url, json=payload)
        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
            # Never include the URL: it contains the bot token.
            logger.error("Telegram delivery failed (%s)", type(exc).__name__)
            return False
        if response.status_code >= 400:
            logger.error("Telegram rejected the alert (HTTP %s)", response.status_code)
            return False
        return True

    def close(self) -> None:
        self._client.close()
