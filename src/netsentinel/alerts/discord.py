"""Discord webhook alert channel."""

from __future__ import annotations

import logging
from urllib.parse import urlparse

import httpx

from .base import SEVERITY_COLORS, Alert, AlertChannel

logger = logging.getLogger(__name__)


class DiscordChannel(AlertChannel):
    name = "discord"

    def __init__(
        self,
        *,
        webhook_url: str,
        timeout: float = 10.0,
        client: httpx.Client | None = None,
    ) -> None:
        super().__init__(timeout)
        self._webhook_url = webhook_url.strip()
        self._client = client or httpx.Client(timeout=timeout)

    def is_configured(self) -> bool:
        if not self._webhook_url:
            return False
        parsed = urlparse(self._webhook_url)
        return parsed.scheme in {"https", "http"} and bool(parsed.netloc)

    def send(self, alert: Alert) -> bool:
        if not self.is_configured():
            return False

        event = alert.event
        evidence = "\n".join(f"• {item}" for item in alert.analysis.evidence)[:1024] or "—"
        embed = {
            "title": f"[{alert.final_severity.value.upper()}] {event.detector} detected",
            "description": alert.analysis.summary[:2000],
            "color": SEVERITY_COLORS[alert.final_severity],
            "timestamp": alert.created_at.isoformat(),
            "fields": [
                {"name": "Source", "value": (event.src_ip or "unknown")[:1024], "inline": True},
                {"name": "Destination", "value": (event.dst_ip or "unknown")[:1024], "inline": True},
                {"name": "Confidence", "value": f"{alert.analysis.confidence:.0%}", "inline": True},
                {"name": "Evidence", "value": evidence, "inline": False},
                {
                    "name": "Recommended action",
                    "value": (alert.analysis.recommended_action or "Review manually.")[:1024],
                    "inline": False,
                },
            ],
            "footer": {"text": f"NetSentinel-AI • event {event.id}"},
        }
        payload = {
            "username": "NetSentinel-AI",
            "embeds": [embed],
            "allowed_mentions": {"parse": []},
        }
        try:
            response = self._client.post(self._webhook_url, json=payload)
        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
            # Never include the URL: it is a secret.
            logger.error("Discord delivery failed (%s)", type(exc).__name__)
            return False
        if response.status_code not in (200, 204):
            logger.error("Discord rejected the alert (HTTP %s)", response.status_code)
            return False
        return True

    def close(self) -> None:
        self._client.close()
