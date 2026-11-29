"""Desktop notification channel (notify-send / osascript / PowerShell)."""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import sys

from .base import Alert, AlertChannel, format_alert_text

logger = logging.getLogger(__name__)


class DesktopChannel(AlertChannel):
    name = "desktop"

    def _backend(self) -> str | None:
        if shutil.which("notify-send"):
            return "notify-send"
        if sys.platform == "darwin" and shutil.which("osascript"):
            return "osascript"
        if os.name == "nt":
            return "powershell"
        return None

    def is_configured(self) -> bool:
        return self._backend() is not None

    def send(self, alert: Alert) -> bool:
        backend = self._backend()
        if backend is None:
            logger.warning("No desktop notification backend is available")
            return False

        title = f"NetSentinel-AI: {alert.final_severity.value.upper()} {alert.event.detector}"
        body = format_alert_text(alert)

        try:
            if backend == "notify-send":
                urgency = {
                    "low": "low",
                    "medium": "normal",
                    "high": "critical",
                    "critical": "critical",
                }[alert.final_severity.value]
                result = subprocess.run(
                    ["notify-send", "-u", urgency, "-a", "NetSentinel-AI", title, body],
                    capture_output=True,
                    timeout=self.timeout,
                    check=False,
                )
            elif backend == "osascript":
                script = (
                    f"display notification {json.dumps(body)} "
                    f"with title {json.dumps(title)}"
                )
                result = subprocess.run(
                    ["osascript", "-e", script],
                    capture_output=True,
                    timeout=self.timeout,
                    check=False,
                )
            else:
                safe_title = title.replace("'", "''")
                safe_body = body.replace("'", "''")
                script = (
                    "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, "
                    "ContentType = WindowsRuntime] > $null; "
                    "$template = [Windows.UI.Notifications.ToastNotificationManager]::"
                    "GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02); "
                    "$text = $template.GetElementsByTagName('text'); "
                    f"$text.Item(0).AppendChild($template.CreateTextNode('{safe_title}')) > $null; "
                    f"$text.Item(1).AppendChild($template.CreateTextNode('{safe_body}')) > $null; "
                    "$toast = [Windows.UI.Notifications.ToastNotification]::new($template); "
                    "[Windows.UI.Notifications.ToastNotificationManager]::"
                    "CreateToastNotifier('NetSentinel-AI').Show($toast)"
                )
                result = subprocess.run(
                    ["powershell", "-NoProfile", "-Command", script],
                    capture_output=True,
                    timeout=self.timeout,
                    check=False,
                )
        except (OSError, subprocess.TimeoutExpired) as exc:
            logger.error("Desktop notification failed (%s)", type(exc).__name__)
            return False

        if result.returncode != 0:
            logger.error("Desktop notification backend exited with code %s", result.returncode)
            return False
        return True
