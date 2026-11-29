"""Storage and alert-channel tests."""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from netsentinel.alerts.base import build_test_alert, format_alert_text
from netsentinel.alerts.discord import DiscordChannel
from netsentinel.alerts.telegram import TelegramChannel
from netsentinel.config.models import Severity
from netsentinel.detectors.base import Event
from netsentinel.llm.base import LLMAnalysis
from netsentinel.storage.db import Database
from netsentinel.storage.events import EventStore, read_events


def make_event() -> Event:
    return Event(
        detector="port_scan",
        src_ip="10.0.0.66",
        dst_ip="10.0.0.10",
        severity_hint=Severity.HIGH,
        raw_features={"unique_ports": 25},
    )


def test_database_round_trip(tmp_path: Path) -> None:
    db = Database(tmp_path / "netsentinel.db")
    try:
        event = make_event()
        analysis = LLMAnalysis(
            severity=Severity.HIGH,
            category="port_scan",
            summary="Port scan detected.",
            evidence=["25 ports"],
            recommended_action="Block the source.",
            confidence=0.9,
        )
        alert = build_test_alert(Severity.HIGH)
        alert.event = event
        alert.analysis = analysis
        alert.final_severity = Severity.HIGH

        db.insert_event(event)
        db.insert_alert(alert)
        db.update_alert_dispatched(alert.id, ["telegram"])

        assert db.count_events() == 1
        assert db.count_alerts() == 1
        rows = db.recent_alerts(5)
        assert rows[0]["detector"] == "port_scan"
        assert rows[0]["dispatched_to"] == ["telegram"]
        assert db.severity_counts()["high"] == 1
    finally:
        db.close()


def test_jsonl_event_store(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    event = make_event()
    analysis = LLMAnalysis(
        severity=Severity.MEDIUM,
        category="port_scan",
        summary="Suspicious scan.",
        confidence=0.5,
    )
    store = EventStore(path)
    store.append(event, analysis)
    store.append(event)
    store.close()

    records = read_events(path)
    assert len(records) == 2
    assert records[0]["event"]["id"] == event.id
    assert records[0]["analysis"]["summary"] == "Suspicious scan."
    assert "analysis" not in records[1]


def test_telegram_channel_sends_html() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/sendMessage")
        body = json.loads(request.content)
        assert body["parse_mode"] == "HTML"
        assert body["chat_id"] == "123"
        assert "HIGH" in body["text"]
        return httpx.Response(200, json={"ok": True})

    channel = TelegramChannel(
        bot_token="123:token",
        chat_id="123",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    try:
        assert channel.is_configured() is True
        assert channel.send(build_test_alert()) is True
    finally:
        channel.close()


def test_discord_channel_sends_embed() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        assert body["username"] == "NetSentinel-AI"
        assert body["embeds"][0]["title"].startswith("[HIGH]")
        assert body["allowed_mentions"] == {"parse": []}
        return httpx.Response(204)

    channel = DiscordChannel(
        webhook_url="https://discord.example/api/webhooks/1/abc",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    try:
        assert channel.is_configured() is True
        assert channel.send(build_test_alert()) is True
    finally:
        channel.close()


def test_discord_rejects_invalid_webhook() -> None:
    channel = DiscordChannel(webhook_url="not-a-url")
    try:
        assert channel.is_configured() is False
        assert channel.send(build_test_alert()) is False
    finally:
        channel.close()


def test_alert_text_contains_operator_context() -> None:
    text = format_alert_text(build_test_alert())
    assert "Source:" in text
    assert "Recommended action:" in text
    assert "Confidence: 100%" in text
