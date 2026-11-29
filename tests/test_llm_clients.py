"""LLM client tests with mocked HTTP transports (no network access)."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from netsentinel.config.models import Severity
from netsentinel.detectors.base import Event
from netsentinel.errors import LLMError
from netsentinel.llm.base import (
    LLMAnalysis,
    MockLLMClient,
    fallback_analysis,
    parse_llm_analysis,
)
from netsentinel.llm.ollama_client import OllamaClient
from netsentinel.llm.openai_client import OpenAIClient
from netsentinel.llm.prompts import SYSTEM_PROMPT, build_user_prompt

VALID = {
    "severity": "high",
    "category": "port_scan",
    "summary": "A host probed many ports on a single target.",
    "evidence": ["25 unique ports in 2.4 seconds", "SYN-only packets"],
    "recommended_action": "Block the source and verify host ownership.",
    "confidence": 0.82,
}


def make_event() -> Event:
    return Event(
        detector="port_scan",
        src_ip="10.0.0.66",
        dst_ip="10.0.0.10",
        severity_hint=Severity.HIGH,
        raw_features={"unique_ports": 25, "window_seconds": 2.4},
    )


def test_ollama_client_parses_structured_response() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/chat"
        body = json.loads(request.content)
        assert body["format"] == "json"
        assert body["stream"] is False
        assert body["messages"][0]["role"] == "system"
        return httpx.Response(200, json={"message": {"content": json.dumps(VALID)}})

    client = OllamaClient(
        base_url="http://ollama.test",
        model="mistral",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    try:
        analysis = client.analyze(make_event())
    finally:
        client.close()

    assert isinstance(analysis, LLMAnalysis)
    assert analysis.severity is Severity.HIGH
    assert analysis.category == "port_scan"
    assert analysis.confidence == pytest.approx(0.82)


def test_openai_client_parses_structured_response() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/chat/completions"
        assert request.headers["authorization"] == "Bearer sk-test"
        body = json.loads(request.content)
        assert body["response_format"] == {"type": "json_object"}
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": json.dumps(VALID)}}]},
        )

    client = OpenAIClient(
        api_key="sk-test",
        base_url="http://openai.test/v1",
        model="gpt-test",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    try:
        analysis = client.analyze(make_event())
    finally:
        client.close()

    assert analysis.severity is Severity.HIGH
    assert analysis.recommended_action.startswith("Block")


def test_openai_retries_without_json_mode_on_400() -> None:
    calls: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        calls.append(body)
        if len(calls) == 1:
            return httpx.Response(400, json={"error": "response_format unsupported"})
        return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(VALID)}}]})

    client = OpenAIClient(
        api_key="sk-test",
        base_url="http://openai.test/v1",
        model="gpt-test",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    try:
        analysis = client.analyze(make_event())
    finally:
        client.close()

    assert len(calls) == 2
    assert "response_format" not in calls[1]
    assert analysis.severity is Severity.HIGH


def test_malformed_llm_json_downgrades_to_other_low() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"message": {"content": "this is not JSON"}})

    client = OllamaClient(
        base_url="http://ollama.test",
        model="mistral",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    try:
        analysis = client.analyze(make_event())
    finally:
        client.close()

    assert analysis.severity is Severity.LOW
    assert analysis.category == "other"
    assert analysis.confidence == 0.0


def test_code_fenced_json_is_accepted() -> None:
    fenced = "```json\n" + json.dumps(VALID) + "\n```"
    analysis = parse_llm_analysis(fenced)
    assert analysis.severity is Severity.HIGH
    assert analysis.evidence == VALID["evidence"]


def test_invalid_confidence_falls_back() -> None:
    payload = dict(VALID)
    payload["confidence"] = 4.2
    analysis = parse_llm_analysis(json.dumps(payload))
    assert analysis.severity is Severity.LOW
    assert analysis.category == "other"


def test_unknown_category_is_normalized_to_other() -> None:
    payload = dict(VALID)
    payload["category"] = "malware"
    analysis = parse_llm_analysis(json.dumps(payload))
    assert analysis.category == "other"


def test_fallback_analysis_is_conservative() -> None:
    analysis = fallback_analysis("timeout")
    assert analysis.severity is Severity.LOW
    assert analysis.category == "other"
    assert analysis.confidence == 0.0


def test_ollama_health_check() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/tags"
        return httpx.Response(200, json={"models": []})

    client = OllamaClient(
        base_url="http://ollama.test",
        model="mistral",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    try:
        assert client.health_check() is True
    finally:
        client.close()


def test_openai_health_check() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/models"
        return httpx.Response(200, json={"data": []})

    client = OpenAIClient(
        api_key="sk-test",
        base_url="http://openai.test/v1",
        model="gpt-test",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    try:
        assert client.health_check() is True
    finally:
        client.close()


def test_openai_requires_api_key() -> None:
    with pytest.raises(LLMError):
        OpenAIClient(api_key="", base_url="http://openai.test/v1", model="gpt-test")


def test_invalid_provider_url_is_unhealthy_not_fatal() -> None:
    ollama = OllamaClient(base_url="not a url", model="mistral")
    try:
        assert ollama.health_check() is False
    finally:
        ollama.close()

    openai = OpenAIClient(api_key="sk-test", base_url="not a url", model="gpt-test")
    try:
        assert openai.health_check() is False
    finally:
        openai.close()


def test_prompt_contains_schema_and_event_data() -> None:
    event = make_event()
    prompt = build_user_prompt(event)
    assert "EVENT_JSON" in prompt
    assert event.id in prompt
    assert "recommended_action" in SYSTEM_PROMPT
    assert "untrusted data" in SYSTEM_PROMPT.lower()


def test_mock_client_returns_valid_analysis() -> None:
    analysis = MockLLMClient().analyze(make_event())
    assert analysis.severity is Severity.HIGH
    assert analysis.summary.startswith("[mock]")
    assert analysis.confidence == pytest.approx(0.55)
