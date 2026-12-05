"""Checks for the all-provider connectivity diagnostics."""

from __future__ import annotations

import pytest

from netaresenal.config.models import AppConfig, LLMProvider, Secrets
from netaresenal.llm import diagnostics
from netaresenal.llm.base import LLMClient
from netaresenal.llm.diagnostics import check_all_providers, check_provider


class FakeClient(LLMClient):
    name = "fake"

    def __init__(self, healthy: bool) -> None:
        super().__init__()
        self.healthy = healthy

    def analyze(self, event: object) -> object:
        raise NotImplementedError

    def health_check(self) -> bool:
        return self.healthy


def test_missing_key_is_reported_without_network() -> None:
    config = AppConfig(secrets=Secrets(llm_provider=LLMProvider.OPENAI))

    result = check_provider(config, LLMProvider.OPENAI)

    assert result.configured is False
    assert result.ok is False
    assert result.status == "missing"
    assert "API key" in result.detail


def test_check_provider_uses_fake_healthy_client(monkeypatch: pytest.MonkeyPatch) -> None:
    config = AppConfig(
        secrets=Secrets(llm_provider=LLMProvider.OPENAI, openai_api_key="sk-test")
    )
    monkeypatch.setattr(diagnostics, "build_llm_client", lambda probe: FakeClient(True))

    result = check_provider(config, LLMProvider.OPENAI)

    assert result.configured is True
    assert result.ok is True
    assert result.status == "ok"
    assert result.latency_ms is not None


def test_check_all_providers_covers_every_builtin(monkeypatch: pytest.MonkeyPatch) -> None:
    config = AppConfig(
        secrets=Secrets(
            llm_provider=LLMProvider.DEEPSEEK,
            openai_api_key="sk-openai",
            deepseek_api_key="sk-deepseek",
            anthropic_api_key="sk-anthropic",
        )
    )
    monkeypatch.setattr(diagnostics, "build_llm_client", lambda probe: FakeClient(True))

    results = check_all_providers(config)

    assert {result.provider for result in results} == {
        LLMProvider.OLLAMA,
        LLMProvider.OPENAI,
        LLMProvider.DEEPSEEK,
        LLMProvider.ANTHROPIC,
        LLMProvider.CUSTOM,
    }
    assert all(result.ok for result in results)
