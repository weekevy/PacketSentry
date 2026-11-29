"""Pluggable LLM providers."""

from __future__ import annotations

from ..config.models import AppConfig, LLMProvider
from ..errors import ConfigError
from .base import (
    LLMAnalysis,
    LLMClient,
    MockLLMClient,
    fallback_analysis,
    heuristic_analysis,
    parse_llm_analysis,
)
from .ollama_client import OllamaClient
from .openai_client import OpenAIClient
from .prompts import SYSTEM_PROMPT, build_user_prompt


def build_llm_client(config: AppConfig) -> LLMClient | None:
    """Create the configured provider, or None when analysis is disabled."""

    if not config.llm.enabled:
        return None

    secrets = config.secrets
    timeout = config.llm.timeout_seconds

    if secrets.llm_provider is LLMProvider.OLLAMA:
        if not secrets.ollama_base_url.strip() or not secrets.ollama_model.strip():
            raise ConfigError("Ollama requires OLLAMA_BASE_URL and OLLAMA_MODEL")
        return OllamaClient(
            base_url=secrets.ollama_base_url,
            model=secrets.ollama_model,
            timeout=timeout,
        )

    if secrets.llm_provider is LLMProvider.OPENAI:
        if not secrets.openai_api_key.strip():
            raise ConfigError("OpenAI provider selected but OPENAI_API_KEY is empty")
        return OpenAIClient(
            api_key=secrets.openai_api_key,
            base_url=secrets.openai_base_url,
            model=secrets.openai_model,
            timeout=timeout,
        )

    raise ConfigError(f"unsupported LLM provider: {secrets.llm_provider}")


__all__ = [
    "SYSTEM_PROMPT",
    "LLMAnalysis",
    "LLMClient",
    "MockLLMClient",
    "OllamaClient",
    "OpenAIClient",
    "build_llm_client",
    "build_user_prompt",
    "fallback_analysis",
    "heuristic_analysis",
    "parse_llm_analysis",
]
