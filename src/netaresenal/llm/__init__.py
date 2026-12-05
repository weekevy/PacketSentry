"""Pluggable LLM providers."""

from __future__ import annotations

from ..config.models import AppConfig, LLMProvider
from ..errors import ConfigError
from .anthropic_client import AnthropicClient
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
from .prompts import PACKET_REVIEW_DETECTOR, SYSTEM_PROMPT, build_user_prompt
from .providers import PROVIDERS, ProviderInfo, provider_info, provider_labels


def build_llm_client(config: AppConfig) -> LLMClient | None:
    """Create the configured provider, or None when analysis is disabled."""

    if not config.llm.enabled:
        return None

    secrets = config.secrets
    timeout = config.llm.timeout_seconds
    provider = secrets.llm_provider
    api_key, base_url, model = secrets.provider_settings()
    info = provider_info(provider)

    if not base_url.strip():
        raise ConfigError(f"{info.label} requires a base URL")
    if not model.strip():
        raise ConfigError(f"{info.label} requires a model")

    if provider is LLMProvider.OLLAMA:
        return OllamaClient(base_url=base_url, model=model, timeout=timeout)

    if provider is LLMProvider.ANTHROPIC:
        if not api_key.strip():
            raise ConfigError("Anthropic provider selected but ANTHROPIC_API_KEY is empty")
        return AnthropicClient(
            api_key=api_key,
            base_url=base_url,
            model=model,
            timeout=timeout,
        )

    if info.requires_key and not api_key.strip():
        raise ConfigError(f"{info.label} provider selected but its API key is empty")
    # Custom OpenAI-compatible servers often run without authentication; the
    # OpenAI client still sends a placeholder bearer token in that case.
    return OpenAIClient(
        api_key=api_key or "not-needed",
        base_url=base_url,
        model=model,
        timeout=timeout,
    )


__all__ = [
    "PACKET_REVIEW_DETECTOR",
    "PROVIDERS",
    "SYSTEM_PROMPT",
    "AnthropicClient",
    "LLMAnalysis",
    "LLMClient",
    "MockLLMClient",
    "OllamaClient",
    "OpenAIClient",
    "ProviderInfo",
    "build_llm_client",
    "build_user_prompt",
    "fallback_analysis",
    "heuristic_analysis",
    "parse_llm_analysis",
    "provider_info",
    "provider_labels",
]
