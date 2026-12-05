"""Provider metadata used by the CLI, shell, and LLM factory."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from ..config.models import LLMProvider

ApiStyle = Literal["ollama", "openai", "anthropic"]


@dataclass(frozen=True, slots=True)
class ProviderInfo:
    """Display metadata and defaults for one LLM provider."""

    provider: LLMProvider
    label: str
    base_url: str
    model: str
    requires_key: bool
    api_style: ApiStyle


PROVIDERS: tuple[ProviderInfo, ...] = (
    ProviderInfo(
        provider=LLMProvider.OLLAMA,
        label="Ollama (local)",
        base_url="http://localhost:11434",
        model="mistral",
        requires_key=False,
        api_style="ollama",
    ),
    ProviderInfo(
        provider=LLMProvider.OPENAI,
        label="OpenAI",
        base_url="https://api.openai.com/v1",
        model="gpt-4o-mini",
        requires_key=True,
        api_style="openai",
    ),
    ProviderInfo(
        provider=LLMProvider.ANTHROPIC,
        label="Anthropic Claude",
        base_url="https://api.anthropic.com/v1",
        model="claude-3-5-sonnet-latest",
        requires_key=True,
        api_style="anthropic",
    ),
    ProviderInfo(
        provider=LLMProvider.DEEPSEEK,
        label="DeepSeek",
        base_url="https://api.deepseek.com/v1",
        model="deepseek-chat",
        requires_key=True,
        api_style="openai",
    ),
    ProviderInfo(
        provider=LLMProvider.CUSTOM,
        label="Custom OpenAI-compatible",
        base_url="http://localhost:8000/v1",
        model="local-model",
        requires_key=False,
        api_style="openai",
    ),
)

PROVIDER_INFO: dict[LLMProvider, ProviderInfo] = {
    info.provider: info for info in PROVIDERS
}


def provider_info(provider: LLMProvider | str) -> ProviderInfo:
    """Return metadata for a provider, defaulting to Ollama."""

    try:
        key = provider if isinstance(provider, LLMProvider) else LLMProvider(str(provider))
    except ValueError:
        key = LLMProvider.OLLAMA
    return PROVIDER_INFO[key]


def provider_labels() -> dict[str, str]:
    """Return ``{value: label}`` for menus."""

    return {info.provider.value: info.label for info in PROVIDERS}
