"""Connectivity checks for every configured LLM provider."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from ..config.models import AppConfig, LLMProvider
from ..errors import NetaresenalError
from . import build_llm_client
from .providers import PROVIDERS, ProviderInfo, provider_info


@dataclass(frozen=True, slots=True)
class ProviderCheck:
    """Result of checking one provider's credentials and endpoint."""

    provider: LLMProvider
    label: str
    configured: bool
    ok: bool
    status: str
    detail: str
    latency_ms: float | None = None


def _probe_config(config: AppConfig, info: ProviderInfo) -> AppConfig:
    secrets = config.secrets.model_copy(
        update={"llm_provider": info.provider}
    )
    llm = config.llm.model_copy(
        update={"enabled": True, "timeout_seconds": min(config.llm.timeout_seconds, 8.0)}
    )
    return config.model_copy(update={"secrets": secrets, "llm": llm})


def check_provider(config: AppConfig, provider: LLMProvider | str) -> ProviderCheck:
    """Check one provider without running an analysis request."""

    info = provider_info(provider)
    probe_secrets = config.secrets.model_copy(update={"llm_provider": info.provider})
    api_key, base_url, model = probe_secrets.provider_settings()

    if not base_url.strip():
        return ProviderCheck(
            provider=info.provider,
            label=info.label,
            configured=False,
            ok=False,
            status="missing",
            detail="base URL is empty",
        )
    if not model.strip():
        return ProviderCheck(
            provider=info.provider,
            label=info.label,
            configured=False,
            ok=False,
            status="missing",
            detail="model is empty",
        )
    if info.requires_key and not api_key.strip():
        return ProviderCheck(
            provider=info.provider,
            label=info.label,
            configured=False,
            ok=False,
            status="missing",
            detail="API key is empty",
        )

    started = time.perf_counter()
    try:
        client = build_llm_client(_probe_config(config, info))
    except NetaresenalError as exc:
        return ProviderCheck(
            provider=info.provider,
            label=info.label,
            configured=True,
            ok=False,
            status="failed",
            detail=str(exc),
        )
    if client is None:
        return ProviderCheck(
            provider=info.provider,
            label=info.label,
            configured=True,
            ok=False,
            status="failed",
            detail="LLM analysis is disabled",
        )
    try:
        healthy = client.health_check()
    except Exception as exc:  # provider boundary: never crash the check
        return ProviderCheck(
            provider=info.provider,
            label=info.label,
            configured=True,
            ok=False,
            status="failed",
            detail=f"{type(exc).__name__}: {exc}",
        )
    finally:
        client.close()

    latency = (time.perf_counter() - started) * 1000
    if healthy:
        return ProviderCheck(
            provider=info.provider,
            label=info.label,
            configured=True,
            ok=True,
            status="ok",
            detail=f"{base_url} · {model} · {latency:.0f} ms",
            latency_ms=latency,
        )
    return ProviderCheck(
        provider=info.provider,
        label=info.label,
        configured=True,
        ok=False,
        status="failed",
        detail=f"health check failed for {base_url}",
        latency_ms=latency,
    )


def check_all_providers(config: AppConfig) -> list[ProviderCheck]:
    """Check every built-in provider in parallel."""

    providers = [info.provider for info in PROVIDERS]
    with ThreadPoolExecutor(max_workers=len(providers)) as pool:
        return list(pool.map(lambda provider: check_provider(config, provider), providers))
