"""Configuration loader and validation tests."""

from __future__ import annotations

import json
import stat
from pathlib import Path
from typing import Any

import pytest
import yaml

from netsentinel.config.loader import (
    config_to_dict,
    is_first_run,
    load_all,
    load_config,
    load_rules,
    write_config,
    write_env,
)
from netsentinel.config.models import LLMProvider, Secrets, Severity
from netsentinel.errors import ConfigError


def base_config() -> dict[str, Any]:
    return {
        "capture": {
            "interface": "eth0",
            "bpf_filter": "ip or arp",
            "window_seconds": 10,
            "buffer_size": 5000,
        },
        "detection": {
            "enabled": ["port_scan", "dns_tunnel", "arp_spoof", "traffic_spike"],
            "cooldown_seconds": 60,
            "thresholds": {
                "port_scan_unique_ports": 20,
                "port_scan_window_seconds": 5,
                "dns_tunnel_entropy_threshold": 4.0,
                "traffic_spike_bytes_per_sec": 10_000_000,
            },
        },
        "llm": {
            "enabled": True,
            "min_severity_to_analyze": "low",
            "timeout_seconds": 30,
        },
        "alerts": {"enabled": ["telegram", "discord"], "min_severity": "medium"},
        "storage": {
            "db_path": "data/netsentinel.db",
            "jsonl_path": "data/events.jsonl",
        },
    }


def write_files(
    tmp_path: Path,
    *,
    config: dict[str, Any] | None = None,
    env: str = "LLM_PROVIDER=ollama\nOLLAMA_MODEL=mistral\n",
) -> tuple[Path, Path]:
    config_path = tmp_path / "config" / "config.yaml"
    config_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.write_text(yaml.safe_dump(config or base_config(), sort_keys=False), encoding="utf-8")
    env_path = tmp_path / ".env"
    env_path.write_text(env, encoding="utf-8")
    return config_path, env_path


def test_load_config_from_yaml_and_env(tmp_path: Path) -> None:
    config_path, env_path = write_files(
        tmp_path,
        env="LLM_PROVIDER=openai\nOPENAI_API_KEY=sk-test\nOPENAI_MODEL=gpt-test\n",
    )
    cfg = load_config(config_path, env_path)

    assert cfg.capture.interface == "eth0"
    assert cfg.capture.window_seconds == 10
    assert cfg.llm.min_severity_to_analyze is Severity.LOW
    assert cfg.alerts.min_severity is Severity.MEDIUM
    assert cfg.detection.thresholds.port_scan_unique_ports == 20
    assert cfg.secrets.llm_provider is LLMProvider.OPENAI
    assert cfg.secrets.openai_api_key == "sk-test"
    assert cfg.secrets.openai_model == "gpt-test"


def test_load_config_uses_defaults_for_empty_mapping(tmp_path: Path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text("{}\n", encoding="utf-8")
    cfg = load_config(config_path, tmp_path / "missing.env")
    assert cfg.capture.interface == "eth0"
    assert cfg.llm.enabled is True
    assert cfg.storage.db_path == "data/netsentinel.db"


def test_missing_config_raises(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "nope.yaml", tmp_path / ".env")


def test_invalid_severity_raises(tmp_path: Path) -> None:
    config = base_config()
    config["llm"]["min_severity_to_analyze"] = "urgent"
    config_path, env_path = write_files(tmp_path, config=config)
    with pytest.raises(ConfigError, match="min_severity_to_analyze"):
        load_config(config_path, env_path)


def test_unknown_detector_raises(tmp_path: Path) -> None:
    config = base_config()
    config["detection"]["enabled"] = ["port_scan", "made_up"]
    config_path, env_path = write_files(tmp_path, config=config)
    with pytest.raises(ConfigError, match="unknown detector"):
        load_config(config_path, env_path)


def test_unknown_alert_channel_raises(tmp_path: Path) -> None:
    config = base_config()
    config["alerts"]["enabled"] = ["telegram", "carrier_pigeon"]
    config_path, env_path = write_files(tmp_path, config=config)
    with pytest.raises(ConfigError, match="unknown alert channel"):
        load_config(config_path, env_path)


def test_invalid_provider_raises(tmp_path: Path) -> None:
    config_path, env_path = write_files(tmp_path, env="LLM_PROVIDER=magic\n")
    with pytest.raises(ConfigError, match="invalid LLM_PROVIDER"):
        load_config(config_path, env_path)


def test_missing_required_secrets(tmp_path: Path) -> None:
    config_path, env_path = write_files(
        tmp_path,
        env="LLM_PROVIDER=openai\nOPENAI_API_KEY=\n",
    )
    cfg = load_config(config_path, env_path)
    missing = cfg.missing_required_settings()
    assert "OPENAI_API_KEY" in missing
    assert "TELEGRAM_BOT_TOKEN" in missing
    assert "DISCORD_WEBHOOK_URL" in missing


def test_load_rules_list_and_wrapper(tmp_path: Path) -> None:
    rules = [
        {
            "name": "scan",
            "detector": "port_scan",
            "params": {"port_scan_unique_ports": 10},
            "severity": "high",
        }
    ]
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(rules), encoding="utf-8")
    loaded = load_rules(path)
    assert len(loaded) == 1
    assert loaded[0].severity is Severity.HIGH

    path.write_text(json.dumps({"rules": rules}), encoding="utf-8")
    assert len(load_rules(path)) == 1


def test_duplicate_rule_names_rejected(tmp_path: Path) -> None:
    rules = [
        {"name": "dup", "detector": "port_scan", "severity": "high"},
        {"name": "dup", "detector": "dns_tunnel", "severity": "high"},
    ]
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(rules), encoding="utf-8")
    with pytest.raises(ConfigError, match="duplicate rule name"):
        load_rules(path)


def test_unknown_rule_detector_rejected(tmp_path: Path) -> None:
    path = tmp_path / "rules.json"
    path.write_text(
        json.dumps([{"name": "x", "detector": "not_real", "severity": "high"}]),
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="unknown detector"):
        load_rules(path)


def test_first_run_detection(tmp_path: Path) -> None:
    env_path = tmp_path / ".env"
    assert is_first_run(env_path) is True

    env_path.write_text("LLM_PROVIDER=ollama\n", encoding="utf-8")
    assert is_first_run(env_path) is False

    env_path.write_text("LLM_PROVIDER=openai\nOPENAI_API_KEY=\n", encoding="utf-8")
    assert is_first_run(env_path) is True

    env_path.write_text("LLM_PROVIDER=openai\nOPENAI_API_KEY=sk-test\n", encoding="utf-8")
    assert is_first_run(env_path) is False


def test_first_run_understands_additional_providers(tmp_path: Path) -> None:
    env_path = tmp_path / ".env"

    env_path.write_text("LLM_PROVIDER=deepseek\n", encoding="utf-8")
    assert is_first_run(env_path) is True
    env_path.write_text("LLM_PROVIDER=deepseek\nDEEPSEEK_API_KEY=sk\n", encoding="utf-8")
    assert is_first_run(env_path) is False

    env_path.write_text("LLM_PROVIDER=anthropic\n", encoding="utf-8")
    assert is_first_run(env_path) is True
    env_path.write_text("LLM_PROVIDER=anthropic\nANTHROPIC_API_KEY=sk-ant\n", encoding="utf-8")
    assert is_first_run(env_path) is False

    env_path.write_text("LLM_PROVIDER=custom\nCUSTOM_BASE_URL=http://local/v1\n", encoding="utf-8")
    assert is_first_run(env_path) is True
    env_path.write_text(
        "LLM_PROVIDER=custom\nCUSTOM_BASE_URL=http://local/v1\nCUSTOM_MODEL=local\n",
        encoding="utf-8",
    )
    assert is_first_run(env_path) is False


def test_first_run_respects_environment_variables(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_path = tmp_path / ".env"

    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    assert is_first_run(env_path) is False

    monkeypatch.setenv("LLM_PROVIDER", "openai")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    assert is_first_run(env_path) is True

    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    assert is_first_run(env_path) is False

    # A real environment variable wins over a contradictory .env file.
    env_path.write_text("LLM_PROVIDER=ollama\n", encoding="utf-8")
    monkeypatch.setenv("LLM_PROVIDER", "openai")
    assert is_first_run(env_path) is False


def test_write_env_is_private_and_complete(tmp_path: Path) -> None:
    config_path, env_path = write_files(
        tmp_path,
        env="LLM_PROVIDER=openai\nOPENAI_API_KEY=sk-test\n",
    )
    cfg = load_config(config_path, env_path)
    target = tmp_path / "written.env"
    write_env(target, cfg.secrets)

    mode = stat.S_IMODE(target.stat().st_mode)
    assert mode == 0o600
    text = target.read_text(encoding="utf-8")
    assert "LLM_PROVIDER=openai" in text
    assert "OPENAI_API_KEY=sk-test" in text
    assert "DEEPSEEK_API_KEY=" in text
    assert "ANTHROPIC_API_KEY=" in text
    assert "CUSTOM_MODEL=local-model" in text
    assert "TELEGRAM_BOT_TOKEN=" in text


def test_write_config_never_contains_secrets(tmp_path: Path) -> None:
    config_path, env_path = write_files(
        tmp_path,
        env="LLM_PROVIDER=openai\nOPENAI_API_KEY=sk-secret\n",
    )
    cfg = load_config(config_path, env_path)
    target = tmp_path / "written.yaml"
    write_config(target, cfg)

    text = target.read_text(encoding="utf-8")
    raw = yaml.safe_load(text)
    assert "secrets" not in raw
    assert "sk-secret" not in text
    assert raw["capture"]["interface"] == "eth0"
    assert raw["llm"]["min_severity_to_analyze"] == "low"


def test_config_to_dict_excludes_secrets(tmp_path: Path) -> None:
    config_path, env_path = write_files(tmp_path, env="LLM_PROVIDER=openai\nOPENAI_API_KEY=sk-test\n")
    cfg = load_config(config_path, env_path)
    data = config_to_dict(cfg)
    assert "secrets" not in data
    assert data["alerts"]["min_severity"] == "medium"


def test_load_all_bundles_rules(tmp_path: Path) -> None:
    config_path, env_path = write_files(tmp_path)
    rules_path = config_path.parent / "detection_rules.json"
    rules_path.write_text(
        json.dumps(
            [{"name": "scan", "detector": "port_scan", "params": {}, "severity": "high"}]
        ),
        encoding="utf-8",
    )
    cfg, rules = load_all(config_path, env_path)
    assert cfg.capture.interface == "eth0"
    assert rules[0].name == "scan"


def test_provider_settings_round_trip() -> None:
    secrets = Secrets()
    updated = secrets.with_provider_settings(
        LLMProvider.DEEPSEEK,
        api_key="sk-deepseek",
        base_url="https://api.deepseek.com/v1",
        model="deepseek-chat",
    )

    assert updated.llm_provider is LLMProvider.DEEPSEEK
    assert updated.provider_settings() == (
        "sk-deepseek",
        "https://api.deepseek.com/v1",
        "deepseek-chat",
    )
    assert updated.missing_for_run(llm_enabled=True, alert_channels=[]) == []
