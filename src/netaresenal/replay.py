"""Offline replay of pcaps and JSON packet fixtures through the detectors."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .capture.packet_parser import Packet
from .capture.tshark_runner import load_capture_source
from .config.loader import is_first_run, load_all
from .config.models import AppConfig, Severity, max_severity
from .detectors.base import Detector, Event
from .detectors.registry import DetectorRegistry
from .errors import ConfigError
from .llm import build_llm_client
from .llm.base import LLMAnalysis, LLMClient, MockLLMClient, heuristic_analysis


@dataclass(slots=True)
class ReplayItem:
    event: Event
    analysis: LLMAnalysis
    final_severity: Severity


@dataclass(slots=True)
class ReplayResult:
    source: Path
    mode: str
    packet_count: int
    window_count: int
    items: list[ReplayItem] = field(default_factory=list)
    detectors: list[str] = field(default_factory=list)


def group_windows(packets: list[Packet], window_seconds: float) -> list[list[Packet]]:
    """Split timestamp-sorted packets into non-overlapping analysis windows."""

    if not packets:
        return []
    ordered = sorted(packets, key=lambda packet: packet.timestamp)
    windows: list[list[Packet]] = []
    current: list[Packet] = []
    start = ordered[0].timestamp
    for packet in ordered:
        if current and packet.timestamp - start >= window_seconds:
            windows.append(current)
            current = []
            start = packet.timestamp
        current.append(packet)
    if current:
        windows.append(current)
    return windows


def _build_client(
    config: AppConfig,
    *,
    use_llm: bool,
    mock_llm: bool,
    env_path: str | None,
) -> tuple[LLMClient | None, str]:
    if mock_llm:
        return MockLLMClient(), "mock"
    if not use_llm:
        return None, "heuristic"
    if not config.llm.enabled:
        return None, "heuristic (LLM disabled)"
    if is_first_run(env_path):
        return MockLLMClient(), "mock (no .env configured)"
    try:
        client = build_llm_client(config)
    except ConfigError as exc:
        return MockLLMClient(), f"mock ({exc})"
    if client is None:
        return None, "heuristic (LLM disabled)"
    if not client.health_check():
        client.close()
        return MockLLMClient(), "mock (provider unreachable)"
    return client, f"{client.name} (live)"


def replay_file(
    path: str | Path,
    *,
    config_path: str | None = None,
    env_path: str | None = None,
    use_llm: bool = True,
    mock_llm: bool = False,
) -> ReplayResult:
    """Run all enabled detectors against a capture file, without persistence."""

    config, rules = load_all(config_path, env_path)
    detectors: list[Detector] = DetectorRegistry.build(config, rules)
    packets = load_capture_source(path)
    windows = group_windows(packets, float(config.capture.window_seconds))
    client, mode = _build_client(config, use_llm=use_llm, mock_llm=mock_llm, env_path=env_path)

    items: list[ReplayItem] = []
    try:
        for window in windows:
            for detector in detectors:
                try:
                    events = detector.analyze(window)
                except Exception:
                    continue
                for event in events:
                    if client is None:
                        analysis = heuristic_analysis(event)
                    else:
                        try:
                            analysis = client.analyze(event)
                        except Exception:
                            analysis = heuristic_analysis(event)
                    items.append(
                        ReplayItem(
                            event=event,
                            analysis=analysis,
                            final_severity=max_severity(event.severity_hint, analysis.severity),
                        )
                    )
    finally:
        if client is not None:
            client.close()

    return ReplayResult(
        source=Path(path),
        mode=mode,
        packet_count=len(packets),
        window_count=len(windows),
        items=items,
        detectors=[detector.name for detector in detectors],
    )
