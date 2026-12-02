"""Replay and windowing tests against the bundled fixture."""

from __future__ import annotations

from pathlib import Path

from netsentinel.capture.packet_parser import Packet
from netsentinel.replay import group_windows, replay_file

REPO = Path(__file__).resolve().parents[1]
FIXTURE = REPO / "tests" / "fixtures" / "sample_packets.json"
CONFIG = REPO / "config" / "config.yaml"


def test_group_windows_splits_by_elapsed_time() -> None:
    packets = [
        Packet(timestamp=0.0, src_ip="10.0.0.1"),
        Packet(timestamp=5.0, src_ip="10.0.0.1"),
        Packet(timestamp=10.0, src_ip="10.0.0.1"),
        Packet(timestamp=11.0, src_ip="10.0.0.1"),
    ]
    windows = group_windows(packets, 10.0)
    assert [len(window) for window in windows] == [2, 2]


def test_replay_fixture_fires_all_detectors_with_mock_llm(tmp_path: Path) -> None:
    result = replay_file(
        FIXTURE,
        config_path=str(CONFIG),
        env_path=str(tmp_path / "missing.env"),
        mock_llm=True,
    )

    assert result.packet_count == 61
    assert result.window_count == 1
    assert set(result.detectors) == {
        "port_scan",
        "dns_tunnel",
        "arp_spoof",
        "traffic_spike",
        "wifi_deauth",
        "router_admin",
        "beaconing",
    }
    assert result.mode.startswith("mock")

    fired = {item.event.detector for item in result.items}
    assert fired == {"port_scan", "dns_tunnel", "arp_spoof", "traffic_spike"}
    for item in result.items:
        assert item.analysis.confidence > 0
        assert item.analysis.summary
        assert item.final_severity.value in {"low", "medium", "high", "critical"}


def test_replay_without_llm_uses_heuristics(tmp_path: Path) -> None:
    result = replay_file(
        FIXTURE,
        config_path=str(CONFIG),
        env_path=str(tmp_path / "missing.env"),
        use_llm=False,
    )
    assert result.mode.startswith("heuristic")
    assert result.items
    assert all(item.analysis.confidence == 0.35 for item in result.items)
