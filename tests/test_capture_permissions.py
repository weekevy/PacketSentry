"""Live-capture permission diagnostics."""

from __future__ import annotations

import pytest

from netsentinel.capture import tshark_runner
from netsentinel.capture.tshark_runner import capture_permission_problem, create_runner
from netsentinel.config.models import CaptureConfig
from netsentinel.errors import CaptureError


def test_reports_non_executable_dumpcap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tshark_runner, "tshark_available", lambda: True)
    monkeypatch.setattr(tshark_runner.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(
        tshark_runner.shutil,
        "which",
        lambda name: "/usr/bin/dumpcap" if name == "dumpcap" else None,
    )
    monkeypatch.setattr(tshark_runner.os, "access", lambda path, mode: False)

    message = capture_permission_problem()

    assert message is not None
    assert "dumpcap" in message
    assert "install_tshark" in message


def test_root_and_executable_dumpcap_are_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tshark_runner, "tshark_available", lambda: True)
    monkeypatch.setattr(tshark_runner.os, "geteuid", lambda: 0)
    assert capture_permission_problem() is None

    monkeypatch.setattr(tshark_runner.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(
        tshark_runner.shutil,
        "which",
        lambda name: "/usr/bin/dumpcap" if name == "dumpcap" else None,
    )
    monkeypatch.setattr(tshark_runner.os, "access", lambda path, mode: True)
    assert capture_permission_problem() is None


def test_create_runner_raises_actionable_capture_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(tshark_runner, "tshark_available", lambda: True)
    monkeypatch.setattr(
        tshark_runner,
        "capture_permission_problem",
        lambda: "dumpcap permission denied",
    )

    with pytest.raises(CaptureError, match="dumpcap permission denied"):
        create_runner(CaptureConfig(interface="lo"))
