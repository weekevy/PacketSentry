"""Append-only JSONL storage for raw suspicious events."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Any

from ..detectors.base import Event
from ..llm.base import LLMAnalysis


class EventStore:
    """Line-buffered JSONL writer with explicit flush/close semantics."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._handle = self.path.open("a", encoding="utf-8", buffering=1)
        self._closed = False

    def append(self, event: Event, analysis: LLMAnalysis | None = None) -> None:
        record: dict[str, Any] = {"event": event.model_dump(mode="json")}
        if analysis is not None:
            record["analysis"] = analysis.model_dump(mode="json")
        line = json.dumps(record, ensure_ascii=False)
        with self._lock:
            if self._closed:
                raise RuntimeError("event store is closed")
            self._handle.write(line + "\n")
            self._handle.flush()

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            try:
                self._handle.flush()
                os.fsync(self._handle.fileno())
            except OSError:
                pass
            self._handle.close()
            self._closed = True

    def __enter__(self) -> EventStore:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()


def read_events(path: str | Path) -> list[dict[str, Any]]:
    """Read a JSONL event file, skipping malformed lines."""

    source = Path(path).expanduser()
    if not source.exists():
        return []
    records: list[dict[str, Any]] = []
    with source.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(item, dict):
                records.append(item)
    return records
