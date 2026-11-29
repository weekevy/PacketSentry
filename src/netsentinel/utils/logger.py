"""Logging configuration helpers."""

from __future__ import annotations

import logging
import logging.config
import os
from pathlib import Path
from typing import Any

import yaml

_DEFAULT_FORMAT = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"


def setup_logging(config_path: str | Path | None = None, level: str | None = None) -> None:
    """Configure logging from YAML, falling back to a console logger."""

    path = Path(config_path).expanduser() if config_path else Path("config/logging.yaml")
    desired_level = (level or os.getenv("NETSENTINEL_LOG_LEVEL") or "INFO").upper()
    if desired_level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
        desired_level = "INFO"

    if path.exists():
        try:
            raw: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                Path("data").mkdir(parents=True, exist_ok=True)
                logging.config.dictConfig(raw)
                if level or os.getenv("NETSENTINEL_LOG_LEVEL"):
                    logging.getLogger().setLevel(desired_level)
                return
        except (OSError, yaml.YAMLError, ValueError):
            # Fall through to a simple console configuration.
            pass

    logging.basicConfig(
        level=desired_level,
        format=_DEFAULT_FORMAT,
        datefmt="%Y-%m-%d %H:%M:%S",
        force=True,
    )


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)
