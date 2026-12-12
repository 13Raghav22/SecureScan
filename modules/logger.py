"""Shared logging setup: console output plus a size-limited log file."""
from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler

import config


def get_logger(name: str, level: str = "INFO") -> logging.Logger:
    """Return a configured logger. Safe to call repeatedly (Streamlit reruns)."""
    root = logging.getLogger("securescan")
    if not root.handlers:
        formatter = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
        handlers: list[logging.Handler] = [logging.StreamHandler()]
        try:
            config.LOGS_DIR.mkdir(exist_ok=True)
            handlers.append(RotatingFileHandler(
                config.LOGS_DIR / "securescan.log",
                maxBytes=1_000_000, backupCount=3, encoding="utf-8"))
        except OSError:
            pass  # read-only folder: keep console logging
        for handler in handlers:
            handler.setFormatter(formatter)
            root.addHandler(handler)
    root.setLevel(level)
    return root.getChild(name)
