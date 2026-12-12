"""Settings used by the dashboard: .env values plus per-session timeout changes."""
from __future__ import annotations

from dataclasses import replace

import streamlit as st

import config

# setting name -> (label, minimum, maximum), matching the limits in config.py
TIMEOUTS = {
    "connect_timeout": ("Port connection timeout (seconds)", 0.1, 10.0),
    "http_timeout": ("Web request timeout (seconds)", 1.0, 60.0),
    "nmap_timeout": ("Nmap time limit (seconds)", 10.0, 1800.0),
}


def get_settings() -> config.Settings:
    """Settings for the current browser session."""
    return replace(config.load_settings(),
                   **st.session_state.get("timeout_overrides", {}))
