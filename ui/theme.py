"""Theme: accent colours, severity colours and CSS loading."""
from __future__ import annotations

import streamlit as st

import config

ACCENTS = {"Neon green": "#39FF88", "Neon blue": "#2EC5FF"}
SEVERITY_COLORS = {
    "Critical": "#FF3B6B", "High": "#FF8A3D", "Medium": "#FFD23F",
    "Low": "#2EC5FF", "Informational": "#9AA7B4",
}
PRIORITY_COLORS = {"high": "#FF8A3D", "medium": "#FFD23F", "low": "#2EC5FF",
                   "info": "#9AA7B4"}


def current_accent() -> str:
    """Accent colour chosen in Settings (kept for this browser session)."""
    return ACCENTS.get(st.session_state.get("accent_name"), ACCENTS["Neon green"])


def apply_theme() -> None:
    """Inject the stylesheet and the selected accent colour."""
    css = (config.ASSETS_DIR / "style.css").read_text(encoding="utf-8")
    # The @import rule must stay first, so the variable is appended at the end.
    st.markdown(f"<style>{css}\n:root {{ --accent: {current_accent()}; }}</style>",
                unsafe_allow_html=True)
