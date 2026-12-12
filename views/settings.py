"""Settings page: theme selection, effective configuration and project details."""
import pandas as pd
import streamlit as st

import config
from modules.cve_lookup import ATTRIBUTION
from modules.nmap_locator import NmapNotFound, find_nmap
from modules.reputation import PROVIDER_NAMES, configured_providers
from ui.components import hero
from ui.state import TIMEOUTS, get_settings
from ui.theme import ACCENTS

hero("System", "Settings", "Appearance, scanner configuration and project details.")
appearance, scanner, api, about = st.tabs(
    ["Theme", "Scanner and timeouts", "API", "About"])
settings = get_settings()


def _save_accent() -> None:
    st.session_state["accent_name"] = st.session_state["accent_widget"]


with appearance:
    names = list(ACCENTS)
    current = st.session_state.get("accent_name", names[0])
    # A separate widget key keeps the choice when you move between pages.
    st.radio("Accent colour", names, index=names.index(current),
             key="accent_widget", on_change=_save_accent)
    st.caption("Applies until you reload the browser tab. The base theme stays dark.")

with scanner:
    with st.form("timeout_form"):
        values = {
            name: st.number_input(label, min_value=low, max_value=high,
                                  value=float(getattr(settings, name)))
            for name, (label, low, high) in TIMEOUTS.items()}
        saved = st.form_submit_button("Apply to this session", type="primary")
    if saved:
        st.session_state["timeout_overrides"] = values
        st.success("Timeouts applied to new scans in this browser session.")
    if st.button("Reset to .env values"):
        st.session_state.pop("timeout_overrides", None)
        st.rerun()
    st.dataframe(pd.DataFrame({
        "Setting": ["MAX_WORKERS", "MAX_PORTS"],
        "Value": [str(settings.max_workers), str(settings.max_ports)]}),
        hide_index=True)
    st.caption("Session changes are lost when the browser tab reloads. For permanent "
               "changes, edit .env and restart the app.")
    st.info("Scanning modes, authorized scope, port limits and rate limits are on "
            "the Target Authorization page.")

with api:
    if settings.nvd_api_key:
        st.success("An NVD API key is configured. Its value is never displayed.")
    else:
        st.info("No NVD API key is configured. It is optional.")
    st.caption("Add NVD_API_KEY to .env and restart the app.")
    st.markdown("**Level 1 reputation providers** (keys are never displayed)")
    active = configured_providers(settings)
    st.dataframe(pd.DataFrame([{
        "Provider": label, "Status": "Configured" if key in active else "Not configured"}
        for key, label in PROVIDER_NAMES.items()]), hide_index=True)
    st.caption("Set VIRUSTOTAL_API_KEY, GOOGLE_SAFE_BROWSING_API_KEY and/or "
               "GOOGLE_WEB_RISK_API_KEY in .env and restart the app.")
    try:
        st.success(f"Nmap found: {find_nmap(settings.nmap_path)}")
    except NmapNotFound as exc:
        st.info(f"{exc} The built-in scan engine works without it.")

with about:
    st.markdown(f"**{config.APP_NAME}**: {config.APP_TAGLINE}")
    st.write(f"Version {config.APP_VERSION}. A B.Tech CSE final-year project for "
             "defensive, authorized security assessment in lab environments.")
    st.caption(ATTRIBUTION)
