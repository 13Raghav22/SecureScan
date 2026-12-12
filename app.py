"""SecureScan dashboard entry point.

Run from the project folder:  streamlit run app.py
"""
from __future__ import annotations

import streamlit as st

import config
from ui.theme import apply_theme

st.set_page_config(page_title=config.APP_NAME, page_icon=":material/shield:",
                   layout="wide")
apply_theme()

navigation = st.navigation({
    "Overview": [
        st.Page("views/dashboard.py", title="Dashboard",
                icon=":material/dashboard:", default=True)],
    "Assess": [
        st.Page("views/network.py", title="Network Scanner", icon=":material/lan:"),
        st.Page("views/web.py", title="Web Security Scanner",
                icon=":material/language:"),
        st.Page("views/intelligence.py", title="Vulnerability Intelligence",
                icon=":material/bug_report:")],
    "Governance": [
        st.Page("views/authorization.py", title="Target Authorization",
                icon=":material/verified_user:")],
    "Records": [
        st.Page("views/reports.py", title="Reports", icon=":material/description:"),
        st.Page("views/history.py", title="Scan History", icon=":material/history:")],
    "System": [
        st.Page("views/settings.py", title="Settings", icon=":material/settings:")],
})

with st.sidebar:
    st.markdown(f"### :material/shield: {config.APP_NAME}")
    st.caption(f"Version {config.APP_VERSION}")
    st.warning("Authorized testing only.")

navigation.run()
