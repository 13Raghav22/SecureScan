"""Network Scanner page."""
import pandas as pd
import streamlit as st

from modules.exporter import PORT_COLUMNS, port_rows, to_csv, to_json
from modules.authorization import NETWORK_SCAN
from modules.network_scanner import run_network_scan
from modules.nmap_locator import NmapNotFound, find_nmap
from modules.port_scanner import PROFILES
from modules.target_validator import MODES
from ui.authorization import confirmed_request, mode_selector, request_scan
from ui.components import cards_html, escape_markdown, hero, render
from ui.runner import run_safely
from ui.state import get_settings

hero("Assess", "Network Scanner", "TCP port discovery on one authorized host.")
settings = get_settings()
ENGINE_NAMES = {"Built-in": "builtin", "Nmap": "nmap"}
mode = mode_selector(NETWORK_SCAN, settings)
try:
    find_nmap(settings.nmap_path)
except NmapNotFound as exc:
    st.info(f"{exc} The Built-in engine still works.")

with st.form("network_form"):
    target = st.text_input("Target IP address or hostname", placeholder="127.0.0.1")
    profile = st.selectbox("Scan profile", [*PROFILES, "custom"],
                           format_func=str.capitalize)
    custom = st.text_input("Custom ports (used by the Custom profile only)",
                           placeholder="22,80,8000-8010")
    engine = st.radio("Engine", list(ENGINE_NAMES), horizontal=True)
    started = st.form_submit_button("Review and authorize", type="primary")

if started:
    request_scan(NETWORK_SCAN, target, mode, settings, {
        "profile": profile, "custom_ports": custom, "engine": ENGINE_NAMES[engine]})

if confirmed := confirmed_request(NETWORK_SCAN, settings):
    approval, request = confirmed
    bar = st.empty()

    def show_progress(done: int, total: int) -> None:
        text = (f"Checked {done} of {total} ports" if done < total
                else "Identifying services...")
        bar.progress(done / total, text=text)

    with st.spinner("Scanning. Please stay on this page..."):
        run_safely("network_result", lambda: run_network_scan(
            request["plan"].requested, authorized=True, mode=approval.mode,
            approval=approval, settings=settings, progress=show_progress,
            **request["options"]))
    bar.empty()

result = st.session_state.get("network_result")
if result:
    st.subheader("Latest results")
    st.caption(escape_markdown(
        f"{MODES[result.mode]} Mode | {result.target} ({result.address}) | "
        f"{result.engine} engine | "
        f"finished {result.finished_at}"))
    render(cards_html([("Ports requested", result.ports_scanned, ""),
                       ("Open", len(result.open_ports), ""),
                       ("Closed", result.closed, ""),
                       ("Filtered", result.filtered, ""),
                       ("Errors", result.errors, "")]))
    for warning in result.warnings:
        st.warning(escape_markdown(warning))
    rows = port_rows(result)
    if rows:
        st.dataframe(pd.DataFrame(rows), hide_index=True)
    else:
        st.info("No open ports were found among those checked.")
    st.caption("Service names and versions are unverified. An open port is not "
               "by itself a vulnerability.")
    stamp = result.started_at[:19].replace(":", "-")
    left, right = st.columns(2)
    left.download_button("Download CSV (open ports)", to_csv(rows, PORT_COLUMNS),
                         f"network_scan_{stamp}.csv", "text/csv")
    right.download_button("Download JSON (full result)", to_json(result),
                          f"network_scan_{stamp}.json", "application/json")
