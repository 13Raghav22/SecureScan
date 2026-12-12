"""Web Security Scanner page."""
import pandas as pd
import streamlit as st

from modules.authorization import WEB_SCAN
from modules.exporter import FINDING_COLUMNS, finding_rows, to_csv, to_json
from modules.public_observation import is_eligible
from modules.reputation import provider_labels
from modules.target_validator import MODES, PUBLIC_OBSERVATION, PUBLIC_WEB
from modules.web_scanner import run_web_scan
from ui.assessment_view import (finish_authorized, offer_observation_fallback,
                                render_assessment, render_observation_form)
from ui.authorization import confirmed_request, mode_selector, request_scan
from ui.components import cards_html, escape_markdown, hero, render
from ui.runner import run_safely
from ui.state import get_settings
from ui.theme import PRIORITY_COLORS

hero("Assess", "Web Security Scanner",
     "Headers, cookies, HTTPS and certificate checks for an authorized website, "
     "or reputation-only Public Observation for any public address.")
settings = get_settings()
mode = mode_selector(WEB_SCAN, settings)

if mode == PUBLIC_OBSERVATION:
    render_observation_form(settings)
    st.stop()  # Public Observation never reaches the scanner code below

with st.form("web_form"):
    url = st.text_input("Website address", placeholder="http://127.0.0.1:8000")
    lookup = False
    if mode == PUBLIC_WEB:
        labels = provider_labels(settings)
        lookup = st.checkbox(
            "Also run Level 1 reputation lookup (sends the public address to: "
            + (", ".join(labels) or "no provider is configured") + ")",
            disabled=not labels)
    started = st.form_submit_button("Review and authorize", type="primary")

if started:
    st.session_state["web_lookup"] = bool(lookup)
    st.session_state.pop("offer_observation", None)
    request_scan(WEB_SCAN, url, mode, settings, {})
    if "pending_web" not in st.session_state and is_eligible(url):
        st.session_state["offer_observation"] = url.strip()

if "offer_observation" in st.session_state and "pending_web" not in st.session_state:
    offer_observation_fallback(st.session_state["offer_observation"])

if confirmed := confirmed_request(WEB_SCAN, settings):
    approval, request = confirmed
    with st.spinner("Checking the website. Please stay on this page..."):
        run_safely("web_result", lambda: run_web_scan(
            request["plan"].requested, authorized=True, mode=approval.mode,
            approval=approval, settings=settings))
    if st.session_state.get("web_result"):
        with st.spinner("Preparing the unified assessment..."):
            finish_authorized(
                st.session_state["web_result"], request["plan"].requested,
                approval.mode, settings, st.session_state.pop("web_lookup", False),
                st.session_state.get("network_result"))

result = st.session_state.get("web_result")
if result:
    st.subheader("Latest results")
    st.caption(escape_markdown(
        f"{MODES[result.mode]} Mode | {result.target} ({result.address}) | "
        f"finished {result.finished_at}"))
    for warning in result.warnings:
        st.warning(escape_markdown(warning))
    render(cards_html([
        (f"{name} priority", sum(f.priority == name for f in result.findings), color)
        for name, color in PRIORITY_COLORS.items()]))
    st.caption("Priority is SecureScan's own rating. It is not a CVSS score.")

    st.markdown("**Connection checks**")
    st.dataframe(pd.DataFrame([{
        "Address": e.url, "Reachable": "Yes" if e.reachable else "No",
        "Status": str(e.status or "-"), "Redirects": " > ".join(e.redirects),
        "Note": e.error} for e in result.endpoints]), hide_index=True)

    tls = result.tls
    if tls and tls.available:
        st.markdown("**TLS certificate**")
        st.dataframe(pd.DataFrame({
            "Field": ["Trusted by this computer", "Protocol", "Subject", "Issuer",
                      "Valid until", "Full days remaining"],
            "Value": ["Yes" if tls.trusted else "No", tls.protocol, tls.subject,
                      tls.issuer, tls.not_after, str(tls.days_remaining)]}),
            hide_index=True)
    else:
        st.caption("No TLS certificate was retrieved from the HTTPS port checked.")

    st.markdown("**Findings and remediation**")
    chosen = st.multiselect("Show priorities", list(PRIORITY_COLORS),
                            default=list(PRIORITY_COLORS))
    shown = [f for f in result.findings if f.priority in chosen]
    for finding in shown:
        label = f"{finding.priority.upper()}: {escape_markdown(finding.title)}"
        with st.expander(label):
            st.markdown("**Evidence**")
            st.text(finding.evidence)
            st.markdown("**How to fix it**")
            st.text(finding.remediation)
            st.text(finding.url)
    if not result.findings:
        if any(e.reachable for e in result.endpoints):
            st.info("No findings from these checks. This does not prove the "
                    "website is secure.")
    elif not shown:
        st.caption("No findings match the selected priorities.")

    stamp = result.started_at[:19].replace(":", "-")
    left, right = st.columns(2)
    left.download_button("Download CSV (all findings)",
                         to_csv(finding_rows(result), FINDING_COLUMNS),
                         f"web_scan_{stamp}.csv", "text/csv")
    right.download_button("Download JSON (full result)", to_json(result),
                          f"web_scan_{stamp}.json", "application/json")

unified = st.session_state.get("web_assessment")
if result and unified:
    st.divider()
    render_assessment(unified[0], unified[1], "web")
