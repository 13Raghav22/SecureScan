"""Display, save and download a unified four-level assessment."""
from __future__ import annotations

import json

import pandas as pd
import streamlit as st

import config
from modules.assessment import (LEVEL4_REASON, NOT_APPLICABLE, SKIPPED,
                                AssessmentResult, build_assessment,
                                level1_for_authorized, run_public_observation)
from modules.authorization import record_saved
from modules.database import Database, DatabaseError
from modules.logger import get_logger
from modules.report_generator import assessment_filename, build_assessment_report
from modules.reputation import provider_labels
from modules.target_validator import PUBLIC_WEB
from ui.components import escape_markdown

STATUS_ICONS = {"Completed": "✅", "Findings detected": "⚠️",
                "Not authorized / skipped": "⏭️", "Not applicable": "➖",
                "Unavailable": "🔌", "Inconclusive": "❔", "Failed": "❌"}


def _save(result: AssessmentResult, scan_type: str) -> int | None:
    try:
        assessment_id = Database().save_assessment(result)
    except DatabaseError as exc:
        st.warning(escape_markdown(
            f"The assessment finished but was NOT saved. Download it now. {exc}"))
        return None
    record_saved(result, scan_type, assessment_id)
    st.success(f"Saved as unified assessment #{assessment_id}.")
    return assessment_id


def render_observation_form(settings: config.Settings) -> None:
    """Public Observation form and results. Never starts a scan."""
    labels = provider_labels(settings)
    st.info(
        "**What Public Observation does.** It looks up the public reputation of a "
        "website address (Level 1). It sends **nothing** to the website itself: no "
        "web requests, no port scan, and no Level 2, 3 or 4 assessment. Those "
        "levels are recorded as not tested, not as passed. A clean reputation "
        "does not show that a website is secure.")
    if labels:
        st.warning("The public address (scheme, host and path; query strings are "
                   "removed) will be sent to: " + ", ".join(labels) + ".")
    else:
        st.warning("No reputation provider is configured, so Level 1 will be "
                   "reported as Unavailable. Add API keys to .env (see "
                   ".env.example) and restart SecureScan.")
    with st.form("observe_form"):
        url = st.text_input("Public website address", key="observe_url",
                            placeholder="https://www.example.com")
        consent = st.checkbox(
            "I agree that this address may be sent to the providers listed above.",
            key="observe_consent", disabled=not labels)
        started = st.form_submit_button("Run Public Observation", type="primary")
    if started:
        st.session_state.pop("observation_result", None)
        try:
            with st.spinner("Looking up public reputation..."):
                result = run_public_observation(url, settings=settings,
                                                consent=bool(consent))
        except ValueError as exc:  # TargetError, including missing consent
            st.error(escape_markdown(str(exc)))
        except Exception:
            get_logger("ui").exception("Unexpected observation error")
            st.error("The observation failed unexpectedly. See logs/securescan.log.")
        else:
            st.session_state["observation_result"] = (
                result, _save(result, "reputation"))
    saved = st.session_state.get("observation_result")
    if saved:
        render_assessment(saved[0], saved[1], "observation")


def offer_observation_fallback(url: str) -> None:
    """After a refused authorized request for a public address, offer Level 1."""
    def switch() -> None:
        st.session_state["mode_web"] = "public_observation"
        st.session_state["observe_url"] = url
    st.info("This address is not authorized for active assessment, so SecureScan "
            "did not contact it. You can still run **Public Observation**, which "
            "only looks up public reputation and never contacts the website.")
    st.button("Switch to Public Observation", on_click=switch, key="to_observation")


def finish_authorized(web, requested_url: str, mode: str,
                      settings: config.Settings, lookup: bool,
                      network=None) -> None:
    """Combine an authorized web scan (and a matching network scan) into the
    unified assessment, save it and keep it for display."""
    st.session_state.pop("web_assessment", None)
    providers, override = level1_for_authorized(
        requested_url, mode, settings, consent=lookup)
    overrides = {4: (NOT_APPLICABLE, LEVEL4_REASON)}
    if override:
        overrides[1] = override
    if network is not None and (network.target != web.target
                                or network.mode != web.mode):
        network = None
    if network is None:
        overrides[3] = ((NOT_APPLICABLE, "Port scanning is not allowed in "
                         "Authorized Public Web mode.") if mode == PUBLIC_WEB else
                        (SKIPPED, "No network scan of this target was run in this "
                         "session. Use the Network Scanner page, then run the web "
                         "scan again to include it."))
    result = build_assessment(
        target=web.target, requested=requested_url, mode=mode,
        started_at=web.started_at, audit_ref=web.audit_ref, address=web.address,
        reputation=providers, web=web, network=network, overrides=overrides)
    st.session_state["web_assessment"] = (result, _save(result, "assessment"))


def render_assessment(result: AssessmentResult, assessment_id: int | None,
                      key: str) -> None:
    """Four-level status table, results and the unified PDF download."""
    st.subheader("Unified four-level assessment")
    st.caption(escape_markdown(f"{result.target} | started {result.started_at} | "
                               f"finished {result.finished_at}"))
    for note in result.warnings:
        st.caption(escape_markdown(note))
    st.dataframe(pd.DataFrame([{
        "Level": f"Level {l.level}", "Assessment": l.name,
        "Status": f"{STATUS_ICONS.get(l.status, '')} {l.status}",
        "Detail": (l.summary + (" " + l.reason if l.reason else ""))}
        for l in result.levels]), hide_index=True)
    if any(l.status in ("Not authorized / skipped", "Not applicable", "Unavailable",
                        "Inconclusive", "Failed") for l in result.levels):
        st.caption("A level that was not tested is not a level that passed.")

    if result.reputation:
        st.markdown("**Reputation intelligence (not vulnerability findings)**")
        st.dataframe(pd.DataFrame([{
            "Provider": r.provider, "Status": r.status, "Result": r.summary,
            "Evidence / reason": r.confidence or r.reason or "-"}
            for r in result.reputation]), hide_index=True)
        st.caption("A clean reputation result does not show that a website is "
                   "secure.")
    if result.findings:
        st.markdown("**Findings**")
        for f in result.findings:
            with st.expander(f"{f.severity.upper()}: {escape_markdown(f.title)}"):
                st.text(f"Description: {f.description}\nEvidence: {f.evidence}\n"
                        f"Recommendation: {f.recommendation}\n"
                        f"Detection source: {f.source}\n"
                        f"Confidence: {f.confidence or 'Not rated'}")
                if f.cve_id:
                    st.text(f"CVE: {f.cve_id}  CVSS: "
                            f"{'n/a' if f.cvss_score is None else f.cvss_score}")

    pdf_key = f"pdf_{key}_{assessment_id}_{result.started_at}"
    if pdf_key not in st.session_state:
        try:
            st.session_state[pdf_key] = build_assessment_report(result.to_dict())
        except Exception:
            get_logger("report").exception("Unified report failed")
            st.error("The PDF report could not be created. See logs/securescan.log.")
            return
    left, right = st.columns(2)
    left.download_button(
        "Download unified PDF report", st.session_state[pdf_key],
        assessment_filename(assessment_id or 0, result.started_at),
        "application/pdf", type="primary", key=f"dl_pdf_{key}")
    right.download_button(
        "Download JSON (unified result)", json.dumps(result.to_dict(), indent=2),
        f"assessment_{result.started_at[:19].replace(':', '-')}.json",
        "application/json", key=f"dl_json_{key}")
