"""Reports page: build a PDF from a saved scan."""
import streamlit as st

from modules.database import Database, DatabaseError
from modules.logger import get_logger
from modules.report_generator import (assessment_filename, build_assessment_report,
                                      build_report, report_filename)
from modules.target_validator import ALL_MODES
from ui.components import escape_markdown, hero

hero("Records", "Reports", "PDF security reports for saved assessments.")

try:
    database = Database()
    scans = database.list_scans()
    assessments = database.list_assessments()
except DatabaseError as exc:
    st.error(escape_markdown(str(exc)))
    st.stop()

with st.expander(f"Unified four-level assessments ({len(assessments)})"):
    if not assessments:
        st.caption("None yet. Run a Public Observation or an authorized web "
                   "assessment on the Web Security Scanner page.")
    else:
        names = {a["id"]: f"#{a['id']} | {ALL_MODES.get(a['mode'], a['mode'])} | "
                          f"{a['target']} | {a['started_at'][:19]}"
                 for a in assessments}
        chosen = st.selectbox("Saved assessment", list(names),
                              format_func=names.get, key="assessment_pick")
        saved_assessment = database.get_assessment(chosen)
        if saved_assessment:
            try:
                pdf = build_assessment_report(saved_assessment["data"])
            except Exception:
                get_logger("report").exception("Unified report failed")
                st.error("The report could not be created. See logs/securescan.log.")
            else:
                st.download_button(
                    "Download unified PDF", pdf,
                    assessment_filename(chosen, saved_assessment["started_at"]),
                    "application/pdf", key="assessment_pdf")

if not scans:
    st.info("No saved scans yet. Run a scan first, then return here.")
    st.stop()

labels = {s["id"]: f"#{s['id']} | {s['scan_type']} | {s['target']} | "
                   f"{s['started_at'][:19]}" for s in scans}
scan_id = st.selectbox("Saved scan", list(labels), format_func=labels.get)
author = st.text_input("Prepared by (optional)", max_chars=100)
st.caption("The report includes CVE records saved with this scan. Save and review "
           "them first on the Vulnerability Intelligence page.")

# A generated report is kept only while the scan and name stay the same.
if st.button("Generate PDF report", type="primary"):
    st.session_state.pop("report", None)
    try:
        with st.spinner("Building the report..."):
            scan = database.get_scan(scan_id)
            if scan is None:
                raise DatabaseError("That scan was deleted.")
            st.session_state["report"] = (
                (scan_id, author), report_filename(scan),
                build_report(scan, database.list_matches(scan_id), author))
    except DatabaseError as exc:
        st.error(escape_markdown(str(exc)))
    except Exception:
        get_logger("report").exception("Report generation failed")
        st.error("The report could not be created. See logs/securescan.log.")

report = st.session_state.get("report")
if report and report[0] == (scan_id, author):
    st.success("Report ready. It reflects the saved data at the time you generated it.")
    st.download_button("Download PDF", report[2], report[1], "application/pdf",
                       type="primary")
    st.caption("Reports contain sensitive details about your lab. Share them only "
               "with authorized readers.")
