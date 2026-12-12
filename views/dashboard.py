"""Dashboard page."""
import pandas as pd
import streamlit as st

from modules.database import Database, DatabaseError
from ui.charts import count_chart
from ui.components import cards_html, escape_markdown, hero, render
from ui.dashboard_data import from_stats, sample_data, status_message
from ui.theme import PRIORITY_COLORS, SEVERITY_COLORS

hero("Security operations", "Dashboard", "Overview of your authorized assessments.")
preview = st.toggle("Preview the design with SAMPLE data", value=False)
if preview:
    data = sample_data()
    st.error("SAMPLE DATA: every number below is invented for the design preview. "
             "These are not scan results.")
else:
    try:
        data = from_stats(Database().stats())
    except DatabaseError as exc:
        st.error(escape_markdown(str(exc)))
        st.stop()

render(cards_html([("Total scans", data.total_scans, ""),
                   ("Open ports recorded", data.open_ports, ""),
                   ("Total findings", data.findings, "")]))
st.caption("Totals cover all saved scans, so repeat scans are counted each time.")

st.subheader("Findings by SecureScan priority")
render(cards_html([(name.capitalize(), data.priority.get(name, 0), color)
                   for name, color in PRIORITY_COLORS.items()]))
st.subheader("Saved CVE candidates by CVSS severity")
render(cards_html([(name, data.severity.get(name, 0), color)
                   for name, color in SEVERITY_COLORS.items()]))
if not data.is_sample:
    st.caption("Candidates are unverified unless you confirm them; ones marked Not "
               "affected are excluded. Informational means no CVSS score above 0. "
               "Zero does not mean there are no vulnerabilities.")

left, right = st.columns([2, 1])
with left:
    st.subheader("Finding distribution")
    if data.findings:
        st.plotly_chart(count_chart(
            {name.capitalize(): data.priority.get(name, 0) for name in PRIORITY_COLORS},
            [*PRIORITY_COLORS.values()]))
    else:
        st.caption("The chart appears when there are findings.")
with right:
    st.subheader("Security status")
    level, message = status_message(data)
    getattr(st, level)(message)

st.subheader("Recent scans")
if data.recent:
    st.dataframe(pd.DataFrame(data.recent), hide_index=True)
else:
    st.caption("No saved scans yet.")
