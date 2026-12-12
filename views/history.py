"""Scan History page: search, filter, view and delete saved scans."""
import json

import pandas as pd
import streamlit as st

from modules.comparison import ComparisonError, compare_scans
from modules.database import Database, DatabaseError
from modules.exporter import (FINDING_COLUMNS, PORT_COLUMNS, saved_finding_rows,
                              saved_port_rows, to_csv)
from modules.target_validator import ALL_MODES
from ui.components import cards_html, escape_markdown, hero, render
from ui.cve_display import match_rows

hero("Records", "Scan History", "Search, review and delete saved scans.")
TYPES = {"All types": None, "Network": "network", "Web": "web"}

if message := st.session_state.pop("history_message", None):
    st.success(message)

search = st.text_input("Search by target or IP address")
first, second, third = st.columns(3)
kind = first.selectbox("Scan type", list(TYPES))
date_from = second.date_input("From date (UTC)", value=None)
date_to = third.date_input("To date (UTC)", value=None)
high_only = st.checkbox("Only scans with high-priority findings")

try:
    database = Database()
    scans = database.list_scans(search, TYPES[kind], date_from, date_to, high_only)
except DatabaseError as exc:
    st.error(escape_markdown(str(exc)))
    st.stop()

if not scans:
    st.info("No saved scans match. Run a scan from a scanner page, or change "
            "the filters.")
    st.stop()

st.dataframe(pd.DataFrame([{
    "ID": s["id"], "Started (UTC)": s["started_at"][:19].replace("T", " "),
    "Type": s["scan_type"], "Target": s["target"], "Open ports": s["open_ports"],
    "Findings": s["findings"], "High priority": s["high_findings"]}
    for s in scans]), hide_index=True)

labels = {s["id"]: f"#{s['id']} | {s['scan_type']} | {s['target']} | "
                   f"{s['started_at'][:19]}" for s in scans}
scan_id = st.selectbox("View scan details", list(labels), format_func=labels.get)
try:
    scan = database.get_scan(scan_id)
except DatabaseError as exc:
    st.error(escape_markdown(str(exc)))
    scan = None

if scan:
    st.subheader(f"Scan #{scan_id}")
    mode_name = ALL_MODES.get(scan["data"].get("mode"), "Not recorded (older scan)")
    st.caption(escape_markdown(
        f"Mode: {mode_name} | {scan['target']} ({scan['address']}) | {scan['scan_type']} "
        f"{scan['engine']} | {scan['started_at']} to {scan['finished_at']}"))
    for warning in scan["data"].get("warnings", []):
        st.warning(escape_markdown(warning))
    if scan["scan_type"] == "network":
        data = scan["data"]
        render(cards_html([(label, data.get(key, 0), "") for label, key in (
            ("Ports requested", "ports_scanned"), ("Closed", "closed"),
            ("Filtered", "filtered"), ("Errors", "errors"))]))
        rows, columns = saved_port_rows(scan["ports"]), PORT_COLUMNS
        if rows:
            st.dataframe(pd.DataFrame(rows), hide_index=True)
        else:
            st.info("No open ports were found among those checked.")
    else:
        rows, columns = saved_finding_rows(scan["findings"]), FINDING_COLUMNS
        for finding in scan["findings"]:
            with st.expander(f"{finding['priority'].upper()}: "
                             f"{escape_markdown(finding['title'])}"):
                st.markdown("**Evidence**")
                st.text(finding["evidence"])
                st.markdown("**How to fix it**")
                st.text(finding["remediation"])
                st.text(finding["url"])
        if not rows:
            st.info("No findings were saved. This does not prove the website is secure.")

    if scan["scan_type"] == "network":
        try:
            matches = database.list_matches(scan_id)
        except DatabaseError as exc:
            st.error(escape_markdown(str(exc)))
            matches = []
        if matches:
            st.markdown("**Saved CVE candidates**")
            st.dataframe(pd.DataFrame(
                [{"Port": m["port"], **row}
                 for m, row in zip(matches, match_rows(matches))]), hide_index=True)
            st.caption("Review these on the Vulnerability Intelligence page. The "
                       "downloads below do not include them.")

    left, right = st.columns(2)
    left.download_button("Download CSV", to_csv(rows, columns),
                         f"scan_{scan_id}.csv", "text/csv")
    right.download_button("Download JSON", json.dumps(scan["data"], indent=2),
                          f"scan_{scan_id}.json", "application/json")

    st.divider()
    st.subheader("Compare two scans")
    same_type = [s for s in scans if s["scan_type"] == scan["scan_type"]]
    if len(same_type) < 2:
        st.caption(f"Save at least two saved {scan['scan_type']} scans to "
                   "compare them.")
    else:
        ids = [s["id"] for s in same_type]
        a_col, b_col = st.columns(2)
        a_id = a_col.selectbox("First scan", ids, format_func=labels.get,
                               key="compare_a")
        default_b = next((i for i in ids if i != a_id), ids[0])
        b_id = b_col.selectbox("Second scan", ids, index=ids.index(default_b),
                               format_func=labels.get, key="compare_b")
        if st.button("Compare", disabled=a_id == b_id):
            try:
                st.session_state["comparison"] = compare_scans(
                    database.get_scan(a_id), database.get_scan(b_id))
            except (ComparisonError, DatabaseError) as exc:
                st.session_state.pop("comparison", None)
                st.error(escape_markdown(str(exc)))
        if a_id == b_id:
            st.caption("Choose two different scans.")

        comparison = st.session_state.get("comparison")
        if comparison and comparison.scan_type == scan["scan_type"] and {
                comparison.older_id, comparison.newer_id} == {a_id, b_id}:
            st.caption(escape_markdown(
                f"Scan #{comparison.older_id} ({comparison.older_started_at[:19]}) "
                f"-> Scan #{comparison.newer_id} "
                f"({comparison.newer_started_at[:19]})"))
            if not comparison.same_target:
                st.warning("These two scans have different targets. A "
                           "difference below is between two targets, not a "
                           "change over time at the same target.")
            if comparison.scan_type == "network":
                render(cards_html([
                    ("New open ports", len(comparison.added_ports), "#FF8A3D"),
                    ("Closed since then", len(comparison.removed_ports), "#2EC5FF"),
                    ("Changed", len(comparison.changed_ports), "#FFD23F"),
                    ("Unchanged", len(comparison.unchanged_ports), "")]))
                if comparison.added_ports:
                    st.markdown("**New open ports**")
                    st.dataframe(pd.DataFrame(saved_port_rows(
                        comparison.added_ports)), hide_index=True)
                if comparison.removed_ports:
                    st.markdown("**Open before, not now**")
                    st.dataframe(pd.DataFrame(saved_port_rows(
                        comparison.removed_ports)), hide_index=True)
                if comparison.changed_ports:
                    st.markdown("**Changed (same port, different service info)**")
                    st.dataframe(pd.DataFrame([
                        {"Port": c.port,
                         "Before": " ".join(filter(None, (c.before["product"],
                                                          c.before["version"]))) or
                                   c.before["service"],
                         "After": " ".join(filter(None, (c.after["product"],
                                                         c.after["version"]))) or
                                  c.after["service"]}
                        for c in comparison.changed_ports]), hide_index=True)
            else:
                render(cards_html([
                    ("New findings", len(comparison.new_findings), "#FF8A3D"),
                    ("Resolved", len(comparison.resolved_findings), "#2EC5FF"),
                    ("Still present", len(comparison.unchanged_findings), "")]))
                for label, group in (("New since the earlier scan",
                                      comparison.new_findings),
                                     ("Resolved since the earlier scan",
                                      comparison.resolved_findings)):
                    if group:
                        st.markdown(f"**{label}**")
                        for finding in group:
                            with st.expander(f"{finding['priority'].upper()}: "
                                             f"{escape_markdown(finding['title'])}"):
                                st.text(finding["evidence"])
                                st.text(finding["url"])
            if not comparison.has_changes:
                st.success("No differences between these two scans.")
            st.caption("A web finding is matched by its title and page address; "
                       "the evidence text itself (such as days until a "
                       "certificate expires) is not compared.")

    st.divider()
    # The key includes the ID, so a confirmation never carries over to another scan.
    st.caption("Deleting a scan keeps its audit log entries.")
    confirmed = st.checkbox(f"Yes, permanently delete scan #{scan_id}",
                            key=f"confirm_delete_{scan_id}")
    if st.button("Delete this scan", disabled=not confirmed) and confirmed:
        try:
            deleted = database.delete_scan(scan_id)
        except DatabaseError as exc:
            st.error(escape_markdown(str(exc)))
        else:
            st.session_state["history_message"] = (
                f"Scan #{scan_id} deleted." if deleted
                else f"Scan #{scan_id} was already deleted.")
            st.rerun()
