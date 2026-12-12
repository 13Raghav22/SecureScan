"""Vulnerability Intelligence page: NVD search and manual verification."""
from dataclasses import asdict

import pandas as pd
import streamlit as st

from modules.cve_lookup import ATTRIBUTION, CveLookupError, NvdClient
from modules.database import Database, DatabaseError
from modules.risk_analyzer import VERIFICATION_STATUSES
from modules.vulnerability_engine import lookup_vulnerabilities, parse_cpe
from ui.components import escape_markdown, hero
from ui.cve_display import match_rows, show_match
from ui.state import get_settings

hero("Intelligence", "Vulnerability Intelligence",
     "CVE records from the National Vulnerability Database (NVD).")
st.warning("Results are candidates, not confirmed vulnerabilities. Versions can be "
           "wrong, and Linux distributions often fix flaws without changing the "
           "main version number.")
st.caption(ATTRIBUTION + " Searches send only the CPE, words or CVE ID to NVD.")
if message := st.session_state.pop("intel_message", None):
    st.success(message)

try:
    database = Database()
    network_scans = [s for s in database.list_scans(scan_type="network")
                     if s["open_ports"]]
except DatabaseError as exc:
    st.error(escape_markdown(str(exc)))
    st.stop()

SOURCES = ["Saved network scan", "CPE name", "Product and version", "CVE ID"]
source = st.radio("Search from", SOURCES, horizontal=True)
kind, value, link = "keyword", "", None

if source == SOURCES[0]:
    if not network_scans:
        st.info("No saved network scan with open ports. Run one, or use another search.")
    else:
        labels = {s["id"]: f"#{s['id']} | {s['target']} | {s['started_at'][:19]}"
                  for s in network_scans}
        scan_id = st.selectbox("Scan", list(labels), format_func=labels.get)
        try:
            ports = {p["port"]: p for p in database.get_scan(scan_id)["ports"]}
            cpes = database.get_scan(scan_id)["data"]["open_ports"]
        except (DatabaseError, TypeError) as exc:
            st.error(escape_markdown(str(exc)))
            st.stop()
        number = st.selectbox(
            "Port", list(ports), format_func=lambda n:
            f"{n} | {ports[n]['service']} {ports[n]['product']} {ports[n]['version']}")
        link = (scan_id, number)
        usable = []
        for text in next((p["cpe"] for p in cpes if p["port"] == number), []):
            try:
                usable.append(parse_cpe(text).name())
            except ValueError:
                pass  # e.g. a CPE without a version
        item = ports[number]
        if usable:
            kind = "cpe"
            value = st.selectbox("CPE reported by Nmap", usable)
        elif item["product"] and item["version"]:
            value = f"{item['product']} {item['version']}"
            st.info(escape_markdown(
                f"No versioned CPE. A low-confidence keyword search for '{value}' "
                "will be used."))
        else:
            st.info("No product and version were identified for this port, so no "
                    "automatic search is offered. Try an Nmap scan.")
elif source == SOURCES[1]:
    kind = "cpe"
    value = st.text_input("CPE with a version",
                          placeholder="cpe:2.3:a:apache:log4j:2.14.1")
elif source == SOURCES[2]:
    value = st.text_input("Product and version", placeholder="vsftpd 2.3.4")
else:
    kind = "id"
    value = st.text_input("CVE ID", placeholder="CVE-2021-44228")

# A result belongs to the exact search that produced it.
signature = (source, kind, value, link)
if st.button("Search NVD", type="primary", disabled=not value):
    st.session_state.pop("cve_search", None)
    with st.spinner("Querying NVD. Without an API key, requests are spaced out..."):
        try:
            found = lookup_vulnerabilities(kind, value, NvdClient(get_settings()))
            st.session_state["cve_search"] = (signature, found)
        except (CveLookupError, ValueError) as exc:
            st.error(escape_markdown(str(exc)))

stored = st.session_state.get("cve_search")
if stored and stored[0] == signature:
    found = stored[1]
    st.subheader(f"{len(found.matches)} candidate record(s)")
    if found.truncated:
        st.warning(f"NVD reports {found.total} records; only part was loaded.")
    if not found.matches:
        st.info("NVD returned no usable records. This does not mean the software is "
                "safe: names may differ, or records may not be enriched yet.")
    else:
        matches = {m.cve_id: asdict(m) for m in found.matches}
        st.dataframe(pd.DataFrame(match_rows(list(matches.values()))), hide_index=True)
        chosen = st.selectbox("View CVE details", list(matches))
        with st.container(border=True):
            show_match(matches[chosen])
        if link:
            picked = st.multiselect("Records to save with this scan (review first)",
                                    list(matches))
            if st.button("Save selected records", disabled=not picked) and picked:
                try:
                    count = database.save_matches(
                        link[0], link[1],
                        [m for m in found.matches if m.cve_id in picked])
                except DatabaseError as exc:
                    st.error(escape_markdown(str(exc)))
                else:
                    st.session_state["intel_message"] = (
                        f"Saved {count} record(s) to scan #{link[0]}.")
                    st.rerun()

if link:
    try:
        saved = database.list_matches(link[0])
    except DatabaseError as exc:
        st.error(escape_markdown(str(exc)))
        saved = []
    if saved:
        st.divider()
        st.subheader(f"Saved candidates for scan #{link[0]}")
        st.dataframe(pd.DataFrame([{"Port": m["port"], **row}
                                   for m, row in zip(saved, match_rows(saved))]),
                     hide_index=True)
        by_id = {m["id"]: m for m in saved}
        match_id = st.selectbox(
            "Record to review", list(by_id),
            format_func=lambda i: f"{by_id[i]['cve_id']} on port {by_id[i]['port']}")
        current = by_id[match_id]
        with st.expander("Full details"):
            show_match(current)
        # Keys include the record ID so one decision never carries to another.
        with st.form(f"verify_{match_id}"):
            status = st.selectbox(
                "Verification status", VERIFICATION_STATUSES,
                index=VERIFICATION_STATUSES.index(current["verification"]),
                key=f"status_{match_id}")
            note = st.text_area(
                "Your evidence (for example package version, vendor advisory)",
                value=current["verification_note"], key=f"note_{match_id}")
            apply = st.form_submit_button("Record decision")
        if apply:
            try:
                database.set_verification(match_id, status, note)
            except (DatabaseError, ValueError) as exc:
                st.error(escape_markdown(str(exc)))
            else:
                st.session_state["intel_message"] = "Decision recorded."
                st.rerun()

with st.expander("How scores work"):
    st.markdown("CVSS bands: Critical 9.0-10.0, High 7.0-8.9, Medium 4.0-6.9, "
                "Low 0.1-3.9. Informational means no CVSS score above 0.")
    st.markdown("**SecureScan triage score** (our own, not CVSS or a probability): "
                "CVSS x 10 x weight. Weight is 1.0 when confirmed manually, 0.6 for "
                "Medium confidence and 0.3 for Low. Not affected scores 0.")
