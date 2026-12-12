"""Shared display of CVE matches."""
from __future__ import annotations

import streamlit as st

from ui.components import badges_html, escape_markdown, render
from ui.theme import SEVERITY_COLORS


def match_rows(matches: list[dict]) -> list[dict]:
    """Table rows. CVSS and the internal triage score are separate columns."""
    return [{
        "CVE ID": m["cve_id"],
        "CVSS": "Not available" if m["cvss_score"] is None else f"{m['cvss_score']:.1f}",
        "Severity": m["severity"], "Confidence": m["confidence"],
        "Verification": m["verification"],
        "SecureScan triage (0-100)":
            "Not calculated" if m["risk_score"] is None else f"{m['risk_score']:.1f}",
        "CISA KEV": "Yes" if m["kev"] else "No"} for m in matches]


def show_match(match: dict) -> None:
    """Full details of one match."""
    render(badges_html([(match["severity"], SEVERITY_COLORS[match["severity"]]),
                        (match["verification"], "#E6EDF3")]))
    if match["cvss_score"] is None:
        st.warning("No CVSS score is available in this record. That means unknown, "
                   "NOT low risk.")
    else:
        st.write(escape_markdown(f"CVSS {match['cvss_version']} base score: "
                                 f"{match['cvss_score']:.1f}. Source: {match['cvss_source']}"))
    for title, key in (("Description", "description"),
                       ("Affected product and version criteria", "affected"),
                       ("Why this match and confidence", "match_reason")):
        st.markdown(f"**{title}**")
        st.write(escape_markdown(match[key]))
    st.caption(escape_markdown(
        f"Searched: {match['queried']} | NVD status: {match['nvd_status']} | "
        f"retrieved {match['retrieved_at']}"))
    if match["kev"]:
        st.error("NVD marks this CVE as listed in CISA's Known Exploited "
                 "Vulnerabilities catalog. This does not show your target is affected.")
    st.markdown("**References**")
    st.link_button("Open the NVD record",
                   f"https://nvd.nist.gov/vuln/detail/{match['cve_id']}")
    for url in match["references"]:
        st.text(url)
