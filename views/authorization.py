"""Target Authorization page: modes, scope, limits, scope check and audit log."""
import pandas as pd
import streamlit as st

import config
from modules.audit import COLUMNS, EVENTS, AuditError, AuditLog
from modules.authorization import (NETWORK_SCAN, WEB_SCAN, limits_for, plan_scan,
                                   record_refusal)
from modules.exporter import to_csv
from modules.target_validator import (ALL_MODES, MODES, PUBLIC_OBSERVATION,
                                      PUBLIC_WEB)
from ui.authorization import MODE_INFO, scope_cards, scope_entries
from ui.components import badges_html, escape_markdown, hero, render
from ui.state import get_settings

hero("Governance", "Target Authorization",
     "What may be scanned, under which limits, and a record of every decision.")
settings = get_settings()
for problem in settings.scope_errors:
    st.error(escape_markdown(f"Ignored setting. {problem}"))
scope_cards(settings)
modes_tab, limits_tab, check_tab, log_tab = st.tabs(
    ["Modes and scope", "Limits", "Check a target", "Audit log"])

with modes_tab:
    for mode, name in MODES.items():
        color, text = MODE_INFO[mode]
        with st.container(border=True):
            render(badges_html([(f"{name} Mode", color)]))
            st.write(escape_markdown(text))
            st.code("\n".join(scope_entries(mode, settings))
                    or "Nothing is authorized (default).")
    with st.container(border=True):
        color, text = MODE_INFO[PUBLIC_OBSERVATION]
        render(badges_html([(f"{ALL_MODES[PUBLIC_OBSERVATION]} Mode", color)]))
        st.write(escape_markdown(text))
        st.code("Any eligible public website address (no scope entry needed).\n"
                "Private, loopback, reserved and IPv6 addresses are refused.")
    st.info("The scope is read from .env and cannot be widened from the dashboard. "
            "Edit AUTHORIZED_NETWORKS, AUTHORIZED_HOSTS or PUBLIC_WEB_TARGETS, then "
            "restart SecureScan. Listing a target does not give you permission.")
    st.markdown("**Blocked in every mode**")
    st.code("\n".join(map(str, config.BLOCKED_NETWORKS)) + "\nAll IPv6 targets")

with limits_tab:
    table = []
    for mode, name in MODES.items():
        limits = limits_for(mode, settings)
        table.append({
            "Mode": name, "Max ports": limits.max_ports,
            "Connections per second": f"{limits.connections_per_second:g}",
            "Parallel connections": limits.workers,
            "Scans per minute": limits.scans_per_minute})
    st.dataframe(pd.DataFrame(table), hide_index=True)
    st.caption(f"Public web ports: {', '.join(map(str, settings.public_web_ports))}. "
               f"A confirmation expires after {settings.approval_seconds} seconds. "
               f"Timeouts in seconds: connection {settings.connect_timeout:g}, web "
               f"{settings.http_timeout:g}, Nmap {settings.nmap_timeout:g} (change "
               "them on the Settings page).")

with check_tab:
    st.caption("Checks a target against the scope. It may look up an authorized "
               "name in DNS, but sends nothing to the target.")
    with st.form("scope_check"):
        mode = st.selectbox("Mode to check", list(MODES), format_func=MODES.get)
        target = st.text_input("Hostname, IP address or website address")
        checked = st.form_submit_button("Check target")
    if checked:
        kind = WEB_SCAN if mode == PUBLIC_WEB or "://" in target else NETWORK_SCAN
        try:
            plan = plan_scan(kind, target, mode, settings, profile="custom",
                             custom_ports="80")
        except ValueError as exc:
            record_refusal(kind, target, mode, f"Scope check: {exc}")
            st.error(escape_markdown(str(exc)))
        else:
            st.success(escape_markdown(
                f"In scope: {plan.host} resolves to {', '.join(plan.addresses)}. "
                "A scan still needs your confirmation."))

with log_tab:
    first, second = st.columns(2)
    mode_filter = first.selectbox("Mode", ["", *ALL_MODES],
                                  format_func=lambda m: ALL_MODES.get(m, "All modes"))
    event_filter = second.selectbox("Event", ["", *EVENTS],
                                    format_func=lambda e: e or "All events")
    try:
        entries = AuditLog().entries(1000, mode_filter, event_filter)
    except AuditError as exc:
        st.error(escape_markdown(str(exc)))
        entries = []
    if entries:
        st.dataframe(pd.DataFrame(entries, columns=COLUMNS), hide_index=True)
        st.download_button("Download audit log (CSV)", to_csv(entries, COLUMNS),
                           "securescan_audit.csv", "text/csv")
    else:
        st.caption("No matching audit entries.")
    st.caption("Newest 1000 entries, times in UTC. SecureScan cannot edit or delete "
               "entries, and deleting a scan keeps them. The database file itself is "
               "not tamper-proof. Dashboard and terminal scans are both recorded.")
