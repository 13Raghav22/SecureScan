"""The authorization interface shared by the scanner pages.

A form submission only builds a plan. The scan starts after the confirmation
dialog, and the backend checks the confirmation again before connecting.
"""
from __future__ import annotations

import uuid

import pandas as pd
import streamlit as st

import config
from modules.authorization import (STATEMENT, WEB_SCAN, Approval, ScanPlan,
                                   approve, limits_for, plan_scan, record_refusal)
from modules.target_validator import (ALL_MODES, AUTHORIZED_NETWORK, LOCAL_LAB,
                                      MODES, PUBLIC_OBSERVATION, PUBLIC_WEB)
from ui.components import badges_html, cards_html, escape_markdown, render

MODE_INFO = {
    LOCAL_LAB: ("#39FF88", "This computer and private lab machines: localhost, "
                "127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 and names "
                "in LAB_HOSTNAMES."),
    AUTHORIZED_NETWORK: ("#FFD23F", "Hosts inside AUTHORIZED_NETWORKS that you own "
                         "or have permission to assess. Names must also be in "
                         "AUTHORIZED_HOSTS."),
    PUBLIC_WEB: ("#FF8A3D", "Web checks only, for public destinations listed in "
                 "PUBLIC_WEB_TARGETS. No port scanning."),
    PUBLIC_OBSERVATION: (
        "#2EC5FF", "Level 1 reputation intelligence only, for any eligible public "
        "website address. SecureScan sends NOTHING to the website: no web "
        "requests, no port scan, no Level 2, 3 or 4. You do not need to claim "
        "ownership or authorization."),
}


def scope_entries(mode: str, settings: config.Settings) -> list[str]:
    """What is configured for a mode."""
    if mode == LOCAL_LAB:
        return [str(n) for n in config.ALLOWED_NETWORKS] + [
            "localhost", *sorted(settings.lab_hosts)]
    if mode == AUTHORIZED_NETWORK:
        return [*map(str, settings.authorized_networks),
                *sorted(settings.authorized_hosts)]
    return sorted(settings.public_web_targets)


def mode_selector(scan_type: str, settings: config.Settings) -> str:
    """Choose the scanning mode and show its scope and limits."""
    choices = [m for m in MODES if scan_type == WEB_SCAN or m != PUBLIC_WEB]
    if scan_type == WEB_SCAN:  # Public Observation is a web-address mode only
        choices.append(PUBLIC_OBSERVATION)
    mode = st.radio("Scanning mode", choices, format_func=ALL_MODES.get,
                    horizontal=True, key=f"mode_{scan_type}")
    color, text = MODE_INFO[mode]
    if mode == PUBLIC_OBSERVATION:
        render(badges_html([(f"{ALL_MODES[mode]} Mode", color),
                            ("Level 1 only", "#9AA7B4"),
                            ("No traffic to the target", "#9AA7B4")]))
        st.caption(escape_markdown(text))
        return mode
    limits = limits_for(mode, settings)
    render(badges_html([
        (f"{MODES[mode]} Mode", color),
        (f"{limits.connections_per_second:g} connections/s", "#9AA7B4"),
        (f"{limits.scans_per_minute} scans/min", "#9AA7B4"),
        (f"{limits.max_ports} ports max", "#9AA7B4")]))
    st.caption(escape_markdown(text))
    if mode != LOCAL_LAB and not scope_entries(mode, settings):
        st.warning("No targets are authorized for this mode yet. Add them in .env "
                   "(see the Target Authorization page) and restart SecureScan.")
    return mode


def request_scan(scan_type: str, target: str, mode: str,
                 settings: config.Settings, options: dict) -> None:
    """Validate a submitted form and queue it for confirmation."""
    key = f"pending_{scan_type}"
    st.session_state.pop(key, None)
    # An old result must not look like the answer to this new request.
    st.session_state.pop(f"{scan_type}_result", None)
    try:
        plan = plan_scan(scan_type, target, mode, settings, **options)
    except ValueError as exc:
        record_refusal(scan_type, target, mode, str(exc))
        st.error(escape_markdown(str(exc)))
        return
    st.session_state[key] = {"id": uuid.uuid4().hex, "plan": plan,
                             "options": options}


@st.dialog("Confirm target authorization", width="large")
def _confirm_dialog(scan_type: str, settings: config.Settings) -> None:
    pending = st.session_state.get(f"pending_{scan_type}")
    if not pending:
        return
    plan: ScanPlan = pending["plan"]
    # Fresh widget keys for each request: ticks never carry over to a new target.
    key = pending["id"]
    limits = limits_for(plan.mode, settings)
    render(badges_html([(f"{MODES[plan.mode]} Mode", MODE_INFO[plan.mode][0])]))
    rows = {
        "Target": plan.host,
        "Resolved addresses (all checked)": ", ".join(plan.addresses),
        "Will connect to": plan.address,
        "Ports": ", ".join(map(str, plan.ports)),
        "Activity": ("Ordinary web requests and a certificate check"
                     if plan.scan_type == WEB_SCAN
                     else f"TCP connect scan, {plan.engine} engine"),
        "Rate limit": f"{limits.connections_per_second:g} new connections per second",
    }
    st.dataframe(pd.DataFrame({"Item": list(rows), "Value": list(rows.values())}),
                 hide_index=True)
    if plan.engine == "nmap":
        st.caption("Nmap's rate limit covers port probes, not its version detection.")
    local = plan.mode == LOCAL_LAB
    if not local:
        st.warning("You are responsible for having permission. SecureScan cannot "
                   "verify ownership. The target, your answers and the result are "
                   "written to the audit log.")
    operator = st.text_input("Your name" + (" (optional)" if local else ""),
                             key=f"operator_{key}", max_chars=100)
    reference = st.text_input(
        "Permission reference" + (" (optional)" if local else ""),
        key=f"reference_{key}", max_chars=200,
        placeholder="Ticket, written approval, or 'my own server'")
    typed = "" if local else st.text_input(
        f"Type {plan.host} to confirm", key=f"typed_{key}")
    acknowledged = st.checkbox(STATEMENT, key=f"ack_{key}")
    left, right = st.columns(2)
    if left.button("Confirm and start scan", type="primary", key=f"go_{key}"):
        try:
            approval = approve(plan, acknowledged=acknowledged, operator=operator,
                               reference=reference, typed_target=typed)
        except ValueError as exc:
            record_refusal(plan.scan_type, plan.requested, plan.mode, str(exc),
                           operator=operator, reference=reference)
            st.error(escape_markdown(str(exc)))
        else:
            del st.session_state[f"pending_{scan_type}"]
            st.session_state[f"approved_{scan_type}"] = (approval, pending)
            st.rerun()
    if right.button("Cancel", key=f"cancel_{key}"):
        record_refusal(plan.scan_type, plan.requested, plan.mode,
                       "Cancelled in the confirmation dialog", event="cancelled")
        del st.session_state[f"pending_{scan_type}"]
        st.rerun()


def confirmed_request(scan_type: str,
                      settings: config.Settings) -> tuple[Approval, dict] | None:
    """Show the dialog while a request is waiting. Returns it once confirmed.

    The returned confirmation is removed from the session, so it is used once.
    """
    approved = st.session_state.pop(f"approved_{scan_type}", None)
    if approved:
        return approved
    pending = st.session_state.get(f"pending_{scan_type}")
    if pending:
        st.info("Waiting for confirmation. No scan has started. Closing the dialog "
                "does not start it; use Cancel to discard the request.")
        _confirm_dialog(scan_type, settings)
    return None


def scope_cards(settings: config.Settings) -> None:
    """Number of configured scope entries per mode."""
    render(cards_html([(f"{MODES[m]} entries", len(scope_entries(m, settings)),
                        MODE_INFO[m][0]) for m in MODES]))
