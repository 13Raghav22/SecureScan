"""Authorization for every scan: plan it, confirm it, enforce it and audit it.

SecureScan cannot prove that you own a target. These checks make sure a scan
stays inside the configured scope, matches exactly what you confirmed, and is
recorded. They are not a defence against someone who can edit this program.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

import config
from modules.audit import AuditError, AuditLog, safe_target
from modules.logger import get_logger
from modules.port_scanner import PROFILES, parse_ports
from modules.target_validator import (AUTHORIZED_NETWORK, LOCAL_LAB, MODES,
                                      PUBLIC_OBSERVATION, PUBLIC_WEB,
                                      TargetError, WebTarget,
                                      require_authorization, validate_target,
                                      validate_url)

NETWORK_SCAN, WEB_SCAN = "network", "web"
ENGINES = ("builtin", "nmap")
STATEMENT = ("I own this target or have explicit permission from its owner to "
             "assess it, and this scan is within that permission.")


@dataclass(frozen=True)
class Limits:
    max_ports: int
    connections_per_second: float
    workers: int
    scans_per_minute: int


_OBSERVATION_REFUSAL = ("Public Observation never contacts the target, so it cannot "
                        "start a scan. It runs Level 1 reputation lookups only.")


def limits_for(mode: str, settings: config.Settings) -> Limits:
    """The limits that apply in one mode. Other modes are never looser than local."""
    if mode == PUBLIC_OBSERVATION:
        raise TargetError(_OBSERVATION_REFUSAL)
    if mode == LOCAL_LAB:
        return Limits(settings.max_ports, settings.local_rate, settings.max_workers,
                      settings.local_scans_per_minute)
    if mode == AUTHORIZED_NETWORK:
        return Limits(min(settings.network_max_ports, settings.max_ports),
                      min(settings.network_rate, settings.local_rate),
                      min(10, settings.max_workers), settings.network_scans_per_minute)
    if mode == PUBLIC_WEB:
        return Limits(len(settings.public_web_ports),
                      min(settings.public_rate, settings.local_rate), 1,
                      settings.public_scans_per_minute)
    raise TargetError("Unknown scanning mode.")


@dataclass(frozen=True)
class ScanPlan:
    """Exactly what a scan would contact. Creating a plan sends no scan traffic."""

    scan_type: str
    mode: str
    requested: str  # as typed
    host: str
    address: str
    addresses: tuple[str, ...]
    ports: tuple[int, ...]
    engine: str = ""
    web: WebTarget | None = None
    web_ports: tuple[tuple[str, int], ...] = ()  # (scheme, port) pairs to request


def _web_ports(web: WebTarget) -> dict[str, int]:
    ports = {"http": web.port or 80, "https": web.port or 443}
    if web.port is not None and web.scheme:
        # The typed port belongs to the typed scheme; the other uses its default.
        other = "https" if web.scheme == "http" else "http"
        ports[other] = {"http": 80, "https": 443}[other]
    return ports


def plan_scan(scan_type: str, target: str, mode: str, settings: config.Settings, *,
              profile: str = "quick", custom_ports: str = "",
              engine: str = "builtin") -> ScanPlan:
    """Validate the target, ports and limits. Raises ValueError with the reason."""
    if mode == PUBLIC_OBSERVATION:
        raise TargetError(_OBSERVATION_REFUSAL)
    if mode not in MODES:
        raise TargetError("Unknown scanning mode.")
    limits = limits_for(mode, settings)

    if scan_type == WEB_SCAN:
        web = validate_url(target, mode=mode, settings=settings)
        wanted = _web_ports(web)
        if mode == PUBLIC_WEB:
            if web.port is not None and web.port not in settings.public_web_ports:
                raise TargetError(f"Rejected: port {web.port} is not in "
                                  "PUBLIC_WEB_PORTS.")
            wanted = {s: p for s, p in wanted.items()
                      if p in settings.public_web_ports}
            if not wanted or (web.scheme and web.scheme not in wanted):
                raise TargetError("Rejected: the web port needed for this address "
                                  "is not in PUBLIC_WEB_PORTS.")
        return ScanPlan(scan_type, mode, target, web.target.host, web.target.address,
                        web.target.addresses, tuple(sorted(set(wanted.values()))),
                        web=web, web_ports=tuple(sorted(wanted.items())))

    if scan_type != NETWORK_SCAN:
        raise ValueError("Unknown scan type.")
    if mode == PUBLIC_WEB:
        raise TargetError("Public Web Mode does not allow port scanning. Use the "
                          "Web Security Scanner, or Authorized Network Mode for a "
                          "host inside your authorized networks.")
    if engine not in ENGINES:
        raise ValueError(f"Unknown engine: {engine}")
    if profile == "custom":
        ports = parse_ports(custom_ports, limits.max_ports)
    elif profile in PROFILES:
        ports = PROFILES[profile]
        if len(ports) > limits.max_ports:
            raise ValueError(f"The '{profile}' profile has {len(ports)} ports; the "
                             f"limit for this mode is {limits.max_ports}.")
    else:
        raise ValueError(f"Unknown profile: {profile}")
    found = validate_target(target, mode=mode, settings=settings)
    return ScanPlan(scan_type, mode, target, found.host, found.address,
                    found.addresses, tuple(ports), engine=engine)


@dataclass(frozen=True)
class Approval:
    """A person's confirmation of ONE plan. It expires and works only once."""

    approval_id: str
    scan_type: str
    mode: str
    host: str
    address: str
    addresses: tuple[str, ...]
    ports: tuple[int, ...]
    web_ports: tuple[tuple[str, int], ...]
    engine: str
    operator: str
    reference: str
    confirmed_at: datetime


def approve(plan: ScanPlan, *, acknowledged: bool, operator: str = "",
            reference: str = "", typed_target: str = "") -> Approval:
    """Create an Approval from the person's answers in the confirmation step.

    Outside Local Lab Mode a name, a permission reference and the retyped target
    are also required.
    """
    require_authorization(acknowledged)
    operator, reference = operator.strip(), reference.strip()
    if plan.mode != LOCAL_LAB:
        if len(operator) < 2:
            raise TargetError("Enter your name for the audit log.")
        if len(reference) < 5:
            raise TargetError("Enter a permission reference, such as a ticket number, "
                              "written approval or 'my own server' (5+ characters).")
        if typed_target.strip().lower().removesuffix(".") != plan.host:
            raise TargetError(f"Type the target host exactly to confirm: {plan.host}")
    return Approval(uuid.uuid4().hex, plan.scan_type, plan.mode, plan.host,
                    plan.address, plan.addresses, plan.ports, plan.web_ports,
                    plan.engine, operator, reference, datetime.now(timezone.utc))


def check_approval(approval: Approval, plan: ScanPlan,
                   settings: config.Settings) -> None:
    """Refuse unless the approval covers exactly what is about to be contacted."""
    if not isinstance(approval, Approval):
        raise TargetError("A valid scan confirmation is required.")
    if plan.mode != LOCAL_LAB and (len(approval.operator) < 2
                                   or len(approval.reference) < 5):
        raise TargetError("The confirmation is missing the name or reference.")
    for label, confirmed, current in (
            ("scan type", approval.scan_type, plan.scan_type),
            ("mode", approval.mode, plan.mode),
            ("target", approval.host, plan.host),
            ("ports", (approval.ports, approval.web_ports),
             (plan.ports, plan.web_ports)),
            ("engine", approval.engine, plan.engine)):
        if confirmed != current:
            raise TargetError(f"The {label} differs from what you confirmed. "
                              "Review and confirm again.")
    # DNS rebinding: no address may appear that the person did not see.
    if (approval.address != plan.address
            or not set(plan.addresses) <= set(approval.addresses)):
        raise TargetError("The DNS answers changed after you confirmed, so nothing "
                          "was scanned. Review the new addresses and confirm again.")
    age = (datetime.now(timezone.utc) - approval.confirmed_at).total_seconds()
    if not -5 <= age <= settings.approval_seconds:
        raise TargetError("The confirmation expired. Confirm again.")


def record_refusal(scan_type: str, target: object, mode: str, reason: str,
                   event: str = "denied", operator: str = "",
                   reference: str = "") -> None:
    """Log a refused or cancelled request. A logging failure never allows a scan."""
    try:
        AuditLog().record(event, scan_type=scan_type, target=safe_target(target),
                          mode=mode, detail=reason, operator=operator,
                          reference=reference)
    except AuditError:
        get_logger("audit").exception("Could not record a refused request")


def record_saved(result: object, scan_type: str, scan_id: int) -> None:
    """Link the audit trail of a scan to its entry in Scan History."""
    try:
        AuditLog().record("saved", scan_type=scan_type, mode=result.mode,
                          target=result.target, audit_ref=result.audit_ref,
                          scan_id=scan_id, detail=f"saved as scan #{scan_id}")
    except AuditError:
        get_logger("audit").exception("Could not link the audit entry")


class Session:
    """An authorized scan. Use `with session:` around it, then call completed()."""

    def __init__(self, plan: ScanPlan, limits: Limits, fields: dict):
        self.plan, self.limits, self._fields = plan, limits, fields
        self.audit_ref = fields["audit_ref"]
        self._finished = False

    def __enter__(self) -> "Session":
        return self

    def __exit__(self, kind, error, traceback) -> bool:
        if not self._finished:
            detail = f"{kind.__name__}: {error}" if kind else "No result was produced."
            try:
                AuditLog().record("failed", **self._fields, detail=detail)
            except AuditError:
                get_logger("audit").exception("Could not record a failed scan")
        return False

    def completed(self, summary: str, warnings: list[str]) -> None:
        self._finished = True
        try:
            AuditLog().record("completed", **self._fields, detail=summary)
        except AuditError:
            get_logger("audit").exception("Could not record a completed scan")
            warnings.append("The result could not be added to the audit log.")


def authorize(scan_type: str, target: str, *, authorized: bool, mode: str,
              approval: Approval | None, settings: config.Settings,
              **plan_options: str) -> Session:
    """The single gate every scanner passes through. Fails closed."""
    try:
        if mode == PUBLIC_OBSERVATION:
            raise TargetError(_OBSERVATION_REFUSAL)
        require_authorization(authorized)
        # Only Local Lab accepts the plain authorization flag on its own.
        if mode != LOCAL_LAB and approval is None:
            raise TargetError(f"{MODES.get(mode, 'This')} Mode requires a scan "
                              "confirmation. Nothing was scanned.")
        plan = plan_scan(scan_type, target, mode, settings, **plan_options)
        if approval is not None:
            check_approval(approval, plan, settings)
        limits = limits_for(mode, settings)
        fields = {
            "mode": mode, "scan_type": scan_type, "target": target,
            "addresses": ", ".join(plan.addresses),
            "ports": ",".join(map(str, plan.ports)),
            "operator": approval.operator if approval else "",
            "reference": approval.reference if approval else "",
            "audit_ref": approval.approval_id if approval else uuid.uuid4().hex}
        try:  # if the start cannot be logged, the scan does not run
            AuditLog().record_start(limits.scans_per_minute, **fields,
                                    detail=f"connecting to {plan.address}")
        except AuditError as exc:
            raise TargetError(f"Nothing was scanned. {exc}") from None
    except ValueError as exc:  # includes TargetError and rate limits
        record_refusal(scan_type, target, mode, str(exc),
                       operator=approval.operator if isinstance(approval, Approval) else "",
                       reference=approval.reference if isinstance(approval, Approval) else "")
        raise
    return Session(plan, limits, fields)
