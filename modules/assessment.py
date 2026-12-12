"""Unified four-level assessment result.

Level 1  Public URL Intelligence   reputation lookups (never contacts the target)
Level 2  Passive Web Assessment    the existing passive web scanner
Level 3  Network Assessment        the existing TCP port scan (built-in or Nmap)
Level 4  Advanced Assessment       no advanced module exists in this version

Every level always carries one of the seven statuses below. A level that did not
run is never reported as passed. This module must not import the scanners: the
Public Observation path goes through it and must never be able to start one.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

import config
from modules.models import utc_now
from modules.reputation import (ProviderResult, record_denied, run_level1,
                                summarize,
                                COMPLETED, FAILED, FINDINGS, INCONCLUSIVE,
                                UNAVAILABLE)
from modules.target_validator import (ALL_MODES, PUBLIC_OBSERVATION, PUBLIC_WEB,
                                      TargetError)

SKIPPED, NOT_APPLICABLE = "Not authorized / skipped", "Not applicable"
STATUSES = (COMPLETED, FINDINGS, SKIPPED, NOT_APPLICABLE, UNAVAILABLE,
            INCONCLUSIVE, FAILED)
LEVEL_NAMES = {1: "Public URL Intelligence", 2: "Passive Web Assessment",
               3: "Network Assessment", 4: "Advanced Assessment"}
SEVERITY = {"high": "High", "medium": "Medium", "low": "Low",
            "info": "Informational"}
NO_AUTH = "authorization unavailable"
LEVEL4_REASON = ("No advanced assessment module exists in this version of "
                 "SecureScan, so nothing was run.")
LIMITATIONS = (
    "Reputation intelligence (Level 1) reports what third-party providers already "
    "know about a public address. It is not a vulnerability assessment, and a "
    "clean result does not show that a website is secure.",
    "Levels that were skipped, unavailable or not applicable were NOT tested. "
    "They are not reported as passed.",
    "Results describe only what was checked at the time of the assessment. "
    "Automated checks can produce false positives and miss real problems.",
    "SecureScan cannot verify ownership of a target. This report is not a "
    "certification, penetration test or guarantee of security.",
)


@dataclass
class LevelResult:
    level: int
    name: str
    status: str
    summary: str
    reason: str = ""  # why a level was skipped, unavailable, inconclusive or failed
    finding_count: int = 0


@dataclass
class AssessmentFinding:
    """One finding. `cvss_score` comes only from a referenced CVE; the internal
    risk score is SecureScan's own ordering aid and is kept separate."""

    title: str
    severity: str
    description: str
    evidence: str
    recommendation: str
    source: str
    confidence: str = ""
    cve_id: str = ""
    cvss_score: float | None = None
    internal_risk_score: float | None = None
    location: str = ""


@dataclass
class AssessmentResult:
    target: str
    requested: str
    mode: str
    started_at: str
    finished_at: str = ""
    address: str = ""
    audit_ref: str = ""
    levels: list[LevelResult] = field(default_factory=list)
    findings: list[AssessmentFinding] = field(default_factory=list)
    reputation: list[ProviderResult] = field(default_factory=list)
    ports: list[dict] = field(default_factory=list)
    endpoints: list[dict] = field(default_factory=list)
    tls: dict = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=lambda: list(LIMITATIONS))

    def to_dict(self) -> dict:
        return asdict(self)

    def level(self, number: int) -> LevelResult:
        return next(l for l in self.levels if l.level == number)


def _level(number: int, status: str, summary: str, reason: str = "",
           count: int = 0) -> LevelResult:
    if status not in STATUSES:
        raise ValueError(f"Unknown status: {status}")
    return LevelResult(number, LEVEL_NAMES[number], status, summary, reason, count)


def _web_findings(web) -> list[AssessmentFinding]:
    out = []
    for f in web.findings:
        out.append(AssessmentFinding(
            f.title, SEVERITY.get(f.priority, "Informational"),
            f.description or f"{f.title}.", f.evidence, f.remediation,
            f.source or "SecureScan Level 2 passive web assessment",
            f.confidence, f.cve_id, f.cvss_score, None, f.url))
    return out


def _port_findings(network) -> list[AssessmentFinding]:
    from modules.report_generator import REVIEW_PORTS  # lazy: avoids an import cycle
    out = []
    for p in network.open_ports:
        if p.port in REVIEW_PORTS:
            detail = f"{p.product} {p.version}".strip() or p.service
            out.append(AssessmentFinding(
                f"Open port {p.port} ({p.service}) should be reviewed",
                "Informational",
                "A service that is often unnecessary or risky is accepting "
                "connections. This is a prompt to review, not proof of a flaw.",
                f"Port {p.port}/tcp accepted a connection; identified as "
                f"{detail} by {p.source} (unverified).",
                REVIEW_PORTS[p.port],
                f"SecureScan Level 3 {network.engine} port scan", "Low"))
    return out


def _cve_findings(matches) -> list[AssessmentFinding]:
    out = []
    for m in matches:
        if m.get("verification") == "Not affected":
            continue
        out.append(AssessmentFinding(
            f"{m['cve_id']} candidate on port {m['port']}",
            m.get("severity") or "Informational", m.get("description", ""),
            f"{m.get('match_reason', '')} Verification: {m.get('verification', '')}."
            + (f" Analyst note: {m['verification_note']}"
               if m.get("verification_note") else ""),
            "Check the installed version and the vendor advisory before acting.",
            "NVD CVE correlation of Level 3 service data",
            m.get("confidence", ""), m["cve_id"], m.get("cvss_score"),
            m.get("risk_score"), f"port {m['port']}"))
    return out


def build_assessment(*, target: str, requested: str, mode: str,
                     started_at: str = "", audit_ref: str = "", address: str = "",
                     reputation: list[ProviderResult] | None = None,
                     web=None, network=None, cve_matches=(),
                     overrides: dict[int, tuple[str, str]] | None = None,
                     warnings: list[str] | None = None) -> AssessmentResult:
    """Combine the available level results into one assessment.

    A level with no result takes its status and reason from `overrides`
    ({level: (status, reason)}); with no override it is "Not authorized /
    skipped". `web` and `network` are the existing WebScanResult and ScanResult.
    """
    overrides = overrides or {}
    result = AssessmentResult(
        target=target, requested=requested, mode=mode,
        started_at=started_at or utc_now(), address=address, audit_ref=audit_ref,
        warnings=list(warnings or []))

    def missing(number: int, default_reason: str) -> LevelResult:
        status, reason = overrides.get(number, (SKIPPED, default_reason))
        return _level(number, status, f"{LEVEL_NAMES[number]} was not tested.", reason)

    if reputation:
        result.reputation = list(reputation)
        status, summary = summarize(reputation)
        result.levels.append(_level(
            1, status, summary, "" if status in (COMPLETED, FINDINGS) else
            "; ".join(f"{r.provider}: {r.reason or r.summary}" for r in reputation),
            sum(r.status == FINDINGS for r in reputation)))
    else:
        result.levels.append(missing(1, "Level 1 was not requested."))

    if web is not None:
        findings = _web_findings(web)
        result.findings += findings
        result.endpoints = [{"url": e.url, "reachable": e.reachable,
                             "status": e.status, "redirects": e.redirects,
                             "error": e.error} for e in web.endpoints]
        result.tls = asdict(web.tls) if web.tls else {}
        result.warnings += web.warnings
        if not any(e.reachable for e in web.endpoints):
            result.levels.append(_level(
                2, INCONCLUSIVE, "The website gave no usable response.",
                "Page checks could not be performed, so nothing is known about "
                "its headers or cookies.", 0))
        else:
            result.levels.append(_level(
                2, FINDINGS if findings else COMPLETED,
                f"{len(findings)} observation(s) from the passive checks.", "",
                len(findings)))
    else:
        result.levels.append(missing(2, f"Passive web assessment: {NO_AUTH}."))

    if network is not None:
        findings = _port_findings(network)
        result.findings += findings + _cve_findings(cve_matches)
        result.ports = [asdict(p) for p in network.open_ports]
        result.warnings += network.warnings
        result.levels.append(_level(
            3, FINDINGS if findings else COMPLETED,
            f"{len(network.open_ports)} open port(s) among "
            f"{network.ports_scanned} checked ({network.engine} engine).", "",
            len(findings)))
    else:
        result.levels.append(missing(3, f"Network assessment: {NO_AUTH}."))

    status, reason = overrides.get(4, (SKIPPED, f"Advanced assessment: {NO_AUTH}."))
    result.levels.append(_level(4, status, "Advanced Assessment was not tested.",
                                reason))
    result.finished_at = utc_now()
    return result


def run_public_observation(raw_url: str, *, settings: config.Settings | None = None,
                           consent: bool = False, session=None) -> AssessmentResult:
    """Public Observation: Level 1 only. The target is never contacted.

    Levels 2, 3 and 4 are recorded as "Not authorized / skipped". Raises
    TargetError for an ineligible address or missing consent; the refusal is
    written to the audit log.
    """
    from modules.public_observation import validate_public_url
    settings = settings or config.load_settings()
    try:
        target = validate_public_url(raw_url)
    except TargetError as exc:
        record_denied(raw_url, str(exc))
        raise
    started = utc_now()
    try:
        providers, audit_ref = run_level1(target, settings, consent=consent,
                                          session=session)
    except ValueError as exc:  # TargetError, or the scan-rate limit
        record_denied(target.lookup_url, str(exc))
        raise
    notes = []
    if target.scheme_assumed:
        notes.append("No scheme was typed; https was assumed for the lookup.")
    if target.query_removed:
        notes.append("The query string and fragment were removed and not sent.")
    return build_assessment(
        target=target.host, requested=target.lookup_url, mode=PUBLIC_OBSERVATION,
        started_at=started, audit_ref=audit_ref, reputation=providers,
        warnings=notes)


def level1_for_authorized(web_url: str, mode: str, settings: config.Settings, *,
                          consent: bool, session=None):
    """Level 1 for an authorized assessment.

    Returns (providers or None, (status, reason) override or None). Private and
    lab targets are never sent to external services.
    """
    from modules.public_observation import validate_public_url
    if mode != PUBLIC_WEB:
        return None, (NOT_APPLICABLE, "Private and lab targets are never sent "
                      "to external reputation providers.")
    if not consent:
        return None, (SKIPPED, "External reputation lookup was not requested.")
    try:
        target = validate_public_url(web_url)
        providers, _ = run_level1(target, settings, consent=True,
                                  context=f"{ALL_MODES[mode]} assessment",
                                  session=session)
    except ValueError as exc:  # TargetError, or the scan-rate limit
        return None, (UNAVAILABLE, f"Lookup refused: {exc}")
    return providers, None
