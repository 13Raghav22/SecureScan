"""Level 1: public reputation intelligence (VirusTotal and Google).

Only the public URL (scheme, host and path, no query string) is sent, and only to
providers whose API key you configured. Nothing here contacts the target website.
VirusTotal is only *queried* for existing analyses; SecureScan never submits a URL
for scanning, because that would make VirusTotal request the target's pages.

A clean reputation result does NOT show that a website is secure, and reputation
data is not a vulnerability finding.
"""
from __future__ import annotations

import base64
import hashlib
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable

import requests

import config
from modules.audit import AuditError, AuditLog
from modules.logger import get_logger
from modules.models import clean_text, utc_now
from modules.public_observation import PublicTarget
from modules.target_validator import PUBLIC_OBSERVATION, TargetError

# Status names shared by providers and assessment levels (see modules/assessment.py).
COMPLETED, FINDINGS = "Completed", "Findings detected"
UNAVAILABLE, INCONCLUSIVE, FAILED = "Unavailable", "Inconclusive", "Failed"

MAX_RESPONSE = 1_000_000
VT_URL = "https://www.virustotal.com/api/v3"
SAFE_BROWSING_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
WEB_RISK_URL = "https://webrisk.googleapis.com/v1/uris:search"
THREATS = ("MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE")
PROVIDER_NAMES = {"virustotal": "VirusTotal",
                  "safe_browsing": "Google Safe Browsing",
                  "web_risk": "Google Web Risk"}


@dataclass
class ProviderResult:
    """One provider's answer. Keys and full URLs are never stored here."""

    provider: str
    status: str
    summary: str
    reason: str = ""
    confidence: str = ""
    details: dict = field(default_factory=dict)
    reference_url: str = ""
    checked_at: str = ""


class _Unavailable(Exception):
    """The provider could not answer (network, key, rate limit, service)."""


class _Bad(Exception):
    """The provider answered with something that cannot be used."""


def configured_providers(settings: config.Settings) -> list[str]:
    """Provider ids whose key is set."""
    keys = {"virustotal": settings.virustotal_api_key,
            "safe_browsing": settings.google_safe_browsing_api_key,
            "web_risk": settings.google_web_risk_api_key}
    return [name for name, key in keys.items() if key]


def provider_labels(settings: config.Settings) -> list[str]:
    return [PROVIDER_NAMES[p] for p in configured_providers(settings)]


def _call(session, method: str, url: str, timeout: float, *, headers: dict,
          json_body: dict | None = None, params: dict | None = None):
    """One bounded HTTP call. Returns (status, headers, parsed JSON or None)."""
    try:
        response = session.request(
            method, url, headers=headers, params=params, json=json_body,
            timeout=timeout, allow_redirects=False, stream=True)
    except requests.Timeout:
        raise _Unavailable("the request timed out") from None
    except requests.RequestException:
        raise _Unavailable("the service could not be reached") from None
    try:
        body, size = [], 0
        for chunk in response.iter_content(8192):
            size += len(chunk)
            if size > MAX_RESPONSE:
                raise _Bad("the response was too large")
            body.append(chunk)
        raw = b"".join(body)
        status, hdrs = response.status_code, response.headers
    except requests.RequestException:
        raise _Unavailable("the response could not be read") from None
    finally:
        response.close()
    if status == 429:
        wait = clean_text(str(hdrs.get("Retry-After", "")), 20)
        raise _Unavailable("the provider's rate limit was reached"
                           + (f" (retry after {wait})" if wait.isdigit() else ""))
    if status in (401, 403):
        raise _Unavailable("the API key was rejected or this API is not enabled "
                           "for it")
    if status >= 500:
        raise _Unavailable("the provider reported a service error")
    if status == 404:
        return status, hdrs, None
    if status != 200:
        raise _Bad(f"the provider returned HTTP status {status}")
    try:
        return status, hdrs, json.loads(raw.decode("utf-8") or "{}")
    except (ValueError, UnicodeDecodeError):
        raise _Bad("the response was not valid JSON") from None


def _stats(data: object) -> tuple[dict, str]:
    """last_analysis_stats and date from a VirusTotal object, validated."""
    try:
        attrs = data["data"]["attributes"]  # type: ignore[index]
        stats = attrs["last_analysis_stats"]
        counts = {k: int(stats.get(k, 0)) for k in
                  ("malicious", "suspicious", "harmless", "undetected", "timeout")}
    except (KeyError, TypeError, ValueError, AttributeError):
        raise _Bad("the response did not have the expected structure") from None
    stamp = attrs.get("last_analysis_date")
    date = ""
    if isinstance(stamp, int) and stamp > 0:
        date = datetime.fromtimestamp(stamp, timezone.utc).isoformat(timespec="seconds")
    return counts, date


def check_virustotal(target: PublicTarget, key: str, timeout: float,
                     session) -> ProviderResult:
    """Look up an EXISTING VirusTotal analysis of the URL (then the domain)."""
    name = PROVIDER_NAMES["virustotal"]
    headers = {"x-apikey": key, "Accept": "application/json"}
    url_id = base64.urlsafe_b64encode(target.lookup_url.encode()).decode().rstrip("=")
    digest = hashlib.sha256(target.lookup_url.encode()).hexdigest()
    scope, reference = "URL", f"https://www.virustotal.com/gui/url/{digest}"
    _, _, data = _call(session, "GET", f"{VT_URL}/urls/{url_id}", timeout,
                       headers=headers)
    if data is None and not target.is_ip:
        _, _, data = _call(session, "GET", f"{VT_URL}/domains/{target.host}", timeout,
                           headers=headers)
        scope, reference = "domain", f"https://www.virustotal.com/gui/domain/{target.host}"
    elif data is None:
        _, _, data = _call(session, "GET", f"{VT_URL}/ip_addresses/{target.host}",
                           timeout, headers=headers)
        scope, reference = "IP address", f"https://www.virustotal.com/gui/ip-address/{target.host}"
    if data is None:
        return ProviderResult(
            name, INCONCLUSIVE,
            "VirusTotal has no existing analysis of this address.",
            "SecureScan only looks up existing reports. It does not submit URLs "
            "for scanning, so no new analysis was requested.",
            checked_at=utc_now())
    counts, date = _stats(data)
    flagged = counts["malicious"] + counts["suspicious"]
    total = sum(counts.values())
    details = {**counts, "scope": scope, "last_analysis": date}
    common = dict(details=details, reference_url=reference, checked_at=utc_now())
    if flagged:
        return ProviderResult(
            name, FINDINGS,
            f"{counts['malicious']} engine(s) rated the {scope} malicious and "
            f"{counts['suspicious']} suspicious (of {total}).",
            "Detections from a small number of engines are sometimes false "
            "positives; review the report on VirusTotal.",
            confidence=f"{flagged} of {total} engines", **common)
    return ProviderResult(
        name, COMPLETED,
        f"No engine rated the {scope} malicious or suspicious in the existing "
        f"analysis ({total} engines).",
        "A clean reputation does not show that the website is secure.",
        confidence=f"0 of {total} engines", **common)


def check_safe_browsing(target: PublicTarget, key: str, timeout: float,
                        session) -> ProviderResult:
    name = PROVIDER_NAMES["safe_browsing"]
    body = {"client": {"clientId": "securescan", "clientVersion": config.APP_VERSION},
            "threatInfo": {"threatTypes": [*THREATS, "POTENTIALLY_HARMFUL_APPLICATION"],
                           "platformTypes": ["ANY_PLATFORM"],
                           "threatEntryTypes": ["URL"],
                           "threatEntries": [{"url": target.lookup_url}]}}
    _, _, data = _call(session, "POST", SAFE_BROWSING_URL, timeout,
                       headers={"X-Goog-Api-Key": key}, json_body=body)
    if not isinstance(data, dict):
        raise _Bad("the response did not have the expected structure")
    matches = data.get("matches") or []
    if not isinstance(matches, list):
        raise _Bad("the response did not have the expected structure")
    if matches:
        kinds = sorted({clean_text(str(m.get("threatType", "UNKNOWN")), 40)
                        for m in matches if isinstance(m, dict)})
        return ProviderResult(
            name, FINDINGS,
            "Google Safe Browsing lists this address: " + ", ".join(kinds) + ".",
            "Treat the site as unsafe until the owner has cleaned it and "
            "requested a review.", confidence="Listed by Google",
            details={"threat_types": kinds}, checked_at=utc_now())
    return ProviderResult(
        name, COMPLETED, "The address is not on Google's Safe Browsing lists.",
        "Absence from the lists does not show that the website is secure.",
        details={"threat_types": []}, checked_at=utc_now())


def check_web_risk(target: PublicTarget, key: str, timeout: float,
                   session) -> ProviderResult:
    name = PROVIDER_NAMES["web_risk"]
    params = [("uri", target.lookup_url)] + [("threatTypes", t) for t in THREATS]
    _, _, data = _call(session, "GET", WEB_RISK_URL, timeout,
                       headers={"X-Goog-Api-Key": key}, params=params)
    if not isinstance(data, dict):
        raise _Bad("the response did not have the expected structure")
    threat = data.get("threat")
    if threat:
        if not isinstance(threat, dict):
            raise _Bad("the response did not have the expected structure")
        kinds = sorted({clean_text(str(t), 40) for t in threat.get("threatTypes", [])})
        return ProviderResult(
            name, FINDINGS,
            "Google Web Risk lists this address: " + ", ".join(kinds or ["UNKNOWN"]) + ".",
            "Treat the site as unsafe until the owner has cleaned it.",
            confidence="Listed by Google", details={"threat_types": kinds},
            checked_at=utc_now())
    return ProviderResult(
        name, COMPLETED, "The address is not on Google Web Risk's lists.",
        "Absence from the lists does not show that the website is secure.",
        details={"threat_types": []}, checked_at=utc_now())


CHECKS: dict[str, Callable] = {"virustotal": check_virustotal,
                               "safe_browsing": check_safe_browsing,
                               "web_risk": check_web_risk}


def check_reputation(target: PublicTarget, settings: config.Settings,
                     session=None) -> list[ProviderResult]:
    """Query every configured provider. One provider failing never stops the others.

    Unconfigured providers are listed as Unavailable. Nothing is raised.
    """
    session = session or requests.Session()
    keys = {"virustotal": settings.virustotal_api_key,
            "safe_browsing": settings.google_safe_browsing_api_key,
            "web_risk": settings.google_web_risk_api_key}
    log = get_logger("reputation", settings.log_level)
    results = []
    for provider, check in CHECKS.items():
        label = PROVIDER_NAMES[provider]
        if not keys[provider]:
            results.append(ProviderResult(
                label, UNAVAILABLE, f"{label} is not configured.",
                "Its API key is not set in .env.", checked_at=utc_now()))
            continue
        try:
            results.append(check(target, keys[provider], settings.reputation_timeout,
                                 session))
        except _Unavailable as exc:
            results.append(ProviderResult(label, UNAVAILABLE,
                                          f"{label} could not be queried.",
                                          f"Reason: {exc}.", checked_at=utc_now()))
        except _Bad as exc:
            results.append(ProviderResult(label, FAILED, f"{label} returned an "
                                          "unusable answer.", f"Reason: {exc}.",
                                          checked_at=utc_now()))
        except Exception:  # never let one provider break the assessment
            log.exception("Unexpected %s error", label)
            results.append(ProviderResult(label, FAILED,
                                          f"{label} failed unexpectedly.",
                                          "See logs/securescan.log.",
                                          checked_at=utc_now()))
        log.info("%s: %s for %s", label, results[-1].status, target.host)
    return results


def summarize(results: list[ProviderResult]) -> tuple[str, str]:
    """(status, summary) for Level 1 from the provider results."""
    if not results or all(r.status == UNAVAILABLE for r in results):
        return UNAVAILABLE, ("No reputation provider could be queried "
                             "(not configured, or all unavailable).")
    flagged = [r for r in results if r.status == FINDINGS]
    answered = [r for r in results if r.status == COMPLETED]
    if flagged:
        return FINDINGS, ("Reputation providers flagged this address: "
                          + ", ".join(r.provider for r in flagged) + ".")
    if answered:
        others = len(results) - len(answered)
        note = (f" {others} provider(s) did not return a usable answer."
                if others else "")
        return COMPLETED, (f"{len(answered)} provider(s) reported no detections."
                           f"{note} This does not show the website is secure.")
    if any(r.status == FAILED for r in results):
        return FAILED, "Reputation providers returned unusable answers."
    return INCONCLUSIVE, "No provider had usable data for this address."


def run_level1(target: PublicTarget, settings: config.Settings, *, consent: bool,
               context: str = "Public Observation", session=None
               ) -> tuple[list[ProviderResult], str]:
    """Audited Level 1 lookup. Returns (provider results, audit reference).

    Fails closed: without consent (when a provider is configured) or if the audit
    log cannot record the start, nothing is sent. The audit entry uses the
    Public Observation mode so reputation lookups never use up the quota of
    active scans.
    """
    providers = configured_providers(settings)
    if providers and consent is not True:
        raise TargetError(
            "Confirm that the public address may be sent to "
            + ", ".join(provider_labels(settings)) + " before the lookup.")
    audit_ref = uuid.uuid4().hex
    fields = {"mode": PUBLIC_OBSERVATION, "scan_type": "reputation",
              "target": target.lookup_url, "addresses": "", "ports": "",
              "audit_ref": audit_ref}
    try:
        AuditLog().record_start(
            settings.observation_scans_per_minute, **fields,
            detail=f"{context}: Level 1 lookup with "
                   f"{', '.join(provider_labels(settings)) or 'no configured provider'};"
                   " the target is not contacted")
    except AuditError as exc:
        raise TargetError(f"Nothing was sent. {exc}") from None
    try:
        results = check_reputation(target, settings, session)
    except BaseException as exc:
        _audit_end("failed", fields, f"{type(exc).__name__}")
        raise
    _audit_end("completed", fields, "; ".join(
        f"{r.provider}: {r.status}" for r in results))
    return results, audit_ref


def record_denied(target: object, reason: str) -> None:
    """Log a refused Public Observation request. A logging failure is not fatal."""
    try:
        AuditLog().record("denied", scan_type="reputation", target=target,
                          mode=PUBLIC_OBSERVATION, detail=reason)
    except AuditError:
        get_logger("audit").exception("Could not record a refused request")


def _audit_end(event: str, fields: dict, detail: str) -> None:
    try:
        AuditLog().record(event, **fields, detail=detail)
    except AuditError:
        get_logger("audit").exception("Could not record the %s event", event)
