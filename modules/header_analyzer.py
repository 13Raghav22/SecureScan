"""Analysis of HTTP security headers, cookie flags and simple misconfigurations.

These functions only examine data already received. They send nothing.
"""
from __future__ import annotations

import re

from modules.models import Finding, clean_text

Headers = list[tuple[str, str]]


def _values(headers: Headers, name: str) -> list[str]:
    return [v.strip() for k, v in headers if k.lower() == name.lower()]


def analyze_headers(headers: Headers, is_https: bool, url: str = "") -> list[Finding]:
    """Check for missing or weak security headers."""
    findings: list[Finding] = []

    def add(title: str, priority: str, evidence: str, fix: str) -> None:
        findings.append(Finding(title, priority, clean_text(evidence), fix, url))

    csp = ", ".join(_values(headers, "Content-Security-Policy")).lower()
    if not csp:
        add("Content-Security-Policy is missing", "medium",
            "No Content-Security-Policy header in the response.",
            "Add a policy such as \"default-src 'self'\". Try it first with "
            "Content-Security-Policy-Report-Only so pages do not break.")
    elif "'unsafe-inline'" in csp or "'unsafe-eval'" in csp:
        add("Content-Security-Policy allows unsafe sources", "low",
            "Policy contains 'unsafe-inline' or 'unsafe-eval'; review whether "
            "nonces or hashes make it ineffective or can replace it.",
            "Use nonces or hashes and avoid eval().")

    frame = [v.upper() for v in _values(headers, "X-Frame-Options")]
    if "frame-ancestors" not in csp and not (
            frame and all(v in ("DENY", "SAMEORIGIN") for v in frame)):
        add("Clickjacking protection is missing or invalid", "medium",
            "No CSP frame-ancestors directive or valid X-Frame-Options header.",
            "Add \"frame-ancestors 'none'\" (or 'self') to the CSP, or send "
            "X-Frame-Options: DENY.")

    if "nosniff" not in ",".join(_values(headers, "X-Content-Type-Options")).lower():
        add("X-Content-Type-Options is missing or invalid", "low",
            "The value 'nosniff' was not found.",
            "Send X-Content-Type-Options: nosniff.")

    if not _values(headers, "Referrer-Policy"):
        add("Referrer-Policy is not set explicitly", "info",
            "No Referrer-Policy header (browser defaults apply).",
            "Send Referrer-Policy: strict-origin-when-cross-origin.")
    elif "unsafe-url" in _values(headers, "Referrer-Policy")[-1].lower():
        add("Referrer-Policy exposes full URLs", "low",
            "Referrer-Policy is unsafe-url.",
            "Send Referrer-Policy: strict-origin-when-cross-origin.")

    if not _values(headers, "Permissions-Policy"):
        add("Permissions-Policy is not set", "info",
            "No Permissions-Policy header.",
            "Disable unused features, e.g. Permissions-Policy: camera=(), "
            "microphone=(), geolocation=().")

    if is_https:  # browsers ignore HSTS sent over plain HTTP
        hsts = _values(headers, "Strict-Transport-Security")
        age = re.search(r'max-age\s*=\s*"?(\d+)', hsts[0], re.I) if hsts else None
        if not age or int(age.group(1)) == 0:
            add("HSTS is missing or disabled", "medium",
                "No Strict-Transport-Security header with a positive max-age.",
                "On a production HTTPS site send Strict-Transport-Security: "
                "max-age=31536000. Test with a short max-age first.")
    return findings


def analyze_cookies(headers: Headers, is_https: bool, url: str = "") -> list[Finding]:
    """Check Secure, HttpOnly and SameSite. Cookie values are never recorded."""
    findings: list[Finding] = []
    for raw in _values(headers, "Set-Cookie"):
        pair, *attributes = raw.split(";")
        if "=" not in pair:
            continue
        name = clean_text(pair.split("=", 1)[0], 60)
        flags = {}
        for attribute in attributes:
            key, _, value = attribute.strip().partition("=")
            flags[key.lower()] = value.strip().lower()

        def add(title: str, priority: str, evidence: str, fix: str) -> None:
            findings.append(Finding(f"Cookie '{name}': {title}", priority,
                                    evidence, fix, url))

        if "secure" not in flags:
            add("Secure flag is missing", "medium" if is_https else "low",
                "Set-Cookie has no Secure attribute.",
                "Serve the application over HTTPS and add Secure.")
        if "httponly" not in flags:
            add("HttpOnly flag is missing", "low",
                "Page scripts can read this cookie. Some cookies, such as CSRF "
                "tokens, may need this.",
                "Add HttpOnly to session and authentication cookies.")
        if flags.get("samesite") not in ("strict", "lax", "none"):
            add("SameSite is not set to a valid value", "low",
                "SameSite is missing or invalid.",
                "Set SameSite=Lax or SameSite=Strict.")
        elif flags["samesite"] == "none" and "secure" not in flags:
            add("SameSite=None without Secure", "medium",
                "Modern browsers reject this combination.",
                "Add Secure, or use SameSite=Lax.")
    return findings


def analyze_misconfigurations(headers: Headers, body: str,
                              url: str = "") -> list[Finding]:
    """Detect a few misconfigurations visible in one normal response."""
    findings: list[Finding] = []
    for name in ("Server", "X-Powered-By", "X-AspNet-Version"):
        for value in _values(headers, name):
            if re.search(r"\d+\.\d+", value) or name != "Server":
                findings.append(Finding(
                    f"{name} header discloses technology details", "low",
                    clean_text(f"{name}: {value}"),
                    f"Remove or shorten the {name} header, and keep the software "
                    "updated. Hiding it does not fix vulnerabilities.", url))

    if "*" in _values(headers, "Access-Control-Allow-Origin"):
        findings.append(Finding(
            "CORS allows any origin", "info",
            "Access-Control-Allow-Origin: * (may be intended for public data).",
            "If the response is not public, allow only trusted origins.", url))

    if re.search(r"<title>\s*(Index of /|Directory listing for /)", body, re.I):
        findings.append(Finding(
            "Directory listing appears to be enabled", "medium",
            "The page title matches an automatic directory listing.",
            "Disable directory indexes (Apache: Options -Indexes; nginx: "
            "autoindex off).", url))
    return findings
