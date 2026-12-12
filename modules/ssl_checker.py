"""TLS certificate trust, hostname and expiry checks."""
from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone

from cryptography import x509

from modules.models import Finding, clean_text
from modules.rate_limiter import RateLimiter

EXPIRY_WARNING_DAYS = 30


@dataclass
class TlsInfo:
    """What was observed during the TLS handshake."""

    available: bool = False
    trusted: bool = False
    error: str = ""
    verify_error: str = ""
    protocol: str = ""
    subject: str = ""
    issuer: str = ""
    not_before: str = ""
    not_after: str = ""
    days_remaining: int | None = None


def unverified_context() -> ssl.SSLContext:
    """Context for INSPECTING bad certificates. No secrets are sent over it."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _handshake(address: str, port: int, host: str, timeout: float,
               context: ssl.SSLContext) -> tuple[bytes, str]:
    with socket.create_connection((address, port), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=host) as tls:
            return tls.getpeercert(binary_form=True) or b"", tls.version() or ""


def check_certificate(address: str, port: int, host: str, timeout: float = 5.0,
                      context: ssl.SSLContext | None = None,
                      limiter: RateLimiter | None = None) -> TlsInfo:
    """Verify against the system trust store, then read the certificate dates.

    `context` lets tests (or a lab with its own CA) supply different trust roots.
    """
    info = TlsInfo()
    if limiter:
        limiter.wait()
    try:
        der, info.protocol = _handshake(address, port, host, timeout,
                                        context or ssl.create_default_context())
        info.available = info.trusted = True
    except ssl.SSLCertVerificationError as exc:
        info.verify_error = clean_text(exc.verify_message or str(exc))
        if limiter:
            limiter.wait()  # the second handshake is a new connection
        try:
            der, info.protocol = _handshake(address, port, host, timeout,
                                            unverified_context())
            info.available = True
        except OSError as retry_error:
            info.error = clean_text(str(retry_error))
            return info
    except OSError as exc:  # includes ssl.SSLError and timeouts
        info.error = clean_text(str(exc))
        return info

    try:
        cert = x509.load_der_x509_certificate(der)
        info.subject = clean_text(cert.subject.rfc4514_string())
        info.issuer = clean_text(cert.issuer.rfc4514_string())
        info.not_before = cert.not_valid_before_utc.isoformat()
        info.not_after = cert.not_valid_after_utc.isoformat()
        seconds = (cert.not_valid_after_utc
                   - datetime.now(timezone.utc)).total_seconds()
        info.days_remaining = int(seconds // 86400)
    except ValueError:
        info.error = "The certificate could not be parsed."
    return info


def certificate_findings(info: TlsInfo, url: str = "") -> list[Finding]:
    """Convert TLS observations into findings."""
    findings: list[Finding] = []
    if not info.available:
        return findings
    if not info.trusted:
        findings.append(Finding(
            "TLS certificate failed verification", "high",
            f"Verification error: {info.verify_error}. A self-signed or private-CA "
            "certificate may be expected in a lab.",
            "Use a certificate from a CA your clients trust, with the correct "
            "hostname in its Subject Alternative Name.", url))
    days = info.days_remaining
    if days is not None:
        if days < 0:
            findings.append(Finding(
                "TLS certificate has expired", "high",
                f"Expired on {info.not_after}.",
                "Renew and install the certificate, then automate renewal.", url))
        elif days < EXPIRY_WARNING_DAYS:
            findings.append(Finding(
                "TLS certificate expires soon", "medium",
                f"{days} full day(s) remaining ({info.not_after}).",
                "Renew the certificate before it expires.", url))
        if datetime.fromisoformat(info.not_before) > datetime.now(timezone.utc):
            findings.append(Finding(
                "TLS certificate is not yet valid", "high",
                f"Valid from {info.not_before}.",
                "Check the server clock and install a currently valid certificate.",
                url))
    if info.protocol in ("TLSv1", "TLSv1.1", "SSLv3"):
        findings.append(Finding(
            "Outdated TLS protocol negotiated", "medium",
            f"Negotiated {info.protocol}.", "Enable TLS 1.2 and TLS 1.3 only.", url))
    return findings
