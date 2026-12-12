"""Data structures shared by the scanners (and later by the database and reports)."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone


def utc_now() -> str:
    """Current time as an ISO 8601 UTC string."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def clean_text(value: str, limit: int = 200) -> str:
    """Make text received from a target safe to print or store.

    Removes control characters (including terminal escape codes) and truncates.
    """
    printable = "".join(c if c.isprintable() else " " for c in value)
    return " ".join(printable.split())[:limit]


@dataclass(frozen=True)
class Finding:
    """One security observation.

    `priority` is SecureScan's own rating (high, medium, low or info).
    It is NOT a CVSS score.
    """

    title: str
    priority: str
    evidence: str
    remediation: str
    url: str = ""
    # Optional detail used by the unified four-level report. Blank means "not
    # recorded"; CVSS is only ever set from a referenced CVE.
    description: str = ""
    source: str = ""
    confidence: str = ""
    cve_id: str = ""
    cvss_score: float | None = None


@dataclass
class PortResult:
    """An open TCP port.

    `source` says how the service name was obtained: "port-number" (a guess),
    "banner" (claimed by the service) or "nmap". Versions are never verified.
    """

    port: int
    service: str = "unknown"
    source: str = "port-number"
    product: str = ""
    version: str = ""
    banner: str = ""
    cpe: list[str] = field(default_factory=list)


@dataclass
class ScanResult:
    """Outcome of a network scan."""

    target: str
    address: str
    engine: str
    started_at: str
    finished_at: str = ""
    ports_scanned: int = 0
    open_ports: list[PortResult] = field(default_factory=list)
    closed: int = 0
    filtered: int = 0
    errors: int = 0
    warnings: list[str] = field(default_factory=list)
    mode: str = "local_lab"
    audit_ref: str = ""
