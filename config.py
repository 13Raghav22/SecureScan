"""Central configuration for SecureScan.

Values come from environment variables (optionally loaded from a .env file).
Local Lab Mode ranges are fixed in code. The other scanning modes can reach only
what you list in .env (empty by default), and never a range in BLOCKED_NETWORKS.
Every scan in those modes also needs its own confirmation.
"""
from __future__ import annotations

import ipaddress
import math
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping

try:
    from dotenv import load_dotenv
except ImportError:  # lets check_environment.py report the missing package
    load_dotenv = None

APP_NAME = "SecureScan"
APP_TAGLINE = "Intelligent Automated Vulnerability Assessment and Security Reporting Platform"
APP_VERSION = "1.3.0"

BASE_DIR = Path(__file__).resolve().parent
DATABASE_PATH = BASE_DIR / "database" / "securescan.db"
REPORTS_DIR = BASE_DIR / "reports"
LOGS_DIR = BASE_DIR / "logs"
ASSETS_DIR = BASE_DIR / "assets"

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# IPv4 loopback and the RFC 1918 private ranges. Everything else, including all
# public addresses and IPv6, is rejected. (::1 is accepted only as one of the
# DNS answers for "localhost"; scans then use 127.0.0.1.)
ALLOWED_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
    )
)

# Never a valid target in ANY mode, and cannot be added to the scope.
BLOCKED_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16",  # link-local: cloud metadata
        "168.63.129.16/32",  # cloud platform service address that looks public
        "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15",
        "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
    )
)
# A public range in AUTHORIZED_NETWORKS may not be broader than this.
MIN_PUBLIC_PREFIX = 24


@dataclass(frozen=True)
class Settings:
    """Runtime settings. The API key is hidden from repr() so it is not logged."""

    nvd_api_key: str = field(default="", repr=False)
    # Level 1 reputation providers. Keys are hidden from repr() so they are never
    # logged. An empty key means that provider is not configured.
    virustotal_api_key: str = field(default="", repr=False)
    google_safe_browsing_api_key: str = field(default="", repr=False)
    google_web_risk_api_key: str = field(default="", repr=False)
    reputation_timeout: float = 10.0
    observation_scans_per_minute: int = 6
    nmap_path: str = ""
    connect_timeout: float = 1.0
    http_timeout: float = 10.0
    nmap_timeout: float = 300.0
    max_workers: int = 50
    max_ports: int = 1024
    log_level: str = "INFO"
    lab_hosts: frozenset[str] = frozenset()
    # Scope for Authorized Network Mode
    authorized_networks: tuple[ipaddress.IPv4Network, ...] = ()
    authorized_hosts: frozenset[str] = frozenset()
    # Scope for Authorized Public Web Mode (exact hostnames or IPv4 addresses)
    public_web_targets: frozenset[str] = frozenset()
    public_web_ports: tuple[int, ...] = (80, 443)
    # Limits. Rates are new connections per second made by SecureScan.
    network_max_ports: int = 256
    local_rate: float = 500.0
    network_rate: float = 20.0
    public_rate: float = 2.0
    local_scans_per_minute: int = 30
    network_scans_per_minute: int = 6
    public_scans_per_minute: int = 3
    approval_seconds: int = 300
    scope_errors: tuple[str, ...] = ()


def _hostnames(value: str) -> frozenset[str]:
    """Read comma-separated hostnames. Names match exactly; no wildcards."""
    names = (n.strip().lower().removesuffix(".")
             for n in value.split(",") if n.isascii())
    return frozenset(n for n in names if n)


def is_inside(network: ipaddress.IPv4Network, ranges: tuple) -> bool:
    return any(network.subnet_of(other) for other in ranges
               if other.version == network.version)


def _networks(value: str) -> tuple[tuple, list[str]]:
    """Read AUTHORIZED_NETWORKS. A bad entry is refused and reported, never widened."""
    accepted, errors = [], []
    for text in filter(None, (part.strip() for part in value.split(","))):
        try:
            network = ipaddress.IPv4Network(text)  # strict: no host bits set
        except ValueError:
            errors.append(f"AUTHORIZED_NETWORKS: '{text[:50]}' is not a valid IPv4 "
                          "address or network.")
            continue
        if any(network.overlaps(blocked) for blocked in BLOCKED_NETWORKS):
            errors.append(f"AUTHORIZED_NETWORKS: '{network}' overlaps a range that "
                          "is blocked in every mode.")
        elif is_inside(network, ALLOWED_NETWORKS):
            accepted.append(network)
        elif any(network.overlaps(private) for private in ALLOWED_NETWORKS):
            errors.append(f"AUTHORIZED_NETWORKS: '{network}' mixes private and "
                          "public addresses.")
        elif network.prefixlen < MIN_PUBLIC_PREFIX:
            errors.append(f"AUTHORIZED_NETWORKS: public range '{network}' is too "
                          f"broad (the limit is /{MIN_PUBLIC_PREFIX}).")
        else:
            accepted.append(network)
    return tuple(accepted), errors


def _ports(value: str) -> tuple[tuple[int, ...], list[str]]:
    """Read PUBLIC_WEB_PORTS (at most 10). Any bad entry restores the default."""
    parts = [p.strip() for p in value.split(",") if p.strip()]
    if not parts:
        return (80, 443), []
    if len(parts) <= 10 and all(
            p.isascii() and p.isdigit() and len(p) <= 5 and 1 <= int(p) <= 65535
            for p in parts):
        return tuple(sorted({int(p) for p in parts})), []
    return (80, 443), ["PUBLIC_WEB_PORTS is invalid; using 80 and 443."]


def _number(env: Mapping[str, str], name: str, default: float,
            low: float, high: float) -> float:
    """Read a number, using the default if invalid and clamping it to limits."""
    try:
        value = float(env.get(name, default))
    except (TypeError, ValueError):
        return default
    if not math.isfinite(value):
        return default
    return min(max(value, low), high)


def load_settings(env: Mapping[str, str] | None = None) -> Settings:
    """Build Settings from `env`, or from .env and the process environment."""
    if env is None:
        if load_dotenv is not None:
            # utf-8-sig: Windows editors (Notepad, PowerShell) often add a BOM,
            # which would otherwise corrupt the first variable name.
            load_dotenv(BASE_DIR / ".env", encoding="utf-8-sig")
        env = os.environ
    level = env.get("LOG_LEVEL", "INFO").upper()
    if level not in {"DEBUG", "INFO", "WARNING", "ERROR"}:
        level = "INFO"
    networks, network_errors = _networks(env.get("AUTHORIZED_NETWORKS", ""))
    web_ports, port_errors = _ports(env.get("PUBLIC_WEB_PORTS", ""))
    return Settings(
        nvd_api_key=env.get("NVD_API_KEY", "").strip(),
        virustotal_api_key=env.get("VIRUSTOTAL_API_KEY", "").strip(),
        google_safe_browsing_api_key=env.get(
            "GOOGLE_SAFE_BROWSING_API_KEY", "").strip(),
        google_web_risk_api_key=env.get("GOOGLE_WEB_RISK_API_KEY", "").strip(),
        reputation_timeout=_number(env, "REPUTATION_TIMEOUT", 10, 2, 30),
        observation_scans_per_minute=int(
            _number(env, "OBSERVATION_SCANS_PER_MINUTE", 6, 1, 20)),
        nmap_path=env.get("NMAP_PATH", "").strip().strip('"'),
        connect_timeout=_number(env, "CONNECT_TIMEOUT", 1.0, 0.1, 10),
        http_timeout=_number(env, "HTTP_TIMEOUT", 10, 1, 60),
        nmap_timeout=_number(env, "NMAP_TIMEOUT", 300, 10, 1800),
        max_workers=int(_number(env, "MAX_WORKERS", 50, 1, 100)),
        max_ports=int(_number(env, "MAX_PORTS", 1024, 1, 65535)),
        log_level=level,
        lab_hosts=_hostnames(env.get("LAB_HOSTNAMES", "")),
        authorized_networks=networks,
        authorized_hosts=_hostnames(env.get("AUTHORIZED_HOSTS", "")),
        public_web_targets=_hostnames(env.get("PUBLIC_WEB_TARGETS", "")),
        public_web_ports=web_ports,
        network_max_ports=int(_number(env, "NETWORK_MAX_PORTS", 256, 1, 1024)),
        local_rate=_number(env, "LOCAL_RATE", 500, 1, 1000),
        network_rate=_number(env, "NETWORK_RATE", 20, 1, 100),
        public_rate=_number(env, "PUBLIC_RATE", 2, 0.2, 5),
        local_scans_per_minute=int(_number(env, "LOCAL_SCANS_PER_MINUTE", 30, 1, 60)),
        network_scans_per_minute=int(
            _number(env, "NETWORK_SCANS_PER_MINUTE", 6, 1, 20)),
        public_scans_per_minute=int(
            _number(env, "PUBLIC_SCANS_PER_MINUTE", 3, 1, 10)),
        approval_seconds=int(_number(env, "APPROVAL_SECONDS", 300, 30, 900)),
        scope_errors=tuple(network_errors + port_errors),
    )
