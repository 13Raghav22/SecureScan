"""Public Observation: validate a public website address for Level 1 only.

This module NEVER contacts the target and never resolves its DNS name. It only
checks that the address looks like an ordinary public website and builds the
address that may be sent to external reputation providers. It must not import
the scanners; tests enforce that.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

import config
from modules.target_validator import TargetError

_LABEL = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)\Z")
_TLD = re.compile(r"(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})\Z")
# Names that are never public websites (RFC 6761, RFC 6762 and common private
# suffixes). They are refused so internal names are not sent to third parties.
RESERVED_SUFFIXES = (
    "localhost", "local", "localdomain", "internal", "intranet", "lan", "home",
    "corp", "private", "test", "invalid", "example", "onion", "arpa", "home.arpa")
DEFAULT_PORTS = {"http": 80, "https": 443}
MAX_PATH = 500


@dataclass(frozen=True)
class PublicTarget:
    """A validated public web address. `lookup_url` is what providers receive:
    scheme, host and path only (query strings and fragments are removed)."""

    host: str
    scheme: str
    port: int | None
    path: str
    lookup_url: str
    is_ip: bool = False
    scheme_assumed: bool = False
    query_removed: bool = False


def _reject_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
    if ip.version == 6:
        raise TargetError("Rejected: IPv6 addresses are not supported.")
    blocked = any(ip in n for n in config.BLOCKED_NETWORKS)
    if blocked or not ip.is_global:
        raise TargetError(f"Rejected {ip}: it is not a public Internet address. "
                          "Use Local Lab or Authorized Network mode for private "
                          "systems.")


def validate_public_url(raw: object) -> PublicTarget:
    """Validate a public website address. Raises TargetError with the reason.

    No DNS lookup is made and nothing is sent anywhere.
    """
    if not isinstance(raw, str) or not raw.strip() or len(raw) > 2000:
        raise TargetError("Enter a website address.")
    text = raw.strip()
    if any(c.isspace() or not c.isprintable() for c in text) or "\\" in text:
        raise TargetError("The address contains characters that are not allowed.")
    has_scheme = "://" in text
    try:
        parts = urlsplit(text if has_scheme else f"//{text}")
        port = parts.port
    except ValueError:
        raise TargetError("The address or port number is invalid.") from None
    if has_scheme and parts.scheme not in ("http", "https"):
        raise TargetError("Only http and https addresses are supported.")
    if parts.username is not None or parts.password is not None:
        raise TargetError("Do not put a username or password in the address.")
    if not parts.hostname or port == 0:
        raise TargetError("The address or port number is invalid.")
    if not parts.netloc.isascii():
        raise TargetError("Rejected: the hostname must use plain ASCII characters "
                          "(write internationalised names in punycode, xn--).")
    scheme = parts.scheme if has_scheme else "https"
    if port is not None and port not in DEFAULT_PORTS.values():
        raise TargetError("Public Observation accepts only the default web ports "
                          "(80 and 443).")
    path = parts.path or "/"
    if not path.isascii() or len(path) > MAX_PATH:
        raise TargetError("The path is too long or has non-ASCII characters. "
                          "Percent-encode it.")

    host = parts.hostname.lower().removesuffix(".")
    is_ip = False
    try:
        _reject_ip(ipaddress.ip_address(host))
        is_ip = True
    except ValueError as exc:
        if isinstance(exc, TargetError):
            raise
        labels = host.split(".")
        if (len(labels) < 2 or not _TLD.match(labels[-1])
                or not all(_LABEL.match(label) for label in labels)):
            raise TargetError("Rejected: not a valid public hostname or IPv4 "
                              "address. Write IPv4 addresses in full.") from None
        if any(host == s or host.endswith("." + s) for s in RESERVED_SUFFIXES):
            raise TargetError(f"Rejected '{host}': it is a reserved or private "
                              "name, not a public website.") from None
    shown_port = ""
    if port is not None and port != DEFAULT_PORTS[scheme]:
        shown_port = f":{port}"
    lookup = f"{scheme}://{host}{shown_port}{path}"
    return PublicTarget(host, scheme, port, path, lookup, is_ip,
                        scheme_assumed=not has_scheme,
                        query_removed=bool(parts.query or parts.fragment))


def is_eligible(raw: object) -> bool:
    """True if `raw` could be used for Public Observation."""
    try:
        validate_public_url(raw)
    except TargetError:
        return False
    return True
