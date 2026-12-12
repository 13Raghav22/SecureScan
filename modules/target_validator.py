"""Target validation and authorization. Every scanner must go through this module."""
from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import Callable, Collection
from urllib.parse import urlsplit

import config

_LABEL = re.compile(r"(?!-)[a-z0-9_-]{1,63}(?<!-)\Z")
_ALLOWED_TEXT = ("Allowed: 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, "
                 "192.168.0.0/16, localhost, and hostnames listed in LAB_HOSTNAMES.")


class TargetError(ValueError):
    """The target is invalid, not allowed, or not authorized."""


LOCAL_LAB, AUTHORIZED_NETWORK, PUBLIC_WEB = ("local_lab", "authorized_network",
                                             "public_web")
# Modes that may contact a target. Every scanner and every authorization check
# accepts only these.
MODES = {
    LOCAL_LAB: "Local Lab",
    AUTHORIZED_NETWORK: "Authorized Network",
    PUBLIC_WEB: "Authorized Public Web",
}
# Public Observation never contacts the target (Level 1 reputation lookups only).
# It is deliberately NOT in MODES, so plan_scan(), authorize() and limits_for()
# reject it: no scanner can be started in this mode.
PUBLIC_OBSERVATION = "public_observation"
ALL_MODES = {**MODES, PUBLIC_OBSERVATION: "Public Observation"}


@dataclass(frozen=True)
class Target:
    """A validated target. Scanners connect to `address`, never re-resolving `host`.

    `addresses` holds every address that was checked.
    """

    host: str
    address: str
    addresses: tuple[str, ...] = ()


@dataclass(frozen=True)
class WebTarget:
    """A validated web target. `scheme` is empty if the user did not type one."""

    target: Target
    scheme: str
    port: int | None
    path: str


def require_authorization(authorized: bool) -> None:
    """Refuse to continue unless the user explicitly confirmed authorization."""
    if authorized is not True:
        raise TargetError("Confirm that you own this target or have written "
                          "permission to test it.")


def rejection_reason(address: str) -> str | None:
    """Why `address` is not a Local Lab address, or None if it is one.

    Allowed means inside config.ALLOWED_NETWORKS: IPv4 loopback or RFC 1918.
    """
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return "it is not a valid IP address"
    if any(ip in network for network in config.ALLOWED_NETWORKS):
        return None
    # The checks below only choose the wording; everything here is rejected.
    if ip.version == 6:
        return "IPv6 addresses are not supported; use an IPv4 address"
    if ip.is_unspecified:
        return "it is the unspecified address, not a single host"
    if ip.is_link_local:
        return ("it is a link-local address (this range includes cloud metadata "
                "services)")
    if ip.is_multicast:
        return "it is a multicast address, not a single host"
    if ip.is_global:
        return "it is a public Internet address"
    return "it is a special-purpose address outside the allowed ranges"


def _resolve(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return [info[4][0] for info in infos]


def _lookup(host: str, resolver: Callable[[str], list[str]]) -> list[str]:
    try:
        addresses = resolver(host)
    except (OSError, UnicodeError):
        raise TargetError(f"Rejected '{host}': the hostname could not be "
                          "resolved.") from None
    if not addresses:
        raise TargetError(f"Rejected '{host}': the hostname has no addresses.")
    return sorted(set(addresses))


def _validate_localhost(resolver: Callable[[str], list[str]]) -> Target:
    """localhost must resolve to loopback only. The connection uses IPv4."""
    answers = _lookup("localhost", resolver)
    for address in answers:
        try:
            loopback = ipaddress.ip_address(address).is_loopback
        except ValueError:
            loopback = False
        if not loopback:
            raise TargetError(
                f"Rejected 'localhost': it resolves to {address}, which is not a "
                "loopback address. Check this computer's hosts file.")
    # Many systems also return ::1. Scans are IPv4, so pin the IPv4 loopback.
    return Target("localhost", "127.0.0.1", ("127.0.0.1",))


def _mode_reason(address: str, mode: str, settings: config.Settings) -> str | None:
    """Why `address` is not allowed in `mode`, or None if it is allowed."""
    reason = rejection_reason(address)
    if mode == LOCAL_LAB:
        return reason
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return reason
    if ip.version == 6:
        return reason
    if any(ip in network for network in config.BLOCKED_NETWORKS):
        # reason is never None here: blocked ranges are outside the lab ranges.
        if reason and "public Internet" not in reason:
            return reason
        return "it is a special-purpose address that is blocked in every mode"
    if mode == AUTHORIZED_NETWORK:
        if any(ip in network for network in settings.authorized_networks):
            return None
        return "it is not inside any network in AUTHORIZED_NETWORKS"
    if reason is None:
        return ("it is a private or loopback address, which Public Web Mode never "
                "contacts")
    if not ip.is_global:
        return "it is not a public Internet address"
    return None


def _hint(mode: str) -> str:
    return {
        LOCAL_LAB: _ALLOWED_TEXT,
        AUTHORIZED_NETWORK: "Authorized Network Mode accepts only the scope you "
                            "configured in .env.",
        PUBLIC_WEB: "Public Web Mode accepts only public destinations listed in "
                    "PUBLIC_WEB_TARGETS.",
    }[mode]


def validate_target(host: str, resolver: Callable[[str], list[str]] = _resolve,
                    lab_hosts: Collection[str] = (), mode: str = LOCAL_LAB,
                    settings: config.Settings | None = None) -> Target:
    """Validate ONE host for one scanning mode. Ranges are not accepted.

    Local Lab: IPv4 loopback or private address, "localhost", or a name in
    LAB_HOSTNAMES. Authorized Network: addresses inside AUTHORIZED_NETWORKS; names
    must also be in AUTHORIZED_HOSTS. Public Web: a public IPv4 address or name
    listed in PUBLIC_WEB_TARGETS. For a name, EVERY resolved address must pass.
    It is resolved here only; scanners connect to the returned address.
    """
    if mode not in MODES:
        raise TargetError("Unknown scanning mode.")
    settings = settings or config.Settings()  # empty scope: nothing extra allowed
    if not isinstance(host, str):
        raise TargetError("Target must be text.")
    host = host.strip()
    if not host or len(host) > 253:
        raise TargetError("Enter a target IP address or hostname.")
    if "%" in host or "/" in host:
        raise TargetError("Enter one host only (no ranges, URLs or zone IDs).")

    try:
        literal = str(ipaddress.ip_address(host))
    except ValueError:
        literal = ""
    if literal:
        reason = _mode_reason(literal, mode, settings)
        if reason:
            raise TargetError(f"Rejected {literal}: {reason}. {_hint(mode)}")
        if mode == PUBLIC_WEB and literal not in settings.public_web_targets:
            raise TargetError(f"Rejected {literal}: it is not listed in "
                              "PUBLIC_WEB_TARGETS.")
        return Target(literal, literal, (literal,))

    name = host.lower().removesuffix(".")
    labels = name.split(".")
    # Shorthand such as 127.1, 2130706433 or 0x7f.0.0.1 is ambiguous: reject.
    looks_numeric = re.fullmatch(r"0x[0-9a-f]*|\d+", labels[-1])
    # Check ASCII first: lower() turns some non-ASCII letters into ASCII ones.
    if (not host.isascii() or looks_numeric
            or not all(_LABEL.match(label) for label in labels)):
        raise TargetError("Rejected: not a valid IP address or hostname. Write "
                          "IPv4 addresses in full, such as 192.168.56.101.")
    if name == "localhost":
        if mode != LOCAL_LAB:
            raise TargetError("Rejected 'localhost': use Local Lab Mode for this "
                              "computer.")
        return _validate_localhost(resolver)

    listed, setting = {
        LOCAL_LAB: (lab_hosts or settings.lab_hosts, "LAB_HOSTNAMES"),
        AUTHORIZED_NETWORK: (settings.authorized_hosts, "AUTHORIZED_HOSTS"),
        PUBLIC_WEB: (settings.public_web_targets, "PUBLIC_WEB_TARGETS"),
    }[mode]
    # An unlisted name is refused before any DNS query is made for it.
    if name not in listed:
        kind = "an authorized lab host" if mode == LOCAL_LAB else "in the authorized scope"
        raise TargetError(
            f"Rejected '{name}': this hostname is not {kind}. If you own it or have "
            f"permission to test it, add it to {setting} in the .env file and "
            "restart SecureScan.")

    addresses = _lookup(name, resolver)
    # One bad answer rejects the whole name (mixed authorized/unauthorized replies).
    problems = [(a, r) for a in addresses if (r := _mode_reason(a, mode, settings))]
    if problems:
        address, reason = problems[0]
        raise TargetError(
            f"Rejected '{name}': it resolves to {address} and {reason}. Every "
            f"address of the hostname must be allowed. {_hint(mode)}")
    ordered = tuple(sorted(addresses, key=ipaddress.ip_address))
    return Target(name, ordered[0], ordered)


def validate_url(url: str, resolver: Callable[[str], list[str]] = _resolve,
                 lab_hosts: Collection[str] = (), mode: str = LOCAL_LAB,
                 settings: config.Settings | None = None) -> WebTarget:
    """Validate a web address such as http://127.0.0.1:3000 or just localhost."""
    if not isinstance(url, str) or not url.strip() or len(url) > 2000:
        raise TargetError("Enter a website address.")
    url = url.strip()
    if any(c.isspace() or not c.isprintable() for c in url) or "\\" in url:
        raise TargetError("The address contains characters that are not allowed.")
    has_scheme = "://" in url
    try:
        parts = urlsplit(url if has_scheme else f"//{url}")
        port = parts.port
    except ValueError:
        raise TargetError("The address or port number is invalid.") from None
    if has_scheme and parts.scheme not in ("http", "https"):
        raise TargetError("Only http and https addresses are supported.")
    if parts.username is not None or parts.password is not None:
        raise TargetError("Do not put a username or password in the address.")
    if port == 0 or not parts.hostname:
        raise TargetError("The address or port number is invalid.")
    path = parts.path or "/"
    if not path.isascii():
        raise TargetError("Percent-encode non-English characters in the path.")
    # Query strings are dropped: they may carry tokens or trigger actions.
    # urlsplit lowercases hostnames, so check the typed text for non-ASCII first.
    if not parts.netloc.isascii():
        raise TargetError("Rejected: the hostname must use plain ASCII characters.")
    return WebTarget(validate_target(parts.hostname, resolver, lab_hosts, mode,
                                     settings),
                     parts.scheme if has_scheme else "", port, path)
