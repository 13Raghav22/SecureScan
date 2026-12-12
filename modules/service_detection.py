"""Safe service identification: port-number guesses and short banner reads."""
from __future__ import annotations

import re
import socket
import time

from modules.models import PortResult, clean_text

COMMON_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap",
    443: "https", 445: "microsoft-ds", 512: "rexec", 513: "rlogin",
    514: "rsh", 993: "imaps", 995: "pop3s", 1099: "java-rmi", 1524: "ingreslock",
    2049: "nfs", 2121: "ftp-alt", 3000: "http-alt", 3306: "mysql", 3389: "rdp",
    5000: "http-alt", 5432: "postgresql", 5900: "vnc", 6000: "x11",
    6667: "irc", 8000: "http-alt", 8009: "ajp13", 8080: "http-proxy",
    8180: "http-alt", 8443: "https-alt",
}
HTTP_PORTS = {80, 3000, 5000, 8000, 8080, 8180}

# (pattern, service, product). Group 1, when present, is the claimed version.
_SIGNATURES = (
    (re.compile(r"^SSH-[\d.]+-OpenSSH_([\w.]+)"), "ssh", "OpenSSH"),
    (re.compile(r"^SSH-"), "ssh", ""),
    (re.compile(r"^220.*\(vsFTPd ([\d.]+)\)"), "ftp", "vsftpd"),
    (re.compile(r"^220.*ProFTPD ([\d.]+\w*)"), "ftp", "ProFTPD"),
    (re.compile(r"^220.*SMTP", re.I), "smtp", ""),
    (re.compile(r"^220.*FTP", re.I), "ftp", ""),
    (re.compile(r"^HTTP/\d"), "http", ""),
)


def guess_service(port: int) -> str:
    """Name conventionally associated with a port. This is only a guess."""
    if port in COMMON_SERVICES:
        return COMMON_SERVICES[port]
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def parse_banner(port: int, raw: str) -> PortResult:
    """Turn a raw banner into a PortResult."""
    result = PortResult(port=port, service=guess_service(port),
                        banner=clean_text(raw))
    for pattern, service, product in _SIGNATURES:
        match = pattern.search(raw)
        if match:
            result.service, result.source, result.product = service, "banner", product
            if match.groups():
                result.version = match.group(1)
            break
    if result.service == "http":
        server = re.search(r"^Server:[ \t]*(.+?)\r?$", raw, re.I | re.M)
        if server:
            token = re.match(r"([A-Za-z][\w-]*)(?:/([\d][\w.]*))?", server.group(1))
            if token:
                result.product, result.version = token.group(1), token.group(2) or ""
            result.banner = clean_text(f"Server: {server.group(1)}")
    return result


def identify_service(address: str, port: int, timeout: float = 1.0) -> PortResult:
    """Connect once and read what the service says.

    HTTP ports get a harmless HEAD request. Nothing else is sent, and no login
    is attempted.
    """
    raw = b""
    try:
        with socket.create_connection((address, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            if port in HTTP_PORTS:
                sock.sendall(b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n")
            deadline = time.monotonic() + timeout * 2
            while len(raw) < 2048 and time.monotonic() < deadline:
                chunk = sock.recv(1024)
                if not chunk:
                    break
                raw += chunk
                done = b"\r\n\r\n" if port in HTTP_PORTS else b"\n"
                if done in raw:
                    break
    except OSError:
        pass  # silent or closed service: keep whatever was received
    return parse_banner(port, raw[:2048].decode("utf-8", errors="replace"))
