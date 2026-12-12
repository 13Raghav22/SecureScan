"""Passive web security checks using ordinary GET requests.

No attack payloads, crawling or logins. Requests go straight to the validated IP
address (no proxy, no second DNS lookup), so the destination cannot be switched.
"""
from __future__ import annotations

import http.client
import socket
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeoutError
from dataclasses import asdict, dataclass, field
from urllib.parse import urljoin, urlsplit

import config
from modules.authorization import WEB_SCAN, Approval, Session, authorize
from modules.header_analyzer import (analyze_cookies, analyze_headers,
                                     analyze_misconfigurations)
from modules.logger import get_logger
from modules.models import Finding, utc_now
from modules.ssl_checker import (TlsInfo, certificate_findings,
                                 check_certificate, unverified_context)
from modules.rate_limiter import RateLimiter, shared_limiter
from modules.target_validator import LOCAL_LAB, Target

MAX_BODY = 100_000
MAX_REDIRECTS = 5
MAX_SHOWN_URL = 500


class _PinnedConnection(http.client.HTTPConnection):
    """Connect to a fixed IP while keeping the hostname for Host and TLS SNI."""

    def __init__(self, target: Target, port: int, timeout: float, tls: bool):
        super().__init__(target.host, port, timeout=timeout)
        self._address, self._tls = target.address, tls
        if tls:
            self.default_port = 443

    def connect(self) -> None:
        self.sock = socket.create_connection((self._address, self.port), self.timeout)
        if self._tls:
            # Trust is judged separately by ssl_checker; here we only read headers.
            self.sock = unverified_context().wrap_socket(
                self.sock, server_hostname=self.host)


@dataclass
class EndpointResult:
    """Result for one scheme (http or https)."""

    url: str
    reachable: bool = False
    status: int | None = None
    redirects: list[str] = field(default_factory=list)
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: str = ""
    error: str = ""
    upgraded_to_https: bool = False


@dataclass
class WebScanResult:
    """Outcome of a web scan. Raw headers and page bodies are not kept in to_dict()."""

    target: str
    address: str
    started_at: str
    finished_at: str = ""
    endpoints: list[EndpointResult] = field(default_factory=list)
    tls: TlsInfo | None = None
    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    mode: str = LOCAL_LAB
    audit_ref: str = ""

    def to_dict(self) -> dict:
        """Dictionary without cookie values or page content."""
        data = asdict(self)
        for endpoint in data["endpoints"]:
            del endpoint["headers"], endpoint["body"]
        return data


def _url(scheme: str, host: str, port: int, path: str) -> str:
    name = f"[{host}]" if ":" in host else host
    suffix = "" if port == {"http": 80, "https": 443}[scheme] else f":{port}"
    return f"{scheme}://{name}{suffix}{path}"


def _await_response(connection: http.client.HTTPConnection, path: str,
                    headers: dict, timeout: float) -> http.client.HTTPResponse:
    """Send the request and read the status line and headers, within `timeout`.

    A socket timeout alone only bounds each individual read. A server that
    sends a byte every few seconds, always inside that timeout, could
    otherwise stall far longer than intended. This enforces one overall
    deadline for the whole exchange, and forces the connection closed when it
    is exceeded so the background call does not keep running unbounded.
    """
    pool = ThreadPoolExecutor(max_workers=1)
    try:
        future = pool.submit(lambda: (
            connection.request("GET", path, headers=headers),
            connection.getresponse())[1])
        try:
            return future.result(timeout=timeout)
        except FutureTimeoutError:
            connection.close()  # unblocks the background call promptly
            raise TimeoutError(
                "The server did not finish sending headers in time.") from None
    finally:
        pool.shutdown(wait=False)  # never wait on a call we gave up on


def _read_body(response: http.client.HTTPResponse, timeout: float) -> bytes:
    """Read up to MAX_BODY bytes, giving up on servers that trickle data."""
    deadline, body = time.monotonic() + timeout, b""
    try:
        while len(body) < MAX_BODY and time.monotonic() < deadline:
            chunk = response.read1(min(8192, MAX_BODY - len(body)))
            if not chunk:
                break
            body += chunk
    except (OSError, http.client.HTTPException):
        pass  # headers were received; keep the partial page
    return body


def fetch(target: Target, scheme: str, port: int, path: str, timeout: float,
          limiter: RateLimiter | None = None,
          allowed: frozenset[tuple[str, int]] | None = None) -> EndpointResult:
    """GET one page. Redirects are followed only within the same hostname and,
    when `allowed` is given, only to those (scheme, port) pairs.
    """
    result = EndpointResult(url=_url(scheme, target.host, port, path))
    current_scheme, current_port, current_path = scheme, port, path
    visited = {result.url}
    for _ in range(MAX_REDIRECTS + 1):
        if limiter:
            limiter.wait()
        connection = _PinnedConnection(target, current_port, timeout,
                                       current_scheme == "https")
        try:
            response = _await_response(connection, current_path, {
                "User-Agent": f"{config.APP_NAME}/{config.APP_VERSION}",
                "Accept-Encoding": "identity", "Connection": "close"}, timeout)
            result.reachable, result.status = True, response.status
            result.headers = response.getheaders()
            location = response.getheader("Location")
            if response.status not in (301, 302, 303, 307, 308) or not location:
                result.body = _read_body(response, timeout).decode("utf-8", "replace")
                return result
        except (OSError, http.client.HTTPException, ValueError) as exc:
            result.error = f"{type(exc).__name__}: could not get a valid response"
            return result
        finally:
            connection.close()

        base = _url(current_scheme, target.host, current_port, current_path)
        try:
            parts = urlsplit(urljoin(base, location))
            if parts.scheme not in ("http", "https"):
                raise ValueError("unsupported scheme")
            next_port = parts.port or {"http": 80, "https": 443}[parts.scheme]
        except (ValueError, KeyError):
            result.error = "Redirect not followed: invalid destination."
            return result
        if (parts.hostname or "").lower() != target.host.lower():
            result.error = "Redirect to a different host was not followed."
            return result
        if allowed is not None and (parts.scheme, next_port) not in allowed:
            result.upgraded_to_https = (current_scheme == "http"
                                        and parts.scheme == "https")
            result.error = (f"Redirect to {parts.scheme} port {next_port} was not "
                            "followed: it was not part of the confirmed scan.")
            return result
        if current_scheme == "http" and parts.scheme == "https":
            result.upgraded_to_https = True
        current_scheme, current_port = parts.scheme, next_port
        current_path = parts.path or "/"
        # Show the destination without its query string (it may contain tokens).
        shown = _url(current_scheme, target.host, current_port, current_path)
        result.redirects.append(shown[:MAX_SHOWN_URL])
        if parts.query:
            current_path += "?" + parts.query
        key = _url(current_scheme, target.host, current_port, current_path)
        if key in visited or not current_path.isascii() or " " in current_path:
            break
        visited.add(key)
    result.error = "Redirect loop, too many redirects, or unsupported redirect."
    return result


def run_web_scan(url: str, *, authorized: bool,
                 settings: config.Settings | None = None, mode: str = LOCAL_LAB,
                 approval: Approval | None = None) -> WebScanResult:
    """Check HTTP and HTTPS for ONE website.

    A typed port without a scheme is tried with both schemes. A typed scheme and
    port apply to that scheme only; the other uses its standard port (80 or 443).
    Page analysis always prefers the scheme the user typed. Modes other than Local
    Lab need an `approval`.
    """
    settings = settings or config.load_settings()
    session = authorize(WEB_SCAN, url, authorized=authorized, mode=mode,
                        approval=approval, settings=settings)
    with session:
        result = _check_website(session, settings)
        counts = Counter(f.priority for f in result.findings)
        statuses = ", ".join(f"{e.url.split(':')[0]} {e.status or 'no response'}"
                             for e in result.endpoints)
        session.completed(
            f"{len(result.findings)} findings (high {counts['high']}, medium "
            f"{counts['medium']}, low {counts['low']}, info {counts['info']}); "
            f"{statuses}", result.warnings)
    return result


def _check_website(session: Session, settings: config.Settings) -> WebScanResult:
    plan, web = session.plan, session.plan.web
    target = Target(plan.host, plan.address, plan.addresses)
    log = get_logger("web", settings.log_level)
    log.info("web scan of %s (%s, %s)", target.host, target.address, plan.mode)
    result = WebScanResult(target=target.host, address=target.address,
                           started_at=utc_now(), mode=plan.mode,
                           audit_ref=session.audit_ref)
    limiter = shared_limiter(plan.mode, session.limits.connections_per_second)
    ports = dict(plan.web_ports)  # only the confirmed scheme and port pairs
    allowed = frozenset(plan.web_ports)  # redirects cannot add to these

    for scheme in ("http", "https"):
        if scheme in ports:
            result.endpoints.append(fetch(
                target, scheme, ports[scheme], web.path, settings.http_timeout,
                limiter=limiter, allowed=allowed))
        else:
            result.warnings.append(f"{scheme.upper()} was not checked: its port is "
                                   "outside PUBLIC_WEB_PORTS.")
    checked = {e.url.split(":")[0]: e for e in result.endpoints}
    http_end, https_end = checked.get("http"), checked.get("https")

    if https_end:
        result.tls = check_certificate(target.address, ports["https"], target.host,
                                       settings.http_timeout, limiter=limiter)
        result.findings += certificate_findings(result.tls, https_end.url)

    if https_end and not https_end.reachable:
        if http_end and http_end.reachable and not http_end.upgraded_to_https:
            result.findings.append(Finding(
                "HTTPS was not available on the checked port", "medium",
                f"No HTTPS response from port {ports['https']}.",
                "Enable HTTPS with a valid certificate. HTTPS on another port "
                "would not be detected by this check.", http_end.url))
    elif (https_end and http_end and http_end.reachable
          and not http_end.upgraded_to_https
          # 400 on a shared port is a TLS server rejecting plain HTTP.
          and not (ports["http"] == ports["https"] and http_end.status == 400)):
        result.findings.append(Finding(
            "HTTP does not redirect to HTTPS", "medium",
            f"HTTP answered with status {http_end.status} without an HTTPS redirect.",
            "Redirect all HTTP requests to HTTPS (301 or 308).", http_end.url))

    # Analyse the scheme the user typed: the other port may be a different
    # application. Without a typed scheme, prefer HTTPS.
    if web.scheme == "http":
        main = http_end
    elif web.scheme == "https" or (https_end and https_end.reachable):
        main = https_end
    else:
        main = http_end or https_end
    if main and main.reachable:
        final_url = main.redirects[-1] if main.redirects else main.url
        secure = final_url.startswith("https://")
        if main.error:
            result.warnings.append(
                f"{main.error} Headers below belong to the redirect response.")
        result.findings += analyze_headers(main.headers, secure, final_url)
        result.findings += analyze_cookies(main.headers, secure, final_url)
        result.findings += analyze_misconfigurations(main.headers, main.body, final_url)
        if main.status and main.status >= 400:
            result.warnings.append(
                f"The page returned status {main.status}; check the path.")
    else:
        result.warnings.append("No HTTP or HTTPS response. Is the website running? "
                               "No security checks were performed on page content.")

    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    result.findings.sort(key=lambda f: order[f.priority])
    result.finished_at = utc_now()
    return result
