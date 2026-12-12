"""Tests: headers, cookies, redirects and TLS, using temporary localhost servers."""
import ipaddress
import json
import ssl
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import config
from modules.header_analyzer import analyze_cookies, analyze_headers
from modules.ssl_checker import certificate_findings, check_certificate
from modules.target_validator import TargetError
from modules.web_scanner import run_web_scan

FAST = config.Settings(http_timeout=2)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        redirects = {"/away": "http://8.8.8.8/", "/loop": "/loop",
                     "/go": "/final?token=SECRET123"}
        if self.path in redirects:
            self.send_response(302)
            self.send_header("Location", redirects[self.path])
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Set-Cookie", "session=SECRET456; Path=/")
        self.end_headers()
        self.wfile.write(b"<title>Index of /</title>")

    def log_message(self, *args):
        pass


class QuietServer(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        pass  # the HTTPS probe against a plain HTTP port is expected


def start(context=None):
    server = QuietServer(("127.0.0.1", 0), Handler)
    if context:
        server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture
def web():
    server = start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


def make_cert(tmp_path, days_valid):
    """Create a throwaway self-signed certificate for 127.0.0.1."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lab.test")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=60))
            .not_valid_after(now + timedelta(days=days_valid))
            .add_extension(x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
            .sign(key, hashes.SHA256()))
    cert_file, key_file = tmp_path / "c.pem", tmp_path / "k.pem"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_file, key_file)
    return context, cert_file


def titles(findings):
    return " | ".join(f.title for f in findings)


def test_good_headers_give_no_findings():
    headers = [("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
               ("X-Content-Type-Options", "nosniff"),
               ("Referrer-Policy", "no-referrer"),
               ("Permissions-Policy", "camera=()"),
               ("Strict-Transport-Security", "max-age=31536000")]
    assert analyze_headers(headers, True) == []


def test_missing_headers_and_hsts_only_for_https():
    assert "Content-Security-Policy" in titles(analyze_headers([], False))
    assert "HSTS" not in titles(analyze_headers([], False))
    assert "HSTS" in titles(analyze_headers([], True))


def test_cookie_flags_and_value_redaction():
    bad = analyze_cookies([("Set-Cookie", "id=SECRET789")], True)
    assert len(bad) == 3 and "SECRET789" not in repr(bad)
    good = [("Set-Cookie", "id=1; Secure; HttpOnly; SameSite=Lax")]
    assert analyze_cookies(good, True) == []


def test_web_scan_findings_and_no_secrets(web):
    result = run_web_scan(web, authorized=True, settings=FAST)
    found = titles(result.findings)
    assert "Directory listing" in found and "Cookie 'session'" in found
    assert "SECRET456" not in json.dumps(result.to_dict())


def test_external_redirect_not_followed(web):
    result = run_web_scan(web + "/away", authorized=True, settings=FAST)
    assert "different host" in result.endpoints[0].error
    assert result.endpoints[0].redirects == []


def test_redirect_query_hidden_and_loop_stops(web):
    result = run_web_scan(web + "/go", authorized=True, settings=FAST)
    assert result.endpoints[0].status == 200
    assert "SECRET123" not in json.dumps(result.to_dict())
    loop = run_web_scan(web + "/loop", authorized=True, settings=FAST)
    assert "loop" in loop.endpoints[0].error.lower()


def test_web_scan_requires_authorization_and_lab_target():
    with pytest.raises(TargetError):
        run_web_scan("http://127.0.0.1", authorized=False)
    with pytest.raises(TargetError):
        run_web_scan("http://8.8.8.8", authorized=True)


@pytest.mark.parametrize("days,expected", [
    (-2, "has expired"), (10, "expires soon"), (200, "failed verification")])
def test_self_signed_certificates(tmp_path, days, expected):
    server = start(make_cert(tmp_path, days)[0])
    try:
        info = check_certificate("127.0.0.1", server.server_port, "127.0.0.1", 2)
    finally:
        server.shutdown()
        server.server_close()
    assert info.available and not info.trusted
    assert expected in titles(certificate_findings(info))


def test_trusted_certificate_and_https_scan(tmp_path):
    context, cert_file = make_cert(tmp_path, 200)
    server = start(context)
    try:
        port = server.server_port
        trust = ssl.create_default_context(cafile=str(cert_file))
        info = check_certificate("127.0.0.1", port, "127.0.0.1", 2, trust)
        wrong = check_certificate("127.0.0.1", port, "wrong.lab", 2, trust)
        result = run_web_scan(f"https://127.0.0.1:{port}", authorized=True,
                              settings=FAST)
    finally:
        server.shutdown()
        server.server_close()
    assert info.trusted and certificate_findings(info) == []
    assert not wrong.trusted
    assert result.endpoints[1].status == 200 and "HSTS" in titles(result.findings)


def test_typed_scheme_is_the_one_analysed(monkeypatch):
    """Another application on port 443 must not replace the typed target."""
    from modules import web_scanner as ws

    def fake_fetch(target, scheme, port, path, timeout, **options):
        headers = [("Server", f"{scheme}-app/1.0")]
        return ws.EndpointResult(url=f"{scheme}://127.0.0.1:{port}/",
                                 reachable=True, status=200, headers=headers)

    monkeypatch.setattr(ws, "fetch", fake_fetch)
    monkeypatch.setattr(ws, "check_certificate", lambda *a, **k: ws.TlsInfo())
    result = ws.run_web_scan("http://127.0.0.1:3000", authorized=True, settings=FAST)
    evidence = " ".join(f.evidence for f in result.findings)
    assert "http-app/1.0" in evidence and "https-app" not in evidence


def test_slow_body_is_cut_off():
    from modules.web_scanner import _read_body

    class Trickle:
        def read1(self, size):
            time.sleep(0.05)
            return b"x"

    started = time.monotonic()
    assert _read_body(Trickle(), 0.2)
    assert time.monotonic() - started < 1


@pytest.fixture
def trickling_header_server():
    """A raw TCP server that sends one header byte every 0.05s, forever.

    Each individual read arrives well inside a 0.3s socket timeout, but the
    full status line and headers take much longer than that to arrive.
    """
    import socket as socket_module

    listener = socket_module.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    stop = threading.Event()

    def serve():
        try:
            conn, _ = listener.accept()
        except OSError:
            return
        with conn:
            conn.recv(4096)  # the request line and headers
            line = (b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            try:
                for byte in line:
                    if stop.is_set():
                        return
                    conn.sendall(bytes([byte]))
                    time.sleep(0.05)
            except OSError:
                pass  # the client gave up and closed its side; expected

    threading.Thread(target=serve, daemon=True).start()
    yield listener.getsockname()[1]
    stop.set()
    listener.close()


def test_trickling_headers_do_not_stall_past_the_timeout(trickling_header_server):
    """A plain per-read socket timeout would not catch this: every individual
    read of one byte finishes well inside it. The fix bounds the WHOLE header
    exchange to one overall deadline instead.
    """
    from modules.target_validator import Target
    from modules.web_scanner import fetch

    started = time.monotonic()
    result = fetch(Target("127.0.0.1", "127.0.0.1", ("127.0.0.1",)), "http",
                   trickling_header_server, "/", timeout=0.3)
    elapsed = time.monotonic() - started
    assert not result.reachable and result.error
    # The full header line takes ~1.3s to trickle in (26 bytes * 0.05s); the
    # fetch must give up near the 0.3s deadline, not wait for all of it.
    assert elapsed < 0.9, f"took {elapsed:.2f}s; the deadline was not enforced"
