"""Tests: target validation, port scanning, service identification and Nmap."""
import socket
import subprocess
import threading

import pytest

import config
from modules import network_scanner as ns
from modules.models import ScanResult
from modules.port_scanner import check_port, parse_ports, scan_ports
from modules.service_detection import identify_service, parse_banner
from modules.target_validator import TargetError, validate_url

FAST = config.Settings(connect_timeout=0.5)


@pytest.fixture
def banner_server():
    """A temporary localhost service that sends an SSH-style banner."""
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen()

    def serve():
        while True:
            try:
                client, _ = server.accept()
            except OSError:
                return
            with client:
                try:
                    client.sendall(b"SSH-2.0-OpenSSH_9.6p1 Test\r\n")
                except OSError:
                    pass

    threading.Thread(target=serve, daemon=True).start()
    yield server.getsockname()[1]
    server.close()


@pytest.mark.parametrize("url", [
    "ftp://127.0.0.1", "file:///etc/passwd", "http://user:pw@127.0.0.1",
    "http://127.0.0.1@8.8.8.8", "http://8.8.8.8", "http://127.0.0.1:99999",
    "http://127.0.0.1\r\nX: 1", "http://127.0.0.1\\@8.8.8.8"])
def test_unsafe_urls_rejected(url):
    with pytest.raises(TargetError):
        validate_url(url)


def test_url_query_is_dropped():
    assert validate_url("http://127.0.0.1:3000/a?token=x").path == "/a"


def test_parse_ports():
    assert parse_ports("80, 22,8000-8002,80") == [22, 80, 8000, 8001, 8002]


@pytest.mark.parametrize("spec", ["", "0", "65536", "9-1", "1-2000", "a",
                                  "80;id", "-1", "1-2-3", "9" * 5000])
def test_bad_ports_rejected(spec):
    with pytest.raises(ValueError):
        parse_ports(spec)


def test_open_and_closed_ports(banner_server):
    with socket.socket() as unused:  # bound but not listening: refuses connections
        unused.bind(("127.0.0.1", 0))
        closed = unused.getsockname()[1]
        seen = []
        states = scan_ports("127.0.0.1", [banner_server, closed], 0.5,
                            progress=lambda d, t: seen.append((d, t)))
    assert states[banner_server] == "open"
    # Linux refuses at once; Windows may exceed a short timeout instead.
    assert states[closed] in ("closed", "filtered")
    assert seen[-1] == (2, 2)


def test_unexpected_socket_error_is_not_called_closed(monkeypatch):
    def fail(self, address):
        raise OSError(101, "Network is unreachable")
    monkeypatch.setattr(socket.socket, "connect", fail)
    assert check_port("10.0.0.1", 80, 0.1) == "error"


def test_banner_identification(banner_server):
    found = identify_service("127.0.0.1", banner_server, 0.5)
    assert (found.service, found.product, found.version, found.source) == (
        "ssh", "OpenSSH", "9.6p1", "banner")


def test_banner_control_characters_removed():
    assert "\x1b" not in parse_banner(9999, "\x1b[31mevil").banner


def test_http_server_header_parsed():
    found = parse_banner(80, "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n\r\n")
    assert (found.product, found.version) == ("nginx", "1.24.0")


def test_full_network_scan(banner_server):
    result = ns.run_network_scan("127.0.0.1", authorized=True, profile="custom",
                                 custom_ports=str(banner_server), settings=FAST)
    assert [p.port for p in result.open_ports] == [banner_server]


@pytest.mark.parametrize("flag", [False, None, "yes", 1])
def test_authorization_is_mandatory(flag):
    with pytest.raises(TargetError):
        ns.run_network_scan("127.0.0.1", authorized=flag, settings=FAST)


# SIMULATED Nmap output for tests only. The application never uses it.
SAMPLE_XML = """<nmaprun><host><ports>
<extraports state="closed" count="1"/>
<port protocol="tcp" portid="22"><state state="open"/>
<service name="ssh" product="OpenSSH" version="4.7p1" method="probed">
<cpe>cpe:/a:openbsd:openssh:4.7p1</cpe></service></port>
<port protocol="tcp" portid="80"><state state="open"/>
<service name="http" method="table"/></port>
<port protocol="tcp" portid="81"><state state="filtered"/></port>
</ports></host><runstats><finished exit="success"/></runstats></nmaprun>"""


def test_nmap_command_and_parsing(monkeypatch):
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0, SAMPLE_XML, "")

    monkeypatch.setattr(ns.shutil, "which", lambda _: "/usr/bin/nmap")
    monkeypatch.setattr(ns.subprocess, "run", fake_run)
    result = ns.run_network_scan("127.0.0.1", authorized=True, engine="nmap",
                                 profile="custom", custom_ports="22,80-82",
                                 settings=FAST)
    command, kwargs = calls[0]
    assert "-sT" in command and "-sS" not in command and "--script" not in command
    assert command[-1] == "127.0.0.1" and not kwargs.get("shell")
    ssh, web = result.open_ports
    assert ssh.version == "4.7p1" and ssh.cpe and ssh.source == "nmap"
    assert web.source == "port-number"
    assert (result.closed, result.filtered) == (1, 1)


@pytest.mark.parametrize("xml", ["junk", "<nmaprun/>",
    '<nmaprun><runstats><finished exit="success"/></runstats></nmaprun>',
    '<nmaprun><host timedout="true"/><runstats><finished/></runstats></nmaprun>'])
def test_bad_nmap_output_is_an_error(xml):
    with pytest.raises(ns.ScanError):
        ns.parse_nmap_xml(xml, ScanResult("a", "127.0.0.1", "nmap", "now"))


def test_missing_nmap(monkeypatch):
    monkeypatch.setattr(ns.shutil, "which", lambda _: None)
    with pytest.raises(ns.ScanError, match="not installed"):
        ns.run_network_scan("127.0.0.1", authorized=True, engine="nmap",
                            settings=FAST)
