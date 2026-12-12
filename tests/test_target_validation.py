"""Tests: which targets are accepted, which are rejected, and why.

DNS answers are faked, so no test here sends traffic outside this computer.
"""
import http.server
import socket
import threading

import pytest

import config
from modules.network_scanner import run_network_scan
from modules.target_validator import TargetError, validate_target, validate_url
from modules.web_scanner import run_web_scan

LAB = frozenset({"box.lab", "juiceshop.lab"})


def answers(*addresses):
    return lambda _host: list(addresses)


def no_dns(host):
    pytest.fail(f"DNS must not be queried for {host!r}")


def rejected(host, resolver=no_dns, lab_hosts=LAB):
    with pytest.raises(TargetError) as caught:
        validate_target(host, resolver=resolver, lab_hosts=lab_hosts)
    return str(caught.value)


# ---- Allowed ------------------------------------------------------------

@pytest.mark.parametrize("address", [
    "127.0.0.1", "127.0.1.1", "127.255.255.254",
    "10.0.0.0", "10.0.0.1", "10.255.255.255",
    "172.16.0.0", "172.20.10.5", "172.31.255.255",
    "192.168.0.0", "192.168.56.101", "192.168.255.255"])
def test_ipv4_loopback_and_private_literals_accepted_without_dns(address):
    target = validate_target(address, resolver=no_dns)
    assert (target.host, target.address) == (address, address)


def test_surrounding_spaces_are_ignored():
    assert validate_target("  127.0.0.1  ", resolver=no_dns).address == "127.0.0.1"


@pytest.mark.parametrize("name", ["localhost", "LOCALHOST", "localhost."])
@pytest.mark.parametrize("dns", [
    ("127.0.0.1",), ("::1", "127.0.0.1"), ("::1",), ("127.0.0.1", "127.0.0.1")])
def test_localhost_accepted_and_pinned_to_ipv4_loopback(name, dns):
    target = validate_target(name, resolver=answers(*dns))  # no LAB_HOSTNAMES
    assert (target.host, target.address) == ("localhost", "127.0.0.1")


def test_localhost_with_the_real_system_resolver():
    assert validate_target("localhost").address == "127.0.0.1"


@pytest.mark.parametrize("address", [
    "10.1.2.3", "172.16.4.4", "192.168.56.101", "127.0.0.2"])
def test_listed_hostname_resolving_to_allowed_address(address):
    target = validate_target("box.lab", resolver=answers(address), lab_hosts=LAB)
    assert (target.host, target.address) == ("box.lab", address)


def test_listed_hostname_ignores_case_and_final_dot():
    target = validate_target("Box.LAB.", resolver=answers("10.0.0.7"), lab_hosts=LAB)
    assert target.host == "box.lab"


def test_several_private_answers_are_accepted_and_choice_is_repeatable():
    for dns in (("192.168.1.9", "10.0.0.20", "10.0.0.3"),
                ("10.0.0.3", "192.168.1.9", "10.0.0.20")):
        assert validate_target("box.lab", resolver=answers(*dns),
                               lab_hosts=LAB).address == "10.0.0.3"


# ---- Rejected addresses -------------------------------------------------

@pytest.mark.parametrize("address,reason", [
    ("8.8.8.8", "public Internet"), ("1.1.1.1", "public Internet"),
    ("9.255.255.255", "public Internet"), ("11.0.0.0", "public Internet"),
    ("126.255.255.255", "public Internet"), ("128.0.0.1", "public Internet"),
    ("172.15.255.255", "public Internet"), ("172.32.0.0", "public Internet"),
    ("192.167.255.255", "public Internet"), ("192.169.0.0", "public Internet"),
    ("169.254.169.254", "link-local"), ("0.0.0.0", "unspecified"),
    ("224.0.0.1", "multicast"), ("255.255.255.255", "special-purpose"),
    ("100.64.0.1", "special-purpose"), ("192.0.2.10", "special-purpose"),
    ("::1", "IPv6"), ("fd00::5", "IPv6"), ("fe80::1", "IPv6"),
    ("::ffff:127.0.0.1", "IPv6"), ("::ffff:8.8.8.8", "IPv6"),
    ("2001:4860:4860::8888", "IPv6")])
def test_disallowed_literals_rejected_with_reason(address, reason):
    message = rejected(address)
    assert message.startswith("Rejected") and reason in message
    assert "Allowed: 127.0.0.0/8" in message


def test_non_ascii_lookalike_cannot_match_a_listed_name():
    # The Kelvin sign lowercases to an ordinary "k".
    rejected("juice\u212a.lab", lab_hosts={"juicek.lab"})
    with pytest.raises(TargetError, match="ASCII"):
        validate_url("http://juice\u212a.lab/", resolver=no_dns,
                     lab_hosts={"juicek.lab"})


def test_listing_a_public_ip_does_not_allow_it():
    assert "public Internet" in rejected("8.8.8.8", lab_hosts={"8.8.8.8"})


@pytest.mark.parametrize("host", [
    "2130706433", "127.1", "10.1", "0x7f.0.0.1", "0X7F000001", "0177.0.0.1",
    "010.0.0.1", "192.168.001.001", "256.1.1.1", "127.0.0.1.", "1.2.3.4.5",
    "192.168.1.0/24", "10.0.0.1-5", "fe80::1%eth0", "[::1]", "127.0.0.1:80",
    "127.0.0.1;id", "-iL", "--script=x", "a b", "box.lab\nevil", "box..lab",
    "box.lab..", ".box.lab", "*.lab", "", "   ", ".", "a" * 254,
    "böx.lab", "juiceshop.laK", "１２７.0.0.1"])
def test_malformed_and_ambiguous_input_rejected_before_dns(host):
    rejected(host)


@pytest.mark.parametrize("value", [None, 127, b"127.0.0.1"])
def test_non_text_rejected(value):
    rejected(value)


# ---- Hostnames ----------------------------------------------------------

@pytest.mark.parametrize("name", [
    "other.lab", "sub.box.lab", "box.lab.example.com", "notlocalhost",
    "localhost.example.com", "localhost.localdomain", "example.com"])
def test_unlisted_hostname_rejected_without_any_dns_query(name):
    message = rejected(name)  # no_dns fails the test if a lookup happens
    assert "not an authorized lab host" in message and "LAB_HOSTNAMES" in message


def test_hostnames_are_rejected_by_default():
    rejected("box.lab", lab_hosts=())


@pytest.mark.parametrize("address,reason", [
    ("8.8.8.8", "public Internet"), ("169.254.169.254", "link-local"),
    ("0.0.0.0", "unspecified"), ("::1", "IPv6"), ("fd00::5", "IPv6"),
    ("::ffff:10.0.0.1", "IPv6"), ("fe80::1%eth0", "IPv6"),
    ("not-an-address", "not a valid IP")])
def test_listed_hostname_with_disallowed_answer_rejected(address, reason):
    message = rejected("box.lab", resolver=answers(address))
    assert address in message and reason in message


@pytest.mark.parametrize("dns", [
    ("10.0.0.1", "8.8.8.8"), ("8.8.8.8", "10.0.0.1"),
    ("127.0.0.1", "192.168.1.5", "93.184.216.34"),
    ("10.0.0.1", "2001:4860:4860::8888"), ("192.168.1.5", "169.254.169.254")])
def test_one_bad_answer_rejects_a_mixed_dns_reply(dns):
    assert "Every address" in rejected("box.lab", resolver=answers(*dns))


@pytest.mark.parametrize("dns", [
    ("8.8.8.8",), ("127.0.0.1", "8.8.8.8"), ("10.0.0.1",),
    ("192.168.1.1",), ("0.0.0.0",), ("garbage",)])
def test_localhost_resolving_outside_loopback_rejected(dns):
    # Even a private address is wrong for localhost, and listing it changes nothing.
    message = rejected("localhost", resolver=answers(*dns), lab_hosts={"localhost"})
    assert "not a loopback address" in message


@pytest.mark.parametrize("error", [socket.gaierror(), OSError(), UnicodeError()])
@pytest.mark.parametrize("name", ["box.lab", "localhost"])
def test_resolution_failure_is_rejected(name, error):
    def fail(_host):
        raise error
    assert "could not be resolved" in rejected(name, resolver=fail)


@pytest.mark.parametrize("name", ["box.lab", "localhost"])
def test_empty_dns_reply_is_rejected(name):
    assert "no addresses" in rejected(name, resolver=answers())


# ---- URLs ---------------------------------------------------------------

@pytest.mark.parametrize("url,address", [
    ("http://127.0.0.1:3000", "127.0.0.1"), ("localhost:8000", "127.0.0.1"),
    ("https://192.168.56.101/dvwa/", "192.168.56.101"),
    ("http://Box.Lab:3000/a", "10.0.0.7")])
def test_allowed_urls(url, address):
    dns = answers("10.0.0.7") if "Box" in url else answers("127.0.0.1", "::1")
    assert validate_url(url, resolver=dns, lab_hosts=LAB).target.address == address


@pytest.mark.parametrize("url", [
    "http://8.8.8.8", "http://[::1]:3000", "http://[fd00::5]/",
    "http://other.lab/", "http://127.1/", "http://juiceshop.laK/"])
def test_disallowed_urls(url):
    with pytest.raises(TargetError):
        validate_url(url, resolver=no_dns, lab_hosts=LAB)


# ---- Settings -----------------------------------------------------------

def test_lab_hostnames_setting():
    assert config.load_settings({}).lab_hosts == frozenset()
    settings = config.load_settings(
        {"LAB_HOSTNAMES": " Box.LAB. , juiceshop.lab,,  "})
    assert settings.lab_hosts == LAB


def test_wildcard_entry_does_not_match_anything():
    settings = config.load_settings({"LAB_HOSTNAMES": "*,*.lab"})
    rejected("box.lab", lab_hosts=settings.lab_hosts)


# ---- Scanners: DNS rebinding --------------------------------------------

@pytest.fixture
def web_server():
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


@pytest.fixture
def rebinding_dns(monkeypatch):
    """box.lab answers with loopback once, then with a public address."""
    real, lookups, connections = socket.getaddrinfo, [], []

    def fake(host, port, *args, **kwargs):
        if host != "box.lab":
            return real(host, port, *args, **kwargs)
        lookups.append(host)
        address = "127.0.0.1" if len(lookups) == 1 else "8.8.8.8"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port or 0))]

    real_connect = socket.socket.connect

    def record(sock, address):
        connections.append(address[0])
        # Safety net: never let a failing test contact another machine.
        assert address[0] == "127.0.0.1", f"unsafe connection to {address[0]}"
        return real_connect(sock, address)

    monkeypatch.setattr(socket, "getaddrinfo", fake)
    monkeypatch.setattr(socket.socket, "connect", record)
    return lookups, connections


def lab_settings():
    return config.Settings(connect_timeout=0.5, http_timeout=2,
                           lab_hosts=frozenset({"box.lab"}))


def test_network_scan_resolves_once_and_uses_checked_address(web_server,
                                                             rebinding_dns):
    lookups, connections = rebinding_dns
    result = run_network_scan("box.lab", authorized=True, profile="custom",
                              custom_ports=str(web_server), settings=lab_settings())
    assert lookups == ["box.lab"]
    assert connections and set(connections) == {"127.0.0.1"}
    assert [p.port for p in result.open_ports] == [web_server]


def test_web_scan_resolves_once_and_uses_checked_address(web_server,
                                                         rebinding_dns):
    lookups, connections = rebinding_dns
    result = run_web_scan(f"http://box.lab:{web_server}", authorized=True,
                          settings=lab_settings())
    assert lookups == ["box.lab"]
    assert set(connections) <= {"127.0.0.1"}
    assert result.address == "127.0.0.1" and result.endpoints[0].status == 200


@pytest.mark.parametrize("scan,target", [
    (run_network_scan, "box.lab"), (run_web_scan, "http://box.lab")])
def test_mixed_reply_stops_scan_before_any_connection(monkeypatch, scan, target):
    def mixed(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, 0))
                for a in ("127.0.0.1", "8.8.8.8")]

    monkeypatch.setattr(socket, "getaddrinfo", mixed)
    monkeypatch.setattr(socket.socket, "connect",
                        lambda *a: pytest.fail("no connection may be made"))
    with pytest.raises(TargetError, match="public Internet"):
        scan(target, authorized=True, settings=lab_settings())


@pytest.mark.parametrize("scan,target", [
    (run_network_scan, "box.lab"), (run_web_scan, "http://box.lab")])
def test_scanners_reject_unlisted_hostname(scan, target):
    with pytest.raises(TargetError, match="LAB_HOSTNAMES"):
        scan(target, authorized=True, settings=config.Settings())
