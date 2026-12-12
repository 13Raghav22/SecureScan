"""Tests: scanning modes, configured scope, confirmations, limits and audit log.

DNS is faked. "Public" scans connect to nothing: the network calls are replaced.
"""
import dataclasses
import socket
import sqlite3
import time
from datetime import datetime, timedelta, timezone

import pytest

import config
import scan as cli
from modules import network_scanner as ns
from modules import web_scanner as ws
from modules.audit import (AuditError, AuditLog, RateLimitError,
                           ReusedApprovalError, safe_target)
from modules.authorization import (NETWORK_SCAN, WEB_SCAN,
                                   approve, authorize, check_approval, limits_for,
                                   plan_scan)
from modules.database import Database
from modules.port_scanner import scan_ports
from modules.rate_limiter import RateLimiter
from modules.target_validator import (AUTHORIZED_NETWORK, LOCAL_LAB, PUBLIC_WEB,
                                      TargetError, validate_target)

# 93.184.216.0/24 stands in for "a public network". Nothing here contacts it.
PUBLIC = "93.184.216.34"
SCOPE = {"AUTHORIZED_NETWORKS": "10.20.0.0/24, 93.184.216.0/24",
         "AUTHORIZED_HOSTS": "server.corp",
         "PUBLIC_WEB_TARGETS": f"www.mysite.example, {PUBLIC}"}


@pytest.fixture
def settings():
    return config.load_settings(SCOPE)


@pytest.fixture
def dns(monkeypatch):
    """A fake DNS table. Unknown names fail; IP literals resolve to themselves."""
    table = {"server.corp": ["10.20.0.5"], "www.mysite.example": [PUBLIC]}
    lookups = []

    def fake(host, port, *args, **kwargs):
        lookups.append(host)
        if host not in table:
            raise socket.gaierror("unknown name")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, 0))
                for a in table[host]]

    monkeypatch.setattr(socket, "getaddrinfo", fake)
    return table, lookups


@pytest.fixture
def no_connections(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("no connection may be made")

    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(ns.subprocess, "run", forbidden)


def confirmed(plan, **changes):
    answers = {"acknowledged": True, "operator": "Tester",
               "reference": "TICKET-123", "typed_target": plan.host, **changes}
    return approve(plan, **answers)


def events():
    return [e["event"] for e in reversed(AuditLog().entries())]


# ---- Scope configuration -------------------------------------------------

def test_scope_is_empty_by_default():
    s = config.load_settings({})
    assert not (s.authorized_networks or s.authorized_hosts or s.public_web_targets)


@pytest.mark.parametrize("entry", [
    "0.0.0.0/0", "8.0.0.0/8", "93.184.0.0/23", "10.0.0.0/7", "169.254.0.0/16",
    "169.254.169.254", "168.63.129.16", "224.0.0.1", "100.64.0.0/10", "::/0",
    "fd00::/8", "10.0.0.1/24", "everything", "128.0.0.0/1"])
def test_dangerous_or_invalid_scope_entries_are_refused_and_reported(entry):
    s = config.load_settings({"AUTHORIZED_NETWORKS": entry})
    assert s.authorized_networks == () and s.scope_errors


def test_valid_scope_entries_kept_when_another_is_bad():
    s = config.load_settings({"AUTHORIZED_NETWORKS": "10.0.0.0/8,0.0.0.0/0,"
                                                     "93.184.216.0/24"})
    assert [str(n) for n in s.authorized_networks] == ["10.0.0.0/8",
                                                       "93.184.216.0/24"]
    assert len(s.scope_errors) == 1


def test_limits_are_clamped():
    s = config.load_settings({"PUBLIC_RATE": "1000", "NETWORK_RATE": "1e9",
                              "NETWORK_MAX_PORTS": "65535", "APPROVAL_SECONDS": "0",
                              "PUBLIC_SCANS_PER_MINUTE": "999"})
    assert (s.public_rate, s.network_rate, s.network_max_ports,
            s.approval_seconds, s.public_scans_per_minute) == (5, 100, 1024, 30, 10)


@pytest.mark.parametrize("value", ["abc", "0", "70000", ",".join("123456789ab"),
                                   "80-90"])
def test_bad_public_ports_fall_back_to_default(value):
    s = config.load_settings({"PUBLIC_WEB_PORTS": value})
    assert s.public_web_ports == (80, 443) and s.scope_errors


def test_stricter_modes_have_stricter_limits(settings):
    local, network, public = (limits_for(m, settings)
                              for m in (LOCAL_LAB, AUTHORIZED_NETWORK, PUBLIC_WEB))
    assert local.connections_per_second > network.connections_per_second
    assert network.connections_per_second > public.connections_per_second
    assert public.workers == 1


# ---- Mode rules ----------------------------------------------------------

@pytest.mark.parametrize("mode,target", [
    (LOCAL_LAB, "127.0.0.1"), (LOCAL_LAB, "192.168.1.5"),
    (AUTHORIZED_NETWORK, "10.20.0.9"), (AUTHORIZED_NETWORK, PUBLIC),
    (AUTHORIZED_NETWORK, "server.corp"), (PUBLIC_WEB, PUBLIC),
    (PUBLIC_WEB, "www.mysite.example"), (PUBLIC_WEB, "WWW.MySite.Example.")])
def test_targets_in_scope(settings, dns, mode, target):
    assert validate_target(target, mode=mode, settings=settings).address


@pytest.mark.parametrize("mode,target,reason", [
    (LOCAL_LAB, PUBLIC, "public Internet"),
    (LOCAL_LAB, "www.mysite.example", "not an authorized lab host"),
    (AUTHORIZED_NETWORK, "10.20.1.9", "not inside any network"),
    (AUTHORIZED_NETWORK, "192.168.1.5", "not inside any network"),
    (AUTHORIZED_NETWORK, "127.0.0.1", "not inside any network"),
    (AUTHORIZED_NETWORK, "8.8.8.8", "not inside any network"),
    (AUTHORIZED_NETWORK, "other.corp", "not in the authorized scope"),
    (AUTHORIZED_NETWORK, "www.mysite.example", "not in the authorized scope"),
    (AUTHORIZED_NETWORK, "localhost", "Local Lab Mode"),
    (PUBLIC_WEB, "8.8.8.8", "not listed"),
    (PUBLIC_WEB, "other.example", "not in the authorized scope"),
    (PUBLIC_WEB, "api.www.mysite.example", "not in the authorized scope"),
    (PUBLIC_WEB, "127.0.0.1", "never contacts"),
    (PUBLIC_WEB, "10.20.0.5", "never contacts"),
    (PUBLIC_WEB, "localhost", "Local Lab Mode")])
def test_targets_out_of_scope(settings, dns, mode, target, reason):
    with pytest.raises(TargetError, match=reason):
        validate_target(target, mode=mode, settings=settings)


@pytest.mark.parametrize("mode", [LOCAL_LAB, AUTHORIZED_NETWORK, PUBLIC_WEB])
@pytest.mark.parametrize("address", ["169.254.169.254", "0.0.0.0", "224.0.0.1",
                                     "255.255.255.255", "168.63.129.16", "::1",
                                     "100.100.100.200"])
def test_blocked_addresses_even_if_somehow_listed(mode, address):
    # Build the settings directly, bypassing the .env checks.
    forced = config.Settings(
        authorized_networks=(config.ipaddress.ip_network("0.0.0.0/0"),),
        public_web_targets=frozenset({address}))
    with pytest.raises(TargetError):
        validate_target(address, mode=mode, settings=forced)


def test_unlisted_name_is_never_looked_up(settings, dns):
    for mode in (LOCAL_LAB, AUTHORIZED_NETWORK, PUBLIC_WEB):
        with pytest.raises(TargetError):
            validate_target("secret.other.example", mode=mode, settings=settings)
    assert dns[1] == []


@pytest.mark.parametrize("mode,name,answers", [
    (AUTHORIZED_NETWORK, "server.corp", ["10.20.0.5", "10.99.0.1"]),
    (AUTHORIZED_NETWORK, "server.corp", ["10.20.0.5", "8.8.8.8"]),
    (AUTHORIZED_NETWORK, "server.corp", ["10.20.0.5", "169.254.169.254"]),
    (PUBLIC_WEB, "www.mysite.example", [PUBLIC, "127.0.0.1"]),
    (PUBLIC_WEB, "www.mysite.example", [PUBLIC, "192.168.0.1"]),
    (PUBLIC_WEB, "www.mysite.example", ["169.254.169.254"]),
    (PUBLIC_WEB, "www.mysite.example", [PUBLIC, "::1"])])
def test_mixed_or_unauthorized_dns_replies_blocked(settings, dns, mode, name,
                                                   answers):
    dns[0][name] = answers
    with pytest.raises(TargetError, match="Every address"):
        validate_target(name, mode=mode, settings=settings)


def test_unknown_mode_refused(settings):
    with pytest.raises(TargetError):
        validate_target("127.0.0.1", mode="anything", settings=settings)


# ---- Plans ----------------------------------------------------------------

def test_public_mode_refuses_port_scans(settings, dns):
    with pytest.raises(TargetError, match="does not allow port scanning"):
        plan_scan(NETWORK_SCAN, PUBLIC, PUBLIC_WEB, settings)


@pytest.mark.parametrize("url", ["http://www.mysite.example:8080",
                                 "www.mysite.example:22"])
def test_public_mode_refuses_other_ports(settings, dns, url):
    with pytest.raises(TargetError, match="PUBLIC_WEB_PORTS"):
        plan_scan(WEB_SCAN, url, PUBLIC_WEB, settings)


def test_public_mode_checks_only_allowed_schemes(dns):
    only_https = config.load_settings({**SCOPE, "PUBLIC_WEB_PORTS": "443"})
    plan = plan_scan(WEB_SCAN, "www.mysite.example", PUBLIC_WEB, only_https)
    assert plan.web_ports == (("https", 443),)
    with pytest.raises(TargetError):
        plan_scan(WEB_SCAN, "http://www.mysite.example", PUBLIC_WEB, only_https)


def test_port_limit_per_mode(dns):
    s = config.load_settings({**SCOPE, "NETWORK_MAX_PORTS": "5"})
    with pytest.raises(ValueError, match="limit is 5"):
        plan_scan(NETWORK_SCAN, "10.20.0.5", AUTHORIZED_NETWORK, s,
                  profile="custom", custom_ports="1-6")
    with pytest.raises(ValueError, match="limit for this mode is 5"):
        plan_scan(NETWORK_SCAN, "10.20.0.5", AUTHORIZED_NETWORK, s, profile="quick")


def test_planning_sends_no_scan_traffic(settings, dns, no_connections):
    plan_scan(NETWORK_SCAN, "server.corp", AUTHORIZED_NETWORK, settings)
    plan_scan(WEB_SCAN, "www.mysite.example", PUBLIC_WEB, settings)


# ---- Confirmation ---------------------------------------------------------

@pytest.fixture
def plan(settings, dns):
    return plan_scan(NETWORK_SCAN, "server.corp", AUTHORIZED_NETWORK, settings,
                     profile="custom", custom_ports="22,80")


@pytest.mark.parametrize("changes", [
    {"acknowledged": False}, {"acknowledged": "yes"}, {"operator": " "},
    {"reference": "ok"}, {"typed_target": ""}, {"typed_target": "server"},
    {"typed_target": "10.20.0.5"}])
def test_incomplete_confirmation_refused(plan, changes):
    with pytest.raises(TargetError):
        confirmed(plan, **changes)


def test_local_confirmation_needs_only_the_acknowledgement(settings):
    local = plan_scan(WEB_SCAN, "127.0.0.1", LOCAL_LAB, settings)
    assert approve(local, acknowledged=True)
    with pytest.raises(TargetError):
        approve(local, acknowledged=False)


@pytest.mark.parametrize("field,value", [
    ("mode", PUBLIC_WEB), ("scan_type", WEB_SCAN), ("host", "10.20.0.6"),
    ("ports", (22, 80, 443)), ("ports", (22,)), ("engine", "nmap"),
    ("address", "10.20.0.6")])
def test_confirmation_covers_only_what_was_shown(plan, settings, field, value):
    changed = dataclasses.replace(plan, **{field: value})
    with pytest.raises(TargetError):
        check_approval(confirmed(plan), changed, settings)


@pytest.mark.parametrize("age", [301, -60])
def test_expired_or_future_confirmation_refused(plan, settings, age):
    old = dataclasses.replace(
        confirmed(plan),
        confirmed_at=datetime.now(timezone.utc) - timedelta(seconds=age))
    with pytest.raises(TargetError, match="expired"):
        check_approval(old, plan, settings)


@pytest.mark.parametrize("fake", [True, "approved", {"mode": AUTHORIZED_NETWORK}])
def test_fake_confirmation_refused(plan, settings, fake):
    with pytest.raises(TargetError):
        check_approval(fake, plan, settings)


# ---- Enforcement in the scanners ------------------------------------------

@pytest.mark.parametrize("run,target,mode", [
    (ns.run_network_scan, "10.20.0.5", AUTHORIZED_NETWORK),
    (ws.run_web_scan, "http://10.20.0.5", AUTHORIZED_NETWORK),
    (ws.run_web_scan, "https://www.mysite.example", PUBLIC_WEB)])
def test_flag_alone_cannot_scan_outside_local_lab(settings, dns, no_connections,
                                                  run, target, mode):
    with pytest.raises(TargetError, match="requires a scan confirmation"):
        run(target, authorized=True, mode=mode, settings=settings)
    assert events() == ["denied"]


@pytest.mark.parametrize("run", [ns.run_network_scan, ws.run_web_scan])
def test_default_mode_stays_local(settings, dns, no_connections, run):
    with pytest.raises(TargetError):  # in public scope, but no mode was chosen
        run(PUBLIC, authorized=True, settings=settings)


def test_confirmation_cannot_be_used_for_another_mode(plan, settings,
                                                      no_connections):
    with pytest.raises(TargetError):
        ns.run_network_scan("server.corp", authorized=True, mode=LOCAL_LAB,
                            approval=confirmed(plan), settings=settings,
                            profile="custom", custom_ports="22,80")


def test_scope_removed_after_confirmation_blocks_scan(plan, no_connections):
    approval = confirmed(plan)
    with pytest.raises(TargetError):
        ns.run_network_scan("server.corp", authorized=True, mode=AUTHORIZED_NETWORK,
                            approval=approval, settings=config.Settings(),
                            profile="custom", custom_ports="22,80")


@pytest.mark.parametrize("answers", [
    ["10.20.0.6"], ["10.20.0.5", "10.20.0.6"], ["8.8.8.8"],
    ["10.20.0.5", "127.0.0.1"]])
def test_dns_change_after_confirmation_blocks_scan(plan, settings, dns,
                                                   no_connections, answers):
    approval = confirmed(plan)
    dns[0]["server.corp"] = answers  # even to another in-scope address
    with pytest.raises(TargetError):
        ns.run_network_scan("server.corp", authorized=True, mode=AUTHORIZED_NETWORK,
                            approval=approval, settings=settings,
                            profile="custom", custom_ports="22,80")
    assert events() == ["denied"]


def run_confirmed_network(plan, settings, approval):
    return ns.run_network_scan(
        "server.corp", authorized=True, mode=AUTHORIZED_NETWORK, approval=approval,
        settings=settings, profile="custom", custom_ports="22,80")


def test_confirmed_network_scan_uses_confirmed_address_and_is_audited(
        plan, settings, monkeypatch):
    contacted = []
    monkeypatch.setattr(ns, "scan_ports",
                        lambda address, ports, *a: contacted.append(address)
                        or {p: "closed" for p in ports})
    approval = confirmed(plan)
    result = run_confirmed_network(plan, settings, approval)
    assert contacted == ["10.20.0.5"] and result.mode == AUTHORIZED_NETWORK
    assert result.audit_ref == approval.approval_id
    done, started = AuditLog().entries()
    assert (started["event"], done["event"]) == ("started", "completed")
    assert (done["mode"], done["target"], done["operator"], done["reference"]) == (
        AUTHORIZED_NETWORK, "server.corp", "Tester", "TICKET-123")
    assert "closed 2" in done["detail"] and done["timestamp"].endswith("+00:00")
    with pytest.raises(ReusedApprovalError):  # single use
        run_confirmed_network(plan, settings, approval)
    assert contacted == ["10.20.0.5"] and events()[-1] == "denied"


def test_rate_limit_on_scans(plan, dns, monkeypatch):
    strict = config.load_settings({**SCOPE, "NETWORK_SCANS_PER_MINUTE": "2"})
    monkeypatch.setattr(ns, "scan_ports",
                        lambda a, ports, *x: {p: "closed" for p in ports})
    for _ in range(2):
        run_confirmed_network(plan, strict, confirmed(plan))
    with pytest.raises(RateLimitError):
        run_confirmed_network(plan, strict, confirmed(plan))
    assert events().count("started") == 2 and events()[-1] == "denied"


def test_no_scan_if_the_start_cannot_be_logged(plan, settings, monkeypatch,
                                               no_connections):
    def broken(*args, **kwargs):
        raise AuditError("disk full")

    monkeypatch.setattr(AuditLog, "record_start", broken)
    with pytest.raises(TargetError, match="Nothing was scanned"):
        run_confirmed_network(plan, settings, confirmed(plan))


def test_failed_scan_is_audited(plan, settings, monkeypatch):
    def explode(*args):
        raise ns.ScanError("simulated failure")

    monkeypatch.setattr(ns, "scan_ports", explode)
    with pytest.raises(ns.ScanError):
        run_confirmed_network(plan, settings, confirmed(plan))
    assert events() == ["started", "failed"]


def test_nmap_command_is_rate_limited_and_not_stealthy(settings, dns, monkeypatch):
    commands = []

    def fake_run(command, **kwargs):
        commands.append(command)
        raise OSError("stop here")

    monkeypatch.setattr(ns.shutil, "which", lambda _: "/usr/bin/nmap")
    monkeypatch.setattr(ns.subprocess, "run", fake_run)
    nmap = plan_scan(NETWORK_SCAN, "server.corp", AUTHORIZED_NETWORK, settings,
                     engine="nmap")
    with pytest.raises(ns.ScanError):
        ns.run_network_scan("server.corp", authorized=True, engine="nmap",
                            mode=AUTHORIZED_NETWORK, approval=confirmed(nmap),
                            settings=settings)
    command = commands[0]
    assert command[command.index("--max-rate") + 1] == "20"
    assert "-sT" in command and command[-1] == "10.20.0.5"
    assert not {"-sS", "-f", "-D", "--script", "-A", "-T5"} & set(command)


# ---- Public web scans -------------------------------------------------------

@pytest.fixture
def fake_web(monkeypatch):
    """Replace the HTTP connection. `redirects` maps a port to a Location."""
    contacted, redirects = [], {}

    class Response:
        def __init__(self, location):
            self.location, self.status = location, 302 if location else 200

        def getheaders(self):
            return [("Location", self.location)] if self.location else []

        def getheader(self, name):
            return self.location

        def read1(self, size):
            return b""

    class Connection:
        def __init__(self, target, port, timeout, tls):
            self.address, self.port = target.address, port

        def request(self, method, path, headers):
            assert method == "GET"
            contacted.append((self.address, self.port))

        def getresponse(self):
            return Response(redirects.pop(self.port, None))

        def close(self):
            pass

    def certificate(address, port, host, timeout, **options):
        contacted.append((address, port))
        return ws.TlsInfo()

    monkeypatch.setattr(ws, "_PinnedConnection", Connection)
    monkeypatch.setattr(ws, "check_certificate", certificate)
    return contacted, redirects


def public_scan(url, settings):
    plan = plan_scan(WEB_SCAN, url, PUBLIC_WEB, settings)
    return ws.run_web_scan(url, authorized=True, mode=PUBLIC_WEB,
                           approval=confirmed(plan), settings=settings)


def test_public_web_scan(settings, dns, fake_web):
    result = public_scan("www.mysite.example", settings)
    assert set(fake_web[0]) == {(PUBLIC, 80), (PUBLIC, 443)}
    assert result.mode == PUBLIC_WEB and events() == ["started", "completed"]


@pytest.mark.parametrize("location", [
    "http://www.mysite.example:8080/admin", "https://www.mysite.example:22/",
    "http://127.0.0.1/", "http://169.254.169.254/latest/meta-data/",
    "http://other.example/"])
def test_public_redirect_cannot_leave_confirmed_scope(settings, dns, fake_web,
                                                      location):
    fake_web[1][80] = location
    result = public_scan("http://www.mysite.example", settings)
    assert set(fake_web[0]) <= {(PUBLIC, 80), (PUBLIC, 443)}
    assert "not followed" in result.endpoints[0].error


def test_web_confirmation_binds_scheme_to_port(settings, dns):
    typed_http = plan_scan(WEB_SCAN, "http://10.20.0.5:443", AUTHORIZED_NETWORK,
                           settings)
    typed_https = plan_scan(WEB_SCAN, "https://10.20.0.5:80", AUTHORIZED_NETWORK,
                            settings)
    assert typed_http.web_ports != typed_https.web_ports
    with pytest.raises(TargetError):
        check_approval(confirmed(typed_http), typed_https, settings)


# ---- Audit log --------------------------------------------------------------

@pytest.mark.parametrize("raw,expected", [
    ("http://user:Secret1@host.lab/path?token=Secret2",
     "http://[credentials removed]@host.lab"),
    ("http://user:Sec/ret1@host.lab", "http://[ambiguous address removed]"),
    ("http://user:Sec?ret1@host.lab/x", "http://[ambiguous address removed]"),
    ("http://127.0.0.1/cb?email=bob@example.com&token=SECRET",
     "http://[ambiguous address removed]"),
    ("http://127.0.0.1/?token=abc@TAILSECRET", "http://[ambiguous address removed]"),
    ("host.lab/path@SECRET", "[ambiguous address removed]"),
    ("http://a:b@c@host.lab", "http://[credentials removed]@host.lab"),
    ("https://10.0.0.1:8443/reset/SECRET#frag", "https://10.0.0.1:8443"),
    ("host.lab?key=SECRET", "host.lab"), ("127.0.0.1\r\nfake", "127.0.0.1 fake")])
def test_audit_target_has_no_secrets(raw, expected):
    assert safe_target(raw) == expected


def test_denied_request_is_logged_without_secrets():
    with pytest.raises(TargetError):
        ws.run_web_scan("http://bob:hunter2@8.8.8.8/?t=abc", authorized=True)
    entry = AuditLog().entries()[0]
    assert entry["event"] == "denied" and entry["mode"] == LOCAL_LAB
    assert "hunter2" not in repr(entry) and "abc" not in entry["target"]


def test_refused_authorization_flag_is_logged():
    with pytest.raises(TargetError):
        ns.run_network_scan("127.0.0.1", authorized=False)
    assert events() == ["denied"]


@pytest.mark.parametrize("sql", ["DELETE FROM audit_log",
                                 "UPDATE audit_log SET event = 'completed'"])
def test_audit_log_is_append_only(sql):
    log = AuditLog()
    log.record("denied", target="x", mode=LOCAL_LAB)
    with sqlite3.connect(log.path) as connection:
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            connection.execute(sql)
    assert events() == ["denied"]


def test_deleting_a_scan_keeps_the_audit_trail():
    result = ns.run_network_scan("127.0.0.1", authorized=True, profile="custom",
                                 custom_ports="1")
    db = Database()
    assert db.delete_scan(db.save_scan(result))
    assert events() == ["started", "completed"]


def test_audit_log_works_with_an_existing_database():
    Database()  # a database from the previous version has no audit table
    AuditLog().record("denied", target="x", mode=LOCAL_LAB)
    assert events() == ["denied"]


# ---- Connection rate -----------------------------------------------------

def test_rate_limiter_spaces_calls():
    limiter = RateLimiter(50)
    started = time.monotonic()
    for _ in range(6):
        limiter.wait()
    assert time.monotonic() - started >= 0.095


def test_port_scan_obeys_the_limiter_with_parallel_workers():
    started = time.monotonic()
    scan_ports("127.0.0.1", list(range(1, 7)), 0.2, workers=6,
               limiter=RateLimiter(50))
    assert time.monotonic() - started >= 0.095


@pytest.mark.parametrize("value", [0, -1, float("nan")])
def test_zero_rate_is_rejected(value):
    with pytest.raises(ValueError):
        RateLimiter(value)


# ---- Terminal --------------------------------------------------------------

def test_cli_refuses_other_modes_without_all_answers(monkeypatch, dns,
                                                     no_connections, capsys):
    monkeypatch.setattr(cli.config, "load_settings",
                        lambda: dataclasses.replace(config.Settings(),
                            public_web_targets=frozenset({"www.mysite.example"})))
    base = ["web", "www.mysite.example", "--mode", "public-web"]
    for extra in ([], ["--authorized"],
                  ["--authorized", "--operator", "Me", "--reference", "my server",
                   "--confirm-target", "wrong.example"]):
        assert cli.main(base + extra) == 2
    assert events() == ["denied"] * 3 and "Error:" in capsys.readouterr().err


def test_cli_confirmed_public_scan(monkeypatch, dns, fake_web, settings):
    monkeypatch.setattr(cli.config, "load_settings", lambda: settings)
    assert cli.main(["web", "www.mysite.example", "--mode", "public-web",
                     "--authorized", "--operator", "Me", "--reference",
                     "my server", "--confirm-target", "www.mysite.example"]) == 0
    assert events() == ["started", "completed", "saved"]
    assert AuditLog().entries()[0]["scan_id"] == 1


# ---- Defects found by independent review ------------------------------------

@pytest.mark.parametrize("mode,url,location", [
    (LOCAL_LAB, "http://127.0.0.1:3000", "http://127.0.0.1:9999/admin"),
    (PUBLIC_WEB, "https://www.mysite.example", "http://www.mysite.example:443/"),
    (PUBLIC_WEB, "http://www.mysite.example", "ftp://www.mysite.example:443/"),
    (LOCAL_LAB, "http://127.0.0.1:3000", "ftp://127.0.0.1:21/"),
    (LOCAL_LAB, "http://127.0.0.1:3000", "gopher://127.0.0.1/")])
def test_redirect_cannot_add_a_scheme_or_port(settings, dns, fake_web, mode, url,
                                              location):
    plan = plan_scan(WEB_SCAN, url, mode, settings)
    first = dict(plan.web_ports)[url.split(":")[0]]
    fake_web[1][first] = location
    result = ws.run_web_scan(url, authorized=True, mode=mode,
                             approval=confirmed(plan), settings=settings)
    assert {port for _, port in fake_web[0]} <= set(plan.ports)
    assert any("not followed" in e.error for e in result.endpoints)


def test_both_certificate_handshakes_wait_for_the_limiter(monkeypatch):
    from modules import ssl_checker
    order = []

    class Limiter:
        def wait(self):
            order.append("wait")

    def handshake(*args):
        order.append("connect")
        if order.count("connect") == 1:
            error = ssl_checker.ssl.SSLCertVerificationError("untrusted")
            error.verify_message = "self-signed certificate"
            raise error
        return b"", "TLSv1.3"

    monkeypatch.setattr(ssl_checker, "_handshake", handshake)
    ssl_checker.check_certificate("127.0.0.1", 443, "localhost", limiter=Limiter())
    assert order == ["wait", "connect", "wait", "connect"]


def test_interrupted_port_scan_opens_no_more_connections(monkeypatch):
    from modules import port_scanner
    probed = []
    monkeypatch.setattr(port_scanner, "check_port",
                        lambda a, port, t: probed.append(port) or "closed")

    def interrupt(done, total):
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        scan_ports("127.0.0.1", list(range(1, 41)), 0.1, workers=4,
                   progress=interrupt, limiter=RateLimiter(20))
    time.sleep(0.3)
    assert len(probed) < 8


def test_scans_in_one_mode_share_a_rate_limiter():
    from modules.rate_limiter import shared_limiter
    first = shared_limiter("test-mode", 20)
    assert shared_limiter("test-mode", 10) is first and first.interval == 0.1
    assert shared_limiter("another-mode", 20) is not first


def test_local_terminal_scan_logs_name_and_reference():
    assert cli.main(["ports", "127.0.0.1", "--profile", "custom", "--ports", "1",
                     "--authorized", "--operator", "Alice",
                     "--reference", "TICKET-1"]) == 0
    assert all((e["operator"], e["reference"]) == ("Alice", "TICKET-1")
               for e in AuditLog().entries() if e["event"] != "saved")
