"""Tests: Public Observation URL validation and its hard no-scanning guarantee."""
import ast
import socket
import subprocess
from dataclasses import replace
from pathlib import Path

import pytest

import config
import scan
from modules import assessment, network_scanner, public_observation, reputation, web_scanner
from modules.audit import AuditLog
from modules.authorization import (NETWORK_SCAN, WEB_SCAN, authorize, limits_for,
                                   plan_scan)
from modules.target_validator import (ALL_MODES, MODES, PUBLIC_OBSERVATION,
                                      TargetError, validate_target, validate_url)
from tests.tests_support import FakeReply, RecordingSession, vt_body

ROOT = Path(__file__).resolve().parents[1]
KEYED = replace(config.Settings(), virustotal_api_key="vt-secret-key")


@pytest.mark.parametrize("raw,lookup", [
    ("example.com", "https://example.com/"),
    ("EXAMPLE.COM.", "https://example.com/"),
    ("http://www.example.com/a/b", "http://www.example.com/a/b"),
    ("https://example.com:443/x", "https://example.com/x"),
    ("http://example.com:80", "http://example.com/"),
    ("https://example.com/p?token=abc#frag", "https://example.com/p"),
    ("8.8.8.8", "https://8.8.8.8/"),
    ("xn--bcher-kva.example.org", "https://xn--bcher-kva.example.org/"),
])
def test_eligible_public_urls(raw, lookup):
    assert public_observation.validate_public_url(raw).lookup_url == lookup


@pytest.mark.parametrize("raw", [
    "", "   ", None, 5, "localhost", "http://localhost:3000", "127.0.0.1",
    "192.168.1.10", "10.0.0.1", "172.16.5.5", "169.254.169.254", "100.64.0.1",
    "0.0.0.0", "224.0.0.1", "http://[::1]/", "[2001:db8::1]", "ftp://example.com",
    "file:///etc/passwd", "javascript:alert(1)", "http://user:pw@example.com",
    "http://user@example.com", "example.com:8080", "http://example.com:0",
    "intranet.local", "printer.lan", "db.internal", "site.test", "x.invalid",
    "foo.example", "nas.home.arpa", "singlelabel", "a b.com", "exa_mple.com",
    "http://0x7f.0.0.1", "2130706433", "127.1", "http://例え.jp", "-bad.com",
    "bad-.com", "a..com", "http://example.com\\@evil.com", "x" * 2001,
    "example.com/" + "a" * 600, "example.com/é"])
def test_ineligible_urls_are_rejected(raw):
    with pytest.raises(TargetError):
        public_observation.validate_public_url(raw)


def test_validation_does_no_dns_and_no_network(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("network or DNS was used")
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    monkeypatch.setattr(socket, "gethostbyname", boom)
    monkeypatch.setattr(socket, "create_connection", boom)
    assert public_observation.is_eligible("https://example.com")
    assert not public_observation.is_eligible("http://localhost")


# ---- Public Observation can never reach a scanner ---------------------------

def _forbid_everything(monkeypatch, entry_points=True):
    """Make every way of contacting a target fail the test. With
    entry_points=False the scanner functions themselves stay callable."""
    def boom(*a, **k):
        raise AssertionError("an active-scanning code path was used")
    targets = [(web_scanner, "fetch"), (network_scanner, "_run_nmap"),
               (subprocess, "run"), (subprocess, "Popen"),
               (socket, "create_connection"), (socket, "getaddrinfo")]
    if entry_points:
        targets += [(web_scanner, "run_web_scan"),
                    (network_scanner, "run_network_scan")]
    for owner, name in targets:
        monkeypatch.setattr(owner, name, boom)


def test_observation_never_invokes_scanners_levels_or_dns(monkeypatch):
    _forbid_everything(monkeypatch)
    session = RecordingSession(default=FakeReply(200, vt_body()))
    result = assessment.run_public_observation(
        "https://example.com/page", settings=KEYED, consent=True, session=session)
    assert result.mode == PUBLIC_OBSERVATION
    assert result.endpoints == [] and result.ports == [] and result.tls == {}
    assert result.findings == []  # reputation is not a vulnerability finding
    assert [l.level for l in result.levels] == [1, 2, 3, 4]
    # Only reputation providers were called, never the target itself.
    assert all("example.com" not in c["url"].split("/")[2] for c in session.calls)
    assert {c["url"].split("/")[2] for c in session.calls} == {"www.virustotal.com"}


FORBIDDEN_IMPORTS = {"modules.web_scanner", "modules.network_scanner",
                     "modules.port_scanner", "modules.service_detection",
                     "modules.ssl_checker", "modules.authorization",
                     "modules.header_analyzer", "subprocess", "ssl"}


@pytest.mark.parametrize("name", ["public_observation", "reputation", "assessment"])
def test_observation_modules_do_not_import_scanners(name):
    tree = ast.parse((ROOT / "modules" / f"{name}.py").read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
            imported |= {f"{node.module}.{a.name}" for a in node.names}
    assert not imported & FORBIDDEN_IMPORTS


def test_mode_is_labelled_but_cannot_scan():
    assert ALL_MODES[PUBLIC_OBSERVATION] == "Public Observation"
    assert PUBLIC_OBSERVATION not in MODES
    for call in (
            lambda: limits_for(PUBLIC_OBSERVATION, config.Settings()),
            lambda: plan_scan(WEB_SCAN, "example.com", PUBLIC_OBSERVATION,
                              config.Settings()),
            lambda: plan_scan(NETWORK_SCAN, "127.0.0.1", PUBLIC_OBSERVATION,
                              config.Settings()),
            lambda: authorize(WEB_SCAN, "example.com", authorized=True,
                              mode=PUBLIC_OBSERVATION, approval=None,
                              settings=config.Settings()),
            lambda: validate_target("example.com", mode=PUBLIC_OBSERVATION),
            lambda: validate_url("https://example.com", mode=PUBLIC_OBSERVATION),
            lambda: web_scanner.run_web_scan(
                "https://example.com", authorized=True, mode=PUBLIC_OBSERVATION),
            lambda: network_scanner.run_network_scan(
                "127.0.0.1", authorized=True, mode=PUBLIC_OBSERVATION)):
        with pytest.raises(TargetError):
            call()


def test_refused_scan_in_observation_mode_is_audited():
    with pytest.raises(TargetError):
        authorize(WEB_SCAN, "example.com", authorized=True,
                  mode=PUBLIC_OBSERVATION, approval=None,
                  settings=config.Settings())
    entries = AuditLog().entries(event="denied")
    assert entries and entries[0]["mode"] == PUBLIC_OBSERVATION


def test_unauthorized_public_url_never_reaches_the_scanner(monkeypatch):
    _forbid_everything(monkeypatch, entry_points=False)
    for mode in MODES:
        with pytest.raises(TargetError):
            web_scanner.run_web_scan("https://example.com", authorized=True,
                                     mode=mode, settings=config.Settings())


def test_cli_has_no_active_observation_mode(monkeypatch):
    _forbid_everything(monkeypatch)
    with pytest.raises(SystemExit):
        scan.main(["web", "https://example.com", "--mode", "public-observation"])
    with pytest.raises(SystemExit):
        scan.main(["ports", "example.com", "--mode", "public-observation"])


def test_cli_observe_refuses_private_targets(monkeypatch, capsys):
    _forbid_everything(monkeypatch)
    assert scan.main(["observe", "http://127.0.0.1:8000"]) == 2
    assert "Error" in capsys.readouterr().err


def test_cli_observe_runs_level1_only(monkeypatch, capsys, tmp_path):
    _forbid_everything(monkeypatch)
    monkeypatch.setattr(config, "load_settings", lambda *a, **k: config.Settings())
    pdf = tmp_path / "nested" / "report.pdf"
    assert scan.main(["observe", "example.com", "--pdf", str(pdf)]) == 0
    assert pdf.read_bytes().startswith(b"%PDF")
    assert "Level 2 Passive Web Assessment: Not authorized / skipped" in \
        capsys.readouterr().out


def test_cli_web_hints_observation_for_unlisted_public_site(monkeypatch, capsys):
    _forbid_everything(monkeypatch)
    monkeypatch.setattr(config, "load_settings", lambda *a, **k: config.Settings())
    code = scan.main(["web", "https://example.com", "--mode", "public-web",
                      "--authorized", "--operator", "Me", "--reference",
                      "my own server", "--confirm-target", "example.com"])
    assert code == 2 and "observe" in capsys.readouterr().err


def test_reputation_module_has_no_target_contact():
    assert "example.com" not in reputation.VT_URL
