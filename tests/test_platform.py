"""Tests: Windows and Kali support (Nmap discovery, .env handling, paths).

Windows behaviour is simulated on any operating system with temporary files named
like the real installation. These tests do NOT replace running on Windows.
"""
import subprocess
from dataclasses import replace
from pathlib import Path

import pytest

import config
from modules import network_scanner as ns
from modules import nmap_locator as loc
from modules.nmap_locator import NmapNotFound, find_nmap, nmap_available
from tests.test_scanner import FAST, SAMPLE_XML


def fake_nmap(folder: Path, name="nmap.exe") -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_bytes(b"")
    return path


@pytest.fixture(autouse=True)
def no_nmap_on_path(monkeypatch):
    monkeypatch.setattr(loc.shutil, "which", lambda _: None)


def test_configured_path_is_used(tmp_path):
    path = fake_nmap(tmp_path / "Tools")
    assert find_nmap(str(path)) == str(path)


@pytest.mark.parametrize("name", ["cmd.exe", "powershell.exe", "nmap.bat",
                                  "nmap-evil.exe", "python"])
def test_configured_path_must_be_nmap(tmp_path, name):
    path = fake_nmap(tmp_path, name)
    with pytest.raises(NmapNotFound, match="NMAP_PATH"):
        find_nmap(str(path))


def test_configured_path_must_exist(tmp_path):
    with pytest.raises(NmapNotFound, match="NMAP_PATH"):
        find_nmap(str(tmp_path / "nmap.exe"))
    with pytest.raises(NmapNotFound):
        find_nmap(str(tmp_path))  # a folder is not an executable


def test_path_lookup_wins_over_install_folders(tmp_path, monkeypatch):
    monkeypatch.setattr(loc.shutil, "which", lambda _: "/usr/bin/nmap")
    assert find_nmap(windows=False) == "/usr/bin/nmap"  # Kali
    assert find_nmap(windows=True, env={"ProgramFiles": str(tmp_path)}) == "/usr/bin/nmap"


def test_windows_install_folders_are_searched(tmp_path):
    x86, x64 = tmp_path / "Program Files (x86)", tmp_path / "Program Files"
    path = fake_nmap(x86 / "Nmap")
    env = {"ProgramFiles(x86)": str(x86), "ProgramFiles": str(x64)}
    assert find_nmap(windows=True, env=env) == str(path)


def test_windows_64bit_folder_and_local_appdata(tmp_path):
    path = fake_nmap(tmp_path / "pf" / "Nmap")
    assert find_nmap(windows=True, env={"ProgramFiles": str(tmp_path / "pf")}) == str(path)
    other = fake_nmap(tmp_path / "local" / "Nmap")
    assert find_nmap(windows=True, env={"LOCALAPPDATA": str(tmp_path / "local")}) == str(other)


def test_install_folders_are_not_searched_off_windows(tmp_path):
    fake_nmap(tmp_path / "Nmap")
    with pytest.raises(NmapNotFound, match="apt install nmap"):
        find_nmap(windows=False, env={"ProgramFiles": str(tmp_path)})


def test_missing_nmap_message_is_helpful_on_each_platform():
    with pytest.raises(NmapNotFound, match="NMAP_PATH") as windows:
        find_nmap(windows=True, env={})
    assert "nmap.org" in str(windows.value)
    with pytest.raises(NmapNotFound) as kali:
        find_nmap(windows=False)
    assert "not installed" in str(kali.value) and "apt" in str(kali.value)
    assert nmap_available("") in (True, False)  # never raises


def test_scanner_uses_the_configured_nmap_without_a_shell(tmp_path, monkeypatch):
    path = fake_nmap(tmp_path / "Nmap")
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0, SAMPLE_XML, "")

    monkeypatch.setattr(ns.subprocess, "run", fake_run)
    settings = replace(FAST, nmap_path=str(path))
    result = ns.run_network_scan("127.0.0.1", authorized=True, engine="nmap",
                                 profile="custom", custom_ports="22,80", settings=settings)
    command, kwargs = calls[0]
    assert command[0] == str(path) and not kwargs.get("shell")
    assert kwargs["encoding"] == "utf-8" and result.open_ports


def test_unavailable_nmap_is_a_clear_scan_error_and_builtin_still_works(monkeypatch):
    with pytest.raises(ns.ScanError, match="not installed or not on PATH"):
        ns.run_network_scan("127.0.0.1", authorized=True, engine="nmap", settings=FAST)
    bad = replace(FAST, nmap_path="C:\\nowhere\\nmap.exe")
    with pytest.raises(ns.ScanError, match="NMAP_PATH"):
        ns.run_network_scan("127.0.0.1", authorized=True, engine="nmap", settings=bad)
    monkeypatch.setattr(ns, "scan_ports", lambda *a, **k: {80: "closed"})
    result = ns.run_network_scan("127.0.0.1", authorized=True, engine="builtin",
                                 profile="custom", custom_ports="80", settings=FAST)
    assert result.closed == 1


# ---- configuration ----------------------------------------------------------

def test_nmap_path_setting_strips_quotes_pasted_from_explorer():
    assert config.load_settings({"NMAP_PATH": '"C:\\Program Files (x86)\\Nmap\\nmap.exe"'}
                                ).nmap_path == "C:\\Program Files (x86)\\Nmap\\nmap.exe"


def test_env_file_with_windows_bom_and_crlf_is_read(tmp_path, monkeypatch):
    (tmp_path / ".env").write_bytes(
        b"\xef\xbb\xbfVIRUSTOTAL_API_KEY=abc123\r\nNMAP_PATH=C:/nmap/nmap.exe\r\n")
    monkeypatch.setattr(config, "BASE_DIR", tmp_path)
    for name in ("VIRUSTOTAL_API_KEY", "NMAP_PATH"):
        monkeypatch.delenv(name, raising=False)
    settings = config.load_settings()
    assert settings.virustotal_api_key == "abc123"
    assert settings.nmap_path == "C:/nmap/nmap.exe"
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    monkeypatch.delenv("NMAP_PATH", raising=False)


def test_reputation_settings_defaults_bounds_and_secrecy():
    empty = config.load_settings({})
    assert (empty.virustotal_api_key, empty.google_safe_browsing_api_key,
            empty.google_web_risk_api_key) == ("", "", "")
    assert empty.reputation_timeout == 10.0 and empty.observation_scans_per_minute == 6
    s = config.load_settings({"VIRUSTOTAL_API_KEY": "  k1 ", "GOOGLE_WEB_RISK_API_KEY":
                              "k2", "GOOGLE_SAFE_BROWSING_API_KEY": "k3",
                              "REPUTATION_TIMEOUT": "9999", "OBSERVATION_SCANS_PER_MINUTE": "0"})
    assert s.virustotal_api_key == "k1" and s.reputation_timeout == 30
    assert s.observation_scans_per_minute == 1
    assert not {"k1", "k2", "k3"} & set(repr(s).replace("'", " ").split())


def test_env_example_lists_every_new_variable():
    text = (Path(config.BASE_DIR) / ".env.example").read_text(encoding="utf-8")
    for name in ("VIRUSTOTAL_API_KEY", "GOOGLE_SAFE_BROWSING_API_KEY",
                 "GOOGLE_WEB_RISK_API_KEY", "REPUTATION_TIMEOUT", "NMAP_PATH",
                 "OBSERVATION_SCANS_PER_MINUTE"):
        assert f"{name}=" in text
    # example values must be empty: no secret may ship in the archive
    for line in text.splitlines():
        if line.startswith(("VIRUSTOTAL_API_KEY=", "GOOGLE_")):
            assert line.split("=", 1)[1].strip() == ""


def test_no_hardcoded_secrets_in_sources():
    import re
    pattern = re.compile(r"(?i)(api[_-]?key|secret|token)\s*=\s*['\"][A-Za-z0-9_\-]{16,}['\"]")
    for path in Path(config.BASE_DIR).rglob("*.py"):
        if "tests" in path.parts or ".venv" in path.parts:
            continue
        assert not pattern.search(path.read_text(encoding="utf-8")), path
