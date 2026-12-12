"""Find the Nmap program on Windows, Kali Linux and other systems.

Order: the NMAP_PATH setting, then the PATH, then the usual Windows install
folders. A configured path is accepted only if it is an existing file named
nmap or nmap.exe, so NMAP_PATH cannot be used to start some other program.
"""
from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Mapping

NMAP_NAMES = {"nmap", "nmap.exe"}


class NmapNotFound(RuntimeError):
    """Nmap could not be found. The message says where SecureScan looked."""


def windows_candidates(env: Mapping[str, str] | None = None) -> list[Path]:
    """The folders the official Windows installer uses."""
    env = os.environ if env is None else env
    roots = [env.get("ProgramFiles(x86)"), env.get("ProgramFiles"),
             env.get("LOCALAPPDATA")]
    folders = [Path(r) for r in roots if r] or [
        Path("C:/Program Files (x86)"), Path("C:/Program Files")]
    return [folder / "Nmap" / "nmap.exe" for folder in folders]


def valid_configured_path(value: str) -> Path | None:
    """The configured path if it is an existing nmap executable, else None."""
    if not value:
        return None
    path = Path(value.strip().strip('"')).expanduser()
    if path.name.lower() in NMAP_NAMES and path.is_file():
        return path
    return None


def find_nmap(configured: str = "", *, windows: bool | None = None,
              env: Mapping[str, str] | None = None) -> str:
    """Return the Nmap executable path, or raise NmapNotFound.

    `windows` and `env` exist so the Windows search can be tested on any system.
    """
    windows = (os.name == "nt") if windows is None else windows
    if configured.strip():
        path = valid_configured_path(configured)
        if path is None:
            raise NmapNotFound(
                "NMAP_PATH is set but does not point to an existing nmap or "
                "nmap.exe file. Fix or clear it in .env.")
        return str(path)
    found = shutil.which("nmap")
    if found:
        return found
    if windows:
        for candidate in windows_candidates(env):
            if candidate.is_file():
                return str(candidate)
    hint = (" On Windows, install Nmap from https://nmap.org/download.html and "
            "either tick 'add to PATH' or set NMAP_PATH in .env." if windows else
            " On Kali Linux: sudo apt install nmap.")
    raise NmapNotFound("Nmap is not installed or not on PATH." + hint)


def nmap_available(configured: str = "") -> bool:
    """True if Nmap can be found (never raises)."""
    try:
        find_nmap(configured)
    except NmapNotFound:
        return False
    return True
