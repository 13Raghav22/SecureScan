"""Report whether this computer is ready to run SecureScan.

Usage: python check_environment.py
Exit code 0 means all required items are present.
"""
from __future__ import annotations

import os
import sys
from importlib.util import find_spec

# import name -> pip package name
REQUIRED = {
    "streamlit": "streamlit", "requests": "requests", "pandas": "pandas",
    "plotly": "plotly", "reportlab": "reportlab", "dotenv": "python-dotenv",
    "cryptography": "cryptography",
}


def main() -> int:
    """Print one line per check and return the exit code."""
    ready = sys.version_info >= (3, 10)
    print(f"[{'OK' if ready else 'MISSING'}] Python {sys.version.split()[0]} (need 3.10+)")
    for module, package in REQUIRED.items():
        found = find_spec(module) is not None
        ready = ready and found
        print(f"[{'OK' if found else 'MISSING'}] {package}")
    from modules.nmap_locator import NmapNotFound, find_nmap
    try:
        from dotenv import load_dotenv
        load_dotenv(encoding="utf-8-sig")
    except ImportError:
        pass  # already reported as MISSING above
    try:
        print(f"[OK] nmap: {find_nmap(os.environ.get('NMAP_PATH', ''))}")
    except NmapNotFound as exc:
        print(f"[WARNING] {exc} (only needed for Nmap scans; the built-in "
              "engine still works)")
    keys = {"VIRUSTOTAL_API_KEY": "VirusTotal", "GOOGLE_SAFE_BROWSING_API_KEY":
            "Google Safe Browsing", "GOOGLE_WEB_RISK_API_KEY": "Google Web Risk"}
    for name, label in keys.items():
        state = "configured" if os.environ.get(name, "").strip() else "not configured"
        print(f"[INFO] Level 1 provider {label}: {state}")
    print("\nReady." if ready else "\nNot ready: run pip install -r requirements.txt")
    return 0 if ready else 1


if __name__ == "__main__":
    sys.exit(main())
