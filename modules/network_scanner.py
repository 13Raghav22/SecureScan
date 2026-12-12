"""Network scan orchestration using the built-in scanner or Nmap."""
from __future__ import annotations

import shutil  # noqa: F401  (tests patch shutil.which through this module)
import subprocess
import xml.etree.ElementTree as ET
from typing import Callable

import config
from modules.authorization import ENGINES, NETWORK_SCAN, Approval, authorize
from modules.logger import get_logger
from modules.models import PortResult, ScanResult, clean_text, utc_now
from modules.nmap_locator import NmapNotFound, find_nmap
from modules.port_scanner import scan_ports
from modules.rate_limiter import shared_limiter
from modules.service_detection import guess_service, identify_service
from modules.target_validator import LOCAL_LAB


class ScanError(RuntimeError):
    """A scan could not be completed."""


def build_nmap_command(executable: str, address: str, ports: list[int],
                       timeout: float, max_rate: float = 500) -> list[str]:
    """Fixed argument list. Users cannot add options, and no shell is used."""
    command = [executable, "-sT", "-sV", "--version-light", "-n", "-Pn",
               "--host-timeout", f"{int(timeout)}s",
               # Limits port probes. Nmap's version detection is not covered by it.
               "--max-rate", str(max(1, int(max_rate))),
               "-p", ",".join(map(str, ports)), "-oX", "-"]
    if ":" in address:
        command.append("-6")
    return command + [address]


def parse_nmap_xml(xml_text: str, result: ScanResult) -> ScanResult:
    """Fill `result` from Nmap's XML output."""
    try:
        return _read_nmap_xml(xml_text, result)
    except (AttributeError, TypeError, ValueError, OverflowError):
        raise ScanError("Nmap returned unexpected port data.") from None


def _read_nmap_xml(xml_text: str, result: ScanResult) -> ScanResult:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        raise ScanError("Nmap returned output that could not be read.") from None
    finished = root.find("runstats/finished")
    if finished is None or finished.get("exit") == "error":
        raise ScanError("Nmap did not finish successfully.")
    host = root.find("host")
    if host is None or host.get("timedout") == "true":
        raise ScanError("Nmap timed out or returned no host results.")

    counts = {"closed": 0, "filtered": 0}
    for group in host.findall("ports/extraports"):
        if group.get("state") in counts:
            counts[group.get("state")] += int(group.get("count", 0))
    for node in host.findall("ports/port"):
        state = node.find("state").get("state")
        if state != "open":
            if state in counts:
                counts[state] += 1
            continue
        number = int(node.get("portid"))
        if not 1 <= number <= 65535:
            raise ValueError("port out of range")
        item = PortResult(port=number, service=guess_service(number))
        service = node.find("service")
        if service is not None:
            item.service = clean_text(service.get("name", item.service))
            # method="table" means Nmap only looked up the port number.
            if service.get("method") == "probed":
                item.source = "nmap"
                item.product = clean_text(service.get("product", ""))
                item.version = clean_text(service.get("version", ""))
                item.cpe = [clean_text(c.text or "") for c in service.findall("cpe")]
        result.open_ports.append(item)
    result.closed, result.filtered = counts["closed"], counts["filtered"]
    return result


def _run_nmap(result: ScanResult, ports: list[int], timeout: float,
              max_rate: float, nmap_path: str = "") -> ScanResult:
    try:
        executable = find_nmap(nmap_path)
    except NmapNotFound as exc:
        raise ScanError(str(exc)) from None
    command = build_nmap_command(executable, result.address, ports, timeout, max_rate)
    try:
        done = subprocess.run(command, capture_output=True, text=True,
                              encoding="utf-8", errors="replace",
                              timeout=timeout + 15, check=False)
    except subprocess.TimeoutExpired:
        raise ScanError("Nmap exceeded the time limit. Scan fewer ports.") from None
    except OSError as exc:
        raise ScanError(f"Nmap could not be started: {exc}") from None
    if done.returncode != 0:
        raise ScanError(f"Nmap failed: {clean_text(done.stderr)}")
    return parse_nmap_xml(done.stdout, result)


def run_network_scan(host: str, *, authorized: bool, profile: str = "quick",
                     custom_ports: str = "", engine: str = "builtin",
                     settings: config.Settings | None = None,
                     progress: Callable[[int, int], None] | None = None,
                     mode: str = LOCAL_LAB,
                     approval: Approval | None = None) -> ScanResult:
    """Authorize, scan and identify services on ONE host.

    Modes other than Local Lab need an `approval` (see modules/authorization.py).
    `progress` is reported by the built-in engine only.
    """
    settings = settings or config.load_settings()
    session = authorize(NETWORK_SCAN, host, authorized=authorized, mode=mode,
                        approval=approval, settings=settings, profile=profile,
                        custom_ports=custom_ports, engine=engine)
    with session:
        plan, limits = session.plan, session.limits
        ports = list(plan.ports)
        log = get_logger("network", settings.log_level)
        log.info("%s scan of %s (%d ports, %s)", engine, plan.address, len(ports), mode)
        result = ScanResult(target=plan.host, address=plan.address, engine=engine,
                            started_at=utc_now(), ports_scanned=len(ports),
                            mode=mode, audit_ref=session.audit_ref)
        if engine == "nmap":
            _run_nmap(result, ports, settings.nmap_timeout,
                      limits.connections_per_second, settings.nmap_path)
        else:
            limiter = shared_limiter(mode, limits.connections_per_second)
            states = scan_ports(plan.address, ports, settings.connect_timeout,
                                limits.workers, progress, limiter)
            values = list(states.values())
            result.closed = values.count("closed")
            result.filtered = values.count("filtered")
            result.errors = values.count("error")
            for port, state in states.items():
                if state == "open":
                    limiter.wait()
                    result.open_ports.append(identify_service(
                        plan.address, port, settings.connect_timeout))
        if result.errors:
            result.warnings.append(
                f"{result.errors} port(s) could not be checked; results are incomplete.")
        if result.filtered == len(ports):
            result.warnings.append("No port replied. The host may be offline or "
                                   "protected by a firewall.")
        result.finished_at = utc_now()
        opened = ",".join(str(p.port) for p in result.open_ports) or "none"
        session.completed(
            f"open ports: {opened}; closed {result.closed}, filtered "
            f"{result.filtered}, errors {result.errors}", result.warnings)
    return result
