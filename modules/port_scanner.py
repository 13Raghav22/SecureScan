"""TCP connect scanner (a normal full connection, deliberately not stealthy)."""
from __future__ import annotations

import errno
import socket
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable

from modules.rate_limiter import RateLimiter
from modules.service_detection import COMMON_SERVICES

PROFILES: dict[str, list[int]] = {
    "quick": [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 3000,
              3306, 3389, 5432, 8000, 8080, 8443],
    "web": [80, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8180, 8443, 8888],
    "lab": sorted(COMMON_SERVICES),  # includes typical Metasploitable ports
}
_REFUSED = {errno.ECONNREFUSED, 10061}  # 10061 is the Windows code


def parse_ports(spec: str, max_ports: int = 1024) -> list[int]:
    """Parse text such as "22,80,8000-8010" into a sorted list of ports."""
    ports: set[int] = set()
    for part in str(spec).split(","):
        bounds = [b.strip() for b in part.split("-")]
        if len(bounds) > 2 or not all(b.isascii() and b.isdigit() and len(b) <= 5
                                      for b in bounds):
            raise ValueError(f"Invalid port entry: '{part.strip()}'")
        start, end = int(bounds[0]), int(bounds[-1])
        if not 1 <= start <= end <= 65535:
            raise ValueError("Ports must be 1-65535, with ranges in ascending order.")
        ports.update(range(start, end + 1))
        if len(ports) > max_ports:
            raise ValueError(f"Too many ports: the limit is {max_ports}.")
    return sorted(ports)


def check_port(address: str, port: int, timeout: float) -> str:
    """Return "open", "closed", "filtered" (no reply in time) or "error"."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((address, port))
        return "open"
    except socket.timeout:
        return "filtered"
    except OSError as exc:
        return "closed" if exc.errno in _REFUSED else "error"


def scan_ports(address: str, ports: list[int], timeout: float = 1.0,
               workers: int = 50,
               progress: Callable[[int, int], None] | None = None,
               limiter: RateLimiter | None = None) -> dict[int, str]:
    """Check many ports in parallel. `progress(done, total)` is called per port."""
    states: dict[int, str] = {}

    stop = threading.Event()

    def probe(port: int) -> str:
        if limiter:
            limiter.wait()
        return "error" if stop.is_set() else check_port(address, port, timeout)

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        try:
            futures = {pool.submit(probe, p): p for p in ports}
            for future in as_completed(futures):
                states[futures[future]] = future.result()
                if progress:
                    progress(len(states), len(ports))
        except BaseException:  # Ctrl+C or a stopped page: open no new connections
            stop.set()
            pool.shutdown(wait=False, cancel_futures=True)
            raise
    return dict(sorted(states.items()))
