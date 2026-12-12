"""Spaces out new connections so a scan stays within its mode's rate limit."""
from __future__ import annotations

import threading
import time


class RateLimiter:
    """At most `per_second` calls to wait() return each second, with no burst."""

    def __init__(self, per_second: float):
        if not per_second > 0:
            raise ValueError("The rate limit must be above zero.")
        self.interval = 1.0 / per_second
        self._next = 0.0
        self._lock = threading.Lock()

    def wait(self) -> None:
        with self._lock:
            now = time.monotonic()
            slot = max(now, self._next)
            self._next = slot + self.interval
        if slot > now:
            time.sleep(slot - now)


_shared: dict[str, RateLimiter] = {}
_shared_lock = threading.Lock()


def shared_limiter(name: str, per_second: float) -> RateLimiter:
    """One limiter per name, so scans running together share the same rate.

    Separate programs (the dashboard and a terminal) do not share it.
    """
    with _shared_lock:
        limiter = _shared.get(name)
        if limiter is None:
            limiter = _shared[name] = RateLimiter(per_second)
        else:
            limiter.interval = RateLimiter(per_second).interval
        return limiter
