"""Client for the official NVD CVE API 2.0.

Only a CPE name, search words or a CVE ID are sent. Scan targets are never sent.
"""
from __future__ import annotations

import re
import threading
import time

import requests

import config
from modules.logger import get_logger

CVE_ID = re.compile(r"CVE-\d{4}-\d{4,19}")
PAGE_SIZE = 2000
CACHE_SECONDS = 3600
CACHE_ENTRIES = 20  # responses can be large
ATTRIBUTION = ("This product uses data from the NVD API but is not endorsed or "
               "certified by the NVD.")
# NVD rolling limits: 5 requests per 30 s without a key, 50 with a key.
_INTERVAL_WITHOUT_KEY = 6.0
_INTERVAL_WITH_KEY = 0.6

_lock = threading.Lock()
_cache: dict[tuple, tuple[float, dict]] = {}
_last_request = float("-inf")


class CveLookupError(RuntimeError):
    """NVD could not be queried or returned something unexpected."""


class NvdClient:
    """Small, rate-limited, caching NVD client."""

    def __init__(self, settings: config.Settings | None = None,
                 session: requests.Session | None = None):
        self.settings = settings or config.load_settings()
        self.session = session or requests.Session()

    def get(self, params: dict[str, str]) -> dict:
        """Run one query and return the decoded JSON."""
        global _last_request
        cache_key = tuple(sorted(params.items()))
        with _lock:
            cached = _cache.get(cache_key)
            if cached and time.monotonic() - cached[0] < CACHE_SECONDS:
                return cached[1]
            key = self.settings.nvd_api_key
            interval = _INTERVAL_WITH_KEY if key else _INTERVAL_WITHOUT_KEY
            time.sleep(max(0.0, _last_request + interval - time.monotonic()))
            headers = {"User-Agent": f"{config.APP_NAME}/{config.APP_VERSION}"}
            if key:
                headers["apiKey"] = key
            get_logger("nvd", self.settings.log_level).info("NVD query: %s", params)
            _last_request = time.monotonic()
            try:
                response = self.session.get(
                    config.NVD_API_URL, params=params, headers=headers,
                    timeout=max(30.0, self.settings.http_timeout),  # NVD can be slow
                    allow_redirects=False)  # never forward the key elsewhere
            except requests.Timeout:
                raise CveLookupError("NVD did not respond in time. Try again later.") from None
            except requests.RequestException as exc:
                get_logger("nvd").warning("NVD request failed: %s", type(exc).__name__)
                raise CveLookupError("Could not connect to NVD. Check your Internet "
                                     "connection.") from None
            if response.status_code in (403, 429):
                raise CveLookupError(
                    "NVD refused the request (often the rate limit, or an invalid "
                    "API key). Wait 30 seconds and try again.")
            if response.status_code == 404:
                raise CveLookupError("NVD rejected the query. Check the CPE or CVE ID, "
                                     "and the API key if one is set.")
            if response.status_code != 200:
                raise CveLookupError(f"NVD returned HTTP {response.status_code}. "
                                     "Try again later.")
            try:
                data = response.json()
                if not isinstance(data.get("vulnerabilities"), list):
                    raise ValueError
            except (ValueError, AttributeError):
                raise CveLookupError("NVD returned an unreadable response.") from None
            _cache.pop(cache_key, None)
            _cache[cache_key] = (time.monotonic(), data)
            while len(_cache) > CACHE_ENTRIES:
                del _cache[next(iter(_cache))]  # oldest first
            return data

    def by_cpe(self, cpe_name: str) -> dict:
        return self.get({"cpeName": cpe_name, "resultsPerPage": str(PAGE_SIZE)})

    def by_keyword(self, words: str) -> dict:
        words = " ".join(words.split())
        if not 3 <= len(words) <= 100:
            raise CveLookupError("Enter between 3 and 100 characters to search.")
        return self.get({"keywordSearch": words, "resultsPerPage": str(PAGE_SIZE)})

    def by_id(self, cve_id: str) -> dict:
        cve_id = cve_id.strip().upper()
        if not CVE_ID.fullmatch(cve_id):
            raise CveLookupError("A CVE ID looks like CVE-2021-44228.")
        return self.get({"cveId": cve_id})
