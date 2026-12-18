"""ARTEX-inspired per-host Noise Governor (rate limit, jitter, and 429/503 exponential backoff)."""

from __future__ import annotations

import os
import random
import threading
import time
from dataclasses import dataclass
from urllib.parse import urlparse


@dataclass
class _HostState:
    last_request_at: float = 0.0
    backoff_until: float = 0.0
    consecutive_throttles: int = 0


_PROFILES = {
    "quiet": {"min_interval": 0.65, "jitter": 0.25, "base_backoff": 3.0, "max_backoff": 20.0},
    "balanced": {"min_interval": 0.15, "jitter": 0.08, "base_backoff": 1.5, "max_backoff": 12.0},
    "aggressive": {"min_interval": 0.02, "jitter": 0.01, "base_backoff": 0.8, "max_backoff": 6.0},
}


class NoiseGovernor:
    """Thread-safe per-host HTTP pacing & 429/503 backoff controller."""

    def __init__(self, profile: str | None = None):
        chosen = (profile or os.getenv("NAIWA_NOISE_PROFILE", "balanced") or "balanced").strip().lower()
        if chosen not in _PROFILES:
            chosen = "balanced"
        self.profile = chosen
        cfg = _PROFILES[chosen]
        self.min_interval = cfg["min_interval"]
        self.jitter = cfg["jitter"]
        self.base_backoff = cfg["base_backoff"]
        self.max_backoff = cfg["max_backoff"]
        self._lock = threading.Lock()
        self._hosts: dict[str, _HostState] = {}

    @staticmethod
    def _extract_host(url_or_host: str) -> str:
        s = (url_or_host or "").strip()
        if "://" in s:
            parsed = urlparse(s)
            return (parsed.netloc or parsed.hostname or s).lower()
        return s.split("/", 1)[0].lower()

    def acquire(self, url_or_host: str) -> float:
        """Sleep if needed to respect per-host pacing & active 429/503 backoff. Returns slept seconds."""
        host = self._extract_host(url_or_host)
        if not host:
            return 0.0
        slept = 0.0
        with self._lock:
            st = self._hosts.setdefault(host, _HostState())
            now = time.time()
            target_ts = max(
                st.backoff_until,
                st.last_request_at + self.min_interval + random.uniform(0.0, self.jitter),
            )
            wait = max(0.0, target_ts - now)
            # Reserve slot immediately so concurrent threads serialize cleanly
            st.last_request_at = max(now, target_ts)
        if wait > 0:
            time.sleep(wait)
            slept = wait
        return slept

    def record_status(self, url_or_host: str, status_code: int) -> float:
        """Update backoff state on HTTP 429 / 503 responses. Returns scheduled backoff seconds."""
        host = self._extract_host(url_or_host)
        if not host:
            return 0.0
        with self._lock:
            st = self._hosts.setdefault(host, _HostState())
            if status_code in (429, 503):
                st.consecutive_throttles += 1
                backoff = min(self.max_backoff, self.base_backoff * (2 ** (st.consecutive_throttles - 1)))
                st.backoff_until = max(st.backoff_until, time.time() + backoff)
                return backoff
            st.consecutive_throttles = 0
            return 0.0


# Shared process-wide governor instance
DEFAULT_NOISE_GOVERNOR = NoiseGovernor()
