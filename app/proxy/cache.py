"""TTL cache for A records with the mandated 30-second stale window.

Time is measured with ``time.monotonic()`` so wall-clock changes cannot affect
TTL math.  The resolver only consults ``get_stale`` *after* a per-call DNS
timeout; fresh entries are served directly from ``get_fresh``.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

DEFAULT_STALE_WINDOW_SECONDS = 30.0


@dataclass(frozen=True)
class CacheEntry:
    domain: str
    addresses: tuple[str, ...]
    ttl: int
    fetched_at: float
    expires_at: float

    def age(self, now: float | None = None) -> float:
        return (now if now is not None else time.monotonic()) - self.fetched_at

    def ttl_remaining(self, now: float | None = None) -> float:
        return max(0.0, self.expires_at - (now if now is not None else time.monotonic()))

    def stale_age(self, now: float | None = None) -> float:
        """Seconds since expiry (0 while still fresh)."""
        return max(0.0, (now if now is not None else time.monotonic()) - self.expires_at)


class DnsCache:
    def __init__(self, stale_window_seconds: float = DEFAULT_STALE_WINDOW_SECONDS) -> None:
        self.stale_window = float(stale_window_seconds)
        self._entries: dict[str, CacheEntry] = {}

    def put(
        self,
        domain: str,
        addresses: list[str] | tuple[str, ...],
        ttl: int,
        now: float | None = None,
    ) -> CacheEntry:
        current = now if now is not None else time.monotonic()
        ttl_value = max(0, int(ttl))
        entry = CacheEntry(
            domain=domain,
            addresses=tuple(addresses),
            ttl=ttl_value,
            fetched_at=current,
            expires_at=current + ttl_value,
        )
        self._entries[domain] = entry
        return entry

    def get_fresh(self, domain: str, now: float | None = None) -> CacheEntry | None:
        entry = self._entries.get(domain)
        if entry is None:
            return None
        current = now if now is not None else time.monotonic()
        if current < entry.expires_at:
            return entry
        return None

    def get_stale(self, domain: str, now: float | None = None) -> CacheEntry | None:
        """Return the entry if it expired no more than ``stale_window`` ago."""
        entry = self._entries.get(domain)
        if entry is None:
            return None
        current = now if now is not None else time.monotonic()
        expired_for = current - entry.expires_at
        if 0 <= expired_for <= self.stale_window + 1e-9:
            return entry
        return None

    def get_any(self, domain: str) -> CacheEntry | None:
        return self._entries.get(domain)

    def evict(self, domain: str) -> bool:
        return self._entries.pop(domain, None) is not None

    def clear(self) -> None:
        self._entries.clear()

    def snapshot(self, now: float | None = None) -> list[dict[str, Any]]:
        current = now if now is not None else time.monotonic()
        result: list[dict[str, Any]] = []
        for domain in sorted(self._entries):
            entry = self._entries[domain]
            stale_age = entry.stale_age(current)
            result.append(
                {
                    "domain": domain,
                    "addresses": list(entry.addresses),
                    "ttl": entry.ttl,
                    "age_seconds": round(entry.age(current), 3),
                    "ttl_remaining_seconds": round(entry.ttl_remaining(current), 3),
                    "expired": current >= entry.expires_at,
                    "stale_age_seconds": round(stale_age, 3),
                    "stale_within_window": stale_age <= self.stale_window + 1e-9,
                }
            )
        return result
