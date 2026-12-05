"""Authoritative zone state for the local UDP DNS server.

The state is owned by a single asyncio event loop (the DNS datagram endpoint,
the FastAPI admin plane and the delay scheduler all run in that loop), so the
mutators below do not need locking.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any


def normalize_name(name: str) -> str:
    """Lower-case a DNS name and drop a single trailing dot / whitespace."""
    if name is None:
        raise ValueError("domain is required")
    out = str(name).strip().strip(".").lower()
    if not out:
        raise ValueError("domain must not be empty")
    return out


@dataclass
class DomainState:
    name: str
    addresses: list[str] = field(default_factory=list)
    ttl: int = 60
    #: Delay (seconds) applied to *every* reply built for this domain.
    delay: float = 0.0
    revoked: bool = False
    updated_at: float = field(default_factory=time.time)


class ZoneState:
    """In-memory authoritative zone plus runtime counters."""

    def __init__(self, default_delay: float = 0.0) -> None:
        self.domains: dict[str, DomainState] = {}
        self.default_delay = max(0.0, float(default_delay))
        self.started_at = time.time()
        self.stats: dict[str, int] = {
            "queries_received": 0,
            "positive_replies_built": 0,
            "nxdomain_replies_built": 0,
            "responses_sent": 0,
            "delayed_scheduled": 0,
            "delayed_in_flight": 0,
        }

    # ------------------------------------------------------------------ admin
    def upsert(
        self,
        name: str,
        addresses: list[str],
        ttl: int = 60,
        delay: float | None = None,
    ) -> DomainState:
        key = normalize_name(name)
        domain = self.domains.get(key)
        if domain is None:
            domain = DomainState(name=key)
            self.domains[key] = domain
        domain.addresses = [str(ip) for ip in addresses]
        domain.ttl = int(ttl)
        if delay is not None:
            domain.delay = max(0.0, float(delay))
        # Re-adding a name clears a previous revocation tombstone.
        domain.revoked = False
        domain.updated_at = time.time()
        return domain

    def revoke(self, name: str) -> DomainState:
        """Revoke a name: drop its A records and install an NXDOMAIN tombstone."""
        key = normalize_name(name)
        domain = self.domains.get(key)
        if domain is None:
            domain = DomainState(name=key, revoked=True)
            self.domains[key] = domain
        domain.addresses = []
        domain.revoked = True
        domain.updated_at = time.time()
        return domain

    def delete(self, name: str) -> bool:
        return self.domains.pop(normalize_name(name), None) is not None

    def set_delay(self, domain: str | None, seconds: float) -> dict[str, Any]:
        seconds = max(0.0, float(seconds))
        if domain is None or str(domain).strip() == "":
            self.default_delay = seconds
            return {"scope": "global", "delay_seconds": seconds}
        key = normalize_name(domain)
        item = self.domains.setdefault(key, DomainState(name=key))
        item.delay = seconds
        item.updated_at = time.time()
        return {"scope": key, "delay_seconds": seconds}

    def delay_for(self, name: str) -> float:
        item = self.domains.get(normalize_name(name))
        if item is not None and item.delay > 0:
            return item.delay
        return self.default_delay

    def lookup(self, name: str) -> DomainState | None:
        return self.domains.get(normalize_name(name))

    def reset(self) -> None:
        self.domains.clear()
        self.default_delay = 0.0
        for key in self.stats:
            self.stats[key] = 0
        self.started_at = time.time()

    def snapshot(self) -> dict[str, Any]:
        return {
            "service": "auth-dns",
            "default_delay_seconds": self.default_delay,
            "uptime_seconds": round(time.time() - self.started_at, 3),
            "domains": [
                {
                    "name": item.name,
                    "addresses": list(item.addresses),
                    "ttl": item.ttl,
                    "delay_seconds": item.delay,
                    "revoked": item.revoked,
                    "updated_at": item.updated_at,
                }
                for item in sorted(self.domains.values(), key=lambda d: d.name)
            ],
            "stats": dict(self.stats),
        }
