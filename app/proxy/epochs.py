"""Per-domain revocation generations used for in-flight answer fencing.

Every outbound DNS query records the domain's current epoch.  A revocation
increments the epoch (and purges the cache).  When a UDP reply is ingested, an
answer whose query epoch differs from the current epoch is a *pre-revocation*
old answer arriving late: it must never be returned to a caller and must never
refresh the cache.
"""

from __future__ import annotations

from .validation import normalize_domain


class RevocationRegistry:
    def __init__(self) -> None:
        self._epoch: dict[str, int] = {}

    def epoch(self, domain: str) -> int:
        return self._epoch.get(normalize_domain(domain), 0)

    def revoke(self, domain: str) -> int:
        key = normalize_domain(domain)
        new_epoch = self._epoch.get(key, 0) + 1
        self._epoch[key] = new_epoch
        return new_epoch

    def snapshot(self) -> dict[str, int]:
        return dict(sorted(self._epoch.items()))
