"""Query orchestration: cache policy + per-call timeout + revocation fencing.

Semantics implemented here (see README for the requirement mapping):

1. Fresh cache (``now < fetched_at + ttl``) answers immediately as
   ``source="cache"`` — no DNS traffic and no in-flight slot is consumed.
2. Otherwise an A query is sent to the local authoritative UDP server.
3. Each HTTP call has its own ``timeout`` and its own ``wait_for`` timer;
   concurrent calls therefore time out independently even though they share one
   socket, cache and reader task.
4. Only after *this call* times out may an entry whose TTL expired at most
   ``stale_window`` (default 30s) ago be returned, as
   ``source="stale_fallback"``.
5. The UDP reader ingests every reply independently of the calling waiter.  A
   valid late answer still refreshes the cache after the call timed out.
6. NXDOMAIN evicts all cached addresses for the name.
7. Revocation bumps a per-domain epoch.  A reply belonging to a query sent
   before that epoch change is a pre-revocation old answer: it is dropped in the
   reader (never cached) and, if the caller is still waiting, surfaced as
   ``result="revoked"`` rather than as addresses.
8. The per-process count of registered UDP transactions is capped.  Waiting
   for a slot and waiting for the reply share the same per-call deadline.  A
   timed-out transaction may be reclaimed by a new query; only *reclaimed*
   late replies are discarded (see :mod:`app.proxy.dns_client`).
"""

from __future__ import annotations

import asyncio
import dataclasses
import ipaddress
import logging
import time
from dataclasses import dataclass, field

from dnslib import CLASS, QTYPE, DNSRecord

from .cache import DnsCache
from .dns_client import (
    CAPACITY_POLICY_BUSY,
    CAPACITY_POLICY_WAIT,
    CAPACITY_POLICIES,
    DEFAULT_MAX_PENDING,
    DnsCapacityError,
    DnsUdpClient,
    PendingQuery,
)
from .epochs import RevocationRegistry
from .validation import normalize_domain

logger = logging.getLogger("print-proxy.resolver")

SOURCE_AUTHORITATIVE = "authoritative"
SOURCE_CACHE = "cache"
SOURCE_STALE_FALLBACK = "stale_fallback"

RESULT_OK = "ok"
RESULT_NXDOMAIN = "nxdomain"
RESULT_TIMEOUT = "timeout"
RESULT_REVOKED = "revoked"
RESULT_BUSY = "busy"
RESULT_ERROR = "error"


@dataclass
class DnsIngestResult:
    kind: str  # "a" | "nxdomain" | "fenced" | "empty" | "rcode_error"
    addresses: list[str] = field(default_factory=list)
    ttl: int | None = None
    rcode: int | None = None


@dataclass
class QueryOutcome:
    domain: str
    result: str
    source: str | None
    answers: list[str]
    reason: str | None
    message: str | None
    timeout_seconds: float
    elapsed_seconds: float
    ttl: int | None = None
    ttl_remaining_seconds: float | None = None
    age_seconds: float | None = None
    stale_age_seconds: float | None = None
    epoch: int = 0

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


class Resolver:
    def __init__(
        self,
        dns_host: str,
        dns_port: int,
        stale_window_seconds: float = 30.0,
        max_pending_dns: int = DEFAULT_MAX_PENDING,
        capacity_policy: str = CAPACITY_POLICY_WAIT,
    ) -> None:
        self.dns_host = dns_host
        self.dns_port = int(dns_port)
        self.cache = DnsCache(stale_window_seconds=stale_window_seconds)
        self.epochs = RevocationRegistry()
        policy = str(capacity_policy).strip().lower()
        if policy not in CAPACITY_POLICIES:
            logger.warning("unknown DNS capacity policy %r; using %r",
                           capacity_policy, CAPACITY_POLICY_WAIT)
            policy = CAPACITY_POLICY_WAIT
        self.max_pending_dns = int(max_pending_dns)
        if self.max_pending_dns < 1:
            raise ValueError("max_pending_dns must be >= 1")
        self.capacity_policy = policy
        self.stats: dict[str, int] = {
            "http_queries": 0,
            "cache_hits": 0,
            "authoritative_answers": 0,
            "stale_fallbacks": 0,
            "call_timeouts": 0,
            "nxdomains": 0,
            "fenced_while_waiting": 0,
            "fenced_drops": 0,
            "late_cache_refreshes": 0,
            "dns_errors": 0,
            "capacity_busy": 0,
        }
        self._client = DnsUdpClient(
            server_host=dns_host,
            server_port=dns_port,
            on_packet=self._ingest,
            max_pending=self.max_pending_dns,
            capacity_policy=self.capacity_policy,
        )

    async def start(self) -> None:
        await self._client.start()

    async def aclose(self) -> None:
        await self._client.aclose()

    # ------------------------------------------------------------ revocation
    def revoke_domain(self, domain: str) -> int:
        """Confirm revocation locally: bump fence epoch and purge the cache."""
        key = normalize_domain(domain)
        epoch = self.epochs.revoke(key)
        self.cache.evict(key)
        logger.warning("revocation confirmed for %s -> epoch %s; cache purged", key, epoch)
        return epoch

    def stats_snapshot(self) -> dict:
        return {
            "stats": dict(self.stats),
            "pending_dns_queries": self._client.pending_count,
            "dns_capacity": self._client.capacity_snapshot(),
            "stale_window_seconds": self.cache.stale_window,
        }

    # ------------------------------------------------------------ main entry
    async def query(
        self, domain: str, timeout: float, refresh: bool = False
    ) -> QueryOutcome:
        name = normalize_domain(domain)
        timeout = float(timeout)
        started = time.monotonic()
        self.stats["http_queries"] += 1

        def elapsed() -> float:
            return round(time.monotonic() - started, 4)

        # 1) Fresh cache -> immediate cache hit, no upstream traffic.
        if not refresh:
            fresh = self.cache.get_fresh(name, now=started)
            if fresh is not None:
                self.stats["cache_hits"] += 1
                return QueryOutcome(
                    domain=name,
                    result=RESULT_OK,
                    source=SOURCE_CACHE,
                    answers=list(fresh.addresses),
                    reason=None,
                    message="缓存未过 TTL，直接答复",
                    timeout_seconds=timeout,
                    elapsed_seconds=elapsed(),
                    ttl=fresh.ttl,
                    ttl_remaining_seconds=round(fresh.ttl_remaining(started), 3),
                    age_seconds=round(fresh.age(started), 3),
                    epoch=self.epochs.epoch(name),
                )

        # 2) Cache miss / expired / forced refresh -> ask the authoritative end.
        #    Slot acquisition and the reply wait share this call's deadline.
        deadline = started + timeout
        epoch_at_send = self.epochs.epoch(name)
        try:
            pending = await self._client.acquire(name, epoch_at_send, deadline)
        except DnsCapacityError as exc:
            if exc.policy == CAPACITY_POLICY_BUSY:
                self.stats["capacity_busy"] += 1
                logger.warning(
                    "%s rejected: all %s in-flight DNS slots are still awaited (%s)",
                    name, self.max_pending_dns, exc,
                )
                return QueryOutcome(
                    domain=name,
                    result=RESULT_BUSY,
                    source=None,
                    answers=[],
                    reason="dns_capacity_exhausted",
                    message=(
                        f"代理 UDP 在途事务已达上限 {self.max_pending_dns}，且每一笔仍有"
                        "调用在等待；立即返回繁忙，请稍后重试"
                    ),
                    timeout_seconds=timeout,
                    elapsed_seconds=elapsed(),
                    epoch=self.epochs.epoch(name),
                )
            # Wait-for-slot policy: the call's deadline expired while queuing.
            self.stats["call_timeouts"] += 1
            logger.warning(
                "%s call deadline expired after %.3fs while waiting for a DNS slot "
                "(table full at %s, all awaited)",
                name, exc.waited_seconds, self.max_pending_dns,
            )
            return self._timeout_outcome(
                name,
                timeout,
                elapsed,
                reason="dns_capacity_timeout",
                note=(
                    f"在途事务已满（上限 {self.max_pending_dns}）且排队未在期限内拿到名额，"
                    "本次查询期限已到；"
                ),
            )

        remaining = max(0.0, deadline - time.monotonic())
        try:
            # shield: a timeout cancels only this wait, not the pending future,
            # so the reader can still process the late reply below.
            await asyncio.wait_for(asyncio.shield(pending.future), remaining)
        except TimeoutError:
            # Per-call timeout reached.  Only NOW may the stale window be used.
            self._client.mark_timed_out(pending)
            self.stats["call_timeouts"] += 1
            logger.info(
                "%s call timed out after %.2fs (%.3fs of the deadline was spent "
                "in the reply wait); its transaction stays reclaimable",
                name, timeout, round(time.monotonic() - deadline, 3),
            )
            return self._timeout_outcome(
                name,
                timeout,
                elapsed,
                reason="dns_timeout",
                note=f"权威端在 {timeout:.2f}s 内未应答，",
            )

        ingest = pending.future.result()  # set by _ingest
        return self._build_success_outcome(name, timeout, elapsed, ingest, epoch_at_send)

    def _timeout_outcome(
        self,
        name: str,
        timeout: float,
        elapsed,
        *,
        reason: str,
        note: str,
    ) -> QueryOutcome:
        """Apply the stale-fallback rule after *this call's* deadline expired."""
        stale = self.cache.get_stale(name, now=time.monotonic())
        if stale is not None:
            self.stats["stale_fallbacks"] += 1
            stale_age = round(stale.stale_age(), 3)
            logger.info(
                "%s call timed out after %.2fs; stale fallback age=%.3fs (window=%.0f)",
                name, timeout, stale_age, self.cache.stale_window,
            )
            return QueryOutcome(
                domain=name,
                result=RESULT_OK,
                source=SOURCE_STALE_FALLBACK,
                answers=list(stale.addresses),
                reason="stale_after_timeout",
                message=(
                    f"{note}使用过期 {stale_age:.1f}s（≤ {self.cache.stale_window:.0f}s）"
                    "的缓存地址"
                ),
                timeout_seconds=timeout,
                elapsed_seconds=elapsed(),
                ttl=stale.ttl,
                ttl_remaining_seconds=0.0,
                age_seconds=round(stale.age(), 3),
                stale_age_seconds=stale_age,
                epoch=self.epochs.epoch(name),
            )
        return QueryOutcome(
            domain=name,
            result=RESULT_TIMEOUT,
            source=None,
            answers=[],
            reason=reason,
            message=(
                f"{note}且没有过期不超过 {self.cache.stale_window:.0f}s 的缓存地址可回退"
            ),
            timeout_seconds=timeout,
            elapsed_seconds=elapsed(),
            epoch=self.epochs.epoch(name),
        )

    # ------------------------------------------------------------ reply ingest
    def _ingest(self, pending: PendingQuery | None, message: DNSRecord) -> None:
        """Called by the UDP reader for every parsed reply (any time)."""
        if pending is None:
            return
        qname = pending.domain
        if message.questions:
            qname = str(message.questions[0].qname).rstrip(".").lower()

        rcode = int(message.header.rcode)

        if rcode == 3:  # NXDOMAIN -> purge cached addresses immediately
            self.cache.evict(qname)
            self.stats["nxdomains"] += 1
            logger.info("NXDOMAIN for %s (txid=%#06x); cache purged", qname, pending.txid)
            if not pending.future.done():
                pending.future.set_result(DnsIngestResult(kind="nxdomain"))
            return

        if rcode != 0:
            self.stats["dns_errors"] += 1
            logger.warning("DNS rcode=%s for %s (txid=%#06x)", rcode, qname, pending.txid)
            if not pending.future.done():
                pending.future.set_result(DnsIngestResult(kind="rcode_error", rcode=rcode))
            return

        addresses, ttl = _extract_a(message)
        if not addresses:
            if not pending.future.done():
                pending.future.set_result(DnsIngestResult(kind="empty"))
            return

        # Revocation fence: a reply to a query sent under an older epoch is an
        # old address from before revocation confirmation -> discard entirely.
        current_epoch = self.epochs.epoch(qname)
        if pending.epoch != current_epoch:
            self.stats["fenced_drops"] += 1
            logger.warning(
                "FENCE drop late old answer for %s txid=%#06x: query epoch=%s != "
                "current epoch=%s (revoked before reply arrived)",
                qname, pending.txid, pending.epoch, current_epoch,
            )
            if not pending.future.done():
                pending.future.set_result(DnsIngestResult(kind="fenced"))
            return

        # Current-generation valid answer: refresh cache even if the caller
        # already timed out (the pending future is still alive via shield).
        self.cache.put(qname, addresses, ttl)
        if pending.timed_out:
            self.stats["late_cache_refreshes"] += 1
            logger.info(
                "late valid answer for %s refreshed cache after caller timeout "
                "(txid=%#06x, %s ttl=%s)",
                qname, pending.txid, addresses, ttl,
            )
        else:
            logger.debug("cached authoritative answer for %s: %s ttl=%s", qname, addresses, ttl)

        if not pending.future.done():
            pending.future.set_result(
                DnsIngestResult(kind="a", addresses=addresses, ttl=ttl)
            )

    # ------------------------------------------------------------ outcome map
    def _build_success_outcome(
        self,
        name: str,
        timeout: float,
        elapsed,
        ingest: DnsIngestResult,
        epoch_at_send: int,
    ) -> QueryOutcome:
        if ingest.kind == "a":
            self.stats["authoritative_answers"] += 1
            entry = self.cache.get_any(name)
            remaining = round(entry.ttl_remaining(), 3) if entry is not None else float(ingest.ttl or 0)
            return QueryOutcome(
                domain=name,
                result=RESULT_OK,
                source=SOURCE_AUTHORITATIVE,
                answers=list(ingest.addresses),
                reason=None,
                message="权威端应答",
                timeout_seconds=timeout,
                elapsed_seconds=elapsed(),
                ttl=ingest.ttl,
                ttl_remaining_seconds=remaining,
                age_seconds=0.0,
                epoch=epoch_at_send,
            )

        if ingest.kind == "nxdomain":
            return QueryOutcome(
                domain=name,
                result=RESULT_NXDOMAIN,
                source=SOURCE_AUTHORITATIVE,
                answers=[],
                reason="nxdomain",
                message=f"权威端返回 NXDOMAIN：{name} 已撤销或不存在，缓存地址已清除",
                timeout_seconds=timeout,
                elapsed_seconds=elapsed(),
                epoch=self.epochs.epoch(name),
            )

        if ingest.kind == "fenced":
            self.stats["fenced_while_waiting"] += 1
            return QueryOutcome(
                domain=name,
                result=RESULT_REVOKED,
                source=None,
                answers=[],
                reason="domain_revoked",
                message=(
                    f"等待期间 {name} 被撤销（撤名确认晚于查询发出）；晚到的旧地址已被围栏丢弃，"
                    "不予返回也不写入缓存"
                ),
                timeout_seconds=timeout,
                elapsed_seconds=elapsed(),
                epoch=self.epochs.epoch(name),
            )

        if ingest.kind == "empty":
            self.stats["dns_errors"] += 1
            return QueryOutcome(
                domain=name,
                result=RESULT_ERROR,
                source=SOURCE_AUTHORITATIVE,
                answers=[],
                reason="no_a_record",
                message="权威端 NOERROR 但没有 A 记录",
                timeout_seconds=timeout,
                elapsed_seconds=elapsed(),
                epoch=epoch_at_send,
            )

        self.stats["dns_errors"] += 1
        return QueryOutcome(
            domain=name,
            result=RESULT_ERROR,
            source=SOURCE_AUTHORITATIVE,
            answers=[],
            reason=f"dns_rcode_{ingest.rcode}",
            message=f"权威端返回错误 rcode={ingest.rcode}",
            timeout_seconds=timeout,
            elapsed_seconds=elapsed(),
            epoch=epoch_at_send,
        )


def _extract_a(message: DNSRecord) -> tuple[list[str], int]:
    addresses: list[str] = []
    ttls: list[int] = []
    seen: set[str] = set()
    for rr in message.rr:
        if rr.rtype != QTYPE.A or rr.rclass != CLASS.IN:
            continue
        ip = str(rr.rdata)
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        if ip in seen:
            continue
        seen.add(ip)
        addresses.append(ip)
        ttls.append(int(rr.ttl))
    # The cache lifetime is bounded by the shortest TTL in the answer set.
    return addresses, min(ttls) if ttls else 0
