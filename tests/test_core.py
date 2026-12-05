"""Fast deterministic unit tests for cache boundaries and revocation fencing."""

from __future__ import annotations

import asyncio
import random
import time

import pytest
from dnslib import CLASS, QTYPE, DNSHeader, DNSQuestion, DNSRecord, RR, A

from app.proxy.cache import DnsCache
from app.proxy.dns_client import PendingQuery
from app.proxy.resolver import Resolver


# --------------------------------------------------------------------------- cache
def test_fresh_cache_within_ttl():
    cache = DnsCache(stale_window_seconds=30)
    cache.put("a.local", ["1.1.1.1"], ttl=10, now=1000.0)
    assert cache.get_fresh("a.local", now=1009.9) is not None
    assert cache.get_fresh("a.local", now=1010.0) is None  # expiry is exclusive


def test_stale_window_boundary_30_seconds():
    cache = DnsCache(stale_window_seconds=30)
    cache.put("a.local", ["1.1.1.1"], ttl=10, now=1000.0)  # expires at 1010
    # 29.99s past expiry -> still usable
    assert cache.get_stale("a.local", now=1039.99) is not None
    # exactly 30s -> included by the <= rule
    assert cache.get_stale("a.local", now=1040.0) is not None
    # 30.01s -> rejected
    assert cache.get_stale("a.local", now=1040.01) is None
    # fresh entry is not "stale"
    assert cache.get_stale("a.local", now=1005.0) is None


def test_evict_and_snapshot():
    cache = DnsCache()
    cache.put("a.local", ["1.1.1.1", "2.2.2.2"], ttl=60, now=0.0)
    assert cache.evict("a.local") is True
    assert cache.evict("a.local") is False
    assert cache.snapshot() == []


# --------------------------------------------------------------------------- helpers
def make_a_response(txid: int, name: str, ips: list[str], ttl: int = 60,
                    rcode: int = 0) -> DNSRecord:
    reply = DNSRecord(DNSHeader(id=txid, qr=1, aa=1, rcode=rcode))
    reply.add_question(DNSQuestion(name, QTYPE.A, CLASS.IN))
    if rcode == 0:
        for ip in ips:
            reply.add_answer(RR(name, QTYPE.A, CLASS.IN, ttl, A(ip)))
    return reply


def make_nx_response(txid: int, name: str) -> DNSRecord:
    return make_a_response(txid, name, [], rcode=3)


class FakeClient:
    """Minimal stand-in for DnsUdpClient that hands out real PendingQuery."""

    def __init__(self) -> None:
        self.submitted: list[PendingQuery] = []
        self.stats: dict[str, int] = {}

    def submit(self, domain: str, epoch: int) -> PendingQuery:
        loop = asyncio.get_running_loop()
        pending = PendingQuery(
            txid=random.randint(1, 0xFFFF),
            domain=domain,
            epoch=epoch,
            future=loop.create_future(),
            sent_at=time.monotonic(),
        )
        self.submitted.append(pending)
        return pending

    async def acquire(self, domain: str, epoch: int, deadline: float) -> PendingQuery:
        return self.submit(domain, epoch)

    def mark_timed_out(self, pending: PendingQuery) -> None:
        pending.timed_out = True


@pytest.fixture
def resolver() -> Resolver:
    r = Resolver("127.0.0.1", 1)  # socket never started; client replaced below
    r._client = FakeClient()  # type: ignore[assignment]
    return r


# --------------------------------------------------------------------------- fencing
async def test_fenced_answer_while_caller_waiting_returns_revoked(resolver: Resolver):
    task = asyncio.create_task(resolver.query("revoke-now.local", timeout=2.0))
    await asyncio.sleep(0)  # let the task submit
    pending = resolver._client.submitted[0]  # type: ignore[attr-defined]
    assert pending.epoch == 0

    epoch = resolver.revoke_domain("revoke-now.local")
    assert epoch == 1

    resolver._ingest(
        pending,
        make_a_response(pending.txid, "revoke-now.local", ["10.0.0.1"]),
    )
    outcome = await task
    assert outcome.result == "revoked"
    assert outcome.reason == "domain_revoked"
    assert outcome.answers == []
    assert resolver.cache.get_any("revoke-now.local") is None
    assert resolver.stats["fenced_drops"] == 1
    assert resolver.stats["fenced_while_waiting"] == 1


async def test_fenced_late_answer_after_timeout_is_not_cached(resolver: Resolver):
    outcome = await resolver.query("late-old.local", timeout=0.05)
    assert outcome.result == "timeout"
    assert outcome.answers == []
    pending = resolver._client.submitted[0]  # type: ignore[attr-defined]
    assert pending.timed_out is True

    resolver.revoke_domain("late-old.local")
    resolver._ingest(
        pending,
        make_a_response(pending.txid, "late-old.local", ["10.0.0.2"]),
    )
    assert resolver.cache.get_any("late-old.local") is None
    assert resolver.stats["fenced_drops"] == 1
    # The abandoned waiter path must not count as a returned revocation.
    assert resolver.stats["fenced_while_waiting"] == 0


async def test_valid_late_answer_after_timeout_refreshes_cache(resolver: Resolver):
    outcome = await resolver.query("late-good.local", timeout=0.05)
    assert outcome.result == "timeout"
    pending = resolver._client.submitted[0]  # type: ignore[attr-defined]

    resolver._ingest(
        pending,
        make_a_response(pending.txid, "late-good.local", ["10.0.0.3"], ttl=10),
    )
    entry = resolver.cache.get_fresh("late-good.local")
    assert entry is not None and entry.addresses == ("10.0.0.3",)
    assert resolver.stats["late_cache_refreshes"] == 1
    assert resolver.stats["authoritative_answers"] == 0  # caller had timed out


async def test_nxdomain_evicts_cached_addresses(resolver: Resolver):
    resolver.cache.put("gone.local", ["10.0.0.9"], ttl=60)
    pending = resolver._client.submit("gone.local", 0)  # type: ignore[attr-defined]
    resolver._ingest(pending, make_nx_response(pending.txid, "gone.local"))
    assert resolver.cache.get_any("gone.local") is None
    assert pending.future.result().kind == "nxdomain"


async def test_fresh_cache_short_circuits_dns(resolver: Resolver):
    resolver.cache.put("hit.local", ["10.0.0.10"], ttl=60)
    outcome = await resolver.query("hit.local", timeout=1.0)
    assert outcome.source == "cache"
    assert outcome.answers == ["10.0.0.10"]
    assert resolver._client.submitted == []  # type: ignore[attr-defined]
    assert resolver.stats["cache_hits"] == 1


async def test_stale_fallback_only_after_timeout(resolver: Resolver):
    # Entry expired 5s ago -> within the 30s window.
    resolver.cache.put("stale.local", ["10.0.0.11"], ttl=10, now=0.0)
    # Force expiry by using a cache whose clock we control through get_stale?
    # The resolver calls time.monotonic internally; instead age the entry.
    entry = resolver.cache.get_any("stale.local")
    assert entry is not None
    # Rewrite with a fetched_at far in the past via a fresh put on a custom clock
    # is not possible inside Resolver; simulate by direct attribute replacement.
    object.__setattr__(entry, "fetched_at", time.monotonic() - 15)
    object.__setattr__(entry, "expires_at", time.monotonic() - 5)

    outcome = await resolver.query("stale.local", timeout=0.05)
    # The DNS query is submitted and times out; stale entry is then usable.
    assert outcome.result == "ok"
    assert outcome.source == "stale_fallback"
    assert outcome.answers == ["10.0.0.11"]
    assert 0 < outcome.stale_age_seconds <= 30
