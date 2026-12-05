"""Tests for the per-process cap on in-flight UDP DNS transactions.

The real :class:`DnsUdpClient` is used, but no UDP traffic is generated: the
transport is replaced by a recorder and replies are injected through
:meth:`handle_packet`, which is exactly what the datagram protocol calls.
"""

from __future__ import annotations

import asyncio
import time

import pytest
from dnslib import CLASS, QTYPE, DNSHeader, DNSQuestion, DNSRecord, RR, A

from app.proxy.dns_client import (
    CAPACITY_POLICY_BUSY,
    CAPACITY_POLICY_WAIT,
    DnsCapacityError,
    DnsUdpClient,
)


def make_a_response(txid: int, name: str, ips: list[str], ttl: int = 60) -> DNSRecord:
    reply = DNSRecord(DNSHeader(id=txid, qr=1, aa=1))
    reply.add_question(DNSQuestion(name, QTYPE.A, CLASS.IN))
    for ip in ips:
        reply.add_answer(RR(name, QTYPE.A, CLASS.IN, ttl, A(ip)))
    return reply


class TransportRecorder:
    def __init__(self) -> None:
        self.sent: list[tuple[bytes, tuple[str, int]]] = []

    def sendto(self, data: bytes, addr: tuple[str, int]) -> None:
        self.sent.append((data, addr))

    def close(self) -> None:
        pass


def ingested(client: DnsUdpClient) -> list[tuple[str, list[str]]]:
    """Expose the list populated by the client's ingest callback."""
    return client._records  # type: ignore[attr-defined]


async def make_client(max_pending: int, policy: str = CAPACITY_POLICY_WAIT) -> DnsUdpClient:
    records: list[tuple[str, list[str]]] = []

    def on_packet(pending, message):  # type: ignore[no-untyped-def]
        if pending is not None:
            ips = [str(rr.rdata) for rr in message.rr if rr.rtype == QTYPE.A]
            records.append((pending.domain, ips))

    client = DnsUdpClient(
        "127.0.0.1", 1, on_packet, max_pending=max_pending, capacity_policy=policy
    )
    client._transport = TransportRecorder()  # type: ignore[assignment]
    client._records = records  # type: ignore[attr-defined]
    return client


async def test_accounting_initial_state():
    client = await make_client(3)
    snap = client.capacity_snapshot()
    assert snap["max_pending"] == 3
    assert snap["pending"] == 0
    assert snap["policy"] == "wait"
    assert client.stats["dns_slots_reclaimed"] == 0


async def test_reclaims_oldest_timed_out_transaction():
    client = await make_client(2)
    first = await client.acquire("a.local", 0, time.monotonic() + 10)
    second = await client.acquire("b.local", 0, time.monotonic() + 10)
    assert client.pending_count == 2

    client.mark_timed_out(first)
    third = await client.acquire("c.local", 0, time.monotonic() + 10)

    assert client.pending_count == 2
    assert first.slot_reclaimed is True
    assert first.txid not in client._pendings
    assert third.domain == "c.local"
    assert client.stats["dns_slots_reclaimed"] == 1
    # The reclaimed transaction's future was cancelled: no caller may consume it.
    assert first.future.cancelled() or first.future.done()
    # The untouched pending (b.local) is still there.
    assert second.txid in client._pendings
    assert client.capacity_snapshot()["last_reclaimed"]["domain"] == "a.local"


async def test_reclaimed_late_reply_is_dropped():
    client = await make_client(1)
    old = await client.acquire("old.local", 0, time.monotonic() + 10)
    client.mark_timed_out(old)
    new = await client.acquire("new.local", 0, time.monotonic() + 10)

    # Late answer for the reclaimed transaction arrives first.
    client.handle_packet(
        make_a_response(old.txid, "old.local", ["10.0.0.1"]).pack(), ("127.0.0.1", 1)
    )
    assert client.stats["dns_reclaimed_late_drops"] == 1
    assert client._records == []  # ingest callback never invoked
    assert old.future.cancelled()

    # The live transaction still ingests normally.
    client.handle_packet(
        make_a_response(new.txid, "new.local", ["10.0.0.2"]).pack(), ("127.0.0.1", 1)
    )
    assert client._records == [("new.local", ["10.0.0.2"])]
    assert client.pending_count == 0


async def test_unreclaimed_timed_out_reply_still_ingests():
    client = await make_client(4)
    timed_out = await client.acquire("slow.local", 0, time.monotonic() + 10)
    client.mark_timed_out(timed_out)
    # Under capacity -> entry is kept, so the late valid reply is ingested
    # (the resolver's cache refresh then happens in its own ingest callback).
    client.handle_packet(
        make_a_response(timed_out.txid, "slow.local", ["10.0.0.3"]).pack(),
        ("127.0.0.1", 1),
    )
    assert client._records == [("slow.local", ["10.0.0.3"])]
    assert client.stats["dns_reclaimed_late_drops"] == 0


async def test_wait_policy_blocks_until_slot_frees():
    client = await make_client(1)
    first = await client.acquire("hold.local", 0, time.monotonic() + 10)

    acquired: asyncio.Future = asyncio.get_running_loop().create_future()

    async def waiter() -> None:
        second = await client.acquire("queued.local", 0, time.monotonic() + 1.0)
        acquired.set_result(second)

    task = asyncio.create_task(waiter())
    await asyncio.sleep(0.05)
    assert not acquired.done()
    assert client.capacity_snapshot()["slot_waiters"] == 1
    assert client.stats["dns_capacity_waits"] == 1

    client.handle_packet(
        make_a_response(first.txid, "hold.local", ["10.0.0.4"]).pack(), ("127.0.0.1", 1)
    )
    second = await asyncio.wait_for(acquired, 0.5)
    await asyncio.wait_for(task, 0.5)
    assert second.domain == "queued.local"
    assert client.pending_count == 1


async def test_wait_policy_shares_call_deadline():
    """A queued call whose deadline expires while waiting fails, not hangs."""
    client = await make_client(1)
    first = await client.acquire("hold.local", 0, time.monotonic() + 10)
    deadline = time.monotonic() + 0.15
    started = time.monotonic()
    with pytest.raises(DnsCapacityError) as excinfo:
        await client.acquire("never.local", 0, deadline)
    waited = time.monotonic() - started
    assert excinfo.value.policy == CAPACITY_POLICY_WAIT
    assert 0.10 <= waited < 0.5
    assert client.stats["dns_capacity_rejections"] == 1
    assert client.pending_count == 1
    assert first.future.done() is False  # the live transaction was not touched


async def test_busy_policy_fails_immediately_when_all_awaited():
    client = await make_client(1, policy=CAPACITY_POLICY_BUSY)
    first = await client.acquire("hold.local", 0, time.monotonic() + 10)
    started = time.monotonic()
    with pytest.raises(DnsCapacityError) as excinfo:
        await client.acquire("busy.local", 0, time.monotonic() + 10)
    assert time.monotonic() - started < 0.05
    assert excinfo.value.policy == CAPACITY_POLICY_BUSY
    assert client.stats["dns_capacity_rejections"] == 1
    assert first.txid in client._pendings


async def test_busy_policy_still_reclaims_timed_out_first():
    client = await make_client(1, policy=CAPACITY_POLICY_BUSY)
    first = await client.acquire("stale.local", 0, time.monotonic() + 10)
    client.mark_timed_out(first)
    second = await client.acquire("fresh.local", 0, time.monotonic() + 10)
    assert second.domain == "fresh.local"
    assert client.stats["dns_slots_reclaimed"] == 1


async def test_txid_not_reused_while_retired_guard_lives():
    client = await make_client(1)
    first = await client.acquire("old.local", 0, time.monotonic() + 10)
    client.mark_timed_out(first)
    second = await client.acquire("new.local", 0, time.monotonic() + 10)
    assert second.txid != first.txid
    # Simulate the id counter wrapping so the retired id is the next candidate.
    client._txid = (first.txid - 1) & 0xFFFF
    candidate = client._next_txid()
    assert candidate != first.txid
    assert candidate not in client._pendings
    assert candidate not in client._retired
    # Retirement tombstones are pruned after the guard interval.
    client._prune_retired(now=time.monotonic() + 400)
    assert first.txid not in client._retired
