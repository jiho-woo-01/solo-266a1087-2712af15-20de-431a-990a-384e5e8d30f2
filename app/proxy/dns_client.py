"""Asyncio UDP DNS client for the proxy resolver.

A single UDP socket and a single datagram reader dispatch replies by DNS
transaction ID.  Each query owns a :class:`PendingQuery` with its own future.
Callers wait with ``asyncio.wait_for(asyncio.shield(pending.future), timeout)``
so that a per-call timeout only abandons the *wait*: the pending entry stays
registered and the reader still ingests the late reply (cache refresh or
revocation fencing) when it eventually arrives.

Capacity control
----------------
The number of simultaneously registered UDP transactions is capped per process
(``MAX_PENDING_DNS_TRANSACTIONS``).  Cache hits never acquire a slot.  When a
new query needs upstream traffic and the table is full:

* a transaction whose caller has already timed out is reclaimed (removed from
  the table) to make room.  Its late reply is dropped and cannot refresh the
  cache; a terminal tombstone keeps its transaction id from being reused while
  an old reply could still be on the wire.
* if every transaction still has a waiting caller, the policy decides:
  ``wait`` (default) queues for a slot until the *same* per-call deadline, or
  ``busy`` fails immediately with :class:`DnsCapacityError`.
* transactions that are not reclaimed keep the original behaviour: their valid
  late replies still refresh the cache after the caller timed out.
"""

from __future__ import annotations

import asyncio
import logging
import random
import time
from collections import deque
from dataclasses import dataclass
from typing import Awaitable, Callable

from dnslib import CLASS, QTYPE, DNSHeader, DNSQuestion, DNSRecord

logger = logging.getLogger("print-proxy.dns-client")

#: How long a pending transaction may linger without any reply before the
#: janitor drops it (well beyond the API's max call timeout of 30s).
PENDING_MAX_AGE_SECONDS = 120.0
JANITOR_INTERVAL_SECONDS = 10.0

#: A retired (reclaimed or expired) transaction id must not be reused while its
#: old reply could still arrive.  The authoritative server accepts configured
#: delays up to 300s, so keep tombstones comfortably beyond that.
RETIRED_TXID_GUARD_SECONDS = 360.0

#: Default per-process cap on simultaneously in-flight UDP transactions.
DEFAULT_MAX_PENDING = 64

CAPACITY_POLICY_WAIT = "wait"
CAPACITY_POLICY_BUSY = "busy"
CAPACITY_POLICIES = (CAPACITY_POLICY_WAIT, CAPACITY_POLICY_BUSY)


class DnsCapacityError(Exception):
    """No UDP transaction slot became available for this call.

    ``policy="wait"`` means the caller queued until its own deadline expired;
    ``policy="busy"`` means the full-table policy returned busy immediately.
    """

    def __init__(self, *, max_pending: int, waited_seconds: float, policy: str) -> None:
        self.max_pending = int(max_pending)
        self.waited_seconds = float(waited_seconds)
        self.policy = policy
        super().__init__(
            f"DNS in-flight capacity {self.max_pending} exhausted "
            f"(policy={policy}, waited={self.waited_seconds:.3f}s)"
        )


@dataclass
class PendingQuery:
    txid: int
    domain: str
    #: Revocation epoch of the domain at send time (fencing token).
    epoch: int
    future: asyncio.Future
    sent_at: float
    #: Set by the resolver when the calling HTTP request hit its own timeout.
    timed_out: bool = False
    #: Set when this entry was removed to make room for another query.
    slot_reclaimed: bool = False


PacketHandler = Callable[[PendingQuery | None, DNSRecord], Awaitable[None] | None]


class DnsUdpClient:
    def __init__(
        self,
        server_host: str,
        server_port: int,
        on_packet: PacketHandler,
        bind_host: str = "0.0.0.0",
        max_pending: int = DEFAULT_MAX_PENDING,
        capacity_policy: str = CAPACITY_POLICY_WAIT,
    ) -> None:
        self.server_host = server_host
        self.server_port = int(server_port)
        self._on_packet = on_packet
        self._bind_host = bind_host
        self.max_pending = int(max_pending)
        if self.max_pending < 1:
            raise ValueError("max_pending must be >= 1")
        policy = str(capacity_policy).strip().lower()
        if policy not in CAPACITY_POLICIES:
            logger.warning("unknown DNS capacity policy %r; using %r",
                           capacity_policy, CAPACITY_POLICY_WAIT)
            policy = CAPACITY_POLICY_WAIT
        self.capacity_policy = policy

        self._transport: asyncio.DatagramTransport | None = None
        self._pendings: dict[int, PendingQuery] = {}
        #: txid -> (retired_at, reason); reason is "reclaimed" or "expired".
        self._retired: dict[int, tuple[float, str]] = {}
        #: Futures waiting for a capacity slot (single event loop, no locking).
        self._slot_waiters: deque[asyncio.Future] = deque()
        self._txid = random.randint(0, 0xFFFF)
        self._janitor_task: asyncio.Task | None = None
        self._closed = False
        self._last_reclaimed: dict | None = None
        self.stats: dict[str, int] = {
            "dns_slots_reclaimed": 0,
            "dns_reclaimed_late_drops": 0,
            "dns_expired_late_drops": 0,
            "dns_capacity_waits": 0,
            "dns_capacity_rejections": 0,
        }

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        self._transport, _protocol = await loop.create_datagram_endpoint(
            lambda: _ClientProtocol(self),
            local_addr=(self._bind_host, 0),
        )
        sock = self._transport.get_extra_info("socket")
        logger.info(
            "DNS client socket bound on %s; upstream authoritative %s:%s; "
            "max in-flight transactions=%s policy=%s",
            sock.getsockname() if sock else "?",
            self.server_host,
            self.server_port,
            self.max_pending,
            self.capacity_policy,
        )
        self._janitor_task = asyncio.create_task(self._janitor_loop(), name="dns-pending-janitor")

    async def aclose(self) -> None:
        self._closed = True
        if self._janitor_task is not None:
            self._janitor_task.cancel()
            try:
                await self._janitor_task
            except (asyncio.CancelledError, Exception):
                pass
        if self._transport is not None:
            self._transport.close()
            self._transport = None
        for waiter in list(self._slot_waiters):
            if not waiter.done():
                waiter.cancel()
        self._slot_waiters.clear()
        for pending in list(self._pendings.values()):
            if not pending.future.done():
                pending.future.cancel()
        self._pendings.clear()
        self._retired.clear()

    @property
    def pending_count(self) -> int:
        return len(self._pendings)

    def capacity_snapshot(self) -> dict:
        return {
            "max_pending": self.max_pending,
            "pending": self.pending_count,
            "policy": self.capacity_policy,
            "slot_waiters": len(self._slot_waiters),
            "counters": dict(self.stats),
            "last_reclaimed": dict(self._last_reclaimed) if self._last_reclaimed else None,
        }

    # ---------------------------------------------------------------- sending
    def submit(self, domain: str, epoch: int) -> PendingQuery:
        """Build and send an A query; register the pending transaction.

        This unchecked helper is kept for direct/low-level use.  The resolver
        goes through :meth:`acquire`, which enforces the capacity limit.
        """
        if self._transport is None:
            raise RuntimeError("DnsUdpClient is not started")
        return self._create_pending(domain, epoch)

    async def acquire(self, domain: str, epoch: int, deadline: float) -> PendingQuery:
        """Register and send a query, respecting the in-flight cap.

        ``deadline`` is the monotonic deadline of the whole calling query.  A
        capacity wait therefore shares its budget with the subsequent reply
        wait.  Raises :class:`DnsCapacityError` if no slot is obtained in time.
        """
        if self._transport is None:
            raise RuntimeError("DnsUdpClient is not started")
        loop = asyncio.get_running_loop()
        wait_started: float | None = None

        while True:
            # Allocate first: a slot may have freed while we were queued.
            pending = self._try_allocate(domain, epoch)
            if pending is not None:
                return pending

            if wait_started is None and self.capacity_policy == CAPACITY_POLICY_BUSY:
                self.stats["dns_capacity_rejections"] += 1
                raise DnsCapacityError(
                    max_pending=self.max_pending,
                    waited_seconds=0.0,
                    policy=CAPACITY_POLICY_BUSY,
                )

            now = time.monotonic()
            remaining = deadline - now
            if remaining <= 0:
                self.stats["dns_capacity_rejections"] += 1
                raise DnsCapacityError(
                    max_pending=self.max_pending,
                    waited_seconds=(
                        round(now - wait_started, 4)
                        if wait_started is not None else 0.0
                    ),
                    policy=CAPACITY_POLICY_WAIT,
                )

            if wait_started is None:
                wait_started = now
                self.stats["dns_capacity_waits"] += 1
                logger.info(
                    "DNS in-flight table full (%s/%s); %s waits up to %.3fs for a slot",
                    len(self._pendings), self.max_pending, domain, remaining,
                )

            waiter: asyncio.Future = loop.create_future()
            self._slot_waiters.append(waiter)
            try:
                await asyncio.wait_for(waiter, remaining)
            except TimeoutError:
                self._discard_waiter(waiter)
                continue
            except asyncio.CancelledError:
                self._discard_waiter(waiter)
                raise
            # Woken because a slot may now exist; loop re-checks under the
            # single-threaded event loop.

    def _try_allocate(self, domain: str, epoch: int) -> PendingQuery | None:
        """Allocate a slot, reclaiming one timed-out transaction if needed."""
        if len(self._pendings) >= self.max_pending:
            victims = [
                pending
                for pending in self._pendings.values()
                if pending.timed_out and not pending.slot_reclaimed
            ]
            if not victims:
                return None
            # Oldest timeout first: its reply is least likely to still be useful.
            victim = min(victims, key=lambda pending: pending.sent_at)
            self._reclaim_pending(victim)
        return self._create_pending(domain, epoch)

    def _create_pending(self, domain: str, epoch: int) -> PendingQuery:
        txid = self._next_txid()
        loop = asyncio.get_running_loop()
        future: asyncio.Future = loop.create_future()
        pending = PendingQuery(
            txid=txid,
            domain=domain,
            epoch=epoch,
            future=future,
            sent_at=time.monotonic(),
        )
        self._pendings[txid] = pending

        request = DNSRecord(DNSHeader(id=txid, qr=0, rd=1))
        request.add_question(DNSQuestion(domain, QTYPE.A, CLASS.IN))
        packet = request.pack()
        assert self._transport is not None
        self._transport.sendto(packet, (self.server_host, self.server_port))
        logger.debug("sent A query %s txid=%#06x epoch=%s", domain, txid, epoch)
        return pending

    def mark_timed_out(self, pending: PendingQuery) -> None:
        """Record that the caller stopped waiting; its slot is now reclaimable.

        The entry is deliberately *not* removed: unless another query needs the
        capacity, a valid late reply still refreshes the cache exactly as before.
        """
        pending.timed_out = True
        # Waiters may now reclaim this transaction instead of waiting further.
        self._wake_slot_waiters()

    def _reclaim_pending(self, pending: PendingQuery) -> None:
        self._pendings.pop(pending.txid, None)
        pending.slot_reclaimed = True
        self._retire(pending.txid, "reclaimed")
        if not pending.future.done():
            # No caller is waiting (timed_out was set) and the late reply must
            # not be ingested; cancel so nothing ever consumes this future.
            pending.future.cancel()
        self.stats["dns_slots_reclaimed"] += 1
        age = round(time.monotonic() - pending.sent_at, 3)
        self._last_reclaimed = {
            "txid": pending.txid,
            "domain": pending.domain,
            "age_seconds": age,
        }
        logger.warning(
            "reclaimed in-flight DNS slot txid=%#06x for %s: caller timed out "
            "%.3fs ago, reply discarded", pending.txid, pending.domain, age,
        )

    def _next_txid(self) -> int:
        for _ in range(0x10000):
            self._txid = (self._txid + 1) & 0xFFFF
            if self._txid not in self._pendings and self._txid not in self._retired:
                return self._txid
        # Guarded tombstones should never exhaust 65536 ids in practice; prune
        # anything past its guard and make one final pass.
        self._prune_retired()
        for _ in range(0x10000):
            self._txid = (self._txid + 1) & 0xFFFF
            if self._txid not in self._pendings and self._txid not in self._retired:
                return self._txid
        raise RuntimeError(
            "no free DNS transaction id (in-flight cap plus retirement guard exhausted)"
        )

    # ----------------------------------------------------------------- ingress
    def handle_packet(self, data: bytes, addr: tuple[str, int]) -> None:
        try:
            message = DNSRecord.parse(data)
        except Exception as exc:
            logger.warning("failed to parse DNS packet from %s: %s", addr, exc)
            return
        txid = message.header.id
        pending = self._pendings.pop(txid, None)
        if pending is None:
            retired = self._retired.get(txid)
            if retired is not None:
                _retired_at, reason = retired
                if reason == "reclaimed":
                    self.stats["dns_reclaimed_late_drops"] += 1
                    logger.warning(
                        "discarding late reply for reclaimed DNS slot txid=%#06x "
                        "from %s; not ingested and not cached",
                        txid, addr,
                    )
                else:
                    self.stats["dns_expired_late_drops"] += 1
                    logger.info("discarding late reply for expired transaction txid=%#06x",
                                txid)
                return
            # Unsolicited / duplicate / unknown transaction: without a send
            # epoch we cannot fence safely; ignore.
            logger.debug("received reply for unknown txid=%#06x from %s", txid, addr)
            return

        # A slot just became free (also when a wait_for deadline won the race
        # and the future's result will be ignored).
        self._wake_slot_waiters()
        try:
            result = self._on_packet(pending, message)
            if asyncio.iscoroutine(result):
                # The handler is synchronous in practice; keep the hook flexible.
                asyncio.ensure_future(result)
        except Exception:
            logger.exception("packet handler failed for txid=%#06x", txid)
            if not pending.future.done():
                pending.future.set_exception(RuntimeError("DNS response handling failed"))

    def handle_error(self, exc: Exception) -> None:
        logger.warning("DNS client socket error: %s", exc)

    def _wake_slot_waiters(self) -> None:
        if not self._slot_waiters:
            return
        waiters = list(self._slot_waiters)
        self._slot_waiters.clear()
        for waiter in waiters:
            if not waiter.done():
                waiter.set_result(None)

    def _discard_waiter(self, waiter: asyncio.Future) -> None:
        try:
            self._slot_waiters.remove(waiter)
        except ValueError:
            pass

    def _retire(self, txid: int, reason: str) -> None:
        self._retired[txid] = (time.monotonic(), reason)

    def _prune_retired(self, now: float | None = None) -> None:
        current = now if now is not None else time.monotonic()
        for txid, (retired_at, _reason) in list(self._retired.items()):
            if current - retired_at > RETIRED_TXID_GUARD_SECONDS:
                del self._retired[txid]

    async def _janitor_loop(self) -> None:
        try:
            while not self._closed:
                await asyncio.sleep(JANITOR_INTERVAL_SECONDS)
                now = time.monotonic()
                expired = [
                    pending
                    for pending in self._pendings.values()
                    if now - pending.sent_at > PENDING_MAX_AGE_SECONDS
                ]
                for pending in expired:
                    self._pendings.pop(pending.txid, None)
                    self._retire(pending.txid, "expired")
                    if not pending.future.done():
                        pending.future.cancel()
                if expired:
                    self._wake_slot_waiters()
                self._prune_retired(now)
        except asyncio.CancelledError:
            pass


class _ClientProtocol(asyncio.DatagramProtocol):
    def __init__(self, client: DnsUdpClient) -> None:
        self._client = client

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:  # type: ignore[override]
        self._client.handle_packet(data, addr)

    def error_received(self, exc: Exception) -> None:  # type: ignore[override]
        self._client.handle_error(exc)
