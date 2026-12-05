"""Asyncio UDP DNS client for the proxy resolver.

A single UDP socket and a single datagram reader dispatch replies by DNS
transaction ID.  Each query owns a :class:`PendingQuery` with its own future.
Callers wait with ``asyncio.wait_for(asyncio.shield(pending.future), timeout)``
so that a per-call timeout only abandons the *wait*: the pending entry stays
registered and the reader still ingests the late reply (cache refresh or
revocation fencing) when it eventually arrives.
"""

from __future__ import annotations

import asyncio
import logging
import random
import time
from dataclasses import dataclass
from typing import Awaitable, Callable

from dnslib import CLASS, QTYPE, DNSHeader, DNSQuestion, DNSRecord

logger = logging.getLogger("print-proxy.dns-client")

#: How long a pending transaction may linger without any reply before the
#: janitor drops it (well beyond the API's max call timeout of 30s).
PENDING_MAX_AGE_SECONDS = 120.0
JANITOR_INTERVAL_SECONDS = 10.0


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


PacketHandler = Callable[[PendingQuery | None, DNSRecord], Awaitable[None] | None]


class DnsUdpClient:
    def __init__(
        self,
        server_host: str,
        server_port: int,
        on_packet: PacketHandler,
        bind_host: str = "0.0.0.0",
    ) -> None:
        self.server_host = server_host
        self.server_port = int(server_port)
        self._on_packet = on_packet
        self._bind_host = bind_host
        self._transport: asyncio.DatagramTransport | None = None
        self._pendings: dict[int, PendingQuery] = {}
        self._txid = random.randint(0, 0xFFFF)
        self._janitor_task: asyncio.Task | None = None
        self._closed = False

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        self._transport, _protocol = await loop.create_datagram_endpoint(
            lambda: _ClientProtocol(self),
            local_addr=(self._bind_host, 0),
        )
        sock = self._transport.get_extra_info("socket")
        logger.info(
            "DNS client socket bound on %s; upstream authoritative %s:%s",
            sock.getsockname() if sock else "?",
            self.server_host,
            self.server_port,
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
        for pending in list(self._pendings.values()):
            if not pending.future.done():
                pending.future.cancel()
        self._pendings.clear()

    @property
    def pending_count(self) -> int:
        return len(self._pendings)

    def submit(self, domain: str, epoch: int) -> PendingQuery:
        """Build and send an A query; register the pending transaction."""
        if self._transport is None:
            raise RuntimeError("DnsUdpClient is not started")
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
        self._transport.sendto(packet, (self.server_host, self.server_port))
        logger.debug("sent A query %s txid=%#06x epoch=%s", domain, txid, epoch)
        return pending

    def _next_txid(self) -> int:
        for _ in range(65536):
            self._txid = (self._txid + 1) & 0xFFFF
            if self._txid not in self._pendings:
                return self._txid
        raise RuntimeError("no free DNS transaction id")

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
            # Unsolicited / duplicate / unknown transaction: the resolver still
            # gets a chance to apply NXDOMAIN eviction? No — without send epoch
            # we cannot fence safely; ignore.
            logger.debug("received reply for unknown txid=%#06x from %s", txid, addr)
            return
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
                    if not pending.future.done():
                        pending.future.set_exception(
                            TimeoutError(f"DNS transaction {pending.txid:#06x} expired")
                        )
        except asyncio.CancelledError:
            pass


class _ClientProtocol(asyncio.DatagramProtocol):
    def __init__(self, client: DnsUdpClient) -> None:
        self._client = client

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:  # type: ignore[override]
        self._client.handle_packet(data, addr)

    def error_received(self, exc: Exception) -> None:  # type: ignore[override]
        self._client.handle_error(exc)
