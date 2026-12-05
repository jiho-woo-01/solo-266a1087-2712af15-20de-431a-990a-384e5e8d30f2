"""Local UDP authoritative DNS server built on dnslib.

Features required by the print-proxy scenario:

* Answers A queries from an in-memory zone (``app.auth_dns.state.ZoneState``).
* Per-domain / global response delay.  The reply packet is *built and snapshotted*
  when the query arrives and sent after the delay, so revoking the name while the
  reply is delayed does not cancel the already-generated old answer — this is the
  "old answer still in flight at revocation" case.
* Domain revocation removes the A records and installs an NXDOMAIN tombstone for
  subsequent queries.
* A small FastAPI admin plane (same asyncio loop as the UDP endpoint) exposes
  zone control and can notify the proxy of a revocation via an internal webhook,
  so the resolver's revocation-generation fence is updated even when revocation
  is triggered directly against this authoritative server.

Run:  python -m app.auth_dns.server
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from pathlib import Path
from typing import Any

import httpx
import uvicorn
from dnslib import A, CLASS, QTYPE, RR, SOA, DNSHeader, DNSQuestion, DNSRecord
from fastapi import FastAPI
from pydantic import BaseModel, Field

from .state import ZoneState, normalize_name

logger = logging.getLogger("auth-dns")

SOA_SERIAL = 2026120401
SOA_TIMES = (SOA_SERIAL, 7200, 3600, 1209600, 60)


# --------------------------------------------------------------------------- admin schemas
class DomainUpsertBody(BaseModel):
    addresses: list[str] = Field(..., min_length=1)
    ttl: int = Field(default=60, ge=0, le=86400)
    delay: float | None = Field(default=None, ge=0.0, le=300.0)


class DelayBody(BaseModel):
    domain: str | None = None
    seconds: float = Field(..., ge=0.0, le=300.0)


# --------------------------------------------------------------------------- DNS protocol
class AuthDnsProtocol(asyncio.DatagramProtocol):
    """dnslib-powered authoritative UDP endpoint."""

    def __init__(self, state: ZoneState, loop: asyncio.AbstractEventLoop) -> None:
        self.state = state
        self.loop = loop
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:  # type: ignore[override]
        self.transport = transport  # type: ignore[assignment]
        sock = transport.get_extra_info("socket")
        port = sock.getsockname()[1] if sock is not None else "?"
        logger.info("UDP DNS listener ready on port %s", port)

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:  # type: ignore[override]
        self.state.stats["queries_received"] += 1
        try:
            request = DNSRecord.parse(data)
        except Exception as exc:  # malformed packet: ignore
            logger.warning("failed to parse DNS query from %s: %s", addr, exc)
            return
        if not request.questions:
            return

        question = request.questions[0]
        qname = str(question.qname).rstrip(".").lower()
        delay = self.state.delay_for(qname)

        # Build the reply NOW, from the current zone, and snapshot its bytes.
        # A later revocation must not rewrite this already-constructed reply:
        # it represents an answer that was generated before revocation and is
        # merely delayed on the wire / by the server.
        reply = self._build_reply(request, question, qname)
        packet = reply.pack()

        if delay > 0:
            self.state.stats["delayed_scheduled"] += 1
            self.state.stats["delayed_in_flight"] += 1
            logger.info(
                "qname=%s from=%s scheduled delay=%.2fs (txid=%#06x)",
                qname, addr, delay, request.header.id,
            )
            self.loop.call_later(
                delay, self._send_scheduled, packet, addr, qname
            )
        else:
            self._send(packet, addr, qname)

    def _send_scheduled(
        self, packet: bytes, addr: tuple[str, int], qname: str
    ) -> None:
        self.state.stats["delayed_in_flight"] = max(
            0, self.state.stats["delayed_in_flight"] - 1
        )
        self._send(packet, addr, qname)

    def _send(self, packet: bytes, addr: tuple[str, int], qname: str) -> None:
        if self.transport is None:
            logger.error("no transport available; dropping reply for %s", qname)
            return
        try:
            self.transport.sendto(packet, addr)
            self.state.stats["responses_sent"] += 1
        except Exception as exc:
            logger.error("sendto %s for %s failed: %s", addr, qname, exc)

    def _build_reply(
        self, request: DNSRecord, question: DNSQuestion, qname: str
    ) -> DNSRecord:
        domain = self.state.lookup(qname)
        rcode = 0
        reply = DNSRecord(
            DNSHeader(
                id=request.header.id,
                qr=1,
                aa=1,
                tc=0,
                rd=request.header.rd,
                ra=0,
                rcode=0,
            )
        )
        reply.add_question(question)

        if question.qtype == QTYPE.A and domain is not None and not domain.revoked and domain.addresses:
            for ip in domain.addresses:
                reply.add_answer(
                    RR(
                        question.qname,
                        QTYPE.A,
                        CLASS.IN,
                        domain.ttl,
                        A(ip),
                    )
                )
            self.state.stats["positive_replies_built"] += 1
            logger.info(
                "answer %s -> %s ttl=%s (txid=%#06x)",
                qname, ",".join(domain.addresses), domain.ttl, request.header.id,
            )
            return reply

        # NXDOMAIN: revoked tombstone, unknown name, or non-A query with no data.
        if question.qtype == QTYPE.A:
            rcode = 3
            self.state.stats["nxdomain_replies_built"] += 1
            apex = _apex(qname)
            try:
                reply.add_auth(
                    RR(
                        apex,
                        QTYPE.SOA,
                        CLASS.IN,
                        60,
                        SOA(f"ns1.{apex}", f"admin.{apex}", SOA_TIMES),
                    )
                )
            except Exception as exc:  # SOA is optional decoration
                logger.debug("could not attach SOA: %s", exc)
        reply.header.rcode = rcode
        return reply


def _apex(qname: str) -> str:
    labels = [label for label in qname.split(".") if label]
    if len(labels) >= 2:
        return ".".join(labels[-2:]) + "."
    return qname + "."


# --------------------------------------------------------------------------- admin API
def create_admin_app(
    state: ZoneState,
    webhook_url: str | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> FastAPI:
    app = FastAPI(title="Campus Print Authoritative DNS Admin", version="1.0.0")
    app.state.zone = state
    app.state.webhook_url = webhook_url or os.environ.get("PROXY_INTERNAL_URL") or None
    app.state.http_client = http_client

    async def _notify_proxy_revoked(name: str) -> dict[str, Any]:
        url = app.state.webhook_url
        client = app.state.http_client
        if not url or client is None:
            return {"delivered": False, "reason": "webhook_not_configured"}
        try:
            resp = await client.post(
                f"{url.rstrip('/')}/internal/revoked/{normalize_name(name)}",
                timeout=3.0,
            )
            body: Any = None
            try:
                body = resp.json()
            except Exception:
                body = resp.text[:200]
            return {"delivered": resp.status_code == 200,
                    "status_code": resp.status_code, "response": body}
        except Exception as exc:  # webhook failure must not undo the revocation
            logger.warning("revocation webhook to proxy failed: %s", exc)
            return {"delivered": False, "error": str(exc)}

    @app.get("/admin/health")
    async def health() -> dict[str, Any]:
        return {"ok": True, "service": "auth-dns", "time": time.time()}

    @app.get("/admin/state")
    async def get_state() -> dict[str, Any]:
        return state.snapshot()

    @app.put("/admin/domains/{name}")
    @app.post("/admin/domains/{name}")
    async def upsert_domain(name: str, body: DomainUpsertBody) -> dict[str, Any]:
        try:
            key = normalize_name(name)
        except ValueError as exc:
            from fastapi import HTTPException
            raise HTTPException(status_code=422, detail=str(exc))
        for ip in body.addresses:
            try:
                import ipaddress
                ipaddress.ip_address(ip)
            except ValueError:
                from fastapi import HTTPException
                raise HTTPException(status_code=422, detail=f"invalid IP address: {ip}")
        domain = state.upsert(key, body.addresses, body.ttl, body.delay)
        return {"ok": True, "domain": _domain_dict(domain)}

    @app.post("/admin/domains/{name}/revoke")
    async def revoke_domain(name: str) -> dict[str, Any]:
        try:
            key = normalize_name(name)
        except ValueError as exc:
            from fastapi import HTTPException
            raise HTTPException(status_code=422, detail=str(exc))
        domain = state.revoke(key)
        logger.warning("domain revoked at authoritative: %s", key)
        webhook = await _notify_proxy_revoked(key)
        return {
            "ok": True,
            "domain": domain.name,
            "revoked": True,
            "addresses": [],
            "webhook": webhook,
        }

    @app.delete("/admin/domains/{name}")
    async def delete_domain(name: str) -> dict[str, Any]:
        key = normalize_name(name)
        removed = state.delete(key)
        return {"ok": True, "domain": key, "deleted": removed}

    @app.post("/admin/delay")
    async def set_delay(body: DelayBody) -> dict[str, Any]:
        return {"ok": True, **state.set_delay(body.domain, body.seconds)}

    @app.post("/admin/reset")
    async def reset_state() -> dict[str, Any]:
        state.reset()
        return {"ok": True, "state": state.snapshot()}

    return app


def _domain_dict(domain: Any) -> dict[str, Any]:
    return {
        "name": domain.name,
        "addresses": list(domain.addresses),
        "ttl": domain.ttl,
        "delay_seconds": domain.delay,
        "revoked": domain.revoked,
    }


def load_zone_file(state: ZoneState, path: str) -> None:
    zone_path = Path(path)
    if not zone_path.is_file():
        logger.warning("ZONE_FILE not found: %s", path)
        return
    data = json.loads(zone_path.read_text(encoding="utf-8"))
    if "default_delay_seconds" in data:
        state.default_delay = max(0.0, float(data["default_delay_seconds"]))
    for item in data.get("domains", []):
        state.upsert(
            item["name"],
            item.get("addresses", []),
            ttl=int(item.get("ttl", 60)),
            delay=item.get("delay_seconds", item.get("delay")),
        )
    logger.info("loaded %d domains from %s", len(data.get("domains", [])), path)


async def amain() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s | %(message)s",
    )
    state = ZoneState(default_delay=float(os.environ.get("DEFAULT_DELAY", "0")))
    zone_file = os.environ.get("ZONE_FILE", "")
    if zone_file:
        load_zone_file(state, zone_file)

    dns_host = os.environ.get("DNS_HOST", "0.0.0.0")
    dns_port = int(os.environ.get("DNS_PORT", "5353"))
    admin_host = os.environ.get("ADMIN_HOST", "0.0.0.0")
    admin_port = int(os.environ.get("ADMIN_PORT", "8081"))
    webhook_url = os.environ.get("PROXY_INTERNAL_URL") or None

    loop = asyncio.get_running_loop()
    transport, _protocol = await loop.create_datagram_endpoint(
        lambda: AuthDnsProtocol(state, loop),
        local_addr=(dns_host, dns_port),
    )
    actual_port = transport.get_extra_info("socket").getsockname()[1]
    logger.info("Authoritative DNS UDP on %s:%s (requested %s)", dns_host, actual_port, dns_port)

    http_client = httpx.AsyncClient(timeout=5.0)
    admin_app = create_admin_app(state, webhook_url=webhook_url, http_client=http_client)
    config = uvicorn.Config(
        admin_app,
        host=admin_host,
        port=admin_port,
        log_level=os.environ.get("UVICORN_LOG_LEVEL", "warning"),
        access_log=False,
    )
    server = uvicorn.Server(config)
    logger.info("Admin API on http://%s:%s/admin/health (webhook=%s)",
                admin_host, admin_port, webhook_url or "disabled")
    try:
        await server.serve()
    finally:
        transport.close()
        await http_client.aclose()


def main() -> None:
    try:
        asyncio.run(amain())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
