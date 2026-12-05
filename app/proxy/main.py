"""FastAPI query interface for the campus print A-record proxy.

Endpoints
---------
Query API (the deliverable's core):
* ``POST /v1/query``            {"domain", "timeout", "refresh"}
* ``GET  /v1/a/{domain}``       ?timeout=&refresh=

Operations / demo support:
* ``GET  /healthz``
* ``GET  /`` and ``GET /demo``  interactive HTML demo
* ``GET  /admin/cache``         cache entries + revocation epochs + counters
* ``DELETE /admin/cache/{d}``   purge one cached name
* ``POST /admin/revoke/{d}``    coordinated revocation: tell the authoritative
                                server to revoke, then fence + purge locally
* ``POST /internal/revoked/{d}`` webhook used by the authoritative server when
                                revocation happens directly on its admin plane
* ``GET  /admin/auth/state``    proxy to authoritative zone state
* ``PUT|POST /admin/auth/domains/{d}``  seed/update A records + delay
* ``POST /admin/auth/domains/{d}/revoke`` pure passthrough revocation
* ``POST /admin/auth/delay``    set global/per-domain DNS delay
* ``POST /admin/auth/reset``    reset authoritative zone
"""

from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse

from .admin_client import AuthAdminClient
from .resolver import Resolver
from .schemas import DelayRequest, DomainUpsertRequest, QueryRequest
from .validation import normalize_domain, validate_ip_list

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s %(name)s | %(message)s",
)
logger = logging.getLogger("print-proxy")

STATIC_DIR = Path(__file__).resolve().parent / "static"


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def create_app() -> FastAPI:
    dns_host = os.environ.get("AUTH_DNS_HOST", "127.0.0.1")
    dns_port = int(os.environ.get("AUTH_DNS_PORT", "5353"))
    auth_admin_url = os.environ.get("AUTH_ADMIN_URL", "http://127.0.0.1:8081")
    stale_window = _env_float("STALE_WINDOW_SECONDS", 30.0)
    # Per-process cap on registered UDP transactions.  Cache hits bypass it.
    max_pending_dns = max(1, _env_int("MAX_PENDING_DNS_TRANSACTIONS", 64))
    # "wait" (queue until this call's deadline) or "busy" (fail immediately).
    capacity_policy = os.environ.get("DNS_CAPACITY_POLICY", "wait").strip().lower()
    if capacity_policy not in ("wait", "busy"):
        logger.warning("invalid DNS_CAPACITY_POLICY=%r; using 'wait'", capacity_policy)
        capacity_policy = "wait"

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        resolver = Resolver(dns_host=dns_host, dns_port=dns_port,
                            stale_window_seconds=stale_window,
                            max_pending_dns=max_pending_dns,
                            capacity_policy=capacity_policy)
        await resolver.start()
        admin = AuthAdminClient(auth_admin_url)
        app.state.resolver = resolver
        app.state.admin = admin
        logger.info(
            "print-proxy ready: DNS=%s:%s admin=%s stale_window=%ss "
            "max_pending_dns=%s policy=%s",
            dns_host, dns_port, auth_admin_url, stale_window,
            max_pending_dns, capacity_policy,
        )
        try:
            yield
        finally:
            await admin.aclose()
            await resolver.aclose()

    app = FastAPI(
        title="园区打印代理 DNS 查询接口",
        version="1.0.0",
        description=(
            "FastAPI + dnslib 的 A 记录查询代理：TTL 缓存、按调用超时、"
            "30 秒陈旧回退、NXDOMAIN 清缓存、撤名纪元围栏，以及"
            "可配置上限的 UDP 在途事务（满额回收超时事务 / 排队或立即繁忙）。"
        ),
        lifespan=lifespan,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # ---------------------------------------------------------------- health
    @app.get("/healthz", tags=["ops"])
    async def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "print-proxy",
            "stale_window_seconds": stale_window,
            "authoritative_dns": f"{dns_host}:{dns_port}",
            "auth_admin": auth_admin_url,
            "max_pending_dns_transactions": max_pending_dns,
            "dns_capacity_policy": capacity_policy,
        }

    # ---------------------------------------------------------------- demo UI
    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    async def index() -> HTMLResponse:
        page = STATIC_DIR / "demo.html"
        if not page.is_file():
            return HTMLResponse("<h1>demo page missing</h1>", status_code=500)
        return HTMLResponse(page.read_text(encoding="utf-8"))

    @app.get("/demo", response_class=HTMLResponse, include_in_schema=False)
    async def demo_page() -> HTMLResponse:
        return await index()

    # ---------------------------------------------------------------- query API
    async def _query(domain: str, timeout: float, refresh: bool) -> dict[str, Any]:
        try:
            name = normalize_domain(domain)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        outcome = await app.state.resolver.query(name, timeout=timeout, refresh=refresh)
        return outcome.to_dict()

    @app.post("/v1/query", tags=["query"], summary="查询 A 记录（JSON）")
    async def post_query(body: QueryRequest) -> dict[str, Any]:
        return await _query(body.domain, body.timeout, body.refresh)

    @app.get("/v1/a/{domain}", tags=["query"], summary="查询 A 记录（GET 便捷接口）")
    async def get_a(
        domain: str,
        timeout: float = Query(default=2.0, ge=0.05, le=30.0,
                              description="本次调用最长等候时间（秒）"),
        refresh: bool = Query(default=False, description="跳过新鲜缓存强制查询"),
    ) -> dict[str, Any]:
        return await _query(domain, timeout, refresh)

    # ---------------------------------------------------------------- proxy ops
    @app.get("/admin/cache", tags=["admin"], summary="查看缓存、撤名纪元与计数")
    async def cache_view() -> dict[str, Any]:
        resolver: Resolver = app.state.resolver
        return {
            "entries": resolver.cache.snapshot(),
            "epochs": resolver.epochs.snapshot(),
            **resolver.stats_snapshot(),
        }

    @app.delete("/admin/cache/{domain}", tags=["admin"], summary="清除指定域名缓存")
    async def cache_evict(domain: str) -> dict[str, Any]:
        try:
            name = normalize_domain(domain)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        removed = app.state.resolver.cache.evict(name)
        return {"ok": True, "domain": name, "removed": removed}

    @app.post(
        "/admin/revoke/{domain}",
        tags=["admin"],
        summary="协同撤名：通知权威端撤销，并立即建立纪元围栏+清缓存",
    )
    async def coordinated_revoke(domain: str) -> dict[str, Any]:
        try:
            name = normalize_domain(domain)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        admin: AuthAdminClient = app.state.admin
        resolver: Resolver = app.state.resolver
        try:
            auth_result = await admin.revoke_domain(name)
        except Exception as exc:  # authoritative unreachable -> revocation not confirmed
            logger.error("coordinated revoke %s failed at authoritative: %s", name, exc)
            raise HTTPException(
                status_code=502,
                detail=f"权威端撤名失败，撤名未确认：{exc}",
            ) from exc

        # The authoritative server may have called back /internal/revoked already
        # (webhook).  If it did, the epoch was bumped exactly once there; otherwise
        # bump locally so the fence is always established.
        epoch = resolver.epochs.epoch(name)
        webhook = auth_result.get("webhook") if isinstance(auth_result, dict) else None
        webhook_ok = bool(isinstance(webhook, dict) and webhook.get("delivered"))
        if not webhook_ok or epoch == 0:
            epoch = resolver.revoke_domain(name)
        else:
            resolver.cache.evict(name)
        return {
            "ok": True,
            "domain": name,
            "revoked": True,
            "epoch": epoch,
            "fence": "all pre-revocation in-flight answers for this name are dropped",
            "auth": auth_result,
        }

    @app.post(
        "/internal/revoked/{domain}",
        tags=["internal"],
        include_in_schema=False,
        summary="权威端撤名 webhook：本地建立围栏并清缓存",
    )
    async def internal_revoked(domain: str, request: Request) -> dict[str, Any]:
        try:
            name = normalize_domain(domain)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        epoch = app.state.resolver.revoke_domain(name)
        logger.warning("internal revocation webhook for %s -> epoch %s (from %s)",
                       name, epoch, request.client.host if request.client else "?")
        return {"ok": True, "domain": name, "epoch": epoch, "source": "auth-webhook"}

    # ------------------------------------------------- authoritative passthrough
    @app.get("/admin/auth/state", tags=["admin"], summary="查看权威端区状态与统计")
    async def auth_state() -> dict[str, Any]:
        try:
            return await app.state.admin.state()
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"无法连接权威管理面：{exc}") from exc

    @app.put("/admin/auth/domains/{domain}", tags=["admin"],
             summary="在权威端新增/更新 A 记录（可带延迟）")
    @app.post("/admin/auth/domains/{domain}", tags=["admin"],
              summary="在权威端新增/更新 A 记录（可带延迟）")
    async def auth_upsert(domain: str, body: DomainUpsertRequest) -> dict[str, Any]:
        try:
            name = normalize_domain(domain)
            addresses = validate_ip_list(body.addresses)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        try:
            return await app.state.admin.upsert_domain(
                name, addresses, body.ttl, body.delay
            )
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"权威端更新失败：{exc}") from exc

    @app.post("/admin/auth/domains/{domain}/revoke", tags=["admin"],
              summary="仅转发撤名到权威端（不经过协同围栏；通常请用 /admin/revoke）")
    async def auth_revoke_passthrough(domain: str) -> dict[str, Any]:
        try:
            name = normalize_domain(domain)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        try:
            return await app.state.admin.revoke_domain(name)
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"权威端撤名失败：{exc}") from exc

    @app.post("/admin/auth/delay", tags=["admin"], summary="设置权威端应答延迟")
    async def auth_delay(body: DelayRequest) -> dict[str, Any]:
        try:
            domain = normalize_domain(body.domain) if body.domain else None
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        try:
            return await app.state.admin.set_delay(domain, body.seconds)
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"延迟设置失败：{exc}") from exc

    @app.post("/admin/auth/reset", tags=["admin"], summary="重置权威端区与统计")
    async def auth_reset() -> dict[str, Any]:
        try:
            return await app.state.admin.reset()
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"权威端重置失败：{exc}") from exc

    @app.exception_handler(Exception)
    async def unhandled(_request: Request, exc: Exception) -> JSONResponse:
        logger.exception("unhandled error: %s", exc)
        return JSONResponse(status_code=500, content={"detail": f"internal error: {exc}"})

    return app


app = create_app()
