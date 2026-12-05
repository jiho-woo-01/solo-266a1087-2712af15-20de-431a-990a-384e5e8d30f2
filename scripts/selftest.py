#!/usr/bin/env python3
"""End-to-end self-test for the campus print proxy DNS system.

Boots the REAL deliverable processes on loopback ephemeral-ish ports:

  * `python -m app.auth_dns.server`      (dnslib UDP + FastAPI admin)
  * `python -m uvicorn app.proxy.main:app` (FastAPI query API)

Then exercises, with real UDP packets and real HTTP:

  1. normal authoritative A lookup + multi-address answer;
  2. cache hit with zero new authoritative queries;
  3. TTL expiry -> authoritative re-query;
  4. per-call timeout -> stale fallback for addresses expired <= 30s;
  5. a late valid reply after timeout still refreshes the cache;
  6. pure timeout with no stale entry -> failure reason; late reply caches;
  7. concurrent calls with different timeouts time independently;
  8. NXDOMAIN clears cached addresses;
  9. revocation while a delayed old answer is in flight:
       - timed-out caller never gets the old address and it is never cached;
       - still-waiting caller receives a `revoked` failure, not addresses;
 10. input validation and the demo page;
 11. in-flight UDP transaction cap (dedicated proxy processes with cap=1):
       - full table + timed-out transaction -> reclaimed for a new query;
       - reclaimed transaction's late reply is dropped and never cached;
       - non-reclaimed late reply still refreshes the cache;
       - a cache hit needs no slot even while the table is full;
       - queueing for a slot shares the call deadline;
       - "busy" policy fails immediately instead of queueing.

Usage:  python scripts/selftest.py
Exit code is 0 only when every check passes.  A JSON report is written to
reports/selftest-report.json and service logs to a temp directory (printed).
"""

from __future__ import annotations

import asyncio
import json
import os
import random
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import httpx  # noqa: E402
from dnslib import CLASS, QTYPE, DNSHeader, DNSQuestion, DNSRecord  # noqa: E402

REPORT_PATH = ROOT / "reports" / "selftest-report.json"

SEEDS: list[tuple[str, list[str], int, float]] = [
    ("print.campus.local", ["10.20.0.11", "10.20.0.12"], 60, 0.0),
    ("ttlshort.campus.local", ["10.20.0.99"], 1, 0.0),
    ("late.refresh.campus.local", ["10.30.0.7"], 1, 1.2),
    ("timeout.only.campus.local", ["10.60.0.5"], 60, 1.5),
    ("concurrent.campus.local", ["10.40.0.9"], 60, 1.0),
    ("revoke.inflight.campus.local", ["10.50.0.31"], 60, 2.2),
    ("revoke.waiting.campus.local", ["10.51.0.44"], 60, 1.2),
]


def free_tcp_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def free_udp_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def dns_a_query_sync(name: str, port: int, timeout: float = 3.0) -> tuple[int, list[str]]:
    """Direct dnslib UDP query against the authoritative server."""
    request = DNSRecord(DNSHeader(id=random.randint(1, 0xFFFF), qr=0, rd=1))
    request.add_question(DNSQuestion(name, QTYPE.A, CLASS.IN))
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(request.pack(), ("127.0.0.1", port))
        data, _ = sock.recvfrom(4096)
        message = DNSRecord.parse(data)
        ips = [str(rr.rdata) for rr in message.rr if rr.rtype == QTYPE.A]
        return int(message.header.rcode), ips
    finally:
        sock.close()


class Recorder:
    def __init__(self) -> None:
        self.checks: list[dict[str, Any]] = []
        self.passed = 0
        self.failed = 0

    def check(self, name: str, condition: bool, detail: str = "") -> bool:
        ok = bool(condition)
        self.checks.append({"name": name, "ok": ok, "detail": detail})
        if ok:
            self.passed += 1
            print(f"  \033[32mPASS\033[0m  {name}" + (f"  — {detail}" if detail else ""))
        else:
            self.failed += 1
            print(f"  \033[31mFAIL\033[0m  {name}" + (f"  — {detail}" if detail else ""))
        return ok


async def wait_http_ok(url: str, timeout: float = 25.0) -> bool:
    deadline = time.monotonic() + timeout
    async with httpx.AsyncClient(timeout=1.5) as client:
        while time.monotonic() < deadline:
            try:
                response = await client.get(url)
                if response.status_code == 200:
                    return True
            except Exception:
                pass
            await asyncio.sleep(0.25)
    return False


def tail(path: Path, lines: int = 25) -> str:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
        return "\n".join(text.splitlines()[-lines:])
    except Exception as exc:
        return f"(cannot read {path}: {exc})"


async def main() -> int:
    rec = Recorder()
    dns_port = free_udp_port()
    auth_admin_port = free_tcp_port()
    proxy_port = free_tcp_port()
    log_dir = Path(tempfile.mkdtemp(prefix="pp-selftest-"))
    auth_log = log_dir / "auth.log"
    proxy_log = log_dir / "proxy.log"
    print(f"== self-test ports: DNS/UDP={dns_port} auth-admin={auth_admin_port} proxy={proxy_port}")
    print(f"== service logs: {log_dir}")

    base_env = os.environ.copy()
    base_env["PYTHONPATH"] = str(ROOT) + (
        os.pathsep + base_env["PYTHONPATH"] if base_env.get("PYTHONPATH") else ""
    )
    base_env["PYTHONUNBUFFERED"] = "1"

    auth_env = base_env.copy()
    auth_env.update({
        "DNS_HOST": "127.0.0.1",
        "DNS_PORT": str(dns_port),
        "ADMIN_HOST": "127.0.0.1",
        "ADMIN_PORT": str(auth_admin_port),
        "PROXY_INTERNAL_URL": f"http://127.0.0.1:{proxy_port}",
        "ZONE_FILE": "",
        "LOG_LEVEL": "WARNING",
        "UVICORN_LOG_LEVEL": "warning",
    })
    proxy_env = base_env.copy()
    proxy_env.update({
        "AUTH_DNS_HOST": "127.0.0.1",
        "AUTH_DNS_PORT": str(dns_port),
        "AUTH_ADMIN_URL": f"http://127.0.0.1:{auth_admin_port}",
        "STALE_WINDOW_SECONDS": "30",
        "LOG_LEVEL": "WARNING",
    })

    auth_proc = subprocess.Popen(
        [sys.executable, "-m", "app.auth_dns.server"],
        cwd=str(ROOT), env=auth_env,
        stdout=open(auth_log, "wb"), stderr=subprocess.STDOUT,
    )
    proxy_proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.proxy.main:app",
         "--host", "127.0.0.1", "--port", str(proxy_port)],
        cwd=str(ROOT), env=proxy_env,
        stdout=open(proxy_log, "wb"), stderr=subprocess.STDOUT,
    )

    # Dedicated capacity-limited proxies (same authoritative server).
    cap_port = free_tcp_port()
    busy_port = free_tcp_port()
    cap_log = log_dir / "proxy-cap.log"
    busy_log = log_dir / "proxy-busy.log"
    cap_env = proxy_env.copy()
    cap_env.update({
        "MAX_PENDING_DNS_TRANSACTIONS": "1",
        "DNS_CAPACITY_POLICY": "wait",
        "LOG_LEVEL": "INFO",
    })
    busy_env = proxy_env.copy()
    busy_env.update({
        "MAX_PENDING_DNS_TRANSACTIONS": "1",
        "DNS_CAPACITY_POLICY": "busy",
        "LOG_LEVEL": "INFO",
    })
    cap_proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.proxy.main:app",
         "--host", "127.0.0.1", "--port", str(cap_port)],
        cwd=str(ROOT), env=cap_env,
        stdout=open(cap_log, "wb"), stderr=subprocess.STDOUT,
    )
    busy_proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.proxy.main:app",
         "--host", "127.0.0.1", "--port", str(busy_port)],
        cwd=str(ROOT), env=busy_env,
        stdout=open(busy_log, "wb"), stderr=subprocess.STDOUT,
    )
    print(f"== capacity proxies: wait-policy :{cap_port} (cap=1), "
          f"busy-policy :{busy_port} (cap=1)")

    try:
        if not await wait_http_ok(f"http://127.0.0.1:{auth_admin_port}/admin/health"):
            print("!! authoritative admin did not start. auth log tail:\n" + tail(auth_log))
            return 2
        if not await wait_http_ok(f"http://127.0.0.1:{proxy_port}/healthz"):
            print("!! proxy did not start. proxy log tail:\n" + tail(proxy_log))
            print("---- auth log ----\n" + tail(auth_log))
            return 2
        if not await wait_http_ok(f"http://127.0.0.1:{cap_port}/healthz"):
            print("!! capacity proxy did not start. log tail:\n" + tail(cap_log))
            return 2
        if not await wait_http_ok(f"http://127.0.0.1:{busy_port}/healthz"):
            print("!! busy proxy did not start. log tail:\n" + tail(busy_log))
            return 2
        print("== both services healthy\n")

        async with httpx.AsyncClient(
            base_url=f"http://127.0.0.1:{proxy_port}", timeout=20.0
        ) as client:
            # ------------------------------------------------------------ seed
            print("[seed] writing demo zone through proxy passthrough")
            for name, ips, ttl, delay in SEEDS:
                resp = await client.put(
                    f"/admin/auth/domains/{name}",
                    json={"addresses": ips, "ttl": ttl, "delay": delay},
                )
                if resp.status_code != 200:
                    rec.check(f"seed {name}", False, resp.text)
            rec.check("seed all demo domains", True, f"{len(SEEDS)} domains")

            rcode, ips = await asyncio.to_thread(
                dns_a_query_sync, "print.campus.local", dns_port
            )
            rec.check(
                "UDP 权威端直查 print.campus.local 返回两条 A",
                rcode == 0 and set(ips) == {"10.20.0.11", "10.20.0.12"},
                f"rcode={rcode} ips={ips}",
            )

            async def auth_stats() -> dict[str, Any]:
                return (await client.get("/admin/auth/state")).json()["stats"]

            async def cache_json() -> dict[str, Any]:
                return (await client.get("/admin/cache")).json()

            def cache_entry(payload: dict[str, Any], domain: str) -> dict[str, Any] | None:
                return next((e for e in payload["entries"] if e["domain"] == domain), None)

            async def wait_stat(key: str, minimum: int, timeout: float = 4.0) -> bool:
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    payload = await cache_json()
                    if payload.get("stats", {}).get(key, 0) >= minimum:
                        return True
                    await asyncio.sleep(0.1)
                return False

            # ------------------------------------------------- 1. normal lookup
            print("\n[1] normal authoritative lookup")
            t0 = time.monotonic()
            resp = await client.get("/v1/a/print.campus.local", params={"timeout": 2})
            dt = time.monotonic() - t0
            j = resp.json()
            rec.check(
                "正常查址: result=ok, source=authoritative",
                j.get("result") == "ok" and j.get("source") == "authoritative",
                json.dumps(j, ensure_ascii=False),
            )
            rec.check(
                "正常查址: 返回全部地址",
                set(j.get("answers", [])) == {"10.20.0.11", "10.20.0.12"},
                str(j.get("answers")),
            )
            rec.check("正常查址: 本地链路耗时 < 1s", dt < 1.0, f"wall={dt:.3f}s api={j.get('elapsed_seconds')}")

            # ------------------------------------------------- 2. cache hit
            print("\n[2] cache hit")
            q_before = (await auth_stats())["queries_received"]
            resp = await client.get("/v1/a/print.campus.local", params={"timeout": 2})
            j = resp.json()
            q_after = (await auth_stats())["queries_received"]
            rec.check(
                "第二次查询: source=cache",
                j.get("source") == "cache" and j.get("result") == "ok",
                json.dumps({k: j.get(k) for k in ("source", "ttl_remaining_seconds", "age_seconds")}, ensure_ascii=False),
            )
            rec.check(
                "缓存命中不向权威端发查询",
                q_after == q_before,
                f"auth queries {q_before} -> {q_after}",
            )
            rec.check(
                "缓存 TTL 剩余接近 60s",
                55.0 < float(j.get("ttl_remaining_seconds") or 0) <= 60.0,
                f"ttl_remaining={j.get('ttl_remaining_seconds')}",
            )

            # ------------------------------------------------- 3. TTL expiry
            print("\n[3] TTL expiry re-query")
            resp = await client.get("/v1/a/ttlshort.campus.local", params={"timeout": 2})
            j = resp.json()
            rec.check("短 TTL 域名首次为权威应答", j.get("source") == "authoritative", j.get("source"))
            await asyncio.sleep(1.3)  # ttl=1
            q_before = (await auth_stats())["queries_received"]
            resp = await client.get("/v1/a/ttlshort.campus.local", params={"timeout": 2})
            j = resp.json()
            q_after = (await auth_stats())["queries_received"]
            rec.check(
                "TTL 过期后重新向权威端查询",
                j.get("source") == "authoritative" and q_after == q_before + 1,
                f"source={j.get('source')} auth {q_before}->{q_after}",
            )

            # ------------------------------------ 4/5. stale fallback + refresh
            print("\n[4/5] stale fallback and late cache refresh")
            d_late = "late.refresh.campus.local"
            resp = await client.get(f"/v1/a/{d_late}", params={"timeout": 3})
            j1 = resp.json()
            rec.check(
                "延迟域名预置查询成功（权威延迟 1.2s）",
                j1.get("source") == "authoritative" and j1.get("answers") == ["10.30.0.7"],
                f"elapsed={j1.get('elapsed_seconds')} source={j1.get('source')}",
            )
            await asyncio.sleep(1.3)  # let ttl=1 expire (~0.3s+ stale)

            t0 = time.monotonic()
            resp = await client.get(f"/v1/a/{d_late}", params={"timeout": 0.4})
            dt = time.monotonic() - t0
            j2 = resp.json()
            rec.check(
                "超时后使用过期 ≤30s 地址: source=stale_fallback",
                j2.get("result") == "ok"
                and j2.get("source") == "stale_fallback"
                and j2.get("answers") == ["10.30.0.7"],
                json.dumps({k: j2.get(k) for k in ("result", "source", "reason", "stale_age_seconds", "elapsed_seconds")}, ensure_ascii=False),
            )
            rec.check(
                "陈旧年龄在 (0, 30] 秒窗口内",
                0.0 < float(j2.get("stale_age_seconds") or -1) <= 30.0,
                f"stale_age={j2.get('stale_age_seconds')}",
            )
            rec.check(
                "本次调用按 0.4s 超时返回（各自计时）",
                0.35 <= dt < 0.95,
                f"wall={dt:.3f}s",
            )

            refreshed = await wait_stat("late_cache_refreshes", 1, timeout=4.0)
            rec.check("超时后的晚到有效回包刷新了缓存计数", refreshed)
            payload = await cache_json()
            entry = cache_entry(payload, d_late)
            rec.check(
                "晚到回包已重写缓存且年龄很小",
                entry is not None and entry["age_seconds"] < 0.8 and not entry["expired"],
                json.dumps(entry, ensure_ascii=False) if entry else "missing",
            )
            resp = await client.get(f"/v1/a/{d_late}", params={"timeout": 2})
            j3 = resp.json()
            rec.check(
                "缓存被晚到回包刷新后，新查询为缓存命中",
                j3.get("source") == "cache",
                f"source={j3.get('source')} elapsed={j3.get('elapsed_seconds')}",
            )

            # ------------------------------------ 6. timeout, no stale, late caches
            print("\n[6] pure timeout without stale entry; late reply caches")
            d_to = "timeout.only.campus.local"
            t0 = time.monotonic()
            resp = await client.get(f"/v1/a/{d_to}", params={"timeout": 0.4})
            dt = time.monotonic() - t0
            j = resp.json()
            rec.check(
                "无缓存可回退时返回 timeout 失败原因",
                j.get("result") == "timeout" and j.get("reason") == "dns_timeout"
                and j.get("source") is None and j.get("answers") == [],
                json.dumps({k: j.get(k) for k in ("result", "reason", "source", "message")}, ensure_ascii=False),
            )
            rec.check("纯超时调用耗时约 0.4s", 0.35 <= dt < 0.95, f"wall={dt:.3f}s")

            deadline = time.monotonic() + 4.0
            cached = None
            while time.monotonic() < deadline:
                payload = await cache_json()
                cached = cache_entry(payload, d_to)
                if cached is not None:
                    break
                await asyncio.sleep(0.1)
            rec.check(
                "超时后晚到的有效回包仍写入缓存",
                cached is not None and cached["addresses"] == ["10.60.0.5"],
                json.dumps(cached, ensure_ascii=False) if cached else "not cached",
            )
            resp = await client.get(f"/v1/a/{d_to}", params={"timeout": 2})
            j = resp.json()
            rec.check("晚到回包入缓存后查询命中 cache", j.get("source") == "cache", j.get("source"))

            # ------------------------------------ 7. concurrent independent timers
            print("\n[7] concurrent calls with independent timeouts")
            d_conc = "concurrent.campus.local"

            async def timed_get(timeout: float) -> tuple[float, dict[str, Any]]:
                t0 = time.monotonic()
                r = await client.get(f"/v1/a/{d_conc}", params={"timeout": timeout})
                return time.monotonic() - t0, r.json()

            (e0, jc0), (e1, jc1), (e2, jc2) = await asyncio.gather(
                timed_get(0.35), timed_get(0.7), timed_get(2.0)
            )
            rec.check(
                "并发短超时 #1 (0.35s) 超时且无地址",
                jc0.get("result") == "timeout" and jc0.get("answers") == [],
                f"elapsed={e0:.3f} result={jc0.get('result')}",
            )
            rec.check("#1 实际等待在 0.30~0.95s", 0.30 <= e0 < 0.95, f"elapsed={e0:.3f}")
            rec.check(
                "并发中超时 #2 (0.7s) 超时且无地址",
                jc1.get("result") == "timeout" and jc1.get("answers") == [],
                f"elapsed={e1:.3f} result={jc1.get('result')}",
            )
            rec.check("#2 实际等待在 0.60~1.35s", 0.60 <= e1 < 1.35, f"elapsed={e1:.3f}")
            rec.check(
                "并发长超时 #3 (2.0s) 收到权威应答",
                jc2.get("result") == "ok" and jc2.get("source") == "authoritative"
                and jc2.get("answers") == ["10.40.0.9"],
                f"elapsed={e2:.3f} source={jc2.get('source')}",
            )
            rec.check("#3 在权威延迟 ~1.0s 后返回", 0.9 <= e2 < 2.4, f"elapsed={e2:.3f}")
            rec.check(
                "两个并发超时各自计时（耗时差≈0.35s）",
                abs((e1 - e0) - 0.35) < 0.35,
                f"e1-e0={e1 - e0:.3f}s",
            )

            # ------------------------------------ 8. NXDOMAIN clears cache
            print("\n[8] NXDOMAIN clears cached addresses")
            payload = await cache_json()
            rec.check("撤名前 print 域名在缓存中（前文命中过）",
                      cache_entry(payload, "print.campus.local") is not None)
            rev = await client.post("/admin/revoke/print.campus.local")
            rec.check(
                "协同撤名返回 epoch=1 且权威 webhook 投递成功",
                rev.status_code == 200 and rev.json().get("epoch") == 1
                and rev.json().get("auth", {}).get("webhook", {}).get("delivered") is True,
                json.dumps(rev.json(), ensure_ascii=False)[:400],
            )
            payload = await cache_json()
            rec.check("撤名后缓存地址被清除",
                      cache_entry(payload, "print.campus.local") is None)
            resp = await client.get("/v1/a/print.campus.local", params={"timeout": 2})
            j = resp.json()
            rec.check(
                "撤名后查询得到 NXDOMAIN（source=authoritative）",
                j.get("result") == "nxdomain" and j.get("source") == "authoritative"
                and j.get("reason") == "nxdomain" and j.get("answers") == [],
                json.dumps(j, ensure_ascii=False),
            )
            payload = await cache_json()
            rec.check("NXDOMAIN 后缓存仍无该域名",
                      cache_entry(payload, "print.campus.local") is None)
            rcode, ips = await asyncio.to_thread(
                dns_a_query_sync, "print.campus.local", dns_port
            )
            rec.check("直连 UDP 权威端对撤名域名返回 rcode=3", rcode == 3 and ips == [],
                      f"rcode={rcode} ips={ips}")

            # ----------------------------- 9a. revoke + in-flight, caller timed out
            print("\n[9a] revocation with delayed old answer in flight (caller times out)")
            d_ri = "revoke.inflight.campus.local"
            await client.delete(f"/admin/cache/{d_ri}")
            q_task = asyncio.create_task(
                client.get(f"/v1/a/{d_ri}", params={"timeout": 0.8})
            )
            await asyncio.sleep(0.4)
            state = (await client.get("/admin/auth/state")).json()
            inflight = state["stats"]["delayed_in_flight"]
            rec.check(
                "撤名确认前权威端已有延迟旧回包在途",
                inflight >= 1,
                f"delayed_in_flight={inflight} scheduled={state['stats']['delayed_scheduled']}",
            )
            rev_resp = await client.post(f"/admin/revoke/{d_ri}")
            rev_json = rev_resp.json()
            rec.check("协同撤名确认（epoch=1）", rev_resp.status_code == 200 and rev_json.get("epoch") == 1,
                      json.dumps(rev_json, ensure_ascii=False)[:300])

            q_resp = await q_task
            jq = q_resp.json()
            rec.check(
                "原调用在 0.8s 超时且未拿到旧地址",
                jq.get("result") == "timeout" and jq.get("reason") == "dns_timeout"
                and jq.get("answers") == [],
                json.dumps({k: jq.get(k) for k in ("result", "reason", "answers", "elapsed_seconds")}, ensure_ascii=False),
            )

            # Old packet was scheduled at query receipt +2.2s; wait for arrival.
            await asyncio.sleep(2.3)
            payload = await cache_json()
            entry = cache_entry(payload, d_ri)
            rec.check(
                "晚到旧地址未被缓存（纪元围栏丢弃）",
                entry is None,
                f"cache entry={json.dumps(entry, ensure_ascii=False) if entry else 'absent'}",
            )
            rec.check(
                "围栏丢弃计数 >= 1",
                payload.get("stats", {}).get("fenced_drops", 0) >= 1,
                f"fenced_drops={payload.get('stats', {}).get('fenced_drops')}",
            )
            # Old address must never surface via a later query: delay is reset,
            # authoritative now answers NXDOMAIN.
            await client.post("/admin/auth/delay",
                              json={"domain": d_ri, "seconds": 0})
            resp = await client.get(f"/v1/a/{d_ri}", params={"timeout": 2})
            j = resp.json()
            rec.check(
                "撤名后新查询为 NXDOMAIN，旧地址 10.50.0.31 不再返回",
                j.get("result") == "nxdomain" and j.get("answers") == [],
                json.dumps(j, ensure_ascii=False),
            )
            rcode, ips = await asyncio.to_thread(dns_a_query_sync, d_ri, dns_port)
            rec.check("UDP 直查撤名域名 rcode=3", rcode == 3 and ips == [], f"rcode={rcode}")

            # ----------------------------- 9b. revoke + in-flight, caller waiting
            print("\n[9b] revocation while caller still waits for delayed answer")
            d_rw = "revoke.waiting.campus.local"
            await client.delete(f"/admin/cache/{d_rw}")
            t0 = time.monotonic()
            q_task2 = asyncio.create_task(
                client.get(f"/v1/a/{d_rw}", params={"timeout": 3.0})
            )
            await asyncio.sleep(0.4)
            rev2 = await client.post(f"/admin/revoke/{d_rw}")
            rec.check("第二个在途场景撤名确认 epoch=1",
                      rev2.status_code == 200 and rev2.json().get("epoch") == 1)
            q2_resp = await q_task2
            dt2 = time.monotonic() - t0
            j2 = q2_resp.json()
            rec.check(
                "仍在等待的调用收到 revoked 失败而非旧地址",
                j2.get("result") == "revoked" and j2.get("reason") == "domain_revoked"
                and j2.get("answers") == [],
                json.dumps({k: j2.get(k) for k in ("result", "reason", "answers", "elapsed_seconds", "message")}, ensure_ascii=False),
            )
            rec.check("旧回包在约 1.2s 延迟后到达并被围栏", 0.9 < dt2 < 2.2, f"wall={dt2:.3f}s")
            payload = await cache_json()
            rec.check(
                "等待中围栏路径同样不写缓存",
                cache_entry(payload, d_rw) is None
                and payload.get("stats", {}).get("fenced_while_waiting", 0) >= 1,
                f"entry={cache_entry(payload, d_rw)} "
                f"fenced_while_waiting={payload.get('stats', {}).get('fenced_while_waiting')}",
            )

            # ------------------------------------------------- 10. validation / UI
            print("\n[10] validation and demo page")
            r = await client.get("/v1/a/has%20space.local")
            rec.check("非法域名(空格) -> 422", r.status_code == 422, f"status={r.status_code}")
            r = await client.post("/v1/query",
                                  json={"domain": "print.campus.local", "timeout": 0.01})
            rec.check("timeout 低于下限 -> 422", r.status_code == 422, f"status={r.status_code}")
            r = await client.post("/v1/query",
                                   json={"domain": "bad domain!!", "timeout": 1})
            rec.check("非法域名 POST -> 422", r.status_code == 422, f"status={r.status_code}")
            r = await client.get("/healthz")
            rec.check("/healthz 200", r.status_code == 200 and r.json().get("status") == "ok")
            r = await client.get("/demo")
            rec.check("/demo 演示页可访问且含中文标题",
                      r.status_code == 200 and "园区打印代理" in r.text,
                      f"status={r.status_code} bytes={len(r.content)}")

            # ----------------------- 11. in-flight transaction cap (real procs)
            print("\n[11] in-flight UDP transaction cap (cap=1 proxies)")
            await capacity_scenarios(rec, client, cap_port, busy_port)

    finally:
        _shutdown((busy_proc, cap_proc, proxy_proc, auth_proc))
        print(f"== logs preserved at {log_dir}")

    return _write_report(
        rec,
        {"dns_udp": dns_port, "auth_admin": auth_admin_port,
         "proxy": proxy_port, "capacity_proxy": cap_port, "busy_proxy": busy_port},
        log_dir,
    )


async def capacity_scenarios(rec: Recorder, client, cap_port: int, busy_port: int) -> None:
    """Exercise the per-process UDP transaction cap against real processes.

    ``client`` talks to the main proxy (used to seed the zone); the cap=1
    proxies are addressed directly so their in-flight tables are isolated.
    """

    async def seed(name: str, ips: list[str], ttl: int, delay: float) -> None:
        await client.put(f"/admin/auth/domains/{name}",
                         json={"addresses": ips, "ttl": ttl, "delay": delay})

    async def cache_json(port: int) -> dict[str, Any]:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}", timeout=5.0) as c:
            return (await c.get("/admin/cache")).json()

    async def wait_stat(port: int, key: str, minimum: int, timeout: float = 4.0) -> dict[str, Any] | None:
        deadline = time.monotonic() + timeout
        payload = None
        while time.monotonic() < deadline:
            payload = await cache_json(port)
            if payload.get("stats", {}).get(key, 0) >= minimum:
                return payload
            await asyncio.sleep(0.1)
        return payload

    # Probe: a cap=1 proxy with an idle table must still answer normally.
    r = await asyncio.to_thread(
        lambda: httpx.get(f"http://127.0.0.1:{cap_port}/healthz", timeout=3)
    )
    health = r.json()
    rec.check(
        "限流代理 /healthz 暴露上限与策略",
        health.get("max_pending_dns_transactions") == 1
        and health.get("dns_capacity_policy") == "wait",
        json.dumps({k: health.get(k) for k in
                    ("max_pending_dns_transactions", "dns_capacity_policy")},
                   ensure_ascii=False),
    )

    # ---- scenario A: table holds a timed-out transaction; new query reclaims it
    d_old = "cap.old.campus.local"
    d_new = "cap.new.campus.local"
    d_late = "cap.late.campus.local"
    await seed(d_old, ["10.70.0.1"], 60, 2.0)
    await seed(d_new, ["10.70.0.2"], 60, 0.0)
    await seed(d_late, ["10.71.0.5"], 1, 1.2)  # used for the non-reclaimed case

    async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{cap_port}", timeout=10.0) as cap:
        rec.check(
            "限流代理冷启动缓存为空",
            (await cap.get("/admin/cache")).json()["entries"] == [],
            "expected empty cache",
        )

        # 1) occupy the only slot with a query whose caller times out at 0.3s
        t0 = time.monotonic()
        old_resp = await cap.get(f"/v1/a/{d_old}", params={"timeout": 0.3})
        old_dt = time.monotonic() - t0
        old_j = old_resp.json()
        rec.check(
            "A1 单槽被超时查询占用：0.3s 超时返回 timeout、无地址",
            old_j.get("result") == "timeout" and old_j.get("answers") == []
            and old_dt < 0.8,
            json.dumps({k: old_j.get(k) for k in ("result", "reason", "answers", "elapsed_seconds")},
                       ensure_ascii=False),
        )
        payload = await cache_json(cap_port)
        rec.check(
            "A2 超时后该事务暂留（未回收）：pending=1",
            payload.get("pending_dns_queries") == 1
            and payload.get("dns_capacity", {}).get("pending") == 1,
            f"pending_dns_queries={payload.get('pending_dns_queries')}",
        )

        # 2) the next query needs upstream -> must reclaim the timed-out slot
        t0 = time.monotonic()
        new_resp = await cap.get(f"/v1/a/{d_new}", params={"timeout": 2})
        new_dt = time.monotonic() - t0
        new_j = new_resp.json()
        rec.check(
            "A3 新查询回收超时事务后获得名额并得到权威应答",
            new_j.get("result") == "ok" and new_j.get("source") == "authoritative"
            and new_j.get("answers") == ["10.70.0.2"],
            json.dumps({k: new_j.get(k) for k in ("result", "source", "answers", "elapsed_seconds")},
                       ensure_ascii=False),
        )
        rec.check("A4 回收未引入可见延迟（<0.5s）", new_dt < 0.5, f"wall={new_dt:.3f}s")
        payload = await cache_json(cap_port)
        cap_state = payload.get("dns_capacity", {})
        rec.check(
            "A5 回收计数 +1，last_reclaimed 指向旧事务",
            cap_state.get("counters", {}).get("dns_slots_reclaimed") == 1
            and (cap_state.get("last_reclaimed") or {}).get("domain") == d_old,
            json.dumps(cap_state, ensure_ascii=False),
        )

        # 3) the reclaimed transaction's late old reply must be discarded
        countdown = 4.0
        payload = await wait_stat(cap_port, "dns_reclaimed_late_drops", 1, timeout=3.5)
        ok_dropped = payload is not None and \
            payload.get("dns_capacity", {}).get("counters", {}).get(
                "dns_reclaimed_late_drops", 0) >= 1
        rec.check(
            "A6 被回收事务的迟到回包被丢弃（计数 dns_reclaimed_late_drops≥1）",
            ok_dropped,
            json.dumps(payload.get("dns_capacity", {}) if payload else "no payload",
                       ensure_ascii=False),
        )
        entry = next((e for e in (payload or {}).get("entries", [])
                      if e["domain"] == d_old), None)
        rec.check(
            "A7 迟到旧地址未写入缓存，且未计入晚到刷新",
            entry is None
            and payload.get("stats", {}).get("late_cache_refreshes") == 0
            and payload.get("stats", {}).get("authoritative_answers") >= 1,
            f"entry={'present' if entry else 'absent'} "
            f"late_cache_refreshes={payload.get('stats', {}).get('late_cache_refreshes')}",
        )

        # ---- scenario B: under capacity a timed-out transaction is NOT reclaimed
        await cap.delete(f"/admin/cache/{d_late}")
        r = await cap.get(f"/v1/a/{d_late}", params={"timeout": 0.35})
        late_j = r.json()
        rec.check(
            "B1 未满额时不回收：超时调用返回 timeout（TTL=1 已过期，无陈旧可回退）",
            late_j.get("result") == "timeout",
            json.dumps({k: late_j.get(k) for k in ("result", "reason", "source", "answers")},
                       ensure_ascii=False),
        )
        payload = await cache_json(cap_port)
        rec.check(
            "B2 超时事务仍保留在途（未回收，等待迟到回包刷新缓存）",
            payload.get("pending_dns_queries") == 1
            and payload.get("dns_capacity", {}).get("pending") == 1,
            f"pending={payload.get('pending_dns_queries')}",
        )
        payload = await wait_stat(cap_port, "late_cache_refreshes", 1, timeout=4.0)
        entry = next((e for e in (payload or {}).get("entries", [])
                      if e["domain"] == d_late), None)
        rec.check(
            "B3 未回收事务的迟到有效回包仍刷新缓存（late_cache_refreshes≥1）",
            entry is not None and entry["addresses"] == ["10.71.0.5"]
            and payload.get("stats", {}).get("late_cache_refreshes", 0) >= 1,
            json.dumps(entry, ensure_ascii=False) if entry else "not cached",
        )
        r = await cap.get(f"/v1/a/{d_late}", params={"timeout": 2})
        rec.check(
            "B4 刷新后查询直接命中 cache（未占用新事务）",
            r.json().get("source") == "cache",
            f"source={r.json().get('source')}",
        )

        # ---- scenario C: cache hits need no slot even when the table is full
        await seed(d_old, ["10.70.0.1"], 60, 5.0)
        busy_task = asyncio.create_task(cap.get(f"/v1/a/{d_old}", params={"timeout": 0.3}))
        await asyncio.sleep(0.15)
        payload = await cache_json(cap_port)
        rec.check("C1 表满（1/1）", payload.get("pending_dns_queries") == 1,
                  f"pending={payload.get('pending_dns_queries')}")
        before_q = (await client.get("/admin/auth/state")).json()["stats"]["queries_received"]
        t0 = time.monotonic()
        hit = await cap.get(f"/v1/a/{d_late}", params={"timeout": 0.3})
        hit_dt = time.monotonic() - t0
        rec.check(
            "C2 表满时缓存直答仍成功且不占位",
            hit.json().get("source") == "cache" and hit_dt < 0.2,
            f"source={hit.json().get('source')} wall={hit_dt:.3f}s",
        )
        await busy_task
        after_q = (await client.get("/admin/auth/state")).json()["stats"]["queries_received"]
        rec.check(
            "C3 缓存直答没有产生权威查询",
            after_q == before_q,
            f"auth queries {before_q}->{after_q}",
        )

        # ---- scenario D: wait policy queues no longer than this call's deadline
        await seed(d_old, ["10.70.0.1"], 60, 0.8)
        await cap.delete(f"/admin/cache/{d_old}")
        hold_task = asyncio.create_task(
            cap.get(f"/v1/a/{d_old}", params={"timeout": 3})
        )
        await asyncio.sleep(0.15)
        payload = await cache_json(cap_port)
        rec.check(
            "D1 占用名额的调用仍在等待（其事务不可回收）",
            payload.get("pending_dns_queries") == 1 and not hold_task.done(),
            f"pending={payload.get('pending_dns_queries')}",
        )
        await seed(d_new, ["10.70.0.2"], 60, 3.0)
        await cap.delete(f"/admin/cache/{d_new}")
        t0 = time.monotonic()
        queued = await cap.get(f"/v1/a/{d_new}", params={"timeout": 0.3})
        queued_dt = time.monotonic() - t0
        payload = await cache_json(cap_port)
        rec.check(
            "D2 满额且所有事务仍有调用在等时，排队共用本次期限：0.3s 内返回 timeout",
            queued.json().get("result") == "timeout"
            and queued.json().get("reason") == "dns_capacity_timeout"
            and 0.25 <= queued_dt < 0.9,
            json.dumps({k: queued.json().get(k) for k in ("result", "reason", "message")},
                       ensure_ascii=False) + f" wall={queued_dt:.3f}s",
        )
        rec.check(
            "D3 排队等待计数增长，且没有因此新增在途事务",
            payload.get("dns_capacity", {}).get("counters", {}).get("dns_capacity_waits", 0) >= 1
            and payload.get("pending_dns_queries") == 1,
            f"capacity_waits="
            f"{payload.get('dns_capacity', {}).get('counters', {}).get('dns_capacity_waits')} "
            f"pending={payload.get('pending_dns_queries')}",
        )
        held = (await hold_task).json()
        rec.check(
            "D4 原等待中的查询按时得到权威应答，名额自动释放",
            held.get("result") == "ok" and held.get("answers") == ["10.70.0.1"]
            and (await cache_json(cap_port)).get("pending_dns_queries") == 0,
            f"result={held.get('result')} answers={held.get('answers')}",
        )

        # ---- scenario E: busy policy rejects immediately (no queue, no reclaim)
        await seed("cap.busy1.campus.local", ["10.72.0.1"], 60, 3.0)
        await seed("cap.busy2.campus.local", ["10.72.0.2"], 60, 3.0)
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{busy_port}", timeout=10.0) as busy:
            hold_task = asyncio.create_task(
                busy.get("/v1/a/cap.busy1.campus.local", params={"timeout": 5})
            )
            await asyncio.sleep(0.2)
            t0 = time.monotonic()
            rejected = await busy.get("/v1/a/cap.busy2.campus.local", params={"timeout": 2})
            rej_dt = time.monotonic() - t0
            rej = rejected.json()
            rec.check(
                "E1 busy 策略：满额且所有事务仍在等 → 立即 result=busy",
                rej.get("result") == "busy" and rej.get("reason") == "dns_capacity_exhausted"
                and rej.get("answers") == [] and rej.get("source") is None,
                json.dumps(rej, ensure_ascii=False),
            )
            rec.check("E2 busy 立即返回（<0.1s，未排队）", rej_dt < 0.1, f"wall={rej_dt:.3f}s")
            held = (await hold_task).json()
            rec.check(
                "E3 占用名额的慢查询照常拿到权威应答",
                held.get("result") == "ok" and held.get("answers") == ["10.72.0.1"],
                f"result={held.get('result')} answers={held.get('answers')}",
            )
            payload = await cache_json(busy_port)
            rec.check(
                "E4 busy 拒绝计数 +1",
                payload.get("stats", {}).get("capacity_busy", 0) == 1
                and payload.get("dns_capacity", {}).get("policy") == "busy",
                f"capacity_busy={payload.get('stats', {}).get('capacity_busy')}",
            )

    # Keep the authoritative zone tidy for any later manual demo run.
    await seed(d_old, ["10.70.0.1"], 60, 0.0)
    await seed(d_new, ["10.70.0.2"], 60, 0.0)

def _shutdown(procs: tuple[subprocess.Popen, ...]) -> None:
    print("\n== shutting down services")
    for proc in procs:
        proc.terminate()
    deadline = time.monotonic() + 8
    for proc in procs:
        remaining = max(0.1, deadline - time.monotonic())
        try:
            proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            proc.kill()
    print("== services stopped")


def _write_report(rec: Recorder, ports: dict[str, int], log_dir: Path) -> int:
    report = {
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "python": sys.version.split()[0],
        "ports": ports,
        "log_dir": str(log_dir),
        "passed": rec.passed,
        "failed": rec.failed,
        "total": rec.passed + rec.failed,
        "checks": rec.checks,
    }
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n== report written to {REPORT_PATH}")
    print(f"== SUMMARY: {rec.passed} passed, {rec.failed} failed "
          f"({rec.passed + rec.failed} checks)")
    return 0 if rec.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
