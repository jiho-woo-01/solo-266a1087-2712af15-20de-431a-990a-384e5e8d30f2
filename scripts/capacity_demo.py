#!/usr/bin/env python3
"""API-only demonstration of the in-flight UDP transaction cap.

Runs against an already-started proxy (e.g. the ``print-proxy`` service from
``docker compose up``) using nothing but the existing public APIs:

* ``GET /healthz``             -> configured cap and policy
* ``GET /v1/a/{domain}?timeout=`` -> query API
* ``GET /admin/cache``         -> cache entries, counters, ``dns_capacity``
* ``PUT /admin/auth/domains/{d}`` -> seed demo domains through the proxy

Scenarios:

1. Fill every in-flight slot with calls that time out; verify ``pending`` equals
   the cap and the entries remain (timed-out but not reclaimed).
2. Send a new query that needs upstream: the oldest timed-out transaction is
   reclaimed, the new query gets an authoritative answer, and
   ``dns_slots_reclaimed`` / ``last_reclaimed`` record it.
3. Wait for the reclaimed transaction's late reply: it must be discarded
   (``dns_reclaimed_late_drops``), and its old address must never enter the cache.
4. With capacity free, a timed-out (non-reclaimed) call's late reply still
   refreshes the cache (``late_cache_refreshes``), and the next lookup is a
   cache hit.

Usage:
  python scripts/capacity_demo.py [--base http://127.0.0.1:8080]
Exit code 0 only when every check passes.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from typing import Any

import httpx


class Demo:
    def __init__(self, base: str) -> None:
        self.base = base.rstrip("/")
        self.ok = 0
        self.failed = 0

    def check(self, name: str, cond: bool, detail: str = "") -> None:
        if cond:
            self.ok += 1
            print(f"  \033[32mPASS\033[0m  {name}" + (f"  — {detail}" if detail else ""))
        else:
            self.failed += 1
            print(f"  \033[31mFAIL\033[0m  {name}" + (f"  — {detail}" if detail else ""))

    async def run(self) -> int:
        async with httpx.AsyncClient(base_url=self.base, timeout=30.0) as client:
            health = (await client.get("/healthz")).json()
            cap = int(health.get("max_pending_dns_transactions", 0))
            policy = health.get("dns_capacity_policy")
            print(f"== proxy {self.base}  cap={cap}  policy={policy}")
            if cap <= 0:
                print("healthz did not report max_pending_dns_transactions", file=sys.stderr)
                return 2
            if cap > 64:
                print(f"cap={cap} is large; filling {cap} slots may be slow", file=sys.stderr)

            async def seed(name: str, ips: list[str], ttl: int, delay: float) -> None:
                r = await client.put(f"/admin/auth/domains/{name}",
                                     json={"addresses": ips, "ttl": ttl, "delay": delay})
                r.raise_for_status()

            async def cache() -> dict[str, Any]:
                return (await client.get("/admin/cache")).json()

            async def wait_until(pred, timeout: float) -> tuple[bool, Any]:
                deadline = time.monotonic() + timeout
                last = None
                while time.monotonic() < deadline:
                    last = await cache()
                    if pred(last):
                        return True, last
                    await asyncio.sleep(0.1)
                return False, last

            # ---------------------------------------------------------- reset
            print("\n[0] prepare demo domains (through the proxy's auth passthrough)")
            await client.post("/admin/auth/reset")
            await client.post("/admin/auth/delay", json={"seconds": 0})
            fill = [f"cap.slot{i}.campus.local" for i in range(cap)]
            # Also purge stale cache entries from a previous demo run.
            for name in fill + ["cap.fresh.campus.local", "cap.late.campus.local"]:
                await client.delete(f"/admin/cache/{name}")
            self.check("demo state reset", True, f"{len(fill)} fill domains")

            # ------------------------------------------ 1. occupy all the slots
            print(f"\n[1] fill all {cap} in-flight slots with calls that time out")
            await client.post("/admin/auth/reset")
            await client.post("/admin/auth/delay", json={"seconds": 0})
            for i, name in enumerate(fill):
                await seed(name, [f"10.80.0.{i + 1}"], 30, 2.0)  # replies at t+2.0s
            await seed("cap.fresh.campus.local", ["10.81.0.1"], 30, 0.0)
            await seed("cap.late.campus.local", ["10.82.0.1"], 30, 1.2)
            self.check("demo domains re-seeded and delays reset", True,
                       f"{len(fill) + 2} domains")
            t0 = time.monotonic()

            async def timed_query(name: str) -> dict[str, Any]:
                return (await client.get(f"/v1/a/{name}", params={"timeout": 0.3})).json()

            results = await asyncio.gather(*(timed_query(n) for n in fill))
            dt = time.monotonic() - t0
            self.check(
                f"all {cap} fill calls timed out without answers",
                all(r.get("result") == "timeout" and r.get("answers") == [] for r in results),
                f"{len(results)} calls in {dt:.3f}s",
            )
            payload = await cache()
            pending = payload.get("pending_dns_queries")
            self.check(
                "in-flight table is full and entries are retained (timed-out, not reclaimed)",
                pending == cap and payload.get("dns_capacity", {}).get("pending") == cap,
                f"pending={pending} cap={cap}",
            )

            # --------------------------------- 2. reclaim + new query goes out
            print("\n[2] new query reclaims the oldest timed-out transaction")
            before = (await cache()).get("dns_capacity", {}).get("counters", {})
            t0 = time.monotonic()
            fresh = (await client.get("/v1/a/cap.fresh.campus.local",
                                      params={"timeout": 2})).json()
            dt = time.monotonic() - t0
            self.check(
                "new query got an authoritative answer over the reclaimed slot",
                fresh.get("result") == "ok"
                and fresh.get("source") == "authoritative"
                and fresh.get("answers") == ["10.81.0.1"],
                json.dumps({k: fresh.get(k) for k in
                            ("result", "source", "answers", "elapsed_seconds")}),
            )
            self.check("reclaim did not stall the new query (< 0.5s)", dt < 0.5, f"wall={dt:.3f}s")
            payload = await cache()
            cap_state = payload.get("dns_capacity", {})
            counters = cap_state.get("counters", {})
            last = cap_state.get("last_reclaimed") or {}
            self.check(
                "dns_slots_reclaimed went up by 1 and last_reclaimed identifies the victim",
                counters.get("dns_slots_reclaimed", 0)
                - before.get("dns_slots_reclaimed", 0) == 1
                and last.get("domain") in fill,
                json.dumps(last),
            )

            # --------------------------------- 3. reclaimed late reply discarded
            print("\n[3] wait for the reclaimed transaction's late reply")
            baseline_drops = counters.get("dns_reclaimed_late_drops", 0)
            found, payload = await wait_until(
                lambda p: p.get("dns_capacity", {}).get("counters", {})
                           .get("dns_reclaimed_late_drops", 0) > baseline_drops,
                3.0,
            )
            self.check(
                "late reply for the reclaimed transaction was dropped",
                found,
                f"dns_reclaimed_late_drops="
                f"{payload.get('dns_capacity', {}).get('counters', {}).get('dns_reclaimed_late_drops')}",
            )
            victim = last.get("domain")
            victim_entry = next((e for e in payload.get("entries", [])
                                 if e["domain"] == victim), None)
            self.check(
                "reclaimed transaction's old address never entered the cache",
                victim_entry is None,
                f"victim={victim} entry={'present' if victim_entry else 'absent'}",
            )

            # Let the remaining delayed replies arrive and drain the table.
            print("\n[4] drain the remaining timed-out transactions")
            drained, payload = await wait_until(
                lambda p: p.get("pending_dns_queries") == 0, 4.0
            )
            self.check("in-flight table drained back to 0", drained,
                       f"pending={payload.get('pending_dns_queries')}")

            # ------------------------- 5. non-reclaimed late reply refreshes cache
            print("\n[5] timed-out but NOT reclaimed call: late valid reply still refreshes cache")
            await client.delete("/admin/cache/cap.late.campus.local")
            timed = (await client.get("/v1/a/cap.late.campus.local",
                                      params={"timeout": 0.4})).json()
            self.check(
                "call timed out (authoritative delay 1.2s, TTL-cache was purged)",
                timed.get("result") == "timeout",
                json.dumps({k: timed.get(k) for k in ("result", "reason", "source")}),
            )
            payload = await cache()
            self.check(
                "timed-out transaction stays registered (not reclaimed) so the late reply can be used",
                payload.get("pending_dns_queries") == 1,
                f"pending={payload.get('pending_dns_queries')}",
            )
            refreshed, payload = await wait_until(
                lambda p: any(e["domain"] == "cap.late.campus.local"
                              for e in p.get("entries", []))
                           and p.get("stats", {}).get("late_cache_refreshes", 0) >= 1,
                2.5,
            )
            entry = next((e for e in payload.get("entries", [])
                          if e["domain"] == "cap.late.campus.local"), None)
            self.check(
                "late valid reply refreshed the cache and counted as late_cache_refreshes",
                refreshed and entry is not None and entry["addresses"] == ["10.82.0.1"],
                json.dumps(entry) if entry else "not cached",
            )
            again = (await client.get("/v1/a/cap.late.campus.local",
                                      params={"timeout": 2})).json()
            self.check(
                "follow-up lookup is answered from cache (no new transaction)",
                again.get("source") == "cache",
                f"source={again.get('source')} pending={again.get('elapsed_seconds')}s",
            )

            print(f"\n== DEMO SUMMARY: {self.ok} passed, {self.failed} failed "
                  f"({self.ok + self.failed} checks)")
            return 0 if self.failed == 0 else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", default="http://127.0.0.1:8080",
                        help="running print-proxy base URL")
    args = parser.parse_args()
    try:
        return asyncio.run(Demo(args.base).run())
    except httpx.HTTPError as exc:
        print(f"!! proxy unreachable at {args.base}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
