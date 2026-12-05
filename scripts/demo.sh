#!/usr/bin/env bash
#
# API demo for the campus print proxy DNS system.
#
# Usage:
#   ./scripts/demo.sh curl      # walk through the API against an already running stack
#                               # (default; PROXY_URL can override, e.g. http://localhost:8080)
#                               # finishes with scripts/capacity_demo.py against the same proxy
#   ./scripts/demo.sh docker    # docker compose up --build, wait healthy, then curl walkthrough
#   ./scripts/demo.sh capacity  # only the in-flight transaction cap demo (existing stack)
#   ./scripts/demo.sh selftest  # run scripts/selftest.py (boots its own local processes)
#
# In-flight cap demo: the proxy reads MAX_PENDING_DNS_TRANSACTIONS (default 64;
# compose's default is 4) and DNS_CAPACITY_POLICY (wait|busy).  capacity_demo.py
# fills every slot with timed-out calls, shows a new query reclaiming one,
# the reclaimed transaction's late reply being dropped, and an un-reclaimed
# timed-out call's late reply still refreshing the cache.  All via public APIs.
#
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${1:-curl}"
PROXY_URL="${PROXY_URL:-http://127.0.0.1:8080}"
TMPDIR_RUN="$(mktemp -d -t pp-demo-XXXXXX)"
trap 'rm -rf "$TMPDIR_RUN"' EXIT

# Prefer the active venv if it has httpx, else fall back to python3.
if [[ -n "${PYTHON:-}" ]]; then
  SCRIPT_PY="$PYTHON"
elif python3 -c 'import httpx' >/dev/null 2>&1; then
  SCRIPT_PY="python3"
elif [[ -x "$ROOT/.venv/bin/python" ]] && "$ROOT/.venv/bin/python" -c 'import httpx' >/dev/null 2>&1; then
  SCRIPT_PY="$ROOT/.venv/bin/python"
else
  SCRIPT_PY="python3"
fi

c() { curl -sS --max-time 30 "$@"; }
pp() { python3 -m json.tool 2>/dev/null || cat; }
step() { printf '\n\033[1;36m━━ %s ━━\033[0m\n' "$*"; }
ok()   { printf '\033[1;32m%s\033[0m\n' "$*"; }
warn() { printf '\033[1;33m%s\033[0m\n' "$*"; }

wait_proxy() {
  local url="$1" i
  for i in $(seq 1 60); do
    if c --max-time 3 "$url/healthz" >/dev/null 2>&1; then ok "proxy healthy at $url"; return 0; fi
    sleep 1
  done
  echo "proxy did not become healthy at $url" >&2
  return 1
}

walkthrough() {
  local base="$1"
  step "0. 健康检查"
  c "$base/healthz" | pp

  step "1. 初始化演示区（经代理透传到权威端，含延迟配置）"
  c -X PUT "$base/admin/auth/domains/print.campus.local" \
    -H 'Content-Type: application/json' \
    -d '{"addresses":["10.20.0.11","10.20.0.12"],"ttl":30,"delay":0}' | pp
  c -X PUT "$base/admin/auth/domains/late.refresh.campus.local" \
    -H 'Content-Type: application/json' \
    -d '{"addresses":["10.30.0.7"],"ttl":1,"delay":1.2}' | pp
  c -X PUT "$base/admin/auth/domains/revoke.inflight.campus.local" \
    -H 'Content-Type: application/json' \
    -d '{"addresses":["10.50.0.31"],"ttl":60,"delay":2.2}' | pp

  step "2. 正常查址（期望 source=authoritative，两条 A）"
  c "$base/v1/a/print.campus.local?timeout=2" | pp

  step "3. 立即再查（TTL 未过，期望 source=cache，无权威查询）"
  c "$base/v1/a/print.campus.local?timeout=2" | pp

  step "4. 超时回退 + 晚到刷新（late.refresh：TTL=1，权威延迟=1.2s）"
  warn "预置查询（等待权威 1.2s）..."
  c "$base/v1/a/late.refresh.campus.local?timeout=3" | pp
  sleep 1.3
  warn "以 0.4s 超时查询 -> 期望 stale_fallback（过期约 0.7s ≤ 30s）"
  c "$base/v1/a/late.refresh.campus.local?timeout=0.4" | pp
  warn "等待晚到有效回包刷新缓存（轮询计数，JSON 解析）..."
  for _ in $(seq 1 30); do
    c "$base/admin/cache" > "$TMPDIR_RUN/cache.json"
    if python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
sys.exit(0 if d.get("stats",{}).get("late_cache_refreshes",0) >= 1 else 1)' \
         "$TMPDIR_RUN/cache.json" 2>/dev/null; then break; fi
    sleep 0.1
  done
  c "$base/admin/cache" | pp
  warn "再查一次 -> 期望 source=cache（晚到回包已刷新）"
  c "$base/v1/a/late.refresh.campus.local?timeout=2" | pp

  step "5. 撤名时仍有回包在途（核心围栏场景）"
  c -X DELETE "$base/admin/cache/revoke.inflight.campus.local" >/dev/null
  warn "t=0：发起 timeout=0.8s 查询（权威 2.2s 后才回旧地址 10.50.0.31）"
  c "$base/v1/a/revoke.inflight.campus.local?timeout=0.8" > "$TMPDIR_RUN/q.json" &
  local qpid=$!
  sleep 0.4
  warn "t≈0.4s：撤名确认（协同撤名 -> 权威撤名 + 代理纪元围栏 + 清缓存）"
  c -X POST "$base/admin/revoke/revoke.inflight.campus.local" | pp
  wait "$qpid"
  warn "原 0.8s 调用的返回（期望 result=timeout、answers 为空）："
  pp < "$TMPDIR_RUN/q.json"
  warn "等待 2.3s 让旧地址回包到达 -> 应被围栏丢弃，缓存无该域，fenced_drops 增加"
  sleep 2.3
  c "$base/admin/cache" | pp
  warn "把该域延迟清零后新查询 -> 期望 NXDOMAIN"
  c -X POST "$base/admin/auth/delay" -H 'Content-Type: application/json' \
    -d '{"domain":"revoke.inflight.campus.local","seconds":0}' | pp
  c "$base/v1/a/revoke.inflight.campus.local?timeout=2" | pp

  step "6. 缓存与计数总览"
  c "$base/admin/cache" | pp
  c "$base/admin/auth/state" | pp

  step "7. UDP 在途事务上限：满额回收 + 迟到回包丢弃（现有查询/缓存 API）"
  "$SCRIPT_PY" "$ROOT/scripts/capacity_demo.py" --base "$base" || warn "capacity demo 未全部通过（见上方 FAIL）"

  ok "curl 演示完成。也可打开浏览器访问 $base/demo 使用交互式页面。"
}

case "$MODE" in
  curl)
    wait_proxy "$PROXY_URL"
    walkthrough "$PROXY_URL"
    ;;
  docker)
    if ! command -v docker >/dev/null 2>&1; then
      echo "docker not found in PATH; use './scripts/demo.sh curl' after starting the stack" >&2
      exit 1
    fi
    cd "$ROOT"
    docker compose up -d --build
    wait_proxy "http://127.0.0.1:8080"
    walkthrough "http://127.0.0.1:8080"
    ;;
  selftest)
    PYTHON_BIN="${PYTHON:-python3}"
    cd "$ROOT"
    exec "$PYTHON_BIN" scripts/selftest.py
    ;;
  capacity)
    wait_proxy "$PROXY_URL"
    cd "$ROOT"
    exec "$SCRIPT_PY" scripts/capacity_demo.py --base "$PROXY_URL"
    ;;
  *)
    echo "unknown mode: $MODE (expected curl|docker|selftest)" >&2
    exit 2
    ;;
esac
