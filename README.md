# 园区打印代理 · DNS A 记录查询服务（FastAPI + dnslib）

面向园区打印代理场景的 A 记录查询系统：一个 **FastAPI 查询接口** + 一个可**延迟应答、可撤销域名**的本地 **dnslib UDP 权威端**。实现 TTL 缓存、按调用独立计时的最长等候时间、超时后 30 秒内过期地址回退、超时后晚到有效回包仍刷新缓存、NXDOMAIN 清缓存、**撤名纪元围栏**（撤名确认前发出、晚到的旧地址既不返回也不入缓存），以及**单进程 UDP 在途事务上限**（满额回收已超时事务；否则排队（与回包等待共用本次期限）或立即返回繁忙；被回收事务的迟到回包丢弃，未回收的晚到有效回包仍刷新缓存）。

---

## 1. 需求与实现对照

| 需求 | 实现位置 | 状态 |
|---|---|---|
| FastAPI + dnslib 查询接口，请求可给“最长等候时间” | `app/proxy/main.py`（`POST /v1/query`、`GET /v1/a/{domain}?timeout=`）；`app/proxy/resolver.py` 用 `asyncio.wait_for(shield(...), timeout)` 按调用计时 | ✅ 实测 |
| 本地 UDP 权威端，能延迟应答 | `app/auth_dns/server.py` 的 `AuthDnsProtocol`；每域/全局延迟，回包在收包时**快照构建**、`loop.call_later` 延迟发出；管理面 `POST /admin/delay` | ✅ 实测（1.0/1.2/2.2s 延迟） |
| 权威端能撤销域名 | `ZoneState.revoke()` 删 A 记录并立 NXDOMAIN 墓碑；`POST /admin/domains/{name}/revoke`；撤名后新查询 rcode=3 | ✅ 实测（直连 UDP 与 HTTP 两路） |
| 缓存未过 TTL 直接答复 | `app/proxy/cache.py` `get_fresh()`；命中返回 `source="cache"`，不发 DNS | ✅ 实测（权威收包计数差值 0） |
| 否则向权威端查询 | `Resolver.query()` 缓存 miss/过期/`refresh=true` 时经 `DnsUdpClient` 发 UDP A 查询 | ✅ |
| 等到本次超时，才可用过期不超过 30 秒的地址 | 陈旧回退只在 `TimeoutError` 分支调用 `cache.get_stale(window=30)`；窗口常量 `STALE_WINDOW_SECONDS=30`（可环境变量覆盖）；边界单测 29.99/30/30.01s | ✅ 实测 stale_age≈0.7s + 边界单测 |
| 并发调用各自计时 | 每次 HTTP 请求独立 `wait_for`、独立 txid/`PendingQuery`；共享一个 UDP socket 读循环 | ✅ 实测 0.356/0.707/1.007s 三个并发调用 |
| 调用超时后，有效回包仍可刷新缓存 | `wait_for(shield(pending.future))`：超时只放弃等待，reader 仍收包并执行 `_ingest()` 写缓存；`pending.timed_out` 标记计入 `late_cache_refreshes` | ✅ 实测（刷新后 age≈0.03s，随后 cache 命中） |
| 收到 NXDOMAIN 清掉该域名缓存地址 | `_ingest()` 遇 rcode=3 即 `cache.evict()` | ✅ 实测 |
| 撤名确认前发出的查询，晚收到旧地址不能再返回或缓存 | 每域单调**撤名纪元 epoch**：发查询时记录 epoch；撤名（协同接口或权威 webhook）递增纪元并清缓存；回包入站时 epoch 不一致即 `fenced_drops`，不写缓存；若调用仍在等待则返回 `result="revoked"` | ✅ 两条路径均实测（超时后晚到丢弃 + 等待中收到 revoked） |
| 单代理进程 UDP 在途事务可配置上限；满额回收已超时调用的事务 | `MAX_PENDING_DNS_TRANSACTIONS`（默认 64，Compose 默认 4）；`DnsUdpClient._try_allocate` 满额时挑选 `timed_out=True` 中最老的一笔，移出在途表并登记 txid 墓碑后让新查询立即发出；仅“未回收”的事务保留原晚到刷新行为 | ✅ 实测（cap=4 演示回收 + cap=1 自测；见 §7.4） |
| 若每笔事务都还有调用在等：可立即报繁忙，也可等名额；排队与等回包共用本次查询期限 | `DNS_CAPACITY_POLICY=wait`（默认）：排队直到本次调用 `timeout` 到期，再按原超时规则处理（可 stale 回退）；`busy`：立即返回 `result="busy"/reason="dns_capacity_exhausted"` | ✅ 两种策略实测（busy 0.004s 返回；wait 0.305s 到期） |
| 丢弃已回收事务的迟到回包；未回收的有效回包仍刷新缓存 | reader 按 txid 在途表投递；txid 不在表中但命中回收墓碑 → `dns_reclaimed_late_drops`，不进 `_ingest`、不写缓存；仍在表中的超时事务照常 `_ingest`（`late_cache_refreshes`） | ✅ 实测（回收后迟到被丢、未回收晚到刷新） |
| 缓存直答无需占位；调用到期后照原规则处理缓存回退 | 新鲜缓存分支在 `acquire` 之前返回；容量超时/繁忙与普通超时统一走 `_timeout_outcome()`（先查 30s 陈旧窗口） | ✅ 实测（表满 1/1 时 cache 命中 0.003s 且权威计数不变） |
| 用 Docker Compose 启动服务，通过现有查询和缓存 API 演示满额回收与迟到回包 | `docker-compose.yml` 暴露 `MAX_PENDING_DNS_TRANSACTIONS/DNS_CAPACITY_POLICY`；`scripts/capacity_demo.py` 仅用 `/healthz`、`/v1/a`、`/admin/cache`、`/admin/auth/*` 完成全流程；`demo.sh curl|capacity` 与演示页“在途事务满额回收”按钮 | ✅ 脚本对真实进程实测 14/14（连跑两次），Compose 未在本沙箱实际 `up`（见 §8） |
| 交付前核对、自测两种关键情形、写清结果 | `tests/`（22 项）、`scripts/selftest.py`（74 项）、本文件 §7 | ✅ |
| 返回地址或失败原因，并标明权威应答/缓存命中/超时回退 | 统一响应 `result` + `source`（`authoritative`/`cache`/`stale_fallback`/`null`）+ `reason`（`nxdomain`/`dns_timeout`/`domain_revoked`/…）+ 中文 `message` | ✅ |
| Docker Compose 可启动的服务 + API 演示 | `Dockerfile`（单镜像两角色）、`docker-compose.yml`（auth-dns + print-proxy，健康检查、UDP 5353 映射 15353）、`app/proxy/static/demo.html` 交互演示页、`scripts/demo.sh`、`scripts/selftest.py` | ✅ 文件齐备；Compose 未在本沙箱实际执行（无 docker 守护进程，见 §8） |
| 交付前核对、自测两种关键情形、写清结果 | `tests/`（13 项）、`scripts/selftest.py`（50 项，连跑两次全过）、本文件 §7 | ✅ |

---

## 2. 架构与关键时序

```
                         Docker Compose / 本地进程
┌───────────────────────────────┐        UDP 5353 (容器内)      ┌──────────────────────────────┐
│  print-proxy (FastAPI/uvicorn) │  A query (txid, epoch=N)      │  auth-dns (dnslib + asyncio)  │
│  :8080                         │ ───────────────────────────▶ │  UDP :5353                    │
│                                │                               │  ZoneState: A/TTL/delay/revoked│
│  GET /v1/a/{d}?timeout=        │  delayed A reply (snapshot)   │  回包收包时构建并快照，        │
│  POST /v1/query                │ ◀───────────────────────────  │  call_later(delay) 后发出     │
│  /demo (HTML)                  │                               │                               │
│  /admin/cache /admin/revoke/*  │  HTTP admin :8081             │  FastAPI admin :8081         │
│  /admin/auth/* (透传)          │ ───────────────────────────▶ │  PUT domains / POST delay /  │
│  /internal/revoked/{d} (webhook)│ ◀─────────────────────────── │  POST revoke → webhook 代理   │
│                                │   revoke 结果(含 webhook 状态)│                               │
│  DnsCache(TTL+30s stale)       │                               └──────────────────────────────┘
│  RevocationRegistry(epoch)     │
│  DnsUdpClient(单 socket 读循环, │
│   txid→PendingQuery,           │
│   在途上限 + 回收墓碑)          │
└───────────────────────────────┘
```

**缓存/超时/在途上限决策（每次调用独立）**

1. 缓存新鲜（`now < fetched_at + ttl`）→ 直接 `cache` 返回，不产生 DNS 报文，**不占在途名额**。
2. 否则生成 txid、记录当前撤名纪元，先申请在途名额，发出 A 查询，`await wait_for(shield(pending.future), 剩余期限)`。
   - 名额申请与回包等待共用 `开始时刻 + timeout` 这一个期限。
   - 满额时先回收最老的“调用已超时”事务；若每笔仍有调用在等：`wait` 策略排队到期后按超时处理，`busy` 策略立即 `result=busy`。
3. 正常收到当前纪元的 A 回包 → reader 先写缓存，调用返回 `authoritative`。
4. 本次超时 → 标记 `pending.timed_out = True`（事务留在表中、可被回收）；**此时才**查 30 秒陈旧窗口：有 → `stale_fallback`；没有 → `timeout / dns_timeout`。
5. 超时后回包迟到：
   - 事务**未被回收** → reader 照常处理，当前纪元有效 A 记录仍刷新缓存（`late_cache_refreshes`）。
   - 事务**已被回收** → txid 只命中回收墓碑，回包直接丢弃（`dns_reclaimed_late_drops`），永不入缓存。
6. NXDOMAIN → 清缓存，调用得到 `nxdomain`。

**撤名围栏（epoch fence）时序**（自测场景 9a/9b）

```
t=0.0s  客户端发 Q（timeout=0.8 或 3.0），代理记录 epoch=0，UDP 发往权威端
        权威端收包时旧记录存在 → 构建旧地址回包并快照，调度 t=2.2s（或 1.2s）发送
t≈0.4s  调用 POST /admin/revoke/<d>
          代理 → 权威 POST /admin/domains/<d>/revoke（删记录、立 NXDOMAIN 墓碑）
          权威 → 代理 POST /internal/revoked/<d>（webhook）
          代理 epoch 0→1、清空缓存；撤名确认返回
t≈0.8s  9a：0.8s 调用超时 → 返回 timeout、无地址（等待被 shield，pending 保留）
t≈1.2s  9b：旧回包到达，调用仍在等待 → epoch 不符 → 丢弃 → 返回 revoked、无地址
t≈2.2s  9a：旧回包到达 reader → epoch 不符 → fenced_drops++，不写缓存
之后    新查询 → 权威 NXDOMAIN（延迟清零后立即），缓存始终无旧地址
```

权威端的延迟回包在**收包时刻快照**，因此撤名不会取消已调度的旧回包——这正是“撤名时仍有回包在途”的真实模拟；围栏责任在代理侧的纪元比对。撤名有两条等价入口：代理协同接口（推荐，Demo/自测使用）与直接调权威管理面（权威会 webhook 通知代理建立同样的围栏；webhook 失败不影响权威撤名，代理协同接口在 webhook 未送达时会本地补建纪元）。

**在途事务上限时序（自测场景 11，cap=1）**

```
t=0.0s  Q_old（timeout=0.3，权威延迟 2.0s）申请名额 1/1，发出
t=0.3s  Q_old 调用超时 -> timeout；事务留在表中（pending=1），等待迟到回包
t≈0.3s  Q_new（timeout=2）需要回源 -> 满额 -> 回收 Q_old（移表 + 墓碑），发出 Q_new
        Q_new 立即得到 authoritative；dns_slots_reclaimed=1，last_reclaimed=Q_old
t≈2.0s  Q_old 的迟到旧回包到达 -> 仅命中回收墓碑 -> 丢弃（dns_reclaimed_late_drops=1），不写缓存
```

对照：若表未满（cap=4），同样“调用超时”的事务**不会**被回收；其迟到回包仍刷新缓存（`late_cache_refreshes`），随后查询 `source=cache`。`wait` 策略下若全部事务都有调用在等，新调用在本次 `timeout` 内排队，到期仍无名额则返回 `timeout / dns_capacity_timeout` 并按原规则尝试陈旧回退；`busy` 策略同一时刻立即返回 `busy`。

---

## 3. 目录结构

```
.
├── Dockerfile                     # 单镜像，compose 用不同 command 跑两个角色
├── docker-compose.yml             # auth-dns(UDP 5353+admin 8081) + print-proxy(8080)
├── requirements.txt               # 运行时依赖（版本已在 Python 3.11 实测锁定）
├── requirements-dev.txt           # pytest / pytest-asyncio / PyYAML
├── pytest.ini
├── examples/zone.json             # 种子区：正常/短TTL/慢应答/晚刷新/并发/撤名在途 6 个域
├── app/
│   ├── auth_dns/
│   │   ├── state.py               # ZoneState：记录、TTL、延迟、撤名墓碑、计数
│   │   └── server.py              # dnslib UDP 协议（延迟快照发送）+ FastAPI 管理面 + webhook
│   └── proxy/
│       ├── main.py                # FastAPI 路由、生命周期、CORS、异常处理
│       ├── resolver.py            # 缓存策略/独立超时/陈旧回退/围栏/统计
│       ├── dns_client.py          # asyncio UDP 客户端：单读循环 + txid 分发 + shield 友好
│       ├── cache.py               # TTL 缓存 + 30s 陈旧窗口 + 快照
│       ├── epochs.py              # 撤名纪元注册表
│       ├── admin_client.py        # 权威管理面 httpx 客户端
│       ├── schemas.py             # 请求模型与校验边界
│       ├── validation.py          # 域名/IP 校验
│       └── static/demo.html       # 交互式 API 演示页（查询/一键场景/缓存与区状态/控制）
├── scripts/
│   ├── selftest.py                # 端到端自测：拉起真实子进程，74 项断言，输出 JSON 报告
│   ├── capacity_demo.py           # 仅用公开 API 演示在途上限：满额回收/迟到丢弃/晚到刷新
│   └── demo.sh                    # curl 演示（curl|docker|capacity|selftest 四种模式）
├── tests/
│   ├── test_core.py               # 缓存边界 + 围栏/迟到刷新/NXDOMAIN 单测（FakeClient）
│   ├── test_capacity.py           # 真实 DnsUdpClient：回收/墓碑丢弃/排队期限/busy 策略单测
│   └── test_api.py                # TestClient：健康检查/演示页/422/缓存与容量结构
└── reports/selftest-report.json   # 最近一次 selftest 机器可读报告（生成产物，gitignore）
```

---

## 4. 快速开始

### 4.1 Docker Compose（推荐）

```bash
docker compose up -d --build
# 等待两个 healthcheck 通过（约 10~20s）
docker compose ps

# 交互式演示页
open http://localhost:8080/demo        # 或 http://localhost:8080/

# 命令行 curl 编排演示（健康检查→正常查址→缓存→超时回退→撤名在途→NXDOMAIN→在途上限）
./scripts/demo.sh curl                 # 默认 PROXY_URL=http://127.0.0.1:8080
# 只跑在途事务上限演示（满额回收 / 迟到回包），仅用现有查询与缓存 API：
./scripts/demo.sh capacity
# 或一条命令完成 compose 启动 + 演示：
./scripts/demo.sh docker

# 调大/调小在途上限或切换策略后重建栈：
MAX_PENDING_DNS_TRANSACTIONS=8 DNS_CAPACITY_POLICY=busy docker compose up -d --build

# 直接对权威 UDP 端做 dig（宿主机映射 15353 -> 容器 5353/udp）
dig @127.0.0.1 -p 15353 print.campus.local A
dig @127.0.0.1 -p 15353 revoke.inflight.campus.local A   # 撤名后 status: NXDOMAIN

docker compose logs -f print-proxy auth-dns
docker compose down
```

端口：代理 API/演示页 **8080**；权威管理面 **8081**；权威 DNS UDP 容器内 5353，宿主机 **15353/udp**。

### 4.2 本地裸跑（无 Docker，已在本环境实测）

需要 Python 3.11+（开发验证用 3.11.2）：

```bash
python3 -m venv .venv && source .venv/bin/activate   # 若系统无 ensurepip 见下方说明
pip install -r requirements.txt
pip install -r requirements-dev.txt                  # 仅跑测试需要

# 一键端到端自测：自动选空闲端口拉起 auth 与 uvicorn 子进程并跑完 50 项检查
python scripts/selftest.py
# 报告：reports/selftest-report.json；服务日志在脚本打印的临时目录

# 或手动起两个服务（两个终端）：
ZONE_FILE=$PWD/examples/zone.json \
PROXY_INTERNAL_URL=http://127.0.0.1:8080 \
python -m app.auth_dns.server &

AUTH_DNS_HOST=127.0.0.1 AUTH_DNS_PORT=5353 \
AUTH_ADMIN_URL=http://127.0.0.1:8081 \
uvicorn app.proxy.main:app --host 127.0.0.1 --port 8080

./scripts/demo.sh curl
pytest -q
```

环境变量：`AUTH_DNS_HOST/PORT`（代理找权威 UDP）、`AUTH_ADMIN_URL`（代理找权威管理面）、
`STALE_WINDOW_SECONDS`（默认 30）、`MAX_PENDING_DNS_TRANSACTIONS`（单进程在途 UDP 事务上限，
默认 64；Compose 默认 4）、`DNS_CAPACITY_POLICY`（`wait` 排队到期或 `busy` 立即繁忙，默认 `wait`）；
权威端 `DNS_HOST/DNS_PORT`、`ADMIN_HOST/ADMIN_PORT`、
`ZONE_FILE`、`DEFAULT_DELAY`、`PROXY_INTERNAL_URL`（撤名 webhook 回代理地址）。

> 无 pip/ensurepip 的精简 Debian 环境（本交付沙箱即是）：可 `apt install python3-venv python3-pip`，
> 或 `python3 -m venv /tmp/pp-venv --without-pip` 后用官方 `get-pip.py` 引导，再
> `/tmp/pp-venv/bin/pip install -r requirements.txt -r requirements-dev.txt`。
> 本 README §7 的全部实测均在该 venv（Python 3.11.2）中完成。

---

## 5. API 说明

### 5.1 查询 A 记录

`GET /v1/a/{domain}?timeout=2.0&refresh=false`

`POST /v1/query`

```json
// request
{ "domain": "print.campus.local", "timeout": 2.0, "refresh": false }
```

`timeout`：**本次调用**的最长等候秒数，范围 0.05–30，默认 2.0；并发请求各自独立计时。
`refresh=true`：跳过新鲜缓存强制向权威查询（超时语义与陈旧回退规则不变）。

响应（成功示例，缓存命中）：

```json
{
  "domain": "print.campus.local",
  "result": "ok",                 // ok | nxdomain | timeout | revoked | error
  "source": "cache",             // authoritative | cache | stale_fallback | null
  "answers": ["10.20.0.11", "10.20.0.12"],
  "reason": null,                // dns_timeout | nxdomain | domain_revoked | stale_after_timeout | ...
  "message": "缓存未过 TTL，直接答复",
  "timeout_seconds": 2.0,
  "elapsed_seconds": 0.007,
  "ttl": 30,
  "ttl_remaining_seconds": 29.993,
  "age_seconds": 0.007,
  "stale_age_seconds": null,
  "epoch": 0
}
```

超时回退示例：`result=ok, source=stale_fallback, answers=[...], stale_age_seconds=0.706`，
`message` 注明使用了过期多久（≤30s）的地址。

失败示例（无陈旧可用）：

```json
{ "domain": "timeout.only.campus.local", "result": "timeout", "source": null,
  "answers": [], "reason": "dns_timeout",
  "message": "权威端在 0.40s 内未应答，且没有过期不超过 30s 的缓存地址可回退",
  "elapsed_seconds": 0.403 }
```

撤名围栏（调用仍在等待时旧回包到达）：`result="revoked", reason="domain_revoked", answers=[]`。

在途上限（`/v1/a/...` 同样适用）：满额且全部事务仍有调用在等时，
`busy` 策略立即返回 `result="busy", reason="dns_capacity_exhausted"`，`answers=[]`；
`wait` 策略在本次 `timeout` 内排队，到期仍无名额则 `result="timeout"`，
`reason="dns_capacity_timeout"`（若有过期 ≤30s 的缓存则照原规则返回 `stale_fallback`）。

参数非法返回 HTTP 422（域名正则、IP、timeout 边界）。交互式文档：`http://localhost:8080/docs`（OpenAPI 已核对，11 个路径全部注册）。

### 5.2 运维与控制接口（代理 :8080）

| 方法/路径 | 作用 |
|---|---|
| `GET /healthz` | 代理健康、陈旧窗口、上游地址、`max_pending_dns_transactions`、`dns_capacity_policy` |
| `GET /admin/cache` | 缓存条目（年龄/剩余 TTL/陈旧年龄）、撤名 epoch 表、全部计数、在途 DNS 数、`dns_capacity`（上限/策略/在途/排队者/`last_reclaimed`/容量计数） |
| `DELETE /admin/cache/{domain}` | 手动清一条缓存 |
| `POST /admin/revoke/{domain}` | **推荐撤名入口**：协同权威撤名 + 代理纪元递增 + 清缓存；返回 epoch 与权威/webhook 结果 |
| `POST /internal/revoked/{domain}` | 权威端撤名 webhook（内部）：建围栏 + 清缓存 |
| `GET /admin/auth/state` | 透传权威区状态与计数（收包/实发/延迟在途/NXDOMAIN 等） |
| `PUT|POST /admin/auth/domains/{domain}` | 写入/更新 A 记录 `{addresses, ttl, delay?}`（delay 为该域应答延迟秒） |
| `POST /admin/auth/domains/{domain}/revoke` | 纯透传权威撤名（权威会尝试 webhook） |
| `POST /admin/auth/delay` | `{domain?, seconds}` 设置全局或单域延迟 |
| `POST /admin/auth/reset` | 重置权威区与计数 |

权威管理面也直接暴露在 **:8081**（`/admin/health`、`/admin/state` 等同构），UDP DNS 在 **:5353**（compose 宿主机映射 15353）。

### 5.3 演示域名（`examples/zone.json`）

| 域名 | A 记录 | TTL | 延迟 | 用途 |
|---|---|---|---|---|
| `print.campus.local` | 10.20.0.11/12 | 30 | 0 | 正常查址、缓存命中、NXDOMAIN 清缓存 |
| `ttlshort.campus.local` | 10.20.0.99 | 2 | 0 | TTL 过期重查（自测用 1s TTL 播种） |
| `slow.print.campus.local` | 10.20.0.21 | 10 | 1.8 | 慢应答 |
| `late.refresh.campus.local` | 10.30.0.7 | 1 | 1.2 | 超时回退 + 晚到刷新 |
| `concurrent.campus.local` | 10.40.0.9 | 60 | 1.0 | 并发独立计时 |
| `revoke.inflight.campus.local` | 10.50.0.31 | 60 | 2.2 | 撤名时旧回包在途（超时路径） |

---

## 6. 自测与演示怎么跑

- **`python scripts/selftest.py`**：自包含端到端测试。自动用空闲端口启动 `app.auth_dns.server` 与
  三个真实的代理进程（主代理、`cap=1` wait 策略、`cap=1` busy 策略），用真实 UDP/HTTP 跑完 11 组
  共 74 项断言，控制台彩色 PASS/FAIL，写 `reports/selftest-report.json`，全部通过退出码 0。
- **`python scripts/capacity_demo.py --base http://127.0.0.1:8080`**（或 `./scripts/demo.sh capacity`）：
  只调用公开 API（`/healthz`、`/v1/a`、`/admin/cache`、`/admin/auth/*`），在当前代理上限内
  填满在途名额 → 回收 → 迟到回包丢弃 → 未回收晚到刷新 → 缓存直答，14 项断言；对 Compose
  起的栈可直接运行。演示页“🧮 在途事务满额回收”按钮做同样的编排。
- **`pytest -q`**：22 项快速测试（缓存 30s 边界、围栏两种时序、迟到刷新、NXDOMAIN 驱逐、
  新鲜缓存短路、容量回收/墓碑丢弃/排队期限/busy 策略、TestClient API 校验/演示页/容量结构）。
- **`./scripts/demo.sh docker`**：Compose 起栈后执行 curl 编排；**`./scripts/demo.sh curl`**
  对已运行栈演示；浏览器打开 `/demo` 可点按“一键场景”，页面内有实时日志、来源徽标、
  缓存/区状态表和控制表单。

---

## 7. 实测结果（本环境真实执行记录）

环境：Linux 6.8 / Python 3.11.2（venv），依赖 fastapi 0.165.1、uvicorn 0.55.0、dnslib 0.9.26、
httpx 0.29.0、pytest 9.2.0。沙箱内**无 docker/podman 二进制与守护进程**，故 Compose 未实际 `up`；
但 compose YAML 已用 PyYAML 解析校验，且各容器启动命令（`python -m app.auth_dns.server`、
`python -m uvicorn app.proxy.main:app`，含新增的环境变量）均以相同解释器/参数在本机真实启动并通过全部场景。

### 7.1 单元/API 测试

```
$ pytest -q
......................                                                   [100%]
22 passed, 2 warnings in 0.99s
```

（warning 仅为 pytest-asyncio 循环作用域与 Starlette 对 httpx TestClient 的弃用提示，不影响结果。）

### 7.2 端到端自测（74 项全部通过）

```
$ python scripts/selftest.py
== SUMMARY: 74 passed, 0 failed (74 checks)
```

新增的第 11 组使用两个**真实的独立代理进程**（`MAX_PENDING_DNS_TRANSACTIONS=1`，
策略分别为 `wait`/`busy`）连接同一权威端，实测：

- A1–A2：唯一名额被 `timeout=0.3s` 查询占用并超时，`pending=1`（事务暂留、未回收）。
- A3–A5：新查询（timeout=2）在 **0.0011s** 得到 `authoritative` 应答；`dns_slots_reclaimed=1`，
  `last_reclaimed={"domain":"cap.old.campus.local", ...}`；墙钟 0.004s。
- A6–A7：被回收事务 2.0s 后的迟到回包被丢弃（`dns_reclaimed_late_drops=1`），缓存无该域，
  且未计入 `late_cache_refreshes`。
- B1–B4：未满额时同样超时的事务**不**被回收（`pending=1`）；其 1.2s 晚到有效回包写入缓存
  （`late_cache_refreshes=1`，条目 `age=0.044s`），再查 `source=cache`。
- C1–C3：表满 `1/1` 时对已缓存域名的直答仍 `source=cache`、墙钟 0.003s，权威收包计数不变。
- D1–D4：满额且占用者仍在等待时，`wait` 策略的新调用在 0.304s（即本次 0.3s 期限）
  返回 `timeout/reason=dns_capacity_timeout`、`dns_capacity_waits=1` 且未新增在途；
  原调用随后按时拿到权威应答，名额释放为 0。
- E1–E4：`busy` 策略在同一时刻 **0.004s** 返回 `result=busy/reason=dns_capacity_exhausted`；
  占用名额的慢查询正常返回；`capacity_busy=1`，`dns_capacity.policy=busy`。

原有 1–10 组（正常/缓存/TTL/陈旧回退/晚到刷新/并发/ NXDOMAIN/撤名围栏两路径/校验/UI）结果不变，
本轮 74 项全部通过（含 `/demo` 200，24k 字节，新增容量按钮）。

**§7.2 第一次运行的第 1–10 组关键实测数据（节选，完整见 `reports/selftest-report.json` 与运行日志）：**

- 正常查址：`source=authoritative`，两条 A 全返回，API `elapsed=0.0008s`，端到端墙钟 0.004s；
  直连 UDP 权威端同样得到两条 A。
- 缓存命中：第二次 `source=cache`，`ttl_remaining=59.993`；权威查询计数 `2 -> 2`（零上游）。
- TTL 过期（ttl=1，sleep 1.3s）：再查 `source=authoritative`，权威计数 `3 -> 4`。
- 超时回退：0.4s 超时调用返回 `source=stale_fallback`，`stale_age_seconds=0.706`，
  API 耗时 0.4013s / 墙钟 0.405s；晚到回包刷新后缓存条目 `age=0.028, ttl_remaining=0.972`，
  随后查询 `source=cache`。
- 纯超时无陈旧：`result=timeout/reason=dns_timeout`，墙钟 0.403s；1.5s 延迟的有效回包晚到后
  缓存出现 `10.60.0.5`（`age=0.03`），再查 cache 命中，`late_cache_refreshes` 计数正确。
- 并发三调用（timeout 0.35/0.7/2.0，权威延迟 1.0s）实测墙钟
  **0.356s / 0.707s / 1.007s**：前两个 timeout 无地址，第三个 authoritative 返回；
  两个短超时耗时差 `e1-e0=0.351s`（与各自超时差 0.35s 吻合），证明各自计时。
- NXDOMAIN 清缓存：协同撤名返回 `epoch=1` 且权威 webhook `delivered=true`；缓存立即无该域；
  代理查询 `result=nxdomain/source=authoritative`；直连 UDP rcode=3。
- **撤名在途 9a（调用已超时）**：Q（timeout=0.8）在 t≈0.4s 撤名时权威 `delayed_in_flight=1`；
  原调用 `elapsed=0.8002` 返回 timeout 且 answers 空；等待 2.3s 旧包到达后缓存无该域、
  `fenced_drops=1`；延迟清零后新查询 NXDOMAIN，旧地址 `10.50.0.31` 全程未返回/未缓存。
- **撤名在途 9b（调用仍在等待）**：延迟 1.2s 的旧回包到达时调用未超时，返回
  `result=revoked/reason=domain_revoked`、answers 空，墙钟 1.205s；`fenced_while_waiting=1`，缓存无条目。
- 校验/UI：空格域名与越界 timeout 均 422；`/healthz` 200；`/demo` 200（23,424 字节，含中文标题）；
  演示页内联 JS 通过 `node --check`，12 个 onclick 处理函数全部有定义；`/docs` 200，`/openapi.json` 含全部 11 个路径。

### 7.3 `scripts/demo.sh` 对真实栈实测

`./scripts/demo.sh capacity` 对本地起的真实栈（`MAX_PENDING_DNS_TRANSACTIONS=4`）连跑两轮
均为 `14 passed, 0 failed`，关键序列：

```
[1] 4 个 timeout=0.3 查询占满 4/4 名额，全部 timeout，条目暂留 pending=4
[2] 新查询 0.003s 回到 authoritative；dns_slots_reclaimed +1，last_reclaimed=cap.slot0
[3] 2.0s 后回收事务的迟到旧回包被丢弃（dns_reclaimed_late_drops=1），缓存无该域
[4] 剩余迟到回包到齐后 pending 归 0
[5] 未回收的超时调用：晚到有效回包刷新缓存，随后 source=cache
```

原有 `demo.sh curl` 的前 6 步（正常查址 → 缓存 → 超时回退 + 晚到刷新 → 撤名在途 → NXDOMAIN）
过往实测曾完整通过（`DEMO_EXIT=0`）；本轮 `demo.sh curl` 新增第 7 步（调用上面的容量演示）。

交付前核对：`bash -n scripts/demo.sh` 通过；`python -m compileall app scripts tests` 通过；
演示页内联 JS 通过 `node --check`，16 个 onclick 处理函数全部有定义；
`docker-compose.yml` YAML 解析通过且两个服务均含新环境变量；
`reports/selftest-report.json` 为 gitignore 的生成物。

---

## 8. 已实现清单与未完成项 / 限制

### 已实现

- 完整可运行的双服务系统（FastAPI 代理 + dnslib UDP 权威 + 各自管理/控制面），单镜像双角色，
  Docker Compose 含健康检查、依赖顺序、UDP 端口映射、种子区挂载与重启策略。
- 全部要求的缓存/超时/陈旧回退/晚到刷新/NXDOMAIN 驱逐/撤名纪元围栏语义，且围栏同时覆盖
  “调用已超时”和“调用仍在等待”两条路径；撤名支持代理协同入口与权威直撤 + webhook 两种触发。
- 按调用独立超时与真实并发（asyncio 单 loop、txid 分发、shield 解耦等待与收包）。
- **单进程 UDP 在途事务上限**：`MAX_PENDING_DNS_TRANSACTIONS` + `DNS_CAPACITY_POLICY`；
  满额时回收最老的已超时事务（回收墓碑防 txid 复用、迟到回包丢弃），否则按策略排队（共用本次期限）
  或立即 `busy`；缓存直答不占名额；未回收的晚到有效回包仍刷新缓存；容量指标经 `/admin/cache` 暴露。
- 结构化响应（结果码 + 来源标签 + 原因 + 耗时/TTL/陈旧年龄/纪元）、OpenAPI/Swagger、
  交互式中文演示页（含容量场景与容量指标面板）、curl/API 编排脚本、74 项端到端自测、
  22 项 pytest 与 JSON 报告。
- 输入校验（域名形态、IP、timeout/TTL/延迟范围）、环境变量解析容错（非法上限/策略回落安全默认）、
  CORS、日志、未捕获异常 JSON 化。

### 未完成 / 已知限制（如实说明）

1. **本沙箱没有 Docker/Compose 可执行程序与守护进程**，因此 `docker compose build/up`
   未在本机实际执行；已通过 YAML 校验、依赖安装（同版本 requirements）和逐条运行容器内启动命令
   （`python -m app.auth_dns.server`、`uvicorn app.proxy.main:app`，带新环境变量）等价验证，
   并用与 Compose 默认值相同的 `MAX_PENDING_DNS_TRANSACTIONS=4` 对真实进程跑通容量演示。
   在有 Docker 的环境首次 `docker compose up -d --build` 需联网拉 `python:3.12-slim` 与 PyPI 依赖。
2. **在途上限是进程内隔离的**：多 worker 各自持有一份表与缓存（当前部署为单 worker）；
   如需全局限流应使用共享计数器/网关层。Compose 默认上限 4 偏小，仅便于演示，生产按负载调大。
3. 回收只针对**调用已超时**的事务；只要仍有调用在等就不抢占（`wait` 排队或 `busy` 拒绝），
   因此上限过低 + 大量长等待调用时会出现 `dns_capacity_timeout`/`busy`（这是设计选择，非缺陷）。
   两轮排队的临界竞态（名额释放与 `wait_for` 到期同刻）下，结果按 `wait_for` 的完成顺序取其一。
4. 仅实现 **A 记录**（任务范围）；AAAA/其他 qtype 返回 NOERROR 空答，未做完整 DNS 区传输、
   DNSSEC、EDNS/大报文与 TCP DNS。
5. 状态为**内存态**：重启后区数据由 `examples/zone.json` 重新种子，运行期通过管理面写入的记录、
   缓存、撤名纪元与容量计数不持久化（演示用途；生产需接持久化/配置中心）。
6. 管理接口与内部 webhook **无鉴权/TLS**，且 Compose 把 8081 与 15353/udp、8080 映射到宿主机；
   仅限可信演示网络，生产应加认证、网络隔离与 HTTPS。
7. 未做 uvicorn 多 worker 部署（多进程下缓存/纪元/在途表不共享）；当前为单 worker asyncio，
   与自测/Compose 配置一致。
8. 延迟调度基于 `loop.call_later` 的软定时，高负载下实际发送会有轻微抖动（实测误差毫秒级）；
   自测断言均留了宽容差。
9. 未编写基于真实浏览器的自动化 UI 测试；演示页通过 JS 语法检查、处理函数绑定核对，
   其后端调用序列由 selftest/demo.sh 等价覆盖。

---

## 9. 复现实验的最短路径

```bash
# 有 Docker：
docker compose up -d --build && ./scripts/demo.sh curl
# 只演示在途上限（复用已启动的栈）：
./scripts/demo.sh capacity
# 无 Docker（本环境验证方式）：
python -m pip install -r requirements.txt   # 建议先建 venv
python scripts/selftest.py                  # 期望：74 passed, 0 failed
pytest -q                                   # 期望：22 passed
```
