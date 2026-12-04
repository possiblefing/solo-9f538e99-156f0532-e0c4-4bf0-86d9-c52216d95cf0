# 遥测抓包台（Flask + UDP + PCAP）

遥测读数突然跳变时，网管可以在网页上点击“开始抓包”：系统**冻结点击瞬间滚动窗口中最近的 N 包**（标记前回看），再**收录之后到达的 M 包**（标记后），按实际接收顺序生成 Wireshark 可直接打开的 PCAP。支持多个抓包**重叠**，滚动留存、进行中抓包的报文正文与预留名额在同一个槽位池（共 S 槽）中共享；同一报文被多处引用时只占一个正文槽。

## 功能对照

| 需求 | 实现 |
| --- | --- |
| Flask 抓包页 | `app/web.py` + `app/templates/index.html` + `app/static/`，单页仪表盘，1s 轮询 |
| 可发送定长报文的本地 UDP 样例 | `app/sender.py`（`TLM1` 定长协议，含序号/时间戳/遥测读数/跳变点），CLI `scripts/udp_sender.py`，网页也可触发突发发送 |
| 接收端滚动保留最近 N 包 | `CaptureManager` 中 `deque` 滚动窗口，UDP 守护线程实时收包 |
| 点抓包留住 N 包、再收 M 包、按实收顺序出 PCAP | 创建时快照当前 N 个滚动报文（加引用钉住），随后每个到达报文按序计入该会话，满 M 即 `app/pcap.py` 生成 PCAP |
| N、M、总槽数开场设置 | 环境变量 `N_HISTORY` / `M_POST` / `SLOT_TOTAL`（启动时读取，改后重启生效） |
| 抓包可重叠 | 每次点击独立会话；所有进行中会话都收到同样的后续报文流 |
| 槽位共享、同一报文只占一槽 | 正文只存一份（`_bodies[pid]`），引用者集合 `_owners[pid]`（`rolling` + 各抓包 id）；滚动与多个重叠抓包共享同一 `Packet` 对象 |
| 历史不足 / 留不出整段空间则拒绝 | 准入条件：`滚动包数 >= N` 且 `已用 + 预留 + M <= S`；拒绝返回 409 + 原因码 `HISTORY_INSUFFICIENT` / `SLOTS_FULL`，拒绝不建会话，已受理抓包与滚动收包照常 |
| 网页显示已用和预留槽数 | 统计卡片 + 槽位堆叠条（已用/预留/空闲）+ 准入余量 |
| 下载 / 删除已完成抓包 | `GET /api/captures/<id>/pcap` 下载；`DELETE /api/captures/<id>` 删除记录与 PCAP；进行中禁删（409 `IN_PROGRESS`） |
| **弱链路 gzip 协商下载** | 按 `Accept-Encoding` 协商：接受 gzip（q>0）回 `Content-Encoding: gzip`，否则原样返回；见下节「gzip 协商与压缩池」 |
| **缓存区分编码 / 文件名照旧 / 解码一致** | gzip 产物按 `(抓包 id, "gzip")` 缓存，原件仍是封盘的 `cap.pcap_bytes`；`Content-Disposition` 文件名始终是 `telemetry-XXXX-<id8>.pcap`；自测逐字节断言 `gzip.decompress(线上体) == 原 PCAP` |
| **启动设定并发压缩抓包数 K** | 环境变量 `GZIP_MAX_CONCURRENT`（默认 2，上限 64，启动时读取）；信号量限制同时压缩的**抓包数** |
| **同份并发只压一次** | 同一抓包的并发 gzip 请求走 per-capture 单飞 `_Job`：首个请求压缩，其余等待同一事件并拿到相同字节；等待者不占压缩名额 |
| **名额满策略 / 压缩失败策略** | 名额满时：`gzip, identity`/`*` 双编码请求立即回原件（响应头 `X-Gzip-Fallback: slots-busy`），纯 gzip 请求排队等名额；压缩失败且客户端可收原文时照常发原件（`X-Gzip-Fallback: compression-failed`），纯 gzip 回 `503 GZIP_COMPRESS_FAILED` + `Retry-After` 提示重试；失败不缓存，可重试 |
| **页面显示实际编码与线上字节** | 抓包记录表新增「传输编码 / 线上字节」列（最近一次下载的编码、线上字节、省幅、回落标记）；新增「gzip 下载压缩池」面板（K/活跃/缓存/压缩次数/命中/合并/回落/失败/gzip·原文下载数）；`/api/stats.gzip` 与每条 `capture.transfer` 同源 |
| Docker Compose 启动 | `Dockerfile`（python:3.12-slim + Flask）+ `docker-compose.yml`（透传 `GZIP_MAX_CONCURRENT`）；`scripts/gzip_demo.py` 已随镜像 `COPY scripts` 打入，可容器内/宿主机一键演示 |

## 槽位记账口径

- **已用槽 `used`**：池中当前唯一报文正文数。正文在仍被滚动窗口或任一**进行中**抓包引用时保留；抓包完成、PCAP 封盘后释放该会话的正文引用（PCAP 字节本身是自包含交付物，下载/删除针对抓包记录）。
- **预留槽 `reserved`**：所有进行中抓包尚未收齐的后续包名额之和 `Σ(M − 已收)`。重叠抓包会共享同一个到达正文，但名额按会话保守累计。
- **准入**：新抓包的 N 个历史包已在滚动窗口中（计入 `used`），只需为 M 个未来包增加承诺，故检查 `used + reserved + M ≤ S`。该不变量在收包/完成/拒绝各事件后均成立（自测中有断言）。
- 建议配置 `S ≥ N + M`（单个抓包的峰值段长）；需要同时保留多个重叠抓包的预留时按 `S ≥ 当前 used + Σ 各会话剩余 M` 理解。

## gzip 协商下载与压缩池（弱链路优化）

### 协商规则（`app/gzip_service.py::negotiate_encoding`）

- 请求**不带** `Accept-Encoding`（旧客户端、裸 curl）或头为空：直接下载原 PCAP。
- `Accept-Encoding: identity`、`gzip;q=0`、或只含本服务不支持的编码（如 `br`）：直接下载原 PCAP。
- 头中 `gzip` 的 q>0（或 `*` q>0 且未把 `gzip` 置 q=0）：优先返回 gzip 正文，响应带
  `Content-Encoding: gzip`、`Vary: Accept-Encoding`、`Content-Length`=线上 gzip 字节数，
  以及 `X-Gzip-Original-Size / X-Gzip-Compressed-Size / X-Gzip-Compress-Ms`。
- `Accept-Encoding: gzip, identity`、`gzip, *` 这类**同时接受两种编码**的请求，记为 `raw_accepted=True`；
  浏览器常见的 `gzip, deflate, br, zstd`（不含 identity）按**纯 gzip 客户端**处理（本服务只产 gzip/原文）。
- 无论哪种编码，`Content-Disposition` 的文件名始终是封盘时的 `telemetry-XXXX-<id8>.pcap`；
  gzip 只是传输编码，客户端（浏览器/curl `--compressed`/`gzip -dc`）解压后得到的字节与原 PCAP **逐字节相同**
  （gzip 用 `mtime=0` 确定性输出，自测用 `gzip.decompress` 与原件 `cmp`/等值断言）。

### 缓存、单飞与名额

- 原件只有一份：`Capture.pcap_bytes`（封盘 PCAP）。gzip 产物缓存在 `GzipService._cache`，
  键为 `(capture_id, "gzip")`——**缓存按编码区分**，identity 永远走原件，两者互不覆盖。
  删除抓包时 `invalidate(cid)` 同时清掉 gzip 缓存与该抓包的最近下载记录。
- **同份并发共用一次压缩**：同一 `cid` 的 gzip 请求只有第一个成为 leader 执行 `gzip.compress`，
  其余请求挂在同一个 `_Job.event` 上等待并拿到同一 `GzipEntry`（计数器 `coalesced_requests`）；
  后续请求命中缓存（`cache_hits`）。合并等待者**不占压缩名额**。
- **并发名额 K**：`GZIP_MAX_CONCURRENT`（启动环境变量，默认 2，clamp 到 1..64）。
  leader 在压缩前获取 `BoundedSemaphore(K)`，压缩完在 `finally` 中释放；名额统计的是
  “正在压缩的抓包数”，与该抓包有多少个并发下载请求无关。
- **名额用完时的策略**（`app/web.py` 下载路由）：
  1. 双编码请求（`raw_accepted`）且 `active == K`：按需求允许的方案**立即回原件**，
     记 `X-Gzip-Fallback: slots-busy` 与计数 `raw_fallback_slots_busy`，不创建压缩任务；
  2. 纯 gzip 请求：进入 `get_gzip` 单飞队列，leader 阻塞等待信号量（等待上限 120 s，
     超时回 `503 GZIP_SLOT_BUSY` + `Retry-After`），名额释放后压缩并交付 gzip。
- **压缩失败**：压缩异常被包装为 `CompressionFailed` 并唤醒所有同份等待者；失败**不写缓存**，
  下次请求会重新压缩（即“重试”）。此时：
  - 客户端也接受原文（`raw_accepted`）：照常返回 200 原件，加 `X-Gzip-Fallback: compression-failed`；
  - 纯 gzip 客户端：返回 `503 GZIP_COMPRESS_FAILED`（JSON，中文提示“请稍后重试；
    或发送 `Accept-Encoding: identity` 直接下载原件”，带 `Retry-After: 2`）。

### 页面与 API 可见性

- 抓包记录表新增「传输编码 / 线上字节」列：已下载过的抓包显示最近一次实际编码徽标
  （`gzip`/`原文`）、线上字节数、相对原件的省幅、时间与回落标记；尚未下载但已有 gzip 缓存时
  显示缓存大小与预估省幅；否则显示“待下载协商”。
- 「gzip 下载压缩池」面板与 `GET /api/stats` 的 `stats.gzip` 给出：`max_concurrent`、
  `active`、`queued_jobs`、`cached_captures`、`compress_runs`、`cache_hits`、
  `coalesced_requests`、`failures`、`last_compress_ms`、`gzip_downloads`、`raw_downloads`、
  `raw_fallback_slots_busy`、`raw_fallback_compression_failed`、`last_error`。
- 每条抓包摘要新增 `transfer = {last_download: {...}, gzip_cache: {...}}`
  （`GET /api/captures`、`/<id>`、`/api/stats`、DELETE 响应均带）。

### 命令行演示

```bash
# gzip 协商（保留线上压缩体与响应头）
CID=<抓包 id>
curl -sS -H 'Accept-Encoding: gzip' -D /tmp/gz.h -o /tmp/cap.pcap.gz \
  http://localhost:8080/api/captures/$CID/pcap
grep -iE 'content-encoding|content-length|content-disposition' /tmp/gz.h
gzip -dc /tmp/cap.pcap.gz | cmp - <(curl -sS http://localhost:8080/api/captures/$CID/pcap)
# 旧客户端：不带 Accept-Encoding 即原件
curl -sS -o cap.pcap http://localhost:8080/api/captures/$CID/pcap
# 一键脚本：发样例 -> 抓包 -> 六种 Accept-Encoding 矩阵 -> 12 路同份并发 -> 打印压缩池
python3 scripts/gzip_demo.py --base http://127.0.0.1:8080 --udp-port 9999
# 满额争用演练：把 K 设为 1 启动，再用自测中的门控压缩场景（tests/selftest.py U6）复现排队/直出
GZIP_MAX_CONCURRENT=1 N_HISTORY=8 M_POST=8 SLOT_TOTAL=64 docker compose up --build
```

## 快速开始（Docker Compose）

```bash
docker compose up --build
# 网页：http://localhost:8080
# UDP：宿主机 9999/udp -> 容器 9999/udp
```

自定义参数（开场设置；`GZIP_MAX_CONCURRENT` 为本次新增的 gzip 并发压缩抓包数 K）：

```bash
N_HISTORY=8 M_POST=8 SLOT_TOTAL=64 GZIP_MAX_CONCURRENT=2 \
  WEB_PORT=8080 UDP_PORT=9999 docker compose up --build
```

### 发送样例报文

宿主机（需要 python3，仅用标准库）：

```bash
# 先发一批凑满 N=20 历史；网页点“开始抓包”；再发 M+ 包
python3 scripts/udp_sender.py --host 127.0.0.1 --port 9999 \
  --count 80 --interval 0.05 --size 128 --jump-at 40
```

容器内：

```bash
docker compose exec pcap-web python -m app.sender \
  --host 127.0.0.1 --port 9999 --count 80 --interval 0.05 --jump-at 40
```

或用 compose 自带的一次性发送服务（在 compose 网络内以服务名 `pcap-web` 寻址）：

```bash
docker compose --profile sender run --rm udp-sender \
  --count 120 --interval 0.05 --jump-at 60
```

网页上也有“发送样例报文”面板，可设置包数/间隔/定长/跳变点，后台线程突发发送，结果实时反映在统计中。

### 推荐人工演练路径（验证“跳变前后回看”）

1. `docker compose up --build`，打开 http://localhost:8080，确认顶部配置 N=20 / M=20 / S=200。
2. 用样例发送器先发 30 包（`--count 30`，跳变点可设 15），等滚动窗口显示 20/20。
3. 网页点 **● 开始抓包**（可连点两次制造两个重叠抓包）。
4. 再发 30 包（`--count 30 --jump-at 10`），等待抓包状态变为“已完成”。
5. 点“下载 PCAP”，用 Wireshark 打开；过滤器可用 `udp`，载荷为 `TLM1` 定长报文，序号连续，读数在跳变点突变。
6. 小槽位拒绝演练：`N_HISTORY=4 M_POST=4 SLOT_TOTAL=12` 启动，发 4 包后连点 3 次抓包——第 1、2 次受理（台账 8、12），第 3 次返回 409 `SLOTS_FULL`；此时继续发包，已受理的两个抓包照常完成。

## HTTP API

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/` | 抓包页 |
| GET | `/api/config` | 启动配置 N/M/S/`gzip_max_concurrent`/端口等 |
| GET | `/api/stats` | 全量状态：计数、槽位、滚动报文、抓包列表（含每条 `transfer` 实际编码/线上字节）、最近拒绝、`gzip` 压缩池计数 |
| POST | `/api/captures` | 发起抓包；成功 201，拒绝 409（`HISTORY_INSUFFICIENT` / `SLOTS_FULL`） |
| GET | `/api/captures` | 抓包列表（新→旧，含 `transfer`） |
| GET | `/api/captures/<id>` | 详情（含 history/post 序号与 `transfer`） |
| GET | `/api/captures/<id>/pcap` | 下载 PCAP：按 `Accept-Encoding` 协商 gzip/原文（未完成 409，不存在 404；纯 gzip 压缩失败 503 `GZIP_COMPRESS_FAILED`，等名额超时 503 `GZIP_SLOT_BUSY`） |
| DELETE | `/api/captures/<id>` | 删除已完成抓包（进行中 409），同时清除其 gzip 缓存与下载记录 |
| POST | `/api/sample/send` | 网页触发定长样例突发 `{count,interval_ms,size,jump_at}` |
| GET | `/api/sample/jobs` | 样例发送任务状态 |
| GET | `/api/health` | 健康检查 |

## 本地自测

```bash
bash tests/run_selftest.sh
# 或指定解释器：PYTHON=/path/to/python bash tests/run_selftest.sh
```

`tests/selftest.py` 分三层（`bash tests/run_selftest.sh` 一键全跑）：

- **Part 1 进程内（槽位池）**：历史不足拒绝、正常 N+M 顺序、重叠抓包正文共享（12 个会话引用只对应 6 份正文）、S=12 第三次重叠 `SLOTS_FULL`、拒绝后已受理抓包与滚动继续、删除。
- **Part 1b gzip（进程内 + 真实 Flask 路由 `test_client`，压缩函数可注入门控/故障）**：
  - U4 协商解析 12 例（无头/空/`gzip`/`gzip, identity`/浏览器式/`identity`/`gzip;q=0`/`br`/`*`/q 值/`identity;q=0`）；
  - U5 **同份并发**：8 线程并发同一抓包 gzip，门控压缩器断言只调用 1 次、7 个请求合并到同一 `_Job`、8 份产物字节相同且 `gzip.decompress` 与原 PCAP 相等，二次请求命中缓存；
  - U6 **满额下载另一份**：K=1 且 A 的压缩被门控占住唯一名额时，B 的 `gzip, identity` 请求 0.01 s 内立即回原件（`X-Gzip-Fallback: slots-busy`、台账记 identity/原字节）；B 的纯 `gzip` 请求确认阻塞排队，A 释放后 B 拿到正确 gzip；两个抓包各只压缩 1 次、双编码回落计数正确；
  - U7 **压缩失败**：注入压缩异常时纯 gzip → 503 `GZIP_COMPRESS_FAILED` + 中文重试提示 + `Retry-After: 2`；`gzip, identity` → 200 原件 + `compression-failed` 标记；无头 → 原件；修复压缩器后纯 gzip 重试成功且解压一致（失败不缓存）；
  - U8 删除抓包后 gzip 缓存/下载记录失效、再下载 404。
- **Part 2 端到端**：用随机端口启动真实 `python -m app.main` 子进程（环境 `GZIP_MAX_CONCURRENT=2`），经 HTTP + 真实 UDP 完成原有全部场景（空历史/半窗拒绝 → 双重叠受理 → 第三次满额拒绝 → 发 M 包双完成 → 下载 PCAP 核对序号 `1..8` 与字节一致 → 删除/404/进行中禁删 → 新段落 `[5..12]` → 网页样例任务 → 终态不变量），并新增：
  - E11 真实 HTTP gzip 矩阵：无头/`identity`/`gzip`/`gzip, identity`/`gzip;q=0`/`br` 六种头的状态码、`Content-Encoding`、`Vary`、`Content-Length`、`X-Gzip-*`、文件名不变，gzip 体 `gzip.decompress` 与原件逐字节相等；`/api/stats.gzip` 计数（G 只压缩 1 次、重复协商命中缓存）与抓包 `transfer` 台账；页面含新面板/列标记、`app.js` 含新渲染函数；
  - E12 对全新抓包 H 发 8 路屏障并发真实 gzip：全部 200/gzip/解压一致，服务端 `compress_runs` 增量恰为 1。

另附独立演示脚本 `scripts/gzip_demo.py`（仅标准库 + 仓库内 `app.sender`）：自动凑历史/建抓包/发后续包，打印协商矩阵、压缩率、12 路同份并发的压缩次数增量与压缩池 JSON；本次交付环境实测 34 项断言全过。

## 实测结果（本交付环境，2026-12-04）

沙箱为 Debian 12 / Python 3.11.2，**无 docker 二进制与守护进程**；为运行自测，在 `/tmp/pcapvenv` 引导了 pip 并安装 Flask 3.1.3（与容器内 `python:3.12-slim` + `requirements.txt` 同一依赖约束）。

- `python -m py_compile app/*.py tests/selftest.py scripts/udp_sender.py`：全部通过。
- `node --check app/static/app.js`：通过；`docker-compose.yml` 经 PyYAML 解析通过。
- `bash tests/run_selftest.sh`（即 README 中文档化入口）：**60 项检查全部通过，0 失败**，退出码 0。关键结果：
  - 历史不足：0 包、2/4 包时 `POST /api/captures` 均返回 `409 HISTORY_INSUFFICIENT`；集齐 4 包后受理。
  - 重叠抓包：N=M=4、S=12 下连开 A、B 两个重叠抓包，台账 `used=4 reserved=8`；第三个抓包返回 `409 SLOTS_FULL`（明细 `used=4 reserved=8 need=4 S=12 headroom=0`），记录中只有 A、B。
  - 拒绝后行为：A、B 照常收满 M=4 并完成，PCAP 各 8 条记录、载荷序号严格为 `1..8`；随后继续收 3 包，滚动窗口正确滑动为 `[8,9,10,11]`，全程 `used+reserved ≤ S`。
  - 正文共享：S=16 场景两个完全重叠抓包在收到 2 个后续包时，会话引用合计 12 个报文出现，池中唯一正文仅 6 份；两个 PCAP 字节完全相同。
  - 生命周期：删除已完成抓包 `200`、重复删除/下载已删记录 `404`；删除进行中抓包 `409 IN_PROGRESS`；新抓包冻结当前滚动 `[5..8]` + 后续 `[9..12]`，PCAP 序号 `[5..12]`。
  - 网页样例端点 `POST /api/sample/send` → `202`，任务完成后累计实收 15 包、滚动仍为 N=4。
- 真实规模冒烟（N=20/M=20/S=200，脚本 `/tmp/pcap-smoke/smoke_verify.py`）：先发 30 包（第 15 包起读数跳变），滚动正确保留 seq 11–30（`used=20`）；连开 A/B 两个重叠抓包（`used=20 reserved=40`）；再发 30 包（第 2 段第 10 包即 seq40 再次跳变），A/B 均在收满 20 包后完成，PCAP 各 40 帧。用独立的 **scapy 2.8.0 `rdpcap`** 解析下载的 PCAP：40 帧全部含 Ethernet/IP/UDP/Raw，UDP 目的端口正确；载荷序号严格为 `11..50`；遥测读数序列与跳变点完全吻合（11–14=25.00，15–30=98.76，31–39=25.00，40–50=98.76，标志位一致）；逐帧复核 IPv4 头校验和与 UDP 校验和全部正确；A/B 下载字节一致。`GET /`、`/static/app.js`、`/static/style.css` 均 200；`python3 scripts/udp_sender.py --help` 在系统 Python（仅标准库）下正常。

> 说明：以上端到端测试均以与容器 `CMD` 完全相同的入口 `python -m app.main` 在本机真实起进程、真实绑定 UDP 端口、真实 HTTP 调用完成；PCAP 经 scapy 独立解码验证，等价于 Wireshark 的解析路径。Docker Compose 的实际 `build/up` 因沙箱无容器运行时未能在此执行，需在装有 Docker 的环境按“快速开始”验证（配置与 Dockerfile 已静态核对）。

### gzip 协商增强（第二轮交付，2026-12-04）

同一沙箱（Debian 12 / Python 3.11.2 / Node v22.23.4，**仍无 docker、podman 与 `/var/run/docker.sock`**）。本轮系统 Python 无 Flask 且无 `ensurepip`/`venv`，先经官方 `get-pip.py` 引导 pip，再把 **Flask 3.1.3**（与容器 `python:3.12-slim` + `requirements.txt` 同约束）分别装到 `/tmp/pylibs`（`--target`）与用户站点（`--user --break-system-packages`），使文档化入口 `bash tests/run_selftest.sh` 用 `/usr/bin/python3` 即可运行；PyYAML 装到 `/tmp/pylibs` 校验 compose。

- **改动前基线**：`PYTHONPATH=/tmp/pylibs bash tests/run_selftest.sh` → 原套件 **60/60 通过**，确认在干净基线上开发。
- **静态核对**：`python3 -m py_compile app/*.py tests/selftest.py scripts/gzip_demo.py scripts/udp_sender.py` 全部通过；`node --check app/static/app.js` 通过；`docker-compose.yml` 经 PyYAML 解析通过且 `GZIP_MAX_CONCURRENT: "${GZIP_MAX_CONCURRENT:-2}"` 正确插值；`.dockerignore` 不排除 `scripts/`，新演示脚本会被 `COPY scripts ./scripts` 打入镜像。
- **最终自测（文档化入口，无额外环境变量）**：`env -u PYTHONPATH bash tests/run_selftest.sh`（解释器 `/usr/bin/python3`，用户站点 Flask 3.1.3）→ **`RESULT: 140 checks passed, 0 failed`，退出码 0**（原 60 项 + 新增 Part 1b 52 项 + E11/E12 等 28 项；日志 `/tmp/selftest-final2.log`）。三个指定场景的关键实测：
  - **同份并发**（U5，门控压缩器）：8 线程并发同一抓包 gzip，压缩器调用计数 `calls=1`、`coalesced_requests=7`，8 份产物字节相同，`gzip.decompress` 与 1512 B 原 PCAP 相等；二次请求 `cache_hits=1`。
  - **满额下载另一份**（U6，K=1）：A 的压缩被门控占住唯一名额（`active=1/1`、`slots_available=False`）；B 的 `Accept-Encoding: gzip, identity` 请求 **0.01 s** 返回 200 原件（1512 B 逐字节相等，头 `X-Gzip-Fallback: slots-busy`，台账 `encoding=identity/wire_bytes=1512/fallback=slots-busy`）；B 的纯 `gzip` 请求在 0.6 s 后仍阻塞（线程存活、无响应），释放 A 门控后 B 返回 `200 Content-Encoding: gzip` 且解压等于 B 原件；终态 `compress_runs=2`、双编码回落计数 2、失败 0。
  - **压缩失败**（U7，注入 `RuntimeError`）：纯 gzip → **503 `GZIP_COMPRESS_FAILED`**、JSON 含“重试”提示、`Retry-After: 2`；`gzip, identity` → 200 原件且 `X-Gzip-Fallback: compression-failed`；无头 → 200 原件；故障解除后纯 gzip 重试 → 200 gzip 且解压一致（`failures=2 runs=1`，证明失败不缓存、可重试）；U8 验证删除后缓存/台账清空且 404。
  - **真实 HTTP 矩阵**（E11，真实子进程 + 真实 stdlib gzip，K=2）：六种头全部符合协商表；`gzip` 响应 `Content-Encoding: gzip`、`Content-Length=538`（与体一致）、`Vary: Accept-Encoding`、文件名 `telemetry-0004-39bab669.pcap` 不变；`gzip.decompress` 与无头原件（1512 B）逐字节相等；G 历经 3 次 gzip 协商 `compress_runs=1 cache_hits=2`；抓包 `transfer.last_download` 记录 `encoding=gzip wire_bytes=538 ratio=0.6442`。E12 对新抓包 8 路屏障并发 → 全部 200/gzip/解压一致，`compress_runs` 增量恰为 1。
- **本机起真实栈做演示**（无 Docker，故用与 Dockerfile `CMD` 相同的 `python -m app.main`，套用 compose 的环境变量，仅把宿主端口换成 18080/19999 避免冲突）：启动日志含 `gzip_concurrent=2 udp=127.0.0.1:19999 web=127.0.0.1:18080`。运行 `python3 scripts/gzip_demo.py --base http://127.0.0.1:18080 --udp-port 19999` → **`DEMO RESULT: 34 checks passed, 0 failed`**（日志 `/tmp/gzip-demo-final.log`）。真实数据：N=M=20、128 B 定长报文的抓包原件 **7464 B**，gzip 线上 **1203 B（省 83.9%）**（另一抓包 curl 实测 7464→**1189 B，省 84.1%**，压缩耗时约 0.2–0.9 ms）；`curl -H 'Accept-Encoding: gzip' -D headers -o cap.pcap.gz` 后 `gzip -dc cap.pcap.gz | cmp - <(curl 原件)` 输出 `CMP_OK byte-identical`，`file` 分别识别为 `pcap capture file ... (Ethernet)` 与 `gzip compressed data ... original size ... 7464`；gzip 响应头实测含 `Content-Encoding: gzip`、`Content-Length: 1189`、`Content-Disposition: attachment; filename="telemetry-0002-5f64450a.pcap"`、`Vary: Accept-Encoding`、`X-Gzip-Original-Size: 7464`。12 路同份并发（新抓包）实测 `压缩次数增量=1`，一次运行 + 2 个合并等待 + 9 个缓存命中正好覆盖 12 个请求（压缩太快时多数后来者走缓存；真正的 7 等待合并由 U5 门控测试确定性覆盖）。演示结束时 `/api/stats.gzip`：`max_concurrent=2 active=0 cached_captures=2 compress_runs=2 cache_hits=10 coalesced_requests=2 failures=0 gzip_downloads=14 raw_downloads=5`。
- **页面渲染核对**：`GET /` 含 `cfg-gzip`/`gzip-grid`/`gz-active`/`gz-downloads` 与“传输编码 / 线上字节”列；`/static/app.js`、`/static/style.css` 均 200。另写了一个不依赖浏览器的 Node 最小 DOM 桩（`/tmp/ui-smoke/ui_smoke.js`，仓库外一次性脚本）加载**真实 `app/static/app.js`** 并喂入真实 `/api/stats` 夹具：15 项渲染断言全过——gzip 徽标、`1.2 KB` 线上字节、`84%` 省幅、原文徽标、删除按钮、下载锚点保留 `telemetry-0002-*.pcap` 文件名、配置 chip `K=2`、池面板 `0/2`、缓存/压缩次数瓦片、下载计数 `15 / 6` 与面板 meta 文案均正确。
- 过程中新增的 E11/U7 曾抓到新 503 路径误用“元组 + 设 headers”导致 500 的问题，已把 `_err` 统一改为返回带 `status_code` 的 `Response`（支持 `headers=`），修复后全套 140 项通过；gzip leader 路径也重构为 `try/finally` 保证信号量名额必定释放。

> Docker Compose 的 `build/up` 仍因本沙箱无容器运行时未实际执行；上述演示以容器同一入口、同一依赖约束、同一 compose 环境变量完成。在装有 Docker 的机器上，按“快速开始”执行 `docker compose up --build` 后，可用 `python3 scripts/gzip_demo.py --base http://localhost:8080 --udp-port 9999`（宿主机）或 `docker compose exec pcap-web python scripts/gzip_demo.py --base http://127.0.0.1:8000 --udp-port 9999`（容器内）复现本节全部结果。

## 目录结构

```
.
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── scripts/udp_sender.py      # 宿主机样例发送 CLI 包装
├── scripts/gzip_demo.py       # gzip 协商矩阵 + 同份并发演示驱动（标准库）
├── tests/selftest.py          # 自测（槽位单元 + gzip 门控/故障 + HTTP/UDP 端到端）
├── tests/run_selftest.sh
├── app/
│   ├── config.py              # 启动配置（环境变量，含 GZIP_MAX_CONCURRENT=K）
│   ├── pcap.py                # 手写 PCAP 封装/解析（Ethernet/IPv4/UDP + 校验和）
│   ├── sender.py               # 定长 TLM1 样例发送器 + CLI
│   ├── pool.py                # 槽位池 / 滚动窗口 / 抓包会话与准入
│   ├── gzip_service.py        # Accept-Encoding 协商 + gzip 按编码缓存/单飞/名额池
│   ├── udp_receiver.py        # UDP 接收线程（IP_PKTINFO 取目的地址）
│   ├── web.py                  # Flask 路由、gzip 下载策略与网页样例任务
│   ├── main.py                 # 入口：起 UDP 线程 + Flask
│   ├── templates/index.html
│   └── static/{style.css,app.js}
└── README.md
```

## 未完成项 / 限制

- 本构建沙箱内没有 Docker 守护进程（`docker`/`podman` 命令与 `/var/run/docker.sock` 均不存在），因此 **Compose 未在本机实际 `build/up`**；已用与容器 `CMD` 完全相同的 `python -m app.main`（系统 Python 3.11 + 用户站点 Flask 3.1.3，与 `requirements.txt` 同一约束）套用 `docker-compose.yml` 的环境变量真实起进程，跑完 140 项自测与 `scripts/gzip_demo.py` 34 项演示。`Dockerfile` 基于 `python:3.12-slim`、依赖仅 `Flask`（gzip 用标准库），Compose 文件已通过 YAML 解析；需在装 Docker 的环境按“快速开始”做一次实际 `docker compose up --build` 验收。
- gzip 是唯一实现的传输压缩编码：解析器能识别 q 值与 `*`，但对 `deflate`/`br`/`zstd` 只回原件（不会 406）。浏览器默认头 `Accept-Encoding: gzip, deflate, br, zstd` 不含 `identity`，按本任务的策略分类属于“只收 gzip”：成功路径正常（实测/自测覆盖），仅在压缩失败时会收到 503 重试提示而非自动原文回落；若希望对这类浏览器也“失败即发原文”，可把失败回落条件放宽为“未显式 `identity;q=0`”，是一处待确认的策略取舍。
- gzip 缓存为进程内字典、按抓包生命周期存在（删除抓包即失效），没有 LRU/字节上限与持久化；K 限制的是并发压缩数而非缓存份数。PCAP 与抓包记录同样保存在进程内存（槽位模型本身就是内存池），容器重启后记录清空；未做持久化卷/鉴权/多 worker（`app.run(threaded=True)` 单进程多线程，状态由锁与协调器保护；gzip 单飞/信号量均为进程内原语，多 worker 部署需改为共享缓存/分布式单飞）。
- 满额排队与压缩失败的确定性演练通过 `GzipService(compress_fn=...)` 依赖注入 + Flask `test_client` 在自测 U6/U7 完成（门控压缩器/故障压缩器）；**线上服务没有内置故障注入环境变量**，真实 gzip 对 MB 级 PCAP 通常亚毫秒~毫秒级，手动难以复现争用窗口，故未在演示脚本里造慢压缩。
- 网页为运维工具风格的单页，未做登录鉴权，请勿直接暴露到公网；下载走原生 `<a>` 导航，页面“实际编码/线上字节”来自服务端下载台账并在 1 s 轮询中刷新（与浏览器/ curl 真实请求同源），而非前端拦截下载流。
- PCAP 链路层为合成的 Ethernet（本机地址/端口取自实际收发），Wireshark 解码 UDP 与 `TLM1` 载荷不受影响；未提供专用 Wireshark Lua dissector（载荷以 data 展示，序号/读数可在十六进制/`tlm` 字段中按偏移查看）。
