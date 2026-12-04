#!/usr/bin/env python3
"""End-to-end gzip-negotiation demo for the telemetry capture bench.

Drives a running stack (``docker compose up --build`` or ``python -m app.main``)
through the whole gzip story using only the Python standard library plus the
repo's stdlib-only sample sender:

  1. fill the rolling history (N packets), create a capture, send M post
     packets and wait for the sealed PCAP;
  2. download the same capture under several ``Accept-Encoding`` headers and
     verify that every gzip body decompresses to the exact original PCAP and
     that the filename (Content-Disposition) stays the ``.pcap`` name;
  3. fire 12 concurrent gzip downloads of a second fresh capture and check
     the server compresses it exactly once (single-flight coalescing);
  4. print the gzip compression-pool counters from /api/stats.

Examples:
    # against docker compose (host ports 8080 / 9999)
    python3 scripts/gzip_demo.py --base http://127.0.0.1:8080 --udp-port 9999

    # inside the compose image / a local run on custom ports
    python3 scripts/gzip_demo.py --base http://127.0.0.1:18080 --udp-port 19999
"""
from __future__ import annotations

import argparse
import gzip
import json
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.sender import send_burst  # noqa: E402

PASS = 0
FAIL = 0


def check(cond: bool, msg: str) -> bool:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {msg}")
    else:
        FAIL += 1
        print(f"  [FAIL] {msg}")
    return cond


def http_request(method: str, url: str, headers: dict | None = None,
                 body: bytes | None = None, timeout: float = 30.0):
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers.items()), exc.read()


def wait_ready(base: str, deadline_s: float = 30.0) -> dict:
    end = time.time() + deadline_s
    last = None
    while time.time() < end:
        try:
            status, _h, raw = http_request("GET", f"{base}/api/config", timeout=3)
            if status == 200:
                return json.loads(raw)["config"]
        except OSError as exc:
            last = exc
        time.sleep(0.3)
    raise RuntimeError(f"server not ready at {base}: {last}")


def wait_capture(base: str, cid: str, timeout_s: float = 30.0) -> dict:
    end = time.time() + timeout_s
    while time.time() < end:
        status, _h, raw = http_request("GET", f"{base}/api/captures/{cid}")
        cap = json.loads(raw)["capture"]
        if cap["status"] == "completed":
            return cap
        time.sleep(0.15)
    raise RuntimeError(f"capture {cid} did not complete in time")


def create_capture(base: str) -> dict:
    status, _h, raw = http_request(
        "POST", f"{base}/api/captures",
        headers={"Content-Type": "application/json"}, body=b"{}")
    if status != 201:
        raise RuntimeError(f"create capture failed: {status} {raw.decode(errors='replace')}")
    return json.loads(raw)["capture"]


def stats_gzip(base: str) -> dict:
    _s, _h, raw = http_request("GET", f"{base}/api/stats")
    return json.loads(raw)["stats"]["gzip"]


def download(base: str, cid: str, accept: str | None):
    headers = {"Accept-Encoding": accept} if accept is not None else {}
    return http_request("GET", f"{base}/api/captures/{cid}/pcap", headers=headers)


def fmt(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n / 1024 / 1024:.2f} MB"


def run_matrix(base: str, cap: dict) -> bytes:
    cid = cap["id"]
    name = cap["pcap_name"]
    print(f"\n--- 协商矩阵：抓包 #{cap['number']:03d} {cid[:8]} 文件名={name} ---")

    cases = [
        ("未声明 Accept-Encoding（旧客户端/curl 默认）", None),
        ("Accept-Encoding: identity（只收原文）", "identity"),
        ("Accept-Encoding: gzip（支持 gzip）", "gzip"),
        ("Accept-Encoding: gzip, identity（两种都收）", "gzip, identity"),
        ("Accept-Encoding: gzip;q=0, identity（gzip 被拒）", "gzip;q=0, identity"),
        ("Accept-Encoding: br（仅 brotli，本服务不支持）", "br"),
    ]
    raw_baseline: bytes | None = None
    gzip_body: bytes | None = None

    for label, accept in cases:
        status, hdrs, body = download(base, cid, accept)
        ce = hdrs.get("Content-Encoding") or hdrs.get("content-encoding") or "-"
        cd = hdrs.get("Content-Disposition") or hdrs.get("content-disposition") or ""
        wire = len(body)
        print(f"  {label}")
        print(f"      -> HTTP {status}  Content-Encoding={ce}  线上正文={fmt(wire)} "
              f"({wire} B)  Disposition={cd}")
        check(status == 200, f"[{accept or 'none'}] HTTP 200 (got {status})")
        check(f'filename="{name}"' in cd,
              f"[{accept or 'none'}] Content-Disposition keeps original filename {name}")

        if accept is None or accept == "identity" or accept in ("gzip;q=0, identity", "br"):
            check(ce == "-", f"[{accept or 'none'}] no Content-Encoding (raw original)")
            if raw_baseline is None:
                raw_baseline = body
            else:
                check(body == raw_baseline,
                      f"[{accept}] raw bytes identical to the no-header download")
        if accept == "gzip" or accept == "gzip, identity":
            check(ce == "gzip", f"[{accept}] negotiated Content-Encoding: gzip (got {ce})")
            check(body[:2] == b"\x1f\x8b", f"[{accept}] body is gzip magic 1f 8b")
            try:
                decoded = gzip.decompress(body)
                gzip_body = body if accept == "gzip" else gzip_body
                check(raw_baseline is not None and decoded == raw_baseline,
                      f"[{accept}] gunzip bytes exactly equal the original PCAP "
                      f"({len(decoded)} B)")
                if raw_baseline:
                    saved = 1 - len(body) / len(raw_baseline)
                    print(f"      压缩率：{fmt(len(raw_baseline))} -> {fmt(wire)} "
                          f"（省 {saved * 100:.1f}%），解压后 {fmt(len(decoded))} 与原件一致")
            except OSError as exc:
                check(False, f"[{accept}] gzip decompress failed: {exc}")

    check(raw_baseline is not None and raw_baseline[:4] == b"\xd4\xc3\xb2\xa1",
          "raw baseline is a valid little-endian PCAP")
    return raw_baseline or b""


def run_concurrency(base: str, cfg: dict, udp_host: str, udp_port: int) -> None:
    n, m = int(cfg["n_history"]), int(cfg["m_post"])
    print(f"\n--- 同份并发：再造一个抓包（N={n} M={m}）并 12 路并发 gzip ---")
    send_burst(udp_host, udp_port, n, interval=0.01,
               size=int(cfg.get("packet_size", 128)))
    cap = create_capture(base)
    send_burst(udp_host, udp_port, m, interval=0.01,
               size=int(cfg.get("packet_size", 128)))
    cap = wait_capture(base, cap["id"])
    cid = cap["id"]
    _s, _h, raw_ref = download(base, cid, None)
    before = stats_gzip(base)

    results: list[tuple[int, str | None, bytes]] = []
    errors: list[BaseException] = []
    barrier = threading.Barrier(12)

    def worker() -> None:
        try:
            barrier.wait(timeout=10)
            status, hdrs, body = download(base, cid, "gzip")
            results.append((status, hdrs.get("Content-Encoding"), body))
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(12)]
    t0 = time.time()
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    elapsed = time.time() - t0

    check(not errors, f"12 concurrent gzip downloads all returned without exceptions "
                       f"(errors={len(errors)})")
    check(len(results) == 12, f"12 concurrent responses collected (got {len(results)})")
    check(all(st == 200 for st, _ce, _b in results), "all concurrent requests HTTP 200")
    check(all(ce == "gzip" for _st, ce, _b in results),
          "all concurrent responses carry Content-Encoding: gzip")
    ok_decode = True
    for _st, _ce, body in results:
        try:
            if gzip.decompress(body) != raw_ref:
                ok_decode = False
                break
        except OSError:
            ok_decode = False
            break
    check(ok_decode, "every concurrent gzip body decompresses to the same original PCAP")

    after = stats_gzip(base)
    runs_delta = after["compress_runs"] - before["compress_runs"]
    coalesced_delta = after["coalesced_requests"] - before["coalesced_requests"]
    hits_delta = after["cache_hits"] - before["cache_hits"]
    print(f"      12 路并发耗时 {elapsed:.2f}s；压缩次数增量={runs_delta} "
          f"合并等待增量={coalesced_delta} 缓存命中增量={hits_delta}")
    check(runs_delta == 1,
          f"same-capture concurrent gzip shared ONE compression "
          f"(compress_runs delta={runs_delta}, expected 1)")
    check(runs_delta + hits_delta + coalesced_delta >= 12,
          "all 12 requests accounted for by one run + coalescing/cache hits")

    print("\n--- 压缩池统计 /api/stats.gzip ---")
    print(json.dumps(after, ensure_ascii=False, indent=2))


def main() -> int:
    parser = argparse.ArgumentParser(description="gzip negotiation demo driver")
    parser.add_argument("--base", default="http://127.0.0.1:8080",
                        help="web base URL (default http://127.0.0.1:8080)")
    parser.add_argument("--udp-host", default="127.0.0.1")
    parser.add_argument("--udp-port", type=int, default=0,
                        help="UDP port for sample traffic (default: /api/config udp_port)")
    args = parser.parse_args()

    print("=" * 72)
    print("Telemetry capture bench — gzip negotiation demo")
    print(f"base={args.base}")
    print("=" * 72)

    cfg = wait_ready(args.base.rstrip("/"))
    udp_port = args.udp_port or int(cfg.get("udp_port", 9999))
    n, m = int(cfg["n_history"]), int(cfg["m_post"])
    print(f"config: N={n} M={m} S={cfg.get('slot_total')} "
          f"GZIP_MAX_CONCURRENT={cfg.get('gzip_max_concurrent')} UDP={args.udp_host}:{udp_port}")

    # Capture 1: fresh history fill + marker + post packets.
    print(f"\n--- 准备抓包 1：发送 {n} 包历史 -> 创建抓包 -> 发送 {m} 包后续 ---")
    send_burst(args.udp_host, udp_port, n, interval=0.01,
               size=int(cfg.get("packet_size", 128)))
    cap1 = create_capture(args.base.rstrip("/"))
    send_burst(args.udp_host, udp_port, m, interval=0.01,
               size=int(cfg.get("packet_size", 128)))
    cap1 = wait_capture(args.base.rstrip("/"), cap1["id"])
    check(cap1["status"] == "completed" and cap1["can_download"],
          f"capture #{cap1['number']:03d} completed and downloadable "
          f"({cap1['total_packets']} packets, original {fmt(cap1['pcap_size'])})")

    raw = run_matrix(args.base.rstrip("/"), cap1)

    run_concurrency(args.base.rstrip("/"), cfg, args.udp_host, udp_port)

    print("\n" + "=" * 72)
    print(f"DEMO RESULT: {PASS} checks passed, {FAIL} failed")
    print("=" * 72)
    return 1 if FAIL else 0


if __name__ == "__main__":
    raise SystemExit(main())
