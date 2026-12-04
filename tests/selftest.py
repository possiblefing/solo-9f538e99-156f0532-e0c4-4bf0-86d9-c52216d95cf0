#!/usr/bin/env python3
"""Self-test for the telemetry capture bench.

Two layers:
  1. Direct CaptureManager tests: history rejection, overlapping captures,
     body sharing (one body -> one slot), SLOTS_FULL rejection, PCAP order.
  2. End-to-end tests against a real `python -m app.main` subprocess with
     Flask + UDP receiver on random ports, driven over HTTP and real UDP.

Run with the project venv (Flask installed):
    /tmp/pcapvenv/bin/python tests/selftest.py
or:
    bash tests/run_selftest.sh
"""
from __future__ import annotations

import gzip
import json
import logging
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.config import Config  # noqa: E402
from app.gzip_service import (  # noqa: E402
    GzipService,
    gzip_compress,
    negotiate_encoding,
)
from app.pcap import extract_udp_payload, read_pcap  # noqa: E402
from app.pool import CaptureRejected, CaptureManager  # noqa: E402
from app.sender import build_packet, send_burst  # noqa: E402

FAILURES: list[str] = []
PASSES = 0


def check(cond: bool, msg: str) -> None:
    global PASSES
    if cond:
        PASSES += 1
        print(f"  [PASS] {msg}")
    else:
        FAILURES.append(msg)
        print(f"  [FAIL] {msg}")


def make_config(n=4, m=4, s=16, port=1):
    return Config(
        n_history=n, m_post=m, slot_total=s, packet_size=128,
        udp_host="127.0.0.1", udp_port=port, web_host="127.0.0.1",
        web_port=port + 1, sample_target_host="127.0.0.1",
    )


def feed(mgr: CaptureManager, count: int, seq_start: int = 1, ts0: float = 1000.0,
         src_base: int = 5000) -> None:
    for i in range(count):
        pkt = build_packet(seq_start + i, size=128)
        mgr.ingest(
            pkt, recv_ts=ts0 + i * 0.01,
            src=("127.0.0.1", src_base + i), dst=("127.0.0.1", 9999),
        )


def pcap_seqs(blob: bytes) -> list[int]:
    seqs = []
    for rec in read_pcap(blob):
        payload = extract_udp_payload(rec.frame)
        if payload[:4] == b"TLM1" and len(payload) >= 8:
            seqs.append(int.from_bytes(payload[4:8], "big"))
    return seqs


# --------------------------------------------------------------------- unit
def run_unit_tests() -> None:
    print("\n=== Part 1: CaptureManager / slot pool (in-process) ===")

    # --- scenario U1: history insufficient -> reject, then accept + order
    cfg = make_config(n=4, m=4, s=8)
    mgr = CaptureManager(cfg)
    feed(mgr, 2)
    try:
        mgr.create_capture()
        check(False, "U1 history<N must be rejected")
    except CaptureRejected as exc:
        check(exc.reason == "HISTORY_INSUFFICIENT", f"U1 history rejection reason={exc.reason}")
    check(mgr.stats()["used_slots"] == 2, "U1 two rolling bodies occupy 2 slots")

    feed(mgr, 2, seq_start=3)
    check(mgr.stats()["rolling_count"] == 4, "U1 rolling reaches N=4")
    cap = mgr.create_capture()
    check(cap is not None, "U1 capture accepted once history is complete")
    st = mgr.stats()
    check(st["used_slots"] == 4 and st["reserved_slots"] == 4,
          f"U1 ledger after accept: used={st['used_slots']} reserved={st['reserved_slots']}")

    feed(mgr, 4, seq_start=5, ts0=2000.0)
    check(cap.status == "completed", "U1 capture completes after M=4 post packets")
    blob = mgr.pcap_bytes(cap.id)
    recs = read_pcap(blob)
    check(len(recs) == 8, f"U1 PCAP has N+M=8 records (got {len(recs)})")
    check(pcap_seqs(blob) == list(range(1, 9)), f"U1 PCAP order is reception order seqs 1..8 (got {pcap_seqs(blob)})")
    check(blob[:4] == b"\xd4\xc3\xb2\xa1", "U1 PCAP has little-endian pcap magic")
    st = mgr.stats()
    check(st["used_slots"] == 4 and st["reserved_slots"] == 0,
          f"U1 after seal: only rolling N bodies remain counted (used={st['used_slots']})")
    mgr.delete_capture(cap.id)
    check(mgr.list_captures() == [], "U1 completed capture deleted")

    # --- scenario U2: overlapping captures share one body -> one slot
    cfg2 = make_config(n=4, m=4, s=16)
    m2 = CaptureManager(cfg2)
    feed(m2, 4)
    a = m2.create_capture()
    b = m2.create_capture()  # same frozen history, fully overlapping
    check(a.history_pids == b.history_pids, "U2 overlapping captures freeze the same N packets")
    st = m2.stats()
    check(st["used_slots"] == 4 and st["reserved_slots"] == 8,
          f"U2 two accepts: used=4 (shared history) reserved=8 (2xM) got {st['used_slots']}/{st['reserved_slots']}")

    feed(m2, 2, seq_start=5, ts0=2000.0)
    st = m2.stats()
    check(st["used_slots"] == 6,
          f"U2 after 2 shared post packets unique bodies=6 (two captures share them) got {st['used_slots']}")
    check(st["reserved_slots"] == 4, f"U2 remaining quotas 2+2=4 got {st['reserved_slots']}")
    # Each capture references 6 packet occurrences already, but only 6 bodies exist.
    total_refs = len(a.history_pids) + len(a.post_pids) + len(b.history_pids) + len(b.post_pids)
    check(total_refs == 12 and len(m2._bodies) == 6,
          f"U2 12 capture/rolling? capture refs=12 map to 6 unique bodies (bodies={len(m2._bodies)})")

    feed(m2, 2, seq_start=7, ts0=3000.0)
    check(a.status == "completed" and b.status == "completed", "U2 both overlapped captures complete")
    pa, pb = m2.pcap_bytes(a.id), m2.pcap_bytes(b.id)
    check(pcap_seqs(pa) == list(range(1, 9)), "U2 capture A PCAP order 1..8")
    check(pcap_seqs(pb) == list(range(1, 9)), "U2 capture B PCAP order 1..8")
    check(pa == pb, "U2 shared identical bodies produce byte-identical PCAPs")
    st = m2.stats()
    check(st["used_slots"] == 4 and st["reserved_slots"] == 0,
          f"U2 post-completion pool back to rolling N=4 (used={st['used_slots']})")

    # --- scenario U3: full-segment rejection, accepted captures keep going
    cfg3 = make_config(n=4, m=4, s=12)
    m3 = CaptureManager(cfg3)
    feed(m3, 4)
    ca = m3.create_capture()   # 4 + 0 + 4 = 8 <= 12
    cb = m3.create_capture()   # 4 + 4 + 4 = 12 <= 12
    rejected = None
    try:
        m3.create_capture()    # 4 + 8 + 4 = 16 > 12
    except CaptureRejected as exc:
        rejected = exc
    check(rejected is not None and rejected.reason == "SLOTS_FULL",
          f"U3 third overlapping capture rejected SLOTS_FULL (got {getattr(rejected, 'reason', None)})")
    if rejected:
        d = rejected.details
        check(d["used_slots"] == 4 and d["reserved_slots"] == 8 and d["slot_total"] == 12,
              f"U3 rejection details carry ledger: {d}")
    check(len(m3.list_captures()) == 2 and m3.rejected_count == 1,
          "U3 rejected capture not recorded; accepted two remain")

    feed(m3, 4, seq_start=5, ts0=2000.0)
    check(ca.status == "completed" and cb.status == "completed",
          "U3 accepted captures complete normally after the rejection")
    check(len(read_pcap(m3.pcap_bytes(ca.id))) == 8, "U3 accepted capture A PCAP intact")
    check(m3.total_received == 8, "U3 rolling reception counted all 8 packets")

    feed(m3, 3, seq_start=9, ts0=4000.0)
    st = m3.stats()
    rolling_seqs = [p["seq"] for p in st["rolling"]]
    check(rolling_seqs == [8, 9, 10, 11],
          f"U3 rolling keeps sliding to latest N after completion/rejection (got {rolling_seqs})")
    check(st["used_slots"] + st["reserved_slots"] <= cfg3.slot_total,
          "U3 invariant used+reserved <= S holds")


# ------------------------------------------------------------- gzip feature
class GateCompressor:
    """Injectable compressor: counts calls, optionally blocks until released,
    and optionally raises for selected capture ids."""

    def __init__(self, block: bool = True, fail_cids=()):
        self.calls = 0
        self.lock = threading.Lock()
        self.entered = threading.Event()
        self.release = threading.Event()
        self.block = block
        self.fail_cids = set(fail_cids)

    def __call__(self, cid: str, data: bytes) -> bytes:
        with self.lock:
            self.calls += 1
        if self.block:
            self.entered.set()
            if not self.release.wait(timeout=15):
                raise RuntimeError("gate compressor release timeout")
        if cid in self.fail_cids:
            raise RuntimeError(f"injected gzip compressor failure for {cid[:8]}")
        return gzip_compress(data)


def make_completed_pair():
    """Two fully completed overlapping-ish captures A (seqs 1..8) and
    B (frozen rolling 5..8 + post 9..12) in a roomy pool."""
    cfg = make_config(n=4, m=4, s=64)
    mgr = CaptureManager(cfg)
    feed(mgr, 4)                                  # seq 1..4
    cap_a = mgr.create_capture()                  # history 1..4
    feed(mgr, 4, seq_start=5, ts0=2000.0)        # A post 5..8 -> A completes
    cap_b = mgr.create_capture()                 # freezes rolling 5..8
    feed(mgr, 4, seq_start=9, ts0=3000.0)          # B post 9..12 -> B completes
    return cfg, mgr, cap_a, cap_b


def run_gzip_tests() -> None:
    print("\n=== Part 1b: gzip negotiation / single-flight / slots / failure ===")
    # U6/U7 deliberately drive compression failures / fallbacks through the
    # real route; silence the expected warning logs in this test process.
    logging.getLogger("web").setLevel(logging.CRITICAL)

    # --- U4: Accept-Encoding parsing / negotiation
    d = negotiate_encoding(None)
    check(d.preferred == "identity" and not d.wants_gzip, "U4 no header -> raw identity")
    d = negotiate_encoding("")
    check(d.preferred == "identity", "U4 empty header -> raw")
    d = negotiate_encoding("gzip")
    check(d.wants_gzip and d.gzip_accepted and not d.raw_accepted,
          "U4 'gzip' -> gzip-only (no identity/wildcard)")
    d = negotiate_encoding("gzip, identity")
    check(d.wants_gzip and d.raw_accepted, "U4 'gzip, identity' -> gzip preferred, dual-accept")
    d = negotiate_encoding("gzip, deflate, br, zstd")
    check(d.wants_gzip and not d.raw_accepted,
          "U4 browser-style codings without identity -> gzip-only for slot/failure policy")
    d = negotiate_encoding("identity")
    check(not d.wants_gzip, "U4 'identity' -> raw")
    d = negotiate_encoding("gzip;q=0, identity")
    check(not d.wants_gzip, "U4 'gzip;q=0, identity' -> raw")
    d = negotiate_encoding("gzip;q=0")
    check(not d.wants_gzip, "U4 'gzip;q=0' alone -> raw (gzip explicitly rejected)")
    d = negotiate_encoding("br")
    check(not d.wants_gzip, "U4 'br' only (unsupported) -> raw")
    d = negotiate_encoding("*")
    check(d.wants_gzip and d.raw_accepted, "U4 '*' -> gzip via wildcard, dual fallback allowed")
    d = negotiate_encoding("gzip;q=0.5, identity;q=1")
    check(d.wants_gzip, "U4 q=0.5 gzip still accepted")
    d = negotiate_encoding("identity;q=0, gzip")
    check(d.wants_gzip and not d.raw_accepted, "U4 identity;q=0 + gzip -> gzip-only")

    # --- U5: same-capture concurrent gzip requests share one compression
    _cfg, mgr, cap_a, _cap_b = make_completed_pair()
    blob_a = mgr.pcap_bytes(cap_a.id)
    gate = GateCompressor(block=True)
    svc = GzipService(max_concurrent=4, compress_fn=gate)
    results: list = []
    errors: list = []

    def u5_worker():
        try:
            results.append(svc.get_gzip(cap_a.id, blob_a))
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=u5_worker) for _ in range(8)]
    for t in threads:
        t.start()
    check(gate.entered.wait(2), "U5 leader entered the injected compressor")
    time.sleep(0.2)  # let the other 7 requests pile onto the shared job
    check(gate.calls == 1, f"U5 compressor ran exactly once under 8 concurrent requests "
                           f"(calls={gate.calls})")
    check(svc.stats()["coalesced_requests"] == 7,
          f"U5 seven followers coalesced onto the one job "
          f"(coalesced={svc.stats()['coalesced_requests']})")
    gate.release.set()
    for t in threads:
        t.join(timeout=15)
    check(not errors and len(results) == 8, f"U5 all 8 requests returned (errors={len(errors)})")
    check(all(r.body == results[0].body for r in results),
          "U5 coalesced requests receive byte-identical gzip artifacts")
    check(gzip.decompress(results[0].body) == blob_a,
          "U5 shared gzip decodes to the exact original PCAP bytes")
    st5 = svc.stats()
    check(st5["compress_runs"] == 1 and st5["failures"] == 0,
          f"U5 pool counters runs=1 failures=0 (got runs={st5['compress_runs']})")
    entry2 = svc.get_gzip(cap_a.id, blob_a)
    check(entry2.body == results[0].body and svc.stats()["cache_hits"] == 1,
          "U5 subsequent request served from the per-(capture,encoding) cache")
    info = svc.entry_info(cap_a.id)
    check(info["cached"] and info["compressed_size"] == len(results[0].body),
          f"U5 cache info exposes gzip size {info.get('compressed_size')}")
    check(svc.cached(cap_a.id) is not None, "U5 gzip cache entry keyed by capture id present")

    # --- U6: slots full -> dual client immediate raw; gzip-only waits
    try:
        from app.web import create_app
    except ImportError:
        print("  [SKIP] Flask not importable; route-level gzip scenarios skipped")
        return

    cfg6, mgr6, cap6a, cap6b = make_completed_pair()
    blob6a = mgr6.pcap_bytes(cap6a.id)
    blob6b = mgr6.pcap_bytes(cap6b.id)
    gate6 = GateCompressor(block=True)
    svc6 = GzipService(max_concurrent=1, compress_fn=gate6)
    app6 = create_app(cfg6, mgr6, svc6)

    leader_box: dict = {}

    def u6_leader_a():
        try:
            leader_box["entry"] = svc6.get_gzip(cap6a.id, blob6a)
        except BaseException as exc:  # noqa: BLE001
            leader_box["error"] = exc

    ta = threading.Thread(target=u6_leader_a)
    ta.start()
    check(gate6.entered.wait(2), "U6 capture A compression entered and holds the sole slot")
    check(svc6.active_count == 1 and not svc6.slots_available(),
          f"U6 pool full: active={svc6.active_count}/K=1")

    t0 = time.time()
    r_dual = app6.test_client().get(
        f"/api/captures/{cap6b.id}/pcap",
        headers={"Accept-Encoding": "gzip, identity"})
    dual_dt = time.time() - t0
    check(r_dual.status_code == 200,
          f"U6 dual-encoding download of another capture while full -> 200 raw (got {r_dual.status_code})")
    check(r_dual.headers.get("Content-Encoding") is None,
          "U6 dual fallback response has no Content-Encoding (raw)")
    check(r_dual.data == blob6b, "U6 dual fallback body is exactly capture B's original PCAP")
    check(r_dual.headers.get("X-Gzip-Fallback") == "slots-busy",
          "U6 dual fallback carries X-Gzip-Fallback: slots-busy")
    check(dual_dt < 2.0, f"U6 dual fallback is immediate ({dual_dt:.2f}s)")
    dl6 = svc6.delivery_for(cap6b.id)
    check(dl6 is not None and dl6["encoding"] == "identity"
          and dl6["wire_bytes"] == len(blob6b) and dl6["fallback"] == "slots-busy",
          f"U6 delivery ledger records actual encoding/wire bytes: {dl6}")

    gzip_b_box: dict = {}

    def u6_gzip_only_b():
        client = app6.test_client()
        resp = client.get(f"/api/captures/{cap6b.id}/pcap",
                         headers={"Accept-Encoding": "gzip"})
        gzip_b_box["status"] = resp.status_code
        gzip_b_box["ce"] = resp.headers.get("Content-Encoding")
        gzip_b_box["data"] = resp.data

    tb = threading.Thread(target=u6_gzip_only_b)
    tb.start()
    time.sleep(0.6)
    check(tb.is_alive() and "status" not in gzip_b_box,
          "U6 gzip-only request for B blocks waiting for the compression slot")

    r_dual2 = app6.test_client().get(
        f"/api/captures/{cap6b.id}/pcap",
        headers={"Accept-Encoding": "gzip, identity"})
    check(r_dual2.status_code == 200 and r_dual2.data == blob6b
          and r_dual2.headers.get("X-Gzip-Fallback") == "slots-busy",
          "U6 a second dual request while full also gets immediate raw")

    gate6.release.set()
    tb.join(timeout=15)
    check(not tb.is_alive() and gzip_b_box.get("status") == 200
          and gzip_b_box.get("ce") == "gzip",
          "U6 queued gzip-only B proceeds with gzip after the slot frees")
    check(gzip.decompress(gzip_b_box.get("data", b"")) == blob6b,
          "U6 queued B gzip decodes to exact B PCAP")
    ta.join(timeout=15)
    check("error" not in leader_box
          and gzip.decompress(leader_box["entry"].body) == blob6a,
          "U6 slot-holding capture A compression completes with correct gzip")
    st6 = svc6.stats()
    check(st6["compress_runs"] == 2,
          f"U6 A and B each compressed once after queueing (runs={st6['compress_runs']})")
    check(st6["raw_fallback_slots_busy"] >= 2,
          f"U6 immediate-raw dual fallbacks counted ({st6['raw_fallback_slots_busy']})")
    check(st6["failures"] == 0, "U6 no compression failures in slot scenario")

    # --- U7: compression failure -> gzip-only 503 retry hint; dual gets raw
    cfg7, mgr7, cap7, _cap7b = make_completed_pair()
    blob7 = mgr7.pcap_bytes(cap7.id)

    class ToggleCompressor(GateCompressor):
        def __init__(self, fail_cids):
            super().__init__(block=False, fail_cids=fail_cids)

    comp7 = ToggleCompressor(fail_cids={cap7.id})
    svc7 = GzipService(max_concurrent=2, compress_fn=comp7)
    app7 = create_app(cfg7, mgr7, svc7)

    r_fail = app7.test_client().get(
        f"/api/captures/{cap7.id}/pcap", headers={"Accept-Encoding": "gzip"})
    body_fail = r_fail.get_json()
    check(r_fail.status_code == 503,
          f"U7 gzip-only + compressor failure -> 503 (got {r_fail.status_code})")
    check(body_fail and body_fail.get("ok") is False
          and body_fail.get("reason") == "GZIP_COMPRESS_FAILED",
          f"U7 failure reason code GZIP_COMPRESS_FAILED (got {body_fail})")
    check("重试" in (body_fail or {}).get("error", ""),
          "U7 gzip-only failure message prompts retry")
    check(r_fail.headers.get("Retry-After") == "2", "U7 503 carries Retry-After: 2")

    r_fb = app7.test_client().get(
        f"/api/captures/{cap7.id}/pcap", headers={"Accept-Encoding": "gzip, identity"})
    check(r_fb.status_code == 200
          and r_fb.headers.get("Content-Encoding") is None
          and r_fb.data == blob7,
          "U7 dual-accept client on failure receives the original PCAP (200 raw)")
    check(r_fb.headers.get("X-Gzip-Fallback") == "compression-failed",
          "U7 raw fallback marked X-Gzip-Fallback: compression-failed")

    r_plain = app7.test_client().get(f"/api/captures/{cap7.id}/pcap")
    check(r_plain.status_code == 200 and r_plain.data == blob7
          and r_plain.headers.get("X-Gzip-Fallback") is None,
          "U7 no-encoding client still downloads the original directly")

    # Failures are not cached: fix the compressor and retry the gzip-only path.
    comp7.fail_cids.clear()
    r_retry = app7.test_client().get(
        f"/api/captures/{cap7.id}/pcap", headers={"Accept-Encoding": "gzip"})
    check(r_retry.status_code == 200
          and r_retry.headers.get("Content-Encoding") == "gzip",
          f"U7 retry after failure succeeds with gzip (got {r_retry.status_code})")
    check(gzip.decompress(r_retry.data) == blob7,
          "U7 retried gzip decodes to exact original PCAP")
    check(svc7.stats()["failures"] == 2 and svc7.stats()["compress_runs"] == 1,
          f"U7 two failed runs counted, one successful run after retry "
          f"(failures={svc7.stats()['failures']} runs={svc7.stats()['compress_runs']})")

    # --- U8: deleting a capture drops its per-encoding cache/ledger; 404 after
    r_gz = app7.test_client().get(
        f"/api/captures/{cap7.id}/pcap", headers={"Accept-Encoding": "gzip"})
    check(r_gz.status_code == 200 and svc7.cached(cap7.id) is not None,
          "U8 gzip artifact cached before deletion")
    r_del = app7.test_client().delete(f"/api/captures/{cap7.id}")
    check(r_del.status_code == 200, f"U8 delete capture -> 200 (got {r_del.status_code})")
    check(svc7.cached(cap7.id) is None and svc7.delivery_for(cap7.id) is None,
          "U8 delete invalidates gzip cache and delivery record")
    r_after = app7.test_client().get(f"/api/captures/{cap7.id}/pcap")
    check(r_after.status_code == 404, "U8 download after delete -> 404")


# --------------------------------------------------------------------- e2e
def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def http(method: str, url: str, body=None, timeout: float = 10.0):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if data else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def http_headers(method: str, url: str, headers: dict | None = None,
                 timeout: float = 15.0):
    """Like http() but returns (status, lower-cased header dict, raw body)
    and never adds Accept-Encoding itself (urllib does not auto-decompress)."""
    req = urllib.request.Request(url, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()


def run_e2e_tests() -> None:
    print("\n=== Part 2: real Flask + UDP subprocess (HTTP & wire) ===")
    try:
        import flask  # noqa: F401
    except ImportError:
        print("  [SKIP] flask not importable in this interpreter; e2e skipped")
        return

    web_port = free_port()
    udp_port = free_port()
    base = f"http://127.0.0.1:{web_port}"
    log_path = Path(tempfile.gettempdir()) / "pcap-selftest-server.log"
    env = dict(os.environ)
    env.update({
        "N_HISTORY": "4", "M_POST": "4", "SLOT_TOTAL": "12",
        "PACKET_SIZE": "128",
        "GZIP_MAX_CONCURRENT": "2",
        "WEB_HOST": "127.0.0.1", "WEB_PORT": str(web_port),
        "UDP_HOST": "127.0.0.1", "UDP_PORT": str(udp_port),
        "PYTHONPATH": str(ROOT) + os.pathsep + env.get("PYTHONPATH", ""),
        "PYTHONUNBUFFERED": "1",
    })

    log_f = open(log_path, "wb")
    proc = subprocess.Popen(
        [sys.executable, "-m", "app.main"], cwd=str(ROOT), env=env,
        stdout=log_f, stderr=subprocess.STDOUT,
    )
    try:
        # wait for HTTP
        up = False
        deadline = time.time() + 30
        while time.time() < deadline:
            try:
                status, raw = http("GET", f"{base}/api/config")
                if status == 200:
                    cfg = json.loads(raw)["config"]
                    up = True
                    break
            except OSError:
                pass
            time.sleep(0.3)
        if not up:
            log_f.flush()
            print(log_path.read_text(errors="replace")[-4000:])
            check(False, "e2e server became ready")
            return
        check(cfg["n_history"] == 4 and cfg["m_post"] == 4 and cfg["slot_total"] == 12
              and cfg["udp_port"] == udp_port and cfg.get("gzip_max_concurrent") == 2,
              f"e2e /api/config reflects startup env N=4 M=4 S=12 K=2 udp={udp_port} "
              f"(gzip={cfg.get('gzip_max_concurrent')})")

        def stats():
            status, raw = http("GET", f"{base}/api/stats")
            assert status == 200, raw
            return json.loads(raw)["stats"]

        def wait_stats(pred, timeout=20.0, label="condition"):
            end = time.time() + timeout
            last = None
            while time.time() < end:
                last = stats()
                if pred(last):
                    return last
                time.sleep(0.15)
            raise AssertionError(f"timed out waiting for {label}; last={json.dumps(last, ensure_ascii=False)[:800]}")

        def post_capture():
            status, raw = http("POST", f"{base}/api/captures", {})
            return status, json.loads(raw)

        # E1: history insufficient via HTTP
        status, body = post_capture()
        check(status == 409 and body.get("reason") == "HISTORY_INSUFFICIENT",
              f"E1 empty-history capture -> 409 HISTORY_INSUFFICIENT (status={status})")

        # E2: feed 2 -> still insufficient
        send_burst("127.0.0.1", udp_port, 2, interval=0.01, seq_start=1, size=128)
        wait_stats(lambda s: s["rolling_count"] == 2, label="rolling=2")
        status, body = post_capture()
        check(status == 409 and body.get("reason") == "HISTORY_INSUFFICIENT",
              f"E2 rolling=2<N=4 capture rejected (status={status}, reason={body.get('reason')})")

        # E3: feed 2 more -> accept two overlapping captures
        send_burst("127.0.0.1", udp_port, 2, interval=0.01, seq_start=3, size=128)
        wait_stats(lambda s: s["rolling_count"] == 4 and s["total_received"] == 4,
                   label="rolling=4")
        status_a, body_a = post_capture()
        check(status_a == 201 and body_a["ok"], f"E3 capture A accepted (status={status_a})")
        id_a = body_a["capture"]["id"]
        status_b, body_b = post_capture()
        check(status_b == 201 and body_b["ok"], f"E3 overlapping capture B accepted (status={status_b})")
        id_b = body_b["capture"]["id"]
        st = stats()
        check(st["used_slots"] == 4 and st["reserved_slots"] == 8,
              f"E3 live ledger used=4 reserved=8 after two overlaps (got {st['used_slots']}/{st['reserved_slots']})")

        # E4: third capture -> full segment rejection
        status_c, body_c = post_capture()
        check(status_c == 409 and body_c.get("reason") == "SLOTS_FULL",
              f"E4 third overlap -> 409 SLOTS_FULL (status={status_c} reason={body_c.get('reason')})")
        check(body_c.get("details", {}).get("slot_total") == 12,
              f"E4 rejection details include slot ledger: {body_c.get('details')}")
        st = stats()
        check(st["rejected_count"] >= 2 and st["last_rejection"]["reason"] == "SLOTS_FULL",
              "E4 rejection counted and exposed in stats")

        # E5: send the M=4 post packets -> A and B complete, PCAP order verified
        send_burst("127.0.0.1", udp_port, 4, interval=0.02, seq_start=5, size=128)
        done = wait_stats(
            lambda s: {c["id"]: c["status"] for c in s["captures"]}.get(id_a) == "completed"
            and {c["id"]: c["status"] for c in s["captures"]}.get(id_b) == "completed",
            label="A and B completed",
        )
        check(done["used_slots"] + done["reserved_slots"] <= 12,
              f"E5 invariant used+reserved<=S after completion ({done['used_slots']}+{done['reserved_slots']})")
        check(done["used_slots"] == 4 and done["reserved_slots"] == 0,
              f"E5 sealed captures release body refs; rolling N=4 remains (used={done['used_slots']})")

        st_a, raw_a = http("GET", f"{base}/api/captures/{id_a}/pcap")
        st_b, raw_b = http("GET", f"{base}/api/captures/{id_b}/pcap")
        check(st_a == 200 and raw_a[:4] == b"\xd4\xc3\xb2\xa1", "E6 download A PCAP 200 with pcap magic")
        check(st_b == 200, "E6 download B PCAP 200")
        seqs_a = pcap_seqs(raw_a)
        seqs_b = pcap_seqs(raw_b)
        check(seqs_a == [1, 2, 3, 4, 5, 6, 7, 8], f"E6 A PCAP seqs in real order 1..8 (got {seqs_a})")
        check(seqs_b == [1, 2, 3, 4, 5, 6, 7, 8], f"E6 B PCAP seqs in real order 1..8 (got {seqs_b})")
        check(raw_a == raw_b, "E6 overlapping captures sharing bodies yield identical PCAP bytes")
        recs = read_pcap(raw_a)
        check(all(len(r.frame) == 14 + 20 + 8 + 128 for r in recs),
              "E6 every PCAP record is Ethernet+IPv4+UDP+128B payload")

        # E7: delete flow
        status, _ = http("DELETE", f"{base}/api/captures/{id_a}")
        check(status == 200, f"E7 delete completed A -> 200 (got {status})")
        status, _ = http("GET", f"{base}/api/captures/{id_a}/pcap")
        check(status == 404, f"E7 deleted A PCAP -> 404 (got {status})")
        status, _ = http("DELETE", f"{base}/api/captures/{id_a}")
        check(status == 404, f"E7 delete again -> 404 (got {status})")

        # E8: new capture after deletion; deleting a collecting capture is refused
        status_d, body_d = post_capture()
        check(status_d == 201, f"E8 new capture D admitted after A deleted (status={status_d})")
        id_d = body_d["capture"]["id"]
        status, raw_del = http("DELETE", f"{base}/api/captures/{id_d}")
        body_del = json.loads(raw_del)
        check(status == 409 and body_del.get("reason") == "IN_PROGRESS",
              f"E8 deleting collecting D -> 409 IN_PROGRESS (got {status}/{body_del.get('reason')})")

        send_burst("127.0.0.1", udp_port, 4, interval=0.02, seq_start=9, size=128)
        wait_stats(lambda s: {c["id"]: c["status"] for c in s["captures"]}.get(id_d) == "completed",
                   label="D completed")
        _, raw_d = http("GET", f"{base}/api/captures/{id_d}/pcap")
        seqs_d = pcap_seqs(raw_d)
        check(seqs_d == [5, 6, 7, 8, 9, 10, 11, 12],
              f"E8 D freezes current rolling [5..8] then post [9..12] (got {seqs_d})")

        status, _ = http("DELETE", f"{base}/api/captures/{id_b}")
        check(status == 200, "E8 delete B -> 200")
        status, _ = http("DELETE", f"{base}/api/captures/{id_d}")
        check(status == 200, "E8 delete D -> 200")

        # E9: in-page sample sender endpoint
        status, raw_sample = http("POST", f"{base}/api/sample/send",
                                  {"count": 3, "interval_ms": 5, "size": 128})
        body = json.loads(raw_sample)
        check(status == 202 and body.get("ok"), f"E9 web sample burst accepted (status={status})")
        job_id = body["job"]["id"]

        def job_done():
            st, raw_jobs = http("GET", f"{base}/api/sample/jobs")
            jobs = {j["id"]: j for j in json.loads(raw_jobs)["jobs"]}
            return jobs.get(job_id, {}).get("status") == "done"

        wait_stats(lambda s: True, timeout=1)  # small flush
        end = time.time() + 10
        while time.time() < end and not job_done():
            time.sleep(0.2)
        check(job_done(), "E9 web-triggered sample job finished")
        final = wait_stats(lambda s: s["total_received"] == 15, timeout=10,
                           label="all 15 datagrams ingested")
        check(final["total_received"] == 15, f"E9 total received 15 datagrams (got {final['total_received']})")
        check(final["rolling_count"] == 4, "E9 rolling window still exactly N=4")
        check(final["used_slots"] + final["reserved_slots"] <= 12,
              f"E9 final slot invariant holds (used={final['used_slots']} reserved={final['reserved_slots']})")

        # E10: 404 for unknown capture
        status, _ = http("GET", f"{base}/api/captures/deadbeef/pcap")
        check(status == 404, f"E10 unknown capture download -> 404 (got {status})")

        # E11: gzip / raw negotiation over real HTTP + real stdlib gzip
        status_pg, page_raw = http("GET", f"{base}/")
        check(status_pg == 200 and b"cfg-gzip" in page_raw and b"gz-active" in page_raw
              and "传输编码".encode() in page_raw,
              "E11 capture page exposes gzip config chip, pool panel and transfer column")
        status_js, js_raw = http("GET", f"{base}/static/app.js")
        check(status_js == 200 and b"renderGzipPool" in js_raw
              and b"renderTransferCell" in js_raw,
              "E11 served app.js contains gzip pool/transfer rendering")

        status_g, body_g = post_capture()
        check(status_g == 201 and body_g.get("ok"), f"E11 capture G accepted (status={status_g})")
        id_g = body_g["capture"]["id"]
        send_burst("127.0.0.1", udp_port, 4, interval=0.02, seq_start=100, size=128)
        wait_stats(lambda s: {c["id"]: c["status"] for c in s["captures"]}.get(id_g) == "completed",
                   label="G completed")
        name_g = next(c["pcap_name"] for c in stats()["captures"] if c["id"] == id_g)

        def pcap_get(cid, accept=None):
            headers = {"Accept-Encoding": accept} if accept is not None else None
            return http_headers("GET", f"{base}/api/captures/{cid}/pcap", headers)

        st0, h0, raw0 = pcap_get(id_g, None)
        check(st0 == 200 and "content-encoding" not in h0 and raw0[:4] == b"\xd4\xc3\xb2\xa1",
              "E11 no Accept-Encoding -> 200 raw PCAP with pcap magic")
        st_i, h_i, raw_i = pcap_get(id_g, "identity")
        check(st_i == 200 and "content-encoding" not in h_i and raw_i == raw0,
              "E11 Accept-Encoding: identity -> identical raw bytes")
        st_gz, h_gz, raw_gz = pcap_get(id_g, "gzip")
        check(st_gz == 200 and h_gz.get("content-encoding") == "gzip",
              f"E11 Accept-Encoding: gzip -> 200 Content-Encoding: gzip (status={st_gz})")
        check(raw_gz[:2] == b"\x1f\x8b", "E11 gzip body starts with gzip magic 1f 8b")
        try:
            check(gzip.decompress(raw_gz) == raw0,
                  "E11 gunzipped body is byte-for-byte the original PCAP")
        except OSError as exc:
            check(False, f"E11 gzip decode failed: {exc}")
        cd_gz = h_gz.get("content-disposition", "")
        check(f'filename="{name_g}"' in cd_gz and name_g.endswith(".pcap"),
              f"E11 gzip response keeps the unchanged .pcap filename ({cd_gz})")
        check("accept-encoding" in h_gz.get("vary", "").lower(),
              "E11 gzip response carries Vary: Accept-Encoding")
        check(h_gz.get("content-length") == str(len(raw_gz)),
              f"E11 Content-Length is the on-wire gzip bytes "
              f"({h_gz.get('content-length')} vs {len(raw_gz)})")
        check(int(h_gz.get("x-gzip-original-size", 0)) == len(raw0)
              and int(h_gz.get("x-gzip-compressed-size", 0)) == len(raw_gz),
              "E11 X-Gzip size headers report original/wire byte counts")

        st_both, h_both, raw_both = pcap_get(id_g, "gzip, identity")
        check(st_both == 200 and h_both.get("content-encoding") == "gzip"
              and gzip.decompress(raw_both) == raw0,
              "E11 'gzip, identity' prefers gzip and decodes to the same PCAP")
        st_q0, h_q0, raw_q0 = pcap_get(id_g, "gzip;q=0")
        check(st_q0 == 200 and "content-encoding" not in h_q0 and raw_q0 == raw0,
              "E11 'gzip;q=0' -> raw original")
        st_br, h_br, raw_br = pcap_get(id_g, "br")
        check(st_br == 200 and "content-encoding" not in h_br and raw_br == raw0,
              "E11 unsupported 'br' only -> raw original")
        # Finish with a gzip download so the per-capture ledger's last record
        # reflects the negotiated gzip encoding / on-wire byte count.
        st_last, h_last, raw_last = pcap_get(id_g, "gzip")
        check(st_last == 200 and h_last.get("content-encoding") == "gzip"
              and raw_last == raw_gz,
              "E11 final gzip request is served from the per-encoding cache (same bytes)")

        gz_stats_after = stats()["gzip"]
        check(gz_stats_after["max_concurrent"] == 2,
              f"E11 /api/stats gzip pool exposes K=2 (got {gz_stats_after['max_concurrent']})")
        check(gz_stats_after["compress_runs"] == 1,
              f"E11 G compressed exactly once despite repeated gzip negotiations "
              f"(runs={gz_stats_after['compress_runs']})")
        check(gz_stats_after["cache_hits"] >= 2,
              f"E11 repeated gzip negotiations served from cache (hits={gz_stats_after['cache_hits']})")
        g_summary = next(c for c in stats()["captures"] if c["id"] == id_g)
        dl_g = g_summary["transfer"]["last_download"]
        check(dl_g is not None and dl_g["encoding"] == "gzip"
              and dl_g["wire_bytes"] == len(raw_last),
              f"E11 capture summary records actual last encoding/wire bytes: {dl_g}")
        check(g_summary["transfer"]["gzip_cache"]["cached"] is True
              and g_summary["transfer"]["gzip_cache"]["compressed_size"] == len(raw_gz),
              "E11 capture summary exposes per-encoding gzip cache size")

        # E12: real concurrent same-capture gzip requests -> one compression run
        status_h, body_h = post_capture()
        check(status_h == 201, f"E12 capture H accepted (status={status_h})")
        id_h = body_h["capture"]["id"]
        send_burst("127.0.0.1", udp_port, 4, interval=0.02, seq_start=200, size=128)
        wait_stats(lambda s: {c["id"]: c["status"] for c in s["captures"]}.get(id_h) == "completed",
                   label="H completed")
        _sh, _hh, raw_h = pcap_get(id_h, None)
        before_h = stats()["gzip"]
        e12_results: list[tuple[int, str | None, bytes]] = []
        e12_errors: list[BaseException] = []
        barrier = threading.Barrier(8)

        def e12_worker():
            try:
                barrier.wait(timeout=10)
                st_w, h_w, raw_w = http_headers(
                    "GET", f"{base}/api/captures/{id_h}/pcap",
                    {"Accept-Encoding": "gzip"}, timeout=20)
                e12_results.append((st_w, h_w.get("content-encoding"), raw_w))
            except BaseException as exc:  # noqa: BLE001
                e12_errors.append(exc)

        e12_threads = [threading.Thread(target=e12_worker) for _ in range(8)]
        for t in e12_threads:
            t.start()
        for t in e12_threads:
            t.join(timeout=30)
        after_h = stats()["gzip"]
        check(not e12_errors and len(e12_results) == 8,
              f"E12 8 concurrent gzip downloads of H all returned (errors={len(e12_errors)})")
        check(all(st_w == 200 and ce == "gzip" for st_w, ce, _b in e12_results),
              "E12 all concurrent H responses are 200 gzip")
        check(all(gzip.decompress(b) == raw_h for _s, _c, b in e12_results),
              "E12 all concurrent H gzip bodies decode to the identical original PCAP")
        runs_delta = after_h["compress_runs"] - before_h["compress_runs"]
        check(runs_delta == 1,
              f"E12 concurrent same-capture gzip shared one compression "
              f"(compress_runs delta={runs_delta})")

        # clean up G/H so the server log/state stays tidy
        check(http("DELETE", f"{base}/api/captures/{id_g}")[0] == 200, "E11 cleanup delete G")
        check(http("DELETE", f"{base}/api/captures/{id_h}")[0] == 200, "E12 cleanup delete H")

    finally:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        log_f.close()
        if FAILURES:
            print(f"\n  server log tail ({log_path}):")
            try:
                print("\n".join(log_path.read_text(errors="replace").splitlines()[-25:]))
            except OSError:
                pass


def main() -> int:
    print("=" * 72)
    print("Telemetry capture bench — self-test")
    print(f"python: {sys.executable}")
    print("=" * 72)
    run_unit_tests()
    run_gzip_tests()
    run_e2e_tests()
    print("\n" + "=" * 72)
    print(f"RESULT: {PASSES} checks passed, {len(FAILURES)} failed")
    for f in FAILURES:
        print(f"  FAILED: {f}")
    print("=" * 72)
    return 1 if FAILURES else 0


if __name__ == "__main__":
    raise SystemExit(main())
