"""Flask web UI and JSON API for the telemetry capture bench."""
from __future__ import annotations

import logging
import threading
import time
import uuid

from flask import Flask, Response, jsonify, render_template, request

from . import sender as sender_mod
from .config import Config
from .gzip_service import (
    GZIP_ENCODING,
    CompressionFailed,
    GzipService,
    GzipSlotTimeout,
    negotiate_encoding,
)
from .pool import CaptureInProgress, CaptureRejected, CaptureManager

log = logging.getLogger("web")


def _err(status: int, reason: str, message: str, details: dict | None = None,
         headers: dict | None = None) -> Response:
    body = {"ok": False, "reason": reason, "error": message}
    if details:
        body["details"] = details
    resp = jsonify(body)
    resp.status_code = status
    if headers:
        resp.headers.update(headers)
    return resp


class SampleJobRegistry:
    """Tracks fire-and-forget sample bursts triggered from the web page."""

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self._lock = threading.Lock()
        self._jobs: list[dict] = []

    def start(self, payload: dict) -> dict:
        try:
            count = int(payload.get("count", 60) or 60)
        except (TypeError, ValueError):
            count = 60
        count = max(1, min(count, 100000))
        try:
            interval_ms = float(payload.get("interval_ms", 40) or 40)
        except (TypeError, ValueError):
            interval_ms = 40.0
        interval = max(0.0, min(interval_ms / 1000.0, 10.0))
        try:
            size = int(payload.get("size", self.cfg.packet_size) or self.cfg.packet_size)
        except (TypeError, ValueError):
            size = self.cfg.packet_size
        size = max(24, min(size, 65507))
        jump_at = payload.get("jump_at")
        try:
            jump_at = int(jump_at) if jump_at not in (None, "", 0, "0") else None
        except (TypeError, ValueError):
            jump_at = None
        host = str(payload.get("host") or self.cfg.sample_target_host)

        job = {
            "id": uuid.uuid4().hex[:8],
            "count": count,
            "sent": 0,
            "status": "running",
            "host": host,
            "port": self.cfg.udp_port,
            "size": size,
            "interval_ms": int(interval * 1000),
            "jump_at": jump_at,
            "started_at": time.time(),
            "finished_at": None,
            "error": None,
        }
        with self._lock:
            self._jobs.append(job)
            del self._jobs[:-20]

        def work():
            try:
                sent = sender_mod.send_burst(
                    host, self.cfg.udp_port, count, interval=interval, size=size,
                    jump_at=jump_at,
                    on_sent=lambda n, _total: job.update(sent=n),
                )
                job["sent"] = sent
                job["status"] = "done"
            except Exception as exc:  # noqa: BLE001
                job["status"] = "error"
                job["error"] = str(exc)
                log.exception("web sample burst failed")
            finally:
                job["finished_at"] = time.time()

        threading.Thread(target=work, name=f"sample-sender-{job['id']}",
                         daemon=True).start()
        return dict(job)

    def list_jobs(self) -> list[dict]:
        with self._lock:
            return [dict(j) for j in reversed(self._jobs)]


def create_app(config: Config | None = None,
               manager: CaptureManager | None = None,
               gzip_service: GzipService | None = None) -> Flask:
    cfg = config or Config.from_env()
    mgr = manager or CaptureManager(cfg)
    gzip_svc = gzip_service or GzipService(cfg.gzip_max_concurrent)
    sample_jobs = SampleJobRegistry(cfg)

    app = Flask(__name__)
    app.json.ensure_ascii = False
    app.config["CAPTURE_MANAGER"] = mgr
    app.config["GZIP_SERVICE"] = gzip_svc
    app.config["SAMPLE_JOBS"] = sample_jobs

    def enrich_transfer(summary: dict) -> dict:
        """Attach the actual last delivery encoding/bytes and gzip cache info."""
        cid = summary["id"]
        summary["transfer"] = {
            "last_download": gzip_svc.delivery_for(cid),
            "gzip_cache": gzip_svc.entry_info(cid),
        }
        return summary

    def raw_pcap_response(cap, blob: bytes, *, fallback: str | None = None) -> Response:
        headers = {
            "Content-Disposition": f'attachment; filename="{cap.pcap_name}"',
            "Vary": "Accept-Encoding",
        }
        if fallback:
            headers["X-Gzip-Fallback"] = fallback
        return Response(
            blob,
            mimetype="application/vnd.tcpdump.pcap",
            headers=headers,
        )

    # ------------------------------------------------------------------ page
    @app.get("/")
    def index():
        return render_template("index.html", cfg=cfg.public())

    # ----------------------------------------------------------------- config
    @app.get("/api/config")
    def api_config():
        return jsonify({"ok": True, "config": cfg.public()})

    # ----------------------------------------------------------------- stats
    @app.get("/api/stats")
    def api_stats():
        stats = mgr.stats()
        stats["gzip"] = gzip_svc.stats()
        stats["captures"] = [enrich_transfer(c) for c in stats["captures"]]
        return jsonify({"ok": True, "stats": stats})

    # -------------------------------------------------------------- captures
    @app.post("/api/captures")
    def api_create_capture():
        payload = request.get_json(silent=True) or {}
        try:
            cap = mgr.create_capture(note=str(payload.get("note", ""))[:200])
        except CaptureRejected as exc:
            return _err(409, exc.reason, exc.message, exc.details)
        return jsonify({"ok": True, "capture": mgr.capture_summary(cap)}), 201

    @app.get("/api/captures")
    def api_list_captures():
        return jsonify({"ok": True,
                        "captures": [enrich_transfer(mgr.capture_summary(c))
                                     for c in mgr.list_captures()]})

    @app.get("/api/captures/<cid>")
    def api_capture_detail(cid: str):
        cap = mgr.get_capture(cid)
        if cap is None:
            return _err(404, "NOT_FOUND", "抓包记录不存在")
        return jsonify({"ok": True,
                        "capture": enrich_transfer(mgr.capture_summary(cap, detail=True))})

    @app.get("/api/captures/<cid>/pcap")
    def api_download_pcap(cid: str):
        cap = mgr.get_capture(cid)
        if cap is None:
            return _err(404, "NOT_FOUND", "抓包记录不存在")
        try:
            blob = mgr.pcap_bytes(cid)
        except CaptureInProgress:
            return _err(409, "NOT_READY", "抓包仍在收集中，PCAP 尚未生成")

        decision = negotiate_encoding(request.headers.get("Accept-Encoding"))

        # No gzip accepted (missing header, identity only, gzip;q=0, ...):
        # serve the sealed original byte-for-byte, filename unchanged.
        if not decision.wants_gzip:
            gzip_svc.record_delivery(cid, "identity", len(blob), len(blob))
            return raw_pcap_response(cap, blob)

        # All compression slots occupied: a client that also accepts raw gets
        # the original immediately (documented policy); a gzip-only client
        # falls through to the single-flight queue and waits for a slot.
        if decision.raw_accepted and not gzip_svc.slots_available():
            log.info("pcap %s: gzip slots full (%s/%s active); "
                     "dual-encoding client -> raw immediately",
                     cid[:8], gzip_svc.active_count, gzip_svc.max_concurrent)
            gzip_svc.record_delivery(
                cid, "identity", len(blob), len(blob), fallback="slots-busy")
            return raw_pcap_response(cap, blob, fallback="slots-busy")

        try:
            entry = gzip_svc.get_gzip(cid, blob)
        except CompressionFailed as exc:
            if decision.raw_accepted:
                # Compression failed but the client can take the original:
                # deliver raw as usual, marked via a response header.
                log.warning("pcap %s: gzip failed (%r); raw-capable client "
                            "-> send original PCAP", cid[:8], exc.original)
                gzip_svc.record_delivery(
                    cid, "identity", len(blob), len(blob),
                    fallback="compression-failed")
                return raw_pcap_response(cap, blob,
                                         fallback="compression-failed")
            # gzip-only client: cannot fall back -> ask for a retry.
            log.warning("pcap %s: gzip failed and client accepts only gzip: %r",
                        cid[:8], exc.original)
            return _err(
                503, "GZIP_COMPRESS_FAILED",
                "PCAP 的 gzip 压缩失败，无法按 gzip 交付正文；请稍后重试。"
                "若客户端支持原文，可发送请求头 "
                "`Accept-Encoding: identity` 直接下载原 PCAP。",
                {"capture_id": cid, "retryable": True},
                headers={"Retry-After": "2"},
            )
        except GzipSlotTimeout as exc:
            return _err(
                503, "GZIP_SLOT_BUSY",
                f"gzip 压缩名额等待超时（{exc.detail}），请稍后重试。",
                {"capture_id": cid, "retryable": True},
                headers={"Retry-After": "5"},
            )

        # Actual wire body is the gzip artifact; the filename stays the
        # original .pcap name so clients decode transparently to the exact
        # same PCAP bytes.
        gzip_svc.record_delivery(
            cid, GZIP_ENCODING, entry.compressed_size, entry.original_size)
        headers = {
            "Content-Disposition": f'attachment; filename="{cap.pcap_name}"',
            "Content-Encoding": GZIP_ENCODING,
            "Vary": "Accept-Encoding",
            "X-Gzip-Original-Size": str(entry.original_size),
            "X-Gzip-Compressed-Size": str(entry.compressed_size),
            "X-Gzip-Compress-Ms": f"{entry.elapsed_ms:.1f}",
        }
        return Response(
            entry.body,
            mimetype="application/vnd.tcpdump.pcap",
            headers=headers,
        )

    @app.delete("/api/captures/<cid>")
    def api_delete_capture(cid: str):
        try:
            mgr.delete_capture(cid)
        except KeyError:
            return _err(404, "NOT_FOUND", "抓包记录不存在")
        except CaptureInProgress:
            return _err(409, "IN_PROGRESS", "抓包仍在收集中，完成后才能删除")
        gzip_svc.invalidate(cid)
        stats = mgr.stats()
        stats["gzip"] = gzip_svc.stats()
        stats["captures"] = [enrich_transfer(c) for c in stats["captures"]]
        return jsonify({"ok": True, "stats": stats})

    # -------------------------------------------------------- sample sender
    @app.post("/api/sample/send")
    def api_send_sample():
        payload = request.get_json(silent=True) or {}
        job = sample_jobs.start(payload)
        return jsonify({"ok": True, "job": job}), 202

    @app.get("/api/sample/jobs")
    def api_sample_jobs():
        return jsonify({"ok": True, "jobs": sample_jobs.list_jobs()})

    @app.get("/api/health")
    def api_health():
        return jsonify({"ok": True, "time": time.time()})

    return app
