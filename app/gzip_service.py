"""Accept-Encoding negotiation and shared gzip compression pool.

Weak-link download strategy (see task specification)
----------------------------------------------------
* Download requests negotiate the transfer coding from ``Accept-Encoding``:
  ``gzip`` is chosen when the client accepts it with q > 0; every other case
  (no header, ``identity`` only, ``gzip;q=0``, unsupported codings) gets the
  raw PCAP bytes.
* The original PCAP blob is the canonical artifact stored on the capture
  record (``Capture.pcap_bytes``). Gzip results are cached **per encoding** in
  ``GzipService._cache`` keyed by ``(capture_id, "gzip")`` -- the raw/identity
  representation is the capture blob itself, so the two encodings never share
  or overwrite each other's cache entry.
* Compression concurrency is bounded by a semaphore with
  ``GZIP_MAX_CONCURRENT`` slots (the number of *captures* being compressed at
  once, fixed at startup).
* Concurrent gzip requests for the **same capture** are single-flighted: the
  first request runs the compression while the others wait on one
  :class:`_Job` event and receive the identical bytes (the compression runs
  exactly once per capture per cached generation). Followers do not consume a
  compression slot.
* When all slots are occupied the web layer applies the documented policy:
  a request whose ``Accept-Encoding`` also permits ``identity`` (or ``*``) is
  served the original bytes immediately; a gzip-only request blocks in
  :meth:`get_gzip` until a slot frees.
* A compression failure is never cached: gzip-only clients get a 503 with a
  retry hint; clients that also accept raw are transparently served the
  original PCAP (with an ``X-Gzip-Fallback`` marker).

The compression function is injectable (``compress_fn(cid, data) -> bytes``)
so self-tests can deterministically slow down or fail a compression without
environment hooks in the serving process.
"""
from __future__ import annotations

import gzip as gzip_mod
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional

GZIP_ENCODING = "gzip"
IDENTITY_ENCODING = "identity"

# How long a gzip-only request may wait for a compression slot / the shared
# job result before the route answers 503 with a retry hint. Generous for a
# lab tool; stdlib gzip on in-memory PCAPs finishes in milliseconds.
DEFAULT_SLOT_TIMEOUT = 120.0


class CompressionFailed(Exception):
    """The gzip compressor raised for one capture."""

    def __init__(self, capture_id: str, original: BaseException):
        super().__init__(f"gzip compression failed for capture {capture_id[:8]}: {original!r}")
        self.capture_id = capture_id
        self.original = original


class GzipSlotTimeout(Exception):
    """Timed out waiting for a compression slot or a shared compression job."""

    def __init__(self, capture_id: str, detail: str = "等待 gzip 压缩名额超时"):
        super().__init__(detail)
        self.capture_id = capture_id
        self.detail = detail


@dataclass(frozen=True)
class AcceptDecision:
    """Result of parsing one ``Accept-Encoding`` header."""

    preferred: str            # "gzip" when we will compress, else "identity"
    gzip_accepted: bool      # client accepts gzip with q > 0
    raw_accepted: bool       # client explicitly accepts identity or "*" (both)

    @property
    def wants_gzip(self) -> bool:
        return self.preferred == GZIP_ENCODING


def _parse_codings(header: str) -> dict[str, float]:
    """Parse ``Accept-Encoding`` into ``coding -> q`` (q defaults to 1.0)."""
    codings: dict[str, float] = {}
    for part in header.split(","):
        item = part.strip()
        if not item:
            continue
        if ";" in item:
            coding, params = item.split(";", 1)
            q = 1.0
            for param in params.split(";"):
                param = param.strip()
                if param.startswith("q="):
                    try:
                        q = float(param[2:].strip())
                    except ValueError:
                        q = 1.0
            codings[coding.strip().lower()] = max(0.0, min(1.0, q))
        else:
            codings[item.lower()] = 1.0
    return codings


def negotiate_encoding(header: Optional[str]) -> AcceptDecision:
    """Negotiate the response coding from an ``Accept-Encoding`` value.

    Rules (deliberately simple and matching the product spec):

    * missing/empty header -> raw identity (old clients / plain curl);
    * ``gzip`` (q>0, directly or via ``*``) -> gzip is preferred;
    * ``gzip;q=0`` or a header without gzip/``*`` (e.g. ``br`` only) -> raw;
    * ``raw_accepted`` is true only when the header explicitly allows
      ``identity`` or wildcard ``*`` -- those are the "accept both" clients
      that may take an immediate raw fallback when slots are full or
      compression fails. A browser-style ``gzip, deflate, br`` is treated as
      gzip-only by this server because we cannot produce the other codings.
    """
    if header is None or not header.strip():
        return AcceptDecision(IDENTITY_ENCODING, False, True)

    codings = _parse_codings(header)
    gzip_q = codings.get(GZIP_ENCODING)
    identity_q = codings.get(IDENTITY_ENCODING)
    star_q = codings.get("*")

    gzip_accepted: bool
    if gzip_q is not None:
        gzip_accepted = gzip_q > 0.0
    elif star_q is not None:
        gzip_accepted = star_q > 0.0
    else:
        gzip_accepted = False

    raw_accepted: bool
    if identity_q is not None:
        raw_accepted = identity_q > 0.0
    elif star_q is not None:
        raw_accepted = star_q > 0.0
    else:
        raw_accepted = False

    if gzip_accepted:
        return AcceptDecision(GZIP_ENCODING, True, raw_accepted)
    return AcceptDecision(IDENTITY_ENCODING, False, raw_accepted)


def gzip_compress(data: bytes, compresslevel: int = 6) -> bytes:
    """Compress PCAP bytes with the gzip content coding (deterministic mtime)."""
    return gzip_mod.compress(bytes(data), compresslevel=compresslevel, mtime=0)


@dataclass
class GzipEntry:
    capture_id: str
    body: bytes
    original_size: int
    compressed_size: int
    created_at: float
    elapsed_ms: float

    @property
    def ratio(self) -> float:
        if not self.original_size:
            return 0.0
        return 1.0 - self.compressed_size / self.original_size


@dataclass
class DeliveryRecord:
    """The encoding actually used for the most recent download of a capture."""

    encoding: str
    wire_bytes: int
    original_size: int
    at: float
    fallback: Optional[str] = None   # "slots-busy" | "compression-failed"


class _Job:
    """Single-flight compression job shared by concurrent same-cid requests."""

    def __init__(self) -> None:
        self.event = threading.Event()
        self.entry: Optional[GzipEntry] = None
        self.error: Optional[BaseException] = None

    def succeed(self, entry: GzipEntry) -> None:
        self.entry = entry
        self.event.set()

    def fail(self, error: BaseException) -> None:
        self.error = error
        self.event.set()


CompressFn = Callable[[str, bytes], bytes]


class GzipService:
    """Per-encoding gzip cache + per-capture single flight + slot pool."""

    def __init__(self, max_concurrent: int = 2,
                 compress_fn: Optional[CompressFn] = None,
                 slot_timeout: float = DEFAULT_SLOT_TIMEOUT):
        self.max_concurrent = max(1, int(max_concurrent))
        self._slot_timeout = float(slot_timeout)
        self._compress_fn: CompressFn = compress_fn or (
            lambda cid, data: gzip_compress(data))

        self._sem = threading.BoundedSemaphore(self.max_concurrent)
        self._lock = threading.Lock()

        # Cache key is (capture_id, encoding) so encodings stay distinct.
        self._cache: dict[tuple[str, str], GzipEntry] = {}
        self._jobs: dict[str, _Job] = {}
        self._deliveries: dict[str, DeliveryRecord] = {}

        # Compression-pool counters (observability / self-test assertions).
        self._active = 0
        self._compress_runs = 0
        self._cache_hits = 0
        self._coalesced = 0
        self._failures = 0
        self._last_compress_ms = 0.0
        self.last_error: Optional[dict] = None

        # Delivery counters.
        self._gzip_downloads = 0
        self._raw_downloads = 0
        self._slot_busy_raw = 0
        self._error_raw = 0

    # ------------------------------------------------------------- slot view
    def slots_available(self) -> bool:
        with self._lock:
            return self._active < self.max_concurrent

    @property
    def active_count(self) -> int:
        with self._lock:
            return self._active

    # ----------------------------------------------------------------- cache
    def cached(self, capture_id: str) -> Optional[GzipEntry]:
        with self._lock:
            return self._cache.get((capture_id, GZIP_ENCODING))

    def entry_info(self, capture_id: str) -> dict:
        with self._lock:
            entry = self._cache.get((capture_id, GZIP_ENCODING))
            if entry is None:
                return {"cached": False}
            return {
                "cached": True,
                "compressed_size": entry.compressed_size,
                "original_size": entry.original_size,
                "saved_bytes": entry.original_size - entry.compressed_size,
                "ratio": round(entry.ratio, 4),
                "elapsed_ms": round(entry.elapsed_ms, 2),
                "created_at": entry.created_at,
            }

    def invalidate(self, capture_id: str) -> None:
        """Drop cached gzip artifact and delivery record (capture deleted)."""
        with self._lock:
            self._cache.pop((capture_id, GZIP_ENCODING), None)
            self._deliveries.pop(capture_id, None)

    # ------------------------------------------------------------ delivery log
    def record_delivery(self, capture_id: str, encoding: str, wire_bytes: int,
                        original_size: Optional[int] = None,
                        fallback: Optional[str] = None) -> DeliveryRecord:
        record = DeliveryRecord(
            encoding=encoding,
            wire_bytes=int(wire_bytes),
            original_size=int(original_size if original_size is not None else wire_bytes),
            at=time.time(),
            fallback=fallback,
        )
        with self._lock:
            self._deliveries[capture_id] = record
            if encoding == GZIP_ENCODING:
                self._gzip_downloads += 1
            else:
                self._raw_downloads += 1
            if fallback == "slots-busy":
                self._slot_busy_raw += 1
            elif fallback == "compression-failed":
                self._error_raw += 1
        return record

    def delivery_for(self, capture_id: str) -> Optional[dict]:
        with self._lock:
            rec = self._deliveries.get(capture_id)
            return None if rec is None else {
                "encoding": rec.encoding,
                "wire_bytes": rec.wire_bytes,
                "original_size": rec.original_size,
                "saved_bytes": max(0, rec.original_size - rec.wire_bytes),
                "ratio": round(1.0 - rec.wire_bytes / rec.original_size, 4)
                if rec.original_size else 0.0,
                "at": rec.at,
                "fallback": rec.fallback,
            }

    # ------------------------------------------------------------ compression
    def get_gzip(self, capture_id: str, data: bytes) -> GzipEntry:
        """Return the cached/shared gzip artifact for ``capture_id``.

        Exactly one compression run happens per capture while its result is
        cached; concurrent callers coalesce onto the same job. The leader
        acquires one of the ``max_concurrent`` compression slots (blocking);
        followers wait on the job event without taking a slot.
        """
        with self._lock:
            entry = self._cache.get((capture_id, GZIP_ENCODING))
            if entry is not None:
                self._cache_hits += 1
                return entry
            job = self._jobs.get(capture_id)
            if job is None:
                job = _Job()
                self._jobs[capture_id] = job
                leader = True
            else:
                leader = False
                self._coalesced += 1

        if not leader:
            if not job.event.wait(self._slot_timeout):
                raise GzipSlotTimeout(capture_id, "等待同一抓包的并发压缩结果超时")
            if job.error is not None:
                raise job.error
            assert job.entry is not None
            return job.entry

        # Leader path.
        acquired = self._sem.acquire(timeout=self._slot_timeout)
        if not acquired:
            timeout_err = GzipSlotTimeout(capture_id, "等待 gzip 压缩名额超时")
            with self._lock:
                self._jobs.pop(capture_id, None)
            job.fail(timeout_err)
            raise timeout_err

        with self._lock:
            self._active += 1
        started = time.perf_counter()
        entry: Optional[GzipEntry] = None
        try:
            try:
                body = self._compress_fn(capture_id, data)
            except Exception as exc:  # noqa: BLE001 - reported to every waiter
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                with self._lock:
                    self._failures += 1
                    self.last_error = {
                        "capture_id": capture_id, "error": repr(exc),
                        "elapsed_ms": round(elapsed_ms, 2), "at": time.time(),
                    }
                raise CompressionFailed(capture_id, exc) from exc

            elapsed_ms = (time.perf_counter() - started) * 1000.0
            entry = GzipEntry(
                capture_id=capture_id, body=bytes(body),
                original_size=len(data), compressed_size=len(body),
                created_at=time.time(), elapsed_ms=elapsed_ms,
            )
            with self._lock:
                self._cache[(capture_id, GZIP_ENCODING)] = entry
                self._compress_runs += 1
                self._last_compress_ms = elapsed_ms
                self._jobs.pop(capture_id, None)
        except BaseException as exc:
            # Wake every coalesced follower with the same failure; the slot
            # release in finally keeps the pool usable for later retries.
            with self._lock:
                self._jobs.pop(capture_id, None)
            job.fail(exc)
            raise
        finally:
            with self._lock:
                self._active -= 1
            self._sem.release()

        job.succeed(entry)
        return entry

    # ----------------------------------------------------------------- stats
    def stats(self) -> dict:
        with self._lock:
            return {
                "max_concurrent": self.max_concurrent,
                "active": self._active,
                "queued_jobs": len(self._jobs),
                "cached_captures": len(self._cache),
                "compress_runs": self._compress_runs,
                "cache_hits": self._cache_hits,
                "coalesced_requests": self._coalesced,
                "failures": self._failures,
                "last_compress_ms": round(self._last_compress_ms, 2),
                "last_error": self.last_error,
                "gzip_downloads": self._gzip_downloads,
                "raw_downloads": self._raw_downloads,
                "raw_fallback_slots_busy": self._slot_busy_raw,
                "raw_fallback_compression_failed": self._error_raw,
            }
