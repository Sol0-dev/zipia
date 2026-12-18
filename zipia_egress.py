"""Request pacing / noise-profile governor for Zipia (ported from ARTEX egress).

Profiles (default ``off`` is a strict passthrough):
  quiet      2 req/s per host, burst 4, 1 in flight/host, 8 global, jitter .5
  balanced   5 req/s per host, burst 10, 2 in flight/host, 16 global, jitter .2
  aggressive 20 req/s per host, burst 40, 4 in flight/host, 32 global, jitter .1

The governor provides:
  * per-host token bucket + uniform jitter + per-host/global concurrency caps
  * 429/503 host backoff (Retry-After or exponential) and bounded retries for
    bodyless GET/HEAD/OPTIONS only
  * coalescing of identical in-flight GETs and a short per-GET response cache
  * context/cancellation-friendly interruptible ``sleep`` waits

Select with ``--noise-profile`` or ``ZIPIA_NOISE_PROFILE`` (fallback
``ARTEX_NOISE_PROFILE``).  ``ZIPIA_TARGET_USER_AGENT`` sets a default UA for
paced requests when the caller did not supply one.
"""
from __future__ import annotations

import datetime as dt
import email.utils
import ipaddress
import os
import random
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, replace
from typing import Any, Callable, Dict, Optional, Tuple
from urllib.parse import ParseResult, urlparse

import requests
from requests.adapters import HTTPAdapter

MAX_JITTER = 0.25
MAX_SHARED_BODY = 2 * 1024 * 1024  # 2 MiB


class EgressCancelled(RuntimeError):
    """Raised when an interruptible pacing wait is cancelled."""


@dataclass(frozen=True)
class Profile:
    name: str = "off"
    rps: float = 0.0
    burst: int = 0
    max_per_host: int = 1
    max_global: int = 1
    jitter: float = 0.0
    cache_ttl: float = 0.0
    max_retries: int = 0
    base_delay: float = 0.0
    max_delay: float = 0.0
    user_agent: str = ""


PROFILES: Dict[str, Profile] = {
    "quiet": Profile(
        name="quiet",
        rps=2.0,
        burst=4,
        max_per_host=1,
        max_global=8,
        jitter=0.5,
        cache_ttl=60.0,
        max_retries=3,
        base_delay=2.0,
        max_delay=60.0,
    ),
    "balanced": Profile(
        name="balanced",
        rps=5.0,
        burst=10,
        max_per_host=2,
        max_global=16,
        jitter=0.2,
        cache_ttl=30.0,
        max_retries=3,
        base_delay=1.0,
        max_delay=30.0,
    ),
    "aggressive": Profile(
        name="aggressive",
        rps=20.0,
        burst=40,
        max_per_host=4,
        max_global=32,
        jitter=0.1,
        cache_ttl=10.0,
        max_retries=2,
        base_delay=0.5,
        max_delay=10.0,
    ),
}

OFF_PROFILE = Profile(name="off")


def profile_by_name(name: Any) -> Tuple[Profile, bool]:
    """Return (profile, ok) for off/quiet/balanced/aggressive (case-insensitive)."""
    key = str(name or "").strip().lower()
    if key in ("", "off"):
        return replace(OFF_PROFILE), True
    p = PROFILES.get(key)
    if p is None:
        return replace(OFF_PROFILE), False
    ua = (os.environ.get("ZIPIA_TARGET_USER_AGENT") or os.environ.get("ARTEX_TARGET_USER_AGENT") or "").strip()
    if any(ord(ch) < 32 for ch in ua):
        ua = ""
    return replace(p, user_agent=ua), True


def profile_from_env() -> Profile:
    raw = (
        os.environ.get("ZIPIA_NOISE_PROFILE")
        or os.environ.get("ARTEX_NOISE_PROFILE")
        or "off"
    )
    p, _ok = profile_by_name(raw)
    return p


def host_key(url_or_parsed: Any) -> str:
    """Group equivalent DNS names / IP literals into one pacing bucket."""
    parsed = urlparse(url_or_parsed) if isinstance(url_or_parsed, str) else url_or_parsed
    if not isinstance(parsed, ParseResult):
        parsed = urlparse(str(url_or_parsed or ""))
    host = parsed.hostname or ""
    port = parsed.port
    try:
        addr = ipaddress.ip_address(host)
        host = str(addr)
    except ValueError:
        host = host.rstrip(".").lower()
        if host and not host.isascii():
            try:
                host = host.encode("idna").decode("ascii").rstrip(".").lower()
            except Exception:
                pass
    scheme = (parsed.scheme or "").lower()
    if port is None or (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        return host
    if ":" in host:
        return f"[{host}]:{port}"
    return f"{host}:{port}"


class _HostState:
    __slots__ = (
        "slots",
        "tokens",
        "last",
        "not_before",
        "sent",
        "dupes",
        "inflight",
        "peak_inflight",
        "peak_rpm",
    )

    def __init__(self, max_per_host: int, burst: int) -> None:
        self.slots = threading.BoundedSemaphore(max(1, int(max_per_host or 1)))
        self.tokens = float(max(1, int(burst or 1)))
        self.last = time.monotonic()
        self.not_before = 0.0
        self.sent = 0
        self.dupes = 0
        self.inflight = 0
        self.peak_inflight = 0
        self.peak_rpm = 0


class _Flight:
    __slots__ = ("done", "resp", "err", "exp", "unshareable")

    def __init__(self) -> None:
        self.done = threading.Event()
        self.resp: Optional[requests.Response] = None
        self.err: Optional[BaseException] = None
        self.exp: float = 0.0
        self.unshareable: bool = False


def _cancelled(cancel_event: Any) -> bool:
    if cancel_event is None:
        return False
    try:
        if isinstance(cancel_event, threading.Event):
            return cancel_event.is_set()
        if callable(cancel_event):
            return bool(cancel_event())
        is_set = getattr(cancel_event, "is_set", None)
        if callable(is_set):
            return bool(is_set())
    except Exception:
        return False
    return False


def sleep_seconds(seconds: float, cancel_event: Any = None) -> bool:
    """Interruptible wait; True if the duration elapsed, False if cancelled."""
    try:
        duration = max(0.0, float(seconds or 0.0))
    except (TypeError, ValueError):
        duration = 0.0
    if duration <= 0:
        return not _cancelled(cancel_event)
    if _cancelled(cancel_event):
        return False
    if isinstance(cancel_event, threading.Event):
        return not cancel_event.wait(duration)
    deadline = time.monotonic() + duration
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return not _cancelled(cancel_event)
        if _cancelled(cancel_event):
            return False
        time.sleep(min(0.05, remaining))


class Governor:
    """Per-process pacing/jitter/retry/cache governor."""

    def __init__(self, profile: Optional[Profile] = None) -> None:
        self.p = profile or OFF_PROFILE
        self._lock = threading.RLock()
        self._hosts: Dict[str, _HostState] = {}
        self._flights: Dict[Any, _Flight] = {}
        self._global = threading.BoundedSemaphore(max(1, int(self.p.max_global or 1)))

    @property
    def profile(self) -> Profile:
        return self.p

    def off(self) -> bool:
        return self.p.rps <= 0

    def _host(self, key: str) -> _HostState:
        with self._lock:
            h = self._hosts.get(key)
            if h is None:
                h = _HostState(self.p.max_per_host, self.p.burst)
                self._hosts[key] = h
            return h

    def _jitter(self) -> float:
        if self.p.jitter <= 0 or self.p.rps <= 0:
            return 0.0
        bound = min(self.p.jitter / self.p.rps, MAX_JITTER)
        return random.uniform(0.0, bound)

    def _reserve(self, h: _HostState) -> float:
        with self._lock:
            now = time.monotonic()
            h.tokens = min(
                float(self.p.burst),
                h.tokens + (now - h.last) * self.p.rps,
            ) - 1.0
            h.last = now
            until_token = max(-h.tokens / self.p.rps, 0.0) if h.tokens < 0 else 0.0
            until_backoff = max(h.not_before - now, 0.0)
            return max(until_token, until_backoff, 0.0)

    @staticmethod
    def _sem_acquire(sem: threading.BoundedSemaphore, cancel_event: Any = None) -> bool:
        if cancel_event is None:
            return bool(sem.acquire())
        while not _cancelled(cancel_event):
            if sem.acquire(timeout=0.05):
                return True
        return False

    @contextmanager
    def acquire(self, host: str, cancel_event: Any = None):
        """Wait for host slot, token+jitter, then global slot; count the send."""
        if self.off():
            yield
            return
        h = self._host(host)
        if not self._sem_acquire(h.slots, cancel_event):
            raise EgressCancelled("egress wait cancelled")
        global_held = False
        counted = False
        try:
            wait = self._reserve(h) + self._jitter()
            if wait > 0 and not sleep_seconds(wait, cancel_event):
                raise EgressCancelled("egress wait cancelled")
            if not self._sem_acquire(self._global, cancel_event):
                raise EgressCancelled("egress wait cancelled")
            global_held = True
            with self._lock:
                h.sent += 1
                h.inflight += 1
                h.peak_inflight = max(h.peak_inflight, h.inflight)
                counted = True
            yield
        finally:
            if counted:
                with self._lock:
                    h.inflight = max(0, h.inflight - 1)
            if global_held:
                self._global.release()
            h.slots.release()

    def wait_for_host(self, host: str, cancel_event: Any = None) -> bool:
        """Take one token+jitter for host without holding an in-flight slot."""
        if self.off():
            return True
        h = self._host(host)
        wait = self._reserve(h) + self._jitter()
        if wait > 0 and not sleep_seconds(wait, cancel_event):
            return False
        with self._lock:
            h.sent += 1
        return True

    def backoff(self, headers: Any, attempt: int) -> Tuple[float, bool]:
        """Compute wait after 429/503; ok=False when Retry-After > max_delay."""
        v = ""
        try:
            v = str(headers.get("Retry-After") or "").strip()
        except Exception:
            v = ""
        max_delay = max(0.0, float(self.p.max_delay or 0.0))
        if v:
            try:
                n = int(v)
                if n >= 0:
                    d = float(n)
                    if d > max_delay:
                        return 0.0, False
                    return d, True
            except ValueError:
                pass
            try:
                parsed = email.utils.parsedate_to_datetime(v)
                if parsed is not None:
                    if parsed.tzinfo is None:
                        parsed = parsed.replace(tzinfo=dt.timezone.utc)
                    d = max(
                        (parsed - dt.datetime.now(dt.timezone.utc)).total_seconds(),
                        0.0,
                    )
                    if d > max_delay:
                        return 0.0, False
                    return d, True
            except Exception:
                pass
        d = float(self.p.base_delay or 0.0) * (2 ** max(0, int(attempt)))
        if d <= 0 or d > max_delay:
            d = max_delay
        return max(0.0, d), True

    def _send_with_retries(
        self,
        method: str,
        host: str,
        sender: Callable[[], requests.Response],
        *,
        has_body: bool = False,
        load_content: bool = True,
        cancel_event: Any = None,
    ) -> requests.Response:
        attempt = 0
        while True:
            with self.acquire(host, cancel_event):
                resp = sender()
                if load_content:
                    try:
                        _ = resp.content
                    except Exception:
                        pass
            status = int(getattr(resp, "status_code", 0) or 0)
            if status not in (429, 503):
                return resp
            d, ok = self.backoff(resp.headers, attempt)
            h = self._host(host)
            with self._lock:
                until = time.monotonic() + min(d, max(0.0, float(self.p.max_delay or d)))
                if until > h.not_before:
                    h.not_before = until
            idempotent = method in ("GET", "HEAD", "OPTIONS")
            if not ok or not idempotent or has_body or attempt >= max(0, int(self.p.max_retries or 0)):
                return resp
            try:
                resp.close()
            except Exception:
                pass
            attempt += 1

    @staticmethod
    def _clone_response(resp: requests.Response) -> requests.Response:
        out = requests.Response()
        out.status_code = resp.status_code
        out.headers = requests.structures.CaseInsensitiveDict(resp.headers)
        out._content = resp.content or b""
        out._content_consumed = True
        out.encoding = resp.encoding
        out.url = resp.url
        out.reason = resp.reason
        try:
            out.cookies = requests.cookies.cookiejar_from_dict(
                requests.utils.dict_from_cookiejar(resp.cookies)
            )
        except Exception:
            pass
        out.elapsed = resp.elapsed
        out.request = resp.request
        return out

    def share(
        self,
        host: str,
        key: Any,
        fn: Callable[[], requests.Response],
    ) -> requests.Response:
        """Coalesce identical in-flight GETs and cache their result for ttl."""
        leader = False
        with self._lock:
            f = self._flights.get(key)
            now = time.monotonic()
            if f is not None and f.done.is_set():
                if not f.exp or now > f.exp:
                    f = None
                    self._flights.pop(key, None)
            if f is None:
                f = _Flight()
                self._flights[key] = f
                leader = True
        if not leader:
            assert f is not None
            f.done.wait()
            if f.err is not None or f.unshareable or f.resp is None:
                return fn()
            with self._lock:
                self._host(host).dupes += 1
            return self._clone_response(f.resp)
        assert f is not None
        try:
            resp = fn()
            content = resp.content or b""
            ttl = 0.0
            if (
                len(content) <= MAX_SHARED_BODY
                and resp.status_code not in (429,)
                and int(resp.status_code or 0) < 500
                and not resp.headers.get("Set-Cookie")
            ):
                ttl = max(0.0, float(self.p.cache_ttl or 0.0))
            with self._lock:
                if len(content) > MAX_SHARED_BODY:
                    f.unshareable = True
                    if self._flights.get(key) is f:
                        self._flights.pop(key, None)
                else:
                    f.resp = resp
                    f.exp = (time.monotonic() + ttl) if ttl > 0 else 0.0
                    if ttl <= 0 and self._flights.get(key) is f:
                        # Coalesce current waiters, but do not serve future callers.
                        self._flights.pop(key, None)
                f.done.set()
            return resp
        except BaseException as exc:
            with self._lock:
                f.err = exc
                if self._flights.get(key) is f:
                    self._flights.pop(key, None)
                f.done.set()
            raise

    def report(self) -> Dict[str, Dict[str, int]]:
        """Return and reset per-host minute counters (snapshot/report)."""
        with self._lock:
            out: Dict[str, Dict[str, int]] = {}
            for key, h in self._hosts.items():
                if h.sent == 0 and h.dupes == 0 and h.inflight == 0 and h.peak_rpm == 0:
                    continue
                h.peak_rpm = max(h.peak_rpm, h.sent)
                out[key] = {
                    "rpm": h.sent,
                    "peak_rpm": h.peak_rpm,
                    "peak_inflight": h.peak_inflight,
                    "inflight": h.inflight,
                    "duplicates_avoided": h.dupes,
                }
                h.sent = 0
                h.dupes = 0
                h.peak_inflight = h.inflight
            return out

    def snapshot(self) -> Dict[str, Dict[str, int]]:
        """Return per-host counters without resetting them."""
        with self._lock:
            out: Dict[str, Dict[str, int]] = {}
            for key, h in self._hosts.items():
                if h.sent == 0 and h.dupes == 0 and h.inflight == 0 and h.peak_rpm == 0:
                    continue
                out[key] = {
                    "rpm": h.sent,
                    "peak_rpm": max(h.peak_rpm, h.sent),
                    "peak_inflight": h.peak_inflight,
                    "inflight": h.inflight,
                    "duplicates_avoided": h.dupes,
                }
            return out

    def do(self, url: Any, fn: Callable[[], Any], cancel_event: Any = None) -> Any:
        """Run fn under host pacing without coalescing/caching/retries."""
        if self.off():
            return fn()
        host = host_key(url)
        with self.acquire(host, cancel_event):
            return fn()


_current_lock = threading.RLock()
_current: Optional[Governor] = None


def current() -> Governor:
    global _current
    with _current_lock:
        if _current is None:
            _current = Governor(profile_from_env())
        return _current


def current_profile() -> Profile:
    return current().profile


def set_profile(profile: Any) -> Governor:
    """Publish a new governor: name, Profile, or None/off."""
    global _current
    if isinstance(profile, Profile):
        p = profile
    else:
        p, _ok = profile_by_name(profile)
    with _current_lock:
        _current = Governor(p)
        return _current


def configure(choice: Any = None) -> Profile:
    """Configure from CLI choice when given, else env; return active profile."""
    if choice is not None and str(choice).strip():
        p, _ok = profile_by_name(choice)
    else:
        p = profile_from_env()
    set_profile(p)
    return p


def reset() -> None:
    global _current
    with _current_lock:
        _current = Governor(OFF_PROFILE)


class GovernedAdapter(HTTPAdapter):
    """requests adapter that routes sends through the current governor."""

    def __init__(self, namespace: str = "zipia", *args: Any, **kwargs: Any) -> None:
        self.namespace = namespace
        super().__init__(*args, **kwargs)

    def send(
        self,
        request: requests.PreparedRequest,
        stream: bool = False,
        timeout: Any = None,
        verify: Any = True,
        cert: Any = None,
        proxies: Any = None,
    ) -> requests.Response:
        g = current()
        p = g.profile
        if g.off():
            return super().send(
                request, stream=stream, timeout=timeout, verify=verify, cert=cert, proxies=proxies
            )
        if p.user_agent and not request.headers.get("User-Agent"):
            request.headers["User-Agent"] = p.user_agent
        method = str(request.method or "GET").upper()
        host = host_key(request.url or "")
        body = request.body
        if body is None:
            has_body = False
        else:
            try:
                has_body = len(body) > 0
            except TypeError:
                has_body = True
        base_send = super().send

        def one() -> requests.Response:
            return g._send_with_retries(
                method,
                host,
                lambda: base_send(
                    request, stream=stream, timeout=timeout, verify=verify, cert=cert, proxies=proxies
                ),
                has_body=has_body,
                load_content=not stream,
            )

        shareable = method == "GET" and not has_body and not stream
        if not shareable:
            return one()
        header_key = tuple(sorted((str(k).lower(), str(v)) for k, v in request.headers.items()))
        key = (self.namespace, request.url or "", header_key)
        return g.share(host, key, one)


def govern_session(session: requests.Session, namespace: str = "zipia") -> requests.Session:
    """Mount the governor adapter on an existing requests.Session."""
    adapter = GovernedAdapter(namespace=namespace)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


def request(method: str, url: str, **kwargs: Any) -> requests.Response:
    """Governed drop-in for requests.request (per-call session)."""
    with requests.Session() as s:
        govern_session(s)
        return s.request(method, url, **kwargs)


def get(url: str, **kwargs: Any) -> requests.Response:
    return request("GET", url, **kwargs)

# ---------------------------------------------------------------------------
# v7 safe bounded probe helper (metadata-only; response bodies are discarded)
# ---------------------------------------------------------------------------
_SAFE_PROBE_HEADER_NAMES = {
    "content-type",
    "content-length",
    "content-range",
    "accept-ranges",
    "location",
    "last-modified",
    "etag",
    "server",
    "x-powered-by",
}


def _safe_probe_headers(headers: Any) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if not headers:
        return out
    try:
        items = headers.items()
    except Exception:
        return out
    for key, value in items:
        name = str(key or "").strip().lower()
        if name in _SAFE_PROBE_HEADER_NAMES:
            out[name] = str(value or "")[:300]
    return out


def _response_status(resp: Any) -> Optional[int]:
    status = getattr(resp, "status_code", None)
    if status is None:
        status = getattr(resp, "status", None)
    try:
        return int(status) if status is not None else None
    except (TypeError, ValueError):
        return None


def _response_headers(resp: Any) -> Dict[str, str]:
    headers = getattr(resp, "headers", None)
    if headers is None:
        return {}
    try:
        return {str(k): str(v) for k, v in headers.items()}
    except Exception:
        return {}


def _read_bounded_prefix(resp: Any, max_bytes: int) -> bytes:
    """Read at most ``max_bytes`` from a streaming response, never more."""
    if max_bytes <= 0:
        return b""
    chunks: List[bytes] = []
    total = 0
    iter_content = getattr(resp, "iter_content", None)
    if callable(iter_content):
        try:
            try:
                iterator = iter_content(chunk_size=min(512, max_bytes))
            except TypeError:
                iterator = iter_content()
            for chunk in iterator:
                if not chunk:
                    continue
                if isinstance(chunk, str):
                    chunk = chunk.encode("utf-8", "replace")
                take = bytes(chunk[: max_bytes - total])
                if take:
                    chunks.append(take)
                    total += len(take)
                if total >= max_bytes:
                    break
            return b"".join(chunks)[:max_bytes]
        except Exception:
            return b"".join(chunks)[:max_bytes]
    # Minimal fake response support: only take a bounded slice.
    raw = getattr(resp, "prefix", None)
    if raw is None:
        raw = getattr(resp, "content", None)
    if raw is None:
        raw = getattr(resp, "text", None)
    if isinstance(raw, str):
        raw = raw.encode("utf-8", "replace")
    if isinstance(raw, (bytes, bytearray)):
        return bytes(raw[:max_bytes])
    return b""


def safe_probe(
    url: str,
    *,
    method: str = "HEAD",
    timeout: float = 5.0,
    max_bytes: int = 2048,
    headers: Optional[Dict[str, str]] = None,
    verify: bool = True,
    allow_range_get: bool = True,
    session: Any = None,
    matcher: Any = None,
    allow_redirects: bool = False,
) -> Dict[str, Any]:
    """Bounded metadata-only HTTP probe for exposure classification.

    Uses HEAD by default. When a signature matcher is supplied (or HEAD is
    rejected with 405/501) and ``allow_range_get`` is true, it performs a
    single GET with ``Range: bytes=0-<max_bytes-1>`` and reads at most
    ``max_bytes`` from the stream. The body/prefix is handed only to the
    optional ``matcher`` callback and is then discarded: it is never stored in
    or returned by the result. Only safe classification headers are returned.
    Requests go through the active egress governor (or the caller-provided
    session).
    """
    parsed = urlparse(str(url or ""))
    result: Dict[str, Any] = {
        "url": str(url or "")[:2000],
        "method": str(method or "HEAD").upper(),
        "status": None,
        "content_type": "",
        "content_length": None,
        "content_range": "",
        "headers": {},
        "get_used": False,
        "range_used": False,
        "bytes_read": 0,
        "signature_matched": False,
        "signature_label": "",
        "body_retained": False,
        "error": "",
    }
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        result["error"] = "invalid_url"
        return result
    try:
        timeout_f = max(0.5, min(30.0, float(timeout or 5.0)))
    except (TypeError, ValueError):
        timeout_f = 5.0
    try:
        max_bytes_i = max(1, min(8192, int(max_bytes or 2048)))
    except (TypeError, ValueError):
        max_bytes_i = 2048
    base_headers = {str(k): str(v) for k, v in (headers or {}).items()}
    preferred = str(method or "HEAD").upper()
    if preferred not in ("HEAD", "GET"):
        preferred = "HEAD"

    def send(actual_method: str, extra_headers: Optional[Dict[str, str]] = None) -> Any:
        req_headers = dict(base_headers)
        if extra_headers:
            req_headers.update(extra_headers)
        stream = actual_method == "GET"
        kwargs: Dict[str, Any] = {
            "headers": req_headers,
            "timeout": timeout_f,
            "verify": bool(verify),
            "allow_redirects": bool(allow_redirects),
            "stream": stream,
        }
        if session is not None:
            return session.request(actual_method, url, **kwargs)
        return request(actual_method, url, **kwargs)

    def close_resp(resp: Any) -> None:
        close = getattr(resp, "close", None)
        if callable(close):
            try:
                close()
            except Exception:
                pass

    def apply_headers(resp: Any) -> None:
        hdrs = _response_headers(resp)
        result["headers"] = _safe_probe_headers(hdrs)
        result["content_type"] = str(
            result["headers"].get("content-type") or hdrs.get("Content-Type") or ""
        ).lower()[:200]
        length_raw = result["headers"].get("content-length") or hdrs.get("Content-Length")
        if length_raw is not None:
            try:
                result["content_length"] = int(str(length_raw).strip())
            except (TypeError, ValueError):
                result["content_length"] = None
        result["content_range"] = str(
            result["headers"].get("content-range") or hdrs.get("Content-Range") or ""
        )[:120]

    head_status: Optional[int] = None
    try:
        if preferred == "GET":
            resp = send("GET", {"Range": f"bytes=0-{max_bytes_i - 1}", "Accept-Encoding": "identity"})
            result["get_used"] = True
            result["range_used"] = True
            result["method"] = "GET"
            try:
                result["status"] = _response_status(resp)
                apply_headers(resp)
                if result["status"] is not None and 200 <= result["status"] < 300:
                    prefix = _read_bounded_prefix(resp, max_bytes_i)
                    result["bytes_read"] = len(prefix)
                    if matcher is not None and prefix:
                        try:
                            try:
                                match = matcher(prefix, result["content_type"])
                            except TypeError:
                                match = matcher(prefix)
                            if match:
                                result["signature_matched"] = True
                                result["signature_label"] = (
                                    str(match)[:120] if isinstance(match, str) else "signature_matched"
                                )
                        except Exception:
                            pass
                    del prefix
            finally:
                close_resp(resp)
        else:
            resp = send("HEAD")
            try:
                head_status = _response_status(resp)
                result["status"] = head_status
                apply_headers(resp)
            finally:
                close_resp(resp)
            need_get = bool(
                allow_range_get
                and (
                    head_status in (405, 501)
                    or (matcher is not None and head_status is not None and 200 <= head_status < 300)
                )
            )
            if need_get:
                get_resp = send(
                    "GET",
                    {"Range": f"bytes=0-{max_bytes_i - 1}", "Accept-Encoding": "identity"},
                )
                result["get_used"] = True
                result["range_used"] = True
                result["method"] = "GET"
                try:
                    get_status = _response_status(get_resp)
                    if get_status is not None:
                        if head_status in (None, 405, 501) or 200 <= get_status < 300:
                            result["status"] = get_status
                            apply_headers(get_resp)
                    if result["status"] is not None and 200 <= result["status"] < 300:
                        prefix = _read_bounded_prefix(get_resp, max_bytes_i)
                        result["bytes_read"] = len(prefix)
                        if matcher is not None and prefix:
                            try:
                                try:
                                    match = matcher(prefix, result["content_type"])
                                except TypeError:
                                    match = matcher(prefix)
                                if match:
                                    result["signature_matched"] = True
                                    result["signature_label"] = (
                                        str(match)[:120] if isinstance(match, str) else "signature_matched"
                                    )
                            except Exception:
                                pass
                        del prefix
                finally:
                    close_resp(get_resp)
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {str(exc)[:120]}"
    result["body_retained"] = False
    return result


bounded_probe = safe_probe
probe_metadata = safe_probe

__all__ = [
    "MAX_JITTER", "MAX_SHARED_BODY", "EgressCancelled", "Profile", "PROFILES",
    "OFF_PROFILE", "Governor", "GovernedAdapter", "profile_by_name",
    "profile_from_env", "host_key", "sleep_seconds", "current", "current_profile",
    "set_profile", "configure", "reset", "govern_session", "request", "get",
    "safe_probe", "bounded_probe", "probe_metadata",
]

