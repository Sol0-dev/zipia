#!/usr/bin/env python3
"""Canonical first-class ZIPIA v7 coverage ledger.

Tracks endpoint / parameter coverage across the six canonical input locations
(``query``, ``path``, ``json``, ``form``, ``header``, ``cookie``), required
test-class matrices, authentication contexts, execution/verification state,
coverage gaps, and persists generated gap tasks to prevent duplicates across
reloads.  Includes interrupted/in-progress task recovery and coverage-based
completion conditions.

Standalone, stdlib-only; does not import ``zipia_discovery`` or ``zipia``.
"""
from __future__ import annotations

import copy
import datetime as _dt
import hashlib
import json
import os
import re
import tempfile
import threading
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

SCHEMA_VERSION = 1

LOCATIONS: Tuple[str, ...] = ("query", "path", "json", "form", "header", "cookie")

LOCATION_ALIASES: Dict[str, str] = {
    "query": "query",
    "querystring": "query",
    "query-string": "query",
    "url": "query",
    "path": "path",
    "path-param": "path",
    "path_parameter": "path",
    "route": "path",
    "json": "json",
    "json-body": "json",
    "json_body": "json",
    "application/json": "json",
    "form": "form",
    "form-data": "form",
    "form_data": "form",
    "formdata": "form",
    "body": "form",
    "post": "form",
    "header": "header",
    "headers": "header",
    "cookie": "cookie",
    "cookies": "cookie",
}

# Required test-class matrix by input location.  Categories are canonical
# test classes used by the planner/task engine.
TEST_CLASS_MATRIX: Dict[str, Tuple[str, ...]] = {
    "query": ("sqli", "xss", "ssti"),
    "path": ("lfi", "authz", "sqli"),
    "json": ("sqli", "xss", "ssti", "nosql"),
    "form": ("sqli", "xss", "ssti", "csrf"),
    "header": ("crlf", "ssrf", "sqli"),
    "cookie": ("authz", "sqli", "xss"),
}
REQUIRED_TEST_CLASSES = TEST_CLASS_MATRIX

# Task states which suppress duplicate generation.
_DEDUPE_ACTIVE_STATUSES = ("issued", "pending", "in_progress", "running", "completed", "done")

_TMP_LOCKS: Dict[str, threading.RLock] = {}
_TMP_LOCKS_GUARD = threading.Lock()


def _utcnow_iso(now: Any = None) -> str:
    if now is None:
        return _dt.datetime.now(_dt.timezone.utc).isoformat()
    if isinstance(now, _dt.datetime):
        if now.tzinfo is None:
            now = now.replace(tzinfo=_dt.timezone.utc)
        return now.astimezone(_dt.timezone.utc).isoformat()
    if isinstance(now, (int, float)):
        return _dt.datetime.fromtimestamp(float(now), tz=_dt.timezone.utc).isoformat()
    text = str(now).strip()
    try:
        return _dt.datetime.fromtimestamp(float(text), tz=_dt.timezone.utc).isoformat()
    except Exception:
        return text or _dt.datetime.now(_dt.timezone.utc).isoformat()


def _parse_ts(value: Any) -> Optional[float]:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        try:
            return float(value)
        except Exception:
            return None
    text = str(value).strip()
    if not text:
        return None
    try:
        return float(text)
    except Exception:
        pass
    try:
        iso = text[:-1] + "+00:00" if text.endswith("Z") else text
        parsed = _dt.datetime.fromisoformat(iso)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=_dt.timezone.utc)
        return parsed.timestamp()
    except Exception:
        return None


def _lock_for(path: str) -> threading.RLock:
    key = os.path.abspath(path)
    with _TMP_LOCKS_GUARD:
        lock = _TMP_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _TMP_LOCKS[key] = lock
        return lock


def _atomic_dump_json(path: str, payload: Any) -> None:
    absolute = os.path.abspath(path)
    parent = os.path.dirname(absolute) or "."
    os.makedirs(parent, exist_ok=True)
    lock = _lock_for(absolute)
    tmp_path = ""
    with lock:
        try:
            fd, tmp_path = tempfile.mkstemp(
                prefix=f".{os.path.basename(absolute)}.", suffix=".tmp", dir=parent
            )
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, ensure_ascii=False, indent=2)
                fh.flush()
                try:
                    os.fsync(fh.fileno())
                except Exception:
                    pass
            os.replace(tmp_path, absolute)
            tmp_path = ""
        finally:
            if tmp_path:
                try:
                    os.unlink(tmp_path)
                except Exception:
                    pass


_UNSET = object()


def _status_reachable(status: Any) -> bool:
    if status is None:
        return False
    try:
        code = int(status)
    except (TypeError, ValueError):
        return str(status).strip().lower() not in ("", "none", "null", "unreachable", "error")
    return code not in (0, 404, 410)


def _replace_query_param_value(url: str, name: str, value: str) -> str:
    """Replace an existing query parameter value (never append a duplicate)."""
    try:
        p = urlparse(str(url or ""))
        pairs = parse_qsl(p.query, keep_blank_values=True)
        out: List[Tuple[str, str]] = []
        replaced = False
        for k, v in pairs:
            if k == name and not replaced:
                out.append((k, value))
                replaced = True
            elif k == name:
                # collapse accidental duplicates of the same target param
                continue
            else:
                out.append((k, v))
        if not replaced:
            out.append((name, value))
        return urlunparse((p.scheme, p.netloc, p.path or "/", "", urlencode(out), ""))
    except Exception:
        return str(url or "")


def _spec_path(url: Any) -> str:
    try:
        return urlparse(str(url or "")).path or "/"
    except Exception:
        return "/"


def _cov_url_path(url: str) -> str:
    try:
        p = urlparse(str(url or ""))
        return p.path or "/"
    except Exception:
        return "/"


def _cov_endpoint_key(method: str, url: str, path: str = "") -> str:
    method = str(method or "GET").upper()
    if not path:
        try:
            path = urlparse(str(url or "")).path or "/"
        except Exception:
            path = str(url or "/")
    try:
        host = urlparse(str(url or "")).netloc
    except Exception:
        host = ""
    if host:
        return f"{method} {host}{path or '/'}"
    return f"{method} {path or '/'}"


def normalize_location(location: Any) -> str:
    key = str(location or "query").strip().lower()
    return LOCATION_ALIASES.get(key, key if key in LOCATIONS else "query")


def required_categories_for(location: str) -> List[str]:
    loc = normalize_location(location)
    return list(TEST_CLASS_MATRIX.get(loc, ("generic",)))


class CoverageLedger:
    """Persistent coverage ledger for endpoints/parameters/headers/cookies,
    test categories, authentication contexts, execution and verification state.

    Its gap list is converted into planner/task-engine intents by
    ``generate_gap_tasks`` so coverage actively drives task selection without
    introducing a separate scheduler.
    """

    TEST_CLASS_MATRIX = TEST_CLASS_MATRIX
    LOCATIONS = LOCATIONS

    def __init__(
        self,
        path: Optional[str] = None,
        *,
        target: str = "",
        scope_origins: Optional[Sequence[str]] = None,
    ) -> None:
        self.path = path
        self.target = target
        self.scope_origins = list(scope_origins or [])
        self.data: Dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "kind": "zipia_coverage_ledger",
            "target": target,
            "created_at": _utcnow_iso(),
            "updated_at": _utcnow_iso(),
            "endpoints": {},
            "parameters": {},
            "headers": {},
            "cookies": {},
            "categories": {},
            "auth_contexts": {},
            "history": [],
            "tasks": {},
        }
        if path and os.path.exists(path):
            self.load()

    # -- internal helpers -------------------------------------------------
    def _touch(self) -> None:
        self.data["updated_at"] = _utcnow_iso()

    def _history(self, entry: Dict[str, Any]) -> None:
        hist = self.data.setdefault("history", [])
        hist.append({"at": _utcnow_iso(), **entry})
        if len(hist) > 600:
            self.data["history"] = hist[-600:]

    def _ensure_endpoint(
        self,
        *,
        method: str = "GET",
        url: str = "",
        path: str = "",
        endpoint: Optional[Any] = None,
        source: str = "",
        risk_score: int = 0,
        status: Any = _UNSET,
        reachable: Any = _UNSET,
        request_spec: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        if isinstance(endpoint, Mapping):
            method = str(endpoint.get("method") or method or "GET")
            url = str(endpoint.get("url") or url or "")
            path = str(endpoint.get("path") or path or _cov_url_path(url))
        elif endpoint and not url:
            text = str(endpoint)
            if " " in text and text.split(" ", 1)[0].isupper():
                meth, rest = text.split(" ", 1)
                method, url = meth, rest if "://" in rest else ""
                path = path or _cov_url_path(rest) if rest.startswith("/") else path
            else:
                url = text
        path = path or _cov_url_path(url)
        key = _cov_endpoint_key(method, url, path)
        endpoints = self.data.setdefault("endpoints", {})
        entry = endpoints.get(key)
        if entry is None:
            entry = {
                "key": key,
                "method": str(method or "GET").upper(),
                "url": url,
                "path": path,
                "sources": [],
                "risk_score": int(risk_score or 0),
                "execution_status": "mapped" if (url or path) else "not_tested",
                "verification_status": "unverified",
                "attempts": 0,
                "signals": [],
                "categories": {},
                "params": [],
                "created_at": _utcnow_iso(),
                "last_executed_at": None,
                "last_verified_at": None,
            }
            endpoints[key] = entry
        if source and source not in entry["sources"]:
            entry["sources"].append(source)
        if url and not entry.get("url"):
            entry["url"] = url
        if path and (not entry.get("path") or entry.get("path") == "/"):
            entry["path"] = path
        if risk_score:
            entry["risk_score"] = max(int(entry.get("risk_score") or 0), int(risk_score))
        if status is not _UNSET:
            if status is not None or "status" not in entry or not entry.get("reachable"):
                entry["status"] = status
            entry["last_status"] = status
            if reachable is _UNSET:
                entry["reachable"] = _status_reachable(status)
        if reachable is not _UNSET and reachable is not None:
            entry["reachable"] = bool(reachable)
        if isinstance(request_spec, Mapping) and request_spec:
            entry["request_spec"] = copy.deepcopy(dict(request_spec))
        return entry

    def _ensure_param(
        self,
        ep: Dict[str, Any],
        *,
        name: str,
        location: str = "query",
        source: str = "",
        tags: Optional[Sequence[str]] = None,
    ) -> Dict[str, Any]:
        name = str(name or "")[:120]
        location = normalize_location(location)
        key = f"{ep['key']}|{location}:{name}"
        params = self.data.setdefault("parameters", {})
        entry = params.get(key)
        if entry is None:
            entry = {
                "key": key,
                "endpoint_key": ep["key"],
                "endpoint": ep.get("path") or ep.get("url") or "",
                "method": ep.get("method") or "GET",
                "url": ep.get("url") or "",
                "name": name,
                "location": location,
                "source": source,
                "tags": list(tags or [])[:12],
                "execution_status": "mapped",
                "verification_status": "unverified",
                "attempts": 0,
                "signals": [],
                "categories": {},
                "desired_categories": self._desired_categories(tags or [], name, location),
                "required_categories": required_categories_for(location),
                "created_at": _utcnow_iso(),
                "last_executed_at": None,
                "last_verified_at": None,
            }
            params[key] = entry
        else:
            for tag in tags or []:
                if tag not in entry.setdefault("tags", []):
                    entry["tags"].append(tag)
            entry["location"] = location
            entry["desired_categories"] = sorted(
                set(entry.get("desired_categories") or []) | set(self._desired_categories(tags or [], name, location))
            )
            entry["required_categories"] = sorted(
                set(entry.get("required_categories") or []) | set(required_categories_for(location))
            )
        if name and name not in ep.setdefault("params", []):
            ep["params"].append(name)
        return entry

    @staticmethod
    def _desired_categories(tags: Sequence[str], name: str, location: str) -> List[str]:
        tagset = {str(t).lower() for t in tags or []}
        loc = normalize_location(location)
        out: List[str] = list(required_categories_for(loc))
        if tagset & {"injection-candidate", "search"} or name.lower() in (
            "q",
            "query",
            "search",
            "id",
            "filter",
            "sort",
        ):
            out += ["sqli", "xss", "ssti"]
        if tagset & {"sqli-candidate"}:
            out.append("sqli")
        if tagset & {"xss-candidate"}:
            out.append("xss")
        if tagset & {"lfi-candidate", "path-parameter"}:
            out.append("lfi")
        if tagset & {"bola-candidate", "object-id", "auth-required"} or loc in ("path", "cookie"):
            out.append("authz")
        if tagset & {"ssrf-candidate"}:
            out.append("ssrf")
        if tagset & {"header-injection-candidate"} or loc == "header":
            out.append("crlf")
        if tagset & {"nosql-candidate"} or loc == "json":
            out.append("nosql")
        if tagset & {"csrf-candidate"} or loc == "form":
            out.append("csrf")
        if not out:
            out.append("generic")
        return sorted(set(out))

    def _infer_url_query_params(self, ep: Dict[str, Any], url: str) -> None:
        try:
            parsed = urlparse(str(url or ""))
            if not parsed.query:
                return
            for name, _val in parse_qsl(parsed.query, keep_blank_values=True):
                if name:
                    self._ensure_param(ep, name=str(name), location="query", source="url")
        except Exception:
            return

    # -- recording --------------------------------------------------------
    def record_auth_context(
        self,
        name: str,
        *,
        authenticated: bool = False,
        required: bool = False,
        status: str = "available",
    ) -> Dict[str, Any]:
        key = str(name or "anonymous").lower()
        ctxs = self.data.setdefault("auth_contexts", {})
        entry = ctxs.get(key)
        if entry is None:
            entry = {
                "name": key,
                "authenticated": bool(authenticated),
                "required": bool(required and authenticated),
                "configured": bool(authenticated),
                "attempts": 0,
                "terminal": False,
                "terminal_reason": "",
                "status": status,
                "executions": 0,
                "verified": 0,
                "categories": {},
                "endpoints": [],
            }
            ctxs[key] = entry
        else:
            entry["authenticated"] = bool(entry.get("authenticated") or authenticated)
            entry["configured"] = bool(entry.get("configured") or authenticated)
            entry["required"] = bool((entry.get("required") or required) and entry.get("authenticated"))
            if status:
                entry["status"] = status
        return entry

    def record_mapping(
        self,
        surface_map: Optional[Mapping[str, Any]],
        *,
        auth_contexts: Optional[Sequence[Any]] = None,
    ) -> None:
        sm = surface_map if isinstance(surface_map, Mapping) else {}
        if sm.get("origin") and not self.scope_origins:
            self.scope_origins = [str(sm.get("origin"))]
        target_specs = [dict(t) for t in (sm.get("targets") or []) if isinstance(t, Mapping)]
        fallback_specs = [dict(t) for t in (sm.get("fallback_targets") or []) if isinstance(t, Mapping)]
        all_specs = target_specs + fallback_specs

        def _spec_for(ep_raw: Mapping[str, Any], param_name: str, location: str, method: str) -> Optional[Dict[str, Any]]:
            loc = normalize_location(location)
            method = str(method or "GET").upper()
            ep_path = str(ep_raw.get("path") or _cov_url_path(str(ep_raw.get("url") or "")))
            ep_id = str(ep_raw.get("id") or "")
            best: Optional[Dict[str, Any]] = None
            for spec in all_specs:
                if str(spec.get("method") or "GET").upper() != method:
                    continue
                if str(spec.get("param") or "") != str(param_name or ""):
                    continue
                if normalize_location(spec.get("location") or "query") != loc:
                    continue
                if ep_id and str(spec.get("endpoint_id") or "") == ep_id:
                    best = spec
                    break
                sp_path = _spec_path(spec.get("endpoint") or spec.get("url") or "")
                sp_base = _spec_path(spec.get("url") or "")
                if sp_path == ep_path or sp_base == ep_path or sp_path.rstrip("/") == ep_path.rstrip("/"):
                    best = spec
                    break
                if best is None:
                    best = spec
            if best is None:
                return None
            return {
                "url": str(best.get("url") or ""),
                "method": method,
                "headers": copy.deepcopy(best.get("headers") or []),
                "data": best.get("data"),
                "keyword": str(best.get("keyword") or "FUZZ"),
                "param": str(best.get("param") or param_name or ""),
                "location": loc,
            }

        def _fallback_request_spec(ep_raw: Mapping[str, Any], param_name: str, location: str, method: str) -> Optional[Dict[str, Any]]:
            loc = normalize_location(location)
            if loc not in ("form", "json"):
                return None
            ep_path = str(ep_raw.get("path") or _cov_url_path(str(ep_raw.get("url") or "")))
            base_url = f"{self.target.split('/')[0]}//{urlparse(self.target).netloc}{ep_path}" if self.target.startswith(("http://", "https://")) and urlparse(self.target).netloc else str(ep_raw.get("url") or "")
            headers = copy.deepcopy(ep_raw.get("extra_headers") or {})
            if isinstance(headers, Mapping):
                headers = [[str(k), str(v)] for k, v in headers.items()]
            elif not isinstance(headers, list):
                headers = []
            keyword = "FUZZ"
            if loc == "json":
                body = ep_raw.get("json_body") if isinstance(ep_raw.get("json_body"), Mapping) else {}
                obj = copy.deepcopy(dict(body)) if body else {}
                fields = ep_raw.get("form_fields") or []
                if isinstance(fields, list):
                    for fld in fields:
                        if isinstance(fld, Mapping) and fld.get("name") and str(fld.get("name")) not in obj:
                            obj[str(fld.get("name"))] = fld.get("value")
                if isinstance(ep_raw.get("params"), list):
                    for p in ep_raw.get("params") or []:
                        if isinstance(p, Mapping) and p.get("name"):
                            obj.setdefault(str(p.get("name")), p.get("sample") or "test")
                if not obj:
                    obj[str(param_name or "body")] = keyword
                obj[str(param_name or "body")] = keyword
                has_ctype = any(str(h[0]).lower() == "content-type" for h in headers if isinstance(h, (list, tuple)) and h)
                if not has_ctype:
                    headers.append(["Content-Type", "application/json"])
                return {
                    "url": base_url or str(ep_raw.get("url") or ""),
                    "method": str(method or "GET").upper(),
                    "headers": headers,
                    "data": json.dumps(obj, ensure_ascii=False, separators=(",", ":")),
                    "keyword": keyword,
                    "param": str(param_name or ""),
                    "location": loc,
                }
            fields = ep_raw.get("form_fields")
            pairs: List[Tuple[str, str]] = []
            if isinstance(fields, list) and fields:
                for fld in fields:
                    if isinstance(fld, Mapping) and fld.get("name"):
                        name = str(fld.get("name"))
                        val = keyword if name == str(param_name) else str(fld.get("value") if fld.get("value") not in (None, "") else "test")
                        pairs.append((name, val))
            if not pairs:
                if isinstance(ep_raw.get("params"), list):
                    for p in ep_raw.get("params") or []:
                        if isinstance(p, Mapping) and p.get("name") and normalize_location(p.get("location") or "query") == "form":
                            pname = str(p.get("name"))
                            pairs.append((pname, keyword if pname == str(param_name) else "test"))
            if not any(k == str(param_name) for k, _ in pairs):
                pairs.append((str(param_name or "body"), keyword))
            has_ctype = any(str(h[0]).lower() == "content-type" for h in headers if isinstance(h, (list, tuple)) and h)
            if not has_ctype:
                headers.append(["Content-Type", "application/x-www-form-urlencoded"])
            return {
                "url": base_url or str(ep_raw.get("url") or ""),
                "method": str(method or "GET").upper(),
                "headers": headers,
                "data": urlencode(pairs),
                "keyword": keyword,
                "param": str(param_name or ""),
                "location": loc,
            }

        for ep_raw in sm.get("endpoints") or []:
            if not isinstance(ep_raw, Mapping):
                continue
            ep_status = ep_raw.get("status") if "status" in ep_raw else _UNSET
            ep_reach = ep_raw.get("reachable") if "reachable" in ep_raw else _UNSET
            ep = self._ensure_endpoint(
                endpoint=ep_raw,
                source=str((ep_raw.get("sources") or [""])[0]),
                risk_score=int(ep_raw.get("risk_score") or 0),
                status=ep_status,
                reachable=ep_reach,
            )
            for p in ep_raw.get("params") or []:
                if not isinstance(p, Mapping) or not p.get("name"):
                    continue
                param = self._ensure_param(
                    ep,
                    name=str(p.get("name")),
                    location=str(p.get("location") or "query"),
                    source=str(p.get("source") or ""),
                    tags=p.get("tags") or [],
                )
                req_spec = _spec_for(ep_raw, str(p.get("name")), str(p.get("location") or "query"), str(ep_raw.get("method") or "GET"))
                if req_spec is None:
                    req_spec = _fallback_request_spec(ep_raw, str(p.get("name")), str(p.get("location") or "query"), str(ep_raw.get("method") or "GET"))
                if req_spec:
                    param["request_spec"] = req_spec
                if param["location"] == "cookie":
                    self._ensure_cookie(param["name"])
                if param["location"] == "header":
                    self._ensure_header(param["name"], direction="request")
            # Support common alternate mappings for body/json/form parameters.
            for alt_key, loc in (
                ("json_params", "json"),
                ("json_fields", "json"),
                ("form_params", "form"),
                ("form_fields", "form"),
                ("body_params", "form"),
                ("path_params", "path"),
                ("header_params", "header"),
                ("cookie_params", "cookie"),
            ):
                for p in ep_raw.get(alt_key) or []:
                    if isinstance(p, Mapping) and p.get("name"):
                        pname = str(p.get("name"))
                        ploc = normalize_location(p.get("location") or loc)
                        param = self._ensure_param(
                            ep,
                            name=pname,
                            location=ploc,
                            source=str(p.get("source") or alt_key),
                            tags=p.get("tags") or [],
                        )
                        req_spec = _spec_for(ep_raw, pname, ploc, str(ep_raw.get("method") or "GET"))
                        if req_spec is None:
                            req_spec = _fallback_request_spec(ep_raw, pname, ploc, str(ep_raw.get("method") or "GET"))
                        if req_spec:
                            param["request_spec"] = req_spec
                        if param["location"] == "cookie":
                            self._ensure_cookie(param["name"])
                        if param["location"] == "header":
                            self._ensure_header(param["name"], direction="request")
                    elif isinstance(p, str) and p:
                        param = self._ensure_param(ep, name=p, location=loc)
                        req_spec = _spec_for(ep_raw, p, loc, str(ep_raw.get("method") or "GET"))
                        if req_spec is None:
                            req_spec = _fallback_request_spec(ep_raw, p, loc, str(ep_raw.get("method") or "GET"))
                        if req_spec:
                            param["request_spec"] = req_spec
                        if param["location"] == "cookie":
                            self._ensure_cookie(param["name"])
                        if param["location"] == "header":
                            self._ensure_header(param["name"], direction="request")
            self._infer_url_query_params(ep, str(ep_raw.get("url") or ""))
            for hname in ep_raw.get("request_headers") or []:
                self._ensure_header(str(hname), direction="request")
            for hname in ep_raw.get("response_headers") or []:
                self._ensure_header(str(hname), direction="response")
        for h in sm.get("custom_headers") or []:
            if isinstance(h, Mapping) and h.get("name"):
                self._ensure_header(str(h.get("name")), direction=str(h.get("direction") or "request"))
            elif isinstance(h, str) and h:
                self._ensure_header(h, direction="request")
        for c in sm.get("cookies") or []:
            if isinstance(c, Mapping) and c.get("name"):
                self._ensure_cookie(str(c.get("name")))
            elif isinstance(c, str) and c:
                self._ensure_cookie(c)
        for p in sm.get("parameters") or []:
            if not isinstance(p, Mapping) or not p.get("name"):
                continue
            url = str(p.get("url") or p.get("endpoint") or "")
            method = str(p.get("method") or "GET")
            ep = self._ensure_endpoint(method=method, url=url, path=str(p.get("path") or ""))
            param = self._ensure_param(
                ep,
                name=str(p.get("name")),
                location=str(p.get("location") or "query"),
                source=str(p.get("source") or "surface_map"),
                tags=p.get("tags") or [],
            )
            req_spec = _spec_for(
                {"path": str(p.get("path") or ""), "url": url, "method": method, "id": p.get("endpoint_id")},
                str(p.get("name")),
                str(p.get("location") or "query"),
                method,
            )
            if req_spec:
                param["request_spec"] = req_spec
            if param["location"] == "cookie":
                self._ensure_cookie(param["name"])
            if param["location"] == "header":
                self._ensure_header(param["name"], direction="request")
        self.record_auth_context("anonymous", authenticated=False, required=True)
        for ident in auth_contexts or []:
            if isinstance(ident, Mapping):
                name = str(ident.get("name") or "primary")
                self.record_auth_context(
                    name,
                    authenticated=bool(ident.get("authenticated")),
                    required=bool(ident.get("required", True)),
                )
            elif ident:
                self.record_auth_context(
                    str(ident), authenticated=str(ident).lower() != "anonymous", required=True
                )
        self._touch()
        self.save()

    def _ensure_header(self, name: str, *, direction: str = "request") -> Dict[str, Any]:
        key = str(name or "").strip().lower()
        headers = self.data.setdefault("headers", {})
        entry = headers.get(key)
        if entry is None:
            entry = {
                "name": str(name)[:120],
                "direction": direction,
                "execution_status": "mapped",
                "tested": False,
                "attempts": 0,
                "categories": {},
            }
            headers[key] = entry
        return entry

    def _ensure_cookie(self, name: str) -> Dict[str, Any]:
        key = str(name or "").strip().lower()
        cookies = self.data.setdefault("cookies", {})
        entry = cookies.get(key)
        if entry is None:
            entry = {
                "name": str(name)[:120],
                "execution_status": "mapped",
                "tested": False,
                "attempts": 0,
                "categories": {},
            }
            cookies[key] = entry
        return entry

    def record_execution(
        self,
        *,
        endpoint: Optional[Any] = None,
        method: str = "GET",
        url: str = "",
        path: str = "",
        param: Optional[str] = None,
        location: str = "query",
        category: str = "",
        auth_context: str = "anonymous",
        status: str = "executed",
        signals: Optional[Sequence[Any]] = None,
        request_url: str = "",
        count: int = 1,
        gap_id: Optional[str] = None,
        http_status: Any = None,
    ) -> Dict[str, Any]:
        ep = self._ensure_endpoint(method=method, url=url or request_url, path=path, endpoint=endpoint)
        if http_status is not None:
            ep["last_result_status"] = http_status
            if "status" not in ep:
                ep["status"] = http_status
            if _status_reachable(http_status):
                ep["reachable"] = True
            elif "reachable" not in ep:
                ep["reachable"] = False
        sig_list = [str(s) for s in (signals or []) if s]
        run_status = str(status or "executed").strip().lower()
        if run_status in ("skipped", "deferred", "cancelled", "planned", "blocked"):
            # Non-executions must never fabricate coverage or completion. Keep
            # the ledger state as mapped/untested and record only audit info.
            ep["last_skipped_status"] = run_status
            ep["skipped_count"] = int(ep.get("skipped_count") or 0) + max(1, int(count or 1))
            ep["last_skipped_at"] = _utcnow_iso()
            self._history(
                {
                    "event": "execution_not_run",
                    "status": run_status,
                    "endpoint": ep["key"],
                    "param": param or "",
                    "location": normalize_location(location),
                    "category": str(category or "generic").strip().lower(),
                }
            )
            self._touch()
            return {"executed": False, "status": run_status, "endpoint": ep["key"], "attempts": ep["skipped_count"]}
        ep["execution_status"] = status or "executed"
        ep["attempts"] = int(ep.get("attempts") or 0) + max(1, int(count or 1))
        ep["last_executed_at"] = _utcnow_iso()
        for sig in sig_list:
            if sig not in ep.setdefault("signals", []):
                ep["signals"].append(sig[:160])
        if sig_list:
            ep["verification_status"] = "observed"
        cat = str(category or "generic").strip().lower()
        cat_entry = self.data.setdefault("categories", {}).setdefault(
            cat,
            {
                "name": cat,
                "status": "unverified",
                "executions": 0,
                "verified": 0,
                "endpoints": [],
                "parameters": [],
            },
        )
        cat_entry["executions"] = int(cat_entry.get("executions") or 0) + max(1, int(count or 1))
        if ep["key"] not in cat_entry["endpoints"]:
            cat_entry["endpoints"].append(ep["key"])
        ep_cat = ep.setdefault("categories", {}).setdefault(
            cat, {"status": "executed", "attempts": 0, "signals": 0}
        )
        ep_cat["attempts"] = int(ep_cat.get("attempts") or 0) + max(1, int(count or 1))
        ep_cat["status"] = status or "executed"
        if sig_list:
            ep_cat["signals"] = int(ep_cat.get("signals") or 0) + len(sig_list)
        param_entry: Optional[Dict[str, Any]] = None
        loc = normalize_location(location)
        if param:
            param_entry = self._ensure_param(ep, name=str(param), location=loc)
            param_entry["execution_status"] = status or "executed"
            param_entry["attempts"] = int(param_entry.get("attempts") or 0) + max(1, int(count or 1))
            param_entry["last_executed_at"] = _utcnow_iso()
            if sig_list:
                param_entry["verification_status"] = "observed"
                for sig in sig_list:
                    if sig not in param_entry.setdefault("signals", []):
                        param_entry["signals"].append(sig[:160])
            pcat = param_entry.setdefault("categories", {}).setdefault(
                cat, {"status": "executed", "attempts": 0, "signals": 0}
            )
            pcat["attempts"] = int(pcat.get("attempts") or 0) + max(1, int(count or 1))
            pcat["status"] = status or "executed"
            if sig_list:
                pcat["signals"] = int(pcat.get("signals") or 0) + len(sig_list)
            pkey = param_entry["key"]
            if pkey not in cat_entry["parameters"] and len(cat_entry["parameters"]) < 200:
                cat_entry["parameters"].append(pkey)
            if param_entry["location"] == "cookie":
                ck = self._ensure_cookie(param_entry["name"])
                ck["tested"] = True
                ck["execution_status"] = "executed"
                ck["attempts"] = int(ck.get("attempts") or 0) + 1
                ck_cats = ck.setdefault("categories", {})
                prev = ck_cats.get(cat) or {}
                ck_cats[cat] = {
                    "status": status or "executed",
                    "attempts": int(prev.get("attempts") or 0) + 1,
                }
            elif param_entry["location"] == "header":
                hd = self._ensure_header(param_entry["name"], direction="request")
                hd["tested"] = True
                hd["execution_status"] = "executed"
                hd["attempts"] = int(hd.get("attempts") or 0) + 1
                hd_cats = hd.setdefault("categories", {})
                prev = hd_cats.get(cat) or {}
                hd_cats[cat] = {
                    "status": status or "executed",
                    "attempts": int(prev.get("attempts") or 0) + 1,
                }
        ctx_key = str(auth_context or "anonymous").lower()
        ctx = self.record_auth_context(ctx_key, authenticated=ctx_key != "anonymous")
        ctx["executions"] = int(ctx.get("executions") or 0) + max(1, int(count or 1))
        if ep["key"] not in ctx.setdefault("endpoints", []) and len(ctx["endpoints"]) < 200:
            ctx["endpoints"].append(ep["key"])
        ctx.setdefault("categories", {})[cat] = int((ctx.get("categories", {}).get(cat) or 0) + 1)
        if cat_entry["status"] == "unverified":
            cat_entry["status"] = "tested"
        if gap_id:
            self.record_task_status(gap_id, "completed", save=False, note="execution_recorded")
        self._history(
            {
                "event": "execution",
                "endpoint": ep["key"],
                "param": param,
                "location": loc if param else "",
                "category": cat,
                "auth_context": ctx_key,
                "status": status,
                "signals": sig_list[:6],
            }
        )
        self._touch()
        self.save()
        return {"endpoint": ep, "parameter": param_entry, "category": cat_entry, "auth_context": ctx}

    def record_endpoint_status(
        self,
        *,
        url: str,
        method: str = "GET",
        path: str = "",
        http_status: Any,
        reachable: Optional[bool] = None,
        executed: bool = True,
    ) -> Dict[str, Any]:
        """Record a direct endpoint probe result and reachability."""
        ep = self._ensure_endpoint(method=method, url=url, path=path)
        reach = _status_reachable(http_status) if reachable is None else bool(reachable)
        ep["status"] = http_status
        ep["last_status"] = http_status
        ep["reachable"] = reach
        if executed:
            ep["execution_status"] = "executed" if reach else "unreachable"
            ep["attempts"] = int(ep.get("attempts") or 0) + 1
            ep["last_executed_at"] = _utcnow_iso()
        self._history(
            {
                "event": "endpoint_probe",
                "endpoint": ep["key"],
                "status": http_status,
                "reachable": reach,
            }
        )
        self._touch()
        self.save()
        return ep

    def record_execution_from_hit(self, hit: Mapping[str, Any]) -> Dict[str, Any]:
        h = hit if isinstance(hit, Mapping) else {}
        raw_url = str(h.get("url") or "")
        endpoint_label = str(h.get("endpoint") or h.get("target_label") or "")
        template_url = str(h.get("url_template") or h.get("template_url") or "").strip()
        method = str(h.get("target_method") or "GET")
        param = h.get("param") or h.get("parameter")
        if isinstance(param, (list, tuple)):
            param = None
        location = str(h.get("target_location") or h.get("location") or "query")
        # Canonical template endpoint: never record payload-substituted URLs.
        url = template_url
        if not url:
            if endpoint_label.startswith(("http://", "https://")) and (
                "FUZZ" in endpoint_label or not raw_url
            ):
                url = endpoint_label
            elif raw_url:
                url = raw_url
                if param:
                    try:
                        loc = normalize_location(location)
                        if loc == "query":
                            url = _replace_query_param_value(url, str(param), "FUZZ")
                        elif loc == "path":
                            p = urlparse(url)
                            segs = (p.path or "/").split("/")
                            payload = str(h.get("payload") or "")
                            for i, seg in enumerate(segs):
                                if payload and (seg == payload or (payload and payload in seg)):
                                    segs[i] = "FUZZ"
                                    break
                            else:
                                if len(segs) > 1:
                                    segs[-1] = "FUZZ"
                            url = urlunparse((p.scheme, p.netloc, "/".join(segs), "", p.query, ""))
                    except Exception:
                        pass
            else:
                url = endpoint_label
        return self.record_execution(
            endpoint=template_url or None,
            method=method,
            url=url,
            path=_cov_url_path(url) if url else "",
            param=str(param) if param else None,
            location=location,
            category=str(h.get("category") or "generic"),
            auth_context=str(h.get("identity") or h.get("auth_context") or "anonymous"),
            signals=h.get("signals") or [],
            http_status=h.get("status") if isinstance(h.get("status"), int) else None,
        )

    def record_verification(
        self,
        *,
        verified: bool = True,
        endpoint: Optional[Any] = None,
        method: str = "GET",
        url: str = "",
        path: str = "",
        param: Optional[str] = None,
        location: str = "query",
        category: str = "",
        auth_context: str = "anonymous",
        promotion_tier: str = "",
        outcome: str = "",
        finding: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        if isinstance(finding, Mapping):
            category = category or str(finding.get("category") or "generic")
            auth_context = auth_context or str(finding.get("identity") or "anonymous")
            verified = bool(finding.get("verified", verified))
            promotion_tier = promotion_tier or str(finding.get("promotion_tier") or "")
            if not url:
                url = _finding_request_url(finding)
            if not endpoint:
                endpoint = url
        ep = self._ensure_endpoint(method=method, url=url, path=path, endpoint=endpoint)
        status = "verified" if verified else "needs_verification"
        ep["verification_status"] = status
        if verified:
            ep["last_verified_at"] = _utcnow_iso()
        cat = str(category or "generic").strip().lower()
        cat_entry = self.data.setdefault("categories", {}).setdefault(
            cat,
            {
                "name": cat,
                "status": "unverified",
                "executions": 0,
                "verified": 0,
                "endpoints": [],
                "parameters": [],
            },
        )
        if verified:
            cat_entry["verified"] = int(cat_entry.get("verified") or 0) + 1
            cat_entry["status"] = "verified"
        ep.setdefault("categories", {}).setdefault(
            cat, {"status": "executed", "attempts": 0, "signals": 0}
        )["status"] = status
        loc = normalize_location(location)
        if param:
            param_entry = self._ensure_param(ep, name=str(param), location=loc)
            param_entry["verification_status"] = status
            if verified:
                param_entry["last_verified_at"] = _utcnow_iso()
            param_entry.setdefault("categories", {}).setdefault(
                cat, {"status": "executed", "attempts": 0, "signals": 0}
            )["status"] = status
            if (
                verified
                and param_entry["key"] not in cat_entry["parameters"]
                and len(cat_entry["parameters"]) < 200
            ):
                cat_entry["parameters"].append(param_entry["key"])
            if loc == "cookie":
                ck = self._ensure_cookie(param_entry["name"])
                ck["tested"] = True
                ck["execution_status"] = "executed"
                ck.setdefault("categories", {})[cat] = {"status": status, "attempts": 1}
            elif loc == "header":
                hd = self._ensure_header(param_entry["name"], direction="request")
                hd["tested"] = True
                hd["execution_status"] = "executed"
                hd.setdefault("categories", {})[cat] = {"status": status, "attempts": 1}
        ctx = self.record_auth_context(
            str(auth_context or "anonymous").lower(),
            authenticated=str(auth_context or "anonymous").lower() != "anonymous",
        )
        if verified:
            ctx["verified"] = int(ctx.get("verified") or 0) + 1
            ctx["status"] = "verified"
        self._history(
            {
                "event": "verification",
                "endpoint": ep["key"],
                "verified": bool(verified),
                "category": cat,
                "promotion_tier": promotion_tier,
                "outcome": outcome,
            }
        )
        self._touch()
        self.save()
        return {"endpoint": ep, "category": cat_entry, "auth_context": ctx}

    def record_verification_from_finding(self, finding: Mapping[str, Any]) -> Dict[str, Any]:
        data = finding.get("data") if isinstance(finding.get("data"), Mapping) else {}
        param = str(data.get("param") or finding.get("param") or "") or None
        location = str(data.get("location") or finding.get("location") or "query")
        url = _finding_request_url(finding)
        method = "GET"
        for key in ("evidence_refs", "traffic"):
            for ref in finding.get(key) or []:
                if isinstance(ref, Mapping):
                    req = ref.get("request") if isinstance(ref.get("request"), Mapping) else None
                    if req:
                        if req.get("url"):
                            url = str(req.get("url"))
                        method = str(req.get("method") or method).upper()
                        break
            if url:
                break
        category = str(finding.get("category") or "generic")
        verified = bool(finding.get("verified", True))
        if str(finding.get("promotion_tier") or "") in ("lead", "needs_revalidation", "rejected"):
            verified = False
        return self.record_verification(
            finding=finding,
            verified=verified,
            url=url,
            method=method,
            param=param,
            location=location,
            category=category,
            auth_context=str(finding.get("identity") or "anonymous"),
        )

    # -- task / recovery state -------------------------------------------
    def _tasks(self) -> Dict[str, Any]:
        tasks = self.data.get("tasks")
        if not isinstance(tasks, dict):
            tasks = {}
            self.data["tasks"] = tasks
        return tasks

    @staticmethod
    def _task_key(gap_or_id: Any) -> str:
        if isinstance(gap_or_id, Mapping):
            gid = str(gap_or_id.get("gap_id") or gap_or_id.get("gap") or gap_or_id.get("id") or "")
        else:
            gid = str(gap_or_id or "")
        return gid if gid.startswith("coverage:") else f"coverage:{gid}"

    def issue_gap_task(
        self,
        task: Mapping[str, Any],
        *,
        status: str = "issued",
        phase: str = "",
        now: Any = None,
        save: bool = True,
    ) -> Dict[str, Any]:
        """Persist a generated gap task (idempotent on dedupe key)."""
        tasks = self._tasks()
        dedupe_key = str(task.get("dedupe_key") or self._task_key(task))
        gap_id = str(task.get("gap_id") or dedupe_key.split(":", 1)[-1])
        ts = _utcnow_iso(now)
        entry = tasks.get(dedupe_key)
        if not isinstance(entry, dict):
            entry = {
                "dedupe_key": dedupe_key,
                "gap_id": gap_id,
                "status": status,
                "phase": phase,
                "attempts": 0,
                "created_at": ts,
            }
            tasks[dedupe_key] = entry
        entry["gap_id"] = gap_id
        entry["status"] = status
        # Keep a compact copy of the generated task payload so open/pending
        # work can be retrieved after reload without re-issuing duplicates.
        try:
            entry["task"] = copy.deepcopy(dict(task))
        except Exception:
            pass
        if phase:
            entry["phase"] = phase
        entry["attempts"] = int(entry.get("attempts") or 0) + 1
        entry["updated_at"] = ts
        entry["last_issued_at"] = ts
        entry.pop("resumable", None)
        if status in ("in_progress", "running") and not entry.get("started_at"):
            entry["started_at"] = ts
        self._touch()
        if save:
            self.save()
        return copy.deepcopy(entry)

    def record_task_status(
        self,
        gap_or_id: Any,
        status: str,
        *,
        note: str = "",
        now: Any = None,
        save: bool = True,
    ) -> Optional[Dict[str, Any]]:
        tasks = self._tasks()
        key = self._task_key(gap_or_id)
        entry = tasks.get(key)
        if not isinstance(entry, dict):
            # Also accept raw gap id when task stored under coverage:<id>.
            gid = str(gap_or_id if not isinstance(gap_or_id, Mapping) else gap_or_id.get("id") or "")
            for cand_key, cand in tasks.items():
                if isinstance(cand, dict) and str(cand.get("gap_id") or "") == gid:
                    key, entry = cand_key, cand
                    break
        if not isinstance(entry, dict):
            if not save:
                return None
            entry = self.issue_gap_task({"gap_id": key}, status=status, now=now, save=save)
            return entry
        if str(status or "").lower() in ("released", "deferred", "deferred_retry"):
            # Non-active statuses are eligible for re-issue by generate_gap_tasks.
            pass
        ts = _utcnow_iso(now)
        entry["status"] = str(status or "issued")
        entry["updated_at"] = ts
        if note:
            entry["note"] = str(note)[:240]
        if entry["status"] in ("in_progress", "running") and not entry.get("started_at"):
            entry["started_at"] = ts
        if entry["status"] in ("completed", "done", "failed", "cancelled"):
            entry["completed_at"] = ts
        if entry["status"] == "interrupted":
            entry["interrupted_at"] = ts
            entry["resumable"] = True
        self._touch()
        if save:
            self.save()
        return copy.deepcopy(entry)

    def checkpoint_task(
        self,
        gap_or_id: Any,
        *,
        status: str = "in_progress",
        phase: str = "",
        note: str = "",
        now: Any = None,
        save: bool = True,
    ) -> Optional[Dict[str, Any]]:
        if not self._task_key(gap_or_id) in self._tasks():
            # If it's a persisted gap id under coverage: prefix, update it.
            key = self._task_key(gap_or_id)
            if key not in self._tasks():
                self.issue_gap_task(
                    {"gap_id": key}, status=status, phase=phase, now=now, save=False
                )
                return self.record_task_status(key, status, note=note, now=now, save=save)
        return self.record_task_status(gap_or_id, status, note=note, now=now, save=save)

    def release_gap_task(
        self,
        gap_or_id: Any,
        *,
        reason: str = "planner_skipped",
        status: str = "released",
        now: Any = None,
        save: bool = True,
    ) -> Optional[Dict[str, Any]]:
        """Release an issued task that was not accepted so it can be re-issued."""
        return self.record_task_status(
            gap_or_id,
            status,
            note=str(reason or "released")[:160],
            now=now,
            save=save,
        )

    def record_interrupted_tasks(
        self,
        gap_ids: Optional[Iterable[Any]] = None,
        *,
        reason: str = "interrupted",
        now: Any = None,
        save: bool = True,
    ) -> List[Dict[str, Any]]:
        tasks = self._tasks()
        wanted = {self._task_key(g) for g in gap_ids} if gap_ids is not None else None
        out: List[Dict[str, Any]] = []
        ts = _utcnow_iso(now)
        for key in sorted(tasks.keys()):
            entry = tasks.get(key)
            if not isinstance(entry, dict):
                continue
            if wanted is not None and key not in wanted:
                continue
            if str(entry.get("status") or "").lower() not in ("issued", "pending", "in_progress", "running"):
                continue
            previous = entry.get("status")
            entry["previous_status"] = previous
            entry["status"] = "interrupted"
            entry["reason"] = str(reason or "interrupted")[:240]
            entry["interrupted_at"] = ts
            entry["updated_at"] = ts
            entry["resumable"] = True
            out.append(copy.deepcopy(entry))
        if out:
            self._history({"event": "tasks_interrupted", "count": len(out), "reason": reason})
            self._touch()
            if save:
                self.save()
        return out

    def recover_interrupted_tasks(
        self,
        *,
        stale_after_seconds: float = 0.0,
        now: Any = None,
        gap_ids: Optional[Iterable[Any]] = None,
        statuses: Iterable[str] = ("in_progress", "running", "interrupted"),
        mark_status: str = "recovered",
        save: bool = True,
    ) -> List[Dict[str, Any]]:
        """Recover stale in-progress / interrupted gap tasks for re-issuance."""
        tasks = self._tasks()
        ts = _utcnow_iso(now)
        now_epoch = _parse_ts(now if now is not None else ts) or _parse_ts(ts) or 0.0
        stale_after = float(stale_after_seconds or 0.0)
        cutoff = now_epoch - stale_after
        wanted_statuses = {str(s).lower() for s in (statuses or [])}
        wanted_ids = {self._task_key(g) for g in gap_ids} if gap_ids is not None else None
        recovered: List[Dict[str, Any]] = []
        for key in sorted(tasks.keys()):
            entry = tasks.get(key)
            if not isinstance(entry, dict):
                continue
            if wanted_ids is not None and key not in wanted_ids:
                continue
            current = str(entry.get("status") or "").lower()
            if current not in wanted_statuses:
                continue
            stamp = (
                _parse_ts(entry.get("updated_at"))
                or _parse_ts(entry.get("started_at"))
                or _parse_ts(entry.get("created_at"))
            )
            if stale_after > 0 and stamp is not None and stamp > cutoff:
                continue
            entry["previous_status"] = entry.get("status")
            entry["status"] = str(mark_status or "recovered")
            entry["recovered"] = True
            entry["resumed"] = True
            entry["recovered_at"] = ts
            entry["updated_at"] = ts
            entry["resume_count"] = int(entry.get("resume_count") or 0) + 1
            entry.pop("resumable", None)
            recovered.append(copy.deepcopy(entry))
        if recovered:
            self._history({"event": "tasks_recovered", "count": len(recovered)})
            self._touch()
            if save:
                self.save()
        return recovered

    def pending_gap_tasks(self, status: str = "recovered") -> List[Dict[str, Any]]:
        out = []
        for key in sorted(self._tasks().keys()):
            entry = self._tasks().get(key)
            if isinstance(entry, dict) and str(entry.get("status") or "") == status:
                out.append(copy.deepcopy(entry))
        return out

    def open_gap_tasks(
        self,
        *,
        limit: int = 20,
        phase: Optional[str] = None,
        statuses: Sequence[str] = (
            "issued", "pending", "in_progress", "running", "recovered", "interrupted",
        ),
    ) -> List[Dict[str, Any]]:
        """Return stored payloads for currently open/recovered gap tasks.

        Unlike :meth:`generate_gap_tasks` this never re-issues or increments
        attempt counters; it is a read-only view used by schedulers/reports.
        """
        wanted = {str(s or "").lower() for s in statuses or ()}
        phase_name = str(phase or "").lower()
        out: List[Dict[str, Any]] = []
        for key in sorted(self._tasks().keys()):
            entry = self._tasks().get(key)
            if not isinstance(entry, dict):
                continue
            status = str(entry.get("status") or "").lower()
            if wanted and status not in wanted:
                continue
            if phase_name and str(entry.get("phase") or "").lower() not in ("", phase_name):
                continue
            task = entry.get("task")
            if not isinstance(task, dict):
                task = {
                    "dedupe_key": entry.get("dedupe_key") or key,
                    "gap_id": entry.get("gap_id") or key,
                    "source": "coverage_ledger",
                }
            item = copy.deepcopy(task)
            item["task_status"] = status
            item["attempts"] = int(entry.get("attempts") or 0)
            out.append(item)
            if len(out) >= max(1, int(limit or 20)):
                break
        return out

    # -- gaps and task generation ----------------------------------------
    def gaps(self, desired_categories: Optional[Sequence[str]] = None) -> List[Dict[str, Any]]:
        gaps: List[Dict[str, Any]] = []
        endpoints = self.data.get("endpoints") or {}
        params = self.data.get("parameters") or {}
        headers = self.data.get("headers") or {}
        cookies = self.data.get("cookies") or {}
        auth_contexts = self.data.get("auth_contexts") or {}
        desired_global = [str(c).lower() for c in (desired_categories or [])]

        def _endpoint_executable(ep: Mapping[str, Any]) -> bool:
            if ep.get("reachable") is False:
                return False
            if "status" in ep:
                st = ep.get("status")
                if st is None:
                    return False
                if not _status_reachable(st):
                    return False
            return True

        for key, ep in endpoints.items():
            exec_status = str(ep.get("execution_status") or "not_tested")
            ver_status = str(ep.get("verification_status") or "unverified")
            url = str(ep.get("url") or "")
            method = str(ep.get("method") or "GET")
            path = str(ep.get("path") or _cov_url_path(url))
            if not _endpoint_executable(ep):
                continue
            if exec_status in ("not_tested", "mapped", "", "skipped", "deferred", "cancelled") and not any(
                p.get("endpoint_key") == key for p in params.values()
            ):
                gaps.append(
                    {
                        "id": f"endpoint_unexecuted:{key}",
                        "type": "endpoint_unexecuted",
                        "priority": 55 + min(20, int(ep.get("risk_score") or 0) // 5),
                        "endpoint": key,
                        "method": method,
                        "url": url,
                        "path": path,
                        "reason": f"endpoint {method} {path} mapped but never executed",
                    }
                )
            if ver_status in ("observed", "needs_verification") and exec_status == "executed":
                gaps.append(
                    {
                        "id": f"verification_pending:{key}",
                        "type": "verification_pending",
                        "priority": 70,
                        "endpoint": key,
                        "method": method,
                        "url": url,
                        "path": path,
                        "reason": f"endpoint {method} {path} has observed/needs_verification state",
                    }
                )

        for key, p in params.items():
            exec_status = str(p.get("execution_status") or "mapped")
            ver_status = str(p.get("verification_status") or "unverified")
            ep_key = str(p.get("endpoint_key") or "")
            ep_obj = endpoints.get(ep_key) if isinstance(endpoints, dict) else None
            if isinstance(ep_obj, Mapping) and not _endpoint_executable(ep_obj):
                continue
            loc = normalize_location(p.get("location"))
            base = {
                "endpoint": ep_key,
                "method": str(p.get("method") or "GET"),
                "url": str(p.get("url") or ""),
                "path": str(p.get("endpoint") or _cov_url_path(str(p.get("url") or ""))),
                "param": p.get("name"),
                "location": loc,
            }
            if exec_status in ("mapped", "not_tested", "", "skipped", "deferred", "cancelled"):
                inferred_cat = "authz" if (
                    "authz" in (p.get("desired_categories") or [])
                    and ("bola-candidate" in (p.get("tags") or []) or loc in ("path", "cookie"))
                ) else ""
                gaps.append(
                    {
                        "id": f"param_unexecuted:{key}",
                        "type": "parameter_unexecuted",
                        "priority": 60,
                        "category": inferred_cat,
                        "reason": f"parameter {loc}:{p.get('name')} never tested",
                        **base,
                    }
                )
            if ver_status in ("observed", "needs_verification") and exec_status == "executed":
                gaps.append(
                    {
                        "id": f"param_verification_pending:{key}",
                        "type": "verification_pending",
                        "priority": 72,
                        "category": next(
                            (c for c, v in (p.get("categories") or {}).items() if (v or {}).get("signals")),
                            "",
                        ),
                        "reason": f"parameter {p.get('name')} observed signal requires verification",
                        **base,
                    }
                )
            desired = set(desired_global or [])
            desired.update(str(c).lower() for c in (p.get("desired_categories") or []))
            desired.update(required_categories_for(loc))
            if not desired:
                desired.add("generic")
            tested_cats = p.get("categories") or {}
            for cat in sorted(desired):
                cat_entry = tested_cats.get(cat)
                if not cat_entry or str(cat_entry.get("status") or "") in (
                    "", "mapped", "not_tested", "skipped", "deferred", "cancelled", "planned", "blocked",
                ):
                    gaps.append(
                        {
                            "id": f"category_untested:{key}:{cat}",
                            "type": "category_untested",
                            "priority": 48 + min(12, int(p.get("attempts") or 0)),
                            "category": cat,
                            "required": cat in required_categories_for(loc),
                            "reason": f"category {cat} not yet tested on {loc}:{p.get('name')}",
                            **base,
                        }
                    )
        for key, h in headers.items():
            direction = h.get("direction") or "request"
            hloc = "header"
            if str(h.get("execution_status") or "mapped") in ("mapped", "not_tested") or not h.get("tested"):
                gaps.append(
                    {
                        "id": f"header_untested:{key}",
                        "type": "header_untested",
                        "priority": 35,
                        "header": h.get("name"),
                        "param": h.get("name"),
                        "location": hloc,
                        "reason": f"custom header {h.get('name')} ({direction}) untested",
                    }
                )
            elif h.get("tested"):
                cats = h.get("categories") or {}
                for cat in required_categories_for(hloc):
                    centry = cats.get(cat)
                    if not centry or str(centry.get("status") or "") in ("", "mapped", "not_tested"):
                        gaps.append(
                            {
                                "id": f"header_category_untested:{key}:{cat}",
                                "type": "category_untested",
                                "priority": 44,
                                "category": cat,
                                "param": h.get("name"),
                                "header": h.get("name"),
                                "location": hloc,
                                "required": True,
                                "reason": f"category {cat} not yet tested on header:{h.get('name')}",
                            }
                        )
        for key, c in cookies.items():
            if str(c.get("execution_status") or "mapped") in ("mapped", "not_tested") or not c.get("tested"):
                gaps.append(
                    {
                        "id": f"cookie_untested:{key}",
                        "type": "cookie_untested",
                        "priority": 38,
                        "cookie": c.get("name"),
                        "param": c.get("name"),
                        "location": "cookie",
                        "reason": f"cookie {c.get('name')} untested",
                    }
                )
            elif c.get("tested"):
                cats = c.get("categories") or {}
                for cat in required_categories_for("cookie"):
                    centry = cats.get(cat)
                    if not centry or str(centry.get("status") or "") in ("", "mapped", "not_tested"):
                        gaps.append(
                            {
                                "id": f"cookie_category_untested:{key}:{cat}",
                                "type": "category_untested",
                                "priority": 42,
                                "category": cat,
                                "param": c.get("name"),
                                "cookie": c.get("name"),
                                "location": "cookie",
                                "required": True,
                                "reason": f"category {cat} not yet tested on cookie:{c.get('name')}",
                            }
                        )
        for key, ctx in auth_contexts.items():
            if key == "anonymous":
                continue
            configured = bool(ctx.get("authenticated") or ctx.get("configured"))
            if not configured or ctx.get("terminal"):
                continue
            if not bool(ctx.get("required")) or int(ctx.get("executions") or 0) > 0:
                continue
            max_attempts = int(os.environ.get("ZIPIA_COVERAGE_AUTH_MAX_ATTEMPTS", "3") or 3)
            task_attempts = 0
            tkey = self._task_key(f"auth_context_missing:{key}")
            tentry = self._tasks().get(tkey)
            if isinstance(tentry, dict):
                task_attempts = int(tentry.get("attempts") or 0)
            if int(ctx.get("attempts") or 0) >= max_attempts or task_attempts >= max_attempts:
                continue
            gaps.append(
                {
                    "id": f"auth_context_missing:{key}",
                    "type": "auth_context_missing",
                    "priority": 66,
                    "auth_context": key,
                    "location": "cookie",
                    "reason": f"authentication context {key} has no executed tests",
                }
            )
        gaps.sort(key=lambda g: (-int(g.get("priority") or 0), str(g.get("id") or "")))
        return gaps

    def generate_gap_tasks(
        self,
        engine: Optional[Any] = None,
        *,
        limit: int = 20,
        phase: Optional[str] = None,
        desired_categories: Optional[Sequence[str]] = None,
        dedupe: bool = True,
        mark_issued: bool = True,
        include_recovered: bool = True,
    ) -> List[Dict[str, Any]]:
        """Convert coverage gaps into planner/task-engine intent dictionaries.

        Generated tasks are persisted in ``data["tasks"]``.  Active or completed
        task ids are suppressed on later calls (including after reload) unless
        recovered via :meth:`recover_interrupted_tasks`.
        """
        phase_name = str(phase or "middle").lower()
        gaps = self.gaps(desired_categories=desired_categories)
        type_weight = {
            "early": {
                "endpoint_unexecuted": 12,
                "parameter_unexecuted": 15,
                "header_untested": 8,
                "cookie_untested": 8,
                "category_untested": 10,
                "auth_context_missing": 7,
                "verification_pending": 2,
            },
            "middle": {
                "endpoint_unexecuted": 8,
                "parameter_unexecuted": 10,
                "category_untested": 14,
                "auth_context_missing": 10,
                "verification_pending": 8,
                "header_untested": 6,
                "cookie_untested": 6,
            },
            "late": {
                "verification_pending": 20,
                "category_untested": 9,
                "parameter_unexecuted": 6,
                "endpoint_unexecuted": 4,
                "auth_context_missing": 8,
                "header_untested": 3,
                "cookie_untested": 3,
            },
        }.get(phase_name, {})
        ranked = sorted(
            gaps,
            key=lambda g: (
                -(int(g.get("priority") or 0) + int(type_weight.get(g.get("type"), 0))),
                str(g.get("id") or ""),
            ),
        )
        tasks_map = self._tasks()
        tasks: List[Dict[str, Any]] = []
        target_hint = self.target or ""
        limit_i = max(1, int(limit or 20))
        for g in ranked:
            if len(tasks) >= limit_i:
                break
            gap_id = str(g.get("id") or "")
            dedupe_key = f"coverage:{gap_id}"
            existing = tasks_map.get(dedupe_key)
            if dedupe and isinstance(existing, dict):
                status = str(existing.get("status") or "").lower()
                if status in _DEDUPE_ACTIVE_STATUSES:
                    continue
                if status == "interrupted" and not include_recovered:
                    continue
                max_gap_attempts = int(os.environ.get("ZIPIA_COVERAGE_MAX_GAP_ATTEMPTS", "3") or 3)
                if int(existing.get("attempts") or 0) >= max_gap_attempts:
                    # Fail-loop guard: stop re-issuing the same no-progress gap.
                    existing["terminal"] = True
                    existing["terminal_reason"] = "max_gap_attempts_exhausted"
                    continue
                if status not in (
                    "recovered", "interrupted", "failed", "cancelled", "released",
                    "deferred", "skipped", "",
                ):
                    continue
            url = str(g.get("url") or "") or target_hint
            param = g.get("param") or ""
            location = normalize_location(g.get("location") or "query")
            category = str(g.get("category") or "")
            gtype = str(g.get("type") or "gap")
            if gtype == "verification_pending" or (
                phase_name == "late" and gtype == "verification_pending"
            ):
                direction = "verify"
            elif category == "authz":
                direction = "authz"
            elif gtype == "endpoint_unexecuted" and not param:
                direction = "probe"
            elif gtype in ("header_untested", "cookie_untested") and not param:
                direction = "probe"
            else:
                direction = "fuzz"
            # Preserve the mapped request specification (headers/companion
            # form fields) for the exact endpoint/param pair.
            param_entry: Optional[Dict[str, Any]] = None
            if param:
                pk = f"{g.get('endpoint') or ''}|{location}:{param}"
                param_entry = (self.data.get("parameters") or {}).get(pk)
                if not isinstance(param_entry, dict):
                    for cand in (self.data.get("parameters") or {}).values():
                        if (
                            isinstance(cand, dict)
                            and str(cand.get("endpoint_key") or "") == str(g.get("endpoint") or "")
                            and str(cand.get("name") or "") == str(param)
                            and normalize_location(cand.get("location")) == location
                        ):
                            param_entry = cand
                            break
            req_spec = param_entry.get("request_spec") if isinstance(param_entry, dict) else None
            if not isinstance(req_spec, dict):
                ep_entry = (self.data.get("endpoints") or {}).get(str(g.get("endpoint") or ""))
                if isinstance(ep_entry, dict) and isinstance(ep_entry.get("request_spec"), dict):
                    req_spec = ep_entry["request_spec"]
            req_spec = dict(req_spec) if isinstance(req_spec, dict) else {}
            target = str(req_spec.get("url") or url)
            headers_spec = copy.deepcopy(req_spec.get("headers")) if req_spec.get("headers") is not None else None
            data_spec = req_spec.get("data")
            keyword = str(req_spec.get("keyword") or "FUZZ")
            if target and keyword not in target:
                if param and location == "query":
                    target = _replace_query_param_value(target, str(param), keyword)
                elif param and location == "path":
                    try:
                        p = urlparse(target)
                        segs = [s for s in (p.path or "/").split("/")]
                        if segs:
                            segs[-1] = keyword
                        target = p._replace(path="/".join(segs)).geturl()
                    except Exception:
                        target = url
            # Form/body normalization: always carry urlencoded content-type and
            # companion fields when the endpoint is a form.
            if param and location in ("form", "json", "body", "query", "path", "header", "cookie"):
                pass
            if param and location == "form":
                if headers_spec is None:
                    headers_spec = []
                hlist = headers_spec if isinstance(headers_spec, list) else [[str(k), str(v)] for k, v in headers_spec.items()]
                has_ct = any(isinstance(h, (list, tuple)) and str(h[0]).lower() == "content-type" for h in hlist)
                if not has_ct:
                    hlist.append(["Content-Type", "application/x-www-form-urlencoded"])
                headers_spec = hlist
                if data_spec is None:
                    data_spec = f"{param}={keyword}"
                elif keyword not in str(data_spec):
                    try:
                        pairs = parse_qsl(str(data_spec), keep_blank_values=True)
                        pairs = [(k, keyword if k == str(param) else (v or "test")) for k, v in pairs]
                        if not any(k == str(param) for k, _ in pairs):
                            pairs.append((str(param), keyword))
                        data_spec = urlencode(pairs)
                    except Exception:
                        data_spec = f"{param}={keyword}"
            elif param and location == "json":
                if headers_spec is None:
                    headers_spec = []
                hlist = headers_spec if isinstance(headers_spec, list) else [[str(k), str(v)] for k, v in headers_spec.items()]
                has_ct = any(isinstance(h, (list, tuple)) and str(h[0]).lower() == "content-type" for h in hlist)
                if not has_ct:
                    hlist.append(["Content-Type", "application/json"])
                headers_spec = hlist
                if data_spec is None or keyword not in str(data_spec):
                    data_spec = json.dumps({str(param): keyword}, ensure_ascii=False, separators=(",", ":"))
            elif param and location == "header" and headers_spec is None:
                headers_spec = [[str(param), keyword]]
            target_spec = {
                "url": target or url,
                "method": str(g.get("method") or "GET"),
                "headers": headers_spec,
                "data": data_spec,
                "keyword": keyword,
                "param": param,
                "location": location,
                "category": category,
                "auth_context": g.get("auth_context") or "",
                "source": "coverage_ledger",
                "risk_score": int(g.get("priority") or 0),
                "endpoint": str(g.get("path") or url),
                "endpoint_id": str(g.get("endpoint") or ""),
                "gap_id": gap_id,
                "gap_type": gtype,
            }
            if gtype == "endpoint_unexecuted":
                target = str(g.get("url") or url)
                target_spec["url"] = target
                target_spec.pop("data", None)
                target_spec.pop("param", None)
            summary = f"Coverage gap [{gtype}]: {g.get('reason')}"[:240]
            intent_fp = hashlib.sha256(
                f"{g.get('method') or 'GET'}|{target or url}|{param}|{location}|{category}|{gtype}".encode("utf-8", "replace")
            ).hexdigest()[:24]
            task = {
                "summary": summary,
                "direction": direction,
                "intent_fingerprint": intent_fp,
                "provenance": {
                    "source": "coverage_ledger",
                    "gap_id": gap_id,
                    "gap_type": gtype,
                    "endpoint": str(g.get("endpoint") or ""),
                    "param": param,
                    "location": location,
                },
                "target": target or url,
                "method": str(g.get("method") or "GET"),
                "param": param,
                "location": location,
                "category": category,
                "focus": f"close coverage gap: {g.get('reason')}",
                "priority": max(1, min(10, int(g.get("priority") or 50) // 10)),
                "dedupe_key": dedupe_key,
                "source": "coverage_ledger",
                "gap_type": gtype,
                "gap_id": gap_id,
                "target_spec": target_spec,
                "policy_source": "coverage_ledger",
            }
            tasks.append(task)
            if mark_issued and gtype == "auth_context_missing":
                try:
                    ctx_key = str(g.get("auth_context") or "").lower()
                    ctx = self.data.setdefault("auth_contexts", {}).get(ctx_key)
                    if isinstance(ctx, dict):
                        ctx["attempts"] = int(ctx.get("attempts") or 0) + 1
                        max_auth_attempts = int(os.environ.get("ZIPIA_COVERAGE_AUTH_MAX_ATTEMPTS", "3") or 3)
                        if ctx["attempts"] >= max_auth_attempts and int(ctx.get("executions") or 0) == 0:
                            ctx["terminal"] = True
                            ctx["terminal_reason"] = "auth_context_unavailable_after_bounded_retries"
                except Exception:
                    pass
            if mark_issued:
                prior = tasks_map.get(dedupe_key)
                if not isinstance(prior, dict):
                    tasks_map[dedupe_key] = {
                        "dedupe_key": dedupe_key,
                        "gap_id": gap_id,
                        "status": "issued",
                        "phase": phase_name,
                        "attempts": 1,
                        "created_at": _utcnow_iso(),
                        "updated_at": _utcnow_iso(),
                        "last_issued_at": _utcnow_iso(),
                        "task": copy.deepcopy(task),
                    }
                else:
                    prior["status"] = "issued"
                    prior["phase"] = phase_name
                    prior["attempts"] = int(prior.get("attempts") or 0) + 1
                    prior["updated_at"] = _utcnow_iso()
                    prior["last_issued_at"] = prior["updated_at"]
                    prior["recovered"] = False
                    prior["task"] = copy.deepcopy(task)
                    prior.pop("resumable", None)
        if tasks and mark_issued:
            self._history(
                {
                    "event": "gap_tasks_issued",
                    "count": len(tasks),
                    "phase": phase_name,
                    "gap_ids": [t.get("gap_id") for t in tasks[:12]],
                }
            )
            self._touch()
            self.save()
        return tasks

    # -- completion conditions -------------------------------------------
    def completion(
        self,
        desired_categories: Optional[Sequence[str]] = None,
        *,
        require_verification: bool = True,
    ) -> Dict[str, Any]:
        """Coverage-based completion conditions and blocking gaps."""
        gaps = self.gaps(desired_categories=desired_categories)
        blocking = []
        for g in gaps:
            gtype = str(g.get("type") or "")
            if require_verification:
                blocking.append(g)
            elif gtype == "verification_pending":
                continue
            else:
                blocking.append(g)
        reasons: List[str] = []
        for g in blocking[:12]:
            reasons.append(f"{g.get('type')}:{g.get('id')}")
        return {
            "complete": len(blocking) == 0,
            "gap_count": len(gaps),
            "blocking_count": len(blocking),
            "reasons": reasons,
            "conditions": {
                "endpoints_executed": not any(
                    str(e.get("execution_status") or "") in ("mapped", "not_tested")
                    for e in (self.data.get("endpoints") or {}).values()
                ),
                "parameters_executed": not any(
                    str(p.get("execution_status") or "") in ("mapped", "not_tested")
                    for p in (self.data.get("parameters") or {}).values()
                ),
                "required_test_classes_tested": not any(
                    str(g.get("type") or "") == "category_untested" for g in gaps
                ),
                "headers_tested": not any(
                    str(g.get("type") or "") in ("header_untested",) for g in gaps
                ),
                "cookies_tested": not any(
                    str(g.get("type") or "") in ("cookie_untested",) for g in gaps
                ),
                "auth_contexts_executed": not any(
                    str(g.get("type") or "") == "auth_context_missing" for g in gaps
                ),
                "verification_complete": not any(
                    str(g.get("type") or "") == "verification_pending" for g in gaps
                ),
            },
        }

    def is_complete(
        self,
        desired_categories: Optional[Sequence[str]] = None,
        *,
        require_verification: bool = True,
    ) -> bool:
        return bool(self.completion(desired_categories, require_verification=require_verification)["complete"])

    def summary(self) -> Dict[str, Any]:
        eps = self.data.get("endpoints") or {}
        params = self.data.get("parameters") or {}
        headers = self.data.get("headers") or {}
        cookies = self.data.get("cookies") or {}
        cats = self.data.get("categories") or {}
        ctxs = self.data.get("auth_contexts") or {}
        tasks = self._tasks()
        executed_states = {"executed", "completed", "tested", "verified", "observed", "skipped", "deferred", "cancelled"}
        def _is_executed(item: Mapping[str, Any]) -> bool:
            st = str(item.get("execution_status") or "").lower()
            if st in ("mapped", "not_tested", "", "skipped", "deferred", "cancelled", "planned", "blocked", "unreachable"):
                return False
            if "path" in item or "last_result_status" in item or "status" in item:
                eff_status = item.get("last_result_status", item.get("status", _UNSET))
                if eff_status is not _UNSET:
                    if eff_status is None:
                        return False
                    if not _status_reachable(eff_status):
                        return False
            return bool(st)

        ep_executed = sum(1 for e in eps.values() if _is_executed(e))
        ep_verified = sum(1 for e in eps.values() if e.get("verification_status") == "verified")
        param_total = len(params)
        param_tested = sum(1 for p in params.values() if _is_executed(p))
        param_verified = sum(1 for p in params.values() if p.get("verification_status") == "verified")
        gaps = self.gaps()
        completion = self.completion()
        header_total = len(headers)
        header_tested = sum(1 for h in headers.values() if h.get("tested"))
        cookie_total = len(cookies)
        cookie_tested = sum(1 for c in cookies.values() if c.get("tested"))
        return {
            "target": self.target,
            "endpoints": {"total": len(eps), "executed": ep_executed, "verified": ep_verified},
            "parameters": {"total": param_total, "tested": param_tested, "verified": param_verified},
            "headers": {"total": header_total, "tested": header_tested},
            "cookies": {"total": cookie_total, "tested": cookie_tested},
            "categories": {
                "total": len(cats),
                "tested": sum(1 for c in cats.values() if c.get("executions")),
                "verified": [name for name, c in cats.items() if int(c.get("verified") or 0) > 0],
            },
            "auth_contexts": {
                name: {
                    "executions": int(c.get("executions") or 0),
                    "verified": int(c.get("verified") or 0),
                }
                for name, c in ctxs.items()
            },
            "tasks": {
                "total": len(tasks),
                "in_progress": sum(
                    1 for t in tasks.values() if str(t.get("status") or "") in ("in_progress", "running")
                ),
                "completed": sum(1 for t in tasks.values() if str(t.get("status") or "") == "completed"),
                "recovered": sum(1 for t in tasks.values() if t.get("recovered")),
            },
            "gap_count": len(gaps),
            "gap_types": _count_by(gaps, "type"),
            "coverage_pct": {
                "endpoints": round(ep_executed / len(eps), 3) if eps else 0.0,
                "parameters": round(param_tested / param_total, 3) if param_total else 0.0,
                "headers": round(header_tested / header_total, 3) if header_total else 0.0,
                "cookies": round(cookie_tested / cookie_total, 3) if cookie_total else 0.0,
            },
            "completion": completion,
            "complete": bool(completion.get("complete")),
            "updated_at": self.data.get("updated_at"),
            **self._frontier_summary(),
        }

    def _frontier_summary(self) -> Dict[str, Any]:
        try:
            from zipia_frontier import CoverageFrontier

            frontier = CoverageFrontier.from_ledger(self.data)
            return {"frontier": frontier.stats()}
        except Exception:
            return {}

    def frontier_open_cells(self, limit: Optional[int] = None) -> List[Dict[str, Any]]:
        try:
            from zipia_frontier import CoverageFrontier

            return CoverageFrontier.from_ledger(self.data).open_cells(limit)
        except Exception:
            return []

    def to_dict(self) -> Dict[str, Any]:
        return json.loads(json.dumps(self.data))

    def save(self) -> None:
        if not self.path:
            return
        try:
            _atomic_dump_json(self.path, self.data)
        except Exception:
            pass

    def load(self) -> None:
        if not self.path or not os.path.exists(self.path):
            return
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                self.data.update(data)
                for key in (
                    "endpoints",
                    "parameters",
                    "headers",
                    "cookies",
                    "categories",
                    "auth_contexts",
                    "tasks",
                ):
                    if not isinstance(self.data.get(key), dict):
                        self.data[key] = {}
                if not isinstance(self.data.get("history"), list):
                    self.data["history"] = []
                self.data.setdefault("schema_version", SCHEMA_VERSION)
        except Exception:
            return


def _count_by(items: Iterable[Dict[str, Any]], key: str) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for item in items or []:
        val = str(item.get(key) or "unknown")
        out[val] = out.get(val, 0) + 1
    return out


def _finding_request_url(finding: Mapping[str, Any]) -> str:
    for key in ("evidence_refs", "traffic"):
        for ref in finding.get(key) or []:
            if not isinstance(ref, Mapping):
                continue
            req = ref.get("request") if isinstance(ref.get("request"), Mapping) else ref
            url = req.get("url") if isinstance(req, Mapping) else ""
            if url:
                return str(url)
    for key in ("url", "target"):
        if finding.get(key):
            return str(finding.get(key))
    blob = " ".join(str(finding.get(k) or "") for k in ("payload", "title", "evidence"))
    m = re.search(r"https?://[^\s'\"<>)\]]+", blob, re.I)
    return m.group(0) if m else ""


__all__ = [
    "SCHEMA_VERSION",
    "LOCATIONS",
    "LOCATION_ALIASES",
    "TEST_CLASS_MATRIX",
    "REQUIRED_TEST_CLASSES",
    "CoverageLedger",
    "normalize_location",
    "required_categories_for",
    "_cov_endpoint_key",
    "_cov_url_path",
    "_finding_request_url",
]
