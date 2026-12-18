#!/usr/bin/env python3
"""ZIPIA lightweight full-stack live web workspace.

This module is a self-contained, stdlib-only replacement for the legacy
monolithic graph server/UI embedded in :mod:`zipia_discovery`.  It keeps the
existing live graph API contract and adds read-only v7 workspace endpoints for
overview, findings/leads, coverage, activity, evidence/state, search and safe
known artifacts.

Public integration surface::

    build_graph_html(graph, *, target_url="", version="", generated_at="", live=True, revision=0) -> str
    start_graph_server(output_dir, host="0.0.0.0", port=0, *, target_url="", version="", graph=None) -> dict

The HTML app is embedded in this single Python module so it also works when
ZIPIA is bundled as a zipapp by ``build_single.py`` with no external assets or
network/CDN dependencies.
"""
from __future__ import annotations

import copy
import html as _html
import json
import math
import os
import re
import threading
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlsplit

TOOL_NAME = "ZIPIA"
SCHEMA_VERSION = 1

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
CONFIDENCE_LEVELS = ("confirmed", "likely", "lead")
CONFIDENCE_LEVEL_RANK = {"lead": 0, "likely": 1, "confirmed": 2}

POSITIVE_OUTCOMES = {
    "confirmed", "reproduced", "verified", "still_reproducible", "success",
    "true_positive", "reproducible", "observed",
}
NEGATIVE_OUTCOMES = {
    "failed", "false_positive", "fixed", "cannot_confirm", "no_signal",
    "not_reproducible", "rejected", "baseline_drift", "timeout",
}
CONFIRMED_OUTCOMES = {
    "confirmed", "true_positive", "reproduced", "still_reproducible",
    "reproducible", "verified",
}
FALSE_POSITIVE_OUTCOMES = {
    "false_positive", "not_reproducible", "cannot_confirm", "rejected",
}

LOCATION_ALIASES = {
    "query": "query", "querystring": "query", "query-string": "query", "url": "query",
    "path": "path", "path-param": "path", "path_parameter": "path", "route": "path",
    "json": "json", "json-body": "json", "json_body": "json", "application/json": "json",
    "form": "form", "form-data": "form", "form_data": "form", "formdata": "form",
    "body": "form", "post": "form",
    "header": "header", "headers": "header",
    "cookie": "cookie", "cookies": "cookie",
}
TEST_CLASS_MATRIX = {
    "query": ["sqli", "xss", "ssti"],
    "path": ["lfi", "authz", "sqli"],
    "json": ["sqli", "xss", "ssti", "nosql"],
    "form": ["sqli", "xss", "ssti", "csrf"],
    "header": ["crlf", "ssrf", "sqli"],
    "cookie": ["authz", "sqli", "xss"],
}

STATE_ARTIFACTS = ("testability", "coverage_ledger", "outcome_ledger", "novelty_cache", "task_state")
ARTIFACT_CANDIDATES = {
    "testability": (
        "state/testability.json",
        "testability_ledger.json",
        "state/testability_ledger.json",
        "ledgers/testability_ledger.json",
    ),
    "coverage_ledger": (
        "coverage_ledger.json",
        "state/coverage_ledger.json",
        "ledgers/coverage_ledger.json",
        "coverage/coverage_ledger.json",
        "hits/coverage_ledger.json",
    ),
    "outcome_ledger": (
        "state/outcome_ledger.json",
        "findings/outcome_feedback.json",
        "outcome_feedback.json",
        "outcomes/outcome_feedback.json",
        "ledgers/outcome_feedback.json",
    ),
    "novelty_cache": (
        "state/novelty_cache.json",
        "brain/novelty_cache.json",
        "brain/decision_cache.json",
        "decision_cache.json",
        "novelty/novelty_cache.json",
    ),
    "task_state": (
        "state/task_state.json",
        "agent/task_state.json",
        "task/task_state.json",
        "tasks.json",
        "checkpoint.json",
    ),
}

# Safe allowlist for /api/artifact.  Names only, never caller-supplied paths.
ARTIFACT_ALLOWLIST = {
    "report": "report.json",
    "findings": "findings/findings.json",
    "leads": "findings/leads.json",
    "findings_workflow": "findings/findings_workflow.json",
    "coverage_ledger": "coverage_ledger.json",
    "testability": "state/testability.json",
    "outcome_ledger": "state/outcome_ledger.json",
    "novelty_cache": "state/novelty_cache.json",
    "task_state": "state/task_state.json",
}

MAX_FILE_BYTES = 16 * 1024 * 1024
SENSITIVE_KEYS = {
    "authorization", "proxy-authorization", "cookie", "set-cookie", "password",
    "passwd", "pwd", "passcode", "secret", "client_secret", "api_key", "apikey",
    "access_token", "refresh_token", "id_token", "auth_token", "token", "session",
    "sessionid", "session_id", "credential", "credentials", "private_key",
}

_PRIVATE_KEY_RE = re.compile(
    r"(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"
)
_SECRET_PATTERNS = (
    (_PRIVATE_KEY_RE, "-----BEGIN PRIVATE KEY----- [REDACTED]"),
    (re.compile(r"(?im)(\b(?:Proxy-)?Authorization\s*:\s*)[^\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"(?im)(\b(?:Set-)?Cookie\s*:\s*)[^\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}"), r"\1 [REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b"), "[REDACTED_JWT]"),
    (
        re.compile(
            r"""(?i)(["']?(?:password|passwd|pwd|passcode|client_secret|secret|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|session[_-]?id|sessionid|token|credential)["']?\s*[:=]\s*)(["']?)([^"'\s,;&}\]\}]{2,})"""
        ),
        r"\1\2[REDACTED]",
    ),
)


def _utcnow_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _ts_iso(epoch: float) -> str:
    try:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(float(epoch)))
    except Exception:
        return ""


def _redact_text(value: Any, limit: int = 4000) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        try:
            value = str(value)
        except Exception:
            return ""
    text = value
    for pattern, repl in _SECRET_PATTERNS:
        try:
            text = pattern.sub(repl, text)
        except Exception:
            pass
    try:
        max_len = int(limit)
    except Exception:
        max_len = 4000
    if max_len > 0 and len(text) > max_len:
        text = text[: max(0, max_len - 1)] + "…"
    return text


def _sanitize(
    value: Any,
    *,
    max_str: int = 600,
    max_items: int = 50,
    max_keys: Optional[int] = None,
    max_depth: int = 4,
    _depth: int = 0,
) -> Any:
    """Return a bounded, secret-redacted JSON-safe copy of ``value``."""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        try:
            return value if math.isfinite(value) else None
        except Exception:
            return None
    if isinstance(value, str):
        return _redact_text(value, max_str)
    if _depth >= max_depth:
        if isinstance(value, (dict, list, tuple)):
            try:
                return _redact_text(json.dumps(value, ensure_ascii=False, default=str), max_str)
            except Exception:
                return _redact_text(str(value), max_str)
        return _redact_text(str(value), max_str)
    if isinstance(value, (list, tuple, set)):
        items = list(value)
        out = []
        for item in items[: max(0, int(max_items))]:
            out.append(
                _sanitize(item, max_str=max_str, max_items=max_items, max_depth=max_depth, _depth=_depth + 1)
            )
        return out
    if isinstance(value, dict):
        out_dict: Dict[str, Any] = {}
        limit_keys = int(max_keys) if max_keys is not None else max(10, int(max_items))
        for idx, (k, v) in enumerate(value.items()):
            if idx >= limit_keys:
                break
            key = _redact_text(str(k), 80)
            if key.lower() in SENSITIVE_KEYS:
                out_dict[key] = "[REDACTED]"
                continue
            out_dict[key] = _sanitize(
                v, max_str=max_str, max_items=max_items, max_depth=max_depth, _depth=_depth + 1
            )
        return out_dict
    return _redact_text(str(value), max_str)


def _as_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "y", "on", "confirmed", "verified"):
        return True
    if text in ("0", "false", "no", "n", "off", "lead", "unverified", ""):
        return False
    return default


def _as_int(value: Any, default: int = 0) -> int:
    try:
        if isinstance(value, bool):
            return int(value)
        return int(float(value))
    except Exception:
        return default


def _as_float(value: Any, default: Optional[float] = None) -> Optional[float]:
    try:
        if value is None or value == "":
            return default
        f = float(value)
        return f if math.isfinite(f) else default
    except Exception:
        return default


def _first_nonempty(*values: Any) -> Any:
    for value in values:
        if value not in (None, "", [], {}):
            return value
    return None


def _normalize_severity(value: Any) -> str:
    text = str(value or "").strip().lower()
    if text in ("crit", "critical", "blocker"):
        return "critical"
    if text in ("high", "severe", "major"):
        return "high"
    if text in ("med", "medium", "moderate"):
        return "medium"
    if text in ("low", "minor"):
        return "low"
    if text in ("info", "informational", "note"):
        return "info"
    return "info"


def _normalize_location(value: Any) -> str:
    key = str(value or "query").strip().lower()
    return LOCATION_ALIASES.get(key, key if key in TEST_CLASS_MATRIX else "query")


def _required_categories_for(location: Any) -> List[str]:
    return list(TEST_CLASS_MATRIX.get(_normalize_location(location), ["generic"]))


def _format_http_message(value: Any, kind: str = "request") -> str:
    """Render a request/response dict or string as a bounded text block."""
    if value is None:
        return ""
    if isinstance(value, str):
        return _redact_text(value, 4000)
    if isinstance(value, list):
        return _redact_text("\n".join(str(x) for x in value[:40]), 4000)
    if not isinstance(value, dict):
        return _redact_text(str(value), 4000)
    lines: List[str] = []
    headers = value.get("headers")
    if kind == "response":
        status = value.get("status", value.get("status_code", ""))
        lines.append(f"HTTP/1.1 {status}".strip())
    else:
        method = str(value.get("method") or "GET").upper()
        url = str(value.get("url") or value.get("target") or value.get("path") or "")
        lines.append(f"{method} {url} HTTP/1.1".strip())
    if isinstance(headers, dict):
        for hk, hv in list(headers.items())[:40]:
            lines.append(f"{str(hk)[:80]}: {str(hv)[:240]}")
    elif isinstance(headers, list):
        for hv in headers[:40]:
            lines.append(str(hv)[:240])
    body = _first_nonempty(
        value.get("body"), value.get("response_snippet"), value.get("snippet"),
        value.get("text"), value.get("content"), value.get("curl"), value.get("payload"),
    )
    if body not in (None, ""):
        lines.append("")
        if isinstance(body, (dict, list)):
            try:
                lines.append(json.dumps(body, ensure_ascii=False)[:3000])
            except Exception:
                lines.append(str(body)[:3000])
        else:
            lines.append(str(body)[:3000])
    return _redact_text("\n".join(lines).strip(), 4000)


def _extract_io(merged: Dict[str, Any]) -> Dict[str, Any]:
    """Extract PoC command, steps and request/response text from a finding/node."""
    poc_raw = merged.get("poc")
    curl = ""
    steps: List[Any] = []
    http_req_raw: Any = None
    http_resp_raw: Any = None
    if isinstance(poc_raw, dict):
        curl = str(poc_raw.get("curl") or poc_raw.get("command") or poc_raw.get("cmd") or "")
        steps = list(poc_raw.get("steps") or [])
        http_req_raw = _first_nonempty(
            poc_raw.get("http_request"), poc_raw.get("request"), poc_raw.get("http")
        )
        http_resp_raw = _first_nonempty(
            poc_raw.get("response_snippet"), poc_raw.get("response"), poc_raw.get("http_response")
        )
    elif isinstance(poc_raw, str):
        curl = poc_raw
    if not curl:
        curl = str(_first_nonempty(merged.get("poc_curl"), merged.get("curl"), merged.get("command"), merged.get("poc_command")) or "")
    if not steps:
        raw_steps = _first_nonempty(
            merged.get("steps_to_reproduce"), merged.get("steps"), merged.get("reproduction_steps"),
            merged.get("repro_steps"),
        )
        if isinstance(raw_steps, list):
            steps = list(raw_steps)
        elif isinstance(raw_steps, str) and raw_steps.strip():
            steps = [raw_steps.strip()]
    if http_req_raw is None:
        http_req_raw = _first_nonempty(merged.get("request"), merged.get("http_request"), merged.get("raw_request"))
    if http_resp_raw is None:
        http_resp_raw = _first_nonempty(merged.get("response"), merged.get("response_snippet"), merged.get("raw_response"))
    request_text = _format_http_message(http_req_raw, "request") if http_req_raw is not None else ""
    response_text = _format_http_message(http_resp_raw, "response") if http_resp_raw is not None else ""
    clean_steps = []
    for step in steps[:20]:
        if isinstance(step, dict):
            try:
                clean_steps.append(_redact_text(json.dumps(step, ensure_ascii=False), 500))
            except Exception:
                clean_steps.append(_redact_text(str(step), 500))
        else:
            txt = _redact_text(str(step), 500)
            if txt:
                clean_steps.append(txt)
    return {
        "curl": _redact_text(curl, 2000),
        "steps": clean_steps,
        "request": request_text,
        "response": response_text,
    }


# ---------------------------------------------------------------------------
# Graph normalization
# ---------------------------------------------------------------------------
def _iter_raw_nodes(graph: Any) -> List[Tuple[str, Dict[str, Any]]]:
    out: List[Tuple[str, Dict[str, Any]]] = []
    if not isinstance(graph, dict):
        return out
    nodes = graph.get("nodes")
    if isinstance(nodes, dict):
        for key, raw in nodes.items():
            if isinstance(raw, dict):
                nid = str(raw.get("id") or raw.get("node_id") or raw.get("key") or key)
                out.append((nid, raw))
    elif isinstance(nodes, list):
        for idx, raw in enumerate(nodes):
            if isinstance(raw, dict):
                nid = str(raw.get("id") or raw.get("node_id") or raw.get("key") or f"node:{idx}")
                if nid:
                    out.append((nid, raw))
    return out


def _iter_raw_edges(graph: Any) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not isinstance(graph, dict):
        return out
    edges = graph.get("edges")
    if isinstance(edges, dict):
        items: Iterable[Any] = edges.values()
    elif isinstance(edges, list):
        items = edges
    else:
        items = []
    for raw in items:
        if not isinstance(raw, dict):
            continue
        src = _first_nonempty(raw.get("from"), raw.get("source"), raw.get("src"), raw.get("u"))
        dst = _first_nonempty(raw.get("to"), raw.get("target"), raw.get("dst"), raw.get("v"))
        if isinstance(src, dict):
            src = src.get("id")
        if isinstance(dst, dict):
            dst = dst.get("id")
        if not src or not dst:
            continue
        etype = _first_nonempty(raw.get("type"), raw.get("kind"), raw.get("relation"), raw.get("label")) or "edge"
        label = _first_nonempty(raw.get("label"), raw.get("title"), raw.get("relation"), etype)
        out.append(
            {
                "from": _redact_text(str(src), 240),
                "to": _redact_text(str(dst), 240),
                "type": _redact_text(str(etype), 80),
                "label": _redact_text(str(label), 160),
            }
        )
    return out


def _node_kind(raw: Dict[str, Any]) -> str:
    data = raw.get("data") if isinstance(raw.get("data"), dict) else {}
    extra = raw.get("extra") if isinstance(raw.get("extra"), dict) else {}
    candidates = [
        raw.get("kind"), raw.get("type"), data.get("kind"), data.get("type"),
        extra.get("kind"), extra.get("type"),
    ]
    for candidate in candidates:
        text = str(candidate or "").strip()
        if text and text.lower() not in ("node", "unknown"):
            return text[:60]
    for candidate in candidates:
        text = str(candidate or "").strip()
        if text:
            return text[:60]
    return "node"


def _merged_node_fields(raw: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    data: Dict[str, Any] = {}
    for key in ("data", "extra"):
        if isinstance(raw.get(key), dict):
            data.update(raw[key])
    merged: Dict[str, Any] = dict(data)
    for key, value in raw.items():
        if key in ("data", "extra"):
            continue
        if value not in (None, "", [], {}):
            merged[key] = value
        elif key not in merged:
            merged[key] = value
    return merged, data


def _clean_ui_text(value: Any, limit: int = 600) -> str:
    """Redact and normalize copy for UI/API display, never emitting em dashes."""
    text = _redact_text(str(value or ""), limit)
    dash = chr(0x2014)
    return text.replace(dash, "-").replace("&" + "mdash;", "-")


def _as_dict_list(value: Any, limit: int = 40) -> List[Any]:
    if isinstance(value, (list, tuple)):
        return list(value[:limit])
    return []


def _url_path_only(value: Any) -> str:
    text = _clean_ui_text(value, 500)
    if not text:
        return ""
    try:
        parsed = urlsplit(text)
        if parsed.scheme and parsed.netloc:
            return parsed.path or "/"
    except Exception:
        pass
    return text


def _extract_discovered_parameters(merged: Dict[str, Any], limit: int = 24) -> List[Dict[str, Any]]:
    """Collect concrete parameter names, locations, and endpoints from node data."""
    out: List[Dict[str, Any]] = []
    seen = set()

    def add(
        name: Any,
        location: Any = "",
        method: Any = "",
        endpoint: Any = "",
        url: Any = "",
        tags: Any = None,
        source: Any = "",
    ) -> None:
        if len(out) >= limit:
            return
        name_txt = _clean_ui_text(name, 120).strip()
        if not name_txt or isinstance(name, (dict, list, tuple)):
            return
        loc_txt = _clean_ui_text(location, 40).strip().lower()
        method_txt = _clean_ui_text(method, 16).strip().upper()
        ep_txt = _clean_ui_text(endpoint, 300).strip()
        url_txt = _clean_ui_text(url, 500).strip()
        if not ep_txt and url_txt:
            ep_txt = url_txt
        if not ep_txt:
            ep_txt = _url_path_only(url_txt)
        key = (name_txt.lower(), loc_txt, method_txt, ep_txt.lower())
        if key in seen:
            return
        seen.add(key)
        tags_out: List[str] = []
        if isinstance(tags, str):
            tags = [tags]
        if isinstance(tags, (list, tuple)):
            for tag in tags[:8]:
                t = _clean_ui_text(tag, 60).strip()
                if t and t not in tags_out:
                    tags_out.append(t)
        item: Dict[str, Any] = {
            "name": name_txt,
            "location": loc_txt or "query",
            "method": method_txt,
            "endpoint": ep_txt,
            "url": url_txt or ep_txt,
        }
        if tags_out:
            item["tags"] = tags_out
        src_txt = _clean_ui_text(source, 80).strip()
        if src_txt:
            item["source"] = src_txt
        out.append(item)

    # Direct scalar fields on the node (test facts, intents, parameter nodes).
    direct_name = _first_nonempty(merged.get("param"), merged.get("parameter"))
    if direct_name and not isinstance(direct_name, (dict, list, tuple)):
        add(
            direct_name,
            _first_nonempty(merged.get("location"), ""),
            _first_nonempty(merged.get("method"), ""),
            _first_nonempty(merged.get("endpoint"), merged.get("path"), merged.get("target"), merged.get("url"), ""),
            _first_nonempty(merged.get("url"), ""),
            merged.get("tags"),
            merged.get("source"),
        )
    if str(merged.get("kind") or merged.get("type") or "").strip().lower() in ("parameter", "param"):
        add(
            _first_nonempty(merged.get("name"), merged.get("label")),
            _first_nonempty(merged.get("location"), "query"),
            merged.get("method"),
            _first_nonempty(merged.get("endpoint"), merged.get("url"), merged.get("path"), ""),
            merged.get("url"),
            _first_nonempty(merged.get("tags"), merged.get("risk_tags")),
            merged.get("source"),
        )

    # Explicit lists of discovered parameters.
    for key in ("discovered_parameters", "parameters", "url_parameters"):
        for entry in _as_dict_list(merged.get(key)):
            if isinstance(entry, dict):
                add(
                    _first_nonempty(entry.get("name"), entry.get("param"), entry.get("key")),
                    entry.get("location"),
                    entry.get("method"),
                    _first_nonempty(entry.get("endpoint"), entry.get("path"), entry.get("target"), entry.get("url"), ""),
                    entry.get("url"),
                    _first_nonempty(entry.get("tags"), entry.get("risk_tags")),
                    entry.get("source"),
                )
            elif isinstance(entry, str):
                add(entry, "query")

    # Parameters nested inside endpoint records.
    for ep in _as_dict_list(merged.get("endpoints")):
        if not isinstance(ep, dict):
            continue
        ep_method = ep.get("method") or ""
        ep_url = ep.get("url") or ""
        ep_path = ep.get("path") or _url_path_only(ep_url)
        for p in _as_dict_list(ep.get("params")):
            if isinstance(p, dict):
                add(
                    _first_nonempty(p.get("name"), p.get("param"), p.get("key")),
                    p.get("location"),
                    ep_method,
                    _first_nonempty(p.get("endpoint"), ep_path, ep_url),
                    p.get("url") or ep_url,
                    _first_nonempty(p.get("tags"), ep.get("tags")),
                    p.get("source") or ep.get("source"),
                )
            elif isinstance(p, str):
                add(p, "query", ep_method, ep_path or ep_url, ep_url, ep.get("tags"), ep.get("source"))

    # Target specs and workflow injection points.
    for holder in (merged, merged.get("target_spec") if isinstance(merged.get("target_spec"), dict) else None):
        if not isinstance(holder, dict):
            continue
        name = _first_nonempty(holder.get("param"), holder.get("parameter"))
        if name and holder is not merged:
            add(
                name,
                holder.get("location"),
                holder.get("method"),
                _first_nonempty(holder.get("endpoint"), holder.get("url"), holder.get("path"), ""),
                holder.get("url"),
                holder.get("tags"),
                holder.get("source"),
            )
    workflow = merged.get("workflow") if isinstance(merged.get("workflow"), dict) else None
    injection = workflow.get("injection_point") if isinstance(workflow, dict) and isinstance(workflow.get("injection_point"), dict) else None
    if injection:
        add(
            _first_nonempty(injection.get("param"), injection.get("parameter")),
            injection.get("location"),
            injection.get("method"),
            _first_nonempty(injection.get("endpoint"), injection.get("url"), ""),
            injection.get("url"),
        )
    return out


def _build_node_context(kind: str, merged: Dict[str, Any], raw: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Return rich, readable fact/intent/parameter context for UI payloads."""
    raw = raw if isinstance(raw, dict) else {}
    kind_l = str(kind or "").strip().lower()
    label = _clean_ui_text(
        _first_nonempty(raw.get("label"), raw.get("title"), merged.get("label"), merged.get("title"), merged.get("summary"), ""),
        300,
    )
    method = _clean_ui_text(_first_nonempty(merged.get("method"), ""), 16).strip().upper()
    target = _clean_ui_text(
        _first_nonempty(merged.get("target"), merged.get("url"), merged.get("endpoint"), merged.get("origin"), ""),
        500,
    )
    param = _clean_ui_text(
        _first_nonempty(merged.get("param"), merged.get("parameter"), merged.get("name"), ""), 120
    ).strip()
    location = _clean_ui_text(_first_nonempty(merged.get("location"), ""), 40).strip().lower()
    parameters = _extract_discovered_parameters(merged)
    if param and not parameters:
        parameters = [{
            "name": param,
            "location": location or "query",
            "method": method,
            "endpoint": target or _url_path_only(target),
            "url": target,
        }]
    endpoint = _clean_ui_text(
        _first_nonempty(
            merged.get("endpoint"),
            _url_path_only(target),
            merged.get("path"),
            "",
        ),
        500,
    )
    status = _clean_ui_text(_first_nonempty(merged.get("status"), merged.get("execution_status"), ""), 60)
    focus = _clean_ui_text(_first_nonempty(merged.get("focus"), ""), 900)
    direction = _clean_ui_text(_first_nonempty(merged.get("direction"), ""), 60)
    category = _clean_ui_text(_first_nonempty(merged.get("category"), ""), 120)
    gap_type = _clean_ui_text(_first_nonempty(merged.get("gap_type"), ""), 120)
    source = _clean_ui_text(_first_nonempty(merged.get("source"), ""), 120)
    signals_raw = _first_nonempty(merged.get("signals"), [])
    if not isinstance(signals_raw, (list, tuple)):
        signals_raw = [signals_raw] if signals_raw else []
    signals: List[str] = []
    for sig in signals_raw[:10]:
        s = _clean_ui_text(sig, 80).strip()
        if s and s not in signals:
            signals.append(s)
    analysis_summary = _clean_ui_text(_first_nonempty(merged.get("analysis_summary"), ""), 700)
    result_summary = _clean_ui_text(_first_nonempty(merged.get("result_summary"), ""), 700)
    count_fields = (
        "payload_count", "anomalous_responses", "finding_count", "payloads", "priority",
        "attempts", "categories_tested", "categories_total",
    )
    context: Dict[str, Any] = {
        "kind": kind_l,
        "summary": "",
        "method": method,
        "target": target,
        "url": target,
        "endpoint": endpoint,
        "parameter": param,
        "location": location,
        "status": status,
        "direction": direction,
        "category": category,
        "gap_type": gap_type,
        "focus": focus,
        "source": source,
        "signals": signals,
        "parameters": parameters,
    }
    for key in count_fields:
        if key in merged and merged.get(key) is not None:
            value = merged.get(key)
            if isinstance(value, (list, tuple)):
                context[key] = len(value)
            elif isinstance(value, (int, float, bool)):
                context[key] = value
            else:
                context[key] = _clean_ui_text(value, 80)

    def param_phrase(p: Dict[str, Any]) -> str:
        bits = [str(p.get("name") or "")]
        meta: List[str] = []
        loc = str(p.get("location") or "").strip()
        if loc:
            meta.append(loc)
        pm = str(p.get("method") or "").strip()
        pe = _url_path_only(p.get("endpoint") or p.get("url") or "")
        if pm or pe:
            meta.append(((pm + " ") if pm else "") + pe)
        if meta:
            bits.append("(" + ", ".join(meta) + ")")
        return " ".join(x for x in bits if x)

    if kind_l in ("fact", "observation"):
        is_surface = bool(merged.get("surface_map")) or bool(
            isinstance(merged.get("endpoints"), (list, tuple)) and isinstance(merged.get("parameters"), (list, tuple))
        )
        endpoints_list = _as_dict_list(merged.get("endpoints"))
        targets_list = _as_dict_list(merged.get("targets"))
        ep_count = len(endpoints_list) if endpoints_list else _as_int(merged.get("endpoint_count"), 0)
        param_count = len(_as_dict_list(merged.get("parameters"))) if _as_dict_list(merged.get("parameters")) else len(parameters)
        if is_surface:
            origin = _clean_ui_text(_first_nonempty(merged.get("origin"), target, ""), 300)
            bits = ["Surface map"]
            if origin:
                bits.append("for " + origin)
            bits.append(f"({ep_count} endpoint(s), {param_count} parameter(s)")
            if targets_list:
                bits.append(f", {len(targets_list)} fuzz target(s)")
            summary = " ".join(bits).replace(" (", " (") + ")."
            if parameters:
                preview = "; ".join(param_phrase(p) for p in parameters[:8])
                summary += " Discovered parameters: " + preview
                if len(parameters) > 8:
                    summary += f" (+{len(parameters) - 8} more)"
                summary += "."
            else:
                summary += " No parameters discovered yet."
            result = f"{ep_count} endpoint(s), {param_count} parameter(s), {len(parameters)} discovered parameter record(s)"
        else:
            payload_count = _as_int(merged.get("payload_count"), 0)
            anomalous = _as_int(merged.get("anomalous_responses"), 0)
            finding_count = _as_int(merged.get("finding_count"), 0)
            verb = "Tested"
            subject = " ".join(x for x in [method, target] if x) or label or "target"
            summary = f"{verb} {subject}".strip()
            if param:
                summary += f": parameter {param}"
                if location:
                    summary += f" in {location}"
            if payload_count:
                summary += f" with {payload_count} payload(s)"
            result_bits: List[str] = []
            if "anomalous_responses" in merged:
                result_bits.append(f"{anomalous} anomalous response(s)")
            if "finding_count" in merged:
                result_bits.append(f"{finding_count} finding(s)")
            if signals:
                result_bits.append("signals: " + ", ".join(signals))
            if not result_bits:
                result_bits.append("status: " + (status or "observed"))
            result = ", ".join(result_bits)
            summary += ": " + result + "."
            if analysis_summary:
                summary += " " + analysis_summary
            elif result_summary:
                summary += " " + result_summary
        fact_ctx = dict(context)
        fact_ctx.update({
            "summary": summary,
            "result": result,
            "surface_map": is_surface,
            "endpoint_count": ep_count,
            "parameter_count": param_count,
            "analysis_summary": analysis_summary,
            "verified": _as_bool(merged.get("verified")) if "verified" in merged else None,
        })
        if isinstance(merged.get("top_hits"), (list, tuple)):
            hits = []
            for hit in merged.get("top_hits")[:4]:
                if not isinstance(hit, dict):
                    continue
                hits.append({
                    "payload": _clean_ui_text(hit.get("payload"), 200),
                    "status": hit.get("status"),
                    "length": hit.get("length"),
                    "category": _clean_ui_text(hit.get("category"), 80),
                    "signals": _sanitize(hit.get("signals") if isinstance(hit.get("signals"), list) else [], max_str=80, max_items=8),
                })
            if hits:
                fact_ctx["top_hits"] = hits
        if status:
            fact_ctx["status"] = status
        context["fact"] = fact_ctx
        context["summary"] = summary
        return context

    if kind_l == "intent":
        payloads_count = len(_as_dict_list(merged.get("payloads")))
        priority = merged.get("priority")
        parts: List[str] = []
        if direction:
            parts.append(f"Intent [{direction}]")
        else:
            parts.append("Intent")
        action_bits: List[str] = []
        if method or target:
            action_bits.append(" ".join(x for x in [method, target] if x))
        elif label:
            action_bits.append(label)
        if param:
            p_txt = f"parameter {param}"
            if location:
                p_txt += f" in {location}"
            action_bits.append(p_txt)
        summary = parts[0] + (": " + ", ".join(action_bits) if action_bits else "")
        summary += "."
        if status:
            summary += f" Status: {status}."
        if priority not in (None, ""):
            summary += f" Priority: {priority}."
        if gap_type:
            summary += f" Gap: {gap_type}."
        if category:
            summary += f" Category: {category}."
        if payloads_count:
            summary += f" Payloads: {payloads_count}."
        if focus:
            summary += f" Focus: {focus}"
        if result_summary:
            summary += f" Result: {result_summary}"
        result = _first_nonempty(status, "queued")
        intent_ctx = dict(context)
        intent_ctx.update({
            "summary": summary,
            "result": _clean_ui_text(result, 120),
            "priority": priority,
            "payload_count": payloads_count,
            "result_summary": result_summary,
        })
        context["intent"] = intent_ctx
        context["summary"] = summary
        return context

    if kind_l in ("parameter", "param"):
        name = param or label or "parameter"
        ep_txt = " ".join(x for x in [method, endpoint or target] if x)
        summary = f"Parameter {name}"
        if location:
            summary += f" ({location})"
        if ep_txt:
            summary += f" on {ep_txt}"
        ver = _clean_ui_text(_first_nonempty(merged.get("verification_status"), ""), 80)
        attempts = merged.get("attempts")
        tail_bits: List[str] = []
        if status:
            tail_bits.append("status " + status)
        if ver:
            tail_bits.append("verification " + ver)
        if attempts not in (None, ""):
            tail_bits.append(f"{attempts} attempt(s)")
        if tail_bits:
            summary += ". " + ", ".join(tail_bits)
        summary += "."
        param_ctx = dict(context)
        param_ctx.update({
            "summary": summary,
            "name": name,
            "verification_status": ver,
            "attempts": attempts,
            "result": ", ".join(tail_bits) or _clean_ui_text(status, 80),
        })
        context["parameter"] = param_ctx
        context["summary"] = summary
        return context

    summary = _clean_ui_text(
        _first_nonempty(merged.get("summary"), merged.get("description"), merged.get("focus"), label, ""),
        800,
    )
    context["summary"] = summary
    return context


def _normalize_ui_node(nid: str, raw: Dict[str, Any]) -> Dict[str, Any]:
    kind = _node_kind(raw)
    merged, data = _merged_node_fields(raw)
    label = _first_nonempty(
        raw.get("label"), raw.get("title"), merged.get("summary"), merged.get("title"),
        merged.get("label"), merged.get("name"),
    ) or nid
    tags_raw = _first_nonempty(raw.get("risk_tags"), raw.get("tags"), merged.get("risk_tags"), merged.get("tags"))
    tags: List[str] = []
    if isinstance(tags_raw, str):
        tags_raw = [tags_raw]
    if isinstance(tags_raw, (list, tuple)):
        for tag in tags_raw[:10]:
            txt = _redact_text(str(tag), 80)
            if txt and txt not in tags:
                tags.append(txt)
    extra: Dict[str, Any] = {}
    reserved = {
        "id", "node_id", "key", "type", "kind", "label", "title", "risk_tags",
        "tags", "data", "extra",
    }
    for source in (raw, data):
        if not isinstance(source, dict):
            continue
        for key, value in source.items():
            if key in reserved or len(extra) >= 50:
                continue
            if isinstance(value, (dict, list, tuple, set)):
                continue
            if value is None:
                continue
            key_txt = _redact_text(str(key), 60)
            if key_txt.lower() in SENSITIVE_KEYS:
                extra[key_txt] = "[REDACTED]"
            elif isinstance(value, bool):
                extra[key_txt] = value
            elif isinstance(value, (int, float)):
                extra[key_txt] = value if not isinstance(value, float) or math.isfinite(value) else None
            else:
                extra[key_txt] = _redact_text(str(value), 500)
    context = _build_node_context(kind, merged, raw)
    node: Dict[str, Any] = {
        "id": _redact_text(str(nid), 240),
        "type": kind,
        "kind": kind,
        "label": _redact_text(str(label), 240),
        "summary": _clean_ui_text(context.get("summary") or label, 1200),
        "risk_tags": tags,
        "extra": extra,
    }
    for ctx_key in ("fact", "intent", "parameter"):
        if context.get(ctx_key):
            node[ctx_key] = context[ctx_key]
    if context.get("parameters") and kind.strip().lower() in ("fact", "intent", "parameter", "param"):
        node["parameters"] = context.get("parameters")
    if "status" in extra:
        node["status"] = extra["status"]
    elif context.get("status"):
        node["status"] = context.get("status")
    if "verified" in extra:
        node["verified"] = _as_bool(extra.get("verified"))
    return node


def graph_ui_payload(
    graph: Dict[str, Any],
    *,
    target_url: str = "",
    version: str = "",
    generated_at: str = "",
    live: bool = True,
    revision: int = 0,
) -> Dict[str, Any]:
    """Build the normalized UI/API graph payload (legacy compatible)."""
    g = graph if isinstance(graph, dict) else {}
    nodes = [_normalize_ui_node(nid, raw) for nid, raw in _iter_raw_nodes(g)]
    edges = _iter_raw_edges(g)
    summary = _sanitize(g.get("summary") if isinstance(g.get("summary"), dict) else {}, max_str=300, max_items=120)
    sequences = []
    raw_seq = g.get("sequences")
    if isinstance(raw_seq, list):
        sequences = _sanitize(raw_seq[:50], max_str=500, max_items=30, max_depth=3)
    target = _first_nonempty(target_url, g.get("target"), "") or ""
    return {
        "nodes": nodes,
        "edges": edges,
        "summary": summary,
        "sequences": sequences,
        "target": _redact_text(str(target), 500),
        "version": _redact_text(str(version or g.get("version") or ""), 60),
        "generated_at": _redact_text(str(generated_at or ""), 80),
        "live": bool(live),
        "revision": _as_int(revision, 0),
    }


# ---------------------------------------------------------------------------
# Findings / leads normalization
# ---------------------------------------------------------------------------
def _classify_confidence(merged: Dict[str, Any], *, verified: bool, status: str) -> str:
    explicit = str(merged.get("confidence_level") or "").strip().lower()
    if explicit in ("confirmed", "corroborated"):
        return "confirmed"
    if explicit in ("likely", "observed"):
        return "likely"
    if explicit in ("lead", "needs_revalidation", "rejected", "unverified"):
        return "lead"
    tier = str(merged.get("promotion_tier") or "").strip().lower()
    ev_eval = merged.get("evidence_evaluation") if isinstance(merged.get("evidence_evaluation"), dict) else {}
    corr = merged.get("corroboration") if isinstance(merged.get("corroboration"), dict) else {}
    if tier in ("confirmed", "corroborated"):
        return "confirmed"
    if tier in ("lead", "needs_revalidation", "rejected"):
        return "lead"
    if ev_eval:
        if ev_eval.get("supported") is False:
            return "lead"
        if ev_eval.get("confirmed") is True:
            return "confirmed"
    if verified:
        if corr.get("strong_deterministic_signal") or _as_int(corr.get("independent_count")) >= 2:
            return "confirmed"
        if _as_bool(merged.get("deterministic")):
            return "confirmed" if tier != "observed" else "likely"
        if tier == "observed":
            return "likely"
        if _as_bool(merged.get("poe")) or status in ("verified", "confirmed") or tier in ("", "confirmed", "corroborated"):
            return "confirmed"
        return "likely"
    return "lead"


def _summarize_evidence_ref(ref: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(ref, dict):
        if ref in (None, ""):
            return None
        return {"note": _redact_text(str(ref), 400)}
    req = ref.get("request")
    resp = ref.get("response")
    req_summary: Any = None
    resp_summary: Any = None
    if isinstance(req, dict):
        req_summary = {
            "method": _redact_text(str(req.get("method") or ""), 16),
            "url": _redact_text(str(req.get("url") or req.get("target") or ""), 500),
            "headers": _sanitize(req.get("headers") if isinstance(req.get("headers"), dict) else {}, max_str=200, max_items=25),
            "body": _redact_text(_first_nonempty(req.get("body"), req.get("payload"), "") or "", 500),
        }
    elif isinstance(req, str):
        req_summary = {"text": _redact_text(req, 600)}
    if isinstance(resp, dict):
        resp_summary = {
            "status": resp.get("status", resp.get("status_code")),
            "length": resp.get("length"),
            "headers": _sanitize(resp.get("headers") if isinstance(resp.get("headers"), dict) else {}, max_str=200, max_items=25),
            "body": _redact_text(
                _first_nonempty(resp.get("body"), resp.get("response_snippet"), resp.get("snippet"), resp.get("text"), "") or "",
                800,
            ),
        }
    elif isinstance(resp, str):
        resp_summary = {"text": _redact_text(resp, 600)}
    return {
        "evidence_id": _redact_text(str(ref.get("evidence_id") or ref.get("id") or ""), 80),
        "purpose": _redact_text(str(ref.get("purpose") or ""), 60),
        "verified": _as_bool(ref.get("verified")) if "verified" in ref else None,
        "bound_at": _redact_text(str(ref.get("bound_at") or ref.get("at") or ""), 80),
        "note": _redact_text(str(ref.get("note") or ""), 300),
        "request": req_summary,
        "response": resp_summary,
    }


def _normalize_finding(raw_in: Any, *, source: str = "", kind: str = "finding", index: int = 0) -> Dict[str, Any]:
    raw = raw_in if isinstance(raw_in, dict) else {}
    merged, _data = _merged_node_fields(raw)
    title = str(_first_nonempty(merged.get("title"), merged.get("label"), merged.get("name")) or "Untitled finding")
    fid = _first_nonempty(
        merged.get("id"), merged.get("finding_id"), merged.get("exploration_node_id"),
        raw.get("id"), f"{kind}:{index + 1}",
    )
    severity = _normalize_severity(_first_nonempty(merged.get("severity"), merged.get("risk"), "info"))
    category = _redact_text(str(_first_nonempty(merged.get("category"), merged.get("classification"), "") or ""), 120)
    status = _redact_text(str(_first_nonempty(merged.get("status"), merged.get("state"), "") or ""), 40)
    status_l = status.strip().lower()
    raw_verified = merged.get("verified")
    raw_poe = merged.get("poe", merged.get("proof_of_execution"))
    evidence_text = _first_nonempty(merged.get("evidence"), merged.get("evidence_summary"), merged.get("summary"))
    if evidence_text is None:
        evidence_text = ""
    if not isinstance(evidence_text, str):
        try:
            evidence_text = json.dumps(evidence_text, ensure_ascii=False)
        except Exception:
            evidence_text = str(evidence_text)
    evidence = _redact_text(evidence_text, 4000)
    summary_text = _first_nonempty(merged.get("summary"), merged.get("description"), merged.get("details"))
    if not summary_text:
        summary_text = evidence[:400]
    summary = _redact_text(str(summary_text), 1200)
    description = _redact_text(str(_first_nonempty(merged.get("description"), merged.get("details"), summary) or ""), 2000)
    confidence = _as_float(_first_nonempty(merged.get("confidence"), merged.get("confidence_score")))
    prelim_verified = (
        _as_bool(raw_verified)
        or status_l in ("verified", "confirmed", "reproduced", "still_reproducible")
        or _as_bool(raw_poe)
    )
    level = _classify_confidence(merged, verified=prelim_verified, status=status_l)
    verified = bool(
        _as_bool(raw_verified)
        or status_l in ("verified", "confirmed", "reproduced", "still_reproducible")
        or _as_bool(raw_poe)
        or level == "confirmed"
    )
    if level == "lead" and not (
        _as_bool(raw_verified)
        or status_l in ("verified", "confirmed", "reproduced", "still_reproducible")
        or _as_bool(raw_poe)
    ):
        verified = False

    io = _extract_io(merged)
    payload_raw = _first_nonempty(merged.get("payload"), merged.get("payload_value"), merged.get("input"))
    if payload_raw is None:
        payload_str = ""
    elif isinstance(payload_raw, (dict, list)):
        try:
            payload_str = json.dumps(payload_raw, ensure_ascii=False)
        except Exception:
            payload_str = str(payload_raw)
    else:
        payload_str = str(payload_raw)
    payload_text = _redact_text(payload_str, 800)
    url = _redact_text(str(_first_nonempty(merged.get("url"), merged.get("endpoint"), merged.get("target"), merged.get("path"), "") or ""), 500)
    method = _redact_text(str(_first_nonempty(merged.get("method"), "") or ""), 16).upper()
    parameter = _redact_text(str(_first_nonempty(merged.get("parameter"), merged.get("param"), "") or ""), 120)
    location = _redact_text(str(_first_nonempty(merged.get("location"), merged.get("parameter_location"), "") or ""), 40)

    endpoints: List[str] = []

    def _add_endpoint(value: Any) -> None:
        if isinstance(value, dict):
            value = _first_nonempty(value.get("url"), value.get("endpoint"), value.get("path"), value.get("target"))
        if value in (None, ""):
            return
        txt = _redact_text(str(value), 400)
        if txt and txt not in endpoints and len(endpoints) < 20:
            endpoints.append(txt)

    aff = merged.get("affected_endpoints")
    if isinstance(aff, (list, tuple)):
        for item in aff[:20]:
            _add_endpoint(item)
    elif aff not in (None, ""):
        _add_endpoint(aff)
    occurrences = merged.get("occurrences")
    if isinstance(occurrences, list):
        for occ in occurrences[:20]:
            if isinstance(occ, dict):
                _add_endpoint(_first_nonempty(occ.get("endpoint"), occ.get("url"), occ.get("target")))
    refs_raw = _first_nonempty(merged.get("evidence_refs"), merged.get("evidence_entries"), [])
    evidence_refs: List[Dict[str, Any]] = []
    if isinstance(refs_raw, list):
        for ref in refs_raw[:8]:
            summ = _summarize_evidence_ref(ref)
            if summ:
                evidence_refs.append(summ)
            if isinstance(ref, dict) and isinstance(ref.get("request"), dict):
                _add_endpoint(_first_nonempty(ref["request"].get("url"), ref["request"].get("target")))
    if url:
        _add_endpoint(url)

    recommendation = _redact_text(
        str(_first_nonempty(merged.get("recommendation"), merged.get("remediation"), merged.get("fix"), merged.get("recommendations")) or ""),
        1600,
    )
    owasp_raw = _first_nonempty(merged.get("owasp_refs"), merged.get("references"), merged.get("cwe"))
    owasp_refs: List[str] = []
    if isinstance(owasp_raw, str):
        owasp_raw = [owasp_raw]
    if isinstance(owasp_raw, (list, tuple)):
        for ref in owasp_raw[:16]:
            txt = _redact_text(str(ref), 80)
            if txt and txt not in owasp_refs:
                owasp_refs.append(txt)

    promotion_tier = _redact_text(str(merged.get("promotion_tier") or ""), 40)
    retest_status = _redact_text(str(merged.get("retest_status") or ""), 40)
    retest_display = _redact_text(str(merged.get("retest_display") or ""), 120)
    created_at = _redact_text(str(_first_nonempty(merged.get("created_at"), merged.get("first_seen"), merged.get("at"), "") or ""), 80)
    updated_at = _redact_text(str(_first_nonempty(merged.get("updated_at"), merged.get("last_seen"), "") or ""), 80)
    occurrences_count = len(occurrences) if isinstance(occurrences, list) else _as_int(merged.get("occurrences_count"), 0)
    ev_eval = merged.get("evidence_evaluation") if isinstance(merged.get("evidence_evaluation"), dict) else {}

    return {
        "id": _redact_text(str(fid), 160),
        "title": _redact_text(title, 300),
        "severity": severity,
        "category": category,
        "description": description,
        "summary": summary,
        "evidence": evidence,
        "recommendation": recommendation,
        "confidence": confidence,
        "confidence_level": level,
        "verified": bool(verified),
        "poe": _as_bool(raw_poe),
        "status": status,
        "source": _redact_text(str(source or merged.get("source") or ""), 60),
        "payload": payload_text,
        "payload_short": payload_text[:120],
        "url": url,
        "method": method,
        "parameter": parameter,
        "location": location,
        "affected_endpoints": endpoints,
        "poc": io["curl"],
        "curl": io["curl"],
        "steps_to_reproduce": io["steps"],
        "steps": io["steps"],
        "request": io["request"],
        "response": io["response"],
        "evidence_refs": evidence_refs,
        "owasp_refs": owasp_refs,
        "promotion_tier": promotion_tier,
        "deterministic": _as_bool(merged.get("deterministic")),
        "lead": kind == "lead",
        "retest_status": retest_status,
        "retest_display": retest_display,
        "created_at": created_at,
        "updated_at": updated_at,
        "occurrences_count": occurrences_count,
        "evidence_count": _as_int(
            _first_nonempty(merged.get("evidence_count"), ev_eval.get("evidence_count"), len(evidence_refs)),
            len(evidence_refs),
        ),
    }


def _extract_finding_items(doc: Any, key: str = "findings") -> List[Dict[str, Any]]:
    if isinstance(doc, list):
        return [x for x in doc if isinstance(x, dict)]
    if isinstance(doc, dict):
        items = doc.get(key)
        if isinstance(items, list):
            return [x for x in items if isinstance(x, dict)]
        for alt in ("items", "records", "results"):
            if isinstance(doc.get(alt), list):
                return [x for x in doc.get(alt) if isinstance(x, dict)]
    return []


def _merge_finding_records(existing: Dict[str, Any], new: Dict[str, Any]) -> None:
    """Fill empty fields on ``existing`` with values from ``new``."""
    for key, value in new.items():
        if value in (None, "", [], {}):
            continue
        current = existing.get(key)
        if current in (None, "", [], {}):
            existing[key] = value
        elif key in ("affected_endpoints", "owasp_refs") and isinstance(current, list) and isinstance(value, list):
            merged = list(current)
            for item in value:
                if item not in merged and len(merged) < 20:
                    merged.append(item)
            existing[key] = merged
        elif key == "evidence_refs" and isinstance(current, list) and isinstance(value, list):
            if not current and value:
                existing[key] = value


def _dedupe_add(
    target: List[Dict[str, Any]],
    maps: Dict[str, Dict[str, int]],
    item: Dict[str, Any],
    aliases: Iterable[str] = (),
) -> None:
    id_map = maps.setdefault("id", {})
    title_map = maps.setdefault("title", {})
    alias_map = maps.setdefault("alias", {})
    item_id = str(item.get("id") or "").strip().lower()
    title_txt = str(item.get("title") or "").strip()
    title_key = title_txt.lower() + "|" + str(item.get("category") or "").strip().lower()
    lookup: List[Tuple[str, str]] = []
    if item_id:
        lookup.append(("id", item_id))
    if title_txt:
        lookup.append(("title", title_key))
    for alias in aliases:
        alias_key = str(alias or "").strip().lower()
        if alias_key:
            lookup.append(("alias", alias_key))
    for bucket, key in lookup:
        idx = maps[bucket].get(key)
        if idx is not None and 0 <= idx < len(target):
            _merge_finding_records(target[idx], item)
            if item_id and item_id not in id_map:
                id_map[item_id] = idx
            if title_txt:
                title_map.setdefault(title_key, idx)
            for alias in aliases:
                alias_key = str(alias or "").strip().lower()
                if alias_key and alias_key not in alias_map:
                    alias_map[alias_key] = idx
            return
    idx = len(target)
    target.append(item)
    if item_id:
        id_map[item_id] = idx
    if title_txt:
        title_map[title_key] = idx
    for alias in aliases:
        alias_key = str(alias or "").strip().lower()
        if alias_key:
            alias_map[alias_key] = idx


def _load_findings_and_leads(reader: "_WorkspaceReader", graph: Dict[str, Any]) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    leads: List[Dict[str, Any]] = []
    fmaps: Dict[str, Dict[str, int]] = {"id": {}, "title": {}, "alias": {}}
    lmaps: Dict[str, Dict[str, int]] = {"id": {}, "title": {}, "alias": {}}

    raw_graph_kinds: Dict[str, int] = {}
    for _nid, raw in _iter_raw_nodes(graph):
        kind = _node_kind(raw).strip().lower()
        raw_graph_kinds[kind] = raw_graph_kinds.get(kind, 0) + 1

    # File-backed findings first: they carry the richest normalized fields and
    # are authoritative over graph summaries. Graph nodes then fill any gaps.
    file_sources = (
        ("findings/findings.json", "findings_file"),
        ("findings/findings_workflow.json", "findings_workflow"),
        ("report.json", "report"),
    )
    for rel, source in file_sources:
        doc, meta = reader.read(rel)
        if not meta.get("valid"):
            continue
        for idx, raw in enumerate(_extract_finding_items(doc, "findings")):
            item = _normalize_finding(raw, source=source, kind="finding", index=idx)
            aliases = []
            if isinstance(raw, dict):
                aliases = [raw.get("exploration_node_id"), raw.get("finding_id"), raw.get("id")]
            _dedupe_add(findings, fmaps, item, [a for a in aliases if a])

    for idx, (nid, raw) in enumerate(_iter_raw_nodes(graph)):
        kind = _node_kind(raw).strip().lower()
        if kind not in ("finding", "lead", "finding_lead"):
            continue
        raw_with_id = dict(raw)
        raw_with_id.setdefault("id", nid)
        if kind == "finding":
            merged, _ = _merged_node_fields(raw_with_id)
            item = _normalize_finding(raw_with_id, source="graph", kind="finding", index=idx)
            aliases = [nid, merged.get("exploration_node_id"), merged.get("finding_id")]
            _dedupe_add(findings, fmaps, item, [a for a in aliases if a])
        else:
            merged, _ = _merged_node_fields(raw_with_id)
            item = _normalize_finding(raw_with_id, source="graph", kind="lead", index=idx)
            aliases = [nid, merged.get("exploration_node_id"), merged.get("lead_id")]
            _dedupe_add(leads, lmaps, item, [a for a in aliases if a])

    lead_sources = (
        ("findings/leads.json", "leads_file"),
        ("report.json", "report"),
    )
    for rel, source in lead_sources:
        doc, meta = reader.read(rel)
        if not meta.get("valid"):
            continue
        for idx, raw in enumerate(_extract_finding_items(doc, "leads")):
            item = _normalize_finding(raw, source=source, kind="lead", index=idx)
            aliases = []
            if isinstance(raw, dict):
                aliases = [raw.get("exploration_node_id"), raw.get("lead_id"), raw.get("id")]
            _dedupe_add(leads, lmaps, item, [a for a in aliases if a])

    findings.sort(
        key=lambda f: (
            SEVERITY_ORDER.get(str(f.get("severity") or "info"), 9),
            -CONFIDENCE_LEVEL_RANK.get(str(f.get("confidence_level") or "lead"), 0),
            0 if f.get("verified") else 1,
            str(f.get("title") or "").lower(),
        )
    )
    leads.sort(
        key=lambda f: (
            SEVERITY_ORDER.get(str(f.get("severity") or "info"), 9),
            str(f.get("title") or "").lower(),
        )
    )
    levels = {"confirmed": 0, "likely": 0, "lead": 0}
    for item in findings + leads:
        lvl = str(item.get("confidence_level") or "lead").lower()
        if lvl not in levels:
            lvl = "lead"
        levels[lvl] += 1
    severity_counts = {sev: 0 for sev in ("critical", "high", "medium", "low", "info")}
    for item in findings + leads:
        sev = str(item.get("severity") or "info").lower()
        severity_counts[sev if sev in severity_counts else "info"] += 1
    return {
        "findings": findings,
        "leads": leads,
        "confidence_levels": levels,
        "severity_counts": severity_counts,
        "verified_count": sum(1 for item in findings + leads if item.get("verified")),
        "graph_kind_counts": raw_graph_kinds,
    }


# ---------------------------------------------------------------------------
# Coverage ledger analysis (stdlib port of the v7 summary/gaps logic)
# ---------------------------------------------------------------------------
def _dict_items(value: Any) -> List[Tuple[str, Dict[str, Any]]]:
    out: List[Tuple[str, Dict[str, Any]]] = []
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(item, dict):
                out.append((str(item.get("key") or key), item))
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            if isinstance(item, dict):
                out.append((str(item.get("key") or item.get("id") or item.get("name") or idx), item))
    return out


def _count_by(items: Iterable[Dict[str, Any]], key: str) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for item in items:
        val = str(item.get(key) or "unknown")
        out[val] = out.get(val, 0) + 1
    return out


def _coverage_from_ledger(ledger_doc: Any, *, meta: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    meta = meta or {}
    available = isinstance(ledger_doc, dict)
    data = ledger_doc if isinstance(ledger_doc, dict) else {}
    endpoints_raw = _dict_items(data.get("endpoints"))
    params_raw = _dict_items(data.get("parameters"))
    headers_raw = _dict_items(data.get("headers"))
    cookies_raw = _dict_items(data.get("cookies"))
    cats_raw = _dict_items(data.get("categories"))
    auth_raw = data.get("auth_contexts") if isinstance(data.get("auth_contexts"), dict) else {}
    tasks_raw = _dict_items(data.get("tasks"))
    history_raw = data.get("history") if isinstance(data.get("history"), list) else []

    unexecuted_statuses = {"mapped", "not_tested", "", "skipped", "deferred", "cancelled", "planned", "blocked"}
    executed_statuses = {"executed", "completed", "tested", "verified", "observed", "reported", "done", "success"}

    def _is_executed(item: Dict[str, Any]) -> bool:
        status = str(item.get("execution_status") or "").strip().lower()
        if status in unexecuted_statuses:
            return False
        return bool(status) or status in executed_statuses

    ep_items: List[Dict[str, Any]] = []
    ep_executed = 0
    ep_verified = 0
    params_by_endpoint: Dict[str, int] = {}
    for key, p in params_raw:
        ep_key = str(p.get("endpoint_key") or "")
        if ep_key:
            params_by_endpoint[ep_key] = params_by_endpoint.get(ep_key, 0) + 1
    for key, ep in endpoints_raw:
        executed = _is_executed(ep)
        verified = str(ep.get("verification_status") or "").strip().lower() == "verified"
        ep_executed += 1 if executed else 0
        ep_verified += 1 if verified else 0
        categories = ep.get("categories") if isinstance(ep.get("categories"), dict) else {}
        ep_tags = ep.get("risk_tags") if isinstance(ep.get("risk_tags"), list) else ep.get("tags")
        ep_items.append(
            {
                "key": _redact_text(key, 300),
                "method": _redact_text(str(ep.get("method") or "GET").upper(), 12),
                "url": _redact_text(str(ep.get("url") or ""), 500),
                "path": _redact_text(str(ep.get("path") or ""), 300),
                "execution_status": _redact_text(str(ep.get("execution_status") or "mapped"), 40),
                "verification_status": _redact_text(str(ep.get("verification_status") or "unverified"), 40),
                "attempts": _as_int(ep.get("attempts"), 0),
                "risk_score": _as_int(ep.get("risk_score"), 0),
                "sources": _sanitize(ep.get("sources") if isinstance(ep.get("sources"), list) else [], max_str=60, max_items=10),
                "tags": _sanitize(ep_tags if isinstance(ep_tags, list) else [], max_str=60, max_items=10),
                "categories_tested": len(
                    [k for k, v in categories.items() if isinstance(v, dict) and str(v.get("status") or "").lower() not in unexecuted_statuses]
                ),
                "last_executed_at": _redact_text(str(ep.get("last_executed_at") or ""), 80),
            }
        )

    param_items: List[Dict[str, Any]] = []
    param_tested = 0
    param_verified = 0
    for key, p in params_raw:
        tested = _is_executed(p)
        verified = str(p.get("verification_status") or "").strip().lower() == "verified"
        param_tested += 1 if tested else 0
        param_verified += 1 if verified else 0
        cats = p.get("categories") if isinstance(p.get("categories"), dict) else {}
        cats_tested = 0
        cats_total = len(cats)
        cats_verified = 0
        for _cname, centry in list(cats.items())[:24]:
            if not isinstance(centry, dict):
                continue
            cstatus = str(centry.get("status") or "").strip().lower()
            if cstatus not in unexecuted_statuses:
                cats_tested += 1
            if _as_int(centry.get("signals"), 0) > 0 or cstatus == "verified":
                cats_verified += 1
        param_items.append(
            {
                "key": _redact_text(key, 320),
                "endpoint_key": _redact_text(str(p.get("endpoint_key") or ""), 300),
                "endpoint": _redact_text(str(p.get("endpoint") or ""), 300),
                "url": _redact_text(str(p.get("url") or ""), 500),
                "method": _redact_text(str(p.get("method") or "GET").upper(), 12),
                "name": _redact_text(str(p.get("name") or ""), 140),
                "location": _normalize_location(p.get("location")),
                "source": _redact_text(str(p.get("source") or ""), 60),
                "execution_status": _redact_text(str(p.get("execution_status") or "mapped"), 40),
                "verification_status": _redact_text(str(p.get("verification_status") or "unverified"), 40),
                "attempts": _as_int(p.get("attempts"), 0),
                "tags": _sanitize(p.get("tags") if isinstance(p.get("tags"), list) else [], max_str=60, max_items=10),
                "categories_tested": cats_tested,
                "categories_total": cats_total,
                "categories_verified": cats_verified,
                "category_names": [_redact_text(str(n), 60) for n in list(cats.keys())[:12]],
            }
        )

    headers_items: List[Dict[str, Any]] = []
    headers_tested = 0
    for key, h in headers_raw:
        tested = bool(h.get("tested")) or _is_executed(h)
        headers_tested += 1 if tested else 0
        headers_items.append(
            {
                "key": _redact_text(key, 160),
                "name": _redact_text(str(h.get("name") or key), 120),
                "direction": _redact_text(str(h.get("direction") or "request"), 20),
                "tested": bool(tested),
                "execution_status": _redact_text(str(h.get("execution_status") or "mapped"), 40),
                "attempts": _as_int(h.get("attempts"), 0),
            }
        )
    cookies_items: List[Dict[str, Any]] = []
    cookies_tested = 0
    for key, c in cookies_raw:
        tested = bool(c.get("tested")) or _is_executed(c)
        cookies_tested += 1 if tested else 0
        cookies_items.append(
            {
                "key": _redact_text(key, 160),
                "name": _redact_text(str(c.get("name") or key), 120),
                "tested": bool(tested),
                "execution_status": _redact_text(str(c.get("execution_status") or "mapped"), 40),
                "attempts": _as_int(c.get("attempts"), 0),
            }
        )

    category_items: List[Dict[str, Any]] = []
    category_names_tested: List[str] = []
    category_verified: List[str] = []
    for key, c in cats_raw:
        name = str(c.get("name") or key)
        executions = _as_int(c.get("executions"), 0)
        verified_n = _as_int(c.get("verified"), 0)
        if executions or str(c.get("status") or "").lower() in ("tested", "verified"):
            category_names_tested.append(name)
        if verified_n > 0:
            category_verified.append(name)
        category_items.append(
            {
                "name": _redact_text(name, 80),
                "status": _redact_text(str(c.get("status") or ("tested" if executions else "mapped")), 40),
                "executions": executions,
                "verified": verified_n,
                "endpoints_count": len(c.get("endpoints") or []) if isinstance(c.get("endpoints"), list) else 0,
                "parameters_count": len(c.get("parameters") or []) if isinstance(c.get("parameters"), list) else 0,
            }
        )

    auth_contexts: Dict[str, Any] = {}
    for name, ctx in list(auth_raw.items())[:20]:
        if not isinstance(ctx, dict):
            continue
        auth_contexts[_redact_text(str(name), 60)] = {
            "name": _redact_text(str(ctx.get("name") or name), 60),
            "authenticated": bool(ctx.get("authenticated")),
            "required": bool(ctx.get("required")),
            "status": _redact_text(str(ctx.get("status") or ""), 40),
            "executions": _as_int(ctx.get("executions"), 0),
            "verified": _as_int(ctx.get("verified"), 0),
            "endpoints_count": len(ctx.get("endpoints") or []) if isinstance(ctx.get("endpoints"), list) else 0,
        }

    task_items: List[Dict[str, Any]] = []
    task_status_counts: Dict[str, int] = {}
    for key, t in tasks_raw:
        status = str(t.get("status") or "unknown").strip().lower()
        task_status_counts[status] = task_status_counts.get(status, 0) + 1
        inner = t.get("task") if isinstance(t.get("task"), dict) else {}
        task_items.append(
            {
                "key": _redact_text(key, 240),
                "gap_id": _redact_text(str(t.get("gap_id") or ""), 240),
                "status": _redact_text(status, 40),
                "phase": _redact_text(str(t.get("phase") or ""), 40),
                "attempts": _as_int(t.get("attempts"), 0),
                "recovered": bool(t.get("recovered")),
                "resumable": bool(t.get("resumable")),
                "created_at": _redact_text(str(t.get("created_at") or ""), 80),
                "updated_at": _redact_text(str(t.get("updated_at") or ""), 80),
                "summary": _redact_text(str(inner.get("summary") or t.get("summary") or ""), 240),
                "direction": _redact_text(str(inner.get("direction") or ""), 40),
                "target": _redact_text(str(inner.get("target") or inner.get("url") or ""), 400),
                "category": _redact_text(str(inner.get("category") or ""), 80),
            }
        )

    # ---- Gaps ------------------------------------------------------------
    gaps: List[Dict[str, Any]] = []
    for key, ep in endpoints_raw:
        exec_status = str(ep.get("execution_status") or "not_tested").strip().lower()
        ver_status = str(ep.get("verification_status") or "unverified").strip().lower()
        method = str(ep.get("method") or "GET").upper()
        url = _redact_text(str(ep.get("url") or ""), 500)
        path = _redact_text(str(ep.get("path") or ""), 300)
        if exec_status in unexecuted_statuses and not params_by_endpoint.get(key):
            gaps.append(
                {
                    "id": _redact_text(f"endpoint_unexecuted:{key}", 320),
                    "type": "endpoint_unexecuted",
                    "priority": 55 + min(20, _as_int(ep.get("risk_score"), 0) // 5),
                    "endpoint": _redact_text(key, 300),
                    "method": method,
                    "url": url,
                    "path": path,
                    "reason": f"endpoint {method} {path or url} mapped but never executed",
                }
            )
        if ver_status in ("observed", "needs_verification") and _is_executed(ep):
            gaps.append(
                {
                    "id": _redact_text(f"verification_pending:{key}", 320),
                    "type": "verification_pending",
                    "priority": 70,
                    "endpoint": _redact_text(key, 300),
                    "method": method,
                    "url": url,
                    "path": path,
                    "reason": f"endpoint {method} {path or url} has observed/needs_verification state",
                }
            )

    for key, p in params_raw:
        exec_status = str(p.get("execution_status") or "mapped").strip().lower()
        ver_status = str(p.get("verification_status") or "unverified").strip().lower()
        ep_key = _redact_text(str(p.get("endpoint_key") or ""), 300)
        loc = _normalize_location(p.get("location"))
        method = str(p.get("method") or "GET").upper()
        url = _redact_text(str(p.get("url") or ""), 500)
        path = _redact_text(str(p.get("endpoint") or ""), 300)
        param_name = _redact_text(str(p.get("name") or ""), 140)
        base = {
            "endpoint": ep_key,
            "method": method,
            "url": url,
            "path": path,
            "param": param_name,
            "location": loc,
        }
        if exec_status in unexecuted_statuses:
            tags = p.get("tags") if isinstance(p.get("tags"), list) else []
            desired_p = [str(c).lower() for c in (p.get("desired_categories") or [])] if isinstance(p.get("desired_categories"), list) else []
            inferred_cat = "authz" if ("authz" in desired_p and ("bola-candidate" in tags or loc in ("path", "cookie"))) else ""
            gaps.append(
                {
                    "id": _redact_text(f"param_unexecuted:{key}", 360),
                    "type": "parameter_unexecuted",
                    "priority": 60,
                    "category": inferred_cat,
                    "reason": f"parameter {loc}:{param_name} never tested",
                    **base,
                }
            )
        if ver_status in ("observed", "needs_verification") and _is_executed(p):
            cats = p.get("categories") if isinstance(p.get("categories"), dict) else {}
            signal_cat = next(
                (c for c, v in cats.items() if isinstance(v, dict) and _as_int(v.get("signals"), 0) > 0),
                "",
            )
            gaps.append(
                {
                    "id": _redact_text(f"param_verification_pending:{key}", 360),
                    "type": "verification_pending",
                    "priority": 72,
                    "category": _redact_text(str(signal_cat), 80),
                    "reason": f"parameter {param_name} observed signal requires verification",
                    **base,
                }
            )
        desired = set(
            str(c).lower()
            for c in ((p.get("desired_categories") or []) if isinstance(p.get("desired_categories"), list) else [])
        )
        desired.update(_required_categories_for(loc))
        if not desired:
            desired.add("generic")
        tested_cats = p.get("categories") if isinstance(p.get("categories"), dict) else {}
        for cat in sorted(desired):
            centry = tested_cats.get(cat)
            if not isinstance(centry, dict) or str(centry.get("status") or "").strip().lower() in (
                "", "mapped", "not_tested", "skipped", "deferred", "cancelled", "planned", "blocked",
            ):
                gaps.append(
                    {
                        "id": _redact_text(f"category_untested:{key}:{cat}", 380),
                        "type": "category_untested",
                        "priority": 48 + min(12, _as_int(p.get("attempts"), 0)),
                        "category": cat,
                        "required": cat in _required_categories_for(loc),
                        "reason": f"category {cat} not yet tested on {loc}:{param_name}",
                        **base,
                    }
                )

    for key, h in headers_raw:
        direction = str(h.get("direction") or "request")
        hname = _redact_text(str(h.get("name") or key), 120)
        h_exec = str(h.get("execution_status") or "mapped").strip().lower()
        if h_exec in ("mapped", "not_tested") or not h.get("tested"):
            gaps.append(
                {
                    "id": _redact_text(f"header_untested:{key}", 240),
                    "type": "header_untested",
                    "priority": 35,
                    "header": hname,
                    "param": hname,
                    "location": "header",
                    "reason": f"custom header {hname} ({direction}) untested",
                }
            )
        elif h.get("tested"):
            cats = h.get("categories") if isinstance(h.get("categories"), dict) else {}
            for cat in _required_categories_for("header"):
                centry = cats.get(cat)
                if not isinstance(centry, dict) or str(centry.get("status") or "").strip().lower() in ("", "mapped", "not_tested"):
                    gaps.append(
                        {
                            "id": _redact_text(f"header_category_untested:{key}:{cat}", 300),
                            "type": "category_untested",
                            "priority": 44,
                            "category": cat,
                            "param": hname,
                            "header": hname,
                            "location": "header",
                            "required": True,
                            "reason": f"category {cat} not yet tested on header:{hname}",
                        }
                    )

    for key, c in cookies_raw:
        cname = _redact_text(str(c.get("name") or key), 120)
        c_exec = str(c.get("execution_status") or "mapped").strip().lower()
        if c_exec in ("mapped", "not_tested") or not c.get("tested"):
            gaps.append(
                {
                    "id": _redact_text(f"cookie_untested:{key}", 240),
                    "type": "cookie_untested",
                    "priority": 38,
                    "cookie": cname,
                    "param": cname,
                    "location": "cookie",
                    "reason": f"cookie {cname} untested",
                }
            )
        elif c.get("tested"):
            cats = c.get("categories") if isinstance(c.get("categories"), dict) else {}
            for cat in _required_categories_for("cookie"):
                centry = cats.get(cat)
                if not isinstance(centry, dict) or str(centry.get("status") or "").strip().lower() in ("", "mapped", "not_tested"):
                    gaps.append(
                        {
                            "id": _redact_text(f"cookie_category_untested:{key}:{cat}", 300),
                            "type": "category_untested",
                            "priority": 42,
                            "category": cat,
                            "param": cname,
                            "cookie": cname,
                            "location": "cookie",
                            "required": True,
                            "reason": f"category {cat} not yet tested on cookie:{cname}",
                        }
                    )

    for key, ctx in list(auth_raw.items())[:40]:
        if not isinstance(ctx, dict):
            continue
        if bool(ctx.get("required")) and _as_int(ctx.get("executions"), 0) == 0:
            gaps.append(
                {
                    "id": _redact_text(f"auth_context_missing:{key}", 200),
                    "type": "auth_context_missing",
                    "priority": 66 if key != "anonymous" else 45,
                    "auth_context": _redact_text(str(key), 80),
                    "location": "cookie" if key != "anonymous" else "query",
                    "reason": f"authentication context {key} has no executed tests",
                }
            )

    gaps.sort(key=lambda g: (-_as_int(g.get("priority"), 0), str(g.get("id") or "")))
    gap_types = _count_by(gaps, "type")
    ep_map = data.get("endpoints") if isinstance(data.get("endpoints"), dict) else {}
    param_map = data.get("parameters") if isinstance(data.get("parameters"), dict) else {}
    conditions = {
        "endpoints_executed": not any(
            str(e.get("execution_status") or "") in ("mapped", "not_tested")
            for e in ep_map.values() if isinstance(e, dict)
        ),
        "parameters_executed": not any(
            str(p.get("execution_status") or "") in ("mapped", "not_tested")
            for p in param_map.values() if isinstance(p, dict)
        ),
        "required_test_classes_tested": not any(str(g.get("type")) == "category_untested" for g in gaps),
        "headers_tested": not any(str(g.get("type")) == "header_untested" for g in gaps),
        "cookies_tested": not any(str(g.get("type")) == "cookie_untested" for g in gaps),
        "auth_contexts_executed": not any(str(g.get("type")) == "auth_context_missing" for g in gaps),
        "verification_complete": not any(str(g.get("type")) == "verification_pending" for g in gaps),
    }
    completion = {
        "complete": len(gaps) == 0,
        "gap_count": len(gaps),
        "blocking_count": len(gaps),
        "reasons": [f"{g.get('type')}:{g.get('id')}" for g in gaps[:12]],
        "conditions": conditions,
    }
    ep_total = len(endpoints_raw)
    param_total = len(params_raw)
    header_total = len(headers_raw)
    cookie_total = len(cookies_raw)
    ep_ratio = round(ep_executed / ep_total, 4) if ep_total else 0.0
    param_ratio = round(param_tested / param_total, 4) if param_total else 0.0
    header_ratio = round(headers_tested / header_total, 4) if header_total else 0.0
    cookie_ratio = round(cookies_tested / cookie_total, 4) if cookie_total else 0.0
    task_summary = {
        "total": len(task_items),
        "in_progress": sum(1 for t in task_items if t["status"] in ("in_progress", "running")),
        "completed": sum(1 for t in task_items if t["status"] in ("completed", "done")),
        "pending": sum(1 for t in task_items if t["status"] in ("pending", "issued", "queued")),
        "failed": sum(1 for t in task_items if t["status"] in ("failed", "cancelled")),
        "recovered": sum(1 for t in task_items if t.get("recovered")),
        "status_counts": task_status_counts,
    }
    summary = {
        "target": _redact_text(str(data.get("target") or ""), 500),
        "endpoints": {"total": ep_total, "executed": ep_executed, "verified": ep_verified},
        "parameters": {"total": param_total, "tested": param_tested, "verified": param_verified},
        "headers": {"total": header_total, "tested": headers_tested},
        "cookies": {"total": cookie_total, "tested": cookies_tested},
        "categories": {
            "total": len(category_items),
            "tested": len(category_names_tested),
            "verified": sorted(set(category_verified)),
        },
        "auth_contexts": {
            name: {"executions": entry["executions"], "verified": entry["verified"]}
            for name, entry in auth_contexts.items()
        },
        "tasks": task_summary,
        "gap_count": len(gaps),
        "gap_types": gap_types,
        "coverage_pct": {
            "endpoints": ep_ratio,
            "parameters": param_ratio,
            "headers": header_ratio,
            "cookies": cookie_ratio,
        },
        "coverage_pct_percent": {
            "endpoints": round(ep_ratio * 100, 1),
            "parameters": round(param_ratio * 100, 1),
            "headers": round(header_ratio * 100, 1),
            "cookies": round(cookie_ratio * 100, 1),
        },
        "completion": completion,
        "complete": bool(completion["complete"]),
        "updated_at": _redact_text(str(data.get("updated_at") or ""), 80),
    }

    cat_lookup = {c["name"]: c for c in category_items}
    required_test_classes = []
    for loc, cats in TEST_CLASS_MATRIX.items():
        entries = []
        for cat in cats:
            c = cat_lookup.get(cat)
            entries.append(
                {
                    "category": cat,
                    "required": True,
                    "required_for": loc,
                    "status": (c or {}).get("status") or "not_tested",
                    "executions": (c or {}).get("executions", 0),
                    "verified": (c or {}).get("verified", 0),
                }
            )
        required_test_classes.append({"location": loc, "categories": entries})

    history = _sanitize(history_raw[-25:], max_str=240, max_items=20, max_depth=3)
    return {
        "available": bool(available and meta.get("valid", available)),
        "source": _redact_text(str(meta.get("source") or ""), 160),
        "kind": _redact_text(str(data.get("kind") or ""), 80),
        "schema_version": data.get("schema_version"),
        "updated_at": _redact_text(str(data.get("updated_at") or ""), 80),
        "summary": summary,
        "completion": completion,
        "endpoints": ep_items[:400],
        "parameters": param_items[:400],
        "headers": headers_items[:120],
        "cookies": cookies_items[:120],
        "categories": category_items[:120],
        "auth_contexts": auth_contexts,
        "tasks": task_items[:150],
        "gaps": gaps[:200],
        "gap_count": len(gaps),
        "gap_types": gap_types,
        "required_test_classes": required_test_classes,
        "recent_history": history,
    }


# ---------------------------------------------------------------------------
# Read-only workspace file ingestion
# ---------------------------------------------------------------------------
class _WorkspaceReader:
    """Bounded, cached, read-only JSON reader rooted at a run output dir."""

    def __init__(self, root: str) -> None:
        self.root = os.path.abspath(str(root or "."))
        self._lock = threading.RLock()
        self._cache: Dict[str, Dict[str, Any]] = {}

    def _safe_path(self, rel: str) -> str:
        rel_txt = str(rel or "")
        if not rel_txt or rel_txt.startswith(("/", "\\")) or "\x00" in rel_txt:
            raise ValueError("unsafe path")
        parts = rel_txt.replace("\\", "/").split("/")
        if any(part in ("..", "") for part in parts):
            raise ValueError("unsafe path")
        candidate = os.path.abspath(os.path.join(self.root, *parts))
        try:
            common = os.path.commonpath([self.root, candidate])
        except Exception as exc:
            raise ValueError("unsafe path") from exc
        if common != self.root:
            raise ValueError("unsafe path")
        return candidate

    def read(self, rel: str, *, max_bytes: int = MAX_FILE_BYTES) -> Tuple[Any, Dict[str, Any]]:
        try:
            path = self._safe_path(rel)
        except Exception:
            return None, {"rel": str(rel)[:160], "exists": False, "valid": False, "error": "unsafe_path"}
        with self._lock:
            try:
                st = os.stat(path)
            except OSError:
                self._cache.pop(path, None)
                return None, {"rel": rel, "exists": False, "valid": False}
            stamp = (st.st_mtime_ns, st.st_size)
            cached = self._cache.get(path)
            if cached and cached.get("stamp") == stamp:
                meta = dict(cached["meta"])
                meta["_mtime"] = st.st_mtime
                return cached["data"], meta
            meta: Dict[str, Any] = {
                "rel": rel,
                "exists": True,
                "valid": False,
                "size_bytes": int(st.st_size),
                "modified_at": _ts_iso(st.st_mtime),
                "_mtime": st.st_mtime,
            }
            data: Any = None
            if st.st_size > max_bytes:
                meta["error"] = "too_large"
            else:
                try:
                    with open(path, "r", encoding="utf-8") as fh:
                        data = json.load(fh)
                    meta["valid"] = True
                except Exception:
                    data = None
                    meta["error"] = "invalid_json"
            self._cache[path] = {
                "stamp": stamp,
                "data": data,
                "meta": {k: v for k, v in meta.items() if k != "_mtime"},
            }
            return data, meta

    def select_artifact(self, name: str) -> Tuple[Any, Dict[str, Any]]:
        candidates = ARTIFACT_CANDIDATES.get(name, ())
        best_data: Any = None
        best_meta: Optional[Dict[str, Any]] = None
        first_bad: Optional[Tuple[Any, Dict[str, Any]]] = None
        first_existing: Optional[Tuple[Any, Dict[str, Any]]] = None
        for rel in candidates:
            data, meta = self.read(rel)
            if not meta.get("exists"):
                continue
            if first_existing is None:
                first_existing = (data, meta)
            if meta.get("valid"):
                meta = dict(meta)
                meta["source"] = rel
                if best_meta is None or float(meta.get("_mtime") or 0) >= float(best_meta.get("_mtime") or 0):
                    best_data, best_meta = data, meta
            elif first_bad is None:
                first_bad = (data, meta)
        if best_meta is not None:
            return best_data, best_meta
        if first_bad is not None:
            return first_bad[0], dict(first_bad[1])
        if first_existing is not None:
            return first_existing[0], dict(first_existing[1])
        return None, {"rel": candidates[0] if candidates else name, "exists": False, "valid": False}

    def artifact_meta(self, meta: Dict[str, Any], doc: Any = None, name: str = "") -> Dict[str, Any]:
        exists = bool(meta.get("exists"))
        out: Dict[str, Any] = {
            "name": name,
            "exists": exists,
            "valid": bool(meta.get("valid")),
            "source": _redact_text(str((meta.get("source") or meta.get("rel") or "") if exists else ""), 160),
            "size_bytes": _as_int(meta.get("size_bytes"), 0) if exists else 0,
            "modified_at": _redact_text(str(meta.get("modified_at") or "") if exists else "", 80),
        }
        if meta.get("error"):
            out["error"] = _redact_text(str(meta.get("error")), 80)
        if isinstance(doc, dict):
            out["kind"] = _redact_text(str(doc.get("kind") or ""), 80)
            out["schema_version"] = doc.get("schema_version")
            if doc.get("updated_at"):
                out["updated_at"] = _redact_text(str(doc.get("updated_at")), 80)
        return out


def _compute_precision(records: Iterable[Any]) -> Dict[str, Any]:
    recs = [r for r in (records or []) if isinstance(r, dict)]

    def _norm_outcome(outcome: Any) -> str:
        return str(outcome or "unknown").strip().lower().replace("-", "_").replace(" ", "_")

    def _bucket(items: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
        confirmed = 0
        false_positive = 0
        for rec in items:
            outcome = _norm_outcome(rec.get("outcome"))
            if outcome in CONFIRMED_OUTCOMES:
                confirmed += 1
            elif outcome in FALSE_POSITIVE_OUTCOMES:
                false_positive += 1
        denom = confirmed + false_positive
        return {
            "confirmed": confirmed,
            "false_positive": false_positive,
            "denominator": denom,
            "precision": round(confirmed / denom, 4) if denom else 0.0,
        }

    overall = _bucket(recs)
    by_category: Dict[str, Any] = {}
    by_technique: Dict[str, Any] = {}
    by_confidence_level: Dict[str, Any] = {}
    buckets = {"category": by_category, "technique": by_technique, "confidence_level": by_confidence_level}
    for rec in recs:
        outcome = _norm_outcome(rec.get("outcome"))
        for field, dest in buckets.items():
            key = str(rec.get(field) or "").strip().lower()
            if not key:
                continue
            entry = dest.setdefault(key, {"confirmed": 0, "false_positive": 0, "denominator": 0, "precision": 0.0})
            if outcome in CONFIRMED_OUTCOMES:
                entry["confirmed"] += 1
            elif outcome in FALSE_POSITIVE_OUTCOMES:
                entry["false_positive"] += 1
    for dest in buckets.values():
        for key, entry in list(dest.items())[:60]:
            denom = entry["confirmed"] + entry["false_positive"]
            entry["denominator"] = denom
            entry["precision"] = round(entry["confirmed"] / denom, 4) if denom else 0.0
    return {
        "total_outcomes": len(recs),
        **overall,
        "precision_available": overall["denominator"] > 0,
        "by_category": by_category,
        "by_technique": by_technique,
        "by_confidence_level": by_confidence_level,
    }


def _normalize_precision_dict(raw: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(raw, dict):
        return None
    if not any(
        k in raw
        for k in ("precision", "precision_available", "confirmed", "false_positive", "denominator", "by_confidence_level")
    ):
        return None
    confirmed = _as_int(raw.get("confirmed"), 0)
    false_positive = _as_int(raw.get("false_positive"), 0)
    denom = _as_int(raw.get("denominator"), confirmed + false_positive)
    precision = _as_float(raw.get("precision"))
    if precision is None:
        precision = round(confirmed / denom, 4) if denom else 0.0
    out = _sanitize(copy.deepcopy(raw), max_str=120, max_items=40, max_depth=3)
    out["confirmed"] = confirmed
    out["false_positive"] = false_positive
    out["denominator"] = denom
    out["precision"] = precision
    out["precision_available"] = bool(denom > 0 or raw.get("precision_available"))
    out.setdefault("total_outcomes", _as_int(raw.get("total_outcomes"), denom))
    out.setdefault("by_category", {})
    out.setdefault("by_technique", {})
    out.setdefault("by_confidence_level", {})
    return out


def _wall_dt() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# ---------------------------------------------------------------------------
# v7 state / report aggregation
# ---------------------------------------------------------------------------
def _build_testability_summary(doc: Any, meta: Dict[str, Any]) -> Dict[str, Any]:
    data = doc if isinstance(doc, dict) else {}
    decisions_raw = data.get("decisions") if isinstance(data.get("decisions"), list) else (doc if isinstance(doc, list) else [])
    deferred_raw = data.get("deferred") if isinstance(data.get("deferred"), list) else data.get("deferred_targets")
    if not isinstance(deferred_raw, list):
        deferred_raw = []
    counts = {"TEST": 0, "SKIP": 0, "DEFER": 0}
    reasons: Dict[str, int] = {}
    decision_items: List[Dict[str, Any]] = []
    for dec in decisions_raw[:4000]:
        if not isinstance(dec, dict):
            continue
        key = str(dec.get("decision") or "TEST").strip().upper()
        if key not in counts:
            key = "DEFER"
        counts[key] += 1
        reason_list: List[str] = []
        for field in ("reasons", "codes"):
            val = dec.get(field)
            if isinstance(val, list):
                reason_list.extend(str(x) for x in val[:8])
            elif val:
                reason_list.append(str(val))
        if dec.get("rationale"):
            reason_list.append(str(dec.get("rationale"))[:160])
        seen_local = set()
        for reason in reason_list:
            txt = _redact_text(reason, 160)
            if not txt or txt in seen_local:
                continue
            seen_local.add(txt)
            reasons[txt] = reasons.get(txt, 0) + 1
    deferred_items: List[Dict[str, Any]] = []
    for entry in deferred_raw[:40]:
        if not isinstance(entry, dict):
            continue
        cand = entry.get("candidate") if isinstance(entry.get("candidate"), dict) else {}
        ctx = entry.get("context") if isinstance(entry.get("context"), dict) else {}
        target = _first_nonempty(cand.get("url"), cand.get("target"), cand.get("path"), cand.get("endpoint"))
        rationale = _first_nonempty(entry.get("rationale"), entry.get("reason"), ctx.get("reason"))
        if rationale:
            rtxt = _redact_text(str(rationale), 160)
            reasons[rtxt] = reasons.get(rtxt, 0) + 1
        deferred_items.append(
            {
                "candidate": _sanitize(cand, max_str=240, max_items=16, max_depth=3),
                "target": _redact_text(str(target or ""), 400),
                "rationale": _redact_text(str(rationale or ""), 400),
                "context": _sanitize(ctx, max_str=160, max_items=12, max_depth=2),
            }
        )
    for dec in reversed(decisions_raw[-30:]):
        if not isinstance(dec, dict):
            continue
        cand = dec.get("candidate") if isinstance(dec.get("candidate"), dict) else {}
        decision_items.append(
            {
                "decision": _redact_text(str(dec.get("decision") or ""), 12).upper(),
                "rationale": _redact_text(str(dec.get("rationale") or ""), 300),
                "confidence": _as_float(dec.get("confidence")),
                "score": _as_int(dec.get("score"), 0),
                "reasons": _sanitize(dec.get("reasons") if isinstance(dec.get("reasons"), list) else [], max_str=120, max_items=8),
                "codes": _sanitize(dec.get("codes") if isinstance(dec.get("codes"), list) else [], max_str=80, max_items=8),
                "decided_at": _redact_text(str(dec.get("decided_at") or ""), 80),
                "candidate": _sanitize(cand, max_str=240, max_items=12, max_depth=2),
            }
        )
    top_reasons = sorted(reasons.items(), key=lambda kv: (-kv[1], kv[0]))[:20]
    return {
        "available": bool(data or meta.get("valid")),
        "source": _redact_text(str(meta.get("source") or meta.get("rel") or ""), 160),
        "total": sum(counts.values()),
        "counts": counts,
        "test": counts["TEST"],
        "skip": counts["SKIP"],
        "defer": counts["DEFER"],
        "skipped": counts["SKIP"],
        "deferred_count": counts["DEFER"],
        "deferred_pending": len(deferred_raw),
        "reasons": {k: v for k, v in top_reasons},
        "top_reasons": [{"reason": k, "count": v} for k, v in top_reasons],
        "deferred": deferred_items,
        "recent": decision_items[-20:],
    }


def _build_outcome_summary(doc: Any, meta: Dict[str, Any], report_doc: Any, report_valid: bool) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    if isinstance(doc, list):
        records = [r for r in doc if isinstance(r, dict)]
    elif isinstance(doc, dict) and isinstance(doc.get("records"), list):
        records = [r for r in doc.get("records") if isinstance(r, dict)]
    source = str(meta.get("source") or meta.get("rel") or "") if meta.get("exists") else ""
    precision = None
    precision_source = ""
    if records or (meta.get("valid") and isinstance(doc, (dict, list))):
        precision = _compute_precision(records)
        precision_source = source or "outcome_ledger"
    else:
        r = report_doc if isinstance(report_doc, dict) else {}
        v7 = r.get("v7") if isinstance(r.get("v7"), dict) else {}
        for candidate in (v7.get("precision"), r.get("precision"), v7.get("outcome_feedback")):
            norm = _normalize_precision_dict(candidate)
            if norm is not None:
                precision = norm
                precision_source = "report.json"
                break
    if precision is None:
        precision = _compute_precision([])
    recent: List[Dict[str, Any]] = []
    for rec in records[-20:]:
        recent.append(
            {
                "at": _redact_text(str(_first_nonempty(rec.get("at"), rec.get("time"), rec.get("timestamp"), "") or ""), 80),
                "outcome": _redact_text(str(rec.get("outcome") or ""), 40),
                "category": _redact_text(str(rec.get("category") or ""), 80),
                "technique": _redact_text(str(rec.get("technique") or ""), 80),
                "endpoint": _redact_text(str(rec.get("endpoint") or ""), 400),
                "param": _redact_text(str(rec.get("param") or rec.get("parameter") or ""), 120),
                "confidence_level": _redact_text(str(rec.get("confidence_level") or ""), 20),
                "note": _redact_text(str(rec.get("note") or ""), 240),
            }
        )
    positive = sum(1 for r in records if str(r.get("outcome") or "").strip().lower().replace("-", "_") in POSITIVE_OUTCOMES)
    negative = sum(1 for r in records if str(r.get("outcome") or "").strip().lower().replace("-", "_") in NEGATIVE_OUTCOMES)
    summary = {
        "available": bool(meta.get("valid") or precision_source),
        "source": _redact_text(source, 160),
        "total": len(records),
        "positive": positive,
        "negative": negative,
        "confirmed": _as_int(precision.get("confirmed"), 0),
        "false_positive": _as_int(precision.get("false_positive"), 0),
        "denominator": _as_int(precision.get("denominator"), 0),
        "precision": _as_float(precision.get("precision"), 0.0),
        "precision_available": bool(precision.get("precision_available")),
        "precision_summary": precision,
        "by_category": precision.get("by_category") or {},
        "by_confidence_level": precision.get("by_confidence_level") or {},
        "recent": recent,
    }
    return summary, precision


def _build_novelty_summary(doc: Any, meta: Dict[str, Any]) -> Dict[str, Any]:
    data = doc if isinstance(doc, dict) else {}
    if isinstance(data.get("entries"), dict):
        entries = data["entries"]
    elif isinstance(data.get("entries"), list):
        entries = {str(i): v for i, v in enumerate(data["entries"][:200])}
    elif data:
        known = {"schema_version", "kind", "pre_triage", "seen", "hashes", "migrated_from"}
        entries = {k: v for k, v in data.items() if k not in known}
    else:
        entries = {}
    seen = data.get("seen") if isinstance(data.get("seen"), list) else []
    hashes = data.get("hashes") if isinstance(data.get("hashes"), list) else []
    pre_triage = data.get("pre_triage") if isinstance(data.get("pre_triage"), dict) else {}
    recent_entries: List[Dict[str, Any]] = []
    try:
        items = list(entries.items())[-20:]
    except Exception:
        items = []
    for key, val in items:
        preview: Any
        if isinstance(val, str):
            preview = _redact_text(val, 240)
        elif isinstance(val, (int, float, bool)) or val is None:
            preview = val
        else:
            preview = _sanitize(val, max_str=160, max_items=10, max_depth=2)
        recent_entries.append({"key": _redact_text(str(key), 160), "preview": preview})
    return {
        "available": bool(meta.get("valid")),
        "source": _redact_text(str(meta.get("source") or meta.get("rel") or ""), 160),
        "entries": len(entries),
        "entries_count": len(entries),
        "seen_count": len(seen),
        "hashes_count": len(hashes),
        "pre_triage": _sanitize(pre_triage, max_str=160, max_items=20, max_depth=2),
        "recent": recent_entries,
        "sample_keys": [_redact_text(str(k), 120) for k in list(entries.keys())[:12]],
    }


def _build_task_state_summary(doc: Any, meta: Dict[str, Any]) -> Dict[str, Any]:
    data = doc if isinstance(doc, dict) else {}
    if isinstance(doc, list):
        tasks_src: Any = {str(i): t for i, t in enumerate(doc) if isinstance(t, dict)}
    else:
        tasks_src = data.get("tasks")
    if isinstance(tasks_src, dict):
        task_pairs = list(tasks_src.items())
    elif isinstance(tasks_src, list):
        task_pairs = [(str((t or {}).get("task_id") or i), t) for i, t in enumerate(tasks_src) if isinstance(t, dict)]
    else:
        task_pairs = []
    task_items: List[Dict[str, Any]] = []
    status_counts: Dict[str, int] = {}
    for tid, t in task_pairs:
        if not isinstance(t, dict):
            continue
        status = str(t.get("status") or "unknown").strip().lower()
        status_counts[status] = status_counts.get(status, 0) + 1
        task_items.append(
            {
                "task_id": _redact_text(str(t.get("task_id") or tid), 160),
                "status": _redact_text(status, 40),
                "phase": _redact_text(str(t.get("phase") or ""), 60),
                "checkpoints": _as_int(t.get("checkpoints"), 0),
                "attempts": _as_int(t.get("attempts"), 0),
                "resume_count": _as_int(t.get("resume_count"), 0),
                "recovered": bool(t.get("recovered")),
                "resumable": bool(t.get("resumable")),
                "progress": _sanitize(t.get("progress"), max_str=160, max_items=12, max_depth=2) if t.get("progress") is not None else None,
                "reason": _redact_text(str(t.get("reason") or ""), 240),
                "previous_status": _redact_text(str(t.get("previous_status") or ""), 40),
                "created_at": _redact_text(str(t.get("created_at") or ""), 80),
                "updated_at": _redact_text(str(t.get("updated_at") or ""), 80),
                "started_at": _redact_text(str(t.get("started_at") or ""), 80),
                "completed_at": _redact_text(str(t.get("completed_at") or ""), 80),
                "interrupted_at": _redact_text(str(t.get("interrupted_at") or ""), 80),
                "metadata": _sanitize(t.get("metadata"), max_str=160, max_items=12, max_depth=2) if t.get("metadata") is not None else None,
            }
        )
    interrupted_raw = data.get("interrupted") if isinstance(data.get("interrupted"), list) else []
    recovered_raw = data.get("recovered") if isinstance(data.get("recovered"), list) else []
    checkpoint_history_raw = data.get("checkpoint_history") if isinstance(data.get("checkpoint_history"), list) else []
    history_raw = data.get("history") if isinstance(data.get("history"), list) else []

    def _clean_event(ev: Any) -> Optional[Dict[str, Any]]:
        if not isinstance(ev, dict):
            return None
        out = {
            "task_id": _redact_text(str(ev.get("task_id") or ""), 160),
            "at": _redact_text(str(ev.get("at") or ev.get("timestamp") or ""), 80),
            "status": _redact_text(str(ev.get("status") or ""), 40),
            "phase": _redact_text(str(ev.get("phase") or ""), 60),
            "reason": _redact_text(str(ev.get("reason") or ""), 240),
            "previous_status": _redact_text(str(ev.get("previous_status") or ""), 40),
            "event": _redact_text(str(ev.get("event") or ""), 40),
            "resume_count": _as_int(ev.get("resume_count"), 0),
        }
        return {k: v for k, v in out.items() if v not in ("", None)}

    interrupted_events = [x for x in (_clean_event(e) for e in interrupted_raw[-25:]) if x]
    recovered_events = [x for x in (_clean_event(e) for e in recovered_raw[-25:]) if x]
    checkpoint_history = [x for x in (_clean_event(e) for e in checkpoint_history_raw[-25:]) if x]
    history = [x for x in (_clean_event(e) for e in history_raw[-25:]) if x]
    task_items.sort(key=lambda t: str(t.get("updated_at") or ""), reverse=True)
    return {
        "available": bool(meta.get("valid")),
        "source": _redact_text(str(meta.get("source") or meta.get("rel") or ""), 160),
        "total": len(task_items),
        "status_counts": status_counts,
        "completed": sum(1 for t in task_items if t["status"] in ("completed", "done")),
        "in_progress": sum(1 for t in task_items if t["status"] in ("in_progress", "running")),
        "pending": sum(1 for t in task_items if t["status"] in ("pending", "queued")),
        "issued": sum(1 for t in task_items if t["status"] in ("issued",)),
        "failed": sum(1 for t in task_items if t["status"] in ("failed", "error")),
        "cancelled": sum(1 for t in task_items if t["status"] in ("cancelled",)),
        "interrupted": len(interrupted_events),
        "interrupted_count": len(interrupted_events),
        "recovered": len(recovered_events),
        "recovered_count": len(recovered_events),
        "interrupted_events": interrupted_events,
        "recovered_events": recovered_events,
        "checkpoint_history": checkpoint_history,
        "history": history,
        "tasks": task_items[:50],
        "updated_at": _redact_text(str(data.get("updated_at") or ""), 80),
    }


def _extract_report_phases(report_doc: Any) -> List[Dict[str, Any]]:
    r = report_doc if isinstance(report_doc, dict) else {}
    raw: Any = None
    v7 = r.get("v7") if isinstance(r.get("v7"), dict) else {}
    if isinstance(v7.get("phases"), list):
        raw = v7.get("phases")
    elif isinstance(r.get("phases"), list):
        raw = r.get("phases")
    elif isinstance(r.get("scheduler"), dict) and isinstance(r.get("scheduler").get("phases"), list):
        raw = r.get("scheduler").get("phases")
    if not isinstance(raw, list):
        return []
    phases: List[Dict[str, Any]] = []
    for item in raw[:40]:
        if not isinstance(item, dict):
            continue
        alloc = item.get("allocations") if isinstance(item.get("allocations"), dict) else {}
        phases.append(
            {
                "round": _as_int(item.get("round", item.get("iteration", len(phases) + 1)), len(phases) + 1),
                "phase": _redact_text(str(item.get("phase") or ""), 20),
                "progress": _as_float(item.get("progress")),
                "focus": _redact_text(str(item.get("focus") or ""), 100),
                "evidence_count": _as_int(item.get("evidence_count"), 0),
                "pending_gaps": _as_int(item.get("pending_gaps"), 0),
                "coverage_pct": _as_float(item.get("coverage_pct")),
                "novelty_allocation": _as_float(item.get("novelty_allocation")),
                "allocations": _sanitize(alloc, max_str=40, max_items=12, max_depth=2),
                "rationale": _redact_text(str(item.get("rationale") or ""), 320),
                "novelty_reasons": _sanitize(
                    item.get("novelty_reasons") if isinstance(item.get("novelty_reasons"), list) else [],
                    max_str=80, max_items=8,
                ),
            }
        )
    return phases


def _build_state_payload(
    reader: "_WorkspaceReader",
    graph: Dict[str, Any],
    *,
    findings_bundle: Optional[Dict[str, Any]] = None,
    coverage_result: Optional[Dict[str, Any]] = None,
    target_url: str = "",
    version: str = "",
    generated_at: str = "",
    revision: int = 0,
) -> Dict[str, Any]:
    if findings_bundle is None:
        findings_bundle = _load_findings_and_leads(reader, graph)
    cov_doc, cov_meta = reader.select_artifact("coverage_ledger")
    if coverage_result is None:
        coverage_result = _coverage_from_ledger(cov_doc, meta=cov_meta)
    cov_meta = dict(cov_meta)
    cov_meta.setdefault("source", cov_meta.get("rel") or "")

    docs: Dict[str, Any] = {}
    metas: Dict[str, Dict[str, Any]] = {}
    for name in STATE_ARTIFACTS:
        if name == "coverage_ledger":
            doc, meta = cov_doc, cov_meta
        else:
            doc, meta = reader.select_artifact(name)
        docs[name] = doc
        metas[name] = meta

    report_doc, report_meta = reader.read("report.json")
    report_valid = bool(report_meta.get("valid"))

    artifacts: Dict[str, Any] = {}
    for name in STATE_ARTIFACTS:
        doc = docs[name]
        meta = metas[name]
        public_meta = reader.artifact_meta(meta, doc=doc, name=name)
        if name == "testability" and isinstance(doc, dict):
            public_meta["summary_count"] = len(doc.get("decisions") or []) if isinstance(doc.get("decisions"), list) else 0
        elif name == "coverage_ledger" and coverage_result.get("available"):
            public_meta["summary_count"] = coverage_result["summary"]["endpoints"]["total"]
        elif name == "outcome_ledger" and isinstance(doc, dict) and isinstance(doc.get("records"), list):
            public_meta["summary_count"] = len(doc.get("records") or [])
        elif name == "task_state" and isinstance(doc, dict) and isinstance(doc.get("tasks"), dict):
            public_meta["summary_count"] = len(doc.get("tasks") or {})
        artifacts[name] = public_meta

    testability = _build_testability_summary(docs["testability"], metas["testability"])
    outcome, precision = _build_outcome_summary(docs["outcome_ledger"], metas["outcome_ledger"], report_doc, report_valid)
    novelty = _build_novelty_summary(docs["novelty_cache"], metas["novelty_cache"])
    task_state = _build_task_state_summary(docs["task_state"], metas["task_state"])

    cov_state = {
        "available": bool(coverage_result.get("available")),
        "source": coverage_result.get("source") or "",
        "summary": coverage_result.get("summary") or {},
        "completion": coverage_result.get("completion") or {},
        "gap_count": coverage_result.get("gap_count", 0),
        "gap_types": coverage_result.get("gap_types") or {},
        "gaps": (coverage_result.get("gaps") or [])[:25],
        "updated_at": coverage_result.get("updated_at") or "",
    }

    phases = _extract_report_phases(report_doc)
    phase_counts: Dict[str, int] = {}
    for p in phases:
        key = str(p.get("phase") or "unknown")
        phase_counts[key] = phase_counts.get(key, 0) + 1
    r = report_doc if isinstance(report_doc, dict) else {}
    v7 = r.get("v7") if isinstance(r.get("v7"), dict) else {}
    flags = _sanitize(v7.get("flags") if isinstance(v7.get("flags"), dict) else {}, max_str=60, max_items=30)
    decision_cache_raw = v7.get("decision_cache") if isinstance(v7.get("decision_cache"), dict) else {}
    decision_cache = {
        "entries": _as_int(decision_cache_raw.get("entries"), novelty.get("entries_count") or 0),
        "pre_triage": _sanitize(
            decision_cache_raw.get("pre_triage") if isinstance(decision_cache_raw.get("pre_triage"), dict) else novelty.get("pre_triage") or {},
            max_str=80, max_items=20,
        ),
    }
    evidence_intel = _sanitize(v7.get("evidence_intelligence"), max_str=300, max_items=30, max_depth=3) if isinstance(v7.get("evidence_intelligence"), dict) else {}
    chaining = _sanitize(r.get("chaining"), max_str=240, max_items=30, max_depth=3) if isinstance(r.get("chaining"), dict) else {}
    agent_graph = r.get("agent_graph") if isinstance(r.get("agent_graph"), dict) else {}
    agent_summary = {}
    if agent_graph:
        worker_results = agent_graph.get("worker_results") if isinstance(agent_graph.get("worker_results"), list) else []
        agent_summary = {
            "task_id": _redact_text(str(agent_graph.get("task_id") or ""), 120),
            "status": _redact_text(str(agent_graph.get("status") or ""), 40),
            "closed_reason": _redact_text(str(agent_graph.get("closed_reason") or ""), 120),
            "planner_rounds": _as_int(agent_graph.get("planner_rounds"), 0),
            "workers_used": _as_int(agent_graph.get("workers_used"), 0),
            "worker_results_count": len(worker_results),
        }
    report_summary = {
        "available": report_valid,
        "source": "report.json" if report_meta.get("exists") else "",
        "status": _redact_text(str(_first_nonempty(r.get("status"), r.get("task_status"), "") or ""), 60),
        "task_status": _redact_text(str(r.get("task_status") or ""), 60),
        "closed_reason": _redact_text(str(r.get("closed_reason") or ""), 160),
        "goal": _redact_text(str(r.get("goal") or ""), 320),
        "target": _redact_text(str(r.get("target") or ""), 500),
        "version": _redact_text(str(r.get("version") or ""), 60),
        "elapsed_seconds": _as_float(r.get("elapsed_seconds")),
        "partial": bool(r.get("partial")) if "partial" in r else None,
        "finished_utc": _redact_text(str(r.get("finished_utc") or ""), 80),
        "counts": _sanitize(r.get("counts") if isinstance(r.get("counts"), dict) else {}, max_str=80, max_items=24),
        "warnings_count": len(r.get("warnings") or []) if isinstance(r.get("warnings"), list) else 0,
        "errors_count": len(r.get("errors") or []) if isinstance(r.get("errors"), list) else 0,
        "agent_graph": agent_summary,
    }
    scheduler = {
        "phases": phases,
        "phase_counts": phase_counts,
        "flags": flags,
        "decision_cache": decision_cache,
        "evidence_intelligence": evidence_intel,
        "chaining": chaining,
        "agent_graph": agent_summary,
    }
    confidence_levels = findings_bundle.get("confidence_levels") or {"confirmed": 0, "likely": 0, "lead": 0}
    graph_status = ""
    if isinstance(graph, dict) and isinstance(graph.get("summary"), dict):
        graph_status = str(graph["summary"].get("status") or "")
    status = report_summary["status"] or report_summary["task_status"] or graph_status
    return {
        "target": _redact_text(str(_first_nonempty(target_url, report_summary.get("target"), (coverage_result.get("summary") or {}).get("target"), "") or ""), 500),
        "version": _redact_text(str(_first_nonempty(version, report_summary.get("version"), "") or ""), 60),
        "status": _redact_text(str(status or "unknown"), 60),
        "revision": _as_int(revision, 0),
        "generated_at": _redact_text(str(generated_at or ""), 80),
        "artifacts": artifacts,
        "testability": testability,
        "coverage": cov_state,
        "outcome": outcome,
        "novelty": novelty,
        "task_state": task_state,
        "tasks": {
            "total": task_state["total"],
            "completed": task_state["completed"],
            "in_progress": task_state["in_progress"],
            "pending": task_state["pending"],
            "interrupted": task_state["interrupted"],
            "recovered": task_state["recovered"],
            "status_counts": task_state["status_counts"],
        },
        "precision": precision,
        "confidence_levels": confidence_levels,
        "phases": phases,
        "phase_counts": phase_counts,
        "flags": flags,
        "scheduler": scheduler,
        "decision_cache": decision_cache,
        "report": report_summary,
    }


def _estimate_coverage_pct_for_graph(graph: Dict[str, Any], report_doc: Any) -> Tuple[float, Optional[int]]:
    summary = graph.get("summary") if isinstance(graph, dict) and isinstance(graph.get("summary"), dict) else {}
    pct: Optional[float] = None
    for key in ("asset_coverage_pct", "coverage_pct"):
        val = _as_float(summary.get(key))
        if val is not None:
            pct = val
            break
    if pct is None:
        ratio = _as_float(summary.get("endpoint_coverage"))
        if ratio is not None:
            pct = ratio * 100.0 if ratio <= 1.0 else ratio
    gaps = _as_int(summary.get("gaps") or summary.get("gap_count"), 0)
    if pct is None:
        cov = report_doc.get("coverage") if isinstance(report_doc, dict) and isinstance(report_doc.get("coverage"), dict) else {}
        for key in ("coverage_pct", "endpoint_coverage"):
            val = _as_float(cov.get(key))
            if val is not None:
                pct = val if (key == "coverage_pct" and val > 1.0) or val > 1.0 else val * 100.0
                break
        if pct is None:
            v7cov = (report_doc.get("v7") or {}).get("coverage_ledger") if isinstance(report_doc, dict) and isinstance(report_doc.get("v7"), dict) else None
            if isinstance(v7cov, dict):
                s = v7cov.get("summary") if isinstance(v7cov.get("summary"), dict) else {}
                g = _as_int(s.get("gap_count"), 0)
                if g and not gaps:
                    gaps = g
    if pct is None:
        pct = 0.0
    try:
        pct = max(0.0, min(100.0, round(float(pct), 1)))
    except Exception:
        pct = 0.0
    return pct, gaps


def _build_overview_payload(
    reader: "_WorkspaceReader",
    graph: Dict[str, Any],
    *,
    target_url: str = "",
    version: str = "",
    generated_at: str = "",
    live: bool = True,
    revision: int = 0,
    started_at: str = "",
) -> Dict[str, Any]:
    ui = graph_ui_payload(
        graph,
        target_url=target_url,
        version=version,
        generated_at=generated_at,
        live=live,
        revision=revision,
    )
    findings_bundle = _load_findings_and_leads(reader, graph)
    findings = findings_bundle["findings"]
    leads = findings_bundle["leads"]
    cov_doc, cov_meta = reader.select_artifact("coverage_ledger")
    cov = _coverage_from_ledger(cov_doc, meta=cov_meta)
    state_payload = _build_state_payload(
        reader,
        graph,
        findings_bundle=findings_bundle,
        coverage_result=cov,
        target_url=target_url,
        version=version,
        generated_at=generated_at,
        revision=revision,
    )
    report_doc, _report_meta = reader.read("report.json")
    report = report_doc if isinstance(report_doc, dict) else {}

    node_types: Dict[str, int] = {}
    for node in ui["nodes"]:
        t = str(node.get("kind") or node.get("type") or "node")
        node_types[t] = node_types.get(t, 0) + 1
    edge_types: Dict[str, int] = {}
    for edge in ui["edges"]:
        t = str(edge.get("type") or "edge")
        edge_types[t] = edge_types.get(t, 0) + 1
    gsummary = ui.get("summary") if isinstance(ui.get("summary"), dict) else {}

    cov_summary = cov.get("summary") or {}
    findings_count = len(findings)
    leads_count = len(leads)
    if findings_count == 0:
        findings_count = _as_int(gsummary.get("findings"), 0)
    if leads_count == 0:
        leads_count = _as_int(_first_nonempty(gsummary.get("leads"), gsummary.get("leads_count")), 0)

    endpoints_count = 0
    parameters_count = 0
    if cov.get("available"):
        endpoints_count = _as_int((cov_summary.get("endpoints") or {}).get("total"), 0)
        parameters_count = _as_int((cov_summary.get("parameters") or {}).get("total"), 0)
    if endpoints_count == 0:
        endpoints_count = _as_int(
            _first_nonempty(node_types.get("endpoint"), gsummary.get("endpoints"), gsummary.get("mapped_endpoints"), gsummary.get("endpoints_tested")),
            0,
        )
    if parameters_count == 0:
        parameters_count = _as_int(
            _first_nonempty(node_types.get("parameter"), gsummary.get("mapped_parameters"), gsummary.get("parameters"), gsummary.get("url_parameters")),
            0,
        )

    if cov.get("available") and _as_int((cov_summary.get("endpoints") or {}).get("total"), 0) > 0:
        cov_pct = round(float((cov_summary.get("coverage_pct") or {}).get("endpoints") or 0.0) * 100.0, 1)
        gaps_count = _as_int(cov_summary.get("gap_count"), 0)
    else:
        cov_pct, gaps_from_graph = _estimate_coverage_pct_for_graph(graph, report)
        gaps_count = gaps_from_graph or _as_int((cov_summary.get("gap_count") if cov.get("available") else 0), 0)

    levels = findings_bundle["confidence_levels"]
    precision = state_payload.get("precision") or _compute_precision([])
    phases = state_payload.get("phases") or []
    phase_counts = state_payload.get("phase_counts") or {}
    task_state = state_payload.get("task_state") or {}
    tasks_summary = {
        "total": _as_int(task_state.get("total"), 0),
        "completed": _as_int(task_state.get("completed"), 0),
        "in_progress": _as_int(task_state.get("in_progress"), 0),
        "pending": _as_int(task_state.get("pending"), 0),
        "interrupted": _as_int(task_state.get("interrupted"), 0),
        "recovered": _as_int(task_state.get("recovered"), 0),
        "failed": _as_int(task_state.get("failed"), 0),
        "status_counts": task_state.get("status_counts") or {},
    }
    metrics = {
        "nodes": len(ui["nodes"]),
        "edges": len(ui["edges"]),
        "findings": findings_count,
        "leads": leads_count,
        "endpoints": endpoints_count,
        "parameters": parameters_count,
        "identities": _as_int(_first_nonempty(node_types.get("identity"), gsummary.get("identities")), 0),
        "resources": _as_int(_first_nonempty(node_types.get("resource"), gsummary.get("resources")), 0),
        "responses": _as_int(_first_nonempty(node_types.get("response"), gsummary.get("responses")), 0),
        "goals": _as_int(node_types.get("goal"), 0),
        "intents": _as_int(node_types.get("intent"), 0),
        "facts": _as_int(node_types.get("fact"), 0),
        "verified": _as_int(findings_bundle.get("verified_count"), 0),
        "confirmed": _as_int(levels.get("confirmed"), 0),
        "likely": _as_int(levels.get("likely"), 0),
        "lead": _as_int(levels.get("lead"), 0),
        "confidence_levels": {"confirmed": _as_int(levels.get("confirmed"), 0), "likely": _as_int(levels.get("likely"), 0), "lead": _as_int(levels.get("lead"), 0)},
        "coverage_pct": cov_pct,
        "coverage_percent": cov_pct,
        "coverage_ratio": round(cov_pct / 100.0, 4),
        "gaps": gaps_count,
        "precision": precision,
        "precision_value": precision.get("precision") if precision.get("precision_available") else None,
        "phases": phase_counts,
        "phase_counts": phase_counts,
        "phases_count": len(phases),
        "tasks": tasks_summary,
        "task_state": tasks_summary,
    }
    summary = dict(metrics)
    status = state_payload.get("status") or ("live" if ui["nodes"] else "waiting")
    if status in ("unknown", "") or not status:
        status = "live" if ui["nodes"] else "waiting"
    target = _first_nonempty(target_url, state_payload.get("target"), report.get("target"), "") or ""
    version_out = _first_nonempty(version, state_payload.get("version"), report.get("version"), "") or ""

    def _compact_card(item: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "id": item.get("id"),
            "title": item.get("title"),
            "severity": item.get("severity"),
            "category": item.get("category"),
            "confidence": item.get("confidence"),
            "confidence_level": item.get("confidence_level"),
            "verified": item.get("verified"),
            "summary": _redact_text(str(item.get("summary") or ""), 400),
            "url": item.get("url"),
            "method": item.get("method"),
            "affected_endpoints": (item.get("affected_endpoints") or [])[:4],
            "created_at": item.get("created_at"),
            "updated_at": item.get("updated_at"),
        }

    recent_findings = [_compact_card(f) for f in findings[:5]]
    recent_leads = [_compact_card(l) for l in leads[:5]]
    coverage_brief = {
        "available": bool(cov.get("available")),
        "coverage_pct": cov_pct,
        "coverage_pct_percent": cov_summary.get("coverage_pct_percent") if cov.get("available") else {},
        "endpoints": cov_summary.get("endpoints") if cov.get("available") else {"total": endpoints_count, "executed": 0, "verified": 0},
        "parameters": cov_summary.get("parameters") if cov.get("available") else {"total": parameters_count, "tested": 0, "verified": 0},
        "headers": cov_summary.get("headers") if cov.get("available") else {},
        "cookies": cov_summary.get("cookies") if cov.get("available") else {},
        "gaps": gaps_count,
        "gap_types": cov_summary.get("gap_types") if cov.get("available") else {},
        "complete": bool(cov_summary.get("complete")) if cov.get("available") else False,
        "updated_at": cov_summary.get("updated_at") if cov.get("available") else "",
    }
    artifacts_brief = {
        name: {
            "exists": bool(meta.get("exists")),
            "valid": bool(meta.get("valid")),
            "source": meta.get("source", ""),
            "kind": meta.get("kind", ""),
        }
        for name, meta in (state_payload.get("artifacts") or {}).items()
    }
    return {
        "target": _redact_text(str(target), 500),
        "version": _redact_text(str(version_out), 60),
        "status": _redact_text(str(status), 60),
        "revision": _as_int(revision, 0),
        "generated_at": _redact_text(str(generated_at or ""), 80),
        "live": bool(live),
        "started_at": _redact_text(str(started_at or ""), 80),
        "summary": summary,
        "metrics": metrics,
        "counts": {
            "nodes": metrics["nodes"],
            "edges": metrics["edges"],
            "findings": metrics["findings"],
            "leads": metrics["leads"],
            "endpoints": metrics["endpoints"],
            "parameters": metrics["parameters"],
            "identities": metrics["identities"],
            "resources": metrics["resources"],
            "responses": metrics["responses"],
        },
        "confidence_levels": metrics["confidence_levels"],
        "precision": precision,
        "phases": phases,
        "phase_counts": phase_counts,
        "tasks": tasks_summary,
        "task_state": tasks_summary,
        "coverage": coverage_brief,
        "recent_findings": recent_findings,
        "recent_leads": recent_leads,
        "artifacts": artifacts_brief,
        "finding": {
            "goal": state_payload.get("report", {}).get("goal", ""),
            "closed_reason": state_payload.get("report", {}).get("closed_reason", ""),
            "elapsed_seconds": state_payload.get("report", {}).get("elapsed_seconds"),
        },
        "state_status": {
            "testability": state_payload.get("testability", {}).get("counts") or {},
            "novelty_entries": state_payload.get("novelty", {}).get("entries", 0),
            "artifacts_present": sum(1 for a in artifacts_brief.values() if a.get("valid")),
        },
    }


def _build_findings_payload(reader: "_WorkspaceReader", graph: Dict[str, Any], *, revision: int, generated_at: str, target_url: str, version: str) -> Dict[str, Any]:
    bundle = _load_findings_and_leads(reader, graph)
    findings = bundle["findings"]
    leads = bundle["leads"]
    return {
        "findings": findings,
        "leads": leads,
        "count": len(findings),
        "leads_count": len(leads),
        "total": len(findings) + len(leads),
        "confidence_levels": bundle["confidence_levels"],
        "severity_counts": bundle["severity_counts"],
        "verified_count": bundle["verified_count"],
        "target": _redact_text(str(target_url or ""), 500),
        "version": _redact_text(str(version or ""), 60),
        "revision": _as_int(revision, 0),
        "generated_at": _redact_text(str(generated_at or ""), 80),
    }


def _build_coverage_payload(
    reader: "_WorkspaceReader",
    graph: Dict[str, Any],
    *,
    findings_bundle: Optional[Dict[str, Any]] = None,
    target_url: str = "",
    version: str = "",
    generated_at: str = "",
    revision: int = 0,
) -> Dict[str, Any]:
    ui = graph_ui_payload(graph, target_url=target_url, version=version, generated_at=generated_at, live=True, revision=revision)
    if findings_bundle is None:
        findings_bundle = _load_findings_and_leads(reader, graph)
    node_types: Dict[str, int] = {}
    for node in ui["nodes"]:
        t = str(node.get("kind") or node.get("type") or "node")
        node_types[t] = node_types.get(t, 0) + 1
    edge_types: Dict[str, int] = {}
    for edge in ui["edges"]:
        t = str(edge.get("type") or "edge")
        edge_types[t] = edge_types.get(t, 0) + 1
    cov_doc, cov_meta = reader.select_artifact("coverage_ledger")
    cov = _coverage_from_ledger(cov_doc, meta=cov_meta)
    summary = cov["summary"]
    pct_percent = summary.get("coverage_pct_percent") or {"endpoints": 0.0, "parameters": 0.0, "headers": 0.0, "cookies": 0.0}
    counts = {
        "nodes": len(ui["nodes"]),
        "edges": len(ui["edges"]),
        "findings": len(findings_bundle["findings"]),
        "leads": len(findings_bundle["leads"]),
        "endpoints": node_types.get("endpoint", 0),
        "parameters": node_types.get("parameter", 0),
        "identities": node_types.get("identity", 0),
        "resources": node_types.get("resource", 0),
        "responses": node_types.get("response", 0),
        "goals": node_types.get("goal", 0),
        "intents": node_types.get("intent", 0),
        "facts": node_types.get("fact", 0),
    }
    levels = findings_bundle["confidence_levels"]
    evidence = {
        "total_findings": len(findings_bundle["findings"]),
        "total_leads": len(findings_bundle["leads"]),
        "verified_findings": findings_bundle["verified_count"],
        "confidence_levels": levels,
        "confirmed": levels.get("confirmed", 0),
        "likely": levels.get("likely", 0),
        "lead": levels.get("lead", 0),
    }
    coverage_ledger_public = {
        "available": bool(cov.get("available")),
        "source": cov.get("source") or "",
        "kind": cov.get("kind") or "",
        "schema_version": cov.get("schema_version"),
        "updated_at": cov.get("updated_at") or "",
        "summary": summary,
    }
    return {
        "counts": counts,
        "node_types": node_types,
        "edge_types": edge_types,
        "summary": ui.get("summary") or {},
        "target": _redact_text(str(target_url or summary.get("target") or ""), 500),
        "version": _redact_text(str(version or ""), 60),
        "generated_at": _redact_text(str(generated_at or ""), 80),
        "revision": _as_int(revision, 0),
        "coverage_pct": pct_percent.get("endpoints", 0.0),
        "endpoint_coverage_pct": pct_percent.get("endpoints", 0.0),
        "parameter_coverage_pct": pct_percent.get("parameters", 0.0),
        "header_coverage_pct": pct_percent.get("headers", 0.0),
        "cookie_coverage_pct": pct_percent.get("cookies", 0.0),
        "coverage_pct_by_kind": dict(pct_percent),
        "coverage_ledger": coverage_ledger_public,
        "coverage": {
            "available": bool(cov.get("available")),
            "pct": pct_percent.get("endpoints", 0.0),
            "endpoints": summary.get("endpoints") or {},
            "parameters": summary.get("parameters") or {},
            "headers": summary.get("headers") or {},
            "cookies": summary.get("cookies") or {},
            "categories": summary.get("categories") or {},
            "auth_contexts": summary.get("auth_contexts") or {},
            "tasks": summary.get("tasks") or {},
            "coverage_pct": summary.get("coverage_pct") or {},
            "coverage_pct_percent": dict(pct_percent),
            "completion": cov.get("completion") or {},
            "complete": bool(summary.get("complete")),
            "gap_count": cov.get("gap_count", 0),
            "gap_types": cov.get("gap_types") or {},
            "updated_at": summary.get("updated_at") or "",
        },
        "gaps": cov.get("gaps") or [],
        "gap_queue": cov.get("gaps") or [],
        "gap_count": cov.get("gap_count", 0),
        "gap_types": cov.get("gap_types") or {},
        "endpoints": cov.get("endpoints") or [],
        "parameters": cov.get("parameters") or [],
        "headers": cov.get("headers") or [],
        "cookies": cov.get("cookies") or [],
        "categories": cov.get("categories") or [],
        "auth_contexts": cov.get("auth_contexts") or {},
        "tasks": cov.get("tasks") or [],
        "required_test_classes": cov.get("required_test_classes") or [],
        "recent_history": cov.get("recent_history") or [],
        "completion": cov.get("completion") or {},
        "evidence": evidence,
        "confidence_levels": levels,
    }


def _build_artifact_payload(reader: "_WorkspaceReader", name: str) -> Tuple[Optional[Dict[str, Any]], Optional[str], int]:
    key = str(name or "").strip()
    if not key or key not in ARTIFACT_ALLOWLIST:
        return None, "artifact not allowed", 400
    rel = ARTIFACT_ALLOWLIST[key]
    if key in STATE_ARTIFACTS:
        doc, meta = reader.select_artifact(key)
        source = meta.get("source") or rel
    else:
        doc, meta = reader.read(rel)
        source = rel
    if not meta.get("exists") or not meta.get("valid"):
        return None, "artifact not found", 404
    safe_doc = _sanitize(doc, max_str=1500, max_items=60, max_depth=5)
    return {"name": key, "artifact": source, "data": safe_doc}, None, 200


def _search_match(query: str, fields: Iterable[Any]) -> int:
    """Return match score (0 exact, 1 prefix, 2 contains) or -1 for no match."""
    q = query.casefold()
    if not q:
        return -1
    best = -1
    for field in fields:
        if field in (None, ""):
            continue
        if isinstance(field, (list, tuple, set)):
            parts = [str(x) for x in field]
        elif isinstance(field, dict):
            parts = [str(v) for v in field.values() if isinstance(v, (str, int, float, bool))]
        else:
            parts = [str(field)]
        for part in parts:
            txt = part.casefold()
            if not txt:
                continue
            if txt == q:
                return 0
            if txt.startswith(q):
                best = 1 if best == -1 or best > 1 else best
            elif q in txt:
                best = 2 if best == -1 else best
    return best


def _build_search_payload(
    reader: "_WorkspaceReader",
    graph: Dict[str, Any],
    events: List[Dict[str, Any]],
    *,
    query: str,
    limit: int = 20,
) -> Dict[str, Any]:
    q = _redact_text(str(query or "").strip(), 120)
    try:
        limit_i = max(1, min(100, int(limit)))
    except Exception:
        limit_i = 20
    counts = {"nodes": 0, "findings": 0, "leads": 0, "endpoints": 0, "parameters": 0, "activity": 0}
    if not q:
        return {"query": q, "limit": limit_i, "total": 0, "counts": counts, "results": []}
    scored: List[Tuple[int, int, Dict[str, Any]]] = []

    def _add(kind_order: int, score: int, result: Dict[str, Any], bucket: str) -> None:
        counts[bucket] = counts.get(bucket, 0) + 1
        scored.append((score, kind_order, result))

    # Nodes
    for nid, raw in _iter_raw_nodes(graph):
        node = _normalize_ui_node(nid, raw)
        score = _search_match(
            q,
            [node["id"], node["label"], node.get("summary"), node["type"], node["kind"],
             node["risk_tags"], node["extra"], node.get("fact"), node.get("intent"), node.get("parameters")],
        )
        if score >= 0:
            sub = _clean_ui_text(node.get("summary") or f"{node['type']} · {node['id']}", 180)
            _add(
                1, score,
                {
                    "kind": "node",
                    "type": node["type"],
                    "id": node["id"],
                    "node_id": node["id"],
                    "title": node["label"],
                    "subtitle": sub,
                    "summary": node.get("summary") or "",
                    "view": "graph",
                },
                "nodes",
            )

    # Findings & leads
    bundle = _load_findings_and_leads(reader, graph)
    for item in bundle["findings"]:
        score = _search_match(
            q,
            [item.get("id"), item.get("title"), item.get("category"), item.get("severity"),
             item.get("summary"), item.get("evidence"), item.get("affected_endpoints"),
             item.get("url"), item.get("method"), item.get("confidence_level")],
        )
        if score >= 0:
            _add(
                0, score,
                {
                    "kind": "finding",
                    "type": "finding",
                    "id": item.get("id"),
                    "finding_id": item.get("id"),
                    "item_type": "finding",
                    "title": item.get("title"),
                    "subtitle": " · ".join(x for x in [item.get("severity"), item.get("category"), item.get("confidence_level")] if x),
                    "severity": item.get("severity"),
                    "confidence_level": item.get("confidence_level"),
                    "verified": item.get("verified"),
                    "view": "findings",
                },
                "findings",
            )
    for item in bundle["leads"]:
        score = _search_match(
            q,
            [item.get("id"), item.get("title"), item.get("category"), item.get("severity"),
             item.get("summary"), item.get("evidence"), item.get("affected_endpoints"),
             item.get("url"), item.get("method")],
        )
        if score >= 0:
            _add(
                0, score,
                {
                    "kind": "lead",
                    "type": "lead",
                    "id": item.get("id"),
                    "finding_id": item.get("id"),
                    "item_type": "lead",
                    "title": item.get("title"),
                    "subtitle": " · ".join(x for x in ["lead", item.get("severity"), item.get("category")] if x),
                    "severity": item.get("severity"),
                    "confidence_level": item.get("confidence_level") or "lead",
                    "verified": item.get("verified"),
                    "view": "findings",
                },
                "leads",
            )

    # Endpoints & parameters from coverage ledger + graph nodes
    cov_doc, cov_meta = reader.select_artifact("coverage_ledger")
    cov = _coverage_from_ledger(cov_doc, meta=cov_meta)
    endpoint_seen = set()
    for ep in cov.get("endpoints") or []:
        key = ep.get("key") or ep.get("url")
        if not key:
            continue
        endpoint_seen.add(key)
        score = _search_match(q, [ep.get("key"), ep.get("url"), ep.get("path"), ep.get("method"), ep.get("execution_status"), ep.get("verification_status"), ep.get("tags"), ep.get("sources")])
        if score >= 0:
            _add(
                2, score,
                {
                    "kind": "endpoint",
                    "type": "endpoint",
                    "id": ep.get("key") or ep.get("url"),
                    "title": f"{ep.get('method') or 'GET'} {ep.get('path') or ep.get('url')}",
                    "subtitle": ep.get("url") or ep.get("key"),
                    "view": "coverage",
                },
                "endpoints",
            )
    for nid, raw in _iter_raw_nodes(graph):
        node = _normalize_ui_node(nid, raw)
        if node["type"].lower() != "endpoint" or node["id"] in endpoint_seen:
            continue
        score = _search_match(q, [node["id"], node["label"], node["extra"]])
        if score >= 0:
            _add(
                2, score,
                {
                    "kind": "endpoint",
                    "type": "endpoint",
                    "id": node["id"],
                    "node_id": node["id"],
                    "title": node["label"],
                    "subtitle": node["extra"].get("method") and f"{node['extra'].get('method')} {node['label']}" or node["id"],
                    "view": "graph",
                },
                "endpoints",
            )
    for p in cov.get("parameters") or []:
        score = _search_match(q, [p.get("key"), p.get("name"), p.get("location"), p.get("endpoint"), p.get("endpoint_key"), p.get("url"), p.get("method"), p.get("tags")])
        if score >= 0:
            _add(
                3, score,
                {
                    "kind": "parameter",
                    "type": "parameter",
                    "id": p.get("key") or p.get("name"),
                    "title": f"{p.get('location') or 'query'}:{p.get('name') or p.get('key')}",
                    "subtitle": p.get("url") or p.get("endpoint") or p.get("endpoint_key") or "",
                    "view": "coverage",
                },
                "parameters",
            )
    for nid, raw in _iter_raw_nodes(graph):
        node = _normalize_ui_node(nid, raw)
        if node["type"].lower() != "parameter":
            continue
        score = _search_match(q, [node["id"], node["label"], node.get("summary"), node["extra"], node.get("parameters")])
        if score >= 0:
            _add(
                3, score,
                {
                    "kind": "parameter",
                    "type": "parameter",
                    "id": node["id"],
                    "node_id": node["id"],
                    "title": node["label"],
                    "subtitle": _clean_ui_text(node.get("summary") or node["id"], 180),
                    "summary": node.get("summary") or "",
                    "view": "graph",
                },
                "parameters",
            )

    # Activity events (newest first already from caller)
    for ev in list(events)[:200]:
        if not isinstance(ev, dict):
            continue
        score = _search_match(q, [ev.get("message"), ev.get("kind")])
        if score >= 0:
            _add(
                4, score,
                {
                    "kind": "activity",
                    "type": "activity",
                    "id": ev.get("id"),
                    "title": _redact_text(str(ev.get("message") or ""), 300),
                    "subtitle": f"{ev.get('kind') or 'info'} · {ev.get('time') or ''}",
                    "view": "activity",
                },
                "activity",
            )

    scored.sort(key=lambda x: (x[0], x[1], str((x[2] or {}).get("title") or "").lower()))
    results = [item for _score, _order, item in scored[:limit_i]]
    counts["all"] = sum(counts.values())
    return {
        "query": q,
        "limit": limit_i,
        "total": len(scored),
        "counts": counts,
        "results": results,
    }


# ---------------------------------------------------------------------------
# HTML app shell (embedded; generated from template + injected initial data)
# ---------------------------------------------------------------------------
UI_CSS = r"""
:root,
html[data-theme="dark"] {
  color-scheme: dark;
  --bg: #000000;
  --bg-grid: rgba(255, 255, 255, .04);
  --panel: #0d0d10;
  --panel-2: #141418;
  --panel-3: #1c1c22;
  --ink: #f5f5f7;
  --ink-2: #d0d0d8;
  --muted: #9a9aa8;
  --line: #24242b;
  --line-strong: #3a3a45;
  --accent: #7aa7ff;
  --accent-strong: #a8c5ff;
  --accent-soft: #121e33;
  --accent-ink: #081224;
  --warn: #f2c14e;
  --warn-soft: #33270f;
  --danger: #ff8f8f;
  --danger-soft: #3a1b1b;
  --high: #ffad7a;
  --high-soft: #38220f;
  --medium: #f4d06f;
  --medium-soft: #332a10;
  --low: #8fc7ff;
  --low-soft: #112536;
  --ok: #6ee7a0;
  --ok-soft: #102b1d;
  --info: #9cc4ff;
  --info-soft: #13253f;
  --purple: #c9b8ff;
  --purple-soft: #241f3f;
  --shadow: 0 1px 2px rgba(0, 0, 0, .5), 0 12px 32px rgba(0, 0, 0, .35);
  --shadow-sm: 0 1px 2px rgba(0, 0, 0, .4);
  --radius: 12px;
  --radius-sm: 8px;
  --sans: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
  --topbar-h: 56px;
  --rail-w: 212px;
}
html[data-theme="light"] {
  color-scheme: light;
  --bg: #ffffff;
  --bg-grid: rgba(15, 23, 42, .05);
  --panel: #ffffff;
  --panel-2: #f6f7f9;
  --panel-3: #edf0f4;
  --ink: #111318;
  --ink-2: #30343d;
  --muted: #5e6573;
  --line: #e3e6ec;
  --line-strong: #c9cfd9;
  --accent: #1f5fd1;
  --accent-strong: #1647a3;
  --accent-soft: #edf3ff;
  --accent-ink: #ffffff;
  --warn: #8a5a00;
  --warn-soft: #fff4d6;
  --danger: #b42318;
  --danger-soft: #fdeceb;
  --high: #b54708;
  --high-soft: #fff0df;
  --medium: #8a6500;
  --medium-soft: #fff6d5;
  --low: #125e7a;
  --low-soft: #e6f4fa;
  --ok: #146c43;
  --ok-soft: #e6f5ec;
  --info: #1d5fa3;
  --info-soft: #e9f2fc;
  --purple: #5b3fd6;
  --purple-soft: #f0ecff;
  --shadow: 0 1px 2px rgba(15, 23, 42, .06), 0 8px 24px rgba(15, 23, 42, .06);
  --shadow-sm: 0 1px 2px rgba(15, 23, 42, .06);
}
@media (prefers-color-scheme: light) {
  html[data-theme="auto"] {
    color-scheme: light;
    --bg: #ffffff;
    --bg-grid: rgba(15, 23, 42, .05);
    --panel: #ffffff;
    --panel-2: #f6f7f9;
    --panel-3: #edf0f4;
    --ink: #111318;
    --ink-2: #30343d;
    --muted: #5e6573;
    --line: #e3e6ec;
    --line-strong: #c9cfd9;
    --accent: #1f5fd1;
    --accent-strong: #1647a3;
    --accent-soft: #edf3ff;
    --accent-ink: #ffffff;
    --warn: #8a5a00;
    --warn-soft: #fff4d6;
    --danger: #b42318;
    --danger-soft: #fdeceb;
    --high: #b54708;
    --high-soft: #fff0df;
    --medium: #8a6500;
    --medium-soft: #fff6d5;
    --low: #125e7a;
    --low-soft: #e6f4fa;
    --ok: #146c43;
    --ok-soft: #e6f5ec;
    --info: #1d5fa3;
    --info-soft: #e9f2fc;
    --purple: #5b3fd6;
    --purple-soft: #f0ecff;
    --shadow: 0 1px 2px rgba(15, 23, 42, .06), 0 8px 24px rgba(15, 23, 42, .06);
    --shadow-sm: 0 1px 2px rgba(15, 23, 42, .06);
  }
}
* { box-sizing: border-box; }
html, body { height: 100%; }
body {
  margin: 0;
  font-family: var(--sans);
  font-size: 14px;
  line-height: 1.5;
  color: var(--ink);
  background: var(--bg);
  overflow: hidden;
  -webkit-font-smoothing: antialiased;
  -moz-osx-font-smoothing: grayscale;
}
button, input, select, textarea { font: inherit; color: inherit; }
button { cursor: pointer; }
h1, h2, h3, h4, p { margin: 0; }
a { color: var(--accent); }
code, pre, .mono { font-family: var(--mono); }
::selection { background: color-mix(in srgb, var(--accent) 28%, transparent); }
.skip-link {
  position: fixed; left: 12px; top: -60px; z-index: 200; padding: 9px 14px;
  background: var(--accent); color: var(--accent-ink); border-radius: 9px; font-weight: 650;
  transition: top .15s;
}
.skip-link:focus { top: 10px; }
.sr-only {
  position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px;
  overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0;
}
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }

/* ---------- Top bar ---------- */
.topbar {
  height: var(--topbar-h);
  width: 100%;
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 0 16px;
  background: var(--panel);
  border-bottom: 1px solid var(--line);
  position: relative;
  z-index: 40;
}
.brand { display: flex; align-items: center; gap: 10px; flex: none; }
.brand-mark {
  width: 32px; height: 32px; border-radius: 9px; display: grid; place-items: center;
  background: var(--accent); color: var(--accent-ink); font-weight: 800; font-size: 16px; letter-spacing: -.02em;
}
.brand-copy { display: flex; flex-direction: column; line-height: 1.12; }
.brand-copy strong { font-size: 15px; letter-spacing: .04em; }
.brand-copy span { font-size: 10.5px; color: var(--muted); letter-spacing: .02em; }
.target-chip {
  flex: 0 1 330px; min-width: 0; display: flex; align-items: center; gap: 8px;
  background: var(--panel-2); border: 1px solid var(--line); border-radius: 999px;
  padding: 6px 12px; font-size: 12px; color: var(--muted); white-space: nowrap; overflow: hidden;
}
.target-chip span:last-child { overflow: hidden; text-overflow: ellipsis; }
.target-dot { width: 7px; height: 7px; border-radius: 50%; background: var(--accent); flex: none; }
.top-search { position: relative; flex: 1 1 260px; max-width: 560px; min-width: 140px; }
.top-search .search-icon { position: absolute; left: 11px; top: 50%; transform: translateY(-50%); color: var(--muted); pointer-events: none; display: flex; }
#global-search {
  width: 100%; padding: 8px 44px 8px 34px; border: 1px solid var(--line); border-radius: 10px;
  background: var(--panel-2); font-size: 12.5px; outline: none;
}
#global-search:focus { border-color: var(--accent); box-shadow: 0 0 0 3px color-mix(in srgb, var(--accent) 17%, transparent); }
.top-search kbd {
  position: absolute; right: 9px; top: 50%; transform: translateY(-50%);
  font-family: var(--mono); font-size: 10.5px; color: var(--muted); border: 1px solid var(--line);
  border-radius: 5px; padding: 1px 6px; background: var(--panel);
}
.search-dropdown {
  position: absolute; left: 0; right: 0; top: calc(100% + 8px); z-index: 80;
  background: var(--panel); border: 1px solid var(--line); border-radius: 12px;
  box-shadow: var(--shadow); padding: 6px; max-height: min(70vh, 460px); overflow: auto;
}
.search-result {
  width: 100%; display: flex; align-items: flex-start; gap: 10px; padding: 8px 9px; border: 0;
  background: transparent; border-radius: 8px; text-align: left;
}
.search-result:hover, .search-result:focus-visible { background: var(--panel-2); }
.search-result .sr-title { font-weight: 650; font-size: 12.5px; display: block; word-break: break-word; }
.search-result .sr-sub { font-size: 11px; color: var(--muted); display: block; word-break: break-word; }
.search-empty { padding: 12px; color: var(--muted); font-size: 12px; }
.topbar-actions { margin-left: auto; display: flex; align-items: center; gap: 7px; flex: none; }
.icon-btn {
  width: 34px; height: 34px; border-radius: 9px; border: 1px solid var(--line);
  background: var(--panel-2); display: inline-grid; place-items: center; color: var(--ink-2);
  transition: background .12s, border-color .12s;
}
.icon-btn:hover { background: var(--panel-3); border-color: var(--line-strong); }
.icon-btn svg { width: 16px; height: 16px; }
.theme-toggle {
  display: inline-flex; align-items: center; gap: 6px; height: 34px; padding: 0 10px;
  border-radius: 9px; border: 1px solid var(--line); background: var(--panel-2);
  color: var(--ink-2); font-size: 11.5px; font-weight: 650; white-space: nowrap;
  transition: background .12s, border-color .12s, color .12s;
}
.theme-toggle:hover { background: var(--panel-3); border-color: var(--line-strong); color: var(--ink); }
.theme-toggle svg { width: 15px; height: 15px; flex: none; }
html[data-theme="dark"] .theme-toggle .icon-moon,
html:not([data-theme="dark"]) .theme-toggle .icon-sun { display: none; }
html[data-theme="dark"] .theme-toggle .icon-sun { display: block; }
html[data-theme="light"] .theme-toggle .icon-moon { display: block; }
.menu-btn { display: none; }
.conn-badge {
  display: inline-flex; align-items: center; gap: 7px; padding: 6px 11px; border-radius: 999px;
  font-size: 11.5px; font-weight: 700; border: 1px solid var(--line); background: var(--panel-2); color: var(--muted);
  white-space: nowrap;
}
.conn-dot { width: 7px; height: 7px; border-radius: 50%; background: var(--muted); }
.conn-badge[data-state="live"] { color: var(--ok); border-color: color-mix(in srgb, var(--ok) 40%, var(--line)); background: var(--ok-soft); }
.conn-badge[data-state="live"] .conn-dot { background: var(--ok); animation: pulse 1.6s ease-in-out infinite; }
.conn-badge[data-state="connecting"], .conn-badge[data-state="reconnecting"], .conn-badge[data-state="polling"] { color: var(--warn); background: var(--warn-soft); border-color: color-mix(in srgb, var(--warn) 35%, var(--line)); }
.conn-badge[data-state="connecting"] .conn-dot, .conn-badge[data-state="reconnecting"] .conn-dot, .conn-badge[data-state="polling"] .conn-dot { background: var(--warn); animation: pulse 1.2s ease-in-out infinite; }
.conn-badge[data-state="snapshot"], .conn-badge[data-state="offline"] { color: var(--muted); }
@keyframes pulse { 50% { opacity: .35; } }

/* ---------- Shell ---------- */
.shell {
  height: calc(100% - var(--topbar-h));
  display: grid;
  grid-template-columns: var(--rail-w) minmax(0, 1fr);
  min-height: 0;
}
.sidebar {
  background: var(--panel);
  border-right: 1px solid var(--line);
  padding: 14px 12px 12px;
  display: flex;
  flex-direction: column;
  gap: 14px;
  overflow: auto;
  min-height: 0;
}
.nav-list { display: flex; flex-direction: column; gap: 3px; }
.nav-item {
  width: 100%; display: flex; align-items: center; gap: 10px; padding: 9px 10px;
  background: transparent; border: 1px solid transparent; border-radius: 10px;
  color: var(--ink-2); font-size: 13px; font-weight: 600; text-align: left;
  transition: background .12s, color .12s, border-color .12s;
}
.nav-item svg { width: 17px; height: 17px; flex: none; opacity: .85; }
.nav-item:hover { background: var(--panel-2); }
.nav-item.active { background: var(--accent-soft); color: var(--accent-strong); border-color: color-mix(in srgb, var(--accent) 28%, transparent); }
.nav-item .nav-label { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.nav-item .nav-count {
  font-size: 10.5px; font-variant-numeric: tabular-nums; color: var(--muted);
  background: var(--panel-2); border: 1px solid var(--line); border-radius: 999px; padding: 1px 6px;
}
.nav-item.active .nav-count { background: var(--panel); }
.side-card {
  background: var(--panel-2); border: 1px solid var(--line); border-radius: 11px;
  padding: 10px 11px; font-size: 11.5px; color: var(--muted); line-height: 1.5;
}
.side-card strong { color: var(--ink); display: block; margin-bottom: 3px; font-size: 11.5px; }
.side-stats { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; margin-top: 8px; }
.side-stat { background: var(--panel); border: 1px solid var(--line); border-radius: 8px; padding: 6px 8px; }
.side-stat b { display: block; color: var(--ink); font-size: 14px; font-variant-numeric: tabular-nums; }
.side-stat span { font-size: 10.5px; color: var(--muted); }
.sidebar-foot { margin-top: auto; display: flex; flex-direction: column; gap: 8px; }
.side-links { display: flex; align-items: center; justify-content: space-between; gap: 8px; font-size: 11px; color: var(--muted); padding: 0 2px; }
.link-btn {
  background: none; border: 0; padding: 0; color: var(--accent); font-weight: 650; font-size: 12px;
}
.link-btn:hover { text-decoration: underline; }
.sidebar-backdrop { display: none; }

/* ---------- Main / views ---------- */
#main {
  min-width: 0; min-height: 0; overflow: hidden; position: relative;
  background: var(--bg);
}
.view { display: none; height: 100%; overflow: auto; padding: 18px 22px 26px; }
.view.active { display: block; }
#view-graph { padding: 14px 18px 16px; }
#view-graph.active { display: grid; grid-template-rows: auto auto minmax(0, 1fr); gap: 10px; overflow: hidden; }
.view-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 16px; flex-wrap: wrap; margin-bottom: 16px; }
.view-head.compact { margin-bottom: 10px; align-items: center; }
.eyebrow { font-size: 10.5px; text-transform: uppercase; letter-spacing: .11em; font-weight: 750; color: var(--accent); margin-bottom: 3px; }
.view-head h1 { font-size: 22px; letter-spacing: -.02em; line-height: 1.18; }
.view-head .sub { color: var(--muted); font-size: 12.5px; margin-top: 4px; max-width: 820px; }
.head-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.btn {
  display: inline-flex; align-items: center; gap: 7px; padding: 7px 12px; border-radius: 8px;
  border: 1px solid var(--line); background: var(--panel); color: var(--ink-2);
  font-size: 12px; font-weight: 650; box-shadow: none;
  transition: border-color .12s, background .12s, color .12s;
}
.btn:hover { border-color: var(--line-strong); background: var(--panel-2); }
.btn.primary { background: var(--accent); border-color: var(--accent); color: var(--accent-ink); }
.btn.primary:hover { background: var(--accent-strong); border-color: var(--accent-strong); }
.btn.ghost { box-shadow: none; background: transparent; }
.btn.sm { padding: 5px 9px; font-size: 11.5px; }
.btn svg { width: 14px; height: 14px; }
.pill {
  display: inline-flex; align-items: center; gap: 6px; padding: 4px 9px; border-radius: 999px;
  border: 1px solid var(--line); background: var(--panel-2); color: var(--muted);
  font-size: 11px; font-weight: 650; white-space: nowrap;
}
.card {
  background: var(--panel);
  border: 1px solid var(--line);
  border-radius: var(--radius);
  box-shadow: none;
  padding: 16px;
  min-width: 0;
}
.card-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 10px; margin-bottom: 12px; flex-wrap: wrap; }
.card-head h2 { font-size: 14px; letter-spacing: -.01em; }
.card-sub { color: var(--muted); font-size: 11.5px; margin-top: 2px; }
.stack { display: flex; flex-direction: column; gap: 14px; min-width: 0; }

/* ---------- Badges / chips / generic ---------- */
.badge {
  display: inline-flex; align-items: center; gap: 5px; padding: 2px 8px; border-radius: 999px;
  font-size: 10.5px; font-weight: 750; letter-spacing: .02em; border: 1px solid transparent;
  white-space: nowrap; text-transform: capitalize;
}
.badge.sev-critical { color: #fff; background: #9f1239; }
.badge.sev-high { color: var(--high); background: var(--high-soft); border-color: color-mix(in srgb, var(--high) 30%, transparent); }
.badge.sev-medium { color: var(--medium); background: var(--medium-soft); border-color: color-mix(in srgb, var(--medium) 30%, transparent); }
.badge.sev-low { color: var(--low); background: var(--low-soft); border-color: color-mix(in srgb, var(--low) 30%, transparent); }
.badge.sev-info { color: var(--muted); background: var(--panel-2); border-color: var(--line); }
.badge.conf-confirmed { color: var(--ok); background: var(--ok-soft); border-color: color-mix(in srgb, var(--ok) 30%, transparent); }
.badge.conf-likely { color: var(--warn); background: var(--warn-soft); border-color: color-mix(in srgb, var(--warn) 30%, transparent); }
.badge.conf-lead { color: var(--info); background: var(--info-soft); border-color: color-mix(in srgb, var(--info) 30%, transparent); }
.badge.kind { color: var(--ink-2); background: var(--panel-2); border-color: var(--line); }
.badge.ok { color: var(--ok); background: var(--ok-soft); }
.badge.warn { color: var(--warn); background: var(--warn-soft); }
.badge.danger { color: var(--danger); background: var(--danger-soft); }
.badge.accent { color: var(--accent-strong); background: var(--accent-soft); }
.badge.muted { color: var(--muted); background: var(--panel-2); border-color: var(--line); }
.badge.sm { font-size: 10px; padding: 1px 6px; }
.chip-row { display: flex; flex-wrap: wrap; gap: 6px; }
.mono { font-family: var(--mono); font-size: 11.5px; }
.muted { color: var(--muted); }
.dim { opacity: .68; }
.empty-state {
  display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 8px;
  text-align: center; padding: 26px 18px; color: var(--muted); min-height: 150px;
}
.empty-state .empty-icon {
  width: 40px; height: 40px; border-radius: 12px; display: grid; place-items: center;
  background: var(--panel-2); border: 1px solid var(--line); color: var(--muted);
}
.empty-state .empty-icon svg { width: 20px; height: 20px; }
.empty-state h3 { font-size: 13.5px; color: var(--ink); font-weight: 700; }
.empty-state p { font-size: 12px; max-width: 380px; }
.empty-state .btn { margin-top: 4px; }
.bar { height: 7px; border-radius: 999px; background: var(--panel-3); overflow: hidden; border: 1px solid var(--line); }
.bar > span { display: block; height: 100%; border-radius: 999px; background: var(--accent); min-width: 2px; transition: width .25s; }
.bar.warn > span { background: var(--warn); }
.bar.danger > span { background: var(--danger); }
.bar.ok > span { background: var(--ok); }
.progress-row { display: grid; grid-template-columns: minmax(90px, 1fr) auto; gap: 6px 10px; align-items: center; font-size: 12px; }
.progress-row .bar { grid-column: 1 / -1; }
.kv-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 8px; }
.kv { background: var(--panel-2); border: 1px solid var(--line); border-radius: 9px; padding: 8px 10px; min-width: 0; }
.kv .k { font-size: 10.5px; color: var(--muted); text-transform: uppercase; letter-spacing: .06em; font-weight: 700; }
.kv .v { font-size: 12.5px; margin-top: 2px; word-break: break-word; font-weight: 600; }
.kv .v.big { font-size: 18px; font-variant-numeric: tabular-nums; letter-spacing: -.02em; }
.kv.attn { border-left: 3px solid var(--accent); grid-column: span 2; }

/* ---------- Overview ---------- */
.kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(118px, 1fr)); gap: 9px; margin-bottom: 14px; }
.kpi {
  display: flex; flex-direction: column; gap: 4px; text-align: left; width: 100%;
  background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius); padding: 12px 13px;
  box-shadow: none; position: relative; overflow: hidden;
  transition: border-color .12s, background .12s;
}
button.kpi:hover { border-color: var(--line-strong); background: var(--panel-2); }
.kpi .kpi-label { font-size: 10.5px; text-transform: uppercase; letter-spacing: .08em; color: var(--muted); font-weight: 750; }
.kpi .kpi-value { font-size: 23px; font-weight: 780; letter-spacing: -.03em; font-variant-numeric: tabular-nums; line-height: 1.1; }
.kpi .kpi-sub { font-size: 11px; color: var(--muted); min-height: 30px; }
.kpi .bar { margin-top: 2px; }
.overview-grid { display: grid; grid-template-columns: minmax(0, 1.55fr) minmax(0, 1fr); gap: 14px; margin-bottom: 14px; align-items: start; }
.overview-col { display: flex; flex-direction: column; gap: 14px; min-width: 0; }
.col-span-7 { grid-column: span 7; }
.col-span-5 { grid-column: span 5; }
.col-span-12 { grid-column: span 12; }
.onboarding {
  background: var(--panel);
  border: 1px solid var(--line);
  border-radius: var(--radius); padding: 16px 17px; margin-bottom: 14px;
  display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 2fr); gap: 16px; align-items: start;
}
.onboarding h2 { font-size: 16px; margin-bottom: 5px; }
.onboarding p { color: var(--muted); font-size: 12.5px; max-width: 520px; }
.onboarding-steps { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 9px; }
.onboarding-step { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 10px 11px; font-size: 12px; color: var(--muted); }
.onboarding-step strong { display: flex; align-items: center; gap: 7px; color: var(--ink); font-size: 12px; margin-bottom: 3px; }
.step-num { width: 19px; height: 19px; border-radius: 6px; background: var(--accent-soft); color: var(--accent-strong); display: inline-grid; place-items: center; font-size: 10.5px; font-weight: 800; flex: none; }
.recent-list { display: flex; flex-direction: column; gap: 7px; }
.recent-item {
  width: 100%; display: flex; align-items: flex-start; gap: 10px; text-align: left; padding: 9px 10px;
  border: 1px solid var(--line); background: var(--panel-2); border-radius: 10px;
}
.recent-item:hover { border-color: var(--line-strong); background: var(--panel-3); }
.recent-item .ri-main { min-width: 0; flex: 1; }
.recent-item .ri-title { font-weight: 650; font-size: 12.5px; display: block; word-break: break-word; }
.recent-item .ri-sub { color: var(--muted); font-size: 11px; margin-top: 2px; display: block; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.state-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 8px; }
.phase-strip { display: flex; gap: 6px; flex-wrap: wrap; margin-top: 10px; }
.activity-mini { display: flex; flex-direction: column; gap: 7px; }
.activity-mini-item { display: flex; gap: 8px; font-size: 11.8px; align-items: baseline; }
.activity-mini-item .when { color: var(--muted); font-family: var(--mono); font-size: 10.5px; flex: none; }
.activity-mini-item .msg { color: var(--ink-2); word-break: break-word; }
.gap-mini-list { display: flex; flex-direction: column; gap: 6px; margin-top: 10px; }
.gap-mini { display: flex; gap: 8px; align-items: baseline; font-size: 11.8px; padding: 6px 8px; border-radius: 8px; background: var(--panel-2); border: 1px solid var(--line); }
.gap-mini .g-reason { color: var(--ink-2); word-break: break-word; }

/* ---------- Graph view ---------- */
.graph-controls {
  display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap;
  background: var(--panel); border: 1px solid var(--line); border-radius: 12px; padding: 7px 9px;
  box-shadow: var(--shadow-sm); min-height: 44px;
}
.type-chips { display: flex; align-items: center; gap: 5px; flex-wrap: wrap; flex: 1; min-width: 0; }
.type-chip {
  display: inline-flex; align-items: center; gap: 6px; padding: 4px 8px; border-radius: 999px;
  border: 1px solid var(--line); background: var(--panel-2); color: var(--ink-2);
  font-size: 11px; font-weight: 650; white-space: nowrap;
}
.type-chip:hover { border-color: var(--line-strong); }
.type-chip.off { opacity: .42; text-decoration: line-through; }
.type-chip .dot { width: 8px; height: 8px; border-radius: 3px; flex: none; }
.type-chip .n { color: var(--muted); font-variant-numeric: tabular-nums; font-size: 10.5px; }
.graph-controls-right { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
@media (max-width: 860px) {
  .type-chips { flex: 1 1 100%; }
  .graph-controls-right { flex: 1 1 100%; justify-content: flex-end; }
  .search-inline { flex: 1 1 160px; }
  .search-inline input { width: 100%; }
}
.search-inline { position: relative; }
.search-inline input {
  width: 170px; padding: 6px 9px; border-radius: 8px; border: 1px solid var(--line);
  background: var(--panel-2); font-size: 12px; outline: none;
}
.search-inline input:focus { border-color: var(--accent); box-shadow: 0 0 0 3px color-mix(in srgb, var(--accent) 16%, transparent); }
.search-count { font-size: 10.5px; color: var(--muted); font-variant-numeric: tabular-nums; white-space: nowrap; }
.check-inline { display: inline-flex; align-items: center; gap: 5px; font-size: 11.5px; color: var(--muted); white-space: nowrap; }
.check-inline input { accent-color: var(--accent); }
.graph-layout { display: grid; grid-template-columns: minmax(0, 1fr) 360px; gap: 12px; min-height: 0; min-width: 0; }
.graph-stage {
  position: relative; min-width: 0; min-height: 0; border-radius: var(--radius);
  border: 1px solid var(--line); overflow: hidden; background: var(--panel);
}
#graph-canvas { width: 100%; height: 100%; display: block; cursor: grab; touch-action: none; outline: none; }
#graph-canvas.dragging { cursor: grabbing; }
#graph-canvas.hovering { cursor: pointer; }
.graph-empty {
  position: absolute; inset: 0; display: flex; flex-direction: column; align-items: center; justify-content: center;
  gap: 8px; text-align: center; padding: 24px; background: color-mix(in srgb, var(--panel) 86%, transparent);
  backdrop-filter: blur(2px); color: var(--muted); z-index: 2;
}
.graph-empty[hidden] { display: none; }
.graph-empty h3 { color: var(--ink); font-size: 15px; }
.graph-empty p { max-width: 420px; font-size: 12.5px; }
.graph-hint {
  position: absolute; left: 12px; bottom: 12px; z-index: 3; font-size: 10.5px; color: var(--muted);
  background: color-mix(in srgb, var(--panel) 88%, transparent); border: 1px solid var(--line);
  padding: 5px 9px; border-radius: 999px; pointer-events: none; backdrop-filter: blur(6px);
}
.graph-zoom {
  position: absolute; left: 12px; top: 12px; z-index: 4; display: flex; flex-direction: column; gap: 5px;
}
.graph-zoom button {
  width: 32px; height: 32px; border-radius: 9px; border: 1px solid var(--line);
  background: color-mix(in srgb, var(--panel) 92%, transparent); color: var(--ink);
  font-size: 16px; font-weight: 700; display: grid; place-items: center; box-shadow: var(--shadow-sm);
}
.graph-zoom button:hover { border-color: var(--line-strong); background: var(--panel); }
#graph-minimap {
  position: absolute; right: 12px; bottom: 12px; width: 156px; height: 104px; z-index: 4;
  border-radius: 9px; border: 1px solid var(--line-strong); background: color-mix(in srgb, var(--panel) 94%, transparent);
  box-shadow: var(--shadow-sm); cursor: crosshair;
}
.edge-tip {
  position: absolute; z-index: 5; pointer-events: none; max-width: 280px;
  background: var(--panel); border: 1px solid var(--line-strong); border-radius: 8px;
  padding: 6px 8px; font-size: 11px; color: var(--ink-2); box-shadow: var(--shadow);
  word-break: break-word;
}
.edge-tip[hidden] { display: none; }
.graph-inspector { min-height: 0; overflow: auto; padding: 14px 14px 16px; }
.inspector-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 8px; margin-bottom: 10px; }
.inspector-title { font-size: 14px; font-weight: 700; word-break: break-word; line-height: 1.3; }
.inspector-sub { font-size: 11px; color: var(--muted); margin-top: 3px; word-break: break-all; }
.inspector-section { margin-top: 13px; padding-top: 12px; border-top: 1px solid var(--line); }
.inspector-section h3 { font-size: 11px; text-transform: uppercase; letter-spacing: .08em; color: var(--muted); margin-bottom: 7px; }
.detail-row { display: grid; grid-template-columns: 96px minmax(0, 1fr); gap: 6px 10px; font-size: 12px; padding: 4px 0; align-items: start; }
.detail-row .dk { color: var(--muted); font-size: 11px; word-break: break-word; }
.detail-row .dv { word-break: break-word; min-width: 0; }
.neighbor-list { display: flex; flex-direction: column; gap: 5px; }
.neighbor-btn {
  display: flex; align-items: center; gap: 8px; width: 100%; text-align: left;
  padding: 6px 8px; border-radius: 8px; border: 1px solid var(--line); background: var(--panel-2);
  font-size: 11.5px;
}
.neighbor-btn:hover { border-color: var(--line-strong); background: var(--panel-3); }
.neighbor-btn .dot { width: 8px; height: 8px; border-radius: 3px; flex: none; }
.neighbor-btn .nb-label { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.neighbor-btn .nb-edge { color: var(--muted); font-size: 10px; white-space: nowrap; }
.connection-group { margin-top: 7px; }
.connection-group > summary {
  cursor: pointer; list-style: none; display: flex; align-items: center; justify-content: space-between;
  gap: 8px; padding: 5px 7px; border-radius: 7px; color: var(--muted);
  font-size: 10.5px; font-weight: 700; text-transform: uppercase; letter-spacing: .06em;
  background: var(--panel-2); border: 1px solid var(--line);
}
.connection-group > summary::-webkit-details-marker { display: none; }
.connection-group > summary:hover { color: var(--ink-2); border-color: var(--line-strong); }
.connection-list { display: flex; flex-direction: column; gap: 4px; margin-top: 5px; }
.connection-row {
  display: grid; grid-template-columns: 26px minmax(0, 1fr) auto; align-items: center; gap: 7px;
  width: 100%; text-align: left; padding: 6px 8px; border-radius: 8px;
  border: 1px solid var(--line); background: var(--panel-2); color: var(--ink-2);
  font-size: 11.5px; min-width: 0;
}
.connection-row:hover { border-color: var(--line-strong); background: var(--panel-3); color: var(--ink); }
.connection-row .c-dir {
  font-family: var(--mono); font-size: 9.5px; font-weight: 700; text-transform: uppercase;
  color: var(--muted); letter-spacing: .03em;
}
.connection-row .c-main { min-width: 0; display: flex; align-items: center; gap: 6px; overflow: hidden; }
.connection-row .dot { width: 8px; height: 8px; border-radius: 3px; flex: none; }
.connection-row .c-label { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-weight: 600; }
.connection-row .c-edge {
  font-size: 10px; color: var(--muted); white-space: nowrap; max-width: 96px;
  overflow: hidden; text-overflow: ellipsis;
}
.connection-more { margin-top: 7px; width: 100%; justify-content: center; }
.text-details {
  border: 1px solid var(--line); border-radius: 9px; background: var(--panel-2); margin-top: 6px;
}
.text-details > summary {
  cursor: pointer; padding: 7px 10px; font-size: 11.5px; font-weight: 650; color: var(--ink-2);
  display: flex; align-items: center; justify-content: space-between; gap: 8px;
}
.text-details > summary:hover { color: var(--ink); }
.text-details > .text-details-body { padding: 0 10px 10px; }
.text-details .code-block { margin-top: 0; }
.param-list { display: flex; flex-direction: column; gap: 4px; margin-top: 4px; }
.param-row {
  display: flex; align-items: baseline; flex-wrap: wrap; gap: 4px 7px;
  padding: 5px 8px; border-radius: 7px; background: var(--panel-2); border: 1px solid var(--line);
  font-size: 11.5px;
}
.param-row .p-name { font-family: var(--mono); font-weight: 700; color: var(--ink); }
.param-row .p-meta { color: var(--muted); font-size: 10.5px; }
.insight-list { display: flex; flex-direction: column; gap: 5px; }
.insight-row {
  display: flex; flex-direction: column; gap: 2px; width: 100%; text-align: left;
  padding: 7px 9px; border-radius: 8px; border: 1px solid var(--line); background: var(--panel-2);
}
.insight-row:hover { border-color: var(--line-strong); background: var(--panel-3); }
.insight-row .ir-head { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.insight-row .ir-summary { color: var(--ink-2); font-size: 11.5px; line-height: 1.45; }
.inspector-section h3 { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.type-breakdown { display: flex; flex-direction: column; gap: 6px; }
.type-breakdown-row { display: grid; grid-template-columns: 10px minmax(70px, 1fr) auto; gap: 8px; align-items: center; font-size: 11.5px; }
.type-breakdown-row .bar { grid-column: 2 / -1; height: 5px; margin-top: -5px; }
.code-block-wrap { position: relative; margin-top: 6px; }
.code-block {
  margin: 0; background: var(--panel-2); border: 1px solid var(--line); border-radius: 9px;
  padding: 9px 10px; font-family: var(--mono); font-size: 11px; line-height: 1.5;
  white-space: pre-wrap; word-break: break-word; max-height: 260px; overflow: auto; color: var(--ink-2);
}
.code-block.tall { max-height: 360px; }
.copy-btn {
  display: inline-flex; align-items: center; gap: 4px; padding: 3px 7px; border-radius: 6px;
  border: 1px solid var(--line); background: var(--panel); color: var(--muted); font-size: 10.5px; font-weight: 650;
}
.copy-btn:hover { color: var(--ink); border-color: var(--line-strong); }
.copy-btn.copied { color: var(--ok); border-color: color-mix(in srgb, var(--ok) 40%, var(--line)); }

/* ---------- Findings ---------- */
.findings-summary { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 12px; }
.summary-chip {
  display: inline-flex; align-items: center; gap: 6px; padding: 5px 10px; border-radius: 999px;
  border: 1px solid var(--line); background: var(--panel); font-size: 11.5px; font-weight: 650; color: var(--ink-2);
}
.summary-chip:hover { border-color: var(--line-strong); }
.summary-chip.active { border-color: var(--accent); box-shadow: 0 0 0 2px color-mix(in srgb, var(--accent) 18%, transparent); }
.summary-chip b { font-variant-numeric: tabular-nums; }
.summary-chip .dot { width: 8px; height: 8px; border-radius: 50%; }
.filter-bar {
  display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 12px;
  background: var(--panel); border: 1px solid var(--line); border-radius: 12px; padding: 8px 10px;
  box-shadow: var(--shadow-sm);
}
.tabs { display: inline-flex; background: var(--panel-2); border: 1px solid var(--line); border-radius: 9px; padding: 2px; gap: 2px; }
.tab {
  border: 0; background: transparent; padding: 5px 10px; border-radius: 7px;
  font-size: 11.5px; font-weight: 650; color: var(--muted); display: inline-flex; align-items: center; gap: 5px;
}
.tab .pill-count { font-size: 10.5px; font-variant-numeric: tabular-nums; background: var(--panel); border-radius: 999px; padding: 0 5px; border: 1px solid var(--line); }
.tab.active { background: var(--panel); color: var(--ink); box-shadow: var(--shadow-sm); }
.filter-bar input[type="search"], .filter-bar select {
  padding: 6px 9px; border-radius: 8px; border: 1px solid var(--line); background: var(--panel-2);
  font-size: 12px; outline: none; min-height: 30px;
}
.filter-bar input[type="search"] { flex: 1 1 190px; min-width: 130px; }
.filter-bar input:focus, .filter-bar select:focus { border-color: var(--accent); box-shadow: 0 0 0 3px color-mix(in srgb, var(--accent) 16%, transparent); }
.filter-label { font-size: 11px; color: var(--muted); font-weight: 650; }
.findings-layout { display: grid; grid-template-columns: minmax(300px, 410px) minmax(0, 1fr); gap: 14px; align-items: start; }
.list-pane, .detail-pane { max-height: calc(100vh - 235px); overflow: auto; }
.list-pane { padding: 8px; }
.finding-item {
  width: 100%; display: flex; gap: 10px; text-align: left; padding: 10px 10px;
  border: 1px solid transparent; background: transparent; border-radius: 10px; margin-bottom: 4px;
}
.finding-item:hover { background: var(--panel-2); border-color: var(--line); }
.finding-item.selected { background: var(--accent-soft); border-color: color-mix(in srgb, var(--accent) 35%, transparent); }
.finding-item .fi-bar { width: 3px; border-radius: 3px; flex: none; background: var(--muted); }
.finding-item.sev-critical .fi-bar { background: #9f1239; }
.finding-item.sev-high .fi-bar { background: var(--high); }
.finding-item.sev-medium .fi-bar { background: var(--medium); }
.finding-item.sev-low .fi-bar { background: var(--low); }
.finding-item .fi-main { min-width: 0; flex: 1; }
.finding-item .fi-title { font-weight: 650; font-size: 12.8px; line-height: 1.35; word-break: break-word; }
.finding-item .fi-meta { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 5px; align-items: center; }
.finding-item .fi-sub { font-size: 11px; color: var(--muted); margin-top: 4px; word-break: break-word; }
.finding-item .fi-evidence { color: var(--ink-2); font-size: 11.5px; margin-top: 4px; display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden; }
.detail-pane { padding: 16px 18px 20px; }
.finding-detail-head { display: flex; justify-content: space-between; gap: 12px; align-items: flex-start; flex-wrap: wrap; margin-bottom: 10px; }
.finding-detail-head h2 { font-size: 18px; line-height: 1.28; letter-spacing: -.015em; word-break: break-word; }
.finding-badges { display: flex; flex-wrap: wrap; gap: 5px; margin-bottom: 8px; align-items: center; }
.detail-actions { display: flex; flex-wrap: wrap; gap: 6px; margin: 10px 0 14px; }
.detail-section { margin-top: 14px; padding-top: 13px; border-top: 1px solid var(--line); }
.detail-section-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 6px; }
.detail-section h3 { font-size: 11px; text-transform: uppercase; letter-spacing: .08em; color: var(--muted); }
.prose { font-size: 12.8px; color: var(--ink-2); white-space: pre-wrap; word-break: break-word; line-height: 1.6; }
.steps-list { margin: 0; padding-left: 18px; color: var(--ink-2); font-size: 12.5px; line-height: 1.65; }
.steps-list li { margin-bottom: 4px; word-break: break-word; }
.endpoint-list { display: flex; flex-direction: column; gap: 5px; }
.endpoint-row { display: flex; align-items: center; gap: 8px; background: var(--panel-2); border: 1px solid var(--line); border-radius: 8px; padding: 6px 8px; font-size: 11.5px; }
.endpoint-row code { flex: 1; min-width: 0; word-break: break-all; font-family: var(--mono); font-size: 11px; color: var(--ink-2); }
details.http-details { border: 1px solid var(--line); border-radius: 9px; background: var(--panel-2); margin-top: 7px; }
details.http-details summary { cursor: pointer; padding: 7px 10px; font-size: 11.5px; font-weight: 650; color: var(--ink-2); display: flex; justify-content: space-between; gap: 8px; }
details.http-details .code-block { border: 0; border-top: 1px solid var(--line); border-radius: 0 0 9px 9px; max-height: 320px; }

/* ---------- Tables / coverage ---------- */
.table-wrap { overflow: auto; border: 1px solid var(--line); border-radius: 10px; background: var(--panel); }
table.data-table { width: 100%; border-collapse: collapse; font-size: 11.8px; }
table.data-table th {
  position: sticky; top: 0; z-index: 1; background: var(--panel-2); color: var(--muted);
  text-align: left; font-size: 10px; text-transform: uppercase; letter-spacing: .07em;
  padding: 7px 9px; border-bottom: 1px solid var(--line); white-space: nowrap;
}
table.data-table td { padding: 7px 9px; border-bottom: 1px solid var(--line); vertical-align: top; word-break: break-word; }
table.data-table tr:last-child td { border-bottom: 0; }
table.data-table tbody tr:hover { background: var(--panel-2); }
.coverage-grid { display: grid; grid-template-columns: minmax(0, 1.15fr) minmax(0, .85fr); gap: 14px; align-items: start; }
.card-filter { width: 150px; max-width: 45vw; padding: 5px 8px; border-radius: 8px; border: 1px solid var(--line); background: var(--panel-2); font-size: 11.5px; outline: none; }
.card-filter:focus { border-color: var(--accent); box-shadow: 0 0 0 3px color-mix(in srgb, var(--accent) 15%, transparent); }
.completion-list { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 6px; margin-bottom: 10px; }
.completion-item { display: flex; align-items: center; gap: 7px; padding: 7px 8px; border-radius: 8px; background: var(--panel-2); border: 1px solid var(--line); font-size: 11.5px; }
.completion-item .mark { width: 18px; height: 18px; border-radius: 50%; display: grid; place-items: center; flex: none; font-size: 10px; font-weight: 800; }
.completion-item.ok .mark { background: var(--ok-soft); color: var(--ok); }
.completion-item.todo .mark { background: var(--warn-soft); color: var(--warn); }
.gap-list { display: flex; flex-direction: column; gap: 6px; max-height: 420px; overflow: auto; padding-right: 2px; }
.gap-item { border: 1px solid var(--line); border-radius: 9px; background: var(--panel-2); padding: 8px 9px; }
.gap-item .gap-head { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; margin-bottom: 3px; }
.gap-item .gap-prio { margin-left: auto; font-size: 10.5px; color: var(--muted); font-family: var(--mono); }
.gap-item .gap-reason { font-size: 11.8px; color: var(--ink-2); word-break: break-word; }
.gap-item .gap-ctx { font-size: 10.5px; color: var(--muted); margin-top: 3px; word-break: break-all; }
.bar-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 10px; }
.mini-table { width: 100%; border-collapse: collapse; font-size: 11.5px; }
.mini-table td { padding: 4px 0; border-bottom: 1px dashed var(--line); vertical-align: top; }
.mini-table tr:last-child td { border-bottom: 0; }
.mini-table td:last-child { text-align: right; color: var(--muted); font-variant-numeric: tabular-nums; white-space: nowrap; }
.required-matrix { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 8px; }
.required-loc { border: 1px solid var(--line); border-radius: 9px; padding: 8px 9px; background: var(--panel-2); }
.required-loc h4 { font-size: 11px; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); margin-bottom: 5px; }
.req-cat { display: flex; align-items: center; justify-content: space-between; gap: 6px; font-size: 11.5px; padding: 2px 0; }

/* ---------- Activity ---------- */
.activity-layout { display: grid; grid-template-columns: minmax(0, 1.5fr) minmax(240px, .5fr); gap: 14px; align-items: start; }
.activity-filters { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 11px; }
.activity-filters input { flex: 1 1 200px; padding: 6px 9px; border-radius: 8px; border: 1px solid var(--line); background: var(--panel-2); font-size: 12px; outline: none; }
.activity-filters input:focus { border-color: var(--accent); box-shadow: 0 0 0 3px color-mix(in srgb, var(--accent) 15%, transparent); }
.kind-chips { display: flex; flex-wrap: wrap; gap: 5px; margin-bottom: 10px; }
.kind-chip {
  display: inline-flex; align-items: center; gap: 5px; padding: 3px 8px; border-radius: 999px;
  border: 1px solid var(--line); background: var(--panel-2); color: var(--muted); font-size: 10.5px; font-weight: 650;
}
.kind-chip.active { border-color: var(--accent); color: var(--accent-strong); background: var(--accent-soft); }
.timeline { display: flex; flex-direction: column; gap: 2px; }
.timeline-item { display: grid; grid-template-columns: 74px 78px minmax(0, 1fr); gap: 9px; align-items: start; padding: 8px 6px; border-radius: 8px; border: 1px solid transparent; }
.timeline-item:hover { background: var(--panel-2); border-color: var(--line); }
.timeline-item .t-time { font-family: var(--mono); font-size: 10.5px; color: var(--muted); padding-top: 2px; }
.timeline-item .t-msg { font-size: 12.3px; color: var(--ink-2); word-break: break-word; }
.timeline-item .t-rev { font-size: 10px; color: var(--muted); font-family: var(--mono); margin-left: 6px; }
.timeline-more { text-align: center; padding: 8px; }
.activity-side .mini-table td { font-size: 11.5px; }

/* ---------- State / evidence ---------- */
.state-layout { display: grid; grid-template-columns: repeat(12, minmax(0, 1fr)); gap: 14px; align-items: start; }
.span-6 { grid-column: span 6; }
.span-4 { grid-column: span 4; }
.span-8 { grid-column: span 8; }
.span-12 { grid-column: span 12; }
.confidence-bars { display: flex; flex-direction: column; gap: 9px; }
.artifact-list { display: flex; flex-direction: column; gap: 7px; }
.artifact-row { display: flex; align-items: flex-start; gap: 9px; padding: 8px 9px; border-radius: 9px; border: 1px solid var(--line); background: var(--panel-2); }
.artifact-row .a-status { width: 9px; height: 9px; border-radius: 50%; margin-top: 4px; flex: none; background: var(--muted); }
.artifact-row.ok .a-status { background: var(--ok); }
.artifact-row.bad .a-status { background: var(--danger); }
.artifact-row .a-main { min-width: 0; flex: 1; }
.artifact-row .a-name { font-weight: 650; font-size: 12px; display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.artifact-row .a-meta { color: var(--muted); font-size: 10.5px; margin-top: 2px; word-break: break-word; }
.artifact-row .a-desc { color: var(--muted); font-size: 11px; margin-top: 3px; }
.count-tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(110px, 1fr)); gap: 8px; margin-bottom: 10px; }
.count-tile { background: var(--panel-2); border: 1px solid var(--line); border-radius: 10px; padding: 9px 10px; }
.count-tile b { display: block; font-size: 19px; font-variant-numeric: tabular-nums; letter-spacing: -.02em; }
.count-tile span { font-size: 10.5px; color: var(--muted); text-transform: uppercase; letter-spacing: .06em; font-weight: 650; }
.list-plain { display: flex; flex-direction: column; gap: 6px; max-height: 300px; overflow: auto; }
.list-plain .lp-item { padding: 7px 9px; border: 1px solid var(--line); background: var(--panel-2); border-radius: 8px; font-size: 11.8px; word-break: break-word; }
.list-plain .lp-title { font-weight: 650; display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.list-plain .lp-sub { color: var(--muted); font-size: 11px; margin-top: 2px; }
.phase-timeline { display: flex; flex-direction: column; gap: 8px; }
.phase-card { border: 1px solid var(--line); border-radius: 10px; padding: 9px 10px; background: var(--panel-2); }
.phase-card .ph-head { display: flex; align-items: center; gap: 7px; flex-wrap: wrap; margin-bottom: 4px; }
.phase-card .ph-round { font-family: var(--mono); font-size: 10.5px; color: var(--muted); }
.phase-card .ph-focus { font-size: 12px; font-weight: 650; }
.phase-card .ph-rationale { color: var(--muted); font-size: 11px; margin-top: 4px; }
.alloc-bars { display: grid; grid-template-columns: repeat(auto-fit, minmax(92px, 1fr)); gap: 6px; margin-top: 6px; }
.alloc-item { font-size: 10.5px; color: var(--muted); }
.alloc-item .bar { height: 4px; margin-top: 3px; }
.flags-row { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 6px; }
.sub-head { font-size: 11px; text-transform: uppercase; letter-spacing: .07em; color: var(--muted); font-weight: 700; margin: 12px 0 6px; }

/* ---------- Sidebar summary / modal / toast ---------- */
.side-summary { background: var(--panel-2); border: 1px solid var(--line); border-radius: 11px; padding: 10px 11px; font-size: 11.5px; color: var(--muted); }
.side-summary .ss-title { color: var(--ink); font-weight: 700; font-size: 11.5px; margin-bottom: 5px; display: flex; align-items: center; gap: 6px; }
.side-summary .ss-line { display: flex; justify-content: space-between; gap: 8px; padding: 2px 0; }
.side-summary .ss-line b { color: var(--ink); font-weight: 650; font-variant-numeric: tabular-nums; }
.toast {
  position: fixed; right: 18px; bottom: 18px; z-index: 150; background: var(--ink); color: var(--bg);
  padding: 9px 13px; border-radius: 10px; font-size: 12px; font-weight: 600; box-shadow: var(--shadow);
  max-width: min(420px, 80vw);
}
.toast[hidden] { display: none; }
.modal-backdrop {
  position: fixed; inset: 0; z-index: 160; background: rgba(3, 12, 16, .55);
  display: grid; place-items: center; padding: 18px;
}
.modal-backdrop[hidden] { display: none; }
.modal {
  width: min(520px, 100%); max-height: 86vh; overflow: auto; background: var(--panel);
  border: 1px solid var(--line); border-radius: 16px; box-shadow: var(--shadow); padding: 16px 18px;
}
.modal-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 10px; }
.modal-head h2 { font-size: 16px; }
.modal-close { border: 0; background: var(--panel-2); border-radius: 8px; width: 28px; height: 28px; font-size: 17px; color: var(--muted); }
.shortcut-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 6px 14px; font-size: 12px; }
.shortcut-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 4px 0; border-bottom: 1px dashed var(--line); }
kbd {
  font-family: var(--mono); font-size: 10.5px; border: 1px solid var(--line); background: var(--panel-2);
  border-radius: 5px; padding: 1px 6px; color: var(--ink-2); white-space: nowrap;
}
.footnote { font-size: 11px; color: var(--muted); margin-top: 10px; line-height: 1.5; }

/* ---------- Responsive ---------- */
@media (max-width: 1240px) {
  .overview-grid { grid-template-columns: 1fr; }
  .col-span-7, .col-span-5 { grid-column: span 12; }
  .span-6, .span-4, .span-8 { grid-column: span 12; }
  .graph-layout { grid-template-columns: minmax(0, 1fr) 310px; }
  .findings-layout { grid-template-columns: minmax(280px, 360px) minmax(0, 1fr); }
}
@media (max-width: 980px) {
  :root { --rail-w: 200px; }
  .coverage-grid { grid-template-columns: 1fr; }
  .activity-layout { grid-template-columns: 1fr; }
  .target-chip { flex-basis: 190px; }
  .brand-copy span { display: none; }
  .kv-grid { grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); }
}
@media (max-width: 860px) {
  .menu-btn { display: inline-grid; }
  .shell { grid-template-columns: minmax(0, 1fr); }
  .sidebar {
    position: fixed; left: 0; top: var(--topbar-h); bottom: 0; width: min(280px, 84vw);
    z-index: 60; transform: translateX(-105%); transition: transform .2s ease; box-shadow: var(--shadow);
  }
  .sidebar.open { transform: translateX(0); }
  .sidebar-backdrop:not([hidden]) { display: block; position: fixed; inset: var(--topbar-h) 0 0 0; background: rgba(3, 12, 16, .45); z-index: 50; }
  .view { padding: 14px 12px 22px; }
  #view-graph { padding: 10px 10px 14px; }
  #view-graph.active { display: flex; flex-direction: column; overflow: auto; height: auto; min-height: 100%; }
  #view-graph .graph-layout { display: flex; flex-direction: column; min-height: auto; }
  .graph-stage { height: 58vh; min-height: 360px; flex: none; }
  .graph-inspector { max-height: none; }
  .findings-layout { grid-template-columns: 1fr; }
  .list-pane, .detail-pane { max-height: none; }
  .findings-layout .list-pane { max-height: 46vh; }
  .top-search { order: 5; flex-basis: 100%; max-width: none; }
  .topbar { flex-wrap: wrap; height: auto; min-height: var(--topbar-h); padding: 8px 10px; gap: 8px; }
  .shell { height: auto; min-height: calc(100vh - var(--topbar-h)); }
  body { overflow: auto; }
  #main { min-height: calc(100vh - 110px); overflow: visible; }
  .target-chip { flex: 1 1 120px; }
  .topbar-actions { margin-left: 0; }
}
@media (max-width: 620px) {
  .brand-copy span { display: none; }
  .top-search { order: 10; }
  .conn-badge { padding: 5px 8px; font-size: 10.5px; }
  .topbar-actions { gap: 4px; }
  .icon-btn { width: 32px; height: 32px; }
  .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .kpi .kpi-value { font-size: 20px; }
  .view-head h1 { font-size: 19px; }
  .onboarding { grid-template-columns: 1fr; }
  .timeline-item { grid-template-columns: 62px minmax(0, 1fr); }
  .timeline-item .t-kind { grid-column: 2; order: 3; }
  .timeline-item .t-msg { grid-column: 2; }
  .shortcut-grid { grid-template-columns: 1fr; }
  #graph-minimap { width: 112px; height: 78px; }
  .graph-hint { display: none; }
  .detail-row { grid-template-columns: 82px minmax(0, 1fr); }
  .filter-bar { padding: 7px 8px; }
  .search-inline input { width: 135px; }
  .card { padding: 12px 12px; }
  .card-filter { width: 115px; }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { animation-duration: .001ms !important; transition-duration: .001ms !important; }
}
"""

UI_BODY = r"""
<header class="topbar">
  <button class="icon-btn menu-btn" id="menu-btn" type="button" aria-label="Open navigation" aria-expanded="false" aria-controls="sidebar">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M4 7h16M4 12h16M4 17h16"/></svg>
  </button>
  <div class="brand" aria-label="ZIPIA live security workspace">
    <span class="brand-mark" aria-hidden="true">Z</span>
    <div class="brand-copy"><strong>ZIPIA</strong><span>live security workspace</span></div>
  </div>
  <div class="target-chip" title="Authorized test target">
    <span class="target-dot" aria-hidden="true"></span>
    <span id="target-label">__TARGET__</span>
  </div>
  <div class="top-search" id="global-search-wrap">
    <span class="search-icon" aria-hidden="true"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg></span>
    <input id="global-search" type="search" placeholder="Search findings, nodes, endpoints…" autocomplete="off" spellcheck="false" aria-label="Search workspace" aria-expanded="false" aria-controls="search-results">
    <kbd aria-hidden="true">/</kbd>
    <div class="search-dropdown" id="search-results" hidden role="listbox" aria-label="Search results"></div>
  </div>
  <div class="topbar-actions">
    <span class="conn-badge" id="conn-badge" data-state="connecting" title="Live connection state"><span class="conn-dot" aria-hidden="true"></span><span id="conn-text">Connecting</span></span>
    <button class="icon-btn" id="refresh-btn" type="button" aria-label="Refresh data" title="Refresh data">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 11a8 8 0 1 0-2.3 5.7"/><path d="M20 4v7h-7"/></svg>
    </button>
    <button class="icon-btn" id="shortcuts-btn" type="button" aria-label="Keyboard shortcuts" title="Keyboard shortcuts (?)">?</button>
    <button class="theme-toggle" id="theme-btn" type="button" aria-label="Switch to light theme" title="Switch to light theme" aria-pressed="false">
      <svg class="icon-sun" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>
      <svg class="icon-moon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg>
      <span id="theme-label">Light theme</span>
    </button>
  </div>
</header>

<div class="shell">
  <aside class="sidebar" id="sidebar" aria-label="Primary navigation">
    <nav class="nav-list" aria-label="Workspace views">
      <button class="nav-item active" type="button" data-view="overview" aria-current="page">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>
        <span class="nav-label">Overview</span>
      </button>
      <button class="nav-item" type="button" data-view="graph">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="6" cy="6" r="2.5"/><circle cx="18" cy="8" r="2.5"/><circle cx="12" cy="18" r="2.5"/><path d="M8.3 6.6 15.6 7.6M7.2 8.2l3.7 7.5M16.8 10.3l-3.7 5.6"/></svg>
        <span class="nav-label">Graph</span>
        <span class="nav-count" id="nav-count-graph">0</span>
      </button>
      <button class="nav-item" type="button" data-view="findings">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 3 4 6v6c0 4.5 3.2 7.7 8 9 4.8-1.3 8-4.5 8-9V6z"/><path d="M12 8v5M12 16h.01"/></svg>
        <span class="nav-label">Findings &amp; Leads</span>
        <span class="nav-count" id="nav-count-findings">0</span>
      </button>
      <button class="nav-item" type="button" data-view="coverage">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M4 19V5M4 19h16"/><path d="M7 15l4-4 3 3 5-6"/></svg>
        <span class="nav-label">Coverage</span>
        <span class="nav-count" id="nav-count-coverage">0</span>
      </button>
      <button class="nav-item" type="button" data-view="activity">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M3 12h4l2.5-7 5 14L17 12h4"/></svg>
        <span class="nav-label">Activity</span>
        <span class="nav-count" id="nav-count-activity">0</span>
      </button>
      <button class="nav-item" type="button" data-view="state">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><ellipse cx="12" cy="5.5" rx="7.5" ry="2.8"/><path d="M4.5 5.5v6c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8v-6"/><path d="M4.5 11.5v6c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8v-6"/></svg>
        <span class="nav-label">Evidence &amp; State</span>
      </button>
    </nav>
    <div class="side-summary" id="side-summary" aria-live="polite"></div>
    <div class="sidebar-foot">
      <div class="side-links">
        <button class="link-btn" id="side-shortcuts" type="button">Shortcuts (?)</button>
        <span id="side-version">__VERSION__</span>
      </div>
    </div>
  </aside>
  <div class="sidebar-backdrop" id="sidebar-backdrop" hidden></div>

  <main id="main" tabindex="-1">
    <section class="view active" id="view-overview" data-view-panel="overview" aria-labelledby="ov-title">
      <div class="view-head">
        <div>
          <p class="eyebrow">Summary</p>
          <h1 id="ov-title">Overview</h1>
          <p class="sub">Live status of findings, coverage and evidence. Updates automatically while ZIPIA runs.</p>
        </div>
        <div class="head-actions">
          <button class="btn" type="button" data-goto="graph">Open graph</button>
          <button class="btn" type="button" data-goto="findings">Review findings</button>
          <button class="btn ghost" type="button" id="ov-refresh">Refresh</button>
        </div>
      </div>
      <div id="ov-onboarding"></div>
      <div class="kpi-grid" id="overview-kpis"></div>
      <div class="overview-grid">
        <div class="overview-col">
          <div class="card">
            <div class="card-head">
              <div><h2>Priority findings &amp; leads</h2><p class="card-sub">Highest severity first. Select an item to inspect evidence, reproduction steps and PoC.</p></div>
              <button class="link-btn" type="button" data-goto="findings">View all →</button>
            </div>
            <div id="ov-findings"></div>
          </div>
          <div class="card">
            <div class="card-head">
              <div><h2>Coverage pulse</h2><p class="card-sub">Execution progress, verification and the open gap queue.</p></div>
              <button class="link-btn" type="button" data-goto="coverage">Open coverage →</button>
            </div>
            <div id="ov-coverage"></div>
          </div>
        </div>
        <div class="overview-col">
          <div class="card">
            <div class="card-head">
              <div><h2>Run &amp; exploration state</h2><p class="card-sub">Phase scheduler and task checkpoints from the v7 state layer.</p></div>
              <span id="ov-state-badge"></span>
            </div>
            <div id="ov-state"></div>
          </div>
          <div class="card">
            <div class="card-head">
              <div><h2>Recent activity</h2><p class="card-sub">Newest events from the live server timeline.</p></div>
              <button class="link-btn" type="button" data-goto="activity">View timeline →</button>
            </div>
            <div id="ov-activity"></div>
          </div>
        </div>
      </div>
    </section>

    <section class="view" id="view-graph" data-view-panel="graph" aria-labelledby="graph-title">
      <div class="view-head compact">
        <div>
          <p class="eyebrow">Exploration map</p>
          <h1 id="graph-title">Graph</h1>
          <p class="sub">Click a node to inspect its details and connections. Drag to pan, scroll to zoom, or search to highlight matches.</p>
        </div>
        <div class="head-actions">
          <span class="pill" id="graph-stats-pill">0 nodes · 0 edges</span>
          <button class="btn ghost sm" type="button" id="graph-fit-btn">Fit view</button>
          <button class="btn ghost sm" type="button" id="graph-reset-btn">Reset layout</button>
        </div>
      </div>
      <div class="graph-controls">
        <div class="type-chips" id="graph-type-chips" role="group" aria-label="Filter node types"></div>
        <div class="graph-controls-right">
          <div class="search-inline">
            <input id="graph-search" type="search" placeholder="Find in graph…" autocomplete="off" aria-label="Find node in graph">
          </div>
          <span class="search-count" id="graph-search-status"></span>
          <label class="check-inline"><input type="checkbox" id="graph-edge-labels" checked> Edge labels</label>
          <button class="btn ghost sm" type="button" id="graph-clear-filters">Show all</button>
        </div>
      </div>
      <div class="graph-layout">
        <div class="graph-stage" id="graph-stage">
          <canvas id="graph-canvas" tabindex="0" aria-label="Interactive exploration graph. Use the inspector to browse nodes."></canvas>
          <div class="graph-empty" id="graph-empty" hidden>
            <div class="empty-icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="6" cy="6" r="2.5"/><circle cx="18" cy="8" r="2.5"/><circle cx="12" cy="18" r="2.5"/><path d="M8.3 6.6 15.6 7.6M7.2 8.2l3.7 7.5M16.8 10.3l-3.7 5.6"/></svg></div>
            <h3>No graph nodes yet</h3>
            <p>ZIPIA will publish surfaces, facts, intents and findings here as exploration begins. Start a fuzz or task run and keep this page open.</p>
          </div>
          <div class="graph-hint">Drag background to pan · Scroll to zoom · Drag nodes · Click to inspect</div>
          <div class="graph-zoom" role="group" aria-label="Zoom controls">
            <button type="button" id="zoom-in" aria-label="Zoom in" title="Zoom in (+)">+</button>
            <button type="button" id="zoom-out" aria-label="Zoom out" title="Zoom out (−)">−</button>
            <button type="button" id="zoom-fit" aria-label="Fit graph" title="Fit graph (F)">⤢</button>
          </div>
          <canvas id="graph-minimap" aria-label="Graph minimap"></canvas>
          <div class="edge-tip" id="edge-tip" hidden></div>
        </div>
        <aside class="graph-inspector card" id="graph-inspector" aria-label="Node inspector">
          <div id="inspector-content"></div>
        </aside>
      </div>
    </section>

    <section class="view" id="view-findings" data-view-panel="findings" aria-labelledby="findings-title">
      <div class="view-head">
        <div>
          <p class="eyebrow">Results</p>
          <h1 id="findings-title">Findings &amp; Leads</h1>
          <p class="sub">Findings are backed by evidence. Leads are unverified candidates worth checking next.</p>
        </div>
        <div class="head-actions">
          <button class="btn ghost" type="button" id="findings-refresh">Refresh</button>
        </div>
      </div>
      <div class="findings-summary" id="findings-summary"></div>
      <div class="filter-bar">
        <div class="tabs" role="tablist" aria-label="Findings or leads">
          <button class="tab active" type="button" role="tab" data-finding-tab="findings" aria-selected="true">Findings <span class="pill-count" id="tab-count-findings">0</span></button>
          <button class="tab" type="button" role="tab" data-finding-tab="leads" aria-selected="false">Leads <span class="pill-count" id="tab-count-leads">0</span></button>
        </div>
        <input id="findings-search" type="search" placeholder="Search title, category, endpoint, evidence…" autocomplete="off" aria-label="Search findings">
        <label class="sr-only" for="findings-severity">Filter by severity</label>
        <select id="findings-severity">
          <option value="all">All severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="info">Info</option>
        </select>
        <label class="sr-only" for="findings-confidence">Filter by confidence</label>
        <select id="findings-confidence">
          <option value="all">All confidence</option>
          <option value="confirmed">Confirmed</option>
          <option value="likely">Likely</option>
          <option value="lead">Lead</option>
        </select>
        <label class="sr-only" for="findings-sort">Sort findings</label>
        <select id="findings-sort">
          <option value="severity">Sort: severity</option>
          <option value="confidence">Sort: confidence</option>
          <option value="newest">Sort: newest</option>
          <option value="title">Sort: title</option>
        </select>
      </div>
      <div class="findings-layout">
        <div class="card list-pane" id="findings-list-pane">
          <div id="findings-list"></div>
        </div>
        <article class="card detail-pane" id="finding-detail">
          <div id="finding-detail-body"></div>
        </article>
      </div>
    </section>

    <section class="view" id="view-coverage" data-view-panel="coverage" aria-labelledby="coverage-title">
      <div class="view-head">
        <div>
          <p class="eyebrow">Test completeness</p>
          <h1 id="coverage-title">Coverage</h1>
          <p class="sub">What has been mapped and tested, plus the remaining gaps.</p>
        </div>
        <div class="head-actions">
          <button class="btn ghost" type="button" id="coverage-refresh">Refresh</button>
        </div>
      </div>
      <div class="kpi-grid" id="coverage-kpis"></div>
      <div class="coverage-grid">
        <div class="stack">
          <div class="card">
            <div class="card-head">
              <div><h2>Endpoints</h2><p class="card-sub">Mapped endpoints and their execution / verification state.</p></div>
              <input class="card-filter" id="cov-ep-filter" type="search" placeholder="Filter endpoints…" aria-label="Filter endpoints">
            </div>
            <div id="coverage-endpoints"></div>
          </div>
          <div class="card">
            <div class="card-head">
              <div><h2>Parameters</h2><p class="card-sub">Inputs discovered on endpoints with required test-class progress.</p></div>
              <input class="card-filter" id="cov-param-filter" type="search" placeholder="Filter parameters…" aria-label="Filter parameters">
            </div>
            <div id="coverage-parameters"></div>
          </div>
          <div class="card">
            <div class="card-head">
              <div><h2>Graph composition</h2><p class="card-sub">Node and edge types currently in the exploration graph.</p></div>
            </div>
            <div id="coverage-composition"></div>
          </div>
        </div>
        <div class="stack">
          <div class="card">
            <div class="card-head">
              <div><h2>Completion &amp; required test classes</h2><p class="card-sub">Conditions that must be satisfied before coverage is complete.</p></div>
            </div>
            <div id="coverage-completion"></div>
          </div>
          <div class="card">
            <div class="card-head">
              <div><h2>Gap queue</h2><p class="card-sub">Open coverage gaps sorted by priority.</p></div>
              <input class="card-filter" id="cov-gap-filter" type="search" placeholder="Filter gaps…" aria-label="Filter gaps">
            </div>
            <div id="coverage-gaps"></div>
          </div>
          <div class="card">
            <div class="card-head">
              <div><h2>Categories, headers &amp; auth</h2><p class="card-sub">Tested classes, headers, cookies and authentication contexts.</p></div>
            </div>
            <div id="coverage-categories"></div>
          </div>
        </div>
      </div>
    </section>

    <section class="view" id="view-activity" data-view-panel="activity" aria-labelledby="activity-title">
      <div class="view-head">
        <div>
          <p class="eyebrow">Live timeline</p>
          <h1 id="activity-title">Activity</h1>
          <p class="sub">Recent server events, newest first. Filter by message or kind.</p>
        </div>
        <div class="head-actions">
          <button class="btn ghost" type="button" id="activity-refresh">Refresh</button>
        </div>
      </div>
      <div class="activity-layout">
        <div class="card">
          <div class="activity-filters">
            <input id="activity-search" type="search" placeholder="Filter activity messages…" autocomplete="off" aria-label="Filter activity">
            <span class="pill" id="activity-count">0 events</span>
          </div>
          <div class="kind-chips" id="activity-kind-chips" role="group" aria-label="Filter event kinds"></div>
          <div id="activity-list"></div>
        </div>
        <aside class="card activity-side" id="activity-side"></aside>
      </div>
    </section>

    <section class="view" id="view-state" data-view-panel="state" aria-labelledby="state-title">
      <div class="view-head">
        <div>
          <p class="eyebrow">Persistence</p>
          <h1 id="state-title">Evidence &amp; State</h1>
          <p class="sub">Confidence, outcome precision, task checkpoints and persisted state files.</p>
        </div>
        <div class="head-actions">
          <button class="btn ghost" type="button" id="state-refresh">Refresh</button>
        </div>
      </div>
      <div class="state-layout">
        <div class="card span-6" id="state-confidence"></div>
        <div class="card span-6" id="state-artifacts"></div>
        <div class="card span-6" id="state-testability"></div>
        <div class="card span-6" id="state-outcomes"></div>
        <div class="card span-6" id="state-tasks"></div>
        <div class="card span-6" id="state-phases"></div>
      </div>
    </section>
  </main>
</div>

<div class="toast" id="toast" role="status" aria-live="polite" hidden></div>
<div class="modal-backdrop" id="modal-backdrop" hidden>
  <div class="modal" role="dialog" aria-modal="true" aria-labelledby="modal-title">
    <div class="modal-head">
      <h2 id="modal-title">Keyboard shortcuts</h2>
      <button class="modal-close" id="modal-close" type="button" aria-label="Close shortcuts">×</button>
    </div>
    <div id="modal-body"></div>
  </div>
</div>
"""

UI_JS = r"""
(function () {
  'use strict';

  /* ---------------------------------------------------------------- helpers */
  const $ = (id) => document.getElementById(id);
  const VIEWS = ['overview', 'graph', 'findings', 'coverage', 'activity', 'state'];
  const VIEW_LABELS = {overview: 'Overview', graph: 'Graph', findings: 'Findings & Leads', coverage: 'Coverage', activity: 'Activity', state: 'Evidence & State'};
  const SEV_ORDER = {critical: 0, high: 1, medium: 2, low: 3, info: 4};
  const CONF_ORDER = {confirmed: 2, likely: 1, lead: 0};
  const TYPE_COLORS = {
    goal: '#8b5cf6', intent: '#3b82f6', fact: '#14b8a6', finding: '#ef4444', lead: '#f59e0b',
    endpoint: '#0ea5e9', parameter: '#84cc16', response: '#06b6d4', identity: '#d946ef',
    observation: '#f59e0b', resource: '#f97316', sequence: '#2dd4bf', node: '#94a3b8',
    unknown: '#94a3b8'
  };
  const TYPE_PALETTE = ['#ef4444', '#0ea5e9', '#14b8a6', '#8b5cf6', '#f59e0b', '#84cc16', '#ec4899', '#06b6d4', '#f97316', '#6366f1'];

  function h(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const key of Object.keys(attrs)) {
        const val = attrs[key];
        if (val === null || val === undefined || val === false) continue;
        if (key === 'class') node.className = val;
        else if (key === 'dataset') Object.assign(node.dataset, val);
        else if (key === 'style' && typeof val === 'object') Object.assign(node.style, val);
        else if (key.startsWith('on') && typeof val === 'function') node.addEventListener(key.slice(2).toLowerCase(), val);
        else node.setAttribute(key, val === true ? '' : String(val));
      }
    }
    appendChildren(node, children);
    return node;
  }
  function appendChildren(node, children) {
    for (const item of children) {
      if (item === null || item === undefined || item === false) continue;
      if (Array.isArray(item)) appendChildren(node, item);
      else if (item instanceof Node) node.appendChild(item);
      else node.appendChild(document.createTextNode(String(item)));
    }
  }
  function clear(node) {
    if (!node) return node;
    while (node.firstChild) node.removeChild(node.firstChild);
    return node;
  }
  function txt(value) {
    if (value === null || value === undefined) return '';
    if (typeof value === 'number' || typeof value === 'boolean') return String(value);
    const dash = String.fromCharCode(0x2014);
    const entity = '&' + 'mdash;';
    const clean = (s) => String(s).split(dash).join('-').split(entity).join('-');
    if (typeof value === 'string') return clean(value);
    try { return clean(JSON.stringify(value)); } catch (e) { return clean(value); }
  }
  function arr(value) { return Array.isArray(value) ? value : []; }
  function obj(value) { return value && typeof value === 'object' && !Array.isArray(value) ? value : {}; }
  function num(value, fallback = 0) {
    const n = Number(value);
    return Number.isFinite(n) ? n : fallback;
  }
  function clamp(v, lo, hi) { return Math.max(lo, Math.min(hi, v)); }
  function fmtNum(v) {
    if (v === null || v === undefined || v === '') return '-';
    const n = Number(v);
    if (!Number.isFinite(n)) return txt(v);
    return n.toLocaleString();
  }
  function fmtPct(v, digits = 1) {
    if (v === null || v === undefined || v === '') return '-';
    const n = Number(v);
    if (!Number.isFinite(n)) return '-';
    return n.toFixed(digits).replace(/\.0$/, '') + '%';
  }
  function fmtFloat(v, digits = 2) {
    if (v === null || v === undefined || v === '') return '-';
    const n = Number(v);
    if (!Number.isFinite(n)) return '-';
    return String(Math.round(n * Math.pow(10, digits)) / Math.pow(10, digits));
  }
  function fmtBytes(n) {
    n = Number(n || 0);
    if (!Number.isFinite(n) || n <= 0) return '0 B';
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    return (n / 1048576).toFixed(1) + ' MB';
  }
  function fmtTime(value) {
    if (!value) return '';
    const s = String(value);
    if (/^\d{2}:\d{2}(:\d{2})?$/.test(s)) return s;
    const d = new Date(s);
    if (Number.isNaN(d.getTime())) return s;
    return d.toLocaleTimeString([], {hour: '2-digit', minute: '2-digit', second: '2-digit'});
  }
  function fmtDateTime(value) {
    if (!value) return '-';
    const s = String(value);
    const d = new Date(s);
    if (Number.isNaN(d.getTime())) return s;
    return d.toLocaleString([], {month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit'});
  }
  function lower(value) { return txt(value).trim().toLowerCase(); }
  function truncate(value, n) {
    const s = txt(value);
    return s.length > n ? s.slice(0, Math.max(0, n - 1)) + '…' : s;
  }
  function sevRank(sev) { const k = lower(sev); return k in SEV_ORDER ? SEV_ORDER[k] : 9; }
  function confRank(level) { const k = lower(level); return k in CONF_ORDER ? CONF_ORDER[k] : 0; }
  function normSeverity(sev) {
    const s = lower(sev);
    if (['critical', 'high', 'medium', 'low', 'info'].includes(s)) return s;
    return 'info';
  }
  function typeColor(kind) {
    const key = lower(kind);
    if (TYPE_COLORS[key]) return TYPE_COLORS[key];
    let hash = 0;
    for (let i = 0; i < key.length; i++) hash = ((hash << 5) - hash + key.charCodeAt(i)) | 0;
    return TYPE_PALETTE[Math.abs(hash) % TYPE_PALETTE.length];
  }
  function sevBadge(sev) {
    const s = normSeverity(sev);
    return h('span', {class: 'badge sev-' + s}, s);
  }
  function confBadge(level) {
    const l = lower(level) || 'lead';
    const safe = ['confirmed', 'likely', 'lead'].includes(l) ? l : 'lead';
    return h('span', {class: 'badge conf-' + safe}, safe);
  }
  function badge(label, cls) { return h('span', {class: 'badge ' + (cls || 'kind')}, txt(label)); }
  function iconSvg(paths) {
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '1.8');
    svg.innerHTML = paths;
    return svg;
  }
  function emptyState(title, text, actionLabel, actionFn) {
    const box = h('div', {class: 'empty-state'});
    box.appendChild(h('div', {class: 'empty-icon', 'aria-hidden': 'true'}, iconSvg('<circle cx="12" cy="12" r="9"/><path d="M12 8v5M12 16h.01"/>')));
    box.appendChild(h('h3', null, title));
    if (text) box.appendChild(h('p', null, text));
    if (actionLabel && actionFn) box.appendChild(h('button', {class: 'btn ghost sm', type: 'button', onclick: actionFn}, actionLabel));
    return box;
  }

  let toastTimer = null;
  function showToast(message) {
    const node = $('toast');
    if (!node) return;
    node.textContent = txt(message);
    node.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { node.hidden = true; }, 2400);
  }

  function fallbackCopy(text) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.left = '-9999px';
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
    ta.remove();
    if (!ok) throw new Error('copy failed');
  }
  async function copyText(value, btn) {
    const text = txt(value);
    try {
      if (navigator.clipboard && window.isSecureContext) await navigator.clipboard.writeText(text);
      else fallbackCopy(text);
      showToast('Copied to clipboard');
      if (btn) {
        const old = btn.textContent;
        btn.textContent = 'Copied';
        btn.classList.add('copied');
        setTimeout(() => { btn.textContent = old; btn.classList.remove('copied'); }, 1400);
      }
    } catch (e) {
      try { fallbackCopy(text); showToast('Copied to clipboard'); }
      catch (e2) { showToast('Copy failed: select text manually'); }
    }
  }
  function copyButton(value, label) {
    const btn = h('button', {class: 'copy-btn', type: 'button', 'aria-label': 'Copy ' + (label || 'value')}, 'Copy');
    btn.addEventListener('click', (ev) => { ev.stopPropagation(); copyText(value, btn); });
    return btn;
  }
  function copyableBlock(value, label, opts) {
    opts = opts || {};
    const wrap = h('div', {class: 'code-block-wrap'});
    const bar = h('div', {style: {display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px', marginBottom: '3px'}});
    bar.appendChild(h('span', {style: {fontSize: '10.5px', color: 'var(--muted)', textTransform: 'uppercase', letterSpacing: '.06em', fontWeight: '700'}}, txt(label || '')));
    bar.appendChild(copyButton(value, label));
    wrap.appendChild(bar);
    wrap.appendChild(h('pre', {class: 'code-block' + (opts.tall ? ' tall' : '')}, txt(value)));
    return wrap;
  }
  const CONNECTION_PREVIEW_LIMIT = 8;
  const DETAIL_PREVIEW_LIMIT = 12;

  function prettyKey(key) {
    return txt(key).replace(/[_-]+/g, ' ').replace(/\b\w/g, c => c.toUpperCase());
  }
  function kvRow(label, value, opts) {
    opts = opts || {};
    if (value === null || value === undefined || value === '') return null;
    const row = h('div', {class: 'detail-row'});
    row.appendChild(h('span', {class: 'dk'}, txt(label)));
    const dv = h('span', {class: 'dv'});
    if (opts.mono) dv.className = 'dv mono';
    dv.textContent = txt(value);
    row.appendChild(dv);
    return row;
  }
  function collapsibleText(title, value, opts) {
    opts = opts || {};
    const text = txt(value);
    if (!text) return null;
    const det = h('details', {class: 'text-details'});
    const sum = h('summary');
    sum.appendChild(h('span', null, txt(title)));
    if (opts.copyValue !== undefined && opts.copyValue !== null && opts.copyValue !== '') {
      sum.appendChild(copyButton(opts.copyValue, opts.copyLabel || title));
    }
    det.appendChild(sum);
    const body = h('div', {class: 'text-details-body'});
    if (opts.preview) body.appendChild(h('div', {class: 'prose', style: {marginBottom: '6px'}}, truncate(opts.preview, 220)));
    if (opts.code) {
      body.appendChild(h('pre', {class: 'code-block' + (opts.tall ? ' tall' : '')}, text));
    } else {
      body.appendChild(h('div', {class: 'prose'}, text));
    }
    det.appendChild(body);
    return det;
  }
  function paramRow(p) {
    const row = h('div', {class: 'param-row'});
    row.appendChild(h('span', {class: 'p-name'}, txt(p.name || p.parameter || 'parameter')));
    if (p.location) row.appendChild(badge(txt(p.location), 'muted sm'));
    const bits = [];
    if (p.method) bits.push(txt(p.method));
    const ep = p.endpoint || p.url;
    if (ep) bits.push(txt(ep));
    if (bits.length) row.appendChild(h('span', {class: 'p-meta mono'}, truncate(bits.join(' '), 140)));
    if (arr(p.tags).length) row.appendChild(h('span', {class: 'p-meta'}, arr(p.tags).join(', ')));
    return row;
  }
  function buildContextModel(selected, detail, merged) {
    const kind = lower(selected.kind || selected.type);
    const base = kind === 'fact' || kind === 'observation' ? (obj(detail && detail.fact).summary ? detail.fact : Object.assign({}, obj(selected.fact), obj(detail && detail.fact)))
      : kind === 'intent' ? (obj(detail && detail.intent).summary ? detail.intent : Object.assign({}, obj(selected.intent), obj(detail && detail.intent)))
      : (kind === 'parameter' || kind === 'param') ? Object.assign({}, obj(selected.parameter), obj(detail && detail.parameter))
      : null;
    if (!base) return {kind: kind, ctx: null, title: ''};
    const ctx = Object.assign({}, base);
    const params = arr(ctx.parameters).length ? arr(ctx.parameters) : arr(selected.parameters);
    if (params.length) ctx.parameters = params;
    const title = kind === 'intent' ? 'Intent details' : (kind === 'fact' || kind === 'observation') ? 'Fact details' : 'Parameter details';
    return {kind: kind, ctx: ctx, title: title};
  }
  function renderContextSection(box, model, merged) {
    if (!model || !model.ctx) return;
    const ctx = model.ctx;
    const sec = h('div', {class: 'inspector-section'});
    sec.appendChild(h('h3', null, model.title));
    const rows = [];
    const pushRow = (label, value, opts) => { const r = kvRow(label, value, opts); if (r) rows.push(r); };
    if (ctx.parameter) pushRow('Parameter', ctx.parameter, {mono: true});
    if (ctx.location) pushRow('Location', ctx.location);
    if (ctx.method) pushRow('Method', ctx.method, {mono: true});
    const endpoint = ctx.endpoint || _urlPathOnlyClient(ctx.target || ctx.url || '');
    if (endpoint) pushRow('Endpoint', endpoint, {mono: true});
    if (ctx.target && ctx.target !== endpoint) pushRow('Target URL', ctx.target, {mono: true});
    if (ctx.direction) pushRow('Direction', ctx.direction);
    if (ctx.gap_type) pushRow('Gap type', ctx.gap_type);
    if (ctx.category) pushRow('Category', ctx.category);
    if (ctx.priority !== undefined && ctx.priority !== null && ctx.priority !== '') pushRow('Priority', ctx.priority);
    if (ctx.source) pushRow('Source', ctx.source);
    if (ctx.status) pushRow('Status', ctx.status);
    if (ctx.result && ctx.result !== ctx.status) pushRow('Result', ctx.result);
    if (ctx.verification_status) pushRow('Verification', ctx.verification_status);
    if (ctx.attempts !== undefined && ctx.attempts !== null && ctx.attempts !== '') pushRow('Attempts', ctx.attempts);
    if (ctx.payload_count !== undefined && ctx.payload_count !== null && ctx.payload_count !== '') pushRow('Payloads tested', ctx.payload_count);
    if (ctx.anomalous_responses !== undefined && ctx.anomalous_responses !== null && ctx.anomalous_responses !== '') pushRow('Anomalous responses', ctx.anomalous_responses);
    if (ctx.finding_count !== undefined && ctx.finding_count !== null && ctx.finding_count !== '') pushRow('Findings', ctx.finding_count);
    if (arr(ctx.signals).length) pushRow('Signals', arr(ctx.signals).join(', '));
    if (ctx.surface_map) pushRow('Endpoints mapped', fmtNum(ctx.endpoint_count || 0));
    if (ctx.surface_map) pushRow('Parameters mapped', fmtNum(ctx.parameter_count || 0));
    for (const r of rows) sec.appendChild(r);
    const params = arr(ctx.parameters);
    if (params.length) {
      const pWrap = h('div', {class: 'param-list'});
      const visibleParams = params.slice(0, 8);
      for (const p of visibleParams) pWrap.appendChild(paramRow(p));
      if (params.length > 8) {
        const extra = h('details', {class: 'text-details'});
        extra.appendChild(h('summary', null, 'Show all ' + fmtNum(params.length) + ' parameters'));
        const extraList = h('div', {class: 'param-list', style: {padding: '0 8px 8px'}});
        for (const p of params.slice(8)) extraList.appendChild(paramRow(p));
        extra.appendChild(extraList);
        pWrap.appendChild(extra);
      }
      const label = ctx.surface_map ? 'Discovered parameters' : 'Parameters';
      sec.appendChild(h('div', {class: 'sub-head'}, label + ' (' + fmtNum(params.length) + ')'));
      sec.appendChild(pWrap);
    }
    if (ctx.focus) {
      const focusTxt = txt(ctx.focus);
      if (focusTxt.length > 240) sec.appendChild(collapsibleText('Focus', focusTxt, {preview: truncate(focusTxt, 180)}));
      else sec.appendChild(h('div', {class: 'prose', style: {marginTop: '6px'}}, focusTxt));
    }
    if (ctx.analysis_summary) sec.appendChild(collapsibleText('Analysis summary', ctx.analysis_summary, {preview: truncate(ctx.analysis_summary, 170)}));
    if (ctx.result_summary) sec.appendChild(collapsibleText('Result summary', ctx.result_summary, {preview: truncate(ctx.result_summary, 170)}));
    if (arr(ctx.top_hits).length) {
      const hits = arr(ctx.top_hits).slice(0, 4);
      const list = h('div', {class: 'param-list'});
      for (const hit of hits) {
        const row = h('div', {class: 'param-row'});
        row.appendChild(h('span', {class: 'p-name'}, truncate(txt(hit.payload || '(empty)'), 60)));
        const bits = [];
        if (hit.status !== undefined && hit.status !== null) bits.push('status ' + txt(hit.status));
        if (hit.length !== undefined && hit.length !== null) bits.push(txt(hit.length) + ' bytes');
        if (hit.category) bits.push(txt(hit.category));
        if (bits.length) row.appendChild(h('span', {class: 'p-meta'}, bits.join(', ')));
        list.appendChild(row);
      }
      sec.appendChild(h('div', {class: 'sub-head'}, 'Top responses'));
      sec.appendChild(list);
    }
    box.appendChild(sec);
  }
  function _urlPathOnlyClient(value) {
    const s = txt(value);
    if (!s) return '';
    try {
      const u = new URL(s);
      if (u.protocol === 'http:' || u.protocol === 'https:') return u.pathname || '/';
    } catch (e) {
      return s;
    }
    return s;
  }

  /* ------------------------------------------------------------- app state */
  let initialPayload = {};
  try {
    const initialEl = $('zipia-initial-data');
    initialPayload = JSON.parse((initialEl && initialEl.textContent) || '{}') || {};
  } catch (e) { initialPayload = {}; }

  function normalizeGraphPayload(payload) {
    const p = obj(payload);
    const nodes = arr(p.nodes).filter(n => n && typeof n === 'object').map((n, idx) => {
      const kind = txt(n.kind || n.type || 'node').trim() || 'node';
      const extra = Object.assign({}, obj(n.extra));
      if (n.data && typeof n.data === 'object' && !Array.isArray(n.data)) {
        for (const k of Object.keys(n.data)) {
          if (extra[k] === undefined && (typeof n.data[k] !== 'object' || n.data[k] === null)) extra[k] = n.data[k];
        }
      }
      const summary = txt(n.summary || n.readable_summary || extra.summary || '');
      const fact = obj(n.fact);
      const intent = obj(n.intent);
      const parameter = obj(n.parameter);
      return {
        id: txt(n.id || ('node:' + idx)),
        type: kind,
        kind: kind,
        label: txt(n.label || n.title || extra.summary || n.id || ('node ' + idx)),
        summary: summary,
        fact: fact,
        intent: intent,
        parameter: parameter,
        parameters: arr(n.parameters || fact.parameters || intent.parameters || parameter.parameters),
        risk_tags: arr(n.risk_tags || n.tags).map(txt).filter(Boolean),
        extra: extra,
        status: n.status !== undefined ? n.status : extra.status,
        verified: n.verified !== undefined ? !!n.verified : extra.verified,
        _raw: n
      };
    });
    const byId = new Map();
    const uniqueNodes = [];
    for (const n of nodes) {
      if (!byId.has(n.id)) { byId.set(n.id, n); uniqueNodes.push(n); }
    }
    const edges = [];
    for (const e of arr(p.edges)) {
      if (!e || typeof e !== 'object') continue;
      const from = txt(e.from || e.source);
      const to = txt(e.to || e.target);
      if (!from || !to || !byId.has(from) || !byId.has(to)) continue;
      edges.push({from: from, to: to, type: txt(e.type || 'edge') || 'edge', label: txt(e.label || e.type || '')});
    }
    return {
      nodes: uniqueNodes,
      edges: edges,
      summary: obj(p.summary),
      sequences: arr(p.sequences),
      target: txt(p.target || ''),
      version: txt(p.version || ''),
      generated_at: txt(p.generated_at || ''),
      live: p.live !== false,
      revision: num(p.revision, 0)
    };
  }

  const APP = {
    offline: !(location.protocol === 'http:' || location.protocol === 'https:'),
    onlineAttempted: false,
    connection: 'connecting',
    view: 'overview',
    graph: normalizeGraphPayload(initialPayload),
    overview: null,
    findingsData: null,
    coverageData: null,
    stateData: null,
    activity: [],
    health: null,
    revision: num(initialPayload.revision, 0),
    seq: 0,
    lastPollSeq: null,
    lastPollRev: null,
    refreshing: false,
    pendingRefresh: null,
    refreshTimer: null,
    pollTimer: null,
    pollFailures: 0,
    eventSource: null,
    selectedFindingId: null,
    selectedFindingTab: 'findings',
    selectedNodeId: null,
    graphDetailCache: {},
    findingFilters: {tab: 'findings', query: '', severity: 'all', confidence: 'all', sort: 'severity'},
    activityFilter: {query: '', kinds: new Set()},
    coverageFilters: {ep: '', param: '', gap: ''},
    searchTokens: 0,
    searchResults: [],
    showAllConnections: false,
    theme: 'dark',
    meta: {
      target: txt(initialPayload.target || (document.getElementById('target-label') || {}).textContent || 'target'),
      version: txt(initialPayload.version || ''),
      generated_at: txt(initialPayload.generated_at || ''),
      live: initialPayload.live !== false
    }
  };

  function apiJson(path, opts) {
    opts = opts || {};
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), opts.timeout || 12000);
    return fetch(path, {cache: 'no-store', headers: {'Accept': 'application/json'}, signal: controller.signal})
      .then((res) => {
        if (!res.ok) {
          const err = new Error('HTTP ' + res.status);
          err.status = res.status;
          throw err;
        }
        return res.json();
      })
      .finally(() => clearTimeout(timer));
  }

  function setConnection(state, label) {
    APP.connection = state;
    const badgeEl = $('conn-badge');
    const textEl = $('conn-text');
    if (badgeEl) badgeEl.dataset.state = state;
    if (textEl) textEl.textContent = label;
  }

  /* --------------------------------------------------------- derived data */
  function deriveFindingsData() {
    const findings = [];
    const leads = [];
    for (const n of APP.graph.nodes) {
      const kind = lower(n.kind || n.type);
      if (kind !== 'finding' && kind !== 'lead') continue;
      const ex = Object.assign({}, obj(n.extra));
      const verified = n.verified === true || ex.verified === true || lower(ex.status) === 'verified';
      const explicit = lower(ex.confidence_level);
      let level = ['confirmed', 'likely', 'lead'].includes(explicit) ? explicit : (verified ? 'confirmed' : 'lead');
      let poc = ex.poc;
      let steps = ex.steps_to_reproduce;
      let request = ex.request;
      let response = ex.response;
      if (poc && typeof poc === 'object') {
        request = request || poc.http_request || '';
        response = response || poc.response_snippet || '';
        steps = steps || poc.steps || [];
        poc = poc.curl || '';
      }
      if (steps && !Array.isArray(steps)) steps = [txt(steps)];
      const item = {
        id: txt(ex.id || n.id),
        title: txt(ex.title || n.label || n.id),
        severity: normSeverity(ex.severity || 'info'),
        category: txt(ex.category || ''),
        summary: txt(ex.summary || ex.description || ''),
        description: txt(ex.description || ex.summary || ''),
        evidence: txt(ex.evidence || ex.summary || ''),
        recommendation: txt(ex.recommendation || ''),
        confidence: ex.confidence !== undefined ? Number(ex.confidence) : null,
        confidence_level: level,
        verified: !!verified,
        status: txt(ex.status || n.status || ''),
        source: 'graph',
        payload: txt(ex.payload || ''),
        payload_short: truncate(ex.payload || '', 120),
        url: txt(ex.url || ex.endpoint || ''),
        method: txt(ex.method || ''),
        parameter: txt(ex.param || ex.parameter || ''),
        affected_endpoints: arr(ex.affected_endpoints).concat(ex.url ? [txt(ex.url)] : []).filter(Boolean),
        poc: txt(poc || ''),
        curl: txt(poc || ''),
        steps_to_reproduce: arr(steps).map(txt).filter(Boolean),
        request: typeof request === 'string' ? request : txt(request || ''),
        response: typeof response === 'string' ? response : txt(response || ''),
        evidence_refs: arr(ex.evidence_refs),
        owasp_refs: arr(ex.owasp_refs),
        lead: kind === 'lead',
        created_at: txt(ex.created_at || ''),
        updated_at: txt(ex.updated_at || '')
      };
      if (kind === 'lead') leads.push(item); else findings.push(item);
    }
    findings.sort((a, b) => sevRank(a.severity) - sevRank(b.severity) || confRank(b.confidence_level) - confRank(a.confidence_level) || a.title.localeCompare(b.title));
    leads.sort((a, b) => sevRank(a.severity) - sevRank(b.severity) || a.title.localeCompare(b.title));
    const levels = {confirmed: 0, likely: 0, lead: 0};
    const severity_counts = {critical: 0, high: 0, medium: 0, low: 0, info: 0};
    for (const item of findings.concat(leads)) {
      const lv = levels[item.confidence_level] !== undefined ? item.confidence_level : 'lead';
      levels[lv]++;
      severity_counts[item.severity] = (severity_counts[item.severity] || 0) + 1;
    }
    return {
      findings: findings, leads: leads, count: findings.length, leads_count: leads.length, total: findings.length + leads.length,
      confidence_levels: levels, severity_counts: severity_counts,
      verified_count: findings.concat(leads).filter(x => x.verified).length,
      target: APP.graph.target || '', version: APP.graph.version || '', revision: APP.graph.revision || 0, generated_at: APP.graph.generated_at || ''
    };
  }

  function deriveCoverageData() {
    const node_types = {};
    for (const n of APP.graph.nodes) { const k = lower(n.kind || n.type) || 'node'; node_types[k] = (node_types[k] || 0) + 1; }
    const edge_types = {};
    for (const e of APP.graph.edges) { const k = lower(e.type) || 'edge'; edge_types[k] = (edge_types[k] || 0) + 1; }
    const findingsData = APP.findingsData || deriveFindingsData();
    const summary = obj(APP.graph.summary);
    const epTotal = num(node_types.endpoint, num(summary.endpoints, num(summary.mapped_endpoints, 0)));
    const paramTotal = num(node_types.parameter, num(summary.mapped_parameters, num(summary.parameters, 0)));
    const emptySummary = {
      target: APP.graph.target || '',
      endpoints: {total: epTotal, executed: 0, verified: 0},
      parameters: {total: paramTotal, tested: 0, verified: 0},
      headers: {total: 0, tested: 0}, cookies: {total: 0, tested: 0},
      categories: {total: 0, tested: 0, verified: []},
      auth_contexts: {}, tasks: {total: 0, in_progress: 0, completed: 0, recovered: 0},
      gap_count: 0, gap_types: {},
      coverage_pct: {endpoints: 0, parameters: 0, headers: 0, cookies: 0},
      coverage_pct_percent: {endpoints: 0, parameters: 0, headers: 0, cookies: 0},
      completion: {complete: false, gap_count: 0, blocking_count: 0, reasons: [], conditions: {}},
      complete: false, updated_at: ''
    };
    return {
      counts: {nodes: APP.graph.nodes.length, edges: APP.graph.edges.length, findings: findingsData.findings.length, leads: findingsData.leads.length, endpoints: epTotal, parameters: paramTotal, identities: node_types.identity || 0, resources: node_types.resource || 0, responses: node_types.response || 0},
      node_types: node_types, edge_types: edge_types, summary: summary,
      target: APP.graph.target || '', version: APP.graph.version || '', revision: APP.graph.revision || 0, generated_at: APP.graph.generated_at || '',
      coverage_pct: 0, endpoint_coverage_pct: 0, parameter_coverage_pct: 0,
      coverage_ledger: {available: false, source: '', kind: '', updated_at: '', summary: emptySummary},
      coverage: {available: false, pct: 0, endpoints: emptySummary.endpoints, parameters: emptySummary.parameters, headers: emptySummary.headers, cookies: emptySummary.cookies, categories: emptySummary.categories, auth_contexts: {}, tasks: emptySummary.tasks, coverage_pct: emptySummary.coverage_pct, coverage_pct_percent: emptySummary.coverage_pct_percent, completion: emptySummary.completion, complete: false, gap_count: 0, gap_types: {}, updated_at: ''},
      gaps: [], gap_queue: [], gap_count: 0, gap_types: {},
      endpoints: [], parameters: [], headers: [], cookies: [], categories: [], auth_contexts: {}, tasks: [],
      required_test_classes: [], completion: emptySummary.completion,
      evidence: {total_findings: findingsData.findings.length, total_leads: findingsData.leads.length, verified_findings: findingsData.verified_count, confidence_levels: findingsData.confidence_levels, confirmed: findingsData.confidence_levels.confirmed, likely: findingsData.confidence_levels.likely, lead: findingsData.confidence_levels.lead},
      confidence_levels: findingsData.confidence_levels
    };
  }

  function deriveStateData() {
    const findingsData = APP.findingsData || deriveFindingsData();
    return {
      offline: APP.offline,
      artifacts: {}, testability: {available: false, total: 0, counts: {TEST: 0, SKIP: 0, DEFER: 0}, deferred_pending: 0, reasons: {}, top_reasons: [], deferred: [], recent: []},
      coverage: {available: false, summary: {}, completion: {}, gap_count: 0, gaps: []},
      outcome: {available: false, total: 0, positive: 0, negative: 0, precision: 0, precision_available: false, recent: [], by_category: {}, by_confidence_level: {}},
      novelty: {available: false, entries: 0, entries_count: 0, seen_count: 0, hashes_count: 0, pre_triage: {}, recent: []},
      task_state: {available: false, total: 0, status_counts: {}, completed: 0, in_progress: 0, pending: 0, interrupted: 0, recovered: 0, interrupted_events: [], recovered_events: [], tasks: [], checkpoint_history: []},
      tasks: {total: 0, completed: 0, in_progress: 0, pending: 0, interrupted: 0, recovered: 0, status_counts: {}},
      precision: {precision: 0, precision_available: false, confirmed: 0, false_positive: 0, denominator: 0, by_category: {}, by_confidence_level: {}},
      confidence_levels: findingsData.confidence_levels, phases: [], phase_counts: {}, flags: {},
      scheduler: {phases: [], phase_counts: {}, flags: {}, decision_cache: {entries: 0, pre_triage: {}}, chaining: {}, agent_graph: {}},
      report: {available: false, status: '', goal: '', closed_reason: ''}
    };
  }

  function deriveOverviewData() {
    const findingsData = APP.findingsData || deriveFindingsData();
    const cov = APP.coverageData || deriveCoverageData();
    const st = APP.stateData || deriveStateData();
    const summary = obj(APP.graph.summary);
    const counts = obj(cov.counts);
    const nodeTypes = obj(cov.node_types);
    const covPct = num(cov.coverage_pct, 0);
    const gaps = num(cov.gap_count, num(cov.gap_types ? Object.values(cov.gap_types).reduce((a, b) => a + num(b, 0), 0) : 0, 0));
    const levels = obj(findingsData.confidence_levels);
    const precision = obj(st.precision);
    const taskState = obj(st.task_state);
    const metrics = {
      nodes: APP.graph.nodes.length, edges: APP.graph.edges.length,
      findings: findingsData.findings.length, leads: findingsData.leads.length,
      endpoints: num(counts.endpoints, num(nodeTypes.endpoint, num(summary.endpoints, 0))),
      parameters: num(counts.parameters, num(nodeTypes.parameter, num(summary.mapped_parameters, 0))),
      identities: num(nodeTypes.identity, 0), resources: num(nodeTypes.resource, 0), responses: num(nodeTypes.response, 0),
      goals: num(nodeTypes.goal, 0), intents: num(nodeTypes.intent, 0), facts: num(nodeTypes.fact, 0),
      verified: num(findingsData.verified_count, 0), confirmed: num(levels.confirmed, 0), likely: num(levels.likely, 0), lead: num(levels.lead, 0),
      confidence_levels: {confirmed: num(levels.confirmed, 0), likely: num(levels.likely, 0), lead: num(levels.lead, 0)},
      coverage_pct: covPct, coverage_percent: covPct, gaps: gaps, precision: precision,
      precision_value: precision.precision_available ? precision.precision : null,
      phases: obj(st.phase_counts), phase_counts: obj(st.phase_counts), phases_count: arr(st.phases).length,
      tasks: {total: num(taskState.total, 0), completed: num(taskState.completed, 0), in_progress: num(taskState.in_progress, 0), pending: num(taskState.pending, 0), interrupted: num(taskState.interrupted, 0), recovered: num(taskState.recovered, 0), status_counts: obj(taskState.status_counts)},
      task_state: {total: num(taskState.total, 0), completed: num(taskState.completed, 0), in_progress: num(taskState.in_progress, 0), pending: num(taskState.pending, 0), interrupted: num(taskState.interrupted, 0), recovered: num(taskState.recovered, 0), status_counts: obj(taskState.status_counts)}
    };
    const status = txt(summary.status || (APP.graph.nodes.length ? 'live' : 'waiting'));
    return {
      target: APP.meta.target || APP.graph.target || '', version: APP.meta.version || APP.graph.version || '',
      status: status, revision: APP.revision, generated_at: APP.graph.generated_at || '', live: APP.graph.live !== false,
      summary: metrics, metrics: metrics, counts: {nodes: metrics.nodes, edges: metrics.edges, findings: metrics.findings, leads: metrics.leads, endpoints: metrics.endpoints, parameters: metrics.parameters, identities: metrics.identities, resources: metrics.resources, responses: metrics.responses},
      confidence_levels: metrics.confidence_levels, precision: precision, phases: arr(st.phases), phase_counts: obj(st.phase_counts),
      tasks: metrics.tasks, task_state: metrics.task_state,
      coverage: {available: !!cov.coverage && cov.coverage.available !== false, coverage_pct: covPct, endpoints: obj(obj(cov.coverage).endpoints), parameters: obj(obj(cov.coverage).parameters), gaps: gaps, gap_types: obj(cov.gap_types), complete: !!(cov.coverage && cov.coverage.complete), updated_at: txt(obj(cov.coverage).updated_at)},
      recent_findings: findingsData.findings.slice(0, 5).map(compactFinding), recent_leads: findingsData.leads.slice(0, 5).map(compactFinding),
      artifacts: {}, state_status: {}, finding: {goal: txt(obj(st.report).goal), closed_reason: txt(obj(st.report).closed_reason)}
    };
  }
  function compactFinding(item) {
    return {
      id: item.id, title: item.title, severity: item.severity, category: item.category,
      confidence: item.confidence, confidence_level: item.confidence_level, verified: item.verified,
      summary: truncate(item.summary || item.evidence || '', 300), url: item.url, method: item.method,
      affected_endpoints: arr(item.affected_endpoints).slice(0, 4), created_at: item.created_at
    };
  }

  function ensureDerived() {
    if (!APP.findingsData) APP.findingsData = deriveFindingsData();
    if (!APP.coverageData) APP.coverageData = deriveCoverageData();
    if (!APP.stateData) APP.stateData = deriveStateData();
    if (!APP.overview) APP.overview = deriveOverviewData();
  }
  function getFindings() { ensureDerived(); return APP.findingsData; }
  function getOverview() { ensureDerived(); return APP.overview; }
  function getCoverage() { ensureDerived(); return APP.coverageData; }
  function getState() { ensureDerived(); return APP.stateData; }

  /* --------------------------------------------------- payload application */
  function applyGraphPayload(payload, opts) {
    const normalized = normalizeGraphPayload(payload);
    APP.graph = normalized;
    APP.graph = normalized;
    if (payload && payload.target) APP.meta.target = txt(payload.target);
    if (payload && payload.version) APP.meta.version = txt(payload.version);
    if (payload && payload.generated_at) APP.meta.generated_at = txt(payload.generated_at);
    if (payload && payload.live !== undefined) APP.meta.live = payload.live !== false;
    APP.revision = Math.max(APP.revision, num(payload && payload.revision, 0));
    // Derived caches may be stale after graph changes. Keep backend data but let
    // missing endpoints fall back to the fresh graph.
    if (!APP._backendData) { APP.findingsData = null; APP.coverageData = null; APP.overview = null; }
    syncGraph(normalized, opts || {});
  }
  function applyPayload(name, value) {
    if (name === 'graph') { applyGraphPayload(value, {}); return; }
    if (name === 'overview') {
      APP.overview = value;
      if (value && value.target) APP.meta.target = txt(value.target);
      if (value && value.version) APP.meta.version = txt(value.version);
      if (value && value.generated_at) APP.meta.generated_at = txt(value.generated_at);
      if (value && value.revision !== undefined) APP.revision = Math.max(APP.revision, num(value.revision, 0));
      return;
    }
    if (name === 'findings') { APP.findingsData = value; APP._backendFindings = true; return; }
    if (name === 'coverage') { APP.coverageData = value; APP._backendCoverage = true; return; }
    if (name === 'state') { APP.stateData = value; APP._backendState = true; return; }
    if (name === 'activity') { APP.activity = arr(value && value.activity); return; }
    if (name === 'health') {
      APP.health = value;
      if (value) {
        APP.seq = Math.max(APP.seq, num(value.seq, 0));
        if (value.target) APP.meta.target = txt(value.target);
        if (value.version) APP.meta.version = txt(value.version);
      }
      return;
    }
  }
  function validateSelections() {
    const fd = getFindings();
    const all = fd.findings.concat(fd.leads);
    if (APP.selectedFindingId && !all.some(x => x.id === APP.selectedFindingId)) APP.selectedFindingId = null;
    if (APP.selectedNodeId && !G.byId.has(APP.selectedNodeId)) { APP.selectedNodeId = null; G.selectedId = null; }
  }

  const ENDPOINT_MAP = {
    graph: '/api/graph', overview: '/api/overview', findings: '/api/findings',
    coverage: '/api/coverage', state: '/api/state', activity: '/api/activity', health: '/api/health'
  };
  function refreshFromBackend(sections) {
    if (APP.offline && !APP.onlineAttempted) return Promise.resolve();
    if (APP.refreshing) { APP.pendingRefresh = sections || 'all'; return Promise.resolve(); }
    APP.refreshing = true;
    const wanted = sections && sections !== 'all' ? arr(sections) : ['graph', 'overview', 'findings', 'coverage', 'state', 'activity'];
    const names = wanted.filter(n => ENDPOINT_MAP[n]);
    return Promise.allSettled(names.map(n => apiJson(ENDPOINT_MAP[n]).then(v => ({name: n, value: v}))))
      .then((results) => {
        let ok = 0;
        for (const res of results) {
          if (res.status === 'fulfilled' && res.value) {
            ok++;
            applyPayload(res.value.name, res.value.value);
          }
        }
        if (ok > 0) {
          APP._backendData = true;
          validateSelections();
          ensureDerived();
          renderActiveView();
          renderSidebarSummary();
          updateHeaderMeta();
          if (!APP.eventSource && !APP.offline) { /* keep current poll/live state */ }
        } else if (!APP.eventSource) {
          showToast('Unable to reach the live server');
        }
      })
      .finally(() => {
        APP.refreshing = false;
        const pending = APP.pendingRefresh;
        APP.pendingRefresh = null;
        if (pending) {
          const secs = pending === 'all' ? null : pending;
          setTimeout(() => refreshFromBackend(secs), 80);
        }
      });
  }
  function scheduleRefresh(sections, delay) {
    if (APP.offline) return;
    clearTimeout(APP.refreshTimer);
    APP.refreshTimer = setTimeout(() => { APP.refreshTimer = null; refreshFromBackend(sections); }, delay === undefined ? 240 : delay);
  }

  /* ---------------------------------------------------- SSE + polling */
  function startPolling() {
    if (APP.offline) return;
    if (APP.pollTimer) return;
    APP.pollTimer = setInterval(pollHealth, 4500);
    pollHealth();
  }
  function stopPolling() {
    if (APP.pollTimer) { clearInterval(APP.pollTimer); APP.pollTimer = null; }
  }
  function pollHealth() {
    if (APP.offline || APP.refreshing) return;
    apiJson('/api/health', {timeout: 6000}).then((health) => {
      APP.pollFailures = 0;
      if (APP.connection !== 'live') setConnection('polling', 'Polling');
      if (health) {
        const changed = APP.lastPollSeq !== null && (num(health.seq, 0) !== APP.lastPollSeq || num(health.revision, 0) !== APP.lastPollRev);
        if (APP.lastPollSeq === null) changed = true;
        APP.lastPollSeq = num(health.seq, 0);
        APP.lastPollRev = num(health.revision, 0);
        APP.seq = Math.max(APP.seq, num(health.seq, 0));
        if (changed) refreshFromBackend(null);
      }
    }).catch(() => {
      APP.pollFailures++;
      if (APP.pollFailures >= 2 && APP.connection !== 'snapshot') setConnection('offline', 'Offline');
    });
  }
  function connectEvents() {
    if (typeof EventSource === 'undefined') { startPolling(); return; }
    try {
      const es = new EventSource('/api/events');
      APP.eventSource = es;
      es.onopen = () => {
        setConnection('live', 'Live');
        APP.pollFailures = 0;
        stopPolling();
      };
      es.onmessage = (ev) => {
        let msg = {};
        try { msg = JSON.parse(ev.data || '{}') || {}; } catch (e) { return; }
        const newSeq = num(msg.seq, 0);
        const newRev = num(msg.revision, APP.revision);
        const msgKind = txt(msg.kind || 'graph');
        const revChanged = newRev > APP.revision;
        if (newSeq === APP.seq && !revChanged) {
          if (APP.lastPollSeq === null) {
            APP.lastPollSeq = newSeq;
            APP.lastPollRev = newRev;
          }
          return;
        }
        if (newSeq !== APP.seq || revChanged) {
          APP.seq = Math.max(APP.seq, newSeq);
          APP.revision = Math.max(APP.revision, newRev);
          APP.lastPollSeq = APP.seq;
          APP.lastPollRev = APP.revision;
          if (revChanged) scheduleRefresh(null, 260);
          else if (msgKind === 'activity') scheduleRefresh(['activity', 'overview'], 160);
          else scheduleRefresh(null, 260);
        }
      };
      es.onerror = () => {
        if (APP.connection === 'live' || APP.connection === 'connecting') setConnection('reconnecting', 'Reconnecting');
        startPolling();
      };
    } catch (e) {
      startPolling();
    }
  }

  async function bootstrapBackend() {
    APP.onlineAttempted = true;
    const names = ['graph', 'overview', 'findings', 'coverage', 'state', 'activity', 'health'];
    const results = await Promise.allSettled(names.map(n => apiJson(ENDPOINT_MAP[n]).then(v => ({name: n, value: v}))));
    let ok = 0;
    for (const res of results) {
      if (res.status === 'fulfilled' && res.value) {
        ok++;
        applyPayload(res.value.name, res.value.value);
      }
    }
    if (ok === 0) {
      APP.offline = true;
      setConnection('snapshot', 'Snapshot');
      ensureDerived();
      renderAll();
      showToast('Live API unavailable. Showing saved snapshot.');
      return;
    }
    APP.offline = false;
    APP._backendData = true;
    if (APP.health) {
      APP.lastPollSeq = num(APP.health.seq, APP.seq);
      APP.lastPollRev = num(APP.health.revision, 0);
    }
    validateSelections();
    ensureDerived();
    setConnection('live', 'Live');
    renderAll();
    connectEvents();
  }
  function manualRefresh() {
    if (APP.offline) {
      bootstrapBackend().then(() => { if (!APP.offline) showToast('Reconnected to live server'); });
      return;
    }
    refreshFromBackend(null).then(() => showToast('Refreshed'));
  }

  /* ------------------------------------------------------------- theme */
  function refreshGraphColors() {
    const cs = getComputedStyle(document.documentElement);
    const get = (name, fallback) => (cs.getPropertyValue(name) || '').trim() || fallback;
    G.colors = {
      panel: get('--panel', '#0d0d10'), panel2: get('--panel-2', '#141418'),
      ink: get('--ink', '#f5f5f7'), muted: get('--muted', '#9a9aa8'),
      line: get('--line', '#24242b'), lineStrong: get('--line-strong', '#3a3a45'),
      accent: get('--accent', '#7aa7ff'), bg: get('--bg', '#000000')
    };
  }
  function applyTheme(theme, opts) {
    opts = opts || {};
    APP.theme = theme === 'light' ? 'light' : 'dark';
    document.documentElement.dataset.theme = APP.theme;
    if (opts.persist !== false) {
      try { localStorage.setItem('zipia-theme', APP.theme); } catch (e) {}
    }
    const btn = $('theme-btn');
    if (btn) {
      const nextLabel = APP.theme === 'dark' ? 'Light theme' : 'Dark theme';
      const title = 'Switch to ' + nextLabel.toLowerCase();
      btn.title = title;
      btn.setAttribute('aria-label', title);
      btn.setAttribute('aria-pressed', APP.theme === 'light' ? 'true' : 'false');
      btn.dataset.theme = APP.theme;
      const labelEl = $('theme-label');
      if (labelEl) labelEl.textContent = nextLabel;
    }
    refreshGraphColors();
    scheduleGraphDraw();
  }
  function cycleTheme() {
    applyTheme(APP.theme === 'dark' ? 'light' : 'dark');
    showToast('Theme: ' + (APP.theme === 'dark' ? 'Dark' : 'Light'));
  }
  function initTheme() {
    let saved = 'dark';
    try {
      const stored = localStorage.getItem('zipia-theme');
      if (stored === 'light' || stored === 'dark') saved = stored;
    } catch (e) {}
    applyTheme(saved, {persist: false});
  }

  /* --------------------------------------------------------- header / sidebar */
  function updateHeaderMeta() {
    ensureDerived();
    const target = APP.meta.target || getOverview().target || 'target';
    const targetEl = $('target-label');
    if (targetEl) { targetEl.textContent = target; targetEl.title = target; }
    const versionEl = $('side-version');
    if (versionEl) versionEl.textContent = txt(APP.meta.version || getOverview().version || '');
    document.title = 'ZIPIA · ' + target;
  }
  function renderSidebarSummary() {
    const box = $('side-summary');
    if (!box) return;
    ensureDerived();
    const ov = getOverview();
    const m = obj(ov.metrics);
    clear(box);
    box.appendChild(h('div', {class: 'ss-title'}, h('span', {class: 'target-dot', 'aria-hidden': 'true'}), h('span', null, 'Live snapshot')));
    const lines = [
      ['Findings', fmtNum(m.findings)], ['Verified', fmtNum(m.verified)],
      ['Leads', fmtNum(m.leads)], ['Coverage', fmtPct(m.coverage_pct)],
      ['Gaps', fmtNum(m.gaps)], ['Tasks', fmtNum(obj(m.task_state).total)]
    ];
    for (const pair of lines) {
      box.appendChild(h('div', {class: 'ss-line'}, h('span', null, pair[0]), h('b', null, pair[1])));
    }
    const graphCount = $('nav-count-graph'); if (graphCount) graphCount.textContent = fmtNum(APP.graph.nodes.length);
    const findCount = $('nav-count-findings'); if (findCount) findCount.textContent = fmtNum(num(m.findings, 0) + num(m.leads, 0));
    const covCount = $('nav-count-coverage'); if (covCount) covCount.textContent = fmtNum(num(m.gaps, 0));
    const actCount = $('nav-count-activity'); if (actCount) actCount.textContent = fmtNum(APP.activity.length);
  }

  /* ------------------------------------------------------------ navigation */
  function closeSidebar() {
    const sb = $('sidebar'); const bd = $('sidebar-backdrop'); const mb = $('menu-btn');
    if (sb) sb.classList.remove('open');
    if (bd) bd.hidden = true;
    if (mb) mb.setAttribute('aria-expanded', 'false');
  }
  function openSidebar() {
    const sb = $('sidebar'); const bd = $('sidebar-backdrop'); const mb = $('menu-btn');
    if (sb) sb.classList.add('open');
    if (bd) bd.hidden = false;
    if (mb) mb.setAttribute('aria-expanded', 'true');
  }
  function gotoView(view, opts) {
    opts = opts || {};
    if (!VIEWS.includes(view)) view = 'overview';
    APP.view = view;
    document.querySelectorAll('.nav-item').forEach(btn => {
      const active = btn.dataset.view === view;
      btn.classList.toggle('active', active);
      if (active) btn.setAttribute('aria-current', 'page'); else btn.removeAttribute('aria-current');
    });
    document.querySelectorAll('.view').forEach(panel => panel.classList.toggle('active', panel.dataset.viewPanel === view));
    closeSidebar();
    renderView(view);
    if (view === 'graph') {
      requestAnimationFrame(() => {
        resizeGraphCanvas();
        if (!G.userView) fitGraph();
        scheduleGraphDraw();
      });
    }
    if (opts.focus) {
      const target = $(opts.focus);
      if (target && typeof target.focus === 'function') target.focus();
    }
  }
  function renderActiveView() {
    renderView(APP.view);
  }
  function renderView(view) {
    ensureDerived();
    if (view === 'overview') renderOverview();
    else if (view === 'graph') renderGraphView();
    else if (view === 'findings') renderFindings();
    else if (view === 'coverage') renderCoverage();
    else if (view === 'activity') renderActivity();
    else if (view === 'state') renderState();
    renderSidebarSummary();
    updateHeaderMeta();
  }
  function renderAll() {
    ensureDerived();
    renderSidebarSummary();
    updateHeaderMeta();
    renderActiveView();
  }

  /* ------------------------------------------------------------ graph engine */
  const G = {
    nodes: [], edges: [], byId: new Map(), adj: new Map(),
    typeCounts: {}, edgeTypeCounts: {},
    hiddenTypes: new Set(), positions: new Map(),
    structureKey: '',
    view: {x: 0, y: 0, k: 1}, userView: false,
    width: 0, height: 0, dpr: 1,
    canvas: null, ctx: null, minimap: null, mctx: null,
    mmWidth: 156, mmHeight: 104,
    colors: {},
    hoverNode: null, hoverEdge: null,
    dragging: null, panning: null, pointers: new Map(), pinch: null,
    selectedId: null, search: '', searchMatches: new Set(),
    showEdgeLabels: true,
    rafPending: false,
    bound: false,
    minimapMap: null
  };
  APP.graphDetailPending = new Set();

  function hashString(str) {
    let hash = 2166136261;
    for (let i = 0; i < str.length; i++) {
      hash ^= str.charCodeAt(i);
      hash = Math.imul(hash, 16777619);
    }
    return (hash >>> 0).toString(16);
  }
  function roundedRect(ctx, x, y, w, h, r) {
    const rad = Math.min(r, w / 2, h / 2);
    ctx.beginPath();
    ctx.moveTo(x + rad, y);
    ctx.lineTo(x + w - rad, y);
    ctx.quadraticCurveTo(x + w, y, x + w, y + rad);
    ctx.lineTo(x + w, y + h - rad);
    ctx.quadraticCurveTo(x + w, y + h, x + w - rad, y + h);
    ctx.lineTo(x + rad, y + h);
    ctx.quadraticCurveTo(x, y + h, x, y + h - rad);
    ctx.lineTo(x, y + rad);
    ctx.quadraticCurveTo(x, y, x + rad, y);
    ctx.closePath();
  }
  function worldToScreen(wx, wy) { return [wx * G.view.k + G.view.x, wy * G.view.k + G.view.y]; }
  function screenToWorld(sx, sy) { return [(sx - G.view.x) / G.view.k, (sy - G.view.y) / G.view.k]; }
  function graphScreenPos(ev) {
    const rect = G.canvas.getBoundingClientRect();
    return [ev.clientX - rect.left, ev.clientY - rect.top];
  }
  function typeCountOf(kind) { return num(G.typeCounts[lower(kind)], 0); }

  function baseNodeRadius(n) {
    const kind = lower(n.kind);
    let base = 7;
    if (kind === 'finding' || kind === 'lead') base = 9.5;
    else if (kind === 'goal') base = 9;
    else if (kind === 'endpoint' || kind === 'identity') base = 8;
    else if (kind === 'response' || kind === 'intent') base = 7.2;
    else if (kind === 'fact' || kind === 'parameter') base = 6.5;
    const deg = arr(G.adj.get(n.id)).length;
    base += Math.min(4.5, Math.sqrt(deg) * 1.55);
    if (G.nodes.length > 420) base *= 0.86;
    return base;
  }
  function nodeScreenRadius(n) {
    return Math.max(4, baseNodeRadius(n) * clamp(G.view.k, 0.55, 1.7));
  }

  function syncGraph(graph, opts) {
    opts = opts || {};
    const nodes = arr(graph && graph.nodes).map((n) => ({
      id: txt(n.id), type: txt(n.kind || n.type || 'node'), kind: txt(n.kind || n.type || 'node'),
      label: txt(n.label || n.id), summary: txt(n.summary || ''),
      fact: obj(n.fact), intent: obj(n.intent), parameter: obj(n.parameter),
      parameters: arr(n.parameters || obj(n.fact).parameters || obj(n.intent).parameters || obj(n.parameter).parameters),
      risk_tags: arr(n.risk_tags).map(txt),
      extra: obj(n.extra), status: n.status, verified: n.verified
    }));
    const byId = new Map();
    for (const n of nodes) { if (!byId.has(n.id)) byId.set(n.id, n); }
    const uniqueNodes = Array.from(byId.values());
    const edges = [];
    for (const e of arr(graph && graph.edges)) {
      if (!e) continue;
      const from = txt(e.from), to = txt(e.to);
      if (!byId.has(from) || !byId.has(to)) continue;
      edges.push({from: from, to: to, type: txt(e.type || 'edge') || 'edge', label: txt(e.label || e.type || '')});
    }
    const adj = new Map();
    for (const n of uniqueNodes) adj.set(n.id, []);
    edges.forEach((e, idx) => {
      adj.get(e.from).push({edge: e, other: e.to, dir: 'out', index: idx});
      adj.get(e.to).push({edge: e, other: e.from, dir: 'in', index: idx});
    });
    const typeCounts = {};
    for (const n of uniqueNodes) { const k = lower(n.kind) || 'node'; typeCounts[k] = (typeCounts[k] || 0) + 1; }
    const edgeTypeCounts = {};
    for (const e of edges) { const k = lower(e.type) || 'edge'; edgeTypeCounts[k] = (edgeTypeCounts[k] || 0) + 1; }
    const structureKey = hashString(
      uniqueNodes.map(n => n.id + ':' + n.kind).join('|') + '#' + edges.map(e => e.from + '>' + e.to + ':' + e.type).join('|')
    );
    const structureChanged = structureKey !== G.structureKey;
    for (const hidden of Array.from(G.hiddenTypes)) { if (!(hidden in typeCounts)) G.hiddenTypes.delete(hidden); }
    G.nodes = uniqueNodes;
    G.edges = edges;
    G.byId = byId;
    G.adj = adj;
    G.typeCounts = typeCounts;
    G.edgeTypeCounts = edgeTypeCounts;
    for (const id of Array.from(G.positions.keys())) { if (!byId.has(id)) G.positions.delete(id); }
    if (structureChanged || opts.resetLayout) {
      const hadExisting = G.positions.size > 0 && !opts.resetLayout;
      if (opts.resetLayout) G.positions.clear();
      initGraphPositions(uniqueNodes, edges, opts.resetLayout);
      computeGraphLayout(uniqueNodes, edges, hadExisting ? 34 : undefined);
      G.structureKey = structureKey;
      if (!G.userView || opts.resetLayout) { G.userView = false; fitGraph(); }
      else scheduleGraphDraw();
    } else {
      scheduleGraphDraw();
    }
    G.selectedId = APP.selectedNodeId;
    if (APP.selectedNodeId && !byId.has(APP.selectedNodeId)) { APP.selectedNodeId = null; G.selectedId = null; }
    const emptyEl = $('graph-empty');
    if (emptyEl) emptyEl.hidden = uniqueNodes.length > 0;
    if (APP._graphHooksReady) {
      renderGraphTypeChips();
      updateGraphHeader();
      computeGraphSearchMatches();
      if (APP.view === 'graph') renderInspector();
      scheduleGraphDraw();
    }
  }

  function initGraphPositions(nodes, edges, reset) {
    if (!nodes.length) return;
    const degree = {};
    for (const e of edges) { degree[e.from] = (degree[e.from] || 0) + 1; degree[e.to] = (degree[e.to] || 0) + 1; }
    const groups = {};
    for (const n of nodes) {
      if (G.positions.has(n.id)) continue;
      const kind = lower(n.kind) || 'node';
      if (!groups[kind]) groups[kind] = [];
      groups[kind].push(n);
    }
    const kinds = Object.keys(groups).sort((a, b) => groups[b].length - groups[a].length || a.localeCompare(b));
    if (!kinds.length) return;
    const spread = kinds.length === 1 ? 0 : Math.max(210, 70 * Math.sqrt(kinds.length) + 90);
    kinds.forEach((kind, kindIdx) => {
      const cx = kinds.length === 1 ? 0 : Math.cos((kindIdx / kinds.length) * Math.PI * 2 - Math.PI / 2) * spread;
      const cy = kinds.length === 1 ? 0 : Math.sin((kindIdx / kinds.length) * Math.PI * 2 - Math.PI / 2) * spread;
      const list = groups[kind].sort((a, b) => (degree[b.id] || 0) - (degree[a.id] || 0) || a.id.localeCompare(b.id));
      const spacing = nodes.length > 600 ? 28 : 22;
      list.forEach((n, i) => {
        const angle = i * 2.399963229728653 + kindIdx * 0.7;
        const radius = spacing * Math.sqrt(i + 0.35);
        G.positions.set(n.id, {
          x: cx + Math.cos(angle) * radius,
          y: cy + Math.sin(angle) * radius,
          fixed: false
        });
      });
    });
  }

  function computeGraphLayout(nodes, edges, maxIterOverride) {
    const n = nodes.length;
    if (!n) return;
    for (const node of nodes) {
      if (!G.positions.has(node.id)) G.positions.set(node.id, {x: 0, y: 0, fixed: false});
    }
    if (n > 1050) return;
    const idx = new Map();
    nodes.forEach((node, i) => idx.set(node.id, i));
    const pos = nodes.map(node => G.positions.get(node.id));
    const edgeIdx = [];
    for (const e of edges) {
      const a = idx.get(e.from), b = idx.get(e.to);
      if (a === undefined || b === undefined) continue;
      edgeIdx.push([a, b]);
    }
    const iters = maxIterOverride || (n <= 260 ? 120 : n <= 560 ? 75 : 45);
    const fx = new Float64Array(n), fy = new Float64Array(n);
    const cellSize = 110;
    const dense = n > 680;
    for (let iter = 0; iter < iters; iter++) {
      const alpha = Math.pow(1 - iter / iters, 1.15) + 0.04;
      fx.fill(0); fy.fill(0);
      const grid = new Map();
      for (let i = 0; i < n; i++) {
        const key = Math.floor(pos[i].x / cellSize) + ',' + Math.floor(pos[i].y / cellSize);
        let bucket = grid.get(key);
        if (!bucket) { bucket = []; grid.set(key, bucket); }
        bucket.push(i);
      }
      for (const bucket of grid.values()) {
        for (let idxA = 0; idxA < bucket.length; idxA++) {
          const i = bucket[idxA];
          const xi = pos[i].x, yi = pos[i].y;
          const cx = Math.floor(xi / cellSize), cy = Math.floor(yi / cellSize);
          let cand = [];
          for (let ox = -1; ox <= 1; ox++) {
            for (let oy = -1; oy <= 1; oy++) {
              const b = grid.get((cx + ox) + ',' + (cy + oy));
              if (!b) continue;
              for (let k = 0; k < b.length; k++) {
                if (b[k] > i) cand.push(b[k]);
              }
            }
          }
          if (dense && cand.length > 22) {
            const step = Math.ceil(cand.length / 22);
            const sampled = [];
            for (let k = 0; k < cand.length; k += step) sampled.push(cand[k]);
            cand = sampled;
          }
          for (let k = 0; k < cand.length; k++) {
            const j = cand[k];
            let dx = pos[j].x - xi, dy = pos[j].y - yi;
            const d2 = dx * dx + dy * dy;
            if (d2 > 240 * 240) continue;
            let dist = Math.sqrt(d2);
            if (dist < 1) {
              dx = ((i + 1) % 7 - 3) * 0.5;
              dy = ((j + 1) % 7 - 3) * 0.5;
              dist = 1;
            }
            const force = Math.min(6.5, 4300 / (d2 + 18)) * alpha;
            const ux = dx / dist, uy = dy / dist;
            fx[i] -= ux * force; fy[i] -= uy * force;
            fx[j] += ux * force; fy[j] += uy * force;
          }
        }
      }
      for (let k = 0; k < edgeIdx.length; k++) {
        const a = edgeIdx[k][0], b = edgeIdx[k][1];
        let dx = pos[b].x - pos[a].x, dy = pos[b].y - pos[a].y;
        let dist = Math.hypot(dx, dy);
        if (dist < 1) {
          dx = ((a + 1) % 5 - 2) || 1; dy = ((b + 1) % 5 - 2) || 1;
          dist = Math.hypot(dx, dy);
        }
        const desired = 128;
        const force = (dist - desired) * 0.013 * alpha;
        const ux = dx / dist, uy = dy / dist;
        fx[a] += ux * force; fy[a] += uy * force;
        fx[b] -= ux * force; fy[b] -= uy * force;
      }
      for (let i = 0; i < n; i++) {
        if (pos[i].fixed) continue;
        const dx = clamp(fx[i], -16, 16);
        const dy = clamp(fy[i], -16, 16);
        pos[i].x += dx;
        pos[i].y += dy;
        if (!Number.isFinite(pos[i].x) || !Number.isFinite(pos[i].y)) { pos[i].x = 0; pos[i].y = 0; }
      }
    }
  }

  function resizeGraphCanvas() {
    if (!G.canvas) return;
    const stage = G.canvas.parentElement;
    if (!stage) return;
    const rect = stage.getBoundingClientRect();
    const w = Math.floor(rect.width || 0);
    const h = Math.floor(rect.height || 0);
    if (w < 8 || h < 8) return;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const pw = Math.max(1, Math.floor(w * dpr)), ph = Math.max(1, Math.floor(h * dpr));
    if (G.canvas.width !== pw || G.canvas.height !== ph) { G.canvas.width = pw; G.canvas.height = ph; }
    G.width = w; G.height = h; G.dpr = dpr;
    if (G.minimap) {
      const mr = G.minimap.getBoundingClientRect();
      const mw = Math.floor(mr.width || 156), mh = Math.floor(mr.height || 104);
      const mpw = Math.max(1, Math.floor(mw * dpr)), mph = Math.max(1, Math.floor(mh * dpr));
      if (G.minimap.width !== mpw || G.minimap.height !== mph) { G.minimap.width = mpw; G.minimap.height = mph; }
      G.mmWidth = mw; G.mmHeight = mh;
    }
  }

  function fitGraph() {
    if (!G.nodes.length) { G.view = {x: (G.width || 800) / 2, y: (G.height || 500) / 2, k: 1}; G.userView = false; scheduleGraphDraw(); return; }
    const pts = [];
    for (const n of G.nodes) {
      if (G.hiddenTypes.has(lower(n.kind))) continue;
      const p = G.positions.get(n.id);
      if (p) pts.push(p);
    }
    const w = G.width || 900, h = G.height || 560;
    if (!pts.length) { G.view = {x: w / 2, y: h / 2, k: 1}; G.userView = false; scheduleGraphDraw(); return; }
    let minx = Infinity, miny = Infinity, maxx = -Infinity, maxy = -Infinity;
    for (const p of pts) { if (p.x < minx) minx = p.x; if (p.x > maxx) maxx = p.x; if (p.y < miny) miny = p.y; if (p.y > maxy) maxy = p.y; }
    const bw = Math.max(120, maxx - minx), bh = Math.max(120, maxy - miny);
    const pad = 74;
    const k = clamp(Math.min((w - pad * 2) / bw, (h - pad * 2) / bh), 0.16, 1.8);
    G.view.k = k;
    G.view.x = w / 2 - ((minx + maxx) / 2) * k;
    G.view.y = h / 2 - ((miny + maxy) / 2) * k;
    G.userView = false;
    scheduleGraphDraw();
  }

  function zoomGraph(factor, anchorX, anchorY) {
    const w = G.width || 900, h = G.height || 560;
    const sx = anchorX === undefined ? w / 2 : anchorX;
    const sy = anchorY === undefined ? h / 2 : anchorY;
    const [wx, wy] = screenToWorld(sx, sy);
    const newK = clamp(G.view.k * factor, 0.12, 5);
    G.view.k = newK;
    G.view.x = sx - wx * newK;
    G.view.y = sy - wy * newK;
    G.userView = true;
    scheduleGraphDraw();
  }
  function centerOnNode(id) {
    const p = G.positions.get(id);
    if (!p) return;
    const w = G.width || 900, h = G.height || 560;
    G.view.x = w / 2 - p.x * G.view.k;
    G.view.y = h / 2 - p.y * G.view.k;
    G.userView = true;
    scheduleGraphDraw();
  }

  function scheduleGraphDraw() {
    if (G.rafPending) return;
    G.rafPending = true;
    requestAnimationFrame(() => {
      G.rafPending = false;
      drawGraph();
    });
  }

  function drawGraph() {
    if (!G.ctx || !G.canvas) return;
    if (!G.width || !G.height) resizeGraphCanvas();
    if (!G.width || !G.height) return;
    const ctx = G.ctx;
    const dpr = G.dpr || 1;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, G.width, G.height);
    if (!G.colors.panel) refreshGraphColors();
    const colors = G.colors;
    if (!G.nodes.length) { drawMinimap(new Set(), colors); return; }
    const selId = G.selectedId && G.byId.has(G.selectedId) ? G.selectedId : null;
    const related = new Set();
    if (selId) {
      related.add(selId);
      for (const item of G.adj.get(selId) || []) related.add(item.other);
    }
    const searchQ = lower(G.search);
    const matches = G.searchMatches;
    const hasSearch = searchQ.length > 0;
    const hidden = G.hiddenTypes;
    const visibleIds = new Set();
    for (const n of G.nodes) {
      if (hidden.has(lower(n.kind))) continue;
      if (!G.positions.has(n.id)) continue;
      visibleIds.add(n.id);
    }
    const selActive = selId && visibleIds.has(selId);
    const hoverEdge = G.hoverEdge;
    const edgeLabelList = [];
    for (let idx = 0; idx < G.edges.length; idx++) {
      const e = G.edges[idx];
      if (!visibleIds.has(e.from) || !visibleIds.has(e.to)) continue;
      const ps = G.positions.get(e.from), pt = G.positions.get(e.to);
      const [x1, y1] = worldToScreen(ps.x, ps.y);
      const [x2, y2] = worldToScreen(pt.x, pt.y);
      if ((x1 < -60 && x2 < -60) || (x1 > G.width + 60 && x2 > G.width + 60) || (y1 < -60 && y2 < -60) || (y1 > G.height + 60 && y2 > G.height + 60)) continue;
      const touchSel = !!(selActive && (e.from === selId || e.to === selId));
      const inNeighborhood = !!(selActive && related.has(e.from) && related.has(e.to));
      const touchSearch = !!(hasSearch && (matches.has(e.from) || matches.has(e.to)));
      let highlight = false;
      let alpha = 1;
      if (selActive) {
        if (touchSel || inNeighborhood) { highlight = true; alpha = 1; }
        else alpha = 0.14;
      }
      if (hasSearch) {
        if (touchSearch) { highlight = true; if (!selActive) alpha = 1; }
        else if (!selActive || alpha > .14) alpha = Math.min(alpha, 0.2);
      }
      if (hoverEdge && hoverEdge.index === idx) { highlight = true; alpha = 1; }
      ctx.globalAlpha = alpha;
      ctx.strokeStyle = highlight ? colors.accent : colors.lineStrong;
      ctx.lineWidth = highlight ? 2.2 : 1.05;
      ctx.beginPath();
      ctx.moveTo(x1, y1);
      ctx.lineTo(x2, y2);
      ctx.stroke();
      const dx = x2 - x1, dy = y2 - y1;
      const len = Math.hypot(dx, dy);
      if (len > 20) {
        const targetNode = G.byId.get(e.to);
        const tr = (targetNode ? nodeScreenRadius(targetNode) : 7) + 3;
        const ux = dx / len, uy = dy / len;
        const ax = x2 - ux * tr, ay = y2 - uy * tr;
        const size = highlight ? 6.5 : 4.6;
        ctx.fillStyle = highlight ? colors.accent : colors.lineStrong;
        ctx.beginPath();
        ctx.moveTo(ax, ay);
        ctx.lineTo(ax - ux * size - uy * size * 0.55, ay - uy * size + ux * size * 0.55);
        ctx.lineTo(ax - ux * size + uy * size * 0.55, ay - uy * size - ux * size * 0.55);
        ctx.closePath();
        ctx.fill();
      }
      const showLabel = G.showEdgeLabels && e.label && (highlight || (G.view.k >= 0.98 && G.edges.length <= 70) || G.edges.length <= 12);
      if (showLabel && len > 55) edgeLabelList.push({x: (x1 + x2) / 2, y: (y1 + y2) / 2, text: e.label, alpha: Math.max(0.5, alpha)});
    }
    ctx.globalAlpha = 1;
    const labelRects = [];
    for (const n of G.nodes) {
      if (!visibleIds.has(n.id)) continue;
      const pos = G.positions.get(n.id);
      if (!pos) continue;
      const [sx, sy] = worldToScreen(pos.x, pos.y);
      if (sx < -30 || sy < -30 || sx > G.width + 30 || sy > G.height + 30) continue;
      const r = nodeScreenRadius(n);
      const color = typeColor(n.kind);
      const isSel = selId === n.id;
      const isRelated = !!(selActive && related.has(n.id));
      const isMatch = !!(hasSearch && matches.has(n.id));
      const isHover = !!(G.hoverNode && G.hoverNode.id === n.id);
      let alpha = 1;
      if (selActive && !isRelated) alpha = 0.2;
      if (hasSearch && !isMatch && !(selActive && isRelated)) alpha = Math.min(alpha, 0.18);
      ctx.globalAlpha = alpha;
      const kind = lower(n.kind);
      ctx.beginPath();
      if (kind === 'finding' || kind === 'lead') {
        ctx.moveTo(sx, sy - r * 1.25);
        ctx.lineTo(sx + r * 1.25, sy);
        ctx.lineTo(sx, sy + r * 1.25);
        ctx.lineTo(sx - r * 1.25, sy);
        ctx.closePath();
      } else if (kind === 'endpoint') {
        const rr = r * 0.94;
        const rad = Math.min(4, rr * 0.42);
        ctx.moveTo(sx - rr + rad, sy - rr);
        ctx.lineTo(sx + rr - rad, sy - rr);
        ctx.quadraticCurveTo(sx + rr, sy - rr, sx + rr, sy - rr + rad);
        ctx.lineTo(sx + rr, sy + rr - rad);
        ctx.quadraticCurveTo(sx + rr, sy + rr, sx + rr - rad, sy + rr);
        ctx.lineTo(sx - rr + rad, sy + rr);
        ctx.quadraticCurveTo(sx - rr, sy + rr, sx - rr, sy + rr - rad);
        ctx.lineTo(sx - rr, sy - rr + rad);
        ctx.quadraticCurveTo(sx - rr, sy - rr, sx - rr + rad, sy - rr);
        ctx.closePath();
      } else {
        ctx.arc(sx, sy, r, 0, Math.PI * 2);
      }
      ctx.fillStyle = color;
      ctx.fill();
      ctx.lineWidth = 1.6;
      ctx.strokeStyle = colors.panel;
      ctx.stroke();
      if (isSel || isHover || isMatch) {
        ctx.beginPath();
        ctx.arc(sx, sy, r + 4.4, 0, Math.PI * 2);
        ctx.strokeStyle = colors.accent;
        ctx.lineWidth = isSel ? 2.6 : 1.8;
        if (isMatch && !isSel) ctx.setLineDash([4, 3]);
        ctx.stroke();
        ctx.setLineDash([]);
      }
      const showNodeLabel = visibleIds.size <= 90 || G.view.k >= 0.78 || isSel || isHover || isMatch || isRelated;
      if (showNodeLabel) {
        const label = truncate(n.label || n.id, 42);
        ctx.font = '600 11px ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif';
        const lx = sx + r + 6, ly = sy + 1;
        const tw = ctx.measureText(label).width;
        const rect = {x: lx - 2, y: ly - 8, w: tw + 4, h: 15};
        const forced = isSel || isHover || isMatch;
        let collide = false;
        if (!forced) {
          for (let li = 0; li < labelRects.length; li++) {
            const other = labelRects[li];
            if (rect.x < other.x + other.w && rect.x + rect.w > other.x && rect.y < other.y + other.h && rect.y + rect.h > other.y) { collide = true; break; }
          }
        }
        if (!collide) {
          labelRects.push(rect);
          ctx.textBaseline = 'middle';
          ctx.globalAlpha = Math.max(alpha, 0.72);
          ctx.lineWidth = 3.5;
          ctx.strokeStyle = colors.panel;
          ctx.strokeText(label, lx, ly);
          ctx.fillStyle = colors.ink;
          ctx.fillText(label, lx, ly);
        }
      }
    }
    ctx.globalAlpha = 1;
    if (edgeLabelList.length) {
      for (const lb of edgeLabelList) {
        const text = truncate(lb.text, 34);
        ctx.font = '600 10px ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif';
        const tw = ctx.measureText(text).width;
        const bw = tw + 10, bh = 16;
        const bx = lb.x - bw / 2, by = lb.y - bh / 2;
        if (bx + bw < 0 || bx > G.width || by + bh < 0 || by > G.height) continue;
        ctx.globalAlpha = lb.alpha;
        ctx.fillStyle = colors.panel;
        ctx.strokeStyle = colors.line;
        ctx.lineWidth = 1;
        roundedRect(ctx, bx, by, bw, bh, 5);
        ctx.fill();
        ctx.stroke();
        ctx.fillStyle = colors.muted;
        ctx.textBaseline = 'middle';
        ctx.fillText(text, bx + 5, lb.y + 0.5);
      }
    }
    ctx.globalAlpha = 1;
    drawMinimap(visibleIds, colors);
  }

  function drawMinimap(visibleIds, colors) {
    if (!G.minimap || !G.mctx) return;
    if (!G.mmWidth || !G.mmHeight) return;
    const ctx = G.mctx;
    const dpr = G.dpr || 1;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, G.mmWidth, G.mmHeight);
    const pts = [];
    for (const n of G.nodes) {
      if (!visibleIds.has(n.id)) continue;
      const p = G.positions.get(n.id);
      if (p) pts.push({x: p.x, y: p.y, color: typeColor(n.kind)});
    }
    if (!pts.length) { if (G.minimapMap) G.minimapMap = null; return; }
    let minx = Infinity, miny = Infinity, maxx = -Infinity, maxy = -Infinity;
    for (const p of pts) { if (p.x < minx) minx = p.x; if (p.x > maxx) maxx = p.x; if (p.y < miny) miny = p.y; if (p.y > maxy) maxy = p.y; }
    const pad = 8;
    const w = G.mmWidth, h = G.mmHeight;
    const bw = Math.max(1, maxx - minx), bh = Math.max(1, maxy - miny);
    const scale = Math.min((w - pad * 2) / bw, (h - pad * 2) / bh);
    const ox = (w - bw * scale) / 2 - minx * scale;
    const oy = (h - bh * scale) / 2 - miny * scale;
    G.minimapMap = {scale: scale, ox: ox, oy: oy};
    for (const p of pts) {
      ctx.fillStyle = p.color;
      ctx.globalAlpha = 0.85;
      ctx.fillRect(p.x * scale + ox - 1.2, p.y * scale + oy - 1.2, 2.4, 2.4);
    }
    ctx.globalAlpha = 1;
    const [wx1, wy1] = screenToWorld(0, 0);
    const [wx2, wy2] = screenToWorld(G.width, G.height);
    const vx = wx1 * scale + ox, vy = wy1 * scale + oy;
    const vw = Math.max(4, (wx2 - wx1) * scale), vh = Math.max(4, (wy2 - wy1) * scale);
    ctx.strokeStyle = colors.accent;
    ctx.lineWidth = 1.5;
    ctx.strokeRect(clamp(vx, 0, w), clamp(vy, 0, h), Math.min(vw, w), Math.min(vh, h));
  }

  function hitNodeAt(sx, sy) {
    let best = null, bestDist = Infinity;
    for (const n of G.nodes) {
      if (G.hiddenTypes.has(lower(n.kind))) continue;
      const p = G.positions.get(n.id);
      if (!p) continue;
      const [nx, ny] = worldToScreen(p.x, p.y);
      const d = Math.hypot(sx - nx, sy - ny);
      const r = nodeScreenRadius(n) + 4;
      if (d <= r && d < bestDist) { best = n; bestDist = d; }
    }
    return best;
  }
  function pointSegmentDist(px, py, x1, y1, x2, y2) {
    const dx = x2 - x1, dy = y2 - y1;
    const len2 = dx * dx + dy * dy;
    if (len2 === 0) return Math.hypot(px - x1, py - y1);
    let t = ((px - x1) * dx + (py - y1) * dy) / len2;
    t = clamp(t, 0, 1);
    return Math.hypot(px - (x1 + t * dx), py - (y1 + t * dy));
  }
  function hitEdgeAt(sx, sy) {
    let best = null, bestDist = 6;
    for (let idx = 0; idx < G.edges.length; idx++) {
      const e = G.edges[idx];
      const fromNode = G.byId.get(e.from), toNode = G.byId.get(e.to);
      if (!fromNode || !toNode) continue;
      if (G.hiddenTypes.has(lower(fromNode.kind)) || G.hiddenTypes.has(lower(toNode.kind))) continue;
      const ps = G.positions.get(e.from), pt = G.positions.get(e.to);
      if (!ps || !pt) continue;
      const [x1, y1] = worldToScreen(ps.x, ps.y);
      const [x2, y2] = worldToScreen(pt.x, pt.y);
      const d = pointSegmentDist(sx, sy, x1, y1, x2, y2);
      if (d < bestDist) { bestDist = d; best = {edge: e, index: idx}; }
    }
    return best;
  }

  function showEdgeTip(hit, sx, sy) {
    const tip = $('edge-tip');
    if (!tip) return;
    if (!hit) { tip.hidden = true; return; }
    clear(tip);
    const e = hit.edge;
    const from = G.byId.get(e.from), to = G.byId.get(e.to);
    tip.appendChild(h('div', {style: {fontWeight: '700', marginBottom: '2px'}}, truncate(e.label || e.type, 60)));
    tip.appendChild(h('div', {class: 'muted'}, 'from: ' + truncate(from ? (from.label || from.id) : e.from, 50)));
    tip.appendChild(h('div', {class: 'muted'}, 'to: ' + truncate(to ? (to.label || to.id) : e.to, 50)));
    tip.hidden = false;
    const stage = $('graph-stage');
    if (!stage) return;
    const rect = stage.getBoundingClientRect();
    tip.style.left = clamp(sx + 14, 8, Math.max(8, rect.width - 230)) + 'px';
    tip.style.top = clamp(sy + 14, 8, Math.max(8, rect.height - 80)) + 'px';
  }

  function bindGraphEvents() {
    if (G.bound) return;
    G.bound = true;
    const canvas = G.canvas;
    const minimap = G.minimap;
    if (!canvas) return;
    canvas.addEventListener('pointerdown', (ev) => {
      if (ev.button !== undefined && ev.button !== 0 && ev.pointerType === 'mouse') return;
      canvas.focus({preventScroll: true});
      const [sx, sy] = graphScreenPos(ev);
      try { canvas.setPointerCapture(ev.pointerId); } catch (e) {}
      G.pointers.set(ev.pointerId, {x: sx, y: sy});
      if (G.pointers.size === 2) {
        const vals = Array.from(G.pointers.values());
        const midX = (vals[0].x + vals[1].x) / 2, midY = (vals[0].y + vals[1].y) / 2;
        const dist = Math.max(1, Math.hypot(vals[0].x - vals[1].x, vals[0].y - vals[1].y));
        const [wx, wy] = screenToWorld(midX, midY);
        G.pinch = {dist: dist, k: G.view.k, wx: wx, wy: wy};
        G.dragging = null; G.panning = null;
        canvas.classList.remove('dragging');
        return;
      }
      if (G.pointers.size > 2) return;
      const node = hitNodeAt(sx, sy);
      if (node) {
        const [wx, wy] = screenToWorld(sx, sy);
        const pos = G.positions.get(node.id) || {x: 0, y: 0};
        G.dragging = {id: node.id, offX: pos.x - wx, offY: pos.y - wy, startX: sx, startY: sy, moved: false};
        canvas.classList.add('dragging');
        showEdgeTip(null);
      } else {
        G.panning = {startX: sx, startY: sy, vx: G.view.x, vy: G.view.y, moved: false};
        canvas.classList.add('dragging');
      }
    });
    canvas.addEventListener('pointermove', (ev) => {
      const [sx, sy] = graphScreenPos(ev);
      if (G.pointers.has(ev.pointerId)) G.pointers.set(ev.pointerId, {x: sx, y: sy});
      if (G.pinch && G.pointers.size >= 2) {
        const vals = Array.from(G.pointers.values());
        const midX = (vals[0].x + vals[1].x) / 2, midY = (vals[0].y + vals[1].y) / 2;
        const dist = Math.max(1, Math.hypot(vals[0].x - vals[1].x, vals[0].y - vals[1].y));
        const newK = clamp(G.pinch.k * (dist / G.pinch.dist), 0.12, 5);
        G.view.k = newK;
        G.view.x = midX - G.pinch.wx * newK;
        G.view.y = midY - G.pinch.wy * newK;
        G.userView = true;
        scheduleGraphDraw();
        return;
      }
      if (G.dragging) {
        const [wx, wy] = screenToWorld(sx, sy);
        const pos = G.positions.get(G.dragging.id);
        if (pos) {
          pos.x = wx + G.dragging.offX;
          pos.y = wy + G.dragging.offY;
          pos.fixed = true;
        }
        if (Math.hypot(sx - G.dragging.startX, sy - G.dragging.startY) > 3) G.dragging.moved = true;
        scheduleGraphDraw();
        return;
      }
      if (G.panning) {
        const dx = sx - G.panning.startX, dy = sy - G.panning.startY;
        if (Math.hypot(dx, dy) > 3) G.panning.moved = true;
        G.view.x = G.panning.vx + dx;
        G.view.y = G.panning.vy + dy;
        G.userView = true;
        scheduleGraphDraw();
        return;
      }
      const node = hitNodeAt(sx, sy);
      const edgeHit = node ? null : hitEdgeAt(sx, sy);
      const changed = (G.hoverNode && G.hoverNode.id !== (node && node.id)) || (!G.hoverNode && node) ||
        ((G.hoverEdge && G.hoverEdge.index) !== (edgeHit && edgeHit.index));
      G.hoverNode = node || null;
      G.hoverEdge = edgeHit || null;
      canvas.classList.toggle('hovering', !!(node || edgeHit));
      showEdgeTip(edgeHit, sx, sy);
      if (changed) scheduleGraphDraw();
    });
    const endPointer = (ev) => {
      try { canvas.releasePointerCapture(ev.pointerId); } catch (e) {}
      G.pointers.delete(ev.pointerId);
      if (G.pinch) {
        if (G.pointers.size < 2) G.pinch = null;
        return;
      }
      if (G.dragging) {
        const drag = G.dragging;
        G.dragging = null;
        canvas.classList.remove('dragging');
        if (!drag.moved) selectNode(drag.id);
        return;
      }
      if (G.panning) {
        const pan = G.panning;
        G.panning = null;
        canvas.classList.remove('dragging');
        if (!pan.moved) selectNode(null);
      }
    };
    canvas.addEventListener('pointerup', endPointer);
    canvas.addEventListener('pointercancel', (ev) => {
      G.pointers.delete(ev.pointerId);
      G.dragging = null; G.panning = null; G.pinch = null;
      canvas.classList.remove('dragging');
    });
    canvas.addEventListener('pointerleave', () => {
      if (G.dragging || G.panning) return;
      if (G.hoverNode || G.hoverEdge) {
        G.hoverNode = null; G.hoverEdge = null;
        canvas.classList.remove('hovering');
        showEdgeTip(null);
        scheduleGraphDraw();
      }
    });
    canvas.addEventListener('wheel', (ev) => {
      ev.preventDefault();
      const [sx, sy] = graphScreenPos(ev);
      const factor = Math.exp(-ev.deltaY * 0.0014);
      zoomGraph(factor, sx, sy);
    }, {passive: false});
    canvas.addEventListener('dblclick', (ev) => {
      const [sx, sy] = graphScreenPos(ev);
      const node = hitNodeAt(sx, sy);
      if (node) {
        selectNode(node.id);
        focusNeighborhood(node.id);
      } else {
        fitGraph();
      }
    });
    canvas.addEventListener('keydown', (ev) => {
      if (ev.key === 'Escape') { ev.stopPropagation(); selectNode(null); }
    });
    if (minimap) {
      const miniNavigate = (ev) => {
        if (!G.minimapMap) return;
        const rect = minimap.getBoundingClientRect();
        const mx = ev.clientX - rect.left, my = ev.clientY - rect.top;
        const wx = (mx - G.minimapMap.ox) / G.minimapMap.scale;
        const wy = (my - G.minimapMap.oy) / G.minimapMap.scale;
        const w = G.width || 900, h = G.height || 560;
        G.view.x = w / 2 - wx * G.view.k;
        G.view.y = h / 2 - wy * G.view.k;
        G.userView = true;
        scheduleGraphDraw();
      };
      let miniDown = false;
      minimap.addEventListener('pointerdown', (ev) => {
        miniDown = true;
        try { minimap.setPointerCapture(ev.pointerId); } catch (e) {}
        miniNavigate(ev);
      });
      minimap.addEventListener('pointermove', (ev) => { if (miniDown) miniNavigate(ev); });
      minimap.addEventListener('pointerup', (ev) => { miniDown = false; });
      minimap.addEventListener('pointercancel', () => { miniDown = false; });
    }
    window.addEventListener('resize', () => {
      if (APP.view === 'graph') {
        resizeGraphCanvas();
        if (!G.userView) fitGraph(); else scheduleGraphDraw();
      }
    });
  }

  function focusNeighborhood(id) {
    const p = G.positions.get(id);
    if (!p) return;
    const ids = new Set([id]);
    for (const item of G.adj.get(id) || []) ids.add(item.other);
    let minx = Infinity, miny = Infinity, maxx = -Infinity, maxy = -Infinity;
    for (const nid of ids) {
      const pos = G.positions.get(nid);
      if (!pos) continue;
      minx = Math.min(minx, pos.x); maxx = Math.max(maxx, pos.x);
      miny = Math.min(miny, pos.y); maxy = Math.max(maxy, pos.y);
    }
    if (!Number.isFinite(minx)) return;
    const w = G.width || 900, h = G.height || 560;
    const bw = Math.max(140, maxx - minx), bh = Math.max(140, maxy - miny);
    const k = clamp(Math.min((w - 150) / bw, (h - 130) / bh), 0.25, 2.2);
    G.view.k = k;
    G.view.x = w / 2 - ((minx + maxx) / 2) * k;
    G.view.y = h / 2 - ((miny + maxy) / 2) * k;
    G.userView = true;
    scheduleGraphDraw();
  }

  function renderGraphTypeChips() {
    const box = $('graph-type-chips');
    if (!box) return;
    clear(box);
    const types = Object.keys(G.typeCounts).sort((a, b) => G.typeCounts[b] - G.typeCounts[a] || a.localeCompare(b));
    if (!types.length) { box.appendChild(h('span', {class: 'muted', style: {fontSize: '11.5px'}}, 'No node types yet')); return; }
    for (const type of types) {
      const off = G.hiddenTypes.has(type);
      const btn = h('button', {class: 'type-chip' + (off ? ' off' : ''), type: 'button', 'aria-pressed': !off, title: 'Toggle ' + type + ' nodes'});
      btn.appendChild(h('span', {class: 'dot', style: {background: typeColor(type)}}));
      btn.appendChild(h('span', null, type));
      btn.appendChild(h('span', {class: 'n'}, fmtNum(G.typeCounts[type])));
      btn.addEventListener('click', () => {
        if (G.hiddenTypes.has(type)) G.hiddenTypes.delete(type); else G.hiddenTypes.add(type);
        renderGraphTypeChips();
        scheduleGraphDraw();
        if (APP.selectedNodeId && G.hiddenTypes.has(lower(G.byId.get(APP.selectedNodeId)?.kind))) {
          // Keep selection but let the user re-enable from chips.
        }
      });
      box.appendChild(btn);
    }
  }
  function updateGraphHeader() {
    const pill = $('graph-stats-pill');
    if (pill) {
      const hiddenCount = Array.from(G.hiddenTypes).reduce((acc, t) => acc + num(G.typeCounts[t], 0), 0);
      pill.textContent = G.nodes.length + ' nodes · ' + G.edges.length + ' edges' + (hiddenCount ? ' · ' + hiddenCount + ' hidden' : '');
    }
    const emptyEl = $('graph-empty');
    if (emptyEl) emptyEl.hidden = G.nodes.length > 0;
  }
  function computeGraphSearchMatches() {
    const q = lower(G.search);
    G.searchMatches = new Set();
    if (q) {
      for (const n of G.nodes) {
        const parts = [n.id, n.label, n.kind, n.summary || ''].concat(arr(n.risk_tags));
        for (const k of Object.keys(obj(n.extra))) {
          const v = n.extra[k];
          if (typeof v !== 'object' || v === null) parts.push(String(v));
        }
        for (const p of arr(n.parameters)) {
          if (p && typeof p === 'object') parts.push(txt(p.name), txt(p.location), txt(p.endpoint), txt(p.url));
        }
        for (const ctxKey of ['fact', 'intent', 'parameter']) {
          const ctx = obj(n[ctxKey]);
          for (const k of Object.keys(ctx)) {
            const v = ctx[k];
            if (typeof v !== 'object' || v === null) parts.push(String(v));
          }
        }
        if (parts.join(' ').toLowerCase().includes(q)) G.searchMatches.add(n.id);
      }
    }
    updateGraphSearchStatus();
  }
  function updateGraphSearchStatus() {
    const el = $('graph-search-status');
    if (!el) return;
    if (!lower(G.search)) { el.textContent = ''; return; }
    const n = G.searchMatches.size;
    el.textContent = n ? (n + (n === 1 ? ' match' : ' matches')) : 'No matches';
  }
  function renderGraphView() {
    renderGraphTypeChips();
    updateGraphHeader();
    updateGraphSearchStatus();
    const emptyEl = $('graph-empty');
    if (emptyEl) emptyEl.hidden = G.nodes.length > 0;
    resizeGraphCanvas();
    if (!G.userView) fitGraph();
    scheduleGraphDraw();
    renderInspector();
  }
  function resetGraphLayout() {
    G.positions.clear();
    G.userView = false;
    syncGraph(APP.graph, {resetLayout: true});
    fitGraph();
    renderInspector();
    showToast('Graph layout reset');
  }

  function loadNodeDetail(id) {
    if (APP.offline || !id) return;
    if (APP.graphDetailCache[id] !== undefined || APP.graphDetailPending.has(id)) return;
    APP.graphDetailPending.add(id);
    apiJson('/api/node/' + encodeURIComponent(id)).then((data) => {
      if (data && data.node) APP.graphDetailCache[id] = data.node;
      else APP.graphDetailCache[id] = null;
    }).catch(() => {
      APP.graphDetailCache[id] = null;
    }).finally(() => {
      APP.graphDetailPending.delete(id);
      if (APP.selectedNodeId === id && APP.view === 'graph') renderInspector();
    });
  }
  function selectNode(id) {
    if (id && !G.byId.has(id)) id = null;
    if (APP.selectedNodeId !== (id || null)) APP.showAllConnections = false;
    APP.selectedNodeId = id || null;
    G.selectedId = APP.selectedNodeId;
    if (id) {
      const n = G.byId.get(id);
      if (n && G.hiddenTypes.has(lower(n.kind))) {
        G.hiddenTypes.delete(lower(n.kind));
        renderGraphTypeChips();
        updateGraphHeader();
      }
      renderInspector();
      scheduleGraphDraw();
      loadNodeDetail(id);
    } else {
      renderInspector();
      scheduleGraphDraw();
    }
  }
  function openNodeFinding(node, finding) {
    const fd = getFindings();
    const all = fd.findings.concat(fd.leads);
    let match = null;
    if (finding && finding.id) match = all.find(x => x.id === finding.id) || null;
    if (!match && node) {
      const nid = node.id;
      const title = lower(node.label);
      match = all.find(x => x.id === nid || x.title.toLowerCase() === title) || null;
    }
    if (match) {
      const isLead = fd.leads.some(x => x.id === match.id);
      APP.findingFilters.tab = isLead ? 'leads' : 'findings';
      APP.findingFilters.query = '';
      APP.findingFilters.severity = 'all';
      APP.findingFilters.confidence = 'all';
      syncFindingControls();
      gotoView('findings');
      selectFinding(match.id, APP.findingFilters.tab);
    } else {
      gotoView('findings');
      showToast('No matching findings entry. Showing Findings view.');
    }
  }

  function nodeReadableSummary(n) {
    const kind = lower(n && (n.kind || n.type));
    let ctx = null;
    if (kind === 'fact' || kind === 'observation') ctx = obj(n.fact).summary ? n.fact : null;
    else if (kind === 'intent') ctx = obj(n.intent).summary ? n.intent : null;
    else if (kind === 'parameter' || kind === 'param') ctx = obj(n.parameter).summary ? n.parameter : null;
    return txt((ctx && ctx.summary) || (n && n.summary) || (n && (n.label || n.id)) || '');
  }
  function renderGraphInsights(box) {
    const head = h('div', {class: 'inspector-head'});
    const main = h('div', null);
    main.appendChild(h('div', {class: 'eyebrow'}, 'Inspector'));
    main.appendChild(h('div', {class: 'inspector-title'}, 'Graph insights'));
    main.appendChild(h('div', {class: 'inspector-sub'}, 'Select any node to inspect its details and connections.'));
    head.appendChild(main);
    box.appendChild(head);
    const sec = h('div', {class: 'inspector-section'});
    const ov = getOverview();
    const m = obj(ov.metrics);
    const stats = [
      ['Nodes', fmtNum(G.nodes.length)], ['Edges', fmtNum(G.edges.length)],
      ['Findings', fmtNum(m.findings)], ['Endpoints', fmtNum(m.endpoints)],
      ['Parameters', fmtNum(m.parameters)], ['Facts', fmtNum(m.facts)], ['Intents', fmtNum(m.intents)]
    ];
    const grid = h('div', {class: 'kv-grid'});
    for (const pair of stats) grid.appendChild(h('div', {class: 'kv'}, h('div', {class: 'k'}, pair[0]), h('div', {class: 'v'}, pair[1])));
    sec.appendChild(grid);
    box.appendChild(sec);
    const interesting = G.nodes.filter(n => ['fact', 'intent', 'observation'].includes(lower(n.kind))).slice(0, 8);
    if (interesting.length) {
      const fSec = h('div', {class: 'inspector-section'});
      fSec.appendChild(h('h3', null, 'Recent facts & intents'));
      const list = h('div', {class: 'insight-list'});
      for (const n of interesting) {
        const btn = h('button', {class: 'insight-row', type: 'button', title: 'Select ' + txt(n.label || n.id)});
        const rowHead = h('div', {class: 'ir-head'});
        rowHead.appendChild(h('span', {class: 'dot', style: {width: '8px', height: '8px', borderRadius: '3px', background: typeColor(n.kind), display: 'inline-block'}}));
        rowHead.appendChild(badge(txt(n.kind), 'muted sm'));
        if (n.status) rowHead.appendChild(badge(txt(n.status), 'muted sm'));
        btn.appendChild(rowHead);
        const summary = nodeReadableSummary(n);
        if (summary) btn.appendChild(h('span', {class: 'ir-summary'}, truncate(summary, 220)));
        btn.addEventListener('click', () => { selectNode(n.id); centerOnNode(n.id); });
        list.appendChild(btn);
      }
      fSec.appendChild(list);
      box.appendChild(fSec);
    }
    const typeSec = h('div', {class: 'inspector-section'}, h('h3', null, 'Node types'));
    const types = Object.keys(G.typeCounts).sort((a, b) => G.typeCounts[b] - G.typeCounts[a] || a.localeCompare(b));
    if (!types.length) typeSec.appendChild(h('div', {class: 'muted'}, 'No nodes yet.'));
    else {
      const maxCount = Math.max(...types.map(t => G.typeCounts[t]), 1);
      const wrap = h('div', {class: 'type-breakdown'});
      for (const type of types) {
        const count = G.typeCounts[type];
        const row = h('div', {class: 'type-breakdown-row'});
        row.appendChild(h('span', {class: 'dot', style: {width: '9px', height: '9px', borderRadius: '3px', background: typeColor(type)}}));
        row.appendChild(h('span', null, type));
        row.appendChild(h('span', {class: 'muted'}, fmtNum(count)));
        const bar = h('div', {class: 'bar'});
        bar.appendChild(h('span', {style: {width: Math.max(4, Math.round(count / maxCount * 100)) + '%', background: typeColor(type)}}));
        row.appendChild(bar);
        wrap.appendChild(row);
      }
      typeSec.appendChild(wrap);
    }
    box.appendChild(typeSec);
    const edgeTypes = Object.keys(G.edgeTypeCounts).sort((a, b) => G.edgeTypeCounts[b] - G.edgeTypeCounts[a]);
    if (edgeTypes.length) {
      const eSec = h('div', {class: 'inspector-section'}, h('h3', null, 'Edge types'));
      const table = h('table', {class: 'mini-table'});
      for (const et of edgeTypes.slice(0, 12)) {
        const tr = h('tr');
        tr.appendChild(h('td', null, et));
        tr.appendChild(h('td', null, fmtNum(G.edgeTypeCounts[et])));
        table.appendChild(tr);
      }
      eSec.appendChild(table);
      box.appendChild(eSec);
    }
    const hubs = G.nodes.slice().sort((a, b) => arr(G.adj.get(b.id)).length - arr(G.adj.get(a.id)).length).slice(0, 5).filter(n => arr(G.adj.get(n.id)).length > 0);
    if (hubs.length) {
      const hSec = h('div', {class: 'inspector-section'}, h('h3', null, 'Most connected nodes'));
      const list = h('div', {class: 'neighbor-list'});
      for (const n of hubs) {
        const btn = h('button', {class: 'neighbor-btn', type: 'button'});
        btn.appendChild(h('span', {class: 'dot', style: {background: typeColor(n.kind)}}));
        btn.appendChild(h('span', {class: 'nb-label'}, truncate(n.label || n.id, 40)));
        btn.appendChild(h('span', {class: 'nb-edge'}, arr(G.adj.get(n.id)).length + ' links'));
        btn.addEventListener('click', () => selectNode(n.id));
        list.appendChild(btn);
      }
      hSec.appendChild(list);
      box.appendChild(hSec);
    }
    const tips = h('div', {class: 'inspector-section'});
    tips.appendChild(h('div', {class: 'footnote', style: {marginTop: '0'}}, 'Drag the background to pan, scroll to zoom, and drag nodes to move them. Double-click a node to focus its neighborhood.'));
    box.appendChild(tips);
  }

  function renderConnections(box, selected, links) {
    const sec = h('div', {class: 'inspector-section'});
    sec.appendChild(h('h3', null, 'Connections (' + fmtNum(links.length) + ')'));
    if (!links.length) {
      sec.appendChild(h('div', {class: 'muted', style: {fontSize: '12px'}}, 'No connected edges.'));
      box.appendChild(sec);
      return;
    }
    const seen = new Set();
    const unique = [];
    for (const item of links) {
      const other = G.byId.get(item.other);
      const otherLabel = txt(other ? (other.label || other.id) : item.other);
      const edgeType = txt(item.edge.type || 'edge');
      const edgeLabel = txt(item.edge.label || '');
      const direction = item.dir === 'out' ? 'out' : 'in';
      const key = [direction, item.other, edgeType, edgeLabel].join('|');
      if (seen.has(key)) continue;
      seen.add(key);
      unique.push({
        dir: direction,
        otherId: item.other,
        other: other,
        label: otherLabel,
        type: edgeType,
        edgeLabel: edgeLabel
      });
    }
    unique.sort((a, b) => (a.dir === b.dir ? 0 : a.dir === 'out' ? -1 : 1) || a.type.localeCompare(b.type) || a.label.localeCompare(b.label));
    const showAll = !!APP.showAllConnections;
    const visible = showAll ? unique : unique.slice(0, CONNECTION_PREVIEW_LIMIT);
    const groups = {out: [], in: []};
    for (const item of visible) groups[item.dir].push(item);
    const groupLabels = {out: 'Outgoing', in: 'Incoming'};
    for (const dir of ['out', 'in']) {
      const items = groups[dir];
      if (!items.length) continue;
      const det = h('details', {class: 'connection-group', open: true});
      const sum = h('summary');
      sum.appendChild(h('span', null, groupLabels[dir]));
      sum.appendChild(h('span', null, fmtNum(items.length)));
      det.appendChild(sum);
      const list = h('div', {class: 'connection-list'});
      for (const item of items) {
        const other = item.other;
        const btn = h('button', {class: 'connection-row', type: 'button', title: 'Select ' + item.label});
        btn.appendChild(h('span', {class: 'c-dir'}, dir === 'out' ? 'out' : 'in'));
        const main = h('span', {class: 'c-main'});
        main.appendChild(h('span', {class: 'dot', style: {background: typeColor(other ? other.kind : 'node')}}));
        main.appendChild(h('span', {class: 'c-label'}, truncate(item.label, 80)));
        btn.appendChild(main);
        let edgeText = item.type;
        if (item.edgeLabel && lower(item.edgeLabel) !== lower(item.type)) edgeText += ' / ' + item.edgeLabel;
        btn.appendChild(h('span', {class: 'c-edge'}, truncate(edgeText, 40)));
        btn.addEventListener('click', () => { selectNode(item.otherId); centerOnNode(item.otherId); });
        list.appendChild(btn);
      }
      det.appendChild(list);
      sec.appendChild(det);
    }
    if (unique.length > CONNECTION_PREVIEW_LIMIT) {
      const remaining = unique.length - visible.length;
      const moreBtn = h('button', {class: 'btn ghost sm connection-more', type: 'button'}, showAll ? 'Show fewer' : 'Show all ' + fmtNum(unique.length) + ' connections');
      moreBtn.addEventListener('click', () => { APP.showAllConnections = !APP.showAllConnections; renderInspector(); });
      sec.appendChild(moreBtn);
      if (!showAll) sec.appendChild(h('div', {class: 'footnote', style: {marginTop: '0'}}, 'Showing ' + fmtNum(visible.length) + ' of ' + fmtNum(unique.length) + ' connections. ' + fmtNum(remaining) + ' hidden.'));
    }
    box.appendChild(sec);
  }

  function renderInspector() {
    const box = $('inspector-content');
    if (!box) return;
    clear(box);
    if (!G.nodes.length) {
      box.appendChild(emptyState('Nothing to inspect yet', 'Start a ZIPIA run to populate the exploration graph. Nodes, edges and findings appear live.'));
      return;
    }
    const selected = APP.selectedNodeId && G.byId.get(APP.selectedNodeId);
    if (!selected) { renderGraphInsights(box); return; }
    const detail = APP.graphDetailCache[selected.id] || null;
    const localExtra = obj(selected.extra);
    const detailFields = obj(detail && detail.fields);
    const merged = Object.assign({}, localExtra, detailFields);
    const head = h('div', {class: 'inspector-head'});
    const headMain = h('div', {style: {minWidth: '0'}});
    const badgeRow = h('div', {class: 'finding-badges'});
    badgeRow.appendChild(h('span', {class: 'badge kind'}, h('span', {style: {width: '7px', height: '7px', borderRadius: '50%', background: typeColor(selected.kind), display: 'inline-block'}}), txt(selected.kind)));
    if (merged.severity) badgeRow.appendChild(sevBadge(merged.severity));
    const statusVal = merged.status || (detail && detail.status) || selected.status;
    if (statusVal) badgeRow.appendChild(badge(txt(statusVal), /verified|confirmed|completed|done|observed|tested/.test(lower(statusVal)) ? 'ok' : /running|queued|pending/.test(lower(statusVal)) ? 'warn' : 'muted'));
    const isVerified = merged.verified === true || lower(merged.verified) === 'true' || (detail && detail.verified);
    if (isVerified) badgeRow.appendChild(badge('verified', 'ok'));
    if (merged.confidence_level) badgeRow.appendChild(confBadge(merged.confidence_level));
    headMain.appendChild(badgeRow);
    headMain.appendChild(h('div', {class: 'inspector-title'}, txt(selected.label || selected.id)));
    headMain.appendChild(h('div', {class: 'inspector-sub mono'}, txt(selected.id)));
    head.appendChild(headMain);
    const headActions = h('div', {style: {display: 'flex', flexDirection: 'column', gap: '5px', alignItems: 'flex-end'}});
    headActions.appendChild(copyButton(selected.id, 'node id'));
    headActions.appendChild(h('button', {class: 'btn ghost sm', type: 'button', onclick: () => selectNode(null)}, 'Clear'));
    head.appendChild(headActions);
    box.appendChild(head);
    const detailFinding = detail && detail.finding ? detail.finding : null;
    if (detailFinding) {
      box.appendChild(h('div', {style: {marginBottom: '8px'}}, h('button', {class: 'btn primary sm', type: 'button', onclick: () => openNodeFinding(selected, detailFinding)}, 'Open in Findings view')));
    }
    const model = buildContextModel(selected, detail, merged);
    const summary = txt(
      (model.ctx && model.ctx.summary) ||
      (detail && detail.summary) ||
      selected.summary ||
      merged.summary || merged.description || ''
    );
    if (summary) {
      const sec = h('div', {class: 'inspector-section'});
      sec.appendChild(h('h3', null, 'Summary'));
      if (summary.length > 280 || summary.indexOf('\n') >= 0) {
        sec.appendChild(collapsibleText('Show full summary', summary, {preview: truncate(summary, 220), copyValue: summary, copyLabel: 'summary'}));
      } else {
        sec.appendChild(h('div', {class: 'prose'}, summary));
      }
      box.appendChild(sec);
    }
    renderContextSection(box, model, merged);
    const evidence = (detail && detail.evidence && detail.evidence !== summary) ? txt(detail.evidence) : ((merged.evidence && txt(merged.evidence) !== summary) ? txt(merged.evidence) : '');
    if (evidence) {
      const sec = h('div', {class: 'inspector-section'});
      sec.appendChild(h('h3', null, 'Evidence'));
      if (evidence.length > 280 || evidence.indexOf('\n') >= 0) {
        sec.appendChild(collapsibleText('Show evidence', evidence, {preview: truncate(evidence, 200), copyValue: evidence, copyLabel: 'evidence'}));
      } else {
        sec.appendChild(h('div', {class: 'prose'}, evidence));
      }
      box.appendChild(sec);
    }
    const payload = (detail && detail.payload) ? txt(detail.payload) : txt(merged.payload || '');
    if (payload) {
      const sec = h('div', {class: 'inspector-section'});
      sec.appendChild(h('h3', null, 'Payload'));
      if (payload.length > 140 || payload.indexOf('\n') >= 0) {
        sec.appendChild(collapsibleText('Show payload', payload, {preview: truncate(payload, 120), code: true, copyValue: payload, copyLabel: 'payload'}));
      } else {
        sec.appendChild(copyableBlock(payload, 'payload'));
      }
      box.appendChild(sec);
    }
    const recommendation = (detail && detail.recommendation) ? txt(detail.recommendation) : txt(merged.recommendation || '');
    if (recommendation) {
      const sec = h('div', {class: 'inspector-section'});
      sec.appendChild(h('h3', null, 'Recommendation'));
      if (recommendation.length > 280) sec.appendChild(collapsibleText('Show recommendation', recommendation, {preview: truncate(recommendation, 200), copyValue: recommendation, copyLabel: 'recommendation'}));
      else sec.appendChild(h('div', {class: 'prose'}, recommendation));
      box.appendChild(sec);
    }
    const poc = txt((detail && detail.poc) || merged.poc || '');
    let steps = arr((detail && detail.steps_to_reproduce) || merged.steps_to_reproduce);
    if (!Array.isArray(steps)) steps = steps ? [steps] : [];
    const request = txt((detail && detail.request) || merged.request || '');
    const response = txt((detail && detail.response) || merged.response || '');
    if (poc || steps.length || request || response) {
      const sec = h('div', {class: 'inspector-section'}, h('h3', null, 'Reproduction & PoC'));
      if (poc) {
        if (poc.length > 200 || poc.indexOf('\n') >= 0) sec.appendChild(collapsibleText('Show PoC command', poc, {preview: truncate(poc, 140), code: true, copyValue: poc, copyLabel: 'PoC command'}));
        else sec.appendChild(copyableBlock(poc, 'PoC command'));
      }
      if (steps.length) {
        const ol = h('ol', {class: 'steps-list'});
        steps.slice(0, 8).forEach(s => ol.appendChild(h('li', null, txt(s))));
        sec.appendChild(ol);
        if (steps.length > 8) sec.appendChild(h('div', {class: 'footnote'}, 'Showing first 8 of ' + fmtNum(steps.length) + ' steps.'));
      }
      if (request) {
        const d = h('details', {class: 'text-details'});
        const sum = h('summary');
        sum.appendChild(h('span', null, 'Show HTTP request'));
        sum.appendChild(copyButton(request, 'request'));
        d.appendChild(sum);
        d.appendChild(h('pre', {class: 'code-block'}, request));
        sec.appendChild(d);
      }
      if (response) {
        const d = h('details', {class: 'text-details'});
        const sum = h('summary');
        sum.appendChild(h('span', null, 'Show HTTP response'));
        sum.appendChild(copyButton(response, 'response'));
        d.appendChild(sum);
        d.appendChild(h('pre', {class: 'code-block'}, response));
        sec.appendChild(d);
      }
      box.appendChild(sec);
    }
    const skipKeys = new Set([
      'id', 'node_id', 'type', 'kind', 'label', 'title', 'risk_tags', 'tags', 'extra', 'data', 'fields',
      'summary', 'readable_summary', 'description', 'evidence', 'payload', 'recommendation', 'poc', 'curl',
      'steps_to_reproduce', 'request', 'response', 'related_edges', 'finding', 'verified', 'severity', 'status',
      'confidence_level', 'fact', 'intent', 'parameter', 'parameters', 'surface_map', 'analysis_summary',
      'result_summary', 'top_hits', 'target_spec', 'workflow', 'endpoints', 'urls', 'url_parameters', 'targets',
      'focus', 'signals', 'direction', 'gap_type', 'category', 'location', 'method', 'endpoint', 'url', 'target',
      'parameter_count', 'endpoint_count', 'result', 'verification_status', 'attempts', 'payload_count',
      'anomalous_responses', 'finding_count', 'source', 'priority', 'origin'
    ]);
    const entries = [];
    for (const key of Object.keys(merged)) {
      if (skipKeys.has(key)) continue;
      const val = merged[key];
      if (val === null || val === undefined || val === '') continue;
      if (typeof val === 'string' && !val.trim()) continue;
      if (typeof val === 'object' && Object.keys(val).length === 0) continue;
      entries.push([key, val]);
    }
    if (entries.length) {
      const sec = h('div', {class: 'inspector-section'});
      sec.appendChild(h('h3', null, 'Details (' + fmtNum(entries.length) + ')'));
      const renderEntry = (pair) => {
        const k = pair[0], v = pair[1];
        if (typeof v === 'string' && v.length > 160) {
          return collapsibleText(prettyKey(k), v, {preview: truncate(v, 120), copyValue: v, copyLabel: prettyKey(k)});
        }
        if (typeof v === 'object') {
          let serialized; try { serialized = JSON.stringify(v); } catch (e) { serialized = String(v); }
          return kvRow(prettyKey(k), truncate(serialized, 300));
        }
        return kvRow(prettyKey(k), v);
      };
      for (const pair of entries.slice(0, DETAIL_PREVIEW_LIMIT)) {
        const node = renderEntry(pair);
        if (node) sec.appendChild(node);
      }
      if (entries.length > DETAIL_PREVIEW_LIMIT) {
        const det = h('details', {class: 'text-details'});
        det.appendChild(h('summary', null, 'Show all ' + fmtNum(entries.length) + ' details'));
        const body = h('div', {class: 'text-details-body'});
        for (const pair of entries.slice(DETAIL_PREVIEW_LIMIT)) {
          const node = renderEntry(pair);
          if (node) body.appendChild(node);
        }
        det.appendChild(body);
        sec.appendChild(det);
      }
      box.appendChild(sec);
    }
    if (arr(selected.risk_tags).length) {
      const tags = h('div', {class: 'chip-row', style: {marginTop: '6px'}});
      selected.risk_tags.forEach(t => tags.appendChild(badge(t, 'muted sm')));
      box.appendChild(h('div', {class: 'inspector-section'}, h('h3', null, 'Risk tags'), tags));
    }
    const links = G.adj.get(selected.id) || [];
    renderConnections(box, selected, links);
    if (!detail && !APP.offline) {
      if (!APP.graphDetailPending.has(selected.id) && APP.graphDetailCache[selected.id] === undefined) loadNodeDetail(selected.id);
      box.appendChild(h('div', {class: 'footnote'}, APP.graphDetailPending.has(selected.id) ? 'Loading full node details...' : 'Showing graph summary for this node.'));
    }
  }

  function initGraph() {
    G.canvas = $('graph-canvas');
    G.ctx = G.canvas ? G.canvas.getContext('2d') : null;
    G.minimap = $('graph-minimap');
    G.mctx = G.minimap ? G.minimap.getContext('2d') : null;
    refreshGraphColors();
    bindGraphEvents();
    if (window.ResizeObserver) {
      const ro = new ResizeObserver(() => {
        if (APP.view !== 'graph') return;
        const oldW = G.width, oldH = G.height;
        resizeGraphCanvas();
        if (G.width !== oldW || G.height !== oldH) {
          if (!G.userView) fitGraph(); else scheduleGraphDraw();
        }
      });
      const stage = $('graph-stage');
      if (stage) ro.observe(stage);
    }
    APP._graphHooksReady = true;
  }

  /* ------------------------------------------------------------- overview */
  function progressRow(label, current, total, opts) {
    opts = opts || {};
    const isRatio = opts.ratio === true;
    let pct = 0;
    if (isRatio) pct = clamp(num(current, 0) * 100, 0, 100);
    else pct = total > 0 ? clamp(num(current, 0) / total * 100, 0, 100) : 0;
    const row = h('div', {class: 'progress-row'});
    row.appendChild(h('span', null, label));
    const rightText = opts.text || (isRatio ? fmtPct(pct) : (fmtNum(current) + ' / ' + fmtNum(total)));
    row.appendChild(h('span', {class: 'muted'}, rightText));
    const bar = h('div', {class: 'bar ' + (opts.tone || '')});
    bar.appendChild(h('span', {style: {width: Math.max(pct > 0 ? 2 : 0, pct) + '%'}}));
    row.appendChild(bar);
    return row;
  }

  function renderOverview() {
    const ov = getOverview();
    const m = obj(ov.metrics);
    const levels = obj(m.confidence_levels);
    const precision = obj(ov.precision || m.precision);
    const covData = getCoverage();
    const cov = obj(covData.coverage);
    const st = getState();
    const onboarding = $('ov-onboarding');
    if (onboarding) {
      clear(onboarding);
      if (APP.graph.nodes.length === 0 && num(m.findings, 0) === 0 && num(m.leads, 0) === 0 && APP.activity.length === 0) {
        const intro = h('div');
        intro.appendChild(h('h2', null, 'Your security workspace is ready'));
        intro.appendChild(h('p', null, 'ZIPIA turns fuzzing and exploration into a live map of surfaces, coverage gaps, evidence and findings. Keep this page open while a run is active and it will update in real time.'));
        const steps = h('div', {class: 'onboarding-steps'});
        const defs = [
          ['1', 'Explore the graph', 'See endpoints, parameters, intents and facts as nodes. Click any node to inspect its neighborhood.', 'Open graph', () => gotoView('graph')],
          ['2', 'Review evidence', 'Findings include bound evidence, reproduction steps, PoC requests and responses you can copy.', 'Open findings', () => gotoView('findings')],
          ['3', 'Close coverage gaps', 'Track which inputs and test classes remain. The gap queue drives the next round of testing.', 'Open coverage', () => gotoView('coverage')]
        ];
        for (const def of defs) {
          const step = h('div', {class: 'onboarding-step'});
          step.appendChild(h('strong', null, h('span', {class: 'step-num'}, def[0]), def[1]));
          step.appendChild(document.createTextNode(def[2]));
          step.appendChild(h('div', {style: {marginTop: '6px'}}, h('button', {class: 'btn ghost sm', type: 'button', onclick: def[4]}, def[3] + ' →')));
          steps.appendChild(step);
        }
        onboarding.appendChild(intro);
        onboarding.appendChild(steps);
      }
    }
    const kpiBox = $('overview-kpis');
    if (kpiBox) {
      clear(kpiBox);
      const covPct = clamp(num(m.coverage_pct, 0), 0, 100);
      const precisionPct = precision && precision.precision_available ? clamp(num(precision.precision, 0) * 100, 0, 100) : null;
      const cards = [
        {cls: 'k-findings', label: 'Findings', value: fmtNum(m.findings), sub: fmtNum(m.verified) + ' verified · ' + fmtNum(m.leads) + ' leads', go: () => { APP.findingFilters.tab = 'findings'; syncFindingControls(); gotoView('findings'); }},
        {cls: 'k-verified', label: 'Verified', value: fmtNum(m.verified), sub: fmtNum(levels.confirmed) + ' confirmed confidence', go: () => gotoView('findings')},
        {cls: 'k-likely', label: 'Likely', value: fmtNum(levels.likely), sub: levels.likely ? 'strong signals, pending corroboration' : 'no likely findings yet', go: () => { APP.findingFilters.confidence = 'likely'; APP.findingFilters.tab = 'findings'; syncFindingControls(); gotoView('findings'); }},
        {cls: 'k-leads', label: 'Leads', value: fmtNum(m.leads), sub: fmtNum(levels.lead) + ' lead-level candidates', go: () => { APP.findingFilters.tab = 'leads'; syncFindingControls(); gotoView('findings'); }},
        {cls: '', label: 'Endpoints', value: fmtNum(m.endpoints), sub: fmtNum(m.responses) + ' responses · ' + fmtNum(m.identities) + ' identities', go: () => gotoView('coverage')},
        {cls: '', label: 'Parameters', value: fmtNum(m.parameters), sub: fmtNum(m.facts) + ' facts · ' + fmtNum(m.intents) + ' intents', go: () => gotoView('coverage')},
        {cls: 'k-coverage', label: 'Coverage', value: fmtPct(covPct), sub: fmtNum(m.gaps) + ' open gaps', bar: covPct, go: () => gotoView('coverage')},
        {cls: 'k-gaps', label: 'Gaps', value: fmtNum(m.gaps), sub: cov.available ? 'coverage ledger active' : 'coverage ledger not present yet', go: () => gotoView('coverage')},
        {cls: 'k-precision', label: 'Precision', value: precisionPct === null ? '-' : fmtPct(precisionPct), sub: precisionPct === null ? 'awaiting outcome feedback' : (fmtNum(precision.confirmed) + ' confirmed · ' + fmtNum(precision.false_positive) + ' false positive'), bar: precisionPct, go: () => gotoView('state')}
      ];
      for (const c of cards) {
        const card = h('button', {class: 'kpi ' + c.cls, type: 'button', title: c.label + ': click to open', onclick: c.go});
        card.appendChild(h('span', {class: 'kpi-label'}, c.label));
        card.appendChild(h('span', {class: 'kpi-value'}, c.value));
        card.appendChild(h('span', {class: 'kpi-sub'}, c.sub));
        if (c.bar !== undefined && c.bar !== null) {
          const bar = h('div', {class: 'bar'});
          bar.appendChild(h('span', {style: {width: clamp(c.bar, 0, 100) + '%'}}));
          card.appendChild(bar);
        }
        kpiBox.appendChild(card);
      }
    }
    // Recent findings & leads
    const fbox = $('ov-findings');
    if (fbox) {
      clear(fbox);
      const items = arr(ov.recent_findings).concat(arr(ov.recent_leads));
      if (!items.length) {
        fbox.appendChild(emptyState('No live findings yet.', 'Findings and leads appear here as ZIPIA validates evidence. Start or continue a run, or check which surfaces are waiting in Coverage.', 'Open coverage', () => gotoView('coverage')));
      } else {
        const list = h('div', {class: 'recent-list'});
        for (const item of items.slice(0, 7)) {
          const isLead = arr(ov.recent_leads).some(x => x.id === item.id) && !arr(ov.recent_findings).some(x => x.id === item.id);
          const btn = h('button', {class: 'recent-item', type: 'button'});
          btn.appendChild(sevBadge(item.severity));
          const main = h('span', {class: 'ri-main'});
          main.appendChild(h('span', {class: 'ri-title'}, txt(item.title)));
          const subParts = [];
          if (item.category) subParts.push(txt(item.category));
          if (item.method || item.url) subParts.push(txt((item.method || '') + ' ' + (item.url || '')).trim());
          if (item.summary) subParts.push(txt(item.summary));
          main.appendChild(h('span', {class: 'ri-sub'}, subParts.join(' · ')));
          const badges = h('span', {class: 'chip-row', style: {flex: 'none', alignItems: 'center'}});
          badges.appendChild(confBadge(item.confidence_level));
          if (item.verified) badges.appendChild(badge('verified', 'ok sm'));
          if (isLead) badges.appendChild(badge('lead', 'conf-lead sm'));
          main.appendChild(h('span', {class: 'chip-row', style: {marginTop: '5px'}}, badges));
          btn.appendChild(main);
          btn.addEventListener('click', () => {
            APP.findingFilters.query = '';
            APP.findingFilters.severity = 'all';
            APP.findingFilters.confidence = 'all';
            syncFindingControls();
            gotoView('findings');
            selectFinding(item.id, isLead ? 'leads' : 'findings');
          });
          list.appendChild(btn);
        }
        fbox.appendChild(list);
      }
    }
    // Run & state
    const sbox = $('ov-state');
    const badgeHost = $('ov-state-badge');
    if (badgeHost) {
      clear(badgeHost);
      const stStatus = txt(ov.status || 'unknown').toLowerCase();
      const cls = /verified|completed|done|live|ok/.test(stStatus) ? 'ok' : /interrupted|error|failed/.test(stStatus) ? 'danger' : /running|starting|pending/.test(stStatus) ? 'warn' : 'muted';
      badgeHost.appendChild(badge(ov.status || 'unknown', cls));
    }
    if (sbox) {
      clear(sbox);
      const info = h('div', {class: 'kv-grid'});
      const kv = (k, v, cls) => h('div', {class: 'kv ' + (cls || '')}, h('div', {class: 'k'}, k), h('div', {class: 'v ' + (cls === 'attn' ? 'big' : '')}, txt(v || '-')));
      info.appendChild(kv('Target', truncate(ov.target || APP.meta.target || '-', 80), 'attn'));
      info.appendChild(kv('Status', ov.status || 'unknown'));
      info.appendChild(kv('Version', ov.version || APP.meta.version || '-'));
      info.appendChild(kv('Revision', fmtNum(ov.revision || APP.revision)));
      info.appendChild(kv('Updated', fmtDateTime(ov.generated_at || APP.graph.generated_at)));
      if (ov.finding && ov.finding.elapsed_seconds !== undefined && ov.finding.elapsed_seconds !== null) info.appendChild(kv('Elapsed', fmtFloat(ov.finding.elapsed_seconds, 1) + 's'));
      sbox.appendChild(info);
      const phases = arr(ov.phases);
      const phaseCounts = obj(ov.phase_counts || m.phase_counts);
      const phaseSec = h('div', {class: 'sub-head'}, 'Exploration phases');
      sbox.appendChild(phaseSec);
      if (phases.length || Object.keys(phaseCounts).length) {
        const strip = h('div', {class: 'phase-strip'});
        for (const key of Object.keys(phaseCounts)) {
          strip.appendChild(badge(key + ' × ' + phaseCounts[key], key === 'early' ? 'accent' : key === 'late' ? 'ok' : 'warn'));
        }
        if (phases.length) {
          const last = phases[phases.length - 1];
          strip.appendChild(badge('round ' + txt(last.round || '?'), 'muted'));
        }
        sbox.appendChild(strip);
        if (phases.length && phases[phases.length - 1].focus) {
          sbox.appendChild(h('div', {class: 'footnote'}, 'Focus: ' + txt(phases[phases.length - 1].focus)));
        }
      } else {
        sbox.appendChild(h('div', {class: 'muted', style: {fontSize: '11.5px'}}, 'Phase data appears when the v7 scheduler runs a full fuzz/task session.'));
      }
      const tasks = obj(m.tasks || m.task_state);
      sbox.appendChild(h('div', {class: 'sub-head'}, 'Task checkpoints'));
      const taskGrid = h('div', {class: 'state-grid'});
      const taskDefs = [['Total', tasks.total], ['Completed', tasks.completed], ['In progress', tasks.in_progress], ['Interrupted', tasks.interrupted], ['Recovered', tasks.recovered]];
      for (const td of taskDefs) {
        taskGrid.appendChild(h('div', {class: 'kv'}, h('div', {class: 'k'}, td[0]), h('div', {class: 'v'}, fmtNum(td[1] || 0))));
      }
      sbox.appendChild(taskGrid);
      const testability = obj(st.testability);
      if (testability && testability.available) {
        const counts = obj(testability.counts);
        sbox.appendChild(h('div', {class: 'sub-head'}, 'Testability decisions'));
        const strip = h('div', {class: 'phase-strip'});
        strip.appendChild(badge('TEST ' + fmtNum(counts.TEST), 'ok'));
        strip.appendChild(badge('DEFER ' + fmtNum(counts.DEFER), 'warn'));
        strip.appendChild(badge('SKIP ' + fmtNum(counts.SKIP), 'muted'));
        if (num(testability.deferred_pending, 0) > 0) strip.appendChild(badge(testability.deferred_pending + ' deferred pending', 'accent'));
        sbox.appendChild(strip);
      }
      const quick = h('div', {style: {marginTop: '12px', display: 'flex', gap: '6px', flexWrap: 'wrap'}});
      quick.appendChild(h('button', {class: 'btn ghost sm', type: 'button', onclick: () => gotoView('state')}, 'Open Evidence & State'));
      quick.appendChild(h('button', {class: 'btn ghost sm', type: 'button', onclick: () => gotoView('coverage')}, 'Open Coverage'));
      sbox.appendChild(quick);
    }
    // Coverage pulse
    const cbox = $('ov-coverage');
    if (cbox) {
      clear(cbox);
      const ep = obj(cov.endpoints), pr = obj(cov.parameters), hd = obj(cov.headers), ck = obj(cov.cookies);
      if (cov.available || num(ep.total, 0) || num(pr.total, 0)) {
        const wrap = h('div', {class: 'stack', style: {gap: '8px'}});
        wrap.appendChild(progressRow('Endpoints executed', num(ep.executed, 0), num(ep.total, 0)));
        wrap.appendChild(progressRow('Endpoints verified', num(ep.verified, 0), num(ep.total, 0)));
        wrap.appendChild(progressRow('Parameters tested', num(pr.tested, 0), num(pr.total, 0)));
        if (num(hd.total, 0) || num(ck.total, 0)) {
          wrap.appendChild(progressRow('Headers tested', num(hd.tested, 0), num(hd.total, 0)));
          wrap.appendChild(progressRow('Cookies tested', num(ck.tested, 0), num(ck.total, 0)));
        }
        if (!cov.available) wrap.appendChild(h('div', {class: 'footnote'}, 'Snapshot view: detailed coverage ledger is only available from the live server.'));
        cbox.appendChild(wrap);
        const gaps = arr(covData.gaps).slice(0, 3);
        if (gaps.length) {
          const gwrap = h('div', {class: 'gap-mini-list'});
          for (const gap of gaps) {
            const item = h('div', {class: 'gap-mini'});
            item.appendChild(badge(txt(gap.type || 'gap').replace(/_/g, ' '), 'warn sm'));
            item.appendChild(h('span', {class: 'g-reason'}, truncate(gap.reason || gap.id || '', 120)));
            gwrap.appendChild(item);
          }
          cbox.appendChild(gwrap);
        } else if (cov.available) {
          cbox.appendChild(h('div', {class: 'footnote'}, 'No open coverage gaps.'));
        }
      } else {
        cbox.appendChild(emptyState('Coverage ledger not written yet', 'ZIPIA creates a persistent coverage ledger during mapping and fuzzing. Graph counts are still available in Coverage.', 'Open coverage', () => gotoView('coverage')));
      }
    }
    // Recent activity
    const abox = $('ov-activity');
    if (abox) {
      clear(abox);
      if (!APP.activity.length) {
        abox.appendChild(emptyState('No activity yet.', 'Server events appear here as graph updates, tasks, coverage checks and findings are recorded.', 'Open activity', () => gotoView('activity')));
      } else {
        const list = h('div', {class: 'activity-mini'});
        for (const ev of APP.activity.slice(0, 6)) {
          const row = h('div', {class: 'activity-mini-item'});
          row.appendChild(h('span', {class: 'when'}, txt(ev.time || fmtTime(ev.timestamp))));
          row.appendChild(badge(txt(ev.kind || 'info'), /error|fail|danger/.test(lower(ev.kind)) ? 'danger sm' : /graph/.test(lower(ev.kind)) ? 'accent sm' : 'muted sm'));
          row.appendChild(h('span', {class: 'msg'}, truncate(ev.message || '', 180)));
          list.appendChild(row);
        }
        abox.appendChild(list);
      }
    }
  }

  /* ------------------------------------------------------------- findings */
  function syncFindingControls() {
    const f = APP.findingFilters;
    document.querySelectorAll('[data-finding-tab]').forEach(btn => {
      const active = btn.dataset.findingTab === f.tab;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
    });
    const q = $('findings-search'); if (q && document.activeElement !== q) q.value = f.query;
    const sev = $('findings-severity'); if (sev) sev.value = f.severity;
    const conf = $('findings-confidence'); if (conf) conf.value = f.confidence;
    const sort = $('findings-sort'); if (sort) sort.value = f.sort;
  }
  function findingMatchesQuery(item, q) {
    if (!q) return true;
    const hay = [
      item.id, item.title, item.category, item.severity, item.confidence_level, item.summary,
      item.description, item.evidence, item.url, item.method, item.parameter, item.payload,
      arr(item.affected_endpoints).join(' '), arr(item.owasp_refs).join(' ')
    ].join(' ').toLowerCase();
    return hay.includes(q);
  }
  function filteredFindingsList(tab) {
    const fd = getFindings();
    const f = APP.findingFilters;
    let list = tab === 'leads' ? fd.leads.slice() : fd.findings.slice();
    const q = lower(f.query);
    list = list.filter(item => {
      if (f.severity !== 'all' && lower(item.severity) !== f.severity) return false;
      if (f.confidence !== 'all' && lower(item.confidence_level) !== f.confidence) return false;
      return findingMatchesQuery(item, q);
    });
    if (f.sort === 'severity') {
      list.sort((a, b) => sevRank(a.severity) - sevRank(b.severity) || confRank(b.confidence_level) - confRank(a.confidence_level) || txt(a.title).localeCompare(txt(b.title)));
    } else if (f.sort === 'confidence') {
      list.sort((a, b) => confRank(b.confidence_level) - confRank(a.confidence_level) || sevRank(a.severity) - sevRank(b.severity) || txt(a.title).localeCompare(txt(b.title)));
    } else if (f.sort === 'newest') {
      list.sort((a, b) => {
        const ta = Date.parse(a.updated_at || a.created_at || '') || 0;
        const tb = Date.parse(b.updated_at || b.created_at || '') || 0;
        return tb - ta || txt(a.title).localeCompare(txt(b.title));
      });
    } else {
      list.sort((a, b) => txt(a.title).localeCompare(txt(b.title)));
    }
    return list;
  }
  function renderFindingsSummary(fd) {
    const box = $('findings-summary');
    if (!box) return;
    clear(box);
    const all = fd.findings.concat(fd.leads);
    const sevCounts = {critical: 0, high: 0, medium: 0, low: 0, info: 0};
    const confCounts = {confirmed: 0, likely: 0, lead: 0};
    for (const item of all) {
      const s = normSeverity(item.severity); sevCounts[s] = (sevCounts[s] || 0) + 1;
      const c = lower(item.confidence_level); if (c in confCounts) confCounts[c]++; else confCounts.lead++;
    }
    const f = APP.findingFilters;
    const sevColors = {critical: '#9f1239', high: 'var(--high)', medium: 'var(--medium)', low: 'var(--low)', info: 'var(--muted)'};
    for (const sev of ['critical', 'high', 'medium', 'low', 'info']) {
      const btn = h('button', {class: 'summary-chip' + (f.severity === sev ? ' active' : ''), type: 'button', title: 'Filter severity: ' + sev});
      btn.appendChild(h('span', {class: 'dot', style: {background: sevColors[sev]}}));
      btn.appendChild(h('span', null, sev));
      btn.appendChild(h('b', null, fmtNum(sevCounts[sev])));
      btn.addEventListener('click', () => {
        APP.findingFilters.severity = APP.findingFilters.severity === sev ? 'all' : sev;
        syncFindingControls();
        renderFindings();
      });
      box.appendChild(btn);
    }
    box.appendChild(h('span', {class: 'muted', style: {fontSize: '11px', padding: '0 2px'}}, '|'));
    for (const lvl of ['confirmed', 'likely', 'lead']) {
      const btn = h('button', {class: 'summary-chip' + (f.confidence === lvl ? ' active' : ''), type: 'button', title: 'Filter confidence: ' + lvl});
      btn.appendChild(h('span', null, lvl));
      btn.appendChild(h('b', null, fmtNum(confCounts[lvl])));
      btn.addEventListener('click', () => {
        APP.findingFilters.confidence = APP.findingFilters.confidence === lvl ? 'all' : lvl;
        syncFindingControls();
        renderFindings();
      });
      box.appendChild(btn);
    }
    box.appendChild(h('span', {class: 'muted', style: {fontSize: '11px', padding: '0 2px'}}, 'Total ' + fmtNum(all.length) + ' items · ' + fmtNum(fd.leads.length) + ' leads'));
  }
  function findingListItem(item, tab) {
    const selected = APP.selectedFindingId === item.id;
    const btn = h('button', {class: 'finding-item sev-' + normSeverity(item.severity) + (selected ? ' selected' : ''), type: 'button', 'aria-pressed': selected ? 'true' : 'false'});
    btn.appendChild(h('span', {class: 'fi-bar'}));
    const main = h('span', {class: 'fi-main'});
    main.appendChild(h('span', {class: 'fi-title'}, txt(item.title)));
    const meta = h('span', {class: 'fi-meta'});
    meta.appendChild(sevBadge(item.severity));
    meta.appendChild(confBadge(item.confidence_level));
    if (item.verified) meta.appendChild(badge('verified', 'ok sm'));
    if (item.category) meta.appendChild(badge(item.category, 'muted sm'));
    main.appendChild(meta);
    const endpoint = item.url || arr(item.affected_endpoints)[0];
    if (endpoint) main.appendChild(h('span', {class: 'fi-sub mono'}, truncate((item.method ? item.method + ' ' : '') + endpoint, 120)));
    if (item.summary || item.evidence) main.appendChild(h('span', {class: 'fi-evidence'}, truncate(item.summary || item.evidence, 220)));
    btn.appendChild(main);
    btn.addEventListener('click', () => selectFinding(item.id, tab));
    return btn;
  }
  function findingMarkdown(item) {
    const lines = [];
    lines.push('# ' + txt(item.title || 'Finding'));
    lines.push('');
    const meta = [];
    meta.push('- **Severity:** ' + txt(item.severity || 'info'));
    meta.push('- **Confidence:** ' + txt(item.confidence_level || 'lead') + (item.confidence !== null && item.confidence !== undefined ? ' (' + fmtFloat(item.confidence) + ')' : ''));
    meta.push('- **Verified:** ' + (item.verified ? 'yes' : 'no'));
    if (item.category) meta.push('- **Category:** ' + txt(item.category));
    if (item.status) meta.push('- **Status:** ' + txt(item.status));
    if (item.id) meta.push('- **ID:** ' + txt(item.id));
    if (item.method || item.url) meta.push('- **Endpoint:** ' + txt(((item.method || '') + ' ' + (item.url || '')).trim()));
    if (item.parameter) meta.push('- **Parameter:** ' + txt(item.parameter));
    if (item.created_at) meta.push('- **Created:** ' + txt(item.created_at));
    if (item.updated_at) meta.push('- **Updated:** ' + txt(item.updated_at));
    lines.push(meta.join('\n'));
    lines.push('');
    if (arr(item.affected_endpoints).length) {
      lines.push('## Affected endpoints');
      for (const ep of item.affected_endpoints) lines.push('- `' + txt(ep) + '`');
      lines.push('');
    }
    if (item.summary) { lines.push('## Summary'); lines.push(''); lines.push(txt(item.summary)); lines.push(''); }
    if (item.description && item.description !== item.summary) { lines.push('## Description'); lines.push(''); lines.push(txt(item.description)); lines.push(''); }
    if (item.evidence) { lines.push('## Evidence'); lines.push(''); lines.push('```text'); lines.push(txt(item.evidence)); lines.push('```'); lines.push(''); }
    if (item.recommendation) { lines.push('## Recommendation'); lines.push(''); lines.push(txt(item.recommendation)); lines.push(''); }
    if (arr(item.steps_to_reproduce).length) {
      lines.push('## Steps to reproduce');
      arr(item.steps_to_reproduce).forEach((s, i) => lines.push((i + 1) + '. ' + txt(s)));
      lines.push('');
    }
    if (item.poc) { lines.push('## Proof of concept'); lines.push(''); lines.push('```bash'); lines.push(txt(item.poc)); lines.push('```'); lines.push(''); }
    if (item.request) { lines.push('## HTTP request'); lines.push(''); lines.push('```http'); lines.push(txt(item.request)); lines.push('```'); lines.push(''); }
    if (item.response) { lines.push('## HTTP response'); lines.push(''); lines.push('```http'); lines.push(txt(item.response)); lines.push('```'); lines.push(''); }
    if (arr(item.owasp_refs).length) { lines.push('## References'); lines.push(''); arr(item.owasp_refs).forEach(r => lines.push('- ' + txt(r))); lines.push(''); }
    return lines.join('\n');
  }
  function downloadFindingMarkdown(item) {
    try {
      const md = findingMarkdown(item);
      const blob = new Blob([md], {type: 'text/markdown;charset=utf-8'});
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      const safeId = txt(item.id || item.title || 'finding').replace(/[^a-zA-Z0-9._-]+/g, '-').slice(0, 60) || 'finding';
      a.href = url;
      a.download = 'zipia-finding-' + safeId + '.md';
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      showToast('Markdown downloaded');
    } catch (e) { showToast('Download failed'); }
  }
  function detailSection(title, content, copyValue) {
    const sec = h('div', {class: 'detail-section'});
    const head = h('div', {class: 'detail-section-head'});
    head.appendChild(h('h3', null, title));
    if (copyValue !== undefined && copyValue !== null && copyValue !== '') head.appendChild(copyButton(copyValue, title));
    sec.appendChild(head);
    appendChildren(sec, [content]);
    return sec;
  }
  function renderFindingDetail(item, fd) {
    const box = $('finding-detail-body');
    if (!box) return;
    clear(box);
    if (!item) {
      const fdAll = fd ? fd.findings.concat(fd.leads) : [];
      if (!fdAll.length) {
        box.appendChild(emptyState('No live findings yet.', 'When ZIPIA confirms evidence or develops a lead, the full detail appears here with evidence, reproduction steps, PoC and request/response.', 'Open coverage', () => gotoView('coverage')));
      } else {
        box.appendChild(emptyState('No item selected', 'Select a finding or lead from the list to inspect its evidence and reproduction details.', 'Clear filters', () => {
          APP.findingFilters.query = ''; APP.findingFilters.severity = 'all'; APP.findingFilters.confidence = 'all';
          syncFindingControls(); renderFindings();
        }));
      }
      return;
    }
    const head = h('div', {class: 'finding-detail-head'});
    const titleWrap = h('div', {style: {minWidth: '0', flex: '1'}});
    const badges = h('div', {class: 'finding-badges'});
    badges.appendChild(sevBadge(item.severity));
    badges.appendChild(confBadge(item.confidence_level));
    if (item.verified) badges.appendChild(badge('verified', 'ok')); else badges.appendChild(badge('unverified', 'muted'));
    if (item.lead) badges.appendChild(badge('lead', 'conf-lead'));
    if (item.category) badges.appendChild(badge(item.category, 'muted'));
    if (item.status) badges.appendChild(badge(item.status, 'kind'));
    titleWrap.appendChild(badges);
    titleWrap.appendChild(h('h2', null, txt(item.title || 'Untitled finding')));
    if (item.id) titleWrap.appendChild(h('div', {class: 'mono muted', style: {marginTop: '4px'}}, txt(item.id)));
    head.appendChild(titleWrap);
    box.appendChild(head);
    const actions = h('div', {class: 'detail-actions'});
    actions.appendChild(h('button', {class: 'btn sm', type: 'button', onclick: () => copyText(findingMarkdown(item), null)}, 'Copy Markdown'));
    actions.appendChild(h('button', {class: 'btn sm', type: 'button', onclick: () => downloadFindingMarkdown(item)}, 'Download .md'));
    if (item.id) actions.appendChild(h('button', {class: 'btn ghost sm', type: 'button', onclick: () => copyText(item.id, null)}, 'Copy ID'));
    if (item.poc) actions.appendChild(h('button', {class: 'btn ghost sm', type: 'button', onclick: () => copyText(item.poc, null)}, 'Copy PoC'));
    if (item.request) actions.appendChild(h('button', {class: 'btn ghost sm', type: 'button', onclick: () => copyText(item.request, null)}, 'Copy request'));
    if (item.response) actions.appendChild(h('button', {class: 'btn ghost sm', type: 'button', onclick: () => copyText(item.response, null)}, 'Copy response'));
    box.appendChild(actions);
    const metaGrid = h('div', {class: 'kv-grid'});
    const kv = (k, v) => h('div', {class: 'kv'}, h('div', {class: 'k'}, k), h('div', {class: 'v'}, txt(v || '-')));
    metaGrid.appendChild(kv('Severity', normSeverity(item.severity)));
    metaGrid.appendChild(kv('Confidence', txt(item.confidence_level || 'lead') + (item.confidence !== null && item.confidence !== undefined ? ' (' + fmtFloat(item.confidence) + ')' : '')));
    metaGrid.appendChild(kv('Verified', item.verified ? 'Yes' : 'No'));
    metaGrid.appendChild(kv('Category', item.category || '-'));
    if (item.method || item.url) metaGrid.appendChild(kv('Endpoint', ((item.method || '') + ' ' + (item.url || '')).trim()));
    if (item.parameter) metaGrid.appendChild(kv('Parameter', item.parameter));
    if (item.status) metaGrid.appendChild(kv('Status', item.status));
    if (item.source) metaGrid.appendChild(kv('Source', item.source));
    if (item.retest_display || item.retest_status) metaGrid.appendChild(kv('Retest', item.retest_display || item.retest_status));
    if (item.created_at) metaGrid.appendChild(kv('Created', fmtDateTime(item.created_at)));
    if (item.updated_at) metaGrid.appendChild(kv('Updated', fmtDateTime(item.updated_at)));
    box.appendChild(metaGrid);
    const endpoints = arr(item.affected_endpoints);
    if (endpoints.length) {
      const rows = h('div', {class: 'endpoint-list'});
      for (const ep of endpoints) {
        const row = h('div', {class: 'endpoint-row'});
        row.appendChild(h('code', null, txt(ep)));
        row.appendChild(copyButton(ep, 'endpoint'));
        rows.appendChild(row);
      }
      box.appendChild(detailSection('Affected endpoints (' + endpoints.length + ')', rows));
    }
    if (item.summary) box.appendChild(detailSection('Summary', h('div', {class: 'prose'}, txt(item.summary)), item.summary));
    if (item.description && item.description !== item.summary) box.appendChild(detailSection('Description', h('div', {class: 'prose'}, txt(item.description)), item.description));
    if (item.evidence) {
      const ev = h('div');
      ev.appendChild(h('div', {class: 'prose'}, txt(item.evidence)));
      box.appendChild(detailSection('Evidence', ev, item.evidence));
    }
    if (item.recommendation) box.appendChild(detailSection('Recommendation', h('div', {class: 'prose'}, txt(item.recommendation)), item.recommendation));
    if (item.poc || arr(item.steps_to_reproduce).length || item.request || item.response) {
      const wrap = h('div');
      if (arr(item.steps_to_reproduce).length) {
        const ol = h('ol', {class: 'steps-list'});
        arr(item.steps_to_reproduce).forEach(step => ol.appendChild(h('li', null, txt(step))));
        wrap.appendChild(h('div', {class: 'sub-head', style: {marginTop: '0'}}, 'Steps to reproduce'));
        wrap.appendChild(ol);
      }
      if (item.poc) {
        wrap.appendChild(h('div', {class: 'sub-head', style: {marginTop: arr(item.steps_to_reproduce).length ? '10px' : '0'}}, 'PoC command'));
        wrap.appendChild(copyableBlock(item.poc, 'curl'));
      }
      if (item.request) {
        const det = h('details', {class: 'http-details', open: true});
        const sum = h('summary', null, h('span', null, 'HTTP request'));
        sum.appendChild(copyButton(item.request, 'request'));
        det.appendChild(sum);
        det.appendChild(h('pre', {class: 'code-block'}, txt(item.request)));
        wrap.appendChild(det);
      }
      if (item.response) {
        const det = h('details', {class: 'http-details'});
        const sum = h('summary', null, h('span', null, 'HTTP response'));
        sum.appendChild(copyButton(item.response, 'response'));
        det.appendChild(sum);
        det.appendChild(h('pre', {class: 'code-block'}, txt(item.response)));
        wrap.appendChild(det);
      }
      box.appendChild(detailSection('Reproduction & Proof of Concept', wrap));
    }
    const refs = arr(item.evidence_refs);
    if (refs.length) {
      const list = h('div', {class: 'activity-mini'});
      for (const ref of refs.slice(0, 10)) {
        if (!ref || typeof ref !== 'object') continue;
        const row = h('div', {class: 'lp-item', style: {padding: '7px 9px', border: '1px solid var(--line)', background: 'var(--panel-2)', borderRadius: '8px'}});
        const title = h('div', {class: 'lp-title'});
        title.appendChild(badge(ref.purpose || 'evidence', 'muted sm'));
        if (ref.evidence_id) title.appendChild(h('span', {class: 'mono muted'}, txt(ref.evidence_id)));
        if (ref.verified === true) title.appendChild(badge('verified', 'ok sm'));
        row.appendChild(title);
        const req = obj(ref.request), resp = obj(ref.response);
        const bits = [];
        if (req.method || req.url) bits.push(txt(((req.method || '') + ' ' + (req.url || '')).trim()));
        if (resp.status !== undefined && resp.status !== null) bits.push('status ' + txt(resp.status));
        if (resp.length !== undefined && resp.length !== null) bits.push('len ' + txt(resp.length));
        if (bits.length) row.appendChild(h('div', {class: 'lp-sub mono'}, truncate(bits.join(' · '), 240)));
        if (ref.note) row.appendChild(h('div', {class: 'lp-sub'}, truncate(ref.note, 240)));
        list.appendChild(row);
      }
      box.appendChild(detailSection('Evidence references (' + refs.length + ')', list));
    }
    if (arr(item.owasp_refs).length) {
      const chips = h('div', {class: 'chip-row'});
      arr(item.owasp_refs).forEach(ref => chips.appendChild(badge(ref, 'muted sm')));
      box.appendChild(detailSection('References', chips));
    }
  }
  function selectFinding(id, tab) {
    const fd = getFindings();
    let item = fd.findings.find(x => x.id === id);
    let actualTab = 'findings';
    if (!item) { item = fd.leads.find(x => x.id === id); if (item) actualTab = 'leads'; }
    if (!item) {
      item = fd.findings.concat(fd.leads).find(x => x.id === id) || null;
      if (item) actualTab = fd.leads.some(x => x.id === id) ? 'leads' : 'findings';
    }
    if (!item) { APP.selectedFindingId = null; renderFindings(); return; }
    if (tab && (tab === 'findings' || tab === 'leads')) actualTab = tab;
    APP.selectedFindingId = item.id;
    APP.selectedFindingTab = actualTab;
    APP.findingFilters.tab = actualTab;
    syncFindingControls();
    renderFindings();
  }
  function renderFindings() {
    ensureDerived();
    const fd = getFindings();
    syncFindingControls();
    const tabCountF = $('tab-count-findings'); if (tabCountF) tabCountF.textContent = fmtNum(fd.findings.length);
    const tabCountL = $('tab-count-leads'); if (tabCountL) tabCountL.textContent = fmtNum(fd.leads.length);
    renderFindingsSummary(fd);
    const list = filteredFindingsList(APP.findingFilters.tab);
    if (list.length && !list.some(x => x.id === APP.selectedFindingId)) {
      APP.selectedFindingId = list[0].id;
      APP.selectedFindingTab = APP.findingFilters.tab;
    }
    const listBox = $('findings-list');
    if (listBox) {
      clear(listBox);
      if (!list.length) {
        const allItems = fd.findings.concat(fd.leads);
        if (!allItems.length) {
          listBox.appendChild(emptyState(APP.findingFilters.tab === 'leads' ? 'No leads yet.' : 'No live findings yet.', 'Items appear here when ZIPIA validates evidence or surfaces a lead. Check Coverage to see what remains to be tested.', 'Open coverage', () => gotoView('coverage')));
        } else {
          listBox.appendChild(emptyState('No items match these filters', 'Try clearing the search or filters to see all findings and leads.', 'Clear filters', () => {
            APP.findingFilters.query = ''; APP.findingFilters.severity = 'all'; APP.findingFilters.confidence = 'all';
            syncFindingControls(); renderFindings();
          }));
        }
      } else {
        const frag = document.createDocumentFragment();
        for (const item of list) frag.appendChild(findingListItem(item, APP.findingFilters.tab));
        listBox.appendChild(frag);
      }
    }
    let selected = null;
    if (APP.selectedFindingId) {
      selected = fd.findings.find(x => x.id === APP.selectedFindingId) || fd.leads.find(x => x.id === APP.selectedFindingId) || null;
    }
    renderFindingDetail(selected, fd);
  }

  /* ------------------------------------------------------------- coverage */
  function statusBadge(status, verified) {
    const s = lower(status);
    let cls = 'muted';
    if (['executed', 'completed', 'tested', 'verified', 'ok', 'done'].includes(s)) cls = 'ok';
    else if (['observed', 'needs_verification', 'pending', 'running'].includes(s)) cls = 'warn';
    else if (['failed', 'error', 'rejected'].includes(s)) cls = 'danger';
    const label = txt(status || 'mapped') + (verified ? ' · verified' : '');
    return badge(label, cls + ' sm');
  }
  function renderCoverage() {
    ensureDerived();
    const data = getCoverage();
    const cov = obj(data.coverage);
    const summary = obj(obj(data.coverage_ledger).summary);
    const ledgerAvailable = !!(data.coverage_ledger && data.coverage_ledger.available);
    const ep = obj(cov.endpoints || summary.endpoints);
    const pr = obj(cov.parameters || summary.parameters);
    const hd = obj(cov.headers || summary.headers);
    const ck = obj(cov.cookies || summary.cookies);
    const cats = obj(cov.categories || summary.categories);
    const pct = obj(cov.coverage_pct_percent || summary.coverage_pct_percent);
    const epPct = num(pct.endpoints, num(data.coverage_pct, 0));
    const prPct = num(pct.parameters, num(data.parameter_coverage_pct, 0));
    const gapCount = num(data.gap_count, num(cov.gap_count, 0));
    const completion = obj(cov.completion || data.completion);
    const completionAvailable = ledgerAvailable || Object.keys(obj(completion.conditions)).length > 0;
    const kpiBox = $('coverage-kpis');
    if (kpiBox) {
      clear(kpiBox);
      const addKpi = (cls, label, value, sub, barPct) => {
        const card = h('div', {class: 'kpi ' + cls});
        card.appendChild(h('span', {class: 'kpi-label'}, label));
        card.appendChild(h('span', {class: 'kpi-value'}, value));
        card.appendChild(h('span', {class: 'kpi-sub'}, sub));
        if (barPct !== undefined && barPct !== null) {
          const bar = h('div', {class: 'bar ' + (barPct >= 100 ? 'ok' : '')});
          bar.appendChild(h('span', {style: {width: clamp(barPct, 0, 100) + '%'}}));
          card.appendChild(bar);
        }
        kpiBox.appendChild(card);
      };
      addKpi('k-coverage', 'Endpoint coverage', fmtPct(epPct), fmtNum(ep.executed || 0) + ' / ' + fmtNum(ep.total || 0) + ' executed · ' + fmtNum(ep.verified || 0) + ' verified', epPct);
      addKpi('', 'Parameter coverage', fmtPct(prPct), fmtNum(pr.tested || 0) + ' / ' + fmtNum(pr.total || 0) + ' tested · ' + fmtNum(pr.verified || 0) + ' verified', prPct);
      const hdrPct = num(hd.total, 0) ? num(hd.tested, 0) / num(hd.total, 0) * 100 : 0;
      addKpi('', 'Headers & cookies', fmtNum(hd.tested || 0) + '/' + fmtNum(hd.total || 0) + ' · ' + fmtNum(ck.tested || 0) + '/' + fmtNum(ck.total || 0), 'custom headers and cookies tested', hdrPct);
      const catTotal = num(cats.total, 0), catTested = num(cats.tested, 0);
      const catPct = catTotal ? catTested / catTotal * 100 : 0;
      addKpi('', 'Test classes', fmtNum(catTested) + ' / ' + fmtNum(catTotal), arr(cats.verified).length ? arr(cats.verified).length + ' verified classes' : 'categories tested', catPct);
      addKpi('k-gaps', 'Open gaps', fmtNum(gapCount), ledgerAvailable ? (Object.keys(data.gap_types || {}).length + ' gap types') : 'no coverage ledger yet');
      addKpi('k-verified', 'Completion', completionAvailable ? (completion.complete ? 'Complete' : 'Open') : '-', completionAvailable ? (fmtNum(completion.blocking_count || gapCount) + ' blocking gaps') : 'ledger not available', completionAvailable ? (completion.complete ? 100 : 0) : null);
    }
    // Endpoints
    const epBox = $('coverage-endpoints');
    if (epBox) {
      clear(epBox);
      let eps = arr(data.endpoints);
      if (!eps.length && APP.graph.nodes.length) {
        eps = APP.graph.nodes.filter(n => lower(n.kind) === 'endpoint').map(n => {
          const ex = obj(n.extra);
          return {
            key: n.id, method: txt(ex.method || 'GET'), url: txt(ex.url || n.label || ''), path: txt(ex.path || ''),
            execution_status: txt(ex.status || 'mapped'), verification_status: txt(ex.verification_status || 'unverified'),
            risk_score: num(ex.risk_score, 0), sources: arr(ex.sources), tags: arr(n.risk_tags)
          };
        });
      }
      const q = lower(APP.coverageFilters.ep);
      const filtered = eps.filter(item => !q || [item.key, item.method, item.url, item.path, item.execution_status, item.verification_status, arr(item.sources).join(' '), item.risk_score].join(' ').toLowerCase().includes(q));
      if (!filtered.length) {
        epBox.appendChild(emptyState(ledgerAvailable ? 'No endpoints match' : 'No endpoint coverage ledger yet', ledgerAvailable ? 'Try a different endpoint filter.' : 'The persistent coverage ledger is written as ZIPIA maps and tests surfaces. Graph endpoint nodes are shown here when available.', 'Open graph', () => gotoView('graph')));
      } else {
        const wrap = h('div', {class: 'table-wrap', style: {maxHeight: '360px'}});
        const table = h('table', {class: 'data-table'});
        const thead = h('thead');
        const trh = h('tr');
        ['Method', 'Endpoint', 'Execution', 'Verification', 'Risk', 'Sources'].forEach(t => trh.appendChild(h('th', null, t)));
        thead.appendChild(trh); table.appendChild(thead);
        const tbody = h('tbody');
        for (const epRow of filtered.slice(0, 250)) {
          const tr = h('tr');
          tr.appendChild(h('td', null, h('span', {class: 'badge muted sm'}, txt(epRow.method || 'GET'))));
          const tdUrl = h('td');
          tdUrl.appendChild(h('div', {class: 'mono', style: {fontWeight: '600'}}, txt(epRow.path || epRow.url || epRow.key || '')));
          if (epRow.url && epRow.path && epRow.url !== epRow.path) tdUrl.appendChild(h('div', {class: 'muted mono', style: {fontSize: '10.5px'}}, truncate(epRow.url, 100)));
          tr.appendChild(tdUrl);
          tr.appendChild(h('td', null, statusBadge(epRow.execution_status, false)));
          tr.appendChild(h('td', null, statusBadge(epRow.verification_status, false)));
          tr.appendChild(h('td', null, fmtNum(epRow.risk_score || 0)));
          tr.appendChild(h('td', null, arr(epRow.sources).slice(0, 4).join(', ') || '-'));
          tbody.appendChild(tr);
        }
        table.appendChild(tbody); wrap.appendChild(table); epBox.appendChild(wrap);
        epBox.appendChild(h('div', {class: 'footnote'}, 'Showing ' + fmtNum(Math.min(filtered.length, 250)) + ' of ' + fmtNum(filtered.length) + ' endpoints' + (eps.length !== filtered.length ? ' (' + fmtNum(eps.length) + ' total)' : '') + '.'));
      }
    }
    // Parameters
    const prBox = $('coverage-parameters');
    if (prBox) {
      clear(prBox);
      let params = arr(data.parameters);
      if (!params.length && APP.graph.nodes.length) {
        params = APP.graph.nodes.filter(n => lower(n.kind) === 'parameter').map(n => {
          const ex = obj(n.extra);
          return {
            key: n.id, name: txt(ex.name || n.label || n.id), location: txt(ex.location || 'query'), endpoint: txt(ex.endpoint || ''),
            url: txt(ex.url || ''), method: txt(ex.method || 'GET'), execution_status: txt(ex.status || 'mapped'),
            verification_status: txt(ex.verification_status || 'unverified'), attempts: num(ex.attempts, 0),
            categories_tested: 0, categories_total: 0, tags: arr(n.risk_tags)
          };
        });
      }
      const q = lower(APP.coverageFilters.param);
      const filtered = params.filter(p => !q || [p.key, p.name, p.location, p.endpoint, p.endpoint_key, p.url, p.method, p.execution_status].join(' ').toLowerCase().includes(q));
      if (!filtered.length) {
        prBox.appendChild(emptyState(ledgerAvailable ? 'No parameters match' : 'No parameter coverage yet', ledgerAvailable ? 'Try a different parameter filter.' : 'Parameters appear as ZIPIA discovers query, form, path, JSON, header and cookie inputs.', 'Open graph', () => gotoView('graph')));
      } else {
        const wrap = h('div', {class: 'table-wrap', style: {maxHeight: '360px'}});
        const table = h('table', {class: 'data-table'});
        const thead = h('thead');
        const trh = h('tr');
        ['Name', 'Location', 'Endpoint', 'Status', 'Attempts', 'Test classes'].forEach(t => trh.appendChild(h('th', null, t)));
        thead.appendChild(trh); table.appendChild(thead);
        const tbody = h('tbody');
        for (const p of filtered.slice(0, 250)) {
          const tr = h('tr');
          tr.appendChild(h('td', null, h('span', {class: 'mono', style: {fontWeight: '650'}}, txt(p.name || p.key || ''))));
          tr.appendChild(h('td', null, badge(txt(p.location || 'query'), 'muted sm')));
          const tdEp = h('td');
          tdEp.appendChild(h('div', {class: 'mono', style: {fontSize: '11px'}}, truncate(p.endpoint || p.url || p.endpoint_key || '-', 90)));
          tr.appendChild(tdEp);
          tr.appendChild(h('td', null, statusBadge(p.execution_status, false)));
          tr.appendChild(h('td', null, fmtNum(p.attempts || 0)));
          const classCell = h('td');
          const tot = num(p.categories_total, 0), tested = num(p.categories_tested, 0);
          if (tot > 0) {
            classCell.appendChild(h('span', {class: 'mono', style: {fontSize: '10.5px'}}, tested + '/' + tot));
            const bar = h('div', {class: 'bar', style: {marginTop: '3px'}});
            bar.appendChild(h('span', {style: {width: Math.round(tested / tot * 100) + '%'}}));
            classCell.appendChild(bar);
          } else {
            classCell.appendChild(h('span', {class: 'muted'}, '-'));
          }
          tr.appendChild(classCell);
          tbody.appendChild(tr);
        }
        table.appendChild(tbody); wrap.appendChild(table); prBox.appendChild(wrap);
        prBox.appendChild(h('div', {class: 'footnote'}, 'Showing ' + fmtNum(Math.min(filtered.length, 250)) + ' of ' + fmtNum(filtered.length) + ' parameters' + (params.length !== filtered.length ? ' (' + fmtNum(params.length) + ' total)' : '') + '.'));
      }
    }
    // Completion & required test classes
    const compBox = $('coverage-completion');
    if (compBox) {
      clear(compBox);
      const conditions = obj(completion.conditions);
      const labels = {
        endpoints_executed: 'All endpoints executed', parameters_executed: 'All parameters tested',
        required_test_classes_tested: 'Required test classes tested', headers_tested: 'Custom headers tested',
        cookies_tested: 'Cookies tested', auth_contexts_executed: 'Auth contexts executed',
        verification_complete: 'Verification complete'
      };
      const keys = Object.keys(labels).filter(k => k in conditions);
      if (keys.length) {
        const list = h('div', {class: 'completion-list'});
        for (const key of keys) {
          const ok = !!conditions[key];
          const item = h('div', {class: 'completion-item ' + (ok ? 'ok' : 'todo')});
          item.appendChild(h('span', {class: 'mark'}, ok ? '✓' : '!'));
          item.appendChild(h('span', null, labels[key]));
          list.appendChild(item);
        }
        compBox.appendChild(list);
        if (arr(completion.reasons).length) {
          compBox.appendChild(h('div', {class: 'footnote'}, 'Blocking: ' + arr(completion.reasons).slice(0, 5).map(txt).join(', ')));
        }
      } else {
        compBox.appendChild(h('div', {class: 'footnote', style: {marginTop: '0'}}, ledgerAvailable ? 'No completion conditions reported yet.' : 'Completion conditions appear once the coverage ledger is written.'));
      }
      const req = arr(data.required_test_classes);
      if (req.length) {
        compBox.appendChild(h('div', {class: 'sub-head'}, 'Required test classes by input location'));
        const matrix = h('div', {class: 'required-matrix'});
        for (const loc of req) {
          const card = h('div', {class: 'required-loc'});
          card.appendChild(h('h4', null, txt(loc.location)));
          for (const cat of arr(loc.categories)) {
            const row = h('div', {class: 'req-cat'});
            row.appendChild(h('span', {class: 'mono'}, txt(cat.category)));
            const st = lower(cat.status);
            const cls = (st === 'tested' || st === 'verified' || num(cat.executions, 0) > 0) ? 'ok' : 'muted';
            row.appendChild(badge(txt(cat.status || 'not_tested'), cls + ' sm'));
            card.appendChild(row);
          }
          matrix.appendChild(card);
        }
        compBox.appendChild(matrix);
      }
    }
    // Gaps
    const gapBox = $('coverage-gaps');
    if (gapBox) {
      clear(gapBox);
      const gaps = arr(data.gaps);
      if (!ledgerAvailable && !gaps.length) {
        gapBox.appendChild(emptyState('No gap queue yet', 'Coverage gaps are generated from the persistent ledger as endpoints and parameters are mapped and executed.', 'Open graph', () => gotoView('graph')));
      } else {
        const q = lower(APP.coverageFilters.gap);
        const filtered = gaps.filter(g => !q || [g.id, g.type, g.reason, g.endpoint, g.method, g.url, g.path, g.param, g.category, g.location].join(' ').toLowerCase().includes(q));
        if (!filtered.length) {
          gapBox.appendChild(emptyState(gaps.length ? 'No gaps match this filter' : 'No open coverage gaps', gaps.length ? 'Try a different filter to see the rest of the queue.' : 'Every mapped endpoint, parameter and required class has been addressed. Nice work.', gaps.length ? 'Clear filter' : null, gaps.length ? () => { APP.coverageFilters.gap = ''; const el = $('cov-gap-filter'); if (el) el.value = ''; renderCoverage(); } : null));
        } else {
          const list = h('div', {class: 'gap-list'});
          for (const g of filtered.slice(0, 120)) {
            const item = h('div', {class: 'gap-item'});
            const head = h('div', {class: 'gap-head'});
            head.appendChild(badge(txt(g.type || 'gap').replace(/_/g, ' '), /verification/.test(lower(g.type)) ? 'warn sm' : /untested|unexecuted/.test(lower(g.type)) ? 'accent sm' : 'muted sm'));
            if (g.category) head.appendChild(badge(g.category, 'muted sm'));
            if (g.location) head.appendChild(badge(g.location, 'muted sm'));
            head.appendChild(h('span', {class: 'gap-prio'}, 'P' + fmtNum(g.priority || 0)));
            item.appendChild(head);
            item.appendChild(h('div', {class: 'gap-reason'}, txt(g.reason || g.id || '')));
            const ctxBits = [];
            if (g.method || g.url || g.path) ctxBits.push(txt(((g.method || '') + ' ' + (g.url || g.path || '')).trim()));
            if (g.param) ctxBits.push('param: ' + txt(g.param));
            if (g.header) ctxBits.push('header: ' + txt(g.header));
            if (g.auth_context) ctxBits.push('auth: ' + txt(g.auth_context));
            if (ctxBits.length) item.appendChild(h('div', {class: 'gap-ctx mono'}, truncate(ctxBits.join(' · '), 180)));
            list.appendChild(item);
          }
          gapBox.appendChild(list);
          gapBox.appendChild(h('div', {class: 'footnote'}, 'Showing ' + fmtNum(Math.min(filtered.length, 120)) + ' of ' + fmtNum(filtered.length) + ' gaps' + (gaps.length !== filtered.length ? ' (' + fmtNum(gaps.length) + ' total)' : '') + '.'));
        }
      }
    }
    // Categories, headers & auth
    const catBox = $('coverage-categories');
    if (catBox) {
      clear(catBox);
      const categories = arr(data.categories);
      const headers = arr(data.headers);
      const cookies = arr(data.cookies);
      const authContexts = obj(data.auth_contexts);
      if (!categories.length && !headers.length && !cookies.length && !Object.keys(authContexts).length) {
        catBox.appendChild(h('div', {class: 'footnote', style: {marginTop: '0'}}, 'No category, header or auth-context ledger entries yet.'));
      } else {
        if (categories.length) {
          catBox.appendChild(h('div', {class: 'sub-head', style: {marginTop: '0'}}, 'Test classes'));
          const wrap = h('div', {class: 'table-wrap'});
          const table = h('table', {class: 'data-table'});
          const thead = h('thead'); const trh = h('tr');
          ['Category', 'Status', 'Executions', 'Verified', 'Scope'].forEach(t => trh.appendChild(h('th', null, t)));
          thead.appendChild(trh); table.appendChild(thead);
          const tbody = h('tbody');
          for (const c of categories.slice(0, 40)) {
            const tr = h('tr');
            tr.appendChild(h('td', null, h('span', {class: 'mono'}, txt(c.name))));
            tr.appendChild(h('td', null, statusBadge(c.status, false)));
            tr.appendChild(h('td', null, fmtNum(c.executions || 0)));
            tr.appendChild(h('td', null, fmtNum(c.verified || 0)));
            tr.appendChild(h('td', null, fmtNum(c.endpoints_count || 0) + ' ep · ' + fmtNum(c.parameters_count || 0) + ' param'));
            tbody.appendChild(tr);
          }
          table.appendChild(tbody); wrap.appendChild(table); catBox.appendChild(wrap);
        }
        if (headers.length || cookies.length) {
          catBox.appendChild(h('div', {class: 'sub-head'}, 'Headers & cookies'));
          const wrap = h('div', {class: 'table-wrap'});
          const table = h('table', {class: 'data-table'});
          const tbody = h('tbody');
          for (const hrow of headers.slice(0, 30)) {
            const tr = h('tr');
            tr.appendChild(h('td', null, h('span', {class: 'mono'}, txt(hrow.name))));
            tr.appendChild(h('td', null, badge(txt(hrow.direction || 'header'), 'muted sm')));
            tr.appendChild(h('td', null, hrow.tested ? badge('tested', 'ok sm') : badge('untested', 'warn sm')));
            tbody.appendChild(tr);
          }
          for (const crow of cookies.slice(0, 20)) {
            const tr = h('tr');
            tr.appendChild(h('td', null, h('span', {class: 'mono'}, txt(crow.name))));
            tr.appendChild(h('td', null, badge('cookie', 'muted sm')));
            tr.appendChild(h('td', null, crow.tested ? badge('tested', 'ok sm') : badge('untested', 'warn sm')));
            tbody.appendChild(tr);
          }
          table.appendChild(tbody); wrap.appendChild(table); catBox.appendChild(wrap);
        }
        const authKeys = Object.keys(authContexts);
        if (authKeys.length) {
          catBox.appendChild(h('div', {class: 'sub-head'}, 'Authentication contexts'));
          const table = h('table', {class: 'mini-table'});
          for (const key of authKeys) {
            const ctx = obj(authContexts[key]);
            const tr = h('tr');
            tr.appendChild(h('td', null, h('span', {class: 'mono'}, txt(ctx.name || key)) + ' ' + (ctx.authenticated ? '(auth)' : '(anonymous)')));
            tr.appendChild(h('td', null, fmtNum(ctx.executions || 0) + ' exec · ' + fmtNum(ctx.verified || 0) + ' verified'));
            table.appendChild(tr);
          }
          catBox.appendChild(table);
        }
      }
    }
    // Graph composition
    const comp2 = $('coverage-composition');
    if (comp2) {
      clear(comp2);
      const nodeTypes = Object.keys(obj(data.node_types)).sort((a, b) => num(data.node_types[b]) - num(data.node_types[a]));
      const edgeTypes = Object.keys(obj(data.edge_types)).sort((a, b) => num(data.edge_types[b]) - num(data.edge_types[a]));
      if (!nodeTypes.length) {
        comp2.appendChild(h('div', {class: 'footnote', style: {marginTop: '0'}}, 'No graph nodes yet.'));
      } else {
        const maxN = Math.max(...nodeTypes.map(t => num(data.node_types[t], 0)), 1);
        const wrap = h('div', {class: 'type-breakdown'});
        for (const t of nodeTypes) {
          const count = num(data.node_types[t], 0);
          const row = h('div', {class: 'type-breakdown-row'});
          row.appendChild(h('span', {class: 'dot', style: {width: '9px', height: '9px', borderRadius: '3px', background: typeColor(t)}}));
          row.appendChild(h('span', null, t));
          row.appendChild(h('span', {class: 'muted'}, fmtNum(count)));
          const bar = h('div', {class: 'bar'});
          bar.appendChild(h('span', {style: {width: Math.max(4, Math.round(count / maxN * 100)) + '%', background: typeColor(t)}}));
          row.appendChild(bar);
          wrap.appendChild(row);
        }
        comp2.appendChild(wrap);
        if (edgeTypes.length) {
          comp2.appendChild(h('div', {class: 'sub-head'}, 'Edge types'));
          const table = h('table', {class: 'mini-table'});
          for (const et of edgeTypes.slice(0, 15)) {
            const tr = h('tr');
            tr.appendChild(h('td', null, h('span', {class: 'mono'}, et)));
            tr.appendChild(h('td', null, fmtNum(data.edge_types[et]) + ' edges'));
            table.appendChild(tr);
          }
          comp2.appendChild(table);
        }
      }
    }
  }

  /* ------------------------------------------------------------- activity */
  function renderActivity() {
    const list = APP.activity;
    const counts = {};
    for (const ev of list) { const k = txt(ev.kind || 'info'); counts[k] = (counts[k] || 0) + 1; }
    const chipsBox = $('activity-kind-chips');
    if (chipsBox) {
      clear(chipsBox);
      const selected = APP.activityFilter.kinds;
      const allBtn = h('button', {class: 'kind-chip' + (selected.size === 0 ? ' active' : ''), type: 'button'}, 'All', h('span', {class: 'muted'}, fmtNum(list.length)));
      allBtn.addEventListener('click', () => { selected.clear(); renderActivity(); });
      chipsBox.appendChild(allBtn);
      const kinds = Object.keys(counts).sort((a, b) => counts[b] - counts[a] || a.localeCompare(b));
      for (const kind of kinds) {
        const btn = h('button', {class: 'kind-chip' + (selected.has(kind) ? ' active' : ''), type: 'button', 'aria-pressed': selected.has(kind) ? 'true' : 'false'});
        btn.appendChild(h('span', null, kind));
        btn.appendChild(h('span', {class: 'muted'}, fmtNum(counts[kind])));
        btn.addEventListener('click', () => {
          if (selected.has(kind)) selected.delete(kind); else selected.add(kind);
          renderActivity();
        });
        chipsBox.appendChild(btn);
      }
    }
    const q = lower(APP.activityFilter.query);
    const selected = APP.activityFilter.kinds;
    const filtered = list.filter(ev => {
      const kind = txt(ev.kind || 'info');
      if (selected.size > 0 && !selected.has(kind)) return false;
      if (q && !(txt(ev.message || '') + ' ' + kind).toLowerCase().includes(q)) return false;
      return true;
    });
    const countEl = $('activity-count');
    if (countEl) countEl.textContent = fmtNum(filtered.length) + (filtered.length === list.length ? ' events' : ' of ' + fmtNum(list.length) + ' events');
    const container = $('activity-list');
    if (container) {
      clear(container);
      if (!list.length) {
        container.appendChild(emptyState('No activity yet.', 'Graph updates, task starts, coverage checks and findings will appear here in real time. Keep this page open while ZIPIA runs.', 'Open overview', () => gotoView('overview')));
      } else if (!filtered.length) {
        container.appendChild(emptyState('No events match', 'Try clearing the search or selecting fewer event kinds.', 'Clear filters', () => {
          APP.activityFilter.query = ''; APP.activityFilter.kinds.clear();
          const el = $('activity-search'); if (el) el.value = '';
          renderActivity();
        }));
      } else {
        const timeline = h('div', {class: 'timeline'});
        for (const ev of filtered.slice(0, 500)) {
          const row = h('div', {class: 'timeline-item'});
          row.appendChild(h('span', {class: 't-time'}, txt(ev.time || fmtTime(ev.timestamp || ''))));
          const kindLower = lower(ev.kind);
          const cls = /error|fail/.test(kindLower) ? 'danger' : /graph|finding/.test(kindLower) ? 'accent' : /task|verify/.test(kindLower) ? 'warn' : 'muted';
          row.appendChild(h('span', {class: 't-kind'}, badge(txt(ev.kind || 'info'), cls + ' sm')));
          const msg = h('span', {class: 't-msg'}, txt(ev.message || ''));
          if (ev.revision !== undefined && ev.revision !== null) msg.appendChild(h('span', {class: 't-rev'}, 'rev ' + fmtNum(ev.revision)));
          row.appendChild(msg);
          timeline.appendChild(row);
        }
        container.appendChild(timeline);
        if (filtered.length > 500) container.appendChild(h('div', {class: 'footnote', style: {textAlign: 'center'}}, 'Showing the newest 500 of ' + fmtNum(filtered.length) + ' events. Use filters to narrow the timeline.'));
      }
    }
    const side = $('activity-side');
    if (side) {
      clear(side);
      side.appendChild(h('div', {class: 'card-head'}, h('div', null, h('h2', null, 'Timeline insight'), h('p', {class: 'card-sub'}, 'Event distribution and connection state.'))));
      const total = list.length;
      const tiles = h('div', {class: 'count-tiles'});
      tiles.appendChild(h('div', {class: 'count-tile'}, h('b', null, fmtNum(total)), h('span', null, 'Total events')));
      tiles.appendChild(h('div', {class: 'count-tile'}, h('b', null, fmtNum(Object.keys(counts).length)), h('span', null, 'Event kinds')));
      side.appendChild(tiles);
      const connLabel = {live: 'Live (SSE)', connecting: 'Connecting', reconnecting: 'Reconnecting', polling: 'Polling fallback', snapshot: 'Offline snapshot', offline: 'Offline'}[APP.connection] || APP.connection;
      side.appendChild(h('div', {class: 'side-card', style: {marginBottom: '10px'}}, h('strong', null, 'Connection'), txt(connLabel) + (APP.offline ? '. Showing injected graph snapshot; activity is empty offline.' : '. New events arrive automatically. Press R or Refresh to force an update.')));
      if (Object.keys(counts).length) {
        side.appendChild(h('div', {class: 'sub-head'}, 'Events by kind'));
        const table = h('table', {class: 'mini-table'});
        const maxC = Math.max(...Object.values(counts), 1);
        for (const kind of Object.keys(counts).sort((a, b) => counts[b] - counts[a])) {
          const tr = h('tr');
          tr.appendChild(h('td', null, kind));
          tr.appendChild(h('td', null, fmtNum(counts[kind])));
          table.appendChild(tr);
        }
        side.appendChild(table);
        const bars = h('div', {class: 'stack', style: {gap: '6px', marginTop: '10px'}});
        for (const kind of Object.keys(counts).sort((a, b) => counts[b] - counts[a]).slice(0, 6)) {
          const row = h('div', {class: 'progress-row'});
          row.appendChild(h('span', null, kind));
          row.appendChild(h('span', {class: 'muted'}, fmtNum(counts[kind])));
          const bar = h('div', {class: 'bar'});
          bar.appendChild(h('span', {style: {width: Math.max(3, Math.round(counts[kind] / maxC * 100)) + '%'}}));
          row.appendChild(bar);
          bars.appendChild(row);
        }
        side.appendChild(bars);
      }
      if (list.length) side.appendChild(h('div', {class: 'footnote'}, 'Latest: ' + truncate(list[0].message || '', 160)));
    }
  }

  /* ---------------------------------------------------------------- state */
  function makeCardHead(title, sub, host) {
    const head = h('div', {class: 'card-head'});
    head.appendChild(h('div', null, h('h2', null, title), sub ? h('p', {class: 'card-sub'}, sub) : null));
    host.appendChild(head);
    return host;
  }
  function renderState() {
    ensureDerived();
    const st = getState();
    const fd = getFindings();
    const conf = obj(st.confidence_levels);
    const levels = {confirmed: num(conf.confirmed, 0), likely: num(conf.likely, 0), lead: num(conf.lead, 0)};
    const precision = obj(st.precision);
    const outcome = obj(st.outcome);
    const testability = obj(st.testability);
    const novelty = obj(st.novelty);
    const taskState = obj(st.task_state);
    const report = obj(st.report);
    const artifacts = obj(st.artifacts);

    // Confidence & precision
    const confCard = $('state-confidence');
    if (confCard) {
      clear(confCard);
      makeCardHead('Evidence confidence & precision', 'Confidence levels across findings and leads, with historical outcome precision.', confCard);
      const body = h('div');
      const total = levels.confirmed + levels.likely + levels.lead;
      const tiles = h('div', {class: 'count-tiles'});
      tiles.appendChild(h('div', {class: 'count-tile'}, h('b', null, fmtNum(total)), h('span', null, 'Total items')));
      tiles.appendChild(h('div', {class: 'count-tile'}, h('b', null, fmtNum(levels.confirmed)), h('span', null, 'Confirmed')));
      tiles.appendChild(h('div', {class: 'count-tile'}, h('b', null, fmtNum(levels.likely)), h('span', null, 'Likely')));
      tiles.appendChild(h('div', {class: 'count-tile'}, h('b', null, fmtNum(levels.lead)), h('span', null, 'Lead')));
      body.appendChild(tiles);
      const bars = h('div', {class: 'confidence-bars'});
      for (const lvl of ['confirmed', 'likely', 'lead']) {
        const pct = total ? Math.round(levels[lvl] / total * 100) : 0;
        const row = h('div', {class: 'progress-row'});
        row.appendChild(h('span', null, lvl));
        row.appendChild(h('span', {class: 'muted'}, fmtNum(levels[lvl]) + ' · ' + pct + '%'));
        const bar = h('div', {class: 'bar ' + (lvl === 'confirmed' ? 'ok' : lvl === 'likely' ? 'warn' : '')});
        bar.appendChild(h('span', {style: {width: Math.max(pct > 0 ? 2 : 0, pct) + '%'}}));
        row.appendChild(bar);
        bars.appendChild(row);
      }
      body.appendChild(bars);
      body.appendChild(h('div', {class: 'sub-head'}, 'Outcome precision'));
      const pav = !!precision.precision_available;
      const pPct = pav ? clamp(num(precision.precision, 0) * 100, 0, 100) : 0;
      body.appendChild(h('div', {class: 'progress-row'}, h('span', null, 'Historical precision'), h('span', {class: 'muted'}, pav ? fmtPct(pPct) + ' (' + fmtNum(precision.confirmed) + ' confirmed / ' + fmtNum(precision.false_positive) + ' false positive)' : 'awaiting outcomes'), (() => {
        const bar = h('div', {class: 'bar ok'});
        bar.appendChild(h('span', {style: {width: Math.max(pav ? 2 : 0, pPct) + '%'}}));
        return bar;
      })()));
      const verifiedCount = fd.verified_count || 0;
      body.appendChild(h('div', {class: 'footnote'}, fmtNum(verifiedCount) + ' items marked verified. Confidence is assigned from bound evidence, corroboration and deterministic signals.'));
      confCard.appendChild(body);
    }

    // State artifacts
    const artifactsCard = $('state-artifacts');
    if (artifactsCard) {
      clear(artifactsCard);
      makeCardHead('State artifacts health', 'Read-only status of the five persistent v7 state files (never exposes raw secrets or absolute paths).', artifactsCard);
      const descs = {
        testability: 'Test / Skip / Defer decisions with deferred candidates and reasons.',
        coverage_ledger: 'Coverage ledger for endpoints, parameters, headers, cookies, categories and gaps.',
        outcome_ledger: 'Outcome feedback records used to compute historical precision.',
        novelty_cache: 'Decision cache of explored ideas and pre-triage statistics.',
        task_state: 'Task checkpoints, interrupted tasks and recovery history.'
      };
      const names = ['testability', 'coverage_ledger', 'outcome_ledger', 'novelty_cache', 'task_state'];
      if (st.offline && !Object.keys(artifacts).length) {
        artifactsCard.appendChild(h('div', {class: 'footnote', style: {marginTop: '0'}}, 'Offline snapshot: persistent state artifacts are only available from the live server.'));
      }
      const list = h('div', {class: 'artifact-list'});
      for (const name of names) {
        const art = artifacts[name];
        const exists = !!(art && art.exists);
        const valid = !!(art && art.valid);
        const cls = valid ? 'ok' : (exists ? 'bad' : '');
        const row = h('div', {class: 'artifact-row ' + cls});
        row.appendChild(h('span', {class: 'a-status'}));
        const main = h('div', {class: 'a-main'});
        const nameRow = h('div', {class: 'a-name'});
        nameRow.appendChild(h('span', {class: 'mono'}, name));
        nameRow.appendChild(exists ? (valid ? badge('healthy', 'ok sm') : badge('invalid', 'danger sm')) : badge('not written', 'muted sm'));
        if (art && art.kind) nameRow.appendChild(badge(truncate(art.kind.replace('zipia_', ''), 26), 'muted sm'));
        main.appendChild(nameRow);
        if (art && art.source) {
          const metaBits = [art.source];
          if (art.size_bytes) metaBits.push(fmtBytes(art.size_bytes));
          if (art.updated_at || art.modified_at) metaBits.push('updated ' + fmtDateTime(art.updated_at || art.modified_at));
          if (art.summary_count !== undefined && art.summary_count !== null) metaBits.push(fmtNum(art.summary_count) + ' entries');
          if (art.error) metaBits.push('error: ' + art.error);
          main.appendChild(h('div', {class: 'a-meta mono'}, metaBits.join(' · ')));
        }
        main.appendChild(h('div', {class: 'a-desc'}, descs[name] || ''));
        row.appendChild(main);
        list.appendChild(row);
      }
      artifactsCard.appendChild(list);
      artifactsCard.appendChild(h('div', {class: 'footnote'}, 'Missing or corrupt files degrade gracefully; this workspace never streams arbitrary paths.'));
    }

    // Testability
    const testCard = $('state-testability');
    if (testCard) {
      clear(testCard);
      makeCardHead('Testability decisions', 'Why candidate tests were accepted, deferred or skipped.', testCard);
      const counts = obj(testability.counts);
      const tiles = h('div', {class: 'count-tiles'});
      tiles.appendChild(h('div', {class: 'count-tile'}, h('b', null, fmtNum(counts.TEST)), h('span', null, 'Test')));
      tiles.appendChild(h('div', {class: 'count-tile'}, h('b', null, fmtNum(counts.DEFER)), h('span', null, 'Defer')));
      tiles.appendChild(h('div', {class: 'count-tile'}, h('b', null, fmtNum(counts.SKIP)), h('span', null, 'Skip')));
      tiles.appendChild(h('div', {class: 'count-tile'}, h('b', null, fmtNum(testability.deferred_pending)), h('span', null, 'Deferred pending')));
      testCard.appendChild(tiles);
      const topReasons = arr(testability.top_reasons);
      if (topReasons.length) {
        testCard.appendChild(h('div', {class: 'sub-head'}, 'Decision reasons'));
        const table = h('table', {class: 'mini-table'});
        for (const r of topReasons.slice(0, 12)) {
          const tr = h('tr');
          tr.appendChild(h('td', null, truncate(r.reason || '', 120)));
          tr.appendChild(h('td', null, fmtNum(r.count || 0)));
          table.appendChild(tr);
        }
        testCard.appendChild(table);
      }
      const deferred = arr(testability.deferred);
      if (deferred.length) {
        testCard.appendChild(h('div', {class: 'sub-head'}, 'Deferred candidates (' + fmtNum(deferred.length) + ')'));
        const list = h('div', {class: 'list-plain'});
        for (const entry of deferred.slice(0, 10)) {
          const cand = obj(entry.candidate);
          const label = txt(entry.target || cand.url || cand.path || cand.target || cand.method || 'candidate');
          const item = h('div', {class: 'lp-item'});
          item.appendChild(h('div', {class: 'lp-title'}, badge('defer', 'warn sm'), h('span', {class: 'mono'}, truncate(label, 120))));
          if (entry.rationale) item.appendChild(h('div', {class: 'lp-sub'}, truncate(entry.rationale, 220)));
          list.appendChild(item);
        }
        testCard.appendChild(list);
      }
      const recent = arr(testability.recent);
      if (recent.length) {
        testCard.appendChild(h('div', {class: 'sub-head'}, 'Recent decisions'));
        const list = h('div', {class: 'list-plain'});
        for (const dec of recent.slice(-8).reverse()) {
          const item = h('div', {class: 'lp-item'});
          const title = h('div', {class: 'lp-title'});
          const d = lower(dec.decision);
          title.appendChild(badge(txt(dec.decision || 'TEST'), d === 'test' ? 'ok sm' : d === 'defer' ? 'warn sm' : 'muted sm'));
          const cand = obj(dec.candidate);
          if (cand.url || cand.path || cand.target) title.appendChild(h('span', {class: 'mono'}, truncate(txt(cand.url || cand.path || cand.target), 100)));
          item.appendChild(title);
          if (dec.rationale) item.appendChild(h('div', {class: 'lp-sub'}, truncate(dec.rationale, 220)));
          list.appendChild(item);
        }
        testCard.appendChild(list);
      }
      if (!testability.available && !topReasons.length && !deferred.length) {
        testCard.appendChild(h('div', {class: 'footnote'}, 'No testability decisions recorded yet. ZIPIA writes these while gating candidate tests.'));
      }
    }

    // Outcomes & novelty
    const outCard = $('state-outcomes');
    if (outCard) {
      clear(outCard);
      makeCardHead('Outcome feedback & novelty', 'Historical precision feedback, recent outcome records and the novelty decision cache.', outCard);
      const oTiles = h('div', {class: 'count-tiles'});
      oTiles.appendChild(h('div', {class: 'count-tile'}, h('b', null, fmtNum(outcome.total)), h('span', null, 'Outcomes')));
      oTiles.appendChild(h('div', {class: 'count-tile'}, h('b', null, fmtNum(outcome.positive)), h('span', null, 'Positive')));
      oTiles.appendChild(h('div', {class: 'count-tile'}, h('b', null, fmtNum(outcome.negative)), h('span', null, 'Negative')));
      oTiles.appendChild(h('div', {class: 'count-tile'}, h('b', null, outcome.precision_available ? fmtPct(num(outcome.precision, 0) * 100) : '-'), h('span', null, 'Precision')));
      outCard.appendChild(oTiles);
      const recentOutcomes = arr(outcome.recent);
      if (recentOutcomes.length) {
        outCard.appendChild(h('div', {class: 'sub-head'}, 'Recent outcomes'));
        const wrap = h('div', {class: 'table-wrap'});
        const table = h('table', {class: 'data-table'});
        const thead = h('thead'); const trh = h('tr');
        ['When', 'Outcome', 'Category', 'Endpoint', 'Note'].forEach(t => trh.appendChild(h('th', null, t)));
        thead.appendChild(trh); table.appendChild(thead);
        const tbody = h('tbody');
        for (const rec of recentOutcomes.slice(-12).reverse()) {
          const tr = h('tr');
          tr.appendChild(h('td', null, truncate(txt(rec.at || ''), 20)));
          const out = lower(rec.outcome);
          const cls = /confirmed|verified|reproduced|still_reproducible|success|reproducible/.test(out) ? 'ok' : /false|not_repro|rejected|cannot/.test(out) ? 'danger' : 'muted';
          tr.appendChild(h('td', null, badge(txt(rec.outcome || '-'), cls + ' sm')));
          tr.appendChild(h('td', null, txt(rec.category || '-')));
          tr.appendChild(h('td', null, h('span', {class: 'mono'}, truncate(txt(rec.endpoint || rec.param || '-'), 80))));
          tr.appendChild(h('td', null, truncate(txt(rec.note || ''), 120)));
          tbody.appendChild(tr);
        }
        table.appendChild(tbody); wrap.appendChild(table); outCard.appendChild(wrap);
      } else {
        outCard.appendChild(h('div', {class: 'footnote'}, outcome.available ? 'Outcome ledger is present but has no records yet.' : 'No outcome feedback records yet. Precision becomes meaningful after retests or confirmation feedback.'));
      }
      outCard.appendChild(h('div', {class: 'sub-head'}, 'Novelty decision cache'));
      const nTiles = h('div', {class: 'count-tiles'});
      nTiles.appendChild(h('div', {class: 'count-tile'}, h('b', null, fmtNum(novelty.entries_count)), h('span', null, 'Cache entries')));
      nTiles.appendChild(h('div', {class: 'count-tile'}, h('b', null, fmtNum(novelty.seen_count)), h('span', null, 'Seen')));
      nTiles.appendChild(h('div', {class: 'count-tile'}, h('b', null, fmtNum(novelty.hashes_count)), h('span', null, 'Hashes')));
      nTiles.appendChild(h('div', {class: 'count-tile'}, h('b', null, fmtNum(obj(st.decision_cache).entries)), h('span', null, 'Decision cache')));
      outCard.appendChild(nTiles);
      const pre = obj(novelty.pre_triage);
      if (Object.keys(pre).length) {
        const chips = h('div', {class: 'chip-row'});
        for (const k of Object.keys(pre).slice(0, 10)) {
          if (typeof pre[k] !== 'object') chips.appendChild(badge(k + ': ' + txt(pre[k]), 'muted sm'));
        }
        if (chips.childNodes.length) outCard.appendChild(h('div', {style: {marginTop: '6px'}}, h('div', {class: 'sub-head'}, 'Pre-triage'), chips));
      }
      const nRecent = arr(novelty.recent);
      if (nRecent.length) {
        const list = h('div', {class: 'list-plain', style: {marginTop: '8px'}});
        for (const e of nRecent.slice(-8).reverse()) {
          const item = h('div', {class: 'lp-item'});
          item.appendChild(h('div', {class: 'lp-title mono', style: {fontSize: '11px'}}, truncate(txt(e.key), 120)));
          if (e.preview !== undefined) {
            let prev = e.preview;
            if (typeof prev === 'object') { try { prev = JSON.stringify(prev); } catch (err) { prev = String(prev); } }
            item.appendChild(h('div', {class: 'lp-sub'}, truncate(txt(prev), 180)));
          }
          list.appendChild(item);
        }
        outCard.appendChild(list);
      }
    }

    // Tasks
    const tasksCard = $('state-tasks');
    if (tasksCard) {
      clear(tasksCard);
      makeCardHead('Task checkpoints & recovery', 'Persistent task state: checkpoints, interrupted tasks and resumed work.', tasksCard);
      const tTiles = h('div', {class: 'count-tiles'});
      tTiles.appendChild(h('div', {class: 'count-tile'}, h('b', null, fmtNum(taskState.total)), h('span', null, 'Tasks')));
      tTiles.appendChild(h('div', {class: 'count-tile'}, h('b', null, fmtNum(taskState.completed)), h('span', null, 'Completed')));
      tTiles.appendChild(h('div', {class: 'count-tile'}, h('b', null, fmtNum(taskState.interrupted)), h('span', null, 'Interrupted')));
      tTiles.appendChild(h('div', {class: 'count-tile'}, h('b', null, fmtNum(taskState.recovered)), h('span', null, 'Recovered')));
      tasksCard.appendChild(tTiles);
      const statusCounts = obj(taskState.status_counts);
      const statusKeys = Object.keys(statusCounts);
      if (statusKeys.length) {
        const chips = h('div', {class: 'chip-row'});
        for (const sk of statusKeys) chips.appendChild(badge(sk + ' × ' + statusCounts[sk], /completed|done/.test(sk) ? 'ok sm' : /interrupted|fail/.test(sk) ? 'danger sm' : /progress|running|pending/.test(sk) ? 'warn sm' : 'muted sm'));
        tasksCard.appendChild(chips);
      }
      const interruptedEvents = arr(taskState.interrupted_events);
      if (interruptedEvents.length) {
        tasksCard.appendChild(h('div', {class: 'sub-head'}, 'Interrupted events'));
        const list = h('div', {class: 'list-plain'});
        for (const ev of interruptedEvents.slice(-8).reverse()) {
          const item = h('div', {class: 'lp-item'});
          item.appendChild(h('div', {class: 'lp-title'}, badge('interrupted', 'danger sm'), h('span', {class: 'mono'}, txt(ev.task_id || 'task'))));
          const bits = [ev.previous_status ? 'from ' + ev.previous_status : '', ev.phase ? 'phase ' + ev.phase : '', ev.reason || '', ev.at || ''].filter(Boolean);
          item.appendChild(h('div', {class: 'lp-sub'}, truncate(bits.join(' · '), 220)));
          list.appendChild(item);
        }
        tasksCard.appendChild(list);
      }
      const recoveredEvents = arr(taskState.recovered_events);
      if (recoveredEvents.length) {
        tasksCard.appendChild(h('div', {class: 'sub-head'}, 'Recovered events'));
        const list = h('div', {class: 'list-plain'});
        for (const ev of recoveredEvents.slice(-8).reverse()) {
          const item = h('div', {class: 'lp-item'});
          item.appendChild(h('div', {class: 'lp-title'}, badge('recovered', 'ok sm'), h('span', {class: 'mono'}, txt(ev.task_id || 'task'))));
          const bits = [ev.previous_status ? 'from ' + ev.previous_status : '', ev.resume_count ? 'resume ' + ev.resume_count : '', ev.at || ''].filter(Boolean);
          item.appendChild(h('div', {class: 'lp-sub'}, truncate(bits.join(' · '), 220)));
          list.appendChild(item);
        }
        tasksCard.appendChild(list);
      }
      const tasks = arr(taskState.tasks);
      if (tasks.length) {
        tasksCard.appendChild(h('div', {class: 'sub-head'}, 'Task checkpoints'));
        const wrap = h('div', {class: 'table-wrap', style: {maxHeight: '240px'}});
        const table = h('table', {class: 'data-table'});
        const thead = h('thead'); const trh = h('tr');
        ['Task', 'Status', 'Phase', 'Checkpoints', 'Resumes', 'Updated'].forEach(t => trh.appendChild(h('th', null, t)));
        thead.appendChild(trh); table.appendChild(thead);
        const tbody = h('tbody');
        for (const t of tasks.slice(0, 30)) {
          const tr = h('tr');
          tr.appendChild(h('td', null, h('span', {class: 'mono'}, truncate(txt(t.task_id || ''), 50))));
          tr.appendChild(h('td', null, statusBadge(t.status, false)));
          tr.appendChild(h('td', null, txt(t.phase || '-')));
          tr.appendChild(h('td', null, fmtNum(t.checkpoints || 0) + (t.attempts ? ' · ' + fmtNum(t.attempts) + ' att' : '')));
          tr.appendChild(h('td', null, fmtNum(t.resume_count || 0) + (t.recovered ? ' ✓' : '')));
          tr.appendChild(h('td', null, fmtDateTime(t.updated_at || t.completed_at || t.created_at)));
          tbody.appendChild(tr);
        }
        table.appendChild(tbody); wrap.appendChild(table); tasksCard.appendChild(wrap);
      }
      if (!taskState.available && !statusKeys.length && !tasks.length) {
        tasksCard.appendChild(h('div', {class: 'footnote'}, 'No task_state.json yet. Checkpoints, interrupted tasks and recovery events are recorded during task and fuzz runs.'));
      }
    }

    // Phases & scheduler
    const phasesCard = $('state-phases');
    if (phasesCard) {
      clear(phasesCard);
      makeCardHead('Phase scheduler & chain state', 'Adaptive exploration phases, feature flags and chain scheduler summary from report.json.', phasesCard);
      const phases = arr(st.phases);
      if (phases.length) {
        const timeline = h('div', {class: 'phase-timeline'});
        for (const ph of phases.slice(-12)) {
          const card = h('div', {class: 'phase-card'});
          const head = h('div', {class: 'ph-head'});
          head.appendChild(h('span', {class: 'ph-round'}, 'Round ' + txt(ph.round || '?')));
          head.appendChild(badge(txt(ph.phase || 'unknown'), ph.phase === 'early' ? 'accent sm' : ph.phase === 'late' ? 'ok sm' : 'warn sm'));
          if (ph.focus) head.appendChild(h('span', {class: 'ph-focus'}, txt(ph.focus)));
          card.appendChild(head);
          const metaBits = [];
          if (ph.progress !== null && ph.progress !== undefined) metaBits.push('progress ' + fmtFloat(num(ph.progress, 0) * 100, 0) + '%');
          if (ph.coverage_pct !== null && ph.coverage_pct !== undefined) metaBits.push('coverage ' + fmtFloat(ph.coverage_pct, 2));
          if (ph.evidence_count) metaBits.push('evidence ' + fmtNum(ph.evidence_count));
          if (ph.pending_gaps) metaBits.push('gaps ' + fmtNum(ph.pending_gaps));
          if (metaBits.length) {
            const bar = h('div', {class: 'bar'});
            bar.appendChild(h('span', {style: {width: clamp(num(ph.progress, 0) * 100, 0, 100) + '%'}}));
            card.appendChild(h('div', {class: 'muted', style: {fontSize: '10.5px', marginBottom: '4px'}}, metaBits.join(' · ')));
            card.appendChild(bar);
          }
          const alloc = obj(ph.allocations);
          const allocKeys = Object.keys(alloc);
          if (allocKeys.length) {
            const bars = h('div', {class: 'alloc-bars'});
            for (const key of allocKeys.slice(0, 8)) {
              const val = num(alloc[key], 0);
              const item = h('div', {class: 'alloc-item'});
              item.appendChild(h('div', null, key + ' ' + fmtFloat(val, 2)));
              const b = h('div', {class: 'bar'});
              b.appendChild(h('span', {style: {width: clamp(val * 100, 0, 100) + '%'}}));
              item.appendChild(b);
              bars.appendChild(item);
            }
            card.appendChild(bars);
          }
          if (ph.rationale) card.appendChild(h('div', {class: 'ph-rationale'}, txt(ph.rationale)));
          timeline.appendChild(card);
        }
        phasesCard.appendChild(timeline);
      } else {
        phasesCard.appendChild(h('div', {class: 'footnote', style: {marginTop: '0'}}, 'No phase scheduler data yet. Adaptive phases (early / middle / late) are recorded during full fuzz or task sessions.'));
      }
      const flags = obj(st.flags);
      if (Object.keys(flags).length) {
        phasesCard.appendChild(h('div', {class: 'sub-head'}, 'v7 feature flags'));
        const row = h('div', {class: 'flags-row'});
        const nested = flags.features && typeof flags.features === 'object' ? flags.features : flags;
        for (const key of Object.keys(nested)) {
          const val = nested[key];
          if (typeof val === 'object') continue;
          row.appendChild(badge(key + ': ' + (val === true ? 'on' : val === false ? 'off' : txt(val)), val === true ? 'ok sm' : val === false ? 'muted sm' : 'muted sm'));
        }
        phasesCard.appendChild(row);
      }
      const dc = obj(st.decision_cache || obj(st.scheduler).decision_cache);
      const pre = obj(dc.pre_triage);
      if (Object.keys(pre).length || dc.entries) {
        phasesCard.appendChild(h('div', {class: 'sub-head'}, 'Decision cache & pre-triage'));
        const bits = [];
        if (dc.entries) bits.push(dc.entries + ' cached decisions');
        for (const k of Object.keys(pre).slice(0, 8)) {
          if (typeof pre[k] !== 'object') bits.push(k + ': ' + txt(pre[k]));
        }
        phasesCard.appendChild(h('div', {class: 'chip-row'}, bits.map(b => badge(b, 'muted sm'))));
      }
      const chaining = obj(st.scheduler && st.scheduler.chaining || obj(st.report && st.report.chaining));
      if (Object.keys(chaining).length) {
        phasesCard.appendChild(h('div', {class: 'sub-head'}, 'Chain scheduler'));
        const table = h('table', {class: 'mini-table'});
        for (const k of Object.keys(chaining).slice(0, 10)) {
          const v = chaining[k];
          if (v !== null && typeof v === 'object') continue;
          const tr = h('tr');
          tr.appendChild(h('td', null, k));
          tr.appendChild(h('td', null, truncate(txt(v), 90)));
          table.appendChild(tr);
        }
        phasesCard.appendChild(table);
      }
      const ag = obj(st.report && st.report.agent_graph);
      if (Object.keys(ag).length) {
        phasesCard.appendChild(h('div', {class: 'sub-head'}, 'Agent graph'));
        const bits = [];
        if (ag.status) bits.push('status ' + ag.status);
        if (ag.planner_rounds) bits.push(ag.planner_rounds + ' planner rounds');
        if (ag.workers_used) bits.push(ag.workers_used + ' workers');
        if (ag.worker_results_count) bits.push(ag.worker_results_count + ' results');
        if (bits.length) phasesCard.appendChild(h('div', {class: 'chip-row'}, bits.map(b => badge(b, 'muted sm'))));
      }
      if (report.available) {
        const rbits = [];
        if (report.status) rbits.push('report status: ' + report.status);
        if (report.closed_reason) rbits.push('closed: ' + report.closed_reason);
        if (report.elapsed_seconds !== undefined && report.elapsed_seconds !== null) rbits.push(fmtFloat(report.elapsed_seconds, 1) + 's elapsed');
        if (report.warnings_count) rbits.push(report.warnings_count + ' warnings');
        if (report.errors_count) rbits.push(report.errors_count + ' errors');
        if (rbits.length) phasesCard.appendChild(h('div', {class: 'footnote'}, rbits.join(' · ')));
        if (report.goal) phasesCard.appendChild(h('div', {class: 'footnote'}, 'Goal: ' + truncate(report.goal, 240)));
      }
    }
  }

  /* -------------------------------------------------------- global search */
  function hideSearchDropdown() {
    const dd = $('search-results');
    const input = $('global-search');
    if (dd) { dd.hidden = true; clear(dd); }
    if (input) input.setAttribute('aria-expanded', 'false');
  }
  function localSearchResults(query) {
    const q = lower(query);
    const results = [];
    if (!q) return results;
    for (const n of G.nodes) {
      if (results.length >= 20) break;
      const parts = [n.id, n.label, n.kind].concat(arr(n.risk_tags));
      for (const k of Object.keys(obj(n.extra))) { const v = n.extra[k]; if (typeof v !== 'object' || v === null) parts.push(String(v)); }
      if (parts.join(' ').toLowerCase().includes(q)) results.push({kind: 'node', type: n.kind, id: n.id, node_id: n.id, title: n.label, subtitle: n.kind + ' · ' + n.id, view: 'graph'});
    }
    const fd = getFindings();
    for (const item of fd.findings.concat(fd.leads)) {
      if (results.length >= 30) break;
      const hay = [item.id, item.title, item.category, item.severity, item.summary, item.evidence, item.url, arr(item.affected_endpoints).join(' ')].join(' ').toLowerCase();
      if (hay.includes(q)) {
        results.push({
          kind: item.lead ? 'lead' : 'finding', type: item.lead ? 'lead' : 'finding', id: item.id, finding_id: item.id,
          item_type: item.lead ? 'lead' : 'finding', title: item.title,
          subtitle: [item.severity, item.category, item.confidence_level].filter(Boolean).join(' · '), view: 'findings'
        });
      }
    }
    return results.slice(0, 20);
  }
  function renderSearchResults(results, query) {
    const dd = $('search-results');
    const input = $('global-search');
    if (!dd) return;
    clear(dd);
    APP.searchResults = results;
    if (!results.length) {
      dd.appendChild(h('div', {class: 'search-empty'}, 'No matches for “' + txt(query) + '”'));
    } else {
      for (const res of results) {
        const btn = h('button', {class: 'search-result', type: 'button', role: 'option'});
        const kindLower = lower(res.kind);
        const cls = kindLower === 'finding' ? 'accent' : kindLower === 'lead' ? 'warn' : 'muted';
        btn.appendChild(badge(txt(res.kind || res.type || 'result'), cls + ' sm'));
        const main = h('span', {style: {minWidth: '0', flex: '1'}});
        main.appendChild(h('span', {class: 'sr-title'}, truncate(txt(res.title || res.id || ''), 120)));
        if (res.subtitle) main.appendChild(h('span', {class: 'sr-sub'}, truncate(txt(res.subtitle), 160)));
        btn.appendChild(main);
        btn.addEventListener('click', () => handleSearchPick(res));
        dd.appendChild(btn);
      }
    }
    dd.hidden = false;
    if (input) input.setAttribute('aria-expanded', 'true');
  }
  function runGlobalSearch() {
    const input = $('global-search');
    if (!input) return;
    const q = input.value.trim();
    if (q.length < 2) { hideSearchDropdown(); return; }
    if (APP.offline) { renderSearchResults(localSearchResults(q), q); return; }
    const token = ++APP.searchTokens;
    apiJson('/api/search?q=' + encodeURIComponent(q) + '&limit=12').then((data) => {
      if (token !== APP.searchTokens) return;
      const results = arr(data && data.results);
      renderSearchResults(results, q);
    }).catch(() => {
      if (token !== APP.searchTokens) return;
      renderSearchResults(localSearchResults(q), q);
    });
  }
  function handleSearchPick(res) {
    hideSearchDropdown();
    if (!res) return;
    const kind = lower(res.kind || res.type);
    if (kind === 'node' && res.node_id) {
      gotoView('graph');
      requestAnimationFrame(() => {
        resizeGraphCanvas();
        selectNode(res.node_id);
        centerOnNode(res.node_id);
      });
      return;
    }
    if ((kind === 'finding' || kind === 'lead') && (res.finding_id || res.id)) {
      APP.findingFilters.query = '';
      APP.findingFilters.severity = 'all';
      APP.findingFilters.confidence = 'all';
      APP.findingFilters.tab = kind === 'lead' ? 'leads' : 'findings';
      syncFindingControls();
      gotoView('findings');
      selectFinding(res.finding_id || res.id, res.item_type || (kind === 'lead' ? 'leads' : 'findings'));
      return;
    }
    if (kind === 'endpoint') {
      if (res.node_id) {
        gotoView('graph');
        requestAnimationFrame(() => { resizeGraphCanvas(); selectNode(res.node_id); centerOnNode(res.node_id); });
      } else {
        APP.coverageFilters.ep = txt(res.title || res.id || '');
        const el = $('cov-ep-filter'); if (el) el.value = APP.coverageFilters.ep;
        gotoView('coverage');
        showToast('Filtered endpoints by search');
      }
      return;
    }
    if (kind === 'parameter') {
      APP.coverageFilters.param = txt(res.title || res.id || '');
      const el = $('cov-param-filter'); if (el) el.value = APP.coverageFilters.param;
      gotoView('coverage');
      showToast('Filtered parameters by search');
      return;
    }
    if (kind === 'activity') {
      APP.activityFilter.query = txt(res.title || '');
      const el = $('activity-search'); if (el) el.value = APP.activityFilter.query;
      gotoView('activity');
      return;
    }
    gotoView(txt(res.view || 'overview'));
  }

  /* -------------------------------------------------------------- modal */
  function openShortcutsModal() {
    const backdrop = $('modal-backdrop');
    const body = $('modal-body');
    if (!backdrop || !body) return;
    clear(body);
    const shortcuts = [
      ['1', 'Open Overview'], ['2', 'Open Graph'], ['3', 'Open Findings & Leads'],
      ['4', 'Open Coverage'], ['5', 'Open Activity'], ['6', 'Open Evidence & State'],
      ['/', 'Focus global search'], ['?', 'Show this shortcut help'], ['t', 'Toggle dark / light theme'],
      ['r', 'Refresh all data'], ['f', 'Fit graph to view (Graph view)'],
      ['+ / -', 'Zoom graph in / out (Graph view)'], ['Esc', 'Clear selection / close dialog']
    ];
    const grid = h('div', {class: 'shortcut-grid'});
    for (const pair of shortcuts) {
      const row = h('div', {class: 'shortcut-row'});
      row.appendChild(h('span', null, pair[1]));
      row.appendChild(h('kbd', null, pair[0]));
      grid.appendChild(row);
    }
    body.appendChild(grid);
    body.appendChild(h('div', {class: 'footnote'}, 'Tip: use the global search to jump straight to a node, finding, endpoint, parameter or activity event. Drag nodes in Graph view to pin them; use Reset layout to re-run the automatic layout.'));
    backdrop.hidden = false;
    const closeBtn = $('modal-close'); if (closeBtn) closeBtn.focus();
  }
  function closeShortcutsModal() {
    const backdrop = $('modal-backdrop');
    if (backdrop) backdrop.hidden = true;
  }

  /* ------------------------------------------------------------ UI binding */
  function bindUI() {
    document.querySelectorAll('.nav-item').forEach(btn => btn.addEventListener('click', () => gotoView(btn.dataset.view)));
    document.querySelectorAll('[data-goto]').forEach(btn => btn.addEventListener('click', () => gotoView(btn.dataset.goto)));
    const menuBtn = $('menu-btn'), backdrop = $('sidebar-backdrop');
    if (menuBtn) menuBtn.addEventListener('click', () => {
      const sidebar = $('sidebar');
      if (sidebar && sidebar.classList.contains('open')) closeSidebar(); else openSidebar();
    });
    if (backdrop) backdrop.addEventListener('click', closeSidebar);
    const refreshIds = ['refresh-btn', 'ov-refresh', 'findings-refresh', 'coverage-refresh', 'activity-refresh', 'state-refresh'];
    for (const id of refreshIds) { const el = $(id); if (el) el.addEventListener('click', manualRefresh); }
    const themeBtn = $('theme-btn'); if (themeBtn) themeBtn.addEventListener('click', cycleTheme);
    const shortcutsBtn = $('shortcuts-btn'); if (shortcutsBtn) shortcutsBtn.addEventListener('click', openShortcutsModal);
    const sideShortcuts = $('side-shortcuts'); if (sideShortcuts) sideShortcuts.addEventListener('click', openShortcutsModal);
    const modalClose = $('modal-close'); if (modalClose) modalClose.addEventListener('click', closeShortcutsModal);
    const modalBackdrop = $('modal-backdrop');
    if (modalBackdrop) modalBackdrop.addEventListener('click', (ev) => { if (ev.target === modalBackdrop) closeShortcutsModal(); });

    // Global search
    const globalSearch = $('global-search');
    let searchTimer = null;
    if (globalSearch) {
      globalSearch.addEventListener('input', () => {
        clearTimeout(searchTimer);
        searchTimer = setTimeout(runGlobalSearch, 220);
      });
      globalSearch.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter') {
          ev.preventDefault();
          if (APP.searchResults.length) handleSearchPick(APP.searchResults[0]);
          else runGlobalSearch();
        } else if (ev.key === 'Escape') {
          hideSearchDropdown();
          globalSearch.blur();
        }
      });
      globalSearch.addEventListener('focus', () => {
        if (globalSearch.value.trim().length >= 2) runGlobalSearch();
      });
    }
    document.addEventListener('click', (ev) => {
      const wrap = $('global-search-wrap');
      if (wrap && !wrap.contains(ev.target)) hideSearchDropdown();
    });

    // Findings controls
    document.querySelectorAll('[data-finding-tab]').forEach(btn => btn.addEventListener('click', () => {
      APP.findingFilters.tab = btn.dataset.findingTab;
      syncFindingControls();
      renderFindings();
    }));
    const fSearch = $('findings-search');
    if (fSearch) fSearch.addEventListener('input', () => { APP.findingFilters.query = fSearch.value; renderFindings(); });
    const fSev = $('findings-severity');
    if (fSev) fSev.addEventListener('change', () => { APP.findingFilters.severity = fSev.value; renderFindings(); });
    const fConf = $('findings-confidence');
    if (fConf) fConf.addEventListener('change', () => { APP.findingFilters.confidence = fConf.value; renderFindings(); });
    const fSort = $('findings-sort');
    if (fSort) fSort.addEventListener('change', () => { APP.findingFilters.sort = fSort.value; renderFindings(); });

    // Coverage filters
    const covEp = $('cov-ep-filter');
    if (covEp) covEp.addEventListener('input', () => { APP.coverageFilters.ep = covEp.value; renderCoverage(); });
    const covParam = $('cov-param-filter');
    if (covParam) covParam.addEventListener('input', () => { APP.coverageFilters.param = covParam.value; renderCoverage(); });
    const covGap = $('cov-gap-filter');
    if (covGap) covGap.addEventListener('input', () => { APP.coverageFilters.gap = covGap.value; renderCoverage(); });

    // Activity filter
    const actSearch = $('activity-search');
    if (actSearch) actSearch.addEventListener('input', () => { APP.activityFilter.query = actSearch.value; renderActivity(); });

    // Graph controls
    const graphSearch = $('graph-search');
    if (graphSearch) {
      graphSearch.addEventListener('input', () => {
        G.search = graphSearch.value.trim();
        computeGraphSearchMatches();
        scheduleGraphDraw();
      });
      graphSearch.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter') {
          ev.preventDefault();
          const first = G.searchMatches.values().next().value;
          if (first) { selectNode(first); centerOnNode(first); }
        } else if (ev.key === 'Escape') {
          graphSearch.value = '';
          G.search = '';
          computeGraphSearchMatches();
          scheduleGraphDraw();
          graphSearch.blur();
        }
      });
    }
    const edgeLabels = $('graph-edge-labels');
    if (edgeLabels) edgeLabels.addEventListener('change', () => { G.showEdgeLabels = edgeLabels.checked; scheduleGraphDraw(); });
    const clearFilters = $('graph-clear-filters');
    if (clearFilters) clearFilters.addEventListener('click', () => {
      G.hiddenTypes.clear();
      G.search = '';
      if (graphSearch) graphSearch.value = '';
      renderGraphTypeChips();
      updateGraphHeader();
      computeGraphSearchMatches();
      scheduleGraphDraw();
    });
    const fitBtn = $('graph-fit-btn'); if (fitBtn) fitBtn.addEventListener('click', fitGraph);
    const resetBtn = $('graph-reset-btn'); if (resetBtn) resetBtn.addEventListener('click', resetGraphLayout);
    const zoomIn = $('zoom-in'); if (zoomIn) zoomIn.addEventListener('click', () => zoomGraph(1.25));
    const zoomOut = $('zoom-out'); if (zoomOut) zoomOut.addEventListener('click', () => zoomGraph(1 / 1.25));
    const zoomFit = $('zoom-fit'); if (zoomFit) zoomFit.addEventListener('click', fitGraph);

    // Keyboard shortcuts
    document.addEventListener('keydown', (ev) => {
      const target = ev.target;
      const tag = target && target.tagName ? target.tagName.toLowerCase() : '';
      const typing = tag === 'input' || tag === 'textarea' || tag === 'select' || (target && target.isContentEditable);
      const modalOpen = $('modal-backdrop') && !$('modal-backdrop').hidden;
      if (ev.key === 'Escape') {
        if (modalOpen) { closeShortcutsModal(); return; }
        if (typing) { if (target && target.blur) target.blur(); return; }
        const dd = $('search-results');
        if (dd && !dd.hidden) { hideSearchDropdown(); return; }
        if (APP.view === 'graph' && APP.selectedNodeId) { selectNode(null); return; }
        closeSidebar();
        return;
      }
      if (typing || modalOpen || ev.ctrlKey || ev.metaKey || ev.altKey) return;
      if (ev.key === '/') { ev.preventDefault(); const gs = $('global-search'); if (gs) gs.focus(); return; }
      if (ev.key === '?') { ev.preventDefault(); openShortcutsModal(); return; }
      if (ev.key === 't' || ev.key === 'T') { cycleTheme(); return; }
      if (ev.key === 'r' || ev.key === 'R') { manualRefresh(); return; }
      if (ev.key >= '1' && ev.key <= '6') { gotoView(VIEWS[Number(ev.key) - 1]); return; }
      if (APP.view === 'graph') {
        if (ev.key === 'f' || ev.key === 'F') { fitGraph(); return; }
        if (ev.key === '+' || ev.key === '=') { zoomGraph(1.25); return; }
        if (ev.key === '-' || ev.key === '_') { zoomGraph(1 / 1.25); return; }
      }
    });
  }

  /* ---------------------------------------------------------------- init */
  function initialGraphFromDom() {
    // APP.graph was normalized from the injected snapshot before network load.
    syncGraph(APP.graph, {resetLayout: true});
  }
  function initApp() {
    initTheme();
    initGraph();
    bindUI();
    syncFindingControls();
    initialGraphFromDom();
    ensureDerived();
    renderAll();
    if (APP.offline) {
      setConnection('snapshot', 'Snapshot');
    } else {
      setConnection('connecting', 'Connecting');
      bootstrapBackend();
    }
  }

  initApp();
})();
"""

HTML_TEMPLATE = """<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark light">
<title>ZIPIA · __TARGET__</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%231f5fd1'/%3E%3Cpath d='M9 10h14v3.2l-8.4 8.3H23V25H9v-3.2l8.4-8.3H9z' fill='white'/%3E%3C/svg%3E">
<script>
try {
  var savedTheme = localStorage.getItem('zipia-theme');
  if (savedTheme === 'light' || savedTheme === 'dark') document.documentElement.dataset.theme = savedTheme;
} catch (e) {}
</script>
<style>
__CSS__
</style>
</head>
<body>
<a class="skip-link" href="#main">Skip to workspace</a>
__BODY__
<script id="zipia-initial-data" type="application/json">__GRAPH_DATA__</script>
<script>
__JS__
</script>
</body>
</html>
"""


def build_graph_html(
    graph: Dict[str, Any],
    *,
    target_url: str = "",
    version: str = "",
    generated_at: str = "",
    live: bool = True,
    revision: int = 0,
) -> str:
    """Render the full-stack interactive ZIPIA workspace as a single HTML page."""
    payload = graph_ui_payload(
        graph,
        target_url=target_url,
        version=version,
        generated_at=generated_at,
        live=live,
        revision=revision,
    )
    data_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    # Safe for inline JSON script blocks: never allow raw HTML tag/entity sequences.
    data_json = (
        data_json.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )
    safe_target = _html.escape(str(target_url or "target"))
    safe_version = _html.escape(str(version or ""))
    safe_generated = _html.escape(str(generated_at or ""))
    html_text = HTML_TEMPLATE
    html_text = html_text.replace("__TARGET__", safe_target)
    html_text = html_text.replace("__VERSION__", safe_version)
    html_text = html_text.replace("__GENERATED__", safe_generated)
    html_text = html_text.replace("__CSS__", UI_CSS)
    html_text = html_text.replace("__BODY__", UI_BODY)
    html_text = html_text.replace("__JS__", UI_JS)
    html_text = html_text.replace("__GRAPH_DATA__", data_json)
    return html_text


def start_graph_server(
    output_dir: str,
    host: str = "0.0.0.0",
    port: int = 0,
    *,
    target_url: str = "",
    version: str = "",
    graph: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Run the ZIPIA full-stack live web workspace server.

    Returns the same contract dict as ``zipia_discovery.start_graph_server``:
    ``server``, ``thread``, ``host``, ``port``, ``url``, ``local_url``,
    ``publish``, ``activity``, ``state``.
    """
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    root = os.path.abspath(output_dir)
    reader = _WorkspaceReader(root)
    lock = threading.RLock()
    cond = threading.Condition(lock)
    started_at = _utcnow_iso()
    state: Dict[str, Any] = {
        "graph": graph if isinstance(graph, dict) else {},
        "revision": 0,
        "seq": 0,
        "last_kind": "graph",
        "generated_at": started_at,
        "target": target_url,
        "version": version,
        "events": [],
        "event_counter": 0,
    }

    def _event_locked(message: str, kind: str = "info") -> Dict[str, Any]:
        state["event_counter"] += 1
        now = _utcnow_iso()
        event = {
            "id": state["event_counter"],
            "time": time.strftime("%H:%M:%S", time.gmtime()),
            "timestamp": now,
            "kind": _redact_text(str(kind or "info"), 40),
            "message": _redact_text(str(message or ""), 400),
            "revision": state["revision"],
        }
        state["events"].append(event)
        if len(state["events"]) > 300:
            state["events"] = state["events"][-300:]
        return event

    def _ui_locked() -> Dict[str, Any]:
        return graph_ui_payload(
            state["graph"],
            target_url=state["target"],
            version=state["version"],
            generated_at=state["generated_at"],
            live=True,
            revision=state["revision"],
        )

    def _graph_summary_locked() -> Dict[str, Any]:
        ui = _ui_locked()
        nodes = ui.get("nodes") or []
        edges = ui.get("edges") or []
        findings = sum(1 for n in nodes if str(n.get("kind") or n.get("type") or "").lower() == "finding")
        leads = sum(1 for n in nodes if str(n.get("kind") or n.get("type") or "").lower() == "lead")
        return {"nodes": len(nodes), "edges": len(edges), "findings": findings, "leads": leads}

    def _snapshot() -> Tuple[Dict[str, Any], Dict[str, Any]]:
        with cond:
            graph_snapshot = state["graph"]
            snapshot = {
                "revision": state["revision"],
                "seq": state["seq"],
                "generated_at": state["generated_at"],
                "target": state["target"],
                "version": state["version"],
            }
        return graph_snapshot, snapshot

    def publish(new_graph: Optional[Dict[str, Any]] = None, message: str = "") -> Dict[str, Any]:
        with cond:
            if isinstance(new_graph, dict):
                state["graph"] = new_graph
            state["revision"] += 1
            state["seq"] += 1
            state["last_kind"] = "graph"
            state["generated_at"] = _utcnow_iso()
            ui = _ui_locked()
            nodes = ui.get("nodes") or []
            edges = ui.get("edges") or []
            findings = sum(1 for n in nodes if str(n.get("kind") or n.get("type") or "").lower() == "finding")
            leads = sum(1 for n in nodes if str(n.get("kind") or n.get("type") or "").lower() == "lead")
            text = message or f"Graph updated: {len(nodes)} nodes, {len(edges)} edges, {findings} findings, {leads} leads"
            _event_locked(text, "graph")
            cond.notify_all()
            return ui

    def activity(message: str, kind: str = "info") -> Dict[str, Any]:
        with cond:
            event = _event_locked(message, kind)
            state["seq"] += 1
            state["last_kind"] = "activity"
            cond.notify_all()
            return dict(event)

    _event_locked(
        f"Graph server started for {target_url or 'target'} ({version or 'zipia'})",
        "server",
    )

    class _WebHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send_bytes(
            self,
            status: int,
            content_type: str,
            body: bytes,
            extra_headers: Optional[Dict[str, str]] = None,
        ) -> None:
            try:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store, max-age=0")
                self.send_header("Pragma", "no-cache")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
                for k, v in (extra_headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                if body:
                    self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
                return

        def _send_json(self, obj: Any, status: int = 200) -> None:
            try:
                body = json.dumps(obj, ensure_ascii=False, allow_nan=False).encode("utf-8")
            except Exception:
                body = json.dumps({"error": "serialization error"}, ensure_ascii=False).encode("utf-8")
                status = 500
            self._send_bytes(status, "application/json; charset=utf-8", body)

        def _serve_events(self) -> None:
            try:
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "keep-alive")
                self.send_header("X-Accel-Buffering", "no")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(b"retry: 1000\n\n")
                self.wfile.flush()
                last_seq = -1
                while True:
                    with cond:
                        if state["seq"] == last_seq:
                            cond.wait(timeout=15.0)
                        seq = state["seq"]
                        rev = state["revision"]
                        kind = state["last_kind"]
                        changed = seq != last_seq
                    if changed:
                        last_seq = seq
                        payload = json.dumps({
                            "seq": seq,
                            "revision": rev,
                            "kind": kind,
                            "generated_at": state["generated_at"],
                        })
                        self.wfile.write(f"data: {payload}\n\n".encode("utf-8"))
                    else:
                        self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
                return

        def do_GET(self) -> None:
            parsed = urlsplit(self.path)
            path = parsed.path
            query = parse_qs(parsed.query, keep_blank_values=True)
            q_one = lambda key, default="": (query.get(key) or [default])[0]

            if path in ("/", "/graph.html"):
                graph_snapshot, snap = _snapshot()
                html_text = build_graph_html(
                    graph_snapshot,
                    target_url=snap["target"],
                    version=snap["version"],
                    generated_at=snap["generated_at"],
                    live=True,
                    revision=snap["revision"],
                )
                self._send_bytes(200, "text/html; charset=utf-8", html_text.encode("utf-8"))
                return

            if path == "/api/graph":
                with cond:
                    data = _ui_locked()
                self._send_json(data)
                return

            if path == "/api/health":
                with cond:
                    data = {
                        "status": "ok",
                        "revision": state["revision"],
                        "seq": state["seq"],
                        "target": state["target"],
                        "version": state["version"],
                        "started_at": started_at,
                        "live": True,
                    }
                self._send_json(data)
                return

            if path == "/api/activity":
                with cond:
                    events = list(state["events"])
                    revision = state["revision"]
                    seq = state["seq"]
                events.reverse()
                try:
                    limit = int(q_one("limit", "0") or 0)
                except Exception:
                    limit = 0
                if limit > 0:
                    events = events[: min(limit, 500)]
                self._send_json({"activity": events, "count": len(events), "revision": revision, "seq": seq})
                return

            if path == "/api/events":
                self._serve_events()
                return

            if path.startswith("/api/node/"):
                node_id = unquote(path[len("/api/node/") :])
                graph_snapshot, snap = _snapshot()
                raw_node: Optional[Dict[str, Any]] = None
                canonical_id = node_id
                for nid, raw in _iter_raw_nodes(graph_snapshot):
                    if nid == node_id:
                        raw_node = raw
                        canonical_id = nid
                        break
                if raw_node is None and isinstance(graph_snapshot, dict) and isinstance(graph_snapshot.get("nodes"), dict):
                    maybe = graph_snapshot["nodes"].get(node_id)
                    if isinstance(maybe, dict):
                        raw_node = maybe
                        canonical_id = node_id
                if raw_node is None:
                    self._send_json({"error": "node not found"}, status=404)
                    return
                base = _normalize_ui_node(canonical_id, raw_node)
                merged, data = _merged_node_fields(raw_node)
                kind = str(base.get("kind") or "node")
                context = _build_node_context(kind, merged, raw_node)
                detail: Dict[str, Any] = dict(base)
                detail["fields"] = _sanitize(merged, max_str=1200, max_items=40, max_depth=3)
                detail["data"] = _sanitize(data, max_str=2000, max_items=30, max_depth=4) if data else {}
                io = _extract_io(merged)
                detail["summary"] = _clean_ui_text(
                    _first_nonempty(context.get("summary"), merged.get("summary"), merged.get("description"), merged.get("label"), "") or "",
                    1200,
                )
                detail["readable_summary"] = _clean_ui_text(context.get("summary") or "", 1200)
                detail["parameters"] = context.get("parameters") or []
                for ctx_key in ("fact", "intent", "parameter"):
                    if context.get(ctx_key):
                        detail[ctx_key] = context[ctx_key]
                detail["description"] = _redact_text(str(_first_nonempty(merged.get("description"), merged.get("summary"), "") or ""), 2000)
                detail["evidence"] = _redact_text(str(_first_nonempty(merged.get("evidence"), merged.get("summary"), "") or ""), 4000)
                detail["payload"] = _redact_text(str(_first_nonempty(merged.get("payload"), "") or ""), 800)
                detail["recommendation"] = _redact_text(str(_first_nonempty(merged.get("recommendation"), merged.get("remediation"), "") or ""), 1600)
                detail["status"] = _redact_text(str(_first_nonempty(merged.get("status"), "") or ""), 40)
                detail["verified"] = _as_bool(merged.get("verified")) or _as_bool(merged.get("poe")) or str(merged.get("status") or "").lower() in ("verified", "confirmed")
                detail["severity"] = _normalize_severity(merged.get("severity")) if merged.get("severity") is not None else None
                detail["category"] = _redact_text(str(_first_nonempty(merged.get("category"), "") or ""), 120)
                detail["method"] = _redact_text(str(_first_nonempty(merged.get("method"), "") or ""), 16)
                detail["url"] = _redact_text(str(_first_nonempty(merged.get("url"), merged.get("endpoint"), "") or ""), 500)
                detail["parameter"] = _redact_text(str(_first_nonempty(merged.get("parameter"), merged.get("param"), "") or ""), 120)
                detail["poc"] = io["curl"]
                detail["steps_to_reproduce"] = io["steps"]
                detail["request"] = io["request"]
                detail["response"] = io["response"]
                detail["related_edges"] = [e for e in _iter_raw_edges(graph_snapshot) if e["from"] == canonical_id or e["to"] == canonical_id]
                raw_with_id = dict(raw_node)
                raw_with_id.setdefault("id", canonical_id)
                if kind.strip().lower() == "finding":
                    detail["finding"] = _normalize_finding(raw_with_id, source="graph", kind="finding")
                elif kind.strip().lower() in ("lead", "finding_lead"):
                    detail["finding"] = _normalize_finding(raw_with_id, source="graph", kind="lead")
                self._send_json({"node": detail, "edges": detail["related_edges"], "revision": snap["revision"]})
                return

            if path == "/api/overview":
                graph_snapshot, snap = _snapshot()
                data = _build_overview_payload(
                    reader,
                    graph_snapshot,
                    target_url=snap["target"],
                    version=snap["version"],
                    generated_at=snap["generated_at"],
                    live=True,
                    revision=snap["revision"],
                    started_at=started_at,
                )
                self._send_json(data)
                return

            if path == "/api/findings":
                graph_snapshot, snap = _snapshot()
                data = _build_findings_payload(
                    reader,
                    graph_snapshot,
                    revision=snap["revision"],
                    generated_at=snap["generated_at"],
                    target_url=snap["target"],
                    version=snap["version"],
                )
                self._send_json(data)
                return

            if path == "/api/coverage":
                graph_snapshot, snap = _snapshot()
                data = _build_coverage_payload(
                    reader,
                    graph_snapshot,
                    target_url=snap["target"],
                    version=snap["version"],
                    generated_at=snap["generated_at"],
                    revision=snap["revision"],
                )
                self._send_json(data)
                return

            if path == "/api/state":
                graph_snapshot, snap = _snapshot()
                data = _build_state_payload(
                    reader,
                    graph_snapshot,
                    target_url=snap["target"],
                    version=snap["version"],
                    generated_at=snap["generated_at"],
                    revision=snap["revision"],
                )
                self._send_json(data)
                return

            if path == "/api/search":
                graph_snapshot, snap = _snapshot()
                with cond:
                    events = list(reversed(state["events"]))
                try:
                    limit = int(q_one("limit", "20") or 20)
                except Exception:
                    limit = 20
                data = _build_search_payload(reader, graph_snapshot, events, query=q_one("q", ""), limit=limit)
                data["revision"] = snap["revision"]
                self._send_json(data)
                return

            if path == "/api/artifact":
                payload, error, status = _build_artifact_payload(reader, q_one("name", ""))
                if error is not None:
                    self._send_json({"error": error}, status=status)
                else:
                    self._send_json(payload or {})
                return

            self._send_bytes(404, "text/plain; charset=utf-8", b"not found")

    class _QuietServer(ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True

        def handle_error(self, request: Any, client_address: Any) -> None:
            return

    bind_host = str(host or "0.0.0.0")
    server = _QuietServer((bind_host, int(port)), _WebHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True, name="zipia-web")
    thread.start()
    actual_port = int(server.server_address[1])
    return {
        "server": server,
        "thread": thread,
        "host": bind_host,
        "port": actual_port,
        "url": f"http://{bind_host}:{actual_port}/graph.html",
        "local_url": f"http://127.0.0.1:{actual_port}/graph.html",
        "publish": publish,
        "activity": activity,
        "state": state,
    }
