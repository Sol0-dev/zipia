"""Sequential, judge-gated payload workflow with a per-injection-point ledger.

Each injection point is identified by endpoint + method + parameter + location.
The workflow replaces mechanical mixed-family / polyglot-first batches with a
bounded evidence-driven ladder::

    benign baseline -> ONE normal/single-family payload -> judge predicates
      -> conditional URL-encoded variant (same class)
      -> conditional polyglot / multi-context variant (same class)
      -> targeted class-specific variants
      -> stop on confirmed / no-signal gate (or evidence-driven jump)

Everything here is generic: predicates compare the latest response against the
recorded baseline (status, length, shape, body hash, reflection context,
generic verbose errors, headers, timing) and decisions are recorded in the
ledger with expected observable, rationale and skipped stages.
"""
from __future__ import annotations

import copy
import hashlib
import html as html_lib
import json
import os
import re
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple
from urllib.parse import unquote, unquote_plus, urlparse

from .graph import atomic_write_json, utcnow

STAGES = ("baseline", "normal", "url_encoded", "polyglot", "targeted")
DEFAULT_BUDGET = {
    "max_steps": 6,
    "normal": 1,
    "url_encoded": 2,
    "polyglot": 1,
    "targeted": 2,
}

FAMILY_KEYWORDS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("prototype_pollution", ("proto", "pollution", "mass assignment")),
    ("open_redirect", ("redirect", "open redirect", "allowlist")),
    ("nosqli", ("nosql", "mongo", "$ne", "$gt")),
    ("sqli", ("sqli", "sql injection", "sql ", "sql", "database", "quote", "tautology")),
    ("xss", ("xss", "cross-site", "cross site", "script", "html injection", "reflection")),
    ("ssti", ("ssti", "template", "expression")),
    ("lfi", ("lfi", "traversal", "local file", "path traversal", "file read")),
    ("cmdi", ("cmdi", "command injection", "shell", "os command")),
    ("crlf", ("crlf", "header injection", "response splitting")),
    ("ssrf", ("ssrf", "server-side request", "metadata")),
    ("authz", ("authz", "idor", "bola", "access control", "authorization", "privilege")),
)

# One normal, single-family seed payload per vulnerability class.  These are
# ordinary class canaries, not target-specific strings.
NORMAL_PAYLOADS: Dict[str, Tuple[str, str]] = {
    "sqli": ("'", "single quote error/context probe"),
    "xss": ("<svg onload=alert(1)>", "single-family HTML context canary"),
    "ssti": ("{{7*7}}", "single-family template arithmetic canary"),
    "lfi": ("../../../../etc/passwd", "single-family path traversal canary"),
    "cmdi": (";id", "single-family command separator canary"),
    "nosqli": ('{"$ne":null}', "single-family NoSQL operator probe"),
    "open_redirect": ("//example.invalid/", "single-family redirect canary"),
    "crlf": ("%0d%0aX-Probe: 1", "single-family header injection canary"),
    "ssrf": ("http://127.0.0.1/", "single-family loopback URL probe"),
    "prototype_pollution": ("__proto__[probe]=1", "single-family prototype probe"),
    "authz": ("1", "single-family object identifier probe"),
    "generic": ("zipia-probe-1", "single-family benign formatting canary"),
}

# Extra class-specific confirmation variants (bounded; only reached after the
# class already produced weak/strong evidence).  Values are generic payload
# syntax, never target-specific endpoints or error strings.
TARGETED_VARIANTS: Dict[str, List[Tuple[str, str]]] = {
    "sqli": [
        ("' OR '1'='1' --", "quoted tautology confirmation"),
        ("' AND '1'='2' --", "quoted false-branch control"),
        ("' ORDER BY 1 --", "column order probe"),
    ],
    "xss": [
        ('"><img src=x onerror=alert(1)>', "attribute breakout confirmation"),
        ("'><svg/onload=confirm(1)>", "quote breakout confirmation"),
    ],
    "ssti": [
        ("{{7*'7'}}", "template string-math confirmation"),
        ("${7*7}", "alternate template expression confirmation"),
    ],
    "lfi": [
        ("....//....//....//etc/passwd", "mixed traversal confirmation"),
        ("..%2f..%2f..%2fetc%2fpasswd", "encoded traversal confirmation"),
    ],
    "cmdi": [
        ("$(id)", "command substitution confirmation"),
        ("|id", "pipe separator confirmation"),
    ],
    "nosqli": [
        ('{"$gt":""}', "NoSQL greater-than operator confirmation"),
        ("[$ne]=1", "query operator confirmation"),
    ],
    "open_redirect": [
        ("https://example.invalid/", "absolute redirect confirmation"),
    ],
    "crlf": [
        ("%0d%0aX-Probe: confirmed", "header injection confirmation"),
    ],
    "ssrf": [
        ("http://127.0.0.1:80/", "loopback HTTP confirmation"),
    ],
    "authz": [
        ("2", "adjacent object identifier confirmation"),
    ],
    "prototype_pollution": [
        ("__proto__.probe=1", "prototype dotted setter confirmation"),
    ],
    "generic": [
        ("zipia-probe-2", "benign formatting control"),
    ],
}

GENERIC_ERROR_PATTERNS: Tuple[Tuple[str, "re.Pattern[str]"], ...] = (
    ("stack_trace", re.compile(r"(?i)(traceback \(most recent call last\)|(?<![a-z0-9_#-])stack\s+trace(?![a-z0-9_-])|at\s+[A-Za-z0-9_.$]+\([^)]*:\d+\)|at\s+[^\s<]+:\d+(?::\d+)?|^\s*File \".*\", line \d+)", re.M)),
    ("exception", re.compile(r"(?i)\b(exception|fatal error|unhandled error|runtime error)\b")),
    ("syntax_error", re.compile(r"(?i)(syntax error|unclosed quotation|quoted string not properly terminated|unexpected end of|parse error|malformed input)")),
    ("database_error", re.compile(r"(?i)(database error|query failed|sqlstate|odbc|data access error)")),
    ("verbose_error", re.compile(r"(?i)(warning:\s|notice:\s|deprecated:\s|debug mode|internal server error)")),
)
SENSITIVE_HEADER_MARKERS = ("x-debug", "x-error", "x-stack", "x-request-id", "x-powered-by")
ERROR_STATUS = {500, 502, 503, 504}


def _compact_text(value: Any, limit: int = 1000) -> str:
    text = str(value or "")
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit]


def _body_of(resp: Any) -> str:
    if not isinstance(resp, dict):
        return ""
    return str(resp.get("body") or resp.get("body_snippet") or "")


def _headers_of(resp: Any) -> Dict[str, str]:
    if not isinstance(resp, dict):
        return {}
    headers = resp.get("headers") if isinstance(resp.get("headers"), dict) else {}
    return {str(k).lower(): str(v) for k, v in headers.items()}


def _status_of(resp: Any) -> int:
    try:
        return int((resp or {}).get("status") or 0)
    except (TypeError, ValueError, AttributeError):
        return 0


def _length_of(resp: Any, body: str = "") -> int:
    if isinstance(resp, dict):
        try:
            val = resp.get("length")
            if val is not None:
                return int(val)
        except (TypeError, ValueError):
            pass
    return len(body.encode("utf-8", "replace")) if body else 0


def _normalize_body(body: str, payloads: Iterable[str] = ()) -> str:
    text = str(body or "")
    for payload in payloads or []:
        p = str(payload or "")
        if not p:
            continue
        for form in {p, unquote(p), unquote_plus(p)}:
            if form and len(form) >= 2:
                text = text.replace(form, "__ZIPIA_PAYLOAD__")
    text = re.sub(r"\s+", " ", text).strip()
    return text


def _shape_signature(body: str, content_type: str = "") -> str:
    text = str(body or "").lstrip()
    if not text:
        return ""
    if "json" in str(content_type or "").lower() or text.startswith(("{", "[")):
        try:
            obj = json.loads(text)
        except Exception:
            return ""
        def shape(v: Any, depth: int = 0) -> Any:
            if depth > 3:
                return "..."
            if isinstance(v, dict):
                return {str(k): shape(x, depth + 1) for k, x in sorted(v.items())[:24]}
            if isinstance(v, list):
                return [shape(v[0], depth + 1)] if v else []
            return type(v).__name__
        try:
            return "json:" + json.dumps(shape(obj), sort_keys=True, separators=(",", ":"))[:500]
        except Exception:
            return "json"
    tags = re.findall(r"(?i)</?([a-z0-9]+)\b", text[:60000])
    tag_sig = ",".join(tags[:80])
    inputs = len(re.findall(r"(?i)<(?:input|select|textarea|form)\b", text[:60000]))
    return f"html:inputs={inputs}:tags={tag_sig}"[:500]


def response_summary(resp: Any, payload: str = "") -> Dict[str, Any]:
    """Compact, deterministic response snapshot used for judging and ledgers."""
    if not isinstance(resp, dict):
        return {}
    body = _body_of(resp)
    headers = _headers_of(resp)
    content_type = str(resp.get("content_type") or headers.get("content-type") or "")
    norm = _normalize_body(body, [payload] if payload else [])
    summary = {
        "status": _status_of(resp),
        "length": _length_of(resp, body),
        "content_type": content_type[:120],
        "body_hash": hashlib.sha1(norm.encode("utf-8", "replace")).hexdigest(),
        "shape_signature": _shape_signature(body, content_type),
        "location": str(resp.get("location") or headers.get("location") or "")[:300],
        "headers": {
            k: _compact_text(v, 200)
            for k, v in sorted(headers.items())
            if k not in ("date", "set-cookie", "cookie", "authorization")
        },
        "body_snippet": _compact_text(_visible_text(body), 400),
        "error_signatures": error_signatures(body),
        "duration_ms": resp.get("duration_ms") if isinstance(resp.get("duration_ms"), (int, float)) else None,
        "error": str(resp.get("error") or "")[:300],
    }
    if payload:
        summary["reflection"] = reflection_info(body, payload)
    return summary


def reflection_info(body: str, payload: str) -> Dict[str, Any]:
    """Locate raw, decoded and encoded reflections with minimal context."""
    text = str(body or "")
    if not text or not payload:
        return {"raw": False, "encoded": False, "context": "", "before": "", "after": ""}
    variants = [payload]
    decoded = unquote_plus(unquote(payload))
    if decoded and decoded != payload:
        variants.append(decoded)
    raw_hit = ""
    idx = -1
    for v in variants:
        if len(v) < 3:
            continue
        idx = text.find(v)
        if idx < 0:
            idx = text.lower().find(v.lower())
        if idx >= 0:
            raw_hit = v
            break
    encoded = False
    enc_idx = -1
    if idx < 0:
        escaped_forms: List[str] = []
        if "<" in payload:
            escaped_forms.append(payload.replace("<", "&lt;").replace(">", "&gt;"))
        if "'" in payload:
            escaped_forms.append(payload.replace("'", "&#x27;"))
            escaped_forms.append(payload.replace("'", "&#39;"))
        if '"' in payload:
            escaped_forms.append(payload.replace('"', "&quot;"))
        for form in escaped_forms:
            if form and form in text:
                encoded = True
                enc_idx = text.find(form)
                break
        if not encoded and payload in text:
            raw_hit = payload
    if idx >= 0:
        before = text[max(0, idx - 60):idx]
        after = text[idx + len(raw_hit):idx + len(raw_hit) + 60]
        low_before = before.lower()
        if "<script" in low_before and "</script" not in low_before:
            context = "script"
        elif re.search(r"=\s*[\"']?$", before):
            q = before.rstrip()[-1] if before.rstrip()[-1:] in ("'", '"') else ""
            context = "attribute_double" if q == '"' else ("attribute_single" if q == "'" else "attribute")
        elif before.rstrip().endswith("<"):
            context = "tag_name"
        elif before.rstrip().endswith(">"):
            context = "html_text"
        else:
            context = "text"
        return {"raw": True, "encoded": False, "context": context, "before": before[-60:], "after": after[:60]}
    if encoded and enc_idx >= 0:
        return {
            "raw": False,
            "encoded": True,
            "context": "html_encoded",
            "before": text[max(0, enc_idx - 60):enc_idx][-60:],
            "after": text[enc_idx:enc_idx + 60],
        }
    return {"raw": False, "encoded": False, "context": "", "before": "", "after": ""}


def _visible_text(body: str) -> str:
    """Strip style/script blocks and markup so CSS selectors/JS identifiers
    can never be mistaken for visible error or stack-trace output."""
    text = str(body or "")
    if not text:
        return ""
    text = re.sub(r"(?is)<(style|script)\b[^>]*>.*?</\1\s*>", " ", text)
    if "<" in text and ">" in text and not text.lstrip().startswith(("{", "[")):
        text = re.sub(r"(?s)<[^>]+>", " ", text)
        text = html_lib.unescape(text)
    return text


def error_signatures(body: str) -> List[str]:
    text = _visible_text(body)
    if not text:
        return []
    found: List[str] = []
    for name, rx in GENERIC_ERROR_PATTERNS:
        if rx.search(text) and name not in found:
            found.append(name)
    return found


def infer_family(point: Optional[Dict[str, Any]] = None, focus: str = "", payload: str = "", category: str = "") -> str:
    for raw in (category, focus):
        low = str(raw or "").lower()
        if not low:
            continue
        for family, keywords in FAMILY_KEYWORDS:
            if any(k in low for k in keywords):
                return family
    pt = point if isinstance(point, dict) else {}
    pname = str(pt.get("param") or pt.get("parameter") or "").lower()
    if pname:
        if any(k in pname for k in ("url", "uri", "next", "return", "redirect", "callback", "target")):
            return "open_redirect"
        if any(k in pname for k in ("cmd", "exec", "command", "shell")):
            return "cmdi"
        if any(k in pname for k in ("tpl", "template", "view", "render")):
            return "ssti"
        if any(k in pname for k in ("file", "path", "page", "include", "doc", "download")):
            return "lfi"
        if any(k in pname for k in ("search", "query", "q", "name", "comment", "message", "html")):
            return "xss"
        if any(k in pname for k in ("id", "uid", "user", "account", "order", "item")):
            return "sqli"
    low_payload = str(payload or "").lower()
    if "<svg" in low_payload or "<script" in low_payload or "onload" in low_payload:
        return "xss"
    if "{{" in low_payload or "${" in low_payload:
        return "ssti"
    if ".." in str(payload or "") or "/etc/passwd" in low_payload:
        return "lfi"
    if low_payload.startswith((";", "|", "$(")) or "whoami" in low_payload:
        return "cmdi"
    if "$ne" in low_payload or "$gt" in low_payload:
        return "nosqli"
    if "//" in low_payload or "http://" in low_payload or "https://" in low_payload:
        return "ssrf" if "127.0.0.1" in low_payload or "localhost" in low_payload else "open_redirect"
    return "sqli"


def injection_point_key(endpoint: str, method: str = "GET", param: str = "", location: str = "") -> str:
    """Stable per-injection-point key: endpoint + method + parameter/location."""
    raw = str(endpoint or "").strip()
    method = str(method or "GET").upper()
    param = str(param or "")
    location = str(location or ("query" if param else "")).lower()
    try:
        p = urlparse(raw)
        host = (p.hostname or "").lower()
        if p.port and not ((p.scheme == "http" and p.port == 80) or (p.scheme == "https" and p.port == 443)):
            host = f"{host}:{p.port}"
        path = p.path or "/"
        ep = f"{host}{path}"
    except Exception:
        ep = raw[:240]
    return f"{method}|{ep}|{location}:{param}".lower()


def point_from_template(template: Any, intent_data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    data = intent_data if isinstance(intent_data, dict) else {}
    url = str(getattr(template, "url", "") or data.get("target") or data.get("url") or "")
    method = str(getattr(template, "method", "") or data.get("method") or "GET").upper()
    param = str(data.get("param") or getattr(template, "param", "") or "")
    location = str(data.get("location") or getattr(template, "location", "") or "")
    if not location and param:
        location = "query" if "?" in url else "body"
    try:
        parsed = urlparse(url)
        endpoint = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
    except Exception:
        endpoint = url
    return {
        "endpoint": endpoint,
        "url": url,
        "method": method,
        "param": param,
        "location": location or "query",
        "key": injection_point_key(endpoint, method, param, location or "query"),
    }


def _is_single_family(payload_record: Dict[str, Any]) -> bool:
    cat = str(payload_record.get("category") or "").lower()
    if cat in ("polyglot", "mixed", "multi", "multi_family") or "polyglot" in str(payload_record.get("technique") or "").lower():
        return False
    payload = str(payload_record.get("payload") or "")
    try:
        from zipia_discovery import payload_families

        fams = [f for f in payload_families(payload) if f != "polyglot"]
        if len(fams) > 1:
            return False
    except Exception:
        pass
    return True


def _record_payload(payload: str, category: str, technique: str, **extra: Any) -> Dict[str, Any]:
    rec = {
        "payload": str(payload),
        "category": category,
        "technique": technique,
        "rationale": extra.pop("rationale", ""),
    }
    rec.update(extra)
    return rec


def select_normal_payload(
    point: Optional[Dict[str, Any]] = None,
    focus: str = "",
    candidates: Optional[Iterable[Any]] = None,
    url_position: bool = True,
) -> Dict[str, Any]:
    """Select exactly ONE context-appropriate normal/single-family first payload.

    Never selects a polyglot or mixed-family payload as the initial probe.
    """
    family = infer_family(point, focus=focus)
    normalized_candidates: List[Dict[str, Any]] = []
    for item in candidates or []:
        if isinstance(item, dict) and item.get("payload"):
            rec = dict(item)
        elif isinstance(item, (list, tuple)) and item:
            rec = {
                "payload": str(item[0]),
                "category": str(item[1]) if len(item) > 1 and item[1] else infer_family(point, focus=focus, payload=str(item[0])),
                "technique": str(item[2]) if len(item) > 2 else "planner payload",
            }
        elif isinstance(item, str) and item.strip():
            rec = {
                "payload": item.strip(),
                "category": infer_family(point, focus=focus, payload=item.strip()),
                "technique": "planner payload",
            }
        else:
            continue
        rec.setdefault("category", family)
        rec.setdefault("technique", "context payload")
        if not _is_single_family(rec):
            continue
        normalized_candidates.append(rec)
    # Prefer a candidate whose class matches the inferred context family.
    for rec in normalized_candidates:
        cat = str(rec.get("category") or "").lower()
        if cat == family or family in cat or cat in family:
            return rec
    if normalized_candidates:
        return normalized_candidates[0]
    payload, technique = NORMAL_PAYLOADS.get(family, NORMAL_PAYLOADS["sqli"])
    if url_position:
        payload = payload.replace(" ", "%20").replace("#", "%23")
    return _record_payload(
        payload,
        family,
        technique,
        rationale=f"first normal single-family payload for inferred class {family}",
        workflow_stage="normal",
    )


def _encoded_variant(base_payload: str, family: str, url_position: bool = True, level: int = 1) -> Dict[str, Any]:
    try:
        from .encoding import url_encode

        payload = url_encode(str(base_payload or ""), level=level, scope="non_alnum")
    except Exception:
        from urllib.parse import quote

        payload = quote(str(base_payload or ""), safe="")
    return _record_payload(
        payload,
        family,
        f"conditional URL-encoded level {level} variant of same class",
        rationale="prior response showed weak/encoding/filter evidence; test URL-encoded same-class variant",
        parent_payload=str(base_payload or ""),
        workflow_stage="url_encoded",
        encoding={"family": "url", "level": level},
    )


def _polyglot_variant(base_payload: str, family: str, url_position: bool = True) -> Dict[str, Any]:
    try:
        from zipia_discovery import POLYGLOT_CANARY

        payload = str(POLYGLOT_CANARY)
    except Exception:
        payload = str(base_payload or "") + " '\"<>"
    if url_position:
        payload = payload.replace(" ", "%20").replace("#", "%23")
    return _record_payload(
        payload,
        family,
        "conditional multi-context polyglot variant (same hypothesis)",
        rationale="mixed-context evidence justified a conditional polyglot/multi-context probe",
        parent_payload=str(base_payload or ""),
        workflow_stage="polyglot",
        conditional=True,
    )


def _targeted_variants(
    family: str,
    base_payload: str,
    attempted: Iterable[str],
    url_position: bool = True,
) -> List[Dict[str, Any]]:
    seen = {str(x) for x in attempted}
    out: List[Dict[str, Any]] = []
    for payload, technique in TARGETED_VARIANTS.get(family, []):
        p = payload.replace(" ", "%20").replace("#", "%23") if url_position else payload
        if p in seen:
            continue
        out.append(
            _record_payload(
                p,
                family,
                technique,
                rationale=f"targeted same-class confirmation after {family} signal",
                parent_payload=str(base_payload or ""),
                workflow_stage="targeted",
            )
        )
    return out


def _choose_encoded(family: str, base_payload: str, attempted: Iterable[str], url_position: bool) -> Optional[Dict[str, Any]]:
    seen = {str(x) for x in attempted}
    for level in (1, 2):
        cand = _encoded_variant(base_payload, family, url_position=url_position, level=level)
        if cand["payload"] not in seen:
            return cand
    return None


def _predicate(name: str, passed: bool, expected: str, observed: Any) -> Dict[str, Any]:
    return {"name": name, "passed": bool(passed), "expected": expected, "observed": observed}


def judge_response(
    baseline: Optional[Dict[str, Any]],
    response: Optional[Dict[str, Any]],
    payload: str,
    *,
    category: str = "",
    focus: str = "",
) -> Dict[str, Any]:
    """Compare response against baseline with explicit judge predicates."""
    base = baseline_summary(baseline or {})
    resp = response_summary(response or {}, payload)
    if not resp:
        return {
            "predicates": [_predicate("http_response", False, "HTTP status > 0", {"status": 0})],
            "delta": {},
            "signals": [],
            "evidence_level": "none",
            "decision": "stop_no_signal",
            "rationale": "no HTTP response observed",
            "expected_observable": "any status/length/body/reflection/error/timing delta",
            "stable_identical": False,
            "deterministic_500": False,
        }
    base_status = int(base.get("status") or 0)
    base_len = int(base.get("length") or 0)
    status = int(resp.get("status") or 0)
    length = int(resp.get("length") or 0)
    delta_len = length - base_len
    len_threshold = max(32, int(0.02 * max(1, base_len)))
    base_headers = base.get("headers") or {}
    headers = resp.get("headers") or {}
    base_raw_body = _body_of(baseline)
    resp_raw_body = _body_of(response)
    # Symmetric normalization: a payload that occurs naturally in the baseline
    # (e.g. ".." in a parent-directory link, or a word in static content) must
    # not create a fake body delta or reflection signal.
    norm_payloads = [payload] if payload else []
    base_norm_hash = hashlib.sha1(_normalize_body(base_raw_body, norm_payloads).encode("utf-8", "replace")).hexdigest()
    resp_norm_hash = hashlib.sha1(_normalize_body(resp_raw_body, norm_payloads).encode("utf-8", "replace")).hexdigest()
    header_changes = sorted(
        k for k in set(base_headers) | set(headers) if str(base_headers.get(k) or "") != str(headers.get(k) or "")
    )
    base_dur = base.get("duration_ms")
    dur = resp.get("duration_ms")
    timing_delta = None
    timing_signal = False
    if isinstance(base_dur, (int, float)) and isinstance(dur, (int, float)):
        timing_delta = round(float(dur) - float(base_dur), 2)
        timing_signal = timing_delta >= max(750.0, float(base_dur) * 1.5)
    body_changed = bool(resp_norm_hash != base_norm_hash)
    shape_changed = bool(base.get("shape_signature") and resp.get("shape_signature") and resp.get("shape_signature") != base.get("shape_signature"))
    reflection = dict(resp.get("reflection") or {})
    if payload and base_raw_body and (payload in base_raw_body or unquote(payload) in base_raw_body):
        # The payload text is already present in the baseline; this is not a
        # payload-induced reflection.
        if reflection.get("raw") or reflection.get("encoded"):
            reflection["raw"] = False
            reflection["encoded"] = False
            reflection["baseline_preexisting"] = True
    raw_reflection = bool(reflection.get("raw"))
    encoded_reflection = bool(reflection.get("encoded"))
    errors = error_signatures(resp_raw_body)
    base_errors = set(base.get("error_signatures") or error_signatures(base_raw_body))
    new_errors = [e for e in errors if e not in base_errors]
    new_error_headers = [k for k in header_changes if any(m in k for m in SENSITIVE_HEADER_MARKERS)]
    stable_identical = bool(
        status == base_status
        and resp_norm_hash == base_norm_hash
        and not raw_reflection
        and not encoded_reflection
        and not new_errors
        and not timing_signal
    )
    deterministic_500 = bool(status == 500 and (base_status == 500 or base.get("status") == 500) and stable_identical)
    predicates = [
        _predicate("status_changed", status != base_status, f"status != {base_status}", status),
        _predicate("length_delta", abs(delta_len) >= len_threshold, f"|delta| >= {len_threshold}B", delta_len),
        _predicate("body_changed", body_changed, "normalized body differs from baseline", body_changed),
        _predicate("shape_changed", shape_changed, "response shape/schema differs from baseline", shape_changed),
        _predicate("reflection", bool(raw_reflection or encoded_reflection), "payload reflected raw or encoded", reflection.get("context") or ""),
        _predicate("new_error_signature", bool(new_errors), "new generic error/stack/exception signature", new_errors),
        _predicate("headers_changed", bool(header_changes), "response headers changed", header_changes[:8]),
        _predicate("timing_delta", timing_signal, "response timing delta >= 750ms", timing_delta),
        _predicate("new_error_header", bool(new_error_headers), "debug/error-related header appeared", new_error_headers),
    ]
    signals: List[str] = []
    if new_errors:
        signals.extend(f"error:{e}" for e in new_errors)
    if raw_reflection:
        signals.append("reflection:raw")
        if reflection.get("context") in ("script", "attribute", "attribute_double", "attribute_single", "tag_name"):
            signals.append("reflection:breakout_context")
    if encoded_reflection:
        signals.append("reflection:encoded")
    if status != base_status:
        signals.append(f"status:{base_status}->{status}")
    if shape_changed:
        signals.append("shape_changed")
    if abs(delta_len) >= len_threshold:
        signals.append("length_delta")
    if header_changes:
        signals.append("headers_changed")
    if timing_signal:
        signals.append("timing_delta")
    if new_error_headers:
        signals.append("error_header")

    strong = bool(
        new_errors
        or new_error_headers
        or (raw_reflection and reflection.get("context") in ("script", "attribute", "attribute_double", "attribute_single", "tag_name"))
        or timing_signal
        or (status != base_status and status in ERROR_STATUS)
        or (status != base_status and base_status >= 400 and 200 <= status < 300)
        or (status != base_status and base_status in (200, 201, 204) and (shape_changed or abs(delta_len) >= max(64, len_threshold)))
    )
    if strong:
        level = "strong"
        decision = "escalate_targeted"
        rationale = "strong response-derived evidence; confirm with targeted same-class variant"
    elif signals or (encoded_reflection or raw_reflection or body_changed or abs(delta_len) >= len_threshold):
        level = "weak"
        decision = "conditional_variant"
        rationale = "weak/ambiguous delta; only conditional same-class encoded/multi-context variants justified"
    else:
        level = "inert"
        decision = "stop_no_signal"
        rationale = "response is baseline-like with no reflection/error/shape/timing delta; stop and skip remaining stages"
    return {
        "predicates": predicates,
        "delta": {
            "status_before": base_status,
            "status_after": status,
            "length_before": base_len,
            "length_after": length,
            "delta_length": delta_len,
            "content_type": resp.get("content_type"),
            "body_changed": body_changed,
            "body_hash": resp.get("body_hash"),
            "shape_changed": shape_changed,
            "reflection": reflection,
            "new_errors": new_errors,
            "headers_changed": header_changes[:12],
            "timing_delta_ms": timing_delta,
            "stable_identical": stable_identical,
        },
        "signals": sorted(set(signals)),
        "evidence_level": level,
        "decision": decision,
        "rationale": rationale,
        "expected_observable": "status/length/shape change, reflection context, generic error/stack, header change, or timing delta",
        "stable_identical": stable_identical,
        "deterministic_500": deterministic_500,
        "response": resp,
    }


def is_deterministic_500(baseline: Optional[Dict[str, Any]], response: Optional[Dict[str, Any]], payload: str = "") -> bool:
    """True for an identical/reproducible HTTP 500 response shape."""
    base = baseline_summary(baseline or {})
    if _status_of(response) != 500:
        return False
    base_status = int(base.get("status") or 0)
    if base_status not in (0, 500):
        return False
    resp = response_summary(response or {}, payload)
    body_same = bool(base.get("body_hash") and resp.get("body_hash") == base.get("body_hash"))
    len_close = abs(int(resp.get("length") or 0) - int(base.get("length") or 0)) <= max(32, int(0.05 * max(1, int(base.get("length") or 0))))
    form_same = bool(base.get("shape_signature") and resp.get("shape_signature") == base.get("shape_signature"))
    return bool(body_same or (len_close and (form_same or not base.get("shape_signature"))))


def baseline_summary(resp: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(resp, dict) or not resp:
        return {}
    if "body_hash" in resp and "shape_signature" in resp and "headers" in resp and isinstance(resp.get("headers"), dict):
        return dict(resp)
    body = _body_of(resp)
    headers = _headers_of(resp)
    content_type = str(resp.get("content_type") or headers.get("content-type") or "")
    norm = _normalize_body(body)
    return {
        "status": _status_of(resp),
        "length": _length_of(resp, body),
        "content_type": content_type[:120],
        "body_hash": hashlib.sha1(norm.encode("utf-8", "replace")).hexdigest(),
        "shape_signature": _shape_signature(body, content_type),
        "location": str(resp.get("location") or headers.get("location") or "")[:300],
        "headers": {k: _compact_text(v, 200) for k, v in sorted(headers.items()) if k not in ("date", "set-cookie", "cookie", "authorization")},
        "body_snippet": _compact_text(_visible_text(body), 400),
        "error_signatures": error_signatures(body),
        "duration_ms": resp.get("duration_ms") if isinstance(resp.get("duration_ms"), (int, float)) else None,
        "error": str(resp.get("error") or "")[:300],
    }


def _ledger_locked(method: Callable[..., Any]) -> Callable[..., Any]:
    def wrapper(self: Any, *args: Any, **kwargs: Any) -> Any:
        with self._lock:
            return method(self, *args, **kwargs)

    return wrapper


class TestLedger:
    """Persistent per-injection-point test ledger (JSON, atomic writes)."""

    __test__ = False

    def __init__(self, path: str, task_id: str = "", autosave: bool = True) -> None:
        self.path = os.path.abspath(path)
        self.task_id = str(task_id or "")
        self.autosave = autosave
        self._lock = threading.RLock()
        self.data: Dict[str, Any] = {
            "schema_version": 1,
            "kind": "zipia_parameter_test_ledger",
            "task_id": self.task_id,
            "injection_points": {},
            "created_at": utcnow(),
            "updated_at": utcnow(),
        }
        self._load()

    def _load(self) -> None:
        if not os.path.exists(self.path):
            return
        try:
            raw = json.load(open(self.path, "r", encoding="utf-8"))
        except Exception:
            return
        if isinstance(raw, dict) and isinstance(raw.get("injection_points"), dict):
            self.data.update(raw)
            self.data.setdefault("injection_points", {})

    @_ledger_locked
    def save(self) -> None:
        self.data["updated_at"] = utcnow()
        if self.autosave:
            atomic_write_json(self.path, self.data, mode=0o600)

    def _entry(self, key: str, point: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        points = self.data.setdefault("injection_points", {})
        entry = points.get(key)
        if entry is None:
            entry = {
                "key": key,
                "injection_point": copy.deepcopy(point or {}),
                "baseline": {},
                "steps": [],
                "skipped_stages": [],
                "telemetry": {},
                "created_at": utcnow(),
                "updated_at": utcnow(),
            }
            points[key] = entry
        elif point:
            merged = dict(entry.get("injection_point") or {})
            merged.update({k: v for k, v in point.items() if v not in (None, "")})
            entry["injection_point"] = merged
        return entry

    def entry(self, key: str) -> Optional[Dict[str, Any]]:
        return copy.deepcopy((self.data.get("injection_points") or {}).get(key))

    @_ledger_locked
    def record_baseline(
        self,
        key: str,
        *,
        point: Optional[Dict[str, Any]] = None,
        response: Optional[Dict[str, Any]] = None,
        request: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        entry = self._entry(key, point)
        entry["baseline"] = {
            "response": baseline_summary(response or {}),
            "request": copy.deepcopy(request or {}),
            "recorded_at": utcnow(),
        }
        entry["updated_at"] = utcnow()
        if self.autosave:
            self.save()
        return copy.deepcopy(entry)

    @_ledger_locked
    def record_step(
        self,
        key: str,
        *,
        point: Optional[Dict[str, Any]] = None,
        stage: str,
        payload: str,
        category: str = "",
        expected_observable: str = "",
        response: Optional[Dict[str, Any]] = None,
        request: Optional[Dict[str, Any]] = None,
        judgment: Optional[Dict[str, Any]] = None,
        decision: str = "",
        rationale: str = "",
        skipped_stages: Optional[Iterable[str]] = None,
        branch: str = "",
        extra: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        entry = self._entry(key, point)
        steps = entry.setdefault("steps", [])
        step = {
            "step": len(steps) + 1,
            "stage": str(stage or "normal"),
            "payload": str(payload or "")[:500],
            "category": str(category or ""),
            "expected_observable": str(expected_observable or "")[:300],
            "decision": str(decision or ""),
            "rationale": str(rationale or "")[:500],
            "skipped_stages": [str(s) for s in (skipped_stages or [])],
            "branch": str(branch or ""),
            "at": utcnow(),
        }
        if request:
            step["request"] = copy.deepcopy(request)
        if response is not None:
            step["response"] = (judgment or {}).get("response") or response_summary(response, payload)
        if judgment:
            step["judgment"] = {
                "predicates": copy.deepcopy(judgment.get("predicates") or []),
                "delta": copy.deepcopy(judgment.get("delta") or {}),
                "signals": list(judgment.get("signals") or []),
                "evidence_level": judgment.get("evidence_level"),
                "decision": judgment.get("decision"),
                "rationale": judgment.get("rationale"),
                "stable_identical": bool(judgment.get("stable_identical")),
                "deterministic_500": bool(judgment.get("deterministic_500")),
            }
            if not step["decision"]:
                step["decision"] = str(judgment.get("decision") or "")
            if not step["rationale"]:
                step["rationale"] = str(judgment.get("rationale") or "")
        if extra:
            step["extra"] = copy.deepcopy(extra)
        steps.append(step)
        entry["updated_at"] = utcnow()
        self._recompute_telemetry(entry)
        if self.autosave:
            self.save()
        return copy.deepcopy(entry)

    @_ledger_locked
    def record_skip(self, key: str, stages: Iterable[str], reason: str = "") -> Dict[str, Any]:
        entry = self._entry(key)
        skipped = entry.setdefault("skipped_stages", [])
        for stage in stages or []:
            name = str(stage)
            if not name:
                continue
            skipped.append({"stage": name, "reason": str(reason or "")[:300], "at": utcnow()})
        entry["updated_at"] = utcnow()
        self._recompute_telemetry(entry)
        if self.autosave:
            self.save()
        return copy.deepcopy(entry)

    def latest_step(self, key: str) -> Optional[Dict[str, Any]]:
        entry = self.entry(key) or {}
        steps = entry.get("steps") or []
        return steps[-1] if steps else None

    def attempted_payloads(self, key: str) -> List[str]:
        entry = self.entry(key) or {}
        out = []
        for st in entry.get("steps") or []:
            p = str(st.get("payload") or "")
            if p and p not in out:
                out.append(p)
        return out

    def _recompute_telemetry(self, entry: Dict[str, Any]) -> None:
        steps = entry.get("steps") or []
        decisions: Dict[str, int] = {}
        stages: Dict[str, int] = {}
        skipped = entry.get("skipped_stages") or []
        for st in steps:
            dec = str(st.get("decision") or "unset")
            decisions[dec] = decisions.get(dec, 0) + 1
            stage = str(st.get("stage") or "normal")
            stages[stage] = stages.get(stage, 0) + 1
        final_decisions: Dict[str, int] = {}
        for st in steps:
            fd = str(st.get("final_decision") or "")
            if fd:
                final_decisions[fd] = final_decisions.get(fd, 0) + 1
        entry["telemetry"] = {
            "steps_total": len(steps),
            "steps_judged": sum(1 for st in steps if st.get("judgment")),
            "decisions": decisions,
            "final_decisions": final_decisions,
            "outcome": (steps[-1].get("final_decision") if steps else "") or "",
            "stages": stages,
            "skipped_stages": len(skipped),
            "jumps": sum(1 for st in steps if st.get("branch") == "jump"),
            "branches": sum(1 for st in steps if st.get("branch")),
            "confirmed": decisions.get("confirmed", 0) + final_decisions.get("confirmed", 0),
            "stopped_no_signal": decisions.get("stop_no_signal", 0) + final_decisions.get("stop_no_signal", 0),
        }

    @_ledger_locked
    def mark_outcome(self, key: str, decision: str, rationale: str = "") -> Dict[str, Any]:
        entry = self._entry(key)
        steps = entry.setdefault("steps", [])
        if steps:
            steps[-1]["final_decision"] = str(decision or "")
            if rationale:
                steps[-1]["final_rationale"] = str(rationale)[:500]
        entry["updated_at"] = utcnow()
        self._recompute_telemetry(entry)
        if self.autosave:
            self.save()
        return copy.deepcopy(entry)

    def telemetry(self) -> Dict[str, Any]:
        points = self.data.get("injection_points") or {}
        totals = {
            "injection_points": len(points),
            "steps_total": 0,
            "steps_judged": 0,
            "steps_skipped": 0,
            "jumps": 0,
            "branches": 0,
            "decisions": {},
            "by_stage": {},
        }
        for entry in points.values():
            tel = entry.get("telemetry") or {}
            totals["steps_total"] += int(tel.get("steps_total") or 0)
            totals["steps_judged"] += int(tel.get("steps_judged") or 0)
            totals["steps_skipped"] += int(tel.get("skipped_stages") or 0)
            totals["jumps"] += int(tel.get("jumps") or 0)
            totals["branches"] += int(tel.get("branches") or 0)
            for k, v in (tel.get("decisions") or {}).items():
                totals["decisions"][k] = totals["decisions"].get(k, 0) + int(v or 0)
            for k, v in (tel.get("stages") or {}).items():
                totals["by_stage"][k] = totals["by_stage"].get(k, 0) + int(v or 0)
        final_counts: Dict[str, int] = {}
        outcomes: List[str] = []
        for entry in points.values():
            tel = entry.get("telemetry") or {}
            for k, v in (tel.get("final_decisions") or {}).items():
                final_counts[k] = final_counts.get(k, 0) + int(v or 0)
            if tel.get("outcome"):
                outcomes.append(str(tel.get("outcome")))
        totals["final_decisions"] = final_counts
        totals["outcomes"] = outcomes
        totals["gate_telemetry"] = {
            "confirmed": totals["decisions"].get("confirmed", 0) + final_counts.get("confirmed", 0),
            "stopped_no_signal": totals["decisions"].get("stop_no_signal", 0) + final_counts.get("stop_no_signal", 0),
            "escalated_targeted": totals["decisions"].get("escalate_targeted", 0),
            "conditional_variants": totals["decisions"].get("conditional_variant", 0),
            "jumps": totals["jumps"],
            "skipped_stages": totals["steps_skipped"],
        }
        return totals


def _stages_after(stage: str) -> List[str]:
    if stage not in STAGES:
        return []
    idx = STAGES.index(stage)
    return list(STAGES[idx + 1:])


def next_workflow_step(
    lead: Dict[str, Any],
    *,
    point: Optional[Dict[str, Any]] = None,
    focus: str = "",
    url_position: bool = True,
    budget: Optional[Dict[str, int]] = None,
    brain_choice: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Return the single next judge-gated step (or a stop decision).

    ``lead`` is either a ledger entry or a dict with ``steps``/``skipped_stages``
    in the same shape.  Evidence-driven jumps and skips are explicit.
    """
    entry = lead if isinstance(lead, dict) else {}
    steps = list(entry.get("steps") or [])
    skipped = list(entry.get("skipped_stages") or [])
    bud = dict(DEFAULT_BUDGET)
    if isinstance(budget, dict):
        bud.update({k: int(v) for k, v in budget.items() if isinstance(v, (int, float))})
    attempted = [str(st.get("payload") or "") for st in steps]
    stage_counts: Dict[str, int] = {}
    for st in steps:
        stage_counts[str(st.get("stage") or "")] = stage_counts.get(str(st.get("stage") or ""), 0) + 1
    if len(steps) >= bud["max_steps"]:
        return {
            "action": "stop",
            "reason": "step_budget_exhausted",
            "decision": "stop_budget",
            "rationale": f"bounded workflow budget reached ({len(steps)}/{bud['max_steps']} steps)",
            "skipped_stages": [],
            "budget": bud,
        }
    if not steps:
        rec = select_normal_payload(point, focus=focus, url_position=url_position)
        return {
            "action": "send",
            "stage": "normal",
            "payload_record": rec,
            "expected_observable": "any status/length/body-shape/reflection/error/header/timing delta vs baseline",
            "rationale": f"baseline recorded; send one normal single-family payload ({rec.get('category')})",
            "branch": "initial",
            "skipped_stages": [],
            "budget": bud,
        }
    last = steps[-1]
    judgment = last.get("judgment") or {}
    level = str(judgment.get("evidence_level") or "weak")
    family = infer_family(point, focus=focus, payload=str(last.get("payload") or ""), category=str(last.get("category") or ""))
    base_payload = str(steps[0].get("payload") or last.get("payload") or "")
    last_stage = str(last.get("stage") or "normal")

    def stop(decision: str, rationale: str, reason: str, skip_reason: str = "") -> Dict[str, Any]:
        remaining = [s for s in _stages_after(last_stage) if s not in stage_counts]
        if skip_reason and remaining:
            skipped.extend({"stage": s, "reason": skip_reason} for s in remaining)
        return {
            "action": "stop",
            "reason": reason,
            "decision": decision,
            "rationale": rationale,
            "skipped_stages": remaining,
            "branch": "skip" if decision in ("stop_no_signal", "confirmed") else "",
            "budget": bud,
        }

    if level == "inert":
        return stop(
            "stop_no_signal",
            "last response is baseline-like with no signal; no further payload family or encoding is justified",
            "no_signal_gate",
            "prior inert/no-signal judge gate",
        )

    # Brain may choose the single best next test from latest data + ledger, but
    # only if it is an evidence-justified same-class step within the gate order.
    if isinstance(brain_choice, dict) and brain_choice.get("action") in ("send", "stop"):
        if brain_choice.get("action") == "stop":
            return stop(
                str(brain_choice.get("decision") or "stop_brain"),
                str(brain_choice.get("rationale") or "AI brain judged no further test justified"),
                "brain_stop",
                "brain gate stop",
            )
        bstage = str(brain_choice.get("stage") or "")
        bfamily = str(brain_choice.get("family") or brain_choice.get("category") or family).lower()
        bpayload = str(brain_choice.get("payload") or "")
        allowed_next = {
            "normal": {"url_encoded", "polyglot", "targeted"},
            "url_encoded": {"polyglot", "targeted"},
            "polyglot": {"targeted"},
            "targeted": set(),
        }.get(last_stage, {"targeted"})
        if bpayload and bstage in allowed_next and bfamily == family and bpayload not in attempted:
            if bstage == "url_encoded" and stage_counts.get("url_encoded", 0) >= bud["url_encoded"]:
                pass
            elif bstage == "polyglot" and stage_counts.get("polyglot", 0) >= bud["polyglot"]:
                pass
            elif bstage == "targeted" and stage_counts.get("targeted", 0) >= bud["targeted"]:
                pass
            else:
                return {
                    "action": "send",
                    "stage": bstage,
                    "payload_record": _record_payload(
                        bpayload,
                        family,
                        str(brain_choice.get("technique") or f"brain-selected {family} {bstage} step"),
                        rationale=str(brain_choice.get("rationale") or "AI brain selected best next test from ledger")[:300],
                        parent_payload=base_payload,
                        workflow_stage=bstage,
                        selected_by="brain",
                    ),
                    "expected_observable": str(
                        brain_choice.get("expected_observable")
                        or judgment.get("expected_observable")
                        or "confirmation of prior same-class evidence"
                    ),
                    "rationale": str(brain_choice.get("rationale") or "brain-selected next test"),
                    "branch": "brain",
                    "skipped_stages": [],
                    "budget": bud,
                }

    # Strong evidence: jump directly to targeted same-class confirmation
    # (skipping encoded/polyglot stages that are not needed).
    if level == "strong":
        remaining_targeted = _targeted_variants(family, base_payload, attempted, url_position=url_position)
        if stage_counts.get("targeted", 0) < bud["targeted"] and remaining_targeted:
            skipped_now = [
                s for s in ("url_encoded", "polyglot")
                if s not in stage_counts and s not in skipped and s not in (last_stage,)
            ]
            return {
                "action": "send",
                "stage": "targeted",
                "payload_record": remaining_targeted[0],
                "expected_observable": f"same-class confirmation/control observable for {family} signal",
                "rationale": "strong signal observed; evidence-driven jump to targeted same-class confirmation",
                "branch": "jump",
                "skipped_stages": skipped_now,
                "budget": bud,
            }
        return stop(
            "confirmed",
            "strong signal confirmed by judge predicates; variant budget reached",
            "confirmed_gate",
        )

    # Weak / ambiguous evidence: conditional same-class ladder.
    if last_stage == "normal":
        if stage_counts.get("url_encoded", 0) < bud["url_encoded"]:
            cand = _choose_encoded(family, base_payload, attempted, url_position)
            if cand:
                return {
                    "action": "send",
                    "stage": "url_encoded",
                    "payload_record": cand,
                    "expected_observable": "same-class signal persists or filter/encoding behavior changes",
                    "rationale": "weak/ambiguous delta justified a conditional URL-encoded same-class variant",
                    "branch": "conditional",
                    "skipped_stages": [],
                    "budget": bud,
                }
        if stage_counts.get("polyglot", 0) < bud["polyglot"]:
            cand = _polyglot_variant(base_payload, family, url_position)
            if cand["payload"] not in attempted:
                return {
                    "action": "send",
                    "stage": "polyglot",
                    "payload_record": cand,
                    "expected_observable": "multi-context response delta or reflection",
                    "rationale": "weak evidence justified a conditional multi-context polyglot variant",
                    "branch": "conditional",
                    "skipped_stages": ["url_encoded"] if stage_counts.get("url_encoded", 0) >= bud["url_encoded"] else [],
                    "budget": bud,
                }
    elif last_stage == "url_encoded":
        if level == "weak" and stage_counts.get("polyglot", 0) < bud["polyglot"]:
            cand = _polyglot_variant(base_payload, family, url_position)
            if cand["payload"] not in attempted:
                return {
                    "action": "send",
                    "stage": "polyglot",
                    "payload_record": cand,
                    "expected_observable": "multi-context response delta or reflection",
                    "rationale": "encoded variant stayed weak; conditional multi-context variant justified",
                    "branch": "conditional",
                    "skipped_stages": [],
                    "budget": bud,
                }
        elif level == "strong":
            remaining_targeted = _targeted_variants(family, base_payload, attempted, url_position=url_position)
            if stage_counts.get("targeted", 0) < bud["targeted"] and remaining_targeted:
                return {
                    "action": "send",
                    "stage": "targeted",
                    "payload_record": remaining_targeted[0],
                    "expected_observable": "same-class confirmation observed",
                    "rationale": "encoded variant produced strong evidence; jump to targeted confirmation",
                    "branch": "jump",
                    "skipped_stages": ["polyglot"],
                    "budget": bud,
                }
    # Targeted stage fallback / continuation bounded.
    if stage_counts.get("targeted", 0) < bud["targeted"]:
        remaining_targeted = _targeted_variants(family, base_payload, attempted, url_position=url_position)
        if remaining_targeted:
            return {
                "action": "send",
                "stage": "targeted",
                "payload_record": remaining_targeted[0],
                "expected_observable": f"same-class confirmation/control observable for {family}",
                "rationale": "continuing bounded targeted same-class variants from latest evidence",
                "branch": "conditional",
                "skipped_stages": [],
                "budget": bud,
            }
    return stop(
        "confirmed" if level == "strong" else "stop_no_signal",
        "bounded variant budget reached; stop on confirmed/no-signal gate",
        "variant_budget_exhausted",
    )


def run_sequential_workflow(
    *,
    key: str,
    point: Optional[Dict[str, Any]] = None,
    baseline: Dict[str, Any],
    ledger: TestLedger,
    send: Callable[[Dict[str, Any]], Tuple[Dict[str, Any], Dict[str, Any]]],
    candidates: Optional[Iterable[Any]] = None,
    focus: str = "",
    url_position: bool = True,
    budget: Optional[Dict[str, int]] = None,
    brain_selector: Optional[Callable[[Dict[str, Any], Dict[str, Any], Dict[str, Any]], Optional[Dict[str, Any]]]] = None,
) -> Dict[str, Any]:
    """Execute the sequential judge-gated ladder for one injection point.

    ``send(record) -> (request, response)`` performs one HTTP request.  Returns
    every observed step plus the persisted ledger telemetry and final decision.
    """
    ledger.record_baseline(key, point=point, response=baseline)
    results: List[Dict[str, Any]] = []
    final = {"action": "stop", "decision": "stop_no_signal", "rationale": "no steps executed", "skipped_stages": []}
    first = select_normal_payload(point, focus=focus, candidates=candidates, url_position=url_position)
    pending: Optional[Dict[str, Any]] = first
    while pending is not None:
        stage = str(pending.get("workflow_stage") or "normal")
        expected = "any status/length/body-shape/reflection/error/header/timing delta vs baseline"
        rationale = str(pending.get("rationale") or "")
        branch = "initial" if stage == "normal" else "conditional"
        skipped_now: List[str] = []
        if pending is not first and isinstance(pending, dict):
            # Check gate via ledger state before sending any follow-up.
            entry = ledger.entry(key) or {}
            choice = brain_selector(entry, baseline, point or {}) if brain_selector is not None else None
            decision = next_workflow_step(
                entry,
                point=point,
                focus=focus,
                url_position=url_position,
                budget=budget,
                brain_choice=choice,
            )
            if decision.get("action") != "send":
                final = decision
                for s in decision.get("skipped_stages") or []:
                    ledger.record_skip(key, [s], reason=str(decision.get("rationale") or ""))
                break
            pending = decision["payload_record"]
            stage = decision["stage"]
            expected = str(decision.get("expected_observable") or expected)
            rationale = str(decision.get("rationale") or rationale)
            branch = str(decision.get("branch") or branch)
            skipped_now = list(decision.get("skipped_stages") or [])
            for s in skipped_now:
                ledger.record_skip(key, [s], reason=str(decision.get("rationale") or "gate skip"))
        request, response = send(pending)
        judgment = judge_response(baseline, response, str(pending.get("payload") or ""), category=str(pending.get("category") or ""), focus=focus)
        entry = ledger.record_step(
            key,
            point=point,
            stage=stage,
            payload=str(pending.get("payload") or ""),
            category=str(pending.get("category") or ""),
            expected_observable=expected,
            response=response,
            request=request,
            judgment=judgment,
            decision=str(judgment.get("decision") or ""),
            rationale=rationale or str(judgment.get("rationale") or ""),
            skipped_stages=skipped_now,
            branch=branch,
            extra={"technique": pending.get("technique"), "evidence_level": judgment.get("evidence_level")},
        )
        results.append(
            {
                "stage": stage,
                "payload_record": pending,
                "request": request,
                "response": response,
                "judgment": judgment,
                "branch": branch,
                "skipped_stages": skipped_now,
            }
        )
        # Determine the next single step from the freshly persisted ledger.
        choice = brain_selector(entry, baseline, point or {}) if brain_selector is not None else None
        decision = next_workflow_step(
            entry,
            point=point,
            focus=focus,
            url_position=url_position,
            budget=budget,
            brain_choice=choice,
        )
        if decision.get("action") != "send":
            final = decision
            for s in decision.get("skipped_stages") or []:
                ledger.record_skip(key, [s], reason=str(decision.get("rationale") or ""))
            ledger.mark_outcome(key, str(decision.get("decision") or "stop"), str(decision.get("rationale") or ""))
            break
        pending = decision["payload_record"]
        if len(results) >= int((budget or DEFAULT_BUDGET).get("max_steps", DEFAULT_BUDGET["max_steps"])):
            final = {
                "action": "stop",
                "decision": "stop_budget",
                "rationale": "workflow max_steps budget reached",
                "skipped_stages": [],
            }
            break
    ledger.save()
    return {
        "key": key,
        "injection_point": point or {},
        "steps": results,
        "final": final,
        "ledger": ledger.entry(key) or {},
        "ledger_telemetry": ledger.telemetry(),
        "payloads_tested": len(results),
        "responses": len(results),
    }


__all__ = [
    "STAGES",
    "DEFAULT_BUDGET",
    "NORMAL_PAYLOADS",
    "TARGETED_VARIANTS",
    "TestLedger",
    "injection_point_key",
    "point_from_template",
    "infer_family",
    "response_summary",
    "baseline_summary",
    "reflection_info",
    "error_signatures",
    "judge_response",
    "is_deterministic_500",
    "select_normal_payload",
    "next_workflow_step",
    "run_sequential_workflow",
]
