"""Findings workflow store for Zipia agent tasks.

Workflow:
    finding created -> bind request/response evidence -> mark verification/POE
    -> retester re-runs later (Still reproducible / Fixed / Cannot confirm)
    -> reports/exports.

Evidence is attached directly to findings; there is no global traffic capture
or traffic-tracking subsystem.
"""
from __future__ import annotations

import copy
import datetime as dt
import html
import json
import os
import re
import shlex
import threading
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import quote as _url_quote, unquote, unquote_plus, urlparse

from .graph import atomic_write_json, utcnow

RETEST_STILL_REPRODUCIBLE = "still_reproducible"
RETEST_FIXED = "fixed"
RETEST_CANNOT_CONFIRM = "cannot_confirm"
RETEST_PENDING = "pending"
RETEST_DISPLAY = {
    RETEST_STILL_REPRODUCIBLE: "Still reproducible",
    RETEST_FIXED: "Fixed",
    RETEST_CANNOT_CONFIRM: "Cannot confirm",
    RETEST_PENDING: "Not retested",
}
SENSITIVE_HEADER_RE = re.compile(
    r"(?i)^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token)$"
)
SENSITIVE_VALUE_RE = re.compile(
    r"(?i)(Bearer\s+[A-Za-z0-9_.-]{16,}|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|"
    r"[\"']?[A-Za-z0-9_-]*(?:password|passwd|secret|token|api[_-]?key|apikey)[\"']?"
    r"\s*[:=]\s*[\"']?[^\s\"',;}{]{4,}[\"']?)"
)
FLAG_RE = re.compile(r"(?i)flag\{[A-Za-z0-9_-]{4,}\}")
DEFAULT_REFERENCES = [
    {"name": "OWASP WSTG v4.2", "url": "https://github.com/OWASP/wstg"},
    {"name": "OWASP Top 10 2025", "url": "https://owasp.org/Top10/2025/"},
    {"name": "OWASP API Security Top 10 2023", "url": "https://github.com/OWASP/API-Security"},
    {"name": "OWASP Web Security Testing Guide", "url": "https://owasp.org/www-project-web-security-testing-guide/"},
]


def _redact_text(value: Any, limit: Optional[int] = None) -> str:
    text = str(value or "")
    text = FLAG_RE.sub(lambda m: m.group(0), text)  # keep captured flags
    text = SENSITIVE_VALUE_RE.sub("***REDACTED***", text)
    if limit is not None:
        text = text[:limit]
    return text


def redact_headers(headers: Any) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if not isinstance(headers, dict):
        return out
    for k, v in headers.items():
        name = str(k)
        val = str(v)
        if SENSITIVE_HEADER_RE.match(name):
            out[name] = "***REDACTED***"
        else:
            out[name] = _redact_text(val, 1000)
    return out


# ---------------------------------------------------------------------------
# Evidence-gating helpers (Step 7)
#
# An LLM claim is not a finding until it is backed by a concrete request AND a
# concrete response snapshot.  Claims that fail this gate are stored as leads
# instead of findings so the findings store cannot be flooded with narrative.
# ---------------------------------------------------------------------------
ROOT_CAUSE_CATEGORIES = {
    "sqli",
    "sql-injection",
    "sql_injection",
    "information_disclosure",
    "info_disclosure",
    "error_disclosure",
    "ssti",
    "lfi",
    "command_injection",
    "cmdi",
    "nosql",
    "nosqli",
    "sensitive_data_exposure",
    "directory_listing",
}


def evidence_request_ok(req: Any) -> bool:
    """True when a request snapshot carries an actual HTTP request."""
    if not isinstance(req, dict):
        return False
    method = str(req.get("method") or "").strip().upper()
    url = str(req.get("url") or "").strip()
    if not method or not url:
        return False
    return url.startswith(("http://", "https://"))


def evidence_response_ok(resp: Any) -> bool:
    """True when a response snapshot carries an actual HTTP response."""
    if not isinstance(resp, dict):
        return False
    try:
        status = int(resp.get("status") or 0)
    except (TypeError, ValueError):
        status = 0
    return status > 0


def evidence_has_proof(ev: Any) -> bool:
    """True when an evidence entry has both a request and a response proof."""
    if not isinstance(ev, dict):
        return False
    if "request" in ev or "response" in ev:
        return evidence_request_ok(ev.get("request")) and evidence_response_ok(ev.get("response"))
    return evidence_request_ok(ev) and False


def canonical_category(category: Any, title: Any = "") -> str:
    """Normalize a finding/lead category into a stable root-cause bucket."""
    text = f"{category} {title}".lower().replace("-", "_").replace(" ", "_")
    raw_low = str(category or "").lower().replace("-", "_").replace(" ", "_")
    title_low = str(title or "").lower()
    if any(k in raw_low for k in ("directory_listing", "directory_index", "dir_listing")) or "directory listing" in title_low:
        return "directory_listing"
    if any(k in raw_low for k in ("sensitive_data_exposure", "sensitive_data", "credential_exposure", "data_exposure", "pii_exposure")):
        return "sensitive_data_exposure"
    if any(k in raw_low for k in ("information_disclosure", "info_disclosure", "error_disclosure", "error_based_information")):
        return "information_disclosure"
    if "disclosure" in text and "sql_injection" not in raw_low:
        return "information_disclosure"
    if any(k in raw_low for k in ("sql_injection", "sqli")) or "sql injection" in str(title or "").lower():
        return "sqli"
    if any(k in raw_low for k in ("ssti", "template_injection")):
        return "ssti"
    if any(k in raw_low for k in ("lfi", "path_traversal", "local_file")):
        return "lfi"
    if any(k in raw_low for k in ("command_injection", "cmdi", "rce")):
        return "command_injection"
    if any(k in raw_low for k in ("nosql", "nosqli")):
        return "nosql"
    return raw_low.strip("_") or "generic"


def finding_path_key(evidence_entries: Optional[List[Dict[str, Any]]], data: Optional[Dict[str, Any]]) -> str:
    """Return a host+path key identifying the endpoint of a finding."""
    for ev in evidence_entries or []:
        if isinstance(ev, dict):
            req = ev.get("request") if isinstance(ev.get("request"), dict) else {}
            url = str(req.get("url") or "")
            if url:
                try:
                    p = urlparse(url)
                    return f"{(p.hostname or '').lower()}{p.path or '/'}"
                except Exception:
                    pass
    d = data if isinstance(data, dict) else {}
    for key in ("url", "target", "url_template", "endpoint"):
        url = str(d.get(key) or "")
        if url:
            try:
                p = urlparse(url)
                return f"{(p.hostname or '').lower()}{p.path or '/'}"
            except Exception:
                pass
    return ""


def sanitize_request(req: Any) -> Dict[str, Any]:
    if not isinstance(req, dict):
        return {}
    out = {
        "method": str(req.get("method") or "GET").upper(),
        "url": _redact_text(req.get("url") or "", 2000),
        "headers": redact_headers(req.get("headers") or {}),
    }
    if req.get("body") is not None:
        out["body"] = _redact_text(req.get("body"), 4000)
    return out


def sanitize_response(resp: Any, body_limit: int = 1200) -> Dict[str, Any]:
    if not isinstance(resp, dict):
        return {}
    body = _redact_text(resp.get("body") or resp.get("body_snippet") or "")
    out = {
        "status": resp.get("status"),
        "headers": redact_headers(resp.get("headers") or {}),
        "length": resp.get("length"),
        "content_type": str(resp.get("content_type") or ""),
        "body_snippet": body[:body_limit],
    }
    if resp.get("error"):
        out["error"] = _redact_text(resp.get("error"), 400)
    return out


def _redact_deep(obj: Any) -> Any:
    if isinstance(obj, str):
        return _redact_text(obj, 4000)
    if isinstance(obj, list):
        return [_redact_deep(x) for x in obj[:30]]
    if isinstance(obj, dict):
        return {str(k): _redact_deep(v) for k, v in obj.items()}
    return obj


def normalize_retest_status(raw: Any) -> str:
    text = str(raw or "").strip().lower().replace("-", "_").replace(" ", "_")
    if text in ("still_reproducible", "still_repro", "reproducible", "confirmed", "open"):
        return RETEST_STILL_REPRODUCIBLE
    if text in ("fixed", "resolved", "patched", "not_reproducible", "gone"):
        return RETEST_FIXED
    return RETEST_CANNOT_CONFIRM


def build_poc(
    evidence_entries: Optional[List[Dict[str, Any]]],
    *,
    reproduce: Optional[Dict[str, Any]] = None,
    title: str = "",
    payload: str = "",
) -> Dict[str, Any]:
    """Build a copy-paste reproducible PoC from bound request/response evidence.

    Sensitive headers are redacted by the exporter; the PoC notes when the
    tester must supply credentials so no secret leaks into reports.
    """
    chosen: Optional[Dict[str, Any]] = None
    for ev in evidence_entries or []:
        if not isinstance(ev, dict):
            continue
        if evidence_request_ok(ev.get("request")) and evidence_response_ok(ev.get("response")):
            cand = {
                "request": ev.get("request") or {},
                "response": ev.get("response") or {},
                "purpose": str(ev.get("purpose") or "proof"),
                "evidence_id": ev.get("evidence_id") or "",
                "reproduce": ev.get("reproduce"),
            }
            if chosen is None or (
                cand["purpose"] in ("proof", "poe", "exploit")
                and chosen["purpose"] not in ("proof", "poe", "exploit")
            ):
                chosen = cand
    if chosen is None:
        return {"ready": False, "reason": "no complete request/response proof"}
    req = chosen["request"]
    resp = chosen["response"]
    safe_req = sanitize_request(req)
    method = str(safe_req.get("method") or "GET").upper()
    url = str(safe_req.get("url") or "")
    if not method or not url:
        return {"ready": False, "reason": "request proof missing method/url"}
    headers = safe_req.get("headers") if isinstance(safe_req.get("headers"), dict) else {}
    body = safe_req.get("body")
    redacted_headers = []
    request_headers_for_curl: List[str] = []
    raw_headers = req.get("headers") if isinstance(req.get("headers"), dict) else {}
    for k in headers:
        if str(headers.get(k)) == "***REDACTED***" or str(raw_headers.get(k)) != str(headers.get(k)):
            redacted_headers.append(str(k))
    curl_parts: List[str] = [f"curl -i -sS -X {shlex.quote(method)} {shlex.quote(url)}"]
    for k, v in headers.items():
        request_headers_for_curl.append(f"{k}: {v}")
        curl_parts.append(f"-H {shlex.quote(f'{k}: {v}')}")
    if body not in (None, ""):
        curl_parts.append(f"--data {shlex.quote(str(body))}")
    curl = " \\\n  ".join(curl_parts)
    parsed = urlparse(url)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    raw_request_lines = [f"{method} {path} HTTP/1.1", f"Host: {parsed.netloc or parsed.hostname or ''}"]
    raw_request_lines.extend(request_headers_for_curl)
    http_request = "\n".join(raw_request_lines)
    if body not in (None, ""):
        http_request += "\n\n" + str(body)
    markers: List[str] = []
    rep = dict(reproduce or {})
    if isinstance(chosen.get("reproduce"), dict):
        rep.update({k: v for k, v in chosen["reproduce"].items() if v is not None})
    for key in ("contains", "markers", "verify_contains"):
        val = rep.get(key)
        if isinstance(val, list):
            markers.extend(str(x) for x in val if x)
        elif isinstance(val, str) and val:
            markers.append(val)
    body_text = str(resp.get("body") or resp.get("body_snippet") or "")
    if not markers:
        m = FLAG_RE.search(body_text)
        if m:
            markers.append(m.group(0))
    markers = list(dict.fromkeys(m for m in markers if m and len(m) <= 400))[:8]
    status = resp.get("status")
    safe_resp = sanitize_response(resp, body_limit=400)
    snippet = str(safe_resp.get("body_snippet") or "")
    steps = [
        "Send the request below to the authorized target"
        + (" (supply your own session credentials where headers are marked ***REDACTED***)." if redacted_headers else "."),
        f"Confirm the response is HTTP {status}"
        + (f" and contains: {', '.join(markers)}." if markers else "."),
    ]
    if payload:
        steps.insert(1, f"Use payload: {str(payload)[:300]}")
    return {
        "ready": True,
        "method": method,
        "url": url,
        "headers": headers,
        "body": body,
        "curl": curl,
        "http_request": http_request,
        "response_status": status,
        "expected_status": status,
        "expected_markers": markers,
        "response_snippet": snippet,
        "steps": steps,
        "reproduce": rep,
        "redacted_headers": redacted_headers,
        "requires_credentials": bool(redacted_headers),
        "evidence_id": chosen.get("evidence_id") or "",
    }


# ---------------------------------------------------------------------------
# Finding validation, severity calibration and anomaly promotion
# ---------------------------------------------------------------------------
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
VERBOSE_ERROR_RE = re.compile(
    r"(?i)(traceback|(?<![a-z0-9_#-])stack\s+trace(?![a-z0-9_-])|exception|fatal error|syntax error|unclosed quotation|"
    r"sqlstate|ora-\d{5}|database error|query failed|internal server error|at\s+[A-Za-z0-9_.$]+\([^)]*:\d+\)|at\s+[^\s<]+:\d+(?::\d+)?)"
)


def _visible_error_text(text: Any) -> str:
    """Strip style/script blocks and HTML markup before error-signature checks."""
    raw = str(text or "")
    if not raw:
        return ""
    raw = re.sub(r"(?is)<(style|script|noscript)\b[^>]*>.*?</\1\s*>", " ", raw)
    if "<" in raw and ">" in raw and not raw.lstrip().startswith(("{", "[")):
        raw = re.sub(r"(?s)<[^>]+>", " ", raw)
        raw = html.unescape(raw)
    return raw


def _has_credential_value(text: str) -> bool:
    """True when text contains a concrete credential-like key/value pair (not a placeholder)."""
    low = str(text or "")
    pat = re.compile(
        r"(?i)[\"']?[A-Za-z0-9_-]*(?:password|passwd|secret|token|api[_-]?key|apikey)[\"']?"
        r"\s*[:=]\s*[\"']?([^\s\"',;}{]{4,})"
    )
    for m in pat.finditer(low):
        val = m.group(1)
        if val.lower() in ("true", "false", "null", "none", "redacted", "***redacted***", "******"):
            continue
        if "redacted" in val.lower() or set(val) <= {"*"}:
            continue
        if len(val) >= 6 or re.search(r"[0-9]", val):
            return True
    return False


def _rank_to_severity(rank: int) -> str:
    inv = {v: k for k, v in SEVERITY_RANK.items()}
    return inv.get(max(0, min(4, int(rank))), "info")


def _evidence_blob(evidence_entries: Optional[List[Dict[str, Any]]]) -> str:
    parts: List[str] = []
    for ev in evidence_entries or []:
        if not isinstance(ev, dict):
            continue
        req = ev.get("request") if isinstance(ev.get("request"), dict) else {}
        resp = ev.get("response") if isinstance(ev.get("response"), dict) else {}
        parts.append(str(req.get("url") or ""))
        parts.append(str(req.get("body") or ""))
        parts.append(json.dumps(req.get("headers") or {}, ensure_ascii=False))
        parts.append(str(resp.get("body") or resp.get("body_snippet") or ""))
        parts.append(json.dumps(resp.get("headers") or {}, ensure_ascii=False))
    return "\n".join(parts)


def _payload_in_request(payload: str, request: Dict[str, Any]) -> bool:
    if not payload:
        return True
    req = request if isinstance(request, dict) else {}
    hay_parts = [str(req.get("url") or ""), str(req.get("body") or "")]
    headers = req.get("headers") if isinstance(req.get("headers"), dict) else {}
    hay_parts.extend(str(v) for v in headers.values())
    hay = "\n".join(hay_parts)
    forms = {payload, unquote(payload), unquote_plus(payload)}
    try:
        from urllib.parse import quote

        forms.update({quote(payload, safe=""), quote(payload, safe="")})
    except Exception:
        pass
    # JSON-escaped form.
    forms.add(json.dumps(payload)[1:-1])
    for form in forms:
        if form and form in hay:
            return True
    # Distinctive substring (>=4 chars) also counts as the payload reaching
    # the request (e.g. payload truncated/extra context in URL encoding).
    decoded_hay = unquote_plus(unquote(hay))
    for form in list(forms) + [payload]:
        if len(form) >= 4:
            for i in range(0, max(0, len(form) - 3)):
                chunk = form[i:i + 4]
                if chunk.strip() and chunk in hay or chunk in decoded_hay:
                    return True
    return False


def _narrative_claims(finding: Dict[str, Any]) -> Tuple[List[int], List[int]]:
    text = " ".join(
        str(finding.get(k) or "")
        for k in ("summary", "evidence", "description", "evidence_text", "title")
    )
    statuses = [int(m) for m in re.findall(r"(?i)\bHTTP\s+(\d{3})\b", text)]
    lengths = [int(m) for m in re.findall(r"(\d{2,7})\s*(?:B|bytes)\b", text)]
    return statuses, lengths


def calibrate_severity(finding: Dict[str, Any], evidence_entries: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Derive severity from demonstrated consequence in bound evidence."""
    evidence = evidence_entries
    if evidence is None:
        evidence = []
        for ref in finding.get("evidence_refs") or []:
            if isinstance(ref, dict):
                evidence.append({"request": ref.get("request") or {}, "response": ref.get("response") or {}})
    blob = (_evidence_blob(evidence) + "\n" + str(finding.get("evidence") or "") + "\n" + str(finding.get("summary") or "")).lower()
    original = str(finding.get("severity") or "info").lower().strip()
    if original not in SEVERITY_RANK:
        original = "info"
    cat = canonical_category(finding.get("category"), finding.get("title"))
    title = str(finding.get("title") or "").lower()
    data = finding.get("data") if isinstance(finding.get("data"), dict) else {}
    reproduced = finding.get("reproduce") if isinstance(finding.get("reproduce"), dict) else {}
    marker_text = " ".join(str(m) for m in (reproduced.get("contains") or reproduced.get("markers") or []) if m).lower()
    signal_text = " ".join(str(s) for s in (data.get("signals") or [])).lower()
    combined = " ".join([blob, marker_text, signal_text])
    visible_combined = _visible_error_text(combined)
    has_flag = bool(FLAG_RE.search(combined))
    has_private_key = "private key" in combined or "begin private" in combined
    has_credentials = _has_credential_value(combined) or any(
        tok in signal_text
        for tok in ("sensitive_credential_material", "private_key_material", "secret")
    )
    has_cmd_output = bool(re.search(r"uid=\d+\([^)]+\)", combined)) or "possible_command_injection_uid" in combined
    has_file_content = "root:x:0:0:" in combined or "possible_lfi_file_content" in combined
    has_template_eval = "possible_template_math_eval" in combined or bool(re.search(r"(?i)(evaluated|template math|\b49\b)", combined))
    has_verbose_error = bool(VERBOSE_ERROR_RE.search(visible_combined))
    has_sql_error = bool(re.search(r"(?i)(sql error|syntax error|sqlstate|unclosed quotation|query failed)", combined))

    calibrated = original
    basis = "claimed severity supported by evidence"
    if cat in ("command_injection", "cmdi", "rce"):
        calibrated = "critical" if (has_cmd_output or has_flag or has_credentials) else ("high" if has_verbose_error or "timing" in combined else "medium")
        basis = "command execution output/flag" if calibrated == "critical" else "command injection evidence"
    elif cat in ("sqli", "nosql", "nosqli"):
        if has_flag or has_private_key or has_credentials:
            calibrated = "critical"
            basis = "data/credential/flag disclosure demonstrated"
        elif has_sql_error or "sql error" in combined or "union" in combined or "boolean" in combined or "time-based" in combined or "timing" in combined:
            calibrated = "high"
            basis = "database error/injection evidence demonstrated"
        else:
            calibrated = "medium"
            basis = "input affects response without demonstrated data extraction"
    elif cat in ("ssti",):
        calibrated = "critical" if (has_flag or has_credentials) else ("high" if has_template_eval else "medium")
        basis = "template evaluation demonstrated" if calibrated == "high" else "template reflection/response delta"
    elif cat in ("lfi", "path_traversal"):
        calibrated = "critical" if (has_private_key or has_credentials or has_flag) else ("high" if has_file_content else "medium")
        basis = "file content read demonstrated" if calibrated == "high" else "traversal response delta"
    elif cat in ("xss", "cross_site_scripting"):
        if has_flag or has_credentials:
            calibrated = "high"
            basis = "sensitive data accessible via script context"
        elif re.search(r"<script|onerror=|onload=|possible_unescaped_xss|<svg", combined):
            calibrated = "medium"
            basis = "raw script-capable reflection observed; no browser execution/admin consequence proven"
        else:
            calibrated = "low"
            basis = "encoded/plain reflection only; no script context demonstrated"
    elif cat in ("information_disclosure", "info_disclosure", "error_disclosure"):
        if has_private_key or has_credentials or has_flag:
            calibrated = "high"
            basis = "sensitive credential/key disclosure demonstrated"
        elif has_verbose_error or has_sql_error:
            calibrated = "medium"
            basis = "verbose error/stack disclosure demonstrated"
        else:
            calibrated = "low"
            basis = "minor information disclosure"
    elif cat in ("sensitive_data_exposure",):
        if has_private_key or has_credentials or has_flag:
            calibrated = "high"
            basis = "exposed credential/PII material demonstrated in response"
        else:
            calibrated = "medium"
            basis = "sensitive data exposure signal without confirmed secret value"
    elif cat in ("authentication_bypass", "auth_bypass"):
        if has_credentials or has_flag or "admin" in title or "privileged" in combined:
            calibrated = "critical" if ("admin" in title or "privileged" in combined or has_flag) else "high"
            basis = "authentication bypass with session/credential/privileged access demonstrated"
        else:
            calibrated = "high"
            basis = "denied baseline request succeeded with session issuance"
    elif cat in ("directory_listing",):
        calibrated = "medium"
        basis = "directory index/listing exposed in response"
    elif cat in ("open_redirect",):
        calibrated = "medium" if ("possible_open_redirect_location" in combined or "location" in combined) else "low"
        basis = "redirect location control demonstrated" if calibrated == "medium" else "redirect hint only"
    elif cat in ("crlf", "header_injection"):
        calibrated = "medium" if "possible_crlf_header_injection" in combined or "x-probe" in combined else "low"
        basis = "response header injection demonstrated" if calibrated == "medium" else "header injection hint"
    elif cat in ("ssrf",):
        calibrated = "high" if ("metadata" in combined or "possible_ssrf_metadata_response" in combined or "oob" in combined) else "medium"
        basis = "SSRF metadata/OOB evidence demonstrated" if calibrated == "high" else "SSRF supporting signal"
    elif cat in ("bola", "idor", "broken_access_control", "access_control", "authz"):
        if has_flag or "admin" in title or "privilege" in title:
            calibrated = "critical"
            basis = "privileged/admin cross-identity impact demonstrated"
        elif re.search(r"(?i)(similarity|matching content|secondary|anonymous).{0,80}(access|read|match)", combined) or "cross-user" in combined:
            calibrated = "high"
            basis = "cross-identity access demonstrated"
        else:
            calibrated = "medium"
            basis = "authorization differential without proven data access"
    else:
        if has_flag or has_private_key or has_cmd_output:
            calibrated = "high"
            basis = "high-impact evidence observed"
        elif has_verbose_error:
            calibrated = "medium"
            basis = "verbose error/anomaly observed"
        else:
            calibrated = "low"
            basis = "response anomaly only"
    # Never keep claim above demonstrated calibration; preserve claimed value.
    if SEVERITY_RANK[original] > SEVERITY_RANK[calibrated]:
        severity = calibrated
    elif SEVERITY_RANK[original] < SEVERITY_RANK[calibrated]:
        severity = calibrated
    else:
        severity = original
    return {
        "severity": severity,
        "severity_original": original,
        "severity_basis": basis,
        "severity_adjusted": severity != original,
    }


def validate_finding_fields(
    finding: Dict[str, Any],
    evidence_entries: Optional[List[Dict[str, Any]]] = None,
    *,
    verify_markers: bool = True,
) -> Dict[str, Any]:
    """Cross-field validation: narrative, PoC, payload, severity vs bound evidence."""
    f = finding if isinstance(finding, dict) else {}
    errors: List[str] = []
    warnings: List[str] = []
    entries = [
        ev for ev in (evidence_entries or [])
        if isinstance(ev, dict)
        and ev.get("request")
        and ev.get("response")
    ]
    if not entries:
        errors.append("missing_request_response_proof")
    title = str(f.get("title") or "").strip()
    if not title:
        errors.append("missing_title")
    severity = str(f.get("severity") or "info").lower()
    if severity not in SEVERITY_RANK:
        warnings.append("invalid_severity_normalized")
    payload = str(f.get("payload") or "")
    if payload and entries:
        requests = [
            (ev.get("request") or {}) if isinstance(ev.get("request"), dict) else {}
            for ev in entries
        ]
        if not any(_payload_in_request(payload, req) for req in requests):
            errors.append("payload_evidence_mismatch")
    # Reproduce markers, if claimed, must be present in at least one bound response.
    reproduce = f.get("reproduce") if isinstance(f.get("reproduce"), dict) else {}
    markers = []
    for key in ("contains", "markers", "verify_contains"):
        val = reproduce.get(key)
        if isinstance(val, list):
            markers.extend(str(x) for x in val if x)
        elif isinstance(val, str) and val:
            markers.append(val)
    responses = [str((ev.get("response") or {}).get("body") or (ev.get("response") or {}).get("body_snippet") or "") for ev in entries]
    if verify_markers:
        for marker in markers[:8]:
            if len(marker) >= 3 and responses and not any(marker in body for body in responses):
                errors.append("reproduce_marker_not_in_bound_response")
                break
    # Narrative status/length claims must not contradict every bound response.
    statuses, lengths = _narrative_claims(f)
    resp_statuses = [int((ev.get("response") or {}).get("status") or 0) for ev in entries]
    resp_lengths = [int((ev.get("response") or {}).get("length") or len(str((ev.get("response") or {}).get("body") or ""))) for ev in entries]
    if statuses and resp_statuses and not any(st in resp_statuses for st in statuses):
        errors.append("narrative_evidence_status_mismatch")
    if lengths and resp_lengths:
        if not any(
            any(abs(ln - rl) <= max(64, int(0.05 * max(1, rl))) for rl in resp_lengths)
            for ln in lengths
        ):
            if len(lengths) >= 2 or max(lengths) > 1000:
                warnings.append("narrative_evidence_length_mismatch")
    # PoC consistency with bound evidence.
    poc = f.get("poc") if isinstance(f.get("poc"), dict) else {}
    if poc:
        if poc.get("url") and entries:
            reqs = [str((ev.get("request") or {}).get("url") or "") for ev in entries]
            if reqs and not any(str(poc.get("url")) == r or str(poc.get("url")) in r or r in str(poc.get("url")) for r in reqs):
                errors.append("poc_evidence_url_mismatch")
        if poc.get("method") and entries:
            methods = [str((ev.get("request") or {}).get("method") or "GET").upper() for ev in entries]
            if methods and str(poc.get("method")).upper() not in methods:
                errors.append("poc_evidence_method_mismatch")
        if poc.get("expected_status") and resp_statuses:
            try:
                if int(poc.get("expected_status")) not in resp_statuses:
                    errors.append("poc_evidence_status_mismatch")
            except Exception:
                warnings.append("poc_expected_status_invalid")
    cal = calibrate_severity(f, entries)
    if cal["severity_adjusted"]:
        warnings.append(f"severity_calibrated:{cal['severity_original']}->{cal['severity']}")
    return {
        "ok": not errors,
        "errors": errors,
        "warnings": warnings,
        "calibration": cal,
    }


def promote_anomaly_finding(hit: Dict[str, Any], target_label: str = "") -> Optional[Dict[str, Any]]:
    """Promote a high-signal observed anomaly or verbose error to a finding candidate."""
    if not isinstance(hit, dict) or hit.get("baseline_like"):
        return None
    payload = str(hit.get("payload") or "")
    body = str(hit.get("body_snippet") or "")
    signals = [str(s) for s in (hit.get("signals") or [])]
    signals_text = " ".join(signals)
    status = hit.get("status")
    length = hit.get("length")
    snippet = body[:220]
    evidence = f"HTTP {status}, {length}B; payload={payload[:160]!r}; snippet={snippet!r}"

    def cand(category: str, title: str, severity: str, confidence: float, recommendation: str) -> Dict[str, Any]:
        return {
            "title": title,
            "severity": severity,
            "confidence": confidence,
            "category": category,
            "payload": payload[:500],
            "evidence": evidence[:1000],
            "recommendation": recommendation,
            "owasp_refs": [],
            "deterministic": True,
            "anomaly_promoted": True,
            "signals": signals,
        }

    if "possible_unescaped_xss_reflection" in signals:
        return cand(
            "xss",
            f"Unescaped input reflection in response for {target_label or 'target parameter'}",
            "medium",
            0.86,
            "Apply context-aware output encoding and a restrictive Content-Security-Policy.",
        )
    if "possible_open_redirect_location" in signals:
        return cand(
            "open_redirect",
            f"Open redirect via Location header for {target_label or 'target parameter'}",
            "medium",
            0.86,
            "Allowlist redirect destinations and reject external/protocol-relative URLs.",
        )
    if "possible_crlf_header_injection" in signals:
        return cand(
            "crlf",
            f"HTTP header injection/response splitting for {target_label or 'target parameter'}",
            "medium",
            0.85,
            "Strip CR/LF from header-bound input and validate against an allowlist.",
        )
    if "possible_ssrf_metadata_response" in signals:
        return cand(
            "ssrf",
            f"SSRF metadata response observed for {target_label or 'target parameter'}",
            "high",
            0.9,
            "Allowlist outbound destinations and block metadata/link-local ranges.",
        )
    judge = hit.get("judge") if isinstance(hit.get("judge"), dict) else {}
    judge_signals = " ".join(str(s) for s in (hit.get("judge", {}).get("signals") or [])) if isinstance(hit.get("judge"), dict) else ""
    # Generic verbose-error/stack-trace promotion requires evidence that the
    # error signature is NEW relative to the baseline.  A page whose baseline
    # already contains an error/stack trace (or CSS named #stacktrace) must not
    # be promoted as payload-induced disclosure.
    new_error_signal = "error:" in judge_signals
    status_error_transition = (
        status in (500, 502, 503, 504) and hit.get("baseline_status") not in (500, 502, 503, 504)
    )
    if (new_error_signal or status_error_transition) and VERBOSE_ERROR_RE.search(_visible_error_text(body)):
        return cand(
            "information_disclosure",
            f"Verbose error/stack trace disclosure for {target_label or 'target parameter'}",
            "medium",
            0.84,
            "Return generic error responses and log detailed errors server-side.",
        )
    if "error:verbose_error" in judge_signals or "error:stack_trace" in judge_signals:
        return cand(
            "information_disclosure",
            f"Verbose error/stack trace disclosure for {target_label or 'target parameter'}",
            "medium",
            0.82,
            "Return generic error responses and log detailed errors server-side.",
        )
    return None


def validate_report_snapshot(report: Dict[str, Any]) -> Dict[str, Any]:
    """Reconcile counts, evidence, todos, chains, capabilities and telemetry.

    Returns a normalized copy plus ``snapshot_validation`` metadata so the
    exported report is internally consistent and self-validating.
    """
    out = copy.deepcopy(report or {})
    errors: List[str] = []
    warnings: List[str] = []
    findings = list(out.get("findings") or [])
    leads = list(out.get("leads") or [])
    verified = [f for f in findings if isinstance(f, dict) and f.get("verified")]
    poe = [f for f in findings if isinstance(f, dict) and f.get("poe")]
    # Finding counts reconciled from the single snapshot.
    counts = out.get("counts") if isinstance(out.get("counts"), dict) else {}
    counts.update(
        {
            "findings": len(findings),
            "verified_findings": len(verified),
            "poe_findings": len(poe),
            "candidate_findings": max(0, len(findings) - len(verified)),
            "leads": len(leads),
        }
    )
    out["counts"] = counts
    if "leads_count" in out:
        out["leads_count"] = len(leads)
    # Evidence / PoC validation per finding (no invalid accepted finding).
    for f in findings:
        if not isinstance(f, dict):
            continue
        refs = f.get("evidence_refs") or []
        if f.get("verified") and not any(
            isinstance(r, dict)
            and evidence_request_ok(r.get("request"))
            and evidence_response_ok(r.get("response"))
            for r in refs
        ):
            errors.append(f"verified finding {f.get('id')} missing bound request/response evidence")
        if f.get("verified") and not (isinstance(f.get("poc"), dict) and f.get("poc", {}).get("ready")):
            errors.append(f"verified finding {f.get('id')} missing reproducible PoC")
        if refs:
            check = validate_finding_fields(f, refs, verify_markers=False)
            if not check.get("ok"):
                errors.append(
                    f"finding {f.get('id')} cross-field validation failed: "
                    + ",".join(check.get("errors") or [])
                )
    # Workflow counts mirror snapshot.
    wf = out.get("findings_workflow") if isinstance(out.get("findings_workflow"), dict) else {}
    if wf:
        wf_counts = wf.get("counts") if isinstance(wf.get("counts"), dict) else {}
        wf_counts.update(
            {
                "total": len(findings),
                "verified": len(verified),
                "poe": len(poe),
                "leads": len(leads),
                "with_evidence": sum(1 for f in findings if isinstance(f, dict) and f.get("evidence_refs")),
            }
        )
        wf["counts"] = wf_counts
        wf["evidence_bound_findings"] = sum(1 for f in findings if isinstance(f, dict) and f.get("evidence_refs"))
        out["findings_workflow"] = wf
    # Todos: eliminate stale in-progress state from final snapshot.
    agent_graph = out.get("agent_graph") if isinstance(out.get("agent_graph"), dict) else {}
    todos = agent_graph.get("todos")
    if isinstance(todos, list):
        for todo in todos:
            if isinstance(todo, dict) and str(todo.get("status") or "").lower() in ("in_progress", "doing", "active"):
                todo["status"] = "pending"
                note = str(todo.get("note") or "")
                if "deferred" not in note:
                    todo["note"] = (note + " (deferred at snapshot)").strip()[:300]
                warnings.append("in_progress_todo_deferred")
        agent_graph["todos"] = todos
        out["agent_graph"] = agent_graph
    if isinstance(out.get("todos"), list):
        for todo in out["todos"]:
            if isinstance(todo, dict) and str(todo.get("status") or "").lower() in ("in_progress", "doing", "active"):
                todo["status"] = "pending"
                warnings.append("in_progress_todo_deferred")
    # Executed intents must appear in the intent/round table.
    rounds = out.get("rounds") if isinstance(out.get("rounds"), list) else []
    intents = out.get("intents") if isinstance(out.get("intents"), dict) else {}
    terminal_status = str(out.get("status") or out.get("task_status") or "").lower()
    running_intents = int(intents.get("intents_running") or 0)
    if terminal_status in ("done", "interrupted", "timeout", "blocked", "failed") and running_intents > 0:
        errors.append(f"terminal task snapshot has {running_intents} running intent(s)")
    executed = int(intents.get("intents_completed") or 0) + int(intents.get("intents_failed") or 0)
    rounds_executed = sum(1 for r in rounds if isinstance(r, dict) and r.get("status") in ("completed", "failed"))
    if executed and rounds_executed < executed:
        errors.append(f"executed intents omitted from rounds table ({rounds_executed}/{executed})")
    report_errors = out.get("errors") if isinstance(out.get("errors"), list) else []
    crash_count = sum(1 for e in report_errors if "worker" in str(e).lower() and "crashed" in str(e).lower())
    if crash_count:
        errors.append(f"{crash_count} worker crash error(s) recorded in terminal snapshot")
    # Chain labels: graph-derived mapped depth is never verified multi-endpoint chains.
    chain_metrics = out.get("chain_metrics") if isinstance(out.get("chain_metrics"), dict) else {}
    confirmed_chains = chain_metrics.get("confirmed_chains")
    verified_chain_count = len(confirmed_chains) if isinstance(confirmed_chains, list) else int(chain_metrics.get("multi_endpoint_chains") or 0)
    chaining = out.get("chaining") if isinstance(out.get("chaining"), dict) else {}
    if chaining:
        chaining["multi_endpoint_chains"] = verified_chain_count
        chaining["mapped_chain_depth"] = int(chain_metrics.get("mapped_chain_depth") or chaining.get("mapped_chain_depth") or 0)
        chaining["graph_derived_chain_depth"] = chaining["mapped_chain_depth"]
        out["chaining"] = chaining
    mapping = out.get("mapping") if isinstance(out.get("mapping"), dict) else None
    if mapping is not None:
        mapping["multi_endpoint_chains"] = verified_chain_count
    # Telemetry token accounting = input + output + reasoning; raw vs adjusted.
    telemetry = out.get("telemetry") if isinstance(out.get("telemetry"), dict) else {}
    brain_usage = out.get("brain_usage") if isinstance(out.get("brain_usage"), dict) else {}
    in_tok = int(telemetry.get("input_tokens") or brain_usage.get("input_tokens") or 0)
    out_tok = int(telemetry.get("output_tokens") or brain_usage.get("output_tokens") or 0)
    rea_tok = int(telemetry.get("reasoning_tokens") or brain_usage.get("reasoning_tokens") or 0)
    total_tokens = in_tok + out_tok + rea_tok
    if isinstance(telemetry, dict) and (telemetry or brain_usage):
        telemetry["input_tokens"] = in_tok
        telemetry["output_tokens"] = out_tok
        telemetry["reasoning_tokens"] = rea_tok
        telemetry["total_tokens"] = total_tokens
        telemetry["raw_total_tokens"] = total_tokens
        telemetry["adjusted_total_tokens"] = total_tokens
        telemetry["token_accounting"] = "input+output+reasoning"
        if rounds:
            round_payloads = sum(int(r.get("payloads_tested") or 0) for r in rounds if isinstance(r, dict))
            telemetry["total_payloads_tested"] = max(
                round_payloads, int(telemetry.get("total_payloads_tested") or 0)
            )
            telemetry["raw_payloads_tested"] = telemetry["total_payloads_tested"]
        telemetry["tokens_per_finding"] = round(total_tokens / len(findings), 1) if findings else None
        wl = out.get("workflow_ledger") if isinstance(out.get("workflow_ledger"), dict) else {}
        if wl:
            telemetry["workflow_steps_total"] = int(wl.get("steps_total") or 0)
            telemetry["workflow_steps_judged"] = int(wl.get("steps_judged") or 0)
            telemetry["workflow_steps_skipped"] = int(wl.get("steps_skipped") or 0)
            telemetry["workflow_jumps"] = int(wl.get("jumps") or 0)
        out["telemetry"] = telemetry
    if brain_usage:
        brain_usage["total_tokens"] = total_tokens
        brain_usage["raw_total_tokens"] = total_tokens
        out["brain_usage"] = brain_usage
    # Capability flags reconciled with actual snapshot evidence.
    coverage = out.get("coverage") if isinstance(out.get("coverage"), dict) else {}
    caps = coverage.get("capabilities") if isinstance(coverage.get("capabilities"), dict) else None
    if caps is not None:
        caps["findings_workflow_evidence_binding"] = bool(findings) and all(
            bool(f.get("evidence_refs")) for f in findings if isinstance(f, dict)
        )
        caps["reproducible_poc_per_finding"] = bool(findings) and all(
            bool((f.get("poc") or {}).get("ready")) for f in findings if isinstance(f, dict)
        )
        caps["adaptive_chaining"] = verified_chain_count > 0
        coverage["capabilities"] = caps
        out["coverage"] = coverage
    out["snapshot_validation"] = {
        "ok": not errors,
        "errors": errors,
        "warnings": list(dict.fromkeys(warnings)),
        "validated_at": utcnow(),
        "single_snapshot": True,
    }
    return out


class FindingsStore:
    """Per-task findings with bound request/response evidence and retest history."""

    def __init__(
        self,
        task_dir: str,
        task_id: str = "",
        autosave: bool = True,
        vault: Optional[Any] = None,
    ) -> None:
        self.task_dir = os.path.abspath(task_dir)
        self.task_id = str(task_id or "")
        self.autosave = autosave
        self.vault = vault
        self.path = os.path.join(self.task_dir, "findings", "findings_workflow.json")
        self.leads_path = os.path.join(self.task_dir, "findings", "leads.json")
        self._lock = threading.RLock()
        self.findings: Dict[str, Dict[str, Any]] = {}
        self.leads: Dict[str, Dict[str, Any]] = {}
        self._finding_counter = 0
        self._evidence_counter = 0
        self._lead_counter = 0
        self._load()
        os.makedirs(os.path.dirname(self.path), exist_ok=True)

    def _load(self) -> None:
        if not os.path.exists(self.path):
            return
        try:
            raw = json.load(open(self.path, "r", encoding="utf-8"))
        except Exception:
            return
        if not isinstance(raw, dict):
            return
        findings = raw.get("findings")
        if isinstance(findings, dict):
            self.findings = findings
        elif isinstance(findings, list):
            self.findings = {str(f.get("id")): f for f in findings if isinstance(f, dict)}
        leads = raw.get("leads")
        if isinstance(leads, dict):
            self.leads = leads
        elif isinstance(leads, list):
            self.leads = {str(l.get("id")): l for l in leads if isinstance(l, dict)}
        self._finding_counter = int(raw.get("finding_counter") or 0)
        self._evidence_counter = int(raw.get("evidence_counter") or 0)
        self._lead_counter = int(raw.get("lead_counter") or 0)
        if self.findings and not self._finding_counter:
            self._finding_counter = max(
                [int(str(f.get("id", "f0")).lstrip("f") or 0) for f in self.findings.values()] or [0]
            )
        if self.leads and not self._lead_counter:
            self._lead_counter = max(
                [int(str(l.get("id", "l0")).lstrip("l") or 0) for l in self.leads.values()] or [0]
            )

    def to_dict(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "schema_version": 1,
                "kind": "zipia_findings_workflow",
                "task_id": self.task_id,
                "generated_at": utcnow(),
                "finding_counter": self._finding_counter,
                "evidence_counter": self._evidence_counter,
                "lead_counter": self._lead_counter,
                "findings": copy.deepcopy(list(self.findings.values())),
                "leads": copy.deepcopy(list(self.leads.values())),
            }

    def save(self) -> None:
        with self._lock:
            if self.autosave:
                atomic_write_json(self.path, self.to_dict(), mode=0o600)

    def _new_finding_id(self) -> str:
        self._finding_counter += 1
        return f"f{self._finding_counter}"

    def _new_evidence_id(self) -> str:
        self._evidence_counter += 1
        return f"ev{self._evidence_counter}"

    def set_vault(self, vault: Any) -> None:
        self.vault = vault

    def _vault_store_finding(self, finding: Dict[str, Any]) -> None:
        """Post-PoC-bind vault hook; never fails or rolls back the finding."""
        vault = getattr(self, "vault", None)
        if vault is None or not isinstance(finding, dict):
            return
        try:
            vault.store_finding(finding)
        except Exception:
            # FindingsStore is the source of truth: a vault failure is
            # non-fatal and never corrupts the accepted finding.
            pass

    def _vault_record_outcome(self, finding_id: str, status: str, note: str = "") -> None:
        vault = getattr(self, "vault", None)
        if vault is None:
            return
        try:
            vault.record_outcome(finding_id, status, note=note)
        except Exception:
            pass

    def path_key(self, evidence_entries: Optional[List[Dict[str, Any]]], data: Optional[Dict[str, Any]]) -> str:
        """Public endpoint-key helper used by graph-level dedup."""
        return self._finding_path_key(evidence_entries, data)

    def _finding_path_key(self, evidence_entries: Optional[List[Dict[str, Any]]], data: Optional[Dict[str, Any]]) -> str:
        return finding_path_key(evidence_entries, data)

    def find_duplicate(
        self,
        *,
        title: str,
        category: str,
        evidence_entries: Optional[List[Dict[str, Any]]] = None,
        data: Optional[Dict[str, Any]] = None,
        dedupe_into: Optional[str] = None,
    ) -> Optional[str]:
        """Return an existing finding id for the same root cause/endpoint.

        ``dedupe_into`` is an optional hint coming from exploration-graph
        ``derived_from`` / ``proves`` edges: when the graph already knows this
        direction belongs to an accepted finding, merge there even if the
        planner reworded the title.
        """
        if dedupe_into and str(dedupe_into) in self.findings:
            return str(dedupe_into)
        cat = canonical_category(category, title)
        title_key = re.sub(r"\W+", " ", str(title or "").lower()).strip()
        path_key = self._finding_path_key(evidence_entries, data)
        for f in self.findings.values():
            fcat = canonical_category(f.get("category"), f.get("title"))
            f_title = re.sub(r"\W+", " ", str(f.get("title") or "").lower()).strip()
            f_path = self._finding_path_key(f.get("evidence_refs") or [], f.get("data") or {})
            if cat == fcat and title_key and f_title == title_key and (not path_key or not f_path or path_key == f_path):
                return str(f.get("id"))
            # Same canonical root-cause class on the same endpoint path is a
            # duplicate finding, regardless of reworded title or payload variant;
            # the differing payloads/evidence become occurrences.
            if (
                cat == fcat
                and cat not in ("", "generic")
                and path_key
                and f_path
                and path_key == f_path
            ):
                return str(f.get("id"))
        return None

    def _new_lead_id(self) -> str:
        self._lead_counter += 1
        return f"l{self._lead_counter}"

    def is_lead(self, item_id: Optional[str]) -> bool:
        return bool(item_id) and str(item_id) in self.leads

    def _record_lead(
        self,
        *,
        title: str,
        severity: str,
        category: str,
        summary: str,
        payload: str,
        evidence: str,
        recommendation: str,
        confidence: float,
        intent_id: str,
        asset_ids: Optional[List[str]],
        data: Optional[Dict[str, Any]],
        evidence_entries: Optional[List[Dict[str, Any]]],
        reason: str,
    ) -> str:
        """Store an unproven model claim as a deduplicated lead (not a finding)."""
        cat = canonical_category(category, title)
        title_key = re.sub(r"\W+", " ", str(title or "").lower()).strip()
        path_key = self._finding_path_key(evidence_entries, data)
        duplicate_id = None
        for lid, lead in self.leads.items():
            lcat = canonical_category(lead.get("category"), lead.get("title"))
            l_title = re.sub(r"\W+", " ", str(lead.get("title") or "").lower()).strip()
            l_path = str(lead.get("path_key") or "")
            if lcat == cat and l_title == title_key and (not path_key or not l_path or path_key == l_path):
                duplicate_id = str(lid)
                break
            if lcat == cat and path_key and l_path and path_key == l_path:
                duplicate_id = str(lid)
                break
        if duplicate_id and duplicate_id in self.leads:
            lead = self.leads[duplicate_id]
            lead.setdefault("occurrences", []).append(
                {
                    "payload": str(payload or "")[:500],
                    "title": str(title or "")[:300],
                    "intent_id": intent_id or "",
                    "reason": reason,
                    "at": utcnow(),
                }
            )
            lead["claim_count"] = int(lead.get("claim_count") or 1) + 1
            lead["updated_at"] = utcnow()
            self._touch(lead)
            self.save()
            return duplicate_id
        lid = self._new_lead_id()
        now = utcnow()
        lead = {
            "id": lid,
            "task_id": self.task_id,
            "title": str(title or "Untitled claim")[:300],
            "severity": str(severity or "info").lower(),
            "category": str(category or "generic")[:100],
            "canonical_category": cat,
            "summary": _redact_text(summary, 2000),
            "payload": str(payload or "")[:1000],
            "evidence": _redact_text(evidence, 4000),
            "recommendation": _redact_text(recommendation, 1000),
            "confidence": max(0.0, min(1.0, float(confidence or 0.0))),
            "intent_id": intent_id or "",
            "asset_ids": list(asset_ids or []),
            "path_key": path_key,
            "status": "lead",
            "reason": reason,
            "verified": False,
            "poe": False,
            "evidence_refs": [],
            "claim_count": 1,
            "occurrences": [],
            "data": copy.deepcopy(data or {}),
            "created_at": now,
            "updated_at": now,
        }
        self.leads[lid] = lead
        self._touch(lead)
        return lid

    def set_exploration_node(self, finding_id: str, node_id: str) -> None:
        with self._lock:
            f = self.findings.get(finding_id)
            if f is not None and node_id and not f.get("exploration_node_id"):
                f["exploration_node_id"] = node_id
                self._touch(f)
                self.save()

    def add_finding(
        self,
        *,
        title: str,
        severity: str = "info",
        category: str = "generic",
        summary: str = "",
        payload: str = "",
        evidence: str = "",
        recommendation: str = "",
        confidence: float = 0.5,
        owasp_refs: Optional[List[str]] = None,
        asset_ids: Optional[List[str]] = None,
        exploration_node_id: str = "",
        intent_id: str = "",
        verified: bool = False,
        poe: bool = False,
        reproduce: Optional[Dict[str, Any]] = None,
        data: Optional[Dict[str, Any]] = None,
        evidence_entries: Optional[List[Dict[str, Any]]] = None,
        dedupe_into: Optional[str] = None,
    ) -> str:
        """Accept an evidence-gated finding, or route an unproven claim to leads.

        Returns a finding id (``fN``) when at least one complete request+response
        proof snapshot is present and marked verified.  Otherwise the claim is
        stored under ``leads`` and a lead id (``lN``) is returned; leads are not
        counted as findings.
        """
        with self._lock:
            proof_entries: List[Dict[str, Any]] = []
            incomplete = 0
            unverified_proof = 0
            for ev in evidence_entries or []:
                if not isinstance(ev, dict):
                    incomplete += 1
                    continue
                req = ev.get("request") if isinstance(ev.get("request"), dict) else {}
                resp = ev.get("response") if isinstance(ev.get("response"), dict) else {}
                if not (evidence_request_ok(req) and evidence_response_ok(resp)):
                    incomplete += 1
                    continue
                entry_verified = bool(ev.get("verified", verified))
                if not entry_verified:
                    unverified_proof += 1
                    continue
                proof_entries.append(
                    {
                        "request": req,
                        "response": resp,
                        "purpose": ev.get("purpose") or "proof",
                        "verified": True,
                        "note": ev.get("note") or "",
                        "reproduce": ev.get("reproduce"),
                    }
                )
            if not proof_entries:
                reason = "unverified_evidence" if unverified_proof else "missing_request_response_proof"
                return self._record_lead(
                    title=title,
                    severity=severity,
                    category=category,
                    summary=summary,
                    payload=payload,
                    evidence=evidence,
                    recommendation=recommendation,
                    confidence=confidence,
                    intent_id=intent_id,
                    asset_ids=list(asset_ids or []),
                    data=data,
                    evidence_entries=evidence_entries,
                    reason=reason,
                )
            candidate_for_validation = {
                "title": title,
                "severity": severity,
                "category": category,
                "summary": summary,
                "payload": payload,
                "evidence": evidence,
                "reproduce": copy.deepcopy(reproduce or {}),
                "poc": copy.deepcopy(data.get("poc") if isinstance(data, dict) else {}),
                "data": copy.deepcopy(data or {}),
            }
            validation = validate_finding_fields(candidate_for_validation, proof_entries)
            if not validation.get("ok"):
                reason = (validation.get("errors") or ["evidence_validation_failed"])[0]
                return self._record_lead(
                    title=title,
                    severity=severity,
                    category=category,
                    summary=summary,
                    payload=payload,
                    evidence=evidence,
                    recommendation=recommendation,
                    confidence=confidence,
                    intent_id=intent_id,
                    asset_ids=list(asset_ids or []),
                    data=data,
                    evidence_entries=evidence_entries,
                    reason=reason,
                )
            calibration = validation.get("calibration") or {}
            calibrated_severity = str(calibration.get("severity") or severity or "info").lower()
            duplicate_id = self.find_duplicate(
                title=title,
                category=category,
                evidence_entries=proof_entries,
                data=data,
                dedupe_into=dedupe_into,
            )
            if duplicate_id:
                existing = self.findings.get(duplicate_id)
                if existing is not None:
                    existing.setdefault("occurrences", []).append(
                        {
                            "payload": str(payload or "")[:500],
                            "title": str(title or "")[:300],
                            "intent_id": intent_id or "",
                            "evidence": _redact_text(evidence, 400),
                            "severity": str(severity or "info")[:20],
                            "confidence": round(float(confidence or 0.0), 3),
                            "at": utcnow(),
                        }
                    )
                    for ev in proof_entries:
                        self.bind_evidence(
                            duplicate_id,
                            request=ev["request"],
                            response=ev["response"],
                            purpose=ev.get("purpose") or "proof",
                            verified=True,
                            note=ev.get("note") or "",
                            reproduce=ev.get("reproduce"),
                            save=False,
                        )
                    if existing.get("evidence_refs"):
                        existing["verified"] = True
                        existing["status"] = "verified"
                        if poe or any(r.get("purpose") in ("proof", "poe", "exploit") for r in existing["evidence_refs"]):
                            existing["poe"] = True
                    if calibration.get("severity_adjusted"):
                        existing["severity_original"] = existing.get("severity_original") or existing.get("severity")
                        existing["severity"] = calibrated_severity
                        existing["severity_basis"] = calibration.get("severity_basis")
                    existing.setdefault("validation", {})
                    existing["validation"].update(
                        {
                            "ok": True,
                            "warnings": validation.get("warnings") or [],
                            "checked_at": utcnow(),
                        }
                    )
                    if not isinstance(existing.get("poc"), dict) or not existing["poc"].get("ready"):
                        poc = build_poc(
                            proof_entries,
                            reproduce=existing.get("reproduce") or reproduce,
                            title=str(existing.get("title") or title),
                            payload=str(existing.get("payload") or payload),
                        )
                        if poc.get("ready") and existing.get("evidence_ids"):
                            poc["evidence_id"] = existing["evidence_ids"][0]
                        existing["poc"] = poc
                    self._touch(existing)
                    self.save()
                    # Post-PoC-bind vault hook (additive, rollback-safe).
                    self._vault_store_finding(existing)
                    return duplicate_id
            fid = self._new_finding_id()
            now = utcnow()
            entry = {
                "id": fid,
                "task_id": self.task_id,
                "title": str(title or "Untitled finding")[:300],
                "severity": calibrated_severity,
                "severity_original": calibration.get("severity_original", str(severity or "info").lower()),
                "severity_basis": calibration.get("severity_basis", ""),
                "severity_adjusted": bool(calibration.get("severity_adjusted")),
                "validation": {
                    "ok": True,
                    "warnings": validation.get("warnings") or [],
                    "checked_at": utcnow(),
                },
                "category": str(category or "generic")[:100],
                "summary": _redact_text(summary, 2000),
                "payload": str(payload or "")[:1000],
                "evidence": _redact_text(evidence, 4000),
                "recommendation": _redact_text(recommendation, 1000),
                "confidence": max(0.0, min(1.0, float(confidence or 0.0))),
                "owasp_refs": list(owasp_refs or []),
                "asset_ids": list(asset_ids or []),
                "exploration_node_id": exploration_node_id or "",
                "intent_id": intent_id or "",
                "status": "verified",
                "verified": True,
                "poe": bool(
                    poe or any(r.get("purpose") in ("proof", "poe", "exploit") for r in proof_entries)
                ),
                "evidence_refs": [],
                "verification_history": [],
                "rejected_evidence": [],
                "occurrences": [
                    {
                        "payload": str(payload or "")[:500],
                        "title": str(title or "")[:300],
                        "intent_id": intent_id or "",
                        "evidence": _redact_text(evidence, 400),
                        "severity": str(severity or "info")[:20],
                        "confidence": round(float(confidence or 0.0), 3),
                        "at": now,
                    }
                ],
                "retest_status": RETEST_PENDING,
                "retest_display": RETEST_DISPLAY[RETEST_PENDING],
                "retest_history": [],
                "reproduce": copy.deepcopy(reproduce or {}),
                "poc": {},
                "data": copy.deepcopy(data or {}),
                "created_at": now,
                "updated_at": now,
            }
            self.findings[fid] = entry
            for ev in proof_entries:
                self.bind_evidence(
                    fid,
                    request=ev["request"],
                    response=ev["response"],
                    purpose=ev.get("purpose") or "proof",
                    verified=True,
                    note=ev.get("note") or "",
                    reproduce=ev.get("reproduce"),
                    save=False,
                )
            poc = build_poc(
                proof_entries,
                reproduce=reproduce,
                title=title,
                payload=payload,
            )
            if poc.get("ready") and entry.get("evidence_ids"):
                poc["evidence_id"] = entry["evidence_ids"][0]
            if not entry.get("evidence_refs") or not poc.get("ready"):
                # Defensive: no bound proof or no reproducible PoC means this
                # is not an accepted finding.
                self.findings.pop(fid, None)
                self._finding_counter -= 1
                return self._record_lead(
                    title=title,
                    severity=severity,
                    category=category,
                    summary=summary,
                    payload=payload,
                    evidence=evidence,
                    recommendation=recommendation,
                    confidence=confidence,
                    intent_id=intent_id,
                    asset_ids=list(asset_ids or []),
                    data=data,
                    evidence_entries=evidence_entries,
                    reason="missing_reproducible_poc" if entry.get("evidence_refs") else "evidence_binding_failed",
                )
            entry["poc"] = poc
            self._touch(entry)
            self.save()
            # Post-PoC-bind vault hook (additive, rollback-safe).
            self._vault_store_finding(entry)
            return fid

    def bind_evidence(
        self,
        finding_id: str,
        *,
        request: Dict[str, Any],
        response: Dict[str, Any],
        purpose: str = "proof",
        verified: bool = True,
        note: str = "",
        reproduce: Optional[Dict[str, Any]] = None,
        save: bool = True,
    ) -> Optional[str]:
        """Bind a complete request/response snapshot to an accepted finding.

        Incomplete snapshots (missing request or response/HTTP status) are
        rejected and never mark a finding verified.  A rejected attempt is
        recorded in ``rejected_evidence`` for auditability.
        """
        with self._lock:
            f = self.findings.get(finding_id)
            if not f:
                return None
            req_ok = evidence_request_ok(request)
            resp_ok = evidence_response_ok(response)
            if not (req_ok and resp_ok):
                reason = "missing_request" if not req_ok else "missing_response"
                if not req_ok and not resp_ok:
                    reason = "missing_request_and_response"
                f.setdefault("rejected_evidence", []).append(
                    {"at": utcnow(), "reason": reason, "purpose": str(purpose or "proof")}
                )
                f["rejected_evidence"] = f["rejected_evidence"][-10:]
                self._touch(f)
                if save:
                    self.save()
                return None
            eid = self._new_evidence_id()
            now = utcnow()
            ref = {
                "evidence_id": eid,
                "purpose": str(purpose or "proof"),
                "request": copy.deepcopy(request or {}),
                "response": copy.deepcopy(response or {}),
                "verified": bool(verified),
                "has_proof": True,
                "bound_at": now,
                "note": str(note or "")[:400],
            }
            f.setdefault("evidence_refs", []).append(ref)
            f["evidence_ids"] = [r.get("evidence_id") for r in f.get("evidence_refs") or []]
            if verified:
                f["verified"] = True
                f["status"] = "verified"
                if str(purpose) in ("proof", "poe", "exploit", "retest"):
                    f["poe"] = True
            if reproduce:
                f.setdefault("reproduce", {})
                for k, v in reproduce.items():
                    if v is not None:
                        f["reproduce"][k] = v
            self._touch(f)
            if save:
                self.save()
            return eid

    def _has_bound_proof(self, f: Dict[str, Any]) -> bool:
        for ref in f.get("evidence_refs") or []:
            if (
                bool(ref.get("verified"))
                and evidence_request_ok(ref.get("request"))
                and evidence_response_ok(ref.get("response"))
            ):
                return True
        return False

    def has_bound_proof(self, finding_id: str) -> bool:
        with self._lock:
            f = self.findings.get(finding_id)
            return bool(f and self._has_bound_proof(f))

    def mark_verification(
        self,
        finding_id: str,
        *,
        verified: bool = True,
        poe: bool = True,
        reason: str = "",
        verified_by: str = "worker",
    ) -> bool:
        with self._lock:
            f = self.findings.get(finding_id)
            if not f:
                return False
            if verified and not self._has_bound_proof(f):
                f.setdefault("verification_history", []).append(
                    {
                        "at": utcnow(),
                        "verified": False,
                        "poe": False,
                        "by": verified_by,
                        "reason": "no complete request/response proof bound",
                    }
                )
                self._touch(f)
                return False
            f["verified"] = bool(verified)
            f["poe"] = bool(poe and verified)
            f["status"] = "verified" if verified else "candidate"
            f.setdefault("verification_history", []).append(
                {
                    "at": utcnow(),
                    "verified": bool(verified),
                    "poe": bool(poe and verified),
                    "by": verified_by,
                    "reason": str(reason or "")[:400],
                }
            )
            self._touch(f)
            return True

    def set_retest(
        self,
        finding_id: str,
        status: str,
        *,
        note: str = "",
        by: str = "retester",
        evidence: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        with self._lock:
            f = self.findings.get(finding_id)
            if not f:
                return None
            norm = normalize_retest_status(status)
            now = utcnow()
            if evidence:
                self.bind_evidence(
                    finding_id,
                    request=evidence.get("request") or {},
                    response=evidence.get("response") or {},
                    purpose="retest",
                    verified=(norm == RETEST_STILL_REPRODUCIBLE),
                    note=note,
                    save=False,
                )
            record = {
                "at": now,
                "status": norm,
                "display": RETEST_DISPLAY[norm],
                "note": str(note or "")[:500],
                "by": by,
            }
            f["retest_status"] = norm
            f["retest_display"] = RETEST_DISPLAY[norm]
            f.setdefault("retest_history", []).append(record)
            self._touch(f)
            self.save()
            self._vault_record_outcome(finding_id, norm, note=note)
            return record

    def _touch(self, f: Dict[str, Any]) -> None:
        f["updated_at"] = utcnow()
        if self.autosave:
            # Callers batch multiple bind calls (save=False) and call save() once.
            if not getattr(self, "_batching", False):
                atomic_write_json(self.path, self.to_dict(), mode=0o600)

    def get(self, finding_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            f = self.findings.get(finding_id)
            return copy.deepcopy(f) if f else None

    def list_findings(
        self,
        *,
        verified: Optional[bool] = None,
        status: Optional[str] = None,
        retest_status: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        with self._lock:
            out = []
            for f in self.findings.values():
                if verified is not None and bool(f.get("verified")) != bool(verified):
                    continue
                if status and f.get("status") != status:
                    continue
                if retest_status and f.get("retest_status") != retest_status:
                    continue
                out.append(copy.deepcopy(f))
            return out

    def counts(self) -> Dict[str, Any]:
        with self._lock:
            fs = list(self.findings.values())
            by_retest: Dict[str, int] = {}
            for f in fs:
                key = f.get("retest_display") or RETEST_DISPLAY.get(f.get("retest_status") or RETEST_PENDING, "Not retested")
                by_retest[key] = by_retest.get(key, 0) + 1
            return {
                "total": len(fs),
                "verified": sum(1 for f in fs if f.get("verified")),
                "poe": sum(1 for f in fs if f.get("poe")),
                "with_evidence": sum(1 for f in fs if f.get("evidence_refs")),
                "leads": len(self.leads),
                "by_retest_status": by_retest,
            }

    def list_leads(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [copy.deepcopy(l) for l in self.leads.values()]

    def public_lead(self, lead: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "id": lead.get("id"),
            "title": lead.get("title"),
            "severity": lead.get("severity"),
            "category": lead.get("category"),
            "summary": lead.get("summary") or "",
            "payload": lead.get("payload") or "",
            "evidence": lead.get("evidence") or "",
            "recommendation": lead.get("recommendation") or "",
            "confidence": lead.get("confidence"),
            "intent_id": lead.get("intent_id") or "",
            "asset_ids": lead.get("asset_ids") or [],
            "status": "lead",
            "verified": False,
            "poe": False,
            "reason": lead.get("reason") or "missing_request_response_proof",
            "claim_count": int(lead.get("claim_count") or 1),
            "occurrences": lead.get("occurrences") or [],
            "data": _redact_deep(lead.get("data") or {}),
            "created_at": lead.get("created_at"),
            "updated_at": lead.get("updated_at"),
        }

    def public_leads(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [self.public_lead(l) for l in self.leads.values()]

    def public_finding(self, f: Dict[str, Any]) -> Dict[str, Any]:
        """Redacted finding shape safe for reports/exports."""
        evidence_refs = []
        for ref in f.get("evidence_refs") or []:
            evidence_refs.append(
                {
                    "evidence_id": ref.get("evidence_id"),
                    "purpose": ref.get("purpose"),
                    "verified": ref.get("verified"),
                    "has_proof": bool(ref.get("has_proof", True)),
                    "bound_at": ref.get("bound_at"),
                    "note": ref.get("note") or "",
                    "request": sanitize_request(ref.get("request") or {}),
                    "response": sanitize_response(ref.get("response") or {}),
                }
            )
        out = {
            "id": f.get("id"),
            "title": f.get("title"),
            "severity": f.get("severity"),
            "severity_original": f.get("severity_original") or f.get("severity"),
            "severity_basis": f.get("severity_basis") or "",
            "severity_adjusted": bool(f.get("severity_adjusted", False)),
            "validation": copy.deepcopy(f.get("validation") or {}),
            "category": f.get("category"),
            "summary": f.get("summary") or "",
            "payload": f.get("payload") or "",
            "evidence": f.get("evidence") or "",
            "recommendation": f.get("recommendation") or "",
            "confidence": f.get("confidence"),
            "owasp_refs": f.get("owasp_refs") or [],
            "asset_ids": f.get("asset_ids") or [],
            "exploration_node_id": f.get("exploration_node_id") or "",
            "intent_id": f.get("intent_id") or "",
            "status": f.get("status"),
            "verified": bool(f.get("verified")),
            "poe": bool(f.get("poe")),
            "evidence_ids": f.get("evidence_ids") or [],
            "evidence_refs": evidence_refs,
            "verification_history": f.get("verification_history") or [],
            "rejected_evidence_count": len(f.get("rejected_evidence") or []),
            "occurrences": f.get("occurrences") or [],
            "occurrence_count": len(f.get("occurrences") or []),
            "retest_status": f.get("retest_status") or RETEST_PENDING,
            "retest_display": f.get("retest_display") or RETEST_DISPLAY[RETEST_PENDING],
            "retest_history": f.get("retest_history") or [],
            "reproduce": f.get("reproduce") or {},
            "poc": copy.deepcopy(f.get("poc") or {}),
            "data": _redact_deep(f.get("data") or {}),
            "created_at": f.get("created_at"),
            "updated_at": f.get("updated_at"),
        }
        return out

    def public_findings(self) -> List[Dict[str, Any]]:
        return [self.public_finding(f) for f in self.list_findings()]

    def write_exports(
        self,
        *,
        base_report: Optional[Dict[str, Any]] = None,
        extra: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, str]:
        """Write all exports from ONE consistent, self-validated snapshot."""
        with self._lock:
            public = self.public_findings()
            leads = self.public_leads()
            now = utcnow()
            findings_dir = os.path.join(self.task_dir, "findings")
            os.makedirs(findings_dir, exist_ok=True)
            findings_path = os.path.join(findings_dir, "findings.json")
            leads_path = os.path.join(findings_dir, "leads.json")
            workflow_path = self.path
            report_json_path = os.path.join(self.task_dir, "report.json")
            report_md_path = os.path.join(self.task_dir, "report.md")
            # Source-of-truth workflow store keeps the full (mode 0600) evidence
            # needed for later retester replay (e.g. session headers); public
            # exports/report below stay redacted and sanitized.
            workflow = self.to_dict()
            workflow["leads"] = copy.deepcopy(leads)
            report = copy.deepcopy(base_report or {})
            if extra:
                report.update(copy.deepcopy(extra))
            report.setdefault("tool", "zipia")
            report.setdefault("finished_utc", now)
            report.setdefault("goal", "")
            report.setdefault("target", "")
            report["findings"] = copy.deepcopy(public)
            report["leads"] = copy.deepcopy(leads)
            report["counts"] = {
                "findings": len(public),
                "verified_findings": sum(1 for f in public if f.get("verified")),
                "poe_findings": sum(1 for f in public if f.get("poe")),
                "candidate_findings": 0,
                "leads": len(leads),
            }
            report["findings_workflow"] = {
                "task_id": self.task_id,
                "counts": self.counts(),
                "retest_statuses": sorted({f.get("retest_status") for f in public}),
                "evidence_bound_findings": sum(1 for f in public if f.get("evidence_refs")),
                "evidence_gate": {
                    "enabled": True,
                    "requires": "request+response proof before a finding is accepted",
                    "leads_routed": len(leads),
                },
            }
            report.setdefault("references", DEFAULT_REFERENCES)
            report = validate_report_snapshot(report)
            # All exports serialize the same validated snapshot (no stale counts).
            public_snapshot = copy.deepcopy(report.get("findings") or [])
            workflow["counts"] = copy.deepcopy(report.get("findings_workflow") or {}).get("counts") or {}
            workflow["snapshot_validation"] = copy.deepcopy(report.get("snapshot_validation") or {})
            atomic_write_json(findings_path, public_snapshot, mode=0o600)
            atomic_write_json(leads_path, copy.deepcopy(report.get("leads") or []), mode=0o600)
            atomic_write_json(workflow_path, workflow, mode=0o600)
            atomic_write_json(report_json_path, report, mode=0o600)
            md = render_report_markdown(report)
            with open(report_md_path, "w", encoding="utf-8") as fh:
                fh.write(md)
            try:
                os.chmod(report_md_path, 0o600)
            except OSError:
                pass
            return {
                "findings_json": findings_path,
                "leads_json": leads_path,
                "findings_workflow": workflow_path,
                "report_json": report_json_path,
                "report_md": report_md_path,
            }


def render_report_markdown(report: Dict[str, Any]) -> str:
    lines: List[str] = []
    lines.append("# Zipia Agent Task Report")
    lines.append("")
    lines.append("## Overview")
    lines.append("")
    lines.append(f"- **Target**: {report.get('target') or '-'}")
    lines.append(f"- **Goal**: {report.get('goal') or '-'}")
    lines.append(f"- **Task status**: {report.get('task_status') or report.get('status') or 'unknown'}")
    lines.append(f"- **Mode**: event-driven planner + single-intent workers (dual asset/exploration graphs)")
    lines.append(f"- **Finished**: {report.get('finished_utc') or utcnow()}")
    lines.append(f"- **Authorized use only**: yes")
    lines.append("")

    lines.append("## Authentication")
    lines.append("")
    auth = report.get("authentication") or {}
    primary = auth.get("primary") if isinstance(auth, dict) else None
    if isinstance(primary, dict):
        lines.append(
            f"- Primary identity: user={primary.get('username') or '-'} authenticated={primary.get('authenticated')} "
            f"verified={primary.get('verified')} auth_mode={primary.get('auth_mode') or '-'}"
        )
        secondary = auth.get("secondary")
        if isinstance(secondary, dict):
            lines.append(
                f"- Secondary identity: user={secondary.get('username') or '-'} authenticated={secondary.get('authenticated')} "
                f"verified={secondary.get('verified')}"
            )
    else:
        lines.append("- Anonymous / not configured")
    lines.append("")

    coverage = report.get("coverage") or {}
    mapping = report.get("mapping") or coverage
    lines.append("## Coverage")
    lines.append("")
    lines.append(f"- URLs mapped: {mapping.get('urls_mapped', 0)} | URLs tested: {mapping.get('urls_tested', 0)}")
    lines.append(
        f"- Endpoints mapped: {mapping.get('endpoints_mapped', 0)} | Endpoints tested: {mapping.get('endpoints_tested', 0)} "
        f"| Endpoint coverage: {mapping.get('endpoint_coverage', 0)}"
    )
    lines.append(
        f"- URL parameters tested: {mapping.get('url_parameters_tested', mapping.get('url_parameters_mapped', 0))} "
        f"| Parameters mapped: {mapping.get('parameters_mapped', 0)} | Parameters tested: {mapping.get('parameters_tested', 0)} "
        f"| Parameter coverage: {mapping.get('parameter_coverage', 0)}"
    )
    lines.append(
        f"- Asset test coverage: {coverage.get('coverage_pct', 0)}% "
        f"({coverage.get('tested_assets', 0)}/{coverage.get('total_assets', 0)} assets)"
    )
    lines.append(
        f"- Multi-endpoint chain depth: {mapping.get('cross_endpoint_chain_depth', 0)} "
        f"| Multi-endpoint chains verified: {mapping.get('multi_endpoint_chains', 0)} "
        f"| Graph-derived mapped chain depth (not verified): {mapping.get('mapped_chain_depth', 0)}"
    )
    dims = mapping.get("dimensions") or coverage.get("dimensions") or {}
    if dims:
        ep_d = dims.get("endpoint") or {}
        hd_d = dims.get("header") or {}
        ck_d = dims.get("cookie") or {}
        au_d = dims.get("auth") or {}
        pm_d = dims.get("parameter") or {}
        lines.append(
            f"- Honest dimensions (active tested / mapped): endpoints {ep_d.get('active_tested', mapping.get('endpoints_tested', 0))}/{ep_d.get('mapped', mapping.get('endpoints_mapped', 0))}; "
            f"parameters {pm_d.get('active_tested', mapping.get('parameters_tested', 0))}/{pm_d.get('mapped', mapping.get('parameters_mapped', 0))}; "
            f"headers {hd_d.get('active_tested', 0)}/{hd_d.get('mapped', 0)}; cookies {ck_d.get('active_tested', 0)}/{ck_d.get('mapped', 0)}; "
            f"auth active={au_d.get('active_tested', False)} identities={au_d.get('identities_observed', 0)}"
        )
        lines.append(
            f"- Coverage exclusions: raw endpoints mapped={ep_d.get('raw_mapped_including_excluded', mapping.get('raw_endpoints_mapped', 0))} "
            f"| excluded static/junk/self-generated={ep_d.get('excluded_static_junk', mapping.get('excluded_endpoints', 0))} "
            f"| passive-only={ep_d.get('passive_only', 0)} | graph-derived={ep_d.get('graph_derived', 0)}"
        )
    lines.append("")

    lines.append("## Agent Graph")
    lines.append("")
    agent_graph = report.get("agent_graph") or {}
    counts = agent_graph.get("counts") or {}
    lines.append(
        f"- Exploration graph: goals={counts.get('goals', 0)} intents={counts.get('intents', 0)} "
        f"facts={counts.get('facts', 0)} findings={counts.get('findings', 0)} edges={counts.get('edges', 0)}"
    )
    lines.append(
        f"- Planner rounds: {agent_graph.get('planner_rounds', 0)} | Workers used: {agent_graph.get('workers_used', 0)} "
        f"| Worker activities: {agent_graph.get('activity_steps', 0)}"
    )
    lines.append(
        f"- Graph artifacts: `{report.get('artifacts', {}).get('exploration_graph', 'exploration_graph.json')}` (exploration), "
        f"`{report.get('artifacts', {}).get('asset_graph', 'asset_graph.json')}` (shared asset graph + anchors)"
    )
    todos = agent_graph.get("todos") or []
    if todos:
        lines.append("- Planner todolist:")
        for item in todos[:12]:
            mark = {"completed": "x", "in_progress": ">"}.get(str(item.get("status")), " ")
            lines.append(f"  - [{mark}] {item.get('content')}")
    lines.append("")

    lines.append("## Fuzzing Rounds / Worker Intents")
    lines.append("")
    rounds = report.get("rounds") or []
    if rounds:
        lines.append("| Round / Intent | Payloads | Responses | Signals | Findings | Summary |")
        lines.append("| --- | ---: | ---: | ---: | ---: | --- |")
        for r in rounds:
            lines.append(
                f"| {r.get('round') or r.get('intent_id') or '-'} | {r.get('payloads_tested', 0)} | "
                f"{r.get('responses', 0)} | {r.get('signals', 0)} | {r.get('findings_count', 0)} | "
                f"{str(r.get('summary') or '')[:160].replace('|', '/')} |"
            )
    else:
        lines.append("- No fuzzing rounds recorded")
    lines.append("")

    lines.append("## Findings")
    lines.append("")
    public = report.get("findings") or []
    if not public:
        lines.append("No findings recorded.")
    else:
        for idx, f in enumerate(public, 1):
            lines.append(f"### {idx}. {f.get('title')}")
            lines.append("")
            lines.append(f"- Severity: **{str(f.get('severity') or 'info').upper()}** | Category: `{f.get('category')}` | Confidence: {f.get('confidence')}")
            lines.append(f"- Verified: {bool(f.get('verified'))} | POE: {bool(f.get('poe'))} | Retest: {f.get('retest_display')}")
            lines.append(f"- Payload: `{str(f.get('payload') or '')[:240]}`")
            if f.get("summary"):
                lines.append(f"- Summary: {f.get('summary')}")
            poc = f.get("poc") or {}
            if poc.get("ready"):
                lines.append("")
                lines.append("**Proof of Concept (copy/paste to reproduce):**")
                lines.append("")
                lines.append("```bash")
                lines.append(str(poc.get("curl") or ""))
                lines.append("```")
                steps = poc.get("steps") or []
                if steps:
                    lines.append("")
                    for si, step in enumerate(steps, 1):
                        lines.append(f"{si}. {step}")
                if poc.get("http_request"):
                    lines.append("")
                    lines.append("```http")
                    lines.append(str(poc.get("http_request") or ""))
                    lines.append("```")
                if poc.get("requires_credentials"):
                    lines.append(
                        f"- PoC note: replace redacted credential header(s): {', '.join(poc.get('redacted_headers') or [])}"
                    )
                lines.append("")
            lines.append(f"- Evidence: {str(f.get('evidence') or '')[:1200]}")
            if f.get("owasp_refs"):
                lines.append(f"- References: {', '.join(f.get('owasp_refs'))}")
            if f.get("recommendation"):
                lines.append(f"- Recommendation: {f.get('recommendation')}")
            refs = f.get("evidence_refs") or []
            if refs:
                lines.append(f"- Bound evidence: {len(refs)} request/response snapshot(s)")
                for ref in refs[:3]:
                    req = ref.get("request") or {}
                    resp = ref.get("response") or {}
                    lines.append(
                        f"  - `{ref.get('evidence_id')}` ({ref.get('purpose')}): "
                        f"{req.get('method', 'GET')} {str(req.get('url') or '')[:220]} -> HTTP {resp.get('status')} "
                        f"({resp.get('length')}B) :: {str(resp.get('body_snippet') or '')[:260]}"
                    )
            if f.get("retest_history"):
                last = f["retest_history"][-1]
                lines.append(f"- Last retest: {last.get('display')} ({last.get('note') or 'no note'})")
            lines.append("")
    lines.append("")

    lines.append("## Unconfirmed Leads (evidence gate: not counted as findings)")
    lines.append("")
    public_leads = report.get("leads") or []
    if not public_leads:
        lines.append("No unconfirmed leads recorded.")
    else:
        for idx, lead in enumerate(public_leads, 1):
            lines.append(f"{idx}. **{lead.get('title')}** [{str(lead.get('severity') or 'info').upper()}] — `{lead.get('category')}`")
            lines.append(f"   - Reason: {lead.get('reason') or 'missing_request_response_proof'} | Claims: {lead.get('claim_count', 1)}")
            if lead.get("payload"):
                lines.append(f"   - Payload: `{str(lead.get('payload') or '')[:180]}`")
            if lead.get("summary"):
                lines.append(f"   - Claim: {str(lead.get('summary') or '')[:300]}")
    lines.append("")

    lines.append("## Findings Workflow & Retesting")
    lines.append("")
    wf = report.get("findings_workflow") or {}
    wf_counts = wf.get("counts") or {}
    lines.append(
        f"- Workflow: create finding -> bind request/response evidence -> mark verification/POE -> retester re-run "
        f"(Still reproducible / Fixed / Cannot confirm) -> report/export"
    )
    lines.append(
        f"- Evidence gate: enabled (a claim without request+response proof is stored as a lead, not a finding)"
    )
    lines.append(
        f"- Total={wf_counts.get('total', 0)} verified={wf_counts.get('verified', 0)} "
        f"POE={wf_counts.get('poe', 0)} evidence-bound={wf.get('evidence_bound_findings', 0)} "
        f"leads={wf_counts.get('leads', len(public_leads))}"
    )
    by_retest = wf_counts.get("by_retest_status") or {}
    if by_retest:
        lines.append("- Retest statuses: " + ", ".join(f"{k}={v}" for k, v in sorted(by_retest.items())))
    lines.append("")

    lines.append("## Chaining")
    lines.append("")
    chaining = report.get("chaining") or {}
    if chaining:
        for k, v in chaining.items():
            lines.append(f"- {k}: {v}")
        lines.append(
            "- Note: `mapped_chain_depth` is graph-derived topology only; `multi_endpoint_chains` requires "
            "observed bound request/response evidence across >=2 endpoints."
        )
    else:
        lines.append("- No chain metrics recorded")
    lines.append("")
    sv = report.get("snapshot_validation") or {}
    if sv:
        lines.append("## Snapshot Validation")
        lines.append("")
        lines.append(
            f"- ok={bool(sv.get('ok'))} | single_snapshot={bool(sv.get('single_snapshot'))} "
            f"| errors={len(sv.get('errors') or [])} | warnings={len(sv.get('warnings') or [])}"
        )
        for err in (sv.get("errors") or [])[:10]:
            lines.append(f"  - ERROR: {err}")
        lines.append("")

    lines.append("## Telemetry")
    lines.append("")
    telemetry = report.get("telemetry") or report.get("brain_usage") or {}
    for k in (
        "elapsed_seconds",
        "total_payloads_tested",
        "payloads_per_second",
        "brain_calls",
        "total_tokens",
        "raw_total_tokens",
        "adjusted_total_tokens",
        "token_accounting",
        "tokens_per_finding",
        "planner_rounds",
        "worker_intents_executed",
        "activity_steps",
    ):
        if k in telemetry:
            lines.append(f"- {k}: {telemetry.get(k)}")
    brain_usage = report.get("brain_usage") or {}
    if brain_usage:
        lines.append(
            f"- Brain usage: calls={brain_usage.get('calls', 0)} total_tokens={brain_usage.get('total_tokens', 0)} "
            f"input={brain_usage.get('input_tokens', 0)} output={brain_usage.get('output_tokens', 0)} "
            f"reasoning={brain_usage.get('reasoning_tokens', 0)}"
        )
    lines.append("")

    lines.append("## Artifacts")
    lines.append("")
    artifacts = report.get("artifacts") or {}
    for k, v in artifacts.items():
        if v:
            lines.append(f"- {k}: `{v}`")
    lines.append("")

    lines.append("## Validation References")
    lines.append("")
    for ref in report.get("references") or DEFAULT_REFERENCES:
        if isinstance(ref, dict):
            lines.append(f"- [{ref.get('name')}]({ref.get('url')})")
        else:
            lines.append(f"- {ref}")
    lines.append("")

    if report.get("errors"):
        lines.append("## Errors")
        lines.append("")
        for err in report.get("errors") or []:
            lines.append(f"- {err}")
        lines.append("")
    if report.get("warnings"):
        lines.append("## Warnings")
        lines.append("")
        for warn in report.get("warnings") or []:
            lines.append(f"- {warn}")
        lines.append("")
    return "\n".join(lines) + "\n"


def render_report_html(report: Dict[str, Any]) -> str:
    md = render_report_markdown(report)
    # Minimal self-contained HTML fallback for report.html exports.
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<title>Zipia Agent Task Report</title>"
        "<style>body{font:15px/1.55 system-ui,sans-serif;max-width:900px;margin:32px auto;padding:0 20px}"
        "pre{white-space:pre-wrap;background:#f6f7f9;padding:16px;border-radius:8px}</style></head><body>"
        f"<pre>{html.escape(md)}</pre></body></html>"
    )
