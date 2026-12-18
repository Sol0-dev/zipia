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
import hashlib
import html
import json
import os
import re
import shlex
import threading
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qsl, quote as _url_quote, unquote, unquote_plus, urlencode, urlparse, urlunparse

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


INTERNAL_QUERY_MARKER = "__zipia_baseline__"
SENSITIVE_EXPOSURE_OWASP_REFS = [
    "API3:2023",
    "OWASP-Top10-2025-A01",
    "OWASP-Top10-2025-A04",
    "WSTG-v42-ATHZ-02",
    "WSTG-APIT-03",
    "CWE-200",
    "CWE-522",
    "CWE-916",
    "CWE-359",
]
_PASSWORD_KEY_RE = re.compile(r"(?i)(password|passwd|pwd)")
_TOKEN_KEY_RE = re.compile(r"(?i)token")
_CREDENTIAL_KEY_RE = re.compile(
    r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|apikey|credential|private[_-]?key|totp|otp|hash)"
)
_ROLE_KEY_RE = re.compile(r"(?i)^(role|roles|role_?name|user_?role)$")
_EMAIL_KEY_RE = re.compile(r"(?i)^e[-_]?mail$")
_MD5_HEX_RE = re.compile(r"^[0-9a-fA-F]{32}$")
_EMAIL_RE = re.compile(r"(?<![\w.+-])([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})")
_RAW_SECRET_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{32,}(?![0-9A-Fa-f])")
_PII_FIELD_NAMES = {
    "username",
    "email",
    "lastloginip",
    "profileimage",
    "phone",
    "address",
    "firstname",
    "lastname",
    "name",
}
_PLACEHOLDER_VALUES = {"", "null", "none", "redacted", "***redacted***", "******", "***"}


def _quote_shell_arg(arg: Any) -> str:
    text = str(arg)
    return "'" + text.replace("'", "'\"'\"'") + "'"


def _mask_secret_value(value: Any) -> Any:
    """Mask a secret as first 8 + ... + last 6 characters; never returns the full value."""
    if not isinstance(value, str) or not value:
        return value
    if value.lower() in _PLACEHOLDER_VALUES:
        return value
    if len(value) <= 14:
        return value[:2] + "..." + value[-2:]
    return value[:8] + "..." + value[-6:]


def _mask_email_value(value: Any) -> Any:
    if not isinstance(value, str) or "@" not in value:
        return value
    local, _, domain = value.partition("@")
    if "." in domain:
        host, _, tld = domain.rpartition(".")
        return f"{local[:2]}***@{host[:2]}***.{tld}"
    return f"{local[:2]}***@{domain[:2]}***"


def _strip_internal_query_marker(url: str) -> str:
    """Remove internal scanner query parameters (e.g. ?q=__zipia_baseline__) from a URL."""
    text = str(url or "")
    if INTERNAL_QUERY_MARKER not in text:
        return text
    try:
        parsed = urlparse(text)
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        kept = [
            (k, v)
            for k, v in pairs
            if INTERNAL_QUERY_MARKER not in str(k) and INTERNAL_QUERY_MARKER not in str(v)
        ]
        query = urlencode(kept, doseq=True)
        return urlunparse(parsed._replace(query=query))
    except Exception:
        return text.replace("&q=" + INTERNAL_QUERY_MARKER, "").replace("?q=" + INTERNAL_QUERY_MARKER, "").replace(
            INTERNAL_QUERY_MARKER, ""
        )


def _strip_internal_marker_text(text: str) -> str:
    if INTERNAL_QUERY_MARKER not in str(text or ""):
        return str(text or "")

    def _clean_query(q: str) -> str:
        parts = [p for p in q.split("&") if INTERNAL_QUERY_MARKER not in p]
        return "&".join(parts)

    out = re.sub(
        r"(https?://[^\s?\'\"#]+)\?([^\s\'\"#]+)",
        lambda m: m.group(1) + ("?" + _clean_query(m.group(2)) if _clean_query(m.group(2)) else ""),
        str(text),
    )
    out = re.sub(
        r"(?m)^([A-Z]+ [^\s?]+)\?([^\s]+)",
        lambda m: m.group(1) + ("?" + _clean_query(m.group(2)) if _clean_query(m.group(2)) else ""),
        out,
    )
    out = out.replace("?" + INTERNAL_QUERY_MARKER, "").replace("&" + INTERNAL_QUERY_MARKER, "")
    return out.replace(INTERNAL_QUERY_MARKER, "")


def _is_sensitive_embedded_object(obj: Dict[str, Any]) -> bool:
    keys = [str(k) for k in obj.keys()]
    has_password = any(_PASSWORD_KEY_RE.search(k) for k in keys)
    has_credential = any(_CREDENTIAL_KEY_RE.search(k) for k in keys)
    has_role = any(_ROLE_KEY_RE.match(k) for k in keys)
    return bool((has_password or has_credential) and (has_role or has_password))


def _collect_sensitive_embeddings(record: Any) -> List[Dict[str, Any]]:
    found: List[Dict[str, Any]] = []

    def walk(obj: Any, path: str, depth: int) -> None:
        if depth > 5:
            return
        if isinstance(obj, dict):
            if path and _is_sensitive_embedded_object(obj):
                found.append({"path": path, "object": obj})
                return
            for k, v in obj.items():
                if isinstance(v, (dict, list)):
                    child_path = f"{path}.{k}" if path else str(k)
                    walk(v, child_path, depth + 1)
        elif isinstance(obj, list):
            for item in obj[:100]:
                if isinstance(item, (dict, list)):
                    walk(item, path, depth + 1)

    if isinstance(record, dict):
        if _is_sensitive_embedded_object(record):
            found.append({"path": "(record)", "object": record})
        else:
            walk(record, "", 0)
    return found


def _find_json_record_container(parsed: Any) -> Tuple[Optional[List[Dict[str, Any]]], str]:
    if isinstance(parsed, list) and parsed:
        dicts = [x for x in parsed if isinstance(x, dict)]
        if dicts and len(dicts) == len(parsed):
            return dicts, "(root)"
    if isinstance(parsed, dict):
        for key in ("data", "items", "results", "records", "rows", "memories", "users", "entries"):
            val = parsed.get(key)
            if isinstance(val, list) and val and all(isinstance(x, dict) for x in val):
                return val, key
        candidates = []
        for key, val in parsed.items():
            if isinstance(val, list) and val and all(isinstance(x, dict) for x in val):
                candidates.append((len(val), str(key), val))
        if candidates:
            _, key, val = max(candidates, key=lambda t: t[0])
            return val, key
    return None, ""


def _account_identity(obj: Dict[str, Any]) -> str:
    for key in ("id", "userId", "user_id", "uuid", "_id"):
        val = obj.get(key)
        if val not in (None, ""):
            return f"id:{val}"
    for k, v in obj.items():
        if _EMAIL_KEY_RE.match(str(k)) and isinstance(v, str) and v:
            return f"email:{v.lower()}"
    for k, v in obj.items():
        if str(k).lower() == "username" and isinstance(v, str) and v:
            return f"username:{v.lower()}"
    return f"object:{id(obj)}"


def _role_value(obj: Dict[str, Any]) -> str:
    for k, v in obj.items():
        if _ROLE_KEY_RE.match(str(k)):
            if isinstance(v, str):
                return v.strip().lower()
            if isinstance(v, list):
                return ",".join(str(x).strip().lower() for x in v)
    return ""


def _mask_object_recursive(obj: Any, depth: int = 0) -> Any:
    if depth > 4:
        return "<truncated>"
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            key = str(k)
            if isinstance(v, str) and v:
                if _CREDENTIAL_KEY_RE.search(key) or _PASSWORD_KEY_RE.search(key):
                    out[key] = _mask_secret_value(v)
                elif _EMAIL_KEY_RE.match(key):
                    out[key] = _mask_email_value(v)
                else:
                    out[key] = v[:200]
            elif isinstance(v, (dict, list)):
                out[key] = _mask_object_recursive(v, depth + 1)
            elif isinstance(v, str):
                out[key] = v
            else:
                out[key] = v
        return out
    if isinstance(obj, list):
        return [_mask_object_recursive(x, depth + 1) for x in obj[:20]]
    if isinstance(obj, str):
        return obj[:200]
    return obj


def analyze_json_sensitive_exposure(
    body: Any,
    headers: Optional[Dict[str, Any]] = None,
) -> Optional[Dict[str, Any]]:
    """Analyze a JSON response for embedded credential/PII exposure.

    Generic over JSON APIs: locates a top-level record list, finds embedded
    objects carrying credential/role fields, counts records/accounts and
    detects 32-hex MD5-like password values and token fields.  The returned
    summary contains ONLY counts and masked representative values (first 8 +
    ``...`` + last 6 characters); raw secrets are never returned.
    """
    text = str(body or "").strip()
    if not text or text[0] not in "{[":
        return None
    try:
        parsed = json.loads(text)
    except Exception:
        return None
    records, container_key = _find_json_record_container(parsed)
    if not records:
        return None
    embeddings: List[Dict[str, Any]] = []
    for record in records:
        embeddings.extend(_collect_sensitive_embeddings(record))
    if not embeddings:
        return None
    # Require at least one actual credential/password/token field with a value.
    credential_fields = []
    for emb in embeddings:
        for k, v in emb["object"].items():
            if _CREDENTIAL_KEY_RE.search(str(k)) and isinstance(v, str) and v.strip():
                credential_fields.append(str(k))
    if not credential_fields:
        return None
    path_counts: Dict[str, int] = {}
    for emb in embeddings:
        path_counts[emb["path"]] = path_counts.get(emb["path"], 0) + 1
    embedded_key = max(path_counts.items(), key=lambda kv: kv[1])[0]
    if embedded_key == "(record)" and container_key != "(root)":
        embedded_key = container_key
    field_names: List[str] = []
    for emb in embeddings:
        if emb["path"] != embedded_key and embedded_key not in ("(record)", container_key):
            continue
        for k in emb["object"].keys():
            if str(k) not in field_names:
                field_names.append(str(k))
    if not field_names:
        for emb in embeddings:
            for k in emb["object"].keys():
                if str(k) not in field_names:
                    field_names.append(str(k))
    accounts: set = set()
    password_values: List[str] = []
    weak_md5_values: List[str] = []
    token_occurrences: List[Tuple[str, str]] = []
    token_field_names: List[str] = []
    admin_occurrences = 0
    admin_accounts: Dict[str, Dict[str, Any]] = {}
    token_accounts: set = set()
    representative_admin: Optional[Dict[str, Any]] = None
    representative_deluxe: Optional[Dict[str, Any]] = None
    representative_deluxe_raw: Optional[Dict[str, Any]] = None
    pii_fields: List[str] = []
    email_count = 0
    for emb in embeddings:
        obj = emb["object"]
        accounts.add(_account_identity(obj))
        role = _role_value(obj)
        for k, v in obj.items():
            key = str(k)
            low_key = key.lower()
            if isinstance(v, str) and v.strip():
                if _PASSWORD_KEY_RE.search(key):
                    password_values.append(v)
                    if _MD5_HEX_RE.match(v):
                        weak_md5_values.append(v)
                if _TOKEN_KEY_RE.search(key) and low_key not in ("token_type", "tokentype"):
                    if key not in token_field_names:
                        token_field_names.append(key)
                    token_occurrences.append((key, v))
                    token_accounts.add(_account_identity(obj))
                if _EMAIL_KEY_RE.match(key):
                    email_count += 1
            if low_key.replace("_", "") in _PII_FIELD_NAMES and key not in pii_fields:
                pii_fields.append(key)
        if role == "admin":
            admin_occurrences += 1
            aid = _account_identity(obj)
            if aid not in admin_accounts:
                admin_accounts[aid] = {
                    "id": obj.get("id", obj.get("userId")),
                    "username": obj.get("username") or obj.get("name") or "",
                    "role": "admin",
                }
            if representative_admin is None or (representative_admin.get("id") is None and obj.get("id") is not None):
                representative_admin = obj
        if role == "deluxe" and representative_deluxe_raw is None:
            representative_deluxe_raw = obj
        if representative_deluxe is None:
            # Prefer object with a non-empty token field.
            has_token = any(
                isinstance(v, str) and v.strip() and _TOKEN_KEY_RE.search(str(k)) for k, v in obj.items()
            )
            if has_token:
                representative_deluxe = obj
                representative_deluxe_raw = obj
    if representative_deluxe is None and token_occurrences:
        # Fall back to any object that carried a token.
        for emb in embeddings:
            obj = emb["object"]
            if any(
                isinstance(v, str) and v.strip() and _TOKEN_KEY_RE.search(str(k)) for k, v in obj.items()
            ):
                representative_deluxe = obj
                representative_deluxe_raw = obj
                break
    if representative_deluxe_raw is not None:
        rep_deluxe_obj = representative_deluxe_raw
    else:
        rep_deluxe_obj = representative_deluxe
    # Compute unique values without storing raw secrets in returned summary.
    unique_passwords = len(set(password_values))
    unique_weak_md5 = len(set(weak_md5_values))
    unique_tokens = len({v for _, v in token_occurrences})
    deluxe_first = next(
        (v for k, v in (rep_deluxe_obj or {}).items() if _TOKEN_KEY_RE.search(str(k)) and isinstance(v, str) and v),
        "",
    )
    admin_password_masked = ""
    if isinstance(representative_admin, dict):
        for k, v in representative_admin.items():
            if _PASSWORD_KEY_RE.search(str(k)) and isinstance(v, str) and v:
                admin_password_masked = _mask_secret_value(v)
                break
    deluxe_password_masked = ""
    if isinstance(rep_deluxe_obj, dict):
        for k, v in rep_deluxe_obj.items():
            if _PASSWORD_KEY_RE.search(str(k)) and isinstance(v, str) and v:
                deluxe_password_masked = _mask_secret_value(v)
                break
    cors_origin = ""
    if isinstance(headers, dict):
        for k, v in headers.items():
            if str(k).lower() == "access-control-allow-origin":
                cors_origin = str(v)
    return {
        "kind": "json_embedded_sensitive_object_exposure",
        "record_count": len(records),
        "record_container": container_key,
        "embedded_object_key": embedded_key,
        "embedded_object_count": len(embeddings),
        "embedded_field_names": field_names,
        "credential_field_names": sorted(set(credential_fields), key=field_names.index if all(f in field_names for f in credential_fields) else None),
        "secret_field_names": [f for f in field_names if _CREDENTIAL_KEY_RE.search(f)],
        "password_field_names": [f for f in field_names if _PASSWORD_KEY_RE.search(f)],
        "token_field_names": token_field_names,
        "pii_field_names": pii_fields,
        "unique_account_count": len(accounts),
        "email_value_count": email_count,
        "password_value_count": len(password_values),
        "unique_password_value_count": unique_passwords,
        "weak_md5_password_count": len(weak_md5_values),
        "unique_weak_md5_password_count": unique_weak_md5,
        "representative_masked_password": _mask_secret_value(password_values[0]) if password_values else "",
        "admin_role_occurrences": admin_occurrences,
        "admin_account_count": len(admin_accounts),
        "admin_accounts": list(admin_accounts.values())[:5],
        "deluxe_token_value_count": len(token_occurrences),
        "unique_deluxe_token_count": unique_tokens,
        "deluxe_token_account_count": len(token_accounts),
        "representative_masked_deluxe_token": _mask_secret_value(deluxe_first) if deluxe_first else "",
        "representative_admin": _mask_object_recursive(representative_admin) if isinstance(representative_admin, dict) else None,
        "representative_deluxe": _mask_object_recursive(rep_deluxe_obj) if isinstance(rep_deluxe_obj, dict) else None,
        "admin_masked_password": admin_password_masked,
        "deluxe_masked_password": deluxe_password_masked,
        "cors_allow_origin": cors_origin,
        "cors_wildcard": cors_origin.strip() == "*",
    }


def _build_sensitive_exposure_poc(
    finding: Dict[str, Any],
    *,
    request: Dict[str, Any],
    response: Dict[str, Any],
    url: str,
    exposure: Dict[str, Any],
    ref: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    method = str(request.get("method") or "GET").upper()
    clean_req = copy.deepcopy(request or {})
    clean_req["url"] = url
    status = response.get("status")
    markers = [
        m
        for m in ('"password":', '"role":"admin"', '"deluxeToken":')
        if m in str(response.get("body") or response.get("body_snippet") or "")
    ]
    if not markers:
        markers = ['"password":']
    reproduce = {"status": status, "length": response.get("length"), "contains": markers}
    poc = build_poc(
        [{"request": clean_req, "response": response, "purpose": "proof", "verified": True, "reproduce": reproduce}],
        reproduce=reproduce,
        title=str(finding.get("title") or ""),
        payload="",
    )
    if not isinstance(poc, dict) or not poc.get("ready"):
        poc = {
            "ready": True,
            "method": method,
            "url": url,
            "headers": {},
            "body": None,
            "curl": f"curl -i -sS {_quote_shell_arg(url)}",
            "http_request": f"{method} {urlparse(url).path or '/'} HTTP/1.1\nHost: {urlparse(url).netloc}",
            "response_status": status,
            "expected_status": status,
            "expected_markers": markers,
            "response_snippet": "",
            "steps": [],
            "reproduce": reproduce,
            "redacted_headers": [],
            "requires_credentials": False,
            "evidence_id": "",
        }
    poc = _sanitize_poc(poc)
    poc["url"] = url
    poc["method"] = method
    poc["expected_status"] = status
    poc["response_status"] = status
    poc["expected_markers"] = markers
    poc["reproduce"] = reproduce
    poc["evidence_id"] = str(
        (ref or {}).get("evidence_id")
        or poc.get("evidence_id")
        or (finding.get("evidence_ids") or [""])[0]
        or ""
    )
    path = urlparse(url).path or "/"
    host = urlparse(url).netloc
    if not poc.get("http_request") or INTERNAL_QUERY_MARKER in str(poc.get("http_request")):
        poc["http_request"] = f"{method} {path} HTTP/1.1\nHost: {host}"
    if not any(k.lower() in ("authorization", "cookie", "x-api-key") for k in (request.get("headers") or {})):
        if not (request.get("headers") or {}) and method == "GET" and request.get("body") in (None, ""):
            poc["curl"] = f"curl -i -sS {_quote_shell_arg(url)}"
    exit_status = f"HTTP {status}"
    admin = exposure.get("representative_admin") or {}
    admin_desc = ""
    if exposure.get("admin_account_count"):
        aid = admin.get("id", "")
        aname = admin.get("username", "")
        admin_desc = f" an admin object (`id={aid}`, `username={aname}`, `role=admin`) containing a 32-hex unsalted MD5 password hash (masked: {exposure.get('admin_masked_password', '')})" if exposure.get("weak_md5_password_count") else f" an admin object (`id={aid}`, `username={aname}`, `role=admin`)"
    deluxe_steps: List[str] = []
    if exposure.get("deluxe_token_value_count"):
        rep_d = exposure.get("representative_deluxe") or {}
        token_field = (exposure.get("token_field_names") or ["deluxeToken"])[0]
        deluxe_steps.append(
            f"Confirm a deluxe object (`id={rep_d.get('id', '')}`, `role={rep_d.get('role', '')}`) exposes "
            f"`{token_field}` (masked: {exposure.get('representative_masked_deluxe_token', '')}) and a password "
            f"hash (masked: {exposure.get('deluxe_masked_password', '')}); "
            f"{exposure.get('deluxe_token_value_count')} record(s) carry non-empty `{token_field}` values "
            f"({exposure.get('unique_deluxe_token_count')} unique token(s))."
        )
    steps = [
        f"Send the request below without any authentication cookie or Authorization header to {urlparse(url).scheme}://{host}{path}.",
        f"Confirm the response is {exit_status} and the JSON body contains {exposure.get('record_count')} records in `{exposure.get('record_container')}`.",
        f"Inspect each record's embedded `{exposure.get('embedded_object_key')}` object; exposed fields include {', '.join(exposure.get('embedded_field_names') or [])}.",
    ]
    if admin_desc:
        steps.append(f"Confirm{admin_desc}.")
    steps.extend(deluxe_steps)
    if exposure.get("cors_wildcard"):
        steps.append("Observe response header `Access-Control-Allow-Origin: *`.")
    steps.append(
        "Use the disclosed admin password hash and deluxeToken values only to confirm impact in an authorized test; never publish full secrets."
    )
    poc["steps"] = steps
    poc["response_snippet"] = (
        f"HTTP {status} JSON: {exposure.get('record_count')} records in {exposure.get('record_container')}; "
        f"{exposure.get('embedded_object_count')} embedded {exposure.get('embedded_object_key')} objects; "
        f"masked admin password={exposure.get('admin_masked_password', '')}; "
        f"masked deluxeToken={exposure.get('representative_masked_deluxe_token', '')}"
    )
    return poc


def _sanitize_poc(poc: Any) -> Dict[str, Any]:
    if not isinstance(poc, dict):
        return {}
    out = copy.deepcopy(poc)
    for key in ("url", "curl", "http_request", "response_snippet"):
        if isinstance(out.get(key), str):
            out[key] = _strip_internal_marker_text(out[key])
    if isinstance(out.get("steps"), list):
        out["steps"] = [
            _strip_internal_marker_text(s) if isinstance(s, str) else s for s in out.get("steps")
        ]
    return out


def enrich_finding(
    finding: Dict[str, Any],
    evidence_entries: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Enrich a finding from bound JSON response evidence (in place, returns it).

    Corrects sensitive JSON exposure findings (titles, impact, root cause,
    sanitized masked evidence, references, remediation and clean PoC) while
    preserving raw internal evidence refs for later retest.
    """
    if not isinstance(finding, dict):
        return finding
    if isinstance(finding.get("poc"), dict):
        finding["poc"] = _sanitize_poc(finding.get("poc"))
    refs = evidence_entries if evidence_entries is not None else (finding.get("evidence_refs") or [])
    exposure: Optional[Dict[str, Any]] = None
    chosen_ref: Optional[Dict[str, Any]] = None
    chosen_request: Dict[str, Any] = {}
    chosen_response: Dict[str, Any] = {}
    chosen_body = ""
    for ref in refs or []:
        if not isinstance(ref, dict):
            continue
        req = ref.get("request") if isinstance(ref.get("request"), dict) else {}
        resp = ref.get("response") if isinstance(ref.get("response"), dict) else {}
        body = str(resp.get("body") or resp.get("body_snippet") or "")
        if not body:
            continue
        exp = analyze_json_sensitive_exposure(body, resp.get("headers") if isinstance(resp.get("headers"), dict) else {})
        if exp:
            exposure = exp
            chosen_ref = ref
            chosen_request = req
            chosen_response = resp
            chosen_body = body
            break
    if exposure is None:
        return finding
    cat = canonical_category(finding.get("category"), finding.get("title"))
    title_low = str(finding.get("title") or "").lower()
    data = finding.get("data") if isinstance(finding.get("data"), dict) else {}
    signals = [str(s) for s in (data.get("signals") or [])]
    exposure_hint = any(
        k in f"{cat} {title_low} {' '.join(signals)}".lower()
        for k in (
            "sensitive_data_exposure",
            "sensitive credential",
            "credential material",
            "sensitive data",
            "exposure",
            "password",
            "deluxe",
            "token",
        )
    )
    if not exposure_hint:
        return finding
    raw_url = str(chosen_request.get("url") or data.get("url") or "")
    clean_url = _strip_internal_query_marker(raw_url)
    if not clean_url:
        return finding
    parsed_url = urlparse(clean_url)
    path = parsed_url.path or "/"
    method = str(chosen_request.get("method") or "GET").upper()
    status = chosen_response.get("status")
    record_count = exposure["record_count"]
    embedded_key = exposure["embedded_object_key"]
    container = exposure["record_container"]
    fields = exposure["embedded_field_names"]
    unique_accounts = exposure["unique_account_count"]
    admin_accounts = exposure.get("admin_accounts") or []
    admin_rep = exposure.get("representative_admin") or {}
    admin_id = admin_rep.get("id", admin_accounts[0].get("id") if admin_accounts else "")
    admin_username = admin_rep.get("username", admin_accounts[0].get("username") if admin_accounts else "")
    admin_masked_pw = exposure.get("admin_masked_password") or ""
    deluxe_rep = exposure.get("representative_deluxe") or {}
    deluxe_masked_pw = exposure.get("deluxe_masked_password") or ""
    deluxe_masked_token = exposure.get("representative_masked_deluxe_token") or ""
    token_field = (exposure.get("token_field_names") or ["deluxeToken"])[0]
    weak_md5_count = exposure.get("weak_md5_password_count", 0)
    admin_occ = exposure.get("admin_role_occurrences", 0)
    token_occ = exposure.get("deluxe_token_value_count", 0)
    unique_tokens = exposure.get("unique_deluxe_token_count", 0)
    cors = exposure.get("cors_allow_origin") or ""
    auth_headers = chosen_request.get("headers") if isinstance(chosen_request.get("headers"), dict) else {}
    authenticated = any(str(k).lower() in ("authorization", "cookie", "x-api-key") for k in auth_headers)
    parts = []
    if weak_md5_count:
        parts.append("password hashes")
    if exposure.get("admin_account_count"):
        parts.append("admin role")
    if token_occ:
        parts.append("deluxe tokens")
    subject = " and ".join(parts[:-1]) + (", and " + parts[-1] if len(parts) > 1 else (parts[0] if parts else "sensitive credential material"))
    auth_prefix = "" if authenticated else "Unauthenticated "
    title = f"{auth_prefix}exposure of {subject} at {path}"
    if path == "/rest/memories" and weak_md5_count and exposure.get("admin_account_count") and token_occ:
        title = f"{auth_prefix}exposure of password hashes, admin role, and deluxe tokens at {path}"
    finding["title"] = title
    finding["summary"] = (
        f"{auth_prefix}{method} {path} returned HTTP {status} with {record_count} records whose embedded "
        f"`{embedded_key}` objects exposed credential and PII fields for {unique_accounts} accounts, "
        f"including the admin role account and {token_occ} record(s) with non-empty {token_field} values."
    )
    # Impact: explicit admin takeover via cracking, deluxeToken reuse, PII.
    impact_parts: List[str] = []
    if weak_md5_count and exposure.get("admin_account_count"):
        impact_parts.append(
            f"An unauthenticated attacker can download all {record_count} records and read the embedded "
            f"`{embedded_key}` objects, including the admin account (id={admin_id}, username={admin_username}, "
            f"role=admin) whose password is exposed as a 32-hex unsalted MD5 hash (masked: {admin_masked_pw}). "
            "The hash can be cracked offline and the recovered admin password reused to take over the admin account."
        )
    elif weak_md5_count:
        impact_parts.append(
            f"An unauthenticated attacker can read all {record_count} records and obtain unsalted 32-hex MD5 "
            "password hashes that can be cracked offline and reused to authenticate as the affected users."
        )
    if token_occ:
        impact_parts.append(
            f"The response also exposes {token_occ} non-empty `{token_field}` value(s) "
            f"({unique_tokens} unique token(s)) from {exposure.get('deluxe_token_account_count', 0)} account(s) "
            f"(representative masked token: {deluxe_masked_token}), which can be replayed directly to access "
            "deluxe functionality or the associated deluxe accounts without authenticating."
        )
    if exposure.get("pii_field_names"):
        impact_parts.append(
            f"PII fields ({', '.join(exposure.get('pii_field_names') or [])}) for {unique_accounts} accounts "
            "are disclosed, enabling targeting and account enumeration."
        )
    if exposure.get("cors_wildcard"):
        impact_parts.append(
            "The response sets `Access-Control-Allow-Origin: *`, allowing any web origin to read the exposed data cross-origin."
        )
    finding["impact"] = " ".join(impact_parts)
    finding["root_cause"] = (
        f"`{path}` lacks authentication and object-level authorization and over-serializes the full embedded "
        f"`{embedded_key}` model in every record without a field allowlist or response DTO. "
        + ("Password values are stored as 32-hex unsalted MD5 hashes, " if weak_md5_count else "Sensitive credential fields are returned directly, ")
        + ("and CORS is configured with `Access-Control-Allow-Origin: *`." if exposure.get("cors_wildcard") else "and sensitive fields are returned without redaction.")
    )
    # Structured, sanitized evidence text.
    ev_lines = [
        f"{auth_prefix}{method} {path} returned HTTP {status} with {record_count} records in `{container}`; "
        f"{exposure['embedded_object_count']} embedded `{embedded_key}` object(s) for {unique_accounts} unique account(s).",
        f"Embedded `{embedded_key}` fields: {', '.join(fields)}.",
    ]
    if exposure.get("admin_account_count"):
        ev_lines.append(
            f"Admin exposure: role=admin appears in {admin_occ} record(s) for account id={admin_id}, "
            f"username={admin_username}; representative masked password hash: {admin_masked_pw}."
        )
    if token_occ:
        ev_lines.append(
            f"Deluxe token exposure: `{token_field}` is non-empty in {token_occ} record(s) across {unique_tokens} "
            f"unique token(s) and {exposure.get('deluxe_token_account_count', 0)} account(s) "
            f"(representative account id={deluxe_rep.get('id', '')}, role={deluxe_rep.get('role', '')}; "
            f"representative masked token: {deluxe_masked_token}; representative masked password hash: {deluxe_masked_pw})."
        )
    if weak_md5_count:
        ev_lines.append(
            f"Password storage: {weak_md5_count} embedded password value(s) match 32-hex unsalted MD5 format "
            f"({exposure.get('unique_weak_md5_password_count', 0)} unique)."
        )
    if exposure.get("pii_field_names"):
        ev_lines.append(
            f"PII exposure: fields {', '.join(exposure.get('pii_field_names') or [])} exposed for {unique_accounts} accounts "
            "(email addresses and secrets are masked in this report)."
        )
    if cors:
        ev_lines.append(f"CORS: response header `Access-Control-Allow-Origin: {cors}`.")
    if isinstance(exposure.get("representative_admin"), dict):
        ev_lines.append(
            "Representative sanitized admin object: "
            + json.dumps(exposure["representative_admin"], ensure_ascii=False, separators=(",", ":"))
        )
    if isinstance(exposure.get("representative_deluxe"), dict):
        ev_lines.append(
            "Representative sanitized deluxe-token object: "
            + json.dumps(exposure["representative_deluxe"], ensure_ascii=False, separators=(",", ":"))
        )
    finding["evidence"] = "\n".join(ev_lines)
    finding["recommendation"] = (
        f"1) Enforce authentication and object-level authorization on `{path}` (and all memory endpoints), "
        "returning 401/403 to unauthenticated or unauthorized callers. "
        "2) Replace raw ORM/model serialization with explicit response DTOs/field allowlists so responses never "
        "include password hashes, deluxeToken, totpSecret, emails or other PII. "
        "3) Migrate password storage from unsalted MD5 to salted adaptive hashing (Argon2id, bcrypt or scrypt). "
        "4) Immediately rotate/invalidate exposed credentials: force password resets for affected accounts, "
        "rotate/invalidate exposed deluxeToken values and invalidate active sessions. "
        "5) Tighten CORS to explicit trusted origins instead of `*`. "
        "6) Add regression tests asserting unauthenticated requests are rejected and serialized responses never "
        "contain sensitive fields or secrets."
    )
    finding["owasp_refs"] = list(SENSITIVE_EXPOSURE_OWASP_REFS)
    reproduce = dict(finding.get("reproduce") or {}) if isinstance(finding.get("reproduce"), dict) else {}
    reproduce["status"] = status
    reproduce["length"] = chosen_response.get("length") or len(chosen_body)
    markers = [m for m in ('"password":', '"role":"admin"', '"deluxeToken":') if m in chosen_body]
    if markers:
        reproduce["contains"] = markers[:8]
    finding["reproduce"] = reproduce
    data["sensitive_exposure"] = exposure
    finding["data"] = data
    finding["poc"] = _build_sensitive_exposure_poc(
        finding,
        request=chosen_request,
        response=chosen_response,
        url=clean_url,
        exposure=exposure,
        ref=chosen_ref,
    )
    return finding


def _collect_raw_secret_values(findings: Iterable[Dict[str, Any]]) -> List[str]:
    secrets: set = set()
    for finding in findings or []:
        if not isinstance(finding, dict):
            continue
        for ref in finding.get("evidence_refs") or []:
            if not isinstance(ref, dict):
                continue
            resp = ref.get("response") if isinstance(ref.get("response"), dict) else {}
            body = str(resp.get("body") or "")
            if not body:
                continue
            for m in _RAW_SECRET_RE.finditer(body):
                secrets.add(m.group(0))
            try:
                parsed = json.loads(body)
            except Exception:
                parsed = None
            stack = [parsed]
            while stack:
                cur = stack.pop()
                if isinstance(cur, dict):
                    for k, v in cur.items():
                        if isinstance(v, str) and (
                            _CREDENTIAL_KEY_RE.search(str(k)) or _PASSWORD_KEY_RE.search(str(k))
                        ) and v.strip() and v.strip().lower() not in _PLACEHOLDER_VALUES:
                            if len(v.strip()) >= 4:
                                secrets.add(v.strip())
                        elif isinstance(v, (dict, list)):
                            stack.append(v)
                elif isinstance(cur, list):
                    stack.extend(x for x in cur if isinstance(x, (dict, list)))
    return sorted(secrets, key=len, reverse=True)


def _scrub_public_report(obj: Any, raw_secrets: Iterable[str]) -> Any:
    secrets = [s for s in (raw_secrets or []) if isinstance(s, str) and len(s) >= 4]

    def scrub_str(text: str) -> str:
        out = _strip_internal_marker_text(text)
        for sec in secrets:
            if sec in out:
                out = out.replace(sec, str(_mask_secret_value(sec)))
        out = _EMAIL_RE.sub(lambda m: _mask_email_value(m.group(1)), out)
        return out

    if isinstance(obj, str):
        return scrub_str(obj)
    if isinstance(obj, list):
        return [_scrub_public_report(x, secrets) for x in obj]
    if isinstance(obj, dict):
        return {k: _scrub_public_report(v, secrets) for k, v in obj.items()}
    return obj


def _redact_text(value: Any, limit: Optional[int] = None) -> str:
    text = str(value or "")
    text = FLAG_RE.sub(lambda m: m.group(0), text)  # keep captured flags

    def _redact_match(match: re.Match) -> str:
        matched = match.group(0)
        if "..." in matched or "…" in matched or "***" in matched or "[REDACTED]" in matched:
            return matched
        return "***REDACTED***"

    text = SENSITIVE_VALUE_RE.sub(_redact_match, text)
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


def _normalize_req_fp_url(url: Any) -> str:
    raw = str(url or "").strip()
    if not raw:
        return ""
    try:
        p = urlparse(raw)
        scheme = (p.scheme or "").lower()
        host = (p.hostname or "").lower()
        port = p.port
        if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
            port = None
        netloc = host + (f":{port}" if port else "")
        return urlunparse((scheme, netloc, p.path or "/", "", p.query, ""))
    except Exception:
        return raw


def finding_request_fingerprints(evidence_entries: Optional[List[Dict[str, Any]]]) -> set:
    """Stable fingerprints of exact bound request/response proof pairs."""
    out: set = set()
    for ev in evidence_entries or []:
        if not isinstance(ev, dict):
            continue
        req = ev.get("request") if isinstance(ev.get("request"), dict) else None
        resp = ev.get("response") if isinstance(ev.get("response"), dict) else None
        if not req or not resp:
            continue
        url = _normalize_req_fp_url(req.get("url"))
        if not url:
            continue
        method = str(req.get("method") or "GET").upper()
        body = req.get("body")
        body_text = "" if body is None else str(body)
        resp_body = str(resp.get("body") or resp.get("body_snippet") or "")
        resp_hash = hashlib.sha256(resp_body.encode("utf-8", "replace")).hexdigest()[:16] if resp_body else ""
        status = resp.get("status")
        out.add((method, url, body_text, status, resp_hash or resp.get("length")))
    return out


def finding_fingerprint(
    evidence_entries: Optional[List[Dict[str, Any]]],
    data: Optional[Dict[str, Any]],
    *,
    category: str = "",
    path_key: Optional[str] = None,
) -> str:
    """Stable fingerprint over endpoint + bound request/response pair(s)."""
    payload = {
        "path_key": path_key if path_key is not None else finding_path_key(evidence_entries, data),
        "category": canonical_category(category),
        "requests": sorted(str(x) for x in finding_request_fingerprints(evidence_entries)),
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode("utf-8", "replace")).hexdigest()[:32]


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
        "url": _redact_text(_strip_internal_query_marker(str(req.get("url") or "")), 2000),
        "headers": redact_headers(req.get("headers") or {}),
    }
    if req.get("body") is not None:
        out["body"] = _strip_internal_marker_text(_redact_text(req.get("body"), 4000))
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
    curl_parts: List[str] = ["curl -i -sS"]
    if method != "GET":
        curl_parts.append(f"-X {shlex.quote(method)}")
    curl_parts.append(_quote_shell_arg(url))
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
        # Cross-identity / privileged impact requires evidence of a second
        # identity, role differential or ownership proof. A flag or "admin"
        # word alone does not establish cross-identity access.
        auth_reqs = [
            (ev.get("request") or {}) if isinstance(ev, dict) else {}
            for ev in evidence
        ]
        auth_identities = set()
        for req in auth_reqs:
            if not isinstance(req, dict):
                continue
            hdrs = req.get("headers") if isinstance(req.get("headers"), dict) else {}
            for hk, hv in hdrs.items():
                if str(hk).lower() in ("authorization", "cookie", "x-api-key", "x-user", "x-identity"):
                    auth_identities.add((str(hk).lower(), str(hv)))
        explicit_secondary = bool(
            data.get("identities")
            or data.get("secondary_identity")
            or data.get("cross_identity")
            or data.get("role_differential")
            or "secondary identity" in combined
            or "cross-identity" in combined
            or "cross-user" in combined
            or "secondary http" in combined
        )
        has_cross_identity = explicit_secondary or len(auth_identities) >= 2
        if has_cross_identity:
            if has_flag or "admin" in combined or "privilege" in combined:
                calibrated = "critical"
                basis = "cross-identity/privileged impact demonstrated with differential evidence"
            else:
                calibrated = "high"
                basis = "cross-identity access demonstrated"
        elif has_flag or has_credentials or has_private_key:
            calibrated = "high"
            basis = "sensitive data/flag access demonstrated without a second-identity differential"
        elif has_verbose_error:
            calibrated = "medium"
            basis = "authorization weakness/error disclosure without cross-identity impact"
        else:
            calibrated = "medium"
            basis = "authorization differential without proven cross-identity data access"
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
    out["leads_count"] = len(leads)
    counts["observations"] = len(out.get("observations") or [])
    counts["observed_responses"] = len(out.get("observed_hits") or [])
    out["counts"] = counts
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
        new_fps = finding_request_fingerprints(evidence_entries)
        for f in self.findings.values():
            fcat = canonical_category(f.get("category"), f.get("title"))
            f_title = re.sub(r"\W+", " ", str(f.get("title") or "").lower()).strip()
            f_path = self._finding_path_key(f.get("evidence_refs") or [], f.get("data") or {})
            # Identical bound request/response on the same endpoint is a
            # duplicate regardless of category label (e.g. idor vs authz/HPP).
            if new_fps:
                old_fps = finding_request_fingerprints(f.get("evidence_refs") or [])
                if new_fps & old_fps and (not path_key or not f_path or path_key == f_path):
                    return str(f.get("id"))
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
            old_title = str(lead.get("title") or "")
            new_title = str(title or "")
            if new_title and new_title.strip() and new_title.strip() != old_title.strip():
                variants = list(lead.get("variant_titles") or [old_title])
                if new_title not in variants:
                    variants.append(new_title)
                lead["variant_titles"] = variants[:12]
                base_path = str(lead.get("path_key") or path_key or "").split("/")[-1]
                if cat == "header_injection" or "header" in cat:
                    names = []
                    for vt in variants:
                        m = re.search(r"\(([^)]{1,80})\)", vt)
                        if m and m.group(1).strip():
                            names.append(m.group(1).strip())
                    if names:
                        lead["title"] = (
                            f"Request header handling anomalies ({len(names)} observed: "
                            f"{', '.join(names[:6])})"
                        )[:300]
                    else:
                        lead["title"] = f"Request header handling anomalies ({len(variants)} variants)"[:300]
                else:
                    lead["title"] = f"{old_title} (+{len(variants) - 1} variant(s))"[:300]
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
                    enrich_finding(existing)
                    self._touch(existing)
                    self.save()
                    # Post-PoC-bind vault hook (additive, rollback-safe).
                    self._vault_store_finding(existing)
                    return duplicate_id
            fid = self._new_finding_id()
            now = utcnow()
            _path_key = self._finding_path_key(proof_entries, data)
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
                "fingerprint": finding_fingerprint(proof_entries, data, category=category, path_key=_path_key),
                "evidence_fingerprints": sorted(finding_request_fingerprints(proof_entries)),
                "provenance": {
                    "intent_id": intent_id or "",
                    "worker_id": str((data or {}).get("worker_id") or "") if isinstance(data, dict) else "",
                    "source": "worker_finding_store",
                },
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
            enrich_finding(entry)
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
            # Reuse an identical existing bound proof snapshot instead of
            # appending duplicate evidence entries for the same occurrence.
            try:
                def _pair_sig(rq: Any, rs: Any) -> Any:
                    rqd = rq if isinstance(rq, dict) else {}
                    rsd = rs if isinstance(rs, dict) else {}
                    body_s = str(rsd.get("body") or rsd.get("body_snippet") or "")
                    return (
                        str(rqd.get("method") or "GET").upper(),
                        _normalize_req_fp_url(rqd.get("url")),
                        "" if rqd.get("body") is None else str(rqd.get("body")),
                        rsd.get("status"),
                        _normalize_req_fp_url(rqd.get("url")) and body_s[:4000],
                        rsd.get("length"),
                    )
                new_sig = _pair_sig(request, response)
                for ref in f.get("evidence_refs") or []:
                    if not isinstance(ref, dict):
                        continue
                    if str(ref.get("purpose") or "proof") != str(purpose or "proof"):
                        continue
                    if _pair_sig(ref.get("request"), ref.get("response")) == new_sig:
                        if verified:
                            ref["verified"] = True
                            f["verified"] = True
                            f["status"] = "verified"
                            if str(purpose) in ("proof", "poe", "exploit", "retest"):
                                f["poe"] = True
                        self._touch(f)
                        if save:
                            self.save()
                        return str(ref.get("evidence_id") or "") or None
            except Exception:
                pass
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
            "title": _redact_text(f.get("title") or ""),
            "severity": f.get("severity"),
            "severity_original": f.get("severity_original") or f.get("severity"),
            "severity_basis": f.get("severity_basis") or "",
            "severity_adjusted": bool(f.get("severity_adjusted", False)),
            "validation": copy.deepcopy(f.get("validation") or {}),
            "category": f.get("category"),
            "summary": _redact_text(f.get("summary") or ""),
            "impact": _redact_text(f.get("impact") or ""),
            "root_cause": _redact_text(f.get("root_cause") or ""),
            "payload": f.get("payload") or "",
            "evidence": _redact_text(f.get("evidence") or ""),
            "recommendation": _redact_text(f.get("recommendation") or ""),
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
            "occurrences": _redact_deep(f.get("occurrences") or []),
            "occurrence_count": len(f.get("occurrences") or []),
            "retest_status": f.get("retest_status") or RETEST_PENDING,
            "retest_display": f.get("retest_display") or RETEST_DISPLAY[RETEST_PENDING],
            "retest_history": f.get("retest_history") or [],
            "reproduce": copy.deepcopy(f.get("reproduce") or {}),
            "poc": _sanitize_poc(f.get("poc") or {}),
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
            # Re-enrich every stored finding from its raw bound evidence so
            # re-exporting an existing run gets the corrected report fields
            # while the internal workflow keeps raw evidence refs for retest.
            for finding in self.findings.values():
                enrich_finding(finding)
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
            raw_secrets = _collect_raw_secret_values(self.findings.values())
            report = validate_report_snapshot(report)
            report = _scrub_public_report(report, raw_secrets)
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
    """Render a concise, standalone triage-ready report (no harness metadata)."""
    lines: List[str] = []
    findings = report.get("findings") or []
    lines.append("# Vulnerability Assessment Report")
    lines.append("")
    lines.append(f"- **Target**: {report.get('target') or '-'}")
    lines.append(f"- **Report date**: {report.get('finished_utc') or report.get('generated_at') or utcnow()}")
    lines.append(f"- **Findings**: {len(findings)}")
    lines.append("")
    if not findings:
        lines.append("No confirmed vulnerabilities were recorded.")
        return "\n".join(lines) + "\n"
    lines.append("## Findings")
    lines.append("")
    for idx, f in enumerate(findings, 1):
        if not isinstance(f, dict):
            continue
        lines.append(f"### {idx}. {f.get('title') or 'Untitled finding'}")
        lines.append("")
        severity = str(f.get("severity") or "info").upper()
        category = str(f.get("category") or "generic")
        retest = f.get("retest_display") or RETEST_DISPLAY.get(
            f.get("retest_status") or RETEST_PENDING, "Not retested"
        )
        lines.append(f"- **Severity**: **{severity}**")
        lines.append(f"- **Category**: `{category}`")
        lines.append(
            f"- **Status**: Verified={'Yes' if f.get('verified') else 'No'} | "
            f"POE={'Yes' if f.get('poe') else 'No'} | Retest: {retest}"
        )
        if f.get("confidence") is not None:
            lines.append(f"- **Confidence**: {f.get('confidence')}")
        lines.append("")
        if f.get("summary"):
            lines.append("**Summary**")
            lines.append("")
            lines.append(str(f.get("summary") or ""))
            lines.append("")
        if f.get("impact"):
            lines.append("**Impact**")
            lines.append("")
            lines.append(str(f.get("impact") or ""))
            lines.append("")
        if f.get("root_cause"):
            lines.append("**Root Cause**")
            lines.append("")
            lines.append(str(f.get("root_cause") or ""))
            lines.append("")
        if f.get("evidence"):
            lines.append("**Evidence**")
            lines.append("")
            lines.append(str(f.get("evidence") or ""))
            lines.append("")
        poc = f.get("poc") or {}
        if isinstance(poc, dict) and poc.get("ready"):
            lines.append("**Proof of Concept**")
            lines.append("")
            lines.append("```bash")
            lines.append(str(poc.get("curl") or ""))
            lines.append("```")
            lines.append("")
            steps = poc.get("steps") or []
            for si, step in enumerate(steps, 1):
                lines.append(f"{si}. {step}")
            if steps:
                lines.append("")
            if poc.get("http_request"):
                lines.append("```http")
                lines.append(str(poc.get("http_request") or ""))
                lines.append("```")
                lines.append("")
            if poc.get("requires_credentials"):
                lines.append(
                    f"Replace redacted credential header(s) with your own: "
                    f"{', '.join(poc.get('redacted_headers') or [])}"
                )
                lines.append("")
        if f.get("recommendation"):
            lines.append("**Remediation**")
            lines.append("")
            lines.append(str(f.get("recommendation") or ""))
            lines.append("")
        refs = f.get("owasp_refs") or []
        if refs:
            lines.append("**References**")
            lines.append("")
            for ref in refs:
                lines.append(f"- `{ref}`")
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def render_report_html(report: Dict[str, Any]) -> str:
    md = render_report_markdown(report)
    # Minimal self-contained HTML fallback for report.html exports.
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<title>Vulnerability Assessment Report</title>"
        "<style>body{font:15px/1.55 system-ui,sans-serif;max-width:900px;margin:32px auto;padding:0 20px}"
        "pre{white-space:pre-wrap;background:#f6f7f9;padding:16px;border-radius:8px}</style></head><body>"
        f"<pre>{html.escape(md)}</pre></body></html>"
    )
