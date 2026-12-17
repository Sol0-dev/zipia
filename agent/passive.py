"""Passive response-analysis layer for Zipia agent tasks.

Runs on *every* observed response (not only anomalies) and extracts discovery
data that is persisted into the shared asset graph:

  * custom response headers (outside the standard-header allowlist)
  * new same-origin URL/API endpoints found in bodies, headers and JS
  * new parameter names from URLs, forms, JSON and JS
  * cookies (flags + JWT header/claims, values hashed/truncated)
  * secrets/credentials via known prefixes + Shannon-entropy detection
    (raw values are NEVER stored: only sha256 hash + last-4 preview)
  * SSRF supporting signals (in-band fingerprints, timing differentials) and
    OOB confirmation as the only "confirmed" confidence level

The module is deliberately pure/stateless: callers pass a request/response
snapshot and receive a redacted discovery dict.
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qsl, urljoin, urlparse

STANDARD_RESPONSE_HEADERS = {
    "date",
    "server",
    "connection",
    "keep-alive",
    "transfer-encoding",
    "te",
    "trailer",
    "upgrade",
    "content-type",
    "content-length",
    "content-encoding",
    "content-language",
    "content-location",
    "content-disposition",
    "content-range",
    "accept-ranges",
    "cache-control",
    "expires",
    "pragma",
    "age",
    "etag",
    "last-modified",
    "if-match",
    "if-none-match",
    "if-modified-since",
    "if-unmodified-since",
    "vary",
    "location",
    "set-cookie",
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "x-xss-protection",
    "referrer-policy",
    "content-security-policy",
    "content-security-policy-report-only",
    "permissions-policy",
    "cross-origin-embedder-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
    "alt-svc",
    "via",
    "warning",
    "allow",
    "link",
    "refresh",
    "retry-after",
    "www-authenticate",
    "proxy-authenticate",
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "access-control-allow-methods",
    "access-control-allow-headers",
    "access-control-expose-headers",
    "access-control-max-age",
    "access-control-request-method",
    "access-control-request-headers",
}

STATIC_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".bmp",
    ".css", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".map",
    ".mp4", ".webm", ".mp3", ".wav", ".pdf", ".zip", ".tar", ".gz",
)

PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_])/(?:api|rest|graphql|gql|v\d+|admin|internal|auth|oauth|"
    r"users?|accounts?|billing|orders?|items?|products?|settings|debug|metrics|"
    r"health|actuator|swagger|openapi|files?|uploads?|download|export|search|"
    r"login|logout|register|profile|session|tokens?|keys?)[A-Za-z0-9_./{}:?&=%\-]*",
    re.I,
)
ABS_URL_RE = re.compile(r"https?://[^\s\"'<>\\]{4,240}", re.I)
HTML_ATTR_RE = re.compile(
    r"""(?:href|src|action)\s*=\s*["']([^"'#]{1,240})["']""", re.I
)
HTML_INPUT_NAME_RE = re.compile(
    r"""<(?:input|select|textarea|button)\b[^>]*\bname\s*=\s*["']([^"']+)["']""",
    re.I,
)
JS_CALL_RE = re.compile(
    r"""(?:fetch|axios(?:\.(?:get|post|put|delete|patch))?)\s*\(\s*["'`]([^"'`]{1,240})["'`]""",
    re.I,
)
JS_METHOD_RE = re.compile(r"""axios\.(get|post|put|delete|patch)\s*\(""", re.I)
QUERY_PARAM_RE = re.compile(r"[?&]([A-Za-z_][A-Za-z0-9_\-]{1,39})=")
JS_PARAM_OBJ_RE = re.compile(
    r"""(?:params|data|body|query)\s*:\s*\{([^{}]{1,600})\}""", re.I
)
JS_OBJ_KEY_RE = re.compile(r"""["']?([A-Za-z_][A-Za-z0-9_\-]{1,39})["']?\s*:""")

JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}")
SET_COOKIE_SPLIT_RE = re.compile(r",(?=\s*[A-Za-z0-9_\-]+\s*=)")
TOKEN_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/=_-]{24,}")

SECRET_PATTERNS: List[Tuple[str, "re.Pattern[str]"]] = [
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("aws_secret_key", re.compile(
        r"(?i)aws[_\- ]?secret[_\- ]?(?:access[_\- ]?)?key\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{30,})"
    )),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("github_token", re.compile(
        r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"
    )),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("gitlab_token", re.compile(r"\bglpat-[A-Za-z0-9_-]{16,}\b")),
    ("generic_secret_assignment", re.compile(
        r"(?i)\b(?:api[_-]?key|secret|token|password|passwd|client[_-]?secret)\b"
        r"\s*[:=]\s*['\"]?([A-Za-z0-9+/=_.\-]{16,})"
    )),
]

SENSITIVE_HEADER_RE = re.compile(
    r"(?i)(authorization|proxy-authorization|set-cookie|cookie|auth|token|secret|"
    r"api[-_]?key|key|session|password|passwd|credential|signature)"
)
METHOD_FROM_RE = re.compile(r"axios\.(post|put|delete|patch)", re.I)

JWT_ROLE_CLAIMS = {
    "role", "roles", "scope", "scopes", "admin", "is_admin", "isadmin",
    "permissions", "perms", "groups", "priv", "privileges", "privilege",
    "level", "access", "entitlements",
}

METADATA_FINGERPRINTS: List[Tuple[str, "re.Pattern[str]"]] = [
    ("aws_metadata", re.compile(
        r"(?i)(ami-id|instance-id|iam/security-credentials|accessKeyId|secretAccessKey|"
        r"instance-profile|placement/availability-zone)"
    )),
    ("gcp_metadata", re.compile(r"(?i)(computeMetadata|serviceAccounts|project-id|instance/service-accounts)")),
    ("azure_metadata", re.compile(r"(?i)(azure.*metadata|instance/compute|subscriptionId|resourceGroupName)")),
    ("internal_service_banner", re.compile(
        r"(?i)(internal (?:admin|service|panel|api)|kubernetes dashboard|kube-system|"
        r"<title>[^<]*(?:admin|internal|dashboard)[^<]*</title>)"
    )),
]
INTERNAL_TARGET_RE = re.compile(
    r"(?i)(?:https?|gopher|dict|file|ftp)://(?:"
    r"169\.254\.169\.254|metadata\.google\.internal|"
    r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
    r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|"
    r"192\.168\.\d{1,3}\.\d{1,3}|"
    r"127\.\d{1,3}\.\d{1,3}\.\d{1,3}|localhost|\[::1\]|0\.0\.0\.0)"
    r"(?:[/:?#][^\s\"'<>)]*)?"
)


def _digest(value: str) -> str:
    return hashlib.sha256(str(value).encode("utf-8", "replace")).hexdigest()[:16]


def _last4(value: str) -> str:
    return value[-4:] if len(value) >= 8 else ""


def _redacted_preview(value: str) -> str:
    h = _digest(value)
    l4 = _last4(value)
    return f"sha256:{h}…{l4}" if l4 else f"sha256:{h}"


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    n = float(len(text))
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def _safe_header_value(name: str, value: str) -> Dict[str, Any]:
    raw = str(value or "")
    is_sensitive = bool(SENSITIVE_HEADER_RE.search(str(name or "")))
    if not is_sensitive:
        for _typ, rx in SECRET_PATTERNS:
            m = rx.search(raw)
            if m:
                is_sensitive = True
                break
    if is_sensitive:
        return {"value": _redacted_preview(raw), "value_hash": _digest(raw), "redacted": True}
    # Still avoid leaking any embedded token-like string in a custom header.
    safe = raw
    for _typ, rx in SECRET_PATTERNS:
        safe = rx.sub(lambda m: _redacted_preview(m.group(0)), safe)
    if len(safe) > 240:
        safe = safe[:240] + "…"
    return {"value": safe, "value_hash": _digest(raw), "redacted": False}


def _b64url_json(part: str) -> Any:
    try:
        pad = "=" * (-len(part) % 4)
        raw = base64.urlsafe_b64decode((part + pad).encode("ascii"))
        return json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        return None


def _redact_claims(obj: Any, depth: int = 0) -> Any:
    if depth > 4:
        return "…"
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for k, v in list(obj.items())[:40]:
            lk = str(k).lower()
            if any(tok in lk for tok in ("secret", "password", "passwd", "token", "private", "key")):
                out[str(k)] = "***REDACTED***"
            elif isinstance(v, str) and len(v) > 120:
                out[str(k)] = v[:80] + "…"
            else:
                out[str(k)] = _redact_claims(v, depth + 1)
        return out
    if isinstance(obj, list):
        return [_redact_claims(v, depth + 1) for v in obj[:20]]
    if isinstance(obj, str) and len(obj) > 120:
        return obj[:80] + "…"
    return obj


def decode_jwt_unverified(token: str) -> Dict[str, Any]:
    """Decode a JWT header/payload without verifying its signature."""
    parts = str(token or "").strip().split(".")
    if len(parts) != 3:
        return {}
    header = _b64url_json(parts[0])
    payload = _b64url_json(parts[1])
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return {}
    return {
        "header": _redact_claims(header),
        "payload": _redact_claims(payload),
        "claim_names": sorted(str(k) for k in payload.keys())[:40],
        "role_claims": sorted(str(k) for k in payload.keys() if str(k).lower() in JWT_ROLE_CLAIMS),
        "alg": str(header.get("alg") or ""),
    }


# ---------------------------------------------------------------------------
# Extractors
# ---------------------------------------------------------------------------
def extract_custom_headers(headers: Any) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not isinstance(headers, dict):
        return out
    seen = set()
    for raw_name, raw_value in headers.items():
        name = str(raw_name)
        lname = name.strip().lower()
        if not lname or lname in STANDARD_RESPONSE_HEADERS:
            continue
        if lname.startswith(("access-control-", "content-")) and lname != "content-type":
            # content-* and CORS headers are standard HTTP surface.
            continue
        if lname in seen:
            continue
        seen.add(lname)
        val = raw_value[0] if isinstance(raw_value, list) and raw_value else raw_value
        safe = _safe_header_value(lname, str(val if val is not None else ""))
        out.append({"name": name[:120], "name_lower": lname, **safe})
        if len(out) >= 30:
            break
    return out


def extract_cookies(headers: Any) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not isinstance(headers, dict):
        return out
    lines: List[str] = []
    for k, v in headers.items():
        if str(k).lower() != "set-cookie":
            continue
        vals = v if isinstance(v, list) else [v]
        for item in vals:
            text = str(item or "")
            if text:
                lines.extend(p for p in SET_COOKIE_SPLIT_RE.split(text) if p.strip())
    seen = set()
    for line in lines[:30]:
        parts = [p.strip() for p in line.split(";") if p.strip()]
        if not parts or "=" not in parts[0]:
            continue
        name, value = parts[0].split("=", 1)
        name = name.strip()
        if not name:
            continue
        attrs = parts[1:]
        attr_names = {a.split("=", 1)[0].strip().lower(): (a.split("=", 1)[1].strip() if "=" in a else True) for a in attrs}
        flags = {
            "HttpOnly": "httponly" in attr_names,
            "Secure": "secure" in attr_names,
            "SameSite": attr_names.get("samesite") if attr_names.get("samesite") not in (None, True) else "",
            "Path": attr_names.get("path") if attr_names.get("path") not in (None, True) else "",
            "Domain": attr_names.get("domain") if attr_names.get("domain") not in (None, True) else "",
            "Max-Age": attr_names.get("max-age") if attr_names.get("max-age") not in (None, True) else "",
        }
        jwt = decode_jwt_unverified(value) if JWT_RE.fullmatch(value.strip()) or value.count(".") == 2 and value.startswith("eyJ") else {}
        low_name = name.lower()
        if jwt:
            looks_like = "jwt"
        elif any(tok in low_name for tok in ("csrf", "xsrf")):
            looks_like = "csrf"
        elif any(tok in low_name for tok in ("sess", "sid", "auth", "token", "connect")) or len(value) >= 16:
            looks_like = "session"
        else:
            looks_like = "unknown"
        key = (name.lower(), _digest(value))
        if key in seen:
            continue
        seen.add(key)
        out.append(
            {
                "name": name[:120],
                "flags": {k: v for k, v in flags.items() if v not in ("", False, None)},
                "looks_like": looks_like,
                "value_hash": _digest(value),
                "last4": _last4(value),
                "redacted_value": _redacted_preview(value),
                **({"decoded_claims": jwt} if jwt else {}),
            }
        )
    return out


def _same_origin(url: str, base: str) -> bool:
    try:
        a, b = urlparse(url), urlparse(base)
        if not a.scheme or not a.netloc:
            return False
        if a.scheme not in ("http", "https"):
            return False
        return (a.hostname or "").lower() == (b.hostname or "").lower() and (
            a.port or (443 if a.scheme == "https" else 80)
        ) == (b.port or (443 if b.scheme == "https" else 80))
    except Exception:
        return False


def _has_static_ext(path: str) -> bool:
    low = (path or "").lower()
    return any(low.endswith(ext) for ext in STATIC_EXTENSIONS)


def _normalize_candidate_url(raw: str, base_url: str, source: str, method: str = "GET") -> Optional[Dict[str, Any]]:
    text = str(raw or "").strip().strip("'\"")
    if not text or text.startswith(("#", "javascript:", "mailto:", "tel:", "data:", "blob:")):
        return None
    text = text.replace("\\/", "/")
    text = re.sub(r"\$\{[^}]*\}", "1", text)
    text = re.sub(r"\{[A-Za-z0-9_\-]+\}", "1", text)
    text = re.sub(r"/:([A-Za-z0-9_\-]+)", "/1", text)
    try:
        absolute = urljoin(base_url, text)
        p = urlparse(absolute)
    except Exception:
        return None
    if p.scheme not in ("http", "https") or not p.netloc:
        return None
    if not _same_origin(absolute, base_url):
        return None
    if _has_static_ext(p.path or ""):
        # JS bundles are still mined for text, but not queued as endpoints.
        return None
    clean = p._replace(fragment="").geturl()
    low = (p.path or "").lower()
    is_api = bool(
        re.search(r"/(?:api|rest|graphql|gql|v\d+|internal|admin|auth|oauth|actuator|swagger|openapi)(?:/|$)", low)
    ) or source in ("fetch", "axios", "js", "json")
    return {
        "url": clean[:500],
        "path": p.path or "/",
        "method": str(method or "GET").upper(),
        "source": source,
        "is_api": is_api,
    }


def extract_endpoints(
    body: str,
    headers: Any,
    base_url: str,
    limit: int = 25,
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    seen = set()

    def add(raw: str, source: str, method: str = "GET") -> None:
        item = _normalize_candidate_url(raw, base_url, source, method)
        if not item:
            return
        key = (item["method"], item["url"])
        if key in seen:
            return
        seen.add(key)
        out.append(item)

    if isinstance(headers, dict):
        for k, v in headers.items():
            lk = str(k).lower()
            if lk == "location":
                add(str(v), "header")
            elif lk == "link":
                for m in re.finditer(r"<([^>]+)>", str(v or "")):
                    add(m.group(1), "header")
    text = str(body or "")
    for m in HTML_ATTR_RE.finditer(text):
        add(m.group(1), "html")
    for m in HTML_ATTR_RE.finditer(text):
        pass
    for m in JS_CALL_RE.finditer(text):
        add(m.group(1), "fetch")
    for m in JS_METHOD_RE.finditer(text):
        pass
    for m in ABS_URL_RE.finditer(text):
        add(m.group(0), "text")
    for m in PATH_RE.finditer(text):
        add(m.group(0), "js" if "=" in text[:200] or "function" in text[:400] else "text")
    return out[:limit]


def _collect_json_keys(obj: Any, out: set, depth: int = 0) -> None:
    if depth > 4:
        return
    if isinstance(obj, dict):
        for k, v in list(obj.items())[:60]:
            name = str(k)
            if re.match(r"^[A-Za-z_][A-Za-z0-9_\-]{0,39}$", name):
                out.add(name)
            if isinstance(v, (dict, list)):
                _collect_json_keys(v, out, depth + 1)
    elif isinstance(obj, list):
        for v in obj[:20]:
            if isinstance(v, (dict, list)):
                _collect_json_keys(v, out, depth + 1)


def extract_parameters(
    body: str,
    headers: Any,
    base_url: str,
    endpoints: Optional[Iterable[Dict[str, Any]]] = None,
    limit: int = 60,
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    seen = set()

    def add(name: str, location: str, source: str, endpoint_url: str = "") -> None:
        name = str(name or "").strip()
        if not name or len(name) > 60:
            return
        key = (name.lower(), location)
        if key in seen:
            return
        seen.add(key)
        out.append(
            {
                "name": name,
                "location": location,
                "source": source,
                "endpoint_hint": endpoint_url[:400],
                "type_guess": "json" if location == "json" else ("number" if name.lower().endswith("id") else "string"),
            }
        )

    text = str(body or "")
    # Query parameters from the observed URL and discovered URLs.
    urls = [base_url] + [e.get("url") or "" for e in (endpoints or [])]
    for u in urls:
        try:
            p = urlparse(u)
            for k, _v in parse_qsl(p.query, keep_blank_values=True)[:40]:
                add(k, "query", "url", u)
        except Exception:
            pass
    # HTML forms.
    for m in HTML_INPUT_NAME_RE.finditer(text):
        add(m.group(1), "body", "form", base_url)
    # JSON bodies.
    ctype = ""
    if isinstance(headers, dict):
        for k, v in headers.items():
            if str(k).lower() == "content-type":
                ctype = str(v).lower()
    stripped = text.lstrip()[:50000]
    if "json" in ctype or stripped.startswith(("{", "[")):
        try:
            obj = json.loads(text[:200000])
            keys: set = set()
            _collect_json_keys(obj, keys)
            for k in sorted(keys)[:40]:
                add(k, "json", "json_body", base_url)
        except Exception:
            pass
    # Query parameters embedded in discovered URLs / JS.
    for m in QUERY_PARAM_RE.finditer(text[:200000]):
        add(m.group(1), "query", "js" if "function" in text[:400] or "fetch" in text[:800] else "body", base_url)
    # Object keys in fetch/axios parameter blocks.
    if re.search(r"(?i)(fetch\s*\(|axios\.)", text):
        for m in JS_PARAM_OBJ_RE.finditer(text):
            for km in JS_OBJ_KEY_RE.finditer(m.group(1)):
                add(km.group(1), "json", "js", base_url)
    return out[:limit]


def extract_secrets(
    body: str,
    headers: Any,
    js_url: str = "",
    endpoint: str = "",
    limit: int = 12,
) -> List[Dict[str, Any]]:
    """Find secret-like material; return only hash/last-4 metadata."""
    found: List[Dict[str, Any]] = []
    seen_hash = set()
    occupied: List[Tuple[int, int]] = []

    def where_for(text: str, offset: int, header_mode: bool = False) -> Dict[str, Any]:
        if header_mode:
            return {"endpoint": endpoint, "where": "header", "offset": int(offset)}
        low_before = text[max(0, offset - 400):offset].lower()
        if "<!--" in low_before or "/*" in low_before:
            loc = "comment"
        elif "stack" in low_before or "traceback" in low_before or "exception" in low_before:
            loc = "error_message"
        elif js_url:
            loc = "js_file"
        else:
            loc = "body"
        return {"endpoint": endpoint, "where": loc, "offset": int(offset), "js_file": js_url[:240]}

    def record(secret_type: str, value: str, pattern_matched: str, text: str, offset: int, header_mode: bool = False) -> None:
        if not value or len(value) < 6:
            return
        h = _digest(value)
        if h in seen_hash:
            return
        seen_hash.add(h)
        ent = round(_entropy(value), 2)
        found.append(
            {
                "type": "api_key" if "key" in secret_type or "token" in secret_type else (
                    "credential" if secret_type in ("generic_secret_assignment", "aws_secret_key", "private_key") else "secret"
                ),
                "secret_type": secret_type,
                "pattern_matched": pattern_matched[:80],
                "entropy_score": ent,
                "location": where_for(text, offset, header_mode=header_mode),
                "redacted_value": _redacted_preview(value),
                "value_hash": h,
                "last4": _last4(value),
                "length": len(value),
                "masked_preview": (value[:2] + "…" + _last4(value)) if len(value) > 8 else "***",
            }
        )

    text = str(body or "")
    for stype, rx in SECRET_PATTERNS:
        for m in rx.finditer(text):
            start, end = m.span(1) if m.lastindex else m.span(0)
            value = m.group(1) if m.lastindex else m.group(0)
            occupied.append((start, end))
            record(stype, value, rx.pattern[:60], text, start)
            if len(found) >= limit:
                break
        if len(found) >= limit:
            break

    # Custom headers can carry API keys too.
    if isinstance(headers, dict):
        for k, v in headers.items():
            lk = str(k).lower()
            if lk in STANDARD_RESPONSE_HEADERS:
                continue
            val = str(v or "")
            if not val or len(val) < 12:
                continue
            hit = bool(SENSITIVE_HEADER_RE.search(str(k)))
            for _st, rx in SECRET_PATTERNS:
                if rx.search(val):
                    hit = True
                    break
            if hit:
                record("header_credential", val.strip(), f"custom-header:{str(k)[:40]}", str(v), 0, header_mode=True)
            if len(found) >= limit:
                break

    # Entropy-based generic detection for unlabeled base64/hex/token strings.
    if len(found) < limit:
        for m in TOKEN_CANDIDATE_RE.finditer(text):
            if len(found) >= limit:
                break
            start, end = m.span(0)
            if any(s <= start < e for s, e in occupied):
                continue
            token = m.group(0)
            if re.fullmatch(r"\d+", token) or re.fullmatch(r"[A-Za-z]+", token):
                continue
            low = token.lower()
            if any(tok in low for tok in ("example", "changeme", "placeholder", "your_", "xxxx", "null", "undefined", "application", "javascript")):
                continue
            is_hex = bool(re.fullmatch(r"[0-9a-fA-F]+", token))
            ent = _entropy(token)
            if is_hex and (len(token) < 32 or ent < 3.0):
                continue
            if not is_hex and (len(token) < 24 or ent < 3.8):
                continue
            record(
                "high_entropy_hex" if is_hex else "high_entropy_token",
                token,
                f"entropy>={3.0 if is_hex else 3.8}",
                text,
                start,
            )
    return found[:limit]


# ---------------------------------------------------------------------------
# SSRF signal classification
# ---------------------------------------------------------------------------
def find_internal_target(request: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Return the first internal/cloud-metadata target found in the request."""
    if not isinstance(request, dict):
        return None
    candidates: List[Tuple[str, str]] = []
    for key in ("url", "body"):
        val = str(request.get(key) or "")
        if val:
            candidates.append((key if key == "url" else "body", val))
    headers = request.get("headers")
    if isinstance(headers, dict):
        for k, v in headers.items():
            candidates.append((f"header:{k}", str(v or "")))
    for where, text in candidates:
        m = INTERNAL_TARGET_RE.search(text)
        if m:
            return {
                "target_payload": m.group(0)[:300],
                "injection_point": where,
            }
    return None


def analyze_ssrf_signals(
    request: Dict[str, Any],
    response: Dict[str, Any],
    *,
    elapsed_ms: Optional[float] = None,
    baseline_ms: Optional[float] = None,
    baseline_body: str = "",
    oob_confirmed: bool = False,
    evidence_ref: str = "",
) -> List[Dict[str, Any]]:
    """Classify SSRF probes into supporting signals vs OOB-confirmed proof."""
    target = find_internal_target(request)
    if not target and not oob_confirmed:
        return []
    injection = target.get("injection_point") if target else "unknown"
    payload = target.get("target_payload") if target else ""
    resp = response if isinstance(response, dict) else {}
    body = str(resp.get("body") or resp.get("body_snippet") or "")
    headers = resp.get("headers") if isinstance(resp.get("headers"), dict) else {}
    probes: List[Dict[str, Any]] = []
    base_body = str(baseline_body or "")
    base_key = f"{injection}|{payload}"

    def add(signal_type: str, confidence: str, detail: str) -> None:
        probes.append(
            {
                "probe_key": base_key,
                "target_payload": payload,
                "injection_point": injection,
                "signal_type": signal_type,
                "confidence": confidence,
                "detail": detail[:400],
                "evidence_ref": str(evidence_ref or "")[:200],
            }
        )

    if oob_confirmed:
        # OOB callback correlation is the only confirmed SSRF signal.
        add("oob_confirmed", "confirmed", "unique OOB callback correlated to this probe")
    if target:
        hay = body + "\n" + str(headers.get("server") or "")
        for name, rx in METADATA_FINGERPRINTS:
            m = rx.search(hay)
            if not m:
                continue
            if base_body and m.group(0) in base_body:
                continue
            add(
                "in_band_reflected",
                "likely" if name.endswith("_metadata") else "suspected",
                f"response matches {name} fingerprint {m.group(0)[:80]!r}",
            )
            break
        server = str(headers.get("server") or "")
        if server and base_body and server.lower() not in base_body.lower():
            add("in_band_reflected", "suspected", f"unexpected Server header {server[:80]}")
        if elapsed_ms is not None and baseline_ms is not None:
            try:
                elapsed = float(elapsed_ms)
                baseline = float(baseline_ms)
                threshold = max(1000.0, baseline * 3.0)
                if elapsed - baseline >= threshold:
                    add(
                        "timing_differential",
                        "likely" if elapsed - baseline >= threshold * 2 else "suspected",
                        f"elapsed {elapsed:.0f}ms vs baseline {baseline:.0f}ms (delta {elapsed - baseline:.0f}ms)",
                    )
            except (TypeError, ValueError):
                pass
    return probes


# ---------------------------------------------------------------------------
# Top-level extraction
# ---------------------------------------------------------------------------
def analyze_response(
    request: Optional[Dict[str, Any]],
    response: Optional[Dict[str, Any]],
    *,
    elapsed_ms: Optional[float] = None,
    baseline_ms: Optional[float] = None,
    baseline_body: str = "",
    oob_confirmed: bool = False,
    evidence_ref: str = "",
    vault: Optional[Any] = None,
) -> Dict[str, Any]:
    """Passively extract discovery + SSRF signals from one HTTP response."""
    req = request if isinstance(request, dict) else {}
    resp = response if isinstance(response, dict) else {}
    base_url = str(req.get("url") or resp.get("url") or "")
    body = str(resp.get("body") or resp.get("body_snippet") or "")
    headers = resp.get("headers") if isinstance(resp.get("headers"), dict) else {}
    js_url = base_url if (urlparse(base_url).path or "").lower().endswith(".js") else ""
    custom_headers = extract_custom_headers(headers)
    cookies = extract_cookies(headers)
    endpoints = extract_endpoints(body, headers, base_url)
    parameters = extract_parameters(body, headers, base_url, endpoints)
    secrets = extract_secrets(body, headers, js_url=js_url, endpoint=base_url)
    ssrf_probes = analyze_ssrf_signals(
        req,
        resp,
        elapsed_ms=elapsed_ms,
        baseline_ms=baseline_ms,
        baseline_body=baseline_body,
        oob_confirmed=oob_confirmed,
        evidence_ref=evidence_ref,
    )
    api_endpoints = [e for e in endpoints if e.get("is_api")]
    result = {
        "endpoint": base_url,
        "custom_headers": custom_headers,
        "endpoints": endpoints,
        "api_endpoints": api_endpoints,
        "parameters": parameters,
        "secrets": secrets,
        "cookies": cookies,
        "ssrf_probes": ssrf_probes,
        "ssrf_indicators": ssrf_probes,
        "stats": {
            "custom_headers": len(custom_headers),
            "endpoints": len(endpoints),
            "api_endpoints": len(api_endpoints),
            "parameters": len(parameters),
            "secrets": len(secrets),
            "cookies": len(cookies),
            "ssrf_probes": len(ssrf_probes),
        },
    }
    if vault is not None:
        try:
            vault.ingest({**result, "_request": req})
        except Exception:
            pass
    return result
