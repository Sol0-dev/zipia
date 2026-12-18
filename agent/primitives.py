"""Active header, auth/authz, cookie/JWT and JSON-body testing primitives.

These primitives are generic and data-driven: they consume discovery output
(custom endpoint / parameter / cookie / JWT metadata) and produce bounded,
single-purpose active tests with explicit expected observables.  They never
hardcode target-specific paths, hostnames or payload answers.
"""
from __future__ import annotations

import base64
import copy
import json
from urllib.parse import unquote
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlparse

from .workflow import judge_response, response_summary

AUTH_PATH_RE = re.compile(r"(?i)(?:^|/)(?:login|signin|sign-in|auth|session|token|register|signup|sign-up|users?/login|users?/register|oauth|account)(?:/|$)")
AUTH_BODY_KEYS = ("username", "password", "email", "user", "pass", "passwd", "credential", "token")
JSON_AUTH_ENDPOINT_HINTS = (
    "/login",
    "/signin",
    "/sign-in",
    "/auth/login",
    "/api/login",
    "/api/auth/login",
    "/api/v1/login",
    "/session",
    "/api/session",
    "/api/token",
    "/register",
    "/signup",
    "/sign-up",
    "/auth/register",
    "/api/register",
    "/api/auth/register",
    "/api/v1/register",
)
SECURITY_HEADER_NAMES = (
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "strict-transport-security",
    "referrer-policy",
)
GENERIC_REQUEST_HEADERS = (
    ("X-Forwarded-For", "127.0.0.1"),
    ("X-Forwarded-Host", "zipia-canary.invalid"),
    ("X-Original-URL", "/zipia-canary"),
    ("X-Rewrite-URL", "/zipia-canary"),
    ("X-HTTP-Method-Override", "OPTIONS"),
)
ID_LIKE_PARAM_RE = re.compile(r"(?i)(?:^id$|_id$|^uid$|user.?id|account.?id|order.?id|item.?id|object.?id|number$|^key$)")


def _b64url_decode(part: str) -> bytes:
    pad = "=" * (-len(part) % 4)
    return base64.urlsafe_b64decode((part + pad).encode("ascii", "ignore"))


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def jwt_decode_unverified(token: str) -> Dict[str, Any]:
    """Decode JWT header/payload without verifying signature."""
    parts = str(token or "").strip().split(".")
    if len(parts) < 2:
        return {}
    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8", "replace"))
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8", "replace"))
    except Exception:
        return {}
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return {}
    return {"header": header, "payload": payload, "alg": str(header.get("alg") or ""), "signature": parts[2] if len(parts) > 2 else ""}


def jwt_claim_analysis(token: str) -> Dict[str, Any]:
    """Analyze JWT claims for role/privilege and common hygiene issues."""
    decoded = jwt_decode_unverified(token)
    if not decoded:
        return {"valid_structure": False, "issues": [], "role_claims": {}}
    header = decoded["header"]
    payload = decoded["payload"]
    issues: List[str] = []
    alg = str(header.get("alg") or "").lower()
    if alg in ("none", ""):
        issues.append("alg_none_or_missing")
    if alg.startswith("hs") and any(k in header for k in ("jwk", "jku")):
        issues.append("header_key_material_reference")
    if not payload.get("exp"):
        issues.append("missing_exp")
    if not payload.get("iss"):
        issues.append("missing_issuer")
    role_claims = {
        k: payload[k]
        for k in payload
        if str(k).lower() in {"role", "roles", "admin", "is_admin", "isadmin", "scope", "scopes", "permissions", "groups", "priv", "privileges", "level"}
    }
    if role_claims:
        issues.append("contains_role_privilege_claims")
    return {
        "valid_structure": True,
        "header": header,
        "payload": payload,
        "alg": alg,
        "role_claims": role_claims,
        "issues": issues,
    }


def jwt_mutations(token: str, max_mutations: int = 4) -> List[Dict[str, Any]]:
    """Create bounded cookie/JWT mutation tests (alg-none, claim tamper)."""
    decoded = jwt_decode_unverified(token)
    if not decoded:
        return []
    out: List[Dict[str, Any]] = []
    header = copy.deepcopy(decoded["header"])
    payload = copy.deepcopy(decoded["payload"])
    alg = str(header.get("alg") or "").lower()
    if alg != "none":
        h = dict(header)
        h["alg"] = "none"
        tok = f"{_b64url_encode(json.dumps(h, separators=(',', ':')).encode())}.{_b64url_encode(json.dumps(payload, separators=(',', ':')).encode())}."
        out.append(
            {
                "mutation": "alg_none",
                "token": tok,
                "technique": "JWT alg:none signature bypass mutation",
                "expected_observable": "request accepted without valid signature (status/body differs from anonymous denial)",
                "rationale": "JWT header advertises a signed algorithm; test signature verification with alg=none",
            }
        )
    role_keys = [k for k in payload if str(k).lower() in {"role", "roles", "admin", "is_admin", "isadmin", "scope", "scopes", "permissions", "groups", "priv", "privileges", "level"}]
    tampered = copy.deepcopy(payload)
    changed = False
    for k in role_keys:
        val = tampered.get(k)
        if isinstance(val, bool):
            tampered[k] = True
            changed = True
        elif isinstance(val, (int, float)):
            tampered[k] = max(int(val), 1) + 1
            changed = True
        elif isinstance(val, list):
            tampered[k] = list(dict.fromkeys([str(x) for x in val] + ["admin", "administrator"]))
            changed = True
        else:
            tampered[k] = "admin"
            changed = True
    if not role_keys:
        for key in ("role", "admin", "is_admin"):
            tampered[key] = "admin" if key in ("role",) else True
            changed = True
    if changed and len(out) < max_mutations:
        tok = f"{_b64url_encode(json.dumps(header, separators=(',', ':')).encode())}.{_b64url_encode(json.dumps(tampered, separators=(',', ':')).encode())}.{decoded.get('signature') or ''}"
        out.append(
            {
                "mutation": "claim_tamper",
                "token": tok,
                "claims": {k: tampered[k] for k in list(role_keys or ["role", "admin", "is_admin"])[:6]},
                "technique": "JWT role/privilege claim tamper replay",
                "expected_observable": "elevated authorization or different access than original identity",
                "rationale": "JWT contains role/privilege claims; test whether the server trusts unsigned/modified claims",
            }
        )
    return out[:max_mutations]


def parse_set_cookies(headers: Any) -> List[Dict[str, Any]]:
    if not isinstance(headers, dict):
        return []
    raw_vals: List[str] = []
    for k, v in headers.items():
        if str(k).lower() == "set-cookie":
            if isinstance(v, list):
                raw_vals.extend(str(x) for x in v)
            else:
                raw_vals.append(str(v))
    out: List[Dict[str, Any]] = []
    for raw in raw_vals:
        # Split combined Set-Cookie values cautiously (only comma before name=).
        parts = re.split(r",(?=\s*[A-Za-z0-9_\-]+\s*=)", raw)
        for part in parts:
            segs = [s.strip() for s in part.split(";") if s.strip()]
            if not segs or "=" not in segs[0]:
                continue
            name, value = segs[0].split("=", 1)
            attrs = {s.split("=", 1)[0].strip().lower(): (s.split("=", 1)[1].strip() if "=" in s else True) for s in segs[1:]}
            flags = {
                "Secure": "secure" in attrs,
                "HttpOnly": "httponly" in attrs,
                "SameSite": str(attrs.get("samesite") or ""),
                "Domain": attrs.get("domain") or "",
                "Path": attrs.get("path") or "",
            }
            issues: List[str] = []
            if not flags["Secure"]:
                issues.append("missing_secure")
            if not flags["HttpOnly"]:
                issues.append("missing_httponly")
            if not flags["SameSite"]:
                issues.append("missing_samesite")
            elif str(flags["SameSite"]).lower() == "none" and not flags["Secure"]:
                issues.append("samesite_none_without_secure")
            jwt_info = jwt_claim_analysis(value) if value.count(".") == 2 and len(value) > 20 else {}
            out.append(
                {
                    "name": name.strip(),
                    "value": value.strip(),
                    "flags": flags,
                    "issues": issues,
                    "looks_like_jwt": bool(jwt_info.get("valid_structure")),
                    "jwt": jwt_info,
                }
            )
    return out


def cookie_jwt_tests(headers_or_cookies: Any, *, max_tests: int = 6) -> List[Dict[str, Any]]:
    """Build active cookie/JWT replay and mutation tests from Set-Cookie/cookies."""
    cookies: List[Dict[str, Any]] = []
    if isinstance(headers_or_cookies, dict):
        cookies = parse_set_cookies(headers_or_cookies)
    elif isinstance(headers_or_cookies, list):
        cookies = [c for c in headers_or_cookies if isinstance(c, dict) and c.get("name")]
    tests: List[Dict[str, Any]] = []
    for cookie in cookies:
        name = str(cookie.get("name") or "")
        value = str(cookie.get("value") or "")
        if not name:
            continue
        if cookie.get("looks_like_jwt"):
            info = cookie.get("jwt") or jwt_claim_analysis(value)
            for mut in jwt_mutations(value):
                tests.append(
                    {
                        "primitive": "cookie_jwt",
                        "location": "cookie",
                        "cookie_name": name,
                        "header_name": "Cookie",
                        "header_value": f"{name}={mut['token']}",
                        "payload": mut["token"],
                        "mutation": mut["mutation"],
                        "technique": mut["technique"],
                        "rationale": mut["rationale"],
                        "expected_observable": mut["expected_observable"],
                        "jwt_issues": list(info.get("issues") or []),
                    }
                )
                if len(tests) >= max_tests:
                    return tests
        else:
            tests.append(
                {
                    "primitive": "cookie_jwt",
                    "location": "cookie",
                    "cookie_name": name,
                    "header_name": "Cookie",
                    "header_value": f"{name}=zipia-cookie-canary-1",
                    "payload": "zipia-cookie-canary-1",
                    "mutation": "cookie_value_replay",
                    "technique": "cookie value canary replay",
                    "rationale": "active replay of discovered cookie with canary value to observe handling/reflection/access delta",
                    "expected_observable": "status/body/access change or reflected canary compared to baseline",
                    "cookie_issues": list(cookie.get("issues") or []),
                }
            )
            if len(tests) >= max_tests:
                return tests
    return tests


def active_header_injection_tests(
    headers: Optional[Iterable[Any]] = None,
    *,
    max_tests: int = 8,
) -> List[Dict[str, Any]]:
    """Build active request-header injection tests (custom + proxy/debug headers)."""
    tests: List[Dict[str, Any]] = []
    seen: set = set()
    names: List[Tuple[str, str]] = []
    for raw in headers or []:
        if isinstance(raw, dict):
            name = str(raw.get("name") or "").strip()
        elif isinstance(raw, (list, tuple)) and raw:
            name = str(raw[0] or "").strip()
        else:
            name = str(raw or "").strip()
        if name and name.lower() not in ("host", "content-length", "connection", "cookie", "authorization"):
            names.append((name, "zipia-header-canary-1"))
    names.extend(GENERIC_REQUEST_HEADERS)
    for name, value in names:
        if not name or name.lower() in seen:
            continue
        seen.add(name.lower())
        tests.append(
            {
                "primitive": "header",
                "location": "header",
                "header_name": name,
                "payload": value,
                "technique": f"active request header probe ({name})",
                "rationale": f"test whether request header {name} is reflected, trusted for routing/override, or changes response handling",
                "expected_observable": f"status/body/header change or reflection of canary for {name}",
            }
        )
        if len(tests) >= max_tests:
            break
    return tests


def json_body_param_tests(body: Any, param: str = "", payload: str = "zipia-json-canary-1") -> List[Dict[str, Any]]:
    """Create JSON-body parameter test variants preserving other fields."""
    if not param:
        return []
    parsed: Any = None
    if isinstance(body, (dict, list)):
        parsed = copy.deepcopy(body)
    elif isinstance(body, str) and body.strip():
        try:
            parsed = json.loads(body)
        except Exception:
            parsed = None
    if parsed is None:
        parsed = {param: "zipia-baseline"}
    tests: List[Dict[str, Any]] = []
    variants = [
        ("string", payload),
        ("null", None),
        ("array", [payload]),
        ("object", {"probe": payload}),
    ]
    for kind, value in variants:
        mutated = copy.deepcopy(parsed)
        if isinstance(mutated, dict):
            mutated[param] = value
            body_text = json.dumps(mutated, ensure_ascii=False, separators=(",", ":"))
            tests.append(
                {
                    "primitive": "json_body",
                    "location": "json",
                    "param": param,
                    "payload": str(value) if value is not None else "null",
                    "body": body_text,
                    "value_type": kind,
                    "technique": f"JSON body parameter {kind} test",
                    "rationale": "active JSON-body parameter test preserving other JSON fields",
                    "expected_observable": "status/shape/error/reflection delta for JSON body parameter",
                }
            )
    return tests


def json_auth_tests(
    endpoints: Optional[Iterable[Any]] = None,
    *,
    username: str = "",
    password: str = "",
    base_url: str = "",
    max_tests: int = 6,
) -> List[Dict[str, Any]]:
    """Build JSON login/register/credential handling request descriptors.

    Endpoints come from discovery when provided; otherwise generic auth path
    candidates are resolved against the target origin.
    """
    candidates: List[Tuple[str, str]] = []
    seen: set = set()
    for item in endpoints or []:
        if isinstance(item, dict):
            url = str(item.get("url") or "")
            method = str(item.get("method") or "POST").upper()
        elif isinstance(item, str):
            url = item
            method = "POST"
        else:
            continue
        if not url or not (AUTH_PATH_RE.search(urlparse(url).path or "") or any(k in str(item).lower() for k in AUTH_BODY_KEYS)):
            continue
        key = (method, url)
        if key not in seen:
            seen.add(key)
            candidates.append(key)
    if not candidates and base_url:
        p = urlparse(base_url)
        origin = f"{p.scheme}://{p.netloc}" if p.scheme and p.netloc else base_url.rstrip("/")
        for path in JSON_AUTH_ENDPOINT_HINTS:
            key = ("POST", origin.rstrip("/") + path)
            if key not in seen:
                seen.add(key)
                candidates.append(key)
    tests: List[Dict[str, Any]] = []
    for method, url in candidates[:max_tests]:
        path = urlparse(url).path.lower()
        kind = "register" if any(k in path for k in ("register", "signup", "sign-up")) else "login"
        body = (
            {"email": username, "username": username, "password": password}
            if kind == "register"
            else {"email": username, "username": username, "password": password}
        )
        if "email" not in path and username and "@" not in username:
            body.pop("email", None)
        tests.append(
            {
                "primitive": "json_auth",
                "location": "json",
                "auth_kind": kind,
                "method": method,
                "url": url,
                "headers": {"Content-Type": "application/json", "Accept": "application/json"},
                "body": json.dumps(body, ensure_ascii=False, separators=(",", ":")),
                "payload": json.dumps(body, ensure_ascii=False, separators=(",", ":")),
                "technique": f"JSON {kind} endpoint credential handling test",
                "rationale": f"discovered/derived JSON {kind} surface; test credential payload handling and token/cookie issuance",
                "expected_observable": "JSON token/cookie issuance, validation error schema, or auth bypass behavior",
            }
        )
    return tests


def id_like_param(name: str) -> bool:
    return bool(ID_LIKE_PARAM_RE.search(str(name or "")))


def authz_differential_plan(
    url: str,
    method: str = "GET",
    param: str = "",
    location: str = "query",
    payloads: Optional[Iterable[str]] = None,
) -> List[Dict[str, Any]]:
    """Build two-identity/anonymous authorization comparison descriptors."""
    ids = [str(p) for p in (payloads or ["1", "2"])][:3]
    return [
        {
            "primitive": "authz",
            "location": location or "query",
            "param": param,
            "url": url,
            "method": str(method or "GET").upper(),
            "payload": pid,
            "identity_checks": ["primary", "secondary", "anonymous"],
            "technique": "primary vs secondary vs anonymous authorization differential",
            "rationale": "compare same object identifier across two identities and anonymous",
            "expected_observable": "secondary/anonymous receives matching content or privileged fields compared to primary",
        }
        for pid in ids
    ]


def primitive_tests_from_discovery(
    analysis: Optional[Dict[str, Any]] = None,
    target_url: str = "",
    *,
    discovered_endpoints: Optional[Iterable[Any]] = None,
    username: str = "",
    password: str = "",
) -> Dict[str, List[Dict[str, Any]]]:
    """Wire generic active primitives from passive discovery output."""
    analysis = analysis if isinstance(analysis, dict) else {}
    req = analysis.get("_request") if isinstance(analysis.get("_request"), dict) else {}
    headers = {}
    if isinstance(analysis.get("_response_headers"), dict):
        headers = analysis["_response_headers"]
    headers_out = {
        "header_tests": active_header_injection_tests(analysis.get("custom_headers") or []),
        "cookie_jwt_tests": cookie_jwt_tests(headers) if headers else cookie_jwt_tests(analysis.get("cookies") or []),
        "json_body_tests": [],
        "authz_tests": [],
        "json_auth_tests": json_auth_tests(discovered_endpoints or analysis.get("endpoints") or [], username=username, password=password, base_url=target_url),
    }
    params = analysis.get("parameters") or []
    for p in params:
        if not isinstance(p, dict):
            continue
        name = str(p.get("name") or "")
        loc = str(p.get("location") or "query").lower()
        if loc == "json" and name:
            headers_out["json_body_tests"].extend(json_body_param_tests({}, name))
        if id_like_param(name) and target_url:
            headers_out["authz_tests"].extend(authz_differential_plan(target_url, param=name, location=loc))
    # JWT cookies can also be discovered in cookie records with decoded claims.
    for c in analysis.get("cookies") or []:
        if isinstance(c, dict) and (c.get("looks_like") == "jwt" or c.get("decoded_claims")):
            if not headers_out["cookie_jwt_tests"]:
                headers_out["cookie_jwt_tests"].extend(cookie_jwt_tests([c]))
    return headers_out


VOLATILE_RESPONSE_HEADERS = {
    "date",
    "content-length",
    "etag",
    "last-modified",
    "vary",
    "connection",
    "keep-alive",
    "transfer-encoding",
    "age",
    "expires",
    "cache-control",
    "x-request-id",
    "x-trace-id",
    "x-correlation-id",
    "server-timing",
    "alt-svc",
    "nel",
    "report-to",
}


def evaluate_primitive_response(
    baseline: Optional[Dict[str, Any]],
    response: Optional[Dict[str, Any]],
    payload: str,
    *,
    primitive: str = "",
    baseline_headers: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Judge one primitive response using the unified judge predicates."""
    judgment = judge_response(baseline or {}, response or {}, payload)
    delta = judgment.get("delta") or {}
    extra_signals: List[str] = []
    resp = response if isinstance(response, dict) else {}
    headers = resp.get("headers") if isinstance(resp.get("headers"), dict) else {}
    if primitive == "header":
        low_h = {str(k).lower(): str(v) for k, v in headers.items()}
        base_h = {str(k).lower(): str(v) for k, v in (baseline_headers or {}).items()}
        changed = [
            k
            for k in set(low_h) | set(base_h)
            if k not in VOLATILE_RESPONSE_HEADERS and low_h.get(k) != base_h.get(k)
        ]
        reflected_headers = [
            k for k, v in low_h.items() if payload and len(payload) >= 4 and payload in str(v)
        ]
        body_text = str(resp.get("body") or "")
        body_reflected = bool(
            payload and len(payload) >= 4 and (payload in body_text or unquote(payload) in body_text)
        )
        predicates = {
            str(p.get("name")): bool(p.get("passed"))
            for p in (judgment.get("predicates") or [])
            if isinstance(p, dict)
        }
        behavior_changed = bool(
            predicates.get("status_changed")
            or predicates.get("body_changed")
            or predicates.get("shape_changed")
            or predicates.get("new_error_signature")
            or predicates.get("new_error_header")
        )
        for k in reflected_headers:
            extra_signals.append(f"header_canary_reflected:{k}")
        if body_reflected and not reflected_headers:
            extra_signals.append("header_injection_body_reflection")
        if reflected_headers or body_reflected:
            if judgment.get("evidence_level") != "strong":
                judgment["evidence_level"] = "strong"
                judgment["decision"] = "escalate_targeted"
                judgment["rationale"] = "request header canary reflected in the response"
        elif changed and behavior_changed:
            # Non-volatile header change plus a real status/body delta is a
            # conditional observation, never a standalone strong/verified hit.
            extra_signals.append("header_injection_behavior_change")
            if judgment.get("evidence_level") in (None, "none", "inert"):
                judgment["evidence_level"] = "weak"
                judgment["decision"] = "conditional_variant"
                judgment["rationale"] = "request header changed response headers together with a body/status delta"
        # Header diff alone (especially volatile headers) never creates a signal.
    elif primitive == "cookie_jwt":
        status = int(resp.get("status") or 0)
        base_status = int((baseline or {}).get("status") or 0)
        if status and status not in (401, 403) and base_status in (401, 403):
            extra_signals.append("cookie_jwt_auth_bypass")
            judgment["evidence_level"] = "strong"
            judgment["decision"] = "escalate_targeted"
    judgment["signals"] = sorted(set(list(judgment.get("signals") or []) + extra_signals))
    judgment["primitive"] = primitive
    judgment["response"] = response_summary(response or {}, payload)
    return judgment


__all__ = [
    "AUTH_PATH_RE",
    "active_header_injection_tests",
    "cookie_jwt_tests",
    "parse_set_cookies",
    "jwt_decode_unverified",
    "jwt_claim_analysis",
    "jwt_mutations",
    "json_body_param_tests",
    "json_auth_tests",
    "id_like_param",
    "authz_differential_plan",
    "primitive_tests_from_discovery",
    "evaluate_primitive_response",
]
