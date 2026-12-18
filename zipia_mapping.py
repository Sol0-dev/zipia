#!/usr/bin/env python3
"""Endpoint and parameter mapping for zipia.

This module runs before vulnerability fuzzing. It maps the reachable same-origin
surface from the seed request using:

- HTML links, forms and input/select/textarea field names
- inline JavaScript and linked JS bundles (quoted API paths)
- robots.txt and sitemap.xml
- OpenAPI / Swagger JSON documents (parameters and JSON/form request bodies)
- shallow JSON response field discovery

The result is a structured endpoint map plus a balanced set of fuzz targets:
one target per discovered endpoint parameter (query, path, form, JSON body or
header).  Each target keeps a FUZZ placeholder so the existing ffuf engine can
test every endpoint/parameter pair, not only the original seed parameter.
"""
from __future__ import annotations

import copy
import json
import os
import re
import time
from collections import deque
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any, Callable, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

try:
    import zipia_v7
except Exception:  # pragma: no cover
    zipia_v7 = None  # type: ignore

from zipia_wordlists import (
    COMMON_ENDPOINT_PATHS,
    SUBDOMAIN_WORDLIST,
    collect_historical_urls,
    common_endpoint_candidates,
    inventory_subdomains,
    normalize_hostname,
)

TEST = "TEST"
SKIP = "SKIP"
DEFER = "DEFER"
TESTABILITY_DECISIONS = (TEST, SKIP, DEFER)

STATIC_EXT_RE = re.compile(
    r"\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|avif|bmp|woff2?|ttf|eot|otf|"
    r"mp4|webm|mp3|wav|ogg|pdf|zip|gz|tgz|tar|rar|7z|exe|dll|so|dmg|iso)$",
    re.I,
)
DANGEROUS_PATH_RE = re.compile(
    r"(?:^|/)(?:logout|log-out|signout|sign-out|delete|destroy|remove|drop|truncate|"
    r"shutdown|reboot|reset-password|reset_password)(?:/|$|\?)",
    re.I,
)
DYNAMIC_SEGMENT_RE = re.compile(
    r"^(?:\d{1,12}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|"
    r"[0-9a-f]{24,64})$",
    re.I,
)
CSRF_FIELD_RE = re.compile(r"^(?:csrf|csrf_token|csrfmiddlewaretoken|_token|authenticity_token|__requestverificationtoken)$", re.I)
SKIP_FIELD_TYPES = {"submit", "button", "reset", "image", "file", "hidden"}
SAFE_METHODS = {"GET", "POST", "PUT", "PATCH", "HEAD", "OPTIONS"}
DOC_PATHS = (
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
    "/api-docs",
    "/api/swagger.json",
    "/api/openapi.json",
)
_JS_QUOTED_RE = re.compile(
    r"""(["'`])((?:(?:https?://)[^"'`\s<>]{4,220})|(?:(?:/|\.\./)[A-Za-z0-9_\-./{}()\[\]$:@!&=%+~,;*?]{1,200}))\1"""
)
_SITEMAP_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)
_ROBOTS_URL_RE = re.compile(r"^(?:Sitemap|Allow|Disallow)\s*:\s*(\S+)", re.I | re.M)
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_NUMERIC_ID_RE = re.compile(r"^\d{1,12}$")

# Risk tagging is intentionally deterministic and cheap: rank and tag the
# mapped surface *before* any LLM or fuzzing budget is spent.
_ID_PARAM_RE = re.compile(
    r"(?:^|[_-])(?:id|uid|uuid|guid|user|owner|account|note|order|item|"
    r"basket|cart|product|resource|object|record|doc|file_?id)(?:$|[_-])",
    re.I,
)
_URL_PARAM_RE = re.compile(
    r"(?:^|[_-])(?:url|uri|link|href|src|source|target|dest|destination|next|"
    r"redirect|return|returnurl|callback|webhook|host|hostname|domain|proxy|"
    r"fetch|image|avatar|site)(?:$|[_-])",
    re.I,
)
_FILE_PARAM_RE = re.compile(
    r"(?:^|[_-])(?:file|filename|path|filepath|dir|directory|folder|template|"
    r"page|doc|document|download|upload|include|view|read|load|resource)(?:$|[_-])",
    re.I,
)
_TEXT_PARAM_RE = re.compile(
    r"(?:^|[_-])(?:q|query|search|term|filter|sort|order|where|name|title|"
    r"comment|message|text|body|email|description|input|value|data|json|"
    r"format|lang|locale|category|tag)(?:$|[_-])",
    re.I,
)
_SECRET_PARAM_RE = re.compile(
    r"(?:^|[_-])(?:password|passwd|pass|secret|token|apikey|api_?key|auth|"
    r"session|cookie|key)(?:$|[_-])",
    re.I,
)
_ADMIN_PATH_RE = re.compile(r"(?:^|/)(?:admin|internal|manage|management|staff|debug|config|settings)(?:/|$)", re.I)
_AUTH_PATH_RE = re.compile(r"(?:^|/)(?:login|logout|signin|signup|register|token|oauth|auth|session)(?:/|$)", re.I)
_STATE_CHANGE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

STANDARD_REQUEST_HEADERS = {
    "host", "connection", "content-length", "transfer-encoding", "expect",
    "accept", "accept-encoding", "accept-language", "user-agent", "referer",
    "origin", "content-type", "cache-control", "pragma", "upgrade-insecure-requests",
    "te", "dnt", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "sec-fetch-user",
    "if-none-match", "if-modified-since",
}
STANDARD_RESPONSE_HEADERS = {
    "date", "server", "connection", "keep-alive", "transfer-encoding", "content-length",
    "content-type", "content-encoding", "content-language", "cache-control", "expires",
    "vary", "pragma", "etag", "last-modified", "accept-ranges", "age", "via",
}
SENSITIVE_HEADER_RE = re.compile(
    r"(?:authorization|proxy-authorization|cookie|set-cookie|token|secret|api[-_]?key|auth)",
    re.I,
)
_COOKIE_HEADER_RE = re.compile(r"^Cookie$", re.I)


def _redact_header_value(name: str, value: str) -> str:
    if SENSITIVE_HEADER_RE.search(str(name or "")):
        return "***REDACTED***"
    return str(value or "")[:120]


def _is_custom_request_header(name: str) -> bool:
    return str(name or "").strip().lower() not in STANDARD_REQUEST_HEADERS


def _is_custom_response_header(name: str) -> bool:
    low = str(name or "").strip().lower()
    return low not in STANDARD_RESPONSE_HEADERS and low != "set-cookie"


RISK_WEIGHTS = {
    "bola-candidate": 14,
    "ssrf-candidate": 14,
    "lfi-candidate": 13,
    "injection-candidate": 10,
    "sqli-candidate": 9,
    "xss-candidate": 7,
    "open-redirect-candidate": 8,
    "header-injection-candidate": 8,
    "path-parameter": 7,
    "object-id": 8,
    "search": 5,
    "sensitive-input": 10,
    "auth-surface": 8,
    "state-changing": 10,
    "admin-surface": 12,
    "object-endpoint": 7,
    "error-anomaly": 12,
    "auth-required": 5,
    "reflection": 8,
}


def classify_param_tags(
    name: str,
    location: str = "",
    sample: str = "",
    field_type: str = "",
) -> List[str]:
    """Return compact, explainable risk tags for one mapped parameter."""
    name = str(name or "")
    sample = str(sample or "")
    tags: List[str] = []

    def add(tag: str) -> None:
        if tag not in tags:
            tags.append(tag)

    if _TEXT_PARAM_RE.search(name):
        add("injection-candidate")
        if re.search(r"(?:^|[_-])(?:q|query|search|term|filter|sort|where)(?:$|[_-])", name, re.I):
            add("search")
            add("sqli-candidate")
        if re.search(r"(?:^|[_-])(?:name|title|comment|message|text|body|description)(?:$|[_-])", name, re.I):
            add("xss-candidate")
    if _ID_PARAM_RE.search(name) or _NUMERIC_ID_RE.match(sample.strip()) or _UUID_RE.match(sample.strip()):
        add("bola-candidate")
        add("object-id")
    if location == "path":
        add("path-parameter")
        add("bola-candidate")
    if _URL_PARAM_RE.search(name) or re.match(r"^https?://", sample.strip(), re.I):
        add("ssrf-candidate")
        if re.search(r"(?:url|uri|redirect|next|return|link|callback)", name, re.I):
            add("open-redirect-candidate")
    if _FILE_PARAM_RE.search(name):
        add("lfi-candidate")
    if _SECRET_PARAM_RE.search(name):
        add("sensitive-input")
        add("auth-surface")
    if location == "header":
        add("header-injection-candidate")
    if field_type and field_type.lower() in ("password", "email"):
        add("sensitive-input" if field_type.lower() == "password" else "injection-candidate")
    return tags


def classify_endpoint_tags(
    method: str,
    path: str,
    status: Optional[int] = None,
    param_tags: Sequence[str] = (),
) -> List[str]:
    tags: List[str] = []

    def add(tag: str) -> None:
        if tag not in tags:
            tags.append(tag)

    path = str(path or "/")
    method = str(method or "GET").upper()
    if method in _STATE_CHANGE_METHODS:
        add("state-changing")
    if _ADMIN_PATH_RE.search(path):
        add("admin-surface")
    if _AUTH_PATH_RE.search(path):
        add("auth-surface")
    if DYNAMIC_SEGMENT_RE.search(path):
        add("object-endpoint")
    if status in (401, 403):
        add("auth-required")
    elif status is not None and int(status) >= 500:
        add("error-anomaly")
    elif status is not None and 300 <= int(status) < 400:
        add("redirect")
    for tag in param_tags or ():
        if tag in ("bola-candidate", "ssrf-candidate", "lfi-candidate", "injection-candidate", "sqli-candidate", "xss-candidate"):
            add(tag)
    return tags


def risk_score_for_tags(tags: Sequence[str], *, source: str = "", verified: bool = False) -> int:
    score = sum(int(RISK_WEIGHTS.get(tag, 3)) for tag in set(tags or ()))
    if verified:
        score += 6
    if source in ("openapi", "seed", "form"):
        score += 4
    elif source in ("javascript", "probe"):
        score += 2
    return min(100, score)


# ---------------------------------------------------------------------------
# Small URL / parsing helpers
# ---------------------------------------------------------------------------
def _origin(url: str) -> str:
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}" if p.scheme and p.netloc else ""


def _same_origin(a: str, b: str) -> bool:
    pa, pb = urlparse(a), urlparse(b)
    return bool(pa.scheme and pa.netloc and (pa.scheme, pa.netloc) == (pb.scheme, pb.netloc))


def _clean_url(url: str) -> str:
    p = urlparse(url)
    return urlunparse((p.scheme, p.netloc, p.path or "/", "", p.query, ""))


def _strip_query(url: str) -> str:
    p = urlparse(url)
    return urlunparse((p.scheme, p.netloc, p.path or "/", "", "", ""))


def _path_of(url: str) -> str:
    p = urlparse(url)
    return p.path or "/"


def _is_static_asset(url: str) -> bool:
    return bool(STATIC_EXT_RE.search(_path_of(url)))


def _is_dangerous_path(url: str) -> bool:
    p = urlparse(url)
    return bool(DANGEROUS_PATH_RE.search(p.path or ""))


# ---------------------------------------------------------------------------
# v7 #2: Test / Skip / Defer intelligence (first-class + auditable)
# ---------------------------------------------------------------------------
@dataclass
class TestabilityDecision:
    """Serializable deterministic Test/Skip/Defer decision for a candidate."""

    __test__ = False
    decision: str = TEST
    rationale: str = ""
    confidence: float = 0.5
    context: Dict[str, Any] = field(default_factory=dict)
    candidate: Dict[str, Any] = field(default_factory=dict)
    codes: List[str] = field(default_factory=list)
    score: int = 0
    reasons: List[str] = field(default_factory=list)
    decided_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "decision": str(self.decision or TEST).upper(),
            "rationale": self.rationale[:400],
            "confidence": round(max(0.0, min(1.0, float(self.confidence))), 3),
            "score": int(max(0, min(100, int(self.score or 0)))),
            "reasons": list(self.reasons[:8]),
            "context": _clip_mapping_value(self.context),
            "candidate": _clip_mapping_value(self.candidate),
            "codes": list(self.codes[:8]),
            "decided_at": self.decided_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "TestabilityDecision":
        raw = data if isinstance(data, Mapping) else {}
        decision = str(raw.get("decision") or TEST).upper()
        if decision not in TESTABILITY_DECISIONS:
            decision = DEFER
        return cls(
            decision=decision,
            rationale=str(raw.get("rationale") or "")[:400],
            confidence=float(raw.get("confidence") or 0.5),
            context=dict(raw.get("context") or {}),
            candidate=dict(raw.get("candidate") or {}),
            codes=[str(c) for c in (raw.get("codes") or [])][:8],
            score=int(raw.get("score") or round(float(raw.get("confidence") or 0.5) * 100)),
            reasons=[str(c) for c in (raw.get("reasons") or raw.get("codes") or [])][:8],
            decided_at=str(raw.get("decided_at") or ""),
        )


def _clip_mapping_value(value: Any, depth: int = 0) -> Any:
    """Small bounded JSON-safe copy for decision audit records."""
    if depth > 4:
        return str(value)[:120]
    if isinstance(value, str):
        return value[:240]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    if isinstance(value, dict):
        return {str(k)[:60]: _clip_mapping_value(v, depth + 1) for k, v in list(value.items())[:16]}
    if isinstance(value, (list, tuple)):
        return [_clip_mapping_value(v, depth + 1) for v in list(value)[:16]]
    return str(value)[:160]


def _origin_in_scope(url: str, scope_origins: Optional[Sequence[str]]) -> bool:
    if not scope_origins:
        return True
    parsed = urlparse(str(url or ""))
    if not parsed.scheme or not parsed.netloc:
        # Relative path is relative to an in-scope configured origin.
        return True
    origin = _origin(str(url or ""))
    allowed = {str(o).rstrip("/").lower() for o in scope_origins if o}
    if not allowed:
        return True
    if origin.rstrip("/").lower() in allowed:
        return True
    host = (parsed.netloc or "").lower()
    return any(("://" not in item and item == host) for item in allowed)


def _budget_remaining(budget: Any) -> Optional[int]:
    if budget is None:
        return None
    if isinstance(budget, dict):
        if "remaining" in budget:
            try:
                return int(budget.get("remaining"))
            except Exception:
                return 0
        try:
            max_req = budget.get("max", budget.get("limit"))
            used = int(budget.get("used") or 0)
            if max_req is None:
                return None
            return int(max_req) - used
        except Exception:
            return None
    try:
        return int(budget)
    except Exception:
        return None


def _consume_budget(budget: Any) -> None:
    if isinstance(budget, dict):
        budget["used"] = int(budget.get("used") or 0) + 1
        if "remaining" in budget:
            budget["remaining"] = max(0, int(budget.get("remaining") or 0) - 1)


def _derive_testability_risk(cand: Mapping[str, Any], url: str) -> int:
    """Deterministic candidate risk score from explicit value or param/tags."""
    try:
        explicit = int(cand.get("risk_score"))
        if explicit > 0:
            return max(0, min(100, explicit))
    except Exception:
        pass
    tags = [str(t).lower() for t in (cand.get("risk_tags") or cand.get("tags") or []) if t]
    score = 18
    high = ("bola-candidate", "object-id", "sqli-candidate", "ssrf-candidate", "lfi-candidate", "injection-candidate", "xss-candidate", "admin-surface", "auth-surface", "state-changing")
    for tag in tags:
        if tag in high or any(k in tag for k in ("bola", "inject", "ssrf", "lfi", "sqli", "xss", "admin", "auth")):
            score += 14
    name = str(cand.get("param") or cand.get("parameter") or "").lower()
    if not name:
        try:
            qnames = [k.lower() for k, _ in parse_qsl(urlparse(url).query, keep_blank_values=True)]
            name = qnames[0] if qnames else ""
        except Exception:
            name = ""
    if name in ("id", "uid", "user_id", "userid", "account", "account_id", "item", "item_id", "file", "path", "url", "uri", "next", "redirect", "callback", "template", "cmd", "exec", "q", "query", "search", "filter", "sort", "debug"):
        score += 18
    elif any(tok in name for tok in ("id", "url", "file", "path", "cmd", "query", "redirect", "template", "admin", "token")):
        score += 10
    location = str(cand.get("location") or "").lower()
    if location in ("query", "json", "form"):
        score += 6
    if any(tok in url.lower() for tok in ("/api/", "/admin", "/internal", "/upload", "/import", "/export")):
        score += 8
    return max(0, min(100, score))


def _oracle_applicability(cand: Mapping[str, Any], url: str) -> List[str]:
    """Return deterministic verification/oracle classes applicable to a candidate."""
    text = " ".join(
        [
            str(cand.get("category") or ""),
            str(cand.get("param") or ""),
            str(cand.get("focus") or ""),
            " ".join(str(t) for t in (cand.get("tags") or cand.get("risk_tags") or [])),
            url,
        ]
    ).lower()
    oracles: List[str] = ["response_differential"]
    if any(tok in text for tok in ("sqli", "sql", "id=", "?id", "q=", "search", "error")):
        oracles.extend(["sql_error_marker", "timing_oracle"])
    if any(tok in text for tok in ("xss", "html", "template", "ssti", "reflection")):
        oracles.extend(["reflection_marker", "dom_xss_oracle", "browser_xss_oracle"])
    if any(tok in text for tok in ("lfi", "path", "file", "traversal")):
        oracles.append("file_content_marker")
    if any(tok in text for tok in ("ssrf", "url", "callback", "redirect", "uri")):
        oracles.extend(["oast_callback", "location_marker"])
    if any(tok in text for tok in ("authz", "bola", "idor", "admin", "role")):
        oracles.append("differential_identity_oracle")
    if any(tok in text for tok in ("cmdi", "command", "exec", "cmd")):
        oracles.append("command_output_marker")
    return sorted(set(oracles))


def decide_testability(
    candidate: Any,
    *,
    scope_origins: Optional[Sequence[str]] = None,
    budget: Any = None,
    context: Optional[Dict[str, Any]] = None,
    phase: str = "",
) -> TestabilityDecision:
    """Deterministic Test/Skip/Defer evaluation for intake and dispatch paths.

    * SKIP: out of scope, dangerous path, static asset, unsupported method,
      explicitly unreachable/duplicate candidate.
    * DEFER: valid candidate but blocked by request/test budget, missing auth
      context, transient/unverified state, or late-phase low priority; can be
      revisited when new context arrives.
    * TEST: safe, in-scope, reachable, budgeted candidate.
    """
    ctx = dict(context or {})
    if isinstance(candidate, str):
        cand: Dict[str, Any] = {"url": candidate}
    elif isinstance(candidate, Mapping):
        cand = dict(candidate)
    else:
        cand = {"value": str(candidate)}
    url = str(cand.get("url") or cand.get("target") or cand.get("path") or "")
    method = str(cand.get("method") or "GET").upper()
    path_val = str(cand.get("path") or (_path_of(url) if url else ""))
    source = str(cand.get("source") or "")
    allowed = scope_origins if scope_origins is not None else ctx.get("scope_origins") or ctx.get("allowed_origins")
    eff_budget = budget if budget is not None else ctx.get("request_budget", ctx.get("budget"))
    eff_phase = str(phase or ctx.get("phase") or "").lower()
    risk_score = _derive_testability_risk(cand, url)
    oracle_apps = _oracle_applicability(cand, url)
    try:
        historical_feedback = float(ctx.get("historical_feedback", cand.get("historical_feedback", 0.0)) or 0.0)
    except Exception:
        historical_feedback = 0.0
    observable = cand.get("observable", ctx.get("observable", True))
    base_ctx = {
        "source": source,
        "phase": eff_phase,
        "scope_origins": list(allowed or [])[:8],
        "budget_remaining": _budget_remaining(eff_budget),
        "auth_available": bool(ctx.get("auth_available")),
        "risk_score": risk_score,
        "oracle_applicability": oracle_apps,
        "observable": bool(observable),
        "historical_feedback": round(historical_feedback, 3),
    }

    def decision(kind: str, rationale: str, confidence: float, codes: Sequence[str]) -> TestabilityDecision:
        score = int(max(0, min(100, round(confidence * 55 + risk_score * 0.35 + historical_feedback * 4 + (10 if oracle_apps else 0)))))
        if kind == SKIP:
            score = min(score, 20)
        elif kind == DEFER:
            score = max(20, min(score, 55))
        return TestabilityDecision(
            decision=kind,
            rationale=rationale,
            confidence=confidence,
            context=base_ctx,
            candidate=_clip_mapping_value(
                {
                    "url": url[:300],
                    "method": method,
                    "path": path_val[:200],
                    "source": source[:80],
                    "status": cand.get("status"),
                    "risk_score": risk_score,
                    "param": cand.get("param"),
                    "location": cand.get("location"),
                    "oracle_applicability": oracle_apps,
                }
            ),
            codes=list(codes),
            score=score,
            reasons=list(codes) or [rationale[:160]],
            decided_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        )

    if cand.get("duplicate") or cand.get("seen"):
        return decision(SKIP, "duplicate candidate already mapped/tested", 0.95, ["duplicate"])
    if url and not _origin_in_scope(url, allowed):
        return decision(SKIP, "candidate origin is outside the authorized scope", 0.98, ["out_of_scope"])
    if method not in SAFE_METHODS:
        return decision(SKIP, f"method {method} is not executed during safe mapping/testing", 0.97, ["unsupported_method"])
    if path_val and _is_dangerous_path(url or path_val):
        return decision(SKIP, "dangerous/state-destroying path excluded by policy", 0.96, ["dangerous_path"])
    if url and _is_static_asset(url):
        return decision(SKIP, "static asset is not a testable, server-side input surface", 0.92, ["static_asset"])
    if cand.get("reachable") is False or cand.get("status") in (404, 410):
        return decision(SKIP, "candidate is unreachable (HTTP 404/410 or marked unreachable)", 0.9, ["unreachable"])
    remaining = _budget_remaining(eff_budget)
    if remaining is not None and remaining <= 0:
        return decision(DEFER, "request/test budget exhausted; revisit when budget is available", 0.88, ["budget_exhausted"])
    if cand.get("status") in (401, 403) and not ctx.get("auth_available"):
        return decision(DEFER, "authentication required; revisit with an authenticated context", 0.8, ["auth_required"])
    if cand.get("status") in (0, 429, 502, 503, 504):
        return decision(DEFER, "transient/unreachable response; revisit on a later probe", 0.75, ["transient_unreachable"])
    if cand.get("requires_context") and not ctx.get("new_context"):
        return decision(DEFER, "candidate needs additional context before testing", 0.72, ["needs_context"])
    if ctx.get("require_reachable") and cand.get("reachable") is None:
        return decision(DEFER, "reachability not yet confirmed; revisit after a reachability check", 0.72, ["needs_reachability"])
    if observable is False or cand.get("observable") is False or ctx.get("observable") is False:
        return decision(DEFER, "candidate is not observably verifiable yet; revisit when an oracle/signal is available", 0.72, ["not_observable"])
    if not oracle_apps:
        return decision(DEFER, "no applicable verification oracle for candidate", 0.68, ["no_applicable_oracle"])
    if historical_feedback <= -2.5 and risk_score < 65:
        return decision(DEFER, "historical test feedback indicates low precision for this candidate pattern", 0.7, ["historical_low_precision"])
    try:
        risk = int(cand.get("risk_score") or risk_score or 0)
    except Exception:
        risk = risk_score
    low_priority = bool(cand.get("low_priority")) or (source in ("sibling", "sourcemap", "js_route") and risk < 10)
    if eff_phase == "late" and low_priority:
        return decision(DEFER, "low-priority discovery candidate deferred during late verification phase", 0.7, ["late_phase_low_priority"])
    codes = ["accepted"]
    if historical_feedback > 0:
        codes.append("historical_positive_feedback")
    if oracle_apps:
        codes.append("oracle_applicable")
    return decision(TEST, "in-scope, reachable, observable and within budget: proceed with testing", 0.9, codes)


class TestabilityLedger:
    """Persistent audit trail of TEST/SKIP/DEFER decisions with DEFER revisits."""

    __test__ = False

    def __init__(self, path: Optional[str] = None) -> None:
        self.path = path
        self.decisions: List[Dict[str, Any]] = []
        self.deferred: List[Dict[str, Any]] = []
        if path:
            self.load()

    def record(self, dec: TestabilityDecision, *, candidate: Any = None) -> Dict[str, Any]:
        payload = dec.to_dict()
        if candidate is not None and not payload.get("candidate"):
            payload["candidate"] = _clip_mapping_value(candidate)
        self.decisions.append(payload)
        if len(self.decisions) > 2000:
            self.decisions = self.decisions[-2000:]
        if payload["decision"] == DEFER:
            key = json.dumps(payload.get("candidate") or {}, sort_keys=True)[:300]
            if not any(json.dumps(d.get("candidate") or {}, sort_keys=True)[:300] == key for d in self.deferred):
                self.deferred.append(
                    {"candidate": payload.get("candidate") or {}, "rationale": payload.get("rationale"), "context": payload.get("context") or {}}
                )
        self.save()
        return payload

    def _on_defer_consumed(self, candidate: Mapping[str, Any]) -> None:
        key = json.dumps(_clip_mapping_value(candidate), sort_keys=True)[:300]
        self.deferred = [
            d for d in self.deferred
            if json.dumps(d.get("candidate") or {}, sort_keys=True)[:300] != key
        ]

    def revisit(self, new_context: Optional[Dict[str, Any]] = None, *, scope_origins: Optional[Sequence[str]] = None, budget: Any = None) -> List[Dict[str, Any]]:
        """Re-evaluate deferred candidates when new context arrives; returns updates."""
        updates: List[Dict[str, Any]] = []
        remaining: List[Dict[str, Any]] = []
        for entry in list(self.deferred):
            cand = dict(entry.get("candidate") or {})
            old_ctx = dict(entry.get("context") or {})
            merged = {**old_ctx, **(new_context or {})}
            dec = decide_testability(cand, scope_origins=scope_origins, budget=budget, context=merged)
            if dec.decision == DEFER:
                remaining.append(entry)
                continue
            updates.append({"candidate": cand, "previous": DEFER, "decision": dec.decision, "rationale": dec.rationale, "codes": dec.codes})
            payload = dec.to_dict()
            payload["candidate"] = _clip_mapping_value(cand)
            payload["revisited"] = True
            self.decisions.append(payload)
        self.deferred = remaining
        self.save()
        return updates

    def filter_candidates(
        self,
        candidates: Iterable[Any],
        *,
        scope_origins: Optional[Sequence[str]] = None,
        budget: Any = None,
        context: Optional[Dict[str, Any]] = None,
        phase: str = "",
    ) -> Tuple[List[Any], List[Dict[str, Any]]]:
        accepted: List[Any] = []
        decisions: List[Dict[str, Any]] = []
        for cand in candidates or []:
            dec = decide_testability(cand, scope_origins=scope_origins, budget=budget, context=context, phase=phase)
            decisions.append(self.record(dec, candidate=cand))
            if dec.decision == TEST:
                _consume_budget(budget)
                accepted.append(cand)
        return accepted, decisions

    def summary(self) -> Dict[str, Any]:
        counts = {TEST: 0, SKIP: 0, DEFER: 0}
        for d in self.decisions:
            key = str(d.get("decision") or TEST).upper()
            if key in counts:
                counts[key] += 1
        return {
            "total": len(self.decisions),
            "counts": counts,
            "deferred_pending": len(self.deferred),
            "recent": self.decisions[-20:],
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": 1,
            "kind": "zipia_testability_ledger",
            "decisions": self.decisions,
            "deferred": self.deferred,
        }

    def load(self) -> None:
        if not self.path or not os.path.exists(self.path):
            return
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                self.decisions = list(data.get("decisions") or [])
                self.deferred = list(data.get("deferred") or [])
        except Exception:
            return

    def save(self) -> None:
        if not self.path:
            return
        try:
            os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
            tmp = f"{self.path}.tmp.{os.getpid()}"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(self.to_dict(), fh, ensure_ascii=False, indent=2)
            os.replace(tmp, self.path)
        except Exception:
            pass


def apply_testability_gate(
    candidates: Iterable[Any],
    *,
    scope_origins: Optional[Sequence[str]] = None,
    budget: Any = None,
    context: Optional[Dict[str, Any]] = None,
    phase: str = "",
) -> Tuple[List[Any], List[Dict[str, Any]]]:
    """Stateless convenience wrapper used by mapping/discovery candidate intake."""
    ledger = TestabilityLedger()
    return ledger.filter_candidates(
        candidates, scope_origins=scope_origins, budget=budget, context=context, phase=phase
    )


def _decode_text(resp: Any) -> str:
    try:
        return resp.text or ""
    except Exception:
        try:
            return (resp.content or b"").decode("utf-8", "replace")
        except Exception:
            return ""


def _sample_value(field_type: str = "", name: str = "") -> str:
    t = (field_type or "").lower()
    n = (name or "").lower()
    if t == "email" or "email" in n:
        return "test@example.com"
    if t == "url" or n.endswith("url") or n in ("url", "uri", "redirect", "callback"):
        return "https://example.com/"
    if t in ("number", "range") or any(k in n for k in ("id", "count", "limit", "page", "offset", "size")):
        return "1"
    if t == "date":
        return "2026-01-01"
    if t == "datetime-local":
        return "2026-01-01T00:00:00"
    if t == "checkbox" or t == "radio":
        return "true"
    return "test"


def _schema_sample(schema: Any, name: str = "", is_path: bool = False) -> Any:
    if not isinstance(schema, dict):
        return "1" if is_path else _sample_value("", name)
    if "default" in schema and schema.get("default") is not None:
        return str(schema.get("default"))
    if isinstance(schema.get("example"), (str, int, float, bool)):
        return str(schema.get("example"))
    t = str(schema.get("type") or "")
    if t in ("integer", "number"):
        return 1 if not is_path else "1"
    if t == "boolean":
        return True
    if t == "array":
        return []
    if t == "object":
        return {}
    return "1" if is_path else _sample_value(t or "text", name)


def _merge_headers(
    base: Sequence[Tuple[str, str]], extra: Optional[Mapping[str, str]] = None
) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = [(str(k), str(v)) for k, v in (base or [])]
    if not extra:
        return out
    for k, v in extra.items():
        out = [(hk, hv) for hk, hv in out if hk.lower() != str(k).lower()]
        out.append((str(k), str(v)))
    return out


# ---------------------------------------------------------------------------
# HTML surface parser
# ---------------------------------------------------------------------------
class _SurfaceHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: List[str] = []
        self.forms: List[Dict[str, Any]] = []
        self.scripts: List[str] = []
        self.inline_scripts: List[str] = []
        self._form: Optional[Dict[str, Any]] = None
        self._in_script = False
        self._script_buf: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag = tag.lower()
        amap = {str(k).lower(): (v or "") for k, v in attrs}
        if tag in ("a", "area") and amap.get("href"):
            self.links.append(amap["href"])
        elif tag == "iframe" and amap.get("src"):
            self.links.append(amap["src"])
        elif tag == "form":
            self._form = {
                "action": amap.get("action") or "",
                "method": (amap.get("method") or "GET").upper(),
                "enctype": (amap.get("enctype") or "application/x-www-form-urlencoded").lower(),
                "inputs": [],
            }
            self.forms.append(self._form)
        elif tag in ("input", "select", "textarea", "button") and self._form is not None:
            name = amap.get("name") or ""
            if not name:
                return
            if tag == "textarea":
                typ = "textarea"
            elif tag == "select":
                typ = "select"
            elif tag == "button":
                typ = (amap.get("type") or "submit").lower()
            else:
                typ = (amap.get("type") or "text").lower()
            value = amap.get("value") or ""
            self._form["inputs"].append(
                {
                    "name": name[:120],
                    "type": typ,
                    "value": value[:400],
                    "hidden": typ == "hidden",
                }
            )
        elif tag == "script":
            src = amap.get("src") or ""
            if src:
                self.scripts.append(src)
            else:
                self._in_script = True
                self._script_buf = []

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._script_buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script" and self._in_script:
            self._in_script = False
            text = "".join(self._script_buf)
            if text.strip():
                self.inline_scripts.append(text)
        elif tag.lower() == "form":
            self._form = None

    def close(self) -> None:
        super().close()
        if self._in_script and self._script_buf:
            text = "".join(self._script_buf)
            if text.strip():
                self.inline_scripts.append(text)
            self._in_script = False


def analyze_html_page(html: str, page_url: str) -> Dict[str, Any]:
    parser = _SurfaceHTMLParser()
    try:
        parser.feed(html or "")
        parser.close()
    except Exception:
        pass
    links: List[str] = []
    scripts: List[str] = []
    forms: List[Dict[str, Any]] = []
    seen_links: set = set()
    for href in parser.links:
        raw = (href or "").strip()
        if not raw or raw.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
            continue
        absolute = urljoin(page_url, raw)
        if not _same_origin(absolute, page_url):
            continue
        cleaned = _clean_url(absolute)
        if cleaned in seen_links or _is_static_asset(cleaned):
            continue
        seen_links.add(cleaned)
        links.append(cleaned)
    for src in parser.scripts:
        absolute = urljoin(page_url, (src or "").strip())
        if _same_origin(absolute, page_url) and absolute not in scripts:
            scripts.append(absolute)
    for form in parser.forms:
        action = urljoin(page_url, form.get("action") or page_url)
        if not _same_origin(action, page_url):
            continue
        inputs: List[Dict[str, Any]] = []
        seen_names: set = set()
        for inp in form.get("inputs") or []:
            name = str(inp.get("name") or "")
            if not name or name in seen_names:
                continue
            seen_names.add(name)
            typ = str(inp.get("type") or "text").lower()
            value = str(inp.get("value") or "")
            if not value and typ not in ("hidden",):
                value = _sample_value(typ, name)
            inputs.append(
                {
                    "name": name[:120],
                    "type": typ,
                    "value": value[:400],
                    "hidden": typ == "hidden",
                }
            )
        forms.append(
            {
                "action": _clean_url(action),
                "method": (form.get("method") or "GET").upper(),
                "enctype": form.get("enctype") or "application/x-www-form-urlencoded",
                "inputs": inputs,
            }
        )
    inline_paths: List[str] = []
    for text in parser.inline_scripts:
        inline_paths.extend(extract_paths_from_text(text, page_url))
    return {
        "links": links[:200],
        "scripts": scripts[:60],
        "forms": forms[:40],
        "inline_script_paths": list(dict.fromkeys(inline_paths))[:80],
    }


def extract_paths_from_text(text: str, base_url: str) -> List[str]:
    """Extract same-origin quoted URL/path candidates from JavaScript text."""
    if not text:
        return []
    out: List[str] = []
    seen: set = set()
    for m in _JS_QUOTED_RE.finditer(text):
        raw = (m.group(2) or "").strip()
        if not raw:
            continue
        raw = re.sub(r"\$\{[^}]*\}", "1", raw)
        raw = re.sub(r"\{[A-Za-z0-9_\-]+\}", "1", raw)
        raw = re.sub(r"/:([A-Za-z0-9_\-]+)", r"/1", raw)
        raw = raw.replace("\\/", "/")
        if not raw or raw.startswith(("data:", "javascript:", "mailto:")):
            continue
        # Ignore obvious format strings and source maps.
        if raw.endswith(".map") or "//" == raw[:2]:
            continue
        absolute = urljoin(base_url, raw)
        if not _same_origin(absolute, base_url):
            continue
        cleaned = _clean_url(absolute)
        p = urlparse(cleaned)
        if _is_static_asset(cleaned) or len(p.path or "") > 180:
            continue
        if cleaned in seen:
            continue
        seen.add(cleaned)
        out.append(cleaned)
        if len(out) >= 160:
            break
    return out


# ---------------------------------------------------------------------------
# v7 #4: Deep / hidden / rogue discovery helpers
# ---------------------------------------------------------------------------
_SOURCE_MAP_REF_RE = re.compile(
    r"""(?://[#@]\s*sourceMappingURL\s*=\s*([^\s'"<>]+)|/\*[#@]\s*sourceMappingURL\s*=\s*([^\s*]+)\s*\*/)""",
    re.I,
)
_JS_ROUTE_RES = (
    re.compile(r"""(?:fetch|axios(?:\.\w+)?|request|\.open)\s*\(\s*["'`]([^"'`\s]{1,220})["'`]""", re.I),
    re.compile(r"""(?:path|url|route|endpoint|href)\s*:\s*["'`]([^"'`\s]{1,220})["'`]""", re.I),
    re.compile(r"""(?:router|app|server)\.(?:get|post|put|patch|delete|all|use|route)\s*\(\s*["'`]([^"'`\s]{1,220})["'`]""", re.I),
)


def extract_sourcemap_references(text: str, js_url: str) -> List[Dict[str, str]]:
    """Extract source-map references (bounded, same-origin resolved only)."""
    out: List[Dict[str, str]] = []
    seen: set = set()
    for m in _SOURCE_MAP_REF_RE.finditer(text or ""):
        raw = (m.group(1) or m.group(2) or "").strip()
        if not raw or raw.startswith(("data:", "javascript:")):
            continue
        resolved = urljoin(js_url or "", raw)
        if js_url and not _same_origin(resolved, js_url):
            continue
        cleaned = _clean_url(resolved)
        if cleaned in seen:
            continue
        seen.add(cleaned)
        out.append({"url": cleaned, "raw": raw[:240], "js_url": str(js_url or "")[:300]})
        if len(out) >= 8:
            break
    return out


# ---------------------------------------------------------------------------
# v7 #4: lightweight JS lexer + AST-style route extraction (stdlib only)
# ---------------------------------------------------------------------------
_JS_REGEX_PRECEDERS = set("([{:;,=!?&|+-*%^~<>")
_JS_REGEX_KEYWORDS = {
    "return", "case", "throw", "typeof", "instanceof", "in", "of", "delete",
    "void", "new", "yield", "await", "else", "do",
}
_JS_HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
_BASE_VAR_NAME_RE = re.compile(
    r"^(?:api|base|root|origin|prefix)(?:_?(?:url|uri|path|host|base|root|origin|prefix))?$"
    r"|^(?:server|host|service|backend|gateway)(?:url|uri|origin|host|base)$"
    r"|^baseurl$|^apiurl$|^apiroot$|^apibase$|^basepath$|^prefixurl$",
    re.I,
)
_BASE_PROP_NAMES = {
    "baseurl", "base_url", "apiurl", "api_url", "api_base", "apibase",
    "basepath", "base_path", "rooturl", "root_url",
}
_ROUTE_VAR_NAME_RE = re.compile(
    r"(?:^|_)(?:route|routes|path|paths|url|uri|endpoint|href|link|action|"
    r"redirect|next|target|page|location|pathname|api)(?:$|_)|"
    r"(?:route|path|url|uri|endpoint|href|link|action|redirect|next|target|page|location|pathname)$",
    re.I,
)
_ROUTE_PROP_NAMES = {
    "path", "url", "uri", "route", "endpoint", "href", "action", "to",
    "redirect", "next", "page", "pathname", "target", "location", "api",
    "src", "navigate",
}


def _read_js_string(text: str, start: int) -> Tuple[str, int]:
    quote = text[start]
    i = start + 1
    n = len(text)
    out: List[str] = []
    while i < n:
        ch = text[i]
        if ch == "\\":
            if i + 1 < n:
                nxt = text[i + 1]
                if nxt in ("\n", "\r"):
                    if nxt == "\r" and i + 2 < n and text[i + 2] == "\n":
                        i += 3
                    else:
                        i += 2
                    continue
                esc = {
                    "n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v",
                }.get(nxt)
                out.append(esc if esc is not None else nxt)
                i += 2
            else:
                i += 1
            continue
        if ch == quote:
            return "".join(out), i + 1
        if ch in ("\r", "\n"):
            return "".join(out), i
        out.append(ch)
        i += 1
    return "".join(out), i


def _scan_js_balanced(text: str, start: int) -> int:
    """Return index just after the balanced {...} block starting at ``start``."""
    n = len(text)
    i = start
    depth = 0
    while i < n:
        ch = text[i]
        if ch in ('"', "'"):
            _, i = _read_js_string(text, i)
            continue
        if ch == "`":
            _, i = _read_js_template(text, i)
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i + 2)
            i = n if nl < 0 else nl + 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def _read_js_template(text: str, start: int) -> Tuple[str, int]:
    i = start + 1
    n = len(text)
    out: List[str] = []
    while i < n:
        ch = text[i]
        if ch == "\\":
            if i + 1 < n:
                nxt = text[i + 1]
                if nxt == "`":
                    out.append("`")
                elif nxt == "\\":
                    out.append("\\")
                elif nxt == "$":
                    out.append("$")
                else:
                    out.append("\\" + nxt)
                i += 2
            else:
                i += 1
            continue
        if ch == "`":
            return "".join(out), i + 1
        if ch == "$" and i + 1 < n and text[i + 1] == "{":
            end = _scan_js_balanced(text, i + 1)
            out.append(text[i:end])
            i = end
            continue
        out.append(ch)
        i += 1
    return "".join(out), i


def _read_js_regex(text: str, start: int) -> Tuple[str, int]:
    i = start + 1
    n = len(text)
    in_class = False
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "[":
            in_class = True
        elif ch == "]":
            in_class = False
        elif ch == "/" and not in_class:
            i += 1
            while i < n and text[i].isalpha():
                i += 1
            return text[start:i], i
        elif ch in ("\r", "\n"):
            return text[start:i], i
        i += 1
    return text[start:i], i


def _lex_js(text: str, max_tokens: int = 20000) -> List[Tuple[str, str]]:
    """Tokenize JavaScript, dropping comments and preserving strings/templates."""
    tokens: List[Tuple[str, str]] = []
    i = 0
    n = len(text or "")
    prev: Optional[Tuple[str, str]] = None
    while i < n and len(tokens) < max_tokens:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i + 2)
            i = n if nl < 0 else nl + 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        if ch in ('"', "'"):
            val, j = _read_js_string(text, i)
            prev = ("string", val)
            tokens.append(prev)
            i = j
            continue
        if ch == "`":
            val, j = _read_js_template(text, i)
            prev = ("template", val)
            tokens.append(prev)
            i = j
            continue
        if ch == "/" and (
            prev is None
            or (prev[0] == "punct" and prev[1] in _JS_REGEX_PRECEDERS)
            or (prev[0] == "ident" and prev[1] in _JS_REGEX_KEYWORDS)
        ):
            val, j = _read_js_regex(text, i)
            prev = ("regex", val)
            tokens.append(prev)
            i = j
            continue
        if ch.isalpha() or ch in "_$":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] in "_$"):
                j += 1
            prev = ("ident", text[i:j])
            tokens.append(prev)
            i = j
            continue
        if ch.isdigit():
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] in "._"):
                j += 1
            prev = ("number", text[i:j])
            tokens.append(prev)
            i = j
            continue
        prev = ("punct", ch)
        tokens.append(prev)
        i += 1
    return tokens


def _template_parts(raw: str) -> List[Tuple[str, str]]:
    parts: List[Tuple[str, str]] = []
    buf: List[str] = []
    i = 0
    n = len(raw)
    while i < n:
        if raw.startswith("${", i):
            if buf:
                parts.append(("text", "".join(buf)))
                buf = []
            end = _scan_js_balanced(raw, i + 1)
            expr = raw[i + 2 : end - 1] if end <= n and end > i + 2 and raw[end - 1 : end] == "}" else raw[i + 2 : end]
            parts.append(("expr", expr))
            i = end
            continue
        buf.append(raw[i])
        i += 1
    if buf:
        parts.append(("text", "".join(buf)))
    return parts


def _strip_parens(tokens: Sequence[Tuple[str, str]]) -> List[Tuple[str, str]]:
    ts = list(tokens)
    while len(ts) >= 2 and ts[0] == ("punct", "(") and ts[-1] == ("punct", ")"):
        depth = 0
        balanced = True
        for idx, tok in enumerate(ts):
            if tok == ("punct", "("):
                depth += 1
            elif tok == ("punct", ")"):
                depth -= 1
                if depth == 0 and idx != len(ts) - 1:
                    balanced = False
                    break
        if not balanced or depth != 0:
            break
        ts = ts[1:-1]
    return ts


def _eval_js_expr(tokens: Sequence[Tuple[str, str]], base_vars: Mapping[str, str]) -> Optional[str]:
    ts = _strip_parens(tokens)
    if not ts:
        return None
    parts: List[List[Tuple[str, str]]] = []
    current: List[Tuple[str, str]] = []
    depth = 0
    for tok in ts:
        if tok[0] == "punct" and tok[1] in "([{":
            depth += 1
        elif tok[0] == "punct" and tok[1] in ")]}":
            depth -= 1
        if tok == ("punct", "+") and depth == 0:
            parts.append(current)
            current = []
            continue
        current.append(tok)
    parts.append(current)
    values: List[str] = []
    for part in parts:
        atom = _strip_parens(part)
        if not atom:
            return None
        if len(atom) == 1:
            kind, val = atom[0]
            if kind == "string":
                values.append(val)
                continue
            if kind == "template":
                values.append(_normalize_js_template(val, base_vars))
                continue
            if kind == "ident" and val in base_vars:
                values.append(base_vars[val])
                continue
            return None
        # dotted base variable, e.g. window.API_BASE / config.apiBase
        if all(t[0] == "ident" or t == ("punct", ".") for t in atom):
            name = "".join(t[1] for t in atom)
            if name in base_vars:
                values.append(base_vars[name])
                continue
            tail = name.split(".")[-1]
            if tail in base_vars:
                values.append(base_vars[tail])
                continue
        # single string/template wrapped with parens already stripped
        if len(atom) == 1 and atom[0][0] in ("string", "template"):
            kind, val = atom[0]
            values.append(val if kind == "string" else _normalize_js_template(val, base_vars))
            continue
        return None
    return "".join(values)


def _normalize_js_template(raw: str, base_vars: Mapping[str, str]) -> str:
    out: List[str] = []
    for kind, val in _template_parts(raw):
        if kind == "text":
            out.append(val)
        else:
            expr_tokens = _lex_js(val, max_tokens=64)
            evaluated = _eval_js_expr(expr_tokens, base_vars)
            out.append(evaluated if evaluated is not None else "1")
    return "".join(out)


def _expr_end(tokens: Sequence[Tuple[str, str]], start: int, max_len: int = 24) -> int:
    depth = 0
    i = start
    limit = min(len(tokens), start + max_len)
    stop_idents = {
        "const", "let", "var", "function", "class", "return", "if", "for",
        "while", "export", "import", "async", "await", "new",
    }
    while i < limit:
        kind, val = tokens[i]
        if kind == "punct":
            if val in "([{":
                depth += 1
            elif val in ")]}":
                if depth == 0:
                    break
                depth -= 1
            elif depth == 0 and val in (";", ","):
                break
        elif depth == 0 and i > start and kind == "ident" and val in stop_idents:
            break
        i += 1
    return i


def _expr_span(tokens: Sequence[Tuple[str, str]], start: int) -> int:
    """Return expression end, avoiding swallowing JSX ``/>`` after a literal."""
    if start < len(tokens) and tokens[start][0] in ("string", "template"):
        if start + 1 >= len(tokens) or tokens[start + 1] != ("punct", "+"):
            return start + 1
    return _expr_end(tokens, start)


def _call_args(tokens: Sequence[Tuple[str, str]], lparen_idx: int) -> List[List[Tuple[str, str]]]:
    args: List[List[Tuple[str, str]]] = []
    current: List[Tuple[str, str]] = []
    stack: List[str] = []
    i = lparen_idx + 1
    pairs = {")": "(", "]": "[", "}": "{"}
    while i < len(tokens):
        tok = tokens[i]
        if tok[0] == "punct":
            ch = tok[1]
            if ch in "([{":
                stack.append(ch)
            elif ch in ")]}":
                if not stack:
                    if ch == ")":
                        if current:
                            args.append(current)
                        return args
                    break
                if stack and stack[-1] == pairs.get(ch):
                    stack.pop()
                else:
                    break
            elif ch == "," and not stack:
                args.append(current)
                current = []
                i += 1
                continue
        current.append(tok)
        i += 1
    if current:
        args.append(current)
    return args


def _callee_before(
    tokens: Sequence[Tuple[str, str]], lparen_idx: int
) -> Optional[Tuple[List[str], bool]]:
    j = lparen_idx - 1
    if j < 0 or tokens[j][0] != "ident":
        return None
    parts = [tokens[j][1]]
    j -= 1
    while j >= 1 and tokens[j] == ("punct", ".") and tokens[j - 1][0] == "ident":
        parts.insert(0, tokens[j - 1][1])
        j -= 2
    is_new = bool(j >= 0 and tokens[j][0] == "ident" and tokens[j][1] == "new")
    return parts, is_new


def extract_js_routes(text: str, js_url: str) -> Dict[str, Any]:
    """AST-style, lexer-backed route extraction from a JavaScript bundle.

    Backward compatible: returns ``routes``, ``source_maps`` and
    ``route_count``. Comments and ordinary string/regex literals are not
    treated as route sources; only recognised call/property/assignment
    contexts are parsed. Template literals, concatenated ``baseURL`` values,
    fetch/axios/XMLHttpRequest/URL/navigation/router calls and dynamic route
    segments are normalized deterministically.
    """
    raw_text = text or ""
    tokens = _lex_js(raw_text)
    source_maps = extract_sourcemap_references(raw_text, js_url)
    base_vars: Dict[str, str] = {}
    base_urls: List[Dict[str, str]] = []
    base_seen: set = set()
    axios_base = ""
    axios_instance_bases: Dict[str, str] = {}

    def valid_base(value: Optional[str]) -> str:
        if not value:
            return ""
        val = str(value).strip()
        if not val or len(val) > 320 or any(ch.isspace() for ch in val):
            return ""
        if val.endswith(".map") or val.startswith(("data:", "javascript:")):
            return ""
        if not (val.startswith("/") or val.startswith(("http://", "https://"))):
            return ""
        return val.rstrip("/") if val != "/" else val

    def record_base(name: str, value: str, kind: str) -> None:
        nonlocal axios_base
        if not value:
            return
        if name:
            base_vars[name] = value
        key = (kind, name, value)
        if key not in base_seen:
            base_seen.add(key)
            base_urls.append({"name": name[:80], "value": value[:200], "kind": kind})
        if kind == "baseURL" and not axios_base:
            axios_base = value

    # Pass 1: collect base URL variables / axios.create baseURL declarations.
    for _ in range(2):
        for i, tok in enumerate(tokens):
            if tok[0] != "ident":
                continue
            name = tok[1]
            low = name.lower()
            if i + 2 < len(tokens) and tokens[i + 1] == ("punct", "=") and tokens[i + 2] != ("punct", "="):
                if _BASE_VAR_NAME_RE.match(low):
                    end = _expr_span(tokens, i + 2)
                    val = valid_base(_eval_js_expr(tokens[i + 2 : end], base_vars))
                    if val:
                        record_base(name, val, "assignment")
            elif i + 2 < len(tokens) and tokens[i + 1] == ("punct", ":") and low in _BASE_PROP_NAMES:
                prev = tokens[i - 1] if i > 0 else None
                if prev is not None and prev == ("punct", "?"):
                    continue
                end = _expr_span(tokens, i + 2)
                val = valid_base(_eval_js_expr(tokens[i + 2 : end], base_vars))
                if val:
                    record_base(name, val, "baseURL")

    # Detect `const api = axios.create({ baseURL: '/api' })` instance bases.
    for i, tok in enumerate(tokens):
        if tok[0] != "ident":
            continue
        if i + 4 >= len(tokens):
            continue
        if tokens[i + 1] != ("punct", "="):
            continue
        rhs = tokens[i + 2 : _expr_span(tokens, i + 2)]
        # RHS is an axios.create call: look ahead through its arguments for baseURL.
        j = i + 2
        if j + 2 < len(tokens) and tokens[j][0] == "ident" and tokens[j][1].lower() in (
            "axios", "http", "client", "api"
        ) and tokens[j + 1] == ("punct", ".") and tokens[j + 2][0] == "ident" and tokens[j + 2][1].lower() == "create":
            k = j + 3
            if k < len(tokens) and tokens[k] == ("punct", "("):
                limit = min(len(tokens), k + 60)
                found_base = ""
                while k < limit:
                    if tokens[k][0] == "ident" and tokens[k][1].lower() in _BASE_PROP_NAMES and k + 2 < limit and tokens[k + 1] == ("punct", ":"):
                        end = _expr_span(tokens, k + 2)
                        found_base = valid_base(_eval_js_expr(tokens[k + 2 : end], base_vars))
                        break
                    k += 1
                if found_base:
                    axios_instance_bases[tok[1]] = found_base
            del rhs

    routes: List[str] = []
    route_details: List[Dict[str, Any]] = []
    seen_routes: set = set()

    def add_route(
        raw: Optional[str],
        *,
        kind: str,
        method: str = "GET",
        raw_source: str = "",
        allow_base_axios: bool = False,
        base_prefix: str = "",
    ) -> None:
        if not raw or len(routes) >= 160:
            return
        value = str(raw).strip()
        if not value:
            return
        prefix = base_prefix or (axios_base if allow_base_axios else "")
        if prefix and value.startswith("/") and not value.startswith(prefix.rstrip("/") + "/"):
            value = prefix.rstrip("/") + value
        dynamic = bool(
            re.search(r"\$\{|\{[A-Za-z0-9_\-]+\}|/:[A-Za-z0-9_\-]+", value)
            or re.search(r"\$\{|/:[A-Za-z0-9_\-]+", raw_source or "")
        )
        value = re.sub(r"\$\{[^}]*\}", "1", value)
        value = re.sub(r"\{[A-Za-z0-9_\-]+\}", "1", value)
        value = re.sub(r"/:([A-Za-z0-9_\-]+)", r"/1", value)
        value = value.replace("\\/", "/")
        if not value or value.startswith(("data:", "javascript:", "mailto:", "tel:")):
            return
        if value.endswith(".map"):
            return
        low_val = value.lower()
        leading_abs = value.startswith(("http://", "https://"))
        leading_path = value.startswith(("/", "./", "../"))
        if not leading_abs and not leading_path:
            if "/" not in value or " " in value:
                return
            if re.match(r"^[a-z][a-z0-9.+-]*/[a-z0-9.+-]+$", low_val):
                return
        resolved = urljoin(js_url or "", value)
        if js_url and not _same_origin(resolved, js_url):
            return
        if _is_static_asset(resolved) or _is_dangerous_path(resolved):
            return
        cleaned = _clean_url(resolved)
        if len(cleaned) > 500:
            return
        if cleaned in seen_routes:
            return
        seen_routes.add(cleaned)
        routes.append(cleaned)
        route_details.append(
            {
                "url": cleaned,
                "raw": (raw_source or str(raw))[:240],
                "kind": kind[:60],
                "method": str(method or "GET").upper()[:10],
                "dynamic": dynamic,
                "base_url": (base_vars.get("baseURL") or axios_base or "")[:200],
            }
        )

    def route_var_name(name: str) -> bool:
        low = str(name or "").lower()
        if _BASE_VAR_NAME_RE.match(low):
            return False
        return bool(_ROUTE_VAR_NAME_RE.search(low))

    for i, tok in enumerate(tokens):
        # Property/object keys: { path: '/x', url: `...`, href: "/x" }
        if tok[0] == "ident":
            low = tok[1].lower()
            if i + 1 < len(tokens) and tokens[i + 1] == ("punct", ":"):
                prev = tokens[i - 1] if i > 0 else None
                valid_prop_pos = prev is None or prev in (
                    ("punct", "{"), ("punct", ","), ("punct", "("), ("punct", "="),
                )
                if valid_prop_pos and low in _ROUTE_PROP_NAMES and low not in _BASE_PROP_NAMES:
                    end = _expr_span(tokens, i + 2)
                    val = _eval_js_expr(tokens[i + 2 : end], base_vars)
                    if val:
                        add_route(val, kind=f"property:{tok[1]}", method="GET")
                    continue
            # JSX/HTML-ish attribute or direct assignment: href="/x", url = '/x'
            if i + 2 < len(tokens) and tokens[i + 1] == ("punct", "=") and tokens[i + 2] != ("punct", "="):
                end = _expr_span(tokens, i + 2)
                if low in ("href", "pathname", "action", "path", "url", "route", "endpoint") or (
                    low == "location" and i > 0 and tokens[i - 1] == ("punct", ".")
                ):
                    val = _eval_js_expr(tokens[i + 2 : end], base_vars)
                    if val:
                        add_route(val, kind=f"assignment:{tok[1]}", method="GET")
                        continue
                if route_var_name(tok[1]):
                    val = _eval_js_expr(tokens[i + 2 : end], base_vars)
                    if val:
                        add_route(val, kind=f"assignment:{tok[1]}", method="GET")
                        continue

        # Function/method calls.
        if tok == ("punct", "("):
            callee = _callee_before(tokens, i)
            if callee is None:
                continue
            parts, is_new = callee
            if not parts:
                continue
            chain_low = [p.lower() for p in parts]
            last = chain_low[-1]
            first = chain_low[0]
            full = ".".join(chain_low)
            args = _call_args(tokens, i)
            if not args:
                continue
            url_idx: Optional[int] = None
            method = "GET"
            kind = ""
            base_prefix = ""

            if last == "fetch":
                url_idx, method, kind = 0, "GET", "fetch"
                if len(args) > 1:
                    opt_tokens = args[1]
                    for k in range(len(opt_tokens) - 2):
                        if (
                            opt_tokens[k][0] == "ident"
                            and opt_tokens[k][1].lower() == "method"
                            and opt_tokens[k + 1] == ("punct", ":")
                        ):
                            method_val = _eval_js_expr([opt_tokens[k + 2]], base_vars)
                            if method_val and method_val.upper() in _JS_HTTP_METHODS:
                                method = method_val.upper()
                            break
            elif first == "axios" and last in (
                "get", "post", "put", "patch", "delete", "head", "options", "request"
            ):
                url_idx = 0
                method = "GET" if last == "request" else last.upper()
                kind = f"axios:{last}"
            elif first == "axios" and len(parts) == 1:
                url_idx, method, kind = 0, "GET", "axios"
            elif first in axios_instance_bases and last in (
                "get", "post", "put", "patch", "delete", "head", "options", "request"
            ):
                url_idx = 0
                method = "GET" if last == "request" else last.upper()
                kind = f"axios:{last}"
                base_prefix = axios_instance_bases.get(first, "")
            elif last in ("open",) and len(args) >= 2:
                method_val = _eval_js_expr(args[0], base_vars)
                if method_val and method_val.upper() in _JS_HTTP_METHODS:
                    url_idx, method, kind = 1, method_val.upper(), "xhr:open"
                elif first in ("window", "location") and len(args) == 1:
                    url_idx, method, kind = 0, "GET", "navigation:open"
            elif last in ("pushstate", "replacestate") and (
                first in ("history", "window") or "history" in parts
            ):
                url_idx, method, kind = 2, "GET", f"navigation:{last}"
            elif is_new and last == "url":
                url_idx, method, kind = 0, "GET", "url-constructor"
            elif last in ("push", "replace", "navigate", "redirect", "assign", "route") and any(
                key in full
                for key in ("router", "nav", "location", "history", "redirect", "route")
            ):
                url_idx, method, kind = 0, "GET", f"navigation:{last}"
                if last == "route" and first in ("app", "router", "server"):
                    url_idx, method, kind = 0, "GET", "router:route"
            elif last in (
                "get", "post", "put", "patch", "delete", "all", "use", "head", "options"
            ) and first in ("app", "router", "server", "api", "routes", "express", "fastify"):
                url_idx = 0
                method = last.upper() if last.upper() in _JS_HTTP_METHODS else "GET"
                kind = f"router:{last}"

            if url_idx is not None and url_idx < len(args):
                val = _eval_js_expr(args[url_idx], base_vars)
                if val:
                    add_route(
                        val,
                        kind=kind,
                        method=method,
                        raw_source=_tokens_text(args[url_idx]),
                        base_prefix=base_prefix,
                    )

    return {
        "routes": routes[:160],
        "source_maps": source_maps,
        "route_count": len(routes[:160]),
        "route_details": route_details[:160],
        "base_urls": base_urls[:20],
        "dynamic_routes": [d["url"] for d in route_details if d.get("dynamic")][:80],
        "parser": "js-lexer-ast-v7",
    }


def _tokens_text(tokens: Sequence[Tuple[str, str]]) -> str:
    out: List[str] = []
    for kind, val in tokens[:40]:
        if kind in ("string", "template"):
            out.append(repr(val))
        else:
            out.append(str(val))
    return " ".join(out)[:240]


def extract_js_routes_ast(text: str, js_url: str) -> Dict[str, Any]:
    """Explicit alias for the v7 lexer-backed route extractor."""
    return extract_js_routes(text, js_url)
def parse_sourcemap_routes(text: str, map_url: str, limit: int = 40) -> Dict[str, Any]:
    """Extract route-like paths and sources from a source map (bounded)."""
    sources: List[str] = []
    routes: List[str] = []
    seen: set = set()
    try:
        doc = json.loads(text or "")
    except Exception:
        return {"sources": [], "routes": [], "error": "invalid_sourcemap_json"}
    if not isinstance(doc, dict):
        return {"sources": [], "routes": [], "error": "invalid_sourcemap_document"}
    for src in (doc.get("sources") or [])[:200]:
        s = str(src or "")
        if not s:
            continue
        if s not in sources:
            sources.append(s[:240])
        # webpack:///src/api/users.js / src/routes/foo.ts -> /api/users style hints
        cleaned = re.sub(r"^(?:webpack|file|https?)://+", "", s)
        for m in re.finditer(r"/(?:api|v[0-9]+|rest|graphql|internal|admin)[A-Za-z0-9_\-./{}]*", "/" + cleaned):
            route_path = m.group(0).replace("\\", "/")
            route_path = re.sub(r"\.(?:jsx?|tsx?|mjs|vue)$", "", route_path, flags=re.I)
            cand = _clean_url(urljoin(map_url, route_path))
            if map_url and not _same_origin(cand, map_url):
                continue
            if cand not in seen and not _is_static_asset(cand):
                seen.add(cand)
                routes.append(cand)
    for content in (doc.get("sourcesContent") or [])[:8]:
        if not isinstance(content, str) or not content:
            continue
        for cand in extract_paths_from_text(content[:200000], map_url):
            if cand not in seen and not _is_static_asset(cand):
                seen.add(cand)
                routes.append(cand)
            if len(routes) >= limit:
                break
        if len(routes) >= limit:
            break
    return {"sources": sources[:200], "routes": routes[:limit]}


def _normalize_route_key(method: str, url_or_path: str) -> str:
    raw = str(url_or_path or "")
    if raw.startswith(("http://", "https://")):
        p = urlparse(raw)
        path = p.path or "/"
    else:
        path = raw.split("?", 1)[0] or "/"
    path = re.sub(r"/\d+(?=/|$)", "/{id}", path)
    path = re.sub(r"/[0-9a-f]{8}-[0-9a-f-]{27,}(?=/|$)", "/{id}", path, flags=re.I)
    path = re.sub(r"/\{[^}/]+\}", "/{id}", path)
    path = re.sub(r"/:[A-Za-z0-9_\-]+", "/{id}", path)
    path = re.sub(r"/{2,}", "/", path)
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    return f"{str(method or 'GET').upper()} {path.lower()}"


def compare_openapi_observed(
    openapi_endpoints: Iterable[Any],
    observed_endpoints: Iterable[Any],
) -> Dict[str, Any]:
    """Compare documented OpenAPI routes against routes observed on the target."""

    def collect(items: Iterable[Any]) -> Dict[str, Dict[str, Any]]:
        out: Dict[str, Dict[str, Any]] = {}
        for item in items or []:
            if isinstance(item, Mapping):
                method = str(item.get("method") or "GET").upper()
                url = str(item.get("url") or item.get("path") or "")
                if not url:
                    continue
                if item.get("reachable") is False:
                    continue
                raw_status = item.get("status")
                if raw_status is not None and str(raw_status).strip() != "":
                    try:
                        st = int(raw_status)
                    except Exception:
                        st = None
                    if st is not None and (st in (0, 404, 410) or st >= 500):
                        continue
                key = _normalize_route_key(method, url)
                out.setdefault(key, {"method": method, "path": urlparse(url).path if url.startswith("http") else url.split("?", 1)[0], "url": url})
            elif isinstance(item, (list, tuple)) and len(item) >= 2:
                method, url = str(item[0]), str(item[1])
                if url:
                    out.setdefault(_normalize_route_key(method, url), {"method": method.upper(), "path": url.split("?", 1)[0], "url": url})
        return out

    documented = collect(openapi_endpoints)
    observed = collect(observed_endpoints)
    matched = sorted(set(documented) & set(observed))
    documented_only = [documented[k] for k in sorted(set(documented) - set(observed))]
    observed_only = [observed[k] for k in sorted(set(observed) - set(documented))]
    return {
        "documented_count": len(documented),
        "observed_count": len(observed),
        "matched_count": len(matched),
        "matched": matched,
        "documented_only": documented_only[:80],
        "undocumented_observed": observed_only[:80],
        "summary": {
            "documented_only": len(documented_only),
            "undocumented_observed": len(observed_only),
            "matched": len(matched),
        },
    }



# ---------------------------------------------------------------------------
# v7 #1/#2/#3: historical URL comparison, framework fingerprints and safe
# sensitive-file exposure inventory
# ---------------------------------------------------------------------------
def _iter_endpoint_records(obj: Any, origin: str = "") -> Iterator[Dict[str, Any]]:
    if obj is None:
        return
    if isinstance(obj, Mapping):
        if any(k in obj for k in ("endpoints", "urls", "observations", "items", "results")):
            local_origin = str(obj.get("origin") or origin or "")
            if "endpoints" in obj:
                yield from _iter_endpoint_records(obj.get("endpoints"), local_origin)
            if "observations" in obj:
                yield from _iter_endpoint_records(obj.get("observations"), local_origin)
            if "items" in obj and not isinstance(obj.get("items"), (str, bytes)):
                yield from _iter_endpoint_records(obj.get("items"), local_origin)
            if "results" in obj and isinstance(obj.get("results"), (list, tuple)):
                yield from _iter_endpoint_records(obj.get("results"), local_origin)
            if "urls" in obj:
                urls_val = obj.get("urls")
                if isinstance(urls_val, Mapping):
                    yield from _iter_endpoint_records(list(urls_val.values()), local_origin)
                elif isinstance(urls_val, (list, tuple, set)):
                    yield from _iter_endpoint_records(urls_val, local_origin)
            return
        url = obj.get("url") or obj.get("path") or obj.get("endpoint") or obj.get("target")
        if url:
            method = str(obj.get("method") or "GET").upper()
            if not str(url).startswith(("http://", "https://")) and origin:
                url = urljoin(origin.rstrip("/") + "/", str(url))
            yield {
                "method": method,
                "url": str(url),
                "path": urlparse(str(url)).path or str(url).split("?", 1)[0],
                "sources": list(obj.get("sources") or [])[:8],
                "status": obj.get("status"),
            }
        return
    if isinstance(obj, str):
        url = obj if obj.startswith(("http://", "https://")) or not origin else urljoin(origin.rstrip("/") + "/", obj)
        yield {"method": "GET", "url": url, "path": urlparse(url).path or url.split("?", 1)[0], "sources": [], "status": None}
        return
    if isinstance(obj, (list, tuple, set)):
        for item in obj:
            yield from _iter_endpoint_records(item, origin)


def _collect_compare_records(obj: Any, default_origin: str = "") -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    for rec in _iter_endpoint_records(obj, default_origin):
        url = str(rec.get("url") or "")
        if not url:
            continue
        method = str(rec.get("method") or "GET").upper()
        key = _normalize_route_key(method, url)
        path = rec.get("path") or (urlparse(url).path if url.startswith(("http://", "https://")) else url.split("?", 1)[0])
        clean_url = _clean_url(url if url.startswith(("http://", "https://")) else (default_origin.rstrip("/") + "/" + url.lstrip("/") if default_origin else url))
        existing = out.get(key)
        if existing is None:
            out[key] = {
                "key": key,
                "method": method,
                "url": clean_url,
                "path": path or "/",
                "sources": list(rec.get("sources") or [])[:8],
                "status": rec.get("status"),
            }
        else:
            for src in rec.get("sources") or []:
                if src not in existing["sources"]:
                    existing["sources"].append(str(src)[:60])
            if existing.get("status") is None and rec.get("status") is not None:
                existing["status"] = rec.get("status")
    return out


def compare_current_historical_endpoints(
    current: Any,
    historical: Any,
    *,
    origin: str = "",
    limit: int = 200,
) -> Dict[str, Any]:
    """Compare currently mapped/observed endpoints with historical URL hints.

    Buckets are deterministic and normalized with the same dynamic/method route
    key as OpenAPI diffing: ``new`` (historical-only, not currently
    reachable/mapped), ``removed``/``current_only`` (current-only), and
    ``matched``/``changed`` (present in both). Bodies are never involved.
    """
    try:
        max_items = max(1, min(1000, int(limit or 200)))
    except (TypeError, ValueError):
        max_items = 200
    default_origin = _origin(origin) if origin else ""
    if not default_origin and isinstance(current, Mapping):
        default_origin = _origin(str(current.get("origin") or ""))
    if not default_origin and isinstance(historical, Mapping):
        default_origin = _origin(str(historical.get("origin") or historical.get("host") or ""))
    cur = _collect_compare_records(current, default_origin)
    hist = _collect_compare_records(historical, default_origin)
    cur_keys = set(cur)
    hist_keys = set(hist)
    matched_keys = sorted(cur_keys & hist_keys)
    new_keys = sorted(hist_keys - cur_keys)
    removed_keys = sorted(cur_keys - hist_keys)

    new_items = [hist[k] for k in new_keys]
    removed_items = [cur[k] for k in removed_keys]
    matched: List[Dict[str, Any]] = []
    changed: List[Dict[str, Any]] = []
    for key in matched_keys:
        c = cur[key]
        h = hist[key]
        entry = {
            "key": key,
            "method": c["method"],
            "path": c["path"],
            "url": c["url"],
            "current_url": c["url"],
            "historical_url": h["url"],
            "current_path": c["path"],
            "historical_path": h["path"],
            "sources": sorted(set(c.get("sources") or []) | set(h.get("sources") or []))[:8],
            "changed": c["url"] != h["url"],
        }
        matched.append(entry)
        if entry["changed"]:
            changed.append(entry)

    # Same path but different method sets is also a deterministic change signal.
    def path_methods(records: Mapping[str, Dict[str, Any]]) -> Dict[str, set]:
        out: Dict[str, set] = {}
        for rec in records.values():
            path = str(rec.get("path") or "/").lower()
            out.setdefault(path, set()).add(str(rec.get("method") or "GET").upper())
        return out

    cur_paths = path_methods(cur)
    hist_paths = path_methods(hist)
    changed_paths: List[Dict[str, Any]] = []
    for path in sorted(set(cur_paths) & set(hist_paths)):
        if cur_paths[path] != hist_paths[path]:
            changed_paths.append(
                {
                    "path": path,
                    "current_methods": sorted(cur_paths[path]),
                    "historical_methods": sorted(hist_paths[path]),
                    "reason": "method_set_changed",
                }
            )
    if changed_paths and len(changed) < max_items:
        changed.extend(changed_paths[: max(0, max_items - len(changed))])

    return {
        "current_count": len(cur),
        "historical_count": len(hist),
        "new": new_items[:max_items],
        "historical_only": new_items[:max_items],
        "removed": removed_items[:max_items],
        "current_only": removed_items[:max_items],
        "matched": matched[:max_items],
        "changed": changed[:max_items],
        "summary": {
            "current": len(cur),
            "historical": len(hist),
            "new": len(new_items),
            "historical_only": len(new_items),
            "removed": len(removed_items),
            "current_only": len(removed_items),
            "matched": len(matched),
            "changed": len(changed),
            "unchanged": len(matched) - sum(1 for m in matched if m.get("changed")),
            "truncated": len(new_items) > max_items or len(removed_items) > max_items or len(matched) > max_items,
        },
    }


compare_endpoint_snapshots = compare_current_historical_endpoints
compare_current_vs_historical = compare_current_historical_endpoints


FRAMEWORK_DISPLAY_NAMES: Dict[str, str] = {
    "nextjs": "Next.js",
    "react": "React",
    "spa": "SPA",
    "vue": "Vue",
    "angular": "Angular",
    "express": "Express",
    "django": "Django",
    "flask": "Flask",
    "fastapi": "FastAPI",
    "spring": "Spring",
    "laravel": "Laravel",
    "rails": "Rails",
    "wordpress": "WordPress",
    "graphql": "GraphQL",
    "aspnet": "ASP.NET",
    "php": "PHP",
    "drupal": "Drupal",
}
FRAMEWORK_PROBE_PATHS: Dict[str, List[str]] = {
    "nextjs": [
        "/_next/data",
        "/_next/static/development/_buildManifest.js",
        "/_next/static/_buildManifest.js",
        "/api",
    ],
    "react": ["/manifest.json", "/asset-manifest.json", "/static/js/", "/api"],
    "spa": ["/manifest.json", "/asset-manifest.json", "/api"],
    "vue": ["/manifest.json", "/static/js/", "/api"],
    "angular": ["/runtime.js", "/main.js", "/3rdpartylicenses.txt"],
    "express": ["/api", "/api-docs", "/swagger.json"],
    "django": ["/admin/", "/admin/login/", "/static/admin/css/base.css", "/__debug__/"],
    "flask": ["/static/", "/console", "/api"],
    "fastapi": ["/docs", "/redoc", "/openapi.json"],
    "spring": ["/actuator", "/actuator/health", "/actuator/info", "/v3/api-docs", "/swagger-ui.html"],
    "laravel": ["/telescope", "/horizon", "/api", "/storage/"],
    "rails": ["/rails/info", "/rails/info/routes", "/assets/", "/api"],
    "wordpress": ["/wp-json", "/wp-json/wp/v2", "/wp-login.php", "/xmlrpc.php", "/wp-admin/", "/readme.html"],
    "graphql": ["/graphql", "/graphiql", "/api/graphql"],
    "aspnet": ["/swagger", "/swagger/index.html", "/api", "/health"],
    "php": ["/index.php", "/api"],
    "drupal": ["/core/", "/user/login", "/node/1"],
}


def _headers_map(headers: Any) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if not headers:
        return out
    items: Iterable[Tuple[Any, Any]] = []
    if isinstance(headers, Mapping):
        items = headers.items()
    elif isinstance(headers, (list, tuple)):
        for part in headers:
            if isinstance(part, Mapping):
                items = list(items) + list(part.items())
            elif isinstance(part, (list, tuple)) and len(part) >= 2:
                items = list(items) + [(part[0], part[1])]
    for key, value in items:
        name = str(key or "").strip().lower()
        if name and name not in ("cookie", "set-cookie"):
            out[name] = str(value or "")
    return out


def _extract_cookie_names(headers: Any, cookies: Any = None) -> List[str]:
    names: set = set()
    if isinstance(cookies, Mapping):
        names.update(str(k).lower() for k in cookies.keys())
    elif isinstance(cookies, (list, tuple, set)):
        for item in cookies:
            names.add(str(item).split("=", 1)[0].strip().lower())
    elif isinstance(cookies, str):
        for part in re.split(r"[;,]", cookies):
            if "=" in part:
                names.add(part.split("=", 1)[0].strip().lower())
    header_items: List[Tuple[str, str]] = []
    if isinstance(headers, Mapping):
        header_items = [(str(k), str(v)) for k, v in headers.items()]
    elif isinstance(headers, (list, tuple)):
        for part in headers:
            if isinstance(part, Mapping):
                header_items.extend((str(k), str(v)) for k, v in part.items())
            elif isinstance(part, (list, tuple)) and len(part) >= 2:
                header_items.append((str(part[0]), str(part[1])))
    for key, value in header_items:
        low = key.lower()
        if low == "cookie":
            for part in value.split(";"):
                if "=" in part:
                    names.add(part.split("=", 1)[0].strip().lower())
        elif low == "set-cookie":
            first = value.split(";", 1)[0]
            if "=" in first:
                names.add(first.split("=", 1)[0].strip().lower())
    return sorted(n for n in names if n)


def detect_frameworks(
    *,
    headers: Any = None,
    html: str = "",
    js: str = "",
    api_paths: Any = None,
    urls: Any = None,
    cookies: Any = None,
    origin: str = "",
    limit: int = 32,
) -> Dict[str, Any]:
    """Passive framework-specific surface identification.

    Fingerprints headers, HTML, JavaScript, cookie names and observed API
    paths, returning deterministic framework ids, confidence, evidence and
    framework-specific probe paths (including same-origin probe candidates).
    No network requests are made here.
    """
    hdr = _headers_map(headers)
    h_blob = " ".join(f"{k}: {v}" for k, v in sorted(hdr.items())).lower()
    html_l = str(html or "")[:300000].lower()
    js_l = str(js or "")[:300000].lower()
    path_values: List[str] = []
    if isinstance(api_paths, str):
        path_values.append(api_paths)
    elif api_paths:
        try:
            path_values.extend(str(p) for p in api_paths)
        except TypeError:
            pass
    if isinstance(urls, str):
        path_values.append(urls)
    elif urls:
        try:
            path_values.extend(str(u) for u in urls)
        except TypeError:
            pass
    api_l = " ".join(path_values).lower()
    cookie_names = _extract_cookie_names(headers, cookies)
    cookies_l = " ".join(cookie_names)
    all_l = " ".join((h_blob, html_l, js_l, api_l, cookies_l))

    scores: Dict[str, float] = {}
    evidence: Dict[str, List[str]] = {}

    def sig(framework: str, weight: float, ev: str) -> None:
        old = scores.get(framework, 0.0)
        scores[framework] = 1.0 - (1.0 - old) * (1.0 - max(0.0, min(0.99, weight)))
        bucket = evidence.setdefault(framework, [])
        if ev not in bucket and len(bucket) < 8:
            bucket.append(ev[:160])

    # Next.js
    if "x-powered-by" in hdr and "next.js" in hdr["x-powered-by"].lower():
        sig("nextjs", 0.9, "header:x-powered-by Next.js")
    if any(k.startswith("x-nextjs") for k in hdr):
        sig("nextjs", 0.75, "header:x-nextjs-*")
    if any(tok in html_l for tok in ("__next_data__", 'id="__next"', "/_next/static/")):
        sig("nextjs", 0.8, "html:_next/__NEXT_DATA__")
    if any(tok in api_l for tok in ("/_next/", "/_next/data")):
        sig("nextjs", 0.65, "path:_next")
    if "__next" in js_l and ("next" in js_l):
        sig("nextjs", 0.35, "js:__next")

    # React / SPA
    if any(tok in all_l for tok in ("data-reactroot", "data-reactid", "__react_fiber", "reactdom", "react.production", "react.development", "react.createelement", "createroot(")):
        sig("react", 0.82, "react signature")
    if re.search(r"<script[^>]+(?:react|react-dom|app\.[a-z0-9]+\.js)", html_l):
        sig("react", 0.45, "script:react/bundle")
    if "data-react" in html_l or "react" in js_l and any(tok in js_l for tok in ("createelement", "usestate", "react")):
        sig("react", 0.3, "react runtime hint")
    if any(tok in html_l for tok in ('id="root"', "id='root'", 'id="app"', "id='app'")):
        if "<script" in html_l:
            sig("spa", 0.4, "html:root mount + script")
        if any(tok in all_l for tok in ("react", "vue", "angular", "svelte", "webpack", "vite")):
            sig("spa", 0.25, "frontend bundle hint")

    # Vue / Angular
    if any(tok in all_l for tok in ("data-v-", "__vue__", "vue.runtime", "vue.min.js", "vue.global")):
        sig("vue", 0.75, "vue marker")
    if "createapp(" in js_l and "vue" in js_l:
        sig("vue", 0.45, "js:createApp")
    if "ng-version" in html_l:
        sig("angular", 0.9, "html:ng-version")
    if "ng-app" in html_l or "ng-controller" in html_l:
        sig("angular", 0.72, "html:ng-app")
    if "zone.js" in js_l or "angular" in js_l:
        sig("angular", 0.5, "js:angular/zone.js")
    if any(tok in api_l for tok in ("/runtime.js", "/main.js", "/3rdpartylicenses.txt")):
        sig("angular", 0.3, "path:angular bundles")

    # Express
    if "x-powered-by" in hdr and "express" in hdr["x-powered-by"].lower():
        sig("express", 0.92, "header:x-powered-by Express")
    if "connect.sid" in cookies_l:
        sig("express", 0.75, "cookie:connect.sid")
    if any(tok in (html_l + " " + js_l) for tok in ("cannot get /", "cannot post /")):
        sig("express", 0.55, "body:express 404")

    # Django / Flask / FastAPI
    if "csrftoken" in cookies_l:
        sig("django", 0.72, "cookie:csrftoken")
    if any(tok in all_l for tok in ("csrfmiddlewaretoken", "disallowedhost", "csrf verification failed", "django")):
        sig("django", 0.72, "django marker")
    if "gunicorn" in h_blob and ("django" in all_l or "csrftoken" in cookies_l):
        sig("django", 0.3, "header:gunicorn + django")
    if "werkzeug" in h_blob:
        sig("flask", 0.9, "header:Werkzeug")
    if "the debugger is active" in all_l or "werkzeug debugger" in all_l:
        sig("flask", 0.8, "body:Werkzeug debugger")
    if "flask" in all_l:
        sig("flask", 0.55, "flask marker")
    if "fastapi" in html_l or ("swagger ui" in html_l and ("openapi.json" in html_l or "fastapi" in html_l)):
        sig("fastapi", 0.88, "html:FastAPI Swagger UI")
    if "fastapi" in all_l:
        sig("fastapi", 0.5, "fastapi marker")
    if "uvicorn" in h_blob:
        sig("fastapi", 0.3, "header:uvicorn")
    if "/docs" in api_l and ("/openapi.json" in api_l or "/redoc" in api_l):
        sig("fastapi", 0.55, "path:/docs+/openapi.json")

    # Spring
    if "x-application-context" in hdr or "x-spring" in h_blob:
        sig("spring", 0.92, "header:x-application-context")
    if any(tok in all_l for tok in ("whitelabel error page", "springframework", "spring boot", "org.springframework")):
        sig("spring", 0.8, "body:Spring marker")
    if "jsessionid" in cookies_l:
        sig("spring", 0.55, "cookie:JSESSIONID")
    if any(tok in api_l for tok in ("/actuator", "/v3/api-docs", "/swagger-ui.html")):
        sig("spring", 0.6, "path:Spring probe path")

    # Laravel / Rails
    if "laravel_session" in cookies_l:
        sig("laravel", 0.95, "cookie:laravel_session")
    if "laravel" in all_l:
        sig("laravel", 0.62, "laravel marker")
    if "xsrf-token" in cookies_l and "laravel" in all_l:
        sig("laravel", 0.2, "cookie:XSRF-TOKEN")
    if "_rails_session" in cookies_l or "rails_session" in cookies_l:
        sig("rails", 0.9, "cookie:rails session")
    if "_session_id" in cookies_l:
        sig("rails", 0.45, "cookie:_session_id")
    if "x-runtime" in hdr and "x-request-id" in hdr:
        sig("rails", 0.55, "header:x-runtime+x-request-id")
    if any(tok in all_l for tok in ("csrf-param", "authenticity_token", "rails")):
        sig("rails", 0.5, "rails marker")
    if any(tok in api_l for tok in ("/rails/info", "/rails/info/routes")):
        sig("rails", 0.4, "path:rails info")

    # WordPress / Drupal / ASP.NET / PHP
    if any(tok in all_l for tok in ("wp-content", "wp-includes", "wp-json", "wordpress")):
        sig("wordpress", 0.92, "wordpress marker")
    if "wp-settings" in cookies_l or "wordpress_" in cookies_l:
        sig("wordpress", 0.9, "cookie:wordpress")
    if "/wp-json" in api_l or "/xmlrpc.php" in api_l:
        sig("wordpress", 0.75, "path:wp-json/xmlrpc")
    if "x-generator" in hdr and "drupal" in hdr["x-generator"].lower():
        sig("drupal", 0.9, "header:x-generator Drupal")
    if "drupal" in all_l or "sites/default/files" in all_l:
        sig("drupal", 0.68, "drupal marker")
    if "x-aspnet-version" in hdr or "asp.net" in hdr.get("x-powered-by", "").lower():
        sig("aspnet", 0.94, "header:ASP.NET")
    if "asp.net_sessionid" in cookies_l or "aspsessionid" in cookies_l:
        sig("aspnet", 0.88, "cookie:ASP.NET session")
    if "__viewstate" in html_l:
        sig("aspnet", 0.85, "html:__VIEWSTATE")
    if "x-powered-by" in hdr and "php" in hdr["x-powered-by"].lower():
        sig("php", 0.85, "header:x-powered-by PHP")
    if "phpsessid" in cookies_l:
        sig("php", 0.55, "cookie:PHPSESSID")

    # GraphQL
    if any(tok in api_l for tok in ("/graphql", "/graphiql", "/graphql/schema")):
        sig("graphql", 0.82, "path:/graphql")
    if "graphiql" in all_l or "__schema" in all_l:
        sig("graphql", 0.75, "graphql schema/graphiql marker")
    if "application/graphql" in h_blob:
        sig("graphql", 0.8, "header:application/graphql")

    selected: List[Dict[str, Any]] = []
    for fw, score in scores.items():
        confidence = round(min(0.99, max(0.0, score)), 2)
        if confidence < 0.3:
            continue
        probes = list(FRAMEWORK_PROBE_PATHS.get(fw) or [])
        selected.append(
            {
                "id": fw,
                "name": FRAMEWORK_DISPLAY_NAMES.get(fw, fw),
                "confidence": confidence,
                "evidence": evidence.get(fw, [])[:8],
                "probe_paths": probes,
            }
        )
    selected.sort(key=lambda item: (-float(item["confidence"]), str(item["id"])))
    norm_origin = _origin(origin) if origin else ""
    try:
        max_probes = max(1, min(100, int(limit or 32)))
    except (TypeError, ValueError):
        max_probes = 32
    probe_candidates: List[Dict[str, Any]] = []
    seen_probe: set = set()
    for fw in selected:
        for path in fw.get("probe_paths") or []:
            if len(probe_candidates) >= max_probes:
                break
            key = str(path)
            if key in seen_probe:
                continue
            seen_probe.add(key)
            cancelled = _is_dangerous_path(key)
            if cancelled:
                continue
            entry = {
                "path": key,
                "framework": fw["id"],
                "source": f"framework:{fw['id']}",
                "confidence": fw["confidence"],
            }
            if norm_origin:
                entry["url"] = _clean_url(norm_origin.rstrip("/") + key)
            probe_candidates.append(entry)
        if len(probe_candidates) >= max_probes:
            break
    return {
        "frameworks": selected,
        "ids": [fw["id"] for fw in selected],
        "count": len(selected),
        "summary": {fw["id"]: fw["confidence"] for fw in selected},
        "probe_candidates": probe_candidates,
        "safety": "passive fingerprinting only; probe candidates are same-origin GET paths",
    }


def _exp_candidate(path: str, kind: str, expected_types: Sequence[str], description: str = "") -> Dict[str, Any]:
    return {
        "path": path,
        "kind": kind,
        "expected_types": tuple(t.lower() for t in expected_types),
        "description": description,
    }


SENSITIVE_FILE_CANDIDATES: Tuple[Dict[str, Any], ...] = (
    # Configuration artifacts
    _exp_candidate("/.env", "config", ("text/plain", "application/octet-stream"), "dotenv config"),
    _exp_candidate("/.env.local", "config", ("text/plain", "application/octet-stream"), "local dotenv config"),
    _exp_candidate("/.env.production", "config", ("text/plain", "application/octet-stream"), "production dotenv"),
    _exp_candidate("/.env.development", "config", ("text/plain", "application/octet-stream"), "development dotenv"),
    _exp_candidate("/config.json", "config", ("application/json", "text/plain"), "JSON config"),
    _exp_candidate("/config.yml", "config", ("application/yaml", "text/yaml", "text/plain"), "YAML config"),
    _exp_candidate("/config.yaml", "config", ("application/yaml", "text/yaml", "text/plain"), "YAML config"),
    _exp_candidate("/config.php", "config", ("text/plain", "text/x-php", "application/x-httpd-php"), "PHP config"),
    _exp_candidate("/settings.py", "config", ("text/plain", "text/x-python"), "Python settings"),
    _exp_candidate("/web.config", "config", ("application/xml", "text/xml", "text/plain"), "ASP.NET config"),
    _exp_candidate("/appsettings.json", "config", ("application/json", "text/plain"), "ASP.NET settings"),
    _exp_candidate("/application.properties", "config", ("text/plain",), "Spring properties"),
    _exp_candidate("/application.yml", "config", ("application/yaml", "text/yaml", "text/plain"), "Spring YAML"),
    _exp_candidate("/.npmrc", "config", ("text/plain",), "npm config"),
    _exp_candidate("/.yarnrc", "config", ("text/plain",), "yarn config"),
    # Source-control metadata
    _exp_candidate("/.git/HEAD", "source-control", ("text/plain", "application/octet-stream"), "git HEAD"),
    _exp_candidate("/.git/config", "source-control", ("text/plain", "application/octet-stream"), "git config"),
    _exp_candidate("/.git/index", "source-control", ("application/octet-stream", "application/x-git-index"), "git index"),
    _exp_candidate("/.git/logs/HEAD", "source-control", ("text/plain", "application/octet-stream"), "git reflog"),
    _exp_candidate("/.svn/entries", "source-control", ("text/plain",), "Subversion entries"),
    _exp_candidate("/.svn/wc.db", "source-control", ("application/octet-stream", "application/x-sqlite3"), "Subversion db"),
    _exp_candidate("/.hg/requires", "source-control", ("text/plain",), "Mercurial requires"),
    _exp_candidate("/.bzr/README", "source-control", ("text/plain",), "Bazaar metadata"),
    _exp_candidate("/.DS_Store", "source-control", ("application/octet-stream",), "macOS metadata"),
    # Deployment/build artifacts
    _exp_candidate("/package.json", "deployment", ("application/json", "text/plain"), "Node manifest"),
    _exp_candidate("/package-lock.json", "deployment", ("application/json", "text/plain"), "npm lockfile"),
    _exp_candidate("/yarn.lock", "deployment", ("text/plain",), "yarn lockfile"),
    _exp_candidate("/composer.json", "deployment", ("application/json", "text/plain"), "Composer manifest"),
    _exp_candidate("/composer.lock", "deployment", ("application/json", "text/plain"), "Composer lock"),
    _exp_candidate("/Gemfile", "deployment", ("text/plain",), "Ruby Gemfile"),
    _exp_candidate("/Gemfile.lock", "deployment", ("text/plain",), "Ruby lockfile"),
    _exp_candidate("/requirements.txt", "deployment", ("text/plain",), "Python requirements"),
    _exp_candidate("/Dockerfile", "deployment", ("text/plain",), "Docker build file"),
    _exp_candidate("/docker-compose.yml", "deployment", ("application/yaml", "text/yaml", "text/plain"), "Compose file"),
    _exp_candidate("/docker-compose.yaml", "deployment", ("application/yaml", "text/yaml", "text/plain"), "Compose file"),
    _exp_candidate("/Procfile", "deployment", ("text/plain",), "Procfile"),
    _exp_candidate("/procfile", "deployment", ("text/plain",), "Procfile"),
    _exp_candidate("/Makefile", "deployment", ("text/plain",), "Makefile"),
    _exp_candidate("/build.gradle", "deployment", ("text/plain",), "Gradle build"),
    _exp_candidate("/pom.xml", "deployment", ("application/xml", "text/xml", "text/plain"), "Maven POM"),
    _exp_candidate("/webpack.config.js", "deployment", ("application/javascript", "text/javascript", "text/plain"), "webpack config"),
    _exp_candidate("/vite.config.js", "deployment", ("application/javascript", "text/javascript", "text/plain"), "Vite config"),
    _exp_candidate("/tsconfig.json", "deployment", ("application/json", "text/plain"), "TypeScript config"),
    # Backups / archives / database dumps
    _exp_candidate("/backup.zip", "backup", ("application/zip", "application/x-zip-compressed", "application/octet-stream"), "backup archive"),
    _exp_candidate("/site.zip", "backup", ("application/zip", "application/x-zip-compressed", "application/octet-stream"), "site archive"),
    _exp_candidate("/www.zip", "backup", ("application/zip", "application/x-zip-compressed", "application/octet-stream"), "www archive"),
    _exp_candidate("/app.zip", "backup", ("application/zip", "application/x-zip-compressed", "application/octet-stream"), "app archive"),
    _exp_candidate("/backup.tar.gz", "backup", ("application/gzip", "application/x-gzip", "application/octet-stream"), "compressed archive"),
    _exp_candidate("/backup.tar", "backup", ("application/x-tar", "application/octet-stream"), "tar archive"),
    _exp_candidate("/backup.rar", "backup", ("application/vnd.rar", "application/x-rar-compressed", "application/octet-stream"), "rar archive"),
    _exp_candidate("/backup.sql", "backup", ("text/plain", "application/sql"), "SQL dump"),
    _exp_candidate("/dump.sql", "backup", ("text/plain", "application/sql"), "SQL dump"),
    _exp_candidate("/database.sql", "backup", ("text/plain", "application/sql"), "SQL dump"),
    _exp_candidate("/db.sql", "backup", ("text/plain", "application/sql"), "SQL dump"),
    _exp_candidate("/app.bak", "backup", ("text/plain", "application/octet-stream"), "backup file"),
    _exp_candidate("/index.php.bak", "backup", ("text/plain", "application/octet-stream"), "PHP backup"),
    _exp_candidate("/config.php.bak", "backup", ("text/plain", "application/octet-stream"), "PHP config backup"),
    _exp_candidate("/config.yml.bak", "backup", ("text/plain", "application/octet-stream"), "config backup"),
    _exp_candidate("/.env.bak", "backup", ("text/plain", "application/octet-stream"), "dotenv backup"),
    _exp_candidate("/wp-config.php.bak", "backup", ("text/plain", "application/octet-stream"), "WP config backup"),
    # Accidentally published documents
    _exp_candidate("/README.md", "document", ("text/markdown", "text/plain"), "README"),
    _exp_candidate("/readme.md", "document", ("text/markdown", "text/plain"), "README"),
    _exp_candidate("/CHANGELOG.md", "document", ("text/markdown", "text/plain"), "changelog"),
    _exp_candidate("/changelog.md", "document", ("text/markdown", "text/plain"), "changelog"),
    _exp_candidate("/LICENSE", "document", ("text/plain",), "license"),
    _exp_candidate("/internal.pdf", "document", ("application/pdf",), "internal PDF"),
    _exp_candidate("/confidential.pdf", "document", ("application/pdf",), "confidential PDF"),
    _exp_candidate("/private.pdf", "document", ("application/pdf",), "private PDF"),
    _exp_candidate("/report.pdf", "document", ("application/pdf",), "report PDF"),
    _exp_candidate("/financial-report.pdf", "document", ("application/pdf",), "financial PDF"),
    _exp_candidate("/export.csv", "document", ("text/csv", "application/csv", "text/plain"), "CSV export"),
    _exp_candidate("/users.csv", "document", ("text/csv", "application/csv", "text/plain"), "user CSV export"),
    _exp_candidate("/contacts.csv", "document", ("text/csv", "application/csv", "text/plain"), "contacts CSV"),
    _exp_candidate("/draft.docx", "document", ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", "application/zip", "application/octet-stream"), "draft document"),
    _exp_candidate("/meeting-notes.docx", "document", ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", "application/zip", "application/octet-stream"), "meeting notes"),
    _exp_candidate("/contacts.xlsx", "document", ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "application/zip", "application/octet-stream"), "contacts spreadsheet"),
    _exp_candidate("/docs/", "document", ("text/html", "application/json"), "docs directory"),
    # API specs / docs
    _exp_candidate("/swagger.json", "api-spec", ("application/json", "text/plain"), "OpenAPI spec"),
    _exp_candidate("/openapi.json", "api-spec", ("application/json", "text/plain"), "OpenAPI spec"),
    _exp_candidate("/swagger.yaml", "api-spec", ("application/yaml", "text/yaml", "text/plain"), "OpenAPI YAML"),
    _exp_candidate("/openapi.yaml", "api-spec", ("application/yaml", "text/yaml", "text/plain"), "OpenAPI YAML"),
    _exp_candidate("/api-docs", "api-spec", ("application/json", "text/html", "text/plain"), "API docs"),
    _exp_candidate("/v2/api-docs", "api-spec", ("application/json", "text/plain"), "Swagger 2 docs"),
    _exp_candidate("/v3/api-docs", "api-spec", ("application/json", "text/plain"), "OpenAPI 3 docs"),
    _exp_candidate("/swagger-ui.html", "api-spec", ("text/html",), "Swagger UI"),
)


def _exposure_json_obj(text: str) -> Optional[Any]:
    raw = (text or "").strip()
    if not raw.startswith(("{", "[")):
        return None
    try:
        return json.loads(raw)
    except Exception:
        return None


def _exposure_signature_match(desc: Mapping[str, Any], prefix: bytes, content_type: str = "") -> str:
    """Return a benign signature label or '' for an exposure candidate prefix.

    The prefix is used only for this classification and is never retained.
    """
    if not prefix:
        return ""
    ctype = str(content_type or "").lower()
    path = str(desc.get("path") or "").lower()
    kind = str(desc.get("kind") or "").lower()
    text = prefix[:4096].decode("utf-8", "ignore")
    low_text = text.lower()
    if path.startswith("/.env") or "/.env." in path:
        if re.search(r"(?m)^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_.]*\s*=\s*\S+", text):
            return "dotenv_assignment"
    if path.endswith("/.git/head"):
        if re.search(r"(?m)^(?:ref:\s+\S+|[0-9a-f]{40})\s*$", text):
            return "git_head_ref"
    if path.endswith("/.git/config"):
        if re.search(r"(?m)^\s*\[(?:core|remote|branch|user)\b", text):
            return "git_config_section"
    if path.endswith("/.git/index"):
        if prefix[:4] == b"DIRC":
            return "git_index_magic"
    if path.endswith("/.git/logs/head"):
        if re.search(r"(?m)^[0-9a-f]{40}\s", text):
            return "git_reflog_entry"
    if path.endswith("/.svn/wc.db") or path.endswith("/.hg/requires") or path.endswith("/.bzr/readme"):
        if prefix.startswith(b"SQLite format 3") or "revlog" in low_text or "bazaar" in low_text or "bzr" in low_text:
            return "scm_metadata"
    if path.endswith("/.svn/entries"):
        if text.strip() and ("dir" in low_text or re.match(r"^\s*\d+", text)):
            return "svn_entries"
    if path.endswith("/.ds_store"):
        if len(prefix) >= 8 and prefix[:4] == b"\x00\x00\x00\x01":
            return "ds_store_magic"
    if path.endswith(("package.json", "package-lock.json", "composer.json", "composer.lock", "appsettings.json", "tsconfig.json", "config.json")):
        obj = _exposure_json_obj(text)
        if isinstance(obj, dict):
            if path.endswith("package.json") and any(k in obj for k in ("name", "version", "scripts", "dependencies")):
                return "package_json"
            if path.endswith("composer.json") and any(k in obj for k in ("name", "require", "autoload")):
                return "composer_json"
            if "lockfileversion" in low_text or path.endswith("package-lock.json"):
                return "json_lockfile"
            if path.endswith("tsconfig.json") and "compileroptions" in low_text:
                return "tsconfig_json"
            if obj:
                return "json_object"
    if path.endswith("yarn.lock"):
        if "yarn lockfile" in low_text or re.search(r"(?m)^[^\s#]+@[^:]+:\s*$", text):
            return "yarn_lockfile"
    if path.endswith("gemfile"):
        if "rubygems" in low_text or re.search(r"(?m)^\s*(?:gem|source)\s+['\"]", text):
            return "gemfile"
    if path.endswith("gemfile.lock"):
        if "gem" in low_text and "dependencies" in low_text or "GEM" in text:
            return "gemfile_lock"
    if path.endswith("requirements.txt"):
        if re.search(r"(?m)^\s*[A-Za-z0-9_.-]+(?:\[[^\]]+\])?(?:[=<>~!]=?[^\s]+)?\s*$", text):
            return "requirements_txt"
    if path.endswith("dockerfile"):
        if re.search(r"(?im)^\s*FROM\s+[^\s#]+", text):
            return "dockerfile_from"
        if re.search(r"(?m)^\s*(?:RUN|CMD|ENTRYPOINT|COPY|WORKDIR)\s+", text):
            return "dockerfile_instruction"
    if path.endswith(("docker-compose.yml", "docker-compose.yaml")):
        if re.search(r"(?im)^\s*services\s*:", text):
            return "compose_services"
        if re.search(r"(?im)^\s*version\s*:", text) and "services" in low_text:
            return "compose_file"
    if path.endswith(("procfile",)):
        if re.search(r"(?m)^[A-Za-z0-9_-]+:\s*\S+", text):
            return "procfile_process"
    if path.endswith("makefile"):
        if re.search(r"(?m)^[A-Za-z0-9_.-]+\s*:\s*(?:$|[A-Za-z])", text):
            return "makefile_target"
    if path.endswith("build.gradle"):
        if re.search(r"(?m)^\s*(?:plugins|dependencies|repositories)\s*\{", text):
            return "gradle_build"
    if path.endswith("pom.xml"):
        if "<project" in text and "<modelVersion" in text or "<artifactId" in text:
            return "maven_pom"
    if path.endswith(("webpack.config.js", "vite.config.js")):
        if any(tok in low_text for tok in ("defineconfig", "module.exports", "export default", "plugins")):
            return "bundler_config"
    if path.endswith("config.json") or path.endswith(("config.yml", "config.yaml")):
        if isinstance(_exposure_json_obj(text), dict):
            return "json_object"
        if re.search(r"(?im)^\s*[A-Za-z0-9_.-]+\s*:\s*\S+", text):
            return "yaml_config"
    if path.endswith(("config.php", "settings.py")):
        if "<?php" in low_text or re.search(r"(?m)^\s*\$[A-Za-z_][A-Za-z0-9_]*\s*=", text):
            return "php_config"
        if re.search(r"(?m)^\s*(?:DEBUG|SECRET_KEY|INSTALLED_APPS|DATABASES|ALLOWED_HOSTS)\s*=", text):
            return "python_settings"
    if path.endswith("web.config"):
        if "<configuration" in low_text or "<system.web" in low_text:
            return "web_config_xml"
    if path.endswith("application.properties") or path.endswith(".npmrc") or path.endswith(".yarnrc"):
        if re.search(r"(?m)^\s*[A-Za-z0-9_.-]+\s*=\s*\S+", text) or re.search(r"(?m)^\s*registry\s*=", text):
            return "key_value_config"
    if path.endswith("application.yml") or path.endswith(".env.bak") or path.endswith("config.yml.bak"):
        if re.search(r"(?m)^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_.-]*\s*[:=]\s*\S+", text):
            return "key_value_config"
    if path.endswith((".zip", ".docx", ".xlsx")):
        if prefix[:4] == b"PK\x03\x04":
            return "zip_magic"
    if path.endswith((".tar.gz", ".tgz", ".gz")):
        if prefix[:2] == b"\x1f\x8b":
            return "gzip_magic"
    if path.endswith(".tar"):
        if len(prefix) > 262 and prefix[257:262] == b"ustar":
            return "tar_magic"
    if path.endswith(".rar"):
        if prefix.startswith(b"Rar!\x1a\x07"):
            return "rar_magic"
    if path.endswith(".sql"):
        if re.search(r"(?i)(?:CREATE\s+TABLE|INSERT\s+INTO|DROP\s+TABLE|--\s+(?:MySQL|PostgreSQL)\s+dump|SQLite\s+format)", text):
            return "sql_dump"
    if path.endswith(".bak"):
        if prefix[:4] == b"PK\x03\x04":
            return "zip_magic"
        if "<?php" in low_text or re.search(r"(?m)^\s*[A-Za-z_][A-Za-z0-9_.]*\s*=", text) or re.search(r"(?m)^\s*\[[A-Za-z_]+\]", text):
            return "config_or_code_backup"
    if path.endswith(".pdf"):
        if prefix[:5] == b"%PDF-":
            return "pdf_magic"
    if path.endswith(".csv"):
        lines = [ln for ln in text.splitlines()[:4] if ln.strip()]
        if len(lines) >= 2 and ("," in lines[0] or ";" in lines[0] or "\t" in lines[0]):
            return "csv_rows"
        if "text/csv" in ctype or "application/csv" in ctype:
            return "csv_content_type"
    if path.endswith(("readme.md", "changelog.md")):
        if text.lstrip().startswith("#") or re.search(r"(?im)^#+\s+\S+", text):
            return "markdown_document"
    if path.endswith("/license"):
        if "license" in low_text or "permission is hereby granted" in low_text:
            return "license_text"
    if path.endswith("/docs/"):
        if "index of /" in low_text or "<title>index of" in low_text or "<title>docs" in low_text:
            return "directory_index"
    if path.endswith(("swagger.json", "openapi.json", "api-docs", "v2/api-docs", "v3/api-docs")):
        obj = _exposure_json_obj(text)
        if isinstance(obj, dict) and any(k in obj for k in ("openapi", "swagger", "paths")):
            return "openapi_json"
        if any(tok in low_text for tok in ("swagger-ui", "swagger ui", "openapi")):
            return "api_docs_marker"
    if path.endswith(("swagger.yaml", "openapi.yaml")):
        if re.search(r"(?im)^\s*(?:openapi|swagger)\s*:\s*\S+", text) or re.search(r"(?im)^\s*paths\s*:", text):
            return "openapi_yaml"
    if path.endswith("swagger-ui.html"):
        if "swagger-ui" in low_text or "swagger ui" in low_text:
            return "swagger_ui"
    if kind == "document" and text and not _is_html_response(ctype, text):
        if len(text) > 20:
            return "non_html_document"
    return ""


def _bounded_probe_prefix(obj: Any, max_bytes: int = 2048) -> Optional[bytes]:
    if obj is None:
        return None
    if isinstance(obj, (bytes, bytearray)):
        return bytes(obj[:max_bytes])
    if isinstance(obj, str):
        return obj[:max_bytes].encode("utf-8", "replace")
    raw = getattr(obj, "prefix", None)
    if isinstance(raw, (bytes, bytearray, str)):
        return _bounded_probe_prefix(raw, max_bytes=max_bytes)
    iter_content = getattr(obj, "iter_content", None)
    if callable(iter_content):
        chunks: List[bytes] = []
        total = 0
        try:
            try:
                it = iter_content(chunk_size=min(512, max_bytes))
            except TypeError:
                it = iter_content()
            for chunk in it:
                if not chunk:
                    continue
                if isinstance(chunk, str):
                    chunk = chunk.encode("utf-8", "replace")
                take = bytes(chunk[: max_bytes - total])
                chunks.append(take)
                total += len(take)
                if total >= max_bytes:
                    break
        except Exception:
            pass
        return b"".join(chunks)[:max_bytes]
    for attr in ("content", "text"):
        raw = getattr(obj, attr, None)
        if isinstance(raw, (bytes, bytearray, str)):
            return _bounded_probe_prefix(raw, max_bytes=max_bytes)
    return None


def _invoke_exposure_probe(cb: Any, url: str, method: str, timeout: float, headers: Optional[Mapping[str, str]] = None) -> Any:
    import inspect as _inspect

    try:
        sig = _inspect.signature(cb)
    except (TypeError, ValueError):
        return cb(url)
    kwargs: Dict[str, Any] = {}
    for name, param in sig.parameters.items():
        if name == "method":
            kwargs["method"] = method
        elif name == "timeout":
            kwargs["timeout"] = timeout
        elif name in ("headers", "request_headers"):
            kwargs["headers"] = dict(headers or {})
    positional = 0
    for param in sig.parameters.values():
        if param.kind in (param.POSITIONAL_ONLY, param.POSITIONAL_OR_KEYWORD):
            positional += 1
        elif param.kind == param.VAR_POSITIONAL:
            positional += 1
    if positional == 0:
        return cb()
    return cb(url, **kwargs)


def _parse_exposure_probe_result(result: Any, method: str, max_bytes: int = 2048) -> Dict[str, Any]:
    meta: Dict[str, Any] = {
        "status": None,
        "headers": {},
        "content_type": "",
        "content_length": None,
        "prefix": None,
        "method": str(method or "HEAD").upper(),
        "error": "",
    }
    if result is None:
        meta["error"] = "empty_probe_result"
        return meta
    if isinstance(result, bool):
        meta["status"] = 200 if result else 0
        return meta
    if isinstance(result, int):
        meta["status"] = result
        return meta
    if isinstance(result, Mapping):
        status = result.get("status", result.get("status_code", result.get("http_status")))
        try:
            meta["status"] = int(status) if status is not None else None
        except (TypeError, ValueError):
            meta["status"] = None
        hdrs = result.get("headers") or {}
        if isinstance(hdrs, Mapping):
            meta["headers"] = {str(k).lower(): str(v) for k, v in hdrs.items() if str(k).lower() in (
                "content-type", "content-length", "content-range", "location", "server",
                "x-powered-by", "last-modified", "etag",
            )}
        meta["content_type"] = str(
            result.get("content_type") or meta["headers"].get("content-type") or ""
        ).lower()[:200]
        clen = result.get("content_length", meta["headers"].get("content-length"))
        if clen is not None:
            try:
                meta["content_length"] = int(clen)
            except (TypeError, ValueError):
                meta["content_length"] = None
        for key in ("prefix", "body", "text", "content"):
            if key in result and result.get(key) is not None:
                val = result.get(key)
                if isinstance(val, str):
                    meta["prefix"] = val[:max_bytes].encode("utf-8", "replace")
                elif isinstance(val, (bytes, bytearray)):
                    meta["prefix"] = bytes(val[:max_bytes])
                break
        if result.get("method"):
            meta["method"] = str(result.get("method")).upper()[:10]
        if result.get("error"):
            meta["error"] = str(result.get("error"))[:120]
        return meta
    status = getattr(result, "status_code", None)
    if status is None:
        status = getattr(result, "status", None)
    try:
        meta["status"] = int(status) if status is not None else None
    except (TypeError, ValueError):
        meta["status"] = None
    hdrs = getattr(result, "headers", None)
    if isinstance(hdrs, Mapping):
        meta["headers"] = {str(k).lower(): str(v) for k, v in hdrs.items() if str(k).lower() in (
            "content-type", "content-length", "content-range", "location", "server",
            "x-powered-by", "last-modified", "etag",
        )}
    meta["content_type"] = str(
        getattr(result, "content_type", "") or meta["headers"].get("content-type") or ""
    ).lower()[:200]
    clen = getattr(result, "content_length", None)
    if clen is None:
        clen = meta["headers"].get("content-length")
    if clen is not None:
        try:
            meta["content_length"] = int(clen)
        except (TypeError, ValueError):
            meta["content_length"] = None
    meta["prefix"] = _bounded_probe_prefix(result, max_bytes=max_bytes)
    return meta


def _normalize_exposure_descriptor(item: Any) -> Optional[Dict[str, Any]]:
    if isinstance(item, str):
        path = item if item.startswith("/") else "/" + item
        kind = "document" if re.search(r"\.(?:pdf|docx?|xlsx?|csv|md|txt)$", path, re.I) else "candidate"
        return _exp_candidate(path, kind, ("text/plain", "application/octet-stream"), "custom candidate")
    if isinstance(item, Mapping):
        path = str(item.get("path") or item.get("candidate") or item.get("url") or "").strip()
        if not path:
            return None
        if path.startswith(("http://", "https://")):
            path = urlparse(path).path or "/"
        if not path.startswith("/"):
            path = "/" + path
        base = _exp_candidate(
            path,
            str(item.get("kind") or "candidate"),
            tuple(str(t) for t in (item.get("expected_types") or ("text/plain", "application/octet-stream"))),
            str(item.get("description") or ""),
        )
        if item.get("required_headers"):
            base["required_headers"] = {
                str(k).lower(): str(v) for k, v in dict(item.get("required_headers")).items()
            }
        return base
    return None


def _classify_exposure(
    desc: Mapping[str, Any],
    meta: Mapping[str, Any],
    prefix: Optional[bytes],
    signature_hit: str = "",
) -> Dict[str, Any]:
    status = meta.get("status")
    ctype = str(meta.get("content_type") or "").lower()
    clen = meta.get("content_length")
    headers = meta.get("headers") or {}
    reason = ""
    verified = False
    required_headers = desc.get("required_headers") or {}
    for hname, hval in required_headers.items():
        if str(headers.get(hname, "")).lower() != str(hval).lower():
            return {"verified": False, "reason": f"required_header_missing:{hname}", "status": status}
    if status is None:
        return {"verified": False, "reason": "probe_error", "status": status}
    try:
        status_i = int(status)
    except (TypeError, ValueError):
        status_i = 0
    if status_i in (401, 403):
        return {"verified": False, "reason": "access_restricted", "status": status_i}
    if status_i in (404, 410, 400, 0):
        return {"verified": False, "reason": "not_found", "status": status_i}
    if 300 <= status_i < 400:
        return {"verified": False, "reason": "redirect_not_verified", "status": status_i}
    if not (200 <= status_i < 300):
        return {"verified": False, "reason": f"http_{status_i}", "status": status_i}
    if signature_hit:
        return {"verified": True, "reason": f"signature:{signature_hit}", "status": status_i}
    is_html = "html" in ctype
    expected = tuple(desc.get("expected_types") or ())
    kind = str(desc.get("kind") or "").lower()
    # Generic SPA/HTML pages are common soft-404 responses; HTML exposure
    # candidates require a positive benign signature, never just content-type.
    if is_html and kind in ("document", "api-spec", "candidate") and not signature_hit:
        return {"verified": False, "reason": "soft_404_html", "status": status_i}
    if is_html and "text/html" not in expected:
        return {"verified": False, "reason": "soft_404_html", "status": status_i}
    if prefix is not None:
        if not prefix:
            if clen == 0:
                return {"verified": False, "reason": "empty_response", "status": status_i}
            return {"verified": False, "reason": "empty_prefix", "status": status_i}
        # Prefix was inspected and did not match a benign signature.
        return {"verified": False, "reason": "signature_mismatch", "status": status_i}
    if clen == 0:
        return {"verified": False, "reason": "empty_response", "status": status_i}
    if is_html:
        return {"verified": False, "reason": "soft_404_html", "status": status_i}
    base_type = ctype.split(";", 1)[0].strip()
    if base_type and base_type in expected:
        return {"verified": True, "reason": f"content_type_metadata:{base_type}", "status": status_i}
    if not base_type and clen is not None and clen > 0 and desc.get("kind") in ("document", "backup"):
        return {"verified": True, "reason": "content_length_metadata", "status": status_i}
    return {"verified": False, "reason": "insufficient_verification_metadata", "status": status_i}


def inventory_exposure_candidates(
    origin: str,
    *,
    candidates: Optional[Iterable[Any]] = None,
    probe: Optional[Callable[..., Any]] = None,
    request_callback: Optional[Callable[..., Any]] = None,
    session: Any = None,
    method: str = "HEAD",
    allow_range_get: bool = True,
    max_candidates: int = 100,
    max_probes: int = 40,
    limit: Optional[int] = None,
    timeout: float = 5.0,
    verify_tls: bool = True,
    scope_origins: Optional[Sequence[str]] = None,
    max_bytes: int = 2048,
) -> Dict[str, Any]:
    """Bounded, safe sensitive-file exposure inventory.

    Candidates cover configuration files, source-control metadata, deployment
    artifacts, backups and accidentally published documents. Verification uses
    only a caller-provided probe/request callback or a session via
    ``zipia_egress.safe_probe`` (HEAD, or a bounded Range GET for signature
    matching). Response bodies/prefixes are never retained or returned: each
    result contains only classification metadata (candidate, kind, verified,
    status, reason, safety note).
    """
    norm_origin = _origin(origin) if origin else ""
    if limit is not None and max_candidates == 100:
        max_candidates = limit
    try:
        max_candidates_i = max(1, min(500, int(max_candidates or 100)))
    except (TypeError, ValueError):
        max_candidates_i = 100
    try:
        max_probes_i = max(0, min(500, int(max_probes if max_probes is not None else 40)))
    except (TypeError, ValueError):
        max_probes_i = 40
    try:
        max_bytes_i = max(1, min(8192, int(max_bytes or 2048)))
    except (TypeError, ValueError):
        max_bytes_i = 2048
    base_result: Dict[str, Any] = {
        "schema_version": 1,
        "kind": "zipia_exposure_inventory",
        "origin": norm_origin,
        "candidates": [],
        "verified": [],
        "summary": {
            "candidates": 0,
            "probed": 0,
            "verified": 0,
            "unverified": 0,
            "truncated": False,
            "max_probes": max_probes_i,
            "probe_used": False,
            "by_kind": {},
        },
        "safety": (
            "Safe metadata-only verification: HEAD or Range-bounded GET; "
            "response bodies/prefixes are discarded and never retained or returned."
        ),
    }
    if not norm_origin:
        base_result["error"] = "invalid_origin"
        return base_result
    raw_candidates = list(SENSITIVE_FILE_CANDIDATES) if candidates is None else list(candidates)
    descriptors: List[Dict[str, Any]] = []
    seen_paths: set = set()
    for item in raw_candidates:
        desc = _normalize_exposure_descriptor(item)
        if not desc:
            continue
        path = desc["path"]
        if path in seen_paths:
            continue
        seen_paths.add(path)
        descriptors.append(desc)
        if len(descriptors) >= max_candidates_i:
            break
    truncated = len(raw_candidates) > max_candidates_i
    callback = probe or request_callback
    use_egress = callback is None and session is not None
    probe_used = bool(callback is not None or use_egress)
    scope_list = list(scope_origins or [])
    authorized = [norm_origin]
    if scope_list:
        authorized = sorted({o for o in (_origin(str(s)) for s in scope_list) if o})

    out_entries: List[Dict[str, Any]] = []
    probed = 0
    for desc in descriptors:
        path = str(desc["path"])
        url = _clean_url(norm_origin.rstrip("/") + path)
        entry: Dict[str, Any] = {
            "candidate": path,
            "url": url,
            "kind": str(desc.get("kind") or "candidate"),
            "verified": False,
            "status": None,
            "reason": "not_probed",
            "safety": "metadata only; response body discarded and never retained",
            "probed": False,
            "method": str(method or "HEAD").upper(),
        }
        if not _origin_in_scope(url, authorized):
            entry["reason"] = "out_of_scope"
        elif not probe_used:
            entry["reason"] = "not_probed"
        elif probed >= max_probes_i:
            entry["reason"] = "probe_budget_exhausted"
        else:
            probed += 1
            entry["probed"] = True
            try:
                if use_egress:
                    import zipia_egress

                    def matcher(prefix: bytes, content_type: str = "") -> str:
                        return _exposure_signature_match(desc, prefix, content_type)

                    res = zipia_egress.safe_probe(
                        url,
                        method=str(method or "HEAD"),
                        timeout=timeout,
                        max_bytes=max_bytes_i,
                        verify=verify_tls,
                        allow_range_get=allow_range_get,
                        session=session,
                        matcher=matcher,
                    )
                    meta = {
                        "status": res.get("status"),
                        "headers": res.get("headers") or {},
                        "content_type": res.get("content_type") or "",
                        "content_length": res.get("content_length"),
                        "prefix": None,
                        "method": res.get("method") or method,
                        "error": res.get("error") or "",
                    }
                    sig_hit = str(res.get("signature_label") or "") if res.get("signature_matched") else ""
                    decision = _classify_exposure(desc, meta, None, signature_hit=sig_hit)
                    entry["method"] = str(res.get("method") or entry["method"]).upper()
                    entry["get_used"] = bool(res.get("get_used"))
                    entry["bytes_read"] = int(res.get("bytes_read") or 0)
                else:
                    result = _invoke_exposure_probe(callback, url, str(method or "HEAD"), timeout)
                    meta = _parse_exposure_probe_result(result, str(method or "HEAD"), max_bytes=max_bytes_i)
                    prefix = meta.get("prefix")
                    sig_hit = ""
                    if prefix is not None and len(prefix) > 0:
                        sig_hit = _exposure_signature_match(desc, prefix, str(meta.get("content_type") or ""))
                    decision = _classify_exposure(desc, meta, prefix, signature_hit=sig_hit)
                    entry["method"] = str(meta.get("method") or entry["method"]).upper()
                    if meta.get("content_type"):
                        entry["content_type"] = str(meta.get("content_type"))[:120]
                    if meta.get("content_length") is not None:
                        entry["content_length"] = meta.get("content_length")
                    prefix = None
                    meta = None
                entry["verified"] = bool(decision.get("verified"))
                entry["status"] = decision.get("status")
                entry["reason"] = str(decision.get("reason") or "")[:160]
                if isinstance(meta, dict):
                    if meta.get("content_type"):
                        entry["content_type"] = str(meta.get("content_type"))[:120]
                    if meta.get("content_length") is not None:
                        entry["content_length"] = meta.get("content_length")
            except Exception as exc:
                entry["verified"] = False
                entry["reason"] = f"probe_error:{type(exc).__name__}"
        out_entries.append(entry)

    by_kind: Dict[str, int] = {}
    for entry in out_entries:
        k = entry["kind"]
        by_kind[k] = by_kind.get(k, 0) + 1
    verified_entries = [e for e in out_entries if e.get("verified")]
    base_result["candidates"] = out_entries
    base_result["verified"] = verified_entries
    base_result["summary"] = {
        "candidates": len(out_entries),
        "probed": probed,
        "verified": len(verified_entries),
        "unverified": len(out_entries) - len(verified_entries),
        "truncated": truncated,
        "max_probes": max_probes_i,
        "probe_used": probe_used,
        "by_kind": dict(sorted(by_kind.items())),
    }
    return base_result


# Compatibility aliases for integration phases.
discover_common_endpoints = common_endpoint_candidates
sensitive_file_inventory = inventory_exposure_candidates
extract_exposure_inventory = inventory_exposure_candidates

def extract_response_discovery_candidates(
    url: str,
    status: int,
    headers: Optional[Mapping[str, str]],
    body: str,
    origin: str,
    *,
    limit: int = 30,
) -> List[Dict[str, Any]]:
    """Response-driven link/metadata discovery from headers and body."""
    base = str(url or origin or "")
    hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    candidates: List[Dict[str, Any]] = []
    seen: set = set()

    def add(raw: Any, source: str, meta: Optional[Dict[str, Any]] = None) -> None:
        if not raw or len(candidates) >= limit:
            return
        text = str(raw).strip().strip("<>\"'")
        if not text or text.startswith(("#", "javascript:", "mailto:", "data:")):
            return
        if any(ch in text for ch in (" ", "\n", "\r", "\t")):
            return
        resolved = urljoin(base, text)
        parsed = urlparse(resolved)
        if parsed.scheme not in ("http", "https"):
            return
        if origin and not _same_origin(resolved, origin):
            return
        if _is_dangerous_path(resolved):
            return
        cleaned = _clean_url(resolved)
        if cleaned in seen or _is_static_asset(cleaned):
            return
        seen.add(cleaned)
        entry: Dict[str, Any] = {"url": cleaned, "source": source, "method": "GET", "status": None}
        if meta:
            entry["meta"] = meta
        candidates.append(entry)

    # Link, Location and Refresh response headers.
    for part in re.split(r",(?=\s*<)", hdrs.get("link", "")):
        m = re.search(r"<([^>]+)>", part)
        if m:
            rel = re.search(r'rel\s*=\s*"?([^";]+)"?', part, re.I)
            add(m.group(1), "link-header", {"rel": (rel.group(1).strip() if rel else "")[:40]})
    if hdrs.get("location") and (status in (301, 302, 303, 307, 308, 201) or "location" in hdrs):
        add(hdrs.get("location"), "location-header", {"status": status})
    refresh = re.search(r"url\s*=\s*([^;\s]+)", hdrs.get("refresh", ""), re.I)
    if refresh:
        add(refresh.group(1), "refresh-header")

    ctype = hdrs.get("content-type", "").lower()
    # JSON metadata: URL/path-like values in keys suggesting links/resources.
    if "json" in ctype or (body or "").lstrip().startswith(("{", "[")):
        try:
            obj = json.loads(body)
        except Exception:
            obj = None
        if obj is not None:
            meta_keys = ("next", "prev", "previous", "url", "uri", "href", "link", "endpoint", "self", "first", "last", "source", "target", "redirect", "callback", "documentation", "docs")
            stack: List[Tuple[str, Any, int]] = [("", obj, 0)]
            visited = 0
            while stack and visited < 2000 and len(candidates) < limit:
                key, val, depth = stack.pop()
                visited += 1
                if depth > 5:
                    continue
                if isinstance(val, dict):
                    for k, v in list(val.items())[:80]:
                        stack.append((str(k), v, depth + 1))
                elif isinstance(val, list):
                    for v in list(val)[:80]:
                        stack.append((key, v, depth + 1))
                elif isinstance(val, str):
                    low_key = key.lower()
                    looks_path = val.startswith(("/", "http://", "https://")) and len(val) <= 260
                    if looks_path and any(tok in low_key for tok in meta_keys):
                        add(val, "json-metadata", {"key": key[:60]})
                    elif looks_path and depth <= 2:
                        add(val, "json-path", {"key": key[:60]})

    # HTML links/forms via existing parser (bounded).
    if "html" in ctype or (body and "<a" in body.lower()):
        try:
            parsed = analyze_html_page(body, base)
            for link in parsed.get("links") or []:
                add(link, "html-link")
            for form in parsed.get("forms") or []:
                action = form.get("action")
                if action:
                    add(action, "html-form", {"method": form.get("method")})
        except Exception:
            pass
    return candidates


def sibling_route_candidates(
    routes: Iterable[str],
    origin: str,
    *,
    limit: int = 30,
    words: Optional[Sequence[str]] = None,
) -> List[Dict[str, Any]]:
    """Generate deterministic sibling route candidates for observed paths."""
    try:
        from zipia_wordlists import sibling_route_paths
    except Exception:
        sibling_route_paths = None  # type: ignore
    out: List[Dict[str, Any]] = []
    seen: set = set()
    for raw in routes or []:
        if not raw or len(out) >= limit:
            break
        base_url = str(raw)
        path = (_path_of(base_url) if base_url.startswith(("http://", "https://")) else base_url.split("?", 1)[0])
        if not path or path == "/":
            continue
        if sibling_route_paths is not None:
            paths = sibling_route_paths(path, limit=12, words=words)
        else:
            paths = []
        for p in paths:
            if len(out) >= limit:
                break
            url = _clean_url(urljoin(origin.rstrip("/") + "/", p.lstrip("/")))
            if not _same_origin(url, origin) or _is_dangerous_path(url) or _is_static_asset(url):
                continue
            if url in seen:
                continue
            seen.add(url)
            out.append({"url": url, "source": "sibling", "method": "GET", "status": None, "parent_path": path[:180]})
    return out


class DiscoveryCandidateGate:
    """Scope + reachability + request-budget gate for discovery candidates."""

    def __init__(
        self,
        origin: str,
        *,
        scope_origins: Optional[Sequence[str]] = None,
        request_budget: Optional[int] = None,
        probe: Optional[Any] = None,
    ) -> None:
        self.origin = origin
        self.scope_origins = list(scope_origins or ([origin] if origin else []))
        max_requests = request_budget if request_budget is not None else None
        self.budget: Dict[str, Any] = {"max": max_requests, "used": 0}
        if max_requests is not None:
            self.budget["remaining"] = max(0, int(max_requests))
        self.probe = probe
        self.admitted: List[Dict[str, Any]] = []
        self.rejected: List[Dict[str, Any]] = []
        self._seen: set = set()

    def admit(self, candidate: Any, *, source: str = "") -> Optional[Dict[str, Any]]:
        if isinstance(candidate, str):
            cand: Dict[str, Any] = {"url": candidate}
        elif isinstance(candidate, Mapping):
            cand = dict(candidate)
        else:
            cand = {"url": str(candidate)}
        if source and not cand.get("source"):
            cand["source"] = source
        url = str(cand.get("url") or cand.get("target") or "")
        if not url:
            self._reject(cand, "missing_url")
            return None
        resolved = urljoin(self.origin.rstrip("/") + "/", url)
        cand["url"] = _clean_url(resolved)
        if not _origin_in_scope(cand["url"], self.scope_origins):
            self._reject(cand, "out_of_scope")
            return None
        if _is_dangerous_path(cand["url"]):
            self._reject(cand, "dangerous_path")
            return None
        if _is_static_asset(cand["url"]):
            self._reject(cand, "static_asset")
            return None
        key = _normalize_route_key(str(cand.get("method") or "GET"), cand["url"])
        if key in self._seen:
            self._reject(cand, "duplicate")
            return None
        if self.budget.get("max") is not None and int(self.budget.get("remaining", 0)) <= 0:
            self._reject(cand, "request_budget_exhausted")
            return None
        # Reachability: explicit flag, status, or optional probe callback.
        reachable = cand.get("reachable")
        status = cand.get("status")
        # Probe consumes one request and admission reserves one more; never
        # exceed the configured request budget.
        needed = 2 if (self.probe is not None and reachable is None) else 1
        if self.budget.get("max") is not None and int(self.budget.get("remaining", 0)) < needed:
            self._reject(cand, "request_budget_exhausted")
            return None
        if self.probe is not None and reachable is None:
            if self.budget.get("max") is not None:
                self.budget["used"] = int(self.budget.get("used") or 0) + 1
                self.budget["remaining"] = max(0, int(self.budget.get("remaining") or 0) - 1)
            try:
                probe_res = self.probe(cand["url"])
                if isinstance(probe_res, Mapping):
                    status = probe_res.get("status", status)
                    reachable = bool(probe_res.get("reachable", bool(status)))
                elif isinstance(probe_res, bool):
                    reachable = probe_res
                elif isinstance(probe_res, int):
                    status = probe_res
                    reachable = probe_res not in (0, 404, 410)
            except Exception:
                reachable = False
        if reachable is False or status in (0, 404, 410):
            self._reject(cand, "unreachable")
            return None
        # Structural reachability check when no probe is supplied: must be a
        # concrete HTTP(S) same-origin URL with a sane path.
        p = urlparse(cand["url"])
        if p.scheme not in ("http", "https") or not p.netloc or not (p.path or "/").startswith("/"):
            self._reject(cand, "unreachable_path")
            return None
        cand["status"] = status
        self._seen.add(key)
        if self.budget.get("max") is not None:
            self.budget["used"] = int(self.budget.get("used") or 0) + 1
            self.budget["remaining"] = max(0, int(self.budget.get("remaining") or 0) - 1)
        self.admitted.append(cand)
        return cand

    def _reject(self, cand: Mapping[str, Any], reason: str) -> None:
        self.rejected.append(
            {
                "url": str(cand.get("url") or "")[:300],
                "source": str(cand.get("source") or "")[:60],
                "reason": reason,
            }
        )

    def summary(self) -> Dict[str, Any]:
        reasons: Dict[str, int] = {}
        for r in self.rejected:
            reasons[r["reason"]] = reasons.get(r["reason"], 0) + 1
        return {
            "admitted": len(self.admitted),
            "rejected": len(self.rejected),
            "rejected_reasons": reasons,
            "budget": dict(self.budget),
            "rejected_candidates": self.rejected[-30:],
        }


def plan_state_change_remap(
    endpoints_or_observations: Iterable[Any],
    origin: str = "",
    *,
    limit: int = 20,
) -> List[Dict[str, Any]]:
    """Plan re-mapping tasks after state-changing requests/forms succeed."""
    out: List[Dict[str, Any]] = []
    seen: set = set()
    for item in endpoints_or_observations or []:
        if not isinstance(item, Mapping):
            continue
        method = str(item.get("method") or "GET").upper()
        url = str(item.get("url") or item.get("path") or "")
        status = item.get("status")
        if not url:
            continue
        resolved = urljoin(origin.rstrip("/") + "/", url) if origin else url
        is_state_change = method in _STATE_CHANGE_METHODS or bool(item.get("state_change"))
        did_change = bool(item.get("state_changed")) or (status is not None and 200 <= int(status or 0) < 400)
        if not is_state_change or not did_change:
            continue
        key = _normalize_route_key("GET", resolved)
        if key in seen:
            continue
        seen.add(key)
        redirect = item.get("redirect") or item.get("location") or ""
        if redirect:
            target = _clean_url(urljoin(resolved, str(redirect)))
        else:
            target = _clean_url(_strip_query(resolved))
        out.append(
            {
                "url": target,
                "method": "GET",
                "source": "state-change-remap",
                "trigger_method": method,
                "trigger_url": _clean_url(resolved),
                "reason": "state-changing request succeeded; re-map resulting state/routes",
                "depth": 0,
            }
        )
        if len(out) >= limit:
            break
    return out


# ---------------------------------------------------------------------------
# OpenAPI / Swagger parsing
# ---------------------------------------------------------------------------
def _resolve_ref(obj: Any, spec: Dict[str, Any], depth: int = 0) -> Any:
    if depth > 12 or not isinstance(obj, dict) or "$ref" not in obj:
        return obj
    ref = str(obj.get("$ref") or "")
    if not ref.startswith("#/"):
        return obj
    cur: Any = spec
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(cur, dict):
            return obj
        cur = cur.get(part)
    return _resolve_ref(cur, spec, depth + 1)


def _schema_properties(schema: Any, spec: Dict[str, Any]) -> Dict[str, Any]:
    schema = _resolve_ref(schema, spec)
    if not isinstance(schema, dict):
        return {}
    props = _resolve_ref(schema.get("properties"), spec)
    if isinstance(props, dict):
        return {str(k): _resolve_ref(v, spec) for k, v in props.items()}
    return {}


def parse_openapi_document(
    text: str, spec_url: str
) -> Optional[Dict[str, Any]]:
    """Parse JSON OpenAPI/Swagger documents into endpoint descriptors.

    Returns None when the content is not a JSON API specification.
    """
    raw = (text or "").lstrip()
    if not raw.startswith("{"):
        return None
    try:
        doc = json.loads(raw)
    except Exception:
        return None
    if not isinstance(doc, dict) or not isinstance(doc.get("paths"), dict):
        return None
    origin = _origin(spec_url)
    base_url = origin
    servers = doc.get("servers")
    if isinstance(servers, list) and servers:
        srv = servers[0]
        if isinstance(srv, dict) and srv.get("url"):
            base_url = urljoin(spec_url, str(srv["url"])).rstrip("/")
        elif isinstance(srv, str):
            base_url = urljoin(spec_url, srv).rstrip("/")
    elif doc.get("basePath"):
        base_url = origin.rstrip("/") + "/" + str(doc["basePath"]).lstrip("/")
    endpoints: List[Dict[str, Any]] = []
    for raw_path, raw_item in (doc.get("paths") or {}).items():
        item = _resolve_ref(raw_item, doc)
        if not isinstance(item, dict):
            continue
        common_params = item.get("parameters") if isinstance(item.get("parameters"), list) else []
        for method in ("get", "post", "put", "patch", "head", "options", "delete"):
            if method not in item or not isinstance(item[method], dict):
                continue
            op = item[method]
            method_u = method.upper()
            params: List[Dict[str, Any]] = []
            op_params = op.get("parameters") if isinstance(op.get("parameters"), list) else []
            for p in common_params + op_params:
                p = _resolve_ref(p, doc)
                if not isinstance(p, dict) or not p.get("name"):
                    continue
                params.append(p)
            body_kind = ""
            body_fields: List[Dict[str, Any]] = []
            json_body: Optional[Dict[str, Any]] = None
            request_body = _resolve_ref(op.get("requestBody"), doc)
            if isinstance(request_body, dict):
                content = request_body.get("content")
                if isinstance(content, dict):
                    ctype, media = "", None
                    for preferred in (
                        "application/json",
                        "application/x-www-form-urlencoded",
                        "multipart/form-data",
                    ):
                        if preferred in content:
                            ctype, media = preferred, content[preferred]
                            break
                    if media is None:
                        for ctype, media in content.items():
                            break
                    schema = _resolve_ref((media or {}).get("schema"), doc) if isinstance(media, dict) else None
                    props = _schema_properties(schema, doc)
                    if "json" in ctype:
                        body_kind = "json"
                        json_body = {}
                        for name, prop_schema in props.items():
                            sample = _schema_sample(prop_schema, name)
                            json_body[name] = sample
                            body_fields.append({"name": name, "value": sample, "type": str((prop_schema or {}).get("type") or "text")})
                    else:
                        body_kind = "form"
                        for name, prop_schema in props.items():
                            sample = _schema_sample(prop_schema, name)
                            body_fields.append({"name": name, "value": str(sample), "type": "text"})
            # Swagger 2 body/formData params.
            if not body_fields:
                for p in params:
                    if str(p.get("in") or "").lower() == "body":
                        schema = _resolve_ref(p.get("schema"), doc)
                        props = _schema_properties(schema, doc)
                        if props:
                            body_kind = "json"
                            json_body = {}
                            for name, prop_schema in props.items():
                                sample = _schema_sample(prop_schema, name)
                                json_body[name] = sample
                                body_fields.append({"name": name, "value": sample, "type": str((prop_schema or {}).get("type") or "text")})
                        break
                if not body_fields:
                    form_params = [p for p in params if str(p.get("in") or "").lower() == "formdata"]
                    if form_params:
                        body_kind = "form"
                        for p in form_params:
                            name = str(p.get("name"))
                            body_fields.append({"name": name, "value": str(_schema_sample(p.get("schema") or p, name)), "type": "text"})

            path_values = dict(re.findall(r"\{([^}]+)\}", raw_path))
            query_pairs: List[Tuple[str, str]] = []
            header_params: List[Dict[str, Any]] = []
            param_entries: List[Dict[str, Any]] = []
            for p in params:
                name = str(p.get("name") or "")
                loc = str(p.get("in") or "query").lower()
                if loc == "body":
                    continue
                if loc == "formdata":
                    continue
                schema = _resolve_ref(p.get("schema") or p, doc)
                sample = _schema_sample(schema, name, is_path=(loc == "path"))
                if loc == "path":
                    path_values[name] = str(sample)
                elif loc == "query":
                    query_pairs.append((name, str(sample)))
                elif loc == "header":
                    header_params.append({"name": name, "sample": str(sample), "type": str((schema or {}).get("type") or "string")})
                param_entries.append(
                    {
                        "name": name,
                        "location": loc if loc in ("query", "path", "header") else "query",
                        "sample": str(sample),
                        "source": "openapi",
                        "field_type": str((schema or {}).get("type") or "string"),
                    }
                )
            for bf in body_fields:
                name = str(bf.get("name") or "")
                if not name:
                    continue
                if isinstance(json_body, dict):
                    sample = str(json_body.get(name, bf.get("value", _sample_value("", name))))
                else:
                    sample = str(bf.get("value") or _sample_value("", name))
                param_entries.append(
                    {
                        "name": name,
                        "location": "json" if body_kind == "json" else "form",
                        "sample": sample[:200],
                        "source": "openapi",
                        "field_type": str(bf.get("type") or "string"),
                    }
                )
            for hp in header_params:
                if not any(pe["location"] == "header" and pe["name"] == hp["name"] for pe in param_entries):
                    param_entries.append(
                        {
                            "name": hp["name"],
                            "location": "header",
                            "sample": hp["sample"],
                            "source": "openapi",
                            "field_type": hp.get("type") or "string",
                        }
                    )
            path_filled = raw_path
            for name, sample in path_values.items():
                path_filled = path_filled.replace("{" + name + "}", str(sample))
            url = base_url.rstrip("/") + "/" + path_filled.lstrip("/")
            if query_pairs:
                url += "?" + urlencode(query_pairs)
            endpoints.append(
                {
                    "method": method_u,
                    "url": _clean_url(url),
                    "path": _path_of(url),
                    "params": param_entries,
                    "body_kind": body_kind,
                    "body_fields": body_fields,
                    "json_body": json_body,
                    "headers": {"Content-Type": "application/json"} if body_kind == "json" else (
                        {"Content-Type": "application/x-www-form-urlencoded"} if body_kind == "form" else {}
                    ),
                    "source": "openapi",
                }
            )
    return {"title": doc.get("info", {}).get("title", "") if isinstance(doc.get("info"), dict) else "", "endpoints": endpoints}


# ---------------------------------------------------------------------------
# Endpoint store and target builder
# ---------------------------------------------------------------------------
@dataclass
class _MappedParam:
    name: str
    location: str
    sample: str = ""
    source: str = ""
    field_type: str = ""
    segment_index: Optional[int] = None

    def tags(self) -> List[str]:
        return classify_param_tags(self.name, self.location, self.sample, self.field_type)

    def public(self) -> Dict[str, Any]:
        tags = self.tags()
        out = {
            "name": self.name,
            "location": self.location,
            "sample": str(self.sample)[:120],
            "source": self.source,
            "tags": tags,
            "risk_score": risk_score_for_tags(tags, source=self.source),
        }
        if self.field_type:
            out["field_type"] = self.field_type
        if self.segment_index is not None:
            out["segment_index"] = self.segment_index
        return out


@dataclass
class _MappedEndpoint:
    id: str
    method: str
    url: str
    path: str
    status: Optional[int] = None
    content_type: str = ""
    sources: List[str] = field(default_factory=list)
    params: List[_MappedParam] = field(default_factory=list)
    response_fields: List[str] = field(default_factory=list)
    form_kind: str = ""
    form_fields: List[Dict[str, Any]] = field(default_factory=list)
    json_body: Optional[Dict[str, Any]] = None
    extra_headers: Dict[str, str] = field(default_factory=dict)
    request_headers: List[str] = field(default_factory=list)
    response_headers: List[str] = field(default_factory=list)
    priority: int = 0
    order: int = 0

    def add_source(self, source: str) -> None:
        if source and source not in self.sources:
            self.sources.append(source)

    def add_request_header(self, name: str) -> None:
        name = str(name or "").strip()
        if name and not any(h.lower() == name.lower() for h in self.request_headers):
            self.request_headers.append(name[:100])

    def add_response_header(self, name: str) -> None:
        name = str(name or "").strip()
        if name and not any(h.lower() == name.lower() for h in self.response_headers):
            self.response_headers.append(name[:100])

    def add_param(self, p: _MappedParam) -> None:
        for existing in self.params:
            same = (
                existing.location == p.location
                and existing.name == p.name
                and existing.segment_index == p.segment_index
            )
            if p.location == "path" and p.segment_index is not None:
                same = existing.location == "path" and existing.segment_index == p.segment_index
            if same:
                if not existing.sample and p.sample:
                    existing.sample = p.sample
                return
        self.params.append(p)

    def tags(self) -> List[str]:
        ptags: List[str] = []
        for p in self.params:
            for tag in p.tags():
                if tag not in ptags:
                    ptags.append(tag)
        return classify_endpoint_tags(self.method, self.path, self.status, ptags)

    def risk_score(self) -> int:
        tag_score = risk_score_for_tags(self.tags(), source=self.sources[0] if self.sources else "")
        pscore = max(
            [risk_score_for_tags(p.tags(), source=p.source) for p in self.params] or [0]
        )
        return min(100, tag_score + pscore // 2)

    def public(self) -> Dict[str, Any]:
        tags = self.tags()
        return {
            "id": self.id,
            "method": self.method,
            "url": self.url,
            "path": self.path,
            "status": self.status,
            "content_type": self.content_type[:80],
            "sources": list(self.sources),
            "params": [p.public() for p in self.params],
            "response_fields": list(self.response_fields[:20]),
            "request_headers": list(self.request_headers[:20]),
            "response_headers": list(self.response_headers[:30]),
            "has_body": bool(self.form_kind),
            "form_kind": self.form_kind,
            "form_fields": copy.deepcopy(self.form_fields[:30]) if self.form_fields else [],
            "json_body": copy.deepcopy(self.json_body) if isinstance(self.json_body, dict) else None,
            "extra_headers": copy.deepcopy(self.extra_headers),
            "tags": tags,
            "risk_score": self.risk_score(),
        }


class _EndpointStore:
    def __init__(self, max_endpoints: int = 25) -> None:
        self.items: List[_MappedEndpoint] = []
        self.index: Dict[Tuple[str, str], _MappedEndpoint] = {}
        self.max_endpoints = max(1, int(max_endpoints))

    def ensure(
        self,
        method: str,
        url: str,
        source: str = "",
        *,
        status: Optional[int] = None,
        content_type: str = "",
        priority: int = 0,
    ) -> Optional[_MappedEndpoint]:
        method = (method or "GET").upper()
        if method not in SAFE_METHODS:
            return None
        if not url or _is_dangerous_path(url):
            return None
        path = _path_of(url)
        if _is_static_asset(url):
            return None
        key = (method, path)
        ep = self.index.get(key)
        if ep is not None:
            ep.add_source(source)
            if status is not None:
                ep.status = status
            if content_type:
                ep.content_type = content_type
            ep.priority = max(ep.priority, priority)
            self._add_query_params(ep, _clean_url(url), source or "url")
            return ep
        if len(self.items) >= self.max_endpoints:
            return None
        ep = _MappedEndpoint(
            id=f"ep{len(self.items) + 1}",
            method=method,
            url=_clean_url(url),
            path=path,
            status=status,
            content_type=content_type,
            priority=priority,
            order=len(self.items),
        )
        ep.add_source(source)
        self.items.append(ep)
        self.index[key] = ep
        self._add_query_params(ep, _clean_url(url), source or "url")
        return ep

    def _add_query_params(self, ep: _MappedEndpoint, url: str, source: str) -> None:
        pairs = parse_qsl(urlparse(url).query, keep_blank_values=True)
        existing_pairs = parse_qsl(urlparse(ep.url).query, keep_blank_values=True)
        known = {k for k, _ in existing_pairs}
        for name, value in pairs:
            name = name.strip()
            if not name:
                continue
            sample_value = (value or _sample_value("", name))[:200]
            ep.add_param(
                _MappedParam(
                    name=name[:100],
                    location="query",
                    sample=sample_value,
                    source=source,
                )
            )
            if name not in known:
                existing_pairs.append((name, sample_value))
                known.add(name)
                ep.url = _set_query_pairs(ep.url, existing_pairs)
            # Ensure the stored sample URL contains a usable value for other params.
            if "FUZZ" in value or not value:
                ep.url = _replace_query_value(ep.url, name, _sample_value("", name))

    def add_path_params(self, ep: _MappedEndpoint, source: str = "path") -> None:
        segments = ep.path.split("/")
        for idx, seg in enumerate(segments):
            if not seg:
                continue
            if DYNAMIC_SEGMENT_RE.match(seg):
                prev = segments[idx - 1] if idx > 0 else ""
                if prev and re.match(r"^[A-Za-z][A-Za-z0-9_-]*$", prev):
                    base = prev[:-1] if prev.endswith("s") else prev
                    name = f"{base}_id"
                else:
                    name = f"path_{idx}"
                ep.add_param(
                    _MappedParam(
                        name=name[:100],
                        location="path",
                        sample=seg,
                        source=source,
                        field_type="id",
                        segment_index=idx,
                    )
                )

    def add_form(self, form: Dict[str, Any], page_url: str) -> None:
        action = urljoin(page_url, form.get("action") or page_url)
        method = (form.get("method") or "GET").upper()
        if method not in SAFE_METHODS:
            return
        inputs = [dict(i) for i in (form.get("inputs") or []) if i.get("name")]
        if method == "GET":
            pairs = []
            for inp in inputs:
                pairs.append((str(inp["name"]), str(inp.get("value") or "")))
            url = action
            if pairs:
                base_pairs = parse_qsl(urlparse(url).query, keep_blank_values=True)
                url = _set_query_pairs(url, base_pairs + pairs)
            ep = self.ensure("GET", _clean_url(url), "form", priority=12)
            if ep is None:
                return
            for inp in inputs:
                if str(inp.get("name", "")).lower() in ("submit", "button"):
                    continue
                ep.add_param(
                    _MappedParam(
                        name=str(inp["name"])[:100],
                        location="query",
                        sample=str(inp.get("value") or _sample_value(str(inp.get("type") or ""), str(inp["name"])))[:200],
                        source="form",
                        field_type=str(inp.get("type") or "text"),
                    )
                )
            if not ep.form_fields:
                ep.form_fields = inputs
                ep.form_kind = "form_get"
            return
        enctype = str(form.get("enctype") or "application/x-www-form-urlencoded").lower()
        is_json = "json" in enctype
        ep = self.ensure(method, _clean_url(action), "form", priority=12)
        if ep is None:
            return
        ep.form_fields = inputs
        ep.form_kind = "json" if is_json else "form"
        ep.extra_headers["Content-Type"] = (
            "application/json" if is_json else "application/x-www-form-urlencoded"
        )
        for inp in inputs:
            name = str(inp["name"])
            typ = str(inp.get("type") or "text").lower()
            if inp.get("hidden") or typ in SKIP_FIELD_TYPES or CSRF_FIELD_RE.match(name):
                continue
            ep.add_param(
                _MappedParam(
                    name=name[:100],
                    location="json" if is_json else "form",
                    sample=str(inp.get("value") or _sample_value(typ, name))[:200],
                    source="form",
                    field_type=typ,
                )
            )
        if is_json:
            ep.json_body = {
                str(i["name"]): i.get("value")
                if i.get("value") not in (None, "")
                else _sample_value(str(i.get("type") or ""), str(i["name"]))
                for i in inputs
            }

    def add_json_body(
        self,
        method: str,
        url: str,
        body: Dict[str, Any],
        source: str,
        priority: int = 8,
    ) -> Optional[_MappedEndpoint]:
        ep = self.ensure(method, _clean_url(url), source, priority=priority)
        if ep is None:
            return None
        ep.form_kind = "json"
        ep.json_body = copy.deepcopy(body) if isinstance(body, dict) else {}
        ep.extra_headers["Content-Type"] = "application/json"
        for key, value in (body or {}).items():
            if isinstance(value, (dict, list)):
                continue
            name = str(key)
            ep.add_param(
                _MappedParam(
                    name=name[:100],
                    location="json",
                    sample=str(value)[:200],
                    source=source,
                    field_type=type(value).__name__,
                )
            )
        return ep

    def add_form_fields(
        self,
        method: str,
        url: str,
        fields: Sequence[Tuple[str, str]],
        source: str,
        priority: int = 8,
    ) -> Optional[_MappedEndpoint]:
        ep = self.ensure(method, _clean_url(url), source, priority=priority)
        if ep is None:
            return None
        ep.form_kind = "form"
        ep.form_fields = [
            {"name": k, "value": v, "type": "text", "hidden": False}
            for k, v in fields
        ]
        ep.extra_headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        for name, value in fields:
            if CSRF_FIELD_RE.match(str(name)):
                continue
            ep.add_param(
                _MappedParam(
                    name=str(name)[:100],
                    location="form",
                    sample=str(value or "")[:200],
                    source=source,
                )
            )
        return ep

    def serialize(self) -> List[Dict[str, Any]]:
        return [ep.public() for ep in self.items]


def _set_query_pairs(url: str, pairs: Sequence[Tuple[str, str]]) -> str:
    p = urlparse(url)
    query = urlencode([(str(k), str(v)) for k, v in pairs], doseq=True)
    return urlunparse((p.scheme, p.netloc, p.path or "/", "", query, ""))


def _replace_query_value(url: str, name: str, value: str) -> str:
    pairs = parse_qsl(urlparse(url).query, keep_blank_values=True)
    replaced = False
    out: List[Tuple[str, str]] = []
    for k, v in pairs:
        if k == name:
            out.append((k, value))
            replaced = True
        else:
            out.append((k, v))
    if not replaced:
        out.append((name, value))
    return _set_query_pairs(url, out)


def _path_param_name(segments: Sequence[str], idx: int) -> str:
    prev = segments[idx - 1] if idx > 0 else ""
    if prev and re.match(r"^[A-Za-z][A-Za-z0-9_-]*$", prev):
        base = prev[:-1] if prev.endswith("s") else prev
        return f"{base}_id"
    return f"path_{idx}"


def _extract_seed_template_params(seed: Dict[str, Any]) -> Dict[str, Any]:
    keyword = str(seed.get("keyword") or "FUZZ")
    url = str(seed.get("url") or "")
    method = str(seed.get("method") or "GET").upper()
    headers = [(str(k), str(v)) for k, v in (seed.get("headers") or [])]
    data = seed.get("data")
    param = ""
    location = ""
    endpoint = _strip_query(url)
    label = f"{method} {_path_of(url)}"
    if keyword in url:
        p = urlparse(url)
        if keyword in (p.path or ""):
            location = "path"
            segs = (p.path or "/").split("/")
            for idx, seg in enumerate(segs):
                if keyword in seg:
                    param = _path_param_name(segs, idx)
                    break
            param = param or "path"
        else:
            for k, v in parse_qsl(p.query, keep_blank_values=True):
                if keyword in v or keyword == v:
                    param = k
                    location = "query"
                    break
            if not location:
                location = "query"
                pairs = parse_qsl(p.query, keep_blank_values=True)
                param = pairs[0][0] if pairs else "q"
        label = f"{method} {_path_of(url)}" + (f"?{param}={keyword}" if location == "query" else f" [path:{param}]")
    elif any(keyword in v for _, v in headers):
        for k, v in headers:
            if keyword in v:
                param, location = k, "header"
                break
        label = f"{method} {_path_of(url)} [header:{param}]"
    elif data is not None and keyword in str(data):
        raw = str(data)
        ctype = ""
        for k, v in headers:
            if k.lower() == "content-type":
                ctype = v.lower()
                break
        stripped = raw.strip()
        if "json" in ctype or stripped.startswith(("{", "[")):
            try:
                obj = json.loads(raw)
                if isinstance(obj, dict):
                    for k, v in obj.items():
                        if keyword in json.dumps(v):
                            param, location = str(k), "json"
                            break
            except Exception:
                pass
        if not location:
            try:
                for k, v in parse_qsl(raw, keep_blank_values=True):
                    if keyword in v:
                        param, location = k, "form"
                        break
            except Exception:
                pass
        param = param or "body"
        location = location or "body"
        label = f"{method} {_path_of(url)} [{location}:{param}]"
    return {
        "url": url,
        "method": method,
        "headers": headers,
        "data": data,
        "keyword": keyword,
        "endpoint": endpoint,
        "param": param,
        "location": location,
        "label": label,
    }


def _target_spec_from_param(
    ep: _MappedEndpoint,
    param: _MappedParam,
    seed_headers: Sequence[Tuple[str, str]],
    keyword: str,
) -> Optional[Dict[str, Any]]:
    method = ep.method
    headers = _merge_headers(seed_headers, ep.extra_headers)
    data: Optional[str] = None
    url = ep.url
    location = param.location
    if location == "query":
        url = _replace_query_value(ep.url, param.name, keyword)
    elif location == "path":
        if param.segment_index is None:
            return None
        p = urlparse(ep.url)
        segs = (p.path or "/").split("/")
        if param.segment_index >= len(segs):
            return None
        segs[param.segment_index] = keyword
        url = urlunparse((p.scheme, p.netloc, "/".join(segs), "", p.query, ""))
    elif location in ("form", "json"):
        if ep.form_kind == "json":
            body = copy.deepcopy(ep.json_body) if isinstance(ep.json_body, dict) else {}
            if not body and ep.form_fields:
                body = {str(i["name"]): i.get("value") for i in ep.form_fields}
            if param.name not in body:
                body[param.name] = keyword
            else:
                body[param.name] = keyword
            data = json.dumps(body, ensure_ascii=False, separators=(",", ":"))
            headers = _merge_headers(headers, {"Content-Type": "application/json"})
        else:
            fields = ep.form_fields or [{"name": p.name, "value": p.sample, "hidden": False} for p in ep.params if p.location == "form"]
            pairs: List[Tuple[str, str]] = []
            found = False
            for inp in fields:
                name = str(inp.get("name") or "")
                if not name:
                    continue
                if name == param.name:
                    pairs.append((name, keyword))
                    found = True
                else:
                    value = inp.get("value")
                    if value in (None, ""):
                        value = _sample_value(str(inp.get("type") or ""), name)
                    pairs.append((name, str(value)))
            if not found:
                pairs.append((param.name, keyword))
            data = urlencode(pairs)
            headers = _merge_headers(headers, {"Content-Type": "application/x-www-form-urlencoded"})
    elif location == "header":
        headers = _merge_headers(headers, {param.name: keyword})
    else:
        return None
    if keyword not in url and keyword not in (data or "") and not any(keyword in v for _, v in headers):
        return None
    # Normalize seed custom headers so dynamic values remain intact.
    if location == "query":
        label = f"{method} {ep.path}?{param.name}={keyword}"
    else:
        label = f"{method} {ep.path} [{location}:{param.name}]"
    return {
        "label": label,
        "method": method,
        "url": url,
        "headers": [list(h) for h in headers],
        "data": data,
        "endpoint": ep.url.split("?", 1)[0],
        "endpoint_id": ep.id,
        "param": param.name,
        "location": location,
        "source": ep.sources[0] if ep.sources else param.source,
        "sample": param.sample,
        "keyword": keyword,
        "tags": sorted({*param.tags(), *(ep.tags()[:6])}),
        "risk_score": max(risk_score_for_tags(param.tags(), source=param.source), ep.risk_score()),
    }


def build_mapped_targets(
    endpoints: Sequence[_MappedEndpoint],
    seed_template: Dict[str, Any],
    *,
    max_targets: int = 20,
    max_params_per_endpoint: int = 8,
) -> List[Dict[str, Any]]:
    """Create balanced FUZZ targets across all mapped endpoints/parameters."""
    keyword = str(seed_template.get("keyword") or "FUZZ")
    seed_headers = [(str(k), str(v)) for k, v in (seed_template.get("headers") or [])]
    seed_url = str(seed_template.get("url") or "")
    seed_method = str(seed_template.get("method") or "GET").upper()
    seed_data = seed_template.get("data")
    seed_has_keyword = (
        keyword in seed_url
        or seed_data is not None and keyword in str(seed_data)
        or any(keyword in v for _, v in seed_headers)
    )
    targets: List[Dict[str, Any]] = []
    seen_keys: set = set()

    def add_spec(spec: Dict[str, Any]) -> bool:
        if len(targets) >= max_targets:
            return False
        if keyword not in spec.get("url", "") and keyword not in str(spec.get("data") or "") and not any(
            keyword in str(v) for _, v in (spec.get("headers") or [])
        ):
            return False
        key = (
            str(spec.get("method") or "GET").upper(),
            str(spec.get("url") or ""),
            tuple((str(k), str(v)) for k, v in (spec.get("headers") or [])),
            str(spec.get("data") or ""),
        )
        if key in seen_keys:
            return False
        seen_keys.add(key)
        spec = dict(spec)
        spec["id"] = f"t{len(targets) + 1}"
        targets.append(spec)
        return True

    if seed_has_keyword and max_targets > 0:
        seed_spec = _extract_seed_template_params(seed_template)
        seed_spec["id"] = "t1"
        seed_spec["source"] = "seed"
        seed_spec["headers"] = [list(h) for h in seed_spec.get("headers") or []]
        seed_endpoint_id = str(seed_template.get("endpoint_id") or "")
        if seed_endpoint_id:
            seed_spec["endpoint_id"] = seed_endpoint_id
        add_spec(seed_spec)

    # Order endpoints by risk then source priority: high-risk and form/spec
    # endpoints first, then API-looking paths.
    def ep_rank(ep: _MappedEndpoint) -> Tuple[int, int, int, int]:
        low = ep.path.lower()
        api_bonus = 1 if any(k in low for k in ("/api", "/rest", "/graphql", "/v1", "/v2", "/v3")) else 0
        return (-ep.risk_score(), -ep.priority, -api_bonus, ep.order)

    buckets: List[List[Dict[str, Any]]] = []
    for ep in sorted(endpoints, key=ep_rank):
        if keyword in ep.url:
            continue
        specs: List[Dict[str, Any]] = []
        count = 0
        for param in ep.params:
            if count >= max_params_per_endpoint:
                break
            spec = _target_spec_from_param(ep, param, seed_headers, keyword)
            if spec:
                specs.append(spec)
                count += 1
        if specs:
            buckets.append(specs)

    # Round-robin one parameter per endpoint so multiple endpoints are always
    # represented before a single endpoint consumes the whole target budget.
    while len(targets) < max_targets and buckets:
        progressed = False
        for bucket in buckets:
            if not bucket:
                continue
            while bucket:
                spec = bucket.pop(0)
                if add_spec(spec):
                    progressed = True
                    break
            if len(targets) >= max_targets:
                break
        if not progressed:
            break
    return targets


def _pair_probe_payload(param: _MappedParam) -> str:
    tags = set(param.tags())
    if "lfi-candidate" in tags:
        return "../../etc/passwd"
    if "ssrf-candidate" in tags:
        return "http://127.0.0.1:1/"
    if "bola-candidate" in tags:
        sample = str(param.sample or "").strip()
        if _NUMERIC_ID_RE.match(sample):
            return str(int(sample) + 1)
        return "1"
    if "sqli-candidate" in tags:
        return "'"
    if "xss-candidate" in tags:
        return "<svg onload=alert(1)>"
    if "injection-candidate" in tags:
        return "{{7*7}}"
    return "1"


def _build_pair_request(
    ep: _MappedEndpoint,
    param_a: _MappedParam,
    payload_a: str,
    param_b: _MappedParam,
    payload_b: str,
    seed_headers: Sequence[Tuple[str, str]],
) -> Optional[Dict[str, Any]]:
    url = ep.url
    headers = _merge_headers(seed_headers, ep.extra_headers)
    form_values = {
        str(i.get("name")): str(i.get("value") or "")
        for i in (ep.form_fields or [])
        if i.get("name")
    }
    json_body = copy.deepcopy(ep.json_body) if isinstance(ep.json_body, dict) else {}
    for param, value in ((param_a, payload_a), (param_b, payload_b)):
        loc = param.location
        if loc == "query":
            url = _replace_query_value(url, param.name, value)
        elif loc == "path":
            if param.segment_index is None:
                return None
            p = urlparse(url)
            segs = (p.path or "/").split("/")
            if param.segment_index >= len(segs):
                return None
            segs[param.segment_index] = value
            url = urlunparse((p.scheme, p.netloc, "/".join(segs), "", p.query, ""))
        elif loc == "header":
            headers = _merge_headers(headers, {param.name: value})
        elif loc in ("form", "json"):
            if ep.form_kind == "json" or loc == "json":
                json_body[param.name] = value
            else:
                form_values[param.name] = value
        else:
            return None
    data: Optional[str] = None
    if json_body or ep.form_kind == "json":
        data = json.dumps(json_body, ensure_ascii=False, separators=(",", ":"))
        headers = _merge_headers(headers, {"Content-Type": "application/json"})
    elif form_values:
        data = urlencode(list(form_values.items()))
        headers = _merge_headers(headers, {"Content-Type": "application/x-www-form-urlencoded"})
    return {
        "url": url,
        "headers": [list(h) for h in headers],
        "data": data,
    }


def build_pairwise_plan(
    endpoints: Sequence[_MappedEndpoint],
    seed_template: Dict[str, Any],
    *,
    max_pairs: int = 6,
    max_pairs_per_endpoint: int = 2,
) -> List[Dict[str, Any]]:
    """Build a bounded, dependency/risk-guided pairwise parameter test plan.

    This deliberately avoids Cartesian explosion: only a few high-risk pairs per
    endpoint are selected, and the plan is stored in the reusable surface map.
    """
    max_pairs = max(0, int(max_pairs))
    if max_pairs <= 0:
        return []
    seed_headers = [(str(k), str(v)) for k, v in (seed_template.get("headers") or [])]
    plan: List[Dict[str, Any]] = []

    def rank(ep: _MappedEndpoint) -> Tuple[int, int]:
        return (-ep.risk_score(), ep.order)

    for ep in sorted(endpoints, key=rank):
        if len(plan) >= max_pairs:
            break
        params = [p for p in ep.params if p.location in ("query", "path", "form", "json", "header")]
        if len(params) < 2:
            continue
        # Highest-risk parameters first, then pair them with the remaining
        # parameters (prefer different names/locations over duplicates).
        params = sorted(
            params,
            key=lambda p: (
                -risk_score_for_tags(p.tags(), source=p.source),
                p.location,
                p.name,
            ),
        )
        pairs: List[Tuple[_MappedParam, _MappedParam]] = []
        for i, first in enumerate(params):
            for second in params[i + 1 :]:
                if first.name == second.name and first.location == second.location:
                    continue
                if first.location == "header" and second.location == "header":
                    continue
                pairs.append((first, second))
                break
        for first, second in pairs[: max(1, int(max_pairs_per_endpoint))]:
            if len(plan) >= max_pairs:
                break
            payload_a = _pair_probe_payload(first)
            payload_b = _pair_probe_payload(second)
            if payload_b == payload_a:
                # Always vary two parameters together so the pair is a real
                # interaction probe, not a duplicated single-parameter test.
                payload_b = "2" if payload_a == "1" else f"{payload_a}2"
            req = _build_pair_request(ep, first, payload_a, second, payload_b, seed_headers)
            base_req = _build_pair_request(
                ep,
                first,
                first.sample or _sample_value(first.field_type, first.name),
                second,
                second.sample or _sample_value(second.field_type, second.name),
                seed_headers,
            )
            if not req:
                continue
            tags: List[str] = []
            for p in (first, second):
                for tag in p.tags():
                    if tag not in tags:
                        tags.append(tag)
            plan.append(
                {
                    "id": f"pair{len(plan) + 1}",
                    "endpoint_id": ep.id,
                    "method": ep.method,
                    "endpoint": ep.url.split("?", 1)[0],
                    "path": ep.path,
                    "param_a": first.name,
                    "location_a": first.location,
                    "payload_a": payload_a,
                    "param_b": second.name,
                    "location_b": second.location,
                    "payload_b": payload_b,
                    "risk_score": max(
                        risk_score_for_tags(first.tags(), source=first.source),
                        risk_score_for_tags(second.tags(), source=second.source),
                    ),
                    "tags": tags,
                    "reason": "risk/dependency-guided pairwise probe (bounded, not exhaustive)",
                    **req,
                    "baseline": base_req,
                }
            )
    return plan


def build_relationships(endpoints: Sequence[Dict[str, Any]], limit: int = 60) -> List[Dict[str, Any]]:
    """Infer unverified endpoint relationships from shared fields/identifiers.

    These are hypotheses seeded into the state graph; they are never counted as
    verified chains until exercised by the testing engine.
    """
    relations: List[Dict[str, Any]] = []
    seen: set = set()
    by_id = {str(ep.get("id")): ep for ep in endpoints}

    def add(src: str, dst: str, kind: str, fields: Sequence[str], reason: str) -> None:
        if len(relations) >= limit or not src or not dst or src == dst:
            return
        key = (src, dst, kind, tuple(fields[:4]))
        if key in seen:
            return
        seen.add(key)
        relations.append(
            {
                "from": src,
                "to": dst,
                "kind": kind,
                "fields": list(fields[:6]),
                "reason": reason,
                "verified": False,
            }
        )

    for src in endpoints:
        src_id = str(src.get("id") or "")
        src_fields = set(str(f) for f in (src.get("response_fields") or []))
        src_params = {str(p.get("name")) for p in (src.get("params") or [])}
        src_ids = {
            str(p.get("name"))
            for p in (src.get("params") or [])
            if "bola-candidate" in (p.get("tags") or []) or "object-id" in (p.get("tags") or [])
        }
        src_method = str(src.get("method") or "GET").upper()
        for dst in endpoints:
            dst_id = str(dst.get("id") or "")
            if dst_id == src_id:
                continue
            dst_params = {str(p.get("name")) for p in (dst.get("params") or [])}
            dst_ids = {
                str(p.get("name"))
                for p in (dst.get("params") or [])
                if "bola-candidate" in (p.get("tags") or []) or "object-id" in (p.get("tags") or [])
            }
            flow = sorted((src_fields & dst_params) | (src_ids & dst_ids))
            if flow:
                kind = "producer_consumer_hypothesis" if src_method in _STATE_CHANGE_METHODS else "shared_parameter_hypothesis"
                add(src_id, dst_id, kind, flow, "shared field/identifier name; confirm with observed traffic")
            else:
                id_overlap = sorted(src_ids & dst_ids)
                if id_overlap:
                    add(src_id, dst_id, "shared_identifier_hypothesis", id_overlap, "matching resource identifier names")
    return relations


# ---------------------------------------------------------------------------
# Live mapping
# ---------------------------------------------------------------------------
def _json_keys(value: Any, depth: int = 0, out: Optional[List[str]] = None, limit: int = 25) -> List[str]:
    out = out if out is not None else []
    if len(out) >= limit or depth > 2:
        return out
    if isinstance(value, dict):
        for k, v in value.items():
            if len(out) >= limit:
                break
            if isinstance(k, str) and k and len(k) <= 60 and k not in out:
                out.append(k)
            _json_keys(v, depth + 1, out, limit)
    elif isinstance(value, list):
        for item in value[:3]:
            _json_keys(item, depth + 1, out, limit)
    return out


def _is_html_response(content_type: str, body: str) -> bool:
    ct = (content_type or "").lower()
    if "html" in ct or "xml" in ct and "<html" in (body or "").lower():
        return True
    head = (body or "")[:400].lower()
    return "<html" in head or "<!doctype html" in head or "<form" in head


def _extract_forms_from_seed_data(data: str, ctype: str, keyword: str) -> Tuple[str, Any, List[Tuple[str, str]]]:
    raw = str(data or "")
    stripped = raw.strip()
    if "json" in (ctype or "").lower() or stripped.startswith("{"):
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                merged = {}
                for k, v in obj.items():
                    if isinstance(v, dict) and keyword in json.dumps(v):
                        merged[str(k)] = v
                    else:
                        merged[str(k)] = "test" if isinstance(v, str) and keyword in v else v
                return "json", merged, [(str(k), str(v)) for k, v in obj.items()]
        except Exception:
            pass
    pairs = parse_qsl(raw, keep_blank_values=True)
    if pairs:
        safe = [(k, "test" if keyword in v else v) for k, v in pairs]
        return "form", dict(safe), pairs
    return "", None, []


_MULTI_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.jp", "ne.jp", "or.jp", "com.br", "com.cn", "com.tr", "co.in",
    "co.za", "com.sg", "com.hk", "com.mx", "co.kr", "com.ar", "com.pl",
}


def _root_domain_for_host(host: str) -> str:
    """Best-effort eTLD+1 root domain without external public-suffix deps."""
    norm = normalize_hostname(host)
    if not norm or re.match(r"^\d+(?:\.\d+){3}$", norm):
        return norm
    labels = [p for p in norm.split(".") if p]
    if len(labels) <= 2:
        return norm
    if len(labels) >= 3 and ".".join(labels[-2:]) in _MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def map_target_surface(
    seed_template: Dict[str, Any],
    request_headers: Optional[Mapping[str, str]] = None,
    *,
    timeout: float = 10.0,
    verify_tls: bool = True,
    max_depth: int = 2,
    max_pages: int = 20,
    max_endpoints: int = 25,
    max_targets: int = 20,
    max_params_per_endpoint: int = 8,
    max_js_assets: int = 8,
    pairwise_max: int = 6,
    scope_origins: Optional[Sequence[str]] = None,
    request_budget: Optional[int] = None,
    discovery_v7: Optional[bool] = None,
    testability_v7: Optional[bool] = None,
    exposure_probe: Optional[Any] = None,
    max_exposure_probes: Optional[int] = None,
    root_domain: Optional[str] = None,
    historical_urls: Optional[Any] = None,
    historical_providers: Optional[Any] = None,
    subdomain_limit: int = 50,
    outcome_feedback: Optional[Any] = None,
    exposure_session: Optional[Any] = None,
) -> Dict[str, Any]:
    """Map same-origin endpoints/parameters and build FUZZ target specs.

    All mapping discovery requests are GET-only.  Non-GET methods discovered
    from forms/OpenAPI are recorded but not executed during mapping.
    """
    started = time.monotonic()
    seed_url_original = str(seed_template.get("url") or "")
    keyword = str(seed_template.get("keyword") or "FUZZ")
    seed_method = str(seed_template.get("method") or "GET").upper()
    seed_headers = [(str(k), str(v)) for k, v in (seed_template.get("headers") or [])]
    seed_data = seed_template.get("data")
    headers = dict(request_headers or {})
    if not headers:
        for k, v in seed_headers:
            headers.setdefault(k, v)
    fetch_url = seed_url_original.replace(keyword, "test") if keyword in seed_url_original else seed_url_original
    fetch_data = str(seed_data).replace(keyword, "test") if seed_data is not None and keyword in str(seed_data) else seed_data
    origin = _origin(fetch_url)
    warnings: List[str] = []
    errors: List[str] = []
    pages_fetched = 0
    js_assets_fetched = 0
    map_fetch_errors = 0
    store = _EndpointStore(max_endpoints=max_endpoints)
    header_inventory: Dict[str, Dict[str, Any]] = {}
    use_discovery_v7 = (
        bool(discovery_v7)
        if discovery_v7 is not None
        else bool(zipia_v7 and zipia_v7.v7_enabled("discovery"))
    )
    use_testability_v7 = (
        bool(testability_v7)
        if testability_v7 is not None
        else bool(zipia_v7 and zipia_v7.v7_enabled("testability"))
    )
    spec_endpoints: List[Dict[str, Any]] = []
    discovery_report: Dict[str, Any] = {
        "enabled": use_discovery_v7,
        "js_routes": [],
        "source_maps": [],
        "sibling_routes": [],
        "response_metadata": [],
        "openapi_diff": {},
        "state_change_remaps": [],
        "common_paths": [],
        "framework_probes": [],
        "frameworks": {},
        "exposure": {},
        "subdomains": {},
        "historical": {},
        "historical_diff": {},
    }
    discovery_gate: Optional[DiscoveryCandidateGate] = None
    if use_discovery_v7:
        discovery_gate = DiscoveryCandidateGate(
            origin,
            scope_origins=scope_origins,
            request_budget=request_budget if request_budget is not None else max(12, max_pages * 2),
        )

    # v7 #2: root-domain -> subdomain inventory and subdomain -> historical URLs.
    # Both are passive/bounded by default; no network calls happen unless
    # callbacks are explicitly supplied by the caller.
    if use_discovery_v7:
        origin_host = normalize_hostname(urlparse(origin).hostname or "")
        try:
            root_dom = normalize_hostname(root_domain) if root_domain else _root_domain_for_host(origin_host)
        except Exception:
            root_dom = origin_host
        try:
            discovery_report["subdomains"] = inventory_subdomains(
                root_dom,
                limit=max(1, min(int(subdomain_limit or 50), 200)),
            )
        except Exception:
            discovery_report["subdomains"] = {"root": root_dom, "hosts": [], "candidates": [], "counts": {}}
        try:
            discovery_report["historical"] = collect_historical_urls(
                origin or origin_host,
                providers=historical_providers,
                wordlist=historical_urls,
                scope_origins=list(scope_origins or ([origin] if origin else [])),
                limit=200,
            )
        except Exception:
            discovery_report["historical"] = {"urls": [], "items": [], "counts": {}}

    def admit_discovery_candidate(cand: Any, source: str = "") -> Optional[Dict[str, Any]]:
        if not use_discovery_v7 or discovery_gate is None:
            if isinstance(cand, str):
                return {"url": cand, "source": source, "method": "GET"}
            return dict(cand) if isinstance(cand, Mapping) else None
        admitted = discovery_gate.admit(cand, source=source)
        if admitted:
            src = str(admitted.get("source") or source)
            if src == "js_route":
                discovery_report["js_routes"].append(admitted.get("url"))
            elif src.startswith("sourcemap"):
                discovery_report.setdefault("sourcemap_routes", []).append(admitted.get("url"))
            elif src == "sibling":
                discovery_report["sibling_routes"].append(admitted.get("url"))
            elif src in ("link-header", "location-header", "refresh-header", "json-metadata", "json-path", "html-link", "html-form"):
                discovery_report["response_metadata"].append(
                    {"url": admitted.get("url"), "source": src, "meta": admitted.get("meta") or {}}
                )
        return admitted

    def note_header(
        name: str,
        value: str = "",
        *,
        source: str = "",
        direction: str = "request",
        endpoint: str = "",
    ) -> None:
        name = str(name or "").strip()
        if not name:
            return
        if direction == "request" and not _is_custom_request_header(name):
            return
        if direction == "response" and not _is_custom_response_header(name):
            return
        key = name.lower()
        entry = header_inventory.setdefault(
            key,
            {
                "name": name[:100],
                "direction": direction,
                "sources": [],
                "endpoints": [],
                "sample": _redact_header_value(name, value),
                "sensitive": bool(SENSITIVE_HEADER_RE.search(name)),
            },
        )
        if source and source not in entry["sources"]:
            entry["sources"].append(source)
        if endpoint and endpoint not in entry["endpoints"]:
            entry["endpoints"].append(endpoint)
            if len(entry["endpoints"]) > 20:
                entry["endpoints"] = entry["endpoints"][:20]
    if not origin:
        return {
            "enabled": True,
            "status": "failed",
            "error": "seed URL is not an absolute HTTP(S) URL",
            "seed_url": seed_url_original,
            "origin": "",
            "endpoints": [],
            "targets": [],
            "summary": {"endpoints": 0, "parameters": 0, "targets": 0},
            "warnings": [],
            "errors": ["invalid seed URL"],
            "elapsed_seconds": round(time.monotonic() - started, 3),
        }

    try:
        import requests
        import zipia_egress
    except Exception as exc:  # pragma: no cover - requests is a hard dependency
        return {
            "enabled": True,
            "status": "failed",
            "error": str(exc)[:200],
            "seed_url": seed_url_original,
            "origin": origin,
            "endpoints": [],
            "targets": [],
            "summary": {"endpoints": 0, "parameters": 0, "targets": 0},
            "warnings": [],
            "errors": [f"requests unavailable: {exc}"],
            "elapsed_seconds": round(time.monotonic() - started, 3),
        }

    session = requests.Session()
    session.headers.update(headers)
    if "Accept" not in session.headers:
        session.headers["Accept"] = "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.5"
    try:
        zipia_egress.govern_session(session, namespace="mapping")
    except Exception:
        pass

    # Register the seed endpoint and its parameters (query/body/header/path).
    seed_ep = store.ensure(
        seed_method,
        fetch_url,
        "seed",
        priority=20,
    )
    if seed_ep is not None:
        store.add_path_params(seed_ep, source="seed")
        # Inventory custom request headers from the seed and authenticated context.
        for k, v in seed_headers:
            if _is_custom_request_header(k):
                seed_ep.add_request_header(k)
                note_header(k, v, source="seed", direction="request", endpoint=seed_ep.path)
                if k.lower() == "cookie" or keyword in str(v):
                    # Cookie names are useful parameters; values stay redacted.
                    if k.lower() == "cookie":
                        for part in str(v).split(";"):
                            if "=" in part:
                                cname = part.strip().split("=", 1)[0].strip()
                                if cname:
                                    seed_ep.add_param(
                                        _MappedParam(
                                            name=cname[:100],
                                            location="cookie",
                                            sample="***REDACTED***",
                                            source="seed",
                                            field_type="cookie",
                                        )
                                    )
                    else:
                        seed_ep.add_param(
                            _MappedParam(
                                name=k[:100],
                                location="header",
                                sample=_redact_header_value(k, str(v)),
                                source="seed",
                                field_type="header",
                            )
                        )
        for k, v in headers.items():
            if _is_custom_request_header(k) and not any(h.lower() == k.lower() for h in seed_ep.request_headers):
                seed_ep.add_request_header(k)
                note_header(k, v, source="auth-session", direction="request", endpoint=seed_ep.path)
                if k.lower() == "cookie":
                    for part in str(v).split(";"):
                        if "=" in part:
                            cname = part.strip().split("=", 1)[0].strip()
                            if cname:
                                seed_ep.add_param(
                                    _MappedParam(
                                        name=cname[:100],
                                        location="cookie",
                                        sample="***REDACTED***",
                                        source="auth-session",
                                        field_type="cookie",
                                    )
                                )
        ctype = ""
        for k, v in seed_headers:
            if k.lower() == "content-type":
                ctype = v.lower()
                break
        if seed_data:
            kind, body_obj, raw_pairs = _extract_forms_from_seed_data(str(fetch_data), ctype, keyword)
            if kind == "json" and isinstance(body_obj, dict):
                seed_ep.form_kind = "json"
                seed_ep.json_body = body_obj
                seed_ep.extra_headers["Content-Type"] = "application/json"
                for k, v in body_obj.items():
                    if isinstance(v, (dict, list)):
                        continue
                    seed_ep.add_param(
                        _MappedParam(
                            name=str(k)[:100],
                            location="json",
                            sample=str(v)[:200],
                            source="seed",
                            field_type=type(v).__name__,
                        )
                    )
            elif kind == "form" and raw_pairs:
                seed_ep.form_kind = "form"
                seed_ep.form_fields = [
                    {"name": k, "value": v, "type": "text", "hidden": False}
                    for k, v in raw_pairs
                ]
                seed_ep.extra_headers["Content-Type"] = "application/x-www-form-urlencoded"
                for k, v in raw_pairs:
                    if CSRF_FIELD_RE.match(k):
                        continue
                    seed_ep.add_param(
                        _MappedParam(name=k[:100], location="form", sample=v[:200], source="seed")
                    )

    visited_pages: set = set()
    queued: set = set()
    queue: deque = deque()
    js_assets: List[str] = []
    js_seen: set = set()
    unverified_candidates: List[Tuple[str, str, int]] = []
    discovery_priority_unverified: List[Tuple[str, str, int]] = []
    discovery_response_headers: List[Dict[str, str]] = []
    discovery_html_samples: List[str] = []
    discovery_js_samples: List[str] = []
    discovery_cookie_names: set = set()
    detected_frameworks: Dict[str, Any] = {
        "frameworks": [],
        "ids": [],
        "count": 0,
        "summary": {},
        "probe_candidates": [],
        "safety": "passive fingerprinting only; no network requests performed",
    }

    def enqueue_get(url: str, depth: int) -> None:
        if not url or not _same_origin(url, origin):
            return
        cleaned = _clean_url(url)
        if _is_static_asset(cleaned) or _is_dangerous_path(cleaned):
            return
        if cleaned in visited_pages or cleaned in queued:
            return
        queued.add(cleaned)
        queue.append((cleaned, depth))

    def add_js_asset(src: str) -> None:
        if not src or not _same_origin(src, origin):
            return
        cleaned = _clean_url(src)
        if cleaned in js_seen or _is_dangerous_path(cleaned):
            return
        js_seen.add(cleaned)
        js_assets.append(cleaned)

    def record_endpoint_from_response(
        url: str,
        status: int,
        content_type: str,
        body: str,
        source: str,
        response_headers: Optional[Mapping[str, str]] = None,
    ) -> Optional[_MappedEndpoint]:
        if use_discovery_v7 and response_headers:
            try:
                sampled = {str(k): str(v) for k, v in dict(response_headers).items()}
                if sampled and len(discovery_response_headers) < 12:
                    discovery_response_headers.append(sampled)
                discovery_cookie_names.update(_extract_cookie_names(sampled))
            except Exception:
                pass
        if use_discovery_v7 and body and len(discovery_html_samples) < 6 and _is_html_response(content_type, body):
            discovery_html_samples.append(body[:120000])
        ep = store.ensure("GET", url, source, status=status, content_type=content_type, priority=5 if source != "seed" else 20)
        if ep is None:
            return None
        store.add_path_params(ep, source=source)
        for hname, hvalue in (response_headers or {}).items():
            ep.add_response_header(hname)
            note_header(str(hname), str(hvalue), source=source, direction="response", endpoint=ep.path)
        if "json" in (content_type or "").lower() or (body or "").lstrip().startswith(("{", "[")):
            try:
                obj = json.loads(body)
                for key in _json_keys(obj):
                    if key not in ep.response_fields:
                        ep.response_fields.append(key)
            except Exception:
                pass
        if use_discovery_v7 and discovery_gate is not None and len(store.items) < max_endpoints:
            try:
                for meta_cand in extract_response_discovery_candidates(
                    url, status, response_headers, body, origin, limit=12
                ):
                    admitted = admit_discovery_candidate(meta_cand, source=str(meta_cand.get("source") or "response"))
                    if not admitted:
                        continue
                    meta_url = str(admitted.get("url") or "")
                    if not meta_url or _is_static_asset(meta_url) or len(store.items) >= max_endpoints:
                        continue
                    if all(_clean_url(item.url) != meta_url for item in store.items):
                        new_ep = store.ensure("GET", meta_url, str(admitted.get("source") or "response-metadata"), priority=4)
                        if new_ep is not None and new_ep.status is None:
                            unverified_candidates.append((new_ep.url, new_ep.id, new_ep.order))
            except Exception:
                pass
        return ep

    def register_spec(text: str, spec_url: str) -> bool:
        parsed = parse_openapi_document(text, spec_url)
        if not parsed:
            return False
        for item in parsed.get("endpoints") or []:
            spec_endpoints.append(
                {
                    "method": str(item.get("method") or "GET").upper(),
                    "url": str(item.get("url") or spec_url),
                    "spec_url": str(spec_url or ""),
                }
            )
            ep = store.ensure(
                item.get("method", "GET"),
                item.get("url", spec_url),
                "openapi",
                priority=15,
            )
            if ep is None:
                continue
            store.add_path_params(ep, source="openapi")
            for p in item.get("params") or []:
                loc = str(p.get("location") or "query")
                segment_index: Optional[int] = None
                if loc == "path":
                    segs = ep.path.split("/")
                    wanted = str(p.get("sample") or "")
                    for idx, seg in enumerate(segs):
                        if (wanted and seg == wanted) or DYNAMIC_SEGMENT_RE.match(seg):
                            segment_index = idx
                            break
                ep.add_param(
                    _MappedParam(
                        name=str(p.get("name") or "")[:100],
                        location=loc,
                        sample=str(p.get("sample") or "")[:200],
                        source="openapi",
                        field_type=str(p.get("field_type") or ""),
                        segment_index=segment_index,
                    )
                )
                if loc == "header":
                    hname = str(p.get("name") or "")
                    hsample = str(p.get("sample") or "")
                    ep.add_request_header(hname)
                    note_header(hname, hsample, source="openapi", direction="request", endpoint=ep.path)
            if item.get("body_kind"):
                ep.form_kind = str(item.get("body_kind"))
                ep.json_body = item.get("json_body")
                ep.form_fields = item.get("body_fields") or []
                for k, v in (item.get("headers") or {}).items():
                    ep.extra_headers[str(k)] = str(v)
            if ep.method == "GET" and ep.status is None:
                unverified_candidates.append((ep.url, ep.id, ep.order))
        return True

    # Spec-first discovery: OpenAPI/Swagger documents are free, typed and
    # complete, so probe them before the crawl budget is spent.
    for path in DOC_PATHS:
        if len(store.items) >= max_endpoints:
            break
        spec_url = origin.rstrip("/") + path
        if spec_url in visited_pages or pages_fetched >= max_pages + 8:
            continue
        try:
            resp = session.get(spec_url, timeout=max(1.0, min(float(timeout), 6.0)), allow_redirects=True, verify=verify_tls)
            pages_fetched += 1
            if resp.status_code == 200 and register_spec(_decode_text(resp), final_url := _clean_url(resp.url or spec_url)):
                if final_url not in visited_pages:
                    visited_pages.add(final_url)
        except Exception:
            continue

    # Seed page discovery (GET only during mapping).
    if seed_method == "GET" and not _is_dangerous_path(fetch_url):
        enqueue_get(fetch_url, 0)
    root_url = origin.rstrip("/") + "/"
    if root_url != _clean_url(fetch_url):
        enqueue_get(root_url, 0)

    while queue and pages_fetched < max(1, int(max_pages)):
        url, depth = queue.popleft()
        queued.discard(url)
        if url in visited_pages:
            continue
        visited_pages.add(url)
        try:
            resp = session.get(url, timeout=max(1.0, float(timeout)), allow_redirects=True, verify=verify_tls)
            pages_fetched += 1
        except Exception as exc:
            map_fetch_errors += 1
            warnings.append(f"map fetch failed for {url}: {str(exc)[:120]}")
            continue
        body = _decode_text(resp)
        ctype = resp.headers.get("content-type", "")
        final_url = _clean_url(resp.url or url)
        if not _same_origin(final_url, origin):
            continue
        record_endpoint_from_response(
            final_url, resp.status_code, ctype, body,
            "seed" if url == _clean_url(fetch_url) else "crawl",
            response_headers=resp.headers,
        )
        if depth + 1 <= max_depth:
            if _is_html_response(ctype, body):
                parsed = analyze_html_page(body, final_url)
                for link in parsed.get("links") or []:
                    store.ensure("GET", link, "link", priority=4)
                    enqueue_get(link, depth + 1)
                for src in parsed.get("scripts") or []:
                    add_js_asset(src)
                for form in parsed.get("forms") or []:
                    store.add_form(form, final_url)
                for path_url in parsed.get("inline_script_paths") or []:
                    ep = store.ensure("GET", path_url, "javascript", priority=6)
                    if ep is not None and ep.status is None:
                        unverified_candidates.append((ep.url, ep.id, ep.order))
            elif "xml" in (ctype or "").lower() or url.endswith(".xml"):
                for loc in _SITEMAP_LOC_RE.findall(body or ""):
                    target = urljoin(final_url, loc)
                    if _same_origin(target, origin) and not _is_dangerous_path(target):
                        store.ensure("GET", target, "sitemap", priority=3)
                        enqueue_get(target, depth + 1)
            elif "json" in (ctype or "").lower() or (body or "").lstrip().startswith(("{", "[")):
                register_spec(body, final_url)

    # Fail fast on connection-reset / unreachable targets: never emit a
    # synthetic common/sibling sweep when every actual fetch failed.
    if pages_fetched == 0 and map_fetch_errors > 0:
        try:
            if seed_ep is not None:
                seed_ep.status = None
        except Exception:
            pass
        return {
            "enabled": True,
            "status": "failed",
            "error": "target unreachable during mapping (connection reset/request failures)",
            "seed_url": seed_url_original,
            "origin": origin,
            "endpoints": [],
            "targets": [],
            "summary": {
                "urls": 0,
                "endpoints": 0,
                "url_parameters": 0,
                "parameters": 0,
                "targets": 0,
            },
            "warnings": warnings[:20],
            "errors": warnings[:5] or ["target unreachable during mapping"],
            "discovery": discovery_report,
            "elapsed_seconds": round(time.monotonic() - started, 3),
        }

    # robots.txt / sitemap.xml and standard API documentation probes.
    if pages_fetched < max(1, int(max_pages)):
        try:
            resp = session.get(origin + "/robots.txt", timeout=max(1.0, min(float(timeout), 6.0)), allow_redirects=True, verify=verify_tls)
            pages_fetched += 1
            if resp.status_code == 200:
                robots_text = _decode_text(resp)
                for found in _ROBOTS_URL_RE.findall(robots_text):
                    if not found or found.startswith("*"):
                        continue
                    target = urljoin(origin + "/", found)
                    if _same_origin(target, origin) and not _is_static_asset(target) and not _is_dangerous_path(target):
                        store.ensure("GET", target, "robots", priority=3)
                        if target.lower().endswith(".xml") and pages_fetched < max_pages:
                            try:
                                sresp = session.get(target, timeout=max(1.0, min(float(timeout), 6.0)), allow_redirects=True, verify=verify_tls)
                                pages_fetched += 1
                                if sresp.status_code == 200:
                                    for loc in _SITEMAP_LOC_RE.findall(_decode_text(sresp)):
                                        loc_url = urljoin(target, loc)
                                        if _same_origin(loc_url, origin):
                                            store.ensure("GET", loc_url, "sitemap", priority=3)
                                            enqueue_get(loc_url, 1)
                            except Exception:
                                pass
        except Exception as exc:
            warnings.append(f"robots.txt probe failed: {str(exc)[:100]}")

    # Fetch discovered same-origin JavaScript bundles and extract paths.
    for js_url in js_assets[: max(0, int(max_js_assets))]:
        if js_assets_fetched >= max_js_assets or len(store.items) >= max_endpoints:
            break
        try:
            resp = session.get(js_url, timeout=max(1.0, min(float(timeout), 8.0)), allow_redirects=True, verify=verify_tls)
            js_assets_fetched += 1
            if resp.status_code != 200:
                continue
            text = _decode_text(resp)
        except Exception as exc:
            warnings.append(f"JS asset fetch failed for {js_url}: {str(exc)[:100]}")
            continue
        if use_discovery_v7 and len(discovery_js_samples) < 6:
            discovery_js_samples.append(text[:200000])
            try:
                discovery_cookie_names.update(_extract_cookie_names(resp.headers))
            except Exception:
                pass
        if use_discovery_v7:
            route_info = extract_js_routes(text, js_url)
            route_urls = list(route_info.get("routes") or [])
            for source_map_ref in (route_info.get("source_maps") or [])[:2]:
                map_cand = admit_discovery_candidate(
                    {"url": source_map_ref.get("url"), "source": "sourcemap", "method": "GET"},
                    source="sourcemap",
                )
                if not map_cand or discovery_gate is None:
                    continue
                try:
                    mresp = session.get(map_cand["url"], timeout=max(1.0, min(float(timeout), 8.0)), allow_redirects=True, verify=verify_tls)
                    pages_fetched += 1
                    if mresp.status_code == 200:
                        map_text = _decode_text(mresp)[:600000]
                        sm_parsed = parse_sourcemap_routes(map_text, map_cand["url"])
                        discovery_report["source_maps"].append(
                            {
                                "url": map_cand["url"],
                                "js_url": js_url,
                                "sources_count": len(sm_parsed.get("sources") or []),
                                "routes_count": len(sm_parsed.get("routes") or []),
                            }
                        )
                        for route_url in sm_parsed.get("routes") or []:
                            route_urls.append(route_url)
                except Exception as exc:
                    warnings.append(f"source map fetch failed for {map_cand.get('url')}: {str(exc)[:100]}")
        else:
            route_urls = extract_paths_from_text(text, js_url)
        for path_url in route_urls:
            admitted_cand = None
            if use_discovery_v7:
                admitted_cand = admit_discovery_candidate(
                    {"url": path_url, "source": "js_route", "method": "GET"}, source="js_route"
                )
                if not admitted_cand:
                    continue
                path_url = str(admitted_cand.get("url") or path_url)
            ep = store.ensure("GET", path_url, "javascript", priority=6)
            if ep is not None and ep.status is None:
                unverified_candidates.append((ep.url, ep.id, ep.order))
            if len(store.items) >= max_endpoints:
                break

    if use_discovery_v7 and discovery_gate is not None:
        api_path_values = sorted({getattr(ep, "path", "") for ep in store.items if getattr(ep, "path", "")} | set(visited_pages))
        try:
            detected_frameworks = detect_frameworks(
                headers=discovery_response_headers,
                html="\n".join(discovery_html_samples),
                js="\n".join(discovery_js_samples),
                api_paths=api_path_values,
                urls=sorted(visited_pages),
                cookies=sorted(discovery_cookie_names),
                origin=origin,
            )
        except Exception:
            detected_frameworks = {
                "frameworks": [],
                "ids": [],
                "count": 0,
                "summary": {},
                "probe_candidates": [],
                "safety": "passive fingerprinting only; no network requests performed",
            }
        discovery_report["frameworks"] = detected_frameworks
        discovery_report["framework_ids"] = list(detected_frameworks.get("ids") or [])
        # Bounded deterministic common-endpoint + framework-specific surfaces.
        batch: List[Dict[str, Any]] = []
        for path in COMMON_ENDPOINT_PATHS[:12]:
            batch.append({"url": origin.rstrip("/") + path, "path": path, "source": "common", "method": "GET"})
        for fc in (detected_frameworks.get("probe_candidates") or [])[:12]:
            if not fc.get("url") or not fc.get("path"):
                continue
            batch.append({
                "url": str(fc.get("url")),
                "path": str(fc.get("path")),
                "source": str(fc.get("source") or "framework"),
                "method": "GET",
            })
        for cand in batch:
            if len(store.items) >= max_endpoints:
                break
            try:
                cand_url = _clean_url(str(cand.get("url") or ""))
            except Exception:
                continue
            if not cand_url or _is_static_asset(cand_url) or _is_dangerous_path(cand_url):
                continue
            if any(_clean_url(item.url) == cand_url for item in store.items):
                continue
            admitted = admit_discovery_candidate(cand, source=str(cand.get("source") or "common"))
            if not admitted:
                continue
            admitted_url = str(admitted.get("url") or cand_url)
            if any(_clean_url(item.url) == admitted_url for item in store.items):
                continue
            src = str(cand.get("source") or "common")
            ep = store.ensure("GET", admitted_url, src, priority=4)
            if ep is None:
                continue
            if src == "common":
                if admitted_url not in discovery_report["common_paths"]:
                    discovery_report["common_paths"].append(admitted_url)
            else:
                existing_probe = discovery_report["framework_probes"]
                if len(existing_probe) < 24:
                    existing_probe.append({"url": admitted_url, "source": src})
            if ep.status is None:
                discovery_priority_unverified.append((ep.url, ep.id, ep.order))

    if use_discovery_v7 and discovery_gate is not None and len(store.items) < max_endpoints:
        # Sibling route candidates derived from already-observed mapped paths.
        observed_paths = [ep.url for ep in store.items if ep.path and ep.path != "/"]
        for sib in sibling_route_candidates(observed_paths, origin, limit=24):
            if len(store.items) >= max_endpoints:
                break
            admitted = admit_discovery_candidate(sib, source="sibling")
            if not admitted:
                continue
            sib_url = str(admitted.get("url") or "")
            if not sib_url or any(_clean_url(item.url) == sib_url for item in store.items):
                continue
            ep = store.ensure("GET", sib_url, "sibling", priority=3)
            if ep is not None and ep.status is None:
                unverified_candidates.append((ep.url, ep.id, ep.order))

    # Historical URLs (bounded, scope-filtered) are admitted through the same
    # discovery gate so they compete fairly for reachability verification budget.
    if use_discovery_v7 and discovery_gate is not None and len(store.items) < max_endpoints:
        hist_items = list((discovery_report.get("historical") or {}).get("items") or [])
        for hist_item in hist_items[:24]:
            if len(store.items) >= max_endpoints:
                break
            hist_url = str((hist_item or {}).get("url") or "")
            if not hist_url or _is_static_asset(hist_url) or _is_dangerous_path(hist_url):
                continue
            if any(_clean_url(item.url) == _clean_url(hist_url) for item in store.items):
                continue
            admitted_hist = admit_discovery_candidate(
                {"url": hist_url, "source": "historical", "method": "GET"}, source="historical"
            )
            if not admitted_hist:
                continue
            hist_url = str(admitted_hist.get("url") or hist_url)
            ep = store.ensure("GET", hist_url, "historical", priority=3)
            if ep is not None and ep.status is None:
                unverified_candidates.append((ep.url, ep.id, ep.order))

    # Verify a bounded set of GET candidates discovered from JS/sitemaps/specs.
    verification_queue: List[Tuple[str, str, int]] = []
    seen_verify_ids: set = set()
    for item in discovery_priority_unverified + unverified_candidates:
        if item[1] in seen_verify_ids:
            continue
        seen_verify_ids.add(item[1])
        verification_queue.append(item)
    probed_ids: set = set()
    for cand_url, ep_id, _order in verification_queue[: max(5, min(24, max(5, max_endpoints)))]:
        if ep_id in probed_ids or pages_fetched >= max_pages + 20:
            break
        if _is_dangerous_path(cand_url) or _is_static_asset(cand_url):
            continue
        probed_ids.add(ep_id)
        try:
            resp = session.get(cand_url, timeout=max(1.0, min(float(timeout), 6.0)), allow_redirects=True, verify=verify_tls)
            pages_fetched += 1
            body = _decode_text(resp)
            ctype = resp.headers.get("content-type", "")
            record_endpoint_from_response(cand_url, resp.status_code, ctype, body, "probe", response_headers=resp.headers)
        except Exception:
            continue

    # Build balanced targets across endpoints and parameters, excluding
    # synthetic unverified common/sibling candidates and unreachable 404/410s.
    synthetic_sources = {"common", "sibling", "framework", "historical"}
    def _targetable(ep: Any) -> bool:
        st = getattr(ep, "status", None)
        if st in (404, 410, 0):
            return False
        srcs = set(getattr(ep, "sources", []) or [])
        if st is None and srcs and srcs.issubset(synthetic_sources):
            return False
        return True
    targetable_endpoints = [ep for ep in store.items if _targetable(ep)]
    config = {
        "url": seed_url_original,
        "method": seed_method,
        "headers": seed_headers,
        "data": seed_data,
        "keyword": keyword,
        "endpoint_id": seed_ep.id if seed_ep is not None else "",
    }
    targets = build_mapped_targets(
        targetable_endpoints,
        config,
        max_targets=max(1, int(max_targets)),
        max_params_per_endpoint=max(1, int(max_params_per_endpoint)),
    )
    pairwise_plan = build_pairwise_plan(
        targetable_endpoints,
        config,
        max_pairs=max(0, int(pairwise_max)),
    )
    endpoints_public = store.serialize()
    relationships = build_relationships(endpoints_public)
    if use_discovery_v7:
        observed_for_diff = []
        for ep in endpoints_public:
            st = ep.get("status")
            if st is not None and str(st).strip() != "":
                try:
                    st_i = int(st)
                except Exception:
                    st_i = -1
                if st_i in (0, 404, 410) or st_i >= 500 or st_i < 0:
                    continue
            observed_for_diff.append(ep)
        discovery_report["openapi_diff"] = compare_openapi_observed(spec_endpoints, observed_for_diff)
        state_inputs = list(seed_template.get("state_changes") or []) + [
            ep for ep in endpoints_public if str(ep.get("method") or "GET").upper() in _STATE_CHANGE_METHODS
        ]
        raw_remaps = plan_state_change_remap(state_inputs, origin, limit=20)
        if discovery_gate is not None:
            gated_remaps = []
            for remap in raw_remaps:
                admitted_remap = admit_discovery_candidate(remap, source="state-change-remap")
                if admitted_remap:
                    gated_remaps.append(admitted_remap)
            discovery_report["state_change_remaps"] = gated_remaps
        else:
            discovery_report["state_change_remaps"] = raw_remaps
        if discovery_gate is not None:
            discovery_report["gate"] = discovery_gate.summary()
        # Current vs historical endpoint inventory (deterministic; never bodies).
        try:
            discovery_report["historical_diff"] = compare_current_historical_endpoints(
                {
                    "origin": origin,
                    "endpoints": endpoints_public,
                    "urls": [{"method": "GET", "url": u} for u in sorted(visited_pages)],
                },
                discovery_report.get("historical") or {},
                origin=origin,
                limit=200,
            )
        except Exception:
            discovery_report["historical_diff"] = {}
        discovery_report["summary"] = {
            "js_routes": len(discovery_report.get("js_routes") or []),
            "source_maps": len(discovery_report.get("source_maps") or []),
            "sibling_routes": len(discovery_report.get("sibling_routes") or []),
            "response_metadata": len(discovery_report.get("response_metadata") or []),
            "openapi_documented_only": (discovery_report.get("openapi_diff") or {}).get("summary", {}).get("documented_only", 0),
            "openapi_undocumented_observed": (discovery_report.get("openapi_diff") or {}).get("summary", {}).get("undocumented_observed", 0),
            "state_change_remaps": len(discovery_report.get("state_change_remaps") or []),
            "gate_admitted": (discovery_gate.summary().get("admitted") if discovery_gate else 0),
            "gate_rejected": (discovery_gate.summary().get("rejected") if discovery_gate else 0),
            "subdomains": len((discovery_report.get("subdomains") or {}).get("hosts") or []),
            "historical_urls": len((discovery_report.get("historical") or {}).get("urls") or []),
            "historical_only": ((discovery_report.get("historical_diff") or {}).get("summary") or {}).get("new", 0),
            "current_only_endpoints": ((discovery_report.get("historical_diff") or {}).get("summary") or {}).get("removed", 0),
        }

    # Explicit inventories: URLs, URL parameters, parameters and custom headers.
    url_index: Dict[str, Dict[str, Any]] = {}

    def add_url_entry(
        url: str,
        *,
        method: str = "GET",
        source: str = "",
        status: Optional[int] = None,
        kind: str = "page",
        endpoint_id: str = "",
    ) -> None:
        if not url or not _same_origin(url, origin):
            return
        clean = _clean_url(url)
        key = f"{method.upper()} {clean}"
        entry = url_index.get(key)
        if entry is None:
            p = urlparse(clean)
            entry = {
                "url": clean,
                "path": p.path or "/",
                "method": method.upper(),
                "query_params": [k for k, _ in parse_qsl(p.query, keep_blank_values=True) if k],
                "kind": kind,
                "sources": [],
                "status": status,
                "endpoint_id": endpoint_id,
                "static_asset": _is_static_asset(clean),
            }
            url_index[key] = entry
        if source and source not in entry["sources"]:
            entry["sources"].append(source)
        if status is not None:
            entry["status"] = status
        if endpoint_id and not entry.get("endpoint_id"):
            entry["endpoint_id"] = endpoint_id

    for ep in endpoints_public:
        qparams = sorted(
            {
                str(p.get("name"))
                for p in (ep.get("params") or [])
                if p.get("location") == "query" and p.get("name")
            }
        )
        add_url_entry(
            str(ep.get("url") or ""),
            method=str(ep.get("method") or "GET"),
            source=(ep.get("sources") or [""])[0],
            status=ep.get("status"),
            kind="endpoint",
            endpoint_id=str(ep.get("id") or ""),
        )
        key = f"{str(ep.get('method') or 'GET').upper()} {_clean_url(str(ep.get('url') or ''))}"
        if key in url_index and qparams:
            merged = list(dict.fromkeys(list(url_index[key].get("query_params") or []) + qparams))
            url_index[key]["query_params"] = merged
    for page_url in sorted(visited_pages):
        add_url_entry(page_url, method="GET", source="crawl", kind="page")
    for asset_url in js_assets:
        add_url_entry(asset_url, method="GET", source="javascript", kind="asset")
    urls_inventory = sorted(
        url_index.values(),
        key=lambda u: (u.get("kind") != "endpoint", u.get("path") or "", u.get("method") or ""),
    )

    url_param_index: Dict[str, Dict[str, Any]] = {}
    flat_params: List[Dict[str, Any]] = []
    param_loc_counts: Dict[str, int] = {}
    for ep in endpoints_public:
        for p in ep.get("params") or []:
            loc = str(p.get("location") or "unknown")
            param_loc_counts[loc] = param_loc_counts.get(loc, 0) + 1
            flat_params.append(
                {
                    "endpoint_id": ep.get("id"),
                    "method": ep.get("method"),
                    "path": ep.get("path"),
                    "url": ep.get("url"),
                    "name": p.get("name"),
                    "location": loc,
                    "source": p.get("source"),
                    "field_type": p.get("field_type"),
                    "tags": list(p.get("tags") or []),
                    "risk_score": p.get("risk_score", 0),
                }
            )
            if loc == "query":
                name = str(p.get("name") or "")
                item = url_param_index.setdefault(
                    name,
                    {
                        "name": name,
                        "endpoints": [],
                        "sources": [],
                        "tags": [],
                        "risk_score": 0,
                    },
                )
                ep_ref = f"{ep.get('method')} {ep.get('path')}"
                if ep_ref not in item["endpoints"]:
                    item["endpoints"].append(ep_ref)
                if p.get("source") and p.get("source") not in item["sources"]:
                    item["sources"].append(p.get("source"))
                for tag in p.get("tags") or []:
                    if tag not in item["tags"]:
                        item["tags"].append(tag)
                item["risk_score"] = max(int(item["risk_score"]), int(p.get("risk_score") or 0))
    url_parameters_inventory = sorted(
        url_param_index.values(), key=lambda x: (-int(x.get("risk_score") or 0), x.get("name") or "")
    )
    custom_headers_inventory = sorted(
        header_inventory.values(),
        key=lambda h: (str(h.get("direction") or ""), str(h.get("name") or "").lower()),
    )
    testability_audit: Dict[str, Any] = {"enabled": use_testability_v7}
    if use_testability_v7:
        t_ledger = TestabilityLedger()
        scope_allowed = list(scope_origins or [origin])
        auth_available = any(
            str(k).lower() in ("authorization", "cookie") for k in headers.keys()
        ) or bool(seed_template.get("auth_available"))
        t_context = {
            "auth_available": auth_available,
            "phase": str(seed_template.get("phase") or ""),
            "require_reachable": bool(seed_template.get("require_reachable")),
        }
        t_budget = {"max": request_budget, "used": 0} if request_budget is not None else None
        if t_budget is not None:
            t_budget["remaining"] = max(0, int(request_budget))
        for ep in endpoints_public:
            ep_ctx = dict(t_context)
            if outcome_feedback is not None and hasattr(outcome_feedback, "priority_adjustment"):
                try:
                    ep_ctx["historical_feedback"] = outcome_feedback.priority_adjustment(
                        {
                            "endpoint": str(ep.get("url") or ep.get("path") or ""),
                            "category": (ep.get("tags") or [""])[0],
                        }
                    )
                except Exception:
                    pass
            ep_dec = decide_testability(
                {
                    "url": ep.get("url"),
                    "method": ep.get("method"),
                    "path": ep.get("path"),
                    "source": (ep.get("sources") or [""])[0],
                    "status": ep.get("status"),
                    "risk_score": ep.get("risk_score"),
                    "tags": ep.get("tags") or [],
                },
                scope_origins=scope_allowed,
                budget=None,
                context=ep_ctx,
            )
            ep["testability"] = ep_dec.decision
            t_ledger.record(ep_dec, candidate={"type": "endpoint", "id": ep.get("id"), "url": ep.get("url"), "method": ep.get("method")})
        accepted_targets: List[Dict[str, Any]] = []
        skipped_targets: List[Dict[str, Any]] = []
        deferred_targets: List[Dict[str, Any]] = []
        for t in targets:
            t_cand = {
                "url": t.get("url"),
                "method": t.get("method"),
                "source": t.get("source"),
                "status": t.get("status"),
                "risk_score": t.get("risk_score"),
                "param": t.get("param"),
                "location": t.get("location"),
                "category": t.get("category"),
                "tags": t.get("tags") or t.get("risk_tags") or [],
                "low_priority": int(t.get("risk_score") or 0) < 10 and str(t.get("source") or "") in ("sibling", "sourcemap", "javascript"),
            }
            target_ctx = dict(t_context)
            if outcome_feedback is not None and hasattr(outcome_feedback, "priority_adjustment"):
                try:
                    target_ctx["historical_feedback"] = outcome_feedback.priority_adjustment(t_cand)
                except Exception:
                    pass
            t_dec = decide_testability(
                t_cand,
                scope_origins=scope_allowed,
                budget=t_budget,
                context=target_ctx,
            )
            audit_payload = dict(t_cand)
            audit_payload["type"] = "target"
            audit_payload["id"] = t.get("id")
            audit_payload["param"] = t.get("param")
            t_ledger.record(t_dec, candidate=audit_payload)
            if t_dec.decision == TEST:
                _consume_budget(t_budget)
                t["testability"] = TEST
                accepted_targets.append(t)
            elif t_dec.decision == DEFER:
                t["testability"] = DEFER
                t["testability_rationale"] = t_dec.rationale
                deferred_targets.append(t)
            else:
                t["testability"] = SKIP
                t["testability_rationale"] = t_dec.rationale
                skipped_targets.append(t)
        targets = accepted_targets
        testability_audit.update(
            {
                "summary": t_ledger.summary(),
                "decisions": t_ledger.decisions,
                "skipped_targets": skipped_targets[:100],
                "deferred_targets": deferred_targets[:100],
                "accepted_targets": len(accepted_targets),
            }
        )
    by_location: Dict[str, int] = {}
    by_source: Dict[str, int] = {}
    tag_counts: Dict[str, int] = {}
    for t in targets:
        by_location[str(t.get("location") or "unknown")] = by_location.get(str(t.get("location") or "unknown"), 0) + 1
        by_source[str(t.get("source") or "unknown")] = by_source.get(str(t.get("source") or "unknown"), 0) + 1
    for ep in endpoints_public:
        for tag in ep.get("tags") or []:
            tag_counts[tag] = tag_counts.get(tag, 0) + 1
    high_risk = sorted(
        (
            {
                "endpoint": ep.get("path"),
                "endpoint_id": ep.get("id"),
                "method": ep.get("method"),
                "risk_score": ep.get("risk_score"),
                "tags": ep.get("tags"),
            }
            for ep in endpoints_public
        ),
        key=lambda e: int(e.get("risk_score") or 0),
        reverse=True,
    )
    params_total = sum(len(ep.params) for ep in store.items)
    summary = {
        "urls": len(urls_inventory),
        "endpoints": len(endpoints_public),
        "url_parameters": len(url_parameters_inventory),
        "parameters": params_total,
        "custom_headers": len(custom_headers_inventory),
        "custom_request_headers": sum(1 for h in custom_headers_inventory if h.get("direction") == "request"),
        "custom_response_headers": sum(1 for h in custom_headers_inventory if h.get("direction") == "response"),
        "targets": len(targets),
        "pairwise_probes_planned": len(pairwise_plan),
        "relationships": len(relationships),
        "by_location": by_location,
        "by_parameter_location": param_loc_counts,
        "by_source": by_source,
        "risk_tags": tag_counts,
        "high_risk": high_risk[:10],
        "pages_fetched": pages_fetched,
        "js_assets_fetched": js_assets_fetched,
    }
    exposure_report: Dict[str, Any] = {}
    if use_discovery_v7:
        exposure_probe_limit = (
            int(max_exposure_probes)
            if max_exposure_probes is not None
            else (16 if exposure_probe is not None else (12 if exposure_session is not None else 0))
        )
        try:
            exposure_report = inventory_exposure_candidates(
                origin,
                probe=exposure_probe,
                session=exposure_session if exposure_probe is None else None,
                max_candidates=80,
                max_probes=exposure_probe_limit,
                timeout=timeout,
                verify_tls=verify_tls,
                scope_origins=list(scope_origins or [origin]),
            )
        except Exception:
            exposure_report = {
                "schema_version": 1,
                "kind": "zipia_exposure_inventory",
                "origin": origin,
                "candidates": [],
                "verified": [],
                "summary": {"candidates": 0, "probed": 0, "verified": 0, "unverified": 0},
                "safety": "metadata only; response body discarded and never retained",
            }
        discovery_report["exposure"] = exposure_report
        if isinstance(discovery_report.get("summary"), dict):
            discovery_report["summary"].update(
                {
                    "frameworks": len(detected_frameworks.get("ids") or []),
                    "common_paths": len(discovery_report.get("common_paths") or []),
                    "framework_probes": len(discovery_report.get("framework_probes") or []),
                    "exposure_candidates": (exposure_report.get("summary") or {}).get("candidates", 0),
                    "exposure_verified": (exposure_report.get("summary") or {}).get("verified", 0),
                }
            )
    return {
        "schema_version": 1,
        "kind": "zipia_surface_map",
        "enabled": True,
        "status": "completed",
        "seed_url": seed_url_original,
        "origin": origin,
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "urls": urls_inventory,
        "endpoints": endpoints_public,
        "url_parameters": url_parameters_inventory,
        "parameters": flat_params,
        "custom_headers": custom_headers_inventory,
        "targets": targets,
        "relationships": relationships,
        "test_plan": {
            "single": len(targets),
            "pairwise": pairwise_plan,
            "notes": "bounded risk/dependency-guided probes; no exhaustive Cartesian combinations",
        },
        "summary": summary,
        **({"testability": testability_audit} if use_testability_v7 else {}),
        **(
            {
                "discovery": discovery_report,
                "frameworks": detected_frameworks,
                "exposure": exposure_report,
            }
            if use_discovery_v7
            else {}
        ),
        "warnings": warnings[:12],
        "errors": errors,
    }


__all__ = [
    "TEST", "SKIP", "DEFER", "TESTABILITY_DECISIONS", "STATIC_EXT_RE",
    "DANGEROUS_PATH_RE", "DYNAMIC_SEGMENT_RE", "CSRF_FIELD_RE", "SKIP_FIELD_TYPES",
    "SAFE_METHODS", "DOC_PATHS", "STANDARD_REQUEST_HEADERS", "STANDARD_RESPONSE_HEADERS",
    "SENSITIVE_HEADER_RE", "RISK_WEIGHTS", "classify_param_tags", "classify_endpoint_tags",
    "risk_score_for_tags", "TestabilityDecision", "decide_testability", "TestabilityLedger",
    "apply_testability_gate", "analyze_html_page", "extract_paths_from_text",
    "extract_sourcemap_references", "extract_js_routes", "extract_js_routes_ast",
    "parse_sourcemap_routes", "compare_openapi_observed", "compare_current_historical_endpoints",
    "compare_endpoint_snapshots", "compare_current_vs_historical",
    "detect_frameworks", "FRAMEWORK_DISPLAY_NAMES", "FRAMEWORK_PROBE_PATHS",
    "SENSITIVE_FILE_CANDIDATES", "inventory_exposure_candidates", "sensitive_file_inventory",
    "extract_exposure_inventory", "extract_response_discovery_candidates",
    "sibling_route_candidates", "DiscoveryCandidateGate", "plan_state_change_remap",
    "parse_openapi_document", "build_mapped_targets", "build_pairwise_plan",
    "build_relationships", "map_target_surface", "inventory_subdomains",
    "collect_historical_urls", "common_endpoint_candidates", "discover_common_endpoints",
    "normalize_hostname", "SUBDOMAIN_WORDLIST", "COMMON_ENDPOINT_PATHS",
    "_root_domain_for_host",
]
