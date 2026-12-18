#!/usr/bin/env python3
"""Zipia - smart fuzzing agent wrapper around ffuf.

- Uses ffuf as the fuzzing engine (never modifies the ffuf binary).
- Feeds AI-generated weird payloads into ffuf via `-input-cmd` and
  `zipia_input.py`.
- Uses OpenCode Go DeepSeek V4.1 Flash 1214 as the brain through `opencode run`.
- Authenticates automatically (login form discovery, CSRF, cookies, tokens,
  optional auto-registration) and performs differential authorization testing
  across identities (IDOR/BOLA/BAC/privilege escalation).

Use ONLY against systems you are explicitly authorized to test.
"""
from __future__ import annotations

import argparse
import base64
import copy
import datetime as dt
import hashlib
import html as html_lib
import json
import math
import os
import re
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple
from urllib.parse import quote, unquote, unquote_plus, urljoin, urlparse, urlunparse

import requests

import zipia_egress
import zipia_state
import zipia_v7
from zipia_auth import (
    Identity,
    authenticate,
    credential_fingerprint,
    identity_credential_fingerprint,
    identity_headers_for_ffuf,
    merge_cookie_header,
    new_session,
    parse_forms,
    register_identity,
    verify_identity,
)
from zipia_brain import (
    Brain,
    BrainError,
    DEFAULT_MODEL,
    MAX_PROMPT_CHARS,
    MODEL_DISPLAY_NAME,
    free_model_candidates,
    is_free_model,
    list_opencode_models,
    normalize_payloads,
    resolve_model_choice,
)
from zipia_frameworks import (
    API_BY_ID,
    OWASP_BY_ID,
    build_deep_focus,
    build_focus_for_authz,
    evaluate_framework_scan,
    resolve_selection,
    selection_active,
)
from zipia_wordlists import collect_wordlists, find_seclists_dir
from zipia_mapping import (
    DEFER as TESTABILITY_DEFER,
    SKIP as TESTABILITY_SKIP,
    TEST as TESTABILITY_TEST,
    TestabilityLedger,
    analyze_html_page,
    build_mapped_targets,
    decide_testability,
    extract_paths_from_text,
    map_target_surface,
    parse_openapi_document,
)
from zipia_discovery import (
    FAMILY_CANARIES,
    NOVELTY_HIGH_THRESHOLD,
    POLYGLOT_CANARY,
    SIGNAL_ADJACENCY,
    AdaptiveExplorationScheduler,
    ChainScheduler,
    CoverageLedger,
    NoveltyScorer,
    TIME_BASED_RE,
    annotate_payloads,
    assess_anomalies,
    browser_xss_oracle,
    build_novelty_scorer,
    build_graph_html,
    build_state_graph,
    curiosity_exhausted,
    decide_escalation,
    dom_xss_oracle,
    ensure_exploration_budget,
    extract_feedback,
    feedback_for_brain,
    generate_feedback_mutations,
    graph_ui_payload,
    hybrid_novelty_bonus,
    novelty_summary,
    plan_cross_category_follow_up,
    polyglot_first_probe,
    race_oracle,
    save_state_graph,
    second_order_oracle,
    select_exploration_phase,
    signal_adjacency,
    start_graph_server,
    synthetic_novel_payloads,
    timing_oracle,
)
from agent import ExplorationGraph, FindingsStore, Retester, TaskConfig, TaskRunner
from agent.primitives import (
    active_header_injection_tests,
    cookie_jwt_tests,
    evaluate_primitive_response,
    json_auth_tests,
    json_body_param_tests,
    parse_set_cookies,
)
from agent.workflow import (
    TARGETED_VARIANTS,
    TestLedger,
    baseline_summary as workflow_baseline_summary,
    error_signatures as workflow_error_signatures,
    injection_point_key,
    is_deterministic_500,
    judge_response as workflow_judge_response,
    next_workflow_step,
    point_from_template,
    response_summary as workflow_response_summary,
    run_sequential_workflow,
    select_normal_payload,
)
from agent.encoding import (
    augment_payloads_with_encoding,
    generate_encoding_variants,
    summarize_encoding_library,
)
from agent.findings import FLAG_RE, analyze_json_sensitive_exposure, promote_anomaly_finding, render_report_html

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROVIDER_PATH = os.path.join(SCRIPT_DIR, "zipia_input.py")
TOOL_VERSION = "2.5.0"

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SQL_ERROR_RE = re.compile(
    r"(SQL syntax|mysql_fetch|mysqli?_.*error|ORA-\d{5}|SQLITE_ERROR|SQLITE_[A-Z_]+|"
    r"sqlite3?\.?[A-Za-z]*Error|syntax error at or near|syntax error|no such (column|table)|"
    r"unrecognized token|quoted string not properly terminated|PostgreSQL.*ERROR|"
    r"unclosed quotation mark|ODBC SQL|SQLSTATE\[|You have an error in your SQL syntax|"
    r"SequelizeDatabaseError|SQLAlchemy|PrismaClient|Hibernate)",
    re.I,
)
RCE_RE = re.compile(r"uid=\d+\([^)]+\)\s+gid=\d+\([^)]+\)")
LFI_MARKERS = (
    "root:x:0:0:",
    "root:*:0:0:",
    "daemon:x:1:1:",
    "[fonts]",
    "[extensions]",
    "for 16-bit app support",
)
META_MARKERS = (
    "ami-id",
    "instance-id",
    "computeMetadata",
    "iam/security-credentials",
    "AccessKeyId",
    "subscriptionId",
    "metadata.google.internal",
)
VOLATILE_KEYS = {
    "createdat",
    "updatedat",
    "deletedat",
    "timestamp",
    "time",
    "date",
    "requestid",
    "traceid",
    "spanid",
    "nonce",
    "csrf",
    "csrftoken",
    "etag",
    "lastloginip",
    "last_login_ip",
}
DENIAL_RE = re.compile(
    r'"?(success|status)"?\s*:\s*(false|"fail(ed)?"|"error")|invalid credentials|'
    r'not found|unauthorized|forbidden|access denied|cannot get|permission denied',
    re.I,
)

# High-precision deterministic content signals (never rely on the model to see these).
PRIVATE_KEY_MARKER_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"
    r"|BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY"
    r"|PuTTY-User-Key-File-\d+:"
    r"|-----BEGIN PGP PRIVATE KEY BLOCK-----"
    r"|BEGIN PGP PRIVATE KEY BLOCK",
    re.I,
)
PRIVATE_KEY_BLOCK_RE = re.compile(
    r"(?is)(-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"
    r"|BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY"
    r"|PuTTY-User-Key-File-\d+:"
    r"|-----BEGIN PGP PRIVATE KEY BLOCK-----"
    r"|BEGIN PGP PRIVATE KEY BLOCK)"
    r".*?(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----"
    r"|END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY"
    r"|END PGP PRIVATE KEY BLOCK|$)"
)
_CRED_KEY_PATTERN = (
    r"(?:AWS_SECRET_ACCESS_KEY|AWS_ACCESS_KEY_ID|AWS_SESSION_TOKEN|DATABASE_URL|DB_PASSWORD"
    r"|DATABASE_PASSWORD|MYSQL_PASSWORD|POSTGRES_PASSWORD|REDIS_PASSWORD|SMTP_PASSWORD"
    r"|MAIL_PASSWORD|SECRET_KEY|API_SECRET|API_KEY|APIKEY|ACCESS_TOKEN|AUTH_TOKEN"
    r"|REFRESH_TOKEN|CLIENT_SECRET|JWT_SECRET|ENCRYPTION_KEY|PRIVATE_KEY(?:_BASE64)?"
    r"|[A-Z][A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY))"
)
CREDENTIAL_JSON_RE = re.compile(
    r'"(?P<key>(?:[A-Za-z0-9_-]*)(?:passwords?|passwd|secrets?|tokens?|credentials?|api[_-]?key|apikey|private_key|encryption_key))"'
    r'\s*:\s*"(?P<val>[^"\r\n]{6,})"',
    re.I,
)
CREDENTIAL_JSON_REDACT_RE = re.compile(
    r'("(?P<key>(?:[A-Za-z0-9_-]*)(?:passwords?|passwd|secrets?|tokens?|credentials?|api[_-]?key|apikey|private_key|encryption_key))"'
    r'\s*:\s*")[^"\r\n]*(")',
    re.I,
)
CREDENTIAL_ENV_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?P<key>" + _CRED_KEY_PATTERN + r")\s*(?P<sep>[=:])\s*"
    r"(?P<quote>['\"]?)(?P<val>[^\s'\"<>&,;]{4,})(?P=quote)"
)
CREDENTIAL_ENV_REDACT_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?P<key>" + _CRED_KEY_PATTERN + r")\s*(?P<sep>[=:])\s*"
    r"(?P<quote>['\"]?)(?P<val>[^\s'\"<>&,;]+)(?P=quote)"
)
CREDENTIAL_PLACEHOLDER_RE = re.compile(
    r"^(?:\*+|x{3,}|<[^>]*>|\$\{[^}]*\}|%s|%\([^)]*\)s|null|none|true|false|undefined|"
    r"redacted|todo|changeme|change_me|change-me|example|placeholder|your[_-]?[a-z0-9_-]*|"
    r"abc123|123456|password|passwd|secret|token|dummy|sample|testing?)$",
    re.I,
)
DETERMINISTIC_CONTENT_SIGNALS = {
    "directory_listing_detected",
    "private_key_material",
    "sensitive_credential_material",
    "possible_lfi_file_content",
    "possible_command_injection_uid",
    "possible_ssrf_metadata_response",
    "possible_unescaped_xss_reflection",
    "verbose_error_disclosure",
    "possible_auth_bypass",
    "flag_exposure",
}
BODY_CANARY_SIGNAL_PREFIXES = (
    "sql_error_signature:",
    "possible_template_math_eval_",
)

OWASP_REFERENCE_SOURCES = [
    {"name": "OWASP WSTG v4.2 (stable) / v5.0 (dev)", "url": "https://github.com/OWASP/wstg"},
    {"name": "OWASP Top 10 2025", "url": "https://owasp.org/Top10/2025/"},
    {"name": "OWASP API Security Top 10 2023", "url": "https://github.com/OWASP/API-Security"},
    {
        "name": "OWASP API Security Testing Framework v2.0.2 (16 test cases)",
        "url": "https://github.com/OWASP/www-project-api-security-testing-framework",
    },
    {"name": "OWASP Hunting 1.0.4 (65 vulnerability categories)", "url": "https://github.com/OWASP/OWASP-Hunting"},
    {"name": "PayloadsAllTheThings", "url": "https://github.com/swisskyrepo/PayloadsAllTheThings"},
    {"name": "PayloadBase (OWASP Top 10:2025, CWE-mapped)", "url": "https://github.com/ayodyadsr/PayloadBase"},
]


# ---------------------------------------------------------------------------
# Request model
# ---------------------------------------------------------------------------
@dataclass
class RequestTemplate:
    url: str
    method: str = "GET"
    headers: List[Tuple[str, str]] = field(default_factory=list)
    data: Optional[str] = None
    keyword: str = "FUZZ"

    def fuzz_in_url(self) -> bool:
        return self.keyword in self.url


@dataclass
class FuzzTarget:
    id: str
    template: RequestTemplate
    label: str = ""
    endpoint: str = ""
    param: str = ""
    location: str = ""
    source: str = ""
    endpoint_id: str = ""
    sample: str = ""
    risk_tags: List[str] = field(default_factory=list)
    risk_score: int = 0

    def meta(self) -> Dict[str, Any]:
        return {
            "target_id": self.id,
            "target_label": self.label,
            "endpoint": self.endpoint,
            "endpoint_id": self.endpoint_id,
            "param": self.param,
            "location": self.location,
            "target_source": self.source,
            "target_sample": self.sample,
            "target_method": self.template.method,
            "url_template": self.template.url,
            "risk_tags": list(self.risk_tags),
            "risk_score": self.risk_score,
        }


def target_from_spec(spec: Dict[str, Any], fallback_headers: Optional[Iterable[Tuple[str, str]]] = None) -> FuzzTarget:
    headers = spec.get("headers")
    if headers is None:
        hdr = list(fallback_headers or [])
    else:
        hdr = [(str(k), str(v)) for k, v in headers]
    tmpl = RequestTemplate(
        url=str(spec.get("url") or ""),
        method=str(spec.get("method") or "GET").upper(),
        headers=hdr,
        data=spec.get("data"),
        keyword=str(spec.get("keyword") or "FUZZ"),
    )
    return FuzzTarget(
        id=str(spec.get("id") or "t1"),
        template=tmpl,
        label=str(spec.get("label") or f"{tmpl.method} {urlparse(tmpl.url).path or '/'}"),
        endpoint=str(spec.get("endpoint") or urlparse(tmpl.url).path or "/"),
        param=str(spec.get("param") or ""),
        location=str(spec.get("location") or ""),
        source=str(spec.get("source") or ""),
        endpoint_id=str(spec.get("endpoint_id") or ""),
        sample=str(spec.get("sample") or ""),
        risk_tags=[str(t) for t in (spec.get("tags") or spec.get("risk_tags") or [])],
        risk_score=int(spec.get("risk_score") or 0) if str(spec.get("risk_score") or "0").isdigit() else 0,
    )


def _dedupe_fuzz_targets(targets: List["FuzzTarget"], seed_url: str = "") -> List["FuzzTarget"]:
    """Dedupe fuzz targets by canonical template and drop seed-placeholder artifacts."""
    out: List[FuzzTarget] = []
    seen: set = set()
    seed_path_kw = False
    seed_test_prefix = ""
    try:
        sp = urlparse(str(seed_url or ""))
        if "FUZZ" in (sp.path or ""):
            seed_path_kw = True
            seed_test_prefix = urlunparse((sp.scheme, sp.netloc, (sp.path or "").replace("FUZZ", "test"), "", "", "")).rstrip("/")
    except Exception:
        seed_path_kw = False
    for t in targets or []:
        try:
            u = str(t.template.url or "")
            if seed_path_kw and seed_test_prefix and u != seed_url:
                if u == seed_test_prefix or u.startswith(seed_test_prefix + "/") or u.startswith(seed_test_prefix + "?"):
                    continue
            kw = str(t.template.keyword or "FUZZ")
            norm_url = u.replace(kw, "__ZIPIA_FUZZ__")
            norm_data = str(t.template.data).replace(kw, "__ZIPIA_FUZZ__") if t.template.data is not None else ""
            norm_headers = tuple(sorted((str(k).lower(), str(v).replace(kw, "__ZIPIA_FUZZ__")) for k, v in t.template.headers))
            key = (str(t.template.method or "GET").upper(), norm_url, norm_data, norm_headers)
            if key in seen:
                continue
            seen.add(key)
            out.append(t)
        except Exception:
            out.append(t)
    return out


def seed_fuzz_target(tmpl: RequestTemplate) -> FuzzTarget:
    path = urlparse(tmpl.url).path or "/"
    param, location = "", ""
    if tmpl.keyword in tmpl.url:
        if tmpl.keyword in path:
            location, param = "path", "path"
        else:
            for k, v in [x.split("=", 1) for x in urlparse(tmpl.url).query.split("&") if "=" in x]:
                if tmpl.keyword in v:
                    param, location = unquote_plus(k), "query"
                    break
            if not location:
                location, param = "query", "q"
    elif any(tmpl.keyword in v for _, v in tmpl.headers):
        for k, v in tmpl.headers:
            if tmpl.keyword in v:
                location, param = "header", k
                break
    elif tmpl.data is not None and tmpl.keyword in str(tmpl.data):
        location, param = "body", "body"
    label = f"{tmpl.method} {path}"
    if param and location == "query":
        label += f"?{param}={tmpl.keyword}"
    elif param:
        label += f" [{location}:{param}]"
    return FuzzTarget(
        id="t0",
        template=tmpl,
        label=label,
        endpoint=urlparse(tmpl.url).scheme + "://" + urlparse(tmpl.url).netloc + path if urlparse(tmpl.url).netloc else path,
        param=param,
        location=location,
        source="seed",
    )


def _target_location_label(hit: Dict[str, Any], fallback: str = "") -> str:
    endpoint = str(hit.get("endpoint") or hit.get("url_template") or fallback or "")
    path = urlparse(endpoint).path if endpoint.startswith(("http://", "https://")) else endpoint
    path = path or "/"
    param = str(hit.get("param") or "")
    loc = str(hit.get("location") or "")
    if param:
        if loc == "query":
            return f"{path}?{param}="
        if loc == "path":
            return f"{path} [path {param}]"
        return f"{path} [{loc or 'body'}:{param}]"
    return path


# ---------------------------------------------------------------------------
# Verbose terminal colour support
# ---------------------------------------------------------------------------
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
_C_RESET = "\x1b[0m"
# 5-color palette only (no extra styles/banner colors).
_C_RED = "\x1b[1;31m"
_C_GREEN = "\x1b[1;32m"
_C_YELLOW = "\x1b[1;33m"
_C_MAGENTA = "\x1b[1;35m"
_C_CYAN = "\x1b[1;36m"
_C_BOLD = ""
_C_DIM = _C_CYAN
# Compatibility aliases (all map to the 5-color palette).
_C_BLUE = _C_CYAN
_C_BRIGHT_GREEN = _C_GREEN
_C_ORANGE = _C_YELLOW
_C_PINK = _C_MAGENTA
_C_SKY = _C_CYAN
_C_ELECTRIC = _C_CYAN
_C_VIOLET = _C_MAGENTA
_C_LIME = _C_GREEN
_C_AMBER = _C_YELLOW
_C_TEAL = _C_CYAN
_C_ROSE = _C_MAGENTA


def _should_color(verbose: bool) -> bool:
    if not verbose:
        return False
    env = os.environ.get("ZIPIA_COLOR", "").strip().lower()
    if env in ("1", "true", "yes", "on", "always", "force"):
        return True
    if os.environ.get("NO_COLOR") is not None or env in ("0", "false", "no", "off", "never"):
        return False
    # Verbose/color is the default experience; keep color on for captures too.
    return True


def _colorize_line(line: str) -> str:
    if not line or "\x1b[" in line:
        return line
    stripped = line.strip()
    low = stripped.lower()
    code = ""
    if stripped.startswith("[!]") or low.startswith("error:"):
        code = _C_RED
    elif stripped.startswith("[hint]"):
        code = _C_YELLOW
    elif stripped.startswith(":: Stage"):
        code = _C_CYAN
    elif stripped.startswith(":: Round"):
        code = _C_MAGENTA
    elif stripped.startswith(":: Map"):
        code = _C_GREEN
    elif stripped.startswith(":: Baseline"):
        code = _C_CYAN
    elif stripped.startswith(":: Findings") or stripped.startswith("[findings]"):
        code = _C_GREEN
    elif stripped.startswith(":: Status") and "incomplete" in low:
        code = _C_YELLOW
    elif stripped.startswith(":: Status"):
        code = _C_GREEN
    elif stripped.startswith(":: Evidence") or stripped.startswith(":: Tokens") or stripped.startswith(":: Telemetry"):
        code = _C_MAGENTA
    elif stripped.startswith(":: Graph"):
        code = _C_CYAN
    elif stripped.startswith(":: Report") or stripped.startswith(":: Formats") or stripped.startswith(":: Artifacts"):
        code = _C_CYAN
    elif stripped.startswith("::"):
        code = _C_CYAN
    elif stripped.startswith("[map]"):
        code = _C_GREEN
    elif stripped.startswith("[brain]"):
        code = _C_MAGENTA
    elif stripped.startswith("[planner]"):
        code = _C_CYAN
    elif stripped.startswith("[worker"):
        code = _C_GREEN
    elif stripped.startswith("[retest]"):
        code = _C_MAGENTA
    elif stripped.startswith("[ffuf]"):
        code = _C_CYAN
    elif stripped.startswith(":: Team") or stripped.startswith(":: Task"):
        code = _C_MAGENTA
    elif stripped.startswith(":: Coverage"):
        code = _C_GREEN
    elif stripped.startswith(":: Assets"):
        code = _C_CYAN
    elif stripped.startswith("[hits]") or stripped.startswith("[state]"):
        code = _C_GREEN if stripped.startswith("[hits]") else _C_CYAN
    elif stripped.startswith("[plan]"):
        code = _C_YELLOW
    elif stripped.startswith("[anomaly]"):
        code = _C_YELLOW
    elif stripped.startswith("[oracles]"):
        code = _C_MAGENTA
    elif stripped.startswith("[pairwise]"):
        code = _C_YELLOW
    elif stripped.startswith("[novelty]"):
        code = _C_MAGENTA
    elif stripped.startswith("[reasoning]"):
        code = _C_CYAN
    elif stripped.startswith("[authz]") or stripped.startswith("[auth]"):
        code = _C_CYAN
    elif stripped.startswith("[wordlists]"):
        code = _C_CYAN
    elif stripped.startswith("[*]"):
        code = _C_BOLD + _C_YELLOW
    elif stripped.startswith("target "):
        m = re.search(r"risk=(\d+)", stripped)
        risk = int(m.group(1)) if m else 0
        if risk >= 70:
            code = _C_RED
        elif risk >= 45:
            code = _C_YELLOW
        elif risk >= 20:
            code = _C_YELLOW
        else:
            code = _C_GREEN
    elif stripped.startswith(("locations=", "sources=")):
        code = _C_CYAN
    elif stripped.startswith("norm_hash="):
        code = _C_DIM
    elif stripped.startswith("snippet="):
        code = _C_DIM + _C_CYAN
    elif re.match(r"^\s*(?:[-*]\s*)?\[?(CRITICAL|HIGH|MEDIUM|LOW|INFO)\]", stripped, re.I):
        sev = re.match(r"^\s*(?:[-*]\s*)?\[?(CRITICAL|HIGH|MEDIUM|LOW|INFO)\]", stripped, re.I).group(1).upper()
        code = {
            "CRITICAL": _C_RED,
            "HIGH": _C_YELLOW,
            "MEDIUM": _C_YELLOW,
            "LOW": _C_CYAN,
            "INFO": _C_DIM,
        }.get(sev, _C_DIM)
    if not code:
        return line
    return f"{code}{line}{_C_RESET}"


class _ColorizingStream:
    def __init__(self, stream: Any) -> None:
        self._stream = stream
        self._buf = ""

    def write(self, text: str) -> int:
        if not isinstance(text, str):
            text = str(text)
        if not text:
            return 0
        self._buf += text
        if "\n" in self._buf:
            parts = self._buf.split("\n")
            self._buf = parts.pop()
            for part in parts:
                self._stream.write(_colorize_line(part) + "\n")
            try:
                self._stream.flush()
            except Exception:
                pass
        return len(text)

    def flush(self) -> None:
        if self._buf:
            self._stream.write(_colorize_line(self._buf))
            self._buf = ""
        try:
            self._stream.flush()
        except Exception:
            pass

    def isatty(self) -> bool:
        return bool(getattr(self._stream, "isatty", lambda: False)())

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


def parse_raw_request(path: str) -> Tuple[str, str, List[Tuple[str, str]], Optional[str]]:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        raw = fh.read()
    raw = raw.replace("\r\n", "\n")
    head, sep, body = raw.partition("\n\n")
    lines = head.splitlines()
    if not lines:
        raise ValueError("empty raw request file")
    parts = lines[0].split()
    method = parts[0].upper()
    target = parts[1] if len(parts) > 1 else "/"
    headers: List[Tuple[str, str]] = []
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers.append((k.strip(), v.strip()))
    return method, target, headers, (body if sep and body else None)


def merge_cookie_strings(a: str, b: str) -> str:
    cookies: Dict[str, str] = {}
    for blob in (a, b):
        if not blob:
            continue
        for part in blob.split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                cookies[k] = v
    return "; ".join(f"{k}={v}" for k, v in cookies.items())


def build_template(args: argparse.Namespace, require_keyword: bool = True) -> Tuple[RequestTemplate, str]:
    # Raw --cookie/--user1-cookie is applied to the primary Identity in
    # setup_identities (with cookie_override=True) so it never leaks to the
    # secondary identity or duplicates template cookies.
    base_cookie = ""
    raw_headers: List[Tuple[str, str]] = []
    raw_method = None
    raw_data = None
    url = getattr(args, "url", None)
    request_file = getattr(args, "request", None)
    if request_file:
        raw_method, raw_target, raw_headers, raw_data = parse_raw_request(request_file)
        if not url:
            host = ""
            for k, v in raw_headers:
                if k.lower() == "host":
                    host = v
                    break
            if not host:
                raise SystemExit("--request has no Host header and --url was not provided")
            proto = getattr(args, "request_proto", "https")
            url = f"{proto}://{host}{raw_target if raw_target.startswith('/') else '/' + raw_target}"
    if not url:
        raise SystemExit("target URL is required (-u/--url or --request)")

    headers: List[Tuple[str, str]] = []
    for k, v in raw_headers:
        lk = k.lower()
        if lk == "content-length" or lk == "transfer-encoding":
            continue
        if lk == "cookie":
            base_cookie = merge_cookie_strings(base_cookie, v)
        else:
            headers.append((k, v))
    for h in getattr(args, "header", None) or []:
        if ":" not in h:
            raise SystemExit(f"invalid header (expected 'Name: Value'): {h}")
        k, v = h.split(":", 1)
        k, v = k.strip(), v.strip()
        if k.lower() == "cookie":
            base_cookie = merge_cookie_strings(base_cookie, v)
            continue
        # Replace existing header with same name (case-insensitive).
        headers = [(hk, hv) for hk, hv in headers if hk.lower() != k.lower()]
        headers.append((k, v))
    method = (getattr(args, "method", None) or raw_method or "GET").upper()
    data = getattr(args, "data", None) if getattr(args, "data", None) is not None else raw_data
    tmpl = RequestTemplate(url=url, method=method, headers=headers, data=data, keyword="FUZZ")
    locations = []
    if "FUZZ" in tmpl.url:
        locations.append("url")
    if any("FUZZ" in v for _, v in tmpl.headers):
        locations.append("header")
    if tmpl.data and "FUZZ" in tmpl.data:
        locations.append("body")
    if not locations and require_keyword:
        raise SystemExit(
            "FUZZ keyword not found in target URL, headers, or body. "
            "Example: -u 'https://target/search?q=FUZZ'"
        )
    return tmpl, base_cookie


# ---------------------------------------------------------------------------
# HTTP request helpers
# ---------------------------------------------------------------------------
def effective_headers(
    tmpl: RequestTemplate, identity: Optional[Identity], base_cookie: str
) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    index: Dict[str, int] = {}

    def set_h(name: str, value: str) -> None:
        lname = name.lower()
        if lname in index:
            out[index[lname]] = (out[index[lname]][0], value)
        else:
            index[lname] = len(out)
            out.append((name, value))

    for k, v in tmpl.headers:
        set_h(k, v)
    if identity:
        for k, v in identity.headers.items():
            set_h(k, v)
    cookie = merge_cookie_header(base_cookie, identity)
    if cookie:
        set_h("Cookie", cookie)
    return out


def perform_request(
    tmpl: RequestTemplate,
    identity: Optional[Identity],
    base_cookie: str,
    payload: str,
    timeout: int = 10,
    verify_tls: bool = True,
    result_url: Optional[str] = None,
) -> Dict[str, Any]:
    keyword = tmpl.keyword
    url = result_url if result_url else tmpl.url.replace(keyword, payload)
    headers = {
        k: v.replace(keyword, payload)
        for k, v in effective_headers(tmpl, identity, base_cookie)
    }
    data = tmpl.data.replace(keyword, payload) if tmpl.data is not None else None
    try:
        resp = zipia_egress.request(
            tmpl.method,
            url,
            headers=headers,
            data=data,
            timeout=timeout,
            allow_redirects=False,
            verify=verify_tls,
        )
    except requests.RequestException as exc:
        return {
            "status": 0,
            "length": 0,
            "words": 0,
            "lines": 0,
            "content_type": "",
            "location": "",
            "headers": {},
            "body": "",
            "error": str(exc)[:300],
        }
    content = resp.content or b""
    body = resp.text if resp.text is not None else content.decode("utf-8", "replace")
    return {
        "status": resp.status_code,
        "length": len(content),
        "words": len(content.split()),
        "lines": content.count(b"\n") + (0 if content.endswith(b"\n") or not content else 1),
        "content_type": resp.headers.get("content-type", ""),
        "location": resp.headers.get("location", ""),
        "headers": {k.lower(): v for k, v in resp.headers.items()},
        "body": body,
        "error": "",
    }


def fetch_url_with_identity(
    url: str,
    identity: Optional[Identity],
    base_cookie: str,
    timeout: int = 10,
    verify_tls: bool = True,
    method: str = "GET",
    data: Optional[str] = None,
) -> Dict[str, Any]:
    headers: Dict[str, str] = {}
    if identity:
        headers.update(identity.headers)
    cookie = merge_cookie_header(base_cookie, identity)
    if cookie:
        headers["Cookie"] = cookie
    try:
        resp = zipia_egress.request(
            method,
            url,
            headers=headers,
            data=data,
            timeout=timeout,
            allow_redirects=False,
            verify=verify_tls,
        )
    except requests.RequestException as exc:
        return {"status": 0, "length": 0, "body": "", "error": str(exc)[:300], "headers": {}, "location": ""}
    body = resp.text if resp.text is not None else (resp.content or b"").decode("utf-8", "replace")
    return {
        "status": resp.status_code,
        "length": len(resp.content or b""),
        "body": body,
        "error": "",
        "headers": {k.lower(): v for k, v in resp.headers.items()},
        "location": resp.headers.get("location", ""),
    }


# ---------------------------------------------------------------------------
# Response normalization / canaries / false-positive guards
# ---------------------------------------------------------------------------
VOLATILE_VALUE_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b|"
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b|"
    r"\b[0-9a-f]{24,}\b",
    re.I,
)


def _replace_payload_tokens(text: str, payloads: Iterable[str]) -> str:
    variants: List[str] = []
    for p in payloads:
        if not p:
            continue
        variants.append(p)
        u = unquote(p)
        if u != p:
            variants.append(u)
        u2 = unquote_plus(u)
        if u2 not in variants:
            variants.append(u2)
    for v in sorted(set(variants), key=len, reverse=True):
        if len(v) >= 2:
            text = text.replace(v, "«P»")
    return text


def _clean_json(obj: Any) -> Any:
    if isinstance(obj, dict):
        out = {}
        for k, v in sorted(obj.items()):
            if str(k).lower() in VOLATILE_KEYS:
                continue
            out[k] = _clean_json(v)
        return out
    if isinstance(obj, list):
        return [_clean_json(v) for v in obj]
    if isinstance(obj, str):
        s = VOLATILE_VALUE_RE.sub("«V»", obj)
        s = re.sub(r"\s+", " ", s).strip()
        return s
    return obj


def canonicalize_body(body: str, payloads: Optional[Iterable[str]] = None) -> str:
    """Normalize volatile noise and echoed payloads before comparing responses."""
    if not body:
        return ""
    tokens = list(payloads or []) + ["__zipia_baseline__"]
    text = _replace_payload_tokens(body, tokens)
    stripped = text.lstrip()
    if stripped[:1] in ("{", "["):
        try:
            parsed = json.loads(text)
            return json.dumps(_clean_json(parsed), sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        except Exception:
            pass
    text = VOLATILE_VALUE_RE.sub("«V»", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text


def body_hash(norm_body: str) -> str:
    return hashlib.sha1(norm_body.encode("utf-8", "replace")).hexdigest()


def _json_shape(obj: Any, depth: int = 0) -> Any:
    """Small structural fingerprint for JSON values (ignores data values)."""
    if depth > 3:
        return "..."
    if isinstance(obj, dict):
        return {str(k): _json_shape(v, depth + 1) for k, v in sorted(obj.items())[:24]}
    if isinstance(obj, list):
        return {"list": _json_shape(obj[0], depth + 1) if obj else "empty"}
    return type(obj).__name__


def response_shape_signature(body: str, content_type: str = "") -> str:
    """Coarse response shape used to collapse repetitive soft-diff hits.

    JSON responses that share the same schema/type signature (for example a
    search endpoint returning matching products for different benign query
    strings) should not each consume an LLM analysis slot. Non-JSON responses
    return an empty signature so they keep their full-body hash behaviour.
    """
    ct = (content_type or "").lower()
    stripped = (body or "").lstrip()
    if "json" not in ct and not stripped.startswith(("{", "[")):
        return ""
    try:
        parsed = json.loads(body)
    except Exception:
        return ""
    shape = _json_shape(parsed)
    try:
        return "json:" + json.dumps(shape, sort_keys=True, ensure_ascii=False, separators=(",", ":"))[:400]
    except Exception:
        return "json"


STYLE_SCRIPT_RE = re.compile(r"<(style|script|noscript)\b[^>]*>.*?</\1\s*>", re.I | re.S)
TAG_RE = re.compile(r"<[^>]+>")


def redact_sensitive_text(text: Any) -> Any:
    """Redact private key blocks and secret assignments while preserving key markers."""
    if not isinstance(text, str) or not text:
        return text
    out = PRIVATE_KEY_BLOCK_RE.sub(
        lambda m: f"{m.group(1)} [REDACTED PRIVATE KEY MATERIAL]", text
    )
    out = CREDENTIAL_JSON_REDACT_RE.sub(
        lambda m: f'{m.group(1)}***{m.group(3)}', out
    )
    out = CREDENTIAL_ENV_REDACT_RE.sub(
        lambda m: f"{m.group('key')}{m.group('sep')}{m.group('quote')}***{m.group('quote')}",
        out,
    )
    return out


def clean_body_snippet(body: str, limit: int = 300) -> str:
    """Turn HTML error pages into readable snippets (no CSS/JS junk), keep JSON compact."""
    if not body:
        return ""
    body = str(redact_sensitive_text(body))
    text = STYLE_SCRIPT_RE.sub(" ", body)
    if "<" in text and ">" in text and not text.lstrip().startswith(("{", "[")):
        text = TAG_RE.sub(" ", text)
        text = html_lib.unescape(text)
    text = str(redact_sensitive_text(text))
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit]


def redacted_snippet_around(body: str, marker: str, limit: int = 240) -> str:
    """Return a redacted snippet around a marker, never dumping raw secret bytes."""
    if not body:
        return ""
    cleaned = clean_body_snippet(body, max(limit * 4, 800))
    if marker:
        idx = cleaned.lower().find(marker.lower())
        if idx >= 0:
            start = max(0, idx - 80)
            return cleaned[start:start + limit].strip()
    return cleaned[:limit]


def detect_directory_listing_marker(body: str) -> Optional[str]:
    """Detect an HTML directory index/listing page structurally.

    Handles common server-rendered indexes ("Index of /path", "listing
    directory /path") using title/heading + parent link + directory links
    rather than requiring one vendor-specific literal string.
    """
    if not body:
        return None
    low = body.lower()
    title_m = re.search(
        r"<title[^>]*>\s*((?:index of|listing directory|directory listing|directory index)\s*[^<]*)</title>",
        body,
        re.I,
    )
    h1_m = re.search(
        r"<h[12][^>]*>\s*((?:index of|listing directory|directory listing|directory index)\s*[^<]*)</h[12]>",
        body,
        re.I,
    )
    dir_links = re.findall(r'<a\s+[^>]*href\s*=\s*["\']([^"\']+/)["\']', low)
    has_parent = bool(
        re.search(r'href\s*=\s*["\'](?:\.\./|\.\.|[^"\']*/\.\./|/)["\']|parent directory|\[to parent directory\]|~ /', low)
    )
    listing_markers = bool(re.search(r"<(?:pre|hr|table|ul)\b", low))
    spa_shell = bool(
        re.search(r"<div[^>]+id\s*=\s*[\"'](?:root|app)[\"']|__next_data__|ng-app", low)
    )
    if spa_shell and not (has_parent and listing_markers and dir_links):
        return None
    if title_m or h1_m:
        if "index of" in low or dir_links or has_parent or listing_markers:
            return (title_m or h1_m).group(1).strip()[:120]
    if has_parent and len(dir_links) >= 2 and listing_markers:
        return "Directory listing"
    return None


def extract_signal_markers(body: str) -> Dict[str, str]:
    """Extract marker-only labels for deterministic content signals (no secret values)."""
    markers: Dict[str, str] = {}
    if not body:
        return markers
    dir_marker = detect_directory_listing_marker(body)
    if dir_marker:
        markers["directory_listing_detected"] = dir_marker
    flag_m = FLAG_RE.search(body)
    if flag_m:
        markers["flag_exposure"] = flag_m.group(0)[:200]
    key_m = PRIVATE_KEY_MARKER_RE.search(body)
    if key_m:
        markers["private_key_material"] = key_m.group(0)[:120]
    cred_marker = ""
    for m in CREDENTIAL_JSON_RE.finditer(body):
        val = m.group("val")
        if CREDENTIAL_PLACEHOLDER_RE.match(val.strip()):
            continue
        cred_marker = f'"{m.group("key")}":'
        break
    if not cred_marker:
        for m in CREDENTIAL_ENV_RE.finditer(body):
            val = m.group("val")
            if CREDENTIAL_PLACEHOLDER_RE.match(val.strip()):
                continue
            cred_marker = f"{m.group('key')}{m.group('sep')}"
            break
    if cred_marker:
        markers["sensitive_credential_material"] = cred_marker
    return markers


def _brief_json_error(obj: Any) -> str:
    if isinstance(obj, dict):
        for key in ("message", "detail", "error", "reason"):
            if key in obj:
                val = obj[key]
                if isinstance(val, str) and val.strip():
                    return val.strip()
                if isinstance(val, (dict, list)):
                    nested = _brief_json_error(val)
                    if nested:
                        return nested
    elif isinstance(obj, list):
        for item in obj[:3]:
            nested = _brief_json_error(item)
            if nested:
                return nested
    return ""


def sanitize_error_message(message: Any, limit: int = 400) -> str:
    """Cap and redact report error entries; strip raw provider NDJSON/verbose noise."""
    text = str(message if message is not None else "")
    if not text:
        return ""
    try:
        parsed = json.loads(text.strip())
        if isinstance(parsed, dict):
            brief = _brief_json_error(parsed)
            if brief:
                text = brief
    except Exception:
        pass
    cleaned_lines: List[str] = []
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith(("{", "[")):
            try:
                json.loads(s)
                if any(
                    tok in s
                    for tok in ('"type"', '"role"', '"choices"', '"delta"', '"usage"', '"content"')
                ):
                    continue
            except Exception:
                if s.startswith("{"):
                    continue
        m_json = re.search(r"\{.*\}", s)
        if m_json:
            try:
                obj = json.loads(m_json.group(0))
                brief = _brief_json_error(obj)
                replacement = f" {brief} " if brief else " "
                s = (s[: m_json.start()] + replacement + s[m_json.end():]).strip()
            except Exception:
                pass
        s = re.sub(
            r'\{\s*"(?:type|role|choices|delta|usage|content)"\s*:.*',
            " ",
            s,
        )
        if s.strip():
            cleaned_lines.append(s.strip())
    out = " | ".join(cleaned_lines) if cleaned_lines else text
    out = redact_secret_values(out)
    out = re.sub(
        r"(?i)(authorization|proxy-authorization)\s*[:=]\s*(?:(?:bearer|basic)\s+)?\S+",
        r"\1: ***",
        out,
    )
    out = re.sub(
        r"(?i)(set-cookie|cookie)\s*[:=]\s*.*?(?=\s+\|\s+|$)",
        r"\1: ***",
        out,
    )
    out = re.sub(
        r"(?i)\b(password2?|passwd|pass|secret|client_secret|api[_-]?key|access_token|refresh_token|token)\b(\s*[:=]\s*)([^\s,;]+)",
        r"\1\2***",
        out,
    )
    out = re.sub(r"\s+", " ", out).strip()
    if len(out) > limit:
        out = out[: max(1, limit - 1)].rstrip() + "…"
    return out


def response_is_denied(status: int, body: str) -> bool:
    if status in (401, 403, 404, 405, 410):
        return True
    if status == 0 or status >= 500:
        return True
    return bool(DENIAL_RE.search(body or ""))


def token_jaccard(a: str, b: str) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    if a == b:
        return 1.0
    ta = set(re.findall(r"[a-zA-Z0-9_.:-]+", a.lower()))
    tb = set(re.findall(r"[a-zA-Z0-9_.:-]+", b.lower()))
    if not ta or not tb:
        return 0.0
    return len(ta & tb) / len(ta | tb)


def probe_baseline(
    tmpl: RequestTemplate,
    identity: Optional[Identity],
    base_cookie: str,
    timeout: int,
    verify_tls: bool,
) -> Dict[str, Any]:
    baseline_payload = "__zipia_baseline__"
    # A bare-body template (data == FUZZ) needs a syntactically valid baseline
    # body, otherwise the baseline is an invalid JSON/form request and every
    # benign payload looks like a status/shape change.
    if tmpl.data is not None and str(tmpl.data).strip() == str(tmpl.keyword):
        ctype = ""
        for hk, hv in tmpl.headers:
            if hk.lower() == "content-type":
                ctype = str(hv).lower()
        if "json" in ctype:
            baseline_payload = "{}"
        elif "x-www-form-urlencoded" in ctype:
            baseline_payload = "q=test"
        else:
            baseline_payload = "zipia-baseline"
    t_probe = time.perf_counter()
    res = perform_request(
        tmpl,
        identity,
        base_cookie,
        baseline_payload,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    probe_ms = round((time.perf_counter() - t_probe) * 1000.0, 2)
    norm = canonicalize_body(res["body"], [baseline_payload])
    headers = res.get("headers") or {}
    observations: List[str] = []
    if headers:
        if "x-content-type-options" not in headers:
            observations.append("missing X-Content-Type-Options header")
        if "x-frame-options" not in headers:
            observations.append("missing X-Frame-Options header")
        if "content-security-policy" not in headers:
            observations.append("missing Content-Security-Policy header")
        if tmpl.url.startswith("https://") and "strict-transport-security" not in headers:
            observations.append("missing Strict-Transport-Security header")
        server = headers.get("server", "")
        if any(ch.isdigit() for ch in server) or "x-powered-by" in headers:
            observations.append(f"technology/version disclosure via headers ({server or 'X-Powered-By'})")
        set_cookie = headers.get("set-cookie", "")
        if set_cookie:
            low_sc = set_cookie.lower()
            missing = [flag for flag, token in (("HttpOnly", "httponly"), ("Secure", "secure"), ("SameSite", "samesite")) if token not in low_sc]
            if missing:
                observations.append("session cookie missing flags: " + ", ".join(missing))
    return {
        "status": res["status"],
        "length": res["length"],
        "words": res["words"],
        "lines": res["lines"],
        "content_type": res["content_type"],
        "location": res["location"],
        "snippet": clean_body_snippet(res["body"], 240),
        "norm_body": norm,
        "norm_hash": body_hash(norm),
        "shape_signature": response_shape_signature(res["body"], res["content_type"]),
        "duration_ms": probe_ms,
        "_raw_headers": headers,
        "_raw_body": str(res.get("body") or "")[:200000],
        "headers_selected": {
            k: headers.get(k)
            for k in ("server", "x-powered-by", "content-type", "cache-control", "x-content-type-options", "x-frame-options", "content-security-policy")
            if k in headers
        },
        "observations": observations,
        "_baseline_payload": baseline_payload,
        "error": res.get("error", ""),
    }


def _decoded_variants(payload: str) -> str:
    cur = payload
    for _ in range(2):
        cur = unquote_plus(unquote(cur))
    return cur


def canary_signals(
    payload: str,
    body: str,
    headers: Optional[Dict[str, str]] = None,
    location: str = "",
    target_url: str = "",
) -> List[str]:
    if not body and not location and not headers:
        return []
    signals: List[str] = []
    decoded = _decoded_variants(payload)
    decoded_low = decoded.lower()
    low_body = (body or "").lower()
    # Arithmetic/template evaluation canaries: the expected product must be computed
    # from arithmetic in the payload, must not already appear literally in the
    # payload (raw or decoded), and must be observable beyond payload reflection.
    for m in re.finditer(r"(\d+)\s*\*\s*'?(\d+)'?", decoded):
        try:
            product = str(int(m.group(1)) * int(m.group(2)))
        except Exception:
            continue
        if len(product) < 2 or product in decoded or product in payload:
            continue
        body_wo_reflection = body or ""
        for form in (decoded, payload, quote(decoded), quote(payload), quote(decoded, safe="")):
            if form:
                body_wo_reflection = body_wo_reflection.replace(form, "")
        if re.search(rf"(?<!\d){re.escape(product)}(?!\d)", body_wo_reflection):
            signals.append(f"possible_template_math_eval_{product}")
            break
    # Traversal / local file read.
    if any(m in (body or "") for m in LFI_MARKERS) and any(
        t in decoded_low for t in ("..", "/etc/passwd", "etc/passwd", "/proc/self", "win.ini")
    ):
        signals.append("possible_lfi_file_content")
    # SQL errors.
    m = SQL_ERROR_RE.search(body or "")
    if m:
        signals.append(f"sql_error_signature:{m.group(0)[:60]}")
    # Command execution.
    if RCE_RE.search(body or "") and any(t in decoded for t in ("id", "whoami", ";", "|", "$(", "`")):
        signals.append("possible_command_injection_uid")
    # Unescaped HTML/JS reflection: require the payload itself (or a dangerous
    # marker plus distinctive payload context) raw in the body, not just any
    # benign page <script> tag.
    xss_markers = ("<script", "onerror=", "onload=", "<svg", "javascript:", '"><img', "'><img")
    if any(marker in decoded_low for marker in xss_markers):
        raw_reflected = bool(decoded.strip()) and decoded.strip().lower() in low_body
        if not raw_reflected:
            for marker in xss_markers:
                idx = decoded_low.find(marker)
                if idx < 0 or marker not in low_body:
                    continue
                snippet = decoded_low[max(0, idx - 4): idx + len(marker) + 16]
                if len(snippet) >= len(marker) + 4 and snippet in low_body:
                    raw_reflected = True
                    break
        if raw_reflected:
            signals.append("possible_unescaped_xss_reflection")
    # SSRF metadata indicators.
    if any(t in decoded_low for t in ("169.254.169.254", "metadata", "127.0.0.1", "localhost", "localtest.me")) and any(
        m.lower() in low_body for m in META_MARKERS
    ):
        signals.append("possible_ssrf_metadata_response")
    # Open redirect / CRLF response header effects.
    loc = location or ""
    if loc and any(t in loc for t in ("http://", "https://", "//")) and (
        payload in loc or unquote(payload) in loc
    ):
        signals.append("possible_open_redirect_location")
    if headers:
        if headers.get("x-zipia-canary") or headers.get("x-zipia-injected"):
            signals.append("possible_crlf_header_injection")
    # High-precision deterministic content signals.
    if detect_directory_listing_marker(body):
        signals.append("directory_listing_detected")
    if body and FLAG_RE.search(body):
        signals.append("flag_exposure")
    if body and PRIVATE_KEY_MARKER_RE.search(body):
        signals.append("private_key_material")
    if body:
        for m in CREDENTIAL_JSON_RE.finditer(body):
            if not CREDENTIAL_PLACEHOLDER_RE.match(m.group("val").strip()):
                signals.append("sensitive_credential_material")
                break
        else:
            for m in CREDENTIAL_ENV_RE.finditer(body):
                if not CREDENTIAL_PLACEHOLDER_RE.match(m.group("val").strip()):
                    signals.append("sensitive_credential_material")
                    break
    return signals


def ffuf_result_score(entry: Dict[str, Any], baseline: Dict[str, Any]) -> float:
    if entry.get("baseline_like") and not entry.get("signals"):
        return 0.0
    score = 0.0
    if entry["status"] != baseline.get("status"):
        score += 40
    base_len = baseline.get("length", 0) or 0
    delta = entry["length"] - base_len
    if delta != 0:
        # Log-scaled so a large data disclosure outranks a small benign subset diff
        # without letting one huge response dominate signal-bearing hits.
        score += min(60.0, 10.0 * math.log10(1 + abs(delta)))
    if entry.get("signals"):
        score += 80 * len(entry["signals"])
    if entry.get("reflected") and not entry.get("signals"):
        score += 10
    return score


# ---------------------------------------------------------------------------
# ffuf execution (fast bash-builtin input provider + concurrent enrichment)
# ---------------------------------------------------------------------------
def provider_script_path() -> str:
    """Return a runnable path to zipia_input.py (also works from the single-file zipapp)."""
    if os.path.exists(PROVIDER_PATH):
        return PROVIDER_PATH
    try:
        import zipfile
        zip_path = os.path.abspath(sys.argv[0])
        with zipfile.ZipFile(zip_path) as zf:
            data = zf.read("zipia_input.py")
        cache_dir = os.path.expanduser("~/.cache/zipia")
        os.makedirs(cache_dir, exist_ok=True)
        out = os.path.join(cache_dir, "zipia_input.py")
        if not os.path.exists(out) or open(out, "rb").read() != data:
            with open(out, "wb") as fh:
                fh.write(data)
        return out
    except Exception:
        return PROVIDER_PATH


def build_ffuf_cmd(
    args: argparse.Namespace,
    tmpl: RequestTemplate,
    headers: List[Tuple[str, str]],
    plan_path: str,
    plan_len: int,
    payload_dir: Optional[str] = None,
) -> List[str]:
    provider = getattr(args, "input_provider", "fast")
    if provider == "python" or not payload_dir:
        input_cmd = (
            f"{shlex.quote(sys.executable)} {shlex.quote(provider_script_path())} "
            f"--plan {shlex.quote(plan_path)} --num $FFUF_NUM"
        )
    else:
        # Pure shell builtins + one file read: no Python process per payload.
        input_cmd = f"IFS= read -r p < {shlex.quote(payload_dir)}/$FFUF_NUM; printf %s \"$p\""
    cmd = [
        "ffuf",
        "-u",
        tmpl.url,
        "-X",
        tmpl.method,
        "-input-cmd",
        input_cmd,
        "-input-num",
        str(plan_len),
        "-input-shell",
        "/bin/sh",
        "-json",
        "-s",
        "-noninteractive",
        "-mc",
        "all",
        "-t",
        str(args.threads),
        "-timeout",
        str(args.timeout),
    ]
    rate = int(args.rate or 0)
    try:
        prof = zipia_egress.current_profile()
        if prof.rps > 0:
            cap = max(1, int(round(prof.rps)))
            rate = min(rate, cap) if rate > 0 else cap
    except Exception:
        pass
    if rate > 0:
        cmd += ["-rate", str(rate)]
    for k, v in headers:
        cmd += ["-H", f"{k}: {v}"]
    if tmpl.data is not None:
        cmd += ["-d", tmpl.data]
    if args.insecure:
        cmd += ["-k"]
    if args.ffuf_arg:
        cmd += list(args.ffuf_arg)
    return cmd


def redact_cmd(cmd: List[str]) -> List[str]:
    out: List[str] = []
    sensitive_header_bits = ("authorization", "cookie", "api-key", "token", "secret", "session")
    i = 0
    while i < len(cmd):
        tok = cmd[i]
        if tok == "-H" and i + 1 < len(cmd):
            h = cmd[i + 1]
            if ":" in h:
                name, _ = h.split(":", 1)
                lname = name.strip().lower()
                if lname in ("proxy-authorization",) or any(bit in lname for bit in sensitive_header_bits):
                    h = f"{name}: ***"
            out += ["-H", h]
            i += 2
            continue
        out.append(tok)
        i += 1
    return out


def decode_ffuf_payload(event: Dict[str, Any], keyword: str = "FUZZ") -> str:
    inp = event.get("input") or {}
    val = inp.get(keyword)
    if val is None:
        for k, v in inp.items():
            if k != "FFUFHASH":
                val = v
                break
    if val is None:
        return ""
    try:
        return base64.b64decode(val).decode("utf-8", "replace")
    except Exception:
        return str(val)


def parse_ffuf_stdout(stdout: str, payloads: List[Dict[str, str]]) -> List[Dict[str, Any]]:
    by_payload = {p["payload"]: p for p in payloads}
    results: List[Dict[str, Any]] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except Exception:
            continue
        if "status" not in ev:
            continue
        payload = decode_ffuf_payload(ev)
        meta = by_payload.get(payload)
        if meta is None:
            pos = ev.get("position")
            if isinstance(pos, int) and 1 <= pos <= len(payloads):
                meta = payloads[pos - 1]
                payload = meta["payload"]
            else:
                meta = {"payload": payload, "category": "unknown", "technique": "", "rationale": ""}
        results.append(
            {
                "payload": payload,
                "meta": meta,
                "position": ev.get("position"),
                "status": int(ev.get("status") or 0),
                "length": int(ev.get("length") or 0),
                "words": int(ev.get("words") or 0),
                "lines": int(ev.get("lines") or 0),
                "content_type": ev.get("content-type") or ev.get("content_type") or "",
                "location": ev.get("redirectlocation") or "",
                "duration": ev.get("duration") or 0,
                "url": ev.get("url") or "",
            }
        )
    return results


def _ensure_subdir(out_dir: str, name: str) -> str:
    path = os.path.join(out_dir, name)
    os.makedirs(path, mode=0o700, exist_ok=True)
    return path


def _v7_init_state_store(output_dir: str, *, legacy_root: Optional[str] = None) -> tuple:
    """Create the shared ZIPIA v7 persistent state store and backfill legacy files."""
    state_dir = os.environ.get("ZIPIA_V7_STATE_DIR") or os.path.join(output_dir, "state")
    store = zipia_state.StateStore(state_dir)
    migration: Dict[str, Any] = {}
    try:
        store.ensure_dir()
        migration = store.migrate(legacy_root=legacy_root or output_dir)
    except Exception:
        migration = {}
    return store, migration


def _v7_state_snapshot(store: Any, **extra: Any) -> Dict[str, Any]:
    """Small serializable summary of the shared state layer for reports."""
    out: Dict[str, Any] = {"state_dir": getattr(store, "state_dir", ""), **extra}
    try:
        out["artifacts"] = {
            name: {
                "path": store.artifact_path(name),
                "exists": bool(store.exists(name)),
            }
            for name in zipia_state.ARTIFACTS
        }
        tasks = store.task_state() if store.exists("task_state") else {}
        out["tasks"] = {
            "total": len(tasks.get("tasks") or {}),
            "interrupted": len(tasks.get("interrupted") or []),
            "recovered": len(tasks.get("recovered") or []),
        }
    except Exception:
        pass
    return out


def run_ffuf_once(
    args: argparse.Namespace,
    tmpl: RequestTemplate,
    identity: Optional[Identity],
    base_cookie: str,
    out_dir: str,
    label: str,
    payloads: List[Dict[str, str]],
) -> Tuple[List[Dict[str, Any]], float]:
    plans_dir = _ensure_subdir(out_dir, "plans")
    raw_dir = _ensure_subdir(out_dir, "raw")
    plan_path = os.path.join(plans_dir, f"plan_{label}.json")
    with open(plan_path, "w", encoding="utf-8") as fh:
        json.dump(payloads, fh, ensure_ascii=False, indent=2)
    payload_dir = os.path.join(plans_dir, f"payloads_{label}")
    os.makedirs(payload_dir, mode=0o700, exist_ok=True)
    for idx, item in enumerate(payloads):
        with open(os.path.join(payload_dir, str(idx)), "wb") as fh:
            fh.write(item["payload"].encode("utf-8", "replace"))
    headers = effective_headers(tmpl, identity, base_cookie)
    cmd = build_ffuf_cmd(args, tmpl, headers, plan_path, len(payloads), payload_dir=payload_dir)
    with open(os.path.join(raw_dir, f"ffuf_command_{label}.json"), "w", encoding="utf-8") as fh:
        json.dump(redact_cmd(cmd), fh, indent=2)
    if args.verbose:
        print(f"[ffuf] running {len(payloads)} AI payloads ({label})", file=sys.stderr)
    started = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=max(180, len(payloads) * max(args.timeout, 2) + 120),
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"ffuf timed out on {label}")
    elapsed = time.monotonic() - started
    with open(os.path.join(raw_dir, f"ffuf_stdout_{label}.jsonl"), "w", encoding="utf-8") as fh:
        fh.write(proc.stdout)
    with open(os.path.join(raw_dir, f"ffuf_stderr_{label}.log"), "w", encoding="utf-8") as fh:
        fh.write(proc.stderr)
    results = parse_ffuf_stdout(proc.stdout, payloads)
    if not results and proc.returncode != 0:
        raise RuntimeError(
            f"ffuf failed on {label} (rc={proc.returncode}): {proc.stderr[-500:] or proc.stdout[-500:]}"
        )
    return results, elapsed


# ---------------------------------------------------------------------------
# SSRF OAST testing via interactsh-client
# ---------------------------------------------------------------------------
OAST_HOST_RE = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
    re.I,
)
OAST_STATUS_LEGEND = {
    "completed": "client registered, OAST probes sent and at least one callback matched a probe nonce",
    "no_callbacks": "client registered and OAST probes sent, but no callback matched a probe nonce within timeout (not confirmed)",
    "unavailable": "interactsh-client binary was not found; SSRF OAST testing did not run",
    "failed": "client startup/registration, token resolution, or ffuf probe execution failed; no SSRF finding claimed",
    "skipped": "OAST phase skipped (e.g. --dry-run or unreachable target baseline)",
}
OAST_SELF_PROTOCOLS = {"self", "register", "registration", "heartbeat", "update", "log"}


def redact_oast_text(text: Any, secrets_values: Optional[Iterable[str]] = None) -> Any:
    """Redact OAST tokens/secrets and token-bearing CLI args from arbitrary text."""
    if not isinstance(text, str):
        return text
    secs = [str(s) for s in (secrets_values or []) if s]
    out = redact_secret_values(text, secs)
    for sec in secs:
        out = out.replace(sec, "***")
    out = re.sub(r"(?i)((?:-t|--token|-token|--oast-token|--interactsh-token)\s+)(\S+)", r"\1***", out)
    out = re.sub(
        r"(?i)((?:[\"']?(?:token|api[_-]?key|auth[_-]?token)[\"']?\s*[:=]\s*[\"']?))[^\s,;\"'}]+",
        r"\1***",
        out,
    )
    return out


def _oast_extract_domain(payload_path: str) -> Optional[str]:
    """Read the registered interactsh payload/domain from payload.txt."""
    try:
        with open(payload_path, "r", encoding="utf-8", errors="replace") as fh:
            content = fh.read()
    except OSError:
        return None
    for raw_line in content.splitlines():
        line = raw_line.strip().strip("\"'")
        if not line or line.startswith(("{", "[")):
            continue
        candidate = line
        if "://" in candidate:
            try:
                parsed = urlparse(candidate)
                candidate = parsed.hostname or ""
            except Exception:
                continue
        else:
            candidate = candidate.split("/", 1)[0]
            if "@" in candidate:
                candidate = candidate.rsplit("@", 1)[1]
            if candidate.count(":") == 1:
                candidate = candidate.split(":", 1)[0]
        candidate = candidate.strip().strip("[]()").strip(".").lower()
        if candidate.startswith("*."):
            candidate = candidate[2:]
        if OAST_HOST_RE.match(candidate):
            return candidate
    return None


def _read_oast_interactions(path: str) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    obj = json.loads(line)
                except Exception:
                    continue
                if isinstance(obj, dict):
                    records.append(obj)
    except OSError:
        pass
    return records


def correlate_oast_interactions(
    interactions: Iterable[Any],
    probes: Iterable[Dict[str, Any]],
    secrets_values: Optional[Iterable[str]] = None,
) -> List[Dict[str, Any]]:
    """Correlate interactsh interactions to probes strictly by unique nonce.

    Returns deterministic matched-interaction entries, deduped by
    (nonce, protocol, unique-id/full-id). Non-matching and self interactions are
    ignored. Raw snippets are redacted and truncated.
    """
    probe_list: List[Tuple[str, str]] = []
    for probe in probes or []:
        if not isinstance(probe, dict):
            continue
        nonce = str(probe.get("nonce") or "").strip().lower()
        if not nonce:
            continue
        probe_list.append((nonce, str(probe.get("payload") or "")))
    if not probe_list:
        return []

    matched: List[Dict[str, Any]] = []
    seen: set = set()
    secs = [str(s) for s in (secrets_values or []) if s]
    for raw_rec in interactions or []:
        rec: Any = raw_rec
        if isinstance(rec, str):
            try:
                rec = json.loads(rec)
            except Exception:
                continue
        if not isinstance(rec, dict):
            continue
        try:
            blob = json.dumps(rec, ensure_ascii=False, sort_keys=True, default=str)
        except Exception:
            blob = str(rec)
        blob_low = blob.lower()
        matched_nonce = None
        matched_payload = ""
        for nonce, payload in probe_list:
            if nonce in blob_low:
                matched_nonce = nonce
                matched_payload = payload
                break
        if not matched_nonce:
            continue
        protocol_raw = (
            rec.get("protocol")
            or rec.get("type")
            or rec.get("interaction-type")
            or rec.get("interaction_type")
            or ""
        )
        protocol = str(protocol_raw).strip().lower()
        itype = str(rec.get("interaction-type") or rec.get("interaction_type") or "").strip().lower()
        if rec.get("self") is True or protocol in OAST_SELF_PROTOCOLS or itype in OAST_SELF_PROTOCOLS:
            continue
        interaction_keys = (
            "raw-request",
            "raw-response",
            "raw_request",
            "raw_response",
            "unique-id",
            "full-id",
            "unique_id",
            "full_id",
            "remote-address",
            "remote_address",
        )
        if not protocol and not any(rec.get(k) for k in interaction_keys):
            continue
        unique_id = str(
            rec.get("unique-id") or rec.get("unique_id") or rec.get("uniqueId") or rec.get("id") or ""
        ).strip()
        full_id = str(rec.get("full-id") or rec.get("full_id") or rec.get("fullId") or "").strip()
        dedupe_id = unique_id or full_id or hashlib.sha256(blob.encode("utf-8", "replace")).hexdigest()[:16]
        key = (matched_nonce, protocol or "unknown", dedupe_id)
        if key in seen:
            continue
        seen.add(key)
        remote_address = str(
            rec.get("remote-address")
            or rec.get("remote_address")
            or rec.get("remoteAddress")
            or ""
        )
        timestamp = str(rec.get("timestamp") or rec.get("time") or rec.get("created_at") or "")
        raw_parts: List[str] = []
        for k in (
            "raw-request",
            "raw_request",
            "raw-response",
            "raw_response",
        ):
            val = rec.get(k)
            if val:
                raw_parts.append(str(val))
        if raw_parts:
            raw_snippet = "\n".join(raw_parts)
        else:
            raw_snippet = json.dumps(rec, ensure_ascii=False, sort_keys=True, default=str)
        raw_snippet = str(redact_oast_text(raw_snippet, secs))[:600]
        matched.append(
            {
                "nonce": matched_nonce,
                "probe_payload": str(redact_oast_text(matched_payload, secs))[:500],
                "protocol": protocol or "unknown",
                "remote_address": str(redact_oast_text(remote_address, secs))[:200],
                "timestamp": str(redact_oast_text(timestamp, secs))[:120],
                "unique_id": str(redact_oast_text(unique_id, secs))[:200],
                "full_id": str(redact_oast_text(full_id, secs))[:300],
                "raw_snippet": raw_snippet,
            }
        )
    return matched


def build_oast_ssrf_finding(
    matched: Dict[str, Any],
    target: str,
    identity_name: Optional[str] = None,
) -> Dict[str, Any]:
    protocol = str(matched.get("protocol") or "unknown").strip().lower()
    proto_disp = protocol.upper()
    nonce = str(matched.get("nonce") or "")
    snippet = str(matched.get("raw_snippet") or "")[:300].replace("\n", " ")
    evidence = (
        f"interactsh OAST callback confirmed correlation by nonce={nonce}: "
        f"protocol={protocol} remote_address={matched.get('remote_address') or '-'} "
        f"timestamp={matched.get('timestamp') or '-'} "
        f"unique_id={matched.get('unique_id') or '-'} full_id={matched.get('full_id') or '-'} "
        f"raw={snippet}"
    )
    return {
        "title": f"SSRF confirmed via interactsh OAST callback ({proto_disp}) on {target}",
        "severity": "high",
        "confidence": 0.97,
        "category": "ssrf",
        "payload": str(matched.get("probe_payload") or ""),
        "identity": str(identity_name or ""),
        "evidence": evidence[:1000],
        "recommendation": (
            "Treat all user-controlled URLs/hosts as untrusted: enforce an allowlist of approved "
            "outbound destinations, block link-local/loopback/cloud-metadata ranges, disable "
            "unnecessary URL schemes/redirects, and re-validate after redirects."
        ),
        "deterministic": True,
        "oast_evidence": {
            "protocol": protocol,
            "remote_address": str(matched.get("remote_address") or ""),
            "timestamp": str(matched.get("timestamp") or ""),
            "unique_id": str(matched.get("unique_id") or ""),
            "full_id": str(matched.get("full_id") or ""),
            "nonce": nonce,
            "probe_payload": str(matched.get("probe_payload") or ""),
            "raw_snippet": str(matched.get("raw_snippet") or ""),
        },
    }


def _terminate_process_group(proc: Optional[subprocess.Popen], grace: float = 3.0) -> None:
    """Terminate a start_new_session process group: SIGTERM, wait up to 3s, then SIGKILL."""
    if proc is None:
        return
    pgid = proc.pid

    def _group_alive() -> bool:
        try:
            os.killpg(pgid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError:
            return False

    try:
        if proc.poll() is None or _group_alive():
            try:
                os.killpg(pgid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            except OSError:
                try:
                    proc.terminate()
                except OSError:
                    pass
        deadline = time.monotonic() + grace
        while time.monotonic() < deadline:
            if proc.poll() is not None and not _group_alive():
                break
            time.sleep(0.05)
        if proc.poll() is None or _group_alive():
            try:
                os.killpg(pgid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError:
                try:
                    proc.kill()
                except OSError:
                    pass
        try:
            proc.wait(timeout=1.0)
        except Exception:
            pass
    except Exception:
        try:
            if proc.poll() is None:
                proc.kill()
        except Exception:
            pass


def _write_redacted_log(tmp_path: str, final_path: str, secrets_values: List[str]) -> None:
    data = ""
    try:
        if os.path.exists(tmp_path):
            with open(tmp_path, "r", encoding="utf-8", errors="replace") as fh:
                data = fh.read()
    except OSError:
        data = ""
    safe = redact_oast_text(data, secrets_values)
    try:
        with open(final_path, "w", encoding="utf-8") as fh:
            fh.write(safe)
        os.chmod(final_path, 0o600)
    except OSError:
        pass
    try:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
    except OSError:
        pass


def run_ssrf_oast_phase(
    args: argparse.Namespace,
    tmpl: RequestTemplate,
    primary: Optional[Identity],
    base_cookie: str,
    out_dir: str,
    findings: List[Dict[str, Any]],
    observations: List[str],
    all_metas: List[Dict[str, Any]],
    timings: Dict[str, float],
    errors: List[str],
    baseline_failed: bool = False,
) -> Dict[str, Any]:
    """First-class SSRF OAST phase using interactsh-client.

    Sends unique-nonce interactsh callback URLs through ffuf, waits for the
    client's JSONL interaction output, and only reports SSRF when a callback
    contains a probe nonce. Saves redacted artifacts under <out_dir>/oast/.
    """
    phase_started = time.monotonic()
    oast_dir = _ensure_subdir(out_dir, "oast")
    results_path = os.path.join(oast_dir, "oast_results.json")
    interactions_path = os.path.join(oast_dir, "interactions.jsonl")
    payload_path = os.path.join(oast_dir, "payload.txt")
    probes_path = os.path.join(oast_dir, "probes.json")
    tmp_out = os.path.join(oast_dir, ".interactsh_stdout.tmp")
    tmp_err = os.path.join(oast_dir, ".interactsh_stderr.tmp")
    final_out = os.path.join(oast_dir, "interactsh_stdout.log")
    final_err = os.path.join(oast_dir, "interactsh_stderr.log")

    timeout_s = max(0.1, float(getattr(args, "oast_timeout", 12) or 12))
    poll_interval = max(1, int(getattr(args, "oast_poll_interval", 1) or 1))
    probes_n = max(1, int(getattr(args, "oast_probes", 4) or 4))
    binary = str(getattr(args, "interactsh_client", "interactsh-client") or "interactsh-client")
    servers_raw = getattr(args, "oast_server", None)
    servers = [s.strip() for s in str(servers_raw or "").split(",") if s.strip()]

    proc: Optional[subprocess.Popen] = None
    stdout_fh = None
    stderr_fh = None
    token: Optional[str] = None
    token_secrets: List[str] = []
    status = "failed"
    safe_error: Optional[str] = None
    registered = False
    ffuf_seconds = 0.0
    callback_seconds = 0.0
    raw_interactions_seen = 0
    matched_entries: List[Dict[str, Any]] = []
    probes_report: List[Dict[str, Any]] = []
    probes_payloads: List[Dict[str, Any]] = []
    stored_cmd: List[str] = []

    # Avoid stale callback files from a reused output directory.
    for stale in (interactions_path, payload_path, probes_path):
        try:
            if os.path.exists(stale):
                os.remove(stale)
        except OSError:
            pass

    old_sigterm = None
    handler_installed = False
    if threading.current_thread() is threading.main_thread():
        try:
            old_sigterm = signal.getsignal(signal.SIGTERM)

            def _on_sigterm(signum: int, frame: Any) -> None:
                raise KeyboardInterrupt()

            signal.signal(signal.SIGTERM, _on_sigterm)
            handler_installed = True
        except Exception:
            handler_installed = False

    try:
        try:
            if baseline_failed:
                status = "skipped"
                safe_error = None
                note = "SSRF OAST: skipped because target baseline request failed (not confirmed)"
                if note not in observations:
                    observations.append(note)
            elif not shutil.which(binary):
                status = "unavailable"
                safe_error = f"interactsh-client binary not found: {binary}"
                errors.append(f"SSRF OAST: {safe_error}")
                print(f"[oast] {safe_error}; SSRF OAST testing unavailable", file=sys.stderr)
            else:
                try:
                    token = resolve_cli_secret(getattr(args, "oast_token", None), "--oast-token")
                except SystemExit as exc:
                    detail = getattr(exc, "code", None)
                    detail = str(detail if detail not in (None, "") else exc)
                    safe_error = f"could not resolve --oast-token: {detail}"
                    status = "failed"
                    errors.append(f"SSRF OAST: {safe_error}")
                    print(f"[oast] {safe_error}", file=sys.stderr)
                if token:
                    token_secrets = [str(token)]
                if safe_error is None:
                    base_cmd = [
                        binary,
                        "-json",
                        "-o",
                        interactions_path,
                        "-psf",
                        payload_path,
                        "-pi",
                        str(poll_interval),
                        "-duc",
                        "-nf",
                    ]
                    if servers_raw:
                        base_cmd += ["-s", str(servers_raw)]
                    stored_cmd = list(base_cmd)
                    actual_cmd = list(base_cmd)
                    if token:
                        actual_cmd += ["-t", token]
                        stored_cmd += ["-t", "***"]
                    try:
                        stdout_fh = open(tmp_out, "wb")
                        stderr_fh = open(tmp_err, "wb")
                        proc = subprocess.Popen(
                            actual_cmd,
                            stdin=subprocess.DEVNULL,
                            stdout=stdout_fh,
                            stderr=stderr_fh,
                            start_new_session=True,
                        )
                    except OSError as exc:
                        status = "failed"
                        safe_error = str(redact_oast_text(f"failed to start interactsh-client: {exc}", token_secrets))
                        errors.append(f"SSRF OAST: {safe_error}")
                        print(f"[oast] {safe_error}", file=sys.stderr)
                    if proc is not None:
                        domain: Optional[str] = None
                        deadline = time.monotonic() + 10.0
                        while time.monotonic() < deadline:
                            domain = _oast_extract_domain(payload_path)
                            if domain:
                                break
                            if proc.poll() is not None:
                                break
                            time.sleep(0.1)
                        if not domain:
                            status = "failed"
                            if proc.poll() is not None:
                                safe_error = (
                                    "interactsh-client exited before registering a payload "
                                    f"(rc={proc.returncode})"
                                )
                            else:
                                safe_error = "interactsh-client did not write a payload/domain within 10s"
                            safe_error = str(redact_oast_text(safe_error, token_secrets))
                            errors.append(f"SSRF OAST: {safe_error}")
                            print(f"[oast] {safe_error}", file=sys.stderr)
                        else:
                            registered = True
                            seen_nonces: set = set()
                            for i in range(probes_n):
                                nonce = secrets.token_hex(6)
                                while nonce in seen_nonces:
                                    nonce = secrets.token_hex(6)
                                seen_nonces.add(nonce)
                                host = f"{nonce}.{domain}"
                                scheme = "http" if i % 2 == 0 else "https"
                                payload = f"{scheme}://{host}/zipia/{nonce}"
                                probes_report.append({"nonce": nonce, "payload": payload, "host": host})
                                probes_payloads.append(
                                    {
                                        "payload": payload,
                                        "category": "ssrf",
                                        "technique": "oast_interactsh",
                                        "rationale": f"unique interactsh OAST SSRF callback probe nonce={nonce}",
                                        "nonce": nonce,
                                        "host": host,
                                        "scheme": scheme,
                                    }
                                )
                            try:
                                with open(probes_path, "w", encoding="utf-8") as fh:
                                    json.dump(probes_report, fh, ensure_ascii=False, indent=2)
                                os.chmod(probes_path, 0o600)
                            except OSError:
                                pass
                            ffuf_failed = False
                            try:
                                _, ffuf_seconds = run_ffuf_once(
                                    args,
                                    tmpl,
                                    primary,
                                    base_cookie,
                                    out_dir,
                                    "ssrf_oast",
                                    probes_payloads,
                                )
                                timings["ffuf"] = float(timings.get("ffuf", 0.0)) + float(ffuf_seconds)
                            except Exception as exc:
                                ffuf_failed = True
                                status = "failed"
                                safe_error = str(
                                    redact_oast_text(f"ffuf probe execution failed during SSRF OAST: {exc}", token_secrets)
                                )
                                errors.append(f"SSRF OAST: {safe_error}")
                                print(f"[oast] {safe_error}", file=sys.stderr)
                            if not ffuf_failed:
                                cb_started = time.monotonic()
                                deadline = cb_started + timeout_s
                                while True:
                                    records = _read_oast_interactions(interactions_path)
                                    raw_interactions_seen = max(raw_interactions_seen, len(records))
                                    matched_entries = correlate_oast_interactions(
                                        records, probes_report, secrets_values=token_secrets
                                    )
                                    if len({m["nonce"] for m in matched_entries}) >= len(probes_report):
                                        break
                                    now = time.monotonic()
                                    if now >= deadline:
                                        break
                                    time.sleep(min(0.4, max(0.05, deadline - now)))
                                callback_seconds = time.monotonic() - cb_started
                                status = "completed" if matched_entries else "no_callbacks"
        finally:
            _terminate_process_group(proc)
            for fh in (stdout_fh, stderr_fh):
                try:
                    if fh is not None:
                        fh.flush()
                        fh.close()
                except Exception:
                    pass
            _write_redacted_log(tmp_out, final_out, token_secrets)
            _write_redacted_log(tmp_err, final_err, token_secrets)
            if token_secrets and os.path.exists(interactions_path):
                try:
                    with open(interactions_path, "r", encoding="utf-8", errors="replace") as fh:
                        raw_inter = fh.read()
                    safe_inter = redact_oast_text(raw_inter, token_secrets)
                    if safe_inter != raw_inter:
                        with open(interactions_path, "w", encoding="utf-8") as fh:
                            fh.write(safe_inter)
                    os.chmod(interactions_path, 0o600)
                except OSError:
                    pass
            elif os.path.exists(interactions_path):
                try:
                    os.chmod(interactions_path, 0o600)
                except OSError:
                    pass

        if status == "completed" and matched_entries:
            raw_findings = [
                build_oast_ssrf_finding(
                    entry,
                    tmpl.url,
                    identity_name=primary.name if primary is not None else None,
                )
                for entry in matched_entries
            ]
            findings[:] = merge_findings(findings, raw_findings)
        if status == "no_callbacks":
            note = (
                f"SSRF OAST: {len(probes_report)} probes sent, 0 callbacks within "
                f"{timeout_s:g}s (not confirmed)"
            )
            if note not in observations:
                observations.append(note)
        if status in ("completed", "no_callbacks") and probes_payloads:
            all_metas.extend(probes_payloads)

        stderr_tail = ""
        try:
            if os.path.exists(final_err):
                with open(final_err, "r", encoding="utf-8", errors="replace") as fh:
                    stderr_tail = fh.read()[-400:]
        except OSError:
            stderr_tail = ""
        if status == "failed" and stderr_tail.strip():
            tail_note = "stderr: " + stderr_tail.strip()[-240:]
            if not safe_error:
                safe_error = tail_note
            elif tail_note not in safe_error:
                safe_error = f"{safe_error}; {tail_note}"
            if errors:
                for idx in range(len(errors) - 1, -1, -1):
                    if errors[idx].startswith("SSRF OAST:"):
                        errors[idx] = f"SSRF OAST: {safe_error}"
                        break
        timings["oast"] = round(time.monotonic() - phase_started, 3)
        result: Dict[str, Any] = {
            "status": status,
            "status_legend": OAST_STATUS_LEGEND,
            "binary": binary,
            "servers": [str(redact_oast_text(s, token_secrets)) for s in servers],
            "token_provided": bool(token),
            "started": proc is not None,
            "registered": registered,
            "probes_count": len(probes_report),
            "callbacks_count": len(matched_entries),
            "raw_interactions_seen": raw_interactions_seen,
            "timeout": timeout_s,
            "poll_interval": poll_interval,
            "oast_probes_requested": probes_n,
            "ffuf_seconds": round(ffuf_seconds, 3),
            "callback_seconds": round(callback_seconds, 3),
            "command": [str(redact_oast_text(c, token_secrets)) for c in stored_cmd],
            "probes": probes_report,
            "interactions": matched_entries,
            "error": safe_error,
            "stderr_tail": stderr_tail.strip()[-400:],
            "artifacts": {
                "dir": oast_dir,
                "results": results_path,
                "probes": probes_path,
                "interactions_raw": interactions_path,
                "payload": payload_path,
                "stdout": final_out,
                "stderr": final_err,
            },
        }
        try:
            with open(results_path, "w", encoding="utf-8") as fh:
                json.dump(result, fh, ensure_ascii=False, indent=2)
            os.chmod(results_path, 0o600)
        except OSError:
            pass
        return result
    finally:
        if handler_installed:
            try:
                signal.signal(signal.SIGTERM, old_sigterm)
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Enrichment / analysis
# ---------------------------------------------------------------------------
def enrich_ffuf_results(
    args: argparse.Namespace,
    tmpl: RequestTemplate,
    identity: Optional[Identity],
    base_cookie: str,
    baseline: Dict[str, Any],
    raw_results: List[Dict[str, Any]],
    target_meta: Optional[Dict[str, Any]] = None,
    observer: Optional[Callable[..., Any]] = None,
) -> List[Dict[str, Any]]:
    verify_tls = not args.insecure
    fetch_limit = min(max(args.max_analyze_hits * 2, 30), 50)
    if len(raw_results) > fetch_limit:
        raw_results = sorted(
            raw_results,
            key=lambda r: (r["status"] != baseline.get("status"), abs(r["length"] - baseline.get("length", 0))),
            reverse=True,
        )[:fetch_limit]
    if not raw_results:
        return []
    base_norm = baseline.get("norm_body", "")
    target_host = urlparse(tmpl.url).netloc

    def enrich_one(r: Dict[str, Any]) -> Dict[str, Any]:
        t_fetch = time.perf_counter()
        fetched = perform_request(
            tmpl,
            identity,
            base_cookie,
            r["payload"],
            timeout=args.timeout,
            verify_tls=verify_tls,
            result_url=r["url"] if tmpl.fuzz_in_url() else None,
        )
        fetch_ms = round((time.perf_counter() - t_fetch) * 1000.0, 2)
        body = fetched.get("body", "")
        payload = r["payload"]
        all_payloads = [payload]
        for extra_payload in r.get("extra_payloads") or []:
            if extra_payload and extra_payload not in all_payloads:
                all_payloads.append(str(extra_payload))
        norm = canonicalize_body(body, all_payloads)
        status = r["status"] or fetched["status"]
        headers = fetched.get("headers") or {}
        location = r["location"] or fetched.get("location", "")
        content_type = r["content_type"] or fetched.get("content_type")
        signals = []
        for probe_payload in all_payloads:
            for sig in canary_signals(probe_payload, body, headers=headers, location=location, target_url=tmpl.url):
                if sig not in signals:
                    signals.append(sig)
        signal_markers = extract_signal_markers(body)
        # Body-derived signals must not fire on an identical baseline response (e.g. an
        # app that legitimately renders the same page for every payload). Header/location
        # signals (open redirect, CRLF) are intentionally retained because the body can
        # still match the baseline while the response headers change.
        if norm == base_norm:
            signals = [
                s
                for s in signals
                if s not in DETERMINISTIC_CONTENT_SIGNALS
                and not s.startswith(BODY_CANARY_SIGNAL_PREFIXES)
                and s != "possible_unescaped_xss_reflection"
            ]
            signal_markers = {
                k: v for k, v in signal_markers.items() if k not in DETERMINISTIC_CONTENT_SIGNALS
            }
        baseline_like = (
            status == baseline.get("status")
            and norm == base_norm
            and not signals
        )
        reflected = any(
            len(p) >= 3 and (p in body or unquote(p) in body)
            for p in all_payloads
        )
        item = {
            "payload": payload,
            "category": r["meta"].get("category", ""),
            "technique": r["meta"].get("technique", ""),
            "rationale": r["meta"].get("rationale", ""),
            "status": status,
            "length": r["length"] or fetched["length"],
            "words": r["words"] or fetched["words"],
            "lines": r["lines"] or fetched["lines"],
            "content_type": content_type,
            "location": location,
            "url": r["url"],
            "baseline_status": baseline.get("status"),
            "baseline_length": baseline.get("length"),
            "delta_length": (r["length"] or fetched["length"]) - (baseline.get("length") or 0),
            "signals": signals,
            "signal_markers": signal_markers,
            "baseline_like": baseline_like,
            "reflected": reflected,
            "norm_hash": body_hash(norm),
            "shape_signature": response_shape_signature(body, content_type),
            "shape_changed": bool(
                baseline.get("shape_signature")
                and response_shape_signature(body, content_type) != baseline.get("shape_signature")
            ),
            "duration_ms": fetch_ms,
            "body_snippet": clean_body_snippet(body, 320),
            "fetch_error": fetched.get("error", ""),
            "_request": {
                "method": tmpl.method,
                "url": r.get("url")
                or (
                    tmpl.url.replace(tmpl.keyword, payload)
                    if tmpl.keyword in tmpl.url
                    else tmpl.url
                ),
                "headers": {
                    k: (v.replace(tmpl.keyword, payload) if tmpl.keyword in v else v)
                    for k, v in effective_headers(tmpl, identity, base_cookie)
                },
                "body": (
                    tmpl.data.replace(tmpl.keyword, payload)
                    if tmpl.data is not None and tmpl.keyword in str(tmpl.data)
                    else tmpl.data
                ),
            },
            "_response": {
                "status": status,
                "headers": headers,
                "body": body,
                "length": fetched.get("length"),
                "content_type": content_type or "",
                "error": fetched.get("error", ""),
            },
        }
        if target_meta:
            for key in (
                "target_id",
                "target_label",
                "endpoint",
                "endpoint_id",
                "param",
                "location",
                "target_source",
                "target_method",
                "url_template",
                "risk_tags",
                "risk_score",
            ):
                if key not in target_meta:
                    continue
                # Keep the HTTP response Location header in "location" and
                # store the mapped parameter location separately.
                dest = "target_location" if key == "location" else key
                item[dest] = target_meta[key]
        if r.get("pairwise"):
            item["pairwise"] = r["pairwise"]
        if len(all_payloads) > 1:
            item["extra_payloads"] = all_payloads[1:]
        item["score"] = ffuf_result_score(item, baseline)
        if observer is not None:
            try:
                obs_url = str(r.get("url") or "")
                if not obs_url:
                    obs_url = (
                        tmpl.url.replace(tmpl.keyword, payload)
                        if tmpl.keyword in tmpl.url
                        else tmpl.url
                    )
                obs_headers = {
                    k: (v.replace(tmpl.keyword, payload) if tmpl.keyword in v else v)
                    for k, v in effective_headers(tmpl, identity, base_cookie)
                }
                obs_body = (
                    tmpl.data.replace(tmpl.keyword, payload)
                    if tmpl.data is not None and tmpl.keyword in str(tmpl.data)
                    else tmpl.data
                )
                observer(
                    {"method": tmpl.method, "url": obs_url, "headers": obs_headers, "body": obs_body},
                    {
                        "status": status,
                        "headers": headers,
                        "body": body,
                        "length": fetched.get("length"),
                        "content_type": content_type,
                    },
                    elapsed_ms=fetch_ms,
                    baseline_ms=baseline.get("duration_ms"),
                )
            except Exception:
                pass
        return item

    workers = min(8, len(raw_results))
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        enriched = list(pool.map(enrich_one, raw_results))
    enriched.sort(key=lambda x: x["score"], reverse=True)
    return enriched


def _hit_fingerprint(hit: Dict[str, Any]) -> Tuple[Any, ...]:
    """Collapse duplicate response behaviors (e.g. many variants of the same SQL error)."""
    signal_keys = []
    for s in hit.get("signals") or []:
        if s.startswith("sql_error_signature"):
            signal_keys.append("sql_error")
        elif s.startswith("possible_template_math_eval"):
            signal_keys.append("template_math_eval")
        else:
            signal_keys.append(s)
    if signal_keys:
        return (
            hit.get("status"),
            hit.get("content_type"),
            tuple(sorted(set(signal_keys))),
            None,
        )
    # For signal-free hits, collapse identical JSON response shapes (e.g. multiple
    # benign search-result subset diffs) so the strongest representative consumes
    # the analysis slot instead of every numeric/query variant.
    shape = hit.get("shape_signature") or ""
    return (
        hit.get("status"),
        hit.get("content_type"),
        (),
        ("shape", shape) if shape else ("body", hit.get("norm_hash")),
        bool(hit.get("reflected")),
    )


def select_hits_for_brain(enriched: List[Dict[str, Any]], max_hits: int) -> List[Dict[str, Any]]:
    candidates = [h for h in enriched if (not h.get("baseline_like")) or h.get("signals")]
    if not candidates:
        # Send one representative baseline-like hit so the model knows nothing anomalous occurred.
        return enriched[:1]
    # Signal-bearing hits first (they are already score-sorted, but make the
    # priority explicit), then distinct high-delta soft diffs.
    ordered = sorted(
        candidates,
        key=lambda h: (bool(h.get("signals")), float(h.get("score") or 0.0)),
        reverse=True,
    )
    deduped: List[Dict[str, Any]] = []
    seen_fp = set()
    for h in ordered:
        fp = _hit_fingerprint(h)
        if fp in seen_fp:
            continue
        seen_fp.add(fp)
        deduped.append(h)
        if len(deduped) >= max_hits:
            break
    return deduped


def hit_for_brain(hit: Dict[str, Any]) -> Dict[str, Any]:
    """Compact hit record sent to the LLM (baseline lives once in CTX)."""
    out = {
        "payload": hit["payload"][:200],
        "category": hit["category"],
        "technique": hit["technique"][:80],
        "status": hit["status"],
        "length": hit["length"],
        "delta_length": hit["delta_length"],
        "content_type": hit["content_type"][:40],
        "signals": hit["signals"],
        "baseline_like": hit.get("baseline_like", False),
        "body_snippet": hit["body_snippet"][:220],
    }
    if hit.get("status") != hit.get("baseline_status") or hit.get("length") != hit.get("baseline_length"):
        out["baseline_status"] = hit["baseline_status"]
        out["baseline_length"] = hit["baseline_length"]
    return out


def observed_hit_entry(
    hit: Dict[str, Any], source: str = "", round_num: Optional[int] = None
) -> Dict[str, Any]:
    entry = {
        "source": source,
        "payload": str(hit.get("payload") or "")[:240],
        "category": str(hit.get("category") or "")[:80],
        "status": hit.get("status"),
        "baseline_status": hit.get("baseline_status"),
        "length": hit.get("length"),
        "delta_length": hit.get("delta_length"),
        "content_type": str(hit.get("content_type") or "")[:60],
        "signals": list(hit.get("signals") or []),
        "signal_markers": dict(hit.get("signal_markers") or {}),
        "reflected": bool(hit.get("reflected")),
        "baseline_like": bool(hit.get("baseline_like")),
        "body_snippet": redact_sensitive_text(str(hit.get("body_snippet") or ""))[:300],
    }
    if round_num is not None:
        entry["round"] = round_num
    return entry


def collect_observed_hits(
    enriched: Iterable[Dict[str, Any]], source: str = "", round_num: Optional[int] = None
) -> List[Dict[str, Any]]:
    observed: List[Dict[str, Any]] = []
    for h in enriched or []:
        high_signal = bool(
            h.get("signals")
            or h.get("reflected")
            or h.get("status") != h.get("baseline_status")
            or not h.get("baseline_like")
            or h.get("delta_length")
        )
        if not high_signal:
            continue
        observed.append(observed_hit_entry(h, source=source, round_num=round_num))
    return observed


def _is_info_disclosure_text(category: str, title: str) -> bool:
    cat = (category or "").lower().strip()
    ttl = (title or "").lower().strip()
    if re.search(r"\b(sql\s+injection|sqli|sql-injection)\b", ttl):
        return False
    if any(
        k in cat
        for k in (
            "info-disclosure", "info_disclosure", "information-disclosure", "information_disclosure",
            "information disclosure", "info disclosure", "information exposure", "information_exposure",
            "error-disclosure", "error_disclosure", "diagnostic", "debug",
        )
    ):
        return True
    return bool(
        re.search(
            r"(verbose|detailed|stack)\s+(?:sql\w*\s+)?(?:error|trace|exception)|"
            r"(?:error|stack|exception|debug|verbose|database)\s+(?:message\s+|trace\s+)?disclosure|"
            r"(?:error|stack|exception)\s+leak|information\s+(?:disclosure|exposure)|"
            r"verbose\s+error|stack\s+trace",
            ttl,
        )
    )


def derive_owasp_refs(category: str, title: str) -> List[str]:
    text = f"{category} {title}".lower()
    if _is_info_disclosure_text(category, title):
        # Verbose DB/stack error messages are a diagnostic-disclosure issue even
        # when the response text mentions SQL/SQLite; keep refs aligned to the
        # disclosure root cause (the SQLi finding carries the injection refs).
        return ["WSTG-v42-ERRH-01", "OWASP-Top10-2025-A02", "CWE-209"]
    if any(k in text for k in ("directory_listing", "directory listing", "index of /")):
        return [
            "WSTG-v42-CONF-07",
            "API8:2023",
            "OWASP-Top10-2025-A02",
            "CWE-548",
            "CWE-200",
        ]
    if any(k in text for k in ("private_key", "private key", "key material")):
        return [
            "WSTG-v42-CONF-07",
            "API8:2023",
            "OWASP-Top10-2025-A02",
            "CWE-538",
            "CWE-200",
        ]
    if any(k in text for k in ("password hash", "deluxe token", "deluxetoken", "admin role", "embedded user", "embedded object")) and any(
        k in text for k in ("password", "credential", "token", "exposure", "embedded")
    ):
        return [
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
    if any(
        k in text
        for k in (
            "sensitive_credential",
            "sensitive credential",
            "credential material",
            "secret material",
            "exposed secret",
            "exposed credential",
            ".env",
        )
    ):
        return [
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
    if any(k in text for k in ("nosql", "no-sql", "mongo")):
        return ["WSTG-v42-INPV-05", "OWASP-Top10-2025-A05", "CWE-943"]
    if any(k in text for k in ("sql", "sqli")):
        return ["WSTG-v42-INPV-05", "OWASP-Top10-2025-A05", "CWE-89"]
    if any(k in text for k in ("ssti", "template", "server-side template")):
        return ["WSTG-v42-INPV-18", "OWASP-Top10-2025-A05", "CWE-1336"]
    if "xss" in text or "cross-site scripting" in text:
        return ["WSTG-v42-INPV-01", "WSTG-v42-INPV-02", "OWASP-Top10-2025-A05", "CWE-79"]
    if any(k in text for k in ("lfi", "traversal", "file inclusion", "path traversal", "local file")):
        return ["WSTG-v42-ATHZ-01", "OWASP-Top10-2025-A01", "CWE-22"]
    if any(k in text for k in ("command", "os injection", "remote code execution", "cmdi")) or re.search(r"\brce\b", text):
        return ["WSTG-v42-INPV-12", "OWASP-Top10-2025-A05", "CWE-78"]
    if any(k in text for k in ("ssrf", "server-side request forgery")):
        return ["WSTG-v42-INPV-19", "API7:2023", "CWE-918"]
    if any(k in text for k in ("crlf", "header injection", "response splitting")):
        return ["WSTG-v42-INPV-15", "OWASP-Top10-2025-A05", "CWE-113"]
    if "prototype" in text:
        return ["OWASP-Top10-2025-A05", "CWE-1321"]
    if any(k in text for k in ("idor", "bola", "object level", "insecure direct object")):
        return ["WSTG-v42-ATHZ-04", "API1:2023", "OWASP-Top10-2025-A01", "CWE-639"]
    if any(
        k in text
        for k in (
            "bfla", "function level", "privilege escalation", "privilege",
            "access control", "access-control", "access_control", "broken access",
            "authorization", "authz",
        )
    ):
        return ["WSTG-v42-ATHZ-02", "API5:2023", "OWASP-Top10-2025-A01", "CWE-285"]
    if "cors" in text or "access-control-allow-origin" in text:
        return ["WSTG-v42-CLNT-07", "OWASP-Top10-2025-A02", "CWE-942"]
    if any(k in text for k in ("auth", "jwt", "session", "credential", "login bypass", "login")):
        return ["API2:2023", "OWASP-Top10-2025-A07", "CWE-287"]
    if any(k in text for k in ("inventory", "documentation", "api-docs", "api docs", "swagger", "openapi")):
        return ["API9:2023", "WSTG-v42-CONF-05", "CWE-200"]
    if any(k in text for k in ("error disclosure", "verbose", "stack trace", "exception", "information disclosure", "info disclosure", "information exposure", "error message", "debug")):
        return ["WSTG-v42-ERRH-01", "OWASP-Top10-2025-A02", "CWE-209"]
    if any(k in text for k in ("excessive data", "sensitive data", "sensitive field", "sensitive-field", "data exposure", "exposure")):
        return ["API3:2023", "OWASP-Top10-2025-A01", "CWE-200"]
    if any(k in text for k in ("misconfig", "security misconfiguration", "header")):
        return ["WSTG-v42-CONF-07", "API8:2023", "OWASP-Top10-2025-A02", "CWE-16"]
    if "redirect" in text:
        return ["WSTG-v42-CLNT-04", "CWE-601"]
    if any(k in text for k in ("xxe", "xml external")):
        return ["WSTG-v42-INPV-07", "OWASP-Top10-2025-A05", "CWE-611"]
    if any(k in text for k in ("mass assignment", "property level", "property")):
        return ["API3:2023", "OWASP-Top10-2025-A01", "CWE-915"]
    return ["OWASP-Top10-2025-A05", "WSTG-v42-INPV"]


def finding_family(f: Dict[str, Any]) -> str:
    """Classify a finding into a stable root-cause family.

    Explicit disclosure/diagnostic wording is checked before substring matching
    on "sql": otherwise a title like "Verbose SQLite error disclosure" is
    incorrectly treated as SQL injection and deduped into the injection finding
    even though the remediation (error handling) and root cause are distinct.
    """
    cat = str(f.get("category", "") or "").lower().strip()
    title = str(f.get("title", "") or "").lower().strip()
    text = f"{cat} {title}"
    if any(k in text for k in ("directory_listing", "directory listing", "index of /")):
        return "directory-listing"
    if any(
        k in text
        for k in (
            "private_key", "private key", "sensitive_credential", "sensitive credential",
            "credential material", "sensitive_data_exposure", "sensitive data exposure",
            "secret material", "exposed secret", "exposed credential", "aws_secret",
        )
    ):
        return "sensitive-data"
    if any(
        k in text
        for k in (
            "idor", "bola", "object level", "bfla", "privilege", "broken access",
            "access control", "access-control", "access_control", "authorization", "authorisation", "authz",
        )
    ):
        return "access-control"
    if any(k in text for k in ("crlf", "header injection")):
        return "crlf"
    if "prototype" in text:
        return "prototype"
    if "cors" in text:
        return "cors"

    if _is_info_disclosure_text(category=str(f.get("category", "") or ""), title=str(f.get("title", "") or "")):
        return "info"
    explicit_sqli = bool(
        cat in ("sqli", "sql-injection", "sql_injection", "sql injection")
        or re.search(r"\b(sql\s+injection|sqli|sql-injection)\b", title)
    )
    if explicit_sqli:
        return "sqli"

    if "ssti" in text or "template" in text:
        return "ssti"
    if "xss" in text or "cross-site scripting" in text:
        return "xss"
    if any(k in text for k in ("lfi", "traversal", "file inclusion", "local file")):
        return "lfi"
    if any(k in text for k in ("command", "rce", "os injection")):
        return "cmdi"
    if "ssrf" in text:
        return "ssrf"
    if any(k in text for k in ("nosql", "no-sql")) or re.search(r"\bsql(i)?\b|\bsql\s+error\b", text):
        return "sqli"
    if any(k in text for k in ("auth", "login", "jwt", "session", "credential")):
        return "auth"
    if "redirect" in text:
        return "redirect"
    if any(k in text for k in ("misconfig", "disclosure", "verbose", "error", "exposure")):
        return "info"
    return "other"


def speculative_reason(raw: Any) -> Optional[str]:
    if not isinstance(raw, dict):
        return "malformed finding"
    if raw.get("deterministic"):
        return None
    try:
        conf = float(raw.get("confidence", 0.5))
    except Exception:
        conf = 0.5
    if conf < 0.5:
        return f"low confidence ({conf:.2f})"
    text = " ".join(str(raw.get(k) or "") for k in ("title", "category", "evidence")).lower()
    if re.search(r"\b(unconfirmed|possible|possibly|suspected|likely|proposed|public|publicly)\b", text):
        return "speculative wording"
    if "likely intended" in text:
        return "speculative wording"
    if "prototype" in text or "proto pollution" in text:
        # Query-parser key pollution alone is not proof of prototype
        # pollution: require an explicit observable pollution/differential
        # marker (e.g. an admin/isAdmin flag changed or a confirmed
        # two-request differential), not just a filter bypass/different result.
        behavioral = re.search(
            r"(polluted\s*[=:]\s*true|isadmin\s*[=:]\s*true|admin\s+flag|privilege\s+(changed|escalat)|"
            r"confirmed by\s+(a\s+)?(second|differential|two-request)|"
            r"(with|without)\s+(the\s+)?(payload|polluted)|differential\s+response\s+confirmed|"
            r"verified by\s+(a\s+)?(second|differential|two-request))",
            text,
        )
        if not behavioral:
            return "prototype pollution without observable pollution/differential evidence"
    return None


def is_speculative_finding(raw: Any) -> bool:
    return speculative_reason(raw) is not None


NEGATIVE_FINDING_RE = re.compile(
    r"\b(properly|correctly|successfully)\s+(denied|protected|rejected|enforced|blocked)\b|"
    r"\bno\s+(auth\s+bypass|vulnerab\w*|issue|impact|exposure|finding)\s+(observed|found|detected)?\b|"
    r"\bnot\s+(vulnerable|affected|exploitable)\b|"
    r"\baccess\s+was\s+(properly\s+)?denied\b|"
    r"\b(secure|safe)\s+against\b",
    re.I,
)


def is_negative_finding(raw: Any) -> bool:
    """Model sometimes reports a passed check ("anonymous access properly
    denied") as a finding. Those are negative results, never vulnerabilities."""
    if not isinstance(raw, dict):
        return False
    title = str(raw.get("title") or raw.get("name") or "")
    evidence = str(raw.get("evidence") or "")
    if NEGATIVE_FINDING_RE.search(title):
        return True
    # Evidence-only negative wording is only trusted when the title itself
    # does not claim an actual exploit/vulnerability.
    if NEGATIVE_FINDING_RE.search(evidence) and not re.search(
        r"\b(injection|xss|traversal|bypass|bol[ao]|idor|escalation|exposure|disclosure|read[s]?\s+another)\b",
        title,
        re.I,
    ):
        return True
    return False


def split_model_findings(raw_items: Iterable[Any]) -> Tuple[List[Any], List[Dict[str, Any]]]:
    """Split model output into confirmed findings and unconfirmed leads."""
    confirmed: List[Any] = []
    leads: List[Dict[str, Any]] = []
    for raw in raw_items or []:
        if is_negative_finding(raw):
            continue
        reason = speculative_reason(raw)
        if reason is None:
            confirmed.append(raw)
            continue
        norm = normalize_finding(raw)
        if norm:
            norm["lead_reason"] = reason
            leads.append(norm)
    return confirmed, leads


def normalize_finding(raw: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(raw, dict):
        return None
    title = str(raw.get("title") or raw.get("name") or "").strip()
    if not title:
        return None
    sev = str(raw.get("severity") or "info").lower().strip()
    if sev not in SEVERITY_ORDER:
        sev = "info"
    try:
        conf = float(raw.get("confidence", 0.5))
    except Exception:
        conf = 0.5
    category = str(raw.get("category") or "generic")[:80]
    # Static taxonomy only: never trust model-supplied reference IDs.
    refs = derive_owasp_refs(category, title)[:8]
    recommendation = str(raw.get("recommendation") or "").strip()
    if not recommendation:
        fam = finding_family({"category": category, "title": title})
        defaults = {
            "sqli": "Use parameterized queries/ORM bindings and never concatenate input into SQL; return generic errors.",
            "ssti": "Render user input only as data, not template source; use sandboxed/allowlisted templates.",
            "xss": "Apply context-aware output encoding and a restrictive Content-Security-Policy.",
            "lfi": "Resolve paths against an allowlisted base directory and reject traversal sequences.",
            "cmdi": "Avoid shell invocation with user input; use argument-array APIs and strict allowlists.",
            "ssrf": "Allowlist outbound destinations and block metadata/link-local ranges.",
            "access-control": "Enforce object-level ownership and role checks server-side for every request.",
            "auth": "Enforce authentication and session integrity server-side; never rely on client-supplied identity.",
            "redirect": "Allowlist redirect targets and reject external/protocol-relative URLs.",
            "cors": "Validate Origin against an exact allowlist; never combine reflected origins with credentials.",
            "info": "Return generic error responses and avoid exposing stack traces or query details.",
        }
        ttl_low = f"{category} {title}".lower()
        if any(
            k in ttl_low
            for k in (
                "password hash",
                "deluxe token",
                "deluxetoken",
                "sensitive credential",
                "credential material",
                "sensitive data exposure",
                "excessive data",
            )
        ):
            recommendation = (
                "Enforce authentication and object-level authorization on the endpoint; replace raw model "
                "serialization with explicit response DTOs/field allowlists; migrate password storage to salted "
                "adaptive hashing (Argon2id/bcrypt/scrypt) instead of unsalted MD5; rotate exposed credentials/tokens; "
                "tighten CORS to explicit trusted origins; add regression tests for the exposure."
            )
        else:
            recommendation = defaults.get(
                fam, "Validate input server-side, apply least privilege, and add regression tests for this case."
            )
    out = {
        "title": str(redact_sensitive_text(title))[:200],
        "severity": sev,
        "confidence": max(0.0, min(1.0, conf)),
        "category": category,
        "payload": str(raw.get("payload") or "")[:500],
        "identity": str(raw.get("identity") or "")[:60],
        "evidence": str(redact_sensitive_text(str(raw.get("evidence") or "")))[:1000],
        "recommendation": str(redact_sensitive_text(recommendation))[:500],
        "owasp_refs": refs,
        "deterministic": bool(raw.get("deterministic", False)),
    }
    if raw.get("lead_reason"):
        out["lead_reason"] = str(raw.get("lead_reason"))[:160]
    if "ownership_proof" in raw:
        out["ownership_proof"] = bool(raw.get("ownership_proof"))
    if raw.get("ownership_label"):
        out["ownership_label"] = str(raw.get("ownership_label"))[:40]
    if isinstance(raw.get("oast_evidence"), dict):
        oe = raw["oast_evidence"]
        out["oast_evidence"] = {
            "protocol": str(oe.get("protocol") or "")[:40],
            "remote_address": str(oe.get("remote_address") or "")[:200],
            "timestamp": str(oe.get("timestamp") or "")[:120],
            "unique_id": str(oe.get("unique_id") or "")[:200],
            "full_id": str(oe.get("full_id") or "")[:300],
            "nonce": str(oe.get("nonce") or "")[:80],
            "probe_payload": str(oe.get("probe_payload") or "")[:500],
            "raw_snippet": str(oe.get("raw_snippet") or "")[:1200],
        }
    for extra_key in (
        "evidence_refs", "traffic", "evidence_entries", "promotion_tier",
        "reproduction_history", "corroboration", "baseline_drift",
        "baseline_drift_reasons", "verified", "poe", "reproduce",
        "reproduce_markers", "technique", "signal_family",
    ):
        if extra_key in raw and raw.get(extra_key) is not None:
            out[extra_key] = copy.deepcopy(raw.get(extra_key))
    if _evidence_v7_on():
        if isinstance(raw.get("data"), dict):
            out["data"] = copy.deepcopy(raw["data"])
        out.setdefault("root_cause_key", root_cause_key(raw))
        if raw.get("promotion_tier"):
            out["promotion_tier"] = str(raw.get("promotion_tier"))
    return out


OWNERSHIP_CLAIM_REPLACEMENTS = (
    (re.compile(r"(?i)primary-owned"), "cross-user accessible"),
    (re.compile(r"(?i)user1-owned"), "cross-user accessible"),
    (re.compile(r"(?i)owned by (?:the )?primary"), "cross-user accessible"),
    (re.compile(r"(?i)owned by user1"), "cross-user accessible"),
)


def sanitize_ownership_claims(finding: Any) -> Any:
    """Downgrade unsupported model ownership wording to cross-user wording."""
    if not isinstance(finding, dict):
        return finding
    is_access_control = finding_family(finding) == "access-control"
    if not is_access_control:
        return finding
    if finding.get("deterministic") is True and finding.get("ownership_proof") is True:
        return finding
    out = dict(finding)
    changed = False
    for key in ("title", "evidence", "recommendation"):
        val = out.get(key)
        if not isinstance(val, str):
            continue
        new_val = val
        for pattern, repl in OWNERSHIP_CLAIM_REPLACEMENTS:
            new_val = pattern.sub(repl, new_val)
        if new_val != val:
            out[key] = new_val
            changed = True
    if changed:
        out["ownership_proof"] = False
        out.setdefault("ownership_label", "unverified")
    return out


def collect_identity_secret_values(
    primary: Optional[Identity], secondary: Optional[Identity]
) -> List[str]:
    secrets: set = set()
    for ident in (primary, secondary):
        if ident is None:
            continue
        if ident.password:
            secrets.add(str(ident.password))
        for k, v in (ident.headers or {}).items():
            sv = str(v or "")
            if sv:
                secrets.add(sv)
                if sv.lower().startswith("bearer "):
                    secrets.add(sv.split(None, 1)[1].strip())
        for k, v in (ident.cookies or {}).items():
            if v:
                secrets.add(str(v))
        if ident.basic_auth:
            secrets.add(str(ident.basic_auth[1]))
    return sorted((x for x in secrets if x and len(x) >= 4), key=len, reverse=True)


def redact_secret_values(text: Any, secrets: Optional[Iterable[str]] = None) -> Any:
    if not isinstance(text, str):
        return text
    out = text
    for sec in secrets or []:
        if sec and len(sec) >= 4:
            out = out.replace(sec, "***")
    out = re.sub(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}", r"\1***", out)
    out = re.sub(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}", "***", out)
    return out


def _occurrence_entry(f: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "title": str(f.get("title") or "")[:200],
        "payload": str(f.get("payload") or "")[:500],
        "evidence": str(f.get("evidence") or "")[:600],
        "identity": str(f.get("identity") or "")[:60],
        "severity": str(f.get("severity") or "info"),
        "confidence": round(float(f.get("confidence", 0.5)), 3),
        "deterministic": bool(f.get("deterministic")),
    }


def _finding_endpoint_key(f: Dict[str, Any]) -> str:
    """Extract a stable endpoint URL/path for access-control root-cause separation."""
    blobs = [str(f.get("payload") or ""), str(f.get("title") or ""), str(f.get("evidence") or "")]
    url_re = re.compile(r"https?://[^\s'\"<>)\]]+", re.I)
    for blob in blobs:
        urls = sorted({u.rstrip(".,;") for u in url_re.findall(blob)})
        if urls:
            paths = []
            for u in urls:
                parsed = urlparse(u)
                path = (parsed.path or "/").rstrip("/") or "/"
                if parsed.query:
                    path += "?" + parsed.query
                paths.append(path)
            return "|".join(sorted(set(paths))[:3])
    for blob in blobs:
        s = blob.strip()
        if s.startswith("/") and " " not in s:
            return s.rstrip("/") or "/"
        m = re.search(r"(?<![A-Za-z0-9])/[A-Za-z0-9_.\-/]+", blob)
        if m:
            return m.group(0).rstrip("/") or "/"
    return ""


# ---------------------------------------------------------------------------
# v7 #6: Evidence & outcome intelligence
# ---------------------------------------------------------------------------
PROMOTION_TIERS = ("rejected", "lead", "needs_revalidation", "observed", "corroborated", "confirmed")
CONFIRMED_PROMOTION_TIERS = ("observed", "corroborated", "confirmed")
_POSITIVE_OUTCOMES = {
    "confirmed", "reproduced", "verified", "still_reproducible", "success",
    "true_positive", "reproducible", "observed",
}
_NEGATIVE_OUTCOMES = {
    "failed", "false_positive", "fixed", "cannot_confirm", "no_signal",
    "not_reproducible", "rejected", "baseline_drift", "timeout",
}


def _evidence_v7_on() -> bool:
    try:
        return bool(zipia_v7.v7_enabled("evidence"))
    except Exception:
        return False


def _utc_iso_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def finding_bound_evidence(finding: Any) -> List[Dict[str, Any]]:
    """Return bound request/response evidence entries attached to a finding."""
    if not isinstance(finding, dict):
        return []
    raw_lists: List[Any] = []
    for key in ("evidence_refs", "traffic", "evidence_entries", "traffic_log"):
        val = finding.get(key)
        if isinstance(val, list):
            raw_lists.extend(val)
    if isinstance(finding.get("evidence"), list):
        raw_lists.extend(finding.get("evidence"))
    if isinstance(finding.get("request"), dict) and isinstance(finding.get("response"), dict):
        raw_lists.append({"request": finding.get("request"), "response": finding.get("response")})
    entries: List[Dict[str, Any]] = []
    for entry in raw_lists:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request") if isinstance(entry.get("request"), dict) else None
        resp = entry.get("response") if isinstance(entry.get("response"), dict) else None
        if req is None or resp is None:
            if isinstance(entry.get("source"), str) and entry.get("source") == "observed_hit" and resp:
                req = req or {}
            else:
                continue
        if entry.get("verified") is False:
            continue
        url = str((req or {}).get("url") or (req or {}).get("path") or "")
        method = str((req or {}).get("method") or "").upper()
        status = (resp or {}).get("status")
        try:
            status_i = int(status or 0)
        except Exception:
            status_i = 0
        body = str((resp or {}).get("body") or (resp or {}).get("body_snippet") or (resp or {}).get("snippet") or "")
        length = (resp or {}).get("length")
        # Bound proof must identify the request and carry an observed response.
        if not url and not method:
            continue
        if status_i <= 0 and not body and length in (None, 0):
            continue
        if str((resp or {}).get("error") or "").strip():
            continue
        entries.append(
            {
                "request": req or {},
                "response": resp or {},
                "purpose": entry.get("purpose") or "proof",
                "verified": entry.get("verified", True),
                "payload": entry.get("payload") or finding.get("payload") or "",
                "source": entry.get("source") or "finding",
            }
        )
    return entries


def _hit_to_evidence_entry(hit: Dict[str, Any], finding: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if not isinstance(hit, dict):
        return None
    status = hit.get("status")
    body = str(hit.get("body_snippet") or hit.get("body") or "")
    if not status and not body:
        return None
    url = str(hit.get("url") or hit.get("endpoint") or hit.get("target_label") or finding.get("url") or "")
    method = str(hit.get("target_method") or hit.get("method") or "GET").upper()
    if not url:
        return None
    return {
        "request": {"method": method, "url": url, "headers": {}, "body": hit.get("request_body")},
        "response": {
            "status": status,
            "length": hit.get("length"),
            "body": body,
            "content_type": hit.get("content_type") or "",
        },
        "purpose": "observed_hit",
        "verified": True,
        "payload": hit.get("payload") or finding.get("payload") or "",
        "source": "observed_hit",
        "signals": list(hit.get("signals") or []),
    }


def _match_observed_hit(finding: Dict[str, Any], observed_hits: Optional[Iterable[Dict[str, Any]]]) -> Optional[Dict[str, Any]]:
    if not observed_hits or not isinstance(finding, dict):
        return None
    fp = str(finding.get("payload") or "")
    candidates = [h for h in (observed_hits or []) if isinstance(h, dict)]
    if fp:
        for h in candidates:
            if str(h.get("payload") or "") == fp:
                return h
    title_ep = _finding_endpoint_key(finding)
    for h in candidates:
        if title_ep and _finding_endpoint_key({"payload": h.get("url") or h.get("endpoint") or "", "title": h.get("target_label") or "", "evidence": ""}).startswith(title_ep[:40]):
            if h.get("signals"):
                return h
    return None


def independent_corroboration(
    finding: Dict[str, Any],
    observed_hits: Optional[Iterable[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Count independent reproductions/payloads supporting a finding."""
    entries = finding_bound_evidence(finding)
    for hit in observed_hits or []:
        if not isinstance(hit, dict):
            continue
        if str(hit.get("payload") or "") == str(finding.get("payload") or "") and finding.get("payload"):
            entry = _hit_to_evidence_entry(hit, finding)
            if entry:
                entries.append(entry)
    payloads: set = set()
    response_sigs: set = set()
    evidence_sigs: set = set()
    for e in entries:
        p = str(e.get("payload") or "")
        if p:
            payloads.add(p)
        req = e.get("request") or {}
        resp = e.get("response") or {}
        body = str(resp.get("body") or resp.get("body_snippet") or "")
        body_hash = hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()[:16] if body else ""
        sig = (str(req.get("url") or ""), str(req.get("body") or "")[:100], resp.get("status"), body_hash or resp.get("length"))
        response_sigs.add(sig)
        evidence_sigs.add((p, sig))
    for occ in finding.get("occurrences") or []:
        if isinstance(occ, dict) and occ.get("payload"):
            payloads.add(str(occ.get("payload")))
    distinct = max(len(payloads), len(response_sigs), len(evidence_sigs))
    signals = []
    data = finding.get("data") if isinstance(finding.get("data"), dict) else {}
    signals.extend(data.get("signals") or finding.get("signals") or [])
    for e in entries:
        if isinstance(e.get("signals"), (list, tuple)):
            signals.extend(e.get("signals") or [])
    strong = any(
        any(hint in str(s).lower() for hint in ("canary", "math_eval", "command_injection", "uid", "private_key", "sql_error", "lfi_file_content"))
        for s in signals
    )
    return {
        "corroborated": distinct >= 2,
        "independent_count": distinct,
        "distinct_payloads": sorted(payloads)[:8],
        "distinct_responses": len(response_sigs),
        "strong_deterministic_signal": bool(strong),
        "evidence_entries": len(entries),
    }


def evaluate_evidence(
    finding: Dict[str, Any],
    *,
    observed_hit: Optional[Dict[str, Any]] = None,
    observed_hits: Optional[Iterable[Dict[str, Any]]] = None,
    baseline: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Deterministic evidence evaluation: unsupported evidence is never confirmed."""
    f = finding if isinstance(finding, dict) else {}
    entries = finding_bound_evidence(f)
    if observed_hit is not None:
        hit_entry = _hit_to_evidence_entry(observed_hit, f)
        if hit_entry:
            entries.append(hit_entry)
    elif observed_hits is not None:
        matched = _match_observed_hit(f, observed_hits)
        if matched:
            hit_entry = _hit_to_evidence_entry(matched, f)
            if hit_entry:
                entries.append(hit_entry)
    reasons: List[str] = []
    if not entries:
        result = {
            "supported": False,
            "confirmed": False,
            "promotion_tier": "lead",
            "reasons": ["missing_bound_request_response_evidence"],
            "evidence_count": 0,
            "independent_count": 0,
            "confidence": min(0.5, float(f.get("confidence") or 0.5)),
            "deterministic": bool(f.get("deterministic")),
        }
        return result
    if f.get("baseline_drift") or (isinstance(baseline, dict) and baseline.get("drift")):
        reasons.append("baseline_drift_requires_revalidation")
        drift = True
    else:
        drift = False
    corr = independent_corroboration(f, observed_hits=observed_hits)
    # Add observed_hit into corroboration count implicitly and include its
    # deterministic signal markers in the strong-evidence check.
    if observed_hit is not None:
        corr["evidence_entries"] = max(1, int(corr.get("evidence_entries") or 0))
        hit_signals = list(observed_hit.get("signals") or [])
        if any(
            any(hint in str(s).lower() for hint in ("canary", "math_eval", "command_injection", "uid", "private_key", "sql_error", "lfi_file_content"))
            for s in hit_signals
        ):
            corr["strong_deterministic_signal"] = True
    deterministic = bool(f.get("deterministic"))
    strong = bool(corr.get("strong_deterministic_signal"))
    try:
        base_conf = float(f.get("confidence", 0.5))
    except Exception:
        base_conf = 0.5
    if drift:
        tier = "needs_revalidation"
        confirmed = False
        reasons.append("baseline_drift")
        confidence = min(base_conf, 0.45)
    else:
        if strong:
            tier = "confirmed"
        elif corr.get("independent_count", 0) >= 2:
            tier = "confirmed" if (deterministic or base_conf >= 0.75 or strong) else "corroborated"
        elif deterministic:
            tier = "observed"
        else:
            tier = "observed"
        confirmed = tier in CONFIRMED_PROMOTION_TIERS
        if not confirmed:
            reasons.append("insufficient_support")
        confidence = base_conf
        if deterministic:
            confidence += 0.08
        if corr.get("corroborated"):
            confidence += 0.07
        if not confirmed:
            confidence = min(confidence, 0.49)
        confidence = round(max(0.0, min(0.99, confidence)), 3)
    if corr.get("independent_count", 0) >= 2:
        reasons.append("independent_corroboration")
    if len(entries) > 1:
        reasons.append("multiple_evidence_entries")
    return {
        "supported": True,
        "confirmed": confirmed,
        "promotion_tier": tier,
        "reasons": reasons,
        "evidence_count": len(entries),
        "independent_count": int(corr.get("independent_count") or 0),
        "corroboration": corr,
        "confidence": confidence,
        "deterministic": deterministic,
    }


def assign_promotion_tier(
    finding: Dict[str, Any],
    evaluation: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Apply confidence + promotion tier from deterministic evidence evaluation."""
    out = copy.deepcopy(finding) if isinstance(finding, dict) else {}
    ev = evaluation if isinstance(evaluation, dict) else evaluate_evidence(out)
    out["promotion_tier"] = ev.get("promotion_tier") or "lead"
    out["promotion_tier_rank"] = PROMOTION_TIERS.index(out["promotion_tier"]) if out["promotion_tier"] in PROMOTION_TIERS else 0
    out["confidence"] = ev.get("confidence", out.get("confidence", 0.5))
    out["evidence_evaluation"] = {
        "supported": bool(ev.get("supported")),
        "confirmed": bool(ev.get("confirmed")),
        "reasons": list(ev.get("reasons") or []),
        "evidence_count": int(ev.get("evidence_count") or 0),
        "independent_count": int(ev.get("independent_count") or 0),
    }
    if ev.get("confirmed"):
        out["verified"] = True
    elif out.get("promotion_tier") in ("lead", "needs_revalidation"):
        out["verified"] = False
        if not out.get("lead_reason"):
            out["lead_reason"] = "; ".join(ev.get("reasons") or ["unsupported_evidence"])[:160]
    if isinstance(ev.get("corroboration"), dict):
        out["corroboration"] = ev["corroboration"]
    return out


def baseline_drift_check(
    saved_baseline: Optional[Dict[str, Any]],
    current_baseline: Optional[Dict[str, Any]],
    *,
    length_tolerance: float = 0.25,
) -> Dict[str, Any]:
    """Deterministic baseline-drift comparison between two baseline samples."""
    saved = saved_baseline if isinstance(saved_baseline, dict) else {}
    cur = current_baseline if isinstance(current_baseline, dict) else {}
    if not saved or not cur:
        return {"drift": False, "reasons": [], "saved": saved, "current": cur}
    reasons: List[str] = []
    s_status, c_status = saved.get("status"), cur.get("status")
    if s_status is not None and c_status is not None and s_status != c_status:
        reasons.append("status_changed")
    s_norm, c_norm = str(saved.get("norm_hash") or ""), str(cur.get("norm_hash") or "")
    if s_norm and c_norm and s_norm != c_norm:
        reasons.append("norm_hash_changed")
    s_shape, c_shape = str(saved.get("shape_signature") or ""), str(cur.get("shape_signature") or "")
    if s_shape and c_shape and s_shape != c_shape:
        reasons.append("shape_signature_changed")
    s_len, c_len = saved.get("length"), cur.get("length")
    if s_len is not None and c_len is not None:
        try:
            s_i, c_i = int(s_len), int(c_len)
            threshold = max(48.0, abs(s_i) * float(length_tolerance))
            if abs(c_i - s_i) > threshold and not (s_norm and c_norm and s_norm == c_norm):
                reasons.append(f"length_shift:{s_i}->{c_i}")
        except Exception:
            pass
    return {
        "drift": bool(reasons),
        "reasons": reasons,
        "saved": {k: saved.get(k) for k in ("status", "length", "norm_hash", "shape_signature") if k in saved},
        "current": {k: cur.get(k) for k in ("status", "length", "norm_hash", "shape_signature") if k in cur},
        "length_tolerance": length_tolerance,
    }


class BaselineTracker:
    """Keeps an initial baseline and reports drift on later baseline snapshots."""

    def __init__(self, baseline: Optional[Dict[str, Any]] = None, *, length_tolerance: float = 0.25) -> None:
        self.initial = copy.deepcopy(baseline) if isinstance(baseline, dict) else {}
        self.current = copy.deepcopy(self.initial)
        self.length_tolerance = length_tolerance
        self.history: List[Dict[str, Any]] = []

    def update(self, baseline: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        current = baseline if isinstance(baseline, dict) else {}
        drift = baseline_drift_check(self.current or self.initial, current, length_tolerance=self.length_tolerance)
        self.history.append({"at": _utc_iso_now(), "drift": drift})
        self.current = copy.deepcopy(current)
        return drift


def enforce_baseline_drift_protection(
    findings: List[Dict[str, Any]],
    leads: List[Dict[str, Any]],
    previous_baseline: Optional[Dict[str, Any]],
    current_baseline: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Demote findings to leads when the baseline drifted (needs revalidation)."""
    drift = baseline_drift_check(previous_baseline, current_baseline)
    demoted: List[Dict[str, Any]] = []
    if drift.get("drift"):
        kept: List[Dict[str, Any]] = []
        for f in findings or []:
            if not isinstance(f, dict):
                continue
            item = copy.deepcopy(f)
            item["baseline_drift"] = True
            item["baseline_drift_reasons"] = list(drift.get("reasons") or [])
            item["promotion_tier"] = "needs_revalidation"
            item["verified"] = False
            item.setdefault("lead_reason", "baseline_drift: " + ",".join(drift.get("reasons") or []))
            record_reproduction(item, "baseline_drift", note="baseline drifted; finding demoted for revalidation")
            leads.append(item)
            demoted.append(item)
        findings[:] = kept
    return {"drift": drift, "demoted_count": len(demoted), "demoted": demoted}


def reproduction_history(finding: Dict[str, Any]) -> List[Dict[str, Any]]:
    if not isinstance(finding, dict):
        return []
    hist = finding.get("reproduction_history")
    return list(hist) if isinstance(hist, list) else []


def record_reproduction(
    finding: Dict[str, Any],
    outcome: str,
    *,
    status: Any = None,
    note: str = "",
    evidence: Optional[Any] = None,
    confidence: Optional[float] = None,
) -> Dict[str, Any]:
    """Append a bounded reproduction-history record to a finding."""
    if not isinstance(finding, dict):
        return {}
    norm_outcome = str(outcome or "unknown").strip().lower().replace("-", "_").replace(" ", "_")
    entry: Dict[str, Any] = {
        "at": _utc_iso_now(),
        "outcome": norm_outcome,
        "status": status,
        "note": str(note or "")[:240],
    }
    if confidence is not None:
        try:
            entry["confidence"] = round(float(confidence), 3)
        except Exception:
            pass
    if evidence is not None:
        try:
            entry["evidence_hash"] = hashlib.sha256(
                json.dumps(evidence, sort_keys=True, default=str).encode("utf-8", "replace")
            ).hexdigest()[:16]
        except Exception:
            entry["evidence_hash"] = ""
    hist = list(finding.get("reproduction_history") or [])
    hist.append(entry)
    finding["reproduction_history"] = hist[-20:]
    finding["reproduction_count"] = len(finding["reproduction_history"])
    finding["last_reproduction"] = entry
    if norm_outcome in _POSITIVE_OUTCOMES:
        finding["last_reproduced_at"] = entry["at"]
        finding["reproduction_status"] = "reproduced"
    elif norm_outcome in _NEGATIVE_OUTCOMES:
        finding["last_failed_reproduction_at"] = entry["at"]
        finding["reproduction_status"] = "not_reproduced"
    return entry


def root_cause_key(finding: Dict[str, Any]) -> str:
    """Deterministic root-cause identity for dedupe (family + endpoint + param)."""
    if not isinstance(finding, dict):
        return ""
    fam = finding_family(finding)
    ep = _finding_endpoint_key(finding)
    if ep:
        ep = re.sub(r"/\d+(?=/|$|\?)", "/{id}", ep)
        ep = re.sub(r"/[0-9a-f]{8}-[0-9a-f-]{27,}(?=/|$|\?)", "/{id}", ep, flags=re.I)
        ep = ep.split("?", 1)[0].rstrip("/") or "/"
    data = finding.get("data") if isinstance(finding.get("data"), dict) else {}
    param = str(data.get("param") or finding.get("param") or "")
    if not param:
        payload = str(finding.get("payload") or "")
        m = re.search(r"[?&]([A-Za-z_][A-Za-z0-9_.-]{0,39})=", payload)
        if m:
            param = m.group(1)
    parts = [fam]
    if ep:
        parts.append(ep.lower())
    if param:
        parts.append(param.lower())
    return "|".join(parts)


def apply_evidence_intelligence(
    findings: List[Dict[str, Any]],
    leads: Optional[List[Dict[str, Any]]] = None,
    *,
    observed_hits: Optional[Iterable[Dict[str, Any]]] = None,
    baseline: Optional[Dict[str, Any]] = None,
    baseline_current: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Evaluate all findings deterministically; demote unsupported to leads."""
    lead_list = leads if isinstance(leads, list) else []
    hits = list(observed_hits or [])
    drift = None
    if baseline is not None and baseline_current is not None:
        drift = baseline_drift_check(baseline, baseline_current)
    confirmed: List[Dict[str, Any]] = []
    decisions: List[Dict[str, Any]] = []
    for raw in findings or []:
        if not isinstance(raw, dict):
            continue
        f = copy.deepcopy(raw)
        matched = _match_observed_hit(f, hits)
        ev = evaluate_evidence(f, observed_hit=matched, baseline=drift)
        tiered = assign_promotion_tier(f, ev)
        tiered.setdefault("root_cause_key", root_cause_key(tiered))
        if ev.get("confirmed"):
            if not reproduction_history(tiered):
                record_reproduction(
                    tiered,
                    "confirmed" if ev.get("promotion_tier") in ("confirmed", "corroborated") else "reproduced",
                    status=(matched or {}).get("status"),
                    note=f"evidence tier={ev.get('promotion_tier')}",
                    evidence=(matched or {}).get("signals"),
                )
            confirmed.append(tiered)
        else:
            lead_item = tiered
            lead_item["promotion_tier"] = ev.get("promotion_tier") or "lead"
            if not lead_item.get("lead_reason"):
                lead_item["lead_reason"] = "; ".join(ev.get("reasons") or ["unsupported_evidence"])[:160]
            lead_list.append(lead_item)
        decisions.append(
            {
                "title": str(f.get("title") or "")[:120],
                "category": f.get("category"),
                "supported": bool(ev.get("supported")),
                "confirmed": bool(ev.get("confirmed")),
                "promotion_tier": ev.get("promotion_tier"),
                "reasons": list(ev.get("reasons") or []),
            }
        )
    result = {
        "confirmed": confirmed,
        "leads": lead_list,
        "decisions": decisions,
        "confirmed_count": len(confirmed),
        "lead_count": len(lead_list),
        "baseline_drift": drift,
    }
    if drift and drift.get("drift"):
        enforce_baseline_drift_protection(confirmed, lead_list, baseline, baseline_current)
        result["confirmed"] = confirmed
        result["leads"] = lead_list
        result["confirmed_count"] = len(confirmed)
        result["lead_count"] = len(lead_list)
        result["demoted_by_baseline_drift"] = True
    return result


class OutcomeFeedbackStore:
    """Persistent outcome feedback that adjusts future candidate prioritization."""

    def __init__(self, path: Optional[str] = None) -> None:
        self.path = path
        self.records: List[Dict[str, Any]] = []
        if path and os.path.exists(path):
            self.load()

    @staticmethod
    def _norm_outcome(outcome: Any) -> str:
        return str(outcome or "unknown").strip().lower().replace("-", "_").replace(" ", "_")

    def record(
        self,
        *,
        category: str = "",
        endpoint: str = "",
        param: str = "",
        technique: str = "",
        outcome: str = "unknown",
        weight: float = 1.0,
        note: str = "",
    ) -> Dict[str, Any]:
        entry = {
            "at": _utc_iso_now(),
            "category": str(category or "").lower()[:80],
            "endpoint": str(endpoint or "")[:240],
            "param": str(param or "")[:120],
            "technique": str(technique or "")[:120],
            "outcome": self._norm_outcome(outcome),
            "weight": round(float(weight or 1.0), 3),
            "note": str(note or "")[:200],
        }
        self.records.append(entry)
        if len(self.records) > 1000:
            self.records = self.records[-1000:]
        self.save()
        return entry

    def record_finding(self, finding: Dict[str, Any], outcome: str = "confirmed", weight: float = 1.0) -> Dict[str, Any]:
        if not isinstance(finding, dict):
            return {}
        ep = _finding_endpoint_key(finding)
        data = finding.get("data") if isinstance(finding.get("data"), dict) else {}
        return self.record(
            category=str(finding.get("category") or ""),
            endpoint=ep,
            param=str(data.get("param") or finding.get("param") or ""),
            technique=str(finding.get("technique") or ""),
            outcome=outcome,
            weight=weight,
        )

    def _stats(self) -> Dict[str, Dict[str, Any]]:
        stats: Dict[str, Dict[str, Any]] = {}
        for rec in self.records:
            outcome = rec.get("outcome") or ""
            weight = float(rec.get("weight") or 1.0)
            if outcome in _POSITIVE_OUTCOMES:
                delta = 1.0 * weight
            elif outcome in _NEGATIVE_OUTCOMES:
                delta = -1.0 * weight
            else:
                delta = 0.0
            keys = []
            if rec.get("category"):
                keys.append("cat:" + rec["category"])
            if rec.get("param"):
                keys.append("param:" + rec["param"].lower())
            if rec.get("endpoint"):
                keys.append("ep:" + rec["endpoint"].lower())
            if rec.get("technique"):
                keys.append("tech:" + rec["technique"].lower())
            # Exemplar allow/deny tracking for fast contextual matching.
            exemplar = str(rec.get("technique") or rec.get("category") or rec.get("param") or "")
            for key in keys:
                item = stats.setdefault(key, {"positive": 0.0, "negative": 0.0, "score": 0.0, "count": 0})
                if delta > 0:
                    item["positive"] += delta
                elif delta < 0:
                    item["negative"] += abs(delta)
                item["score"] += delta
                item["count"] += 1
            if exemplar:
                ex_key = "ex:" + exemplar.lower() + ":" + outcome
                item = stats.setdefault(ex_key, {"positive": 0.0, "negative": 0.0, "score": 0.0, "count": 0})
                if delta > 0:
                    item["positive"] += delta
                elif delta < 0:
                    item["negative"] += abs(delta)
                item["score"] += delta
                item["count"] += 1
        return {k: {**v, "score": round(v["score"], 3), "success_rate": round(v["positive"] / (v["positive"] + v["negative"]), 3) if (v["positive"] + v["negative"]) else 0.5} for k, v in stats.items()}

    def summary(self, limit: int = 20) -> Dict[str, Any]:
        stats = self._stats()
        return {
            "total": len(self.records),
            "positive": sum(1 for r in self.records if r.get("outcome") in _POSITIVE_OUTCOMES),
            "negative": sum(1 for r in self.records if r.get("outcome") in _NEGATIVE_OUTCOMES),
            "stats": dict(list(stats.items())[:60]),
            "recent": self.records[-max(1, int(limit or 20)):],
        }

    def priority_adjustment(self, candidate: Dict[str, Any]) -> float:
        if not isinstance(candidate, dict):
            return 0.0
        stats = self._stats()
        adj = 0.0
        cat = str(candidate.get("category") or "").lower()
        if cat and f"cat:{cat}" in stats:
            adj += 3.0 * max(-1.5, min(1.5, stats[f"cat:{cat}"]["score"]))
        param = str(candidate.get("param") or candidate.get("parameter") or "").lower()
        if param and f"param:{param}" in stats:
            adj += 2.0 * max(-1.5, min(1.5, stats[f"param:{param}"]["score"]))
        for key in ("endpoint", "url", "path", "target"):
            val = str(candidate.get(key) or "").lower()
            if val and f"ep:{val}" in stats:
                adj += 1.5 * max(-1.5, min(1.5, stats[f"ep:{val}"]["score"]))
                break
        tech = str(candidate.get("technique") or "").lower()
        if tech and f"tech:{tech}" in stats:
            adj += 1.0 * max(-1.0, min(1.0, stats[f"tech:{tech}"]["score"]))
        return round(max(-8.0, min(8.0, adj)), 3)

    def prioritize(self, candidates: Iterable[Any]) -> List[Any]:
        items = list(candidates or [])
        indexed = []
        for idx, cand in enumerate(items):
            try:
                base = float((cand or {}).get("priority") or (cand or {}).get("risk_score") or 5) if isinstance(cand, dict) else 5.0
            except Exception:
                base = 5.0
            adj = self.priority_adjustment(cand) if isinstance(cand, dict) else 0.0
            indexed.append((-(base + adj), idx, cand))
        indexed.sort(key=lambda x: (x[0], x[1]))
        return [x[2] for x in indexed]

    def context_summary(self, limit: int = 8) -> Dict[str, Any]:
        s = self.summary(limit=limit)
        return {"total_outcomes": s["total"], "positive": s["positive"], "negative": s["negative"], "recent": s["recent"][:limit]}

    def to_dict(self) -> Dict[str, Any]:
        return {"schema_version": 1, "kind": "zipia_outcome_feedback", "records": self.records}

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

    def load(self) -> None:
        if not self.path or not os.path.exists(self.path):
            return
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict) and isinstance(data.get("records"), list):
                self.records = list(data.get("records") or [])
        except Exception:
            return


def _same_root_cause(old: Dict[str, Any], new: Dict[str, Any]) -> bool:
    fam = finding_family(new)
    if finding_family(old) != fam:
        return False
    if _evidence_v7_on():
        old_key = str(old.get("root_cause_key") or root_cause_key(old))
        new_key = str(new.get("root_cause_key") or root_cause_key(new))
        if old_key and new_key and "|" in old_key and "|" in new_key:
            old_parts = old_key.split("|")
            new_parts = new_key.split("|")
            # family + endpoint must match when present on both sides.
            if len(old_parts) >= 2 and len(new_parts) >= 2 and old_parts[1] != new_parts[1]:
                return False
            # Different parameters on the same endpoint are distinct root causes.
            if len(old_parts) >= 3 and len(new_parts) >= 3 and old_parts[2] != new_parts[2]:
                return False
    if fam in ("access-control", "directory-listing", "sensitive-data"):
        old_ep = _finding_endpoint_key(old)
        new_ep = _finding_endpoint_key(new)
        if old_ep and new_ep and old_ep != new_ep:
            return False
    return True


def merge_findings(existing: List[Dict[str, Any]], new_raw: Iterable[Any]) -> List[Dict[str, Any]]:
    v7_on = _evidence_v7_on()

    def exact_key(f: Dict[str, Any]) -> Tuple[str, str, str, str, str]:
        return (
            str(f.get("title") or "").lower(),
            str(f.get("payload") or ""),
            str(f.get("category") or "").lower(),
            str(f.get("identity") or ""),
            str(f.get("evidence") or "")[:240],
        )

    seen = {exact_key(f) for f in existing}
    for raw in new_raw:
        f = normalize_finding(raw)
        if not f:
            continue
        if v7_on and not f.get("root_cause_key"):
            f["root_cause_key"] = root_cause_key(f)
        key = exact_key(f)
        if key in seen:
            if v7_on:
                # Same exact observation: record reproduction history on the
                # existing finding instead of silently dropping the repeat.
                for old in existing:
                    if exact_key(old) == key:
                        hist = list(old.get("reproduction_history") or [])
                        hist.extend(list(f.get("reproduction_history") or []))
                        if hist:
                            old["reproduction_history"] = hist[-20:]
                            old["reproduction_count"] = len(old["reproduction_history"])
                        new_occ = _occurrence_entry(f)
                        occs = list(old.get("occurrences") or [_occurrence_entry(old)])
                        if not any(
                            o.get("payload") == new_occ["payload"]
                            and o.get("evidence") == new_occ["evidence"]
                            and o.get("identity") == new_occ["identity"]
                            for o in occs
                        ):
                            occs.append(new_occ)
                            old["occurrences"] = occs[:25]
                        break
            continue
        target_idx = None
        for i, old in enumerate(existing):
            if _same_root_cause(old, f):
                target_idx = i
                break
        if target_idx is None:
            f["occurrences"] = [_occurrence_entry(f)]
            seen.add(key)
            existing.append(f)
            continue
        old = existing[target_idx]
        old_occs = list(old.get("occurrences") or [_occurrence_entry(old)])
        new_occ = _occurrence_entry(f)
        if not any(
            o.get("payload") == new_occ["payload"]
            and o.get("evidence") == new_occ["evidence"]
            and o.get("identity") == new_occ["identity"]
            for o in old_occs
        ):
            old_occs.append(new_occ)
        old_occs = old_occs[:25]

        def rank(item: Dict[str, Any]) -> Tuple[int, float, int]:
            return (
                SEVERITY_ORDER.get(item.get("severity"), 9),
                -float(item.get("confidence", 0.5)),
                0 if item.get("deterministic") else 1,
            )

        chosen = f if rank(f) < rank(old) else old
        if chosen is f and old.get("deterministic") and not chosen.get("deterministic"):
            chosen["deterministic"] = True
        if chosen is old and f.get("oast_evidence") and not old.get("oast_evidence"):
            chosen["oast_evidence"] = f["oast_evidence"]
        if chosen is f and old.get("oast_evidence") and not chosen.get("oast_evidence"):
            chosen["oast_evidence"] = old["oast_evidence"]
        refs: List[str] = []
        for r in (old.get("owasp_refs") or []) + (f.get("owasp_refs") or []):
            if r not in refs:
                refs.append(r)
        chosen["owasp_refs"] = refs[:8]
        chosen["occurrences"] = old_occs
        if v7_on:
            chosen.setdefault("root_cause_key", root_cause_key(chosen))
            merged_hist = list(old.get("reproduction_history") or []) + list(f.get("reproduction_history") or [])
            if merged_hist:
                chosen["reproduction_history"] = merged_hist[-20:]
                chosen["reproduction_count"] = len(chosen["reproduction_history"])
            if f.get("corroboration") and not chosen.get("corroboration"):
                chosen["corroboration"] = f["corroboration"]
        existing[target_idx] = chosen
        seen.add(key)
    existing.sort(
        key=lambda f: (
            SEVERITY_ORDER.get(f.get("severity"), 9),
            -float(f.get("confidence", 0.5)),
            0 if f.get("deterministic") else 1,
        )
    )
    for f in existing:
        if not f.get("occurrences"):
            f["occurrences"] = [_occurrence_entry(f)]
    return existing


# v7 canonical evidence intelligence (new zipia_evidence.py is the source of
# truth for evidence binding, confidence levels, precision tracking and
# retest feedback; rebind the legacy in-file definitions so all runtime code
# and public exports use the canonical implementation when ZIPIA_V7 is on).
_legacy_finding_bound_evidence = finding_bound_evidence
_legacy_independent_corroboration = independent_corroboration
_legacy_evaluate_evidence = evaluate_evidence
_legacy_assign_promotion_tier = assign_promotion_tier
_legacy_baseline_drift_check = baseline_drift_check
_legacy_enforce_baseline_drift_protection = enforce_baseline_drift_protection
_legacy_reproduction_history = reproduction_history
_legacy_record_reproduction = record_reproduction
_legacy_root_cause_key = root_cause_key
_legacy_apply_evidence_intelligence = apply_evidence_intelligence
_legacy_merge_findings = merge_findings
_legacy_same_root_cause = _same_root_cause
_legacy_normalize_finding = normalize_finding
_legacy_outcome_feedback_store = OutcomeFeedbackStore
_legacy_baseline_tracker = BaselineTracker

from zipia_evidence import (  # noqa: E402
    BaselineTracker as _CanonicalBaselineTracker,
    CONFIRMED_OUTCOMES as _CANONICAL_CONFIRMED_OUTCOMES,
    CONFIRMED_PROMOTION_TIERS as _CANONICAL_CONFIRMED_TIERS,
    CONFIDENCE_LEVEL_RANK,
    CONFIDENCE_LEVELS,
    FALSE_POSITIVE_OUTCOMES as _CANONICAL_FALSE_POSITIVE_OUTCOMES,
    MAX_RETEST_ATTEMPTS,
    OutcomeFeedbackStore as _CanonicalOutcomeFeedbackStore,
    PROMOTION_TIERS as _CANONICAL_PROMOTION_TIERS,
    apply_evidence_intelligence as _canonical_apply_evidence_intelligence,
    assign_promotion_tier as _canonical_assign_promotion_tier,
    baseline_drift_check as _canonical_baseline_drift_check,
    cheap_anomaly_retest,
    classify_confidence_level,
    compute_precision,
    confidence_level,
    enforce_baseline_drift_protection as _canonical_enforce_baseline_drift_protection,
    evaluate_evidence as _canonical_evaluate_evidence,
    finding_bound_evidence as _canonical_finding_bound_evidence,
    independent_corroboration as _canonical_independent_corroboration,
    merge_findings as _canonical_merge_findings,
    normalize_finding as _canonical_normalize_finding,
    _same_root_cause as _canonical_same_root_cause,
    oracle_corroboration,
    precision_summary,
    record_reproduction as _canonical_record_reproduction,
    record_retest_feedback,
    reproduction_history as _canonical_reproduction_history,
    retest_anomaly,
    root_cause_key as _canonical_root_cause_key,
)

PROMOTION_TIERS = _CANONICAL_PROMOTION_TIERS
CONFIRMED_PROMOTION_TIERS = _CANONICAL_CONFIRMED_TIERS
BaselineTracker = _CanonicalBaselineTracker
OutcomeFeedbackStore = _CanonicalOutcomeFeedbackStore


def _v7_evidence_dispatch(canonical: Any, legacy: Any, name: str) -> Any:
    def _wrapped(*args: Any, **kwargs: Any) -> Any:
        return canonical(*args, **kwargs) if _evidence_v7_on() else legacy(*args, **kwargs)

    _wrapped.__name__ = name
    _wrapped.__doc__ = getattr(canonical, "__doc__", "")
    _wrapped._canonical = canonical  # type: ignore[attr-defined]
    _wrapped._legacy = legacy  # type: ignore[attr-defined]
    return _wrapped


normalize_finding = _v7_evidence_dispatch(_canonical_normalize_finding, _legacy_normalize_finding, "normalize_finding")
finding_bound_evidence = _v7_evidence_dispatch(_canonical_finding_bound_evidence, _legacy_finding_bound_evidence, "finding_bound_evidence")
independent_corroboration = _v7_evidence_dispatch(_canonical_independent_corroboration, _legacy_independent_corroboration, "independent_corroboration")
evaluate_evidence = _v7_evidence_dispatch(_canonical_evaluate_evidence, _legacy_evaluate_evidence, "evaluate_evidence")
assign_promotion_tier = _v7_evidence_dispatch(_canonical_assign_promotion_tier, _legacy_assign_promotion_tier, "assign_promotion_tier")
baseline_drift_check = _v7_evidence_dispatch(_canonical_baseline_drift_check, _legacy_baseline_drift_check, "baseline_drift_check")
enforce_baseline_drift_protection = _v7_evidence_dispatch(_canonical_enforce_baseline_drift_protection, _legacy_enforce_baseline_drift_protection, "enforce_baseline_drift_protection")
reproduction_history = _v7_evidence_dispatch(_canonical_reproduction_history, _legacy_reproduction_history, "reproduction_history")
record_reproduction = _v7_evidence_dispatch(_canonical_record_reproduction, _legacy_record_reproduction, "record_reproduction")
root_cause_key = _v7_evidence_dispatch(_canonical_root_cause_key, _legacy_root_cause_key, "root_cause_key")
apply_evidence_intelligence = _v7_evidence_dispatch(_canonical_apply_evidence_intelligence, _legacy_apply_evidence_intelligence, "apply_evidence_intelligence")
merge_findings = _v7_evidence_dispatch(_canonical_merge_findings, _legacy_merge_findings, "merge_findings")
_same_root_cause = _v7_evidence_dispatch(_canonical_same_root_cause, _legacy_same_root_cause, "_same_root_cause")


def dedupe_observed_hits(items: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Canonical dedupe for the observed-hits ledger/counts."""
    seen: set = set()
    out: List[Dict[str, Any]] = []
    for h in items or []:
        if not isinstance(h, dict):
            continue
        key = (
            str(h.get("payload") or ""),
            h.get("status"),
            h.get("length"),
            tuple(h.get("signals") or []),
            bool(h.get("baseline_like")),
            str(h.get("body_snippet") or "")[:160],
        )
        if key in seen:
            continue
        seen.add(key)
        out.append(h)
    return out


def _deterministic_marker(hit: Dict[str, Any], signal: str, snippet: str) -> str:
    markers = hit.get("signal_markers")
    if isinstance(markers, dict) and markers.get(signal):
        return str(redact_sensitive_text(str(markers.get(signal))))[:120]
    if signal == "directory_listing_detected":
        return detect_directory_listing_marker(snippet) or "Index of /"
    if signal == "flag_exposure":
        m = FLAG_RE.search(snippet)
        return m.group(0)[:120] if m else "flag-shaped token"
    if signal == "private_key_material":
        m = PRIVATE_KEY_MARKER_RE.search(snippet)
        return m.group(0)[:120] if m else "PRIVATE KEY"
    if signal == "sensitive_credential_material":
        for m in CREDENTIAL_JSON_RE.finditer(snippet):
            return f'"{m.group("key")}":'
        for m in CREDENTIAL_ENV_RE.finditer(snippet):
            return f"{m.group('key')}{m.group('sep')}"
        return "secret assignment marker"
    if signal.startswith("sql_error_signature:"):
        suffix = signal.split(":", 1)[1].strip()
        m = SQL_ERROR_RE.search(snippet)
        return (m.group(0) if m else suffix or "SQL error")[:120]
    if signal == "possible_lfi_file_content":
        for marker in LFI_MARKERS:
            if marker in snippet:
                return marker[:120]
        return "local file content marker"
    if signal.startswith("possible_template_math_eval_"):
        return signal.rsplit("_", 1)[-1][:40]
    if signal == "possible_command_injection_uid":
        m = RCE_RE.search(snippet)
        return (m.group(0) if m else "uid=")[:120]
    return signal


def _deterministic_covered(
    existing: Dict[str, Any], family: str, payload: str, target_label: str
) -> bool:
    if finding_family(existing) != family:
        return False
    if str(existing.get("payload") or "").strip() == str(payload or "").strip():
        return True
    ep_new = _finding_endpoint_key(
        {"payload": payload, "title": target_label, "evidence": ""}
    )
    ep_old = _finding_endpoint_key(existing)
    return bool(ep_new and ep_old and ep_new == ep_old)


SQL_PAYLOAD_METACHAR_RE = re.compile(
    r"['\"`;)]|--|/\*|%27|%22|%2d%2d|%3b|%29|"
    r"\b(?:or|and|union|select|order|sleep|benchmark|waitfor|cast|substr|sqlite_version)\b",
    re.I,
)


def promote_deterministic_findings(
    enriched_hits: Iterable[Dict[str, Any]],
    findings: List[Dict[str, Any]],
    target_label: str = "",
) -> List[Dict[str, Any]]:
    """Promote high-precision observed signals to deterministic findings.

    Deterministic promotion never relies on model confidence for evidence
    gating: each finding requires an observed signal from the live response
    and a payload/response condition that excludes baseline-like noise. SQL
    injection and verbose SQL error disclosure are emitted as distinct root
    causes (parameterized query vs error handling) rather than merged.
    """
    new_candidates: List[Dict[str, Any]] = []
    seen_candidates: set = set()
    for hit in enriched_hits or []:
        if not isinstance(hit, dict):
            continue
        if hit.get("baseline_like"):
            continue
        signals = list(hit.get("signals") or [])
        deterministic_hit = any(
            sig in DETERMINISTIC_CONTENT_SIGNALS
            or sig.startswith(BODY_CANARY_SIGNAL_PREFIXES)
            for sig in signals
        )
        if not deterministic_hit:
            anomaly = promote_anomaly_finding(hit, target_label)
            if isinstance(anomaly, dict):
                anomaly = normalize_finding(anomaly) or anomaly
                fam = finding_family(anomaly)
                covered = any(
                    finding_family(existing) == fam and _same_root_cause(existing, anomaly)
                    for existing in list(findings) + list(new_candidates)
                )
                if not covered:
                    if not anomaly.get("owasp_refs"):
                        anomaly["owasp_refs"] = derive_owasp_refs(
                            str(anomaly.get("category") or fam), str(anomaly.get("title") or "")
                        )
                    key = ("anomaly", str(anomaly.get("payload") or ""), str(anomaly.get("title") or ""))
                    if key not in seen_candidates:
                        seen_candidates.add(key)
                        new_candidates.append(anomaly)
            continue
        payload = str(hit.get("payload") or "")
        status = hit.get("status")
        length = hit.get("length")
        raw_snippet = str(hit.get("body_snippet") or "")
        target_host_path = _finding_endpoint_key(
            {"payload": target_label, "title": target_label, "evidence": ""}
        )

        def add_candidate(
            family: str,
            category: str,
            title: str,
            severity: str,
            confidence: float,
            recommendation: str,
            signal: str,
            marker: str,
            snippet: str,
            candidate_payload: str = "",
            evidence_override: str = "",
        ) -> None:
            use_payload = candidate_payload or payload
            cand_key = (family, use_payload.strip())
            if cand_key in seen_candidates:
                return
            for f in list(findings) + new_candidates:
                if finding_family(f) != family:
                    continue
                if family in ("sqli", "info", "ssti", "lfi", "cmdi"):
                    # One deterministic candidate per single-target root cause; model
                    # findings and later payload variants merge as occurrences.
                    return
                if _deterministic_covered(f, family, use_payload, target_label):
                    return
            seen_candidates.add(cand_key)
            evidence = evidence_override or (
                f"HTTP {status}, {length}B; signal={signal}; marker={marker}; "
                f"snippet={snippet!r}"
            )
            new_candidates.append(
                {
                    "title": title,
                    "severity": severity,
                    "confidence": confidence,
                    "category": category,
                    "payload": use_payload[:500],
                    "identity": str(hit.get("identity") or "")[:60],
                    "evidence": str(redact_sensitive_text(evidence))[:1000],
                    "recommendation": recommendation,
                    "owasp_refs": derive_owasp_refs(category, title),
                    "deterministic": True,
                }
            )

        target_path = target_label or "(unknown)"
        try:
            if target_label.startswith(("http://", "https://")):
                target_path = urlparse(target_label).path or target_label
        except Exception:
            pass
        before_new = len(new_candidates)
        for signal in signals:
            if signal == "directory_listing_detected":
                marker = _deterministic_marker(hit, signal, raw_snippet)
                snippet = str(redact_sensitive_text(redacted_snippet_around(raw_snippet, marker, limit=220)))
                shown = (payload.strip() if payload and payload != "__zipia_baseline__" else "") or target_path or "(unknown)"
                if shown and not shown.startswith("/") and re.match(r"^[A-Za-z0-9_.-]+/?$", shown):
                    shown = "/" + shown.lstrip("/")
                add_candidate(
                    "directory-listing",
                    "directory_listing",
                    f"Directory listing exposed at {shown[:120]}",
                    "medium",
                    0.9,
                    "Disable directory indexes on the web server and remove unintended "
                    "files/directories from public web roots.",
                    signal,
                    marker,
                    snippet,
                )
            elif signal == "private_key_material":
                marker = _deterministic_marker(hit, signal, raw_snippet)
                snippet = str(redact_sensitive_text(redacted_snippet_around(raw_snippet, marker, limit=220)))
                add_candidate(
                    "sensitive-data",
                    "sensitive_data_exposure",
                    "Private key material exposed in HTTP response"
                    + (f" for payload {payload[:100]}" if payload else ""),
                    "high",
                    0.97,
                    "Revoke and rotate the exposed key immediately; remove private key material "
                    "from web-accessible responses and storage.",
                    signal,
                    marker,
                    snippet,
                )
            elif signal == "flag_exposure":
                marker = _deterministic_marker(hit, signal, raw_snippet)
                snippet = str(redact_sensitive_text(redacted_snippet_around(raw_snippet, marker, limit=220)))
                shown = target_path[:120] if target_path and target_path != "(unknown)" else (target_label or "endpoint")
                add_candidate(
                    "sensitive-data",
                    "sensitive_data_exposure",
                    f"Flag-shaped sensitive token exposed in HTTP response at {shown}",
                    "high",
                    0.94,
                    "Remove flag-shaped secrets/tokens from public responses, rotate exposed values, "
                    "and enforce access control on the data source.",
                    signal,
                    marker,
                    snippet,
                    evidence_override=f"HTTP {status}, {length}B; signal={signal}; observed_flag={marker}; snippet={snippet!r}",
                )
            elif signal == "sensitive_credential_material":
                marker = _deterministic_marker(hit, signal, raw_snippet)
                snippet = str(redact_sensitive_text(redacted_snippet_around(raw_snippet, marker, limit=220)))
                exposure = None
                try:
                    resp_obj = hit.get("_response") if isinstance(hit.get("_response"), dict) else {}
                    raw_full = str(resp_obj.get("body") or hit.get("body") or raw_snippet)
                    exp_headers = resp_obj.get("headers") if isinstance(resp_obj.get("headers"), dict) else {}
                    if raw_full.strip().startswith(("{", "[")):
                        exposure = analyze_json_sensitive_exposure(raw_full, exp_headers)
                except Exception:
                    exposure = None
                title = (
                    "Sensitive credential material exposed in HTTP response at "
                    f"{target_path[:120]}"
                    + (f" (payload {payload[:100]})" if payload and payload != "__zipia_baseline__" else "")
                )
                recommendation = (
                    "Rotate the exposed credentials immediately, remove secrets from responses "
                    "and source, and load them from a secrets manager."
                )
                evidence_override = ""
                if exposure and (
                    exposure.get("weak_md5_password_count")
                    or exposure.get("admin_account_count")
                    or exposure.get("deluxe_token_value_count")
                ):
                    parts = []
                    if exposure.get("weak_md5_password_count"):
                        parts.append("password hashes")
                    if exposure.get("admin_account_count"):
                        parts.append("admin role")
                    if exposure.get("deluxe_token_value_count"):
                        parts.append("deluxe tokens")
                    subject = " and ".join(parts[:-1]) + (", and " + parts[-1] if len(parts) > 1 else (parts[0] if parts else "sensitive credential material"))
                    req_obj = hit.get("_request") if isinstance(hit.get("_request"), dict) else {}
                    req_headers = req_obj.get("headers") if isinstance(req_obj.get("headers"), dict) else {}
                    authed = any(str(k).lower() in ("authorization", "cookie", "x-api-key") for k in req_headers)
                    title = f"{'' if authed else 'Unauthenticated '}exposure of {subject} at {target_path[:120]}"
                    recommendation = (
                        "Enforce authentication and object-level authorization on the endpoint; replace raw model "
                        "serialization with explicit response DTOs/field allowlists; migrate password storage to salted "
                        "adaptive hashing (Argon2id/bcrypt/scrypt) instead of unsalted MD5; rotate/invalidate exposed "
                        "credentials and deluxeToken values; tighten CORS to explicit trusted origins; add regression tests."
                    )
                    admin = exposure.get("representative_admin") or {}
                    ev_lines = [
                        f"HTTP {status}, {length}B; {exposure.get('record_count')} records in "
                        f"`{exposure.get('record_container')}` with {exposure.get('embedded_object_count')} embedded "
                        f"`{exposure.get('embedded_object_key')}` objects for {exposure.get('unique_account_count')} accounts.",
                        f"Embedded fields: {', '.join(exposure.get('embedded_field_names') or [])}.",
                        f"Admin account: id={admin.get('id', '')}, username={admin.get('username', '')}, role=admin; "
                        f"masked password hash={exposure.get('admin_masked_password', '')}.",
                        f"Deluxe tokens: {exposure.get('deluxe_token_value_count')} non-empty values "
                        f"({exposure.get('unique_deluxe_token_count')} unique); representative masked value="
                        f"{exposure.get('representative_masked_deluxe_token', '')}; representative masked password="
                        f"{exposure.get('deluxe_masked_password', '')}.",
                    ]
                    if exposure.get("cors_allow_origin"):
                        ev_lines.append(f"CORS: Access-Control-Allow-Origin: {exposure.get('cors_allow_origin')}.")
                    evidence_override = " ".join(ev_lines)
                add_candidate(
                    "sensitive-data",
                    "sensitive_data_exposure",
                    title,
                    "high",
                    0.93,
                    recommendation,
                    signal,
                    marker,
                    snippet,
                    evidence_override=evidence_override,
                )
            elif signal == "verbose_error_disclosure":
                marker = _deterministic_marker(hit, signal, raw_snippet)
                snippet = str(redact_sensitive_text(redacted_snippet_around(raw_snippet, marker, limit=220)))
                add_candidate(
                    "info",
                    "information_disclosure",
                    f"Verbose error/stack trace disclosure on {target_label or 'endpoint'}",
                    "medium",
                    0.84,
                    "Return generic error responses and log detailed errors server-side.",
                    signal,
                    marker,
                    snippet,
                )
            elif signal == "possible_auth_bypass":
                marker = "session/token issued"
                snippet = str(redact_sensitive_text(redacted_snippet_around(raw_snippet, "", limit=220)))
                location = target_host_path or target_label or "authentication endpoint"
                add_candidate(
                    "auth-bypass",
                    "authentication_bypass",
                    f"Authentication bypass: denied baseline request succeeded on {location[:140]}",
                    "high",
                    0.9,
                    "Validate credentials server-side without string concatenation; issue sessions only after "
                    "successful authentication and apply consistent denial behavior.",
                    signal,
                    marker,
                    snippet,
                )
            elif signal.startswith("sql_error_signature:"):
                decoded_payload = _decoded_variants(payload)
                if not SQL_PAYLOAD_METACHAR_RE.search(decoded_payload):
                    continue
                marker = _deterministic_marker(hit, signal, raw_snippet)
                snippet = str(redact_sensitive_text(redacted_snippet_around(raw_snippet, marker, limit=220)))
                if not snippet.strip():
                    snippet = str(redact_sensitive_text(raw_snippet[:220]))
                location = target_host_path or target_label or "target parameter"
                # 1) SQL injection: attacker-controlled SQL metacharacter reaches the DB parser.
                add_candidate(
                    "sqli",
                    "sqli",
                    f"SQL injection in {location[:140]} (database error evidence)",
                    "high",
                    0.88,
                    "Use parameterized queries/ORM bindings instead of concatenating input into SQL; "
                    "reject malformed search/filter syntax before it reaches the database.",
                    signal,
                    marker,
                    snippet,
                )
                # 2) Verbose SQL error disclosure: separate root cause and remediation.
                add_candidate(
                    "info",
                    "information_disclosure",
                    f"Verbose SQL error disclosure in response for {location[:140]}",
                    "medium",
                    0.9,
                    "Disable detailed database errors and stack traces in production responses; "
                    "log them server-side with a generic client error.",
                    signal,
                    marker,
                    snippet,
                )
            elif signal.startswith("possible_template_math_eval_"):
                marker = _deterministic_marker(hit, signal, raw_snippet)
                snippet = str(redact_sensitive_text(redacted_snippet_around(raw_snippet, marker, limit=220)))
                add_candidate(
                    "ssti",
                    "ssti",
                    "Server-side template injection confirmed by evaluated arithmetic canary",
                    "high",
                    0.92,
                    "Render user input only as data, not as template source; use sandboxed templates "
                    "and strict input allowlists.",
                    signal,
                    marker,
                    snippet,
                )
            elif signal == "possible_lfi_file_content":
                marker = _deterministic_marker(hit, signal, raw_snippet)
                snippet = str(redact_sensitive_text(redacted_snippet_around(raw_snippet, marker, limit=220)))
                add_candidate(
                    "lfi",
                    "lfi",
                    "Local file inclusion/path traversal confirmed by file content marker",
                    "high",
                    0.92,
                    "Resolve paths against an allowlisted base directory and reject traversal sequences.",
                    signal,
                    marker,
                    snippet,
                )
            elif signal == "possible_command_injection_uid":
                marker = _deterministic_marker(hit, signal, raw_snippet)
                snippet = str(redact_sensitive_text(redacted_snippet_around(raw_snippet, marker, limit=220)))
                add_candidate(
                    "cmdi",
                    "command_injection",
                    "OS command injection confirmed by command output canary",
                    "critical",
                    0.95,
                    "Avoid shell invocation with user input; use argument-array APIs and strict allowlists.",
                    signal,
                    marker,
                    snippet,
                )
            elif signal == "possible_unescaped_xss_reflection":
                marker = _deterministic_marker(hit, signal, raw_snippet)
                snippet = str(redact_sensitive_text(redacted_snippet_around(raw_snippet, marker, limit=220)))
                add_candidate(
                    "xss",
                    "xss",
                    f"Unescaped input reflection in response for {target_label or 'target parameter'}",
                    "medium",
                    0.87,
                    "Apply context-aware output encoding and a restrictive Content-Security-Policy.",
                    signal,
                    marker,
                    snippet,
                )
            elif signal == "possible_open_redirect_location":
                marker = str(hit.get("location") or "Location header")[:120]
                add_candidate(
                    "open_redirect",
                    "open_redirect",
                    f"Open redirect via Location header for {target_label or 'target parameter'}",
                    "medium",
                    0.86,
                    "Allowlist redirect destinations and reject external/protocol-relative URLs.",
                    signal,
                    marker,
                    raw_snippet[:220],
                )
            elif signal == "possible_crlf_header_injection":
                add_candidate(
                    "crlf",
                    "crlf",
                    f"HTTP header injection/response splitting for {target_label or 'target parameter'}",
                    "medium",
                    0.85,
                    "Strip CR/LF from header-bound input and validate against an allowlist.",
                    signal,
                    "header injection marker",
                    raw_snippet[:220],
                )
            elif signal == "possible_ssrf_metadata_response":
                marker = _deterministic_marker(hit, signal, raw_snippet)
                snippet = str(redact_sensitive_text(redacted_snippet_around(raw_snippet, marker, limit=220)))
                add_candidate(
                    "ssrf",
                    "ssrf",
                    f"SSRF metadata response observed for {target_label or 'target parameter'}",
                    "high",
                    0.9,
                    "Allowlist outbound destinations and block metadata/link-local ranges.",
                    signal,
                    marker,
                    snippet,
                )
        # Promote high-signal observed anomalies / verbose errors that do not
        # match the narrow deterministic content signals above instead of
        # dropping them when the model stays silent.
        if len(new_candidates) == before_new:
            anomaly = promote_anomaly_finding(hit, target_label)
            if isinstance(anomaly, dict):
                anomaly = normalize_finding(anomaly) or anomaly
                fam = finding_family(anomaly)
                covered = any(
                    finding_family(existing) == fam and _same_root_cause(existing, anomaly)
                    for existing in list(findings) + list(new_candidates)
                )
                if not covered:
                    if not anomaly.get("owasp_refs"):
                        anomaly["owasp_refs"] = derive_owasp_refs(
                            str(anomaly.get("category") or fam), str(anomaly.get("title") or "")
                        )
                    key = ("anomaly", str(anomaly.get("payload") or ""), str(anomaly.get("title") or ""))
                    if key not in seen_candidates:
                        seen_candidates.add(key)
                        new_candidates.append(anomaly)
    if not new_candidates:
        return findings
    return merge_findings(findings, new_candidates)


def passive_blindspot_review(
    target_url: str,
    template: Optional[RequestTemplate] = None,
    baseline: Optional[Dict[str, Any]] = None,
    *,
    mapped: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Pre-fuzz observation/blindspot review of baseline and mapped surface."""
    base = baseline if isinstance(baseline, dict) else {}
    body = str(base.get("_raw_body") or base.get("body") or "")
    headers = base.get("_raw_headers") if isinstance(base.get("_raw_headers"), dict) else {}
    signals = [
        s
        for s in canary_signals("", body, headers=headers, target_url=target_url)
        if s in ("flag_exposure", "sensitive_credential_material", "private_key_material", "verbose_error_disclosure")
    ]
    mapped = mapped if isinstance(mapped, dict) else {}
    endpoints = mapped.get("endpoints") or []
    forms = [
        ep for ep in endpoints
        if isinstance(ep, dict) and (ep.get("has_body") or any(
            isinstance(p, dict) and p.get("location") in ("form", "json") for p in (ep.get("params") or [])
        ))
    ]
    apis = [
        ep for ep in endpoints
        if isinstance(ep, dict) and re.search(r"/(?:api|rest|graphql|v\d+)(?:/|$)", str(ep.get("path") or ""), re.I)
    ]
    custom_headers = list(mapped.get("custom_headers") or [])
    checks = {
        "baseline_content_review": bool(body),
        "baseline_flag_exposure": "flag_exposure" in signals,
        "baseline_credential_exposure": "sensitive_credential_material" in signals,
        "baseline_private_key_exposure": "private_key_material" in signals,
        "baseline_verbose_error": "verbose_error_disclosure" in signals,
        "forms_surface": bool(forms) or bool(template and str(getattr(template, "method", "")).upper() in ("POST", "PUT", "PATCH")),
        "api_surface": bool(apis),
        "custom_headers": bool(custom_headers),
    }
    blindspots = []
    if base and not body:
        blindspots.append("empty_baseline_body")
    if signals:
        blindspots.append("baseline_exposure_check_required")
    if base and base.get("status") in (401, 403):
        blindspots.append("auth_or_access_control_response")
    if not base.get("status"):
        blindspots.append("baseline_unreachable")
    return {
        "checks": checks,
        "baseline_signals": signals,
        "blindspots": blindspots,
        "surfaces": {
            "endpoints": len(endpoints),
            "forms": len(forms),
            "apis": len(apis),
            "custom_headers": len(custom_headers),
        },
    }


def baseline_public(baseline: Dict[str, Any]) -> Dict[str, Any]:
    keep = (
        "status",
        "length",
        "words",
        "lines",
        "content_type",
        "location",
        "snippet",
        "headers_selected",
        "observations",
        "error",
    )
    return {k: baseline.get(k) for k in keep if k in baseline}


def brain_context(
    tmpl: RequestTemplate,
    baseline: Dict[str, Any],
    identities_public: List[Dict[str, Any]],
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    headers_safe = [{"name": k, "has_fuzz": "FUZZ" in v} for k, v in tmpl.headers]
    ctx: Dict[str, Any] = {
        "keyword": tmpl.keyword,
        "url_template": tmpl.url,
        "method": tmpl.method,
        "fuzz_in_url": tmpl.fuzz_in_url(),
        "fuzz_locations": [
            loc
            for loc, present in (
                ("url", "FUZZ" in tmpl.url),
                ("header", any("FUZZ" in v for _, v in tmpl.headers)),
                ("body", bool(tmpl.data and "FUZZ" in (tmpl.data or ""))),
            )
            if present
        ],
        "request_headers": headers_safe,
        "body_template": (tmpl.data or "")[:300],
        "baseline": {
            k: baseline.get(k)
            for k in ("status", "length", "words", "lines", "content_type", "location", "snippet", "error")
            if k in baseline
        },
        "identities": identities_public,
    }
    if extra:
        for k, v in extra.items():
            if isinstance(v, str):
                ctx[k] = v[:600]
            else:
                ctx[k] = v
    return ctx


# ---------------------------------------------------------------------------
# Identity helpers
# ---------------------------------------------------------------------------
def parse_cookie_pairs(cookie_str: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for part in (cookie_str or "").split(";"):
        if "=" in part:
            k, v = part.strip().split("=", 1)
            out[k] = v
    return out


def resolve_cli_secret(value: Optional[str], option_name: str) -> Optional[str]:
    """Resolve a CLI secret from literal, @file, env:VAR or $VAR. Never logs values."""
    if value is None:
        return None
    if not isinstance(value, str):
        value = str(value)
    if value.startswith("@"):
        path = value[1:]
        if not path:
            raise SystemExit(f"{option_name}: expected @filepath")
        try:
            with open(os.path.expanduser(path), "r", encoding="utf-8") as fh:
                return fh.read().strip()
        except OSError as exc:
            raise SystemExit(f"{option_name}: cannot read secret file ({exc.strerror or 'error'})") from exc
    if value.startswith("env:"):
        name = value[4:].strip()
        if not name or name not in os.environ:
            raise SystemExit(f"{option_name}: environment variable {name or '?'} is not set")
        return os.environ[name].strip()
    if value.startswith("$") and len(value) > 1 and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", value[1:]):
        name = value[1:]
        if name in os.environ:
            return os.environ[name].strip()
    return value.strip()


def _primary_bearer_arg(args: argparse.Namespace) -> Optional[str]:
    return getattr(args, "bearer", None) or getattr(args, "user1_bearer", None) or getattr(args, "bearer1", None)


def _primary_cookie_arg(args: argparse.Namespace) -> Optional[str]:
    return getattr(args, "cookie", None) or getattr(args, "user1_cookie", None) or getattr(args, "cookie1", None)


def _secondary_bearer_arg(args: argparse.Namespace) -> Optional[str]:
    return getattr(args, "user2_bearer", None) or getattr(args, "bearer2", None)


def _secondary_cookie_arg(args: argparse.Namespace) -> Optional[str]:
    return getattr(args, "user2_cookie", None) or getattr(args, "cookie2", None)


def _resolve_bearer(value: Optional[str], option_name: str) -> Optional[str]:
    resolved = resolve_cli_secret(value, option_name)
    if resolved and resolved.lower().startswith("bearer "):
        resolved = resolved.split(None, 1)[1].strip()
    return resolved


def _resolve_cookie(value: Optional[str], option_name: str) -> Optional[str]:
    resolved = resolve_cli_secret(value, option_name)
    return resolved.strip() if resolved is not None else None


def _canonical_cookie_material(raw_cookie: str) -> str:
    pairs = parse_cookie_pairs(raw_cookie)
    if pairs:
        return ";".join(f"{k}={v}" for k, v in sorted(pairs.items()))
    return raw_cookie


def _raw_credential_material(
    bearer: Optional[str] = None,
    cookie: Optional[str] = None,
    api_key: Optional[str] = None,
    basic_auth: Optional[str] = None,
) -> str:
    parts: List[str] = []
    if bearer:
        parts.append("bearer:" + bearer)
    if cookie:
        parts.append("cookie:" + _canonical_cookie_material(cookie))
    if api_key:
        parts.append("api_key:" + api_key)
    if basic_auth:
        parts.append("basic:" + basic_auth)
    return "\x00".join(parts)


def _login_credential_material(username: Optional[str], password: Optional[str]) -> str:
    return f"credential:{username or ''}\x00{password or ''}"


def _secondary_identity_requested(args: argparse.Namespace) -> bool:
    return bool(
        getattr(args, "user2", None)
        or getattr(args, "password2", None)
        or _secondary_bearer_arg(args)
        or _secondary_cookie_arg(args)
        or getattr(args, "register", False)
    )


def preflight_authz_identities(args: argparse.Namespace) -> Optional[str]:
    """Validate authz identity arguments before any target traffic."""
    want_authz = bool(getattr(args, "authz", False) or getattr(args, "authz_only", False))
    if not want_authz:
        return None
    if getattr(args, "authz_only", False) and not _secondary_identity_requested(args):
        return (
            "authz-only requires two distinct authenticated identities: no secondary identity supplied "
            "(use --user2/--password2, --user2-bearer/--bearer2, --user2-cookie/--cookie2, or --register)"
        )
    p_b = _resolve_bearer(_primary_bearer_arg(args), "--user1-bearer/--bearer")
    p_c = _resolve_cookie(_primary_cookie_arg(args), "--user1-cookie/--cookie")
    s_b = _resolve_bearer(_secondary_bearer_arg(args), "--user2-bearer/--bearer2")
    s_c = _resolve_cookie(_secondary_cookie_arg(args), "--user2-cookie/--cookie2")
    if not (s_b or s_c) and (getattr(args, "user2", None) or getattr(args, "password2", None)):
        if not (getattr(args, "user2", None) and getattr(args, "password2", None)):
            return "both --user2 and --password2 are required for second identity"
    p_raw = _raw_credential_material(
        p_b, p_c, getattr(args, "api_key", None), getattr(args, "basic_auth", None)
    )
    s_raw = _raw_credential_material(s_b, s_c)
    if p_raw and s_raw and credential_fingerprint(p_raw) == credential_fingerprint(s_raw):
        return "authorization testing requires two distinct identities: primary and secondary raw credentials are identical"
    if (
        getattr(args, "user", None)
        and getattr(args, "password", None)
        and getattr(args, "user2", None)
        and getattr(args, "password2", None)
    ):
        m1 = _login_credential_material(args.user, args.password)
        m2 = _login_credential_material(args.user2, args.password2)
        if credential_fingerprint(m1) == credential_fingerprint(m2):
            return "authorization testing requires two distinct identities: primary and secondary credentials are identical"
    return None


def identity_is_usable(identity: Optional[Identity]) -> bool:
    if identity is None:
        return False
    return bool(
        identity.authenticated
        and identity.verified
        and (identity.cookies or identity.headers or identity.basic_auth or identity.username or identity.password)
    )


def authz_validation_error(
    args: argparse.Namespace, primary: Identity, secondary: Optional[Identity]
) -> Optional[str]:
    want_authz = bool(getattr(args, "authz", False) or getattr(args, "authz_only", False))
    if not want_authz:
        return None
    fp1 = identity_credential_fingerprint(primary)
    fp2 = identity_credential_fingerprint(secondary) if secondary is not None else ""
    if secondary is not None and fp1 and fp2 and fp1 == fp2:
        return "authorization testing requires two distinct identities: primary and secondary credential fingerprints are identical"
    if getattr(args, "authz_only", False):
        if secondary is None:
            return (
                "authz-only requires two distinct authenticated identities: secondary identity missing "
                "(use --user2/--password2, --user2-bearer/--bearer2, --user2-cookie/--cookie2, or --register)"
            )
        if not identity_is_usable(primary):
            return "authz-only requires an authenticated, verified primary identity (primary credentials missing or verification failed)"
        if not identity_is_usable(secondary):
            return (
                "authz-only requires an authenticated, verified secondary identity "
                "(secondary credentials missing or verification failed/rejected; check --user2-bearer/--user2-cookie/--user2/--password2)"
            )
        if not fp1 or not fp2:
            return "authz-only requires credential fingerprints for both primary and secondary identities"
        if fp1 == fp2:
            return "authorization testing requires two distinct identities: primary and secondary credential fingerprints are identical"
    return None


def setup_identities(
    args: argparse.Namespace, tmpl: RequestTemplate, brain: Brain
) -> Tuple[Identity, Optional[Identity]]:
    verify_tls = not args.insecure
    preflight = preflight_authz_identities(args)
    if preflight:
        print(f"[!] {preflight}", file=sys.stderr)
        raise SystemExit(2)
    # Primary identity
    primary = Identity(
        name="primary",
        username=getattr(args, "user", None),
        password=getattr(args, "password", None),
        login_url=getattr(args, "login_url", None),
    )
    raw_bearer = _resolve_bearer(_primary_bearer_arg(args), "--user1-bearer/--bearer")
    raw_cookie = _resolve_cookie(_primary_cookie_arg(args), "--user1-cookie/--cookie")
    has_raw = False
    raw_parts: List[str] = []
    raw_mode = ""
    if raw_bearer:
        primary.headers["Authorization"] = f"Bearer {raw_bearer}"
        raw_parts.append("bearer:" + raw_bearer)
        raw_mode = "bearer"
        has_raw = True
    if getattr(args, "api_key", None):
        if ":" in args.api_key:
            k, v = args.api_key.split(":", 1)
            primary.headers[k.strip()] = v.strip()
        else:
            primary.headers["X-API-Key"] = args.api_key
        raw_parts.append("api_key:" + str(args.api_key))
        if not raw_mode:
            raw_mode = "credential"
        has_raw = True
    if getattr(args, "basic_auth", None):
        if ":" not in args.basic_auth:
            raise SystemExit("--basic-auth expects user:pass")
        u, p = args.basic_auth.split(":", 1)
        primary.basic_auth = (u, p)
        primary.headers["Authorization"] = "Basic " + base64.b64encode(f"{u}:{p}".encode()).decode()
        raw_parts.append("basic:" + str(args.basic_auth))
        if not raw_mode:
            raw_mode = "credential"
        has_raw = True
    if raw_cookie:
        primary.cookies.update(parse_cookie_pairs(raw_cookie))
        primary.cookie_override = True
        raw_parts.append("cookie:" + _canonical_cookie_material(raw_cookie))
        if not raw_mode:
            raw_mode = "cookie"
        has_raw = True

    if has_raw:
        primary.auth_mode = raw_mode or "credential"
        primary.credential_fingerprint = credential_fingerprint("\x00".join(raw_parts))
        primary.authenticated = True
        primary.verified = verify_identity(
            primary, tmpl.url, keyword=tmpl.keyword, timeout=args.timeout, verify_tls=verify_tls
        )
        primary.notes.append("raw credentials supplied via CLI")
        if not primary.verified:
            primary.notes.append("primary raw credential verification failed (identity rejected or unusable)")
    elif getattr(args, "register", False):
        # With --register, supplied credentials (if complete) are tried as login
        # first, then registration is attempted while preserving any supplied
        # username (and generating only a missing password).
        if getattr(args, "user", None) and getattr(args, "password", None):
            authenticate(
                primary,
                tmpl.url,
                login_url=getattr(args, "login_url", None),
                timeout=args.timeout,
                verify_tls=verify_tls,
                brain=brain,
                keyword=tmpl.keyword,
            )
        if not primary.authenticated:
            register_identity(
                primary,
                tmpl.url,
                register_url=getattr(args, "register_url", None),
                timeout=args.timeout,
                verify_tls=verify_tls,
                brain=brain,
                keyword=tmpl.keyword,
            )
        primary.auth_mode = "credential"
        primary.credential_fingerprint = credential_fingerprint(
            _login_credential_material(primary.username, primary.password)
        )
    elif getattr(args, "user", None) or getattr(args, "password", None):
        if not (getattr(args, "user", None) and getattr(args, "password", None)):
            raise SystemExit("both --user and --password are required for form login")
        authenticate(
            primary,
            tmpl.url,
            login_url=getattr(args, "login_url", None),
            timeout=args.timeout,
            verify_tls=verify_tls,
            brain=brain,
            keyword=tmpl.keyword,
        )
        primary.auth_mode = "credential"
        primary.credential_fingerprint = credential_fingerprint(
            _login_credential_material(primary.username, primary.password)
        )
    else:
        primary.auth_mode = "anonymous"
        primary.notes.append("no credentials supplied; running unauthenticated")

    # Secondary identity for authorization differential testing
    secondary: Optional[Identity] = None
    want_secondary = bool(getattr(args, "authz", False) or getattr(args, "authz_only", False))
    if want_secondary:
        raw2_bearer = _resolve_bearer(_secondary_bearer_arg(args), "--user2-bearer/--bearer2")
        raw2_cookie = _resolve_cookie(_secondary_cookie_arg(args), "--user2-cookie/--cookie2")
        if raw2_bearer or raw2_cookie:
            secondary = Identity(
                name="secondary",
                username=getattr(args, "user2", None),
                login_url=getattr(args, "login_url2", None) or getattr(args, "login_url", None),
            )
            sec_parts: List[str] = []
            sec_mode = ""
            if raw2_bearer:
                secondary.headers["Authorization"] = f"Bearer {raw2_bearer}"
                sec_parts.append("bearer:" + raw2_bearer)
                sec_mode = "bearer"
            if raw2_cookie:
                secondary.cookies.update(parse_cookie_pairs(raw2_cookie))
                secondary.cookie_override = True
                sec_parts.append("cookie:" + _canonical_cookie_material(raw2_cookie))
                if not sec_mode:
                    sec_mode = "cookie"
            secondary.auth_mode = sec_mode or "credential"
            secondary.credential_fingerprint = credential_fingerprint("\x00".join(sec_parts))
            secondary.authenticated = True
            secondary.verified = verify_identity(
                secondary, tmpl.url, keyword=tmpl.keyword, timeout=args.timeout, verify_tls=verify_tls
            )
            secondary.notes.append("raw secondary credentials supplied via CLI")
            if not secondary.verified:
                secondary.notes.append(
                    "secondary raw credential verification failed (identity rejected or unusable)"
                )
        elif getattr(args, "user2", None) or getattr(args, "password2", None):
            if not (getattr(args, "user2", None) and getattr(args, "password2", None)):
                raise SystemExit("both --user2 and --password2 are required for second identity")
            secondary = Identity(
                name="secondary",
                username=args.user2,
                password=args.password2,
                login_url=getattr(args, "login_url2", None) or getattr(args, "login_url", None),
            )
            authenticate(
                secondary,
                tmpl.url,
                login_url=secondary.login_url,
                timeout=args.timeout,
                verify_tls=verify_tls,
                brain=brain,
                keyword=tmpl.keyword,
            )
            secondary.auth_mode = "credential"
            secondary.credential_fingerprint = credential_fingerprint(
                _login_credential_material(secondary.username, secondary.password)
            )
        elif getattr(args, "register", False):
            secondary = Identity(name="secondary")
            register_identity(
                secondary,
                tmpl.url,
                register_url=getattr(args, "register_url", None),
                timeout=args.timeout,
                verify_tls=verify_tls,
                brain=brain,
                keyword=tmpl.keyword,
            )
            secondary.auth_mode = "credential"
            secondary.credential_fingerprint = credential_fingerprint(
                _login_credential_material(secondary.username, secondary.password)
            )
    validation = authz_validation_error(args, primary, secondary)
    if validation:
        print(f"[!] {validation}", file=sys.stderr)
        raise SystemExit(2)
    return primary, secondary


def refresh_identity(
    identity: Identity, tmpl: RequestTemplate, args: argparse.Namespace, brain: Brain
) -> bool:
    if not (identity.username and identity.password):
        return False
    verify_tls = not args.insecure
    fresh = Identity(
        name=identity.name,
        username=identity.username,
        password=identity.password,
        login_url=identity.login_url or args.login_url,
    )
    authenticate(
        fresh,
        tmpl.url,
        login_url=fresh.login_url,
        timeout=args.timeout,
        verify_tls=verify_tls,
        brain=brain,
        keyword=tmpl.keyword,
    )
    if fresh.authenticated:
        identity.cookies = fresh.cookies
        identity.headers = fresh.headers
        identity.verified = fresh.verified
        identity.authenticated = fresh.authenticated
        identity.notes.extend(fresh.notes)
        return True
    return False


def identities_public(primary: Identity, secondary: Optional[Identity]) -> List[Dict[str, Any]]:
    out = [primary.public()]
    if secondary:
        out.append(secondary.public())
    out.append(
        {
            "name": "anonymous",
            "username": None,
            "authenticated": False,
            "verified": False,
            "auth_mode": "anonymous",
            "credential_fingerprint": "",
        }
    )
    return out


SENSITIVE_RESPONSE_KEYS = {
    "password",
    "passwd",
    "secret",
    "ssn",
    "credit_card",
    "creditcard",
    "api_key",
    "apikey",
    "private_key",
    "access_token",
    "refresh_token",
}


def _collect_sensitive_keys(obj: Any, found: Optional[set] = None) -> set:
    if found is None:
        found = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in SENSITIVE_RESPONSE_KEYS:
                found.add(str(k))
            if isinstance(v, (dict, list)):
                _collect_sensitive_keys(v, found)
    elif isinstance(obj, list):
        for v in obj:
            if isinstance(v, (dict, list)):
                _collect_sensitive_keys(v, found)
    return found


def run_framework_passive_checks(
    args: argparse.Namespace,
    tmpl: RequestTemplate,
    base_cookie: str,
    primary: Identity,
    baseline: Dict[str, Any],
    selection: Dict[str, Any],
) -> Tuple[List[Dict[str, Any]], List[str], Dict[str, bool]]:
    """Deterministic checks used by -owasp / -apisec / -webapi modes."""
    verify_tls = not args.insecure
    owasp_sel = set(selection.get("owasp") or [])
    api_sel = set(selection.get("apisec") or [])
    findings: List[Dict[str, Any]] = []
    extra_notes: List[str] = []
    flags: Dict[str, bool] = {
        "passive_ran": False,
        "sensitive_check_ran": False,
        "inventory_probe_ran": False,
    }
    origin = f"{urlparse(tmpl.url).scheme}://{urlparse(tmpl.url).netloc}"
    marker_url = tmpl.url.replace(tmpl.keyword, "__zipia_check__")

    if "A02" in owasp_sel or "API8" in owasp_sel:
        flags["passive_ran"] = True
        obs = baseline.get("observations") or []
        if obs:
            extra_notes.extend(o for o in obs if o not in extra_notes)
        else:
            extra_notes.append("No passive security-header observations were detected.")
        # CORS check: only reflected-origin + credentials is a high-confidence finding;
        # wildcard/reflected-without-credentials are passive observations.
        try:
            test_origin = "https://zipia-canary.example"
            hdrs = {"Origin": test_origin}
            if primary:
                hdrs.update(primary.headers)
            cookie = merge_cookie_header(base_cookie, primary)
            if cookie:
                hdrs["Cookie"] = cookie
            resp = zipia_egress.get(marker_url, headers=hdrs, timeout=args.timeout, allow_redirects=False, verify=verify_tls)
            acao = resp.headers.get("access-control-allow-origin", "")
            acac = resp.headers.get("access-control-allow-credentials", "").lower()
            if acao == test_origin and acac == "true":
                findings.append(
                    {
                        "title": "CORS misconfiguration: reflected origin with credentials",
                        "severity": "high",
                        "confidence": 0.95,
                        "category": "cors_misconfiguration",
                        "payload": f"Origin: {test_origin}",
                        "evidence": f"Access-Control-Allow-Origin={acao!r}, Access-Control-Allow-Credentials={acac!r}",
                        "recommendation": "Validate Origin against an exact allowlist; never combine reflected origins with credentials.",
                        "deterministic": True,
                    }
                )
            elif acao == "*":
                extra_notes.append(
                    "passive CORS observation: wildcard Access-Control-Allow-Origin: *"
                    + (" with credentials" if acac == "true" else "")
                )
            elif acao:
                extra_notes.append(
                    f"passive CORS observation: Access-Control-Allow-Origin={acao!r}, "
                    f"Access-Control-Allow-Credentials={acac!r}"
                )
        except requests.RequestException:
            pass

    if "API3" in api_sel or "A04" in owasp_sel or "API1" in api_sel:
        flags["sensitive_check_ran"] = True
        res = perform_request(
            tmpl, primary, base_cookie, "__zipia_baseline__", timeout=args.timeout, verify_tls=verify_tls
        )
        body = res.get("body", "")
        keys: set = set()
        try:
            keys = _collect_sensitive_keys(json.loads(body))
        except Exception:
            # Fallback for non-JSON responses: look for common key:value patterns.
            for k in SENSITIVE_RESPONSE_KEYS:
                if re.search(rf'["\']?{re.escape(k)}["\']?\s*[:=]', body or "", re.I):
                    keys.add(k)
        if keys:
            extra_notes.append(
                "passive data-exposure observation: sensitive-looking response fields present: "
                + ", ".join(sorted(keys)[:10])
            )

    if "API9" in api_sel:
        flags["inventory_probe_ran"] = True
        doc_paths = ["/api-docs", "/api-docs/", "/swagger.json", "/openapi.json", "/swagger-ui.html", "/v3/api-docs", "/api/swagger.json"]
        exposed: List[str] = []
        for path in doc_paths:
            try:
                resp = zipia_egress.get(origin + path, timeout=min(args.timeout, 5), allow_redirects=True, verify=verify_tls)
                low = (resp.text or "").lower()
                if resp.status_code == 200 and any(t in low for t in ("swagger", "openapi", '"paths"', "api-docs")):
                    exposed.append(origin + path)
            except requests.RequestException:
                continue
        if exposed:
            findings.append(
                {
                    "title": "Exposed API documentation / inventory endpoint",
                    "severity": "low",
                    "confidence": 0.9,
                    "category": "api_inventory_exposure",
                    "payload": exposed[0],
                    "evidence": "Reachable API documentation: " + ", ".join(exposed[:5]),
                    "recommendation": "Restrict API docs/specs to authenticated internal users or disable them in production.",
                    "deterministic": True,
                }
            )
            extra_notes.append("Exposed API documentation paths: " + ", ".join(exposed))

    return findings, extra_notes, flags


# ---------------------------------------------------------------------------
# Main fuzzing agent
# ---------------------------------------------------------------------------
def _token_summary_line(usage: Dict[str, Any]) -> str:
    calls = int(usage.get("calls") or 0)
    avg_seconds = round(float(usage.get("wall_seconds", 0)) / calls, 2) if calls else 0
    return (
        f"{usage.get('total_tokens', 0)} (in={usage.get('input_tokens', 0)} "
        f"out={usage.get('output_tokens', 0)} reasoning={usage.get('reasoning_tokens', 0)}) | "
        f"calls={calls} attempts={usage.get('attempts', calls)} "
        f"ok={usage.get('successful_calls', 0)} failed={usage.get('failed_attempts', 0)} "
        f"retries={usage.get('retries', 0)} | avg={avg_seconds}s"
    )


def run_oracle_phase(
    args: argparse.Namespace,
    tmpl: RequestTemplate,
    primary: Optional[Identity],
    base_cookie: str,
    all_enriched: List[Dict[str, Any]],
    findings: List[Dict[str, Any]],
    leads: List[Dict[str, Any]],
    observed_hits: List[Dict[str, Any]],
    dirs: Dict[str, str],
    timings: Dict[str, float],
    verify_tls: bool,
) -> Optional[Dict[str, Any]]:
    """Deterministic verification oracles beyond SSRF OAST.

    Timing (blind SQLi), DOM/static + optional browser XSS, optional concurrent
    state/race and optional second-order delayed observation. A finding is only
    promoted from an oracle when it returns confirmed=True.
    """
    if getattr(args, "no_oracles", False):
        print("[oracles] disabled (--no-oracles)", file=sys.stderr)
        return {"status": "disabled", "checks_count": 0, "confirmed_count": 0, "checks": []}
    oracles_dir = _ensure_subdir(args.output, "oracles")
    dirs["oracles"] = oracles_dir
    started = time.monotonic()
    checks: List[Dict[str, Any]] = []
    new_findings: List[Dict[str, Any]] = []
    new_leads: List[Dict[str, Any]] = []
    probe_timeout = max(2, min(int(getattr(args, "timeout", 10) or 10), 6))

    def probe(payload: str) -> Dict[str, Any]:
        return perform_request(
            tmpl,
            primary,
            base_cookie,
            payload,
            timeout=probe_timeout,
            verify_tls=verify_tls,
        )

    # --- Timing oracle for blind/time-based SQLi candidates -----------------
    timing_candidates: List[Dict[str, Any]] = []
    seen_timing: set = set()
    for h in all_enriched or []:
        payload = str(h.get("payload") or "")
        if not payload or payload in seen_timing:
            continue
        if h.get("baseline_like") and not h.get("signals"):
            continue
        if TIME_BASED_RE.search(payload) or TIME_BASED_RE.search(unquote_plus(unquote(payload))):
            seen_timing.add(payload)
            timing_candidates.append(h)
    if not timing_candidates:
        # When SQL error evidence exists but the model did not propose a
        # time-based probe, synthesize one bounded timing confirmation probe.
        has_sql_evidence = any(
            any(str(s).startswith("sql_error_signature") for s in (h.get("signals") or []))
            for h in (all_enriched or [])
        ) or any(finding_family(f) == "sqli" for f in findings or [])
        if has_sql_evidence:
            timing_candidates = [
                {
                    "payload": "'%20AND%20SLEEP%281%29--",
                    "category": "sqli",
                    "technique": "oracle-synthesized timing confirmation probe",
                    "synthetic_oracle_probe": True,
                }
            ]
    for h in timing_candidates[:2]:
        payload = str(h["payload"])
        try:
            res = timing_oracle(probe, payload, samples=3, min_delta=1.2)
            if h.get("synthetic_oracle_probe"):
                res["synthetic_probe"] = True
        except Exception as exc:
            res = {"type": "timing_blind_sqli", "payload": payload[:200], "confirmed": False, "error": str(exc)[:160]}
        checks.append(res)
        if res.get("confirmed"):
            title = "Blind time-based SQL injection confirmed by timing oracle"
            new_findings.append(
                {
                    "title": title,
                    "severity": "high",
                    "confidence": 0.93,
                    "category": "sqli",
                    "payload": payload,
                    "evidence": f"Timing oracle: {res.get('evidence', '')}; statuses={res.get('statuses')}",
                    "recommendation": "Use parameterized queries/ORM bindings; do not concatenate input into SQL.",
                    "owasp_refs": derive_owasp_refs("sqli", title),
                    "deterministic": True,
                    "oracle": "timing",
                }
            )
    print(
        f"[oracles] timing: {len(timing_candidates[:2])} candidate(s) checked, "
        f"confirmed={sum(1 for c in checks if c.get('type') == 'timing_blind_sqli' and c.get('confirmed'))}",
        file=sys.stderr,
    )

    # --- DOM/static (and optional browser) XSS oracle -----------------------
    xss_candidates = [h for h in (all_enriched or []) if "possible_unescaped_xss_reflection" in (h.get("signals") or [])][:2]
    for h in xss_candidates:
        payload = str(h.get("payload") or "")
        fetched = probe(payload)
        body = fetched.get("body", "")
        res = dom_xss_oracle(payload, body)
        checks.append(res)
        confirmed = bool(res.get("confirmed"))
        browser_res: Optional[Dict[str, Any]] = None
        if getattr(args, "browser_oracle", False) and confirmed:
            url = tmpl.url.replace(tmpl.keyword, payload)
            browser_res = browser_xss_oracle(url, payload[:60], timeout_s=8.0)
            checks.append(browser_res)
            confirmed = bool(browser_res.get("confirmed")) or confirmed
        if confirmed:
            title = "Reflected XSS confirmed in active HTML execution context"
            new_findings.append(
                {
                    "title": title,
                    "severity": "high",
                    "confidence": 0.92 if (browser_res and browser_res.get("confirmed")) else 0.86,
                    "category": "xss",
                    "payload": payload,
                    "evidence": f"XSS oracle: {res.get('evidence', '')}" + (f"; browser: {browser_res.get('evidence')}" if browser_res else ""),
                    "recommendation": "HTML-encode untrusted input in the correct output context and apply a strict CSP; never insert raw input into scripts or event attributes.",
                    "owasp_refs": derive_owasp_refs("xss", title),
                    "deterministic": True,
                    "oracle": "xss_dom",
                }
            )
    if xss_candidates:
        print(f"[oracles] xss: {len(xss_candidates)} reflection candidate(s) checked", file=sys.stderr)

    # --- Optional concurrent state/race oracle ------------------------------
    if getattr(args, "race_oracle", False):
        seed_payload = next((str(h.get("payload")) for h in all_enriched if h.get("payload")), "__zipia_race_probe__")

        def normalized_probe(p: str) -> Dict[str, Any]:
            r = probe(p)
            r = dict(r)
            r["body"] = canonicalize_body(str(r.get("body") or ""), [p])
            return r

        try:
            race_res = race_oracle(normalized_probe, seed_payload, concurrency=5)
        except Exception as exc:
            race_res = {"type": "race_concurrent_state", "payload": seed_payload[:200], "confirmed": False, "error": str(exc)[:160]}
        checks.append(race_res)
        if race_res.get("confirmed"):
            new_leads.append(
                {
                    "title": "Possible race condition: concurrent requests produced inconsistent response states",
                    "severity": "medium",
                    "confidence": 0.6,
                    "category": "race_condition",
                    "payload": seed_payload,
                    "evidence": f"Concurrent state oracle: {race_res.get('evidence', '')}",
                    "recommendation": "Verify state transitions under concurrency and enforce atomic/locked updates.",
                    "lead_reason": "Concurrent read variance can also come from dynamic pages; confirm with state-changing workflow evidence.",
                    "owasp_refs": derive_owasp_refs("race_condition", "race condition"),
                }
            )
        print(f"[oracles] race: confirmed={bool(race_res.get('confirmed'))}", file=sys.stderr)

    # --- Optional second-order delayed observation --------------------------
    second_urls = list(getattr(args, "second_order_url", None) or [])
    if second_urls:
        marker = str(getattr(args, "second_order_marker", "zipia-stored-canary") or "zipia-stored-canary")
        probe_fns = [
            (lambda u=u: fetch_url_with_identity(u, primary, base_cookie, timeout=getattr(args, "timeout", 10), verify_tls=verify_tls))
            for u in second_urls[:8]
        ]
        try:
            so_res = second_order_oracle(probe_fns, marker, delay_s=float(getattr(args, "second_order_delay", 0.0) or 0.0))
        except Exception as exc:
            so_res = {"type": "second_order_stored_observation", "confirmed": False, "error": str(exc)[:160]}
        checks.append(so_res)
        if so_res.get("confirmed"):
            new_leads.append(
                {
                    "title": "Stored payload marker observed on delayed second-order follow-up",
                    "severity": "medium",
                    "confidence": 0.65,
                    "category": "stored_xss",
                    "payload": marker,
                    "evidence": f"Second-order oracle: {so_res.get('evidence', '')}",
                    "recommendation": "Validate stored observations in follow-up endpoints and encode on output.",
                    "lead_reason": "Marker persistence observed; active execution context still requires confirmation.",
                    "owasp_refs": derive_owasp_refs("stored_xss", "stored xss"),
                }
            )
        print(f"[oracles] second-order: urls={len(second_urls)} confirmed={bool(so_res.get('confirmed'))}", file=sys.stderr)

    if new_findings:
        findings[:] = merge_findings(findings, new_findings)
    if new_leads:
        leads[:] = merge_findings(leads, new_leads)
    elapsed_oracle = round(time.monotonic() - started, 3)
    timings["oracles"] = timings.get("oracles", 0.0) + elapsed_oracle
    by_type: Dict[str, int] = {}
    for c in checks:
        t = str(c.get("type") or "unknown")
        by_type[t] = by_type.get(t, 0) + 1
    compact_checks = []
    for c in checks:
        item = {k: v for k, v in c.items() if k not in ("body",)}
        if isinstance(item.get("payload"), str):
            item["payload"] = item["payload"][:200]
        compact_checks.append(item)
    result = {
        "status": "completed",
        "oracles": {
            "timing_blind_sqli": not getattr(args, "no_oracles", False),
            "xss_dom_static": True,
            "xss_browser": bool(getattr(args, "browser_oracle", False)),
            "race_concurrent_state": bool(getattr(args, "race_oracle", False)),
            "second_order": bool(second_urls),
        },
        "checks_count": len(checks),
        "confirmed_count": sum(1 for c in checks if c.get("confirmed")),
        "by_type": by_type,
        "checks": compact_checks,
        "elapsed_seconds": elapsed_oracle,
    }
    result_path = os.path.join(oracles_dir, "oracles_results.json")
    with open(result_path, "w", encoding="utf-8") as fh:
        json.dump(result, fh, ensure_ascii=False, indent=2)
    result["artifact"] = result_path
    return result


def run_pairwise_phase(
    args: argparse.Namespace,
    endpoint_map: Dict[str, Any],
    primary: Optional[Identity],
    base_cookie: str,
    verify_tls: bool,
) -> List[Dict[str, Any]]:
    """Execute a bounded, risk/dependency-guided pairwise probe plan.

    A pair varies two parameters on the same endpoint together.  This is
    intentionally not a Cartesian product; the mapper stores at most a handful
    of high-value pairs in the surface map.
    """
    if getattr(args, "no_pairwise", False):
        return []
    max_pairs = max(0, int(getattr(args, "pairwise_max", 6) or 0))
    plan = list(((endpoint_map.get("test_plan") or {}).get("pairwise") or [])[:max_pairs])
    if not plan:
        return []
    hits: List[Dict[str, Any]] = []
    started = time.monotonic()
    for item in plan:
        req = item
        base = item.get("baseline") or item
        if not req.get("url"):
            continue
        method = str(item.get("method") or "GET").upper()
        probe_tmpl = RequestTemplate(
            url=str(req.get("url") or ""),
            method=method,
            headers=[(str(k), str(v)) for k, v in (req.get("headers") or [])],
            data=req.get("data"),
            keyword="__ZIPIA_PAIR_PROBE__",
        )
        base_tmpl = RequestTemplate(
            url=str(base.get("url") or req.get("url") or ""),
            method=method,
            headers=[(str(k), str(v)) for k, v in (base.get("headers") or req.get("headers") or [])],
            data=base.get("data"),
            keyword="__ZIPIA_PAIR_BASE__",
        )
        try:
            t_baseline = probe_baseline(
                base_tmpl, primary, base_cookie, args.timeout, verify_tls
            )
            raw = [
                {
                    "url": probe_tmpl.url,
                    "payload": str(item.get("payload_a") or ""),
                    "extra_payloads": [str(item.get("payload_b") or "")],
                    "status": 0,
                    "length": 0,
                    "words": 0,
                    "lines": 0,
                    "location": "",
                    "content_type": "",
                    "meta": {
                        "category": "pairwise",
                        "technique": "risk/dependency-guided pairwise parameter probe",
                        "rationale": str(item.get("reason") or ""),
                    },
                    "pairwise": {
                        "plan_id": item.get("id"),
                        "param_a": item.get("param_a"),
                        "location_a": item.get("location_a"),
                        "payload_a": item.get("payload_a"),
                        "param_b": item.get("param_b"),
                        "location_b": item.get("location_b"),
                        "payload_b": item.get("payload_b"),
                    },
                }
            ]
            meta = {
                "target_id": str(item.get("id") or "pair"),
                "target_label": (
                    f"{method} {item.get('path') or ''} "
                    f"[pairwise:{item.get('param_a')}+{item.get('param_b')}]"
                ).strip(),
                "endpoint": str(item.get("endpoint") or item.get("path") or ""),
                "endpoint_id": str(item.get("endpoint_id") or ""),
                "param": f"{item.get('param_a')}+{item.get('param_b')}",
                "location": "pairwise",
                "target_source": "pairwise",
                "target_method": method,
                "risk_tags": list(item.get("tags") or []),
                "risk_score": int(item.get("risk_score") or 0),
            }
            enriched = enrich_ffuf_results(
                args,
                probe_tmpl,
                primary,
                base_cookie,
                t_baseline,
                raw,
                target_meta=meta,
            )
            for h in enriched:
                h["pairwise"] = dict(h.get("pairwise") or {})
                h["pairwise"].update(meta)
            hits.extend(enriched)
        except Exception as exc:
            print(
                f"[pairwise] probe failed for {item.get('id')}: {sanitize_error_message(exc)}",
                file=sys.stderr,
            )
    elapsed = round(time.monotonic() - started, 3)
    print(
        f":: Stage  : 3b/7 pairwise multi-parameter probes ({len(hits)} hit(s) from {len(plan)} pair(s)) in {elapsed}s",
        file=sys.stderr,
    )
    return hits


def run_fuzz(args: argparse.Namespace) -> int:
    run_started = time.monotonic()
    timings: Dict[str, float] = {"ffuf": 0.0, "enrich": 0.0, "auth": 0.0, "mapping": 0.0}
    errors: List[str] = []
    warnings: List[str] = []
    if getattr(args, "authz_only", False):
        args.authz = True
    # Explicit --rounds takes precedence over deep-mode defaults/expansions.
    explicit_rounds = args.rounds is not None
    if args.rounds is None:
        args.rounds = 2
    if getattr(args, "try_harder", False):
        if not explicit_rounds:
            args.rounds = max(args.rounds, 3)
        args.count = max(args.count, 16)
        args.max_analyze_hits = max(args.max_analyze_hits, 16)
        args.authz_count = max(args.authz_count, 16)
    hard_rule = ""
    if getattr(args, "try_harder", False):
        hard_rule = (
            " TRY HARDER: maximize coverage with polyglots, nested/mixed encodings, WAF/parser differentials, "
            "boundary values and authz hypotheses; confirm suspected findings with independent payloads and chain follow-ups."
        )
    exclusive_prompt_extra = ((args.prompt_extra or "") + hard_rule).strip()
    target_hint = str(getattr(args, "url", "") or "")
    isolated_fuzz = bool(
        getattr(args, "fresh", False)
        or os.environ.get("ZIPIA_ISOLATED", "").lower() in ("1", "true", "yes")
        or os.environ.get("ZIPIA_FRESH", "").lower() in ("1", "true", "yes")
    )
    user_prompt = resolve_goal_with_default(
        getattr(args, "goal", None),
        target_hint,
        "Find and verify security vulnerabilities",
        allow_default=not isolated_fuzz,
    )
    args.user_prompt = user_prompt
    default_task_link = connect_default_task(
        "fuzz",
        user_prompt,
        run_dir=getattr(args, "output", "") or "",
        target=target_hint,
    )
    if user_prompt:
        exclusive_prompt_extra = (
            exclusive_prompt_extra
            + f" GOAL / USER INSTRUCTION (follow it; if it says avoid/do not test something, comply): {user_prompt}"
        ).strip()
    effective_prompt_extra = exclusive_prompt_extra
    selection = resolve_selection(args)
    framework_mode = selection_active(selection)
    ssrf_enabled = bool(getattr(args, "ssrf", False)) or ("API7" in (selection.get("apisec") or []))
    if framework_mode:
        selected_total = len(selection.get("owasp") or []) + len(selection.get("apisec") or [])
        if args.count < min(40, selected_total * 2):
            args.count = min(40, selected_total * 2)
        if not explicit_rounds and args.rounds < 2:
            args.rounds = 2
        key_ids = set(selection.get("owasp") or []) | set(selection.get("apisec") or [])
        if key_ids & {"A01", "A07", "API1", "API2", "API5"}:
            args.authz = True
        effective_prompt_extra = (
            effective_prompt_extra
            + " For each payload, set category to the relevant vulnerability class or selected framework ID; ensure every selected framework category is represented."
        ).strip()
    map_enabled = not getattr(args, "no_map", False)
    tmpl, base_cookie = build_template(args, require_keyword=not map_enabled)
    preflight_error = preflight_authz_identities(args)
    if preflight_error:
        print(f"[!] {preflight_error}", file=sys.stderr)
        return 2
    os.makedirs(args.output, mode=0o700, exist_ok=True)
    try:
        from agent.graph import cleanup_stale_temp_files as _cleanup_tmp
        _cleanup_tmp(args.output)
    except Exception:
        pass
    dirs = {
        "root": args.output,
        "auth": _ensure_subdir(args.output, "auth"),
        "plans": _ensure_subdir(args.output, "plans"),
        "raw": _ensure_subdir(args.output, "raw"),
        "hits": _ensure_subdir(args.output, "hits"),
        "brain": _ensure_subdir(args.output, "brain"),
        "authz": _ensure_subdir(args.output, "authz"),
        "findings": _ensure_subdir(args.output, "findings"),
        "oracles": _ensure_subdir(args.output, "oracles"),
    }
    if ssrf_enabled:
        dirs["oast"] = _ensure_subdir(args.output, "oast")

    # v7 shared persistent state layer (testability, coverage, outcomes,
    # novelty/decision cache, task checkpoints) with legacy backfill.
    v7_state_store, v7_state_migration = _v7_init_state_store(args.output, legacy_root=args.output)
    v7_recovered_tasks: List[Dict[str, Any]] = []
    try:
        v7_recovered_tasks = v7_state_store.resume_stale_tasks(max_age_seconds=0)
    except Exception:
        v7_recovered_tasks = []
    v7_run_task_id = f"fuzz:{os.path.basename(os.path.abspath(args.output))}"
    try:
        v7_state_store.checkpoint_task(
            v7_run_task_id,
            status="in_progress",
            phase="start",
            metadata={"target": tmpl.url, "command": "fuzz"},
        )
    except Exception:
        pass

    # v7 #3/#5/#6: persistent coverage ledger, phase scheduler, outcome feedback.
    coverage_ledger: Optional[CoverageLedger] = None
    coverage_ledger_path = os.path.join(args.output, "coverage_ledger.json")
    if zipia_v7.v7_enabled("coverage") or zipia_v7.v7_enabled("scheduler"):
        coverage_ledger = CoverageLedger(coverage_ledger_path, target=tmpl.url)
        try:
            coverage_ledger.recover_interrupted_tasks()
        except Exception:
            pass
    exploration_scheduler: Optional[AdaptiveExplorationScheduler] = None
    if zipia_v7.v7_enabled("scheduler"):
        exploration_scheduler = AdaptiveExplorationScheduler(
            coverage_ledger,
            target_url=tmpl.url,
            max_chain_depth=int(os.environ.get("ZIPIA_V7_MAX_CHAIN_DEPTH", "2") or 2),
        )
    outcome_store: Optional[OutcomeFeedbackStore] = None
    outcome_feedback_path = os.path.join(dirs["findings"], "outcome_feedback.json")
    if zipia_v7.v7_enabled("evidence"):
        outcome_store = OutcomeFeedbackStore(outcome_feedback_path)
    v7_phases: List[Dict[str, Any]] = []
    v7_evidence_report: Optional[Dict[str, Any]] = None

    graph_html_path = os.path.join(args.output, "graph.html")
    graph_json_path = os.path.join(args.output, "graph.json")
    graph_server: Optional[Dict[str, Any]] = None

    def _atomic_write_text(path: str, content: str) -> None:
        tmp = f"{path}.tmp.{os.getpid()}.{threading.get_ident()}"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
        os.replace(tmp, path)

    def write_graph_files(graph: Dict[str, Any], generated_at: Optional[str] = None) -> None:
        now = generated_at or dt.datetime.now(dt.timezone.utc).isoformat()
        payload = {
            "nodes": graph.get("nodes") or [],
            "edges": graph.get("edges") or [],
            "summary": graph.get("summary") or {},
            "sequences": graph.get("sequences") or [],
            "target": tmpl.url,
            "version": TOOL_VERSION,
            "generated_at": now,
            "live": True,
        }
        _atomic_write_text(graph_json_path, json.dumps(payload, ensure_ascii=False, indent=2))
        html_text = build_graph_html(
            graph,
            target_url=tmpl.url,
            version=f"v{TOOL_VERSION}",
            generated_at=now,
            live=True,
        )
        _atomic_write_text(graph_html_path, html_text)
        if graph_server is not None:
            try:
                graph_server["publish"](graph)
            except Exception:
                pass

    def live_activity(message: str, kind: str = "info") -> None:
        if graph_server is not None:
            try:
                graph_server["activity"](message, kind)
            except Exception:
                pass

    def update_live_graph(
        *,
        identities: Optional[List[Dict[str, Any]]] = None,
        baseline_d: Optional[Dict[str, Any]] = None,
        enriched: Optional[List[Dict[str, Any]]] = None,
        findings_d: Optional[List[Dict[str, Any]]] = None,
        authz_d: Optional[Dict[str, Any]] = None,
        feedback: Optional[List[Dict[str, Any]]] = None,
        rounds: Optional[List[Dict[str, Any]]] = None,
        surface_map: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        graph = build_state_graph(
            tmpl.url,
            tmpl.keyword,
            identities or [],
            baseline_d or {"status": None, "length": None},
            enriched or [],
            findings_d or [],
            authz_d,
            feedback or [],
            rounds or [],
            surface_map=surface_map,
        )
        write_graph_files(graph)
        return graph

    # Start the full-stack live graph server immediately at run start (before any other stage).
    initial_graph: Dict[str, Any] = {}
    try:
        initial_graph = update_live_graph()
        graph_server = start_graph_server(
            args.output,
            target_url=tmpl.url,
            version=f"v{TOOL_VERSION}",
            graph=initial_graph,
        )
    except Exception as exc:
        warnings.append(f"live graph server unavailable: {sanitize_error_message(exc)}")
    brain = Brain(
        model=args.model,
        timeout=args.brain_timeout,
        cwd=None,
        verbose=args.verbose,
        api_base=getattr(args, "api_base", None),
        api_key=getattr(args, "llm_api_key", None),
        api_model=getattr(args, "api_model", None),
        max_retries=getattr(args, "model_retries", 3),
        escalation_model=getattr(args, "escalation_model", None),
        free_mode=bool(getattr(args, "free", False)),
    )
    if zipia_v7.v7_enabled("brain"):
        try:
            brain.configure_v7(cache_path=os.path.join(dirs["brain"], "decision_cache.json"))
        except Exception:
            pass
    print(f"zipia {TOOL_VERSION} :: ffuf engine + AI brain", file=sys.stderr)
    if graph_server is not None:
        print(f":: Graph : live at {graph_server['url']}", file=sys.stderr)
    else:
        print(f":: Graph : saved at {graph_html_path}", file=sys.stderr)
    print(f":: Notice : authorized testing only", file=sys.stderr)
    print(f":: Method : {tmpl.method}", file=sys.stderr)
    print(f":: URL    : {tmpl.url}", file=sys.stderr)
    print(
        f":: Brain  : {MODEL_DISPLAY_NAME} ({args.model} -> {brain.model}; backend={brain.backend}"
        + (f", api_model={brain.api_model}" if brain.api_base else "")
        + ")",
        file=sys.stderr,
    )
    print(f":: Engine : ffuf -input-cmd ({getattr(args, 'input_provider', 'fast')}) | rounds={args.rounds} x {args.count} | try_harder={bool(getattr(args, 'try_harder', False))}", file=sys.stderr)
    if framework_mode:
        print(f":: Scan   : {selection.get('banner')}", file=sys.stderr)
    print(f":: Output : {args.output}", file=sys.stderr)
    print(
        f":: Stages : auth -> map -> baseline -> payload-plan -> fuzz x{args.rounds} -> "
        f"analyze/adapt -> " + ("authz -> " if args.authz else "") + "report",
        file=sys.stderr,
    )

    print(":: Stage  : 1/7 authentication & session setup", file=sys.stderr)
    t0 = time.monotonic()
    try:
        primary, secondary = setup_identities(args, tmpl, brain)
    except SystemExit as exc:
        if exc.code == 2:
            return 2
        raise
    timings["auth"] = round(time.monotonic() - t0, 3)
    validation_error = authz_validation_error(args, primary, secondary)
    if validation_error:
        print(f"[!] {validation_error}", file=sys.stderr)
        return 2
    for ident in [primary, secondary]:
        if ident is None:
            continue
        pub_ident = ident.public()
        print(
            f":: Auth {ident.name:<9}: user={ident.username or '-'} "
            f"mode={pub_ident.get('auth_mode')} fp={pub_ident.get('credential_fingerprint') or '-'} "
            f"authenticated={ident.authenticated} verified={ident.verified} "
            f"cookies={sorted(ident.cookies.keys())} headers={sorted(ident.headers.keys())}",
            file=sys.stderr,
        )
        if args.verbose:
            for note in ident.notes:
                print(f"       {note}", file=sys.stderr)

    auth_state_path = os.path.join(dirs["auth"], "auth_state.json")
    with open(auth_state_path, "w", encoding="utf-8") as fh:
        json.dump(
            {
                "primary": primary.to_storage(),
                "secondary": secondary.to_storage() if secondary else None,
            },
            fh,
            indent=2,
        )
    os.chmod(auth_state_path, 0o600)
    auth_summary_path = os.path.join(dirs["auth"], "summary.json")
    with open(auth_summary_path, "w", encoding="utf-8") as fh:
        json.dump(
            {
                "primary": primary.public(),
                "secondary": secondary.public() if secondary else None,
                "notes": {"primary": primary.notes, "secondary": secondary.notes if secondary else []},
            },
            fh,
            indent=2,
        )
    os.chmod(auth_summary_path, 0o600)
    for ident in [primary, secondary]:
        if ident is not None and ident.notes:
            for note in ident.notes:
                if ("could not" in note or "failed" in note) and not args.silent:
                    print(f"[auth] {ident.name} note: {note}", file=sys.stderr)
    auth_requested = bool(
        getattr(args, "user", None)
        or getattr(args, "password", None)
        or getattr(args, "register", False)
        or _primary_bearer_arg(args)
        or _primary_cookie_arg(args)
        or getattr(args, "api_key", None)
        or getattr(args, "basic_auth", None)
    )
    if auth_requested and not primary.authenticated:
        msg = "authentication requested but primary identity is not authenticated"
        print(f"[!] {msg}", file=sys.stderr)
        errors.append(msg)

    # ------------------------------------------------------------------
    # Endpoint & parameter mapping (before vulnerability fuzzing)
    # ------------------------------------------------------------------
    verify_tls = not args.insecure
    print(":: Stage  : 2/7 endpoint & parameter mapping", file=sys.stderr)
    map_started = time.monotonic()
    endpoint_map: Dict[str, Any]
    targets: List[FuzzTarget] = []
    if map_enabled and not getattr(args, "authz_only", False):
        exposure_session = None
        try:
            map_request_headers = dict(effective_headers(tmpl, primary, base_cookie))
            try:
                exposure_session = requests.Session()
                zipia_egress.govern_session(exposure_session, namespace="exposure")
            except Exception:
                exposure_session = None
            max_exposure_probes = int(os.environ.get("ZIPIA_V7_EXPOSURE_PROBES", "12") or 0)
            endpoint_map = map_target_surface(
                {
                    "url": tmpl.url,
                    "method": tmpl.method,
                    "headers": [list(h) for h in tmpl.headers],
                    "data": tmpl.data,
                    "keyword": tmpl.keyword,
                },
                map_request_headers,
                timeout=max(3, min(int(args.timeout or 10), 12)),
                verify_tls=verify_tls,
                max_depth=max(0, int(getattr(args, "map_depth", 2) or 0)),
                max_pages=max(1, int(getattr(args, "map_max_pages", 20) or 20)),
                max_endpoints=max(1, int(getattr(args, "map_max_endpoints", 25) or 25)),
                max_targets=max(1, int(getattr(args, "map_max_targets", 20) or 20)),
                max_params_per_endpoint=max(1, int(getattr(args, "map_max_params", 8) or 8)),
                max_js_assets=max(0, int(getattr(args, "map_max_js_assets", 8) or 0)),
                pairwise_max=max(0, int(getattr(args, "pairwise_max", 6) or 0)),
                root_domain=os.environ.get("ZIPIA_V7_ROOT_DOMAIN") or None,
                historical_urls=os.environ.get("ZIPIA_V7_HISTORICAL_URLS_FILE") or None,
                outcome_feedback=outcome_store,
                exposure_session=exposure_session,
                max_exposure_probes=max_exposure_probes,
            )
            targets = [target_from_spec(s, fallback_headers=tmpl.headers) for s in endpoint_map.get("targets") or []]
            targets = _dedupe_fuzz_targets(targets, tmpl.url)
        except Exception as exc:
            endpoint_map = {
                "schema_version": 1,
                "kind": "zipia_surface_map",
                "enabled": True,
                "status": "failed",
                "seed_url": tmpl.url,
                "origin": "",
                "endpoints": [],
                "targets": [],
                "summary": {"endpoints": 0, "parameters": 0, "targets": 0},
                "warnings": [],
                "errors": [sanitize_error_message(exc)],
                "elapsed_seconds": round(time.monotonic() - map_started, 3),
            }
            warnings.append(f"endpoint mapping failed, falling back to seed target: {exc}")
        finally:
            if exposure_session is not None:
                try:
                    exposure_session.close()
                except Exception:
                    pass
        if not targets and (
            tmpl.keyword in tmpl.url
            or tmpl.data is not None and tmpl.keyword in str(tmpl.data)
            or any(tmpl.keyword in v for _, v in tmpl.headers)
        ):
            targets = [seed_fuzz_target(tmpl)]
            endpoint_map.setdefault("warnings", []).append("mapping produced no targets; using original seed FUZZ target")
    else:
        reason = "authz-only run" if getattr(args, "authz_only", False) else "disabled by --no-map"
        endpoint_map = {
            "enabled": False,
            "status": "skipped",
            "reason": reason,
            "seed_url": tmpl.url,
            "origin": "",
            "endpoints": [],
            "targets": [],
            "summary": {"endpoints": 0, "parameters": 0, "targets": 0},
            "warnings": [],
            "errors": [],
            "elapsed_seconds": 0.0,
        }
        if (
            tmpl.keyword in tmpl.url
            or tmpl.data is not None and tmpl.keyword in str(tmpl.data)
            or any(tmpl.keyword in v for _, v in tmpl.headers)
        ):
            targets = [seed_fuzz_target(tmpl)]
    timings["mapping"] = round(time.monotonic() - map_started, 3)
    endpoint_map_path = os.path.join(dirs["hits"], "endpoint_map.json")
    with open(endpoint_map_path, "w", encoding="utf-8") as fh:
        json.dump(endpoint_map, fh, ensure_ascii=False, indent=2)
    surface_map_path = os.path.join(dirs["hits"], "surface_map.json")
    with open(surface_map_path, "w", encoding="utf-8") as fh:
        json.dump(endpoint_map, fh, ensure_ascii=False, indent=2)
    if coverage_ledger is not None:
        try:
            coverage_ledger.record_mapping(
                endpoint_map,
                auth_contexts=identities_public(primary, secondary),
            )
        except Exception:
            pass
    if isinstance(endpoint_map.get("testability"), dict):
        try:
            v7_state_store.save_testability(
                {
                    "schema_version": 1,
                    "kind": "zipia_testability_ledger",
                    "decisions": list((endpoint_map.get("testability") or {}).get("decisions") or []),
                    "deferred": list((endpoint_map.get("testability") or {}).get("deferred_targets") or []),
                }
            )
        except Exception:
            pass
    map_summary = endpoint_map.get("summary") or {}
    if endpoint_map.get("status") == "completed":
        print(
            f":: Map    : {endpoint_map.get('status')} endpoints={map_summary.get('endpoints', 0)} "
            f"params={map_summary.get('parameters', 0)} targets={len(targets)} "
            f"risk_tags={len(map_summary.get('risk_tags') or {})} "
            f"pairs={map_summary.get('pairwise_probes_planned', len((endpoint_map.get('test_plan') or {}).get('pairwise') or []))} "
            f"relations={map_summary.get('relationships', len(endpoint_map.get('relationships') or []))} "
            f"in {timings['mapping']}s",
            file=sys.stderr,
        )
        if args.verbose:
            by_loc = map_summary.get("by_location") or {}
            by_src = map_summary.get("by_source") or {}
            print(f"           locations={by_loc} sources={by_src}", file=sys.stderr)
            for t in targets[:30]:
                tag_txt = f" tags={','.join(t.risk_tags)} risk={t.risk_score}" if t.risk_tags else ""
                print(f"           target {t.id}: {t.label}  [{t.source}]{tag_txt}", file=sys.stderr)
            for wmsg in (endpoint_map.get("warnings") or [])[:5]:
                print(f"           map note: {wmsg}", file=sys.stderr)
    else:
        print(f":: Map    : {endpoint_map.get('status')} ({endpoint_map.get('reason') or (endpoint_map.get('errors') or ['n/a'])[0]})", file=sys.stderr)
    if not targets:
        msg = "no fuzzable endpoint parameters discovered; provide a URL containing FUZZ or allow deeper mapping (--map-depth/--map-max-pages)"
        print(f"[!] {msg}", file=sys.stderr)
        warnings.append(msg)
    target_by_id: Dict[str, FuzzTarget] = {t.id: t for t in targets}
    fuzz_url_mode = bool(tmpl.fuzz_in_url() or any(t.template.fuzz_in_url() for t in targets))
    update_live_graph(
        identities=identities_public(primary, secondary),
        surface_map=endpoint_map,
    )
    live_activity(
        f"Mapping {endpoint_map.get('status')}: {map_summary.get('endpoints', 0)} endpoint(s), "
        f"{map_summary.get('parameters', 0)} parameter(s), {len(targets)} target(s)",
        "map",
    )

    print(":: Stage  : 3/7 baseline characterisation", file=sys.stderr)
    baseline = probe_baseline(tmpl, primary, base_cookie, args.timeout, verify_tls)
    print(
        f":: Baseline : HTTP {baseline['status']} | {baseline['length']}B | "
        f"{baseline['words']} words | {baseline['lines']} lines",
        file=sys.stderr,
    )
    if args.verbose:
        print(
            f"           norm_hash={baseline.get('norm_hash', '')} snippet={baseline.get('snippet', '')[:160]!r}",
            file=sys.stderr,
        )
    update_live_graph(
        identities=identities_public(primary, secondary),
        baseline_d=baseline,
        surface_map=endpoint_map,
    )
    live_activity(f"Baseline: HTTP {baseline.get('status')} ({baseline.get('length')}B)", "baseline")
    baseline_failed = bool(baseline.get("error")) or not baseline.get("status")
    if baseline_failed:
        reason = baseline.get("error") or f"HTTP status {baseline.get('status')}"
        msg = f"target unreachable or baseline request failed: {reason}"
        print(f"[!] {msg}", file=sys.stderr)
        errors.append(msg)
    if not baseline_failed and not (primary.authenticated or primary.cookies or primary.headers) and (
        baseline.get("status") in (401, 403)
        or (300 <= baseline.get("status", 0) < 400 and "login" in (baseline.get("location") or "").lower())
    ):
        print(
            "[hint] Target looks protected. Add authentication with: "
            "--user/--password, --register (auto-create account), --cookie, or --bearer.",
            file=sys.stderr,
        )

    # Baseline response exposure review (flags/credentials/private keys) must
    # produce evidence-bound findings regardless of payload delta/stop_no_signal.
    baseline_exposure_hits: List[Dict[str, Any]] = []
    try:
        _base_payload = str(baseline.get("_baseline_payload") or "__zipia_baseline__")
        _base_raw_body = str(baseline.get("_raw_body") or "")
        _base_raw_headers = baseline.get("_raw_headers") if isinstance(baseline.get("_raw_headers"), dict) else {}
        _base_signals = [
            s
            for s in canary_signals(
                "",
                _base_raw_body,
                headers=_base_raw_headers,
                target_url=tmpl.url,
            )
            if s in DETERMINISTIC_CONTENT_SIGNALS
        ]
        if _base_signals:
            _base_url = tmpl.url.replace(tmpl.keyword, _base_payload) if tmpl.keyword in tmpl.url else tmpl.url
            _base_headers = {
                k: (v.replace(tmpl.keyword, _base_payload) if tmpl.keyword in v else v)
                for k, v in effective_headers(tmpl, primary, base_cookie)
            }
            _base_body = (
                tmpl.data.replace(tmpl.keyword, _base_payload)
                if tmpl.data is not None and tmpl.keyword in str(tmpl.data)
                else tmpl.data
            )
            _base_request = {"method": tmpl.method, "url": _base_url, "headers": _base_headers, "body": _base_body}
            _base_response = {
                "status": baseline.get("status"),
                "headers": _base_raw_headers,
                "body": _base_raw_body,
                "length": baseline.get("length"),
                "content_type": baseline.get("content_type") or "",
                "error": baseline.get("error") or "",
            }
            baseline_exposure_hits.append(
                {
                    "payload": "",
                    "category": "baseline-content",
                    "technique": "observed in benign baseline response",
                    "rationale": "content exposure present without attacker input",
                    "status": baseline.get("status"),
                    "length": baseline.get("length"),
                    "words": baseline.get("words", 0),
                    "lines": baseline.get("lines", 0),
                    "content_type": baseline.get("content_type") or "",
                    "location": baseline.get("location") or "",
                    "url": _base_url,
                    "baseline_status": baseline.get("status"),
                    "baseline_length": baseline.get("length"),
                    "delta_length": 0,
                    "signals": sorted(set(_base_signals)),
                    "signal_markers": extract_signal_markers(_base_raw_body),
                    "baseline_like": False,
                    "reflected": False,
                    "norm_hash": body_hash(str(baseline.get("norm_body") or "")),
                    "shape_signature": baseline.get("shape_signature") or "",
                    "body_snippet": clean_body_snippet(_base_raw_body, 320),
                    "fetch_error": baseline.get("error") or "",
                    "target_label": tmpl.url,
                    "endpoint": urlparse(tmpl.url).path or "/",
                    "target_method": tmpl.method,
                    "url_template": tmpl.url,
                    "_request": _base_request,
                    "_response": _base_response,
                    "_baseline_request": _base_request,
                    "_baseline_response": _base_response,
                    "score": 80.0 * len(_base_signals) + 10.0,
                }
            )
    except Exception:
        baseline_exposure_hits = []

    # Bounded risk/dependency-guided pairwise probes from the surface map.
    pairwise_started = time.monotonic()
    pairwise_hits: List[Dict[str, Any]] = []
    if (
        not baseline_failed
        and not getattr(args, "dry_run", False)
        and not getattr(args, "authz_only", False)
        and map_enabled
        and not getattr(args, "no_pairwise", False)
    ):
        pairwise_hits = run_pairwise_phase(
            args, endpoint_map, primary, base_cookie, verify_tls
        )
    timings["pairwise"] = round(time.monotonic() - pairwise_started, 3)

    pub_ids = identities_public(primary, secondary)
    update_live_graph(
        identities=pub_ids,
        baseline_d=baseline,
        enriched=pairwise_hits,
        surface_map=endpoint_map,
    )
    base_extra: Dict[str, Any] = {}
    if user_prompt:
        base_extra["user_instruction"] = user_prompt[:600]
    if args.techniques:
        base_extra["techniques_hint"] = args.techniques
    if targets or endpoint_map.get("endpoints"):
        base_extra["recon_intake"] = {
            "purpose": "Intake the mapped surface first for recon and coverage, then plan deeper AI-guided fuzzing.",
            "coverage_goal": {
                "urls_mapped": map_summary.get("urls", len(endpoint_map.get("urls") or [])),
                "endpoints_mapped": map_summary.get("endpoints", len(endpoint_map.get("endpoints") or [])),
                "url_parameters_mapped": map_summary.get("url_parameters", len(endpoint_map.get("url_parameters") or [])),
                "parameters_mapped": map_summary.get("parameters", 0),
                "custom_headers_mapped": map_summary.get("custom_headers", len(endpoint_map.get("custom_headers") or [])),
                "targets_planned": len(targets),
                "risk_tags": map_summary.get("risk_tags") or {},
            },
            "url_parameters": [
                {"name": p.get("name"), "endpoints": (p.get("endpoints") or [])[:3], "tags": p.get("tags") or []}
                for p in (endpoint_map.get("url_parameters") or [])[:12]
            ],
            "custom_headers": [
                {"name": h.get("name"), "direction": h.get("direction"), "endpoints": (h.get("endpoints") or [])[:3]}
                for h in (endpoint_map.get("custom_headers") or [])[:10]
            ],
            "highest_risk_targets": [
                {
                    "label": t.label,
                    "endpoint": t.endpoint,
                    "param": t.param,
                    "location": t.location,
                    "risk_score": t.risk_score,
                    "tags": t.risk_tags,
                }
                for t in sorted(targets, key=lambda x: x.risk_score, reverse=True)[:8]
            ],
            "top_risk_endpoints": (map_summary.get("high_risk") or [])[:6],
            "instruction": "Know what to cover before fuzzing: use mapped endpoints/parameters/risk tags to prioritize coverage and deeper cross-endpoint testing.",
        }
        base_extra["mapped_surface"] = {
            "summary": map_summary,
            "test_plan": {
                "single": len(targets),
                "pairwise": [
                    {
                        "id": p.get("id"),
                        "endpoint": p.get("path"),
                        "param_a": p.get("param_a"),
                        "param_b": p.get("param_b"),
                        "risk_score": p.get("risk_score"),
                        "tags": p.get("tags"),
                    }
                    for p in ((endpoint_map.get("test_plan") or {}).get("pairwise") or [])[:8]
                ],
            },
            "relationships": (endpoint_map.get("relationships") or [])[:12],
            "targets": [
                {
                    "id": t.id,
                    "label": t.label,
                    "method": t.template.method,
                    "endpoint": t.endpoint,
                    "param": t.param,
                    "location": t.location,
                    "source": t.source,
                    "risk_tags": t.risk_tags,
                    "risk_score": t.risk_score,
                }
                for t in targets[:30]
            ],
            "endpoints": [
                {
                    "method": ep.get("method"),
                    "path": ep.get("path"),
                    "params": [
                        f"{p.get('location')}:{p.get('name')}" for p in (ep.get("params") or [])[:8]
                    ],
                    "sources": (ep.get("sources") or [])[:3],
                }
                for ep in (endpoint_map.get("endpoints") or [])[:25]
            ],
        }
    if framework_mode:
        base_extra["selected_frameworks"] = {
            "modes": selection.get("modes"),
            "owasp": selection.get("owasp"),
            "apisec": selection.get("apisec"),
        }
    if outcome_store is not None and outcome_store.records:
        base_extra["outcome_feedback"] = outcome_store.context_summary(limit=6)
    context = brain_context(tmpl, baseline, pub_ids, base_extra)
    context["fuzz_in_url"] = fuzz_url_mode
    if args.context:
        context["user_context"] = args.context

    seen: set = set()
    seen_ai: set = set()
    findings: List[Dict[str, Any]] = []
    leads: List[Dict[str, Any]] = []
    observed_hits: List[Dict[str, Any]] = []
    args._leads = leads
    args._observed_hits = observed_hits
    round_reports: List[Dict[str, Any]] = []
    payload_history: List[Dict[str, Any]] = []
    all_metas: List[Dict[str, Any]] = []
    chained_rounds = 0
    pending_source = "initial"
    initial_generation_ok = False
    analysis_ok_rounds = 0
    all_enriched: List[Dict[str, Any]] = []
    all_feedback: List[Dict[str, Any]] = []
    authz_report: Optional[Dict[str, Any]] = None
    feedbacks_by_round: Dict[int, List[Dict[str, Any]]] = {}
    escalation_events: List[Dict[str, Any]] = []
    mutation_lineage: List[Dict[str, Any]] = []
    exploration_summaries: List[Dict[str, Any]] = []
    oracle_results: Optional[Dict[str, Any]] = None
    state_graph: Optional[Dict[str, Any]] = None
    novelty_scorer = None
    if not getattr(args, "no_novelty", False):
        try:
            novelty_scorer = build_novelty_scorer(getattr(args, "seclists_dir", None))
            print(
                f":: Novelty  : scorer ready (corpus={novelty_scorer.corpus_size} payloads, "
                f"sources={len(novelty_scorer.sources)}, exploration_budget={args.exploration_budget})",
                file=sys.stderr,
            )
        except Exception as exc:
            print(f"[novelty] scorer unavailable: {sanitize_error_message(exc)}", file=sys.stderr)
            novelty_scorer = None
    wordlist_data = collect_wordlists(args, tmpl, selection)
    wordlist_queue = normalize_payloads(
        wordlist_data.get("payloads") or [],
        keyword=tmpl.keyword,
        url_position=fuzz_url_mode,
        avoid=seen,
    )
    if novelty_scorer is not None and wordlist_queue:
        wordlist_queue = annotate_payloads(wordlist_queue, novelty_scorer)
    for warning in wordlist_data.get("warnings") or []:
        print(f"[wordlists] {warning}", file=sys.stderr)
    sl_info = wordlist_data.get("seclists") or {}
    c_info = wordlist_data.get("custom") or {}
    print(
        f":: Wordlists: {len(wordlist_queue)} payloads (custom={c_info.get('entries', 0)}, "
        f"SecLists={sl_info.get('added', 0)} from {sl_info.get('dir') or 'not found'})",
        file=sys.stderr,
    )
    focus = args.techniques or (
        "broad web vulnerability discovery with weird payloads, parser differentials, "
        "encoding bypasses and reliable canaries"
    )
    if targets or endpoint_map.get("endpoints"):
        focus += (
            f" First intake the mapped surface ({map_summary.get('urls', 0)} URL(s), "
            f"{map_summary.get('endpoints', 0)} endpoint(s), "
            f"{map_summary.get('url_parameters', 0)} URL parameter(s), "
            f"{map_summary.get('parameters', 0)} parameter(s), "
            f"{map_summary.get('custom_headers', 0)} custom header(s), "
            f"{len(targets)} coverage target(s), risk tags and relationship hints) before deeper fuzzing. "
            "Plan payloads that cover every mapped endpoint/parameter context, start with highest-risk targets, "
            "and prioritize high-signal cross-endpoint/cross-context probes."
        )
    if framework_mode:
        deep_focus = build_deep_focus(selection)
        focus = deep_focus + ((" USER FOCUS: " + args.techniques) if args.techniques else "")

    pending: List[Dict[str, Any]] = []
    print(":: Stage  : 4/7 payload planning (AI + wordlists)", file=sys.stderr)
    if baseline_failed:
        pending = []
    elif getattr(args, "authz_only", False):
        args.authz = True
        pending = []
    else:
        print(f"[brain] generating {args.count} AI payloads (model={args.model})", file=sys.stderr)
        try:
            pending, _ = brain.generate_payloads(
                context,
                count=args.count,
                focus=focus,
                avoid=seen,
                extra_rules=effective_prompt_extra,
            )
            initial_generation_ok = True
            if pending:
                # U0 sequential judge-gated plan: the first request per
                # injection point is ONE context-appropriate normal
                # single-family payload.  URL-encoded/polyglot/targeted
                # variants are conditional evidence-gated follow-ups, not an
                # automatic batch or polyglot-first prepend.
                point_seed = point_from_template(tmpl, {"param": getattr(tmpl, "param", "") or ""})
                normal = select_normal_payload(
                    point_seed,
                    focus=focus,
                    candidates=pending,
                    url_position=fuzz_url_mode,
                )
                pending = [normal]
                if novelty_scorer is not None:
                    pending = annotate_payloads(pending, novelty_scorer)
                exploration_summaries.append(
                    {
                        "phase": "initial_sequential_plan",
                        "mode": "sequential_judge_gated",
                        "normal_single_family": True,
                        "polyglot_first": False,
                        "auto_encoding_batch": False,
                        "payloads": len(pending),
                    }
                )
            print(
                f"[plan] AI payloads ready: {len(pending)} "
                f"({', '.join(sorted({p.get('category', 'generic') for p in pending}))})",
                file=sys.stderr,
            )
            if args.verbose and exploration_summaries:
                print(f"       novelty/exploration: {exploration_summaries[-1]}", file=sys.stderr)
        except BrainError as exc:
            print(f"[!] Brain error generating payloads: {sanitize_error_message(exc)}", file=sys.stderr)
            warnings.append(f"payload generation fell back to deterministic exploration set: {exc}")
            fallback_normal = select_normal_payload(
                point_from_template(tmpl, {"param": getattr(tmpl, "param", "") or ""}),
                focus=focus,
                url_position=fuzz_url_mode,
            )
            pending = annotate_payloads([fallback_normal], novelty_scorer)
            exploration_summaries.append(
                {
                    "phase": "deterministic_sequential_fallback",
                    "mode": "sequential_judge_gated",
                    "normal_single_family": True,
                    "payloads": len(pending),
                }
            )
            print(
                f"[plan] deterministic fallback payloads ready: {len(pending)} "
                f"({', '.join(sorted({p.get('category', 'generic') for p in pending}))})",
                file=sys.stderr,
            )

    if args.dry_run:
        usage = brain.usage_summary()
        elapsed = round(time.monotonic() - run_started, 3)
        dry_telemetry = {
            "mode": "dry_run",
            "elapsed_seconds": elapsed,
            "brain_seconds": usage.get("wall_seconds", 0),
            "auth_seconds": round(timings["auth"], 3),
            "mapping_seconds": round(timings.get("mapping", 0.0), 3),
            "ffuf_seconds": round(timings["ffuf"], 3),
            "enrich_seconds": round(timings["enrich"], 3),
            "total_payloads_tested": 0,
            "payloads_per_second": 0,
            "brain_calls": usage.get("calls", 0),
            "brain_attempts": usage.get("attempts", usage.get("calls", 0)),
            "brain_successful_calls": usage.get("successful_calls", 0),
            "brain_failed_attempts": usage.get("failed_attempts", 0),
            "brain_retries": usage.get("retries", 0),
            "total_tokens": usage.get("total_tokens", 0),
            "input_tokens": usage.get("input_tokens", 0),
            "output_tokens": usage.get("output_tokens", 0),
            "reasoning_tokens": usage.get("reasoning_tokens", 0),
            "tokens_per_call": usage.get("avg_tokens_per_call", 0),
            "tokens_per_finding": None,
            "avg_brain_call_seconds": round(usage.get("wall_seconds", 0) / usage["calls"], 2) if usage.get("calls") else 0,
            "input_provider": getattr(args, "input_provider", "fast"),
            "errors": [sanitize_error_message(e) for e in errors],
        }
        preview = {
            "target": tmpl.url,
            "method": tmpl.method,
            "model": args.model,
            "goal": user_prompt,
            "user_prompt": user_prompt,
            "default_task": default_task_link,
            "endpoint_map": {
                "status": endpoint_map.get("status"),
                "summary": endpoint_map.get("summary") or {},
                "targets": [
                    {
                        "id": t.id,
                        "label": t.label,
                        "method": t.template.method,
                        "endpoint": t.endpoint,
                        "param": t.param,
                        "location": t.location,
                        "source": t.source,
                    }
                    for t in targets
                ],
                "endpoints": endpoint_map.get("endpoints") or [],
            },
            "payloads": pending,
            "wordlists": {
                "loaded": len(wordlist_queue),
                "custom": c_info,
                "seclists": sl_info,
                "warnings": wordlist_data.get("warnings") or [],
                "preview": wordlist_queue[:20],
            },
        }
        if ssrf_enabled:
            preview["ssrf_oast"] = {"status": "skipped", "reason": "dry_run"}
            print("[oast] SSRF OAST phase skipped in --dry-run mode", file=sys.stderr)
        plan_path = os.path.join(dirs["plans"], "plan_dryrun.json")
        with open(plan_path, "w", encoding="utf-8") as fh:
            json.dump(pending, fh, ensure_ascii=False, indent=2)
        if wordlist_queue:
            wl_plan_path = os.path.join(dirs["plans"], "plan_wordlists_dryrun.json")
            with open(wl_plan_path, "w", encoding="utf-8") as fh:
                json.dump(wordlist_queue, fh, ensure_ascii=False, indent=2)
        usage_path = os.path.join(dirs["brain"], "usage.json")
        with open(usage_path, "w", encoding="utf-8") as fh:
            json.dump(usage, fh, ensure_ascii=False, indent=2)
        dry_telemetry_path = os.path.join(args.output, "telemetry.json")
        with open(dry_telemetry_path, "w", encoding="utf-8") as fh:
            json.dump(dry_telemetry, fh, ensure_ascii=False, indent=2)
        for path in (plan_path, usage_path, dry_telemetry_path):
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
        try:
            if coverage_ledger is not None:
                coverage_ledger.save()
                v7_state_store.save_coverage_ledger(coverage_ledger.to_dict())
            if not v7_state_store.exists("testability"):
                v7_state_store.save_testability(
                    {"schema_version": 1, "kind": "zipia_testability_ledger", "decisions": [], "deferred": []}
                )
            if outcome_store is not None:
                v7_state_store.save_outcome_ledger(outcome_store.to_dict())
            if zipia_v7.v7_enabled("brain") and isinstance(getattr(brain, "v7_cache", None), dict):
                v7_state_store.save_novelty_cache(
                    {
                        "schema_version": 1,
                        "kind": "zipia_novelty_cache",
                        "entries": dict(brain.v7_cache),
                        "pre_triage": dict(getattr(brain, "v7_pre_triage_stats", {}) or {}),
                    }
                )
            v7_state_store.complete_task(
                v7_run_task_id,
                status="dry_run",
                result={"findings": 0, "leads": 0, "baseline_failed": bool(baseline_failed)},
            )
        except Exception:
            pass
        print(json.dumps(preview, ensure_ascii=False, indent=2))
        print(f"[*] Dry run saved to {plan_path}", file=sys.stderr)
        print(f":: Tokens   : {_token_summary_line(usage)}", file=sys.stderr)
        print(f":: Telemetry: {dry_telemetry_path}", file=sys.stderr)
        if baseline_failed:
            return 3
        if errors:
            return 4
        return 0

    effective_rounds = (
        0
        if (
            baseline_failed
            or getattr(args, "authz_only", False)
            or not targets
            or (not pending and not initial_generation_ok and not wordlist_queue)
        )
        else args.rounds
    )
    wordlist_chunks: Dict[int, List[Dict[str, Any]]] = {}
    if wordlist_queue and effective_rounds > 0:
        chunk = max(1, (len(wordlist_queue) + effective_rounds - 1) // effective_rounds)
        for r in range(1, effective_rounds + 1):
            part = wordlist_queue[(r - 1) * chunk : r * chunk]
            if part:
                wordlist_chunks[r] = part
    for round_num in range(1, effective_rounds + 1):
        v7_phase_state: Optional[Dict[str, Any]] = None
        if zipia_v7.v7_enabled("scheduler"):
            try:
                v7_phase_state = (
                    exploration_scheduler.phase_for(
                        round_num - 1,
                        max(1, effective_rounds),
                        evidence=len(findings),
                        coverage=(coverage_ledger.summary().get("coverage_pct") if coverage_ledger is not None else None),
                    )
                    if exploration_scheduler is not None
                    else select_exploration_phase(
                        round_num - 1,
                        max(1, effective_rounds),
                        evidence=len(findings),
                        pending_gaps=(len(coverage_ledger.gaps()) if coverage_ledger is not None else 0),
                    )
                )
                v7_phases.append({"round": round_num, **v7_phase_state})
            except Exception:
                v7_phase_state = None
        ai_round = [p for p in pending if p["payload"] not in seen][: args.count]
        wl_round = wordlist_chunks.get(round_num) or []
        round_payloads: List[Dict[str, Any]] = []
        used_now: set = set()
        for p in ai_round + wl_round:
            payload_value = p.get("payload")
            if not payload_value or payload_value in seen or payload_value in used_now:
                continue
            used_now.add(payload_value)
            round_payloads.append(p)
        if not round_payloads:
            print(f"[*] No new payloads for round {round_num}; stopping early.", file=sys.stderr)
            break
        for p in round_payloads:
            seen.add(p["payload"])
            all_metas.append(p)
        for p in ai_round:
            seen_ai.add(p["payload"])
        if round_num > 1 and pending_source.startswith("analysis"):
            chained_rounds += 1
        print(
            f":: Stage  : 5/7 adaptive fuzzing (round {round_num}/{args.rounds})",
            file=sys.stderr,
        )
        print(
            f":: Round {round_num}/{args.rounds} : {len(ai_round)} AI + {len(wl_round)} wordlist payloads "
            f"x {len(targets)} mapped target(s) ({len(round_payloads)} payloads/target) -> ffuf (-input-cmd {getattr(args, 'input_provider', 'fast')})",
            file=sys.stderr,
        )
        live_activity(
            f"Round {round_num}/{args.rounds} started: {len(round_payloads)} payload(s) x {len(targets)} target(s)",
            "round",
        )
        baseline = probe_baseline(tmpl, primary, base_cookie, args.timeout, verify_tls)
        label = f"round{round_num}"
        enriched: List[Dict[str, Any]] = []
        raw_results_all: List[Dict[str, Any]] = []
        ffuf_seconds = 0.0
        enrich_seconds = 0.0
        session_refreshed = False
        for ti, target in enumerate(targets, 1):
            t_label = label if len(targets) == 1 else f"{label}_t{ti}"
            t_baseline = probe_baseline(target.template, primary, base_cookie, args.timeout, verify_tls)
            print(
                f"[ffuf] round {round_num} target {ti}/{len(targets)} {target.label}: "
                f"launching for {len(round_payloads)} payloads...",
                file=sys.stderr,
            )
            raw_t, secs_t = run_ffuf_once(
                args, target.template, primary, base_cookie, args.output, t_label, round_payloads
            )
            ffuf_seconds += secs_t
            denied_t = sum(1 for r in raw_t if r["status"] in (401, 403))
            if (
                raw_t
                and denied_t >= max(2, int(len(raw_t) * 0.6))
                and t_baseline.get("status") not in (401, 403)
                and primary.username
                and primary.password
                and not session_refreshed
            ):
                print("[auth] large number of 401/403 responses; attempting session refresh", file=sys.stderr)
                if refresh_identity(primary, tmpl, args, brain):
                    session_refreshed = True
                    baseline = probe_baseline(tmpl, primary, base_cookie, args.timeout, verify_tls)
                    t_baseline = probe_baseline(target.template, primary, base_cookie, args.timeout, verify_tls)
                    raw_t, secs_retry = run_ffuf_once(
                        args, target.template, primary, base_cookie, args.output, t_label + "_retry", round_payloads
                    )
                    ffuf_seconds += secs_retry
            raw_results_all.extend(raw_t)
            t_enrich = time.monotonic()
            enriched_t = enrich_ffuf_results(
                args, target.template, primary, base_cookie, t_baseline, raw_t, target_meta=target.meta()
            )
            enrich_seconds += time.monotonic() - t_enrich
            enriched.extend(enriched_t)
            if args.verbose:
                print(
                    f"[ffuf] round {round_num} target {ti}/{len(targets)} {target.label}: "
                    f"raw={len(raw_t)} enriched={len(enriched_t)} time={secs_t:.2f}s",
                    file=sys.stderr,
                )
            # Live graph + activity update after each mapped target finishes.
            try:
                update_live_graph(
                    identities=pub_ids,
                    baseline_d=baseline,
                    enriched=list(all_enriched) + list(enriched),
                    findings_d=findings,
                    feedback=all_feedback,
                    rounds=round_reports,
                    surface_map=endpoint_map,
                )
                live_activity(
                    f"Round {round_num} target {ti}/{len(targets)} {target.label}: raw={len(raw_t)} enriched={len(enriched_t)}",
                    "ffuf",
                )
            except Exception:
                pass
        if round_num == 1 and pairwise_hits:
            enriched.extend(pairwise_hits)
            print(
                f"[pairwise] round {round_num}: merged {len(pairwise_hits)} bounded pairwise probe hit(s) into analysis queue",
                file=sys.stderr,
            )
        if coverage_ledger is not None:
            try:
                for hit_item in enriched:
                    if isinstance(hit_item, dict):
                        coverage_ledger.record_execution_from_hit(hit_item)
            except Exception:
                pass
        timings["ffuf"] += ffuf_seconds
        timings["enrich"] += enrich_seconds
        print(
            f"[ffuf] round {round_num}: completed in {ffuf_seconds:.2f}s, raw results={len(raw_results_all)} "
            f"across {len(targets)} target(s)",
            file=sys.stderr,
        )
        with open(os.path.join(dirs["hits"], f"hits_{label}.json"), "w", encoding="utf-8") as fh:
            json.dump(enriched, fh, ensure_ascii=False, indent=2)
        observed_hits.extend(collect_observed_hits(enriched, source=label, round_num=round_num))
        all_enriched.extend(enriched)
        selected = select_hits_for_brain(enriched, args.max_analyze_hits)
        brain_hits = [hit_for_brain(h) for h in selected]
        baseline_like_count = sum(1 for h in enriched if h.get("baseline_like"))
        anomalous_count = len(enriched) - baseline_like_count
        print(
            f"[hits] round {round_num}: enriched={len(enriched)} in {enrich_seconds:.2f}s | "
            f"anomalies={anomalous_count} baseline_like={baseline_like_count} "
            f"signals={sum(1 for h in enriched if h.get('signals'))} hits->brain={len(brain_hits)}",
            file=sys.stderr,
        )
        round_feedback = extract_feedback(selected, baseline, limit=8)
        feedbacks_by_round[round_num] = round_feedback
        all_feedback.extend(round_feedback)
        if (
            zipia_v7.v7_enabled("scheduler")
            and exploration_scheduler is not None
            and round_feedback
        ):
            try:
                filter_fb = next(
                    (
                        fb for fb in round_feedback
                        if isinstance(fb, dict)
                        and (
                            str(fb.get("filter_behavior") or "").lower() in ("rejected", "blocked")
                            or any(tok in str(fb.get("signals") or "").lower() for tok in ("waf", "filter", "blocked"))
                        )
                    ),
                    None,
                )
                if filter_fb is not None:
                    hit_match = next(
                        (h for h in enriched if h.get("payload") == filter_fb.get("payload")),
                        {},
                    )
                    inv_resp = {
                        "status": filter_fb.get("status") or hit_match.get("status"),
                        "body": filter_fb.get("body_snippet") or hit_match.get("body_snippet") or "",
                        "signals": filter_fb.get("signals") or hit_match.get("signals") or [],
                        "url": filter_fb.get("url") or hit_match.get("url") or tmpl.url,
                    }
                    inv = exploration_scheduler.plan_filter_investigation(
                        inv_resp,
                        target_url=tmpl.url,
                        authorized=True,
                        limit=2,
                    )
                    exploration_summaries.append(
                        {
                            "phase": f"round{round_num}_filter_behavior",
                            "allowed": bool(inv.get("allowed")),
                            "reason": inv.get("reason"),
                            "tasks": len(inv.get("tasks") or []),
                        }
                    )
            except Exception:
                pass
        with open(os.path.join(dirs["hits"], f"feedback_{label}.json"), "w", encoding="utf-8") as fh:
            json.dump(round_feedback, fh, ensure_ascii=False, indent=2)
        assessment = assess_anomalies(
            enriched,
            baseline,
            findings,
            leads_count=len(leads),
            observations_count=len(observed_hits),
        )
        print(
            f"[anomaly] round {round_num}: score={assessment.get('score')} level={assessment.get('level')} "
            f"reasons={','.join(assessment.get('reasons') or []) or 'none'} "
            f"unexplained={assessment.get('unexplained_anomalies', 0)} feedback={len(round_feedback)}",
            file=sys.stderr,
        )
        for h in selected[:3]:
            sig = ",".join(h.get("signals") or []) or ("baseline-like" if h.get("baseline_like") else "diff")
            print(
                f"  {h['status']:>3}  {h['length']:>6}B  {h['payload'][:60]!r}  [{h['category']}]  {sig[:70]}",
                file=sys.stderr,
            )
            if args.verbose:
                print(f"       snippet={h.get('body_snippet', '')[:160]!r}", file=sys.stderr)
        analysis_ctx = brain_context(
            tmpl,
            baseline,
            pub_ids,
            {
                "techniques_hint": args.techniques or "",
                "recon_intake": base_extra.get("recon_intake") or {},
                "previous_round_summary": (payload_history[-1]["summary"] if payload_history else "")[:300],
                "previous_findings_count": len(findings),
                "response_feedback": feedback_for_brain(round_feedback, limit=5),
                "prior_findings": [
                    {"category": f.get("category"), "title": str(f.get("title") or "")[:100]}
                    for f in findings[:8]
                ],
                **({"user_instruction": user_prompt[:600]} if user_prompt else {}),
            },
        )
        next_count = args.count if round_num < args.rounds else 0
        analysis_skipped = False
        tier_mode = str(getattr(args, "reasoning_tier", "auto") or "auto").lower()
        initial_tier = "deep" if tier_mode == "deep" else "cheap"
        analysis_tier = initial_tier
        deep_escalated = False
        if round_num == args.rounds and anomalous_count == 0:
            analysis = {
                "summary": "No anomalous responses observed in final round; analysis call skipped.",
                "findings": [],
                "next_payloads": [],
                "skipped": True,
                "reason": "no_anomalous_hits",
            }
            brain_seconds = 0.0
            analysis_skipped = True
            print(
                f"[brain] round {round_num}: no anomalous hits and this is the final round; "
                "skipping model analysis to save tokens",
                file=sys.stderr,
            )
        else:
            print(
                f"[brain] round {round_num}: analyzing {len(brain_hits)} hit(s) "
                f"({'final round, no follow-up payloads' if next_count == 0 else f'up to {next_count} next payloads'})...",
                file=sys.stderr,
            )
            t_brain = time.monotonic()
            try:
                analysis, _ = brain.analyze_round(
                    analysis_ctx,
                    round_num,
                    brain_hits,
                    next_count=next_count,
                    avoid=list(seen_ai),
                    reasoning_tier=initial_tier,
                )
                analysis_ok_rounds += 1
            except BrainError as exc:
                print(f"[!] Brain analysis error in round {round_num}: {sanitize_error_message(exc)}", file=sys.stderr)
                warnings.append(f"analysis round {round_num} fell back to deterministic review: {exc}")
                analysis = {
                    "summary": (
                        f"Deterministic fallback analysis: {anomalous_count} anomalous response(s), "
                        f"{len(findings)} confirmed finding(s), {len(round_feedback)} feedback item(s)."
                    )[:400],
                    "findings": [],
                    "next_payloads": [],
                    "fallback": True,
                }
            brain_seconds = time.monotonic() - t_brain
            print(
                f"[brain] round {round_num}: analysis done in {brain_seconds:.2f}s | "
                f"raw findings={len(analysis.get('findings') or [])} next_payloads={len(analysis.get('next_payloads') or [])}",
                file=sys.stderr,
            )
        confirmed_raw, new_leads = split_model_findings(analysis.get("findings") or [])
        findings_before = len(findings)
        leads_before = len(leads)
        findings = merge_findings(findings, confirmed_raw)
        after_model_merge = len(findings)
        findings = promote_deterministic_findings(enriched, findings, tmpl.url)
        deterministic_added = max(0, len(findings) - after_model_merge)
        leads[:] = merge_findings(leads, new_leads)
        round_findings_added = len(findings) - findings_before
        round_leads_added = len(leads) - leads_before
        # Push newly confirmed findings to the live graph immediately.
        try:
            update_live_graph(
                identities=pub_ids,
                baseline_d=baseline,
                enriched=all_enriched,
                findings_d=findings,
                feedback=all_feedback,
                rounds=round_reports,
                surface_map=endpoint_map,
            )
        except Exception:
            pass

        # Two-tier reasoning policy: cheap pass above; deep verification only
        # when an ambiguous/unexplained anomaly produced no confirmation yet.
        decision = decide_escalation(assessment, round_findings_added, tier_mode)
        if decision.get("deep_verify") and not analysis_skipped:
            print(
                f"[brain] round {round_num}: escalating to deep reasoning pass "
                f"(reason={decision.get('reason')}, anomaly_score={assessment.get('score')}, "
                f"unexplained={assessment.get('unexplained_anomalies')})",
                file=sys.stderr,
            )
            deep_analysis_ctx = dict(analysis_ctx)
            deep_analysis_ctx["prior_findings"] = [
                {"category": f.get("category"), "title": str(f.get("title") or "")[:100]}
                for f in findings[:8]
            ]
            t_deep = time.monotonic()
            try:
                deep_analysis, _ = brain.analyze_round(
                    deep_analysis_ctx,
                    round_num,
                    brain_hits,
                    next_count=next_count,
                    avoid=list(seen_ai),
                    reasoning_tier="deep",
                    extra_task=(
                        "Deep verification of ambiguous anomalies only; findings from the cheap pass "
                        "and existing deterministic promotions are already recorded."
                    ),
                )
                deep_seconds = time.monotonic() - t_deep
                brain_seconds += deep_seconds
                analysis_tier = "deep"
                deep_escalated = True
                analysis_ok_rounds += 1
                with open(os.path.join(dirs["brain"], f"analysis_{label}_deep.json"), "w", encoding="utf-8") as fh:
                    json.dump(deep_analysis, fh, ensure_ascii=False, indent=2)
                deep_confirmed, deep_leads = split_model_findings(deep_analysis.get("findings") or [])
                findings = merge_findings(findings, deep_confirmed)
                leads[:] = merge_findings(leads, deep_leads)
                if deep_analysis.get("findings"):
                    round_findings_added = len(findings) - findings_before
                if deep_analysis.get("summary") and not analysis.get("summary"):
                    analysis["summary"] = deep_analysis["summary"]
                # Merge follow-up payloads from the deep pass (deduped).
                seen_next = {p["payload"] for p in analysis.get("next_payloads") or []}
                for p in deep_analysis.get("next_payloads") or []:
                    if p["payload"] not in seen_next:
                        analysis.setdefault("next_payloads", []).append(p)
                        seen_next.add(p["payload"])
                escalation_events.append(
                    {
                        "round": round_num,
                        "tier": "deep",
                        "reason": decision.get("reason"),
                        "anomaly_score": assessment.get("score"),
                        "unexplained_anomalies": assessment.get("unexplained_anomalies"),
                        "seconds": round(deep_seconds, 3),
                        "findings_added": len(findings) - findings_before,
                    }
                )
            except BrainError as exc:
                print(f"[!] Deep reasoning pass failed in round {round_num}: {sanitize_error_message(exc)}", file=sys.stderr)
                warnings.append(f"deep analysis round {round_num}: {exc}")
        else:
            print(
                f"[reasoning] round {round_num}: tier={analysis_tier} ({decision.get('reason')})",
                file=sys.stderr,
            )
        print(
            f"[findings] round {round_num}: confirmed={len(findings)} (+{round_findings_added}) "
            f"leads={len(leads)} (+{round_leads_added}) deterministic_promotions={deterministic_added}",
            file=sys.stderr,
        )
        live_activity(
            f"Round {round_num}: {len(findings)} finding(s), {len(leads)} lead(s)",
            "findings",
        )
        update_live_graph(
            identities=pub_ids,
            baseline_d=baseline,
            enriched=all_enriched,
            findings_d=findings,
            authz_d=authz_report,
            feedback=all_feedback,
            rounds=round_reports,
            surface_map=endpoint_map,
        )
        if args.verbose:
            for f in findings:
                print(
                    f"           - [{f.get('severity', 'info').upper()}] {f.get('title', '')[:120]} "
                    f"({f.get('category', '')}, conf={f.get('confidence', 0):.2f}, occurrences={len(f.get('occurrences') or [])})",
                    file=sys.stderr,
                )
        with open(os.path.join(dirs["brain"], f"analysis_{label}.json"), "w", encoding="utf-8") as fh:
            json.dump(analysis, fh, ensure_ascii=False, indent=2)
        payload_history.append(
            {
                "round": round_num,
                "payloads": [h["payload"] for h in enriched],
                "top_hits": [hit_for_brain(h) for h in enriched[:5]],
                "summary": analysis.get("summary", ""),
            }
        )
        round_reports.append(
            {
                "round": round_num,
                "payloads_tested": len(round_payloads),
                "responses": len(enriched),
                "anomalous_responses": anomalous_count,
                "baseline_like_responses": baseline_like_count,
                "hits_sent_to_brain": len(brain_hits),
                "signals": [
                    {"payload": h["payload"], "signals": h["signals"], "status": h["status"]}
                    for h in enriched
                    if h["signals"]
                ],
                "summary": analysis.get("summary", ""),
                "analysis_skipped": analysis_skipped,
                "findings_count": round_findings_added,
                "leads_count": round_leads_added,
                "deterministic_promotions": deterministic_added,
                "feedback_items": len(round_feedback),
                "feedback_mutations": sum(1 for p in round_payloads if p.get("mutation") == "feedback_guided"),
                "analysis_derived_payloads": sum(1 for p in round_payloads if p.get("mutation") == "analysis_feedback"),
                "encoding_variants": sum(1 for p in round_payloads if p.get("mutation") == "encoding_variant"),
                "anomaly_assessment": {
                    "score": assessment.get("score"),
                    "level": assessment.get("level"),
                    "reasons": assessment.get("reasons"),
                    "unexplained_anomalies": assessment.get("unexplained_anomalies"),
                    "explained_by_findings": assessment.get("explained_by_findings"),
                },
                "reasoning_tier": analysis_tier,
                "deep_escalation": deep_escalated,
                "derived_from_analysis_round": round_num - 1 if pending_source.startswith("analysis") else None,
                "ffuf_seconds": round(ffuf_seconds, 3),
                "enrich_seconds": round(enrich_seconds, 3),
                "brain_seconds": round(brain_seconds, 3),
            }
        )

        if round_num < args.rounds:
            next_payloads = analysis.get("next_payloads") or []
            next_payloads = [p for p in next_payloads if p["payload"] not in seen]
            for p in next_payloads:
                p.setdefault("mutation", "analysis_feedback")
                p.setdefault(
                    "rationale",
                    f"feedback-guided mutation from round {round_num} analysis",
                )
            # Deterministic feedback-guided mutations (filter evasion / signal
            # confirmations) complement and fall back for model proposals.
            fb_mutations = generate_feedback_mutations(
                round_feedback,
                count=max(1, args.count),
                avoid=list(seen_ai) + [p["payload"] for p in next_payloads],
                url_position=tmpl.fuzz_in_url(),
            )
            strong_feedback = any(
                fb.get("filter_behavior") in ("rejected", "encoded", "error_echo", "reflected")
                or fb.get("signals")
                or fb.get("reflected")
                or fb.get("time_based_candidate")
                for fb in round_feedback
            )
            if strong_feedback and next_payloads and len(next_payloads) >= args.count and fb_mutations:
                # Reserve a small slice of the next round for deterministic
                # mutations derived directly from observed feedback.
                reserve = min(2, max(1, args.count // 8))
                next_payloads = next_payloads[: max(0, args.count - reserve)] + fb_mutations[:reserve]
            elif len(next_payloads) < args.count:
                next_payloads = next_payloads + fb_mutations[: max(0, args.count - len(next_payloads))]
            if novelty_scorer is not None and next_payloads:
                phase_novelty_budget = float(
                    ((v7_phase_state or {}).get("allocations") or {}).get("novelty")
                    if v7_phase_state
                    else getattr(args, "exploration_budget", 0.25)
                )
                next_payloads, expl = ensure_exploration_budget(
                    next_payloads,
                    novelty_scorer,
                    budget=phase_novelty_budget if phase_novelty_budget > 0 else float(getattr(args, "exploration_budget", 0.25) or 0.0),
                    url_position=tmpl.fuzz_in_url(),
                )
                exploration_summaries.append({"phase": f"round{round_num}_mutation", **expl})
            for p in next_payloads:
                if p.get("parent_payload") or p.get("mutation") in ("feedback_guided", "exploration_budget"):
                    mutation_lineage.append(
                        {
                            "from_round": round_num,
                            "to_round": round_num + 1,
                            "payload": p.get("payload"),
                            "parent_payload": p.get("parent_payload"),
                            "mutation": p.get("mutation"),
                            "mutation_reason": p.get("mutation_reason") or p.get("rationale"),
                            "category": p.get("category"),
                            "encoding": p.get("encoding"),
                        }
                    )
            if len(next_payloads) < min(args.count, 5):
                follow_focus = (
                    f"Follow up on round {round_num}. Summary: {analysis.get('summary', '')[:300]}. "
                    f"Prioritize feedback-guided confirmations and filter-evasion bypasses for observed leads."
                )
                try:
                    extra, _ = brain.generate_payloads(
                        analysis_ctx,
                        count=args.count,
                        focus=follow_focus,
                        avoid=list(seen_ai) + [p["payload"] for p in next_payloads],
                        extra_rules=effective_prompt_extra,
                    )
                    if novelty_scorer is not None and extra:
                        extra = annotate_payloads(extra, novelty_scorer)
                    merged = next_payloads + [p for p in extra if p["payload"] not in seen]
                except BrainError as exc:
                    warnings.append(f"follow-up generation round {round_num}: {exc}")
                    merged = next_payloads
                dedup = {}
                for p in merged:
                    dedup[p["payload"]] = p
                pending = list(dedup.values())[: args.count]
                pending_source = f"analysis_round{round_num}+generated"
            else:
                pending = next_payloads[: args.count]
                pending_source = f"analysis_round{round_num}"

    # ------------------------------------------------------------------
    # Authorization differential phase
    # ------------------------------------------------------------------
    print(":: Stage  : 4/6 post-fuzzing checks (authorization/framework)", file=sys.stderr)
    args._framework_selection = selection
    authz_report = None
    if args.authz and not baseline_failed:
        if not (primary.authenticated or (secondary and secondary.authenticated)):
            print(
                "[authz] No authenticated identity available; skipping differential authorization phase. "
                "Supply --user/--password, raw auth, or --register.",
                file=sys.stderr,
            )
            authz_report = {"skipped": True, "reason": "no authenticated identity"}
        else:
            authz_report = run_authz_phase(
                args,
                tmpl,
                base_cookie,
                primary,
                secondary,
                brain,
                context,
                findings,
                seen,
                dirs,
                timings,
                all_metas,
                errors,
            )

    # ------------------------------------------------------------------
    # Framework deep-scan deterministic checks (only when -owasp/-apisec/-webapi)
    # ------------------------------------------------------------------
    observations_final = list(baseline.get("observations") or [])
    framework_scan: Optional[Dict[str, Any]] = None
    pflags: Dict[str, bool] = {}
    if framework_mode and not baseline_failed:
        passive_findings, extra_notes, pflags = run_framework_passive_checks(
            args, tmpl, base_cookie, primary, baseline, selection
        )
        findings = merge_findings(findings, passive_findings)
        for note in extra_notes:
            if note not in observations_final:
                observations_final.append(note)

    # ------------------------------------------------------------------
    # SSRF OAST phase (explicit --ssrf or API7 selection; skipped on dry-run/baseline failure)
    # ------------------------------------------------------------------
    ssrf_oast_results: Optional[Dict[str, Any]] = None
    if ssrf_enabled:
        print(":: Stage  : 5/6 SSRF OAST probe phase", file=sys.stderr)
        ssrf_oast_results = run_ssrf_oast_phase(
            args,
            tmpl,
            primary,
            base_cookie,
            args.output,
            findings,
            observations_final,
            all_metas,
            timings,
            errors,
            baseline_failed=baseline_failed,
        )

    # ------------------------------------------------------------------
    # Verification oracles beyond SSRF (timing / XSS DOM / optional race & second-order)
    # ------------------------------------------------------------------
    if not baseline_failed:
        print(":: Stage  : 5b/6 verification oracles (timing / DOM-XSS / optional race & second-order)", file=sys.stderr)
        oracle_results = run_oracle_phase(
            args,
            tmpl,
            primary,
            base_cookie,
            all_enriched,
            findings,
            leads,
            observed_hits,
            dirs,
            timings,
            verify_tls,
        )

    # Canonicalize/dedupe observed hits and promote high-precision content signals before reporting.
    print(":: Stage  : 6/6 canonicalizing evidence and writing report/artifacts", file=sys.stderr)
    observed_hits[:] = dedupe_observed_hits(observed_hits)
    before_final_promotion = len(findings)
    findings[:] = promote_deterministic_findings(observed_hits + baseline_exposure_hits, findings, tmpl.url)
    # Bind exact baseline request/response evidence to baseline-derived findings.
    for _f in findings:
        if not isinstance(_f, dict) or _f.get("evidence_refs"):
            continue
        if str(_f.get("payload") or "") != "":
            continue
        for _bh in baseline_exposure_hits:
            try:
                _fpath = finding_path_key(
                    [{"request": _bh["_request"], "response": _bh["_response"]}],
                    {"url": _bh.get("url")},
                )
                _f["evidence_refs"] = [
                    {
                        "purpose": "proof",
                        "verified": True,
                        "request": copy.deepcopy(_bh["_request"]),
                        "response": copy.deepcopy(_bh["_response"]),
                    }
                ]
                _f.setdefault("data", {})
                if isinstance(_f["data"], dict):
                    _f["data"].setdefault("signals", list(_bh.get("signals") or []))
                    _f["data"].setdefault("source", "baseline_exposure")
                    _f["data"]["url"] = _bh.get("url")
                break
            except Exception:
                continue
    if len(findings) != before_final_promotion:
        print(
            f"[findings] final deterministic promotion added {len(findings) - before_final_promotion} finding(s)",
            file=sys.stderr,
        )
    # Preserve exact bound request/response evidence on promoted findings/leads.
    _evidence_pool = list(all_enriched) + list(baseline_exposure_hits)
    for _collection in (findings, leads):
        for _f in _collection:
            if not isinstance(_f, dict) or _f.get("evidence_refs"):
                continue
            _fp = str(_f.get("payload") or "")
            _hit = None
            for _h in _evidence_pool:
                if not isinstance(_h, dict):
                    continue
                if _fp and str(_h.get("payload") or "") != _fp:
                    continue
                if not _fp and str(_h.get("payload") or "") != "":
                    continue
                if _h.get("status") in (None, 0, 404, 410):
                    continue
                if isinstance(_h.get("_request"), dict) and isinstance(_h.get("_response"), dict):
                    _hit = _h
                    break
            if _hit is not None:
                _f["evidence_refs"] = [
                    {
                        "purpose": "proof",
                        "verified": True,
                        "request": copy.deepcopy(_hit["_request"]),
                        "response": copy.deepcopy(_hit["_response"]),
                    }
                ]
                _f.setdefault("data", {})
                if isinstance(_f["data"], dict):
                    _f["data"].setdefault("signals", list(_hit.get("signals") or []))
    # Build the stateful session graph from endpoints, identities, resources,
    # feedback observations and authz/fixed-URL probe sequences.
    state_graph = build_state_graph(
        tmpl.url,
        tmpl.keyword,
        pub_ids,
        baseline,
        all_enriched,
        findings,
        authz_report,
        all_feedback,
        round_reports,
        surface_map=endpoint_map,
    )
    state_graph_path = os.path.join(dirs["hits"], "state_graph.json")
    save_state_graph(state_graph_path, state_graph)
    write_graph_files(state_graph)
    if graph_server is not None:
        print(f":: Graph : final snapshot at {graph_html_path}", file=sys.stderr)
    sg_summary = state_graph.get("summary") or {}
    print(
        f"[state] graph nodes={sg_summary.get('nodes', 0)} edges={sg_summary.get('edges', 0)} "
        f"resources={sg_summary.get('resources', 0)} sequences={sg_summary.get('sequences', 0)} "
        f"-> {state_graph_path}",
        file=sys.stderr,
    )
    if framework_mode and not baseline_failed:
        authz_ran = bool(
            authz_report
            and not authz_report.get("skipped")
            and not authz_report.get("error")
            and int(authz_report.get("comparisons_count") or 0) > 0
        )
        check_flags = {
            "authz_ran": authz_ran,
            "auth_configured": bool(primary.authenticated),
            "anonymous_compared": authz_ran,
            "canary_ran": bool(round_reports),
            "passive_ran": bool(pflags.get("passive_ran")),
            "sensitive_check_ran": bool(pflags.get("sensitive_check_ran")),
            "inventory_probe_ran": bool(pflags.get("inventory_probe_ran")),
        }
        framework_scan = evaluate_framework_scan(selection, all_metas, findings, check_flags)

    # ------------------------------------------------------------------
    # Write report
    # ------------------------------------------------------------------
    finished = dt.datetime.now(dt.timezone.utc).isoformat()
    report_formats = resolve_report_formats(getattr(args, "report_formats", None))
    usage = brain.usage_summary()
    authz_ran = bool(
        authz_report
        and not authz_report.get("skipped")
        and not authz_report.get("error")
        and int(authz_report.get("comparisons_count") or 0) > 0
    )
    authz_completed = bool(authz_report and not authz_report.get("skipped") and not authz_report.get("error"))
    ffuf_executed = bool(round_reports or authz_ran)
    exit_code = 3 if baseline_failed else (4 if errors else 0)
    total_payloads = sum(r["payloads_tested"] for r in round_reports)
    if authz_report and not authz_report.get("skipped"):
        total_payloads += int(authz_report.get("payload_count") or 0) * max(
            1, len(authz_report.get("identities") or [])
        )
        fu_info = authz_report.get("followup") or {}
        total_payloads += int(fu_info.get("executed") or 0) * max(
            1, len(authz_report.get("identities") or [])
        )
    oast_preview: Optional[Dict[str, Any]] = None
    if ssrf_oast_results is not None:
        oast_preview = dict(ssrf_oast_results)
        if oast_preview.get("status") in ("completed", "no_callbacks"):
            total_payloads += int(oast_preview.get("probes_count") or 0)
    elapsed = round(time.monotonic() - run_started, 3)
    categories_tested = sorted({m.get("category", "generic") for m in all_metas if m.get("category")})
    techniques_count = len({m.get("technique") for m in all_metas if m.get("technique")})
    max_prompt_chars = max([c.get("prompt_chars", 0) for c in usage.get("by_call", [])] or [0])
    tokens_per_finding = round(usage["total_tokens"] / len(findings), 1) if findings else None
    novelty_report = novelty_summary(
        all_metas,
        novelty_scorer,
        budget=float(getattr(args, "exploration_budget", 0.25) or 0.0),
        extra={
            "enabled": bool(novelty_scorer),
            "threshold": NOVELTY_HIGH_THRESHOLD,
            "exploration": exploration_summaries,
        },
    )
    if novelty_scorer is None:
        novelty_report["enabled"] = False
        novelty_report["budget_met"] = True
    executed_feedback_mutations = sum(int(r.get("feedback_mutations") or 0) for r in round_reports)
    executed_analysis_mutations = sum(int(r.get("analysis_derived_payloads") or 0) for r in round_reports)
    executed_encoding_variants = sum(int(r.get("encoding_variants") or 0) for r in round_reports)
    mutation_loop_report = {
        "feedback_items_total": len(all_feedback),
        "rounds_with_feedback": [r for r, items in sorted(feedbacks_by_round.items()) if items],
        "linked_rounds": chained_rounds,
        "feedback_guided_rounds": sum(
            1 for r in round_reports
            if r.get("derived_from_analysis_round") and int(r.get("feedback_items") or 0) > 0
        ),
        "deterministic_mutations_executed": executed_feedback_mutations,
        "analysis_derived_payloads_executed": executed_analysis_mutations,
        "encoding_variants_executed": executed_encoding_variants,
        "encoding_engine": summarize_encoding_library(),
        "lineage": mutation_lineage[:24],
        "rounds": [
            {
                "round": r.get("round"),
                "feedback_items": r.get("feedback_items", 0),
                "feedback_mutations": r.get("feedback_mutations", 0),
                "analysis_derived_payloads": r.get("analysis_derived_payloads", 0),
                "encoding_variants": r.get("encoding_variants", 0),
                "reasoning_tier": r.get("reasoning_tier"),
                "deep_escalation": r.get("deep_escalation"),
            }
            for r in round_reports
        ],
    }
    reasoning_report = {
        "mode": str(getattr(args, "reasoning_tier", "auto") or "auto"),
        "policy": "cheap default; deep escalation only for ambiguous/unexplained anomalies with no confirmation",
        "escalations": escalation_events,
        "tier_counts": usage.get("tier_counts") or {},
        "tier_tokens": usage.get("tier_tokens") or {},
    }
    oracle_report: Optional[Dict[str, Any]] = None
    if oracle_results is not None:
        oracle_report = dict(oracle_results)
        oracle_report["artifact"] = os.path.relpath(oracle_results.get("artifact", ""), args.output) if oracle_results.get("artifact") else None
    stages = ["authenticate" if (primary.authenticated or primary.cookies) else "anonymous-baseline"]
    if initial_generation_ok:
        stages.append("ai-payload-generation")
    if round_reports:
        stages.append("ffuf-fuzzing")
    if analysis_ok_rounds:
        stages.append("brain-analysis")
    if chained_rounds:
        stages.append("adaptive-refinement")
    if args.authz and authz_completed:
        stages.append("authorization-differential")
    if ssrf_oast_results and ssrf_oast_results.get("status") in ("completed", "no_callbacks"):
        stages.append("ssrf-oast")
    if oracle_results and oracle_results.get("status") == "completed":
        stages.append("verification-oracles")
    stages.append("state-graph")
    stages.append("reporting")

    if zipia_v7.v7_enabled("evidence"):
        try:
            ev_result = apply_evidence_intelligence(
                findings,
                leads,
                observed_hits=all_enriched,
                baseline=baseline,
            )
            findings[:] = ev_result["confirmed"]
            leads = ev_result["leads"]
            args._leads = leads
            v7_evidence_report = {
                "confirmed_count": ev_result["confirmed_count"],
                "lead_count": ev_result["lead_count"],
                "decisions": ev_result["decisions"][:100],
                "baseline_drift": ev_result.get("baseline_drift"),
            }
            if outcome_store is not None:
                for f in findings:
                    outcome_store.record_finding(f, outcome="confirmed")
                for lead_item in leads:
                    if lead_item.get("lead_reason"):
                        outcome_store.record_finding(lead_item, outcome="no_signal", weight=0.5)
                # Cheap bounded anomaly retesting (default on for confirmed
                # findings with bound evidence; opt-out ZIPIA_V7_CHEAP_RETEST=0).
                if os.environ.get("ZIPIA_V7_CHEAP_RETEST", "1") not in ("0", "false", "no", ""):
                    for f in findings[:3]:
                        if not finding_bound_evidence(f):
                            continue
                        try:
                            rt = retest_anomaly(
                                f,
                                attempts=1,
                                timeout=min(5, int(getattr(args, "timeout", 5) or 5)),
                            )
                            if rt.get("attempted"):
                                record_retest_feedback(
                                    outcome_store,
                                    f,
                                    rt,
                                    note="fuzz cheap anomaly retest",
                                )
                        except Exception:
                            pass
                outcome_store.save()
        except Exception as exc:
            warnings.append(f"v7 evidence intelligence failed: {sanitize_error_message(exc)}")
    if coverage_ledger is not None:
        try:
            for f in findings:
                coverage_ledger.record_verification_from_finding(f)
            for lead_item in leads:
                coverage_ledger.record_verification(
                    finding={**lead_item, "verified": False},
                    verified=False,
                    outcome="lead",
                )
            coverage_ledger.save()
        except Exception as exc:
            warnings.append(f"coverage ledger update failed: {sanitize_error_message(exc)}")

    leads_json = os.path.join(dirs["findings"], "leads.json")
    observations_json = os.path.join(dirs["hits"], "observations.json")
    with open(os.path.join(dirs["findings"], "findings.json"), "w", encoding="utf-8") as fh:
        json.dump(findings, fh, ensure_ascii=False, indent=2)
    with open(leads_json, "w", encoding="utf-8") as fh:
        json.dump(leads, fh, ensure_ascii=False, indent=2)
    with open(observations_json, "w", encoding="utf-8") as fh:
        json.dump(observed_hits, fh, ensure_ascii=False, indent=2)
    usage_json_path = os.path.join(dirs["brain"], "usage.json")
    with open(usage_json_path, "w", encoding="utf-8") as fh:
        json.dump(usage, fh, ensure_ascii=False, indent=2)

    observed_hits_report = [
        {
            "source": h.get("source", ""),
            "round": h.get("round"),
            "payload": str(h.get("payload") or "")[:160],
            "category": str(h.get("category") or "")[:60],
            "status": h.get("status"),
            "length": h.get("length"),
            "delta_length": h.get("delta_length"),
            "signals": (h.get("signals") or [])[:5],
            "signal_markers": dict(h.get("signal_markers") or {}),
            "body_snippet": str(redact_sensitive_text(str(h.get("body_snippet") or "")))[:220],
        }
        for h in observed_hits[:50]
    ]

    report_errors = [sanitize_error_message(e) for e in errors]
    mapped_endpoints = [ep for ep in (endpoint_map.get("endpoints") or []) if isinstance(ep, dict)]
    mapped_ep_ids = {str(ep.get("id")) for ep in mapped_endpoints if ep.get("id")}
    mapped_param_keys = {
        (str(ep.get("id")), str(p.get("name")), str(p.get("location")))
        for ep in mapped_endpoints
        for p in (ep.get("params") or [])
        if isinstance(p, dict) and p.get("name")
    }
    tested_ep_ids = {
        str(h.get("endpoint_id"))
        for h in all_enriched
        if isinstance(h, dict)
        and h.get("endpoint_id")
        and h.get("status") not in (None, 0, 404, 410)
    }
    tested_param_keys = {
        (str(h.get("endpoint_id")), str(h.get("param")), str(h.get("target_location") or ""))
        for h in all_enriched
        if isinstance(h, dict) and h.get("endpoint_id") and h.get("param") and h.get("target_source") != "pairwise"
    }
    reachable_mapped_ids = {
        str(ep.get("id"))
        for ep in mapped_endpoints
        if ep.get("id") and ep.get("status") not in (None, 0, 404, 410)
    }
    testable_ep_ids = {str(ep.get("id")) for ep in mapped_endpoints if ep.get("params") and str(ep.get("id")) in reachable_mapped_ids}
    endpoints_tested_n = len(mapped_ep_ids & tested_ep_ids) if mapped_ep_ids else len(tested_ep_ids)
    testable_tested_n = len(testable_ep_ids & tested_ep_ids)
    params_tested_n = len(mapped_param_keys & tested_param_keys) if mapped_param_keys else len(tested_param_keys)
    endpoints_mapped_n = len(mapped_endpoints)
    endpoints_reachable_n = len(reachable_mapped_ids)
    params_mapped_n = len(mapped_param_keys)
    map_complete_eps = sum(1 for ep in mapped_endpoints if ep.get("status") is not None or ep.get("params"))
    pairwise_planned = ((endpoint_map.get("test_plan") or {}).get("pairwise") or [])
    multi_param_findings_n = sum(
        1
        for f in findings
        if "pairwise" in json.dumps(f, ensure_ascii=False).lower()
    )
    mapping_metrics = {
        "urls_mapped": len(endpoint_map.get("urls") or []),
        "endpoints_mapped": endpoints_mapped_n,
        "endpoints_testable": endpoints_reachable_n,
        "endpoints_excluded_unreachable": max(0, endpoints_mapped_n - endpoints_reachable_n),
        "url_parameters_mapped": len(endpoint_map.get("url_parameters") or []),
        "custom_headers_mapped": len(endpoint_map.get("custom_headers") or []),
        "parameters_mapped": params_mapped_n,
        "targets_planned": len(targets),
        "endpoints_tested": endpoints_tested_n,
        "parameters_tested": params_tested_n,
        "endpoint_coverage": round(endpoints_tested_n / endpoints_reachable_n, 3) if endpoints_reachable_n else 0.0,
        "testable_endpoint_coverage": round(testable_tested_n / len(testable_ep_ids), 3) if testable_ep_ids else 0.0,
        "parameter_coverage": round(params_tested_n / params_mapped_n, 3) if params_mapped_n else 0.0,
        "map_completeness": round(map_complete_eps / endpoints_mapped_n, 3) if endpoints_mapped_n else 0.0,
        "relationships_hypothesized": len(endpoint_map.get("relationships") or []),
        "pairwise_probes_planned": len(pairwise_planned),
        "pairwise_probes_executed": sum(1 for h in all_enriched if isinstance(h, dict) and h.get("pairwise")),
        "cross_endpoint_chain_depth": int(sg_summary.get("chain_depth") or 0),
        "multi_parameter_findings": multi_param_findings_n,
        "time_to_map_seconds": round(timings.get("mapping", 0.0), 3),
        "pairwise_seconds": round(timings.get("pairwise", 0.0), 3),
    }
    surface_map_report = {
        "schema_version": endpoint_map.get("schema_version", 1),
        "kind": endpoint_map.get("kind", "zipia_surface_map"),
        "status": endpoint_map.get("status"),
        "mode": "fresh",
        "artifact": "hits/surface_map.json",
        "compatibility_artifact": "hits/endpoint_map.json",
        "summary": map_summary,
        "metrics": mapping_metrics,
    }
    coverage_ledger_report: Optional[Dict[str, Any]] = None
    if coverage_ledger is not None:
        try:
            coverage_ledger.save()
            # Fuzz mode has no planner/worker loop: never mark gap tasks issued
            # that cannot execute. Report unresolved gaps honestly instead.
            unresolved_gaps = coverage_ledger.gaps()
            try:
                open_tasks = coverage_ledger.open_gap_tasks(limit=50)
            except Exception:
                open_tasks = []
            _gap_types: Dict[str, int] = {}
            for _gap in unresolved_gaps:
                _gtype = str(_gap.get("type") or "unknown")
                _gap_types[_gtype] = _gap_types.get(_gtype, 0) + 1
            coverage_ledger_report = {
                "artifact": coverage_ledger_path,
                "summary": coverage_ledger.summary(),
                "gap_tasks": open_tasks,
                "gaps": unresolved_gaps[:50],
                "unresolved_gap_count": len(unresolved_gaps),
                "unresolved_gap_types": _gap_types,
                "note": (
                    "fuzz mode does not execute scheduler gap tasks; unresolved gaps are reported for task mode"
                    if unresolved_gaps
                    else "no unresolved coverage gaps"
                ),
            }
            if unresolved_gaps:
                warnings.append(
                    f"coverage ledger has {len(unresolved_gaps)} unresolved gap(s) not executed in fuzz mode; "
                    "run `zipia task` for planner/worker gap execution"
                )
        except Exception:
            coverage_ledger_report = None
    # Mirror all persisted v7 artifacts into the shared state layer.
    v7_state_report: Dict[str, Any] = {}
    try:
        if coverage_ledger is not None:
            v7_state_store.save_coverage_ledger(coverage_ledger.to_dict())
        if not v7_state_store.exists("testability"):
            v7_state_store.save_testability(
                {"schema_version": 1, "kind": "zipia_testability_ledger", "decisions": [], "deferred": []}
            )
        if outcome_store is not None:
            v7_state_store.save_outcome_ledger(outcome_store.to_dict())
        if zipia_v7.v7_enabled("brain") and isinstance(getattr(brain, "v7_cache", None), dict):
            v7_state_store.save_novelty_cache(
                {
                    "schema_version": 1,
                    "kind": "zipia_novelty_cache",
                    "entries": dict(brain.v7_cache),
                    "pre_triage": dict(getattr(brain, "v7_pre_triage_stats", {}) or {}),
                }
            )
        v7_state_store.complete_task(
            v7_run_task_id,
            status="completed" if not errors else "completed_with_errors",
            result={
                "findings": len(findings),
                "leads": len(leads),
                "coverage_complete": bool(
                    ((coverage_ledger.summary() if coverage_ledger is not None else {}) or {}).get("complete")
                ),
            },
        )
        v7_state_report = _v7_state_snapshot(
            v7_state_store,
            migration=v7_state_migration,
            recovered_tasks=len(v7_recovered_tasks),
        )
    except Exception as exc:
        warnings.append(f"v7 state snapshot failed: {sanitize_error_message(exc)}")
    v7_precision = None
    if outcome_store is not None:
        try:
            v7_precision = outcome_store.precision_summary()
        except Exception:
            v7_precision = None
    v7_confidence_counts: Dict[str, int] = {"confirmed": 0, "likely": 0, "lead": 0}
    for item in list(findings) + list(leads):
        if isinstance(item, dict):
            lvl = str(item.get("confidence_level") or confidence_level(item) or "lead").lower()
            if lvl not in v7_confidence_counts:
                lvl = "lead"
            v7_confidence_counts[lvl] += 1
    v7_report = {
        "flags": zipia_v7.v7_flags(),
        "phases": v7_phases,
        "coverage_ledger": coverage_ledger_report,
        "evidence_intelligence": v7_evidence_report,
        "confidence_levels": v7_confidence_counts,
        "precision": v7_precision,
        "state_layer": v7_state_report,
        "outcome_feedback": outcome_store.summary(limit=10) if outcome_store is not None else None,
        "decision_cache": {
            "path": getattr(brain, "v7_cache_path", None),
            "entries": len(getattr(brain, "v7_cache", {}) or {}),
            "pre_triage": getattr(brain, "v7_pre_triage_stats", {}),
        },
    }
    report = {
        "tool": "zipia",
        "version": TOOL_VERSION,
        "model": args.model,
        "model_display": MODEL_DISPLAY_NAME,
        "provider": {
            "backend": brain.backend,
            "model": args.model,
            "resolved_model": brain.model,
            "auto_free": bool(getattr(brain, "auto_free", False)),
            "model_switches": int(getattr(brain, "model_switches", 0) or 0),
            "api_model": brain.api_model if brain.api_base else None,
            "api_base": brain.api_base or None,
        },
        "target": tmpl.url,
        "method": tmpl.method,
        "goal": user_prompt,
        "user_prompt": user_prompt,
        "default_task": default_task_link,
        "fuzz_locations": context["fuzz_locations"],
        "finished_utc": finished,
        "authorized_use_only": True,
        "elapsed_seconds": elapsed,
        "exit_code": exit_code,
        "partial": exit_code != 0,
        "brain_usage": usage,
        "authentication": {
            "primary": primary.public(),
            "secondary": secondary.public() if secondary else None,
            "anonymous_used": True,
        },
        "baseline": {**baseline_public(baseline), "norm_hash": baseline.get("norm_hash")},
        "observations": observations_final,
        "framework_scan": framework_scan,
        "wordlists": {
            "loaded": len(wordlist_queue),
            "custom": c_info,
            "seclists": sl_info,
            "warnings": wordlist_data.get("warnings") or [],
            "scheduled_by_round": {str(k): len(v) for k, v in wordlist_chunks.items()},
        },
        "rounds": round_reports,
        "authz": authz_report,
        "ssrf_oast": oast_preview,
        "novelty": novelty_report,
        "mutation_loop": mutation_loop_report,
        "reasoning": reasoning_report,
        "oracles": oracle_report,
        "state_graph": {
            "summary": sg_summary,
            "artifact": "hits/state_graph.json",
            "html_artifact": "graph.html",
            "graph_json": "graph.json",
        },
        "surface_map": surface_map_report,
        "coverage_ledger": coverage_ledger_report,
        "v7": v7_report,
        "mapping": mapping_metrics,
        "findings": findings,
        "leads": leads,
        "leads_count": len(leads),
        "observed_hits": observed_hits_report,
        "counts": {
            "observed": len(observed_hits),
            "leads": len(leads),
            "findings": len(findings),
        },
        "telemetry": {
            "elapsed_seconds": elapsed,
            "brain_seconds": usage.get("wall_seconds", 0),
            "auth_seconds": round(timings["auth"], 3),
            "mapping_seconds": round(timings.get("mapping", 0.0), 3),
            "ffuf_seconds": round(timings["ffuf"], 3),
            "enrich_seconds": round(timings["enrich"], 3),
            "oast_seconds": round(timings.get("oast", 0.0), 3),
            "total_payloads_tested": total_payloads,
            "payloads_per_second": round(total_payloads / elapsed, 2) if elapsed else 0,
            "brain_calls": usage.get("calls", 0),
            "brain_attempts": usage.get("attempts", usage.get("calls", 0)),
            "brain_successful_calls": usage.get("successful_calls", 0),
            "brain_failed_attempts": usage.get("failed_attempts", 0),
            "brain_retries": usage.get("retries", 0),
            "brain_max_retries": brain.max_retries,
            "total_tokens": usage.get("total_tokens", 0),
            "input_tokens": usage.get("input_tokens", 0),
            "output_tokens": usage.get("output_tokens", 0),
            "reasoning_tokens": usage.get("reasoning_tokens", 0),
            "tokens_per_call": usage.get("avg_tokens_per_call", 0),
            "tokens_per_finding": tokens_per_finding,
            "avg_brain_call_seconds": round(usage.get("wall_seconds", 0) / usage["calls"], 2) if usage.get("calls") else 0,
            "input_provider": getattr(args, "input_provider", "fast"),
            "reasoning_escalations": len(escalation_events),
            "reasoning_tier_counts": usage.get("tier_counts") or {},
            "oracle_seconds": round(timings.get("oracles", 0.0), 3),
            "oracle_checks": int((oracle_results or {}).get("checks_count") or 0),
            "oracle_confirmed": int((oracle_results or {}).get("confirmed_count") or 0),
            "feedback_items": len(all_feedback),
            "feedback_mutations_executed": executed_feedback_mutations,
            "novelty_mean": novelty_report.get("mean_score"),
            "novelty_high_ratio": novelty_report.get("high_novelty_ratio"),
            "state_graph_nodes": sg_summary.get("nodes", 0),
            "state_graph_edges": sg_summary.get("edges", 0),
            "state_graph_sequences": sg_summary.get("sequences", 0),
            "mapping_seconds": round(timings.get("mapping", 0.0), 3),
            "pairwise_seconds": round(timings.get("pairwise", 0.0), 3),
        },
        "coverage": {
            "categories_tested": categories_tested,
            "categories_count": len(categories_tested),
            "techniques_count": techniques_count,
            "endpoint_coverage": mapping_metrics["endpoint_coverage"],
            "testable_endpoint_coverage": mapping_metrics["testable_endpoint_coverage"],
            "parameter_coverage": mapping_metrics["parameter_coverage"],
            "map_completeness": mapping_metrics["map_completeness"],
            "cross_endpoint_chain_depth": mapping_metrics["cross_endpoint_chain_depth"],
            "multi_parameter_findings": mapping_metrics["multi_parameter_findings"],
            "capabilities": {
                "ffuf_input_cmd_integration": ffuf_executed,
                "ai_payload_generation": bool(all_metas),
                "baseline_noise_filtering": bool(round_reports or authz_ran),
                "adaptive_chaining": chained_rounds > 0,
                "auto_authentication": bool(primary.authenticated),
                "auto_registration": bool(
                    (primary.generated and primary.authenticated)
                    or (secondary and secondary.generated and secondary.authenticated)
                ),
                "authorization_differential": authz_ran,
                "fixed_url_cross_user_check": bool(authz_report and authz_report.get("fixed_url_checks")),
                "ssrf_interactsh_oast": bool(
                    ssrf_oast_results
                    and ssrf_oast_results.get("status") in ("completed", "no_callbacks")
                    and ssrf_oast_results.get("registered")
                ),
                "silent_mode": bool(getattr(args, "silent", False)),
                "organized_artifacts": True,
                "owasp_mapping": bool(framework_scan or any(f.get("owasp_refs") for f in findings)),
                "framework_deep_scan": bool(framework_scan),
                "seclists_wordlists": bool((sl_info or {}).get("added")),
                "custom_wordlists": bool((c_info or {}).get("entries")),
                "context_budget_guard": bool(usage.get("calls", 0) > 0),
                "novelty_exploration": bool(novelty_report.get("budget_met")),
                "feedback_guided_mutation": bool(chained_rounds > 0 and mutation_loop_report.get("feedback_items_total", 0) > 0),
                "stateful_session_graph": bool(sg_summary.get("sequences", 0) > 0 and sg_summary.get("edges", 0) > 0),
                "verification_oracles": bool(oracle_results and oracle_results.get("status") == "completed"),
                "surface_mapping": endpoint_map.get("status") == "completed",
                "risk_ranked_mapping": bool(map_summary.get("risk_tags")),
                "pairwise_multi_parameter_testing": timings.get("pairwise", 0.0) > 0,
            },
        },
        "chaining": {
            "stages_completed": stages,
            "rounds_executed": len(round_reports),
            "adaptive_rounds_linked": chained_rounds,
            "feedback_guided_rounds": mutation_loop_report.get("feedback_guided_rounds", 0),
            "state_graph_nodes": sg_summary.get("nodes", 0),
            "state_graph_edges": sg_summary.get("edges", 0),
            "state_graph_sequences": sg_summary.get("sequences", 0),
            "cross_endpoint_chain_depth": mapping_metrics["cross_endpoint_chain_depth"],
            "authz_after_fuzz": bool(args.authz),
            "ssrf_oast_after_fuzz": bool(
                ssrf_oast_results
                and ssrf_oast_results.get("status") in ("completed", "no_callbacks")
            ),
        },
        "context_budget": {
            "max_prompt_chars": MAX_PROMPT_CHARS,
            "observed_max_prompt_chars": max_prompt_chars,
            "max_response_chars": max([c.get("response_chars", 0) for c in usage.get("by_call", [])] or [0]),
            "overflow_guard": True,
            "clipped_fields": ["body_snippet", "avoid_list", "hits", "comparisons", "baseline_snippet"],
        },
        "errors": report_errors,
        "warnings": [sanitize_error_message(w) for w in warnings],
        "references": OWASP_REFERENCE_SOURCES,
        "report_formats": report_formats,
        "artifacts": {
            "run_dir": args.output,
            **{
                f"report_{fmt}": os.path.join(args.output, f"report.{fmt}")
                for fmt in report_formats
            },
            "auth_state": auth_state_path,
            "auth_summary": os.path.join(dirs["auth"], "summary.json"),
            "plans_dir": dirs["plans"],
            "raw_dir": dirs["raw"],
            "hits_dir": dirs["hits"],
            "brain_dir": dirs["brain"],
            "authz_dir": dirs["authz"],
            "identity_matrix": os.path.join(dirs["authz"], "identity_matrix.json"),
            "findings_dir": dirs["findings"],
            "leads_json": leads_json,
            "observations_json": observations_json,
            "oracles_dir": dirs.get("oracles"),
            "oracle_results": os.path.join(dirs["oracles"], "oracles_results.json") if dirs.get("oracles") else None,
            "state_graph": state_graph_path,
            "graph_html": graph_html_path,
            "graph_json": graph_json_path,
            "surface_map": surface_map_path,
            "endpoint_map": endpoint_map_path,
            "coverage_ledger": coverage_ledger_path if coverage_ledger is not None else None,
            "outcome_feedback": outcome_feedback_path if outcome_store is not None else None,
            "brain_decision_cache": getattr(brain, "v7_cache_path", None),
            "state_dir": getattr(v7_state_store, "state_dir", None),
            "state_testability": getattr(v7_state_store, "testability_path", None),
            "state_coverage_ledger": getattr(v7_state_store, "coverage_ledger_path", None),
            "state_outcome_ledger": getattr(v7_state_store, "outcome_ledger_path", None),
            "state_novelty_cache": getattr(v7_state_store, "novelty_cache_path", None),
            "state_task_state": getattr(v7_state_store, "task_state_path", None),
            "oast_dir": (oast_preview or {}).get("artifacts", {}).get("dir") if oast_preview else None,
            "oast_results": (oast_preview or {}).get("artifacts", {}).get("results") if oast_preview else None,
            "oast_interactions": (oast_preview or {}).get("artifacts", {}).get("interactions_raw") if oast_preview else None,
            "oast_stdout": (oast_preview or {}).get("artifacts", {}).get("stdout") if oast_preview else None,
            "oast_stderr": (oast_preview or {}).get("artifacts", {}).get("stderr") if oast_preview else None,
        },
    }
    report["chaining"]["adaptive_chain_ok"] = chained_rounds > 0 or args.rounds <= 1
    if isinstance(report.get("authz"), dict) and report["authz"].get("error"):
        report["authz"]["error"] = sanitize_error_message(report["authz"]["error"])
    report_json = os.path.join(args.output, "report.json")
    with open(os.path.join(args.output, "telemetry.json"), "w", encoding="utf-8") as fh:
        json.dump(report["telemetry"], fh, ensure_ascii=False, indent=2)
    written_reports = write_report_formats(args.output, report, report_formats)
    if not written_reports:
        written_reports = [report_json]
    for path in (
        *written_reports,
        os.path.join(args.output, "telemetry.json"),
        usage_json_path,
        os.path.join(dirs["findings"], "findings.json"),
        leads_json,
        observations_json,
    ):
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    print(f":: Formats  : {', '.join(report_formats)} -> {args.output}/report.{{{','.join(report_formats)}}}", file=sys.stderr)

    sev_counts: Dict[str, int] = {}
    for f in findings:
        sev_counts[f.get("severity", "info")] = sev_counts.get(f.get("severity", "info"), 0) + 1
    sev_txt = " ".join(f"{k}={sev_counts[k]}" for k in ("critical", "high", "medium", "low", "info") if sev_counts.get(k))
    print(f"\n:: Findings : {len(findings)}" + (f" ({sev_txt})" if sev_txt else ""), file=sys.stderr)
    for i, f in enumerate(findings, 1):
        refs = ",".join((f.get("owasp_refs") or [])[:3])
        print(
            f"  [{f['severity'].upper()}] {f['title']} | payload={f['payload'][:70]!r} | conf={f['confidence']:.2f} | refs={refs}",
            file=sys.stderr,
        )
    if ssrf_enabled:
        oast_final = ssrf_oast_results or {}
        print(
            f":: OAST     : {oast_final.get('status', 'skipped')} | "
            f"{int(oast_final.get('probes_count') or 0)} probes | "
            f"{int(oast_final.get('callbacks_count') or 0)} callbacks",
            file=sys.stderr,
        )
    print(f":: Tokens   : {_token_summary_line(usage)}", file=sys.stderr)
    print(
        f":: Timing   : {elapsed}s total | ffuf={report['telemetry']['ffuf_seconds']}s "
        f"enrich={report['telemetry']['enrich_seconds']}s brain={report['telemetry']['brain_seconds']}s | "
        f"{report['telemetry']['payloads_per_second']} payloads/s",
        file=sys.stderr,
    )
    if wordlist_queue:
        print(
            f":: Wordlists : {len(wordlist_queue)} payloads "
            f"(custom={c_info.get('entries', 0)}, SecLists={sl_info.get('added', 0)})",
            file=sys.stderr,
        )
    if framework_scan:
        cats = framework_scan.get("categories") or {}
        covered = sum(1 for x in cats.values() if str(x.get("status", "")).startswith("covered"))
        print(f":: OWASP/API: {covered}/{len(cats)} selected categories covered ({framework_scan.get('banner', '')})", file=sys.stderr)
    if args.verbose:
        print(
            f":: Evidence : observed={len(observed_hits)} leads={len(leads)} findings={len(findings)} "
            f"| prompts_max={max_prompt_chars} chars",
            file=sys.stderr,
        )
    md_path = os.path.join(args.output, "report.md")
    print(
        f":: Report   : {md_path if 'md' in report_formats else written_reports[0]}",
        file=sys.stderr,
    )
    print(
        f":: Formats  : " + ", ".join(os.path.join(args.output, f"report.{f}") for f in report_formats),
        file=sys.stderr,
    )
    if exit_code:
        print(
            f":: Status   : incomplete (exit {exit_code}); {len(errors)} error(s); see report Errors section",
            file=sys.stderr,
        )
    if not findings and not args.silent and not errors:
        print(
            "[hint] No findings yet. Try increasing --rounds/--count, adding --authz for access-control testing, "
            "or use --register/--user for authenticated areas.",
            file=sys.stderr,
        )
    return exit_code


def decode_jwt_claims(identity: Optional[Identity]) -> Dict[str, Any]:
    if not identity:
        return {}
    auth = identity.headers.get("Authorization", "")
    if not auth.lower().startswith("bearer "):
        return {}
    token = auth.split(None, 1)[1].strip()
    parts = token.split(".")
    if len(parts) < 2:
        return {}
    try:
        payload = parts[1] + "=" * (-len(parts[1]) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload).decode("utf-8", "replace"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def identity_owner_markers(identity: Optional[Identity]) -> Tuple[List[str], List[str]]:
    """Return (string_markers, numeric_markers) that identify the primary user's data."""
    strings: List[str] = []
    numbers: List[str] = []
    if identity:
        if identity.username:
            strings.append(identity.username.lower())
        claims = decode_jwt_claims(identity)
        stack = [claims]
        while stack:
            obj = stack.pop()
            if isinstance(obj, dict):
                for k, v in obj.items():
                    kl = str(k).lower()
                    if kl in ("email", "username", "name", "sub") and isinstance(v, str) and len(v) >= 3:
                        strings.append(v.lower())
                    elif kl in ("id", "userid", "user_id", "uid", "account_id") and isinstance(v, (int, str)) and str(v).isdigit():
                        numbers.append(str(v))
                    if isinstance(v, (dict, list)):
                        stack.append(v)
            elif isinstance(obj, list):
                stack.extend(obj)
    return sorted(set(strings))[:8], sorted(set(numbers))[:4]


def body_contains_owner_marker(body: str, identity: Optional[Identity]) -> bool:
    if not body or not identity:
        return False
    low = body.lower()
    strings, numbers = identity_owner_markers(identity)
    for s in strings:
        if len(s) >= 4 and s in low:
            return True
    for n in numbers:
        if re.search(rf'"(?:user_?id|owner(?:_?id)?|uid|account_?id|sub)"\s*:\s*"?{re.escape(n)}"?', low):
            return True
    return False


def _matrix_response_bucket(
    response: Dict[str, Any],
    secrets: List[str],
    payload: Optional[str] = None,
) -> Dict[str, Any]:
    payloads = [payload] if payload else None
    snippet = response.get("body_snippet")
    if snippet is None:
        snippet = response.get("snippet", "")
    hash_val = response.get("body_hash")
    if not hash_val:
        hash_val = body_hash(canonicalize_body(str(snippet or ""), payloads))
    out: Dict[str, Any] = {
        "status": response.get("status"),
        "length": response.get("length"),
        "denied": response.get("denied"),
        "body_hash": hash_val,
        "snippet": redact_secret_values(str(snippet or "")[:240], secrets),
    }
    if "similarity_to_primary" in response:
        out["similarity_to_primary"] = response.get("similarity_to_primary")
    if response.get("signals"):
        out["signals"] = response.get("signals")
    return out


def build_identity_matrix_document(
    pub_ids: List[Dict[str, Any]],
    comparisons: List[Dict[str, Any]],
    fixed_url_checks: List[Dict[str, Any]],
    followup_comparisons: List[Dict[str, Any]],
    followup_info: Dict[str, Any],
    deterministic_findings: List[Dict[str, Any]],
    primary: Identity,
    secondary: Optional[Identity],
) -> Dict[str, Any]:
    secrets = collect_identity_secret_values(primary, secondary)
    identities: List[Dict[str, Any]] = []
    for item in pub_ids:
        name = item.get("name", "")
        mode = item.get("auth_mode")
        if not mode:
            if name == "anonymous":
                mode = "anonymous"
            elif name == "primary":
                mode = primary.public().get("auth_mode", "anonymous")
            elif name == "secondary" and secondary is not None:
                mode = secondary.public().get("auth_mode", "anonymous")
            else:
                mode = "credential" if item.get("authenticated") else "anonymous"
        fp = item.get("credential_fingerprint")
        if not fp:
            if name == "primary":
                fp = identity_credential_fingerprint(primary)
            elif name == "secondary":
                fp = identity_credential_fingerprint(secondary)
            else:
                fp = ""
        identities.append(
            {
                "name": name,
                "username": item.get("username"),
                "auth_mode": mode,
                "credential_fingerprint": fp,
                "verified": bool(item.get("verified")),
                "authenticated": bool(item.get("authenticated")),
            }
        )

    def matrix_comparison(comp: Dict[str, Any]) -> Dict[str, Any]:
        payload = str(comp.get("payload") or "")
        responses: Dict[str, Any] = {}
        for name, resp in (comp.get("responses") or {}).items():
            if not isinstance(resp, dict):
                responses[name] = None
                continue
            responses[name] = _matrix_response_bucket(resp, secrets, payload=payload)
        item: Dict[str, Any] = {
            "payload": payload,
            "category": comp.get("category", ""),
            "technique": comp.get("technique", ""),
            "responses": responses,
        }
        if comp.get("followup"):
            item["followup"] = True
        return item

    matrix_comparisons = [matrix_comparison(c) for c in comparisons]
    matrix_followups = [matrix_comparison(c) for c in followup_comparisons]
    matrix_fixed: List[Dict[str, Any]] = []
    proof_details: List[Dict[str, Any]] = []
    for chk in fixed_url_checks:
        item = {
            "url": chk.get("url"),
            "ownership_proof": bool(chk.get("ownership_proof")),
            "ownership_label": chk.get("ownership_label")
            or ("proven" if chk.get("ownership_proof") else "unverified"),
        }
        for key in ("primary", "secondary", "anonymous"):
            bucket = chk.get(key)
            if not isinstance(bucket, dict):
                item[key] = None
                continue
            item[key] = _matrix_response_bucket(bucket, secrets)
        matrix_fixed.append(item)
        sec = chk.get("secondary") if isinstance(chk.get("secondary"), dict) else {}
        proof_details.append(
            {
                "url": chk.get("url"),
                "ownership_proof": bool(chk.get("ownership_proof")),
                "ownership_label": item["ownership_label"],
                "primary_status": (chk.get("primary") or {}).get("status"),
                "secondary_status": sec.get("status"),
                "similarity_to_primary": sec.get("similarity_to_primary"),
            }
        )
    matrix_det: List[Dict[str, Any]] = []
    for f in deterministic_findings:
        matrix_det.append(
            {
                "title": redact_secret_values(str(f.get("title") or ""), secrets),
                "severity": f.get("severity"),
                "category": f.get("category"),
                "payload": redact_secret_values(str(f.get("payload") or ""), secrets),
                "ownership_proof": bool(f.get("ownership_proof")),
                "ownership_label": f.get("ownership_label")
                or ("proven" if f.get("ownership_proof") else "unverified"),
                "followup": bool(f.get("followup")),
                "evidence": redact_secret_values(str(f.get("evidence") or "")[:500], secrets),
            }
        )
    return {
        "generated_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "identities": identities,
        "comparisons": matrix_comparisons,
        "followup_comparisons": matrix_followups,
        "fixed_url_checks": matrix_fixed,
        "ownership_proof_details": proof_details,
        "deterministic_findings": matrix_det,
        "followup": followup_info,
        "secret_redaction": True,
    }


def run_authz_phase(
    args: argparse.Namespace,
    tmpl: RequestTemplate,
    base_cookie: str,
    primary: Identity,
    secondary: Optional[Identity],
    brain: Brain,
    base_context: Dict[str, Any],
    findings: List[Dict[str, Any]],
    seen: set,
    dirs: Dict[str, str],
    timings: Dict[str, float],
    all_metas: List[Dict[str, Any]],
    errors: List[str],
) -> Dict[str, Any]:
    verify_tls = not args.insecure
    pub_ids = identities_public(primary, secondary)
    deterministic_findings: List[Dict[str, Any]] = []
    fixed_url_checks: List[Dict[str, Any]] = []
    hard_rule = ""
    if getattr(args, "try_harder", False):
        hard_rule = (
            " TRY HARDER: maximize coverage with polyglots, nested/mixed encodings, WAF/parser differentials, "
            "boundary values and authz hypotheses; confirm suspected findings with independent payloads and chain follow-ups."
        )
    effective_prompt_extra = ((args.prompt_extra or "") + hard_rule).strip()

    # 1) Fixed-URL cross-user check: exact same URL under primary/secondary/anonymous.
    for url in getattr(args, "authz_url", None) or []:
        p_res = fetch_url_with_identity(url, primary, base_cookie, args.timeout, verify_tls)
        s_res = fetch_url_with_identity(url, secondary, base_cookie, args.timeout, verify_tls) if secondary else None
        a_res = fetch_url_with_identity(url, None, "", args.timeout, verify_tls)
        p_norm = canonicalize_body(p_res["body"])
        s_norm = canonicalize_body(s_res["body"]) if s_res else ""
        a_norm = canonicalize_body(a_res["body"])
        p_ok = not response_is_denied(p_res["status"], p_res["body"])
        s_ok = bool(s_res and not response_is_denied(s_res["status"], s_res["body"]))
        a_ok = not response_is_denied(a_res["status"], a_res["body"])
        sim_sp = token_jaccard(s_norm, p_norm) if s_res else 0.0
        sim_ap = token_jaccard(a_norm, p_norm)
        ownership_proof = bool(
            s_res
            and (
                body_contains_owner_marker(s_res["body"], primary)
                or body_contains_owner_marker(p_res["body"], primary)
            )
        )
        ownership_label = "proven" if ownership_proof else ("unverified" if s_res else "not_applicable")
        check = {
            "url": url,
            "primary": {
                "status": p_res["status"],
                "length": p_res["length"],
                "denied": not p_ok,
                "body_hash": body_hash(p_norm),
                "snippet": clean_body_snippet(p_res["body"], 220),
            },
            "secondary": (
                {
                    "status": s_res["status"],
                    "length": s_res["length"],
                    "denied": not s_ok,
                    "body_hash": body_hash(s_norm),
                    "snippet": clean_body_snippet(s_res["body"], 220),
                    "similarity_to_primary": round(sim_sp, 3),
                }
                if s_res
                else None
            ),
            "anonymous": {
                "status": a_res["status"],
                "length": a_res["length"],
                "denied": not a_ok,
                "body_hash": body_hash(a_norm),
                "similarity_to_primary": round(sim_ap, 3),
            },
            "ownership_proof": ownership_proof,
            "ownership_label": ownership_label,
        }
        fixed_url_checks.append(check)
        path = urlparse(url).path or "/"
        if p_ok and s_ok and s_res and sim_sp >= 0.9 and (not a_ok or sim_ap < 0.5):
            if ownership_proof:
                title = f"BOLA/IDOR: secondary reads primary-owned resource {path}"
                severity = "critical"
                confidence = 0.97
                ownership_evidence = (
                    "Ownership proven: the resource body contains a primary identity marker "
                    "(username/JWT-derived owner id) confirming primary ownership."
                )
            else:
                title = f"Cross-user object access on {path} (ownership unverified)"
                severity = "high"
                confidence = 0.84
                ownership_evidence = (
                    "Ownership not proven: no primary identity marker was found in the responses; "
                    "this is reported as cross-user access, not as a primary-owned object."
                )
            deterministic_findings.append(
                {
                    "title": title,
                    "severity": severity,
                    "confidence": confidence,
                    "category": "bola",
                    "payload": url,
                    "identity": "secondary",
                    "evidence": (
                        f"Primary HTTP {p_res['status']} and secondary HTTP {s_res['status']} received matching "
                        f"content (similarity {sim_sp:.2f}) at {url}; anonymous received HTTP {a_res['status']} "
                        f"(similarity {sim_ap:.2f}). {ownership_evidence} "
                        f"Secondary response: {clean_body_snippet(s_res['body'], 220)!r}"
                    ),
                    "recommendation": "Enforce object ownership checks on every request using the authenticated identity, not just authentication.",
                    "owasp_refs": ["WSTG-v42-ATHZ-04", "API1:2023", "OWASP-Top10-2025-A01", "CWE-639"],
                    "deterministic": True,
                    "ownership_proof": ownership_proof,
                    "ownership_label": ownership_label,
                }
            )
        if p_ok and a_ok and sim_ap >= 0.9:
            deterministic_findings.append(
                {
                    "title": f"Broken access control: unauthenticated access to {path}",
                    "severity": "high",
                    "confidence": 0.95,
                    "category": "broken-access-control",
                    "payload": url,
                    "identity": "anonymous",
                    "evidence": f"Anonymous request returned HTTP {a_res['status']} with content matching the authenticated response (similarity {sim_ap:.2f}).",
                    "recommendation": "Require authentication and authorization before returning this resource.",
                    "owasp_refs": ["API1:2023", "API2:2023", "OWASP-Top10-2025-A01", "CWE-306"],
                    "deterministic": True,
                }
            )

    authz_context = dict(base_context)
    authz_context["identities"] = pub_ids
    authz_context["authorization_testing"] = True
    user_prompt = str(getattr(args, "goal", None) or getattr(args, "user_prompt", None) or "").strip()[:600]
    if user_prompt:
        authz_context["user_instruction"] = user_prompt
        effective_prompt_extra = (
            effective_prompt_extra
            + f" USER INSTRUCTION (follow it; if it says avoid/do not test something, comply): {user_prompt}"
        ).strip()
    if fixed_url_checks:
        authz_context["fixed_url_checks"] = fixed_url_checks[:10]
    if deterministic_findings:
        authz_context["deterministic_signals"] = [
            {
                "title": f["title"],
                "severity": f["severity"],
                "category": f["category"],
                "payload": f["payload"],
                "ownership_proof": bool(f.get("ownership_proof")),
                "evidence": f["evidence"][:260],
            }
            for f in deterministic_findings
        ]
    focus = (
        "authorization differential testing: IDOR/BOLA object IDs, user/account/order IDs, "
        "role/admin values, privilege escalation, forced browsing, access-control bypasses, "
        "JWT/role/header/parameter tricks. Include small numeric IDs (1..5) and plausible "
        "object identifiers so cross-identity access can be compared."
    )
    fw_sel = getattr(args, "_framework_selection", None) or {}
    if fw_sel and selection_active(fw_sel):
        authz_focus = build_focus_for_authz(fw_sel)
        if authz_focus:
            focus += " FRAMEWORK FOCUS: " + authz_focus
    try:
        model_payloads, _ = brain.generate_payloads(
            authz_context,
            count=args.authz_count,
            focus=focus,
            avoid=[],
            extra_rules=effective_prompt_extra,
        )
    except BrainError as exc:
        print(f"[!] Brain error generating authz payloads: {sanitize_error_message(exc)}", file=sys.stderr)
        errors.append(f"authz payload generation: {exc}")
        return {"error": str(exc), "fixed_url_checks": fixed_url_checks}

    authz_payloads: List[Dict[str, str]] = []
    for seed in ("1", "2", "3", "4", "5"):
        authz_payloads.append(
            {
                "payload": seed,
                "category": "authz-id-seed",
                "technique": "numeric object id enumeration seed",
                "rationale": "Compare same object id across identities",
            }
        )
    authz_payloads.extend(model_payloads)
    dedup: Dict[str, Dict[str, str]] = {}
    for p in authz_payloads:
        dedup.setdefault(p["payload"], p)
    authz_payloads = list(dedup.values())[: max(args.authz_count, 5) + 5]
    all_metas.extend(authz_payloads)

    identity_runs: List[Tuple[str, Optional[Identity], str]] = [("primary", primary, base_cookie)]
    if secondary is not None:
        identity_runs.append(("secondary", secondary, base_cookie))
    if primary.authenticated or secondary is not None:
        identity_runs.append(("anonymous", None, ""))

    print(
        f"[*] Authorization phase: testing {len(authz_payloads)} payloads across "
        f"{', '.join(name for name, _, _ in identity_runs)}",
        file=sys.stderr,
    )
    results_by_identity: Dict[str, Dict[str, Any]] = {}
    baselines: Dict[str, Dict[str, Any]] = {}
    baselines_full: Dict[str, Dict[str, Any]] = {}
    for name, ident, cookie_base in identity_runs:
        baseline = probe_baseline(tmpl, ident, cookie_base, args.timeout, verify_tls)
        baselines[name] = baseline_public(baseline)
        baselines_full[name] = baseline
        label = f"authz_{name}"
        raw, ffuf_seconds = run_ffuf_once(
            args, tmpl, ident, cookie_base, args.output, label, authz_payloads
        )
        timings["ffuf"] += ffuf_seconds
        t_enrich = time.monotonic()
        enriched = enrich_ffuf_results(args, tmpl, ident, cookie_base, baseline, raw)
        timings["enrich"] += time.monotonic() - t_enrich
        by_payload = {h["payload"]: h for h in enriched}
        results_by_identity[name] = by_payload
        with open(os.path.join(dirs["hits"], f"hits_{label}.json"), "w", encoding="utf-8") as fh:
            json.dump(enriched, fh, ensure_ascii=False, indent=2)
        observed = getattr(args, "_observed_hits", None)
        if not isinstance(observed, list):
            observed = []
            setattr(args, "_observed_hits", observed)
        observed.extend(collect_observed_hits(enriched, source=label))

    comparisons: List[Dict[str, Any]] = []
    for p in authz_payloads:
        payload = p["payload"]
        responses: Dict[str, Any] = {}
        any_entry = False
        normalized: Dict[str, str] = {}
        for name, _, _ in identity_runs:
            h = results_by_identity[name].get(payload)
            if h is None:
                responses[name] = None
                continue
            any_entry = True
            body_text = h.get("body_snippet", "")
            normalized[name] = canonicalize_body(body_text, [payload])
            responses[name] = {
                "status": h["status"],
                "length": h["length"],
                "signals": h["signals"],
                "body_snippet": body_text[:240],
                "body_hash": body_hash(normalized[name]),
                "baseline_status": h["baseline_status"],
                "baseline_length": h["baseline_length"],
                "denied": response_is_denied(h["status"], body_text),
            }
        if not any_entry:
            continue
        # Deterministic cross-identity signal for confirmed owner-data exposure.
        if "secondary" in responses and responses["secondary"] is not None and "primary" in responses and responses["primary"] is not None:
            sec = responses["secondary"]
            pri = responses["primary"]
            sim = token_jaccard(normalized.get("secondary", ""), normalized.get("primary", ""))
            anon_resp = responses.get("anonymous")
            anon_ok = bool(anon_resp and not anon_resp.get("denied"))
            owner_marker = body_contains_owner_marker(sec.get("body_snippet", ""), primary)
            if (
                not pri.get("denied")
                and not sec.get("denied")
                and sim >= 0.9
                and not anon_ok
                and owner_marker
            ):
                deterministic_findings.append(
                    {
                        "title": f"BOLA/IDOR: secondary reads primary-owned resource for payload {payload}",
                        "severity": "critical",
                        "confidence": 0.93,
                        "category": "bola",
                        "payload": payload,
                        "identity": "secondary",
                        "evidence": (
                            f"Secondary received the same resource as primary (similarity {sim:.2f}) for payload {payload}; "
                            f"response includes primary-owned data marker: {sec.get('body_snippet', '')[:180]!r}"
                        ),
                        "recommendation": "Enforce object-level ownership checks server-side for each authenticated identity.",
                        "owasp_refs": ["WSTG-v42-ATHZ-04", "API1:2023", "OWASP-Top10-2025-A01", "CWE-639"],
                        "deterministic": True,
                        "ownership_proof": True,
                        "ownership_label": "proven",
                    }
                )
            elif (
                not pri.get("denied")
                and not sec.get("denied")
                and sim >= 0.95
                and not anon_ok
                and not owner_marker
            ):
                # Keep as a lead for the model, not a standalone finding (avoid shared-endpoint FPs).
                pass
        comparisons.append(
            {
                "payload": payload,
                "category": p.get("category", ""),
                "technique": p.get("technique", ""),
                "responses": responses,
            }
        )

    def comp_score(c: Dict[str, Any]) -> float:
        statuses = {k: v["status"] for k, v in c["responses"].items() if isinstance(v, dict)}
        score = 0.0
        if len(set(statuses.values())) > 1:
            score += 20
        if "primary" in statuses and "secondary" in statuses and statuses["primary"] != statuses["secondary"]:
            score += 10
        anon = statuses.get("anonymous")
        if anon and 200 <= anon < 400:
            score += 10
        for v in c["responses"].values():
            if isinstance(v, dict) and v.get("signals"):
                score += 5
        return score

    if len(comparisons) > 30:
        prioritized = sorted(comparisons, key=comp_score, reverse=True)[:30]
        keep = {id(c) for c in prioritized}
        comparisons = [c for c in comparisons if id(c) in keep]

    child_ctx = dict(authz_context)
    child_ctx["baselines_by_identity"] = baselines
    try:
        analysis, _ = brain.analyze_authz(
            child_ctx,
            pub_ids,
            comparisons,
            next_count=args.authz_count,
            avoid=list(seen),
        )
    except BrainError as exc:
        print(f"[!] Brain authz analysis error: {sanitize_error_message(exc)}", file=sys.stderr)
        errors.append(f"authz analysis: {exc}")
        analysis = {"summary": "", "findings": [], "next_payloads": []}
    # Post-process model access-control findings: never keep unsupported ownership claims.
    raw_model_findings = analysis.get("findings") if isinstance(analysis.get("findings"), list) else []
    analysis["findings"] = [
        sanitize_ownership_claims(f) if isinstance(f, dict) else f for f in raw_model_findings
    ]

    # 2) Execute bounded authz follow-up payloads from the single model analysis.
    next_payloads_raw = [
        p for p in (analysis.get("next_payloads") or []) if isinstance(p, dict) and p.get("payload")
    ]
    followup_limit = 5
    already_payloads = {p["payload"] for p in authz_payloads}
    followup_selected: List[Dict[str, Any]] = []
    for p in next_payloads_raw:
        if p["payload"] in already_payloads:
            continue
        already_payloads.add(p["payload"])
        followup_selected.append(p)
        if len(followup_selected) >= followup_limit:
            break
    followup_enabled = not bool(getattr(args, "no_authz_followup", False))
    followup_info: Dict[str, Any] = {
        "enabled": followup_enabled,
        "available": len(next_payloads_raw),
        "limit": followup_limit,
        "planned": len(followup_selected),
        "executed": 0,
        "payloads": [p["payload"] for p in followup_selected],
        "status": (
            "disabled"
            if (followup_selected and not followup_enabled)
            else ("no_payloads" if not followup_selected else "pending")
        ),
    }
    followup_comparisons: List[Dict[str, Any]] = []
    followup_det_findings: List[Dict[str, Any]] = []
    if followup_selected and followup_enabled:
        all_metas.extend(followup_selected)
        print(
            f"[*] Authorization follow-up: executing {len(followup_selected)} payload(s) across "
            f"{', '.join(name for name, _, _ in identity_runs)}",
            file=sys.stderr,
        )
        fu_results: Dict[str, Dict[str, Any]] = {}
        for name, ident, cookie_base in identity_runs:
            baseline = baselines_full.get(name)
            if baseline is None:
                baseline = probe_baseline(tmpl, ident, cookie_base, args.timeout, verify_tls)
                baselines_full[name] = baseline
            label = f"authz_followup_{name}"
            try:
                raw, ffuf_seconds = run_ffuf_once(
                    args, tmpl, ident, cookie_base, args.output, label, followup_selected
                )
            except Exception as exc:
                errors.append(f"authz follow-up ffuf ({name}): {exc}")
                continue
            timings["ffuf"] += ffuf_seconds
            t_enrich = time.monotonic()
            enriched = enrich_ffuf_results(args, tmpl, ident, cookie_base, baseline, raw)
            timings["enrich"] += time.monotonic() - t_enrich
            fu_results[name] = {h["payload"]: h for h in enriched}
            with open(os.path.join(dirs["hits"], f"hits_{label}.json"), "w", encoding="utf-8") as fh:
                json.dump(enriched, fh, ensure_ascii=False, indent=2)
            observed = getattr(args, "_observed_hits", None)
            if not isinstance(observed, list):
                observed = []
                setattr(args, "_observed_hits", observed)
            observed.extend(collect_observed_hits(enriched, source=label))
        if fu_results:
            followup_info["executed"] = len(followup_selected)
            followup_info["status"] = "executed"
            followup_info["identity_runs_completed"] = len(fu_results)
            for p in followup_selected:
                payload = p["payload"]
                responses: Dict[str, Any] = {}
                normalized: Dict[str, str] = {}
                any_entry = False
                for name, _, _ in identity_runs:
                    h = (fu_results.get(name) or {}).get(payload)
                    if h is None:
                        responses[name] = None
                        continue
                    any_entry = True
                    body_text = h.get("body_snippet", "")
                    normalized[name] = canonicalize_body(body_text, [payload])
                    responses[name] = {
                        "status": h["status"],
                        "length": h["length"],
                        "signals": h["signals"],
                        "body_snippet": body_text[:240],
                        "body_hash": body_hash(normalized[name]),
                        "baseline_status": h["baseline_status"],
                        "baseline_length": h["baseline_length"],
                        "denied": response_is_denied(h["status"], body_text),
                    }
                if not any_entry:
                    continue
                if responses.get("secondary") is not None and responses.get("primary") is not None:
                    sec = responses["secondary"]
                    pri = responses["primary"]
                    sim = token_jaccard(
                        normalized.get("secondary", ""), normalized.get("primary", "")
                    )
                    anon_resp = responses.get("anonymous")
                    anon_ok = bool(anon_resp and not anon_resp.get("denied"))
                    owner_marker = body_contains_owner_marker(sec.get("body_snippet", ""), primary)
                    if (
                        not pri.get("denied")
                        and not sec.get("denied")
                        and sim >= 0.9
                        and not anon_ok
                        and owner_marker
                    ):
                        finding = {
                            "title": f"BOLA/IDOR: secondary reads primary-owned resource for follow-up payload {payload}",
                            "severity": "critical",
                            "confidence": 0.94,
                            "category": "bola",
                            "payload": payload,
                            "identity": "secondary",
                            "evidence": (
                                f"Follow-up authz confirmation: secondary received the same resource as primary "
                                f"(similarity {sim:.2f}) for payload {payload}; response includes primary-owned data "
                                f"marker: {sec.get('body_snippet', '')[:180]!r}"
                            ),
                            "recommendation": "Enforce object-level ownership checks server-side for each authenticated identity.",
                            "owasp_refs": ["WSTG-v42-ATHZ-04", "API1:2023", "OWASP-Top10-2025-A01", "CWE-639"],
                            "deterministic": True,
                            "ownership_proof": True,
                            "ownership_label": "proven",
                            "followup": True,
                        }
                        deterministic_findings.append(finding)
                        followup_det_findings.append(finding)
                followup_comparisons.append(
                    {
                        "payload": payload,
                        "category": p.get("category", ""),
                        "technique": p.get("technique", ""),
                        "responses": responses,
                        "followup": True,
                    }
                )
        else:
            followup_info["status"] = "failed"
    elif followup_selected and not followup_enabled:
        print(
            f"[*] Authorization follow-up disabled (--no-authz-followup): "
            f"{len(followup_selected)} planned payload(s) not executed.",
            file=sys.stderr,
        )

    authz_results = {
        "payloads": authz_payloads,
        "baselines": baselines,
        "comparisons": comparisons,
        "fixed_url_checks": fixed_url_checks,
        "deterministic_findings": deterministic_findings,
        "followup": followup_info,
        "followup_comparisons": followup_comparisons,
        "deterministic_signals_count": len(deterministic_findings),
        "followup_deterministic_signals_count": len(followup_det_findings),
    }
    with open(os.path.join(dirs["authz"], "authz_results.json"), "w", encoding="utf-8") as fh:
        json.dump(authz_results, fh, ensure_ascii=False, indent=2)
    identity_matrix = build_identity_matrix_document(
        pub_ids,
        comparisons,
        fixed_url_checks,
        followup_comparisons,
        followup_info,
        deterministic_findings,
        primary,
        secondary,
    )
    identity_matrix_path = os.path.join(dirs["authz"], "identity_matrix.json")
    with open(identity_matrix_path, "w", encoding="utf-8") as fh:
        json.dump(identity_matrix, fh, ensure_ascii=False, indent=2)
    try:
        os.chmod(identity_matrix_path, 0o600)
    except OSError:
        pass

    # Deduped deterministic evidence first, then confirmed model findings.
    confirmed_raw, lead_items = split_model_findings(analysis.get("findings") or [])
    findings_before = len(findings)
    findings[:] = merge_findings(findings, deterministic_findings)
    findings_after_det = len(findings)
    findings[:] = merge_findings(findings, confirmed_raw)
    leads = getattr(args, "_leads", None)
    if not isinstance(leads, list):
        leads = []
        setattr(args, "_leads", leads)
    leads_before = len(leads)
    leads[:] = merge_findings(leads, lead_items)
    det_added = findings_after_det - findings_before
    model_added = len(findings) - findings_after_det
    findings_added_total = len(findings) - findings_before
    leads_added = len(leads) - leads_before
    with open(os.path.join(dirs["authz"], "authz_analysis.json"), "w", encoding="utf-8") as fh:
        json.dump(analysis, fh, ensure_ascii=False, indent=2)
    print(
        f"[*] Authorization phase complete: {det_added} deterministic, "
        f"{model_added} model finding(s) (deduped total added: {findings_added_total}); "
        f"follow-up planned={followup_info['planned']} executed={followup_info['executed']}",
        file=sys.stderr,
    )
    return {
        "identities": pub_ids,
        "payload_count": len(authz_payloads),
        "comparisons_count": len(comparisons),
        "fixed_url_checks": fixed_url_checks,
        "deterministic_findings_count": det_added,
        "deterministic_signals_count": len(deterministic_findings),
        "summary": analysis.get("summary", ""),
        "findings_count": model_added,
        "findings_added_total": findings_added_total,
        "leads_count": leads_added,
        "next_payloads": analysis.get("next_payloads") or [],
        "followup": followup_info,
        "followup_comparisons_count": len(followup_comparisons),
        "identity_matrix": "authz/identity_matrix.json",
        "artifacts": [
            "authz/authz_results.json",
            "authz/authz_analysis.json",
            "authz/identity_matrix.json",
        ],
    }


def write_markdown_report(path: str, report: Dict[str, Any]) -> None:
    lines: List[str] = []
    findings = report.get("findings") or []
    tel = report.get("telemetry") or {}
    cov = report.get("coverage") or {}
    chain = report.get("chaining") or {}
    ctx = report.get("context_budget") or {}
    lines.append("# Zipia Smart Fuzzing Report")
    lines.append("")
    lines.append("> Authorized testing only. Use only against systems you are explicitly permitted to test.")
    lines.append("")
    lines.append("## Overview")
    lines.append("")
    lines.append(f"- **Target**: `{report['method']} {report['target']}`")
    if report.get("user_prompt"):
        lines.append(f"- **Goal (--goal)**: {str(report.get('goal') or report.get('user_prompt'))[:500]}")
    lines.append(f"- **Brain**: {report['model_display']} (`{report['model']}` via OpenCode Go)")
    lines.append(f"- **Completed (UTC)**: {report.get('finished_utc', '')}")
    lines.append(f"- **Fuzz locations**: {', '.join(report.get('fuzz_locations') or [])}")
    lines.append(f"- **Findings**: {len(findings)}")
    leads_list = report.get("leads") or []
    observed_list = report.get("observed_hits") or []
    report_counts = report.get("counts") or {}
    if leads_list:
        lines.append(f"- **Unconfirmed leads**: {report_counts.get('leads', len(leads_list))}")
    if observed_list:
        lines.append(
            f"- **Observed signals (not promoted)**: "
            f"{report_counts.get('observed', len(observed_list))}"
        )
    if tel:
        lines.append(
            f"- **Speed**: {tel.get('elapsed_seconds')}s total, {tel.get('payloads_per_second')} payloads/s, "
            f"{tel.get('total_payloads_tested')} payloads tested"
        )
        lines.append(
            f"- **Token usage**: {tel.get('total_tokens')} tokens across {tel.get('brain_calls')} calls "
            f"(in={tel.get('input_tokens')}, out={tel.get('output_tokens')}, reasoning={tel.get('reasoning_tokens')}); "
            f"tokens/finding={tel.get('tokens_per_finding')}"
        )
    lines.append("")
    if findings:
        lines.append("### Executive Summary")
        lines.append("")
        counts: Dict[str, int] = {}
        for f in findings:
            counts[f.get("severity", "info")] = counts.get(f.get("severity", "info"), 0) + 1
        lines.append(
            "Severity mix: "
            + ", ".join(f"{k}={counts.get(k, 0)}" for k in ("critical", "high", "medium", "low", "info"))
        )
        lines.append("")
        for f in findings[:5]:
            mark = " (deterministic)" if f.get("deterministic") else ""
            lines.append(f"- **[{f['severity'].upper()}]** {f['title']}{mark}")
        lines.append("")

    lines.append("## Authentication & Scope")
    lines.append("")
    for label in ("primary", "secondary"):
        ident = report["authentication"].get(label)
        if not ident:
            continue
        lines.append(
            f"- **{label}**: user=`{ident.get('username')}` mode={ident.get('auth_mode')} "
            f"fp={ident.get('credential_fingerprint') or '-'} authenticated={ident.get('authenticated')} "
            f"verified={ident.get('verified')} cookie_names={ident.get('cookie_names')} "
            f"header_names={ident.get('header_names')}"
        )
    lines.append("- **anonymous**: compared for access-control checks")
    lines.append("")

    lines.append("## Telemetry")
    lines.append("")
    if tel:
        lines.append("| Metric | Value |")
        lines.append("| --- | --- |")
        lines.append(f"| Wall time | {tel.get('elapsed_seconds')} s |")
        lines.append(f"| Brain time | {tel.get('brain_seconds')} s |")
        lines.append(f"| ffuf time | {tel.get('ffuf_seconds')} s |")
        lines.append(f"| Enrichment time | {tel.get('enrich_seconds')} s |")
        lines.append(f"| Payloads tested | {tel.get('total_payloads_tested')} |")
        lines.append(f"| Throughput | {tel.get('payloads_per_second')} payloads/s |")
        lines.append(f"| Brain calls | {tel.get('brain_calls')} |")
        lines.append(f"| Tokens (total / in / out / reasoning) | {tel.get('total_tokens')} / {tel.get('input_tokens')} / {tel.get('output_tokens')} / {tel.get('reasoning_tokens')} |")
        lines.append(f"| Tokens per finding | {tel.get('tokens_per_finding')} |")
        lines.append(f"| Input provider | {tel.get('input_provider')} |")
        lines.append("")
    if ctx:
        lines.append(
            f"- **Context budget**: max prompt {ctx.get('max_prompt_chars')} chars; "
            f"observed max {ctx.get('observed_max_prompt_chars')} chars; overflow guard={ctx.get('overflow_guard')}"
        )
        lines.append("")

    wl = report.get("wordlists") or {}
    if wl and (wl.get("loaded") or wl.get("seclists") or wl.get("custom")):
        lines.append("## Wordlists (SecLists + custom)")
        lines.append("")
        sl = wl.get("seclists") or {}
        cu = wl.get("custom") or {}
        lines.append(f"- **Loaded payloads**: {wl.get('loaded', 0)}")
        lines.append(
            f"- **SecLists**: added={sl.get('added', 0)} dir=`{sl.get('dir')}` "
            f"categories={', '.join(sl.get('categories') or []) or 'n/a'}"
        )
        if sl.get("files"):
            lines.append(f"- **SecLists files**: {', '.join(sl.get('files') or [])}")
        if cu.get("sources"):
            lines.append(
                "- **Custom wordlists**: "
                + ", ".join(f"{os.path.basename(str(x.get('path')))} (+{x.get('added')})" for x in cu.get("sources") or [])
            )
        if wl.get("scheduled_by_round"):
            lines.append(f"- **Scheduled by round**: {wl.get('scheduled_by_round')}")
        for w in wl.get("warnings") or []:
            lines.append(f"- Warning: {w}")
        lines.append("")

    lines.append("## Coverage & Chaining")
    lines.append("")
    if cov:
        lines.append(
            f"- **Payload categories tested ({cov.get('categories_count', 0)})**: "
            + (", ".join(cov.get("categories_tested") or []) or "n/a")
        )
        lines.append(f"- **Unique techniques**: {cov.get('techniques_count', 0)}")
        caps = cov.get("capabilities") or {}
        if caps:
            lines.append("- **Capabilities exercised**: " + ", ".join(f"{k}={v}" for k, v in caps.items()))
    if chain:
        lines.append(f"- **Stages completed**: {' → '.join(chain.get('stages_completed') or [])}")
        lines.append(
            f"- **Adaptive chaining**: {chain.get('adaptive_rounds_linked', 0)} linked follow-up round(s) "
            f"across {chain.get('rounds_executed', 0)} round(s)"
        )
    cl = report.get("coverage_ledger") or {}
    if cl:
        cls = cl.get("summary") or {}
        ep_cov = (cls.get("coverage_pct") or {}).get("endpoints", 0)
        p_cov = (cls.get("coverage_pct") or {}).get("parameters", 0)
        lines.append(
            f"- **Coverage ledger**: endpoints {((cls.get('endpoints') or {}).get('executed', 0))}/"
            f"{((cls.get('endpoints') or {}).get('total', 0))} ({ep_cov}), parameters "
            f"{((cls.get('parameters') or {}).get('tested', 0))}/{(cls.get('parameters') or {}).get('total', 0)} "
            f"({p_cov}), open gaps={cls.get('gap_count', 0)}"
        )
    v7 = report.get("v7") or {}
    if (v7.get("flags") or {}).get("master") or any(((v7.get("flags") or {}).get("features") or {}).values()):
        feats = [k for k, v in ((v7.get("flags") or {}).get("features") or {}).items() if v]
        lines.append(f"- **v7 upgrades enabled**: {', '.join(feats) or 'none'}")
    if v7.get("confidence_levels"):
        clv = v7.get("confidence_levels") or {}
        lines.append(
            f"- **Confidence levels**: confirmed={clv.get('confirmed', 0)}, "
            f"likely={clv.get('likely', 0)}, lead={clv.get('lead', 0)}"
        )
    if v7.get("precision"):
        prec = v7.get("precision") or {}
        lines.append(
            f"- **Historical precision**: {prec.get('precision', 0.0)} "
            f"(confirmed={prec.get('confirmed', 0)}, false_positive={prec.get('false_positive', 0)})"
        )
    if (v7.get("state_layer") or {}).get("state_dir"):
        sl = v7.get("state_layer") or {}
        lines.append(
            f"- **Persistent state**: `{sl.get('state_dir')}` "
            f"(recovered_tasks={sl.get('recovered_tasks', 0)})"
        )
    lines.append("")

    nov = report.get("novelty") or {}
    mut = report.get("mutation_loop") or {}
    reas = report.get("reasoning") or {}
    ora = report.get("oracles") or {}
    sg = report.get("state_graph") or {}
    if nov or mut or ora or sg:
        lines.append("## Deep Discovery (Novelty · Feedback · State · Oracles)")
        lines.append("")
        if nov:
            lines.append(
                f"- **Novelty**: mean={nov.get('mean_score', 'n/a')} "
                f"high-novelty ratio={nov.get('high_novelty_ratio', 'n/a')} "
                f"(budget={nov.get('exploration_budget')}, met={nov.get('budget_met')}); "
                f"known-corpus payloads={nov.get('in_known_corpus', 0)}/{nov.get('payloads_scored', 0)} "
                f"across corpus={nov.get('corpus_size', 0)}"
            )
            expl = nov.get("exploration") or []
            if expl:
                replaced = sum(int(str((e or {}).get("replaced") or 0)) for e in expl if isinstance(e, dict))
                lines.append(f"- **Exploration budget**: {len(expl)} scoring pass(es), {replaced} low-novelty swap(s)")
        if mut:
            lines.append(
                f"- **Feedback-guided mutation**: {mut.get('feedback_items_total', 0)} feedback item(s); "
                f"{mut.get('feedback_guided_rounds', 0)} linked feedback round(s); "
                f"{mut.get('deterministic_mutations_executed', 0)} deterministic mutation(s), "
                f"{mut.get('analysis_derived_payloads_executed', 0)} analysis-derived payload(s) executed"
            )
            lineage = (mut.get("lineage") or [])[:4]
            for item in lineage:
                lines.append(
                    f"  - round {item.get('from_round')}→{item.get('to_round')}: "
                    f"parent `{str(item.get('parent_payload') or '')[:70]}` → "
                    f"`{str(item.get('payload') or '')[:90]}` ({item.get('mutation')}: {str(item.get('mutation_reason') or '')[:80]})"
                )
        if reas:
            counts = reas.get("tier_counts") or {}
            lines.append(
                f"- **Two-tier reasoning**: mode={reas.get('mode')}; tier calls={counts or 'n/a'}; "
                f"deep escalations={len(reas.get('escalations') or [])}"
            )
            for ev in (reas.get("escalations") or [])[:3]:
                lines.append(
                    f"  - round {ev.get('round')}: {ev.get('reason')} (anomaly score {ev.get('anomaly_score')}, "
                    f"findings added {ev.get('findings_added')})"
                )
        if sg:
            s = sg.get("summary") or {}
            lines.append(
                f"- **Stateful session graph**: nodes={s.get('nodes', 0)} edges={s.get('edges', 0)} "
                f"resources={s.get('resources', 0)} sequences={s.get('sequences', 0)} "
                f"(executed={s.get('sequences_executed', 0)}); artifact `{sg.get('artifact', 'hits/state_graph.json')}`"
            )
        if ora:
            lines.append(
                f"- **Verification oracles**: status={ora.get('status')}; checks={ora.get('checks_count', 0)}; "
                f"confirmed={ora.get('confirmed_count', 0)}; by_type={ora.get('by_type') or {}}"
            )
            for chk in (ora.get("checks") or [])[:6]:
                lines.append(
                    f"  - {chk.get('type')}: confirmed={chk.get('confirmed')} "
                    f"payload=`{str(chk.get('payload') or '')[:70]}` - {str(chk.get('evidence') or '')[:160]}"
                )
        lines.append("")

    if report.get("framework_scan"):
        fw = report["framework_scan"]
        lines.append("## OWASP / API Security Deep Scan")
        lines.append("")
        lines.append(f"- **Modes**: {', '.join(fw.get('modes') or [])}")
        lines.append(f"- **Selected**: {fw.get('banner') or ''}")
        lines.append("")
        lines.append("| Category | Name | Status | Matched classes | Deterministic checks | Findings |")
        lines.append("| --- | --- | --- | --- | --- | ---: |")
        for cid, item in (fw.get("categories") or {}).items():
            checks = "; ".join(item.get("deterministic_checks") or []) or ("policy: " + item.get("policy_note", "") if item.get("policy_note") else "-")
            classes = ", ".join(item.get("matched_classes") or []) or "-"
            lines.append(
                f"| {cid} | {item.get('name', '')} | {item.get('status', '')} | {classes} | {checks} | {item.get('finding_count', 0)} |"
            )
        lines.append("")

    lines.append("## Fuzzing Rounds")
    lines.append("")
    if not report.get("rounds"):
        lines.append("No fuzzing rounds were executed.")
    for rd in report.get("rounds") or []:
        lines.append(
            f"### Round {rd['round']}\n\n"
            f"- Payloads tested: {rd['payloads_tested']}\n"
            f"- Responses: {rd['responses']} "
            f"(anomalous={rd.get('anomalous_responses', 'n/a')}, baseline-like={rd.get('baseline_like_responses', 'n/a')})\n"
            f"- Hits sent to brain: {rd.get('hits_sent_to_brain', 'n/a')}\n"
            f"- Canary signals: {len(rd.get('signals') or [])}\n"
            f"- Timing: ffuf={rd.get('ffuf_seconds', 'n/a')}s, enrich={rd.get('enrich_seconds', 'n/a')}s, brain={rd.get('brain_seconds', 'n/a')}s"
        )
        if rd.get("derived_from_analysis_round"):
            lines.append(f"- Chained from analysis of round {rd['derived_from_analysis_round']}")
        if rd.get("summary"):
            lines.append(f"- Summary: {rd['summary'][:700]}")
        lines.append("")
    if report.get("authz"):
        lines.append("## Authorization Differential Testing")
        lines.append("")
        az = report["authz"]
        if az.get("skipped"):
            lines.append(f"Skipped: {az.get('reason')}")
        elif az.get("error"):
            lines.append(f"Error: {az.get('error')}")
        else:
            lines.append(
                f"- Tested {az.get('payload_count')} payloads across identities; "
                f"{az.get('comparisons_count')} comparisons analyzed; "
                f"{az.get('deterministic_findings_count', 0)} deterministic signal(s)."
            )
            if az.get("fixed_url_checks"):
                lines.append(f"- Fixed-URL cross-identity checks: {len(az['fixed_url_checks'])}")
            fu = az.get("followup") or {}
            if fu:
                lines.append(
                    f"- Authz follow-up payloads: planned={fu.get('planned', 0)} "
                    f"executed={fu.get('executed', 0)} status={fu.get('status', 'n/a')} "
                    f"(disabled={not fu.get('enabled', True)})"
                )
            if az.get("identity_matrix"):
                lines.append(f"- Identity evidence matrix: `{az['identity_matrix']}`")
            if az.get("summary"):
                lines.append(f"- Summary: {az['summary'][:800]}")
        lines.append("")

    oast = report.get("ssrf_oast")
    if oast:
        lines.append("## SSRF OAST (interactsh-client)")
        lines.append("")
        oast_status = str(oast.get("status") or "unknown")
        lines.append(f"- **Status**: `{oast_status}`")
        lines.append(f"- **Binary**: `{oast.get('binary', 'interactsh-client')}`")
        if oast.get("servers"):
            lines.append(f"- **Servers**: {', '.join(oast.get('servers') or [])}")
        if oast.get("error"):
            lines.append(f"- **Note**: {oast.get('error')}")
        if oast_status == "unavailable":
            lines.append("- SSRF OAST testing unavailable: interactsh-client was not available; no SSRF claim was made.")
        elif oast_status == "failed":
            lines.append("- SSRF OAST phase failed before completing; no SSRF claim was made.")
        elif oast_status == "skipped":
            lines.append("- SSRF OAST phase was skipped (dry-run or target baseline unreachable).")
        lines.append("")
        lines.append("| Metric | Value |")
        lines.append("| --- | --- |")
        lines.append(f"| Status | {oast_status} |")
        lines.append(f"| Probes sent | {int(oast.get('probes_count') or 0)} |")
        lines.append(f"| Callbacks matched | {int(oast.get('callbacks_count') or 0)} |")
        lines.append(f"| Callback timeout | {oast.get('timeout')} s |")
        lines.append(f"| Poll interval | {oast.get('poll_interval')} s |")
        lines.append(f"| ffuf probe time | {oast.get('ffuf_seconds', 0)} s |")
        lines.append("")
        oast_probes = oast.get("probes") or []
        if oast_probes:
            lines.append("### OAST Probes")
            lines.append("")
            lines.append("| Nonce | Payload | Host |")
            lines.append("| --- | --- | --- |")
            for p in oast_probes:
                lines.append(f"| `{p.get('nonce', '')}` | `{p.get('payload', '')}` | `{p.get('host', '')}` |")
            lines.append("")
        oast_cbs = oast.get("interactions") or []
        if oast_cbs:
            lines.append("### OAST Callback Evidence")
            lines.append("")
            for cb in oast_cbs:
                proto = str(cb.get("protocol") or "unknown").upper()
                lines.append(
                    f"- **{proto}** nonce=`{cb.get('nonce', '')}` unique_id=`{cb.get('unique_id', '')}` "
                    f"full_id=`{cb.get('full_id', '')}` remote_address=`{cb.get('remote_address', '')}` "
                    f"timestamp=`{cb.get('timestamp', '')}`"
                )
                lines.append(f"  - probe payload: `{cb.get('probe_payload', '')}`")
                lines.append(f"  - raw: `{str(cb.get('raw_snippet') or '')[:300]}`")
            lines.append("")
        elif oast_status == "no_callbacks":
            lines.append("No OAST callbacks matched the probe nonces within timeout (SSRF not confirmed).")
            lines.append("")

    lines.append("## Findings")
    lines.append("")
    if not findings:
        lines.append("No findings were identified.")
    for i, f in enumerate(findings, 1):
        det = " · deterministic" if f.get("deterministic") else ""
        lines.append(f"### {i}. [{f['severity'].upper()}] {f['title']}")
        lines.append("")
        lines.append(f"- **Category**: {f['category']}{det}")
        lines.append(f"- **Confidence**: {f['confidence']:.2f}")
        if f.get("confidence_level"):
            lines.append(f"- **Confidence level**: {f.get('confidence_level')}")
        if f.get("promotion_tier"):
            lines.append(f"- **Promotion tier**: {f.get('promotion_tier')}")
        if f.get("root_cause_key"):
            lines.append(f"- **Root cause key**: `{f.get('root_cause_key')}`")
        affected = f.get("affected_endpoints") or []
        if affected:
            lines.append(
                f"- **Affected endpoints ({len(affected)})**: "
                + ", ".join(f"`{str(ep)[:160]}`" for ep in affected[:10])
            )
        if f.get("reproduction_count"):
            lines.append(f"- **Reproduction history**: {f.get('reproduction_count')} record(s)")
        if f.get("identity"):
            lines.append(f"- **Identity**: {f['identity']}")
        lines.append(f"- **OWASP/CWE refs**: {', '.join(f.get('owasp_refs') or [])}")
        lines.append(f"- **Payload**: `{f['payload']}`")
        lines.append(f"- **Evidence**: {redact_sensitive_text(f['evidence'])}")
        occs = f.get("occurrences") or []
        if len(occs) > 1:
            lines.append(f"- **Occurrences ({len(occs)})**:")
            for occ in occs[:8]:
                lines.append(
                    f"  - payload `{str(occ.get('payload') or '')[:140]}` | "
                    f"identity={occ.get('identity') or '-'} | conf={occ.get('confidence', '')} | "
                    f"{(str(occ.get('evidence') or '')[:160])}"
                )
        lines.append(f"- **Recommendation**: {f['recommendation']}")
        lines.append("")

    if leads_list:
        lines.append("## Unconfirmed Leads")
        lines.append("")
        lines.append("Signals that were not promoted to confirmed findings (not counted in finding totals).")
        lines.append("")
        for i, lead in enumerate(leads_list, 1):
            lines.append(
                f"### Lead {i}. [{str(lead.get('severity', 'info')).upper()}] {lead.get('title', '')}"
            )
            lines.append("")
            lines.append(f"- **Category**: {lead.get('category', '')}")
            lines.append(f"- **Confidence**: {float(lead.get('confidence', 0.0)):.2f}")
            if lead.get("lead_reason"):
                lines.append(f"- **Why unconfirmed**: {lead.get('lead_reason')}")
            if lead.get("payload"):
                lines.append(f"- **Payload**: `{lead.get('payload', '')}`")
            if lead.get("evidence"):
                lines.append(f"- **Evidence**: {lead.get('evidence', '')}")
            lines.append("")

    if observed_list:
        lines.append("## Observed Signals (not promoted)")
        lines.append("")
        for h in observed_list[:10]:
            sig = ", ".join(h.get("signals") or []) or (
                f"status={h.get('status')} baseline={h.get('baseline_status')} "
                f"delta={h.get('delta_length')}B"
            )
            snippet = str(redact_sensitive_text(str(h.get("body_snippet") or ""))).replace("\n", " ")[:160]
            lines.append(
                f"- **HTTP {h.get('status')}** | {h.get('length')}B | source={h.get('source', '')} | "
                f"payload `{str(h.get('payload') or '')[:90]}` | signals: {sig} | `{snippet}`"
            )
        lines.append("")

    obs = report.get("observations") or []
    if obs:
        lines.append("## Passive Observations")
        lines.append("")
        for o in obs:
            lines.append(f"- {o}")
        lines.append("")

    if report.get("warnings"):
        lines.append("## Warnings")
        lines.append("")
        for w in report["warnings"]:
            lines.append(f"- {sanitize_error_message(w)}")
        lines.append("")

    if report.get("errors"):
        lines.append("## Errors")
        lines.append("")
        for e in report["errors"]:
            lines.append(f"- {sanitize_error_message(e)}")
        lines.append("")

    lines.append("## Artifacts")
    lines.append("")
    art = report.get("artifacts") or {}
    lines.append(f"- Run directory: `{art.get('run_dir', report.get('target'))}`")
    lines.append("- Top level: `report.md`, `report.json`, `telemetry.json`")
    lines.append("- `auth/` - session state (sensitive, chmod 600) and public summary")
    lines.append("- `plans/` - per-round AI payload plans and fast input payload files")
    lines.append("- `raw/` - raw ffuf JSONL results, stderr logs, redacted ffuf command")
    lines.append("- `hits/` - enriched responses with noise normalization flags; `observations.json` ledger")
    lines.append("- `brain/` - model analyses and token usage")
    lines.append("- `authz/` - differential authorization comparisons, `identity_matrix.json` evidence matrix")
    if report.get("ssrf_oast"):
        lines.append("- `oast/` - interactsh probes, raw interactions, redacted client logs, `oast_results.json`")
    lines.append("- `oracles/` - verification oracle checks and results (`oracles_results.json`)")
    lines.append("- `hits/state_graph.json` - stateful endpoint/identity/resource/sequence graph and `feedback_round*.json`")
    lines.append("- `graph.html` + `graph.json` - live interactive exploration graph (updates while Zipia runs)")
    lines.append("- `findings/` - confirmed `findings.json` and unconfirmed `leads.json`")
    if (report.get("artifacts") or {}).get("coverage_ledger"):
        lines.append("- `coverage_ledger.json` - persistent v7 coverage ledger and coverage-gap intents")
    state_dir = (report.get("artifacts") or {}).get("state_dir")
    if state_dir:
        lines.append(
            f"- `{os.path.relpath(state_dir, report.get('artifacts', {}).get('run_dir') or state_dir)}/` - "
            "persistent v7 state (`testability.json`, `coverage_ledger.json`, `outcome_ledger.json`, "
            "`novelty_cache.json`, `task_state.json`)"
        )
    lines.append("")
    refs = report.get("references") or []
    if refs:
        lines.append("## Validation References")
        lines.append("")
        for r in refs:
            lines.append(f"- {r.get('name')} - {r.get('url')}")
        lines.append("")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


_REPORT_FORMAT_NAMES = ("md", "json", "html", "csv", "txt", "pdf")


def resolve_report_formats(value: Any) -> List[str]:
    """Parse --formats ('all' or comma-separated md,json,html,csv,txt,pdf)."""
    if value is None:
        return list(_REPORT_FORMAT_NAMES)
    raw = str(value).strip().lower()
    if not raw or raw == "all":
        return list(_REPORT_FORMAT_NAMES)
    picked = []
    for token in raw.replace(" ", ",").split(","):
        name = token.strip().lstrip(".")
        if name in ("markdown",):
            name = "md"
        if name == "htm":
            name = "html"
        if name in _REPORT_FORMAT_NAMES and name not in picked:
            picked.append(name)
    return picked or list(_REPORT_FORMAT_NAMES)


def _finding_rows(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Canonical findings, one row per confirmed vulnerability root cause."""
    rows: List[Dict[str, Any]] = []
    for idx, f in enumerate(report.get("findings") or [], 1):
        occ = f.get("occurrences") or []
        rows.append(
            {
                "index": idx,
                "title": redact_sensitive_text(str(f.get("title") or "")),
                "severity": str(f.get("severity") or "info"),
                "category": str(f.get("category") or ""),
                "confidence": float(f.get("confidence") or 0.0),
                "identity": str(f.get("identity") or ""),
                "payload": str(f.get("payload") or "")[:500],
                "evidence": redact_sensitive_text(str(f.get("evidence") or ""))[:1200],
                "recommendation": redact_sensitive_text(str(f.get("recommendation") or ""))[:600],
                "owasp_refs": ", ".join(f.get("owasp_refs") or []),
                "occurrences": len(occ) if occ else 1,
                "occurrence_details": occ,
                "deterministic": bool(f.get("deterministic", False)),
                "oracle": str(f.get("oracle") or ""),
            }
        )
    return rows


def build_csv_report(report: Dict[str, Any]) -> str:
    import csv
    import io

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "index",
            "title",
            "severity",
            "category",
            "confidence",
            "identity",
            "payload",
            "evidence",
            "recommendation",
            "owasp_refs",
            "occurrences",
            "deterministic",
            "oracle",
        ]
    )
    for row in _finding_rows(report):
        writer.writerow(
            [
                row["index"],
                row["title"],
                row["severity"],
                row["category"],
                f"{row['confidence']:.2f}",
                row["identity"],
                row["payload"],
                row["evidence"],
                row["recommendation"],
                row["owasp_refs"],
                row["occurrences"],
                "yes" if row["deterministic"] else "no",
                row["oracle"],
            ]
        )
    return buf.getvalue()


def build_txt_report(report: Dict[str, Any]) -> str:
    tel = report.get("telemetry") or {}
    rows = _finding_rows(report)
    lines: List[str] = []
    lines.append("Zipia Smart Fuzzing Report")
    lines.append("=" * 72)
    lines.append(f"Target      : {report.get('method', 'GET')} {report.get('target', '')}")
    lines.append(f"Completed   : {report.get('finished_utc', '')}")
    lines.append(f"Brain       : {report.get('model_display', '')} ({report.get('model', '')})")
    if report.get("user_prompt"):
        lines.append(f"AI goal     : {str(report.get('goal') or report.get('user_prompt'))[:500]}")
    lines.append(
        f"Summary     : {len(rows)} confirmed finding(s), {len(report.get('leads') or [])} lead(s), "
        f"{len(report.get('observed_hits') or [])} observed response(s), "
        f"{len(report.get('observations') or [])} passive observation(s)"
    )
    if tel:
        lines.append(
            f"Telemetry   : {tel.get('elapsed_seconds')}s, {tel.get('total_payloads_tested')} payloads, "
            f"{tel.get('total_tokens')} tokens across {tel.get('brain_calls')} brain call(s)"
        )
    lines.append("")
    lines.append("CONFIRMED FINDINGS (one section per vulnerability / root cause)")
    lines.append("-" * 72)
    if not rows:
        lines.append("No confirmed findings.")
    for row in rows:
        lines.append("")
        lines.append(
            f"[{row['index']}] [{row['severity'].upper()}] {row['title']} "
            f"({row['category']}, confidence={row['confidence']:.2f}, occurrences={row['occurrences']})"
        )
        if row["identity"]:
            lines.append(f"  Identity       : {row['identity']}")
        if row["owasp_refs"]:
            lines.append(f"  OWASP/CWE      : {row['owasp_refs']}")
        lines.append(f"  Payload        : {row['payload']}")
        lines.append(f"  Evidence       : {row['evidence']}")
        lines.append(f"  Recommendation : {row['recommendation']}")
        if row["occurrence_details"]:
            lines.append("  Occurrences    :")
            for occ in row["occurrence_details"][:8]:
                lines.append(
                    f"    - payload={str(occ.get('payload') or '')[:120]} "
                    f"identity={occ.get('identity') or '-'} evidence={str(occ.get('evidence') or '')[:160]}"
                )
    leads = report.get("leads") or []
    if leads:
        lines.append("")
        lines.append("UNCONFIRMED LEADS (not counted as findings)")
        lines.append("-" * 72)
        for i, lead in enumerate(leads, 1):
            lines.append(
                f"{i}. [{str(lead.get('severity', 'info')).upper()}] {lead.get('title', '')} "
                f"- {lead.get('lead_reason', '')}"
            )
    passive_obs = report.get("observations") or []
    if passive_obs:
        lines.append("")
        lines.append("PASSIVE OBSERVATIONS")
        lines.append("-" * 72)
        for obs in passive_obs:
            lines.append(f"- {obs}")
    lines.append("")
    lines.append("Report formats: md, json, html, csv, txt, pdf (selected via --formats).")
    lines.append("Use only against systems you are authorized to test.")
    return "\n".join(lines) + "\n"


def build_html_report(report: Dict[str, Any]) -> str:
    e = html_lib.escape
    tel = report.get("telemetry") or {}
    rows = _finding_rows(report)
    finding_cards = []
    for row in rows:
        occ_html = ""
        if row["occurrence_details"]:
            items = "".join(
                f"<li><code>{e(str(o.get('payload') or '')[:160])}</code> - {e(str(o.get('evidence') or '')[:220])}</li>"
                for o in row["occurrence_details"][:8]
            )
            occ_html = f"<p class='muted'>Occurrences ({row['occurrences']}):</p><ul>{items}</ul>"
        finding_cards.append(
            f"""<article class="card sev-{e(row['severity'])}">
  <h3>{row['index']}. <span class="badge">{e(row['severity'].upper())}</span> {e(row['title'])}</h3>
  <p class="meta"><strong>Category:</strong> {e(row['category'])} · <strong>Confidence:</strong> {row['confidence']:.2f} · <strong>Occurrences:</strong> {row['occurrences']}{' · deterministic' if row['deterministic'] else ''}</p>
  <p><strong>OWASP/CWE:</strong> {e(row['owasp_refs'] or '-')}</p>
  <p><strong>Payload:</strong> <code>{e(row['payload'])}</code></p>
  <p><strong>Evidence:</strong> {e(row['evidence'])}</p>
  <p><strong>Recommendation:</strong> {e(row['recommendation'])}</p>
  {occ_html}
</article>"""
        )
    if not finding_cards:
        finding_cards.append("<p>No confirmed findings.</p>")
    leads_html = "".join(
        f"<li><strong>[{e(str(l.get('severity', 'info')).upper())}] {e(str(l.get('title') or ''))}</strong> - {e(str(l.get('lead_reason') or ''))}</li>"
        for l in (report.get("leads") or [])[:20]
    )
    obs_html = "".join(
        f"<li><code>{e(str(h.get('payload') or '')[:120])}</code> - HTTP {e(str(h.get('status')))} {e(str(h.get('length')))}B {e(', '.join(h.get('signals') or []))}</li>"
        for h in (report.get("observed_hits") or [])[:20]
    )
    refs_html = "".join(
        f"<li><a href=\"{e(str(r.get('url') or ''))}\">{e(str(r.get('name') or ''))}</a></li>"
        for r in (report.get("references") or [])
    )
    prompt_line = (
        f"<p class='meta'><strong>Goal (--goal):</strong> {e(str(report.get('goal') or report.get('user_prompt'))[:500])}</p>"
        if report.get("user_prompt")
        else ""
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Zipia report - {e(str(report.get('target') or ''))}</title>
<style>
:root{{--ink:#111827;--muted:#6b7280;--line:#e5e7eb;--bg:#f6f7f9;--accent:#2563eb;--bad:#b91c1c;--warn:#b45309;--ok:#047857}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 system-ui,-apple-system,Segoe UI,Roboto,Arial,sans-serif}}
.wrap{{max-width:1000px;margin:0 auto;padding:32px 22px 56px}}h1{{margin:0 0 8px;font-size:28px}}h2{{margin-top:32px;font-size:20px}}h3{{margin:0 0 8px;font-size:16px}}
.meta,.muted{{color:var(--muted);font-size:13.5px}}.card{{background:#fff;border:1px solid var(--line);border-left:5px solid var(--accent);border-radius:10px;padding:16px 18px;margin:14px 0}}
.sev-critical{{border-left-color:#7f1d1d}}.sev-high{{border-left-color:var(--bad)}}.sev-medium{{border-left-color:var(--warn)}}.sev-low{{border-left-color:var(--ok)}}
.badge{{display:inline-block;background:#111827;color:#fff;border-radius:999px;padding:1px 8px;font-size:11px;vertical-align:middle}}
code{{background:#f3f4f6;border-radius:4px;padding:1px 5px;word-break:break-all;font-size:12.5px}}
table{{width:100%;border-collapse:collapse;background:#fff}}td,th{{border:1px solid var(--line);padding:7px 9px;text-align:left;font-size:13px}}th{{background:#fafafa}}
a{{color:var(--accent)}}ul{{padding-left:20px}}footer{{margin-top:36px;color:var(--muted);font-size:12.5px}}
</style></head><body><div class="wrap">
<h1>Zipia Smart Fuzzing Report</h1>
<p class="meta"><strong>Target:</strong> <code>{e(str(report.get('method') or 'GET'))} {e(str(report.get('target') or ''))}</code> · <strong>Completed:</strong> {e(str(report.get('finished_utc') or ''))} · <strong>Version:</strong> {e(str(report.get('version') or ''))}</p>
<p class="meta"><strong>Brain:</strong> {e(str(report.get('model_display') or ''))} ({e(str(report.get('model') or ''))})</p>
{prompt_line}
<h2>Summary</h2>
<table><tr><th>Confirmed findings (per vulnerability)</th><td>{len(rows)}</td><th>Unconfirmed leads</th><td>{len(report.get('leads') or [])}</td></tr>
<tr><th>Observed responses</th><td>{len(report.get('observed_hits') or [])}</td><th>Passive observations</th><td>{len(report.get('observations') or [])}</td></tr>
<tr><th>Payloads tested</th><td>{e(str(tel.get('total_payloads_tested', '-')))}</td><th>Leads</th><td>{len(report.get('leads') or [])}</td></tr>
<tr><th>Total tokens</th><td>{e(str(tel.get('total_tokens', '-')))}</td><th>Brain calls</th><td>{e(str(tel.get('brain_calls', '-')))}</td></tr>
<tr><th>Elapsed seconds</th><td>{e(str(tel.get('elapsed_seconds', '-')))}</td><th>Tokens / finding</th><td>{e(str(tel.get('tokens_per_finding', '-')))}</td></tr></table>
<h2>Confirmed Findings (one card per vulnerability)</h2>
{''.join(finding_cards)}
{'<h2>Unconfirmed Leads</h2><ul>' + leads_html + '</ul>' if leads_html else ''}
{'<h2>Observed Signals (not promoted)</h2><ul>' + obs_html + '</ul>' if obs_html else ''}
<h2>Artifacts</h2>
<ul>{''.join(f'<li><code>{e(str(v))}</code></li>' for k, v in (report.get('artifacts') or {}).items() if v)}</ul>
<h2>Validation References</h2><ul>{refs_html}</ul>
<footer>Authorized testing only. Generated by Zipia; available formats: md, json, html, csv, txt, pdf.</footer>
</div></body></html>
"""


def _pdf_escape(text: str) -> str:
    s = str(text)
    s = s.encode("latin-1", "replace").decode("latin-1")
    s = "".join(ch for ch in s if ch == "\t" or ord(ch) >= 32)
    return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _pdf_wrap(text: str, width: int = 92) -> List[str]:
    import textwrap

    out: List[str] = []
    for raw in str(text or "").splitlines() or [""]:
        parts = textwrap.wrap(raw, width=width, break_long_words=True, replace_whitespace=False) or [""]
        out.extend(parts)
    return out


def build_pdf_report(report: Dict[str, Any]) -> bytes:
    """Minimal dependency-free multi-page PDF report (one section per finding)."""
    tel = report.get("telemetry") or {}
    rows = _finding_rows(report)
    # Each entry: (text, font_size, bold, extra_blank_lines_after)
    doc: List[Tuple[str, int, bool]] = []

    def add(text: str, size: int = 10, bold: bool = False, width: int = 92) -> None:
        for ln in _pdf_wrap(text, width=width if size <= 10 else max(40, int(width * 10 / size))):
            doc.append((ln, size, bold))

    add("Zipia Smart Fuzzing Report", 18, True, width=55)
    add(f"Target: {report.get('method', 'GET')} {report.get('target', '')}", 10)
    add(f"Completed: {report.get('finished_utc', '')} | Version: {report.get('version', '')}", 10)
    add(f"Brain: {report.get('model_display', '')} ({report.get('model', '')})", 10)
    if report.get("goal") or report.get("user_prompt"):
        add(f"Goal (--goal): {str(report.get('goal') or report.get('user_prompt'))[:400]}", 10)
    add(
        f"Summary: {len(rows)} confirmed finding(s) (one section per vulnerability), "
        f"{len(report.get('leads') or [])} lead(s), {len(report.get('observed_hits') or [])} observation(s)",
        10,
    )
    add(
        f"Telemetry: {tel.get('elapsed_seconds')}s | {tel.get('total_payloads_tested')} payloads | "
        f"{tel.get('total_tokens')} tokens | {tel.get('brain_calls')} brain call(s)",
        10,
    )
    add("", 6)
    add("CONFIRMED FINDINGS (one section per vulnerability / root cause)", 13, True)
    if not rows:
        add("No confirmed findings.", 10)
    for row in rows:
        add("", 5)
        add(
            f"[{row['index']}] [{row['severity'].upper()}] {row['title']} "
            f"(category={row['category']}, confidence={row['confidence']:.2f}, occurrences={row['occurrences']})",
            12,
            True,
            width=80,
        )
        if row["identity"]:
            add(f"Identity: {row['identity']}", 10)
        if row["owasp_refs"]:
            add(f"OWASP/CWE: {row['owasp_refs']}", 10)
        add(f"Payload: {row['payload']}", 10)
        add(f"Evidence: {row['evidence']}", 10)
        add(f"Recommendation: {row['recommendation']}", 10)
        if row["deterministic"]:
            add("Detection: deterministic", 10)
        if row["oracle"]:
            add(f"Oracle: {row['oracle']}", 10)
        if row["occurrence_details"]:
            add(f"Occurrences ({row['occurrences']}):", 10, True)
            for occ in row["occurrence_details"][:6]:
                add(
                    f"- payload={str(occ.get('payload') or '')[:100]} | identity={occ.get('identity') or '-'} | "
                    f"evidence={str(occ.get('evidence') or '')[:180]}",
                    9,
                )
    leads = report.get("leads") or []
    if leads:
        add("", 6)
        add("UNCONFIRMED LEADS (not counted as findings)", 13, True)
        for i, lead in enumerate(leads, 1):
            add(f"{i}. [{str(lead.get('severity', 'info')).upper()}] {lead.get('title', '')} - {lead.get('lead_reason', '')}", 10)
    add("", 6)
    add("Authorized testing only. Available formats: md, json, html, csv, txt, pdf.", 9)

    # Paginate: A4-like 595x842pt, margins 50pt, start y=790.
    pages: List[List[Tuple[str, int, bool]]] = [[]]
    y = 790.0
    for text, size, bold in doc:
        line_h = max(11.0, size * 1.45)
        if y - line_h < 42.0:
            pages.append([])
            y = 790.0
        pages[-1].append((text, size, bold))
        y -= line_h

    page_contents: List[bytes] = []
    for page in pages:
        cmd: List[str] = ["BT"]
        y = 790.0
        for text, size, bold in page:
            line_h = max(11.0, size * 1.45)
            y -= line_h
            font = "/F2" if bold else "/F1"
            cmd.append(f"{font} {size} Tf")
            cmd.append(f"1 0 0 1 50 {y:.1f} Tm")
            cmd.append(f"({_pdf_escape(text)}) Tj")
        cmd.append("ET")
        page_contents.append(("\n".join(cmd) + "\n").encode("latin-1", "replace"))

    # Build PDF objects.
    objects: List[bytes] = []
    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    kids = " ".join(f"{5 + 2 * i} 0 R" for i in range(len(pages)))
    objects.append(f"<< /Type /Pages /Kids [{kids}] /Count {len(pages)} >>".encode("latin-1"))
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
    for i, content in enumerate(page_contents):
        page_num = 5 + 2 * i
        content_num = page_num + 1
        objects.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {content_num} 0 R >>".encode("latin-1")
        )
        objects.append(b"<< /Length " + str(len(content)).encode("ascii") + b" >>\nstream\n" + content + b"endstream")

    out = bytearray()
    out.extend(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for obj_num, body in enumerate(objects, 1):
        offsets.append(len(out))
        out.extend(f"{obj_num} 0 obj\n".encode("ascii"))
        out.extend(body)
        out.extend(b"\nendobj\n")
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


def write_report_formats(output_dir: str, report: Dict[str, Any], formats: Iterable[str]) -> List[str]:
    """Write report.md/json/html/csv/txt/pdf in the requested formats."""
    selected = [f for f in _REPORT_FORMAT_NAMES if f in set(formats or [])]
    written: List[str] = []
    for fmt in selected:
        path = os.path.join(output_dir, f"report.{fmt}")
        if fmt == "json":
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(report, fh, ensure_ascii=False, indent=2)
        elif fmt == "md":
            write_markdown_report(path, report)
        elif fmt == "html":
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(build_html_report(report))
        elif fmt == "csv":
            with open(path, "w", encoding="utf-8", newline="") as fh:
                fh.write(build_csv_report(report))
        elif fmt == "txt":
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(build_txt_report(report))
        elif fmt == "pdf":
            with open(path, "wb") as fh:
                fh.write(build_pdf_report(report))
        written.append(path)
    return written


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
class _StoreAuthAlias(argparse.Action):
    """Store an auth option value and mirror it to a legacy alias attribute."""

    def __init__(self, option_strings, dest, extra_dest=None, **kwargs):
        self.extra_dest = extra_dest
        super().__init__(option_strings, dest, **kwargs)

    def __call__(self, parser, namespace, values, option_string=None):
        setattr(namespace, self.dest, values)
        if self.extra_dest:
            setattr(namespace, self.extra_dest, values)


def add_auth_options(ap: argparse.ArgumentParser) -> None:
    g = ap.add_argument_group("authentication / authorization")
    g.add_argument("--user", "--username", "--login-user", dest="user", help="primary account username/email")
    g.add_argument("--password", "--pass", "--login-pass", dest="password", help="primary account password")
    g.add_argument("--user2", "--second-user", dest="user2", help="secondary account username for authz")
    g.add_argument("--password2", "--pass2", "--second-pass", dest="password2", help="secondary account password")
    g.add_argument("--register", action="store_true", help="auto-register an account")
    g.add_argument(
        "--cookie", "-b", "--user1-cookie", "--cookie1",
        dest="cookie", action=_StoreAuthAlias, extra_dest="user1_cookie",
        help="raw Cookie header value (literal, @file, env:VAR or $VAR)",
    )
    g.add_argument(
        "--bearer", "--user1-bearer", "--bearer1",
        dest="bearer", action=_StoreAuthAlias, extra_dest="user1_bearer",
        help="Bearer token (literal, @file, env:VAR or $VAR)",
    )
    g.add_argument(
        "--user2-bearer", "--bearer2",
        dest="user2_bearer", action=_StoreAuthAlias, extra_dest="bearer2",
        help="secondary Bearer token (literal, @file, env:VAR or $VAR)",
    )
    g.add_argument(
        "--user2-cookie", "--cookie2",
        dest="user2_cookie", action=_StoreAuthAlias, extra_dest="cookie2",
        help="secondary raw Cookie header value",
    )
    g.add_argument("--authz", action="store_true", help="test IDOR/BOLA between two accounts")
    g.add_argument("--authz-url", action="append", help="fixed resource URL for cross-user check (repeatable)")
    g.add_argument("--insecure", action="store_true", help="disable TLS verification")
    # Advanced/tuning auth options were removed from the CLI; keep safe defaults.
    ap.set_defaults(
        login_url=None,
        login_url2=None,
        register_url=None,
        api_key=None,
        basic_auth=None,
        authz_only=False,
        authz_count=12,
        no_authz_followup=False,
    )


def add_scan_options(ap: argparse.ArgumentParser, *, require_goal: bool = False) -> None:
    g = ap.add_argument_group("target")
    g.add_argument("-u", "--url", help="target URL containing FUZZ")
    g.add_argument("-X", "--method", help="HTTP method (default GET)")
    g.add_argument("-d", "--data", help="request body containing FUZZ")
    g.add_argument("-H", "--header", action="append", help="request header (repeatable)")

    g = ap.add_argument_group("AI / run")
    model_g = g.add_mutually_exclusive_group()
    model_g.add_argument(
        "--model",
        default=os.environ.get("ZIPIA_MODEL", DEFAULT_MODEL),
        help="choose one model name or alias (cannot be combined with --free)",
    )
    model_g.add_argument("--free", "--free-model", dest="free", action="store_true", help="auto-pick a free model with failover (cannot be combined with --model)")
    g.add_argument(
        "--goal", dest="goal", default=None, required=require_goal,
        help="goal / AI instruction (focus or avoid; saved to default task)",
    )
    g.add_argument("--try-harder", "--hard", dest="try_harder", action="store_true", help="deeper run")
    g.add_argument("--dry-run", action="store_true", help="preview plan without sending requests")
    g.add_argument(
        "--noise-profile",
        choices=("off", "quiet", "balanced", "aggressive"),
        default=None,
        help="target request pacing/noise profile (default: env ZIPIA_NOISE_PROFILE or off)",
    )
    g.add_argument("--timeout", type=int, default=10, help="HTTP timeout seconds (default 10)")
    g.add_argument("--output", default=None, help="output folder (default ./runs/<timestamp>)")
    g.add_argument("-q", "--quiet", "--silent", dest="silent", action="store_true", help="suppress all output (equivalent to -q/--quiet/--silent)")
    g.add_argument("--fresh", "--isolated", dest="fresh", action="store_true", help="run with isolated per-run scope/company state (ignore shared history/default goal)")
    # Advanced tuning options were removed from the CLI; keep internal defaults.
    ap.set_defaults(
        request=None,
        request_proto="https",
        no_map=False,
        map_depth=2,
        map_max_pages=20,
        map_max_endpoints=25,
        map_max_targets=20,
        map_max_params=8,
        map_max_js_assets=8,
        pairwise_max=6,
        no_pairwise=False,
        api_base=None,
        llm_api_key=None,
        api_model=None,
        rounds=None,
        count=12,
        techniques=None,
        context=None,
        prompt_extra=None,
        user_prompt=None,
        verbose=True,
        max_analyze_hits=12,
        threads=20,
        rate=0,
        brain_timeout=240,
        model_retries=3,
        input_provider="fast",
        report_formats="all",
        ffuf_arg=None,
        reasoning_tier="auto",
        escalation_model=None,
        exploration_budget=0.25,
        no_novelty=False,
        no_oracles=False,
        race_oracle=False,
        browser_oracle=False,
        second_order_url=None,
        second_order_marker="zipia-stored-canary",
        second_order_delay=0.0,
        wordlist=None,
        wordlist_limit=100,
        seclists=False,
        no_seclists=False,
        seclists_dir=None,
        seclists_category=None,
        seclists_count=24,
        owasp_full=False,
        apisec_full=False,
        webapi_full=False,
        owasp_cat=None,
        apisec_cat=None,
        owasp_flags=None,
        apisec_flags=None,
        ssrf=False,
        oast="interactsh",
        interactsh_client="interactsh-client",
        oast_server=None,
        oast_token=None,
        oast_timeout=12.0,
        oast_poll_interval=1,
        oast_probes=4,
    )


# ---------------------------------------------------------------------------
# Event-driven planner + worker agent task mode (CLI: zipia task ...)
# ---------------------------------------------------------------------------
GENERIC_CANARY_FALLBACK = [
    ("'\"", "sqli", "quote/error probe"),
    ("' OR '1'='1' --", "sqli", "quoted tautology"),
    ("{{7*7}}", "ssti", "template arithmetic canary"),
    ("${7*7}", "ssti", "nested template canary"),
    ("../../../../etc/passwd", "lfi", "path traversal canary"),
    ("<svg onload=alert(1)>", "xss", "svg handler canary"),
    (";id", "cmdi", "command separator canary"),
    ("$(id)", "cmdi", "command substitution canary"),
    ("//evil.example/", "open_redirect", "protocol-relative redirect probe"),
    ('{"$ne":null}', "nosqli", "nosql operator probe"),
    ("__proto__[isAdmin]=true", "prototype_pollution", "prototype pollution probe"),
    ("%0d%0aX-Zipia-Canary: 1", "crlf", "header injection canary"),
]


def _safe_label(value: Any) -> str:
    text = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(value or "intent"))[:80]
    return text or "intent"


def _query_param_names(url: str) -> List[str]:
    names: List[str] = []
    try:
        query = urlparse(url).query
    except Exception:
        query = ""
    for part in query.split("&"):
        if "=" in part:
            name = unquote_plus(part.split("=", 1)[0])
            if name and name not in names:
                names.append(name)
    return names


def _replace_query_param(url: str, param: str, new_value: str) -> str:
    p = urlparse(url)
    pairs = []
    replaced = False
    for part in (p.query or "").split("&"):
        if not part:
            continue
        if "=" in part:
            k, v = part.split("=", 1)
            if unquote_plus(k) == param:
                pairs.append(f"{k}={new_value}")
                replaced = True
            else:
                pairs.append(part)
        else:
            pairs.append(part)
    if not replaced:
        pairs.append(f"{quote(param, safe='')}={new_value}")
    return p._replace(query="&".join(pairs)).geturl()


def _payload_classify(raw: str) -> Tuple[str, str]:
    p = str(raw or "")
    low = p.lower()
    if any(tok in low for tok in ("union", "select", "' or", "' and", "sleep(", "waitfor", "sqlite")) or p.strip() in ("'", "''", '"'):
        return "sqli", "SQL injection payload from planner"
    if any(tok in p for tok in ("{{", "}}", "${", "<%")):
        return "ssti", "template arithmetic/expression payload"
    if any(tok in low for tok in ("<script", "<svg", "onerror", "onload", "alert(", "javascript:")):
        return "xss", "cross-site scripting canary"
    if "../" in p or "..%2f" in low or "/etc/passwd" in low or "..\\" in p:
        return "lfi", "path traversal canary"
    if any(tok in p for tok in ("$(", "`", ";id", "|id", "&&id", ";whoami")):
        return "cmdi", "command injection canary"
    if "__proto__" in low or "constructor[prototype]" in low:
        return "prototype_pollution", "prototype pollution probe"
    if "$ne" in low or "$gt" in low or "nosql" in low:
        return "nosqli", "NoSQL operator probe"
    if "%0d%0a" in low or "\r\n" in p:
        return "crlf", "CRLF/header injection canary"
    if "evil." in low or p.strip().startswith("//") or "redirect" in low:
        return "open_redirect", "open redirect probe"
    if "http://" in low or "https://" in low:
        return "ssrf", "outbound URL probe"
    return "generic", "planner payload"


def _template_spec_from_target(target: FuzzTarget) -> Dict[str, Any]:
    t = target.template
    return {
        "id": target.id,
        "label": target.label,
        "method": t.method,
        "url": t.url,
        "headers": [list(h) for h in t.headers],
        "data": t.data,
        "keyword": t.keyword,
        "endpoint": target.endpoint,
        "endpoint_id": target.endpoint_id,
        "param": target.param,
        "location": target.location,
        "source": target.source,
        "tags": list(target.risk_tags),
        "risk_score": target.risk_score,
    }


class ZipiaTaskEngine:
    """Executes one planner intent using Zipia's mapping, ffuf, enrichment and brain.

    The executor only sees the intent, the configured target/context and
    Zipia's own mapping, ffuf, enrichment and brain tools.
    """

    def __init__(
        self,
        args: argparse.Namespace,
        tmpl: RequestTemplate,
        primary: Identity,
        secondary: Optional[Identity],
        base_cookie: str,
        brain: Brain,
        work_root: str,
    ) -> None:
        self.args = args
        self.tmpl = tmpl
        self.primary = primary
        self.secondary = secondary
        self.base_cookie = base_cookie
        self.brain = brain
        self.work_root = work_root
        self.verify_tls = not getattr(args, "insecure", False)
        self._surface_cache: Optional[Dict[str, Any]] = None
        self._payload_lock = threading.Lock()
        self._seen_payloads: Dict[str, set] = {}
        self.vault: Any = None
        self._vault_matches: Dict[str, Dict[str, Any]] = {}
        self._workflow_candidates: Dict[str, List[Dict[str, Any]]] = {}
        self._workflow_ledger: Optional[TestLedger] = None
        self._workflow_lock = threading.Lock()
        # v7 task-engine integration hooks (set by run_task_command or tests).
        self.coverage_ledger: Optional[CoverageLedger] = None
        self.testability_ledger: Optional[TestabilityLedger] = None
        self.exploration_scheduler: Optional[AdaptiveExplorationScheduler] = None
        self.state_store: Optional[Any] = None
        self.outcome_store: Optional[Any] = None
        self._finalized_finding_ids: set = set()
        self._finalized_lead_ids: set = set()
        self._finalized_lock = threading.Lock()

    # ------------------------------------------------------------------
    # helpers
    # ------------------------------------------------------------------
    def _identities_public(self) -> List[Dict[str, Any]]:
        return identities_public(self.primary, self.secondary)

    def _base_context(self, template: RequestTemplate, baseline: Dict[str, Any], intent: Dict[str, Any]) -> Dict[str, Any]:
        data = intent.get("data") or {}
        extra: Dict[str, Any] = {
            "intent_summary": str(intent.get("label") or data.get("summary") or "")[:400],
            "focus": str(data.get("focus") or "")[:400],
        }
        if self._surface_cache:
            extra["mapped_surface_summary"] = {
                k: (self._surface_cache.get("summary") or {}).get(k)
                for k in ("urls", "endpoints", "url_parameters", "parameters", "custom_headers")
            }
        ctx = brain_context(template, baseline, self._identities_public(), extra)
        return ctx

    def _make_template(self, intent: Dict[str, Any]) -> FuzzTarget:
        data = dict(intent.get("data") or {})
        spec = data.get("target_spec")
        if isinstance(spec, dict) and spec.get("url"):
            for key in (
                "url",
                "method",
                "headers",
                "data",
                "keyword",
                "param",
                "location",
                "endpoint",
                "endpoint_id",
                "id",
                "label",
                "source",
                "risk_tags",
                "tags",
                "risk_score",
            ):
                if key in spec and spec.get(key) is not None:
                    data[key] = spec[key]
        target = str(data.get("target") or data.get("url") or self.tmpl.url or "")
        method = str(data.get("method") or self.tmpl.method or "GET").upper()
        keyword = str(data.get("keyword") or self.tmpl.keyword or "FUZZ")
        raw_headers = data.get("headers")
        if isinstance(raw_headers, dict):
            headers = [(str(k), str(v)) for k, v in raw_headers.items()]
        elif isinstance(raw_headers, list):
            headers = [(str(k), str(v)) for k, v in raw_headers]
        else:
            headers = list(self.tmpl.headers)
        body = data.get("data") if data.get("data") is not None else None
        url = target
        param = str(data.get("param") or "")
        location = str(data.get("location") or "").lower()
        if location == "body":
            ctype0 = ""
            for hk, hv in headers:
                if str(hk).lower() == "content-type":
                    ctype0 = str(hv).lower()
            if "json" in ctype0:
                location = "json"
            elif "x-www-form-urlencoded" in ctype0 or (body is not None and "=" in str(body) and not str(body).lstrip().startswith(("{", "["))):
                location = "form"
        fuzz_present = (
            keyword in url
            or (body is not None and keyword in str(body))
            or any(keyword in v for _, v in headers)
        )
        if not fuzz_present:
            p = urlparse(url)
            qparams = _query_param_names(url)
            if location == "header" and param:
                replaced = False
                headers = [
                    (hk, keyword if hk.lower() == param.lower() else hv)
                    for hk, hv in headers
                ]
                replaced = any(hk.lower() == param.lower() for hk, _ in headers)
                if not replaced:
                    headers.append((param, keyword))
            elif location == "cookie" and param:
                cookie_header = ""
                rest: List[Tuple[str, str]] = []
                for hk, hv in headers:
                    if hk.lower() == "cookie":
                        cookie_header = hv
                    else:
                        rest.append((hk, hv))
                cookie_header = (cookie_header + "; " if cookie_header else "") + f"{param}={keyword}"
                headers = rest + [("Cookie", cookie_header)]
            elif location == "path" or (not qparams and p.path.rstrip("/").count("/") >= 2 and data.get("location") == "path"):
                segs = (p.path or "/").split("/")
                for i in range(len(segs) - 1, -1, -1):
                    if segs[i]:
                        segs[i] = keyword
                        break
                url = p._replace(path="/".join(segs)).geturl()
            elif location in ("json", "form") and param:
                body_text = str(body) if body is not None else ""
                ctype = ""
                for hk, hv in headers:
                    if hk.lower() == "content-type":
                        ctype = hv.lower()
                if location == "json" or "json" in ctype or body_text.lstrip().startswith(("{", "[")):
                    try:
                        obj = json.loads(body_text) if body_text.strip() else {}
                    except Exception:
                        obj = None
                    if isinstance(obj, dict):
                        obj[param] = keyword
                        body = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
                    else:
                        body = body_text + ("" if not body_text or body_text.endswith("&") else "&") + f"{param}={keyword}"
                    if not any(hk.lower() == "content-type" for hk, _ in headers):
                        headers.append(("Content-Type", "application/json"))
                else:
                    pairs = [x for x in body_text.split("&") if x]
                    pairs = [x for x in pairs if unquote_plus(x.split("=", 1)[0]) != param]
                    pairs.append(f"{param}={keyword}")
                    body = "&".join(pairs)
                    if not any(hk.lower() == "content-type" for hk, _ in headers):
                        headers.append(("Content-Type", "application/x-www-form-urlencoded"))
            elif qparams:
                chosen = param if param in qparams else qparams[0]
                url = _replace_query_param(url, chosen, keyword)
                param = chosen
                location = "query"
            elif body is not None:
                body = str(body) + ("" if str(body).endswith("&") else "&") + f"{param or 'q'}={keyword}"
                location = "form"
            elif method in ("POST", "PUT", "PATCH", "DELETE"):
                # A payload-carrying body intent must put the payload in the
                # request body, not synthesize ?q=<json> in the URL.  Use the
                # planner's payload hint to choose JSON vs form vs raw transport.
                raw_plan = data.get("payloads") or []
                hint = ""
                if isinstance(raw_plan, list) and raw_plan:
                    first = raw_plan[0]
                    if isinstance(first, (list, tuple)) and first:
                        hint = str(first[0] or "")
                    elif isinstance(first, dict):
                        hint = str(first.get("payload") or "")
                    else:
                        hint = str(first or "")
                stripped_hint = hint.lstrip()
                has_ctype = any(hk.lower() == "content-type" for hk, _ in headers)
                if location == "json" or stripped_hint.startswith(("{", "[")):
                    body = keyword
                    if not has_ctype:
                        headers.append(("Content-Type", "application/json"))
                    location = "json"
                    param = param or "body"
                elif location == "form" or ("=" in hint and ("&" in hint or " " not in hint)):
                    body = keyword
                    if not has_ctype:
                        headers.append(("Content-Type", "application/x-www-form-urlencoded"))
                    location = "form"
                    param = param or "body"
                else:
                    body = keyword
                    if not has_ctype:
                        headers.append(("Content-Type", "text/plain"))
                    location = "body"
                    param = param or "body"
            else:
                # No discovered query parameter: do not invent ?q=FUZZ and
                # pollute the mapped parameter surface.  Probe via a generic
                # request header so baseline-response exposures are still
                # observed while payloads remain attributable.
                headers.append(("X-Zipia-Probe", keyword))
                param = "X-Zipia-Probe"
                location = "header"
        if location == "form" and body is not None:
            if not any(hk.lower() == "content-type" for hk, _ in headers):
                headers.append(("Content-Type", "application/x-www-form-urlencoded"))
        elif location == "json" and body is not None:
            if not any(hk.lower() == "content-type" for hk, _ in headers):
                headers.append(("Content-Type", "application/json"))
        label = str(data.get("label") or f"{method} {urlparse(url).path or '/'}")
        return FuzzTarget(
            id=str(data.get("id") or data.get("target_id") or "intent"),
            template=RequestTemplate(url=url, method=method, headers=headers, data=body, keyword=keyword),
            label=label,
            endpoint=str(data.get("endpoint") or f"{urlparse(url).scheme}://{urlparse(url).netloc}{urlparse(url).path or '/'}"),
            param=param,
            location=location,
            source=str(data.get("source") or "agent-intent"),
            endpoint_id=str(data.get("endpoint_id") or ""),
            risk_tags=[str(t) for t in (data.get("risk_tags") or data.get("tags") or [])],
            risk_score=int(data.get("risk_score") or 0) if str(data.get("risk_score") or "0").isdigit() else 0,
        )

    def _send_raw(
        self,
        method: str,
        url: str,
        headers: Dict[str, str],
        body: Optional[str],
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        request = {"method": method, "url": url, "headers": dict(headers), "body": body}
        try:
            r = zipia_egress.request(
                method,
                url,
                headers=headers,
                data=body,
                timeout=self.args.timeout,
                allow_redirects=False,
                verify=self.verify_tls,
            )
            text = r.text if r.text is not None else (r.content or b"").decode("utf-8", "replace")
            response = {
                "status": r.status_code,
                "headers": {k.lower(): v for k, v in r.headers.items()},
                "body": text,
                "length": len(r.content or b""),
                "content_type": r.headers.get("content-type", ""),
                "error": "",
            }
        except requests.RequestException as exc:
            response = {
                "status": 0,
                "headers": {},
                "body": "",
                "length": 0,
                "content_type": "",
                "error": str(exc)[:300],
            }
        return request, response

    def _apply_multi_values(
        self,
        method: str,
        url: str,
        headers: Dict[str, str],
        body: Optional[str],
        specs: List[Dict[str, str]],
        values: Dict[str, str],
    ) -> Tuple[str, Dict[str, str], Optional[str]]:
        from urllib.parse import parse_qsl, urlencode

        headers = dict(headers)
        p = urlparse(url)
        query_pairs = parse_qsl(p.query, keep_blank_values=True)
        json_obj: Optional[Dict[str, Any]] = None
        form_pairs: Optional[List[Tuple[str, str]]] = None
        ctype = ""
        for k, v in headers.items():
            if k.lower() == "content-type":
                ctype = v.lower()
        if body and ("json" in ctype or body.lstrip().startswith(("{", "["))):
            try:
                obj = json.loads(body)
                if isinstance(obj, dict):
                    json_obj = obj
            except Exception:
                json_obj = None
        elif body:
            form_pairs = parse_qsl(body, keep_blank_values=True)
        for spec in specs:
            name = str(spec.get("name") or "")
            loc = str(spec.get("location") or "query").lower()
            value = str(values.get(name) if name in values else "1")
            if not name:
                continue
            if loc in ("query", "url"):
                found = False
                for i, (k, _v) in enumerate(query_pairs):
                    if k == name:
                        query_pairs[i] = (k, value)
                        found = True
                if not found:
                    query_pairs.append((name, value))
            elif loc == "path":
                segs = (p.path or "/").split("/")
                for i in range(len(segs) - 1, -1, -1):
                    if segs[i]:
                        segs[i] = quote(value, safe="")
                        break
                p = p._replace(path="/".join(segs))
            elif loc == "header":
                matched = False
                for hk in list(headers):
                    if hk.lower() == name.lower():
                        headers[hk] = value
                        matched = True
                if not matched:
                    headers[name] = value
            elif loc == "cookie":
                cookie = headers.get("Cookie") or headers.get("cookie") or ""
                parts = [x for x in cookie.split(";") if x.strip() and not x.strip().startswith(name + "=")]
                parts.append(f"{name}={value}")
                headers["Cookie"] = "; ".join(parts)
            elif loc == "json":
                if json_obj is None:
                    json_obj = {}
                json_obj[name] = value
            elif loc in ("form", "body"):
                if form_pairs is None:
                    form_pairs = []
                found = False
                for i, (k, _v) in enumerate(form_pairs):
                    if k == name:
                        form_pairs[i] = (k, value)
                        found = True
                if not found:
                    form_pairs.append((name, value))
        if json_obj is not None:
            body = json.dumps(json_obj, ensure_ascii=False, separators=(",", ":"))
            if not any(k.lower() == "content-type" for k in headers):
                headers["Content-Type"] = "application/json"
        elif form_pairs is not None and body is not None:
            body = urlencode(form_pairs)
            if not any(k.lower() == "content-type" for k in headers):
                headers["Content-Type"] = "application/x-www-form-urlencoded"
        new_url = p._replace(query=urlencode(query_pairs)).geturl() if query_pairs else p._replace(query="").geturl()
        return new_url, headers, body

    def _run_multi_param(self, intent: Dict[str, Any], worker: Any) -> Dict[str, Any]:
        intent_id = intent["id"]
        data = intent.get("data") or {}
        started = time.monotonic()
        target = self._make_template(intent)
        template = target.template
        raw_specs = data.get("parameters") if isinstance(data.get("parameters"), list) else []
        specs: List[Dict[str, str]] = []
        for item in raw_specs:
            if isinstance(item, dict) and item.get("name"):
                specs.append({"name": str(item.get("name")), "location": str(item.get("location") or "query")})
            elif isinstance(item, str) and item:
                specs.append({"name": item, "location": "query"})
        if len(specs) < 2:
            return self._run_fuzz(intent, worker)
        specs = specs[:6]
        names = [s["name"] for s in specs]
        base_url = template.url.replace(template.keyword, "1")
        method = template.method
        base_headers = {k: v.replace(template.keyword, "1") for k, v in effective_headers(template, self.primary, self.base_cookie)}
        base_body = template.data.replace(template.keyword, "1") if template.data is not None else None
        baseline = probe_baseline(template, self.primary, self.base_cookie, self.args.timeout, self.verify_tls)
        worker.activity(
            intent_id,
            "multi_param_start",
            target=base_url,
            summary=f"bounded multi-parameter probes for {', '.join(names)} on {base_url}",
            extra={"parameters": specs},
        )
        # Benign baseline with all parameters present.
        b_req, b_resp = self._send_raw(
            method,
            *self._apply_multi_values(
                method, base_url, base_headers, base_body, specs, {n: "1" for n in names}
            ),
        )
        if hasattr(worker, "observe_response"):
            try:
                worker.observe_response(b_req, b_resp, baseline_ms=baseline.get("duration_ms"), source="multi_param_baseline")
            except Exception:
                pass
        baseline_norm = canonicalize_body(str(b_resp.get("body") or ""), ["1"])
        baseline_status = b_resp.get("status")
        baseline_len = b_resp.get("length") or 0
        canaries = [p for p, _cat, _tech in GENERIC_CANARY_FALLBACK]
        combos: List[Dict[str, str]] = []
        # Rotate canary values across parameters; bounded to 5 combined probes.
        for i in range(min(5, max(3, len(canaries)))):
            vals = {}
            for j, spec in enumerate(specs):
                vals[spec["name"]] = canaries[(i * len(specs) + j) % len(canaries)]
            if vals not in combos:
                combos.append(vals)
        hits: List[Dict[str, Any]] = []
        captured: Dict[str, Tuple[Dict[str, Any], Dict[str, Any]]] = {}
        for combo_idx, vals in enumerate(combos):
            url, headers, body = self._apply_multi_values(method, base_url, base_headers, base_body, specs, vals)
            req, resp = self._send_raw(method, url, headers, body)
            if hasattr(worker, "observe_response"):
                try:
                    worker.observe_response(
                        req,
                        resp,
                        baseline_ms=baseline.get("duration_ms"),
                        baseline_body=str(baseline.get("_raw_body") or ""),
                        source="multi_param",
                    )
                except Exception:
                    pass
            resp_body = str(resp.get("body") or "")
            if not resp.get("status"):
                continue
            payloads = [vals[n] for n in names]
            signals: List[str] = []
            for pv in payloads:
                for sig in canary_signals(pv, resp_body, headers=resp.get("headers") or {}, location=str(resp.get("headers", {}).get("location") or ""), target_url=template.url):
                    if sig not in signals:
                        signals.append(sig)
            signal_markers = extract_signal_markers(resp_body)
            norm = canonicalize_body(resp_body, payloads)
            baseline_like = bool(
                resp.get("status") == baseline_status and norm == baseline_norm and not signals
            )
            if norm == baseline_norm:
                signals = [
                    s
                    for s in signals
                    if s not in DETERMINISTIC_CONTENT_SIGNALS
                    and not s.startswith(BODY_CANARY_SIGNAL_PREFIXES)
                    and s != "possible_unescaped_xss_reflection"
                ]
            hit = {
                "payload": payloads[0],
                "extra_payloads": payloads[1:],
                "category": "multi-parameter",
                "technique": f"pairwise/multi-parameter probe ({'+'.join(names)})",
                "rationale": f"combined values for {', '.join(names)}",
                "status": resp.get("status"),
                "length": resp.get("length"),
                "words": len(resp_body.split()),
                "lines": resp_body.count("\n") + 1,
                "content_type": resp.get("content_type") or "",
                "location": resp.get("headers", {}).get("location", ""),
                "url": url,
                "baseline_status": baseline_status,
                "baseline_length": baseline_len,
                "delta_length": int(resp.get("length") or 0) - int(baseline_len or 0),
                "signals": signals,
                "signal_markers": signal_markers,
                "baseline_like": baseline_like,
                "reflected": any(p in resp_body or unquote(p) in resp_body for p in payloads if len(p) >= 3),
                "norm_hash": body_hash(norm),
                "shape_signature": response_shape_signature(resp_body, resp.get("content_type") or ""),
                "body_snippet": clean_body_snippet(resp_body, 320),
                "target_method": method,
                "target_label": target.label,
                "endpoint": target.endpoint,
                "param": f"{'+'.join(names)}",
                "target_location": "multi",
                "pairwise": {
                    "params": specs,
                    "values": vals,
                    "param_a": names[0],
                    "param_b": names[1],
                    "payload_a": payloads[0],
                    "payload_b": payloads[1],
                },
            }
            hit["score"] = ffuf_result_score(hit, {"status": baseline_status, "length": baseline_len})
            hits.append(hit)
            captured[payloads[0]] = (req, resp)
            worker.activity(
                intent_id,
                "multi_param_probe",
                target=url,
                payload=payloads[0][:120],
                status="signal" if signals else "no_signal",
                summary=f"combo {combo_idx + 1}/{len(combos)} HTTP {resp.get('status')} {resp.get('length')}B signals={','.join(signals)[:100]}",
            )
        enriched = sorted(hits, key=lambda h: h.get("score") or 0, reverse=True)
        anomalous = [h for h in enriched if not h.get("baseline_like") or h.get("signals")]
        findings_raw = promote_deterministic_findings(enriched, [], template.url)
        analysis_summary = ""
        if self.brain is not None and anomalous:
            try:
                selected = select_hits_for_brain(enriched, min(6, int(getattr(self.args, "max_analyze_hits", 8) or 8)))
                ctx = self._base_context(template, baseline, intent)
                ctx["multi_parameter"] = {"parameters": specs, "count": len(combos)}
                analysis, _ = self.brain.analyze_round(
                    ctx,
                    round_num=1,
                    hits=[hit_for_brain(h) for h in selected],
                    next_count=0,
                    avoid=[],
                    reasoning_tier="cheap",
                )
                analysis_summary = str(analysis.get("summary") or "")
                confirmed, _leads = split_model_findings(analysis.get("findings") or [])
                findings_raw = merge_findings(findings_raw, merge_findings([], confirmed))
                findings_raw = promote_deterministic_findings(enriched, findings_raw, template.url)
            except BrainError:
                pass
        findings_payload: List[Dict[str, Any]] = []
        for f in findings_raw[:6]:
            if not isinstance(f, dict):
                continue
            f_payload = str(f.get("payload") or "")
            hit = next((h for h in enriched if str(h.get("payload") or "") == f_payload), None)
            req_resp = captured.get(f_payload) or next(iter(captured.values()), (None, None))
            if req_resp[0] is None:
                continue
            req, resp = req_resp
            body = str(resp.get("body") or "")
            flag = (FLAG_RE.findall(body) or [""])[0]
            markers = [flag] if flag else []
            if hit:
                for val in (hit.get("signal_markers") or {}).values():
                    if isinstance(val, str) and 4 <= len(val) <= 200 and val not in markers:
                        markers.append(val)
            reproduce = {"status": resp.get("status"), "length": resp.get("length")}
            if markers:
                reproduce["contains"] = markers[:8]
            evidence_text = redact_sensitive_text(str(f.get("evidence") or ""))
            snippet = clean_body_snippet(body, 260)
            if flag and flag not in evidence_text:
                evidence_text += f" observed_flag={flag}"
            if snippet and snippet not in evidence_text:
                evidence_text += f" response_snippet={snippet[:200]}"
            findings_payload.append(
                {
                    "title": f.get("title") or "Multi-parameter vulnerability",
                    "severity": f.get("severity") or "info",
                    "category": f.get("category") or "generic",
                    "summary": str(f.get("evidence") or f.get("title") or "")[:600],
                    "payload": f.get("payload") or "",
                    "evidence_text": evidence_text[:1800],
                    "recommendation": f.get("recommendation") or "",
                    "confidence": f.get("confidence", 0.8),
                    "owasp_refs": f.get("owasp_refs") or derive_owasp_refs(str(f.get("category") or ""), str(f.get("title") or "")),
                    "verified": bool(resp.get("status")),
                    "poe": bool(flag or (hit and hit.get("signals"))),
                    "traffic": [
                        {
                            "request": req,
                            "response": resp,
                            "purpose": "proof",
                            "verified": bool(resp.get("status")),
                            "reproduce": reproduce,
                        }
                    ],
                    "reproduce": reproduce,
                    "reproduce_markers": markers,
                    "data": {"signals": list((hit or {}).get("signals") or []), "parameters": specs, **({"flag": flag} if flag else {})},
                    "flag": flag,
                }
            )
        endpoint_url = f"{urlparse(base_url).scheme}://{urlparse(base_url).netloc}{urlparse(base_url).path or '/'}"
        fact_summary = (
            f"Multi-parameter probes on {target.label} ({', '.join(names)}): "
            f"{len(combos)} combined probes, {len(anomalous)} anomalous, {len(findings_payload)} finding(s)"
        )
        fact = {
            "summary": fact_summary,
            "source": "observed",
            "verified": True,
            "data": {
                "surface_map": False,
                "target": template.url,
                "multi_parameter": True,
                "parameters": specs,
                "payload_count": len(combos),
                "anomalous_responses": len(anomalous),
                "finding_count": len(findings_payload),
                "analysis_summary": analysis_summary[:400],
                "top_hits": [
                    {
                        "payload": h.get("payload"),
                        "extra_payloads": h.get("extra_payloads"),
                        "status": h.get("status"),
                        "length": h.get("length"),
                        "signals": (h.get("signals") or [])[:5],
                    }
                    for h in enriched[:4]
                ],
            },
        }
        elapsed = round(time.monotonic() - started, 3)
        worker.activity(
            intent_id,
            "multi_param",
            target=base_url,
            status="completed",
            summary=f"multi-param {len(combos)} probes on {base_url} findings={len(findings_payload)} in {elapsed}s",
        )
        return {
            "status": "completed",
            "summary": fact_summary,
            "facts": [fact],
            "findings": findings_payload,
            "assets": [
                {
                    "url": endpoint_url,
                    "method": method,
                    "params": specs,
                    "tested": True,
                    "source": "multi-parameter",
                    "status": baseline_status,
                }
            ],
            "params_tested": specs,
            "payloads_tested": len(combos),
            "responses": len(combos),
            "signals": sum(1 for h in enriched if h.get("signals")),
            "duration_seconds": elapsed,
        }

    def _materialize(self, template: RequestTemplate, payload: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        keyword = template.keyword
        url = template.url.replace(keyword, payload) if keyword in template.url else template.url
        headers = {
            k: v.replace(keyword, payload) if keyword in v else v
            for k, v in effective_headers(template, self.primary, self.base_cookie)
        }
        data = template.data.replace(keyword, payload) if template.data is not None and keyword in str(template.data) else template.data
        resp = perform_request(
            template,
            self.primary,
            self.base_cookie,
            payload,
            timeout=self.args.timeout,
            verify_tls=self.verify_tls,
            result_url=url if template.fuzz_in_url() else None,
        )
        request = {
            "method": template.method,
            "url": url,
            "headers": headers,
            "body": data,
        }
        response = {
            "status": resp.get("status"),
            "headers": resp.get("headers") or {},
            "body": resp.get("body") or "",
            "length": resp.get("length"),
            "content_type": resp.get("content_type") or "",
            "error": resp.get("error") or "",
        }
        return request, response

    def _payload_plan(
        self,
        template: RequestTemplate,
        baseline: Dict[str, Any],
        intent: Dict[str, Any],
        worker: Any,
        intent_id: str,
    ) -> Tuple[List[Dict[str, Any]], float, str]:
        data = intent.get("data") or {}
        keyword = template.keyword
        count = max(3, min(12, int(getattr(self.args, "count", 8) or 8)))
        chain_stage = str(data.get("chain_stage") or "")
        # Knowledge vault match is candidate context only, never a gate.
        vault = getattr(self, "vault", None) or getattr(worker, "vault", None)
        vault_match: Dict[str, Any] = {}
        avoid_payloads: List[str] = []
        if vault is not None:
            try:
                spec = data.get("target_spec") if isinstance(data.get("target_spec"), dict) else {}
                try:
                    req_headers = dict(effective_headers(template, self.primary, self.base_cookie))
                except Exception:
                    req_headers = {}
                vault_target = {
                    "url": template.url,
                    "method": template.method,
                    "param": data.get("param") or spec.get("param") or getattr(template, "param", "") or "",
                    "location": data.get("location") or spec.get("location") or getattr(template, "location", "") or "",
                    "category": data.get("category") or "",
                    "title": intent.get("label") or data.get("focus") or "",
                    "signals": data.get("signals") if isinstance(data.get("signals"), list) else [],
                    "signal_family": data.get("signal_family") or "",
                    "headers": req_headers,
                }
                vault_match = vault.match(vault_target)
            except Exception:
                vault_match = {}
            if vault_match:
                self._vault_matches[intent_id] = vault_match
                store = getattr(self, "_findings_store_ref", None)
                for marker in vault_match.get("poc_markers") or []:
                    if not isinstance(marker, dict):
                        continue
                    fid = str(marker.get("finding_id") or "")
                    if not fid or store is None:
                        continue
                    try:
                        prior = store.get(fid) or {}
                        payload_txt = str(prior.get("payload") or "")
                    except Exception:
                        payload_txt = ""
                    if not payload_txt:
                        continue
                    if str(marker.get("status") or "") in ("failed", "fixed", "cannot_confirm") or marker.get("stale"):
                        if payload_txt not in avoid_payloads:
                            avoid_payloads.append(payload_txt)
                    # Attach prior payload as hint context only (never forced).
                    marker["prior_payload_hint"] = payload_txt[:200]
        raw_payloads = data.get("payloads") if isinstance(data.get("payloads"), list) else []
        normalized: List[Dict[str, Any]] = []
        if raw_payloads:
            enriched_raw: List[Any] = []
            for item in raw_payloads:
                if isinstance(item, str) and item.strip():
                    cat, tech = _payload_classify(item)
                    enriched_raw.append([item.strip(), cat, tech])
                elif isinstance(item, dict) and item.get("payload"):
                    cat = str(item.get("category") or "")
                    tech = str(item.get("technique") or "")
                    if not cat or cat in ("generic", "unknown"):
                        cat, default_tech = _payload_classify(str(item.get("payload")))
                        tech = tech or default_tech
                    record = {
                        "payload": str(item.get("payload")),
                        "category": cat,
                        "technique": tech,
                        "rationale": str(item.get("rationale") or ""),
                    }
                    if item.get("chain_stage"):
                        record["chain_stage"] = str(item.get("chain_stage"))
                    enriched_raw.append(record)
                elif isinstance(item, (list, tuple)) and item:
                    cat = str(item[1]) if len(item) > 1 and item[1] else _payload_classify(str(item[0]))[0]
                    tech = str(item[2]) if len(item) > 2 and item[2] else _payload_classify(str(item[0]))[1]
                    enriched_raw.append([str(item[0]), cat, tech])
            try:
                normalized = normalize_payloads(
                    enriched_raw or raw_payloads,
                    count=count,
                    keyword=keyword,
                    url_position=template.fuzz_in_url(),
                    avoid=avoid_payloads,
                )
            except Exception:
                normalized = []
        source = "intent_payloads" if normalized else ""
        brain_seconds = 0.0
        if not normalized and self.brain is not None:
            focus = str(data.get("focus") or intent.get("label") or "broad web vulnerability discovery")[:500]
            ctx = self._base_context(template, baseline, intent)
            extra_rules = "Stay non-destructive; verify with observable response evidence."
            if vault_match:
                ctx["vault_matches"] = {
                    "hint_only": True,
                    "auto_promote": False,
                    "requires_evidence_gate": True,
                    "target_key": vault_match.get("target_key") or {},
                    "seeds": (vault_match.get("seeds") or [])[:5],
                    "poc_markers": (vault_match.get("poc_markers") or [])[:5],
                }
                extra_rules += (
                    " VAULT_HINTS: historical matches are candidate seeds only, never findings; "
                    "they must pass fresh canary_signals + evidence gate. A failed/stale historical "
                    "payload requires a new hypothesis, not a retry (see avoid list)."
                )
            t0 = time.monotonic()
            try:
                generated, _ = self.brain.generate_payloads(
                    ctx,
                    count=count,
                    focus=focus,
                    avoid=avoid_payloads,
                    extra_rules=extra_rules,
                )
                normalized = generated
                source = "brain"
            except BrainError as exc:
                worker.activity(
                    intent_id,
                    "payload_generation_fallback",
                    target=template.url,
                    status="warning",
                    summary=f"brain payload generation failed: {sanitize_error_message(exc)}",
                )
            brain_seconds += time.monotonic() - t0
        if not normalized:
            normalized = normalize_payloads(
                [[p, cat, tech] for p, cat, tech in GENERIC_CANARY_FALLBACK],
                count=count,
                keyword=keyword,
                url_position=template.fuzz_in_url(),
                avoid=avoid_payloads,
            )
            if not normalized and avoid_payloads:
                normalized = normalize_payloads(
                    synthetic_novel_payloads(count=count, url_position=template.fuzz_in_url()),
                    count=count,
                    keyword=keyword,
                    url_position=template.fuzz_in_url(),
                    avoid=avoid_payloads,
                )
            source = "generic_canaries" if not vault_match else "vault_fresh_hypothesis_canaries"
        if chain_stage:
            for p in normalized:
                if isinstance(p, dict):
                    p.setdefault("chain_stage", chain_stage)
        # U0 sequential judge-gated workflow: never auto-augment encoding or
        # prepend a polyglot / mixed-family batch.  The candidate pool is kept
        # internally; the worker receives exactly ONE normal single-family
        # payload and advances only through evidence-gated ledger decisions.
        spec = data.get("target_spec") if isinstance(data.get("target_spec"), dict) else {}
        point_info = point_from_template(
            template,
            {
                **(data if isinstance(data, dict) else {}),
                "param": data.get("param") or spec.get("param") or getattr(template, "param", "") or "",
                "location": data.get("location") or spec.get("location") or getattr(template, "location", "") or "",
            },
        )
        focus = str(data.get("focus") or intent.get("label") or "")
        pool = [dict(p) for p in normalized if isinstance(p, dict) and p.get("payload")]
        workflow_lock = getattr(self, "_workflow_lock", None)
        if workflow_lock is not None:
            with workflow_lock:
                if not hasattr(self, "_workflow_candidates") or self._workflow_candidates is None:
                    self._workflow_candidates = {}
                self._workflow_candidates[intent_id] = pool[: max(count, 8)]
        else:
            if not hasattr(self, "_workflow_candidates") or self._workflow_candidates is None:
                self._workflow_candidates = {}
            self._workflow_candidates[intent_id] = pool[: max(count, 8)]
        initial = select_normal_payload(
            point_info,
            focus=focus,
            candidates=pool,
            url_position=template.fuzz_in_url(),
        )
        if chain_stage:
            initial.setdefault("chain_stage", chain_stage)
        # Deduplicate the selected initial payload against this URL's history;
        # if already tried, pick the next fresh single-family candidate.
        with self._payload_lock:
            seen = self._seen_payloads.setdefault(template.url, set())
            selected = initial
            if str(selected.get("payload") or "") in seen:
                for cand in pool:
                    if str(cand.get("payload") or "") in seen:
                        continue
                    alt = select_normal_payload(point_info, focus=focus, candidates=[cand], url_position=template.fuzz_in_url())
                    if str(alt.get("payload") or "") not in seen:
                        selected = alt
                        break
            if chain_stage:
                selected.setdefault("chain_stage", chain_stage)
            seen.add(str(selected.get("payload") or ""))
        return [selected], brain_seconds, source

    # ------------------------------------------------------------------
    # U0 sequential judge-gated workflow helpers
    # ------------------------------------------------------------------
    def _get_workflow_ledger(self) -> TestLedger:
        lock = getattr(self, "_workflow_lock", None)
        if lock is not None:
            with lock:
                if getattr(self, "_workflow_ledger", None) is None:
                    path = os.path.join(self.work_root, "workflow", "parameter_ledger.json")
                    self._workflow_ledger = TestLedger(path, task_id=os.path.basename(os.path.abspath(self.work_root or "")))
                return self._workflow_ledger
        if getattr(self, "_workflow_ledger", None) is None:
            path = os.path.join(self.work_root, "workflow", "parameter_ledger.json")
            self._workflow_ledger = TestLedger(path, task_id=os.path.basename(os.path.abspath(self.work_root or "")))
        return self._workflow_ledger

    def _brain_select_next_test(
        self,
        ledger_entry: Dict[str, Any],
        baseline: Dict[str, Any],
        point: Dict[str, Any],
        focus: str,
    ) -> Optional[Dict[str, Any]]:
        brain = getattr(self, "brain", None)
        if brain is None or not hasattr(brain, "choose_next_test"):
            return None
        steps = list((ledger_entry or {}).get("steps") or [])
        if not steps:
            return None
        last = steps[-1]
        judgment = last.get("judgment") or {}
        if str(judgment.get("evidence_level") or "") == "inert":
            return None
        context = {
            "injection_point": point,
            "focus": focus[:400],
            "baseline": {
                k: baseline.get(k)
                for k in ("status", "length", "content_type", "shape_signature", "duration_ms")
                if k in baseline
            },
            "latest": {
                "stage": last.get("stage"),
                "payload": str(last.get("payload") or "")[:160],
                "category": last.get("category"),
                "signals": (judgment.get("signals") or [])[:8],
                "evidence_level": judgment.get("evidence_level"),
                "delta": {
                    k: (judgment.get("delta") or {}).get(k)
                    for k in ("delta_length", "status_after", "shape_changed", "body_changed", "timing_delta_ms")
                },
            },
            "ledger_steps": [
                {
                    "stage": st.get("stage"),
                    "payload": str(st.get("payload") or "")[:100],
                    "decision": st.get("decision"),
                    "signals": (st.get("judgment") or {}).get("signals") or [],
                }
                for st in steps[-6:]
            ],
            "skipped_stages": [
                (s.get("stage") if isinstance(s, dict) else str(s))
                for s in ((ledger_entry or {}).get("skipped_stages") or [])[-6:]
            ],
        }
        try:
            choice = brain.choose_next_test(
                context,
                ledger_entry=ledger_entry,
                focus=focus,
                tier="cheap",
            )
        except Exception as exc:
            worker_msg = sanitize_error_message(exc)
            try:
                if hasattr(self, "_workflow_events"):
                    self._workflow_events.append(worker_msg)
            except Exception:
                pass
            return None
        if isinstance(choice, dict) and choice.get("action") in ("send", "stop"):
            return choice
        return None

    def _enrich_single_step(
        self,
        template: RequestTemplate,
        target: FuzzTarget,
        baseline: Dict[str, Any],
        record: Dict[str, Any],
        request: Dict[str, Any],
        response: Dict[str, Any],
        judgment: Dict[str, Any],
        elapsed_ms: float,
    ) -> Dict[str, Any]:
        payload = str(record.get("payload") or "")
        body = str(response.get("body") or "")
        payloads = [payload]
        norm = canonicalize_body(body, payloads)
        headers = response.get("headers") if isinstance(response.get("headers"), dict) else {}
        location_header = str(response.get("location") or headers.get("location") or "")
        status = response.get("status")
        length = response.get("length")
        content_type = response.get("content_type") or headers.get("content-type") or ""
        signals: List[str] = []
        for probe_payload in payloads:
            for sig in canary_signals(
                probe_payload,
                body,
                headers=headers,
                location=location_header,
                target_url=template.url,
            ):
                if sig not in signals:
                    signals.append(sig)
        base_norm = baseline.get("norm_body", "")
        if norm == base_norm:
            signals = [
                s
                for s in signals
                if s not in DETERMINISTIC_CONTENT_SIGNALS
                and not s.startswith(BODY_CANARY_SIGNAL_PREFIXES)
                and s != "possible_unescaped_xss_reflection"
            ]
        # Content exposures already present in the baseline response are reported
        # once as baseline findings (with accurate attribution), not as if the
        # fuzz payload caused them.
        base_content_signals = set(
            canary_signals(
                "",
                str(baseline.get("_raw_body") or ""),
                headers=baseline.get("_raw_headers") or {},
                location=str(baseline.get("location") or ""),
                target_url=template.url,
            )
        )
        if base_content_signals:
            signals = [
                s
                for s in signals
                if not (s in DETERMINISTIC_CONTENT_SIGNALS and s in base_content_signals)
            ]
        # A denied baseline that becomes a successful response with a
        # session/token/cookie is a generic authentication-bypass signal.
        base_status_val = baseline.get("status")
        header_map = {str(k).lower(): str(v) for k, v in headers.items()}
        session_issued = bool(header_map.get("set-cookie")) or bool(
            re.search(
                r'(?i)(["\']?(?:token|jwt|access_?token|id_?token|refresh_?token|session|sessionid)["\']?\s*[:=]\s*["\']?[A-Za-z0-9._-]{8,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.)',
                body,
            )
        )
        if base_status_val in (401, 403) and isinstance(status, int) and 200 <= status < 300 and session_issued:
            if "possible_auth_bypass" not in signals:
                signals.append("possible_auth_bypass")
        if "possible_auth_bypass" in signals:
            signals = [s for s in signals if s != "sensitive_credential_material"]
        signal_markers = extract_signal_markers(body)
        reflected = bool((judgment.get("delta") or {}).get("reflection", {}).get("raw") or (judgment.get("delta") or {}).get("reflection", {}).get("encoded"))
        baseline_like = bool(
            status == baseline.get("status")
            and norm == base_norm
            and not signals
        )
        item: Dict[str, Any] = {
            "payload": payload,
            "category": str(record.get("category") or ""),
            "technique": str(record.get("technique") or ""),
            "rationale": str(record.get("rationale") or ""),
            "status": status,
            "length": length,
            "words": response.get("words", 0),
            "lines": response.get("lines", 0),
            "content_type": content_type,
            "location": location_header,
            "url": str(request.get("url") or template.url),
            "baseline_status": baseline.get("status"),
            "baseline_length": baseline.get("length"),
            "delta_length": int(length or 0) - int(baseline.get("length") or 0),
            "signals": signals,
            "signal_markers": signal_markers,
            "baseline_like": baseline_like,
            "reflected": reflected,
            "norm_hash": body_hash(norm),
            "shape_signature": response_shape_signature(body, content_type),
            "shape_changed": bool(
                baseline.get("shape_signature")
                and response_shape_signature(body, content_type) != baseline.get("shape_signature")
            ),
            "duration_ms": round(elapsed_ms, 2),
            "body_snippet": clean_body_snippet(body, 320),
            "fetch_error": str(response.get("error") or ""),
            "judge": {
                "evidence_level": judgment.get("evidence_level"),
                "decision": judgment.get("decision"),
                "signals": list(judgment.get("signals") or []),
                "predicates": list(judgment.get("predicates") or []),
                "rationale": judgment.get("rationale"),
                "stable_identical": bool(judgment.get("stable_identical")),
                "deterministic_500": bool(judgment.get("deterministic_500")),
            },
            "_request": copy.deepcopy(request),
            "_response": copy.deepcopy(response),
            "workflow_stage": str(record.get("workflow_stage") or ""),
        }
        meta = target.meta()
        for key in (
            "target_id",
            "target_label",
            "endpoint",
            "endpoint_id",
            "param",
            "location",
            "target_source",
            "target_method",
            "url_template",
            "risk_tags",
            "risk_score",
        ):
            if key not in meta:
                continue
            dest = "target_location" if key == "location" else key
            item[dest] = meta[key]
        item["score"] = ffuf_result_score(item, baseline)
        if signals:
            item["score"] = max(float(item.get("score") or 0.0), 80.0 * len(signals))
        return item

    def _capture_finding(
        self,
        template: RequestTemplate,
        finding: Dict[str, Any],
        hit: Optional[Dict[str, Any]],
        enriched: List[Dict[str, Any]],
        worker: Any = None,
    ) -> Dict[str, Any]:
        payload = str(finding.get("payload") or (hit or {}).get("payload") or "")
        # Evidence binding must use the exact payload that produced the signal.
        # Never bind an unrelated anomalous hit when payloads differ.
        if hit is not None and payload and str(hit.get("payload") or "") != payload:
            hit = None
        if not payload and enriched:
            payload = str(enriched[0].get("payload") or "")
        exact_request = (hit or {}).get("_request") if isinstance((hit or {}).get("_request"), dict) else None
        exact_response = (hit or {}).get("_response") if isinstance((hit or {}).get("_response"), dict) else None
        if exact_request and exact_response:
            request = copy.deepcopy(exact_request)
            response = copy.deepcopy(exact_response)
        else:
            request, response = self._materialize(template, payload)
            if worker is not None and hasattr(worker, "observe_response"):
                try:
                    worker.observe_response(request, response, source="capture")
                except Exception:
                    pass
        body = str(response.get("body") or "")
        flags = FLAG_RE.findall(body)
        flag = flags[0] if flags else ""
        markers: List[str] = []
        if flag:
            markers.append(flag)
        if hit:
            for val in (hit.get("signal_markers") or {}).values():
                if isinstance(val, str) and 4 <= len(val) <= 200 and val not in markers:
                    markers.append(val)
            for sig in hit.get("signals") or []:
                if isinstance(sig, str) and sig.startswith("possible_template_math_eval"):
                    markers.append("49")
        snippet = clean_body_snippet(body, 320)
        base_evidence = str(finding.get("evidence") or "")
        evidence_text = redact_sensitive_text(base_evidence)
        if flag and flag not in evidence_text:
            evidence_text = (evidence_text + f" observed_flag={flag}").strip()
        if snippet and snippet not in evidence_text:
            evidence_text = (evidence_text + f" response_snippet={snippet[:240]}").strip()
        reproduce: Dict[str, Any] = {
            "status": response.get("status"),
            "length": response.get("length"),
        }
        if markers:
            reproduce["contains"] = markers[:8]
        data = {"signals": list((hit or {}).get("signals") or [])}
        if hit and isinstance(hit.get("judge"), dict):
            data["judge_evidence"] = copy.deepcopy(hit.get("judge"))
        if hit and hit.get("workflow_stage"):
            data["workflow_stage"] = hit.get("workflow_stage")
        if flag:
            data["flag"] = flag
        verified = bool(response.get("status"))
        return {
            "title": finding.get("title") or "Confirmed vulnerability",
            "severity": finding.get("severity") or "info",
            "category": finding.get("category") or "generic",
            "summary": str(finding.get("evidence") or finding.get("title") or "")[:600],
            "payload": payload,
            "evidence_text": evidence_text[:1800],
            "recommendation": finding.get("recommendation") or "",
            "confidence": finding.get("confidence", 0.8),
            "owasp_refs": finding.get("owasp_refs") or derive_owasp_refs(
                str(finding.get("category") or ""), str(finding.get("title") or "")
            ),
            "verified": verified,
            "poe": bool(flag or (hit and (hit.get("signals") or not hit.get("baseline_like")))),
            "traffic": [
                {
                    "request": request,
                    "response": response,
                    "purpose": "proof",
                    "verified": verified,
                    "reproduce": reproduce,
                }
            ],
            "reproduce": reproduce,
            "reproduce_markers": markers[:8],
            "data": data,
            "flag": flag,
        }

    # ------------------------------------------------------------------
    # map intent
    # ------------------------------------------------------------------
    def _run_map(self, intent: Dict[str, Any], worker: Any) -> Dict[str, Any]:
        intent_id = intent["id"]
        started = time.monotonic()
        if getattr(self.args, "no_map", False):
            baseline = probe_baseline(self.tmpl, self.primary, self.base_cookie, self.args.timeout, self.verify_tls)
            specs: List[Dict[str, Any]] = []
            if self.tmpl.keyword in self.tmpl.url or self.tmpl.data is not None and self.tmpl.keyword in str(self.tmpl.data) or any(
                self.tmpl.keyword in v for _, v in self.tmpl.headers
            ):
                specs = [_template_spec_from_target(seed_fuzz_target(self.tmpl))]
            fact = {
                "summary": f"Mapping disabled; seed target prepared ({len(specs)} target)",
                "source": "worker",
                "verified": True,
                "data": {"surface_map": True, "targets": specs, "summary": {"endpoints": 1 if specs else 0, "parameters": len(specs)}},
            }
            assets = []
            if specs:
                assets.append(
                    {
                        "url": specs[0]["url"].replace(self.tmpl.keyword, "test"),
                        "method": specs[0].get("method") or "GET",
                        "tested": False,
                        "source": "seed",
                    }
                )
            worker.activity(intent_id, "map", target=self.tmpl.url, summary="mapping disabled by --no-map")
            return {
                "status": "completed",
                "summary": "mapping disabled; seed target prepared",
                "facts": [fact],
                "assets": assets,
                "duration_seconds": round(time.monotonic() - started, 3),
            }
        seed = {
            "url": self.tmpl.url,
            "method": self.tmpl.method,
            "headers": [list(h) for h in self.tmpl.headers],
            "data": self.tmpl.data,
            "keyword": self.tmpl.keyword,
        }
        request_headers = dict(effective_headers(self.tmpl, self.primary, self.base_cookie))
        worker.activity(intent_id, "map_start", target=self.tmpl.url, summary="mapping target surface (OpenAPI, links/forms, JS, robots/sitemap)")
        t0 = time.monotonic()
        exposure_session = None
        try:
            try:
                exposure_session = requests.Session()
                zipia_egress.govern_session(exposure_session, namespace="exposure")
            except Exception:
                exposure_session = None
            em = map_target_surface(
                seed,
                request_headers,
                timeout=max(3, min(int(self.args.timeout or 10), 12)),
                verify_tls=self.verify_tls,
                max_depth=max(0, int(getattr(self.args, "map_depth", 2) or 0)),
                max_pages=max(1, int(getattr(self.args, "map_max_pages", 20) or 20)),
                max_endpoints=max(1, int(getattr(self.args, "map_max_endpoints", 25) or 25)),
                max_targets=max(1, int(getattr(self.args, "map_max_targets", 20) or 20)),
                max_params_per_endpoint=max(1, int(getattr(self.args, "map_max_params", 8) or 8)),
                max_js_assets=max(0, int(getattr(self.args, "map_max_js_assets", 8) or 0)),
                pairwise_max=max(0, int(getattr(self.args, "pairwise_max", 6) or 0)),
                root_domain=os.environ.get("ZIPIA_V7_ROOT_DOMAIN") or None,
                historical_urls=os.environ.get("ZIPIA_V7_HISTORICAL_URLS_FILE") or None,
                outcome_feedback=getattr(self, "outcome_store", None),
                exposure_session=exposure_session,
                max_exposure_probes=int(os.environ.get("ZIPIA_V7_EXPOSURE_PROBES", "12") or 0),
            )
        except Exception as exc:
            msg = sanitize_error_message(exc)
            worker.activity(intent_id, "map_error", target=self.tmpl.url, status="error", summary=msg)
            return {
                "status": "failed",
                "summary": f"mapping failed: {msg}",
                "facts": [
                    {
                        "summary": f"Mapping failed: {msg}",
                        "source": "worker",
                        "verified": True,
                        "data": {"surface_map": True, "error": msg, "targets": []},
                    }
                ],
                "assets": [],
                "duration_seconds": round(time.monotonic() - started, 3),
            }
        finally:
            if exposure_session is not None:
                try:
                    exposure_session.close()
                except Exception:
                    pass
        self._surface_cache = em
        if self.coverage_ledger is not None:
            try:
                self.coverage_ledger.record_mapping(em, auth_contexts=self._identities_public())
            except Exception:
                pass
        if str(em.get("status") or "").lower() == "failed" and not (em.get("targets") or em.get("endpoints")):
            err = str(em.get("error") or (em.get("errors") or ["mapping failed"])[0])
            worker.activity(intent_id, "map_unreachable", target=self.tmpl.url, status="error", summary=err)
            return {
                "status": "failed",
                "summary": f"mapping failed fast: {err}",
                "facts": [
                    {
                        "summary": f"Mapping failed fast (unreachable): {err}",
                        "source": "observed",
                        "verified": True,
                        "data": {"surface_map": True, "error": err, "targets": [], "unreachable": True},
                    }
                ],
                "assets": [],
                "duration_seconds": round(time.monotonic() - started, 3),
            }
        specs = list(em.get("targets") or [])
        if not specs and (
            self.tmpl.keyword in self.tmpl.url
            or self.tmpl.data is not None and self.tmpl.keyword in str(self.tmpl.data)
            or any(self.tmpl.keyword in v for _, v in self.tmpl.headers)
        ):
            specs = [_template_spec_from_target(seed_fuzz_target(self.tmpl))]
        summary = em.get("summary") or {}
        endpoints = em.get("endpoints") or []
        assets: List[Dict[str, Any]] = []
        for ep in endpoints:
            if not isinstance(ep, dict):
                continue
            url = str(ep.get("url") or "")
            if not url:
                origin = str(em.get("origin") or "")
                path = str(ep.get("path") or "/")
                url = origin.rstrip("/") + (path if path.startswith("/") else "/" + path)
            url = url.replace(self.tmpl.keyword, "test")
            assets.append(
                {
                    "url": url,
                    "method": str(ep.get("method") or "GET").upper(),
                    "params": ep.get("params") or [],
                    "tested": False,
                    "source": "map",
                    "status": ep.get("status"),
                    "risk_tags": list(ep.get("tags") or []),
                    "risk_score": ep.get("risk_score") or 0,
                }
            )
        if not assets and specs:
            for spec in specs[:10]:
                spec_url = str(spec.get("url") or "").replace(self.tmpl.keyword, "test")
                if spec_url:
                    assets.append(
                        {
                            "url": spec_url,
                            "method": str(spec.get("method") or "GET").upper(),
                            "params": [{"name": spec.get("param"), "location": spec.get("location")}]
                            if spec.get("param")
                            else [],
                            "tested": False,
                            "source": "map-target",
                        }
                    )
        compact_endpoints = [
            {
                "id": ep.get("id"),
                "method": ep.get("method"),
                "path": ep.get("path"),
                "url": ep.get("url"),
                "status": ep.get("status"),
                "tags": (ep.get("tags") or [])[:8],
                "params": [
                    {
                        "name": p.get("name"),
                        "location": p.get("location"),
                        "tags": (p.get("tags") or [])[:6],
                    }
                    for p in (ep.get("params") or [])[:12]
                    if isinstance(p, dict)
                ],
            }
            for ep in endpoints[:40]
            if isinstance(ep, dict)
        ]
        compact_specs = []
        for spec in specs:
            if not isinstance(spec, dict):
                continue
            s = dict(spec)
            compact_specs.append(
                {
                    "id": s.get("id"),
                    "label": s.get("label"),
                    "method": s.get("method"),
                    "url": s.get("url"),
                    "headers": s.get("headers"),
                    "data": s.get("data"),
                    "keyword": s.get("keyword") or self.tmpl.keyword,
                    "endpoint": s.get("endpoint"),
                    "endpoint_id": s.get("endpoint_id"),
                    "param": s.get("param"),
                    "location": s.get("location"),
                    "source": s.get("source"),
                    "tags": s.get("tags") or s.get("risk_tags") or [],
                    "risk_score": s.get("risk_score") or 0,
                }
            )
        fact = {
            "summary": (
                f"Mapped target surface: {summary.get('urls', len(em.get('urls') or []))} URL(s), "
                f"{summary.get('endpoints', len(endpoints))} endpoint(s), "
                f"{summary.get('url_parameters', len(em.get('url_parameters') or []))} URL parameter(s), "
                f"{summary.get('parameters', 0)} parameter(s), {len(compact_specs)} fuzz target(s)"
            ),
            "source": "worker",
            "verified": True,
            "data": {
                "surface_map": True,
                "origin": em.get("origin"),
                "summary": summary,
                "endpoints": compact_endpoints,
                "urls": (em.get("urls") or [])[:60],
                "url_parameters": (em.get("url_parameters") or [])[:40],
                "parameters": (em.get("parameters") or [])[:60],
                "custom_headers": (em.get("custom_headers") or [])[:20],
                "relationships": (em.get("relationships") or [])[:20],
                "targets": compact_specs,
                **({"testability": (em.get("testability") or {}).get("summary")} if em.get("testability") else {}),
                **({"discovery": (em.get("discovery") or {}).get("summary")} if em.get("discovery") else {}),
            },
        }
        elapsed = round(time.monotonic() - started, 3)
        worker.activity(
            intent_id,
            "map",
            target=self.tmpl.url,
            summary=f"mapped urls={len(em.get('urls') or [])} endpoints={len(endpoints)} params={summary.get('parameters', 0)} targets={len(compact_specs)} in {elapsed}s",
            extra={"elapsed_seconds": elapsed, "origins": [em.get("origin")]},
        )
        return {
            "status": "completed",
            "summary": fact["summary"],
            "facts": [fact],
            "assets": assets,
            "responses": len(endpoints),
            "payloads_tested": 0,
            "duration_seconds": elapsed,
        }

    def _response_exposure_finding(
        self,
        request: Dict[str, Any],
        response: Dict[str, Any],
        target_url: str = "",
        payload: str = "",
        extra_data: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        """Evidence-bound finding for flag/credential exposure in any response."""
        if not isinstance(response, dict) or not response.get("status"):
            return None
        body = str(response.get("body") or "")
        if not body:
            return None
        headers = response.get("headers") if isinstance(response.get("headers"), dict) else {}
        location = str(response.get("location") or headers.get("location") or "")
        all_signals = canary_signals(
            payload or "",
            body,
            headers=headers,
            location=location,
            target_url=target_url,
        )
        sensitive = [
            sig
            for sig in all_signals
            if sig in ("flag_exposure", "sensitive_credential_material", "private_key_material")
        ]
        if not sensitive:
            return None
        flag = (FLAG_RE.findall(body) or [""])[0]
        markers: List[str] = []
        if flag:
            markers.append(flag)
        if "sensitive_credential_material" in sensitive:
            extracted = extract_signal_markers(body)
            if extracted.get("sensitive_credential_material"):
                markers.append(str(extracted["sensitive_credential_material"]))
        if "private_key_material" in sensitive:
            extracted = extract_signal_markers(body)
            if extracted.get("private_key_material"):
                markers.append(str(extracted["private_key_material"]))
        req_url = str((request or {}).get("url") or target_url or "")
        path = urlparse(req_url).path or "/"
        if "flag_exposure" in sensitive:
            title = f"Flag-shaped sensitive token exposed in HTTP response at {path}"
        elif "sensitive_credential_material" in sensitive:
            title = f"Sensitive credential material exposed in HTTP response at {path}"
        else:
            title = f"Private key material exposed in HTTP response at {path}"
        snippet = clean_body_snippet(body, 240)
        evidence_text = f"HTTP {response.get('status')} {response.get('length')}B; signals={', '.join(sensitive)}; snippet={snippet!r}"
        reproduce: Dict[str, Any] = {"status": response.get("status"), "length": response.get("length")}
        if markers:
            reproduce["contains"] = markers[:8]
        data: Dict[str, Any] = {"signals": list(sensitive), "deterministic": True}
        if isinstance(extra_data, dict):
            data.update(copy.deepcopy(extra_data))
        if flag:
            data["flag"] = flag
        return {
            "title": title,
            "severity": "high",
            "category": "sensitive_data_exposure",
            "summary": evidence_text[:600],
            "payload": str(payload or ""),
            "evidence_text": redact_sensitive_text(evidence_text)[:1800],
            "recommendation": (
                "Remove sensitive tokens/credentials from public responses, rotate exposed values, "
                "and enforce access control on the data source."
            ),
            "confidence": 0.93,
            "owasp_refs": derive_owasp_refs("sensitive_data_exposure", title),
            "verified": True,
            "poe": True,
            "deterministic": True,
            "traffic": [
                {
                    "request": copy.deepcopy(request or {}),
                    "response": copy.deepcopy(response or {}),
                    "purpose": "proof",
                    "verified": True,
                    "reproduce": reproduce,
                }
            ],
            "reproduce": reproduce,
            "reproduce_markers": markers[:8],
            "data": data,
            "flag": flag,
        }

    def _run_endpoint_probe(self, intent: Dict[str, Any], worker: Any) -> Dict[str, Any]:
        """Directly probe one mapped endpoint (coverage endpoint_unexecuted gap).

        Never remaps the surface; records exact execution/status/reachability.
        """
        intent_id = intent["id"]
        data = intent.get("data") or {}
        spec = data.get("target_spec") if isinstance(data.get("target_spec"), dict) else {}
        started = time.monotonic()
        target = self._make_template(intent)
        template = target.template
        url = str(spec.get("url") or data.get("url") or data.get("target") or template.url or "")
        url = url.replace(template.keyword, "test") if template.keyword in url else url
        method = str(spec.get("method") or data.get("method") or template.method or "GET").upper()
        headers = dict(effective_headers(template, self.primary, self.base_cookie))
        body = template.data
        timeout = getattr(self.args, "timeout", 10)
        req = {"method": method, "url": url, "headers": headers, "body": body}
        try:
            r = zipia_egress.request(
                method,
                url,
                headers=headers,
                data=body,
                timeout=timeout,
                allow_redirects=False,
                verify=self.verify_tls,
            )
            content = r.content or b""
            text = r.text if r.text is not None else content.decode("utf-8", "replace")
            resp = {
                "status": r.status_code,
                "headers": {str(k).lower(): v for k, v in r.headers.items()},
                "body": text,
                "length": len(content),
                "content_type": r.headers.get("content-type", ""),
                "location": r.headers.get("location", ""),
                "error": "",
                "duration_ms": round((time.monotonic() - started) * 1000.0, 2),
            }
        except requests.RequestException as exc:
            resp = {
                "status": 0,
                "headers": {},
                "body": "",
                "length": 0,
                "content_type": "",
                "error": str(exc)[:300],
                "duration_ms": round((time.monotonic() - started) * 1000.0, 2),
            }
        if hasattr(worker, "observe_response"):
            try:
                worker.observe_response(req, resp, elapsed_ms=resp.get("duration_ms"), source="endpoint_probe")
            except Exception:
                pass
        status_code = int(resp.get("status") or 0)
        endpoint_url = url.split("?", 1)[0]
        ledger = getattr(self, "coverage_ledger", None)
        if ledger is not None:
            try:
                ledger.record_endpoint_status(
                    url=url,
                    method=method,
                    path=urlparse(url).path or "/",
                    http_status=status_code,
                    executed=True,
                )
            except Exception:
                pass
        findings: List[Dict[str, Any]] = []
        exposure = self._response_exposure_finding(req, resp, target_url=url, payload="")
        if exposure:
            findings.append(exposure)
        reachable = status_code not in (0, 404, 410)
        summary = (
            f"Endpoint probe {method} {urlparse(url).path or '/'}: HTTP {status_code} "
            f"({resp.get('length', 0)}B){' reachable' if reachable else ' unreachable'}"
        )
        fact = {
            "summary": summary,
            "source": "observed",
            "verified": True,
            "data": {
                "surface_map": False,
                "target": url,
                "method": method,
                "endpoint": endpoint_url,
                "gap_type": "endpoint_unexecuted",
                "status": status_code,
                "reachable": reachable,
                "error": resp.get("error") or "",
                "length": resp.get("length"),
            },
        }
        worker.activity(
            intent_id,
            "endpoint_probe",
            target=url,
            status="completed" if status_code else "error",
            summary=summary,
            extra={"status": status_code, "reachable": reachable},
        )
        return {
            "status": "completed" if status_code else "failed",
            "summary": summary,
            "facts": [fact],
            "findings": findings,
            "assets": [
                {
                    "url": endpoint_url,
                    "method": method,
                    "tested": bool(reachable),
                    "source": "endpoint_probe",
                    "status": status_code,
                }
            ],
            "payloads_tested": 0,
            "responses": 1,
            "baseline": {
                "status": status_code,
                "length": resp.get("length"),
                "body": resp.get("body"),
                "headers": resp.get("headers"),
            },
            "duration_seconds": round(time.monotonic() - started, 3),
        }

    # ------------------------------------------------------------------
    # authz intent
    # ------------------------------------------------------------------
    def _run_primitive_tests(self, intent: Dict[str, Any], worker: Any) -> Dict[str, Any]:
        """Execute active header/cookie-JWT/JSON-body/JSON-auth primitives."""
        intent_id = intent["id"]
        started = time.monotonic()
        data = intent.get("data") or {}
        primitive = str(data.get("primitive") or "header").lower()
        target = self._make_template(intent)
        template = target.template
        base_url = template.url.replace(template.keyword, "zipia-baseline") if template.keyword in template.url else template.url
        method = str(template.method or "GET").upper()
        base_headers = dict(effective_headers(template, self.primary, self.base_cookie))
        base_body = (
            template.data.replace(template.keyword, "zipia-baseline")
            if template.data is not None and template.keyword in str(template.data)
            else template.data
        )
        timeout = getattr(self.args, "timeout", 10)

        def send(url: str, req_method: str, headers: Dict[str, str], body: Any) -> Tuple[Dict[str, Any], Dict[str, Any]]:
            t0 = time.perf_counter()
            try:
                r = zipia_egress.request(
                    req_method,
                    url,
                    headers=headers,
                    data=body,
                    timeout=timeout,
                    allow_redirects=False,
                    verify=self.verify_tls,
                )
                content = r.content or b""
                text = r.text if r.text is not None else content.decode("utf-8", "replace")
                resp = {
                    "status": r.status_code,
                    "headers": {str(k).lower(): v for k, v in r.headers.items()},
                    "body": text,
                    "length": len(content),
                    "content_type": r.headers.get("content-type", ""),
                    "location": r.headers.get("location", ""),
                    "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                    "error": "",
                }
            except requests.RequestException as exc:
                resp = {"status": 0, "headers": {}, "body": "", "length": 0, "content_type": "", "error": str(exc)[:300]}
            req = {"method": req_method, "url": url, "headers": dict(headers), "body": body}
            if hasattr(worker, "observe_response"):
                try:
                    worker.observe_response(req, resp, elapsed_ms=resp.get("duration_ms"), source=f"primitive:{primitive}")
                except Exception:
                    pass
            return req, resp

        baseline_req, baseline_resp = send(base_url, method, base_headers, base_body)
        base_summary = workflow_baseline_summary(baseline_resp)
        primitive_findings: List[Dict[str, Any]] = []
        seen_exposure_keys: set = set()
        baseline_exposure = self._response_exposure_finding(
            baseline_req, baseline_resp, target_url=base_url, payload="", extra_data={"primitive": primitive}
        )
        if baseline_exposure:
            primitive_findings.append(baseline_exposure)
            seen_exposure_keys.add(tuple(sorted(baseline_exposure.get("data", {}).get("signals") or [])))
        tests: List[Dict[str, Any]] = []
        headers_tested: List[str] = []
        cookies_tested: List[str] = []
        if primitive == "header":
            names = data.get("header_names") if isinstance(data.get("header_names"), list) else []
            tests = active_header_injection_tests(names or [], max_tests=int(data.get("max_tests") or 8))
        elif primitive == "cookie_jwt":
            set_cookies = parse_set_cookies(baseline_resp.get("headers") or {})
            if not set_cookies:
                cookie_header = base_headers.get("Cookie") or base_headers.get("cookie") or ""
                cookies = []
                for part in str(cookie_header).split(";"):
                    if "=" in part:
                        n, v = part.strip().split("=", 1)
                        cookies.append({"name": n.strip(), "value": v.strip(), "looks_like_jwt": v.count(".") == 2 and len(v) > 20})
                if not cookies:
                    for ident in (self.primary, self.secondary):
                        for cname, cval in ((ident.cookies if ident else {}) or {}).items():
                            cookies.append({"name": str(cname), "value": str(cval), "looks_like_jwt": str(cval).count(".") == 2 and len(str(cval)) > 20})
                set_cookies = cookies
            tests = cookie_jwt_tests(set_cookies, max_tests=int(data.get("max_tests") or 6))
        elif primitive == "json_body":
            raw_json_tests = data.get("json_body_tests") if isinstance(data.get("json_body_tests"), list) else []
            if raw_json_tests:
                tests = [dict(t) for t in raw_json_tests if isinstance(t, dict)]
            else:
                params = data.get("json_params") if isinstance(data.get("json_params"), list) else []
                if not params:
                    spec = data.get("target_spec") if isinstance(data.get("target_spec"), dict) else {}
                    if spec.get("param"):
                        params = [spec.get("param")]
                    else:
                        try:
                            parsed_body = json.loads(str(base_body or "{}"))
                            if isinstance(parsed_body, dict):
                                params = list(parsed_body.keys())[:4]
                        except Exception:
                            params = []
                for pname in params:
                    tests.extend(json_body_param_tests(base_body, str(pname)))
        elif primitive == "json_auth":
            endpoints = data.get("endpoints") if isinstance(data.get("endpoints"), list) else []
            if not endpoints and base_url.startswith(("http://", "https://")):
                endpoints = [{"url": base_url, "method": method}]
            username = str(getattr(self.primary, "username", "") or "") if self.primary else ""
            password = str(getattr(self.primary, "password", "") or "") if self.primary else ""
            tests = json_auth_tests(endpoints or None, username=username, password=password, base_url=base_url, max_tests=int(data.get("max_tests") or 6))
        else:
            # Unknown primitive: keep bounded generic request-header tests.
            tests = active_header_injection_tests(data.get("header_names") or [], max_tests=4)

        enriched_steps: List[Dict[str, Any]] = []
        findings: List[Dict[str, Any]] = list(primitive_findings)
        for test in tests:
            t_url = str(test.get("url") or base_url)
            t_method = str(test.get("method") or method).upper()
            t_headers = dict(base_headers)
            if isinstance(test.get("headers"), dict):
                t_headers.update({str(k): str(v) for k, v in test["headers"].items()})
            if test.get("header_name"):
                t_headers[str(test["header_name"])] = str(test.get("header_value") or test.get("payload") or "")
            if test.get("cookie_name"):
                cname = str(test["cookie_name"])
                cval = str(test.get("header_value") or "").split("=", 1)[-1]
                bases = t_headers.get("Cookie") or t_headers.get("cookie") or ""
                parts = [x.strip() for x in bases.split(";") if x.strip() and not x.strip().startswith(f"{cname}=")]
                parts.append(f"{cname}={cval}")
                t_headers["Cookie"] = "; ".join(parts)
                if header_name := test.get("header_name"):
                    t_headers[str(header_name)] = f"{cname}={cval}"
            t_body = test.get("body") if test.get("body") is not None else base_body
            if test.get("primitive") == "json_body" and isinstance(test.get("body"), str):
                t_headers.setdefault("Content-Type", "application/json")
            req, resp = send(t_url, t_method, t_headers, t_body)
            judgment = evaluate_primitive_response(
                base_summary,
                resp,
                str(test.get("payload") or ""),
                primitive=primitive,
                baseline_headers=baseline_resp.get("headers") or {},
            )
            test_exposure = self._response_exposure_finding(
                req,
                resp,
                target_url=t_url,
                payload=str(test.get("payload") or ""),
                extra_data={"primitive": primitive},
            )
            if test_exposure:
                exp_key = tuple(sorted(test_exposure.get("data", {}).get("signals") or []))
                if exp_key not in seen_exposure_keys:
                    seen_exposure_keys.add(exp_key)
                    findings.append(test_exposure)
            if test.get("header_name"):
                headers_tested.append(str(test["header_name"]))
            if test.get("cookie_name"):
                cookies_tested.append(str(test["cookie_name"]))
            step = {
                "stage": str(test.get("mutation") or test.get("technique") or primitive),
                "payload": str(test.get("payload") or "")[:240],
                "category": primitive,
                "technique": str(test.get("technique") or ""),
                "expected_observable": str(test.get("expected_observable") or ""),
                "rationale": str(test.get("rationale") or ""),
                "request": req,
                "response": resp,
                "judgment": judgment,
                "primitive_test": test,
            }
            enriched_steps.append(step)
            strong = str(judgment.get("evidence_level")) == "strong"
            if strong and (judgment.get("signals") or []):
                signals = list(judgment.get("signals") or [])
                if primitive == "header":
                    title = f"Request header handling anomaly ({test.get('header_name')}) on {urlparse(t_url).path or t_url}"
                    category = "header_injection"
                    severity = "medium"
                elif primitive == "cookie_jwt":
                    title = f"Cookie/JWT mutation accepted ({test.get('cookie_name') or 'cookie'})"
                    category = "authentication"
                    severity = "high" if "cookie_jwt_auth_bypass" in signals else "medium"
                else:
                    title = f"JSON-body parameter anomaly on {urlparse(t_url).path or t_url}"
                    category = "input_handling"
                    severity = "medium"
                markers = [s for s in signals if isinstance(s, str) and len(s) <= 120]
                reproduce = {"status": resp.get("status"), "length": resp.get("length")}
                if markers:
                    reproduce["contains"] = markers[:8]
                traffic = [
                    {
                        "request": req,
                        "response": resp,
                        "purpose": "proof",
                        "verified": True,
                        "reproduce": reproduce,
                    }
                ]
                findings.append(
                    {
                        "title": title,
                        "severity": severity,
                        "category": category,
                        "summary": f"{test.get('technique')}: {judgment.get('rationale')}",
                        "payload": str(test.get("payload") or "")[:500],
                        "evidence_text": (
                            f"HTTP {resp.get('status')} {resp.get('length')}B; signals={', '.join(signals)[:200]}; "
                            f"request {t_method} {t_url[:200]}"
                        ),
                        "recommendation": "Validate and canonicalize untrusted headers/cookies/JSON fields server-side; enforce authorization on every request.",
                        "confidence": 0.86,
                        "verified": True,
                        "poe": True,
                        "traffic": traffic,
                        "reproduce": reproduce,
                        "reproduce_markers": markers[:8],
                        "data": {
                            "signals": signals,
                            "primitive": primitive,
                            "header_name": test.get("header_name") or "",
                            "endpoint": urlparse(t_url).path or t_url,
                        },
                    }
                )
        elapsed = round(time.monotonic() - started, 3)
        strong_count = sum(
            1 for s in enriched_steps if str((s.get("judgment") or {}).get("evidence_level")) == "strong"
        )
        fact_summary = (
            f"Active {primitive} primitive tested {len(tests)} case(s): "
            f"{strong_count} strong signal(s)"
        )
        fact = {
            "summary": fact_summary,
            "source": "observed",
            "verified": True,
            "data": {
                "surface_map": False,
                "target": base_url,
                "method": method,
                "primitive": primitive,
                "payload_count": len(tests),
                "headers_tested": sorted(set(headers_tested))[:20],
                "cookies_tested": sorted(set(cookies_tested))[:20],
                "steps": [
                    {
                        "stage": s["stage"],
                        "payload": s["payload"][:120],
                        "expected_observable": s["expected_observable"][:160],
                        "evidence_level": (s.get("judgment") or {}).get("evidence_level"),
                        "decision": (s.get("judgment") or {}).get("decision"),
                        "signals": (s.get("judgment") or {}).get("signals") or [],
                    }
                    for s in enriched_steps[:10]
                ],
            },
        }
        endpoint_url = f"{urlparse(base_url).scheme}://{urlparse(base_url).netloc}{urlparse(base_url).path or '/'}"
        assets = [
            {
                "url": endpoint_url,
                "method": method,
                "tested": True,
                "source": f"primitive:{primitive}",
                "status": baseline_resp.get("status"),
            }
        ]
        worker.activity(
            intent_id,
            "primitive",
            target=base_url,
            status="completed",
            summary=fact_summary,
            extra={"primitive": primitive, "headers_tested": len(set(headers_tested)), "cookies_tested": len(set(cookies_tested))},
        )
        return {
            "status": "completed",
            "summary": fact_summary,
            "facts": [fact],
            "findings": findings,
            "assets": assets,
            "payloads_tested": len(tests),
            "responses": len(tests) + 1,
            "signals": sum(1 for s in enriched_steps if (s.get("judgment") or {}).get("signals")),
            "headers_tested": sorted(set(headers_tested)),
            "cookies_tested": sorted(set(cookies_tested)),
            "primitive": primitive,
            "duration_seconds": elapsed,
        }

    def _run_authz(self, intent: Dict[str, Any], worker: Any) -> Dict[str, Any]:
        if not self.secondary or not (self.secondary.authenticated or self.secondary.cookies or self.secondary.headers):
            return self._run_fuzz(intent, worker)
        intent_id = intent["id"]
        started = time.monotonic()
        data = intent.get("data") or {}
        target = str(data.get("target") or data.get("url") or self.tmpl.url or "")
        keyword = str(data.get("keyword") or self.tmpl.keyword or "FUZZ")
        raw_ids = data.get("payloads") if isinstance(data.get("payloads"), list) else []
        ids = [str(x) for x in raw_ids if str(x).strip()][:3] or ["1", "2"]
        base_method = str(data.get("method") or self.tmpl.method or "GET").upper()
        base_headers = [(str(k), str(v)) for k, v in (data.get("headers") if isinstance(data.get("headers"), list) else self.tmpl.headers)]
        assets: List[Dict[str, Any]] = []
        findings: List[Dict[str, Any]] = []
        tested = 0
        for candidate in ids:
            if keyword in target:
                url = target.replace(keyword, candidate)
            else:
                # Allow concrete resource URLs: replace a numeric path segment for each candidate.
                p_url = urlparse(target)
                segs = (p_url.path or "/").split("/")
                replaced = False
                for i in range(len(segs) - 1, -1, -1):
                    if segs[i].isdigit():
                        segs[i] = str(candidate)
                        replaced = True
                        break
                if replaced:
                    url = p_url._replace(path="/".join(segs)).geturl()
                elif candidate == ids[0]:
                    url = target
                else:
                    continue
            req_primary_headers = dict(base_headers)
            for k, v in self.primary.headers.items():
                req_primary_headers[k] = v
            cookie = merge_cookie_header(self.base_cookie, self.primary)
            if cookie:
                req_primary_headers["Cookie"] = cookie
            req_secondary_headers = dict(base_headers)
            for k, v in self.secondary.headers.items():
                req_secondary_headers[k] = v
            cookie2 = merge_cookie_header(self.base_cookie, self.secondary)
            if cookie2:
                req_secondary_headers["Cookie"] = cookie2

            def send(headers: Dict[str, str]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
                try:
                    r = zipia_egress.request(
                        base_method,
                        url,
                        headers=headers,
                        data=data.get("data"),
                        timeout=self.args.timeout,
                        allow_redirects=False,
                        verify=self.verify_tls,
                    )
                    body = r.text if r.text is not None else (r.content or b"").decode("utf-8", "replace")
                    resp = {
                        "status": r.status_code,
                        "headers": {k.lower(): v for k, v in r.headers.items()},
                        "body": body,
                        "length": len(r.content or b""),
                        "content_type": r.headers.get("content-type", ""),
                        "error": "",
                    }
                except requests.RequestException as exc:
                    resp = {"status": 0, "headers": {}, "body": "", "length": 0, "content_type": "", "error": str(exc)[:300]}
                req = {"method": base_method, "url": url, "headers": dict(headers), "body": data.get("data")}
                if hasattr(worker, "observe_response"):
                    try:
                        worker.observe_response(req, resp, source="authz")
                    except Exception:
                        pass
                return req, resp

            p_req, p_resp = send(req_primary_headers)
            s_req, s_resp = send(req_secondary_headers)
            anon_req, anon_resp = send(dict(base_headers))
            tested += 1
            denied_p = response_is_denied(int(p_resp.get("status") or 0), str(p_resp.get("body") or ""))
            denied_s = response_is_denied(int(s_resp.get("status") or 0), str(s_resp.get("body") or ""))
            denied_a = response_is_denied(int(anon_resp.get("status") or 0), str(anon_resp.get("body") or ""))
            p_body = str(p_resp.get("body") or "")
            s_body = str(s_resp.get("body") or "")
            similar_secondary = bool(
                s_body and p_body and (abs(len(s_body) - len(p_body)) <= max(32, int(0.1 * max(1, len(p_body)))) or token_jaccard(p_body[:4000], s_body[:4000]) >= 0.55)
            )
            if not denied_p and not denied_s and similar_secondary:
                flag = (FLAG_RE.findall(s_body) or FLAG_RE.findall(p_body) or [""])[0]
                markers = [flag] if flag else []
                reproduce = {"status": s_resp.get("status"), "length": s_resp.get("length")}
                if markers:
                    reproduce["contains"] = markers
                findings.append(
                    {
                        "title": f"Cross-user accessible resource at {urlparse(url).path or url}",
                        "severity": "high",
                        "category": "broken-access-control",
                        "summary": f"Secondary identity accessed the same resource as primary (HTTP {s_resp.get('status')}, {s_resp.get('length')}B)",
                        "payload": str(candidate),
                        "evidence_text": (
                            f"primary HTTP {p_resp.get('status')} {p_resp.get('length')}B; "
                            f"secondary HTTP {s_resp.get('status')} {s_resp.get('length')}B; "
                            f"similar_body={similar_secondary}"
                            + (f" observed_flag={flag}" if flag else "")
                        ),
                        "recommendation": "Enforce object-level authorization server-side for every request.",
                        "confidence": 0.9,
                        "verified": True,
                        "poe": True,
                        "traffic": [
                            {"request": p_req, "response": p_resp, "purpose": "proof", "verified": True, "reproduce": reproduce},
                            {"request": s_req, "response": s_resp, "purpose": "proof", "verified": True, "reproduce": reproduce},
                        ],
                        "reproduce": reproduce,
                        "reproduce_markers": markers,
                        "data": {"flag": flag} if flag else {},
                        "flag": flag,
                    }
                )
                worker.activity(intent_id, "authz_finding", target=url, summary=f"cross-user access confirmed on {url}", status="finding")
            else:
                worker.activity(
                    intent_id,
                    "authz_probe",
                    target=url,
                    status="no_finding",
                    summary=f"primary={p_resp.get('status')} secondary={s_resp.get('status')} anonymous={anon_resp.get('status')}",
                )
            assets.append({"url": url, "method": base_method, "tested": True, "source": "authz"})
        fact = {
            "summary": f"Authorization differential tested {tested} URL(s): {len(findings)} finding(s)",
            "source": "observed",
            "verified": True,
            "data": {"target": target, "tested": tested, "findings": len(findings), "surface_map": False},
        }
        return {
            "status": "completed",
            "summary": fact["summary"],
            "facts": [fact],
            "findings": findings,
            "assets": assets,
            "payloads_tested": tested * 3,
            "responses": tested * 3,
            "signals": len(findings),
            "auth_identities": [
                x
                for x in (
                    {"name": self.primary.name, "mode": "primary"} if self.primary else None,
                    {"name": self.secondary.name, "mode": "secondary"} if self.secondary else None,
                    {"name": "anonymous", "mode": "anonymous"},
                )
                if x
            ],
            "duration_seconds": round(time.monotonic() - started, 3),
        }

    # ------------------------------------------------------------------
    # chain/combo intent: replay stored PoC once, then branch families
    # ------------------------------------------------------------------
    def _replay_stored_request(self, request: Dict[str, Any]) -> Dict[str, Any]:
        method = str(request.get("method") or "GET").upper()
        url = str(request.get("url") or "")
        headers = request.get("headers") if isinstance(request.get("headers"), dict) else {}
        body = request.get("body")
        if not url:
            return {"status": 0, "headers": {}, "body": "", "length": 0, "content_type": "", "error": "missing replay url"}
        try:
            resp = zipia_egress.request(
                method,
                url,
                headers=headers,
                data=body,
                timeout=self.args.timeout,
                allow_redirects=False,
                verify=self.verify_tls,
            )
        except Exception as exc:
            return {"status": 0, "headers": {}, "body": "", "length": 0, "content_type": "", "error": str(exc)[:300]}
        content = resp.content or b""
        text = resp.text if resp.text is not None else content.decode("utf-8", "replace")
        return {
            "status": resp.status_code,
            "headers": {str(k).lower(): v for k, v in resp.headers.items()},
            "body": text,
            "length": len(content),
            "content_type": resp.headers.get("content-type", ""),
            "error": "",
        }

    def _chain_replay_outcome(self, finding: Dict[str, Any], resp: Dict[str, Any]) -> Tuple[bool, str, str]:
        """Return (still_live, vault_outcome, detail) from a single PoC replay."""
        status = int(resp.get("status") or 0)
        if resp.get("error") or not status:
            return False, "cannot_confirm", f"replay failed: {resp.get('error') or 'no HTTP status'}"
        poc = finding.get("poc") if isinstance(finding.get("poc"), dict) else {}
        reproduce = finding.get("reproduce") if isinstance(finding.get("reproduce"), dict) else {}
        data = finding.get("data") if isinstance(finding.get("data"), dict) else {}
        orig_response: Dict[str, Any] = {}
        for ref in finding.get("evidence_refs") or []:
            if not isinstance(ref, dict):
                continue
            candidate = ref.get("response") if isinstance(ref.get("response"), dict) else {}
            if candidate and int(candidate.get("status") or 0):
                orig_response = candidate
                if ref.get("purpose") in ("proof", "poe", "exploit"):
                    break
        markers: List[str] = []
        for val in (poc.get("expected_markers"), reproduce.get("contains"), reproduce.get("markers"),
                    reproduce.get("verify_contains"), data.get("verify_contains"), data.get("reproduce_markers")):
            if isinstance(val, list):
                markers.extend(str(x) for x in val if x)
            elif isinstance(val, str) and val:
                markers.append(val)
        if not markers:
            body_s = str(orig_response.get("body") or orig_response.get("body_snippet") or "")
            m = FLAG_RE.search(body_s)
            if m:
                markers.append(m.group(0))
        markers = list(dict.fromkeys(m for m in markers if m and len(m) <= 400))[:8]
        body = str(resp.get("body") or "")
        expected_status = poc.get("expected_status") or poc.get("response_status") or orig_response.get("status")
        try:
            expected_status = int(expected_status or 0)
        except (TypeError, ValueError):
            expected_status = 0
        # Identical/deterministic HTTP 500 is stable evidence: require
        # deterministic confirmation or one minimal disambiguating variant,
        # never an automatic cannot_confirm / blind family rotation.
        stable_500 = bool(
            status == 500
            and (expected_status == 500 or int(orig_response.get("status") or 0) == 500)
            and is_deterministic_500(orig_response or {"status": 500, "body": ""}, resp, str(finding.get("payload") or ""))
        )
        present = [m for m in markers if m in body] if markers else []
        if stable_500:
            return (
                True,
                "stable_500",
                f"deterministic HTTP 500 response is stable evidence ({len(present)}/{len(markers) if markers else 0} marker(s)); minimal same-class disambiguation required",
            )
        if markers:
            denied = status in (401, 403, 404, 410)
            if len(present) == len(markers) and not denied:
                return True, "confirmed", f"all {len(markers)} marker(s) still present (HTTP {status})"
            if not present and denied:
                return False, "fixed", f"marker(s) gone and HTTP {status}"
            if not present:
                return False, "failed", f"marker(s) gone (HTTP {status})"
            return False, "cannot_confirm", f"ambiguous markers {len(present)}/{len(markers)} (HTTP {status})"
        if expected_status and status == expected_status and status < 400:
            return True, "confirmed", f"response status still matches (HTTP {status})"
        if status in (401, 403, 404, 410):
            return False, "fixed", f"response denied/gone (HTTP {status})"
        if expected_status and status != expected_status:
            return False, "failed", f"response changed (HTTP {expected_status} -> {status})"
        return False, "cannot_confirm", f"response changed ambiguously (HTTP {status})"

    def _chain_target_spec(
        self,
        finding: Dict[str, Any],
        request: Dict[str, Any],
        fallback_data: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Preserve exact originating method/URL/param/location/headers/body."""
        fdata = finding.get("data") if isinstance(finding.get("data"), dict) else {}
        fdata = fdata if isinstance(fdata, dict) else {}
        method = str(request.get("method") or fdata.get("method") or fallback_data.get("method") or "GET").upper()
        url = str(request.get("url") or fdata.get("url") or fdata.get("target") or fallback_data.get("target") or "")
        body = request.get("body") if request.get("body") is not None else fdata.get("body")
        raw_headers = request.get("headers") if isinstance(request.get("headers"), dict) else {}
        param = str(fdata.get("param") or fallback_data.get("param") or "")
        location = str(fdata.get("location") or fallback_data.get("location") or "").lower()
        payload = str(finding.get("payload") or "")
        if not param and url:
            try:
                from urllib.parse import parse_qsl as _parse_qsl
                qnames = [k for k, _v in _parse_qsl(urlparse(url).query, keep_blank_values=True) if k]
                if qnames:
                    param = qnames[0]
                    location = location or "query"
            except Exception:
                pass
        if not param and isinstance(body, str):
            for hk, hv in raw_headers.items():
                if payload and payload in str(hv):
                    param = str(hk)
                    location = location or "header"
                    break
        keyword = "FUZZ"
        variants = [payload]
        if payload:
            for v in (quote(payload, safe=""), quote(payload, safe=""), unquote(payload), unquote_plus(payload)):
                if v and v not in variants:
                    variants.append(v)
        if url:
            for v in variants:
                if v and v in url:
                    url = url.replace(v, keyword)
                    break
        if body is not None:
            body_s = str(body)
            for v in variants:
                if v and v in body_s:
                    body_s = body_s.replace(v, keyword)
                    break
            else:
                if param:
                    # Preserve exact non-target body fields, only parameterize target key if present.
                    try:
                        parsed = json.loads(body_s)
                    except Exception:
                        parsed = None
                    if isinstance(parsed, dict) and param in parsed:
                        parsed[param] = keyword
                        body_s = json.dumps(parsed, ensure_ascii=False)
                    elif location == "form" and f"{param}=" in body_s:
                        body_s = re.sub(rf"(^|&){re.escape(param)}=[^&]*", lambda m: f"{m.group(1)}{param}={keyword}", body_s)
            body = body_s
        if keyword not in url and param:
            location = location or ("query" if "?" in url or body is None else "body")
            if location in ("query", "url", ""):
                url = _replace_query_param(url, param, keyword)
            elif body is None:
                # Non-query parameter location without a matching body/url token:
                # keep the originating URL and represent the parameter in spec.
                url = url
        headers_list: List[List[str]] = []
        for k, v in raw_headers.items():
            val = str(v)
            for variant in variants:
                if variant and variant in val:
                    val = val.replace(variant, keyword)
                    break
            headers_list.append([str(k), val])
        try:
            p = urlparse(url.replace(keyword, "zipia_probe"))
            endpoint = f"{p.scheme}://{p.netloc}{p.path or '/'}" if p.scheme and p.netloc else str(fallback_data.get("endpoint") or url)
        except Exception:
            endpoint = str(fallback_data.get("endpoint") or url)
        return {
            "id": f"chain-context-{_safe_label(str(finding.get('id') or ''))}",
            "label": f"{method} {urlparse(url).path or '/'} [{location or 'query'}:{param}]",
            "url": url,
            "method": method,
            "headers": headers_list,
            "data": body,
            "keyword": keyword,
            "param": param,
            "location": location or ("query" if param else ""),
            "endpoint": endpoint,
            "source": "chain-context-preserved",
        }

    @staticmethod
    def _chain_branch_duplicates_parent(
        request: Dict[str, Any],
        branch_data: Dict[str, Any],
        payload_records: List[Dict[str, Any]],
    ) -> bool:
        """True when the chain branch would reproduce the parent bound request."""
        try:
            kw = str(branch_data.get("keyword") or "FUZZ")
            first_payload = str((payload_records[0] if payload_records else {}).get("payload") or "")
            cand_url = str(branch_data.get("target") or branch_data.get("url") or "").replace(kw, first_payload)
            cand_body = branch_data.get("data")
            if cand_body is not None:
                cand_body = str(cand_body).replace(kw, first_payload)
            parent_url = str((request or {}).get("url") or "")
            parent_method = str((request or {}).get("method") or "GET").upper()
            parent_body = (request or {}).get("body")
            cand_method = str(branch_data.get("method") or "GET").upper()
            return bool(
                cand_url
                and parent_url
                and cand_url == parent_url
                and cand_method == parent_method
                and ("" if cand_body is None else str(cand_body)) == ("" if parent_body is None else str(parent_body))
            )
        except Exception:
            return False

    def _run_chain(self, intent: Dict[str, Any], worker: Any) -> Dict[str, Any]:
        intent_id = intent["id"]
        data = intent.get("data") or {}
        started = time.monotonic()
        finding_id = str(data.get("chain_from_finding_id") or "")
        chain_stage = str(data.get("chain_stage") or "chain:follow_up")
        graph = getattr(worker, "graph", None)
        lineage_ok = False
        if graph is not None:
            try:
                for edge in graph.edges:
                    if edge.get("from") != intent_id or edge.get("type") != "derived_from":
                        continue
                    pnode = graph.nodes.get(edge.get("to")) or {}
                    pd = pnode.get("data") or {}
                    if (
                        pnode.get("kind") == "finding"
                        and bool(pd.get("verified"))
                        and bool(pd.get("evidence_ids") or pd.get("evidence_refs"))
                        and (not finding_id or str(pd.get("finding_id") or "") == finding_id)
                    ):
                        lineage_ok = True
                        finding_id = finding_id or str(pd.get("finding_id") or "")
                        break
            except Exception:
                lineage_ok = False
        else:
            lineage_ok = bool(finding_id)
        if not lineage_ok:
            return {
                "status": "failed",
                "summary": "chain lineage rejected: chain intents require derived_from a verified finding",
                "facts": [{
                    "summary": "Chain intent rejected: no derived_from verified finding lineage",
                    "source": "observed",
                    "verified": True,
                    "data": {"chain_stage": chain_stage, "lineage_ok": False, "surface_map": False},
                }],
                "assets": [],
                "duration_seconds": round(time.monotonic() - started, 3),
            }
        store = None
        for candidate in (getattr(worker, "findings_store", None), getattr(self, "_findings_store_ref", None)):
            if candidate is not None and hasattr(candidate, "get"):
                store = candidate
                break
        finding = store.get(finding_id) if store and finding_id else None
        if not isinstance(finding, dict):
            return {
                "status": "failed",
                "summary": f"chain source finding {finding_id or '(unknown)'} not found in FindingsStore",
                "facts": [{
                    "summary": f"Chain replay skipped: source finding {finding_id} missing",
                    "source": "observed",
                    "verified": True,
                    "data": {"chain_stage": chain_stage, "lineage_ok": True, "surface_map": False},
                }],
                "assets": [],
                "duration_seconds": round(time.monotonic() - started, 3),
            }
        if zipia_v7.v7_enabled("scheduler"):
            try:
                sched = getattr(self, "_v7_chain_scheduler", None)
                if sched is None:
                    origin = ""
                    try:
                        tp = urlparse(self.tmpl.url)
                        origin = f"{tp.scheme}://{tp.netloc}" if tp.scheme and tp.netloc else ""
                    except Exception:
                        origin = ""
                    sched = ChainScheduler(
                        [origin] if origin else [],
                        max_depth=int(os.environ.get("ZIPIA_V7_MAX_CHAIN_DEPTH", "2") or 2),
                        resource_budget={
                            "max_tasks": int(os.environ.get("ZIPIA_V7_MAX_CHAIN_TASKS", "20") or 20),
                            "max_requests": int(os.environ.get("ZIPIA_V7_MAX_CHAIN_REQUESTS", "100") or 100),
                        },
                    )
                    self._v7_chain_scheduler = sched
                depth = int(data.get("chain_depth") or 1)
                candidate = {
                    "url": str(data.get("target") or data.get("url") or self.tmpl.url),
                    "method": str(data.get("method") or "GET"),
                }
                chk = sched.schedule_chain(
                    {"finding_id": finding_id, "verified": bool(finding.get("verified")), "evidence_refs": finding.get("evidence_refs") or [], "poc": finding.get("poc")},
                    candidate,
                    depth=depth,
                    scope_origins=[o for o in [sched.scope_origins[0] if sched.scope_origins else ""] if o],
                    ledger=self.coverage_ledger,
                )
                if not chk.get("allowed"):
                    return {
                        "status": "failed",
                        "summary": f"chain scheduler rejected: {chk.get('reason')}",
                        "facts": [{
                            "summary": f"Chain rejected by scheduler: {chk.get('reason')}",
                            "source": "chain_scheduler",
                            "verified": True,
                            "data": {"chain_stage": chain_stage, "scheduler": chk, "lineage_ok": True, "surface_map": False},
                        }],
                        "assets": [],
                        "duration_seconds": round(time.monotonic() - started, 3),
                    }
            except Exception:
                pass
        request: Dict[str, Any] = {}
        for ref in finding.get("evidence_refs") or []:
            req = (ref or {}).get("request") if isinstance(ref, dict) else None
            if isinstance(req, dict) and req.get("url"):
                request = dict(req)
                if (ref or {}).get("purpose") in ("proof", "poe", "exploit"):
                    break
        if not request:
            poc = finding.get("poc") if isinstance(finding.get("poc"), dict) else {}
            if poc.get("url"):
                request = {
                    "method": poc.get("method") or "GET",
                    "url": poc.get("url"),
                    "headers": poc.get("headers") or {},
                    "body": poc.get("body"),
                }
        resp = self._replay_stored_request(request)
        still_live, outcome, detail = self._chain_replay_outcome(finding, resp)
        status_word = "still_reproducible" if outcome in ("confirmed", "stable_500") else outcome
        vault = getattr(self, "vault", None) or getattr(worker, "vault", None)
        wrote_via_store = False
        if store is not None and hasattr(store, "set_retest"):
            try:
                store.set_retest(
                    finding_id,
                    status_word,
                    note=f"chain replay: {detail}",
                    by="chain_executor",
                )
                wrote_via_store = True
            except Exception:
                wrote_via_store = False
        if vault is not None and (not wrote_via_store or getattr(store, "vault", None) is not vault):
            try:
                vault.record_outcome(finding_id, status_word, note=f"chain replay: {detail}")
            except Exception:
                pass
        try:
            worker.activity(
                intent_id,
                "chain_replay",
                target=str(request.get("url") or ""),
                status="signal" if still_live else "no_signal",
                summary=f"replayed stored PoC for {finding_id} once: still_live={still_live} outcome={outcome} ({detail})",
            )
        except Exception:
            pass
        if not still_live:
            return {
                "status": "completed",
                "summary": f"Chain replay for {finding_id} did not confirm: {outcome} ({detail}); outcome written back to decay",
                "facts": [{
                    "summary": f"Chain replay {finding_id}: outcome={outcome} still_live=false",
                    "source": "observed",
                    "verified": True,
                    "data": {
                        "surface_map": False,
                        "chain_stage": chain_stage,
                        "chain_from_finding_id": finding_id,
                        "replay_outcome": outcome,
                        "replay_status": resp.get("status"),
                        "still_live": False,
                        "lineage_ok": True,
                    },
                }],
                "assets": [],
                "payloads_tested": 1,
                "responses": 1,
                "duration_seconds": round(time.monotonic() - started, 3),
            }
        fdata = finding.get("data") if isinstance(finding.get("data"), dict) else {}
        raw_family = str(
            fdata.get("canonical_category")
            or fdata.get("signal_family")
            or data.get("chain_parent_family")
            or fdata.get("category")
            or finding.get("category")
            or ""
        ).lower().replace("-", "_").replace(" ", "_")
        raw_family = {
            "sql_injection": "sqli",
            "command_injection": "cmdi",
            "broken_access_control": "authz",
            "access_control": "authz",
            "nosql_injection": "nosqli",
            "directory_listing": "info",
            "sensitive_data_exposure": "info",
        }.get(raw_family, raw_family)
        next_family = str(data.get("chain_family") or "").lower()
        if not next_family and chain_stage.startswith("chain:"):
            next_family = chain_stage.split(":", 1)[1].strip().lower()
        # Chain follow-ups execute a matching-class evidence-justified next step;
        # never rotate to an unrelated family just because a chain intent asked.
        if raw_family and raw_family not in ("generic", "info", "information_disclosure"):
            next_family = raw_family
        if not next_family or next_family in ("follow_up", "follow_up_step"):
            next_family = raw_family or "sqli"
        stage = chain_stage if chain_stage not in ("chain:follow_up", "") else f"chain:{next_family}"
        target_spec = self._chain_target_spec(finding, request, data)
        point = {
            "endpoint": target_spec.get("endpoint"),
            "url": target_spec.get("url"),
            "method": target_spec.get("method"),
            "param": target_spec.get("param"),
            "location": target_spec.get("location"),
            "key": injection_point_key(
                str(target_spec.get("endpoint") or target_spec.get("url") or ""),
                str(target_spec.get("method") or "GET"),
                str(target_spec.get("param") or ""),
                str(target_spec.get("location") or ""),
            ),
        }
        url_pos = "?" in str(target_spec.get("url") or "")
        focus = f"chain {next_family} continuation from verified finding {finding_id}"
        canaries = list(FAMILY_CANARIES.get(next_family) or [])
        if not canaries:
            canaries = [(p, c, t) for p, c, t in GENERIC_CANARY_FALLBACK if c == next_family]
        candidate_records = [
            {
                "payload": p,
                "category": cat,
                "technique": tech,
                "rationale": f"chain matching-class candidate for {next_family}",
                "chain_stage": stage,
            }
            for p, cat, tech in canaries[:4]
        ]
        normal_record = select_normal_payload(point, focus=focus, candidates=candidate_records, url_position=url_pos)
        normal_record["chain_stage"] = stage
        normal_record["chain_family"] = next_family
        payload_records: List[Dict[str, Any]] = []
        disambiguation = outcome == "stable_500"
        if disambiguation:
            # Deterministic HTTP 500 stable evidence: ONE minimal same-class
            # disambiguating variant with a response-derived expected observable.
            targeted = TARGETED_VARIANTS.get(next_family) or []
            alt_payload = ""
            alt_tech = ""
            for cand_payload, cand_tech in targeted:
                p = cand_payload.replace(" ", "%20") if url_pos else cand_payload
                if p != str(normal_record.get("payload") or ""):
                    alt_payload, alt_tech = p, cand_tech
                    break
            if not alt_payload:
                alt_payload = str(normal_record.get("payload") or "")
                alt_tech = "minimal same-class confirmation probe"
            payload_records.append(
                {
                    "payload": alt_payload,
                    "category": next_family,
                    "technique": f"minimal disambiguating variant: {alt_tech}",
                    "rationale": (
                        "identical deterministic HTTP 500 is stable evidence requiring deterministic "
                        "confirmation or one minimal disambiguating same-class variant"
                    ),
                    "expected_observable": (
                        "deterministic HTTP 500 persists or changes consistently in response to the "
                        "minimal same-class variant (no blind family rotation)"
                    ),
                    "chain_stage": stage,
                    "chain_family": next_family,
                    "disambiguation": True,
                }
            )
        else:
            payload_records.append(normal_record)
            targeted = TARGETED_VARIANTS.get(next_family) or []
            for cand_payload, cand_tech in targeted[:2]:
                p = cand_payload.replace(" ", "%20") if url_pos else cand_payload
                if p == str(normal_record.get("payload") or ""):
                    continue
                payload_records.append(
                    {
                        "payload": p,
                        "category": next_family,
                        "technique": cand_tech,
                        "rationale": f"targeted same-class confirmation after replay of {finding_id}",
                        "expected_observable": "same-class signal/control observable derived from replay response",
                        "chain_stage": stage,
                        "chain_family": next_family,
                    }
                )
        hypothesis = (
            f"replay response HTTP {resp.get('status')} ({outcome}) keeps {raw_family or next_family} "
            f"evidence {'stable on deterministic 500' if disambiguation else 'live'}; continue same-class confirmation on the exact bound injection point"
        )
        expected_observable = (
            str(payload_records[0].get("expected_observable") or "")
            if disambiguation
            else f"same-class {next_family} delta/reflection/error from a controlled variant of the originating request"
        )
        branch_data = copy.deepcopy(data)
        branch_data["payloads"] = payload_records
        branch_data["chain_stage"] = stage
        branch_data["chain_family"] = next_family
        branch_data["chain_parent_family"] = raw_family or next_family
        branch_data["chain_hypothesis"] = hypothesis
        branch_data["chain_expected_observable"] = expected_observable
        branch_data["chain_disambiguation"] = disambiguation
        branch_data["chain_context_preserved"] = True
        branch_data["parent_finding_fingerprint"] = str(
            finding.get("fingerprint") or finding.get("root_cause_key") or finding_id
        )
        branch_data["target_spec"] = target_spec
        branch_data["target"] = target_spec.get("url")
        branch_data["method"] = target_spec.get("method")
        branch_data["param"] = target_spec.get("param")
        branch_data["location"] = target_spec.get("location")
        branch_data["headers"] = target_spec.get("headers") or []
        branch_data["data"] = target_spec.get("data")
        branch_data["focus"] = f"{focus}: {hypothesis}"
        if branch_data.get("direction") in (None, "", "exploit"):
            branch_data["direction"] = "fuzz"
        branch_intent = dict(intent)
        branch_intent["data"] = branch_data
        # Guard: never replay/spawn a chain branch that reproduces the exact
        # bound request already captured by the parent finding.
        try:
            if self._chain_branch_duplicates_parent(request, branch_data, payload_records):
                _kw = str(branch_data.get("keyword") or "FUZZ")
                _first_payload = str((payload_records[0] if payload_records else {}).get("payload") or "")
                _cand_url = str(branch_data.get("target") or branch_data.get("url") or "").replace(_kw, _first_payload)
                _cand_method = str(branch_data.get("method") or "GET").upper()
                return {
                    "status": "completed",
                    "summary": f"Chain branch skipped: reproduces identical bound request for {finding_id}",
                    "facts": [{
                        "summary": f"Chain branch skipped for {finding_id}: identical bound request fingerprint",
                        "source": "observed",
                        "verified": True,
                        "data": {
                            "surface_map": False,
                            "chain_stage": stage,
                            "chain_from_finding_id": finding_id,
                            "chain_skipped_reason": "identical_request_fingerprint",
                            "target": _cand_url,
                            "method": _cand_method,
                        },
                    }],
                    "assets": [],
                    "payloads_tested": 0,
                    "responses": 0,
                    "duration_seconds": round(time.monotonic() - started, 3),
                }
        except Exception:
            pass
        branch_result = self._run_fuzz(branch_intent, worker)
        if not isinstance(branch_result, dict):
            branch_result = {"status": "completed", "summary": str(branch_result)}
        replay_fact = {
            "summary": (
                f"Chain replay for {finding_id}: still_live=true (HTTP {resp.get('status')}, outcome={outcome}); "
                f"matching-class {next_family} next step on preserved context"
                + (" (deterministic 500 minimal disambiguation)" if disambiguation else "")
            ),
            "source": "observed",
            "verified": True,
            "data": {
                "surface_map": False,
                "chain_stage": stage,
                "chain_from_finding_id": finding_id,
                "replay_outcome": outcome,
                "replay_status": resp.get("status"),
                "still_live": True,
                "next_family": next_family,
                "lineage_ok": True,
                "context_preserved": True,
                "hypothesis": hypothesis,
                "expected_observable": expected_observable,
                "disambiguation": disambiguation,
                "target_context": {
                    "method": target_spec.get("method"),
                    "url": target_spec.get("url"),
                    "param": target_spec.get("param"),
                    "location": target_spec.get("location"),
                },
            },
        }
        facts = list(branch_result.get("facts") or [])
        branch_result["facts"] = [replay_fact] + facts
        branch_result["chain_lineage"] = {
            "derived_from_finding_id": finding_id,
            "chain_stage": stage,
            "chain_family": next_family,
            "replay_outcome": outcome,
            "replay_status": resp.get("status"),
            "still_live": True,
            "context_preserved": True,
            "hypothesis": hypothesis,
            "expected_observable": expected_observable,
            "disambiguation": disambiguation,
            "target_context": {
                "method": target_spec.get("method"),
                "url": target_spec.get("url"),
                "param": target_spec.get("param"),
                "location": target_spec.get("location"),
            },
        }
        branch_result["summary"] = (
            f"chain replay still-live -> {next_family} branch: {str(branch_result.get('summary') or '')}"
        )[:1000]
        branch_result.setdefault("payloads_tested", 1)
        branch_result.setdefault("responses", 1)
        branch_result["duration_seconds"] = round(time.monotonic() - started, 3)
        return branch_result

    # ------------------------------------------------------------------
    # fuzz / probe / verify / exploit / enumerate intent
    # ------------------------------------------------------------------
    def _run_fuzz(self, intent: Dict[str, Any], worker: Any) -> Dict[str, Any]:
        intent_id = intent["id"]
        data = intent.get("data") or {}
        started = time.monotonic()
        target = self._make_template(intent)
        template = target.template
        worker.activity(
            intent_id,
            "probe_start",
            target=template.url,
            summary=f"executing {data.get('direction') or 'fuzz'} intent: {str(intent.get('label') or '')[:200]}",
        )
        baseline = probe_baseline(template, self.primary, self.base_cookie, self.args.timeout, self.verify_tls)
        if baseline.get("status") and hasattr(worker, "observe_response"):
            try:
                base_payload = str(baseline.get("_baseline_payload") or "__zipia_baseline__")
                base_url = (
                    template.url.replace(template.keyword, base_payload)
                    if template.keyword in template.url
                    else template.url
                )
                base_headers = {
                    k: (v.replace(template.keyword, base_payload) if template.keyword in v else v)
                    for k, v in effective_headers(template, self.primary, self.base_cookie)
                }
                base_body = (
                    template.data.replace(template.keyword, base_payload)
                    if template.data is not None and template.keyword in str(template.data)
                    else template.data
                )
                worker.observe_response(
                    {"method": template.method, "url": base_url, "headers": base_headers, "body": base_body},
                    {
                        "status": baseline.get("status"),
                        "headers": baseline.get("_raw_headers") or baseline.get("headers_selected") or {},
                        "body": baseline.get("_raw_body") or baseline.get("snippet") or "",
                        "length": baseline.get("length"),
                        "content_type": baseline.get("content_type") or "",
                    },
                    elapsed_ms=baseline.get("duration_ms"),
                    baseline_ms=None,
                    source="baseline",
                )
            except Exception:
                pass
        if not baseline.get("status"):
            msg = f"baseline failed for {template.url}: {baseline.get('error') or 'no status'}"
            worker.activity(intent_id, "baseline_error", target=template.url, status="error", summary=msg)
            return {
                "status": "failed",
                "summary": msg,
                "facts": [
                    {
                        "summary": msg,
                        "source": "observed",
                        "verified": True,
                        "data": {"target": template.url, "error": baseline.get("error") or "baseline failed", "surface_map": False},
                    }
                ],
                "assets": [{"url": template.url.replace(template.keyword, "test"), "method": template.method, "tested": False}],
                "duration_seconds": round(time.monotonic() - started, 3),
            }
        payloads, brain_seconds, payload_source = self._payload_plan(template, baseline, intent, worker, intent_id)
        worker.activity(
            intent_id,
            "payload_plan",
            target=template.url,
            summary=f"prepared {len(payloads)} payload(s) source={payload_source}",
            extra={"payload_source": payload_source},
        )
        meta = target.meta()
        base_for_workflow = {
            "status": baseline.get("status"),
            "length": baseline.get("length"),
            "content_type": baseline.get("content_type") or "",
            "headers": baseline.get("_raw_headers") or baseline.get("headers_selected") or {},
            "body": baseline.get("_raw_body") or baseline.get("snippet") or "",
            "location": baseline.get("location") or "",
            "duration_ms": baseline.get("duration_ms"),
        }
        point_info = point_from_template(
            template,
            {
                **data,
                "param": data.get("param") or target.param or getattr(template, "param", "") or "",
                "location": data.get("location") or target.location or getattr(template, "location", "") or "",
            },
        )
        ledger = self._get_workflow_ledger()
        focus_text = str(data.get("focus") or intent.get("label") or "")
        candidate_pool = self._workflow_candidates.get(intent_id) or list(payloads)

        def _send_step(record: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
            t_step = time.perf_counter()
            req, resp = self._materialize(template, str(record.get("payload") or ""))
            elapsed_ms = (time.perf_counter() - t_step) * 1000.0
            resp = dict(resp or {})
            resp["duration_ms"] = round(elapsed_ms, 2)
            if hasattr(worker, "observe_response"):
                try:
                    worker.observe_response(
                        req,
                        resp,
                        elapsed_ms=elapsed_ms,
                        baseline_ms=baseline.get("duration_ms"),
                        baseline_body=str(baseline.get("_raw_body") or ""),
                        source="fuzz",
                    )
                except Exception:
                    pass
            return req, resp

        def _brain_selector(entry: Dict[str, Any], base: Dict[str, Any], point: Dict[str, Any]) -> Optional[Dict[str, Any]]:
            return self._brain_select_next_test(entry, base, point, focus_text)

        workflow_seconds = 0.0
        try:
            t_wf = time.perf_counter()
            workflow = run_sequential_workflow(
                key=point_info["key"],
                point=point_info,
                baseline=base_for_workflow,
                ledger=ledger,
                send=_send_step,
                candidates=candidate_pool,
                focus=focus_text,
                url_position=template.fuzz_in_url(),
                brain_selector=_brain_selector if hasattr(self.brain, "choose_next_test") else None,
            )
            workflow_seconds = time.perf_counter() - t_wf
        except Exception as exc:
            msg = sanitize_error_message(exc)
            worker.activity(intent_id, "workflow_error", target=template.url, status="error", summary=msg)
            return {
                "status": "failed",
                "summary": f"sequential workflow failed: {msg}",
                "facts": [
                    {
                        "summary": f"sequential workflow failed on {template.url}: {msg}",
                        "source": "observed",
                        "verified": True,
                        "data": {"target": template.url, "error": msg, "surface_map": False},
                    }
                ],
                "assets": [{"url": template.url.replace(template.keyword, "test"), "method": template.method, "tested": False}],
                "payloads_tested": 0,
                "duration_seconds": round(time.monotonic() - started, 3),
            }
        enriched: List[Dict[str, Any]] = []
        workflow_steps: List[Dict[str, Any]] = []
        for step in workflow.get("steps") or []:
            record = step.get("payload_record") or {}
            req = step.get("request") or {}
            resp = step.get("response") or {}
            judgment = step.get("judgment") or {}
            elapsed_ms = float(resp.get("duration_ms") or 0.0)
            hit = self._enrich_single_step(template, target, baseline, record, req, resp, judgment, elapsed_ms)
            hit["workflow_stage"] = step.get("stage")
            hit["workflow_branch"] = step.get("branch")
            enriched.append(hit)
            workflow_steps.append(
                {
                    "stage": step.get("stage"),
                    "payload": str(record.get("payload") or "")[:200],
                    "category": record.get("category"),
                    "decision": judgment.get("decision"),
                    "evidence_level": judgment.get("evidence_level"),
                    "rationale": judgment.get("rationale"),
                    "expected_observable": record.get("rationale") or judgment.get("expected_observable"),
                    "skipped_stages": step.get("skipped_stages") or [],
                    "branch": step.get("branch"),
                }
            )
        # Baseline-content exposures (e.g. an endpoint that returns credentials
        # or stack traces without any attacker input) are real findings, but
        # they must be attributed to the observed baseline response rather than
        # to whichever fuzz payload happened to be sent next.
        base_payload = str(baseline.get("_baseline_payload") or "__zipia_baseline__")
        base_raw_body = str(baseline.get("_raw_body") or "")
        base_raw_headers = baseline.get("_raw_headers") if isinstance(baseline.get("_raw_headers"), dict) else {}
        baseline_signals = [
            s
            for s in canary_signals("", base_raw_body, headers=base_raw_headers, target_url=template.url)
            if s in DETERMINISTIC_CONTENT_SIGNALS
        ]
        base_markers: Dict[str, str] = dict(extract_signal_markers(base_raw_body))
        base_err_sigs = set(workflow_error_signatures(base_raw_body))
        if base_err_sigs & {"stack_trace", "syntax_error", "database_error", "exception"}:
            m_err = re.search(
                r"(?i)(traceback \(most recent call last\)|at\s+[A-Za-z0-9_./$-]+:\d+(?::\d+)?|syntax error[^<\r\n]{0,40}|stack\s+trace)",
                base_raw_body,
            )
            if m_err and m_err.group(0) in base_raw_body:
                baseline_signals.append("verbose_error_disclosure")
                base_markers["verbose_error_disclosure"] = m_err.group(0)[:120]
        if baseline_signals:
            base_url = (
                template.url.replace(template.keyword, base_payload)
                if template.keyword in template.url
                else template.url
            )
            base_headers = {
                k: (v.replace(template.keyword, base_payload) if template.keyword in v else v)
                for k, v in effective_headers(template, self.primary, self.base_cookie)
            }
            base_req_body = (
                template.data.replace(template.keyword, base_payload)
                if template.data is not None and template.keyword in str(template.data)
                else template.data
            )
            base_request = {
                "method": template.method,
                "url": base_url,
                "headers": base_headers,
                "body": base_req_body,
            }
            base_response = {
                "status": baseline.get("status"),
                "headers": base_raw_headers,
                "body": base_raw_body,
                "length": baseline.get("length"),
                "content_type": baseline.get("content_type") or "",
                "error": baseline.get("error") or "",
            }
            baseline_signals = sorted(set(baseline_signals))
            base_hit = {
                # Empty payload: this finding is attributed to the observed
                # baseline response, not to an attacker-controlled payload.
                "payload": "",
                "category": "baseline-content",
                "technique": "observed in benign baseline response",
                "rationale": "content exposure present without attacker input",
                "status": baseline.get("status"),
                "length": baseline.get("length"),
                "words": baseline.get("words", 0),
                "lines": baseline.get("lines", 0),
                "content_type": baseline.get("content_type") or "",
                "location": baseline.get("location") or "",
                "url": base_url,
                "baseline_status": baseline.get("status"),
                "baseline_length": baseline.get("length"),
                "delta_length": 0,
                "signals": baseline_signals,
                "signal_markers": {k: v for k, v in base_markers.items() if k in baseline_signals},
                "baseline_like": False,
                "reflected": False,
                "norm_hash": body_hash(str(baseline.get("norm_body") or "")),
                "shape_signature": baseline.get("shape_signature") or "",
                "shape_changed": False,
                "duration_ms": baseline.get("duration_ms"),
                "body_snippet": clean_body_snippet(base_raw_body, 320),
                "fetch_error": baseline.get("error") or "",
                "judge": {
                    "evidence_level": "baseline",
                    "decision": "baseline_exposure",
                    "signals": baseline_signals,
                    "predicates": [],
                    "rationale": "exposure is reproducible in the baseline response",
                    "stable_identical": False,
                    "deterministic_500": bool(int(baseline.get("status") or 0) == 500),
                },
                "_request": base_request,
                "_response": base_response,
                "workflow_stage": "baseline",
            }
            meta = target.meta()
            for key in ("target_id", "target_label", "endpoint", "endpoint_id", "param", "location", "target_source", "target_method", "risk_tags", "risk_score"):
                if key not in meta:
                    continue
                dest = "target_location" if key == "location" else key
                base_hit[dest] = meta[key]
            base_hit["score"] = 80.0 * len(baseline_signals) + 10.0
            enriched.insert(0, base_hit)
        # The executed sequential steps replace the single-payload plan.
        payloads = [step.get("payload_record") or {} for step in workflow.get("steps") or []]
        ledger_telemetry = copy.deepcopy(workflow.get("ledger_telemetry") or {})
        workflow_final = copy.deepcopy(workflow.get("final") or {})
        worker.activity(
            intent_id,
            "workflow",
            target=template.url,
            summary=(
                f"shallow sequential workflow: steps={len(workflow_steps)} final={workflow_final.get('decision') or workflow_final.get('reason')} "
                f"ledger_steps={ledger_telemetry.get('steps_total', 0)} skipped={ledger_telemetry.get('steps_skipped', 0)}"
            ),
            extra={
                "workflow_steps": workflow_steps[:10],
                "final_decision": workflow_final.get("decision") or workflow_final.get("reason"),
                "ledger_telemetry": ledger_telemetry,
            },
        )
        ffuf_seconds = 0.0
        anomalous = [h for h in enriched if not h.get("baseline_like") or h.get("signals")]
        selected = select_hits_for_brain(enriched, max(1, min(int(getattr(self.args, "max_analyze_hits", 8) or 8), 8)))
        brain_hits = [hit_for_brain(h) for h in selected]
        findings_raw: List[Dict[str, Any]] = promote_deterministic_findings(enriched, [], template.url)
        analysis_summary = ""
        analysis_error = ""
        if self.brain is not None and anomalous:
            analysis_ctx = self._base_context(template, baseline, intent)
            prior_findings = self.findings_snapshot_for_context()
            if prior_findings:
                analysis_ctx["prior_findings"] = prior_findings
            t_brain = time.monotonic()
            try:
                analysis, _ = self.brain.analyze_round(
                    analysis_ctx,
                    round_num=int(str(intent_id).split(":")[-1] or 1) if str(intent_id).split(":")[-1].isdigit() else 1,
                    hits=brain_hits,
                    next_count=0,
                    avoid=[str(p.get("payload") or "") for p in payloads],
                    reasoning_tier="cheap",
                )
                analysis_summary = str(analysis.get("summary") or "")
                confirmed, _leads = split_model_findings(analysis.get("findings") or [])
                model_norm = merge_findings([], confirmed)
                findings_raw = merge_findings(findings_raw, model_norm)
                findings_raw = promote_deterministic_findings(enriched, findings_raw, template.url)
            except BrainError as exc:
                analysis_error = sanitize_error_message(exc)
                worker.activity(
                    intent_id,
                    "analysis_fallback",
                    target=template.url,
                    status="warning",
                    summary=f"brain analysis failed: {analysis_error}",
                )
            finally:
                brain_seconds += time.monotonic() - t_brain
        findings_payload: List[Dict[str, Any]] = []
        for f in findings_raw[:8]:
            if not isinstance(f, dict):
                continue
            f_payload = str(f.get("payload") or "")
            hit = next((h for h in enriched if str(h.get("payload") or "") == f_payload), None)
            if hit is None and not f_payload and len(enriched) == 1 and enriched[0].get("signals"):
                # Only bind sole hit when the finding has no payload field.
                hit = enriched[0]
            if hit is None:
                worker.activity(
                    intent_id,
                    "finding_evidence_mismatch",
                    target=template.url,
                    payload=f_payload[:200],
                    status="rejected",
                    summary="model/deterministic finding payload does not match any executed signal-bearing step; not bound",
                )
                continue
            try:
                item = self._capture_finding(template, f, hit, enriched, worker=worker)
                if item.get("verified"):
                    if data.get("chain_stage") or data.get("chain_from_finding_id"):
                        item.setdefault("data", {})
                        item["data"]["chain_stage"] = str(data.get("chain_stage") or "")
                        item["data"]["derived_from_finding_id"] = str(data.get("chain_from_finding_id") or "")
                        item["data"]["chain_family"] = str(data.get("chain_family") or "")
                    findings_payload.append(item)
            except Exception as exc:
                worker.activity(intent_id, "evidence_error", target=template.url, status="error", summary=str(exc)[:300])
        # Write observed failure back to the vault so stale historical patterns decay.
        vault_match = self._vault_matches.get(intent_id) or {}
        signals_count = sum(1 for h in enriched if h.get("signals"))
        if vault_match and not findings_payload and signals_count == 0:
            vault = getattr(self, "vault", None) or getattr(worker, "vault", None)
            if vault is not None:
                for marker in vault_match.get("poc_markers") or []:
                    if not isinstance(marker, dict):
                        continue
                    fid = str(marker.get("finding_id") or "")
                    if not fid:
                        continue
                    try:
                        vault.record_outcome(fid, "failed", note="vault-seeded fresh verification produced no signal")
                    except Exception:
                        pass
        top_hits = [
            {
                "payload": str(h.get("payload") or "")[:180],
                "status": h.get("status"),
                "length": h.get("length"),
                "signals": (h.get("signals") or [])[:6],
                "category": h.get("category"),
                "body_snippet": str(h.get("body_snippet") or "")[:180],
            }
            for h in selected[:5]
        ]
        fact_summary = (
            f"Tested {target.label} with {len(payloads)} payload(s): "
            f"{len(anomalous)} anomalous, {len(findings_payload)} finding candidate(s)"
        )
        fact = {
            "summary": fact_summary,
            "source": "observed",
            "verified": True,
            "data": {
                "surface_map": False,
                "target": template.url,
                "method": template.method,
                "param": target.param,
                "location": target.location,
                "payload_count": len(payloads),
                "anomalous_responses": len(anomalous),
                "finding_count": len(findings_payload),
                "analysis_summary": analysis_summary[:500],
                "analysis_error": analysis_error,
                "top_hits": top_hits,
                "blindspot_review": passive_blindspot_review(
                    template.url,
                    template,
                    baseline,
                    mapped=self._surface_cache or {},
                ),
                "signals": sorted({s for h in enriched for s in (h.get("signals") or [])})[:20],
                "workflow": {
                    "injection_point": point_info,
                    "steps": workflow_steps,
                    "final": workflow_final,
                    "telemetry": ledger_telemetry,
                },
                **(
                    {
                        "chain_stage": str(data.get("chain_stage") or ""),
                        "chain_from_finding_id": str(data.get("chain_from_finding_id") or ""),
                        "chain_family": str(data.get("chain_family") or ""),
                    }
                    if data.get("chain_stage") or data.get("chain_from_finding_id")
                    else {}
                ),
            },
        }
        endpoint_url = f"{urlparse(template.url).scheme}://{urlparse(template.url).netloc}{urlparse(template.url).path or '/'}"
        params_testing = []
        if target.param:
            params_testing.append({"name": target.param, "location": target.location or "query"})
        for name in _query_param_names(template.url):
            if not any(p["name"] == name for p in params_testing):
                params_testing.append({"name": name, "location": "query"})
        assets = [
            {
                "url": endpoint_url,
                "method": template.method,
                "params": params_testing,
                "tested": True,
                "source": "agent-intent",
                "status": baseline.get("status"),
            }
        ]
        elapsed = round(time.monotonic() - started, 3)
        worker.activity(
            intent_id,
            "probe",
            target=template.url,
            status="completed",
            summary=f"sequential={len(payloads)} payloads responses={len(enriched)} anomalies={len(anomalous)} findings={len(findings_payload)} in {elapsed}s",
            extra={
                "payloads_tested": len(payloads),
                "responses": len(enriched),
                "signals": signals_count,
                "ffuf_seconds": round(ffuf_seconds, 3),
                "workflow_seconds": round(workflow_seconds, 3),
                "brain_seconds": round(brain_seconds, 3),
                "workflow_steps": workflow_steps[:10],
                "ledger_telemetry": ledger_telemetry,
            },
        )
        headers_tested: List[str] = []
        cookies_tested: List[str] = []
        if target.location == "header" and target.param:
            headers_tested.append(str(target.param))
        for hname, hval in template.headers:
            if template.keyword in str(hval) and hname not in headers_tested:
                headers_tested.append(str(hname))
        if target.location == "cookie" and target.param:
            cookies_tested.append(str(target.param))
            if "Cookie" not in headers_tested:
                headers_tested.append("Cookie")
        return {
            "status": "completed",
            "summary": fact_summary,
            "facts": [fact],
            "findings": findings_payload,
            "assets": assets,
            "params_tested": params_testing,
            "headers_tested": headers_tested,
            "cookies_tested": cookies_tested,
            "payloads_tested": len(payloads),
            "responses": len(enriched),
            "signals": signals_count,
            "anomalous_responses": len(anomalous),
            "baseline_like_responses": max(0, len(enriched) - len(anomalous)),
            "hits_sent_to_brain": len(brain_hits),
            "ffuf_seconds": round(ffuf_seconds, 3),
            "workflow_seconds": round(workflow_seconds, 3),
            "brain_seconds": round(brain_seconds, 3),
            "workflow_steps": workflow_steps[:10],
            "workflow_final": workflow_final,
            "ledger_telemetry": ledger_telemetry,
            "duration_seconds": elapsed,
        }

    def findings_snapshot_for_context(self) -> List[Dict[str, Any]]:
        # Workers see compact prior findings through the shared findings store only.
        try:
            store = getattr(self, "_findings_store_ref", None)
            if store:
                return [
                    {"category": f.get("category"), "title": str(f.get("title") or "")[:100]}
                    for f in store.list_findings()[:8]
                ]
        except Exception:
            pass
        return []

    def _run_sleep(self, intent: Dict[str, Any], worker: Any) -> Dict[str, Any]:
        data = intent.get("data") or {}
        raw_seconds = data.get("seconds", data.get("duration", data.get("wait_seconds", 1)))
        started = time.monotonic()
        text = worker.sleep(intent.get("id"), raw_seconds, reason=str(data.get("reason") or data.get("focus") or "sleep intent"))
        elapsed = round(time.monotonic() - started, 3)
        interrupted = text == "sleep interrupted"
        slept = 0
        try:
            slept = int(str(text).split()[1].rstrip("s")) if str(text).startswith("slept ") else 0
        except Exception:
            slept = 0
        if interrupted:
            return {
                "status": "cancelled",
                "summary": text,
                "duration_seconds": elapsed,
                "facts": [],
                "assets": [],
            }
        fact = {
            "summary": text,
            "source": "tool_output",
            "verified": True,
            "data": {
                "tool": "sleep",
                "seconds": slept,
                "elapsed_seconds": elapsed,
                "surface_map": False,
            },
        }
        return {
            "status": "completed",
            "summary": text,
            "duration_seconds": elapsed,
            "facts": [fact],
            "assets": [],
        }

    def _record_v7_coverage(
        self,
        intent: Dict[str, Any],
        result: Dict[str, Any],
        *,
        include_verifications: bool = True,
    ) -> None:
        ledger = self.coverage_ledger
        if ledger is None or not isinstance(result, dict):
            return
        try:
            data = intent.get("data") or {}
            identity_ctx = str(
                data.get("auth_context")
                or data.get("identity")
                or ("primary" if getattr(getattr(self, "primary", None), "authenticated", False) else "anonymous")
            )
            if result.get("status") in ("skipped", "deferred", "cancelled"):
                ledger.record_execution(
                    endpoint=str(data.get("endpoint") or data.get("target") or ""),
                    method=str(data.get("method") or "GET"),
                    url=str(data.get("target") or data.get("url") or ""),
                    param=str(data.get("param") or "") or None,
                    location=str(data.get("location") or "query"),
                    category=str(data.get("category") or data.get("focus") or "generic"),
                    auth_context=identity_ctx,
                    status=str(result.get("status") or "skipped"),
                )
            for asset in result.get("assets") or []:
                if not isinstance(asset, dict):
                    continue
                if asset.get("tested"):
                    params = asset.get("params") or []
                    if params:
                        for p in params:
                            if isinstance(p, dict) and p.get("name"):
                                ledger.record_execution(
                                    url=str(asset.get("url") or ""),
                                    method=str(asset.get("method") or "GET"),
                                    param=str(p.get("name")),
                                    location=str(p.get("location") or "query"),
                                    category=str(data.get("category") or "generic"),
                                    auth_context=identity_ctx,
                                    status="executed",
                                )
                    else:
                        ledger.record_execution(
                            url=str(asset.get("url") or ""),
                            method=str(asset.get("method") or "GET"),
                            param=str(data.get("param") or "") or None,
                            location=str(data.get("location") or "query"),
                            category=str(data.get("category") or "generic"),
                            auth_context=identity_ctx,
                            status="executed",
                        )
            if include_verifications:
                for f in result.get("findings") or []:
                    if isinstance(f, dict) and f.get("evidence_refs") and bool(f.get("verified", True)):
                        ledger.record_verification_from_finding(f)
        except Exception:
            pass

    def on_findings_stored(
        self,
        intent: Dict[str, Any],
        result: Dict[str, Any],
        finding_results: List[Dict[str, Any]],
        worker: Any = None,
    ) -> None:
        """Update outcome/coverage ledgers only for store-accepted findings."""
        store = getattr(worker, "findings_store", None) or getattr(self, "_findings_store_ref", None)
        outcome_store = getattr(self, "outcome_store", None)
        ledger = getattr(self, "coverage_ledger", None)
        state_store = getattr(self, "state_store", None)
        accepted: List[Dict[str, Any]] = []
        leads_seen: List[Dict[str, Any]] = []
        for fr in finding_results or []:
            if not isinstance(fr, dict):
                continue
            fid = str(fr.get("finding_id") or "")
            if fid:
                with self._finalized_lock:
                    if fid in self._finalized_finding_ids:
                        continue
                    self._finalized_finding_ids.add(fid)
                stored = store.get(fid) if store is not None and hasattr(store, "get") else None
                is_lead = bool(store is not None and hasattr(store, "is_lead") and store.is_lead(fid))
                if isinstance(stored, dict) and stored.get("verified") and not is_lead:
                    accepted.append(stored)
                    if ledger is not None:
                        try:
                            ledger.record_verification_from_finding(stored)
                        except Exception:
                            pass
                else:
                    lead_obj = stored if isinstance(stored, dict) else fr
                    if lead_obj:
                        leads_seen.append(lead_obj)
            lid = str(fr.get("lead_id") or "")
            if lid:
                with self._finalized_lock:
                    if lid in self._finalized_lead_ids:
                        continue
                    self._finalized_lead_ids.add(lid)
                lead_obj = None
                if store is not None and hasattr(store, "leads"):
                    lead_obj = (store.leads or {}).get(lid)
                leads_seen.append(lead_obj or dict(fr))
        # Executor-level leads that were not written as store findings are
        # still recorded as negative observations, never confirmed.
        for lead in result.get("leads") or []:
            if isinstance(lead, dict) and not lead.get("id"):
                leads_seen.append(lead)
        if outcome_store is not None:
            for f in accepted:
                try:
                    outcome_store.record_finding(f, outcome="confirmed")
                except Exception:
                    pass
            for lead in leads_seen:
                if not isinstance(lead, dict):
                    continue
                try:
                    outcome_store.record_finding(lead, outcome="no_signal", weight=0.5)
                except Exception:
                    pass
            # Cheap bounded anomaly retest (opt-out ZIPIA_V7_CHEAP_RETEST=0).
            if os.environ.get("ZIPIA_V7_CHEAP_RETEST", "1") not in ("0", "false", "no", ""):
                for f in accepted[:3]:
                    try:
                        rt = retest_anomaly(
                            f,
                            attempts=1,
                            timeout=min(5, int(getattr(self.args, "timeout", 5) or 5)),
                        )
                        if rt.get("attempted"):
                            record_retest_feedback(outcome_store, f, rt, note="task cheap anomaly retest")
                    except Exception:
                        pass
            try:
                outcome_store.save()
            except Exception:
                pass
            if state_store is not None:
                try:
                    state_store.save_outcome_ledger(outcome_store.to_dict())
                except Exception:
                    pass
        if ledger is not None:
            try:
                ledger.save()
            except Exception:
                pass

    @staticmethod
    def _state_task_id(intent: Dict[str, Any]) -> str:
        tid = str(intent.get("id") or intent.get("intent_id") or "").strip()
        if tid:
            return tid if tid.startswith("intent:") else f"intent:{tid}"
        try:
            blob = json.dumps(intent.get("data") if isinstance(intent, dict) else {}, sort_keys=True, default=str)
        except Exception:
            blob = str(intent)[:400]
        return f"intent:{hashlib.sha256(blob.encode('utf-8', 'replace')).hexdigest()[:16]}"

    def __call__(self, intent: Dict[str, Any], worker: Any) -> Dict[str, Any]:
        data = intent.get("data") or {}
        direction = str(data.get("direction") or "fuzz").lower()
        state_store = getattr(self, "state_store", None)
        state_task_id = self._state_task_id(intent)
        if state_store is not None:
            try:
                state_store.checkpoint_task(
                    state_task_id,
                    status="in_progress",
                    phase=direction,
                    intent={
                        "direction": direction,
                        "target": str(data.get("target") or data.get("url") or "")[:400],
                        "summary": str(data.get("summary") or intent.get("label") or "")[:240],
                    },
                    metadata={"round": data.get("round"), "phase": getattr(self.args, "v7_phase", "")},
                )
            except Exception:
                pass
        if zipia_v7.v7_enabled("testability") and direction in ("fuzz", "probe", "enumerate"):
            try:
                if self.testability_ledger is None:
                    path = os.path.join(self.work_root or ".", "testability_ledger.json") if self.work_root else None
                    self.testability_ledger = TestabilityLedger(path)
                target_url = str(data.get("target") or data.get("url") or "")
                origin = ""
                try:
                    tp = urlparse(target_url)
                    origin = f"{tp.scheme}://{tp.netloc}" if tp.scheme and tp.netloc else ""
                except Exception:
                    origin = ""
                auth_available = bool(
                    getattr(self.primary, "authenticated", False)
                    or getattr(self.primary, "cookies", None)
                    or getattr(self.primary, "headers", None)
                )
                hist_adjustment = 0.0
                outcome_store = getattr(self, "outcome_store", None)
                if outcome_store is not None and hasattr(outcome_store, "priority_adjustment"):
                    try:
                        hist_adjustment = float(
                            outcome_store.priority_adjustment(
                                {
                                    "category": str(data.get("category") or ""),
                                    "param": str(data.get("param") or ""),
                                    "endpoint": target_url,
                                    "technique": str(data.get("technique") or ""),
                                }
                            )
                        )
                    except Exception:
                        hist_adjustment = 0.0
                dec_ctx = {
                    "auth_available": auth_available,
                    "phase": (getattr(self.args, "v7_phase", "") or ""),
                    "historical_feedback": hist_adjustment,
                    "observable": data.get("observable", True),
                }
                # Automatic re-evaluation of previously deferred candidates when
                # auth/phase context changes.
                if getattr(self.testability_ledger, "deferred", None):
                    try:
                        updates = self.testability_ledger.revisit(
                            dict(dec_ctx, new_context=True),
                            scope_origins=[origin] if origin else None,
                        )
                        self._testability_revisits = updates
                    except Exception:
                        pass
                dec = decide_testability(
                    {
                        "url": target_url,
                        "method": str(data.get("method") or "GET"),
                        "source": str(data.get("source") or ""),
                        "param": data.get("param"),
                        "location": data.get("location"),
                        "category": data.get("category"),
                        "tags": data.get("tags") or data.get("risk_tags") or [],
                        "status": data.get("status"),
                        "risk_score": data.get("risk_score"),
                        "observable": data.get("observable"),
                    },
                    scope_origins=[origin] if origin else None,
                    context=dec_ctx,
                )
                self.testability_ledger.record(dec)
                if state_store is not None:
                    try:
                        state_store.save_testability(self.testability_ledger.to_dict())
                    except Exception:
                        pass
                if dec.decision in (TESTABILITY_SKIP, TESTABILITY_DEFER):
                    status = "skipped" if dec.decision == TESTABILITY_SKIP else "deferred"
                    fact = {
                        "summary": f"Testability {dec.decision}: {dec.rationale}",
                        "source": "testability_decision",
                        "verified": True,
                        "data": {
                            "testability": dec.to_dict(),
                            "direction": direction,
                            "target": target_url,
                            "surface_map": False,
                        },
                    }
                    if state_store is not None:
                        try:
                            state_store.complete_task(
                                state_task_id,
                                status=status,
                                result={"summary": f"testability {dec.decision.lower()}: {dec.rationale}", "decision": dec.decision},
                            )
                        except Exception:
                            pass
                    return {
                        "status": status,
                        "summary": f"testability {dec.decision.lower()}: {dec.rationale}",
                        "facts": [fact],
                        "assets": [],
                        "findings": [],
                        "duration_seconds": 0.0,
                    }
            except Exception:
                pass
        try:
            result = self._run_dispatch(intent, worker)
        except Exception as exc:
            if state_store is not None:
                try:
                    state_store.complete_task(
                        state_task_id,
                        status="failed",
                        result={"error": sanitize_error_message(exc)},
                    )
                except Exception:
                    pass
            raise
        # v7 evidence intelligence + outcome feedback in task mode.
        if isinstance(result, dict) and zipia_v7.v7_enabled("evidence"):
            try:
                raw_findings = [f for f in (result.get("findings") or []) if isinstance(f, dict)]
                task_leads: List[Dict[str, Any]] = []
                if raw_findings:
                    ev_res = apply_evidence_intelligence(
                        raw_findings,
                        task_leads,
                        observed_hits=result.get("observed_hits") or [],
                        baseline=result.get("baseline") if isinstance(result.get("baseline"), dict) else None,
                    )
                    result["findings"] = ev_res.get("confirmed") or []
                    result["leads"] = ev_res.get("leads") or []
                    result["evidence_intelligence"] = {
                        "confirmed_count": ev_res.get("confirmed_count", 0),
                        "lead_count": ev_res.get("lead_count", 0),
                    }
                    # Outcome/coverage verification updates are deferred until
                    # the authoritative FindingsStore accepts each finding in
                    # the worker write-back (see on_findings_stored).
            except Exception:
                pass
        self._record_v7_coverage(intent, result, include_verifications=False)
        if state_store is not None:
            try:
                result_status = str((result or {}).get("status") or "completed") if isinstance(result, dict) else "completed"
                state_store.complete_task(
                    state_task_id,
                    status=result_status,
                    result={
                        "status": result_status,
                        "summary": str((result or {}).get("summary") or "")[:240] if isinstance(result, dict) else "",
                        "facts": len((result or {}).get("facts") or []) if isinstance(result, dict) else 0,
                        "findings": len((result or {}).get("findings") or []) if isinstance(result, dict) else 0,
                    },
                )
                if self.testability_ledger is not None:
                    state_store.save_testability(self.testability_ledger.to_dict())
                if getattr(self, "coverage_ledger", None) is not None:
                    state_store.save_coverage_ledger(self.coverage_ledger.to_dict())
            except Exception:
                pass
        return result

    def _run_dispatch(self, intent: Dict[str, Any], worker: Any) -> Dict[str, Any]:
        data = intent.get("data") or {}
        direction = str(data.get("direction") or "fuzz").lower()
        if direction == "sleep":
            return self._run_sleep(intent, worker)
        if data.get("primitive") or data.get("primitive_tests") or direction == "primitive":
            return self._run_primitive_tests(intent, worker)
        if data.get("chain_stage") or data.get("chain_intent") or direction == "chain":
            return self._run_chain(intent, worker)
        if direction == "map":
            return self._run_map(intent, worker)
        if data.get("gap_type") == "endpoint_unexecuted" or direction in ("probe_endpoint", "endpoint_probe"):
            if not data.get("primitive") and not data.get("chain_stage"):
                return self._run_endpoint_probe(intent, worker)
        if direction == "authz":
            return self._run_authz(intent, worker)
        if isinstance(data.get("parameters"), list) and len(data.get("parameters") or []) >= 2:
            return self._run_multi_param(intent, worker)
        return self._run_fuzz(intent, worker)


def _origin_scope_key(url: str) -> str:
    try:
        p = urlparse(str(url or ""))
        scheme = (p.scheme or "http").lower()
        host = (p.hostname or "").lower().strip(".")
        port = p.port
        if port is None:
            port = 443 if scheme == "https" else 80
        return f"{scheme}://{host}:{port}"
    except Exception:
        return str(url or "").strip().lower()


def _derive_company_name(url: str) -> str:
    """Origin-scoped company key (scheme + host + port); never share across ports."""
    try:
        p = urlparse(str(url or ""))
        scheme = (p.scheme or "http").lower()
        host = (p.hostname or "default").lower().strip(".") or "default"
        port = p.port
        if port is None:
            port = 443 if scheme == "https" else 80
        return f"{scheme}-{host}-{port}"
    except Exception:
        return "default"


def _company_dir_default(company: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "-", company or "default").strip("-.") or "default"
    return os.path.join(os.getcwd(), "runs", "_companies", safe)


# Shared default task state: every command connects automatically (no --task flag).
DEFAULT_TASK_ID = "default"


def _default_task_dir() -> str:
    return os.path.join(os.getcwd(), "runs", "default_task")


def load_default_task() -> Dict[str, Any]:
    task_path = os.path.join(_default_task_dir(), "task.json")
    if not os.path.exists(task_path):
        return {"task_id": DEFAULT_TASK_ID, "goal": "", "links": []}
    try:
        data = json.load(open(task_path, "r", encoding="utf-8"))
        if isinstance(data, dict):
            data.setdefault("task_id", DEFAULT_TASK_ID)
            data.setdefault("goal", "")
            data.setdefault("links", [])
            return data
    except Exception:
        pass
    return {"task_id": DEFAULT_TASK_ID, "goal": "", "links": []}


def resolve_goal_with_default(goal: Any, target: str, fallback_prefix: str, *, allow_default: bool = True) -> str:
    """Use explicit --goal, else a same-origin default task goal, else derive safely."""
    explicit = str(goal or "").strip()
    default_goal = ""
    if allow_default:
        try:
            task = load_default_task()
            target_key = _origin_scope_key(target)
            scopes = task.get("scopes") if isinstance(task.get("scopes"), dict) else {}
            if target_key and isinstance(scopes.get(target_key), dict):
                default_goal = str((scopes.get(target_key) or {}).get("goal") or "").strip()
            if not default_goal and target_key:
                for link in reversed(task.get("links") or []):
                    if not isinstance(link, dict):
                        continue
                    link_target = str(link.get("target") or link.get("url") or "")
                    if _origin_scope_key(link_target) == target_key:
                        default_goal = str(link.get("goal") or "").strip()
                        break
        except Exception:
            default_goal = ""
    chosen = explicit or default_goal
    if not chosen:
        host = urlparse(str(target or "")).netloc or str(target or "").strip() or "target"
        chosen = f"{fallback_prefix} on {host}"
    return chosen[:1200]


def connect_default_task(
    command: str,
    goal: str,
    *,
    run_dir: str = "",
    target: str = "",
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Connect this command run to the shared default task and persist its goal/link."""
    task_dir = _default_task_dir()
    os.makedirs(task_dir, mode=0o700, exist_ok=True)
    now = dt.datetime.now(dt.timezone.utc).isoformat()
    task = load_default_task()
    goal_text = str(goal or "").strip()[:1200]
    origin_key = _origin_scope_key(target)
    scopes = task.get("scopes") if isinstance(task.get("scopes"), dict) else {}
    if goal_text:
        task["goal"] = goal_text
        if origin_key:
            scopes[origin_key] = {"goal": goal_text, "updated_at": now}
            task["scopes"] = scopes
            task["target_origin"] = origin_key
    link: Dict[str, Any] = {
        "task_id": DEFAULT_TASK_ID,
        "task_dir": task_dir,
        "command": command,
        "goal": str(goal_text or task.get("goal") or ""),
        "target": str(target or ""),
        "origin": origin_key,
        "connected_at": now,
    }
    if run_dir:
        link["run_dir"] = os.path.abspath(run_dir)
    if extra:
        link.update(extra)
    links = list(task.get("links") or [])
    links.append(link)
    task["links"] = links[-100:]
    task["updated_at"] = now
    task_path = os.path.join(task_dir, "task.json")
    tmp = f"{task_path}.tmp.{os.getpid()}.{threading.get_ident()}"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(task, fh, ensure_ascii=False, indent=2)
        os.replace(tmp, task_path)
    except OSError:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass
    try:
        with open(os.path.join(task_dir, "links.jsonl"), "a", encoding="utf-8") as fh:
            fh.write(json.dumps(link, ensure_ascii=False) + "\n")
    except OSError:
        pass
    return link


def _task_ui_graph(runner: Any) -> Dict[str, Any]:
    """Convert a task's exploration graph into the full-stack graph UI payload."""
    snap = runner.exploration_graph.to_dict()
    raw_nodes = snap.get("nodes") or {}
    raw_edges = snap.get("edges") or []
    nodes: List[Dict[str, Any]] = []
    counts: Dict[str, int] = {}
    if isinstance(raw_nodes, dict):
        items = raw_nodes.items()
    else:
        items = [
            (str(n.get("id") or i), n)
            for i, n in enumerate(raw_nodes if isinstance(raw_nodes, list) else [])
            if isinstance(n, dict)
        ]
    for nid, node in items:
        if not isinstance(node, dict):
            continue
        kind = str(node.get("kind") or "node")
        counts[kind] = counts.get(kind, 0) + 1
        data = node.get("data") if isinstance(node.get("data"), dict) else {}
        ui_node: Dict[str, Any] = {
            "id": str(nid),
            "type": kind,
            "label": str(node.get("label") or data.get("summary") or nid),
            "status": str(node.get("status") or ""),
        }
        for key in (
            "severity",
            "category",
            "payload",
            "evidence",
            "confidence",
            "summary",
            "verified",
            "poe",
            "worker_id",
            "direction",
            "target",
            "flag",
            "retest_status",
            "source",
            "decision",
            "url",
            "method",
            "param",
            "parameter",
            "parameter_location",
        ):
            if key in data and not isinstance(data[key], (dict, list)):
                ui_node[key] = data[key]
        poc = data.get("poc") if isinstance(data.get("poc"), dict) else {}
        if poc.get("ready"):
            ui_node["poc"] = str(poc.get("curl") or "")
            ui_node["steps_to_reproduce"] = list(poc.get("steps") or [])
            ui_node["request"] = str(poc.get("http_request") or "")
            ui_node["response"] = str(poc.get("response_snippet") or "")
            ui_node["method"] = str(poc.get("method") or ui_node.get("method") or "")
            if poc.get("url"):
                ui_node["url"] = str(poc.get("url"))
            if poc.get("requires_credentials"):
                ui_node["poc_requires_credentials"] = True
                ui_node["poc_redacted_headers"] = list(poc.get("redacted_headers") or [])
        tags: List[str] = []
        if node.get("status"):
            tags.append(str(node.get("status")))
        if data.get("direction"):
            tags.append(str(data.get("direction")))
        if data.get("severity"):
            tags.append(str(data.get("severity")))
        if data.get("retest_status"):
            tags.append(str(data.get("retest_status")))
        ui_node["risk_tags"] = tags[:8]
        nodes.append(ui_node)
    edges: List[Dict[str, Any]] = []
    for edge in raw_edges:
        if not isinstance(edge, dict):
            continue
        src = str(edge.get("from") or "")
        dst = str(edge.get("to") or "")
        if not src or not dst:
            continue
        etype = str(edge.get("type") or "edge")
        edges.append({"from": src, "to": dst, "type": etype, "label": str(edge.get("label") or etype)})
    try:
        cov = runner.asset_graph.coverage()
    except Exception:
        cov = {}
    findings_total = counts.get("finding", 0)
    findings_verified = sum(
        1 for n in nodes if n.get("type") == "finding" and bool(n.get("verified"))
    )
    summary = {
        "nodes": len(nodes),
        "edges": len(edges),
        "goals": counts.get("goal", 0),
        "intents": counts.get("intent", 0),
        "facts": counts.get("fact", 0),
        "findings": findings_total,
        "verified_findings": findings_verified,
        "endpoints": cov.get("endpoints_mapped", 0),
        "endpoints_tested": cov.get("endpoints_tested", 0),
        "parameters": cov.get("parameters_tested", cov.get("parameters_mapped", 0)),
        "identities": 2 if (runner.config.auth_public or {}).get("secondary") else 1,
        "assets_total": cov.get("total_assets", 0),
        "assets_tested": cov.get("tested_assets", 0),
        "asset_coverage_pct": cov.get("coverage_pct", 0.0),
        "status": snap.get("status") or runner.exploration_graph.status,
    }
    return {"nodes": nodes, "edges": edges, "summary": summary, "sequences": []}


def _run_task_command_impl(args: argparse.Namespace) -> int:
    """Internal task command implementation (wrapped for robust interrupt finalization)."""
    started = time.monotonic()
    worker_count = getattr(args, "workers", None)
    effective_workers = max(1, int(3 if worker_count is None else worker_count))
    tmpl, base_cookie = build_template(args, require_keyword=False)
    if not getattr(tmpl, "keyword", None):
        tmpl.keyword = "FUZZ"
    os.makedirs(args.output, mode=0o700, exist_ok=True)
    graph_server: Optional[Dict[str, Any]] = None
    try:
        graph_server = start_graph_server(
            args.output,
            target_url=tmpl.url,
            version=f"v{TOOL_VERSION}",
            graph={"nodes": [], "edges": [], "summary": {"status": "starting"}, "sequences": []},
        )
    except Exception:
        graph_server = None
    if not args.silent:
        print(f"zipia {TOOL_VERSION} :: planner/worker agent task (black-box, authorized testing only)", file=sys.stderr)
        if graph_server is not None:
            print(f":: Graph : live at {graph_server['url']}", file=sys.stderr)
        print(f":: Goal   : {args.goal}", file=sys.stderr)
        print(f":: Target : {tmpl.method} {tmpl.url}", file=sys.stderr)
        print(f":: Team   : planner + up to {effective_workers} concurrent single-intent worker(s), debounce={args.planner_debounce}s", file=sys.stderr)
        if not getattr(args, "once", False):
            print(":: Mode   : continuous — keeps digging until Ctrl+C (stops and writes report on interrupt)", file=sys.stderr)
    brain = Brain(
        model=args.model,
        timeout=args.brain_timeout,
        cwd=None,
        verbose=bool(args.verbose and not args.silent),
        api_base=getattr(args, "api_base", None),
        api_key=getattr(args, "llm_api_key", None),
        api_model=getattr(args, "api_model", None),
        max_retries=getattr(args, "model_retries", 3),
        escalation_model=getattr(args, "escalation_model", None),
        free_mode=bool(getattr(args, "free", False)),
    )
    try:
        primary, secondary = setup_identities(args, tmpl, brain)
    except SystemExit as exc:
        if exc.code == 2:
            return 2
        raise
    validation_error = authz_validation_error(args, primary, secondary)
    if validation_error:
        print(f"[!] {validation_error}", file=sys.stderr)
        return 2
    isolated_run = bool(
        getattr(args, "fresh", False)
        or os.environ.get("ZIPIA_ISOLATED", "").lower() in ("1", "true", "yes")
        or os.environ.get("ZIPIA_FRESH", "").lower() in ("1", "true", "yes")
    )
    company = str(getattr(args, "company", "") or _derive_company_name(tmpl.url))
    if isolated_run:
        company = f"{company}-run-{os.path.basename(os.path.abspath(args.output))}"
    company_dir = str(
        getattr(args, "company_dir", "")
        or (os.path.join(os.path.abspath(args.output), "company") if isolated_run else _company_dir_default(company))
    )
    os.makedirs(company_dir, mode=0o700, exist_ok=True)
    try:
        from agent.graph import cleanup_stale_temp_files as _cleanup_tmp
        _cleanup_tmp(os.path.abspath(args.output))
        _cleanup_tmp(company_dir)
    except Exception:
        pass
    task_goal = resolve_goal_with_default(
        args.goal,
        tmpl.url,
        "Find and prove security vulnerabilities",
        allow_default=not isolated_run,
    )
    default_task_link = connect_default_task(
        "task",
        task_goal,
        run_dir=args.output,
        target=tmpl.url,
        extra={"isolated": isolated_run} if isolated_run else None,
    )
    engine = ZipiaTaskEngine(args, tmpl, primary, secondary, base_cookie, brain, args.output)
    task_state_store, task_state_migration = _v7_init_state_store(args.output, legacy_root=args.output)
    task_recovered: List[Dict[str, Any]] = []
    try:
        task_recovered = task_state_store.resume_stale_tasks(max_age_seconds=0)
    except Exception:
        task_recovered = []
    engine.state_store = task_state_store
    try:
        engine.outcome_store = OutcomeFeedbackStore(task_state_store.outcome_ledger_path)
    except Exception:
        engine.outcome_store = None
    try:
        engine.testability_ledger = TestabilityLedger(os.path.join(args.output, "testability_ledger.json"))
    except Exception:
        engine.testability_ledger = None
    task_run_key = f"task:{getattr(args, 'task_id', '') or os.path.basename(os.path.abspath(args.output))}"
    try:
        task_state_store.checkpoint_task(
            task_run_key,
            status="in_progress",
            phase="start",
            metadata={"target": tmpl.url, "goal": task_goal, "command": "task"},
        )
    except Exception:
        pass
    task_coverage_ledger: Optional[CoverageLedger] = None
    if zipia_v7.v7_enabled("coverage") or zipia_v7.v7_enabled("scheduler"):
        task_coverage_ledger = CoverageLedger(
            os.path.join(args.output, "coverage_ledger.json"),
            target=tmpl.url,
        )
        try:
            task_coverage_ledger.recover_interrupted_tasks()
        except Exception:
            pass
        engine.coverage_ledger = task_coverage_ledger
        if zipia_v7.v7_enabled("scheduler"):
            try:
                engine.exploration_scheduler = AdaptiveExplorationScheduler(
                    task_coverage_ledger,
                    target_url=tmpl.url,
                    max_chain_depth=int(os.environ.get("ZIPIA_V7_MAX_CHAIN_DEPTH", "2") or 2),
                )
            except Exception:
                pass
    explicit_silent_verify = bool(getattr(args, "silent_verify", False))
    if explicit_silent_verify:
        args.silent = True
    # Silenced task runs are bounded, self-terminating verification runs so
    # scripts never hang and a reserved verification budget is always honored.
    silent_verify = bool(
        explicit_silent_verify
        or (getattr(args, "silent", False) and not bool(getattr(args, "once", False)))
    )
    continuous = not bool(getattr(args, "once", False) or silent_verify)
    raw_task_timeout = getattr(args, "task_timeout", None)
    if raw_task_timeout is None:
        timeout_sec = 0.0 if continuous else (30.0 if silent_verify else 300.0)
    else:
        timeout_sec = float(raw_task_timeout or 0.0)
    fast_silent_verify = bool(silent_verify or (getattr(args, "silent", False) and not continuous))
    verification_reserve = min(10.0, max(1.0, timeout_sec * 0.2)) if (fast_silent_verify and timeout_sec > 0) else 0.0
    config = TaskConfig(
        goal=str(task_goal),
        target_url=tmpl.url,
        work_dir=args.output,
        task_id=str(getattr(args, "task_id", "") or ""),
        company=company,
        company_dir=company_dir,
        max_workers=effective_workers,
        max_planner_rounds=0 if continuous else max(1, min(int(args.max_planner_rounds or 8), 3 if silent_verify else 8)),
        max_intents_per_round=max(1, int(args.max_intents or 4)),
        max_idle_wakes=max(1, int(args.max_idle_wakes or 2)),
        timeout_sec=timeout_sec,
        continuous=continuous,
        fast_silent_verify=fast_silent_verify,
        verification_reserve_sec=verification_reserve,
        planner_debounce=max(0.0, float(args.planner_debounce or 0.25)),
        worker_grace_sec=max(0.0, float(getattr(args, "worker_grace", 5.0) or 5.0)),
        retest=not bool(getattr(args, "no_retest", False)),
        retest_delay=max(0.0, float(getattr(args, "retest_delay", 0.0) or 0.0)),
        retest_timeout=float(getattr(args, "timeout", 10) or 10),
        verify_tls=not bool(getattr(args, "insecure", False)),
        verbose=bool(getattr(args, "verbose", False) and not args.silent),
        user_instructions=str(getattr(args, "user_prompt", None) or getattr(args, "prompt_extra", None) or "")[:1200],
        task_context=str(getattr(args, "context", None) or "")[:4000],
        tool_version=TOOL_VERSION,
        extra_report={"default_task": default_task_link},
        auth_public={
            "primary": primary.public(),
            "secondary": secondary.public() if secondary else None,
            "anonymous_used": True,
        },
    )
    runner = TaskRunner(config, engine, brain=brain)
    engine._findings_store_ref = runner.findings_store
    engine.vault = runner.vault
    if task_coverage_ledger is not None:
        try:
            runner.planner.coverage_ledger = task_coverage_ledger
            runner.planner.exploration_scheduler = engine.exploration_scheduler
        except Exception:
            pass
    try:
        runner.planner.testability_ledger = engine.testability_ledger
        runner.planner.outcome_store = engine.outcome_store
    except Exception:
        pass
    if graph_server is not None:
        try:
            graph_server["activity"](f"Task started: {task_goal}", "task")
        except Exception:
            pass

    def _publish_task_graph(message: str = "") -> Optional[Dict[str, Any]]:
        try:
            ui_graph = _task_ui_graph(runner)
        except Exception:
            return None
        if graph_server is not None:
            try:
                if message:
                    graph_server["publish"](ui_graph, message=message)
                else:
                    graph_server["publish"](ui_graph)
            except Exception:
                pass
        return ui_graph

    stop_pub = threading.Event()

    def _task_graph_loop() -> None:
        last_rev = -1
        while not stop_pub.wait(0.3):
            try:
                rev = runner.exploration_graph.revision
            except Exception:
                continue
            if rev != last_rev:
                last_rev = rev
                _publish_task_graph()

    pub_thread = threading.Thread(target=_task_graph_loop, name="zipia-task-graph", daemon=True)
    pub_thread.start()
    try:
        summary = runner.run()
    finally:
        stop_pub.set()
        pub_thread.join(timeout=0.5)
    final_task_graph = _publish_task_graph(f"Task finished: status={summary.get('status')}")
    if task_coverage_ledger is not None:
        try:
            task_coverage_ledger.save()
            gap_tasks = task_coverage_ledger.generate_gap_tasks(limit=10, phase="late")
            if not gap_tasks:
                try:
                    gap_tasks = task_coverage_ledger.open_gap_tasks(limit=10)
                except Exception:
                    gap_tasks = []
            if isinstance(summary, dict):
                summary["coverage_ledger"] = {
                    "artifact": task_coverage_ledger.path,
                    "summary": task_coverage_ledger.summary(),
                    "gap_tasks": gap_tasks,
                }
                if isinstance(summary.get("artifacts"), dict):
                    summary["artifacts"]["coverage_ledger"] = task_coverage_ledger.path
        except Exception:
            pass
    task_state_report: Dict[str, Any] = {}
    try:
        if task_coverage_ledger is not None:
            task_state_store.save_coverage_ledger(task_coverage_ledger.to_dict())
        if engine.testability_ledger is not None:
            task_state_store.save_testability(engine.testability_ledger.to_dict())
        elif not task_state_store.exists("testability"):
            task_state_store.save_testability(
                {"schema_version": 1, "kind": "zipia_testability_ledger", "decisions": [], "deferred": []}
            )
        if not task_state_store.exists("outcome_ledger"):
            task_state_store.save_outcome_ledger(
                {"schema_version": 1, "kind": "zipia_outcome_ledger", "records": []}
            )
        if zipia_v7.v7_enabled("brain") and isinstance(getattr(brain, "v7_cache", None), dict):
            task_state_store.save_novelty_cache(
                {
                    "schema_version": 1,
                    "kind": "zipia_novelty_cache",
                    "entries": dict(brain.v7_cache),
                    "pre_triage": dict(getattr(brain, "v7_pre_triage_stats", {}) or {}),
                }
            )
        final_status = str((summary or {}).get("status") or "completed") if isinstance(summary, dict) else "completed"
        task_state_store.complete_task(
            task_run_key,
            status="completed" if final_status in ("done", "completed") else final_status,
            result={"status": final_status},
        )
        task_state_report = _v7_state_snapshot(
            task_state_store,
            migration=task_state_migration,
            recovered_tasks=len(task_recovered),
        )
        if isinstance(summary, dict):
            summary["state_layer"] = task_state_report
            if isinstance(summary.get("artifacts"), dict):
                summary["artifacts"]["state_dir"] = task_state_store.state_dir
                summary["artifacts"]["state_task_file"] = task_state_store.task_state_path
    except Exception:
        pass
    try:
        graph_html_path = os.path.join(args.output, "graph.html")
        graph_json_path = os.path.join(args.output, "graph.json")
        now_iso = dt.datetime.now(dt.timezone.utc).isoformat()
        if final_task_graph is not None:
            rev = 0
            if graph_server is not None:
                try:
                    rev = int(graph_server["state"].get("revision") or 0)
                except Exception:
                    rev = 0
            ui_payload = graph_ui_payload(
                final_task_graph,
                target_url=tmpl.url,
                version=f"v{TOOL_VERSION}",
                generated_at=now_iso,
                live=True,
                revision=rev,
            )
            tmp_json = f"{graph_json_path}.tmp.{os.getpid()}"
            with open(tmp_json, "w", encoding="utf-8") as fh:
                json.dump(ui_payload, fh, ensure_ascii=False, indent=2)
            os.replace(tmp_json, graph_json_path)
            html_text = build_graph_html(
                final_task_graph,
                target_url=tmpl.url,
                version=f"v{TOOL_VERSION}",
                generated_at=now_iso,
                live=True,
                revision=rev,
            )
            tmp_html = f"{graph_html_path}.tmp.{os.getpid()}"
            with open(tmp_html, "w", encoding="utf-8") as fh:
                fh.write(html_text)
            os.replace(tmp_html, graph_html_path)
            if isinstance(summary.get("artifacts"), dict):
                summary["artifacts"]["graph_html"] = graph_html_path
                summary["artifacts"]["graph_json"] = graph_json_path
    except Exception:
        pass
    if not args.silent:
        print(
            f":: Task    : status={summary.get('status')} ({summary.get('closed_reason') or 'n/a'}) "
            f"planner_rounds={summary.get('planner_rounds')} workers={summary.get('workers')} "
            f"intents={summary.get('intents')} in {summary.get('elapsed_seconds')}s",
            file=sys.stderr,
        )
        mapping = summary.get("mapping") or {}
        print(
            f":: Coverage: urls={mapping.get('urls_tested', 0)}/{mapping.get('urls_mapped', 0)} "
            f"endpoints={mapping.get('endpoints_tested', 0)}/{mapping.get('endpoints_mapped', 0)} "
            f"url_params={mapping.get('url_parameters_tested', 0)}/{mapping.get('url_parameters_mapped', 0)} "
            f"params={mapping.get('parameters_tested', 0)}/{mapping.get('parameters_mapped', 0)} "
            f"asset_cov={mapping.get('asset_test_coverage_pct', 0)}%",
            file=sys.stderr,
        )
        print(
            f":: Findings: {summary.get('findings', 0)} total, {summary.get('verified_findings', 0)} verified; "
            f"retest={json.dumps((summary.get('retest') or {}).get('by_status') or {})}",
            file=sys.stderr,
        )
        if args.verbose:
            for f in (summary.get("report") or {}).get("findings") or []:
                print(
                    f"  [{str(f.get('severity') or 'info').upper()}] {f.get('title')} "
                    f"(verified={f.get('verified')}, retest={f.get('retest_display')})",
                    file=sys.stderr,
                )
        print(f":: Report  : {summary.get('artifacts', {}).get('report_md')}", file=sys.stderr)
        print(f":: Graph   : {summary.get('artifacts', {}).get('graph_html') or summary.get('artifacts', {}).get('exploration_graph')}", file=sys.stderr)
        print(f":: Assets  : {summary.get('artifacts', {}).get('asset_graph')} (shared: {summary.get('artifacts', {}).get('shared_asset_graph')})", file=sys.stderr)
        print(f":: Tokens  : {_token_summary_line(brain.usage_summary())}", file=sys.stderr)
    status = summary.get("status")
    if fast_silent_verify and status in ("done", "blocked", "timeout"):
        return 0
    if status == "done":
        return 0
    if status == "interrupted":
        return 130
    if status == "timeout":
        return 3
    return 4


def _write_minimal_interrupt_artifacts(
    args: argparse.Namespace,
    state_store: Any,
    task_run_key: str,
    error: str = "",
) -> Dict[str, Any]:
    """Best-effort finalization when interrupted before/outside TaskRunner.run."""
    output = os.path.abspath(str(getattr(args, "output", "") or os.getcwd()))
    os.makedirs(output, mode=0o700, exist_ok=True)
    os.makedirs(os.path.join(output, "agent"), exist_ok=True)
    os.makedirs(os.path.join(output, "findings"), exist_ok=True)
    target = str(getattr(args, "url", "") or "")
    goal = resolve_goal_with_default(
        getattr(args, "goal", None),
        target,
        "Find and prove security vulnerabilities",
        allow_default=False,
    )
    task_id = os.path.basename(output)
    try:
        existing = state_store.get_task(task_run_key) if hasattr(state_store, "get_task") else None
        if not (isinstance(existing, dict) and str(existing.get("status") or "").lower() == "interrupted"):
            state_store.record_interrupted_task(
                task_run_key,
                reason="interrupted_by_operator",
                details={"source": "task_command_wrapper"},
            )
    except Exception:
        try:
            state_store.complete_task(task_run_key, status="interrupted", result={"status": "interrupted"})
        except Exception:
            pass
    try:
        if hasattr(state_store, "exists"):
            if not state_store.exists("outcome_ledger"):
                state_store.save_outcome_ledger({"schema_version": 1, "kind": "zipia_outcome_ledger", "records": []})
            if not state_store.exists("testability"):
                state_store.save_testability({"schema_version": 1, "kind": "zipia_testability_ledger", "decisions": [], "deferred": []})
            if not state_store.exists("coverage_ledger"):
                state_store.save_coverage_ledger({"schema_version": 1, "kind": "zipia_coverage_ledger", "endpoints": {}, "parameters": {}, "categories": {}, "auth_contexts": {}, "history": [], "tasks": {}})
    except Exception:
        pass
    findings_path = os.path.join(output, "findings", "findings.json")
    report_json_path = os.path.join(output, "report.json")
    artifacts = {
        "run_dir": output,
        "report_md": os.path.join(output, "report.md"),
        "report_json": report_json_path,
        "report_html": os.path.join(output, "report.html"),
        "findings_json": findings_path,
        "findings_workflow": os.path.join(output, "findings", "findings_workflow.json"),
        "leads_json": os.path.join(output, "findings", "leads.json"),
        "exploration_graph": os.path.join(output, "exploration_graph.json"),
    }
    if not os.path.exists(report_json_path):
        try:
            store = FindingsStore(output, task_id=task_id)
            base_report = {
                "tool": "zipia",
                "version": TOOL_VERSION,
                "target": target,
                "goal": goal,
                "status": "interrupted",
                "task_status": "interrupted",
                "closed_reason": "interrupted_by_operator",
                "partial": True,
                "authorized_use_only": True,
                "elapsed_seconds": 0.0,
                "errors": [error] if error else [],
                "artifacts": artifacts,
            }
            paths = store.write_exports(extra=base_report)
            artifacts.update(paths)
            try:
                report_obj = json.load(open(paths["report_json"], encoding="utf-8"))
                with open(artifacts["report_html"], "w", encoding="utf-8") as fh:
                    fh.write(render_report_html(report_obj))
            except Exception:
                pass
        except Exception:
            pass
    exp_path = os.path.join(output, "exploration_graph.json")
    if not os.path.exists(exp_path):
        try:
            exp_graph = ExplorationGraph(exp_path, task_id=task_id, goal=goal)
            exp_graph.status = "interrupted"
            exp_graph.closed_reason = "interrupted_by_operator"
            exp_graph.add_goal(goal, data={"target": target, "blackbox": True}, source="interrupt")
            for node in exp_graph.nodes.values():
                if isinstance(node, dict) and node.get("kind") == "intent" and node.get("status") in ("running", "in_progress", "queued"):
                    node["status"] = "cancelled"
            exp_graph.save()
        except Exception:
            pass
    summary_path = os.path.join(output, "agent", "summary.json")
    summary: Dict[str, Any] = {
        "task_id": task_id,
        "status": "interrupted",
        "closed_reason": "interrupted_by_operator",
        "goal": goal,
        "target": target,
        "elapsed_seconds": 0.0,
        "planner_rounds": 0,
        "workers": 0,
        "findings": 0,
        "verified_findings": 0,
        "leads": 0,
        "artifacts": artifacts,
    }
    if not os.path.exists(summary_path):
        try:
            from agent.graph import atomic_write_json as _atomic_write_json
            _atomic_write_json(summary_path, summary, mode=0o600)
        except Exception:
            pass
    return summary


def run_task_command(args: argparse.Namespace) -> int:
    """CLI entrypoint for `zipia task` with robust early/mid-run interrupt handling."""
    started = time.monotonic()
    output = os.path.abspath(str(getattr(args, "output", "") or os.path.join(os.getcwd(), "runs", "task")))
    os.makedirs(output, mode=0o700, exist_ok=True)
    os.makedirs(os.path.join(output, "state"), mode=0o700, exist_ok=True)
    try:
        state_store, _migration = _v7_init_state_store(output, legacy_root=output)
    except Exception:
        state_store = None
    task_run_key = f"task:{getattr(args, 'task_id', '') or os.path.basename(output)}"
    if state_store is not None:
        try:
            state_store.checkpoint_task(
                task_run_key,
                status="in_progress",
                phase="start",
                metadata={
                    "target": str(getattr(args, "url", "") or ""),
                    "goal": str(getattr(args, "goal", "") or ""),
                    "command": "task",
                    "started_at": dt.datetime.now(dt.timezone.utc).isoformat(),
                },
            )
        except Exception:
            pass
    prev_handlers: Dict[int, Any] = {}
    signal_count = {"n": 0}

    def _handler(signum: int, frame: Any) -> None:
        signal_count["n"] += 1
        if signal_count["n"] == 1:
            raise KeyboardInterrupt("interrupted_by_operator")
        # Subsequent signals during finalization are ignored.
        return

    if threading.current_thread() is threading.main_thread():
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                prev_handlers[sig] = signal.getsignal(sig)
                signal.signal(sig, _handler)
            except Exception:
                pass
    try:
        return _run_task_command_impl(args)
    except KeyboardInterrupt:
        # Shield fallback artifact writing from a second signal.
        if threading.current_thread() is threading.main_thread():
            for sig in (signal.SIGINT, signal.SIGTERM):
                try:
                    signal.signal(sig, signal.SIG_IGN)
                except Exception:
                    pass
        if state_store is not None:
            _write_minimal_interrupt_artifacts(args, state_store, task_run_key)
        else:
            try:
                _write_minimal_interrupt_artifacts(args, zipia_state.StateStore(os.path.join(output, "state")), task_run_key)
            except Exception:
                pass
        return 130
    finally:
        if threading.current_thread() is threading.main_thread():
            for sig, handler in prev_handlers.items():
                try:
                    signal.signal(sig, handler)
                except Exception:
                    pass


def _retest_load_report(run_dir: str) -> Optional[Dict[str, Any]]:
    report_path = os.path.join(run_dir, "report.json")
    if not os.path.exists(report_path):
        return None
    try:
        data = json.load(open(report_path, "r", encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _retest_resolve_target(run_dir: str, base_report: Optional[Dict[str, Any]]) -> str:
    """Find the original target URL for a past run from its saved artifacts."""
    candidates: List[Any] = []
    if isinstance(base_report, dict):
        candidates.extend([base_report.get("target"), base_report.get("url")])
        dt_link = base_report.get("default_task")
        if isinstance(dt_link, dict):
            candidates.append(dt_link.get("target"))
        for key in ("surface_map", "mapping", "coverage_ledger", "coverage"):
            obj = base_report.get(key)
            if isinstance(obj, dict):
                candidates.extend([obj.get("target"), obj.get("seed_url"), obj.get("origin"), obj.get("url")])
    for rel in ("hits/surface_map.json", "surface_map.json", "coverage_ledger.json", "hits/endpoint_map.json"):
        path = os.path.join(run_dir, rel)
        if not os.path.exists(path):
            continue
        try:
            obj = json.load(open(path, "r", encoding="utf-8"))
        except Exception:
            continue
        if isinstance(obj, dict):
            candidates.extend([obj.get("target"), obj.get("seed_url"), obj.get("origin"), obj.get("url")])
            summary = obj.get("summary")
            if isinstance(summary, dict):
                candidates.append(summary.get("target"))
    try:
        task = load_default_task()
        for link in reversed(task.get("links") or []):
            if not isinstance(link, dict):
                continue
            if os.path.abspath(str(link.get("run_dir") or "")) == os.path.abspath(run_dir):
                candidates.extend([link.get("target"), link.get("url")])
    except Exception:
        pass
    for raw in candidates:
        value = str(raw or "").strip()
        if value.startswith(("http://", "https://")):
            return value
    return ""


def _retest_update_graph_goal(run_dir: str, goal: str, target: str) -> bool:
    """Update or create the task goal in a past exploration graph before resuming."""
    exp_path = os.path.join(run_dir, "exploration_graph.json")
    if not os.path.exists(exp_path):
        return False
    try:
        exp_graph = ExplorationGraph(exp_path, task_id="retest", autosave=False)
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        goals = [
            n for n in exp_graph.nodes.values()
            if isinstance(n, dict) and n.get("kind") == "goal"
        ]
        goals.sort(key=lambda n: str(n.get("created_at") or ""))
        if goals:
            primary = goals[0]
            primary["label"] = str(goal or "")[:1000]
            primary["status"] = "open"
            primary["updated_at"] = now
            data = primary.setdefault("data", {})
            data["updated_by"] = "retest"
            data["updated_at"] = now
            if target:
                data["target"] = target
            for key in ("proven_by", "prove_reason", "proven_at"):
                data.pop(key, None)
            for other in goals[1:]:
                if other.get("status") != "met":
                    other["status"] = "met"
                    other["updated_at"] = now
                    other.setdefault("data", {})["superseded_by_retest"] = True
        else:
            exp_graph.add_goal(goal, data={"target": target, "updated_by": "retest"}, source="retest")
        exp_graph.status = "running"
        exp_graph.closed_reason = ""
        exp_graph.updated_at = now
        exp_graph.revision = int(exp_graph.revision or 0) + 1
        exp_graph.autosave = True
        exp_graph.save()
        return True
    except Exception:
        return False


def _retest_continue_task(args: argparse.Namespace, run_dir: str, target: str, goal: str) -> int:
    """Continue a past run through the normal task engine in the same run folder."""
    argv: List[str] = [
        "task",
        "-u",
        target,
        "--goal",
        goal,
        "--output",
        run_dir,
        "--once",
    ]
    primary_bearer = _primary_bearer_arg(args)
    primary_cookie = _primary_cookie_arg(args)
    secondary_bearer = _secondary_bearer_arg(args)
    secondary_cookie = _secondary_cookie_arg(args)
    for flag, value in (
        ("--bearer", primary_bearer),
        ("--cookie", primary_cookie),
        ("--user2-bearer", secondary_bearer),
        ("--user2-cookie", secondary_cookie),
    ):
        if value:
            argv.extend([flag, str(value)])
    if getattr(args, "authz", False):
        argv.append("--authz")
    if getattr(args, "free", False):
        argv.append("--free")
    else:
        argv.extend(["--model", str(getattr(args, "model", DEFAULT_MODEL) or DEFAULT_MODEL)])
    if getattr(args, "insecure", False):
        argv.append("--insecure")
    noise = getattr(args, "noise_profile", None)
    if noise:
        argv.extend(["--noise-profile", str(noise)])
    if getattr(args, "silent", False):
        argv.append("--silent")
    try:
        rc = main(argv)
        return int(rc or 0)
    except SystemExit as exc:
        try:
            return int(exc.code or 0)
        except Exception:
            return 1
    except KeyboardInterrupt:
        return 130


def run_retest_command(args: argparse.Namespace) -> int:
    """Retest saved findings and continue the past run with the updated goal and auth."""
    run_dir = os.path.abspath(args.run_dir)
    if not os.path.isdir(run_dir):
        print(f"[!] run directory not found: {run_dir}", file=sys.stderr)
        return 2
    base_report = _retest_load_report(run_dir)
    target = _retest_resolve_target(run_dir, base_report)
    store = FindingsStore(run_dir)
    findings = store.list_findings()
    retest_bearer = _resolve_bearer(_primary_bearer_arg(args), "--bearer")
    retest_cookie = _resolve_cookie(_primary_cookie_arg(args), "--cookie")
    retest_auth_headers: Dict[str, str] = {}
    if retest_bearer:
        retest_auth_headers["Authorization"] = f"Bearer {retest_bearer}"
    if retest_cookie:
        retest_auth_headers["Cookie"] = retest_cookie
    summary: Dict[str, Any] = {"retested": 0, "results": [], "by_status": {}, "status": "no_findings"}
    if findings:
        retester = Retester(
            store,
            timeout=float(args.timeout),
            verify_tls=not bool(args.insecure),
            delay=max(0.0, float(args.delay or 0.0)),
            auth_headers=retest_auth_headers or None,
        )
        summary = retester.retest_all(verified_only=not bool(args.all_findings))
        summary["status"] = "retested"
    else:
        summary["note"] = "no saved findings in this run; continuing directly with task testing"
    report_goal = (base_report or {}).get("goal") if isinstance(base_report, dict) else ""
    goal = str(getattr(args, "goal", None) or report_goal or load_default_task().get("goal") or "").strip()
    if not goal:
        goal = f"Continue testing {target or run_dir}"
    goal = goal[:1200]
    default_task_link = connect_default_task(
        "retest",
        goal,
        run_dir=run_dir,
        target=target,
        extra={"continued": True},
    )
    _retest_update_graph_goal(run_dir, goal, target)
    continuation_rc: Optional[int] = None
    if target:
        if not getattr(args, "silent", False):
            print(f":: Continue : resuming past run at {target} with updated goal", file=sys.stderr)
        continuation_rc = _retest_continue_task(args, run_dir, target, goal)
        summary["continued"] = True
        summary["continuation_exit_code"] = continuation_rc
    else:
        summary["continued"] = False
        summary["continuation_note"] = "no target URL found in saved run artifacts"
    # Reload artifacts changed by the continuation task, then persist the final snapshot.
    store = FindingsStore(run_dir)
    base_report = _retest_load_report(run_dir)
    if base_report is not None:
        base_report["retest"] = summary
        base_report["goal"] = goal
        base_report["default_task"] = default_task_link
        if target:
            base_report["target"] = base_report.get("target") or target
        store.write_exports(base_report=base_report)
    else:
        store.write_exports(
            extra={
                "retest": summary,
                "target": target,
                "goal": goal,
                "default_task": default_task_link,
            }
        )
    # Mirror retest verdicts onto the saved exploration graph so offline graph
    # artifacts agree with the findings store/report.
    try:
        exp_path = os.path.join(run_dir, "exploration_graph.json")
        if os.path.exists(exp_path):
            exp_graph = ExplorationGraph(exp_path, task_id=str(store.task_id or ""))
            for f in store.list_findings():
                exp_graph.update_finding_metadata(
                    str(f.get("id") or ""),
                    verified=bool(f.get("verified")),
                    poe=bool(f.get("poe")),
                    evidence_ids=list(f.get("evidence_ids") or []),
                    retest_status=f.get("retest_status"),
                    retest_display=f.get("retest_display"),
                    severity=f.get("severity"),
                )
    except Exception:
        pass
    if not getattr(args, "silent", False):
        print(
            f":: Retest  : retested={summary.get('retested')} by_status={json.dumps(summary.get('by_status') or {})}",
            file=sys.stderr,
        )
        for r in summary.get("results") or []:
            print(f"  {r.get('finding_id')}: {r.get('display')} — {r.get('note')}", file=sys.stderr)
        if continuation_rc is not None:
            print(f":: Continue : past run continued in {run_dir} (exit={continuation_rc})", file=sys.stderr)
    if args.json and not getattr(args, "silent", False):
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    if continuation_rc is not None:
        return continuation_rc
    return 0 if findings else 2

def run_self_tests() -> None:
    """Unit-style regression checks for canary gating, dedupe and static taxonomy."""
    xss_payload = "{{7*7}}<svg/onload=alert(1)>"
    xss_body = f"<html><body><div>{xss_payload}</div></body></html>"
    sigs = canary_signals(xss_payload, xss_body)
    assert "possible_unescaped_xss_reflection" in sigs, sigs
    assert not any(s.startswith("possible_template_math_eval") for s in sigs), sigs

    eval_sigs = canary_signals("{{7*7}}", "<div>{{7*7}} evaluated to 49</div>")
    assert "possible_template_math_eval_49" in eval_sigs, eval_sigs
    assert "possible_ssti_49" not in eval_sigs, eval_sigs

    literal_49 = "{{7*7}} confirm(49)"
    literal_sigs = canary_signals(literal_49, f"<div>{literal_49}</div>")
    assert not any(s.startswith("possible_template_math_eval") for s in literal_sigs), literal_sigs
    assert "possible_ssti_49" not in literal_sigs, literal_sigs

    benign_html = '<html><head><script src="/app.js"></script></head><body>ok</body></html>'
    escaped_html = (
        '<html><head><script src="/app.js"></script></head>'
        "<body>&lt;script&gt;alert(1)&lt;/script&gt;</body></html>"
    )
    for page in (benign_html, escaped_html):
        page_sigs = canary_signals("<script>alert(1)</script>", page)
        assert "possible_unescaped_xss_reflection" not in page_sigs, page_sigs
    raw_script_html = (
        '<html><head><script src="/app.js"></script></head>'
        "<body><script>alert(1)</script></body></html>"
    )
    assert "possible_unescaped_xss_reflection" in canary_signals(
        "<script>alert(1)</script>", raw_script_html
    )

    sqli_a = {
        "title": "SQL injection in q",
        "severity": "high",
        "confidence": 0.9,
        "category": "sqli",
        "payload": "' OR 1=1--",
        "evidence": "SQL syntax error near q on /search?q=",
        "deterministic": True,
    }
    sqli_b = {
        "title": "SQL injection login bypass",
        "severity": "critical",
        "confidence": 0.85,
        "category": "sqli",
        "payload": "admin'--",
        "evidence": "SQL syntax error near q on /search?q=",
        "deterministic": True,
    }
    merged = merge_findings([], [sqli_a, sqli_b])
    assert len(merged) == 1, merged
    assert len(merged[0]["occurrences"]) == 2, merged[0]["occurrences"]

    ac_a = {
        "title": "Broken Object Level Authorization (BOLA/IDOR) on /api/items/1",
        "severity": "critical",
        "confidence": 0.97,
        "category": "bola",
        "payload": "https://target.example/api/items/1",
        "identity": "secondary",
        "evidence": "same resource across identities",
        "deterministic": True,
    }
    ac_b = dict(ac_a, title="Broken Object Level Authorization (BOLA/IDOR) on /api/items/2",
                payload="https://target.example/api/items/2")
    ac_same = dict(ac_a, payload="https://target.example/api/items/1", evidence="duplicate same endpoint")
    ac_merged = merge_findings([], [ac_a, ac_b, ac_same])
    assert len(ac_merged) == 2, ac_merged
    assert any(len(f.get("occurrences") or []) == 2 for f in ac_merged), ac_merged

    info = normalize_finding(
        {
            "title": "Information exposure via verbose error",
            "severity": "low",
            "confidence": 0.8,
            "category": "info_disclosure",
            "owasp_refs": ["CWE-601", "WSTG-v42-INPV-99"],
            "evidence": "stack trace returned",
        }
    )
    assert info and "CWE-209" in info["owasp_refs"], info
    assert "CWE-601" not in info["owasp_refs"] and "WSTG-v42-INPV-99" not in info["owasp_refs"], info

    assert is_speculative_finding({"title": "Possible SQL injection", "confidence": 0.9})
    assert is_speculative_finding({"title": "SQL injection", "confidence": 0.4})
    assert is_speculative_finding(
        {"title": "Prototype pollution", "confidence": 0.9, "evidence": "__proto__ accepted"}
    )
    assert not is_speculative_finding(
        {
            "title": "Prototype pollution",
            "confidence": 0.9,
            "evidence": "differential response observed; admin flag changed",
        }
    )
    assert not is_speculative_finding({"title": "SQL injection", "confidence": 0.9, "deterministic": True})
    confirmed, lead_items = split_model_findings(
        [
            {"title": "Possible XSS", "confidence": 0.8},
            {"title": "SQL injection", "confidence": 0.9, "deterministic": True},
            {
                "title": "Anonymous access properly denied on basket endpoint",
                "confidence": 0.95,
                "category": "auth-bypass",
                "evidence": "anonymous GET -> 401; no auth bypass observed",
            },
        ]
    )
    assert len(confirmed) == 1 and len(lead_items) == 1, (confirmed, lead_items)
    assert not any("properly denied" in str(x.get("title", "")) for x in confirmed + lead_items)

    # Credential fingerprint + public redaction + ownership-claim sanitization.
    fp = credential_fingerprint("bearer:TOKENVALUE123")
    assert len(fp) == 16 and fp == credential_fingerprint("bearer:TOKENVALUE123")
    ident = Identity(
        name="primary",
        auth_mode="bearer",
        headers={"Authorization": "Bearer TOKENVALUE123"},
    )
    pub = ident.public()
    assert pub["auth_mode"] == "bearer"
    assert pub["credential_fingerprint"] == fp
    assert "TOKENVALUE123" not in json.dumps(pub)
    sanitized = sanitize_ownership_claims(
        {
            "title": "BOLA: primary-owned object",
            "category": "bola",
            "evidence": "user1-owned data, owned by primary",
            "deterministic": False,
        }
    )
    assert "primary-owned" not in sanitized["title"].lower(), sanitized
    assert "cross-user accessible" in sanitized["title"].lower(), sanitized
    assert "user1-owned" not in sanitized["evidence"].lower(), sanitized
    proven = sanitize_ownership_claims(
        {
            "title": "BOLA: primary-owned object",
            "category": "bola",
            "evidence": "ownership proof marker",
            "deterministic": True,
            "ownership_proof": True,
        }
    )
    assert proven["title"] == "BOLA: primary-owned object", proven
    assert "TOKENVALUE123" not in redact_secret_values(
        "Authorization: Bearer TOKENVALUE123", ["TOKENVALUE123"]
    )

    # Deterministic content signals: directory listing, private key, env creds.
    listing = (
        '<html><head><title>Index of /backup/</title></head><body>'
        '<h1>Index of /backup/</h1><a href="../">Parent Directory</a>'
        '<a href="db.sql">db.sql</a></body></html>'
    )
    assert "directory_listing_detected" in canary_signals("backup/", listing)
    listing_hit = {
        "payload": "backup/",
        "status": 200,
        "length": len(listing),
        "signals": ["directory_listing_detected"],
        "signal_markers": extract_signal_markers(listing),
        "baseline_like": False,
        "body_snippet": clean_body_snippet(listing, 320),
    }
    dir_findings = promote_deterministic_findings([listing_hit], [], "http://target/")
    assert len(dir_findings) == 1, dir_findings
    df = dir_findings[0]
    assert df["severity"] == "medium" and df["category"] == "directory_listing", df
    assert df["confidence"] == 0.9 and df["deterministic"] is True, df
    assert "WSTG-v42-CONF-07" in df["owasp_refs"] and "CWE-200" in df["owasp_refs"], df
    assert "Index of /backup/" in df["title"] or "Index of /backup/" in df["evidence"], df
    assert len(promote_deterministic_findings([listing_hit], dir_findings, "http://target/")) == 1

    spa = (
        '<html><head><title>My App</title></head><body><div id="root">Index of / docs</div>'
        '<script src="/app.js"></script></body></html>'
    )
    assert "directory_listing_detected" not in canary_signals("x", spa)
    spa_hit = {
        "payload": "x",
        "status": 200,
        "length": len(spa),
        "signals": ["directory_listing_detected"],
        "signal_markers": {},
        "baseline_like": True,
        "body_snippet": clean_body_snippet(spa, 320),
    }
    assert promote_deterministic_findings([spa_hit], [], "http://target/") == []

    priv_body = (
        "<pre>-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEAsecretkeybytes12345\n"
        "-----END RSA PRIVATE KEY-----</pre>"
    )
    priv_sigs = canary_signals("key", priv_body)
    assert "private_key_material" in priv_sigs, priv_sigs
    priv_red = redact_sensitive_text(priv_body)
    assert "-----BEGIN RSA PRIVATE KEY-----" in priv_red, priv_red
    assert "MIIEowIBAAKCAQEAsecretkeybytes12345" not in priv_red, priv_red
    priv_hit = {
        "payload": "key",
        "status": 200,
        "length": len(priv_body),
        "signals": priv_sigs,
        "signal_markers": extract_signal_markers(priv_body),
        "baseline_like": False,
        "body_snippet": clean_body_snippet(priv_body, 320),
    }
    priv_findings = promote_deterministic_findings([priv_hit], [], "http://target/")
    assert len(priv_findings) == 1, priv_findings
    pf = priv_findings[0]
    assert pf["severity"] == "high" and pf["category"] == "sensitive_data_exposure", pf
    assert pf["deterministic"] is True, pf
    assert "MIIEowIBAAKCAQEAsecretkeybytes12345" not in json.dumps(pf), pf
    assert "CWE-538" in pf["owasp_refs"] and "API8:2023" in pf["owasp_refs"], pf

    env_body = (
        "<pre>AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
        "DB_PASSWORD=supersecret123\n</pre>"
    )
    env_sigs = canary_signals("env", env_body)
    assert "sensitive_credential_material" in env_sigs, env_sigs
    env_snip = clean_body_snippet(env_body, 320)
    assert "wJalr" not in env_snip and "supersecret123" not in env_snip, env_snip
    env_hit = {
        "payload": ".env",
        "status": 200,
        "length": len(env_body),
        "signals": env_sigs,
        "signal_markers": extract_signal_markers(env_body),
        "baseline_like": False,
        "body_snippet": env_snip,
    }
    env_findings = promote_deterministic_findings([env_hit], [], "http://target/.env")
    assert len(env_findings) == 1, env_findings
    ef = env_findings[0]
    assert ef["severity"] == "high" and ef["category"] == "sensitive_data_exposure", ef
    assert "AWS_SECRET_ACCESS_KEY=" in ef["evidence"], ef
    assert "supersecret123" not in json.dumps(ef) and "wJalr" not in json.dumps(ef), ef
    assert "CWE-200" in ef["owasp_refs"] and "API3:2023" in ef["owasp_refs"], ef
    assert not ({"CWE-538", "API8:2023", "WSTG-v42-CONF-07", "OWASP-Top10-2025-A05"} & set(ef["owasp_refs"])), ef

    json_cred = '{"apiKey": "sk-live-abc1234567890", "items": []}'
    assert "sensitive_credential_material" in canary_signals("x", json_cred)
    assert "sk-live-abc1234567890" not in redact_sensitive_text(json_cred)
    normal_api = '{"token": "abc123", "items": [], "secret": ""}'
    assert "sensitive_credential_material" not in canary_signals("x", normal_api)
    assert "secret_key" not in normal_api

    # Snippet hygiene and report error sanitization.
    css_snip = clean_body_snippet(
        "<html><head><style>body{color:red}</style></head><body><h1>Hello</h1></body></html>"
    )
    assert "color:red" not in css_snip and "Hello" in css_snip, css_snip
    raw_err = (
        'opencode run exited 1: {"type":"error","error":{"message":"upstream boom"}}\n'
        "Authorization: Bearer SUPERSECRETTOKEN123\n"
        "Cookie: session=abcdef123456\n" + ("x" * 900)
    )
    safe_err = sanitize_error_message(raw_err)
    assert len(safe_err) <= 400, len(safe_err)
    assert "SUPERSECRETTOKEN123" not in safe_err and "abcdef123456" not in safe_err, safe_err
    assert '"type":"error"' not in safe_err, safe_err
    ndjson = '{"type":"step_start","part":{}}\n{"type":"text","text":"leak"}\nmodel failed'
    safe_nd = sanitize_error_message(ndjson)
    assert "step_start" not in safe_nd and "model failed" in safe_nd, safe_nd
    assert len(
        dedupe_observed_hits(
            [
                {"payload": "a", "status": 200, "length": 1, "signals": [], "body_snippet": "x"},
                {"payload": "a", "status": 200, "length": 1, "signals": [], "body_snippet": "x"},
            ]
        )
    ) == 1

    # v4: separate root causes (SQLi vs verbose SQL error disclosure) and
    # deterministic promotion of injection canaries.
    info_sql = {
        "title": "Verbose database error disclosure on malformed search input",
        "severity": "medium",
        "confidence": 0.9,
        "category": "info-disclosure",
        "payload": "' OR 1=1-- ",
        "evidence": "HTTP 500 syntax error incomplete input",
        "deterministic": False,
    }
    merged_roots = merge_findings([], [sqli_a, info_sql])
    assert len(merged_roots) == 2, merged_roots
    assert {finding_family(f) for f in merged_roots} == {"sqli", "info"}, merged_roots
    sqli_dup = dict(sqli_a, title="SQL injection in search endpoint", payload="' OR '1'='1")
    merged_sqli = merge_findings([], [sqli_a, sqli_dup])
    assert len(merged_sqli) == 1 and len(merged_sqli[0]["occurrences"]) == 2, merged_sqli

    sql_body = "Error: SQL syntax error: incomplete input (HTTP 500)"
    sql_hit = {
        "payload": "' OR 1=1--",
        "status": 500,
        "length": 942,
        "signals": ["sql_error_signature:syntax error"],
        "signal_markers": {},
        "baseline_like": False,
        "body_snippet": sql_body,
    }
    det = promote_deterministic_findings([sql_hit], [], "http://t.example/search?q=FUZZ")
    assert len(det) == 2, det
    assert {finding_family(f) for f in det} == {"sqli", "info"}, det
    assert all(f["deterministic"] is True for f in det), det
    assert any("SQL injection" in f["title"] for f in det), det
    assert any("error disclosure" in f["title"].lower() for f in det), det
    again = promote_deterministic_findings([sql_hit], det, "http://t.example/search?q=FUZZ")
    assert len(again) == 2, again
    baseline_sql_hit = dict(sql_hit, baseline_like=True)
    assert promote_deterministic_findings([baseline_sql_hit], [], "http://target/") == []
    non_sql_payload_hit = dict(sql_hit, payload="hello")
    non_sql_promoted = promote_deterministic_findings([non_sql_payload_hit], [], "http://target/")
    # A non-SQL-metachar payload must not be promoted as SQL injection; verbose
    # error disclosure is still promoted as its own anomaly root cause.
    assert not any(finding_family(f) == "sqli" for f in non_sql_promoted), non_sql_promoted
    assert any(finding_family(f) == "info" for f in non_sql_promoted), non_sql_promoted

    ssti_hit = {
        "payload": "{{7*7}}",
        "status": 200,
        "length": 49,
        "signals": ["possible_template_math_eval_49"],
        "signal_markers": {},
        "baseline_like": False,
        "body_snippet": "<div>evaluated 49</div>",
    }
    lfi_hit = {
        "payload": "../../../../etc/passwd",
        "status": 200,
        "length": 80,
        "signals": ["possible_lfi_file_content"],
        "signal_markers": {},
        "baseline_like": False,
        "body_snippet": "root:x:0:0:root:/root:/bin/bash",
    }
    ssti_det = promote_deterministic_findings([ssti_hit], [], "http://target/")
    lfi_det = promote_deterministic_findings([lfi_hit], [], "http://target/")
    assert len(ssti_det) == 1 and finding_family(ssti_det[0]) == "ssti", ssti_det
    assert len(lfi_det) == 1 and finding_family(lfi_det[0]) == "lfi", lfi_det

    # v4: same JSON schema soft diffs collapse to the highest-scoring representative.
    shape = response_shape_signature('{"status":"success","data":[{"id":1}]}', "application/json")
    assert shape.startswith("json:"), shape
    assert shape == response_shape_signature('{"status":"success","data":[{"id":2}]}', "application/json")
    signal_hit = {
        "payload": "x' OR 1=1--",
        "category": "sqli",
        "technique": "tautology",
        "status": 500,
        "length": 942,
        "baseline_status": 200,
        "baseline_length": 30,
        "delta_length": 912,
        "content_type": "text/html",
        "signals": ["sql_error_signature:syntax error"],
        "baseline_like": False,
        "body_snippet": sql_body,
        "score": 150.0,
    }
    soft_a = {
        "payload": "0",
        "category": "sqli",
        "technique": "probe",
        "status": 200,
        "length": 9000,
        "baseline_status": 200,
        "baseline_length": 30,
        "delta_length": 8970,
        "content_type": "application/json",
        "signals": [],
        "baseline_like": False,
        "body_snippet": '{"status":"success","data":[{"id":1}]}',
        "norm_hash": "h1",
        "shape_signature": shape,
        "score": 55.0,
    }
    soft_b = dict(
        soft_a,
        payload="!",
        length=12000,
        delta_length=11970,
        body_snippet='{"status":"success","data":[{"id":22}]}',
        norm_hash="h2",
        score=60.0,
    )
    selected = select_hits_for_brain([soft_a, soft_b, signal_hit], 8)
    assert len(selected) == 2, [h["payload"] for h in selected]
    assert selected[0]["payload"].startswith("x'") and selected[1]["payload"] == "!", selected
    compact = hit_for_brain(signal_hit)
    assert "baseline_status" in compact and len(compact["body_snippet"]) <= 220, compact
    equal_base_hit = dict(signal_hit, status=200, length=30)
    equal_compact = hit_for_brain(equal_base_hit)
    assert "baseline_status" not in equal_compact, equal_compact
    assert normalize_payloads([["a", "sqli", "t"]], count=0) == []

    # v5: novelty scoring + exploration budget.
    scorer = NoveltyScorer()
    assert scorer.score("' OR 1=1--")["in_known_corpus"] is True
    assert scorer.score("' OR 1=1--")["score"] <= 0.25
    novel_rec = scorer.score("%27%09%2F%2A%21OR%2A%2F%209%3D9--")
    assert novel_rec["score"] > 0.25 and novel_rec["structural_terms"], novel_rec
    assert scorer.score("plainword")["score"] <= 0.35
    budgeted, expl = ensure_exploration_budget(
        [
            {"payload": "0", "category": "sqli", "technique": "plain"},
            {"payload": "admin", "category": "sqli", "technique": "plain"},
            {"payload": "' OR 1=1--", "category": "sqli", "technique": "classic"},
            {"payload": "undefined", "category": "xss", "technique": "plain"},
        ],
        scorer,
        budget=0.5,
    )
    assert len(budgeted) == 4 and expl["high_novelty"] >= 2, (budgeted, expl)
    assert any(p.get("mutation") == "exploration_budget" for p in budgeted), budgeted

    # v5: anomaly assessment + two-tier escalation policy.
    anomaly_hits = [
        dict(signal_hit, score=120.0, baseline_status=200, baseline_length=30),
        dict(soft_a, score=40.0),
    ]
    assessment = assess_anomalies(anomaly_hits, {"status": 200})
    assert assessment["anomalies"] == 2 and assessment["score"] > 4, assessment
    assert assessment["promising"] is True, assessment
    assert decide_escalation(assessment, 0, "auto")["deep_verify"] is True
    assert decide_escalation(assessment, 1, "auto")["deep_verify"] is False
    assert decide_escalation(assessment, 0, "cheap")["tier"] == "cheap"
    assert decide_escalation(assessment, 0, "deep")["tier"] == "deep"
    explained = assess_anomalies(
        [dict(signal_hit, score=120.0, baseline_status=200, baseline_length=30)],
        {"status": 200},
        findings=[{"category": "sqli"}, {"category": "info"}],
    )
    assert explained["unexplained_anomalies"] == 0 and explained["all_explained"], explained
    assert decide_escalation(explained, 1, "auto")["reason"] == "cheap_pass_confirmed_anomaly"

    # v5: response-diff feedback + feedback-guided deterministic mutations.
    fb = extract_feedback(
        [
            dict(signal_hit, payload="' OR '1'='1", signals=["sql_error_signature:SQLITE_ERROR"], status=500, baseline_status=200),
            {
                "payload": "<script>alert(1)</script>",
                "category": "xss",
                "status": 403,
                "baseline_status": 200,
                "signals": [],
                "body_snippet": "Request blocked by WAF",
                "baseline_like": False,
                "reflected": False,
            },
        ],
        {"status": 200},
    )
    behaviors = {f["filter_behavior"] for f in fb}
    assert "error_echo" in behaviors and "rejected" in behaviors, fb
    muts = generate_feedback_mutations(fb, count=8, avoid=["' OR 1=1--"], url_position=True)
    assert muts and all(m.get("parent_payload") and m.get("mutation_reason") for m in muts), muts
    rejected_muts = generate_feedback_mutations([fb[1]], count=3, avoid=["' OR 1=1--"], url_position=True)
    assert rejected_muts and any("filter evasion" in m["technique"] for m in rejected_muts), rejected_muts

    # v5: stateful session graph.
    graph = build_state_graph(
        "http://target/search?q=FUZZ",
        "FUZZ",
        [{"name": "primary", "authenticated": True, "auth_mode": "bearer"}],
        {"status": 200, "length": 30},
        [
            {"payload": "x'", "status": 500, "length": 900, "signals": ["sql_error_signature:SQLITE_ERROR"], "body_snippet": '{"id": 42, "token": "secret"}', "baseline_like": False},
        ],
        [{"title": "SQLi", "category": "sqli", "severity": "high", "payload": "x'"}],
        {"fixed_url_checks": [{"url": "http://target/api/items/42", "primary": {"status": 200, "denied": False}, "secondary": {"status": 200, "denied": False, "similarity_to_primary": 1.0}, "anonymous": {"status": 401, "denied": True}}]},
        fb,
        [{"round": 1, "anomalous_responses": 1, "signals": [{"payload": "x'"}], "payloads_tested": 4}, {"round": 2, "derived_from_analysis_round": 1, "feedback_mutations": 1, "payloads_tested": 4}],
    )
    assert graph["summary"]["nodes"] >= 5 and graph["summary"]["edges"] >= 5, graph["summary"]
    assert graph["summary"]["sequences"] >= 2, graph["summary"]
    assert any(r["kind"] in ("id", "url") for r in graph["resources"]), graph["resources"]

    # v5: oracles (timing statistical, DOM XSS, race, second-order).
    def slow_if_payload(p: str) -> Dict[str, Any]:
        if p == "slow":
            time.sleep(0.12)
        return {"status": 200, "length": 2, "body": "ok", "error": ""}

    t_yes = timing_oracle(slow_if_payload, "slow", samples=2, min_delta=0.05, min_margin=0.03)
    assert t_yes["confirmed"] is True, t_yes
    t_no = timing_oracle(slow_if_payload, "fast", samples=2, min_delta=0.05)
    assert t_no["confirmed"] is False, t_no
    xss_yes = dom_xss_oracle("<svg/onload=alert(1)>", "<html><body><svg/onload=alert(1)></svg></body></html>")
    assert xss_yes["confirmed"] is True, xss_yes
    xss_no = dom_xss_oracle("<svg/onload=alert(1)>", "<html><body>&lt;svg/onload=alert(1)&gt;</body></html>")
    assert xss_no["confirmed"] is False, xss_no
    counter = {"n": 0}
    lock = threading.Lock()

    def race_probe(p: str) -> Dict[str, Any]:
        with lock:
            counter["n"] += 1
            n = counter["n"]
        return {"status": 200, "length": n, "body": f"state-{n}", "error": ""}

    race_res = race_oracle(race_probe, "x", concurrency=3)
    assert race_res["confirmed"] is True and race_res["distinct_states"] >= 2, race_res
    so_yes = second_order_oracle([lambda: {"status": 200, "length": 10, "body": "stored zipia-canary here"}], "zipia-canary")
    assert so_yes["confirmed"] is True, so_yes
    so_no = second_order_oracle([lambda: {"status": 200, "length": 2, "body": "no"}], "zipia-canary")
    assert so_no["confirmed"] is False, so_no

    # Agent feature regressions: evidence gate + PoC, edge dedup, passive discovery.
    import tempfile as _tempfile

    from agent.graph import AssetGraph as _AssetGraph
    from agent.graph import ExplorationGraph as _ExplorationGraph
    from agent.passive import analyze_response as _analyze_passive
    from agent.planner import Planner as _AgentPlanner

    _tmp = _tempfile.mkdtemp(prefix="zipia-selftest-")
    _store = FindingsStore(_tmp, task_id="selftest")
    _lead_id = _store.add_finding(
        title="Unproven claim",
        category="sqli",
        severity="high",
        verified=True,
        data={"url": "http://t.example/search"},
    )
    assert _lead_id.startswith("l") and not _store.list_findings() and len(_store.list_leads()) == 1
    _proof = {
        "request": {"method": "GET", "url": "http://t.example/search?q=%27", "headers": {}},
        "response": {"status": 500, "headers": {}, "body": "SQLITE_ERROR near q"},
        "purpose": "proof",
        "verified": True,
    }
    _fid = _store.add_finding(
        title="SQL injection",
        category="sqli",
        severity="high",
        verified=True,
        evidence_entries=[_proof],
        data={"url": "http://t.example/search"},
    )
    assert _fid.startswith("f") and _store.get(_fid)["poc"]["ready"]
    assert "curl" in _store.get(_fid)["poc"]["curl"]
    assert _store.bind_evidence(_fid, request={}, response={"status": 200}) is None
    _exp = _AssetGraph(os.path.join(_tmp, "asset_graph.json"), company="selftest")
    _body = (
        '<a href="/api/v2/users?debug=1">u</a> '
        "AKIAIOSFODNN7EXAMPLE "
        "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYWRtaW4ifQ.abcdefgh"
    )
    _resp = {
        "status": 200,
        "headers": {
            "X-Debug": "1",
            "Set-Cookie": "sid=eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYWRtaW4ifQ.abcdefgh; HttpOnly",
        },
        "body": _body,
    }
    _req = {"method": "GET", "url": "http://t.example/home", "headers": {}, "body": None}
    _analysis = _analyze_passive(_req, _resp)
    assert _analysis["custom_headers"] and _analysis["endpoints"]
    assert any(s["secret_type"] == "aws_access_key" for s in _analysis["secrets"])
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(_analysis)
    _rec = _exp.record_response_discoveries(_analysis, request=_req, response=_resp, task_id="selftest", worker_id="w1")
    assert _rec["new_endpoints"] and _rec["new_parameters"] and _rec["new_secrets"] and _rec["new_jwt_cookies"]
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(_exp.to_dict())
    _over = _ExplorationGraph(os.path.join(_tmp, "exploration.json"), task_id="selftest", goal="prove it")
    _gid = _over.goals()[0]["id"]
    _i1, _ok1 = _over.add_intent(
        "Fuzz search q",
        {"direction": "fuzz", "target": "http://t.example/search?q=FUZZ", "method": "GET", "param": "q", "location": "query", "dedupe_key": "a"},
        goal_id=_gid,
    )
    _over.complete_intent(_i1, status="completed")
    _i2, _ok2 = _over.add_intent(
        "Reworded same endpoint",
        {"direction": "fuzz", "target": "http://t.example/search?q=FUZZ", "method": "GET", "param": "q", "location": "query", "dedupe_key": "b"},
        goal_id=_gid,
    )
    assert _ok1 and not _ok2
    _fnode = _over.add_finding(
        _i1,
        "SQL injection",
        data={"finding_id": _fid, "category": "sqli", "path_key": "t.example/search"},
        verified=True,
        evidence_ids=["ev1"],
        finding_id=_fid,
    )
    assert _over.find_related_finding(_i1, category="sqli", path_key="t.example/search") == _fid
    _over.prove_goal(_gid, _fnode, reason="proof")
    _promote = _store.add_finding(
        title="SQLi reworded",
        category="sqli",
        severity="high",
        verified=True,
        evidence_entries=[_proof],
        data={"url": "http://t.example/search"},
        dedupe_into=_fid,
    )
    assert _promote == _fid and len(_store.list_findings()) == 1
    _over2 = _ExplorationGraph(os.path.join(_tmp, "exploration2.json"), task_id="selftest2", goal="find new surface")
    assert _over2.enqueue_discovery("parameter", "http://t.example/home", method="GET", param="debug", location="query")
    _planner = _AgentPlanner(_over2, _exp, None, max_intents=4, target_url="http://t.example/")
    _planned = _planner.plan_once("graph_change")
    assert _planned["intents_added"], _planned
    assert any(
        (_over2.nodes[i].get("data") or {}).get("param") == "debug"
        for i in _planned["intents_added"]
    ), _planned
    _exports = _store.write_exports(extra={"target": "http://t.example", "goal": "selftest"})
    _report_obj = json.load(open(_exports["report_json"], encoding="utf-8"))
    assert _report_obj["counts"]["findings"] == 1 and _report_obj["findings"][0]["poc"]["ready"]
    assert os.path.exists(_exports["leads_json"])

    # Knowledge vault: 9-kind fingerprints, redaction, atomic persistence,
    # historical hints never auto-promote, chain lineage + curiosity bounds.
    from agent.vault import KnowledgeVault as _KnowledgeVault
    from agent.vault import POC_KIND as _POC_KIND
    from agent.vault import secret_fingerprint as _secret_fp
    from agent.findings import RETEST_FIXED as _RETEST_FIXED

    _vault = _KnowledgeVault(os.path.join(_tmp, "company", "vault.json"), company="selftest")
    _raw_token = "SELFTEST-BEARER-TOKEN-ABCD1234"
    _raw_cookie = "SELFTESTCOOKIEVALUE9876"
    _vobs = {
        "endpoint": "http://t.example/api/users/1",
        "custom_headers": [{"name": "X-Debug", "name_lower": "x-debug", "value": "1", "value_hash": "abc123", "redacted": False}],
        "cookies": [{"name": "sid", "value_hash": "cdcdcdcdcdcdcdcd", "last4": "9876", "flags": {"HttpOnly": True}, "looks_like": "session"}],
        "endpoints": [
            {"url": "http://t.example/home", "method": "GET", "path": "/home", "is_api": False},
            {"url": "http://t.example/api/users/1", "method": "GET", "path": "/api/users/1", "is_api": True},
        ],
        "api_endpoints": [{"url": "http://t.example/api/users/1", "method": "GET", "path": "/api/users/1", "is_api": True}],
        "parameters": [
            {"name": "q", "location": "query", "source": "url", "endpoint_hint": "http://t.example/home"},
            {"name": "role", "location": "json", "source": "json_body", "endpoint_hint": "http://t.example/api/users/1"},
        ],
        "secrets": [],
        "_request": {
            "method": "GET",
            "url": "http://t.example/home?q=1",
            "headers": {"Authorization": f"Bearer {_raw_token}", "Cookie": f"sid={_raw_cookie}"},
            "body": None,
        },
    }
    _vault.ingest(_vobs)
    for _kind in ("header", "bearer", "cookie", "param", "url_endpoint", "url_param", "api_endpoint", "api_param"):
        assert _vault.records[_kind], _kind
    assert _secret_fp(_raw_token)[0] in _vault.records["bearer"]
    _vstore = FindingsStore(os.path.join(_tmp, "vault_task"), task_id="vault-self", vault=_vault)
    _vfid = _vstore.add_finding(
        title="SQL injection",
        category="sqli",
        severity="high",
        verified=True,
        evidence_entries=[{
            "request": {"method": "GET", "url": "http://t.example/api/users/1?uid=%27", "headers": {"Authorization": f"Bearer {_raw_token}"}},
            "response": {"status": 500, "headers": {}, "body": "SQLITE_ERROR"},
            "purpose": "proof",
            "verified": True,
        }],
        data={"param": "uid", "location": "query", "signals": ["sql_error_signature:SQLITE_ERROR"]},
    )
    assert _vfid.startswith("f") and _vault.records[_POC_KIND]
    _vmatch = _vault.match({"url": "http://t.example/api/users/2?uid=FUZZ", "method": "GET", "param": "uid", "location": "query", "category": "sqli"})
    assert [m["finding_id"] for m in _vmatch["poc_matches"]] == [_vfid], _vmatch
    assert _vmatch["hint_only"] and not _vmatch["auto_promote"]
    assert _vault.match({"url": "http://t.example/api/users/2?uid=FUZZ", "method": "GET", "param": "uid", "location": "query", "category": "xss"})["poc_matches"] == []
    _vdisk = open(_vault.path, encoding="utf-8").read()
    assert _raw_token not in _vdisk and _raw_cookie not in _vdisk and _raw_token not in json.dumps(_vault.export())
    _vreloaded = _KnowledgeVault(_vault.path, company="selftest")
    assert _vreloaded.records[_POC_KIND]
    _vstore.set_retest(_vfid, _RETEST_FIXED, note="selftest fixed")
    assert _vault.match({"url": "http://t.example/api/users/1?uid=FUZZ", "method": "GET", "param": "uid", "location": "query", "category": "sqli"})["poc_matches"] == []
    _cad = plan_cross_category_follow_up(["possible_unescaped_xss_reflection"], limit=8)
    assert any(x["adjacent_family"] == "xss" for x in _cad) and any(x["adjacent_family"] == "redirect" for x in _cad), _cad
    assert curiosity_exhausted(["sql_error_signature:SQLITE_ERROR"], tried_families=["nosql", "orm"])
    _poly = "'\"{{7*7}}${7*7}}<svg/onload=confirm(1)>../../etc/passwd;id"
    assert hybrid_novelty_bonus(_poly)[0] > 0 and NoveltyScorer().score(_poly)["hybrid"] is True
    _over_chain = _ExplorationGraph(os.path.join(_tmp, "chain.json"), task_id="chain", goal="chain")
    _cg = _over_chain.add_goal("chain")
    _ci, _ = _over_chain.add_intent("seed", {"direction": "verify", "target": "http://t.example/x"}, goal_id=_cg)
    _cf = _over_chain.add_finding(_ci, "SQLi", data={"finding_id": "f1", "category": "sqli"}, verified=True, evidence_ids=["ev1"], finding_id="f1")
    _cun = _over_chain.add_finding(_ci, "lead", data={"finding_id": "l1", "category": "xss"}, verified=False, evidence_ids=[], finding_id="l1")
    try:
        _over_chain.add_intent("bad chain", {"direction": "exploit", "chain_stage": "chain:xss"}, parent_ids=[_cun], goal_id=_cg)
        raise AssertionError("unverified chain intent should be rejected")
    except ValueError:
        pass
    _ccid, _cok = _over_chain.add_intent("ok chain", {"direction": "exploit", "chain_stage": "chain:xss", "chain_intent": True}, parent_ids=[_cf], goal_id=_cg)
    assert _cok and any(e.get("from") == _ccid and e.get("to") == _cf and e.get("type") == "derived_from" for e in _over_chain.edges)

    # v7 consolidated modules: persistent state, coverage work queue and
    # evidence confidence levels / cross-endpoint root-cause grouping.
    _state = zipia_state.StateStore(os.path.join(_tmp, "v7_state"))
    assert _state.save_testability({"decisions": [{"decision": "TEST"}]})
    assert _state.testability()["decisions"][0]["decision"] == "TEST"
    _state.checkpoint_task("selftest-intent", status="in_progress", phase="fuzz")
    _rec = _state.record_interrupted_tasks(reason="selftest")
    _res = _state.resume_stale_tasks(max_age_seconds=0)
    assert _rec and _res and _state.get_task("selftest-intent")["resume_count"] == 1
    from zipia_coverage import CoverageLedger as _V7CoverageLedger
    _cov = _V7CoverageLedger(os.path.join(_tmp, "v7_coverage.json"), target="http://t.example/search?q=FUZZ")
    _cov.record_mapping({"endpoints": [{"method": "GET", "url": "http://t.example/search", "path": "/search", "params": [{"name": "q", "location": "query"}]}]})
    _tasks = _cov.generate_gap_tasks(limit=100, phase="early")
    assert _tasks and _cov.generate_gap_tasks(limit=100, phase="early") == []
    assert _cov.open_gap_tasks(limit=4)
    _proof_ref = {"purpose": "proof", "verified": True, "request": {"method": "GET", "url": "http://t.example/search?q='", "headers": {}}, "response": {"status": 500, "length": 40, "body": "SQLITE_ERROR", "headers": {}}}
    _ea = normalize_finding({"title": "SQLi", "category": "sqli", "severity": "high", "confidence": 0.9, "payload": "'", "evidence": "SQLITE_ERROR", "evidence_refs": [_proof_ref], "data": {"param": "q", "location": "query"}})
    _eb = normalize_finding({"title": "SQLi 2", "category": "sqli", "severity": "high", "confidence": 0.9, "payload": "'", "evidence": "SQLITE_ERROR", "evidence_refs": [dict(_proof_ref, request={"method": "GET", "url": "http://t.example/filter?q='", "headers": {}})], "data": {"param": "q", "location": "query"}})
    _merged = merge_findings([], [_ea, _eb])
    assert len(_merged) == 1 and len(_merged[0].get("affected_endpoints") or []) >= 2
    _ev = evaluate_evidence({"title": "XSS", "category": "xss", "severity": "medium", "payload": "<script>"})
    assert _ev["confidence_level"] == "lead" and not _ev["confirmed"]
    _ev2 = evaluate_evidence(_proof_ref and {"title": "SQLi", "category": "sqli", "payload": "'", "evidence_refs": [_proof_ref]})
    assert _ev2["confidence_level"] in ("likely", "confirmed") and _ev2["confirmed"]


EXAMPLES_TEXT = """zipia examples - copy/paste friendly

1) Start here
  zipia -u 'http://target/search?q=FUZZ'
  zipia -u 'http://target/search?q=FUZZ' --try-harder
  zipia -u 'http://target/search?q=FUZZ' --dry-run

2) Tell the AI what to do or avoid
  zipia -u 'http://target/FUZZ' --goal "focus on IDOR; avoid logout and admin writes"

3) Login / accounts / IDOR check
  zipia fuzz -u 'http://target/profile?x=FUZZ' --register --authz
  zipia fuzz -u 'http://target/api/notes/FUZZ' --user alice --password pass \\
      --user2 bob --password2 bobpass --authz
  zipia auth -u 'http://target' --user alice --password pass

4) Test parameters and endpoints with bearer auth
  export TOKEN='your_bearer_token'
  zipia fuzz -u 'http://target/api/v1/search?q=FUZZ' --bearer env:TOKEN
  zipia fuzz -u 'http://target/api/v1/FUZZ' --bearer env:TOKEN
  zipia task -u 'http://target/' --bearer env:TOKEN \\
      --goal "Map JavaScript and test all endpoints and parameters"

5) Two users with bearer or cookie auth
  zipia fuzz -u 'http://target/api/items/FUZZ' \\
      --bearer @token1.txt --user2-bearer @token2.txt --authz
  zipia fuzz -u 'http://target/api/items/FUZZ' \\
      --cookie @cookie1.txt --user2-cookie @cookie2.txt --authz

6) Models and output
  zipia -u 'http://target/FUZZ' --free
  zipia -u 'http://target/FUZZ' --model opencode/deepseek-v4.1-flash-free
  zipia -u 'http://target/FUZZ' --output runs/demo

7) Continue a past run with retest
  export NEW_TOKEN='your_new_bearer_token'
  zipia retest --run-dir runs/task_demo --goal "Continue with a new goal" \\
      --bearer env:NEW_TOKEN
  zipia retest --run-dir runs/task_demo --goal "Continue authz testing" \\
      --bearer env:NEW_TOKEN --user2-bearer env:NEW_TOKEN2 --authz
  zipia retest --run-dir runs/task_demo --goal "Continue with cookie auth" \\
      --cookie @cookie.txt
  zipia retest --run-dir runs/task_demo --goal "Continue with free model" \\
      --bearer env:NEW_TOKEN --free

Tips: All six ZIPIA v7 upgrades are ON automatically.
Task mode runs 3 workers automatically.
Use either --free OR --model, never both.
Run `zipia fuzz --help`, `zipia task --help`, or `zipia retest --help` for details.
"""
BEGINNER_EPILOG = """Start here:
  zipia -u 'http://target/search?q=FUZZ'
  zipia -u 'http://target/search?q=FUZZ' --try-harder
  zipia fuzz -u 'http://target/FUZZ' --register --authz
  zipia task -u 'http://target/' --goal "Find and prove the vulnerability with verified evidence"

Good to know:
  - One URL with FUZZ is enough; mapping, discovery, ZIPIA v7 upgrades and reports are automatic.
  - Task mode runs 3 concurrent workers automatically.
  - Live graph auto-starts on a free localhost port (no setup): :: Graph : live at http://0.0.0.0:<port>/graph.html
  - Reports: runs/<timestamp>/report.md · More help: zipia fuzz --help | zipia task --help | zipia doctor
"""

FUZZ_HELP = """ZIPIA FUZZ - map, fuzz, verify and report

Usage: zipia -u <url-with-FUZZ> [options]   (or: zipia fuzz -u <url-with-FUZZ>)

Start here:
  zipia -u 'http://target.local/search?q=FUZZ'
  zipia -u 'http://target.local/search?q=FUZZ' --try-harder
  zipia fuzz -u 'http://target.local/profile?x=FUZZ' --register --authz
  zipia -u 'http://target.local/FUZZ' --goal "focus on IDOR; avoid admin writes"

Test with bearer auth:
  export TOKEN='your_bearer_token'
  zipia fuzz -u 'http://target.local/api/v1/search?q=FUZZ' --bearer env:TOKEN
  zipia fuzz -u 'http://target.local/api/v1/FUZZ' --bearer env:TOKEN

Key options:
  -u, --url URL          Target URL containing FUZZ
  -X, --method METHOD    HTTP method (default GET)
  -d, --data DATA / -H, --header H   Body / extra header (repeatable)
  --goal "..."           Goal / AI instruction (focus or avoid; saved to default task)
  --try-harder           Deeper run (more rounds/payloads)
  --dry-run              Preview plan without sending requests
  --noise-profile NAME   Request pacing: off, quiet, balanced, aggressive
  --register             Auto-create test account(s)
  --user/--password      Existing account login
  --bearer TOKEN         Bearer token for auth (@file, env:VAR, $VAR)
  --cookie COOKIE        Cookie header for auth (@file, env:VAR, $VAR)
  --user2-bearer TOKEN   Second bearer token for authz testing
  --user2-cookie COOKIE  Second cookie for authz testing
  --authz                Test IDOR/BOLA between two accounts
  --free / --model NAME  Pick one: --free for auto free failover OR --model NAME
  --output DIR           Output folder (default runs/<timestamp>)
  -q, --quiet, --silent  Suppress all output (flags are equivalent)

Good to know:
  - Mapping runs first automatically.
  - All six ZIPIA v7 upgrades are ON automatically.
  - Live graph auto-starts on a free port: http://0.0.0.0:<port>/graph.html
  - Reports: report.md/json/html/pdf + graph.html/json
"""
AUTH_HELP = """ZIPIA AUTH - test automatic login and registration

Usage: zipia auth -u <url> [options]

Start here:
  zipia auth -u http://target.local --user alice --password pass
  zipia auth -u http://target.local --register --show-credentials
  zipia auth -u http://target.local --cookie 'session=abc'
  zipia auth -u http://target.local --bearer @token.txt
  zipia auth -u http://target.local --goal "verify login"

Key options:
  -u, --url URL          Target URL or base URL
  --goal "..."           Goal / instruction for auth (saved to default task)
  --user/--password      Existing account
  --register             Auto-register an account
  --cookie/--bearer      Raw credential (@file, env:VAR, $VAR)
  --user2/--password2    Second account for authz checks
  --authz                Verify two-account authorization
  --show-credentials     Show generated passwords
  --noise-profile NAME   Request pacing: off, quiet, balanced, aggressive
  --timeout N / --insecure   Timeout / skip TLS verification
  -q, --quiet, --silent  Suppress all output (0 bytes/0 lines; flags are equivalent)

Good to know:
  - Secrets are redacted unless --show-credentials is set.
  - Auth auto-connects to the default task (runs/default_task) with its goal.
"""

TASK_HELP = """ZIPIA TASK - planner + workers prove a goal

Usage: zipia task -u <target-url> --goal "<what to prove>" [options]

Start here:
  zipia task -u 'http://target.local/' --goal "Find and prove the vulnerability"
  zipia task -u 'http://target.local/search?q=FUZZ' --goal "Test parameter q"
  zipia task -u 'http://target.local/' --goal "Test endpoint /api/items and URL parameter id"

Test with bearer auth:
  export TOKEN='your_bearer_token'
  zipia task -u 'http://target.local/' --bearer env:TOKEN \\
      --goal "Map JavaScript and test all endpoints and parameters"
  zipia task -u 'http://target.local/api/v1/search?q=FUZZ' --bearer env:TOKEN \\
      --goal "Test parameter q and prove confirmed findings"

Test authz with two users:
  zipia task -u 'http://target.local/' --bearer env:TOKEN1 \\
      --user2-bearer env:TOKEN2 --authz \\
      --goal "Test authorization differences between two users"

Key options:
  -u, --url URL          Target URL (with or without FUZZ)
  --goal "..."           What to prove; may name endpoints, params, headers, users
  --workers N            Concurrent workers (default 3, automatic)
  --task-timeout SEC     Optional wall-clock timeout
  --once                 Stop after goals are proven
  --no-retest            Skip retester pass
  --noise-profile NAME   Request pacing: off, quiet, balanced, aggressive
  --bearer TOKEN         Primary bearer token (@file, env:VAR, $VAR)
  --user2-bearer TOKEN   Second bearer token for authz testing
  --cookie COOKIE        Primary cookie header (@file, env:VAR, $VAR)
  --user2-cookie COOKIE  Second cookie for authz testing
  --authz                Test IDOR/BOLA between two accounts
  --free / --model NAME  Pick one: --free for auto free failover OR --model NAME
  --output DIR           Output folder (default runs/task_<timestamp>)
  -q, --quiet, --silent  Suppress all output (flags are equivalent)

Good to know:
  - Continuous mode keeps digging until Ctrl+C. Use --once to stop when goals are proven.
  - 3 workers run automatically by default. Use --workers N only to change it.
  - All six ZIPIA v7 upgrades are ON automatically.
  - Live graph auto-starts on a free port: http://0.0.0.0:<port>/graph.html
  - Retest or continue later: zipia retest --run-dir <run>
"""
RETEST_HELP = """ZIPIA RETEST - re-test findings and continue a past run

Usage:
  zipia retest --run-dir <task-run-dir> [--goal "..."] [options]

Simple examples:
  zipia retest --run-dir runs/task_demo
  zipia retest --run-dir runs/task_demo --goal "Continue testing all endpoints"
  zipia retest --run-dir runs/task_demo --goal "Continue with new goal" --bearer env:NEW_TOKEN
  zipia retest --run-dir runs/task_demo --goal "Continue with cookie auth" --cookie @cookie.txt

Continue authz testing with updated bearer tokens:
  export NEW_TOKEN1='primary_bearer_token'
  export NEW_TOKEN2='second_bearer_token'
  zipia retest --run-dir runs/task_demo \\
      --goal "Continue authz testing with updated bearer tokens" \\
      --bearer env:NEW_TOKEN1 --user2-bearer env:NEW_TOKEN2 --authz

Continue with updated cookies:
  zipia retest --run-dir runs/task_demo --goal "Continue authz testing" \\
      --cookie @cookie1.txt --user2-cookie @cookie2.txt --authz

Model choice (use one, not both):
  --free                 Auto-pick a free model with failover
  --model NAME           Use one specific model

Options:
  --run-dir DIR          Past run folder (report, graph, ledger, findings)
  --goal "..."           New goal for the continuation run
  --bearer TOKEN         New primary bearer token for replay and continuation
  --user2-bearer TOKEN   New second bearer token for authz testing
  --cookie COOKIE        New primary cookie for replay and continuation
  --user2-cookie COOKIE  New second cookie for authz testing
  --authz                Run two-account authorization comparisons
  --insecure             Disable TLS verification
  --json                 Print results as JSON
  -q, --quiet, --silent  Suppress all output

Good to know:
  - Works even when the past run has zero findings.
  - Updates the goal and continues in the same run folder.
  - Reuses the saved target, graph, coverage ledger, and findings.
  - All six ZIPIA v7 upgrades and 3 workers run automatically.
"""
DOCTOR_HELP = """ZIPIA DOCTOR - check installation and dependencies

Usage:
  zipia doctor

Examples:
  zipia doctor          # check Python, ffuf, opencode, wordlists, tools and output folder

Checks:
  - Python version and required Python packages
  - ffuf and opencode availability
  - Optional tools: interactsh-client, SecLists, headless browser
  - Current folder writability

Good to know:
  - Fix any FAIL lines, then run your scan.
  - Start a scan with: zipia -u 'http://target/search?q=FUZZ'
"""

MODELS_HELP = """ZIPIA MODELS - list models and free options

Usage:
  zipia models

Examples:
  zipia models                          # show available OpenCode models and free shortcuts
  zipia -u 'http://target/FUZZ' --free  # auto-pick a free model with failover
  zipia -u 'http://target/FUZZ' --model opencode/deepseek-v4.1-flash-free
  zipia retest --run-dir runs/task_demo --bearer env:TOKEN --free
  zipia retest --run-dir runs/task_demo --bearer env:TOKEN \\
      --model opencode/deepseek-v4.1-flash-free

Good to know:
  - Default brain: DeepSeek V4.1 Flash 1214.
  - Free aliases use official OpenCode / OpenCode Go providers.
"""


def run_models() -> int:
    """List configured OpenCode models and free-model options: `zipia models`."""
    all_models = list_opencode_models(use_cache=False)
    # Free/default aliases only use official OpenCode providers (never custom providers).
    models = [m for m in all_models if m.startswith(("opencode/", "opencode-go/"))]
    free_candidates = free_model_candidates()
    print("zipia models - OpenCode model discovery  ")
    print("")
    if models:
        providers: Dict[str, List[str]] = {}
        for m in models:
            prov, _, name = m.partition("/")
            providers.setdefault(prov, []).append(name)
        print(f"Official OpenCode models ({len(models)}) - custom providers are not used by --free/default:")
        for prov in sorted(providers):
            print(f"\n  {prov}/")
            for name in providers[prov]:
                mid = f"{prov}/{name}"
                tag = "  [FREE]" if is_free_model(mid) else ""
                print(f"    {mid}{tag}")
    else:
        print("No models returned by `opencode models` (is opencode installed/logged in?).")
    print("")
    print("Free model shortcuts (auto-failover order):")
    for i, m in enumerate(free_candidates[:12], 1):
        print(f"  {i:2d}. {m}")
    print("")
    print("Usage:")
    print("  zipia -u 'http://target/search?q=FUZZ' --free                 # auto-pick + failover across free models")
    print("  zipia -u 'http://target/search?q=FUZZ' --model opencode       # OpenCode default provider (free)")
    print("  zipia -u 'http://target/search?q=FUZZ' --model opencode-go    # OpenCode Go free models first")
    print("  zipia -u 'http://target/search?q=FUZZ' --model opencode/deepseek-v4.1-flash-free")
    print("  zipia -u 'http://target/search?q=FUZZ' --model opencode-go/subq-savant-1.4-free")
    print("  ZIPIA_MODEL=free zipia -u 'http://target/search?q=FUZZ'")
    return 0


def run_doctor() -> int:
    """Friendly environment check: `zipia doctor`."""
    import importlib

    rows: List[Tuple[str, str, str]] = []
    failures = 0

    def add(status: str, name: str, detail: str, hint: str = "") -> None:
        nonlocal failures
        rows.append((status, name, detail + (f" - {hint}" if hint else "")))
        if status == "FAIL":
            failures += 1

    # Python
    pyver = ".".join(str(x) for x in sys.version_info[:3])
    if sys.version_info >= (3, 9):
        add("OK", "Python", f"{pyver} ({sys.executable})")
    else:
        add("FAIL", "Python", f"{pyver} (requires Python 3.9+)", "install Python 3.9+")
    # Python modules
    for mod, pkg in (("requests", "requests"), ("bs4", "beautifulsoup4")):
        try:
            m = importlib.import_module(mod)
            ver = getattr(m, "__version__", "")
            add("OK", f"Python module: {mod}", f"{ver or 'installed'}")
        except Exception:
            add("FAIL", f"Python module: {mod}", "missing", f"pip install --user {pkg}")
    # ffuf
    ffuf_path = shutil.which("ffuf")
    if ffuf_path:
        ver = ""
        try:
            out = subprocess.run([ffuf_path, "-V"], capture_output=True, text=True, timeout=5)
            ver = (out.stdout or out.stderr or "").strip().splitlines()[0][:80]
        except Exception:
            pass
        add("OK", "ffuf engine", f"{ffuf_path}" + (f" ({ver})" if ver else ""))
    else:
        add("FAIL", "ffuf engine", "not found in PATH", "sudo apt-get install -y ffuf")
    # OpenCode / custom provider
    opencode_path = shutil.which("opencode")
    api_base = os.environ.get("ZIPIA_API_BASE") or ""
    if opencode_path:
        add("OK", "opencode CLI", opencode_path)
    elif api_base:
        add("OK", "OpenCode CLI", "not found, but ZIPIA_API_BASE is set (custom provider mode)")
    else:
        add("WARN", "opencode CLI", "not found", "install OpenCode or use --api-base/--api-model with an OpenAI-compatible provider")
    # Agent definition
    agent_path = os.path.expanduser("~/.config/opencode/agents/zipia-brain.md")
    if os.path.exists(agent_path):
        add("OK", "JSON-only agent", agent_path)
    else:
        add("WARN", "JSON-only agent", "installed automatically on first model call", "will be created on first run")
    # Free / default OpenCode models
    if opencode_path:
        try:
            cands = free_model_candidates()
            if cands:
                add("OK", "Free OpenCode models", f"{len(cands)} available; default free: {cands[0]}")
            else:
                add("WARN", "Free OpenCode models", "none discovered", "run `zipia models` or use --model")
        except Exception:
            add("WARN", "Free OpenCode models", "could not list models", "run `zipia models`")
    # Optional SSRF OAST
    if shutil.which("interactsh-client"):
        add("OK", "interactsh-client (SSRF OAST)", shutil.which("interactsh-client") or "")
    else:
        add("WARN", "interactsh-client (optional SSRF OAST)", "not found", "go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest")
    # Optional SecLists
    sl_dir = find_seclists_dir()
    if sl_dir:
        add("OK", "SecLists wordlists", sl_dir)
    else:
        add("WARN", "SecLists wordlists (optional)", "not found", "sudo apt-get install -y seclists or use -w <wordlist>")
    # Optional browser (for DOM-XSS oracle)
    browser = shutil.which("chromium") or shutil.which("chromium-browser") or shutil.which("google-chrome")
    if browser:
        add("OK", "Headless browser (optional DOM-XSS oracle)", browser)
    else:
        add("WARN", "Headless browser (optional)", "not found", "install chromium if using --browser-oracle")
    # Output directory writable
    if os.access(os.getcwd(), os.W_OK):
        add("OK", "Working directory writable", os.getcwd())
    else:
        add("WARN", "Working directory", f"not writable: {os.getcwd()}", "cd to a writable directory or use --output")

    print("zipia doctor - environment check  ")
    print("")
    width = max(len(n) for _, n, _ in rows) if rows else 10
    for status, name, detail in rows:
        tag = {"OK": "[ OK ]", "WARN": "[WARN]", "FAIL": "[FAIL]"}.get(status, f"[{status}]")
        print(f"{tag} {name:<{width}}  {detail}")
    ok_count = sum(1 for s, _, _ in rows if s == "OK")
    warn_count = sum(1 for s, _, _ in rows if s == "WARN")
    print("")
    if failures:
        print(f"Summary: {ok_count} OK, {warn_count} warnings, {failures} failure(s). Fix failures above and re-run `zipia doctor`.")
        return 1
    print(f"Summary: {ok_count} OK, {warn_count} warnings, 0 failures. Ready to fuzz.")
    print("Try: zipia -u 'http://target/search?q=FUZZ'    or    zipia examples")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    raw_args = list(sys.argv[1:] if argv is None else argv)
    if "--self-test" in raw_args:
        run_self_tests()
        print("zipia self-tests passed")
        return 0
    if raw_args and raw_args[0] in ("examples", "help-examples"):
        print(EXAMPLES_TEXT)
        return 0
    # Beginner-friendly shorthand: `zipia -u URL` or `zipia https://site/FUZZ`
    subcommands = {"fuzz", "auth", "task", "retest", "doctor", "models"}
    if (
        len(raw_args) > 1
        and raw_args[0] in ("-q", "--quiet", "--silent")
        and raw_args[1] in subcommands
    ):
        # Allow global quiet flag before the subcommand (`zipia -q auth ...`).
        raw_args = [raw_args[1], "-q"] + raw_args[2:]
    if raw_args and raw_args[0] not in subcommands and raw_args[0] not in ("-h", "--help", "--h", "--version"):
        if raw_args[0].startswith(("http://", "https://")) or "FUZZ" in raw_args[0]:
            raw_args = ["fuzz", "-u", raw_args[0]] + raw_args[1:]
        else:
            raw_args = ["fuzz"] + raw_args

    epilog = BEGINNER_EPILOG
    ap = argparse.ArgumentParser(
        prog="zipia",
        description=(
            "Zipia - smart fuzzing agent (ffuf + AI brain). Give it one URL with FUZZ; "
            "it maps, tests, verifies and writes a report automatically."
        ),
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--version", action="version", version=f"zipia {TOOL_VERSION}")
    sub = ap.add_subparsers(dest="command")

    sub.add_parser("doctor", help="check installation and dependencies")
    sub.add_parser("models", help="list models and free options")

    fuzz_p = sub.add_parser(
        "fuzz",
        help="map, fuzz, verify and report",
        usage="zipia fuzz -u <target-with-FUZZ> [options]",
    )
    add_scan_options(fuzz_p)
    add_auth_options(fuzz_p)

    fuzz_p.epilog = epilog
    fuzz_p.formatter_class = argparse.RawDescriptionHelpFormatter

    auth_p = sub.add_parser(
        "auth",
        help="test login and registration",
        usage="zipia auth -u <url> [options]",
    )
    auth_p.add_argument("-u", "--url", required=True, help="target URL or base URL")
    auth_p.add_argument("-X", "--method", help="HTTP method (default GET)")
    auth_p.add_argument("-d", "--data", help="request body")
    auth_p.add_argument("-H", "--header", action="append", help="request header (repeatable)")
    auth_model_g = auth_p.add_mutually_exclusive_group()
    auth_model_g.add_argument("--model", default=os.environ.get("ZIPIA_MODEL", DEFAULT_MODEL), help="choose one model name or alias (cannot be combined with --free)")
    auth_model_g.add_argument("--free", "--free-model", dest="free", action="store_true", help="auto-pick a free model with failover (cannot be combined with --model)")
    auth_p.add_argument("--goal", default=None, help="goal / instruction for this auth check")
    auth_p.add_argument("--timeout", type=int, default=10, help="HTTP timeout seconds (default 10)")
    auth_p.add_argument(
        "--noise-profile",
        choices=("off", "quiet", "balanced", "aggressive"),
        default=None,
        help="target request pacing/noise profile (default: env ZIPIA_NOISE_PROFILE or off)",
    )
    auth_p.add_argument("-q", "--quiet", "--silent", dest="silent", action="store_true")
    auth_p.add_argument("--show-credentials", action="store_true", help="show generated account passwords in output (default: redacted)")
    auth_p.set_defaults(
        verbose=True,
        request=None,
        request_proto="https",
        api_base=None,
        llm_api_key=None,
        api_model=None,
        model_retries=3,
    )
    add_auth_options(auth_p)
    auth_p.epilog = """Examples:
  zipia auth -u 'http://target' --user alice --password pass
  zipia auth -u 'http://target' --register --show-credentials
  zipia auth -u 'http://target' --user1-bearer @token1.txt --user2-bearer @token2.txt
  More examples: zipia examples
"""
    auth_p.formatter_class = argparse.RawDescriptionHelpFormatter

    task_p = sub.add_parser(
        "task",
        help="planner + workers prove a --goal",
        usage="zipia task -u <target-url> --goal '<goal>' [options]",
        description="Planner dispatches intents; workers run Zipia and write back facts, findings and graphs.",
    )
    add_scan_options(task_p, require_goal=True)
    add_auth_options(task_p)
    task_p.add_argument("--workers", type=int, default=3, help="max concurrent single-intent workers (default: 3, automatic)")
    task_p.add_argument(
        "--task-timeout",
        type=float,
        default=None,
        help="optional wall-clock timeout seconds (default: unlimited continuous run until Ctrl+C)",
    )
    task_p.add_argument(
        "--once",
        "--stop-when-proven",
        dest="once",
        action="store_true",
        help="stop after goals are proven instead of running continuously until Ctrl+C",
    )
    task_p.add_argument("--no-retest", action="store_true", help="skip retester agent pass on verified findings")
    task_p.add_argument(
        "--silent-verify",
        action="store_true",
        help="bounded self-terminating silent verification run with reserved verification budget and zero output",
    )
    task_p.set_defaults(
        max_planner_rounds=8,
        max_intents=4,
        max_idle_wakes=2,
        planner_debounce=0.25,
        worker_grace=5.0,
        retest_delay=0.0,
        company="",
        company_dir="",
        task_id="",
    )
    task_p.epilog = """Examples:
  zipia task -u 'http://target/' --goal 'Find and prove the vulnerability with verified evidence'
  zipia task -u 'http://target/search?q=FUZZ' --goal 'Identify and verify the vulnerability'
  zipia task -u 'http://target/' --goal 'Find and prove the vulnerability' --workers 5
"""
    task_p.formatter_class = argparse.RawDescriptionHelpFormatter

    retest_p = sub.add_parser(
        "retest",
        help="re-test saved findings",
        usage="zipia retest --run-dir <task-run-dir> [options]",
    )
    retest_p.add_argument("--run-dir", required=True, help="task run directory containing findings/findings_workflow.json")
    retest_p.add_argument("--goal", default=None, help="goal to attach/update for this retest or continuation run")
    add_auth_options(retest_p)
    retest_model_g = retest_p.add_mutually_exclusive_group()
    retest_model_g.add_argument(
        "--model", default=os.environ.get("ZIPIA_MODEL", DEFAULT_MODEL),
        help="model name or alias for consistent commands; cannot be combined with --free",
    )
    retest_model_g.add_argument("--free", "--free-model", dest="free", action="store_true", help="free model option for consistent commands; cannot be combined with --model")
    retest_p.add_argument(
        "--noise-profile",
        choices=("off", "quiet", "balanced", "aggressive"),
        default=None,
        help="target request pacing/noise profile (default: env ZIPIA_NOISE_PROFILE or off)",
    )
    retest_p.add_argument("--json", action="store_true", help="print results as JSON")
    retest_p.add_argument("-q", "--quiet", "--silent", dest="silent", action="store_true")
    retest_p.set_defaults(timeout=10.0, delay=0.0, all_findings=False, verbose=True)

    # Beginner-friendly help: every command owns a short help + examples.
    # Accept -h, --help and --h for commands that also have --header/--hard.
    if raw_args and raw_args[0] in ("fuzz", "auth", "task", "retest", "doctor", "models") and any(
        flag in raw_args[1:] for flag in ("-h", "--help", "--h")
    ):
        cmd = raw_args[0]
        print(
            {
                "fuzz": FUZZ_HELP,
                "auth": AUTH_HELP,
                "task": TASK_HELP,
                "retest": RETEST_HELP,
                "doctor": DOCTOR_HELP,
                "models": MODELS_HELP,
            }[cmd]
        )
        return 0

    args = ap.parse_args(raw_args)
    if not args.command:
        ap.print_help()
        return 1
    try:
        zipia_egress.configure(getattr(args, "noise_profile", None))
    except Exception:
        pass

    if args.command == "fuzz":
        if not args.url and not args.request:
            fuzz_p.error("either -u/--url or --request is required")
        if not args.output:
            stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
            args.output = os.path.join(os.getcwd(), "runs", stamp)
        orig_stderr, orig_stdout = sys.stderr, sys.stdout
        silent = bool(getattr(args, "silent", False))
        devnull = None
        if silent:
            devnull = open(os.devnull, "w")
            sys.stderr = devnull
            sys.stdout = devnull
        elif _should_color(bool(getattr(args, "verbose", False))):
            sys.stderr = _ColorizingStream(orig_stderr)
        try:
            return run_fuzz(args)
        except KeyboardInterrupt:
            try:
                sys.stderr.flush()
            except Exception:
                pass
            sys.stderr, sys.stdout = orig_stderr, orig_stdout
            if not silent:
                print("\n[!] Interrupted", file=sys.stderr)
            return 130
        except Exception as exc:
            try:
                sys.stderr.flush()
            except Exception:
                pass
            sys.stderr, sys.stdout = orig_stderr, orig_stdout
            if not silent:
                raise
            return 2
        finally:
            try:
                sys.stderr.flush()
            except Exception:
                pass
            sys.stderr, sys.stdout = orig_stderr, orig_stdout
            if devnull is not None:
                try:
                    devnull.close()
                except Exception:
                    pass

    if args.command == "task":
        if not args.url and not args.request:
            task_p.error("either -u/--url or --request is required")
        if not args.output:
            stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
            args.output = os.path.join(os.getcwd(), "runs", f"task_{stamp}")
        orig_stderr, orig_stdout = sys.stderr, sys.stdout
        silent = bool(getattr(args, "silent", False) or getattr(args, "silent_verify", False))
        if getattr(args, "silent_verify", False):
            args.silent = True
        devnull = None
        if silent:
            devnull = open(os.devnull, "w")
            sys.stderr = devnull
            sys.stdout = devnull
        elif _should_color(bool(getattr(args, "verbose", False))):
            sys.stderr = _ColorizingStream(orig_stderr)
        try:
            return run_task_command(args)
        except KeyboardInterrupt:
            try:
                sys.stderr.flush()
            except Exception:
                pass
            sys.stderr, sys.stdout = orig_stderr, orig_stdout
            if not silent:
                print("\n[!] Interrupted", file=sys.stderr)
            return 130
        except Exception as exc:
            try:
                sys.stderr.flush()
            except Exception:
                pass
            sys.stderr, sys.stdout = orig_stderr, orig_stdout
            if not silent:
                raise
            return 2
        finally:
            try:
                sys.stderr.flush()
            except Exception:
                pass
            sys.stderr, sys.stdout = orig_stderr, orig_stdout
            if devnull is not None:
                try:
                    devnull.close()
                except Exception:
                    pass

    if args.command == "retest":
        orig_stderr, orig_stdout = sys.stderr, sys.stdout
        silent = bool(getattr(args, "silent", False))
        devnull = open(os.devnull, "w") if silent else None
        if silent:
            sys.stderr = devnull
            sys.stdout = devnull
        elif _should_color(bool(getattr(args, "verbose", True))):
            sys.stderr = _ColorizingStream(orig_stderr)
        try:
            return run_retest_command(args)
        finally:
            try:
                sys.stderr.flush()
            except Exception:
                pass
            sys.stderr, sys.stdout = orig_stderr, orig_stdout
            if devnull is not None:
                try:
                    devnull.close()
                except Exception:
                    pass

    if args.command == "doctor":
        return run_doctor()

    if args.command == "models":
        return run_models()

    if args.command == "auth":
        orig_stderr, orig_stdout = sys.stderr, sys.stdout
        silent = bool(getattr(args, "silent", False))
        devnull = open(os.devnull, "w") if silent else None
        if silent:
            sys.stderr = devnull
            sys.stdout = devnull
        elif _should_color(bool(getattr(args, "verbose", True))):
            sys.stderr = _ColorizingStream(orig_stderr)
        try:
            tmpl, _ = build_template(args, require_keyword=False)
            auth_goal = resolve_goal_with_default(
                getattr(args, "goal", None),
                getattr(args, "url", "") or "",
                "Verify authentication and registration",
            )
            auth_default_task = connect_default_task(
                "auth",
                auth_goal,
                target=str(getattr(args, "url", "") or ""),
            )
            brain = Brain(
                model=args.model,
                cwd=None,
                verbose=args.verbose,
                api_base=getattr(args, "api_base", None),
                api_key=getattr(args, "llm_api_key", None),
                api_model=getattr(args, "api_model", None),
                max_retries=getattr(args, "model_retries", 3),
                free_mode=bool(getattr(args, "free", False)),
            )
            primary, secondary = setup_identities(args, tmpl, brain)
            show_creds = bool(getattr(args, "show_credentials", False))
            generated_credentials: Dict[str, Dict[str, Any]] = {}
            for name, ident in (("primary", primary), ("secondary", secondary)):
                if ident is None or not ident.generated:
                    continue
                entry: Dict[str, Any] = {"username": ident.username}
                if show_creds:
                    entry["password"] = ident.password
                    entry["password_redacted"] = False
                else:
                    entry["password"] = "***REDACTED***"
                    entry["password_redacted"] = True
                generated_credentials[name] = entry
            print(
                json.dumps(
                    {
                        "goal": auth_goal,
                        "default_task": auth_default_task,
                        "primary": primary.public(),
                        "primary_notes": primary.notes,
                        "secondary": secondary.public() if secondary else None,
                        "secondary_notes": secondary.notes if secondary else [],
                        "generated_credentials": generated_credentials,
                    },
                    indent=2,
                )
            )
            auth_requested = bool(
                getattr(args, "user", None)
                or getattr(args, "password", None)
                or getattr(args, "register", False)
                or _primary_bearer_arg(args)
                or _primary_cookie_arg(args)
                or getattr(args, "api_key", None)
                or getattr(args, "basic_auth", None)
            )
            if auth_requested and not primary.authenticated:
                return 4
            return 0
        finally:
            try:
                sys.stderr.flush()
            except Exception:
                pass
            sys.stderr, sys.stdout = orig_stderr, orig_stdout
            if devnull is not None:
                try:
                    devnull.close()
                except Exception:
                    pass
    ap.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
