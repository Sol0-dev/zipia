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
import re
import time
from collections import deque
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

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
SAFE_METHODS = {"GET", "POST", "PUT", "PATCH"}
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
    store = _EndpointStore(max_endpoints=max_endpoints)
    header_inventory: Dict[str, Dict[str, Any]] = {}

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
        return ep

    def register_spec(text: str, spec_url: str) -> bool:
        parsed = parse_openapi_document(text, spec_url)
        if not parsed:
            return False
        for item in parsed.get("endpoints") or []:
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
        for path_url in extract_paths_from_text(text, js_url):
            ep = store.ensure("GET", path_url, "javascript", priority=6)
            if ep is not None and ep.status is None:
                unverified_candidates.append((ep.url, ep.id, ep.order))
            if len(store.items) >= max_endpoints:
                break

    # Verify a bounded set of GET candidates discovered from JS/sitemaps/specs.
    probed_ids: set = set()
    for cand_url, ep_id, _order in unverified_candidates[: max(5, min(20, max_endpoints))]:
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

    # Build balanced targets across endpoints and parameters.
    config = {
        "url": seed_url_original,
        "method": seed_method,
        "headers": seed_headers,
        "data": seed_data,
        "keyword": keyword,
        "endpoint_id": seed_ep.id if seed_ep is not None else "",
    }
    targets = build_mapped_targets(
        store.items,
        config,
        max_targets=max(1, int(max_targets)),
        max_params_per_endpoint=max(1, int(max_params_per_endpoint)),
    )
    pairwise_plan = build_pairwise_plan(
        store.items,
        config,
        max_pairs=max(0, int(pairwise_max)),
    )
    endpoints_public = store.serialize()
    relationships = build_relationships(endpoints_public)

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
        "warnings": warnings[:12],
        "errors": errors,
    }
