#!/usr/bin/env python3
"""Wordlist support for zipia: SecLists presets and arbitrary custom wordlists.

- Auto-detects a local SecLists installation (e.g. /usr/share/seclists).
- Selects relevant SecLists categories from the target/framework context.
- Loads any custom `-w/--wordlist` files (globs allowed).
- Deterministic bounded sampling so large lists never explode runtime.
"""
from __future__ import annotations

import glob
import inspect
import os
import re
from typing import Any, Callable, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urljoin, urlparse

SECLISTS_SEARCH_PATHS = [
    "/usr/share/seclists",
    "/usr/share/wordlists/seclists",
    "/opt/seclists",
    os.path.expanduser("~/SecLists"),
    os.path.expanduser("~/seclists"),
    os.path.join(os.getcwd(), "SecLists"),
]

CATEGORY_FILES: Dict[str, List[str]] = {
    "sqli": [
        "Fuzzing/Databases/SQLi/Generic-SQLi.txt",
        "Fuzzing/Databases/SQLi/quick-SQLi.txt",
        "Fuzzing/Databases/SQLi/MySQL-SQLi-Login-Bypass.fuzzdb.txt",
    ],
    "nosql": ["Fuzzing/Databases/SQLi/NoSQL.txt"],
    "xss": [
        "Fuzzing/XSS/Polyglots/XSS-Polyglots.txt",
        "Fuzzing/XSS/human-friendly/XSS-Jhaddix.txt",
        "Fuzzing/HTML5sec-Injections-Jhaddix.txt",
    ],
    "ssti": [
        "Fuzzing/template-engines-expression.txt",
        "Fuzzing/template-engines-special-vars.txt",
    ],
    "lfi": [
        "Fuzzing/LFI/LFI-Jhaddix.txt",
        "Fuzzing/LFI/LFI-gracefulsecurity-linux.txt",
    ],
    "cmdi": ["Fuzzing/command-injection-commix.txt"],
    "xxe": ["Fuzzing/XXE-Fuzzing.txt"],
    "ldap": ["Fuzzing/LDAP.Fuzzing.txt"],
    "ssrf": ["Fuzzing/curl-protocols.txt", "Fuzzing/URI-hex.txt"],
    "auth": ["Fuzzing/login_bypass.txt", "Discovery/Web-Content/Logins.fuzz.txt"],
    "api": [
        "Discovery/Web-Content/common-api-endpoints-mazen160.txt",
        "Discovery/Web-Content/quickhits.txt",
    ],
    "discovery": [
        "Discovery/Web-Content/common.txt",
        "Discovery/Web-Content/quickhits.txt",
    ],
    "fuzzing": [
        "Fuzzing/big-list-of-naughty-strings.txt",
        "Fuzzing/JSON.Fuzzing.txt",
        "Fuzzing/Metacharacters.fuzzdb.txt",
    ],
    "crlf": ["Fuzzing/special-chars.txt", "Fuzzing/special-chars + urlencoded.txt"],
}
INJECTION_ALIASES = ["sqli", "nosql", "xss", "ssti", "lfi", "cmdi", "xxe", "ldap", "fuzzing"]
ALIAS_EXPANSIONS = {
    "injection": INJECTION_ALIASES,
    "all": INJECTION_ALIASES + ["ssrf", "auth", "api", "discovery", "crlf"],
    "web": ["injection", "auth", "api", "discovery", "ssrf"],
}
MAX_SCAN_LINES_PER_FILE = 150000
HARD_MAX_SAMPLE = 10000


def find_seclists_dir(explicit: Optional[str] = None) -> Optional[str]:
    candidates = []
    if explicit:
        candidates.append(os.path.expanduser(explicit))
    env = os.environ.get("SECLISTS_DIR")
    if env:
        candidates.append(os.path.expanduser(env))
    candidates.extend(SECLISTS_SEARCH_PATHS)
    for path in candidates:
        if path and os.path.isdir(path) and (
            os.path.isdir(os.path.join(path, "Fuzzing"))
            or os.path.isdir(os.path.join(path, "Discovery"))
        ):
            return os.path.abspath(path)
    return None


def _split_tokens(values: Optional[Iterable[str]]) -> List[str]:
    out: List[str] = []
    if values is None:
        return out
    if isinstance(values, str):
        values = [values]
    for value in values or []:
        for part in str(value).split(","):
            token = part.strip()
            if token:
                out.append(token)
    return out


def _expand_alias(token: str) -> List[str]:
    low = token.lower()
    if low == "injection":
        return list(INJECTION_ALIASES)
    if low in ("all", "web"):
        return list(ALIAS_EXPANSIONS[low])
    return [low]


def _auto_aliases(selection: Dict[str, Any], tmpl: Any) -> List[str]:
    owasp = set(selection.get("owasp") or [])
    api = set(selection.get("apisec") or [])
    aliases: List[str] = []
    if owasp & {"A05", "A10", "A08", "A06"}:
        aliases += ["injection"]
    if api & {"API7", "API10", "API1", "API3"}:
        aliases += ["ssrf", "api", "injection"]
    if owasp & {"A01", "A07"} or api & {"API1", "API2", "API5"}:
        aliases += ["auth", "api"]
    if api & {"API9"} or owasp & {"A03"}:
        aliases += ["api", "discovery"]
    if not aliases:
        url = getattr(tmpl, "url", "")
        # Query-value fuzzing -> injection payloads; path fuzzing -> discovery + injection.
        if "?" in url and "=" in url.split("?", 1)[1]:
            aliases = ["injection", "api"]
        else:
            aliases = ["discovery", "injection"]
    seen = set()
    ordered: List[str] = []
    for a in aliases:
        for x in _expand_alias(a):
            if x not in seen:
                seen.add(x)
                ordered.append(x)
    return ordered


def _resolve_files(seclists_dir: str, tokens: List[str]) -> Tuple[List[Tuple[str, str]], List[str]]:
    """Return [(abs_path, source_label)] and missing notes."""
    files: List[Tuple[str, str]] = []
    missing: List[str] = []
    seen = set()
    for token in tokens:
        # Explicit relative path / directory inside SecLists.
        candidate = os.path.join(seclists_dir, token)
        direct: List[str] = []
        if os.path.isfile(candidate):
            direct = [candidate]
        elif os.path.isdir(candidate):
            direct = sorted(
                p for p in glob.glob(os.path.join(candidate, "*.txt")) if os.path.isfile(p)
            )[:8]
        if direct:
            for p in direct:
                rel = os.path.relpath(p, seclists_dir)
                if p not in seen:
                    seen.add(p)
                    files.append((p, rel))
            continue
        low = token.lower()
        expanded = ALIAS_EXPANSIONS.get(low, [low])
        found_any = False
        for alias in expanded:
            rels = CATEGORY_FILES.get(alias) or []
            for rel in rels:
                p = os.path.join(seclists_dir, rel)
                if os.path.isfile(p):
                    found_any = True
                    if p not in seen:
                        seen.add(p)
                        files.append((p, rel))
                else:
                    missing.append(f"{alias}:{rel}")
        if not found_any and low not in ALIAS_EXPANSIONS:
            missing.append(token)
    return files, missing


def _read_valid_lines(path: str, max_scan: int = MAX_SCAN_LINES_PER_FILE) -> List[str]:
    lines: List[str] = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                line = raw.rstrip("\r\n")
                if not line.strip() or line.lstrip().startswith("#"):
                    continue
                if len(line) > 2048:
                    continue
                lines.append(line)
                if len(lines) >= max_scan:
                    break
    except OSError:
        return []
    return lines


_PRIMARY_SIGNAL_RE = re.compile(r"[%'\"<>;|`]|\$\{|\$\(|\.\.|--|/\*|\{\{")
_SECONDARY_SIGNAL_RE = re.compile(r"[$()\[\]{}&*!@#=,:\\^~]")


def syntax_signal_score(payload: str) -> float:
    """Rank a seed-corpus entry by injection/parser syntax signal.

    Plain alphanumeric entries are low-value for query-value fuzzing while
    syntax-bearing entries (quotes, template fences, traversal, encodings)
    actually exercise parsers. Discovery/path endpoints can keep plain entries.
    """
    text = str(payload or "")
    if not text:
        return 0.0
    primary = len(_PRIMARY_SIGNAL_RE.findall(text))
    secondary = len(_SECONDARY_SIGNAL_RE.findall(text))
    low = text.lower()
    keywords = sum(1 for k in ("or ", "and ", "union", "select", "sleep", "alert", "script", "onerror", "onload", "passwd", "etc/", "proto", "system") if k in low)
    score = primary * 2.0 + secondary * 0.25 + keywords * 0.75
    if len(text) > 60:
        score += 0.5
    return score


def sample_lines(path: str, count: int, prefer_signal: bool = False) -> Tuple[List[str], int]:
    """Deterministically sample up to `count` lines, spread across the file.

    When `prefer_signal` is set (query-value targets), a larger deterministic
    candidate pool is ranked by syntax signal so low-value plain words do not
    dilute the seed corpus. This is a seed-corpus selection step: SecLists is
    still used as the baseline source, just without low-information entries.
    """
    if count <= 0:
        return [], 0
    lines = _read_valid_lines(path)
    total = len(lines)
    if total == 0:
        return [], 0
    if total <= count:
        return lines, total
    picked: List[str] = []
    seen_idx = set()
    if prefer_signal:
        ranked = sorted(
            (
                (syntax_signal_score(line), idx, line)
                for idx, line in enumerate(lines)
                if _PRIMARY_SIGNAL_RE.search(line)
            ),
            key=lambda x: (-x[0], x[1]),
        )
        for score, idx, line in ranked:
            if len(picked) >= count:
                break
            if score < 1.0 or idx in seen_idx:
                continue
            seen_idx.add(idx)
            picked.append(line)
        # Do not dilute the query-value seed with plain low-signal lines; the
        # caller redistributes any unused budget to other seed files.
        return picked[:count], total
    # Mix early high-signal entries with evenly spread later entries.
    front = max(1, (count - len(picked)) // 3) if len(picked) < count else 0
    for i in range(front):
        idx = i
        if idx < total and idx not in seen_idx:
            seen_idx.add(idx)
            picked.append(lines[idx])
    remaining = count - len(picked)
    if remaining > 0:
        step = total / float(remaining + 1)
        for i in range(1, remaining + 1):
            idx = min(total - 1, max(0, int(round(i * step))))
            while idx in seen_idx and idx + 1 < total:
                idx += 1
            while idx in seen_idx and idx > 0:
                idx -= 1
            if idx not in seen_idx:
                seen_idx.add(idx)
                picked.append(lines[idx])
    return picked[:count], total


def _seclists_category(rel: str) -> str:
    """Map a SecLists source file to a meaningful coverage category."""
    low = rel.lower()
    if "nosql" in low:
        return "seclists-nosql"
    if "sqli" in low or "sql" in low:
        return "seclists-sqli"
    if "xss" in low or "html5sec" in low:
        return "seclists-xss"
    if "template" in low:
        return "seclists-ssti"
    if "lfi" in low:
        return "seclists-lfi"
    if "command-injection" in low or "commix" in low:
        return "seclists-cmdi"
    if "xxe" in low:
        return "seclists-xxe"
    if "ldap" in low:
        return "seclists-ldap"
    if any(k in low for k in ("naughty", "json.fuzzing", "metacharacters")):
        return "seclists-fuzzing"
    if any(k in low for k in ("api", "quickhits", "common")):
        return "seclists-api"
    return "seclists"


def _sanitize_meta(payload: str, category: str, technique: str, rationale: str) -> Optional[Dict[str, str]]:
    payload = str(payload).replace("\r", "").replace("\n", "").strip()
    payload = "".join(ch for ch in payload if ord(ch) >= 32 and ord(ch) != 127)
    if not payload or len(payload) > 2048:
        return None
    return {
        "payload": payload,
        "category": category,
        "technique": technique[:160],
        "rationale": rationale[:300],
    }


SIBLING_ROUTE_WORDS = (
    "export", "search", "list", "all", "new", "create", "edit", "update", "details",
    "settings", "config", "debug", "batch", "import", "download", "upload", "me",
    "current", "count", "stats", "health", "metadata", "raw", "public", "private",
    "admin", "internal", "manage", "api", "v1", "v2",
)


def sibling_route_paths(
    path: str,
    limit: int = 12,
    words: Optional[Sequence[str]] = None,
) -> List[str]:
    """Deterministically generate bounded sibling route path candidates.

    Used by v7 deep/hidden discovery. Candidates always remain paths under the
    same origin and are later gated by scope/reachability/request-budget logic.
    """
    raw = str(path or "").split("?", 1)[0].strip()
    if not raw:
        return []
    if raw.startswith(("http://", "https://")):
        raw = urlparse(raw).path or "/"
    raw = "/" + raw.lstrip("/")
    if raw != "/" and raw.endswith("/"):
        raw = raw.rstrip("/")
    if raw == "/":
        return []
    segments = [s for s in raw.split("/") if s]
    if not segments:
        return []
    # File-like paths (e.g. /robots.txt, /config.json, /app.php) are not
    # collection routes: never synthesize /1, /me, /admin/... siblings.
    last_seg = segments[-1]
    if re.match(r"^[^/]+\.[A-Za-z0-9]{1,10}$", last_seg):
        return []
    word_list = list(words or SIBLING_ROUTE_WORDS)
    out: List[str] = []
    seen: set = {raw}

    def add(candidate: str) -> None:
        cand = "/" + str(candidate or "").strip("/")
        if not cand or cand == "/" or cand == raw:
            return
        if cand in seen or len(cand) > 180:
            return
        seen.add(cand)
        out.append(cand)

    # Object/id variants on collection-ish paths.
    last = segments[-1]
    if not re.match(r"^(?:\d+|\{[^}]+\}|:[A-Za-z0-9_]+)$", last):
        add(raw + "/1")
        add(raw + "/me")
    # API version bump siblings.
    for idx, seg in enumerate(segments):
        m = re.match(r"^v(\d+)$", seg, re.I)
        if m:
            nxt = f"v{int(m.group(1)) + 1}"
            bumped = segments[:idx] + [nxt] + segments[idx + 1 :]
            add("/" + "/".join(bumped))
            break
    # Admin/internal prefix variants.
    add("/admin" + raw)
    add("/internal" + raw)
    # Suffix siblings under the same collection/parent.
    for word in word_list:
        add(raw + "/" + word)
        if len(out) >= limit:
            break
    # Word siblings replacing the last path segment under the same parent.
    parent = "/" + "/".join(segments[:-1]) if len(segments) > 1 else ""
    if parent:
        for word in word_list:
            add(parent.rstrip("/") + "/" + word)
            if len(out) >= limit:
                break
    return out[: max(1, int(limit or 12))]


def collect_wordlists(
    args: Any,
    tmpl: Any,
    selection: Dict[str, Any],
) -> Dict[str, Any]:
    """Collect custom `-w` wordlists plus SecLists samples."""
    custom_entries: List[Dict[str, str]] = []
    custom_sources: List[Dict[str, Any]] = []
    warnings: List[str] = []
    seen_payloads: set = set()

    custom_limit = int(getattr(args, "wordlist_limit", 100) or 0)
    if custom_limit <= 0:
        custom_limit = HARD_MAX_SAMPLE
    custom_raw = list(getattr(args, "wordlist", None) or [])
    custom_paths: List[str] = []
    for value in custom_raw:
        spec = str(value).strip()
        if not spec:
            continue
        if spec.startswith("FUZZ:"):
            spec = spec[5:]
        expanded = os.path.expanduser(os.path.expandvars(spec))
        matches = glob.glob(expanded) or ([expanded] if os.path.exists(expanded) else [])
        if not matches:
            warnings.append(f"wordlist not found: {spec}")
            continue
        for match in matches:
            if os.path.isdir(match):
                dir_files = sorted(glob.glob(os.path.join(match, "*.txt")))[:20]
                custom_paths.extend(dir_files)
            else:
                custom_paths.append(match)
    if custom_paths:
        per_file = max(1, custom_limit // len(custom_paths))
        budget = custom_limit
        for path in custom_paths:
            if budget <= 0:
                break
            n = min(per_file + (budget % max(1, len(custom_paths))), budget)
            picked, total = sample_lines(path, n)
            if not picked:
                warnings.append(f"empty/unreadable wordlist: {path}")
                continue
            added = 0
            for line in picked:
                meta = _sanitize_meta(
                    line,
                    "wordlist-custom",
                    f"custom wordlist {os.path.basename(path)}",
                    f"Custom wordlist: {path}",
                )
                if not meta or meta["payload"] in seen_payloads:
                    continue
                seen_payloads.add(meta["payload"])
                custom_entries.append(meta)
                added += 1
            budget -= added
            custom_sources.append({"path": path, "lines_total_seen": total, "added": added})

    # SecLists: enabled by default when a local installation is found; --no-seclists disables.
    seclists_info: Dict[str, Any] = {
        "enabled": False,
        "detected": False,
        "dir": None,
        "categories": [],
        "files": [],
        "missing": [],
        "requested_count": int(getattr(args, "seclists_count", 24) or 0),
        "added": 0,
    }
    seclists_entries: List[Dict[str, str]] = []
    no_seclists = bool(getattr(args, "no_seclists", False))
    explicit_seclists = bool(getattr(args, "seclists", False))
    if not no_seclists:
        sl_dir = find_seclists_dir(getattr(args, "seclists_dir", None))
        seclists_info["detected"] = bool(sl_dir)
        seclists_info["dir"] = sl_dir
        if sl_dir:
            seclists_info["enabled"] = True
            tokens = _split_tokens(getattr(args, "seclists_category", None))
            if not tokens:
                tokens = _auto_aliases(selection, tmpl)
            seclists_info["categories"] = tokens
            files, missing = _resolve_files(sl_dir, tokens)
            seclists_info["files"] = [rel for _, rel in files]
            seclists_info["missing"] = missing[:20]
            count = int(getattr(args, "seclists_count", 24) or 0)
            if count <= 0:
                count = HARD_MAX_SAMPLE
            count = min(count, HARD_MAX_SAMPLE)
            if files and count > 0:
                remaining = count
                prefer_signal = bool("?" in tmpl.url and "=" in tmpl.url.split("?", 1)[1])
                for idx, (path, rel) in enumerate(files):
                    if remaining <= 0:
                        break
                    left_files = len(files) - idx
                    n = max(1, (remaining + left_files - 1) // left_files)
                    picked, total = sample_lines(path, n, prefer_signal=prefer_signal)
                    added = 0
                    for line in picked:
                        meta = _sanitize_meta(
                            line,
                            _seclists_category(rel),
                            f"SecLists {rel}",
                            f"SecLists sample: {rel}",
                        )
                        if not meta or meta["payload"] in seen_payloads:
                            continue
                        seen_payloads.add(meta["payload"])
                        seclists_entries.append(meta)
                        added += 1
                    remaining -= added
                    seclists_info.setdefault("file_stats", []).append(
                        {"file": rel, "sample_added": added, "lines_seen": total}
                    )
                seclists_info["added"] = len(seclists_entries)
        elif explicit_seclists:
            warnings.append("SecLists requested but no SecLists directory was found")

    payloads = custom_entries + seclists_entries
    return {
        "payloads": payloads,
        "custom": {"entries": len(custom_entries), "sources": custom_sources, "limit": custom_limit},
        "seclists": seclists_info,
        "warnings": warnings,
        "total": len(payloads),
    }


# ---------------------------------------------------------------------------
# v7 deep discovery: subdomain inventory, historical URL collection and
# bounded common-endpoint candidates (passive / callback-driven; no brute force)
# ---------------------------------------------------------------------------
SUBDOMAIN_WORDLIST: Tuple[str, ...] = (
    "www", "api", "app", "admin", "dev", "staging", "stage", "test", "testing",
    "qa", "uat", "prod", "production", "beta", "preview", "demo", "internal",
    "intranet", "portal", "dashboard", "auth", "sso", "login", "accounts",
    "account", "mail", "smtp", "imap", "vpn", "remote", "git", "gitlab",
    "jenkins", "ci", "cd", "build", "deploy", "monitor", "grafana",
    "prometheus", "status", "health", "docs", "api-docs", "swagger", "cdn",
    "static", "assets", "media", "images", "upload", "uploads", "files",
    "storage", "s3", "backup", "backups", "db", "database", "sql", "mysql",
    "postgres", "redis", "mongo", "elastic", "kibana", "log", "logs",
    "metrics", "trace", "proxy", "gateway", "gw", "edge", "web", "webmail",
    "ns1", "ns2", "mx", "mta", "support", "help", "wiki", "blog", "shop",
    "store", "pay", "payments", "billing", "invoice", "crm", "erp", "hr",
    "jira", "confluence", "sandbox", "lab", "labs", "legacy", "old", "new",
    "mobile", "m", "api2", "api-v2", "v2", "graphql", "ws", "socket",
)

# Common, low-risk same-origin discovery paths. Order is deterministic; the
# caller is responsible for scope + request-budget gating before probing.
COMMON_ENDPOINT_PATHS: Tuple[str, ...] = (
    "/robots.txt",
    "/sitemap.xml",
    "/.well-known/security.txt",
    "/manifest.json",
    "/api",
    "/api/v1",
    "/health",
    "/healthz",
    "/status",
    "/graphql",
    "/openapi.json",
    "/swagger.json",
    "/api-docs",
    "/docs",
    "/actuator",
    "/actuator/health",
    "/wp-json",
    "/_next/data",
)

_SAFE_PATH_RE = re.compile(r"^[A-Za-z0-9._~!$&'()*+,;=:@%/-]{1,200}$")
_SITEMAP_HINT_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)
_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$")
_DANGEROUS_COMMON_RE = re.compile(
    r"(?:^|/)(?:logout|signout|delete|destroy|remove|drop|truncate|shutdown|reboot|reset-password)(?:/|$)",
    re.I,
)


def normalize_hostname(value: Any) -> str:
    """Normalize a hostname/URL-ish value to a lowercase DNS hostname.

    Strips scheme, path, query, fragment, port, userinfo, trailing dots and a
    leading wildcard label. Returns an empty string for unusable input.
    """
    raw = str(value or "").strip().strip("'\"<>")
    if not raw:
        return ""
    if "://" in raw:
        try:
            host = urlparse(raw).hostname or ""
        except Exception:
            return ""
    else:
        token = raw.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        token = token.rsplit("@", 1)[-1]
        if token.startswith("[") and "]" in token:
            token = token[1 : token.index("]")]
        elif token.count(":") == 1:
            token = token.split(":", 1)[0]
        host = token
    host = host.strip().strip(".").lower()
    if host.startswith("*."):
        host = host[2:]
    if not host or ".." in host or any(ch.isspace() for ch in host):
        return ""
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii").lower()
        except Exception:
            return ""
    if len(host) > 253 or not _HOST_RE.match(host):
        return ""
    return host


def _host_under_root(host: str, root: str) -> bool:
    return bool(host and root and (host == root or host.endswith("." + root)))


def _invoke_callback(cb: Callable[..., Any], arg: Any) -> Any:
    """Call a user callback with one argument when it accepts one, else none."""
    try:
        sig = inspect.signature(cb)
    except (TypeError, ValueError):
        return cb(arg)
    positional = 0
    for param in sig.parameters.values():
        if param.kind in (param.POSITIONAL_ONLY, param.POSITIONAL_OR_KEYWORD):
            positional += 1
        elif param.kind == param.VAR_POSITIONAL:
            positional += 1
    if positional >= 1:
        return cb(arg)
    return cb()


def _as_callable_list(value: Any) -> List[Callable[..., Any]]:
    if value is None:
        return []
    if callable(value):
        return [value]
    if isinstance(value, Mapping):
        return [v for v in value.values() if callable(v)]
    if isinstance(value, (list, tuple, set)):
        return [v for v in value if callable(v)]
    return []


def _extract_callback_items(result: Any, max_items: int = 2000) -> Iterator[Any]:
    """Yield bounded hostname-ish items from a callback result."""
    if result is None or max_items <= 0:
        return
    if isinstance(result, Mapping):
        for key in ("hosts", "subdomains", "hostnames", "results", "items", "data", "values"):
            if key in result:
                yield from _extract_callback_items(result.get(key), max_items=max_items)
                return
        for key, value in result.items():
            # {"api.example.com": {"live": true}} style mappings
            if isinstance(key, str):
                yield key
            if isinstance(value, (str, Mapping, list, tuple, set)) and max_items > 0:
                max_items -= 1
            if max_items <= 0:
                return
        return
    if isinstance(result, (str, bytes)):
        yield result.decode("utf-8", "replace") if isinstance(result, bytes) else result
        return
    try:
        iterator = iter(result)
    except TypeError:
        yield result
        return
    for idx, item in enumerate(iterator):
        if idx >= max_items:
            break
        if isinstance(item, Mapping):
            val = (
                item.get("host")
                or item.get("hostname")
                or item.get("subdomain")
                or item.get("domain")
                or item.get("url")
                or item.get("value")
                or item.get("name")
            )
            if val:
                yield val
        elif isinstance(item, (str, bytes)):
            yield item
        else:
            yield item


def inventory_subdomains(
    root_domain: str,
    *,
    wordlist: Optional[Iterable[str]] = None,
    historical_callbacks: Optional[Any] = None,
    historical_sources: Optional[Any] = None,
    ct_callbacks: Optional[Any] = None,
    ct_sources: Optional[Any] = None,
    historical_providers: Optional[Any] = None,
    ct_providers: Optional[Any] = None,
    probe: Optional[Callable[..., Any]] = None,
    probe_callback: Optional[Callable[..., Any]] = None,
    request_callback: Optional[Callable[..., Any]] = None,
    allow_probe: Optional[bool] = None,
    limit: int = 200,
) -> Dict[str, Any]:
    """Passive root-domain -> subdomain inventory with optional safe probing.

    Candidates come from a bounded passive wordlist plus optional injectable
    historical/CT callbacks. No network activity occurs unless the caller both
    supplies and permits a ``probe`` callback. Probes are single reachability
    checks supplied by the caller; this module never brute-forces or performs
    destructive requests.
    """
    root = normalize_hostname(root_domain)
    try:
        max_candidates = max(1, min(1000, int(limit or 200)))
    except (TypeError, ValueError):
        max_candidates = 200
    if not root:
        return {
            "root": "",
            "candidates": [],
            "hosts": [],
            "subdomains": [],
            "live": [],
            "dead": [],
            "unclassified": [],
            "counts": {"candidates": 0, "live": 0, "dead": 0, "unknown": 0, "by_source": {}},
            "probe_allowed": False,
            "bounded": True,
            "truncated": False,
            "safety": "passive inventory only; no network requests; no destructive techniques",
            "error": "invalid_root_domain",
        }

    entries: Dict[str, Dict[str, Any]] = {}

    def add_candidate(raw: Any, source: str) -> bool:
        if raw is None:
            return False
        text = str(raw).strip()
        if not text:
            return False
        if "://" not in text and "/" not in text and text.count(".") == 0:
            host = normalize_hostname(f"{text}.{root}")
        else:
            host = normalize_hostname(text)
        if not host or not _host_under_root(host, root):
            return False
        entry = entries.get(host)
        if entry is None:
            sub = "" if host == root else host[: -(len(root) + 1)]
            entry = {
                "host": host,
                "subdomain": sub,
                "sources": [],
                "is_root": host == root,
            }
            entries[host] = entry
        if source and source not in entry["sources"]:
            entry["sources"].append(source)
        return True

    add_candidate(root, "root")
    passive = list(SUBDOMAIN_WORDLIST) if wordlist is None else list(wordlist or [])
    raw_cap = max(max_candidates * 4, max_candidates)
    for raw in passive[:raw_cap]:
        add_candidate(raw, "passive-wordlist")

    total_seen = 0
    callback_groups = (
        ("historical", _as_callable_list(historical_callbacks) + _as_callable_list(historical_sources) + _as_callable_list(historical_providers)),
        ("ct", _as_callable_list(ct_callbacks) + _as_callable_list(ct_sources) + _as_callable_list(ct_providers)),
    )
    for source, callbacks in callback_groups:
        for cb in callbacks:
            try:
                result = _invoke_callback(cb, root)
            except Exception:
                continue
            for item in _extract_callback_items(result, max_items=max_candidates * 3):
                total_seen += 1
                add_candidate(item, source)
                if total_seen >= raw_cap * 3 or len(entries) >= raw_cap:
                    break
            if total_seen >= raw_cap * 3 or len(entries) >= raw_cap:
                break

    all_hosts = sorted(entries, key=lambda h: (h != root, h))
    truncated = len(all_hosts) > max_candidates
    if truncated:
        root_hosts = [h for h in all_hosts if h == root]
        others = [h for h in all_hosts if h != root]
        chosen = root_hosts + others[: max(0, max_candidates - len(root_hosts))]
        chosen = sorted(chosen, key=lambda h: (h != root, h))
    else:
        chosen = all_hosts

    active_probe = probe or probe_callback or request_callback
    probe_allowed = bool(active_probe is not None and allow_probe is not False)
    live: List[str] = []
    dead: List[str] = []
    unclassified: List[str] = []
    candidates: List[Dict[str, Any]] = []

    for host in chosen:
        entry = dict(entries[host])
        entry["sources"] = sorted(entry.get("sources") or [])
        status = "unknown"
        probed = False
        http_status: Optional[int] = None
        reason = ""
        if probe_allowed and active_probe is not None:
            probed = True
            try:
                result = _invoke_callback(active_probe, host)
                result_status: Any = None
                alive: Optional[bool] = None
                if isinstance(result, Mapping):
                    result_status = result.get("status", result.get("status_code", result.get("http_status")))
                    alive = result.get("live", result.get("reachable", result.get("alive")))
                    reason = str(result.get("reason") or "")[:120]
                elif isinstance(result, bool):
                    alive = result
                elif isinstance(result, int):
                    result_status = result
                elif isinstance(result, str):
                    low = result.strip().lower()
                    if low in ("live", "up", "alive", "reachable"):
                        alive = True
                    elif low in ("dead", "down", "unreachable"):
                        alive = False
                    elif low.isdigit():
                        result_status = int(low)
                if result_status is not None:
                    try:
                        http_status = int(result_status)
                    except (TypeError, ValueError):
                        http_status = None
                if alive is None and http_status is not None:
                    alive = 0 < http_status < 500 and http_status not in (404, 410)
                if alive is None:
                    status = "unknown"
                    if not reason:
                        reason = "probe_inconclusive"
                else:
                    status = "live" if bool(alive) else "dead"
            except Exception as exc:
                status = "dead"
                reason = f"probe_error:{type(exc).__name__}"
        entry["status"] = status
        entry["probed"] = probed
        if http_status is not None:
            entry["http_status"] = http_status
        if reason:
            entry["reason"] = reason
        candidates.append(entry)
        if status == "live":
            live.append(host)
        elif status == "dead":
            dead.append(host)
        else:
            unclassified.append(host)

    by_source: Dict[str, int] = {}
    for entry in candidates:
        for source in entry.get("sources") or []:
            by_source[source] = by_source.get(source, 0) + 1
    hosts = [entry["host"] for entry in candidates]
    return {
        "root": root,
        "candidates": candidates,
        "hosts": hosts,
        "subdomains": [e["subdomain"] for e in candidates if not e.get("is_root")],
        "live": sorted(live),
        "dead": sorted(dead),
        "unclassified": sorted(unclassified),
        "counts": {
            "candidates": len(candidates),
            "live": len(live),
            "dead": len(dead),
            "unknown": len(unclassified),
            "by_source": dict(sorted(by_source.items())),
        },
        "probe_allowed": probe_allowed,
        "bounded": True,
        "truncated": truncated,
        "safety": (
            "passive inventory only; callback-driven reachability probes "
            "(no brute force, no destructive techniques)"
            if probe_allowed
            else "passive inventory only; no network requests performed"
        ),
    }


def _normalize_origin(origin: Any, default_scheme: str = "https") -> str:
    raw = str(origin or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        raw = f"{default_scheme}://{raw}"
    try:
        parsed = urlparse(raw)
    except Exception:
        return ""
    scheme = (parsed.scheme or "").lower()
    host = normalize_hostname(parsed.hostname or "")
    if scheme not in ("http", "https") or not host:
        return ""
    try:
        port = parsed.port
    except ValueError:
        return ""
    netloc = host
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{host}:{port}"
    return f"{scheme}://{netloc}"


def _iter_url_hints(value: Any, max_items: int = 4000) -> Iterator[str]:
    if value is None or max_items <= 0:
        return
    if isinstance(value, Mapping):
        for key in ("urls", "results", "items", "data", "matches", "links", "url"):
            if key in value:
                yield from _iter_url_hints(value.get(key), max_items=max_items)
                return
        return
    if isinstance(value, (str, bytes)):
        text = value.decode("utf-8", "replace") if isinstance(value, bytes) else value
        low = text.lower()
        if "<loc" in low:
            for match in _SITEMAP_HINT_RE.findall(text):
                yield match
            return
        if "\n" in text:
            count = 0
            for line in text.splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    yield line
                    count += 1
                    if count >= max_items:
                        return
            return
        stripped = text.strip()
        if stripped:
            yield stripped
        return
    try:
        iterator = iter(value)
    except TypeError:
        return
    for idx, item in enumerate(iterator):
        if idx >= max_items:
            break
        if isinstance(item, Mapping):
            val = item.get("url") or item.get("uri") or item.get("href") or item.get("loc") or item.get("path")
            if val:
                yield str(val)
        elif isinstance(item, (str, bytes)):
            yield item.decode("utf-8", "replace") if isinstance(item, bytes) else item
        else:
            yield str(item)


def collect_historical_urls(
    host: str,
    *,
    providers: Optional[Any] = None,
    historical_callbacks: Optional[Any] = None,
    wordlist: Optional[Any] = None,
    sitemap_urls: Optional[Any] = None,
    sitemap_hints: Optional[Any] = None,
    scope_origins: Optional[Sequence[str]] = None,
    limit: int = 200,
) -> Dict[str, Any]:
    """Collect historical URL hints for a host and scope-filter them.

    Sources are injectable provider callbacks (e.g. historical index / CT
    provider adapters), a local path wordlist or sitemap-style hints. Relative
    hints are resolved against the host's authorized origin; absolute URLs
    outside ``scope_origins`` (or the host itself when no scope is supplied)
    are discarded. Purely passive: no provider or network call is made unless
    the caller supplies callbacks.
    """
    raw_host = str(host or "").strip()
    hostname = normalize_hostname(raw_host)
    try:
        max_urls = max(1, min(2000, int(limit or 200)))
    except (TypeError, ValueError):
        max_urls = 200
    if not hostname:
        return {
            "host": "",
            "urls": [],
            "items": [],
            "authorized_origins": [],
            "counts": {"collected": 0, "in_scope": 0, "unique": 0, "out_of_scope": 0},
            "by_source": {},
            "truncated": False,
            "warnings": ["invalid_host"],
        }

    explicit_origin = ""
    if raw_host.startswith(("http://", "https://")):
        explicit_origin = _normalize_origin(raw_host)

    authorized: List[str] = []
    if scope_origins:
        seen_origins = set()
        for origin in scope_origins:
            norm = _normalize_origin(origin)
            if norm and norm not in seen_origins:
                seen_origins.add(norm)
                authorized.append(norm)
    else:
        if explicit_origin:
            authorized = [explicit_origin]
        else:
            authorized = [f"https://{hostname}", f"http://{hostname}"]
    authorized = sorted(set(authorized))

    if explicit_origin:
        base_origin = explicit_origin
    else:
        matching = [o for o in authorized if normalize_hostname(o) == hostname]
        if matching:
            https_match = [o for o in matching if o.startswith("https://")]
            base_origin = (https_match or matching)[0]
        else:
            base_origin = f"https://{hostname}"

    authorized_set = set(authorized)
    warnings: List[str] = []
    collected = 0
    out_of_scope = 0
    by_source: Dict[str, int] = {}
    items_by_url: Dict[str, Dict[str, Any]] = {}

    def add_hint(value: Any, source: str) -> None:
        nonlocal collected, out_of_scope
        text = str(value or "").strip().strip("'\"")
        if not text or len(text) > 2048:
            return
        if text.startswith(("javascript:", "mailto:", "data:", "tel:")):
            return
        if text.startswith("//"):
            text = f"{urlparse(base_origin).scheme}:{text}"
        if not text.startswith(("http://", "https://")):
            if "://" in text:
                return
            if not text.startswith("/"):
                text = "/" + text
            text = urljoin(base_origin.rstrip("/") + "/", text.lstrip("/"))
        try:
            parsed = urlparse(text)
        except Exception:
            return
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return
        clean = parsed._replace(fragment="").geturl()
        origin = _normalize_origin(f"{parsed.scheme}://{parsed.netloc}")
        if not origin or origin not in authorized_set:
            out_of_scope += 1
            return
        collected += 1
        existing = items_by_url.get(clean)
        if existing is None:
            if len(items_by_url) >= max_urls * 4:
                return
            items_by_url[clean] = {"url": clean, "source": source, "sources": [source]}
        elif source not in existing["sources"]:
            existing["sources"].append(source)

    provider_callbacks = _as_callable_list(providers) + _as_callable_list(historical_callbacks)
    for cb in provider_callbacks:
        if len(items_by_url) >= max_urls * 4:
            break
        try:
            result = _invoke_callback(cb, hostname)
        except Exception as exc:
            warnings.append(f"provider_error:{type(exc).__name__}")
            continue
        for hint in _iter_url_hints(result, max_items=max_urls * 3):
            add_hint(hint, "provider")

    def add_wordlist_source(value: Any, source: str) -> None:
        if value is None:
            return
        if isinstance(value, (str, os.PathLike)):
            text = os.fspath(value)
            if "\n" not in text and "<loc" not in text.lower() and os.path.isfile(os.path.expanduser(text)):
                try:
                    with open(os.path.expanduser(text), "r", encoding="utf-8", errors="replace") as fh:
                        count = 0
                        for line in fh:
                            stripped = line.strip()
                            if not stripped or stripped.startswith("#"):
                                continue
                            add_hint(stripped, source)
                            count += 1
                            if count >= max_urls * 2 or len(items_by_url) >= max_urls * 4:
                                break
                except OSError:
                    warnings.append("wordlist_unreadable")
                return
        for hint in _iter_url_hints(value, max_items=max_urls * 3):
            add_hint(hint, source)
            if len(items_by_url) >= max_urls * 4:
                break

    add_wordlist_source(wordlist, "wordlist")
    add_wordlist_source(sitemap_urls, "sitemap")
    add_wordlist_source(sitemap_hints, "sitemap")

    all_urls = sorted(items_by_url)
    truncated = len(all_urls) > max_urls
    chosen_urls = all_urls[:max_urls]
    items = []
    for url in chosen_urls:
        item = items_by_url[url]
        item = dict(item)
        item["sources"] = sorted(item.get("sources") or [])[:8]
        items.append(item)
        for src in item["sources"]:
            by_source[src] = by_source.get(src, 0) + 1
    return {
        "host": hostname,
        "urls": chosen_urls,
        "items": items,
        "authorized_origins": authorized,
        "counts": {
            "collected": collected,
            "in_scope": len(items_by_url),
            "unique": len(chosen_urls),
            "out_of_scope": out_of_scope,
        },
        "by_source": dict(sorted(by_source.items())),
        "truncated": truncated,
        "warnings": warnings[:12],
    }


def common_endpoint_candidates(
    origin: str,
    *,
    extra_paths: Optional[Iterable[str]] = None,
    framework_paths: Optional[Iterable[Any]] = None,
    limit: int = 24,
    source: str = "common",
) -> List[Dict[str, Any]]:
    """Return deterministic, bounded same-origin common/framework path candidates."""
    norm_origin = _normalize_origin(origin)
    try:
        max_items = max(1, min(100, int(limit or 24)))
    except (TypeError, ValueError):
        max_items = 24
    if not norm_origin:
        return []
    out: List[Dict[str, Any]] = []
    seen: set = set()

    def add(raw_path: Any, src: str) -> None:
        if len(out) >= max_items:
            return
        path = str(raw_path or "").strip()
        if not path:
            return
        if path.startswith(("http://", "https://")):
            try:
                parsed = urlparse(path)
            except Exception:
                return
            if _normalize_origin(f"{parsed.scheme}://{parsed.netloc}") != norm_origin:
                return
            path = parsed.path or "/"
        if not path.startswith("/"):
            path = "/" + path
        if not _SAFE_PATH_RE.match(path):
            return
        if _DANGEROUS_COMMON_RE.search(path):
            return
        url = norm_origin.rstrip("/") + path
        if url in seen:
            return
        seen.add(url)
        out.append({"url": url, "path": path, "source": src, "method": "GET"})

    for path in COMMON_ENDPOINT_PATHS:
        add(path, source)
    for path in extra_paths or []:
        add(path, source)
    for item in framework_paths or []:
        if isinstance(item, Mapping):
            src = str(item.get("source") or item.get("framework") or "framework")
            if src and not src.startswith("framework"):
                src = f"framework:{src}"
            add(item.get("path") or item.get("url"), src or "framework")
        else:
            add(item, "framework")
        if len(out) >= max_items:
            break
    return out


__all__ = [
    "SECLISTS_SEARCH_PATHS", "CATEGORY_FILES", "INJECTION_ALIASES", "ALIAS_EXPANSIONS",
    "MAX_SCAN_LINES_PER_FILE", "HARD_MAX_SAMPLE", "SIBLING_ROUTE_WORDS",
    "SUBDOMAIN_WORDLIST", "COMMON_ENDPOINT_PATHS",
    "find_seclists_dir", "syntax_signal_score", "sample_lines", "sibling_route_paths",
    "collect_wordlists", "normalize_hostname", "inventory_subdomains",
    "collect_historical_urls", "common_endpoint_candidates",
]
