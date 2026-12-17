#!/usr/bin/env python3
"""Wordlist support for zipia: SecLists presets and arbitrary custom wordlists.

- Auto-detects a local SecLists installation (e.g. /usr/share/seclists).
- Selects relevant SecLists categories from the target/framework context.
- Loads any custom `-w/--wordlist` files (globs allowed).
- Deterministic bounded sampling so large lists never explode runtime.
"""
from __future__ import annotations

import glob
import os
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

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
