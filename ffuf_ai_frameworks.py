#!/usr/bin/env python3
"""OWASP web + API security scan profiles and coverage mapping for ffuf-ai.

Supports:
- -owasp / --owasp          full OWASP Top 10 2025 deep scan
- -apisec / --apisec        full OWASP API Security Top 10 2023 scan
- -webapi / --webapi        both
- --owasp-cat A01,A05      selected OWASP Top 10 2025 categories
- --apisec-cat API1,API7   selected API Security Top 10 2023 categories
- individual flags: -owasp-a01 .. -owasp-a10, -apisec-api1 .. -apisec-api10
"""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

OWASP_TOP10_2025: List[Dict[str, Any]] = [
    {
        "id": "A01",
        "name": "Broken Access Control",
        "focus": "IDOR/BOLA, privilege escalation, forced browsing, path traversal, access-control bypasses, CSRF/role tampering",
        "classes": ["access", "idor", "bola", "privilege", "admin", "bfla", "traversal", "path", "csrf", "role"],
        "checks": ["authz"],
    },
    {
        "id": "A02",
        "name": "Security Misconfiguration",
        "focus": "security headers, CORS, verbose errors/stack traces, debug endpoints, default/management interfaces, cookie flags",
        "classes": ["misconfig", "header", "cors", "debug", "disclosure", "info", "error"],
        "checks": ["passive"],
    },
    {
        "id": "A03",
        "name": "Software Supply Chain Failures",
        "focus": "component/version disclosure, exposed dependency/backup/build files, package manifests, source maps (authorized probing only)",
        "classes": ["supply", "dependency", "backup", "discovery", "version", "manifest", "source"],
        "checks": [],
        "best_effort": True,
    },
    {
        "id": "A04",
        "name": "Cryptographic Failures",
        "focus": "weak TLS/HSTS/cookie flags, sensitive data in responses, weak hashing/randomness indicators, insecure token storage",
        "classes": ["crypto", "tls", "cookie", "sensitive", "token", "hash", "exposure"],
        "checks": ["passive"],
    },
    {
        "id": "A05",
        "name": "Injection",
        "focus": "SQLi/NoSQL, SSTI, XSS, command injection, LFI/traversal, XXE, LDAP/XPath, CRLF, template/expression injection, polyglots and encodings",
        "classes": ["sqli", "nosql", "ssti", "template", "xss", "lfi", "traversal", "cmdi", "command", "xxe", "crlf", "ldap", "xpath", "injection", "polyglot"],
        "checks": ["canary"],
    },
    {
        "id": "A06",
        "name": "Insecure Design",
        "focus": "business logic abuse, workflow/step bypass, negative values, boundary/quantity/price tampering, race-condition hypotheses (non-destructive)",
        "classes": ["logic", "business", "flow", "race", "boundary", "design", "abuse"],
        "checks": [],
        "best_effort": True,
    },
    {
        "id": "A07",
        "name": "Authentication Failures",
        "focus": "auth bypass, JWT/token manipulation, session/cookie issues, OAuth/SAML/type-juggling, weak credential flows, missing authentication",
        "classes": ["auth", "jwt", "session", "cookie", "oauth", "saml", "bypass", "type", "credential", "login"],
        "checks": ["auth"],
    },
    {
        "id": "A08",
        "name": "Software or Data Integrity Failures",
        "focus": "insecure deserialization, unsafe file upload, XXE/XML, zip-slip/path integrity, unsigned data/object tampering",
        "classes": ["deserial", "upload", "integrity", "xxe", "xml", "zip", "object", "tamper"],
        "checks": ["canary"],
    },
    {
        "id": "A09",
        "name": "Security Logging and Alerting Failures",
        "focus": "log injection/forging, sensitive data in logs/errors, log4j/JNDI-style lookup canaries to loopback only",
        "classes": ["log", "injection", "disclosure", "sensitive"],
        "checks": [],
        "best_effort": True,
    },
    {
        "id": "A10",
        "name": "Mishandling of Exceptional Conditions",
        "focus": "unhandled errors, verbose exception/stack disclosure, boundary/null/type confusion, fail-open and error-path behavior",
        "classes": ["exception", "error", "disclosure", "boundary", "type", "injection"],
        "checks": ["passive", "canary"],
    },
]

API_TOP10_2023: List[Dict[str, Any]] = [
    {
        "id": "API1",
        "name": "Broken Object Level Authorization",
        "focus": "BOLA/IDOR object IDs, cross-user resource access, UUID/numeric/path/query/body ID substitution, ownership checks",
        "classes": ["bola", "idor", "access", "object", "traversal", "ownership", "uuid"],
        "checks": ["authz"],
    },
    {
        "id": "API2",
        "name": "Broken Authentication",
        "focus": "missing auth, JWT none/kid/jku/algorithm confusion payloads, token in URL, auth bypass, session fixation, weak login flows",
        "classes": ["auth", "jwt", "token", "session", "cookie", "oauth", "bypass", "login", "credential"],
        "checks": ["auth", "anonymous"],
    },
    {
        "id": "API3",
        "name": "Broken Object Property Level Authorization",
        "focus": "mass assignment/privileged fields, excessive data exposure, sensitive property leakage, writable protected fields",
        "classes": ["mass", "assignment", "property", "exposure", "sensitive", "privilege", "role"],
        "checks": ["sensitive"],
    },
    {
        "id": "API4",
        "name": "Unrestricted Resource Consumption",
        "focus": "pagination/page-size/limit/cost/quantity boundary abuse (non-destructive, no load/DoS testing)",
        "classes": ["resource", "rate", "boundary", "pagination", "limit", "quantity", "consumption"],
        "checks": [],
        "best_effort": True,
        "policy_note": "Non-destructive boundary probes only; no rate-limit bursts or DoS.",
    },
    {
        "id": "API5",
        "name": "Broken Function Level Authorization",
        "focus": "BFLA admin/privileged function access, role/HTTP-method/path-tier bypasses, forced browsing",
        "classes": ["bfla", "privilege", "admin", "role", "access", "method", "function"],
        "checks": ["authz"],
    },
    {
        "id": "API6",
        "name": "Unrestricted Access to Sensitive Business Flows",
        "focus": "workflow/order/payment/coupon/reset flow abuse hypotheses (non-destructive, no mass automation)",
        "classes": ["business", "flow", "logic", "abuse", "race"],
        "checks": [],
        "best_effort": True,
        "policy_note": "Non-destructive logic probes only.",
    },
    {
        "id": "API7",
        "name": "Server Side Request Forgery",
        "focus": "SSRF via url/webhook/callback/redirect parameters, URL parser bypasses, loopback/cloud metadata canaries",
        "classes": ["ssrf", "url", "callback", "metadata", "redirect"],
        "checks": ["canary"],
    },
    {
        "id": "API8",
        "name": "Security Misconfiguration",
        "focus": "missing security headers, CORS origin reflection/wildcards, verbose errors, cache-control, exposed docs/debug interfaces",
        "classes": ["misconfig", "header", "cors", "disclosure", "debug", "error", "info"],
        "checks": ["passive"],
    },
    {
        "id": "API9",
        "name": "Improper Inventory Management",
        "focus": "deprecated API versions, shadow/legacy endpoints, exposed Swagger/OpenAPI/docs on the same origin",
        "classes": ["inventory", "version", "deprecated", "discovery", "shadow", "docs", "api"],
        "checks": ["inventory"],
    },
    {
        "id": "API10",
        "name": "Unsafe Consumption of APIs",
        "focus": "webhook/integration/proxy/callback injection, SSRF/open redirect, unvalidated third-party API responses",
        "classes": ["ssrf", "redirect", "webhook", "callback", "injection", "integrity", "external"],
        "checks": ["canary"],
    },
]

OWASP_BY_ID = {x["id"]: x for x in OWASP_TOP10_2025}
API_BY_ID = {x["id"]: x for x in API_TOP10_2023}


def _norm_owasp(token: str) -> Optional[str]:
    t = str(token).strip().upper()
    m = re.match(r"A?0?([0-9]{1,2})", t)
    if m:
        n = int(m.group(1))
        if 1 <= n <= 10:
            return f"A{n:02d}"
    return None


def _norm_api(token: str) -> Optional[str]:
    t = str(token).strip().upper()
    m = re.match(r"API[-_ ]?0?([0-9]{1,2})", t)
    if m:
        n = int(m.group(1))
        if 1 <= n <= 10:
            return f"API{n}"
    if t.isdigit():
        n = int(t)
        if 1 <= n <= 10:
            return f"API{n}"
    return None


def _split_cats(values: Optional[Iterable[str]]) -> List[str]:
    out: List[str] = []
    for v in values or []:
        for part in re.split(r"[,\s]+", str(v)):
            if part.strip():
                out.append(part.strip())
    return out


def resolve_selection(args: Any) -> Dict[str, Any]:
    owasp: Set[str] = set()
    apisec: Set[str] = set()
    if getattr(args, "owasp_full", False) or getattr(args, "webapi_full", False):
        owasp.update(OWASP_BY_ID.keys())
    if getattr(args, "apisec_full", False) or getattr(args, "webapi_full", False):
        apisec.update(API_BY_ID.keys())
    for tok in _split_cats(getattr(args, "owasp_cat", None)) + list(getattr(args, "owasp_flags", None) or []):
        n = _norm_owasp(tok)
        if n:
            owasp.add(n)
    for tok in _split_cats(getattr(args, "apisec_cat", None)) + list(getattr(args, "apisec_flags", None) or []):
        n = _norm_api(tok)
        if n:
            apisec.add(n)
    modes: List[str] = []
    if owasp:
        modes.append("owasp")
    if apisec:
        modes.append("apisec")
    if owasp and apisec:
        modes.insert(0, "webapi")
    return {
        "modes": modes,
        "owasp": [x["id"] for x in OWASP_TOP10_2025 if x["id"] in owasp],
        "apisec": [x["id"] for x in API_TOP10_2023 if x["id"] in apisec],
        "banner": " | ".join(
            x
            for x in (
                ("OWASP Top 10 2025: " + ",".join(x["id"] for x in OWASP_TOP10_2025 if x["id"] in owasp)) if owasp else "",
                ("API Security Top 10 2023: " + ",".join(x["id"] for x in API_TOP10_2023 if x["id"] in apisec)) if apisec else "",
            )
            if x
        ),
    }


def selection_active(sel: Dict[str, Any]) -> bool:
    return bool(sel.get("owasp") or sel.get("apisec"))


def build_deep_focus(sel: Dict[str, Any]) -> str:
    parts: List[str] = []
    if sel.get("owasp"):
        for cid in sel["owasp"]:
            p = OWASP_BY_ID[cid]
            parts.append(f"{cid} {p['name']}: {p['focus']}")
    if sel.get("apisec"):
        for cid in sel["apisec"]:
            p = API_BY_ID[cid]
            parts.append(f"{cid} {p['name']}: {p['focus']}")
    return (
        "DEEP FRAMEWORK SCAN. Distribute payloads across EVERY selected category below, with high-signal, non-destructive, "
        "creative payloads and confirmations; include at least one payload for each selected category and tag its category "
        "with the framework ID. Categories: " + " || ".join(parts)
    )


def build_focus_for_authz(sel: Dict[str, Any]) -> str:
    parts = []
    if sel.get("owasp"):
        for cid in sel["owasp"]:
            if cid in ("A01", "A07"):
                parts.append(f"{cid} {OWASP_BY_ID[cid]['name']}: {OWASP_BY_ID[cid]['focus']}")
    if sel.get("apisec"):
        for cid in sel["apisec"]:
            if cid in ("API1", "API2", "API3", "API5"):
                parts.append(f"{cid} {API_BY_ID[cid]['name']}: {API_BY_ID[cid]['focus']}")
    return " | ".join(parts)


CLASS_PATTERNS = [
    ("sqli", r"sqli|sql[_ -]?injection|\bsql\b|union|tautology"),
    ("nosql", r"nosql|mongo|\$ne|\$where"),
    ("ssti", r"ssti|template|expression language"),
    ("xss", r"\bxss\b|cross-site scripting|html injection|svg"),
    ("lfi", r"\blfi\b|local file|path[_ -]?traversal|traversal|file inclusion"),
    ("cmdi", r"command[_ -]?injection|\bcmdi\b|\brce\b|shell"),
    ("ssrf", r"\bssrf\b|server-side request"),
    ("xxe", r"\bxxe\b|xml external"),
    ("crlf", r"\bcrlf\b|header injection"),
    ("ldap", r"\bldap\b"),
    ("xpath", r"xpath|xslt"),
    ("prototype", r"prototype"),
    ("redirect", r"open[_ -]?redirect|redirect"),
    ("type", r"type[_ -]?juggling|type confusion"),
    ("deserial", r"deserial|pickle|ysoserial"),
    ("upload", r"file[_ -]?upload|upload"),
    ("access", r"\bidor\b|\bbola\b|broken access|access control|authorization|authorisation|ownership"),
    ("privilege", r"privilege|bfla|admin|role|escalation"),
    ("traversal", r"traversal|path"),
    ("csrf", r"\bcsrf\b"),
    ("mass", r"mass[_ -]?assignment|property|assignment"),
    ("auth", r"auth|login|credential|oauth|saml|session|cookie|jwt|token|bypass"),
    ("misconfig", r"misconfig|header|cors|cache"),
    ("disclosure", r"disclosure|exposure|sensitive|verbose|stack|error"),
    ("logic", r"logic|business|flow|race|abuse|boundary|quantity|limit|pagination|resource"),
    ("discovery", r"discovery|version|deprecated|backup|manifest|source|inventory|docs|api"),
    ("log", r"\blog\b|log4j|jndi"),
    ("crypto", r"crypto|tls|hash|weak"),
    ("ssrf2", r"callback|webhook|url"),
    ("injection", r"injection|polyglot|encoding|parser"),
    ("template", r"template"),
]


def classes_from_text(text: str) -> Set[str]:
    low = (text or "").lower()
    out: Set[str] = set()
    for name, pat in CLASS_PATTERNS:
        if re.search(pat, low):
            if name == "ssrf2":
                out.add("ssrf")
                out.add("callback")
            else:
                out.add(name)
    # Common plural/synonym normalizations
    if "access" in out:
        out.add("idor") if "idor" in low or "bola" in low else None
    if "disclosure" in out:
        out.add("error")
        out.add("info")
    if "auth" in out:
        out.add("login")
    return out


def evaluate_framework_scan(
    sel: Dict[str, Any],
    payload_metas: List[Dict[str, Any]],
    findings: List[Dict[str, Any]],
    check_flags: Dict[str, Any],
) -> Dict[str, Any]:
    payload_text = " ".join(
        f"{m.get('category', '')} {m.get('technique', '')} {m.get('target_category', '')}" for m in payload_metas
    )
    payload_classes = classes_from_text(payload_text)
    # Canonical dedupe: a finding contributes at most once per category even if it
    # maps to several categories, and exact duplicate findings are ignored.
    deduped_findings: List[Dict[str, Any]] = []
    seen_findings: Set[Tuple[str, str, str, str]] = set()
    for f in findings or []:
        if not isinstance(f, dict):
            continue
        key = (
            str(f.get("title") or "").lower(),
            str(f.get("payload") or ""),
            str(f.get("category") or "").lower(),
            str(f.get("evidence") or "")[:240],
        )
        if key in seen_findings:
            continue
        seen_findings.add(key)
        deduped_findings.append(f)
    finding_classes = classes_from_text(
        " ".join(f"{f.get('title', '')} {f.get('category', '')} {f.get('evidence', '')}" for f in deduped_findings)
    )
    all_classes = payload_classes | finding_classes
    results: Dict[str, Any] = {}
    for framework, ids, profiles in (
        ("owasp", sel.get("owasp") or [], OWASP_BY_ID),
        ("apisec", sel.get("apisec") or [], API_BY_ID),
    ):
        for cid in ids:
            prof = profiles[cid]
            matched_classes = sorted(set(prof.get("classes", [])) & all_classes)
            det_checks = []
            for chk in prof.get("checks", []):
                if chk == "authz":
                    if check_flags.get("authz_ran"):
                        det_checks.append("multi-identity authorization differential + fixed-URL check")
                elif chk == "passive":
                    if check_flags.get("passive_ran"):
                        det_checks.append("passive headers/cookie/CORS checks")
                elif chk == "canary":
                    if check_flags.get("canary_ran"):
                        det_checks.append("deterministic response canaries")
                elif chk == "auth":
                    if check_flags.get("auth_configured"):
                        det_checks.append("automatic login/session verification")
                elif chk == "anonymous":
                    if check_flags.get("anonymous_compared"):
                        det_checks.append("anonymous vs authenticated comparison")
                elif chk == "sensitive":
                    if check_flags.get("sensitive_check_ran"):
                        det_checks.append("sensitive field exposure check")
                elif chk == "inventory":
                    if check_flags.get("inventory_probe_ran"):
                        det_checks.append("same-origin API docs/inventory probe")
            # Findings associated with this category by refs or class match
            fcount = 0
            for f in deduped_findings:
                refs = " ".join(f.get("owasp_refs") or [])
                if cid in refs or cid in (f.get("category") or "").upper():
                    fcount += 1
                    continue
                fam_classes = classes_from_text(f"{f.get('title', '')} {f.get('category', '')}")
                if set(prof.get("classes", [])) & fam_classes:
                    fcount += 1
            status = "covered" if (matched_classes or det_checks or fcount) else "not-tested"
            if status == "covered" and prof.get("best_effort") and not det_checks:
                status = "partial (best-effort AI-guided)"
            results[cid] = {
                "framework": "OWASP Top 10 2025" if framework == "owasp" else "OWASP API Security Top 10 2023",
                "id": cid,
                "name": prof["name"],
                "status": status,
                "matched_classes": matched_classes,
                "deterministic_checks": det_checks,
                "finding_count": fcount,
                "best_effort": bool(prof.get("best_effort")),
                "policy_note": prof.get("policy_note", ""),
            }
    return {
        "modes": sel.get("modes") or [],
        "selected": {"owasp": sel.get("owasp") or [], "apisec": sel.get("apisec") or []},
        "banner": sel.get("banner") or "",
        "categories": results,
        "deduped_findings_count": len(deduped_findings),
        "payload_classes": sorted(payload_classes),
        "check_flags": check_flags,
    }
