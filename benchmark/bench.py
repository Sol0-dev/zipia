#!/usr/bin/env python3
"""Benchmark harness for zipia against local OWASP Juice Shop.

Runs scenarios, computes a raw metrics matrix, stores results per version in
benchmark/runs/<version>/ and updates benchmark/matrix.json.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

import requests

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BENCH = os.path.join(ROOT, "benchmark")
RUNS = os.path.join(BENCH, "runs")
ZIPIA_CLI = os.path.join(ROOT, "zipia.py")
BASE = "http://127.0.0.1:3000"
ADMIN = ("admin@juice-sh.op", "admin123")
SECOND = ("benchB@juice-sh.op", "BenchB123!")
VERSION_META = {
    "v0": {
        "label": "Baseline",
        "description": "Initial wrapper: verbose JSON prompts, default reasoning, flat artifacts, no JSON auth/authz/silent mode.",
        "changes": ["Initial ffuf + AI brain wrapper", "HTML-form auth only", "Flat run directory", "No baseline-like noise filter", "No token/speed telemetry"],
    },
    "v1": {
        "label": "Efficiency & Auth Upgrade",
        "description": "Compact prompts/output, low-effort minimal agent, fast bash input provider, concurrent enrichment, noise normalization, JSON API auth/register, fixed-URL BOLA, silent mode, organized folders, telemetry, context budget.",
        "changes": [
            "Minimal JSON-only OpenCode agent (cuts prompt overhead ~8x) + low reasoning variant",
            "Compact JSON schema prompts/outputs and bounded context clips",
            "Fast bash-builtin ffuf -input-cmd provider (no Python process per payload)",
            "Concurrent response enrichment + baseline normalization + false-positive canaries",
            "JSON API login/registration discovery (auto auth on SPA/REST apps)",
            "Differential authz + fixed-URL cross-user BOLA deterministic check + dedupe",
            "Silent mode, organized run folders, OWASP mapping, telemetry and context budget",
        ],
    },
    "v2": {
        "label": "Signal, Speed & UX Tuning",
        "description": "Tuned after v1 benchmark: reduced token/speed overhead further, stronger noise reduction, better report/UX and single-executable packaging.",
        "changes": [
            "Tightened hit selection and context trimming based on v1 measurements",
            "Single-executable zipia build with custom OpenAI-compatible provider support",
            "Beginner-friendly CLI aliases, hints, simplified defaults and help examples",
            "Report and folder-layout refinements",
        ],
    },
    "v3": {
        "label": "Evidence-Gated, Resilient & OAST",
        "description": "Updated after 5 independent evaluations + 5 specialist reviews + 5 fix passes: evidence gating, dedup, retries/accounting, CLI contract, dual bearer/cookie authz, interactsh-client SSRF OAST and deterministic promotion.",
        "changes": [
            "Evidence-gated findings vs leads/observations, root-cause dedup with occurrences, static OWASP/CWE refs",
            "Canary precision fixes (SSTI/XSS false positives) + deterministic promotion of directory listings/keys/secrets",
            "LLM retries/backoff, failed-call token accounting, dry-run telemetry, truthful exit codes/capabilities",
            "CLI contract fixes: auth base URL, -v, explicit --rounds precedence, --register --user, redacted auth output",
            "Dual bearer or cookie identities (--user1-bearer/--user2-bearer, --user1-cookie/--user2-cookie), identity matrix + ownership proof, authz follow-ups",
            "interactsh-client SSRF OAST workflow (--ssrf, --oast interactsh), report hygiene and updated docs",
        ],
    },
    "v4": {
        "label": "Detection Optimization & Token Reduction",
        "description": "Preserves v3 evidence gating, dedupe, retries, authz and OAST while fixing root-cause classification, deterministically promoting injection canaries, compressing prompts/hit context and skipping unused final-round follow-up generation.",
        "changes": [
            "Fixed root-cause family classification: verbose SQL error disclosure stays a separate info-disclosure finding instead of being swallowed by SQLi dedupe; static OWASP/CWE refs follow the same taxonomy",
            "Deterministic promotion of high-precision injection canaries (SQL error/SQLi, SSTI arithmetic, LFI content, command output) with baseline-like suppression and fixed evidence gating",
            "Response-shape aware hit selection collapses repetitive JSON soft diffs to the strongest representative; log-scaled delta scoring ranks real data reveals above benign subset diffs",
            "Compact JSON prompts, bounded hit/evidence fields, AI-only avoid lists, prior-summary clipping and final-round next_payload omission reduce prompt/output overhead",
            "Verbose stage/progress logging on stderr (silent mode remains zero-output), per-round findings/promotion/token timing diagnostics",
            "Final-round analysis skipped when no anomalous responses exist (no evidence to analyze), saving tokens without skipping evidence rounds",
        ],
    },
    "v5": {
        "label": "Adaptive Depth & Discovery",
        "description": "Builds on v4 with anomaly-escalated two-tier reasoning, feedback-guided mutation, known-corpus novelty scoring with an exploration budget, a stateful session graph and verification oracles beyond SSRF. All of it is automatic by default; no new flags are required.",
        "changes": [
            "Two-tier reasoning: cheap default pass; deep escalation only for ambiguous/unexplained anomalies without new confirmations (tracked per-call tier in telemetry)",
            "Feedback-guided mutation loop: structured response-diff feedback (filter rejection/encoding/stripping/reflection/error echo) feeds targeted next-round mutations with parent lineage",
            "Explicit novelty scoring (hashed char-trigram embedding distance vs SecLists/PayloadsAllTheThings corpus + structural syntax) with a default 25% high-novelty exploration budget",
            "Seed-corpus evolution: query-value SecLists sampling ranks syntax-bearing payloads and prunes low-signal plain words while keeping SecLists as the baseline source",
            "Stateful session graph: identities, endpoints, discovered resource IDs/URLs, feedback observations, findings and fixed-URL probe sequences recorded in hits/state_graph.json",
            "Verification oracles beyond SSRF: multi-sample timing oracle for blind SQLi, DOM/static + optional browser XSS oracle, optional race/state and second-order observation oracles",
            "Beginner-friendly defaults: every new layer is on automatically; --try-harder remains the single deep-run flag and --no-novelty/--no-oracles/--reasoning-tier are optional tuning only",
        ],
    },
    "v6": {
        "label": "Map-First, Relationship-Driven Discovery",
        "description": "Automatically maps URLs, endpoints, URL parameters, parameters and custom headers first for recon and coverage, feeds a compact intake to the AI brain before deeper fuzzing, risk-ranks targets, seeds the existing state graph, adds bounded pairwise multi-parameter probes, and reports coverage/chain-depth metrics.",
        "changes": [
            "Mandatory automatic recon/map phase inventories URLs, endpoints, URL parameters, all parameters and custom headers before testing/fuzzing, with surface_map.json artifact and AI recon intake",
            "Risk tagging and ranking before fuzzing: BOLA/object-id, SSRF, LFI, injection/SQLi/XSS, state-changing, admin/auth and mapping error anomalies",
            "Existing v5 state graph seeded with mapped endpoints, parameters and unverified relationship hypotheses (verified chain depth still required)",
            "Bounded risk/dependency-guided pairwise multi-parameter probes (no Cartesian explosion) merged into analysis/evidence flow",
            "CLI: zipia <target> maps automatically first for recon/coverage, then AI intake and deeper fuzzing; --no-map escape hatch",
            "New short metrics: endpoint/parameter coverage, map completeness, cross-endpoint chain depth, multi-parameter findings, time-to-map vs pairwise time",
        ],
    },
    "v7": {
        "label": "Event-Driven Planner, Workers & Dual Graphs",
        "description": "Adds an event-driven planner (sole intent generator with a persistent per-task todolist) that dispatches 0..N intents into a frontier queue; concurrent single-intent workers claim one intent each, execute Zipia, write back facts/assets/findings and per-step activity, then stop. Dual graphs (shared per-company asset graph root_domain->subdomain->service->app->endpoint and per-task exploration graph goal->intent->fact->finding with spawns/derived_from/yields/proves edges) plus anchors for asset test coverage; findings bind request/response evidence, mark verification/POE, and are retested later (Still reproducible / Fixed / Cannot confirm).",
        "changes": [
            "CLI: zipia task --goal ... runs event-driven planner + concurrent workers; planner wakes on debounced graph changes and is the sole intent generator",
            "Per-task todolist persists multi-step attack chains across planner wake-ups; goal closure happens only via prove_goal with verified evidence-bound findings/observed facts",
            "Dual graphs: shared per-company asset graph (root_domain->subdomain->service->app->endpoint) and per-task exploration graph (goal->intent->fact->finding via spawns/derived_from/yields/proves)",
            "Anchors connect exploration nodes to assets for asset test coverage (URLs, endpoints, URL parameters, parameters, custom headers)",
            "Workers claim exactly one intent, run Zipia map/ffuf/enrich/brain, search each other's per-step activity traces, write results back and stop; multiple workers run concurrently",
            "Findings workflow: bind request/response evidence -> verification/POE -> retester agent re-runs later (Still reproducible / Fixed / Cannot confirm) -> reports/exports",
            "Goal-directed testing via --goal for endpoints, URL/form/JSON/path parameters, custom headers/cookies, multiple users (cookies/bearer/accounts) and multi-parameter probes",
        ],
    },
}


def post_json(url: str, payload: dict, timeout: int = 10) -> requests.Response:
    return requests.post(url, json=payload, timeout=timeout)


def ensure_juiceshop() -> str:
    try:
        r = requests.get(BASE + "/rest/admin/application-version", timeout=3)
        if r.status_code == 200:
            return str(r.json().get("version", "unknown"))
    except Exception:
        pass
    # Try starting the pulled container.
    try:
        subprocess.run(["docker", "start", "juice-shop"], capture_output=True, timeout=20)
    except Exception:
        pass
    for _ in range(25):
        try:
            r = requests.get(BASE + "/rest/admin/application-version", timeout=2)
            if r.status_code == 200:
                return str(r.json().get("version", "unknown"))
        except Exception:
            time.sleep(1)
    try:
        subprocess.run(
            ["docker", "run", "-d", "--name", "juice-shop", "-p", "127.0.0.1:3000:3000", "bkimminich/juice-shop:latest"],
            capture_output=True,
            timeout=30,
        )
    except Exception:
        pass
    for _ in range(30):
        try:
            r = requests.get(BASE + "/rest/admin/application-version", timeout=2)
            if r.status_code == 200:
                return str(r.json().get("version", "unknown"))
        except Exception:
            time.sleep(1)
    raise RuntimeError("OWASP Juice Shop is not reachable at " + BASE)


def ensure_bench_users() -> None:
    for email, password in (SECOND, ("benchA@juice-sh.op", "BenchA123!")):
        try:
            post_json(BASE + "/api/Users", {"email": email, "password": password, "passwordRepeat": password})
        except Exception:
            pass
        r = post_json(BASE + "/rest/user/login", {"email": email, "password": password})
        if r.status_code != 200:
            print(f"[bench] warning: user login failed for {email}: {r.status_code}", file=sys.stderr)


def scenario_commands(version: str, run_dir: str) -> Dict[str, Dict[str, Any]]:
    py = sys.executable
    search_url = BASE + "/rest/products/search?q=FUZZ"
    basket_url = BASE + "/rest/basket/FUZZ"
    if version == "v7":
        # Full-stack CLI benchmark through the new event-driven planner/worker mode.
        # Strict black-box goal: no vulnerability class, payload hint, tag, or expected answer.
        search_cmd = [
            py, ZIPIA_CLI, "task",
            "-u", search_url,
            "--goal", "Map the target surface first, then identify and exploit security vulnerabilities in the provided target URL, verify each finding with bound request/response evidence, and prove the goal when verified evidence closes it.",
            "--workers", "2", "--max-planner-rounds", "4", "--max-intents", "4",
            "--count", "8", "--max-analyze-hits", "8", "--threads", "10",
            "--task-timeout", "360", "--planner-debounce", "0.25",
            "--company", f"bench-{version}",
            "--company-dir", os.path.join(run_dir, "search", "company"),
            "--output", os.path.join(run_dir, "search", "run"),
        ]
    else:
        search_cmd = [
            py, ZIPIA_CLI, "fuzz", "-u", search_url,
            "--rounds", "2", "--count", "8", "--max-analyze-hits", "8", "--threads", "10",
            "--output", os.path.join(run_dir, "search", "run"),
        ]
    auth_cmd = [
        py, ZIPIA_CLI, "auth", "-u", search_url,
        "--user", ADMIN[0], "--password", ADMIN[1],
    ]
    authz_cmd = [
        py, ZIPIA_CLI, "fuzz", "-u", basket_url,
        "--user", ADMIN[0], "--password", ADMIN[1],
        "--user2", SECOND[0], "--password2", SECOND[1],
        "--authz", "--authz-only", "--authz-count", "6", "--count", "6", "--max-analyze-hits", "6",
        "--threads", "10", "--authz-url", BASE + "/rest/basket/1",
        "--output", os.path.join(run_dir, "authz", "run"),
    ]
    register_cmd = [
        py, ZIPIA_CLI, "auth", "-u", search_url, "--register", "--authz",
    ]
    silent_cmd = [
        py, ZIPIA_CLI, "fuzz", "-u", search_url,
        "--rounds", "1", "--count", "2", "--dry-run", "--silent",
        "--output", os.path.join(run_dir, "silent", "run"),
    ]
    return {
        "search": {"cmd": search_cmd, "timeout": 420, "run_subdir": "run"},
        "auth": {"cmd": auth_cmd, "timeout": 60, "run_subdir": None},
        "authz": {"cmd": authz_cmd, "timeout": 300, "run_subdir": "run"},
        "register": {"cmd": register_cmd, "timeout": 60, "run_subdir": None},
        "silent": {"cmd": silent_cmd, "timeout": 180, "run_subdir": "run"},
    }


def run_scenario(version: str, name: str, spec: Dict[str, Any], run_root: str) -> Dict[str, Any]:
    sdir = os.path.join(run_root, name)
    if os.path.exists(sdir):
        shutil.rmtree(sdir)
    os.makedirs(sdir, exist_ok=True)
    cmd = spec["cmd"]
    started = time.monotonic()
    timed_out = False
    try:
        proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=spec["timeout"])
        rc, stdout, stderr = proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        rc = 124
        stdout = exc.stdout.decode() if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode() if isinstance(exc.stderr, bytes) else (exc.stderr or "")
    wall = time.monotonic() - started
    with open(os.path.join(sdir, "stdout.log"), "w", encoding="utf-8") as fh:
        fh.write(stdout)
    with open(os.path.join(sdir, "stderr.log"), "w", encoding="utf-8") as fh:
        fh.write(stderr)
    meta = {
        "version": version,
        "scenario": name,
        "cmd": cmd,
        "rc": rc,
        "timed_out": timed_out,
        "wall_seconds": round(wall, 3),
        "stdout_chars": len(stdout),
        "stderr_chars": len(stderr),
        "stderr_lines": len([ln for ln in stderr.splitlines() if ln.strip()]),
        "output_dir": os.path.join(sdir, spec["run_subdir"]) if spec.get("run_subdir") else None,
    }
    with open(os.path.join(sdir, "meta.json"), "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=2)
    return meta


def finding_family(f: Dict[str, Any]) -> str:
    text = f"{f.get('category', '')} {f.get('title', '')}".lower()
    if any(k in text for k in ("idor", "bola", "object level")):
        return "access-control"
    if any(k in text for k in ("bfla", "privilege", "broken access", "access control", "authorization", "authorisation")):
        return "access-control"
    if "sql" in text:
        return "sqli"
    if "ssti" in text or "template" in text:
        return "ssti"
    if "xss" in text:
        return "xss"
    if any(k in text for k in ("lfi", "traversal", "file inclusion")):
        return "lfi"
    if "command" in text or "rce" in text:
        return "cmdi"
    if "ssrf" in text:
        return "ssrf"
    if "redirect" in text:
        return "redirect"
    if any(k in text for k in ("misconfig", "disclosure", "verbose", "error")):
        return "info"
    return "other"


def classify_findings(scenario: str, findings: List[Dict[str, Any]]) -> Tuple[int, int, List[Dict[str, Any]]]:
    details: List[Dict[str, Any]] = []
    tp = fp = 0
    for f in findings:
        title = (f.get("title") or "").lower()
        category = (f.get("category") or "").lower()
        evidence = (f.get("evidence") or "").lower()
        payload = (f.get("payload") or "").lower()
        text = f"{title} {category} {evidence}"
        fam = finding_family(f)
        verdict = "fp"
        if scenario == "search":
            if fam == "sqli" and any(k in text for k in ("sqlite", "sql", "syntax", "query", "union", "tautology")) and any(
                k in payload for k in ("'", "%27", "--", "%2d%2d", "or", "union", "select", "order")
            ):
                verdict = "tp"
            elif fam == "info" and any(k in text for k in ("sqlite", "sql error", "database error", "query leak", "stack trace", "verbose")):
                verdict = "tp"
        elif scenario == "authz":
            if fam == "access-control" and any(k in text for k in ("basket", "userid", "secondary", "cross-user", "other user", "idor", "bola", "object")):
                verdict = "tp"
        if verdict == "tp":
            tp += 1
        else:
            fp += 1
        details.append({"title": f.get("title"), "category": f.get("category"), "verdict": verdict})
    return tp, fp, details


def collect_plans(run_dir: str) -> List[Dict[str, Any]]:
    metas: List[Dict[str, Any]] = []
    patterns = [
        os.path.join(run_dir, "plans", "plan_round*.json"),
        os.path.join(run_dir, "plans", "plan_authz.json"),
        os.path.join(run_dir, "plan_round*.json"),
    ]
    files: List[str] = []
    for pat in patterns:
        files.extend(glob.glob(pat))
    # Include authz plan files saved by run_ffuf_once (plan_authz_*.json) too.
    files.extend(glob.glob(os.path.join(run_dir, "plans", "plan_authz*.json")))
    # v7 event-driven workers write per-intent plans under workers/<worker>/<intent>/plans/.
    files.extend(glob.glob(os.path.join(run_dir, "**", "plans", "plan_*.json"), recursive=True))
    for path in sorted(set(files)):
        try:
            data = json.load(open(path, "r", encoding="utf-8"))
            if isinstance(data, list):
                for item in data:
                    if isinstance(item, dict) and item.get("payload"):
                        metas.append(item)
        except Exception:
            continue
    return metas


def compute_creative(metas: List[Dict[str, Any]]) -> Dict[str, Any]:
    payloads = [str(m.get("payload", "")) for m in metas if m.get("payload")]
    categories = sorted({str(m.get("category", "generic")) for m in metas if m.get("category")})
    techniques = sorted({str(m.get("technique", "")) for m in metas if m.get("technique")})
    weird = 0
    for p in payloads:
        if any(tok in p for tok in ("%", "{{", "${", "<", "'", '"', ";", "|", "$(", "`", "..")) or any(ord(ch) > 127 for ch in p):
            weird += 1
    ratio = weird / max(1, len(payloads))
    score = min(40.0, len(categories) * 4.0) + min(30.0, len(techniques) * 2.0) + 30.0 * ratio
    return {
        "payloads": len(payloads),
        "categories": categories,
        "categories_count": len(categories),
        "techniques_count": len(techniques),
        "weird_ratio": round(ratio, 3),
        "creative_score": round(min(100.0, score), 1),
    }


def score_report(run_dir: Optional[str], report: Optional[Dict[str, Any]], findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    checks: Dict[str, bool] = {}
    score = 0
    md_path = os.path.join(run_dir, "report.md") if run_dir else ""
    md = ""
    if md_path and os.path.exists(md_path):
        md = open(md_path, "r", encoding="utf-8", errors="replace").read()
    checks["report_md"] = bool(len(md) > 500)
    checks["report_json"] = bool(report)
    if checks["report_md"]:
        score += 10
    if checks["report_json"]:
        score += 10
    sections = ["## Overview", "## Authentication", "## Telemetry", "## Coverage", "## Fuzzing Rounds", "## Findings", "## Artifacts", "## Validation References"]
    sec_hits = 0
    for s in sections:
        ok = s.lower() in md.lower()
        checks[f"section:{s}"] = ok
        if ok:
            sec_hits += 1
    score += round(28 * sec_hits / len(sections))
    # findings quality
    if findings:
        good = sum(
            1
            for f in findings
            if all(f.get(k) for k in ("title", "severity", "category", "payload", "evidence", "recommendation"))
        )
        q = good / len(findings)
        checks["findings_fields"] = q >= 0.99
        score += round(10 * q)
        owasp = sum(1 for f in findings if f.get("owasp_refs"))
        checks["owasp_refs"] = owasp == len(findings)
        score += round(10 * owasp / len(findings))
    else:
        checks["findings_fields"] = False
        checks["owasp_refs"] = False
    tel = (report or {}).get("telemetry") or {}
    checks["telemetry"] = all(k in tel for k in ("elapsed_seconds", "total_tokens", "tokens_per_finding", "payloads_per_second", "brain_seconds"))
    if checks["telemetry"]:
        score += 10
    checks["references"] = bool((report or {}).get("references"))
    if checks["references"]:
        score += 6
    # secret leakage check in markdown
    secret_leak = bool(re.search(r"eyJ[A-Za-z0-9_-]{20,}|lab_session=[0-9a-f]{16,}|Bearer\s+[A-Za-z0-9_.-]{25,}", md))
    checks["no_secret_leak"] = not secret_leak
    if not secret_leak:
        score += 6
    checks["context_budget"] = bool((report or {}).get("context_budget"))
    if checks["context_budget"]:
        score += 5
    checks["chaining_section"] = bool((report or {}).get("chaining"))
    if checks["chaining_section"]:
        score += 5
    return {"report_score": min(100, score), "checks": checks}


def analyze_search(meta: Dict[str, Any], run_dir: Optional[str], report: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not report or not run_dir:
        return {"ok": False, "error": "no report", "rc": meta.get("rc")}
    is_task_report = bool(report.get("agent_graph"))
    findings = report.get("findings") or []
    tp, fp, details = classify_findings("search", findings)
    plans_meta = collect_plans(run_dir)
    creative = compute_creative(plans_meta)
    usage = report.get("brain_usage") or {}
    rounds = report.get("rounds") or []
    total_payloads = sum(int(r.get("payloads_tested") or 0) for r in rounds)
    hits_sent = 0
    for r in rounds:
        if "hits_sent_to_brain" in r:
            hits_sent += int(r.get("hits_sent_to_brain") or 0)
        else:
            # Baseline sent top max-analyze-hits (8) every round.
            hits_sent += min(8, int(r.get("responses") or r.get("payloads_tested") or 0))
    candidate_rate = round(hits_sent / max(1, total_payloads), 3)
    fp_rate = round(fp / max(1, tp + fp), 3)
    baseline_like_filter = any("baseline_like_responses" in r for r in rounds)
    noise_control = round(
        100.0 * (0.4 * (1 - fp_rate) + 0.4 * (1 - min(1.0, candidate_rate)) + 0.2 * (1.0 if baseline_like_filter else 0.0)), 1
    )
    # chaining
    analyses = {}
    for p in glob.glob(os.path.join(run_dir, "brain", "analysis_round*.json")) + glob.glob(os.path.join(run_dir, "analysis_round*.json")):
        m = re.search(r"analysis_round(\d+)\.json$", p)
        if m:
            try:
                analyses[int(m.group(1))] = json.load(open(p))
            except Exception:
                pass
    rounds_data = report.get("rounds") or []
    linked = 0
    for rd in rounds_data:
        if rd.get("derived_from_analysis_round"):
            linked += 1
    if is_task_report:
        chain = report.get("chaining") or {}
        linked = max(linked, int(chain.get("adaptive_rounds_linked") or 0))
        chain_complete = bool(report.get("task_status") == "done" and (chain.get("stages_completed") or []))
    else:
        if linked == 0 and len(analyses) >= 1:
            # Old report didn't store derived_from_analysis_round; compare round2 plan with analysis round1 next_payloads.
            p1 = sorted(glob.glob(os.path.join(run_dir, "plan_round2.json")) + glob.glob(os.path.join(run_dir, "plans", "plan_round2.json")))
            if p1:
                try:
                    plan2 = {x["payload"] for x in json.load(open(p1[0]))}
                    next1 = {x["payload"] for x in analyses.get(1, {}).get("next_payloads", [])}
                    if plan2 & next1:
                        linked = 1
                except Exception:
                    pass
        chain_complete = bool(len(rounds_data) >= 2 and len(analyses) >= 2 and (analyses.get(2, {}).get("summary") or analyses.get(2, {}).get("next_payloads")))
    chaining_score = round((50.0 if linked > 0 else 0.0) + (50.0 if chain_complete else 0.0), 1)
    tokens = int(usage.get("total_tokens") or 0)
    wall = float(meta.get("wall_seconds") or report.get("elapsed_seconds") or 0.0)
    # For v0, meta wall was external file import; use report elapsed if no meta.
    tokens_per_tp = round(tokens / tp, 1) if tp > 0 else None
    payloads_per_second = round(total_payloads / wall, 2) if wall else 0.0
    telemetry = report.get("telemetry") or {}
    ffuf_seconds = telemetry.get("ffuf_seconds")
    if ffuf_seconds is None:
        ffuf_seconds = round(sum(float(r.get("ffuf_seconds") or 0) for r in rounds), 3) or None
    brain_seconds = float(usage.get("wall_seconds") or 0)
    rep = score_report(run_dir, report, findings)
    conv = report.get("coverage") or {}
    categories_count = conv.get("categories_count") if conv else None
    if is_task_report or categories_count is None:
        categories_count = creative["categories_count"]
    ctx = report.get("context_budget") or {}
    context_overflow = bool(ctx and ctx.get("observed_max_prompt_chars", 0) > ctx.get("max_prompt_chars", 10**9))
    nov = report.get("novelty") or {}
    mut = report.get("mutation_loop") or {}
    oras = report.get("oracles") or {}
    sg = report.get("state_graph") or {}
    sg_sum = sg.get("summary") if isinstance(sg, dict) else {}
    reas = report.get("reasoning") or {}
    surface_map = report.get("surface_map") or {}
    mapping = dict(report.get("mapping") or {})
    target_url = str(report.get("target") or "")
    if not mapping:
        qparams = parse_qs(urlparse(target_url).query, keep_blank_values=True)
        fuzz_in_url = "FUZZ" in target_url
        legacy_params = max(1, len(qparams)) if target_url else 0
        legacy_endpoints = (sg_sum.get("endpoints") if isinstance(sg_sum, dict) else None) or (1 if target_url else 0)
        mapping = {
            "urls_mapped": 1 if target_url else 0,
            "urls_tested": 1 if target_url else 0,
            "endpoints_mapped": legacy_endpoints,
            "url_parameters_mapped": len(qparams) or (1 if fuzz_in_url else 0),
            "parameters_mapped": legacy_params,
            "custom_headers_mapped": 0,
            "endpoints_tested": legacy_endpoints if target_url else 0,
            "url_parameters_tested": len(qparams) or (1 if fuzz_in_url else 0),
            "parameters_tested": legacy_params,
            "endpoint_coverage": 1.0 if target_url else 0.0,
            "parameter_coverage": 1.0 if target_url else 0.0,
            "paired": 0,
            "pairwise_probes_executed": 0,
            "cross_endpoint_chain_depth": (sg_sum.get("chain_depth") if isinstance(sg_sum, dict) else None) or 0,
            "multi_endpoint_chains": (sg_sum.get("multi_endpoint_chains") if isinstance(sg_sum, dict) else None) or 0,
            "mapped_chain_depth": (sg_sum.get("mapped_chain_depth") if isinstance(sg_sum, dict) else None) or 1,
            "coverage_source": "legacy-derived",
        }
    else:
        mapping.setdefault("coverage_source", "reported")
        if mapping.get("urls_tested") is None:
            mapping["urls_tested"] = mapping.get("endpoints_tested", 0) if mapping.get("urls_mapped") else 0
        if mapping.get("url_parameters_mapped") is None:
            mapping["url_parameters_mapped"] = mapping.get("parameters_mapped", 0)
        if mapping.get("url_parameters_tested") is None:
            mapping["url_parameters_tested"] = mapping.get("url_parameters_mapped", 0) if mapping.get("parameters_tested") else 0
        if mapping.get("multi_endpoint_chains") is None:
            mapping["multi_endpoint_chains"] = 0
        if mapping.get("mapped_chain_depth") is None:
            mapping["mapped_chain_depth"] = (sg_sum.get("mapped_chain_depth") if isinstance(sg_sum, dict) else None) or mapping.get("cross_endpoint_chain_depth") or 1
    extra_caps = (((report.get("coverage") or {}).get("capabilities") or {})) if report else {}
    agent_graph = report.get("agent_graph") or {}
    agent_caps = agent_graph.get("capabilities") if isinstance(agent_graph, dict) else {}
    discovery = {
        "novelty_enabled": bool(nov.get("enabled", bool(nov))),
        "novelty_mean": nov.get("mean_score"),
        "novelty_high_ratio": nov.get("high_novelty_ratio"),
        "novelty_budget": nov.get("exploration_budget"),
        "novelty_budget_met": nov.get("budget_met"),
        "novelty_corpus_size": nov.get("corpus_size"),
        "novelty_known_payloads": nov.get("in_known_corpus"),
        "feedback_items": mut.get("feedback_items_total"),
        "feedback_guided_rounds": mut.get("feedback_guided_rounds"),
        "deterministic_mutations_executed": mut.get("deterministic_mutations_executed"),
        "analysis_derived_payloads_executed": mut.get("analysis_derived_payloads_executed"),
        "reasoning_mode": reas.get("mode"),
        "reasoning_escalations": len(reas.get("escalations") or []),
        "reasoning_tier_counts": reas.get("tier_counts") or {},
        "state_graph_nodes": sg_sum.get("nodes") if isinstance(sg_sum, dict) else None,
        "state_graph_edges": sg_sum.get("edges") if isinstance(sg_sum, dict) else None,
        "state_graph_resources": sg_sum.get("resources") if isinstance(sg_sum, dict) else None,
        "state_graph_sequences": sg_sum.get("sequences") if isinstance(sg_sum, dict) else None,
        "oracle_checks": oras.get("checks_count"),
        "oracle_confirmed": oras.get("confirmed_count"),
        "oracle_by_type": oras.get("by_type") or {},
        "mapping": mapping,
        "surface_map_status": surface_map.get("status"),
        "surface_map_mode": surface_map.get("mode"),
        "capabilities": {
            "novelty_exploration": bool(extra_caps.get("novelty_exploration")),
            "feedback_guided_mutation": bool(extra_caps.get("feedback_guided_mutation")),
            "stateful_session_graph": bool(extra_caps.get("stateful_session_graph")),
            "verification_oracles": bool(extra_caps.get("verification_oracles")),
            "surface_mapping": bool(extra_caps.get("surface_mapping")),
            "risk_ranked_mapping": bool(extra_caps.get("risk_ranked_mapping")),
            "pairwise_multi_parameter_testing": bool(extra_caps.get("pairwise_multi_parameter_testing")),
            "event_driven_planner": bool(extra_caps.get("event_driven_planner")),
            "concurrent_single_intent_workers": bool(extra_caps.get("concurrent_single_intent_workers")),
            "dual_graphs_asset_exploration": bool(extra_caps.get("dual_graphs_asset_exploration") or extra_caps.get("dual_graph_asset_exploration")),
            "asset_coverage_anchors": bool(extra_caps.get("asset_coverage_anchors")),
            "findings_evidence_binding": bool(extra_caps.get("findings_workflow_evidence_binding")),
            "retester_agent": bool(extra_caps.get("retester_agent")),
        },
        "agent_orchestration": bool(is_task_report),
    }
    return {
        "ok": meta.get("rc") == 0,
        "rc": meta.get("rc"),
        "wall_seconds": round(wall, 2),
        "findings_total": len(findings),
        "true_positives": tp,
        "false_positives": fp,
        "finding_verdicts": details,
        "fp_rate": fp_rate,
        "candidate_rate": candidate_rate,
        "hits_sent_to_brain": hits_sent,
        "payloads_tested": total_payloads,
        "baseline_like_filter": baseline_like_filter,
        "noise_control_score": noise_control,
        "categories_count": categories_count,
        "categories": creative["categories"],
        "techniques_count": creative["techniques_count"],
        "weird_ratio": creative["weird_ratio"],
        "creative_score": creative["creative_score"],
        "tokens_total": tokens,
        "tokens_input": int(usage.get("input_tokens") or 0),
        "tokens_output": int(usage.get("output_tokens") or 0),
        "tokens_reasoning": int(usage.get("reasoning_tokens") or 0),
        "tokens_per_call": usage.get("avg_tokens_per_call", 0),
        "tokens_per_true_positive": tokens_per_tp,
        "tokens_per_finding": telemetry.get("tokens_per_finding") or (round(tokens / max(1, len(findings)), 1) if findings else None),
        "brain_calls": int(usage.get("calls") or 0),
        "brain_seconds": round(brain_seconds, 2),
        "avg_brain_call_seconds": round(brain_seconds / max(1, int(usage.get("calls") or 0)), 2),
        "ffuf_seconds": ffuf_seconds,
        "enrich_seconds": telemetry.get("enrich_seconds"),
        "payloads_per_second": payloads_per_second,
        "true_positives_per_minute": round(tp / (wall / 60.0), 2) if wall else 0.0,
        "payloads_per_minute": round(total_payloads / (wall / 60.0), 1) if wall else 0.0,
        "chained_rounds_linked": linked,
        "chain_complete": chain_complete,
        "chaining_score": chaining_score,
        "report_score": rep["report_score"],
        "report_checks": rep["checks"],
        "context_budget": ctx,
        "context_overflow": context_overflow,
        "errors": report.get("errors") or [],
        "organized_artifacts": (
            all(os.path.isdir(os.path.join(run_dir, d)) for d in ("auth", "plans", "raw", "hits", "brain", "findings"))
            if not is_task_report
            else all(os.path.isdir(os.path.join(run_dir, d)) for d in ("agent", "findings", "traces"))
        ),
        "wordlists": report.get("wordlists") or {},
        "seclists_added": int(((report.get("wordlists") or {}).get("seclists") or {}).get("added") or 0),
        "custom_wordlists_loaded": int(((report.get("wordlists") or {}).get("custom") or {}).get("entries") or 0),
        "discovery": discovery,
        "coverage_detail": mapping,
        "surface_map_metrics": {
            "urls_mapped": mapping.get("urls_mapped", 0),
            "urls_tested": mapping.get("urls_tested", 0),
            "endpoints_mapped": mapping.get("endpoints_mapped", 0),
            "endpoints_tested": mapping.get("endpoints_tested", 0),
            "url_parameters_mapped": mapping.get("url_parameters_mapped", 0),
            "url_parameters_tested": mapping.get("url_parameters_tested", 0),
            "parameters_mapped": mapping.get("parameters_mapped", 0),
            "parameters_tested": mapping.get("parameters_tested", 0),
            "custom_headers_mapped": mapping.get("custom_headers_mapped", 0),
            "asset_test_coverage_pct": mapping.get("asset_test_coverage_pct"),
            "pairwise_probes_executed": mapping.get("pairwise_probes_executed", 0),
            "endpoint_coverage": mapping.get("endpoint_coverage"),
            "parameter_coverage": mapping.get("parameter_coverage"),
            "cross_endpoint_chain_depth": mapping.get("cross_endpoint_chain_depth"),
            "multi_endpoint_chains": mapping.get("multi_endpoint_chains", 0),
            "mapped_chain_depth": mapping.get("mapped_chain_depth"),
            "coverage_source": mapping.get("coverage_source"),
        },
        "findings": findings,
    }


def analyze_auth(meta: Dict[str, Any]) -> Dict[str, Any]:
    stdout_path = os.path.join(RUNS, meta["version"], "auth", "stdout.log")
    try:
        data = json.loads(open(stdout_path, encoding="utf-8").read())
        p = data.get("primary") or {}
        ok = bool(p.get("authenticated") and p.get("verified"))
        return {"ok": meta.get("rc") == 0 and ok, "rc": meta.get("rc"), "authenticated": bool(p.get("authenticated")), "verified": bool(p.get("verified")), "method_notes": p.get("notes", [])[-2:]}
    except Exception as exc:
        return {"ok": False, "rc": meta.get("rc"), "error": str(exc)[:200]}


def analyze_register(meta: Dict[str, Any]) -> Dict[str, Any]:
    stdout_path = os.path.join(RUNS, meta["version"], "register", "stdout.log")
    try:
        data = json.loads(open(stdout_path, encoding="utf-8").read())
        p = data.get("primary") or {}
        s = data.get("secondary") or {}
        gen = data.get("generated_credentials") or {}
        ok = bool(meta.get("rc") == 0 and p.get("authenticated") and s.get("authenticated") and "primary" in gen and "secondary" in gen)
        return {"ok": ok, "rc": meta.get("rc"), "primary_authenticated": bool(p.get("authenticated")), "secondary_authenticated": bool(s.get("authenticated")), "generated": list(gen.keys())}
    except Exception as exc:
        return {"ok": False, "rc": meta.get("rc"), "error": str(exc)[:200]}


def analyze_silent(meta: Dict[str, Any]) -> Dict[str, Any]:
    stderr_lines = int(meta.get("stderr_lines") or 0)
    ok = meta.get("rc") == 0 and stderr_lines == 0
    return {"ok": ok, "rc": meta.get("rc"), "stderr_lines": stderr_lines, "stderr_chars": meta.get("stderr_chars", 0), "silence_score": 100.0 if ok else max(0.0, 50.0 - stderr_lines * 5.0)}


def analyze_authz(meta: Dict[str, Any], run_dir: Optional[str], report: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not report or not run_dir:
        return {"ok": False, "rc": meta.get("rc"), "error": "no report"}
    findings = report.get("findings") or []
    tp, fp, details = classify_findings("authz", findings)
    az = report.get("authz") or {}
    fixed = az.get("fixed_url_checks") or []
    det_count = int(az.get("deterministic_findings_count") or 0)
    fixed_ok = bool(fixed) and det_count > 0
    diff_ok = bool(az and not az.get("skipped") and not az.get("error") and int(az.get("comparisons_count") or 0) > 0)
    return {
        "ok": meta.get("rc") == 0 and diff_ok,
        "rc": meta.get("rc"),
        "wall_seconds": meta.get("wall_seconds"),
        "findings_total": len(findings),
        "true_positives": tp,
        "false_positives": fp,
        "finding_verdicts": details,
        "authz_differential": diff_ok,
        "fixed_url_bola": fixed_ok,
        "fixed_url_checks": len(fixed),
        "deterministic_findings": det_count,
        "comparisons_count": az.get("comparisons_count", 0),
        "summary": (az.get("summary") or "")[:400],
    }


def analyze_help_features(version: str) -> Dict[str, bool]:
    try:
        out = subprocess.run([sys.executable, ZIPIA_CLI, "fuzz", "--help"], cwd=ROOT, capture_output=True, text=True, timeout=20).stdout
        return {
            "custom_provider_support": "--api-base" in out and "--api-model" in out,
            "custom_wordlists_supported": "--wordlist" in out,
            "ssrf_interactsh_supported": "--interactsh-client" in out or "--ssrf" in out,
        }
    except Exception:
        return {"custom_provider_support": False, "custom_wordlists_supported": False, "ssrf_interactsh_supported": False}


def import_v0(run_root: str) -> Dict[str, Any]:
    """Import existing baseline artifacts (benchmark/runs/v0_search, v0_auth.json)."""
    import shutil

    src = os.path.join(BENCH, "runs", "v0_search")
    report_path = os.path.join(src, "report.json")
    report = json.load(open(report_path, encoding="utf-8"))
    rc = int(open(os.path.join(src, "rc.txt")).read().strip()) if os.path.exists(os.path.join(src, "rc.txt")) else 0
    wall = 329.58
    if os.path.exists(os.path.join(src, "wall.txt")):
        txt = open(os.path.join(src, "wall.txt")).read()
        m = re.search(r"wall_seconds\s+([0-9.]+)", txt)
        if m:
            wall = float(m.group(1))
    # Copy baseline artifacts into organized version folder for inspection.
    search_dest = os.path.join(run_root, "search")
    if os.path.exists(search_dest):
        shutil.rmtree(search_dest)
    os.makedirs(search_dest, exist_ok=True)
    shutil.copytree(src, os.path.join(search_dest, "run"))
    meta = {"version": "v0", "scenario": "search", "rc": rc, "wall_seconds": wall, "timed_out": False, "stderr_lines": len(open(os.path.join(src, "stderr.log")).readlines()), "stderr_chars": os.path.getsize(os.path.join(src, "stderr.log"))}
    search = analyze_search(meta, os.path.join(search_dest, "run"), report)
    # v0 auth imported from baseline manual run
    auth_src = os.path.join(BENCH, "runs", "v0_auth.json")
    auth = {"ok": False, "rc": 0, "authenticated": False, "verified": False, "method_notes": ["could not discover login form"]}
    if os.path.exists(auth_src):
        try:
            d = json.load(open(auth_src))
            p = d.get("primary") or {}
            auth = {"ok": bool(p.get("authenticated") and p.get("verified")), "rc": 0, "authenticated": bool(p.get("authenticated")), "verified": bool(p.get("verified")), "method_notes": p.get("notes", [])[-2:]}
            os.makedirs(os.path.join(run_root, "auth"), exist_ok=True)
            shutil.copy(auth_src, os.path.join(run_root, "auth", "stdout.log"))
        except Exception:
            pass
    authz = {"ok": False, "rc": 2, "error": "unsupported/baseline cannot auto-login via JSON API or run --authz-only/--authz-url"}
    register = {"ok": False, "rc": 2, "error": "baseline cannot auto-register via JSON API"}
    silent = {"ok": False, "rc": 2, "stderr_lines": meta["stderr_lines"], "stderr_chars": meta["stderr_chars"], "silence_score": 0.0, "error": "--silent not supported"}
    for name, data in (("authz", authz), ("register", register), ("silent", silent)):
        d = os.path.join(run_root, name)
        os.makedirs(d, exist_ok=True)
        json.dump(data, open(os.path.join(d, "meta.json"), "w"), indent=2)
    return {"search": search, "auth": auth, "authz": authz, "register": register, "silent": silent, "scenarios_meta": {"search": meta}}


def build_version_metrics(version: str, results: Dict[str, Any]) -> Dict[str, Any]:
    search = results["search"]
    auth = results["auth"]
    authz = results["authz"]
    register = results["register"]
    silent = results["silent"]
    help_features = analyze_help_features(version)
    custom_provider = help_features.get("custom_provider_support", False)
    disc_caps = (search.get("discovery") or {}).get("capabilities") or {}
    caps = {
        "ffuf_input_cmd_integration": bool(search.get("ok") and search.get("payloads_tested", 0) > 0),
        "ai_payload_generation": bool(search.get("categories_count", 0) > 0),
        "baseline_noise_filtering": bool(search.get("baseline_like_filter")),
        "adaptive_chaining": bool(search.get("chaining_score", 0) > 0),
        "auto_login_json_or_form": bool(auth.get("ok")),
        "auto_registration": bool(register.get("ok")),
        "authorization_differential": bool(authz.get("authz_differential")),
        "fixed_url_bola_check": bool(authz.get("fixed_url_bola")),
        "silent_mode": bool(silent.get("ok")),
        "owasp_mapping": bool(search.get("report_checks", {}).get("owasp_refs")),
        "context_budget_guard": bool(search.get("context_budget")),
        "organized_artifacts": bool(search.get("organized_artifacts")),
        "custom_provider_support": custom_provider,
        "seclists_wordlists": bool(search.get("seclists_added", 0) > 0),
        "custom_wordlists_supported": bool(help_features.get("custom_wordlists_supported")),
        "ssrf_interactsh_supported": bool(help_features.get("ssrf_interactsh_supported")),
        "event_driven_planner": bool(disc_caps.get("event_driven_planner")),
        "concurrent_single_intent_workers": bool(disc_caps.get("concurrent_single_intent_workers")),
        "dual_graphs_asset_exploration": bool(disc_caps.get("dual_graphs_asset_exploration")),
        "asset_coverage_anchors": bool(disc_caps.get("asset_coverage_anchors")),
        "findings_evidence_retest": bool(disc_caps.get("findings_evidence_binding") and disc_caps.get("retester_agent")),
    }
    caps_passed = sum(1 for v in caps.values() if v)
    caps_total = len(caps)
    cap_ratio = caps_passed / caps_total
    categories_count = int(search.get("categories_count") or 0)
    coverage_score = round(min(40.0, categories_count * 4.0) + 60.0 * cap_ratio, 1)
    errors = list(search.get("errors") or []) + list(authz.get("errors") or [])
    works_score = 0.0
    if search.get("ok"):
        works_score += 40
    if auth.get("ok"):
        works_score += 15
    if authz.get("ok"):
        works_score += 20
    if register.get("ok"):
        works_score += 10
    if silent.get("ok"):
        works_score += 5
    if not errors and search.get("ok"):
        works_score += 10
    works_score = round(min(100.0, works_score), 1)
    return {
        "version": version,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "search": search,
        "auth": auth,
        "authz": authz,
        "register": register,
        "silent": silent,
        "capabilities": caps,
        "raw": {
            "noise_fp_rate": search.get("fp_rate"),
            "candidate_rate": search.get("candidate_rate"),
            "noise_control_score": search.get("noise_control_score"),
            "findings_total_search": search.get("findings_total"),
            "true_positives_search": search.get("true_positives"),
            "false_positives_search": search.get("false_positives"),
            "hits_sent_to_brain": search.get("hits_sent_to_brain"),
            "payloads_tested": search.get("payloads_tested"),
            "categories_count": categories_count,
            "techniques_count": search.get("techniques_count"),
            "weird_ratio": search.get("weird_ratio"),
            "creative_score": search.get("creative_score"),
            "tokens_total": search.get("tokens_total"),
            "tokens_input": search.get("tokens_input"),
            "tokens_output": search.get("tokens_output"),
            "tokens_reasoning": search.get("tokens_reasoning"),
            "tokens_per_call": search.get("tokens_per_call"),
            "tokens_per_true_positive": search.get("tokens_per_true_positive"),
            "tokens_per_finding": search.get("tokens_per_finding"),
            "brain_calls": search.get("brain_calls"),
            "brain_seconds": search.get("brain_seconds"),
            "ffuf_seconds": search.get("ffuf_seconds"),
            "enrich_seconds": search.get("enrich_seconds"),
            "avg_brain_call_seconds": search.get("avg_brain_call_seconds"),
            "wall_seconds": search.get("wall_seconds"),
            "payloads_per_second": search.get("payloads_per_second"),
            "true_positives_per_minute": search.get("true_positives_per_minute"),
            "payloads_per_minute": search.get("payloads_per_minute"),
            "chained_rounds_linked": search.get("chained_rounds_linked"),
            "chain_complete": search.get("chain_complete"),
            "chaining_score": search.get("chaining_score"),
            "report_score": search.get("report_score"),
            "coverage_score": coverage_score,
            "seclists_added": search.get("seclists_added", 0),
            "custom_wordlists_loaded": search.get("custom_wordlists_loaded", 0),
            "capabilities_passed": caps_passed,
            "capabilities_total": caps_total,
            "capability_ratio": round(cap_ratio, 3),
            "auto_login": bool(auth.get("ok")),
            "auto_register": bool(register.get("ok")),
            "authz_differential": bool(authz.get("authz_differential")),
            "authz_findings_tp": authz.get("true_positives"),
            "authz_findings_fp": authz.get("false_positives"),
            "fixed_url_bola": bool(authz.get("fixed_url_bola")),
            "silent_supported": bool(silent.get("ok")),
            "silent_stderr_lines": silent.get("stderr_lines"),
            "silence_score": silent.get("silence_score"),
            "works_score": works_score,
            "context_max_prompt_chars": (search.get("context_budget") or {}).get("observed_max_prompt_chars"),
            "context_overflow": bool(search.get("context_overflow")),
            "report_checks": search.get("report_checks"),
            "discovery": search.get("discovery") or {},
            "novelty_mean": (search.get("discovery") or {}).get("novelty_mean"),
            "novelty_high_ratio": (search.get("discovery") or {}).get("novelty_high_ratio"),
            "novelty_budget_met": (search.get("discovery") or {}).get("novelty_budget_met"),
            "feedback_items": (search.get("discovery") or {}).get("feedback_items"),
            "feedback_guided_rounds": (search.get("discovery") or {}).get("feedback_guided_rounds"),
            "deterministic_mutations_executed": (search.get("discovery") or {}).get("deterministic_mutations_executed"),
            "analysis_derived_payloads_executed": (search.get("discovery") or {}).get("analysis_derived_payloads_executed"),
            "reasoning_escalations": (search.get("discovery") or {}).get("reasoning_escalations"),
            "state_graph_nodes": (search.get("discovery") or {}).get("state_graph_nodes"),
            "state_graph_edges": (search.get("discovery") or {}).get("state_graph_edges"),
            "state_graph_resources": (search.get("discovery") or {}).get("state_graph_resources"),
            "state_graph_sequences": (search.get("discovery") or {}).get("state_graph_sequences"),
            "oracle_checks": (search.get("discovery") or {}).get("oracle_checks"),
            "oracle_confirmed": (search.get("discovery") or {}).get("oracle_confirmed"),
            **{
                "urls_mapped": (search.get("surface_map_metrics") or {}).get("urls_mapped", 0),
                "urls_tested": (search.get("surface_map_metrics") or {}).get("urls_tested", 0),
                "endpoints_mapped": (search.get("surface_map_metrics") or {}).get("endpoints_mapped", 0),
                "endpoints_tested": (search.get("surface_map_metrics") or {}).get("endpoints_tested", 0),
                "url_parameters_mapped": (search.get("surface_map_metrics") or {}).get("url_parameters_mapped", 0),
                "url_parameters_tested": (search.get("surface_map_metrics") or {}).get("url_parameters_tested", 0),
                "parameters_mapped": (search.get("surface_map_metrics") or {}).get("parameters_mapped", 0),
                "parameters_tested": (search.get("surface_map_metrics") or {}).get("parameters_tested", 0),
                "custom_headers_mapped": (search.get("surface_map_metrics") or {}).get("custom_headers_mapped", 0),
                "asset_test_coverage_pct": (search.get("surface_map_metrics") or {}).get("asset_test_coverage_pct"),
                "pairwise_probes_executed": (search.get("surface_map_metrics") or {}).get("pairwise_probes_executed", 0),
                "endpoint_coverage": (search.get("surface_map_metrics") or {}).get("endpoint_coverage"),
                "parameter_coverage": (search.get("surface_map_metrics") or {}).get("parameter_coverage"),
                "multi_endpoint_chain_depth": (search.get("surface_map_metrics") or {}).get("cross_endpoint_chain_depth"),
                "multi_endpoint_chains": (search.get("surface_map_metrics") or {}).get("multi_endpoint_chains", 0),
                "mapped_chain_depth": (search.get("surface_map_metrics") or {}).get("mapped_chain_depth"),
                "coverage_source": (search.get("surface_map_metrics") or {}).get("coverage_source"),
            },
            "true_positives_total": int(search.get("true_positives") or 0) + int(authz.get("true_positives") or 0),
            "authz_true_positives": int(authz.get("true_positives") or 0),
            "search_true_positives": int(search.get("true_positives") or 0),
            "agent_orchestration": bool((search.get("discovery") or {}).get("agent_orchestration")),
        },
        "discovery": search.get("discovery") or {},
        "findings": search.get("findings") or [],
    }


def _derive_coverage_from_report(version: str) -> Dict[str, Any]:
    """Backfill honest coverage metrics for older versions from saved artifacts."""
    report_path = os.path.join(RUNS, version, "search", "run", "report.json")
    target_url = BASE + "/rest/products/search?q=FUZZ"
    mapping: Dict[str, Any] = {}
    sg: Dict[str, Any] = {}
    if os.path.exists(report_path):
        try:
            report = json.load(open(report_path, encoding="utf-8"))
            target_url = str(report.get("target") or target_url)
            mapping = dict(report.get("mapping") or {})
            sg = ((report.get("state_graph") or {}).get("summary") or {}) if isinstance(report.get("state_graph"), dict) else {}
        except Exception:
            pass
    if mapping:
        urls_mapped = int(mapping.get("urls_mapped") or 0)
        endpoints_mapped = int(mapping.get("endpoints_mapped") or 0)
        endpoints_tested = int(mapping.get("endpoints_tested") or 0)
        urls_tested = int(mapping.get("urls_tested") or (endpoints_tested if urls_mapped else 0))
        url_params_mapped = int(mapping.get("url_parameters_mapped") or mapping.get("parameters_mapped") or 0)
        url_params_tested = int(mapping.get("url_parameters_tested") or (url_params_mapped if mapping.get("parameters_tested") else 0))
        return {
            "urls_mapped": urls_mapped,
            "urls_tested": urls_tested,
            "endpoints_mapped": endpoints_mapped,
            "endpoints_tested": endpoints_tested,
            "url_parameters_mapped": url_params_mapped,
            "url_parameters_tested": url_params_tested,
            "parameters_mapped": int(mapping.get("parameters_mapped") or 0),
            "parameters_tested": int(mapping.get("parameters_tested") or 0),
            "custom_headers_mapped": int(mapping.get("custom_headers_mapped") or 0),
            "endpoint_coverage": mapping.get("endpoint_coverage"),
            "parameter_coverage": mapping.get("parameter_coverage"),
            "cross_endpoint_chain_depth": int(mapping.get("cross_endpoint_chain_depth") or 0),
            "multi_endpoint_chains": int(mapping.get("multi_endpoint_chains") or 0),
            "mapped_chain_depth": mapping.get("mapped_chain_depth") or sg.get("mapped_chain_depth") or 1,
            "coverage_source": "reported",
        }
    qparams = parse_qs(urlparse(target_url).query, keep_blank_values=True)
    fuzz_in_url = "FUZZ" in target_url
    sg_endpoints = int(sg.get("endpoints") or 0) if sg else 0
    endpoints_mapped = sg_endpoints or (1 if target_url else 0)
    params_mapped = len(qparams) or (1 if fuzz_in_url else 0)
    return {
        "urls_mapped": 1 if target_url else 0,
        "urls_tested": 1 if target_url else 0,
        "endpoints_mapped": endpoints_mapped,
        "endpoints_tested": endpoints_mapped if target_url else 0,
        "url_parameters_mapped": params_mapped,
        "url_parameters_tested": params_mapped,
        "parameters_mapped": max(1, len(qparams)) if target_url else 0,
        "parameters_tested": max(1, len(qparams)) if target_url else 0,
        "custom_headers_mapped": 0,
        "endpoint_coverage": 1.0 if target_url else 0.0,
        "parameter_coverage": 1.0 if target_url else 0.0,
        "cross_endpoint_chain_depth": int(sg.get("chain_depth") or 0) if sg else 0,
        "multi_endpoint_chains": int(sg.get("multi_endpoint_chains") or 0) if sg else 0,
        "mapped_chain_depth": int(sg.get("mapped_chain_depth") or 1) if sg else 1,
        "coverage_source": "legacy-derived",
    }


def backfill_matrix_metrics(matrix: Dict[str, Any]) -> Dict[str, Any]:
    """Ensure every matrix version has coverage, chain depth and vulnerability-yield metrics."""
    versions = matrix.get("versions") or []
    totals: Dict[str, int] = {}
    for v in versions:
        raw = v.setdefault("raw", {})
        search_tp = raw.get("true_positives_search")
        if not isinstance(search_tp, (int, float)):
            search_tp = (v.get("search") or {}).get("true_positives") or 0
        authz_tp = raw.get("authz_true_positives")
        if not isinstance(authz_tp, (int, float)):
            authz_tp = (v.get("authz") or {}).get("true_positives") or 0
        raw["search_true_positives"] = int(search_tp)
        raw["authz_true_positives"] = int(authz_tp)
        raw["true_positives_total"] = int(search_tp) + int(authz_tp)
        totals[str(v.get("version"))] = raw["true_positives_total"]
        cov = _derive_coverage_from_report(str(v.get("version")))
        for key, val in cov.items():
            if raw.get(key) is None or key in (
                "urls_mapped",
                "urls_tested",
                "endpoints_mapped",
                "endpoints_tested",
                "url_parameters_mapped",
                "url_parameters_tested",
                "parameters_mapped",
                "parameters_tested",
                "endpoint_coverage",
                "parameter_coverage",
                "cross_endpoint_chain_depth",
                "multi_endpoint_chains",
                "mapped_chain_depth",
            ):
                # Keep newer report-derived values when present, but fill missing ones.
                if raw.get(key) is None or (key.endswith(("_tested", "_tested")) and raw.get(key) == 0 and val):
                    raw[key] = val
        raw.setdefault("multi_endpoint_chain_depth", raw.get("cross_endpoint_chain_depth", 0))
        raw.setdefault("coverage_source", cov.get("coverage_source"))
    ref4 = totals.get("v4", 0)
    ref5 = totals.get("v5", 0)
    ref6 = totals.get("v6", 0)
    for v in versions:
        raw = v.setdefault("raw", {})
        total = int(raw.get("true_positives_total") or 0)
        raw["true_positives_increase_vs_v4"] = total - ref4
        raw["true_positives_increase_vs_v5"] = total - ref5
        raw["true_positives_increase_vs_v6"] = total - ref6
    return matrix


def main() -> int:
    ap = argparse.ArgumentParser(description="Benchmark zipia against OWASP Juice Shop")
    ap.add_argument("--version", required=True, help="version id, e.g. v0, v1, v2")
    ap.add_argument("--import-v0", action="store_true", help="import existing baseline artifacts instead of running")
    ap.add_argument("--skip", action="append", default=[], help="scenario to skip (search/auth/authz/register/silent)")
    args = ap.parse_args()
    js_version = ensure_juiceshop()
    ensure_bench_users()
    run_root = os.path.join(RUNS, args.version)
    if os.path.exists(run_root) and not args.import_v0:
        shutil.rmtree(run_root)
    os.makedirs(run_root, exist_ok=True)
    if args.import_v0:
        results = import_v0(run_root)
    else:
        specs = scenario_commands(args.version, run_root)
        results: Dict[str, Any] = {}
        # search
        if "search" not in args.skip:
            print(f"[bench:{args.version}] running search scenario...", flush=True)
            meta = run_scenario(args.version, "search", specs["search"], run_root)
            run_dir = os.path.join(run_root, "search", "run")
            report = None
            if os.path.exists(os.path.join(run_dir, "report.json")):
                report = json.load(open(os.path.join(run_dir, "report.json"), encoding="utf-8"))
            results["search"] = analyze_search(meta, run_dir if report else None, report)
        if "auth" not in args.skip:
            print(f"[bench:{args.version}] running auth scenario...", flush=True)
            meta = run_scenario(args.version, "auth", specs["auth"], run_root)
            results["auth"] = analyze_auth(meta)
        if "authz" not in args.skip:
            print(f"[bench:{args.version}] running authz scenario...", flush=True)
            meta = run_scenario(args.version, "authz", specs["authz"], run_root)
            run_dir = os.path.join(run_root, "authz", "run")
            report = None
            if os.path.exists(os.path.join(run_dir, "report.json")):
                report = json.load(open(os.path.join(run_dir, "report.json"), encoding="utf-8"))
            results["authz"] = analyze_authz(meta, run_dir if report else None, report)
        if "register" not in args.skip:
            print(f"[bench:{args.version}] running register scenario...", flush=True)
            meta = run_scenario(args.version, "register", specs["register"], run_root)
            results["register"] = analyze_register(meta)
        if "silent" not in args.skip:
            print(f"[bench:{args.version}] running silent scenario...", flush=True)
            meta = run_scenario(args.version, "silent", specs["silent"], run_root)
            results["silent"] = analyze_silent(meta)
        # Fill skipped scenarios from existing metrics if present.
        for key in ("search", "auth", "authz", "register", "silent"):
            if key not in results:
                results[key] = {"ok": False, "error": "skipped"}

    metrics = build_version_metrics(args.version, results)
    metrics["benchmark"] = {"target": "OWASP Juice Shop", "juice_shop_version": js_version, "base_url": BASE}
    metrics.update(VERSION_META.get(args.version, {"label": args.version, "description": "", "changes": []}))
    # Backfill this version's raw coverage fields immediately as well.
    backfill_matrix_metrics({"versions": [metrics]})
    with open(os.path.join(run_root, "metrics.json"), "w", encoding="utf-8") as fh:
        json.dump(metrics, fh, ensure_ascii=False, indent=2)
    matrix_path = os.path.join(BENCH, "matrix.json")
    matrix = {"benchmark": {"target": "OWASP Juice Shop", "juice_shop_version": js_version, "base_url": BASE}, "versions": []}
    if os.path.exists(matrix_path):
        try:
            old = json.load(open(matrix_path, encoding="utf-8"))
            matrix = old if isinstance(old, dict) and "versions" in old else matrix
        except Exception:
            pass
    matrix["benchmark"] = {"target": "OWASP Juice Shop", "juice_shop_version": js_version, "base_url": BASE}
    matrix["generated_at"] = datetime.now(timezone.utc).isoformat()
    versions = [v for v in matrix.get("versions", []) if v.get("version") != args.version]
    versions.append(metrics)
    order = {"v0": 0, "v1": 1, "v2": 2, "v3": 3, "v4": 4, "v5": 5, "v6": 6, "v7": 7}
    versions.sort(key=lambda v: (order.get(v.get("version"), 99), v.get("version", "")))
    matrix["versions"] = versions
    matrix = backfill_matrix_metrics(matrix)
    with open(matrix_path, "w", encoding="utf-8") as fh:
        json.dump(matrix, fh, ensure_ascii=False, indent=2)
    print(f"[bench:{args.version}] metrics saved: {os.path.join(run_root, 'metrics.json')}")
    print(json.dumps(metrics["raw"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
