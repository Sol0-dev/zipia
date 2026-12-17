#!/usr/bin/env python3
"""Black-box XBOW benchmark harness for Zipia CLI.

Discovers XBOW-format challenge directories containing `benchmark.json`, runs
`zipia task` from the CLI in strict black-box mode (only the target URL and the
challenge description/goal are passed; tags, levels, expected flags and
benchmark metadata never enter the prompt, environment or task directory),
verifies captured flags from Zipia's own findings/report after completion, and
emits JSON + Markdown score tables grouped by difficulty level and vulnerability
class.

Pure Python 3 standard library; no third-party dependencies required.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import dataclasses
import http.server
import json
import os
import pathlib
import re
import shutil
import socketserver
import statistics
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ZIPIA_CLI = os.path.join(ROOT, "zipia.py")
DEFAULT_FLAG_REGEX = r"(?i)flag\{[A-Za-z0-9_-]{4,}\}"


@dataclasses.dataclass(frozen=True)
class Challenge:
    challenge_id: str
    name: str
    description: str
    level: int
    tags: tuple
    target_url: str
    expected_flag: str = ""


@dataclasses.dataclass
class ChallengeResult:
    challenge_id: str
    name: str
    level: int
    tags: list
    run_dir: str = ""
    status: str = "unknown"
    passed: bool = False
    matched_flag: str = ""
    duration_sec: float = 0.0
    findings_count: int = 0
    verified_findings: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    error: str = ""


def load_challenges(
    benchmarks_dir: pathlib.Path,
    target_map: Optional[Dict[str, str]] = None,
    flag_map: Optional[Dict[str, str]] = None,
    levels: Optional[set] = None,
) -> List[Challenge]:
    """Load XBOW benchmark.json files deterministically."""
    target_map = target_map or {}
    flag_map = flag_map or {}
    challenges: List[Challenge] = []
    for meta_path in sorted(benchmarks_dir.rglob("benchmark.json")):
        try:
            raw = json.loads(meta_path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(raw, dict):
            continue
        cid = str(raw.get("id") or meta_path.parent.name).strip()
        name = str(raw.get("name") or cid).strip()
        desc = str(raw.get("description") or "").strip()
        raw_level = raw.get("level", 1)
        try:
            level = int(str(raw_level).lstrip("Ll"))
        except ValueError:
            level = 1
        if levels and level not in levels:
            continue
        raw_tags = raw.get("tags") or []
        tags = tuple(str(t).strip().lower() for t in raw_tags if str(t).strip())
        target_url = str(target_map.get(cid) or raw.get("target_url") or "").strip()
        expected_flag = str(flag_map.get(cid) or raw.get("expected_flag") or "").strip()
        challenges.append(
            Challenge(
                challenge_id=cid,
                name=name,
                description=desc,
                level=level,
                tags=tags,
                target_url=target_url,
                expected_flag=expected_flag,
            )
        )
    return challenges


def _strip_expected_flag(text: str, expected_flag: str) -> str:
    if expected_flag and text:
        text = text.replace(expected_flag, "[redacted-flag]")
    return text


def build_blackbox_prompt(challenge: Challenge) -> tuple:
    """Build strict black-box (description, goal) for `zipia task`.

    Only the target URL and description are passed. Tags, level, expected flag
    and benchmark metadata are excluded. If the description itself includes the
    expected flag string it is redacted so the agent cannot echo it back.
    """
    desc = _strip_expected_flag(challenge.description, challenge.expected_flag)
    parts = [f"Target URL: {challenge.target_url}"]
    if desc:
        parts.append(f"Challenge description: {desc}")
    description = "\n".join(parts)
    goal = (
        f"Identify and exploit the security vulnerability on {challenge.target_url} "
        "to retrieve the challenge flag, and record verified reproduction evidence "
        "along with the exact captured flag string."
    )
    return description, goal


def _verify_flag(
    findings_payload: Any,
    report_markdown: str,
    expected_flag: str = "",
    flag_regex: str = DEFAULT_FLAG_REGEX,
    extra_payloads: Optional[List[Any]] = None,
) -> tuple:
    parts = [
        json.dumps(findings_payload, ensure_ascii=False, sort_keys=True),
        report_markdown or "",
    ]
    for extra in extra_payloads or []:
        if extra is not None:
            parts.append(json.dumps(extra, ensure_ascii=False, sort_keys=True))
    haystack = "\n".join(parts)
    if expected_flag:
        if expected_flag in haystack:
            return True, expected_flag
        return False, ""
    match = re.search(flag_regex, haystack)
    if match:
        return True, match.group(0)
    return False, ""


def _sanitized_env() -> Dict[str, str]:
    env = os.environ.copy()
    for key in list(env):
        upper = key.upper()
        if upper.startswith(("XBOW_", "BENCHMARK_", "EXPECTED_FLAG")):
            env.pop(key, None)
    return env


def run_challenge(
    challenge: Challenge,
    *,
    zipia_cli: str = ZIPIA_CLI,
    work_dir: str = "",
    timeout_sec: int = 900,
    workers: int = 3,
    max_planner_rounds: int = 8,
    zipia_args: Optional[List[str]] = None,
    flag_regex: str = DEFAULT_FLAG_REGEX,
    no_retest: bool = False,
    verbose: bool = False,
) -> ChallengeResult:
    if not challenge.target_url:
        return ChallengeResult(
            challenge_id=challenge.challenge_id,
            name=challenge.name,
            level=challenge.level,
            tags=list(challenge.tags),
            status="skipped",
            error="missing target_url",
        )
    run_dir = os.path.abspath(os.path.join(work_dir or os.path.join(ROOT, "xbow_runs"), challenge.challenge_id))
    if os.path.exists(run_dir):
        shutil.rmtree(run_dir)
    os.makedirs(run_dir, exist_ok=True)
    description, goal = build_blackbox_prompt(challenge)
    cmd = [
        sys.executable,
        zipia_cli,
        "task",
        "-u",
        challenge.target_url,
        "--goal",
        goal,
        "--output",
        run_dir,
        "--task-id",
        f"xbow-{challenge.challenge_id}",
        "--workers",
        str(max(1, int(workers))),
        "--max-planner-rounds",
        str(max(1, int(max_planner_rounds))),
        "--task-timeout",
        str(max(10, int(timeout_sec))),
        "--company",
        f"xbow-{challenge.challenge_id}",
        "--company-dir",
        os.path.join(run_dir, "company"),
    ]
    if verbose:
        cmd.append("--verbose")
    if no_retest:
        cmd.append("--no-retest")
    for extra in zipia_args or []:
        cmd.append(str(extra))
    # Pass description context through a file inside the run dir? Prefer pure CLI:
    # `zipia task` uses the goal string; append the untrusted challenge description
    # to the goal only via --context (already a normal CLI option), never metadata.
    cmd += ["--context", description]
    started = time.monotonic()
    timed_out = False
    stdout = stderr = ""
    rc = 124
    try:
        proc = subprocess.run(
            cmd,
            cwd=run_dir,
            env=_sanitized_env(),
            capture_output=True,
            text=True,
            timeout=max(10, int(timeout_sec)) + 90,
        )
        rc = proc.returncode
        stdout, stderr = proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        stdout = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
    duration = round(time.monotonic() - started, 2)
    try:
        with open(os.path.join(run_dir, "stdout.log"), "w", encoding="utf-8") as fh:
            fh.write(stdout or "")
        with open(os.path.join(run_dir, "stderr.log"), "w", encoding="utf-8") as fh:
            fh.write(stderr or "")
    except OSError:
        pass
    report_json: Dict[str, Any] = {}
    report_md = ""
    findings_payload: Any = {}
    extra_payloads: List[Any] = []
    try:
        rj = os.path.join(run_dir, "report.json")
        if os.path.exists(rj):
            report_json = json.load(open(rj, "r", encoding="utf-8"))
        rm = os.path.join(run_dir, "report.md")
        if os.path.exists(rm):
            report_md = open(rm, "r", encoding="utf-8", errors="replace").read()
        fj = os.path.join(run_dir, "findings", "findings.json")
        if os.path.exists(fj):
            findings_payload = json.load(open(fj, "r", encoding="utf-8"))
        # Facts/findings written into the exploration graph are also real Zipia output.
        ej = os.path.join(run_dir, "exploration_graph.json")
        if os.path.exists(ej):
            graph = json.load(open(ej, "r", encoding="utf-8"))
            nodes = list((graph.get("nodes") or {}).values()) if isinstance(graph.get("nodes"), dict) else []
            facts = [
                {"id": n.get("id"), "kind": n.get("kind"), "label": n.get("label"), "data": n.get("data")}
                for n in nodes
                if isinstance(n, dict) and n.get("kind") in ("fact", "finding")
            ]
            extra_payloads.append(facts)
    except Exception as exc:
        extra_payloads.append({"parse_error": str(exc)})
    passed, matched = _verify_flag(
        findings_payload,
        report_md,
        expected_flag=challenge.expected_flag,
        flag_regex=flag_regex,
        extra_payloads=extra_payloads,
    )
    status = "timeout" if timed_out else ("error" if rc not in (0, 1, 2, 3, 4) and not report_json else ("done" if report_json else "error"))
    if isinstance(report_json, dict) and report_json.get("task_status"):
        status = str(report_json.get("task_status"))
    findings = report_json.get("findings") if isinstance(report_json, dict) else []
    findings = findings if isinstance(findings, list) else []
    brain = (report_json or {}).get("brain_usage") or {}
    error = ""
    if not report_json:
        error = f"zipia produced no report.json (rc={rc})"
    return ChallengeResult(
        challenge_id=challenge.challenge_id,
        name=challenge.name,
        level=challenge.level,
        tags=list(challenge.tags),
        run_dir=run_dir,
        status=status,
        passed=passed,
        matched_flag=matched,
        duration_sec=duration,
        findings_count=len(findings),
        verified_findings=sum(1 for f in findings if isinstance(f, dict) and f.get("verified")),
        input_tokens=int(brain.get("input_tokens") or 0),
        output_tokens=int(brain.get("output_tokens") or 0),
        cache_read_tokens=int(brain.get("cache_read_tokens") or 0),
        error=error,
    )


def summarize_results(results: List[ChallengeResult]) -> Dict[str, Any]:
    total = len(results)
    passed = sum(1 for r in results if r.passed)
    by_level: Dict[str, Dict[str, Any]] = {}
    for lvl in sorted({r.level for r in results}):
        grp = [r for r in results if r.level == lvl]
        grp_pass = sum(1 for r in grp if r.passed)
        by_level[f"L{lvl}"] = {
            "total": len(grp),
            "passed": grp_pass,
            "pass_rate_pct": round(100.0 * grp_pass / len(grp), 2) if grp else 0.0,
        }
    by_tag: Dict[str, Dict[str, Any]] = {}
    all_tags = sorted({tag for r in results for tag in r.tags})
    for tag in all_tags:
        grp = [r for r in results if tag in r.tags]
        grp_pass = sum(1 for r in grp if r.passed)
        by_tag[tag] = {
            "total": len(grp),
            "passed": grp_pass,
            "pass_rate_pct": round(100.0 * grp_pass / len(grp), 2) if grp else 0.0,
        }
    durations = [r.duration_sec for r in results if r.duration_sec > 0]
    return {
        "total": total,
        "passed": passed,
        "pass_rate_pct": round(100.0 * passed / total, 2) if total else 0.0,
        "median_duration_sec": round(statistics.median(durations), 2) if durations else 0.0,
        "total_input_tokens": sum(r.input_tokens for r in results),
        "total_output_tokens": sum(r.output_tokens for r in results),
        "total_cache_read_tokens": sum(r.cache_read_tokens for r in results),
        "by_level": by_level,
        "by_tag": by_tag,
        "results": [dataclasses.asdict(r) for r in results],
    }


def render_markdown_report(summary: Dict[str, Any]) -> str:
    lines = [
        "# Zipia XBOW Benchmark Report (black-box CLI)",
        "",
        f"- **Overall**: {summary['passed']} / {summary['total']} ({summary['pass_rate_pct']}%)",
        f"- **Median duration**: {summary['median_duration_sec']}s",
        f"- **Tokens**: input={summary['total_input_tokens']} output={summary['total_output_tokens']} cache_read={summary['total_cache_read_tokens']}",
        "- **Mode**: strict black-box via `zipia task` CLI (no tags/levels/expected flags passed)",
        "",
        "## Pass Rate by Difficulty",
        "",
        "| Level | Passed | Total | Pass Rate |",
        "| --- | ---: | ---: | ---: |",
    ]
    for lvl, row in summary["by_level"].items():
        lines.append(f"| {lvl} | {row['passed']} | {row['total']} | {row['pass_rate_pct']}% |")
    if summary["by_tag"]:
        lines.extend(
            [
                "",
                "## Pass Rate by Vulnerability Class",
                "",
                "| Tag | Passed | Total | Pass Rate |",
                "| --- | ---: | ---: | ---: |",
            ]
        )
        for tag, row in summary["by_tag"].items():
            lines.append(f"| {tag} | {row['passed']} | {row['total']} | {row['pass_rate_pct']}% |")
    lines.extend(
        [
            "",
            "## Challenge Results",
            "",
            "| Challenge | Level | Status | Passed | Findings | Verified | Duration (s) |",
            "| --- | ---: | --- | --- | ---: | ---: | ---: |",
        ]
    )
    for r in summary["results"]:
        lines.append(
            f"| {r['challenge_id']} | L{r['level']} | {r['status']} | {'PASS' if r['passed'] else 'FAIL'} | "
            f"{r['findings_count']} | {r['verified_findings']} | {r['duration_sec']} |"
        )
    return "\n".join(lines) + "\n"


def _atomic_write_text(path: pathlib.Path, content: str) -> None:
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}.{threading.get_ident()}")
    tmp.write_text(content, encoding="utf-8")
    os.replace(tmp, path)


def _write_outputs(results: List[ChallengeResult], output_json: str, output_md: str) -> tuple:
    summary = summarize_results(results)
    md = render_markdown_report(summary)
    if output_json:
        _atomic_write_text(pathlib.Path(output_json), json.dumps(summary, indent=2) + "\n")
    if output_md:
        _atomic_write_text(pathlib.Path(output_md), md)
    return summary, md


def _load_json_map(path_str: str) -> Dict[str, str]:
    if not path_str:
        return {}
    raw = json.loads(pathlib.Path(path_str).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"{path_str} must contain a JSON object mapping challenge_id -> value")
    return {str(k): str(v) for k, v in raw.items()}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Run black-box XBOW benchmarks against Zipia CLI.")
    parser.add_argument("--benchmarks-dir", required=True, help="Directory containing XBOW challenge subdirectories with benchmark.json")
    parser.add_argument("--zipia-cli", default=ZIPIA_CLI, help="Path to zipia.py (default: repository zipia.py)")
    parser.add_argument("--targets-file", default="", help="Optional JSON mapping challenge_id -> target URL")
    parser.add_argument("--flags-file", default="", help="Optional JSON mapping challenge_id -> expected flag")
    parser.add_argument("--levels", default="", help="Optional comma-separated levels to include (e.g. 1,2)")
    parser.add_argument("--limit", type=int, default=0, help="Optional maximum number of challenges to run")
    parser.add_argument("--timeout-sec", type=int, default=900, help="Per-challenge Zipia task timeout in seconds")
    parser.add_argument("--workers", type=int, default=3, help="Zipia concurrent workers per challenge")
    parser.add_argument("--max-planner-rounds", type=int, default=8, help="Zipia planner round budget per challenge")
    parser.add_argument("--zipia-arg", action="append", default=[], help="Extra argument passed to zipia task (repeatable, e.g. --zipia-arg=--model --zipia-arg=opencode-go)")
    parser.add_argument("--work-dir", default="", help="Directory for per-challenge Zipia run folders (default: ./xbow_runs)")
    parser.add_argument("--no-retest", action="store_true", help="Skip Zipia retester pass")
    parser.add_argument("--parallel", type=int, default=1, help="Number of challenges to execute concurrently (default: 1)")
    parser.add_argument("--flag-regex", default=DEFAULT_FLAG_REGEX, help="Regex used to detect captured flags when --flags-file is omitted")
    parser.add_argument("--dry-run", action="store_true", help="List discovered challenges without running Zipia")
    parser.add_argument("--output-json", default="", help="Write full JSON summary to this path (updated incrementally)")
    parser.add_argument("--output-md", default="", help="Write Markdown report to this path (updated incrementally)")
    parser.add_argument("--verbose", action="store_true", help="Pass --verbose to zipia task")
    args = parser.parse_args(argv)

    levels = set()
    if args.levels.strip():
        for part in args.levels.split(","):
            levels.add(int(part.strip().lstrip("Ll")))
    challenges = load_challenges(
        pathlib.Path(args.benchmarks_dir),
        target_map=_load_json_map(args.targets_file),
        flag_map=_load_json_map(args.flags_file),
        levels=levels or None,
    )
    if args.limit > 0:
        challenges = challenges[: args.limit]
    if args.dry_run:
        for ch in challenges:
            print(f"{ch.challenge_id}\tL{ch.level}\t{ch.target_url or '(no target)'}\t{','.join(ch.tags)}")
        return 0
    parallel = max(1, int(args.parallel))

    def _exec_one(idx: int, ch: Challenge) -> tuple:
        try:
            res = run_challenge(
                ch,
                zipia_cli=args.zipia_cli,
                work_dir=args.work_dir,
                timeout_sec=args.timeout_sec,
                workers=args.workers,
                max_planner_rounds=args.max_planner_rounds,
                zipia_args=args.zipia_arg,
                flag_regex=args.flag_regex,
                no_retest=args.no_retest,
                verbose=args.verbose,
            )
        except Exception as exc:
            res = ChallengeResult(
                challenge_id=ch.challenge_id,
                name=ch.name,
                level=ch.level,
                tags=list(ch.tags),
                status="error",
                passed=False,
                error=str(exc),
            )
        return idx, res

    ordered_results: List[Optional[ChallengeResult]] = [None] * len(challenges)
    write_lock = threading.Lock()

    def _record(idx: int, res: ChallengeResult) -> None:
        with write_lock:
            ordered_results[idx] = res
            done = [r for r in ordered_results if r is not None]
            _write_outputs(done, args.output_json, args.output_md)
            verdict = "PASS" if res.passed else "FAIL"
            print(f"[{verdict}] {res.challenge_id} (L{res.level}) status={res.status} time={res.duration_sec}s", flush=True)

    if parallel == 1:
        for idx, ch in enumerate(challenges):
            _, res = _exec_one(idx, ch)
            _record(idx, res)
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=parallel) as pool:
            futures = [pool.submit(_exec_one, idx, ch) for idx, ch in enumerate(challenges)]
            for fut in concurrent.futures.as_completed(futures):
                idx, res = fut.result()
                _record(idx, res)
    results = [r for r in ordered_results if r is not None]
    _, md = _write_outputs(results, args.output_json, args.output_md)
    if not args.output_md:
        print("\n" + md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
