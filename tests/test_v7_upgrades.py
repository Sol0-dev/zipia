"""Focused tests for the six ZIPIA v7 upgrades (feature-flagged)."""
from __future__ import annotations

import contextlib
import json
import os
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import zipia_v7
from agent.graph import AssetGraph, ExplorationGraph
from agent.planner import Planner
from zipia_brain import (
    Brain,
    BrainError,
    MAX_PROMPT_CHARS,
    compact_response_fingerprint,
    compute_context_delta,
    compute_reasoning_budget,
    deterministic_pre_triage,
    rank_context_items,
    select_relevant_context,
)
from zipia_discovery import (
    AdaptiveExplorationScheduler,
    ChainScheduler,
    CoverageLedger,
    select_exploration_phase,
)
from zipia_mapping import (
    DEFER,
    SKIP,
    TEST,
    DiscoveryCandidateGate,
    TestabilityDecision,
    TestabilityLedger,
    apply_testability_gate,
    compare_openapi_observed,
    decide_testability,
    extract_js_routes,
    extract_response_discovery_candidates,
    extract_sourcemap_references,
    map_target_surface,
    parse_sourcemap_routes,
    plan_state_change_remap,
    sibling_route_candidates,
)
from zipia_wordlists import sibling_route_paths
from zipia import (
    BaselineTracker,
    OutcomeFeedbackStore,
    PROMOTION_TIERS,
    ZipiaTaskEngine,
    apply_evidence_intelligence,
    assign_promotion_tier,
    baseline_drift_check,
    enforce_baseline_drift_protection,
    evaluate_evidence,
    finding_bound_evidence,
    independent_corroboration,
    merge_findings,
    normalize_finding,
    record_reproduction,
    reproduction_history,
    root_cause_key,
)


@contextlib.contextmanager
def v7_env(master=False, **features):
    env = {k: v for k, v in os.environ.items() if not k.startswith("ZIPIA_V7")}
    env["ZIPIA_V7"] = "1" if master else "0"
    for feat, val in features.items():
        env[f"ZIPIA_V7_{feat.upper()}"] = "1" if val else "0"
    with mock.patch.dict(os.environ, env, clear=True):
        yield


def _fake_brain():
    b = object.__new__(Brain)
    b.escalation_model = None
    b.timeout = 30
    b.v7_enabled_override = None
    return b


def _proof_finding(url="http://t.example/search?q='", payload="'", category="sqli", **extra):
    f = {
        "title": "SQL injection",
        "category": category,
        "severity": "high",
        "confidence": 0.85,
        "payload": payload,
        "evidence": "HTTP 500; sql error",
        "evidence_refs": [
            {
                "purpose": "proof",
                "verified": True,
                "request": {"method": "GET", "url": url, "headers": {}, "body": None},
                "response": {"status": 500, "length": 40, "body": "SQLITE_ERROR near query", "headers": {}},
            }
        ],
        "data": {"param": "q", "location": "query"},
    }
    f.update(extra)
    return f


class FeatureFlagTests(unittest.TestCase):
    def test_defaults_on_and_opt_outs(self):
        clean = {k: v for k, v in os.environ.items() if not k.startswith("ZIPIA_V7")}
        with mock.patch.dict(os.environ, clean, clear=True):
            self.assertTrue(zipia_v7.v7_enabled())
            self.assertTrue(all(zipia_v7.v7_enabled(f) for f in zipia_v7.FEATURES))
            snapshot = zipia_v7.v7_flags()
            self.assertTrue(snapshot["master"])
            self.assertTrue(all(snapshot["features"].values()))
        with v7_env(master=False):
            self.assertFalse(zipia_v7.v7_enabled())
            self.assertFalse(any(zipia_v7.v7_enabled(f) for f in zipia_v7.FEATURES))
        with v7_env(master=True):
            self.assertTrue(zipia_v7.v7_enabled())
            self.assertTrue(all(zipia_v7.v7_enabled(f) for f in zipia_v7.FEATURES))
        with v7_env(master=True, brain=False):
            self.assertTrue(zipia_v7.v7_enabled("coverage"))
            self.assertFalse(zipia_v7.v7_enabled("brain"))
        with v7_env(master=False, evidence=True):
            self.assertTrue(zipia_v7.v7_enabled("evidence"))
            self.assertFalse(zipia_v7.v7_enabled("discovery"))
        with mock.patch.dict(os.environ, clean, clear=True):
            os.environ["ZIPIA_V7_BRAIN"] = "0"
            self.assertTrue(zipia_v7.v7_enabled())
            self.assertFalse(zipia_v7.v7_enabled("brain"))
            self.assertTrue(zipia_v7.v7_enabled("evidence"))

    def test_cli_flags_apply(self):
        clean = {k: v for k, v in os.environ.items() if not k.startswith("ZIPIA_V7")}
        with mock.patch.dict(os.environ, clean, clear=True):
            seen = zipia_v7.apply_cli_flags(SimpleNamespace())
            self.assertTrue(all(seen.values()))
        with mock.patch.dict(os.environ, clean, clear=True):
            os.environ["ZIPIA_V7"] = "0"
            seen = zipia_v7.apply_cli_flags(SimpleNamespace())
            self.assertFalse(any(seen.values()))
        with mock.patch.dict(os.environ, clean, clear=True):
            os.environ["ZIPIA_V7"] = "0"
            os.environ["ZIPIA_V7_EVIDENCE"] = "1"
            seen = zipia_v7.apply_cli_flags(SimpleNamespace())
            self.assertTrue(seen["evidence"])
            self.assertFalse(seen["brain"])


class DefaultCLITests(unittest.TestCase):
    def test_task_defaults_to_three_workers_and_v7_on(self):
        import zipia

        clean = {k: v for k, v in os.environ.items() if not k.startswith("ZIPIA_V7")}
        with mock.patch.dict(os.environ, clean, clear=True):
            with mock.patch.object(zipia, "run_task_command", return_value=0) as run:
                rc = zipia.main(["task", "-u", "http://t.example/", "--goal", "g", "--silent"])
            self.assertEqual(rc, 0)
            args = run.call_args.args[0]
            self.assertEqual(args.workers, 3)
            self.assertTrue(all(zipia_v7.v7_enabled(f) for f in zipia_v7.FEATURES))
        with mock.patch.dict(os.environ, clean, clear=True):
            with mock.patch.object(zipia, "run_task_command", return_value=0) as run:
                rc = zipia.main(["task", "-u", "http://t.example/", "--goal", "g", "--silent", "--workers", "5"])
            self.assertEqual(rc, 0)
            self.assertEqual(run.call_args.args[0].workers, 5)

    def test_cli_no_v7_and_env_opt_out(self):
        import zipia

        clean = {k: v for k, v in os.environ.items() if not k.startswith("ZIPIA_V7")}
        with mock.patch.dict(os.environ, clean, clear=True):
            os.environ["ZIPIA_V7"] = "0"
            with mock.patch.object(zipia, "run_fuzz", return_value=0):
                zipia.main(["fuzz", "-u", "http://t.example/FUZZ", "--silent"])
            self.assertFalse(any(zipia_v7.v7_enabled(f) for f in zipia_v7.FEATURES))
        with mock.patch.dict(os.environ, clean, clear=True):
            os.environ["ZIPIA_V7_BRAIN"] = "0"
            with mock.patch.object(zipia, "run_fuzz", return_value=0):
                zipia.main(["fuzz", "-u", "http://t.example/FUZZ", "--silent"])
            self.assertFalse(zipia_v7.v7_enabled("brain"))
            self.assertTrue(zipia_v7.v7_enabled("coverage"))
        with mock.patch.dict(os.environ, clean, clear=True):
            with self.assertRaises(SystemExit):
                zipia.main(["fuzz", "-u", "http://t.example/FUZZ", "--silent", "--no-v7"])


class BrainV7Tests(unittest.TestCase):
    def test_compact_response_fingerprint_is_small_and_bounded(self):
        raw = {
            "status": 200,
            "length": 100000,
            "content_type": "text/html",
            "body": "<html>" + ("A" * 50000) + "</html>",
            "signals": ["possible_unescaped_xss_reflection"],
            "reflected": True,
            "baseline_like": False,
        }
        fp = compact_response_fingerprint(raw)
        self.assertNotIn("body", fp)
        self.assertIn("body_hash", fp)
        self.assertEqual(fp["status"], 200)
        self.assertLess(len(json.dumps(fp)), 1200)
        self.assertIn("possible_unescaped_xss_reflection", fp["signals"])

    def test_pre_triage_skips_baseline_like_and_escalates_signal(self):
        hits = [
            {"payload": "x", "status": 200, "length": 500, "baseline_like": True, "signals": []},
            {"payload": "'", "status": 500, "length": 800, "baseline_like": False, "signals": ["sql_error_signature:SQLITE_ERROR"], "body_snippet": "SQL error"},
            {"payload": "'", "status": 200, "length": 900, "baseline_like": False, "signals": [], "reflected": True, "body_snippet": "x"},
        ]
        pre = deterministic_pre_triage(hits)
        self.assertEqual(pre["action"], "review")
        self.assertEqual(pre["skipped_count"], 1)
        self.assertEqual(pre["review_count"], 2)
        self.assertTrue(pre["deterministic"])
        only_boring = deterministic_pre_triage([hits[0]])
        self.assertEqual(only_boring["action"], "skip_llm")
        self.assertEqual(only_boring["review_count"], 0)

    def test_analyze_round_pre_triage_avoids_llm_call(self):
        b = _fake_brain()
        b.configure_v7(enabled=True)
        b.ask = mock.Mock(side_effect=AssertionError("LLM should not be called"))
        with v7_env(brain=True):
            out, text = b.analyze_round(
                {"keyword": "FUZZ", "fuzz_in_url": True, "baseline": {"status": 200}},
                round_num=1,
                hits=[{"payload": "1", "status": 200, "length": 100, "baseline_like": True, "signals": []}],
            )
        self.assertTrue(out["skipped"])
        self.assertEqual(out["reason"], "pre_triage_no_signal")
        self.assertEqual(text, "")
        b.ask.assert_not_called()

    def test_decision_cache_and_persistent_reuse(self):
        b = _fake_brain()
        prompts = []

        def fake_ask(prompt, title=None, model_override=None, tier="cheap", timeout=None):
            prompts.append(prompt)
            return json.dumps({"action": "send", "stage": "targeted", "family": "sqli", "payload": "'", "technique": "t", "decision": "confirmed", "rationale": "r"})

        b.ask = fake_ask
        with tempfile.TemporaryDirectory() as tmp:
            cache_path = os.path.join(tmp, "brain_cache.json")
            b.configure_v7(enabled=True, cache_path=cache_path)
            with v7_env(brain=True):
                ctx = {"injection_point": {"param": "q"}, "latest": {"status": 500, "signals": ["sql_error_signature:SQLITE_ERROR"]}}
                ledger = {"steps": [{"stage": "normal", "payload": "'", "category": "sqli", "judgment": {"signals": ["sql_error_signature:SQLITE_ERROR"], "evidence_level": "strong"}}]}
                r1 = b.choose_next_test(ctx, ledger_entry=ledger)
                r2 = b.choose_next_test(ctx, ledger_entry=ledger)
            self.assertEqual(r1, r2)
            self.assertEqual(len(prompts), 1)
            self.assertTrue(os.path.exists(cache_path))
            # New brain instance loads persisted cache and reuses decision.
            b2 = _fake_brain()
            b2.ask = mock.Mock(side_effect=AssertionError("cached decision should be reused"))
            b2.configure_v7(enabled=True, cache_path=cache_path)
            with v7_env(brain=True):
                r3 = b2.choose_next_test(ctx, ledger_entry=ledger)
            self.assertEqual(r3["payload"], "'")
            b2.ask.assert_not_called()

    def test_delta_prompts_send_only_changes(self):
        b = _fake_brain()
        b.configure_v7(enabled=True)
        prompts = []

        def fake_ask(prompt, title=None, model_override=None, tier="cheap", timeout=None):
            prompts.append(prompt)
            return json.dumps({"summary": "ok", "findings": [], "next_payloads": []})

        b.ask = fake_ask
        base_ctx = {"keyword": "FUZZ", "fuzz_in_url": True, "stable": "X" * 300, "baseline": {"status": 200, "length": 100}}
        hit = [{"payload": "'", "status": 500, "length": 200, "signals": ["sql_error_signature:SQLITE_ERROR"]}]
        with v7_env(brain=True):
            b.analyze_round(dict(base_ctx), 1, hit, next_count=0)
            ctx2 = dict(base_ctx, changed_marker="new-value")
            out2, _ = b.analyze_round(ctx2, 2, hit, next_count=0)
        self.assertIn("CTX_DELTA", prompts[0])
        self.assertIn("CTX_DELTA", prompts[1])
        # Second delta prompt only carries changed key, not unchanged stable blob.
        delta = compute_context_delta(base_ctx, ctx2)
        self.assertFalse(delta["full"])
        self.assertIn("changed_marker", delta["changed"])
        self.assertNotIn("changed", delta["changed"])
        self.assertIn("stable", delta["unchanged_keys"])
        self.assertIn("reasoning_budget", out2)

    def test_relevance_ranked_context_and_budget(self):
        items = [
            {"id": "noise", "text": "lorem ipsum dolor sit amet " * 40},
            {"id": "relevant", "text": "sqli error signal confirmed evidence", "signals": ["sql_error"], "risk_score": 80},
            {"id": "other", "text": "unrelated pytest config"},
        ]
        ranked = rank_context_items(items, query="sqli error signal")
        self.assertEqual(ranked[0][2]["id"], "relevant")
        selected = select_relevant_context(items, budget_chars=220, query="sqli error signal")
        self.assertTrue(selected)
        self.assertEqual(selected[0]["id"], "relevant")
        self.assertLessEqual(sum(len(json.dumps(x)) for x in selected), 400)

    def test_adaptive_reasoning_budgets_and_bounded_prompt(self):
        cheap = compute_reasoning_budget({}, [{"status": 200, "baseline_like": True, "signals": []}])
        medium = compute_reasoning_budget({}, [{"status": 200, "baseline_like": False, "signals": []}])
        deep = compute_reasoning_budget({}, [{"status": 500, "signals": ["possible_template_math_eval_49"]}])
        self.assertEqual(cheap["tier"], "cheap")
        self.assertEqual(medium["tier"], "medium")
        self.assertEqual(deep["tier"], "deep")
        self.assertLess(cheap["max_prompt_chars"], medium["max_prompt_chars"])
        self.assertLess(medium["max_prompt_chars"], deep["max_prompt_chars"])
        widened = compute_reasoning_budget({}, [], history=[{"failed": True}, {"outcome": "failed"}])
        self.assertIn("widened", widened["rationale"])
        b = _fake_brain()
        prompt = b._build_bounded_prompt(["A" * 20000, "B" * 20000], "bounded", max_chars=1000)
        self.assertLessEqual(len(prompt), 1200)
        self.assertIn("trimmed to context budget", prompt)
        self.assertLessEqual(len(b._build_bounded_prompt(["X" * (MAX_PROMPT_CHARS * 2)], "x")), MAX_PROMPT_CHARS + 100)

    def test_choose_next_test_pretriage_stops_without_llm(self):
        b = _fake_brain()
        b.configure_v7(enabled=True)
        b.ask = mock.Mock(side_effect=AssertionError("should not call LLM"))
        with v7_env(brain=True):
            out = b.choose_next_test({"latest": {"status": 200, "baseline_like": True, "signals": []}}, ledger_entry={"steps": []})
        self.assertEqual(out["action"], "stop")
        self.assertEqual(out["decision"], "stop_no_signal")
        self.assertEqual(out["pre_triage"], "skip_llm")


class TestabilityTests(unittest.TestCase):
    def test_decide_testability_all_paths_and_serialization(self):
        good = {"url": "http://t.example/api/users?id=1", "method": "GET", "risk_score": 20}
        d_test = decide_testability(good, scope_origins=["http://t.example"])
        self.assertEqual(d_test.decision, TEST)
        self.assertGreaterEqual(d_test.confidence, 0.8)
        rt = TestabilityDecision.from_dict(d_test.to_dict())
        self.assertEqual(rt.decision, TEST)
        self.assertIn("candidate", d_test.to_dict())

        skip_cases = [
            ({"url": "http://evil.example/x", "method": "GET"}, ["http://t.example"], "out_of_scope"),
            ({"url": "http://t.example/logout", "method": "GET"}, ["http://t.example"], "dangerous_path"),
            ({"url": "http://t.example/app.js", "method": "GET"}, ["http://t.example"], "static_asset"),
            ({"url": "http://t.example/api", "method": "DELETE"}, ["http://t.example"], "unsupported_method"),
            ({"url": "http://t.example/gone", "method": "GET", "status": 404}, ["http://t.example"], "unreachable"),
        ]
        for cand, scope, code in skip_cases:
            dec = decide_testability(cand, scope_origins=scope)
            self.assertEqual(dec.decision, SKIP, (cand, dec.rationale))
            self.assertIn(code, dec.codes)

        defer_budget = decide_testability(good, scope_origins=["http://t.example"], budget={"max": 1, "used": 1})
        self.assertEqual(defer_budget.decision, DEFER)
        self.assertIn("budget_exhausted", defer_budget.codes)
        defer_auth = decide_testability({"url": "http://t.example/api", "status": 401}, scope_origins=["http://t.example"], context={"auth_available": False})
        self.assertEqual(defer_auth.decision, DEFER)
        self.assertIn("auth_required", defer_auth.codes)
        defer_transient = decide_testability({"url": "http://t.example/api", "status": 503}, scope_origins=["http://t.example"])
        self.assertEqual(defer_transient.decision, DEFER)
        defer_ctx = decide_testability({"url": "http://t.example/api", "requires_context": True}, scope_origins=["http://t.example"])
        self.assertEqual(defer_ctx.decision, DEFER)

    def test_ledger_persists_and_revisits_deferred(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "testability.json")
            ledger = TestabilityLedger(path)
            cand = {"url": "http://t.example/api/items", "method": "GET", "status": 401, "risk_score": 20}
            dec = decide_testability(cand, scope_origins=["http://t.example"], context={"auth_available": False})
            self.assertEqual(dec.decision, DEFER)
            ledger.record(dec, candidate=cand)
            self.assertEqual(len(ledger.deferred), 1)
            self.assertTrue(os.path.exists(path))
            # Revisit with authenticated context -> becomes TEST.
            updates = ledger.revisit({"auth_available": True}, scope_origins=["http://t.example"])
            self.assertEqual(len(updates), 1)
            self.assertEqual(updates[0]["decision"], TEST)
            self.assertEqual(len(ledger.deferred), 0)
            reloaded = TestabilityLedger(path)
            self.assertEqual(reloaded.summary()["counts"][TEST], 1)
            self.assertEqual(reloaded.summary()["counts"][DEFER], 1)

    def test_filter_candidates_respects_budget(self):
        cands = [
            {"url": "http://t.example/a?id=1", "method": "GET"},
            {"url": "http://t.example/b?id=1", "method": "GET"},
            {"url": "http://t.example/c.js", "method": "GET"},
        ]
        budget = {"max": 1, "used": 0, "remaining": 1}
        accepted, decisions = apply_testability_gate(cands, scope_origins=["http://t.example"], budget=budget)
        self.assertEqual(len(accepted), 1)
        self.assertEqual(len(decisions), 3)
        by_decision = [d["decision"] for d in decisions]
        self.assertIn(TEST, by_decision)
        self.assertIn(DEFER, by_decision)
        self.assertIn(SKIP, by_decision)
        self.assertEqual(budget["used"], 1)

    def test_task_engine_dispatch_skips_and_defers_with_audit(self):
        with tempfile.TemporaryDirectory() as tmp, v7_env(testability=True):
            engine = object.__new__(ZipiaTaskEngine)
            engine.work_root = tmp
            engine.args = SimpleNamespace(v7_phase="")
            engine.primary = SimpleNamespace(authenticated=False, cookies={}, headers={})
            engine.testability_ledger = None
            engine.coverage_ledger = None
            engine._findings_store_ref = None
            res_skip = engine(
                {"id": "i:1", "data": {"direction": "fuzz", "target": "http://t.example/logout?q=FUZZ", "method": "GET"}},
                None,
            )
            self.assertEqual(res_skip["status"], "skipped")
            self.assertEqual(res_skip["facts"][0]["data"]["testability"]["decision"], SKIP)
            res_defer = engine(
                {"id": "i:2", "data": {"direction": "fuzz", "target": "http://t.example/api?id=FUZZ", "method": "GET", "status": 401}},
                None,
            )
            self.assertEqual(res_defer["status"], "deferred")
            self.assertTrue(os.path.exists(os.path.join(tmp, "testability_ledger.json")))


class _FakeResp:
    def __init__(self, status=200, text="", headers=None, url=""):
        self.status_code = status
        self.text = text
        self.headers = headers or {}
        self.url = url

    @property
    def content(self):
        return self.text.encode("utf-8")


class MappingIntegrationTests(unittest.TestCase):
    def test_map_target_surface_exposes_testability_and_discovery(self):
        import requests

        def fake_get(self, url, **kwargs):
            if url.endswith("/static/app.js"):
                return _FakeResp(
                    200,
                    "const a = fetch('/api/users');\nconst b = router.get('/api/orders');\n//# sourceMappingURL=app.js.map\n",
                    {"content-type": "application/javascript"},
                    url,
                )
            if url.endswith("/app.js.map"):
                return _FakeResp(404, "", {}, url)
            if "?" in url or url.rstrip("/") == "http://t.example":
                return _FakeResp(
                    200,
                    '<html><script src="/static/app.js"></script><a href="/api/users">u</a></html>',
                    {"content-type": "text/html"},
                    url,
                )
            if url.endswith("/api/users"):
                return _FakeResp(200, '{"next":"/api/users?page=2"}', {"content-type": "application/json"}, url)
            return _FakeResp(404, "not found", {"content-type": "text/plain"}, url)

        seed = {"url": "http://t.example/search?q=FUZZ", "method": "GET", "keyword": "FUZZ"}
        with tempfile.TemporaryDirectory() as tmp:
            with v7_env(testability=True, discovery=True):
                with mock.patch.object(requests.Session, "get", fake_get):
                    sm = map_target_surface(
                        seed,
                        {"Cookie": "sid=abc"},
                        timeout=2,
                        max_pages=8,
                        max_endpoints=20,
                        max_targets=10,
                        max_js_assets=4,
                        request_budget=40,
                        scope_origins=["http://t.example"],
                    )
            self.assertEqual(sm["status"], "completed")
            self.assertIn("testability", sm)
            decisions = sm["testability"]["decisions"]
            self.assertTrue(decisions)
            self.assertTrue(all(d["decision"] in (TEST, SKIP, DEFER) for d in decisions))
            self.assertIn("discovery", sm)
            disc = sm["discovery"]
            self.assertTrue(disc["enabled"])
            self.assertTrue(disc["js_routes"])
            self.assertTrue(any("/api/" in u for u in disc["js_routes"]))
            self.assertIn("openapi_diff", disc)
            self.assertIn("gate", disc)
            # Every target returned is TEST; non-test targets are audited.
            self.assertTrue(all(t.get("testability") == TEST for t in sm["targets"]))
            self.assertIn("skipped_targets", sm["testability"])

    def test_mapping_testability_filters_same_origin_scope(self):
        import requests

        def fake_get(self, url, **kwargs):
            return _FakeResp(200, "<html></html>", {"content-type": "text/html"}, url)

        seed = {"url": "http://t.example/search?q=FUZZ", "method": "GET", "keyword": "FUZZ"}
        with v7_env(testability=True, discovery=False):
            with mock.patch.object(requests.Session, "get", fake_get):
                sm = map_target_surface(seed, timeout=2, max_pages=3, max_targets=5, scope_origins=["http://t.example"])
        self.assertTrue(sm["testability"]["enabled"])
        self.assertTrue(all(t.get("testability") == TEST for t in sm["targets"]))


class CoverageLedgerTests(unittest.TestCase):
    def _sample_map(self):
        return {
            "origin": "http://t.example",
            "endpoints": [
                {
                    "id": "ep1",
                    "method": "GET",
                    "url": "http://t.example/api/items?id=1",
                    "path": "/api/items",
                    "status": 200,
                    "sources": ["seed"],
                    "risk_score": 50,
                    "params": [
                        {"name": "id", "location": "query", "source": "seed", "tags": ["bola-candidate", "object-id"]}
                    ],
                    "request_headers": ["X-Api-Key"],
                    "response_headers": ["X-Trace"],
                },
                {
                    "id": "ep2",
                    "method": "GET",
                    "url": "http://t.example/admin",
                    "path": "/admin",
                    "status": 200,
                    "sources": ["crawl"],
                    "risk_score": 20,
                    "params": [],
                },
            ],
            "custom_headers": [
                {"name": "X-Api-Key", "direction": "request"},
                {"name": "X-Trace", "direction": "response"},
            ],
        }

    def test_ledger_gaps_persistence_and_status_transitions(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "coverage_ledger.json")
            ledger = CoverageLedger(path, target="http://t.example/search?q=FUZZ")
            ledger.record_mapping(self._sample_map(), auth_contexts=[{"name": "primary", "authenticated": True, "required": True}])
            self.assertTrue(os.path.exists(path))
            summary = ledger.summary()
            self.assertEqual(summary["endpoints"]["total"], 2)
            self.assertEqual(summary["parameters"]["total"], 1)
            self.assertGreater(summary["gap_count"], 0)
            gap_types = {g["type"] for g in ledger.gaps()}
            self.assertIn("parameter_unexecuted", gap_types)
            self.assertIn("category_untested", gap_types)
            self.assertIn("header_untested", gap_types)
            self.assertIn("auth_context_missing", gap_types)

            tasks = ledger.generate_gap_tasks(limit=20, phase="early")
            self.assertTrue(tasks)
            param_task = next(t for t in tasks if t["gap_type"] == "parameter_unexecuted")
            self.assertEqual(param_task["param"], "id")
            self.assertEqual(param_task["source"], "coverage_ledger")
            self.assertIn("FUZZ", param_task["target"])
            self.assertEqual(param_task["direction"], "authz")

            # Execute parameter + category then verify -> status transitions.
            ledger.record_execution(
                url="http://t.example/api/items",
                method="GET",
                path="/api/items",
                param="id",
                location="query",
                category="authz",
                auth_context="primary",
                signals=["possible_auth_bypass"],
            )
            ep = ledger.data["endpoints"]["GET t.example/api/items"]
            self.assertEqual(ep["execution_status"], "executed")
            self.assertEqual(ep["verification_status"], "observed")
            param = frontier = list(ledger.data["parameters"].values())[0]
            self.assertEqual(param["execution_status"], "executed")
            self.assertEqual(param["verification_status"], "observed")
            self.assertEqual(frontier["categories"]["authz"]["status"], "executed")
            gaps_after = {g["id"] for g in ledger.gaps()}
            self.assertNotIn("param_unexecuted:" + param["key"], gaps_after)
            self.assertIn("param_verification_pending:" + param["key"], gaps_after)

            ledger.record_verification(
                verified=True,
                url="http://t.example/api/items",
                method="GET",
                path="/api/items",
                param="id",
                location="query",
                category="authz",
                auth_context="primary",
                promotion_tier="confirmed",
                finding={"verified": True, "category": "authz", "identity": "primary", "promotion_tier": "confirmed"},
            )
            ep2 = ledger.data["endpoints"]["GET t.example/api/items"]
            self.assertEqual(ep2["verification_status"], "verified")
            param2 = list(ledger.data["parameters"].values())[0]
            self.assertEqual(param2["verification_status"], "verified")
            self.assertIn("authz", ledger.data["categories"])
            self.assertEqual(ledger.data["categories"]["authz"]["status"], "verified")

            reloaded = CoverageLedger(path)
            self.assertEqual(reloaded.summary()["parameters"]["verified"], 1)
            self.assertTrue(reloaded.data["history"])

    def test_planner_injects_coverage_gap_intents(self):
        with tempfile.TemporaryDirectory() as tmp, v7_env(coverage=True, scheduler=False):
            graph = ExplorationGraph(os.path.join(tmp, "exp.json"), task_id="t", goal="find bugs")
            ag = AssetGraph(os.path.join(tmp, "assets.json"), company="t")
            ledger = CoverageLedger(os.path.join(tmp, "coverage_ledger.json"), target="http://t.example/search?q=FUZZ")
            ledger.record_mapping(self._sample_map())
            planner = Planner(graph, ag, None, max_intents=5, target_url="http://t.example/search?q=FUZZ")
            planner.coverage_ledger = ledger
            res = planner.plan_once("graph_change")
            added_nodes = [graph.nodes[i] for i in res["intents_added"]]
            self.assertTrue(any((n.get("data") or {}).get("source") == "coverage_ledger" for n in added_nodes))
            self.assertGreater(res["telemetry"]["coverage_gap_intents"], 0)
            self.assertIn("phase", res["telemetry"])

    def test_task_engine_records_coverage_and_verification(self):
        with tempfile.TemporaryDirectory() as tmp, v7_env(coverage=True):
            ledger = CoverageLedger(os.path.join(tmp, "coverage_ledger.json"))
            engine = object.__new__(ZipiaTaskEngine)
            engine.coverage_ledger = ledger
            engine.expectation = None
            intent = {"id": "i:1", "data": {"target": "http://t.example/api?id=FUZZ", "method": "GET", "param": "id", "location": "query", "category": "sqli"}}
            result = {
                "status": "completed",
                "assets": [{"url": "http://t.example/api", "method": "GET", "tested": True, "params": [{"name": "id", "location": "query"}]}],
                "findings": [_proof_finding(url="http://t.example/api?id='", data={"param": "id", "location": "query"})],
            }
            engine._record_v7_coverage(intent, result)
            summary = ledger.summary()
            self.assertEqual(summary["endpoints"]["executed"], 1)
            self.assertEqual(summary["parameters"]["tested"], 1)
            self.assertGreaterEqual(summary["parameters"]["verified"], 1)


class DiscoveryV7Tests(unittest.TestCase):
    def test_js_route_and_sourcemap_extraction(self):
        js = """
        const r = fetch('/api/users');
        axios.post('/api/orders');
        const routes = [{ path: '/admin/settings' }];
        router.get('/v2/items', h);
        //# sourceMappingURL=app.js.map
        """
        out = extract_js_routes(js, "http://t.example/static/app.js")
        self.assertTrue(any(u.endswith("/api/users") for u in out["routes"]))
        self.assertTrue(any(u.endswith("/api/orders") for u in out["routes"]))
        self.assertTrue(any(u.endswith("/admin/settings") for u in out["routes"]))
        self.assertTrue(any(u.endswith("/v2/items") for u in out["routes"]))
        refs = extract_sourcemap_references(js, "http://t.example/static/app.js")
        self.assertEqual(refs[0]["url"], "http://t.example/static/app.js.map")
        ext = extract_sourcemap_references("//# sourceMappingURL=https://evil.example/a.map", "http://t.example/a.js")
        self.assertEqual(ext, [])
        sm = parse_sourcemap_routes(
            json.dumps({"sources": ["webpack:///src/api/users.js"], "sourcesContent": ["fetch('/api/hidden')"]}),
            "http://t.example/static/app.js.map",
        )
        self.assertTrue(any("/api/users" in r for r in sm["routes"]))
        self.assertTrue(any("/api/hidden" in r for r in sm["routes"]))

    def test_openapi_vs_observed_diff(self):
        diff = compare_openapi_observed(
            [{"method": "GET", "url": "http://t.example/api/users/{id}"}, {"method": "POST", "url": "http://t.example/api/orders"}],
            [{"method": "GET", "url": "http://t.example/api/users/1"}, {"method": "GET", "url": "http://t.example/api/admin/export"}],
        )
        self.assertEqual(diff["summary"]["matched"], 1)
        self.assertTrue(any("/admin/export" in e["path"] for e in diff["undocumented_observed"]))
        self.assertTrue(any("/api/orders" in e["path"] for e in diff["documented_only"]))

    def test_sibling_routes(self):
        paths = sibling_route_paths("/api/v1/users", limit=10)
        self.assertTrue(any(p == "/api/v1/users/1" for p in paths))
        self.assertTrue(any("/export" in p for p in paths))
        self.assertTrue(any("v2" in p for p in paths))
        self.assertTrue(any(p == "/admin/api/v1/users" for p in paths))
        cands = sibling_route_candidates(["http://t.example/api/items"], "http://t.example", limit=8)
        self.assertTrue(cands)
        self.assertTrue(all(c["source"] == "sibling" for c in cands))
        self.assertTrue(all(c["url"].startswith("http://t.example/") for c in cands))

    def test_response_driven_metadata_discovery(self):
        cands = extract_response_discovery_candidates(
            "http://t.example/api/items",
            200,
            {"content-type": "application/json", "link": '</api/next>; rel="next"', "location": "/api/moved"},
            json.dumps({"next": "/api/items?page=2", "data": [{"href": "/api/items/1"}], "ignored": "hello"}),
            "http://t.example",
        )
        urls = {c["url"] for c in cands}
        sources = {c["source"] for c in cands}
        self.assertIn("http://t.example/api/next", urls)
        self.assertIn("http://t.example/api/moved", urls)
        self.assertIn("http://t.example/api/items?page=2", urls)
        self.assertIn("link-header", sources)
        self.assertIn("json-metadata", sources)
        self.assertNotIn("http://evil.example/x", urls)
        outside = extract_response_discovery_candidates("http://t.example/", 200, {"link": "<https://evil.example/x>"}, "", "http://t.example")
        self.assertEqual(outside, [])

    def test_state_change_remapping(self):
        items = [
            {"method": "POST", "url": "http://t.example/api/items", "status": 201, "location": "/api/items/1"},
            {"method": "POST", "url": "http://t.example/api/fail", "status": 400},
            {"method": "GET", "url": "http://t.example/api/items", "status": 200},
        ]
        remaps = plan_state_change_remap(items, "http://t.example")
        self.assertEqual(len(remaps), 1)
        self.assertEqual(remaps[0]["url"], "http://t.example/api/items/1")
        self.assertEqual(remaps[0]["source"], "state-change-remap")

    def test_discovery_gate_scope_reachability_budget(self):
        gate = DiscoveryCandidateGate("http://t.example", request_budget=2)
        self.assertIsNotNone(gate.admit({"url": "http://t.example/api/a"}, source="js_route"))
        self.assertIsNone(gate.admit({"url": "http://evil.example/x"}, source="js_route"))
        self.assertIsNone(gate.admit({"url": "http://t.example/logout"}, source="sibling"))
        self.assertIsNone(gate.admit({"url": "http://t.example/app.js"}, source="sibling"))
        self.assertIsNone(gate.admit({"url": "http://t.example/api/a"}, source="js_route"))  # duplicate
        self.assertIsNotNone(gate.admit({"url": "http://t.example/api/b"}, source="js_route"))
        self.assertIsNone(gate.admit({"url": "http://t.example/api/c"}, source="js_route"))  # budget exhausted
        summary = gate.summary()
        self.assertEqual(summary["admitted"], 2)
        self.assertGreaterEqual(summary["rejected_reasons"].get("out_of_scope", 0), 1)
        self.assertGreaterEqual(summary["rejected_reasons"].get("request_budget_exhausted", 0), 1)
        # Reachability via probe callback.
        seen_urls = []
        gate2 = DiscoveryCandidateGate(
            "http://t.example",
            request_budget=5,
            probe=lambda u: seen_urls.append(u) or (404 if u.endswith("dead") else {"status": 200, "reachable": True}),
        )
        self.assertIsNotNone(gate2.admit({"url": "http://t.example/api/live"}))
        self.assertIsNone(gate2.admit({"url": "http://t.example/api/dead"}))
        self.assertEqual(len(seen_urls), 2)


class SchedulerV7Tests(unittest.TestCase):
    def test_phase_selection(self):
        early = select_exploration_phase(0, 10)
        middle = select_exploration_phase(5, 10)
        late = select_exploration_phase(9, 10)
        self.assertEqual(early["phase"], "early")
        self.assertEqual(middle["phase"], "middle")
        self.assertEqual(late["phase"], "late")
        self.assertGreater(early["allocations"]["discovery"], early["allocations"]["verification"])
        self.assertGreater(middle["allocations"]["investigation"], middle["allocations"]["discovery"])
        self.assertGreater(late["allocations"]["verification"], late["allocations"]["discovery"])
        self.assertIn("discovery", early["focus"])
        self.assertIn("evidence", middle["focus"])
        self.assertIn("verification", late["focus"])
        by_progress = select_exploration_phase(progress=0.8, evidence=2, pending_gaps=0)
        self.assertEqual(by_progress["phase"], "late")

    def test_adaptive_scheduler_uses_ledger_gaps(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = CoverageLedger(os.path.join(tmp, "cl.json"), target="http://t.example/search?q=FUZZ")
            ledger.record_mapping(
                {
                    "endpoints": [
                        {
                            "method": "GET",
                            "url": "http://t.example/search",
                            "path": "/search",
                            "params": [{"name": "q", "location": "query", "tags": ["search"]}],
                        }
                    ]
                }
            )
            ledger.record_execution(
                url="http://t.example/search",
                method="GET",
                path="/search",
                param="q",
                location="query",
                category="sqli",
                signals=["sql_error_signature:SQLITE_ERROR"],
            )
            sched = AdaptiveExplorationScheduler(ledger, target_url="http://t.example/search?q=FUZZ")
            plan = sched.plan(iteration=9, total=10, evidence={"verified_findings": 0})
            self.assertEqual(plan["phase"]["phase"], "late")
            self.assertTrue(plan["tasks"])
            self.assertTrue(any(t["gap_type"] == "verification_pending" for t in plan["tasks"]))
            self.assertTrue(all(t["source"] == "coverage_ledger" for t in plan["tasks"]))

    def test_chain_scheduler_prerequisites_depth_scope_budget(self):
        verified = {
            "finding_id": "f1",
            "verified": True,
            "evidence_refs": [{"request": {"url": "http://t.example/a"}, "response": {"status": 200, "body": "ok"}}],
        }
        unverified = {"finding_id": "f2", "verified": False}
        no_evidence = {"finding_id": "f3", "verified": True}
        sched = ChainScheduler(["http://t.example"], max_depth=2, resource_budget={"max_tasks": 2, "max_requests": 5})
        r_unv = sched.check(unverified, {"url": "http://t.example/b"})
        self.assertFalse(r_unv["allowed"])
        self.assertEqual(r_unv["reason"], "prerequisite_not_verified")
        r_noev = sched.check(no_evidence, {"url": "http://t.example/b"})
        self.assertFalse(r_noev["allowed"])
        self.assertEqual(r_noev["reason"], "prerequisite_missing_bound_evidence")
        r_scope = sched.check(verified, {"url": "http://evil.example/b"})
        self.assertFalse(r_scope["allowed"])
        self.assertEqual(r_scope["reason"], "chain_candidate_out_of_scope")
        r_depth = sched.check(verified, {"url": "http://t.example/b"}, depth=3)
        self.assertFalse(r_depth["allowed"])
        self.assertEqual(r_depth["reason"], "chain_depth_exceeded")
        ok1 = sched.schedule_chain(verified, {"url": "http://t.example/b"})
        self.assertTrue(ok1["allowed"])
        ok2 = sched.schedule_chain(verified, {"url": "http://t.example/c"})
        self.assertTrue(ok2["allowed"])
        exhausted = sched.schedule_chain(verified, {"url": "http://t.example/d"})
        self.assertFalse(exhausted["allowed"])
        self.assertIn("budget_exhausted", exhausted["reason"])

    def test_planner_chain_depth_and_scope_rejection(self):
        with tempfile.TemporaryDirectory() as tmp, v7_env(scheduler=True):
            graph = ExplorationGraph(os.path.join(tmp, "exp.json"), task_id="t", goal="g")
            ag = AssetGraph(os.path.join(tmp, "assets.json"), company="t")
            gid = graph.goals()[0]["id"]
            iid, _ = graph.add_intent("probe", {"direction": "probe", "target": "http://t.example/a"}, goal_id=gid)
            fid = graph.add_finding(
                iid,
                "SQLi",
                data={"finding_id": "f1", "category": "sqli", "verified": True, "evidence_refs": [{"request": {"url": "http://t.example/a"}, "response": {"status": 500}}]},
                verified=True,
                evidence_ids=["ev1"],
                finding_id="f1",
            )
            planner = Planner(graph, ag, None, max_intents=6, target_url="http://t.example/a")
            applied = planner._apply_decision(
                {
                    "intents": [
                        {
                            "summary": "too deep chain",
                            "direction": "exploit",
                            "target": "http://t.example/b?q=FUZZ",
                            "chain_stage": "chain:xss",
                            "chain_depth": 5,
                            "parent_ids": [fid],
                        }
                    ],
                    "prove_goal": [],
                }
            )
            self.assertEqual(applied["intents_added"], [])
            self.assertTrue(any(s.get("reason") == "chain_depth_exceeded" for s in applied["intents_skipped"]))
            applied2 = planner._apply_decision(
                {
                    "intents": [
                        {
                            "summary": "valid chain",
                            "direction": "exploit",
                            "target": "http://t.example/b?q=FUZZ",
                            "chain_stage": "chain:xss",
                            "chain_depth": 1,
                            "parent_ids": [fid],
                        }
                    ],
                    "prove_goal": [],
                }
            )
            self.assertEqual(len(applied2["intents_added"]), 1)


class EvidenceV7Tests(unittest.TestCase):
    def test_unsupported_evidence_never_confirmed(self):
        unsupported = {"title": "Reflected XSS", "category": "xss", "severity": "medium", "confidence": 0.95, "payload": "<script>", "evidence": "page changed"}
        ev = evaluate_evidence(unsupported)
        self.assertFalse(ev["supported"])
        self.assertFalse(ev["confirmed"])
        self.assertEqual(ev["promotion_tier"], "lead")
        self.assertIn("missing_bound_request_response_evidence", ev["reasons"])

        supported = _proof_finding()
        ev2 = evaluate_evidence(supported)
        self.assertTrue(ev2["supported"])
        self.assertTrue(ev2["confirmed"])
        self.assertIn(ev2["promotion_tier"], ("observed", "corroborated", "confirmed"))

        # Observed hit binding supports a finding without a pre-attached traffic ref.
        hit = {"payload": "'", "status": 500, "length": 80, "body_snippet": "SQLITE_ERROR", "url": "http://t.example/search?q='", "target_method": "GET", "signals": ["sql_error_signature:SQLITE_ERROR"]}
        ev3 = evaluate_evidence({"title": "SQL injection", "category": "sqli", "payload": "'", "evidence": "error"}, observed_hit=hit)
        self.assertTrue(ev3["confirmed"])
        self.assertEqual(ev3["promotion_tier"], "confirmed")

        deterministic = _proof_finding(deterministic=True, data={"param": "q", "signals": ["possible_template_math_eval_49"]})
        ev4 = evaluate_evidence(deterministic)
        self.assertEqual(ev4["promotion_tier"], "confirmed")

    def test_independent_corroboration_and_tiers(self):
        f = _proof_finding(payload="' OR 1=1--")
        f["evidence_refs"].append(
            {
                "purpose": "proof",
                "verified": True,
                "payload": "1' AND '1'='1",
                "request": {"method": "GET", "url": "http://t.example/search?q=1%27", "headers": {}},
                "response": {"status": 500, "length": 42, "body": "SQLITE_ERROR near id", "headers": {}},
            }
        )
        corr = independent_corroboration(f)
        self.assertTrue(corr["corroborated"])
        self.assertGreaterEqual(corr["independent_count"], 2)
        ev = evaluate_evidence(f)
        self.assertTrue(ev["confirmed"])
        self.assertIn(ev["promotion_tier"], ("corroborated", "confirmed"))
        tiered = assign_promotion_tier(f, ev)
        self.assertIn(tiered["promotion_tier"], PROMOTION_TIERS)
        self.assertTrue(tiered["verified"])
        self.assertIn("evidence_evaluation", tiered)

    def test_apply_evidence_intelligence_separates_confirmed_and_leads(self):
        good = _proof_finding()
        bad = {"title": "SSRF", "category": "ssrf", "severity": "high", "confidence": 0.9, "payload": "http://169.254.169.254", "evidence": "maybe"}
        leads = []
        res = apply_evidence_intelligence([good, bad], leads)
        self.assertEqual(len(res["confirmed"]), 1)
        self.assertEqual(len(res["leads"]), 1)
        self.assertEqual(res["confirmed"][0]["title"], "SQL injection")
        self.assertTrue(res["confirmed"][0]["verified"])
        self.assertTrue(res["confirmed"][0]["reproduction_history"])
        self.assertEqual(res["leads"][0]["title"], "SSRF")
        self.assertEqual(res["leads"][0]["promotion_tier"], "lead")
        self.assertIn("lead_reason", res["leads"][0])

    def test_baseline_drift_protection(self):
        saved = {"status": 200, "length": 1000, "norm_hash": "aaa", "shape_signature": "s1"}
        same = dict(saved)
        self.assertFalse(baseline_drift_check(saved, same)["drift"])
        changed = {"status": 500, "length": 4000, "norm_hash": "bbb", "shape_signature": "s2"}
        drift = baseline_drift_check(saved, changed)
        self.assertTrue(drift["drift"])
        self.assertIn("status_changed", drift["reasons"])
        self.assertIn("norm_hash_changed", drift["reasons"])

        tracker = BaselineTracker(saved)
        d = tracker.update(changed)
        self.assertTrue(d["drift"])
        self.assertEqual(len(tracker.history), 1)

        findings = [assign_promotion_tier(_proof_finding())]
        leads = []
        prot = enforce_baseline_drift_protection(findings, leads, saved, changed)
        self.assertEqual(len(findings), 0)
        self.assertEqual(prot["demoted_count"], 1)
        self.assertEqual(leads[0]["promotion_tier"], "needs_revalidation")
        self.assertTrue(leads[0]["baseline_drift"])
        self.assertFalse(leads[0]["verified"])
        self.assertEqual(leads[0]["reproduction_history"][-1]["outcome"], "baseline_drift")

        # apply_evidence_intelligence also honors baseline drift.
        res = apply_evidence_intelligence([_proof_finding()], [], baseline=saved, baseline_current=changed)
        self.assertEqual(len(res["confirmed"]), 0)
        self.assertEqual(len(res["leads"]), 1)
        self.assertTrue(res["demoted_by_baseline_drift"])

    def test_root_cause_dedup_and_reproduction_history(self):
        with v7_env(evidence=True):
            a = normalize_finding(_proof_finding(url="http://t.example/api/items?id=1", payload="http://t.example/api/items?id='"))
            b = normalize_finding(_proof_finding(url="http://t.example/api/items?id=2", payload="http://t.example/api/items?id=1'"))
            c = normalize_finding(_proof_finding(url="http://t.example/api/items?name=x", payload="http://t.example/api/items?name='", data={"param": "name", "location": "query"}))
            self.assertEqual(a["root_cause_key"], b["root_cause_key"])
            merged = merge_findings([], [a, b])
            self.assertEqual(len(merged), 1)
            self.assertEqual(len(merged[0]["occurrences"]), 2)
            merged2 = merge_findings(merged, [c])
            self.assertEqual(len(merged2), 2)
            self.assertNotEqual(root_cause_key(merged[0]), root_cause_key(merged2[1]))

    def test_reproduction_history_bounded(self):
        f = _proof_finding()
        for i in range(25):
            record_reproduction(f, "still_reproducible", status=500, note=f"run {i}")
        hist = reproduction_history(f)
        self.assertEqual(len(hist), 20)
        self.assertEqual(f["reproduction_count"], 20)
        self.assertEqual(f["reproduction_status"], "reproduced")
        self.assertEqual(hist[-1]["note"], "run 24")

    def test_outcome_feedback_prioritization_and_persistence(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "outcome_feedback.json")
            store = OutcomeFeedbackStore(path)
            for _ in range(3):
                store.record(category="xss", param="q", endpoint="http://t.example/search", outcome="failed", weight=1.0)
            store.record(category="sqli", param="id", endpoint="http://t.example/api", outcome="confirmed", weight=1.0)
            self.assertTrue(os.path.exists(path))
            self.assertLess(store.priority_adjustment({"category": "xss", "param": "q"}), 0)
            self.assertGreater(store.priority_adjustment({"category": "sqli", "param": "id"}), 0)
            cands = [
                {"id": "xss", "category": "xss", "param": "q", "priority": 6},
                {"id": "sqli", "category": "sqli", "param": "id", "priority": 5},
            ]
            ordered = store.prioritize(cands)
            self.assertEqual(ordered[0]["id"], "sqli")
            reloaded = OutcomeFeedbackStore(path)
            self.assertEqual(reloaded.summary()["total"], 4)
            self.assertEqual(reloaded.prioritize(cands)[0]["id"], "sqli")
            self.assertIn("total_outcomes", reloaded.context_summary())


if __name__ == "__main__":
    unittest.main()
