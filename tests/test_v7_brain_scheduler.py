"""Tests for the ZIPIA v7 token-efficient brain + exploration/chain scheduler."""
from __future__ import annotations

import contextlib
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import zipia_brain
from zipia_brain import (
    ANALYZE_ROUND_SCHEMA,
    CHOOSE_NEXT_TEST_SCHEMA,
    Brain,
    BrainError,
    MAX_PROMPT_CHARS,
    canonical_intent_cache_key,
    compact_response_fingerprint,
    compute_context_delta,
    deterministic_pre_triage,
    group_response_signatures,
    repair_json_text,
    response_body_shape,
    response_signature,
    summarize_context_overflow,
    validate_structured_json,
)
from zipia_discovery import (
    AdaptiveExplorationScheduler,
    ChainScheduler,
    CoverageLedger,
    detect_filter_behavior,
    select_exploration_phase,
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


def _verified_finding(fid="f1", url="http://t.example/a"):
    return {
        "finding_id": fid,
        "verified": True,
        "evidence_refs": [
            {
                "purpose": "proof",
                "request": {"method": "GET", "url": url},
                "response": {"status": 200, "body": "ok"},
            }
        ],
    }


class BrainSignatureAndJsonTests(unittest.TestCase):
    def test_response_signature_grouping_compact_and_bounded(self):
        hits = [
            {"status": 200, "length": 180, "content_type": "text/html", "body": "<html><body>A</body></html>", "signals": ["reflected_xss"], "payload": "a", "reflected": True},
            {"status": 200, "length": 190, "content_type": "text/html", "body": "<html><body>B</body></html>", "signals": ["reflected_xss"], "payload": "b", "reflected": True},
            {"status": 500, "length": 900, "content_type": "text/plain", "body": "SQL syntax error near query", "signals": ["sql_error_signature:SQLITE_ERROR"], "payload": "'"},
        ]
        grouped = group_response_signatures(hits, max_groups=2, max_representatives=1)
        self.assertEqual(grouped["total_hits"], 3)
        self.assertEqual(grouped["group_count"], 2)
        self.assertEqual(grouped["groups"][0]["count"], 2)
        self.assertEqual(grouped["groups"][0]["signature"]["status"], 200)
        sig = grouped["groups"][0]["signature"]
        self.assertIn("length_band", sig)
        self.assertIn("body_shape", sig)
        self.assertIn("content_type", sig)
        self.assertEqual(sig["signals"], ["reflected_xss"])
        self.assertEqual(len(grouped["groups"][0]["representatives"]), 1)
        representative = grouped["groups"][0]["representatives"][0]
        self.assertNotIn("body", representative)
        self.assertLessEqual(len(representative.get("body_head", "")), 120)
        self.assertTrue(grouped["bounded"])
        # max_groups is honoured and omitted hits are reported.
        bounded = group_response_signatures(
            [{"status": 100 + i, "length": i, "content_type": "text/plain", "body": f"page {i}"} for i in range(10)],
            max_groups=3,
        )
        self.assertEqual(bounded["group_count"], 3)
        self.assertTrue(bounded["truncated"])
        self.assertGreater(bounded["omitted_hits"], 0)
        self.assertLess(len(json.dumps(bounded)), 6000)
        self.assertTrue(response_signature(hits[0])["body_shape"])
        self.assertTrue(response_body_shape("<html><body>x</body></html>", "text/html").startswith("html:"))

    def test_structured_json_repair_and_validation(self):
        fenced = 'Here is the result:\n```json\n{"action": "send", "stage": "targeted", "payload": "\'", "extra": 1}\n```\nDone.'
        repaired = repair_json_text(fenced)
        self.assertEqual(json.loads(repaired)["action"], "send")
        trailing = 'prefix {"action":"stop","decision":"confirmed"} trailing words'
        self.assertEqual(json.loads(repair_json_text(trailing))["action"], "stop")
        trailing_comma = '{"a": 1, "b": [1, 2,],}'
        self.assertEqual(json.loads(repair_json_text(trailing_comma)), {"a": 1, "b": [1, 2]})

        ok = validate_structured_json(fenced, CHOOSE_NEXT_TEST_SCHEMA)
        self.assertTrue(ok["ok"])
        self.assertTrue(ok["repaired"])
        self.assertEqual(ok["value"]["action"], "send")
        self.assertEqual(ok["value"]["family"], "")  # default applied
        self.assertLessEqual(len(ok["value"]["payload"]), 500)

        bad = validate_structured_json(
            '{"action": "explode"}',
            CHOOSE_NEXT_TEST_SCHEMA,
            fallback={"action": "stop"},
        )
        self.assertFalse(bad["ok"])
        self.assertTrue(bad["fallback_used"])
        self.assertEqual(bad["value"], {"action": "stop"})
        self.assertTrue(bad["errors"])
        with self.assertRaises(ValueError):
            validate_structured_json("not json at all", CHOOSE_NEXT_TEST_SCHEMA, strict=True)

    def test_choose_next_test_repairs_fenced_json_and_uses_safe_fallback(self):
        b = _fake_brain()
        b.configure_v7(enabled=True)
        b.ask = lambda prompt, **kw: (
            '```json\n{"action":"send","stage":"targeted","family":"sqli",'
            '"payload":"\'","technique":"t","decision":"confirmed","rationale":"r"}\n``` trailing'
        )
        with v7_env(brain=True):
            out = b.choose_next_test(
                {"target": "http://t.example/search", "injection_point": {"param": "q", "location": "query"},
                 "latest": {"status": 500, "signals": ["sql_error_signature:SQLITE_ERROR"]}},
                ledger_entry={"steps": [{"stage": "normal", "payload": "'", "category": "sqli",
                                         "judgment": {"signals": ["sql_error_signature:SQLITE_ERROR"], "evidence_level": "strong"}}]},
            )
        self.assertEqual(out["action"], "send")
        self.assertEqual(out["payload"], "'")

        b2 = _fake_brain()
        b2.configure_v7(enabled=True)
        b2.ask = lambda prompt, **kw: "this is not JSON"
        with v7_env(brain=True):
            fallback = b2.choose_next_test(
                {"latest": {"status": 500, "signals": ["sql_error_signature:SQLITE_ERROR"]}},
                ledger_entry={"steps": []},
            )
        self.assertEqual(fallback["action"], "stop")
        self.assertEqual(fallback["decision"], "invalid_model_output")
        self.assertFalse(fallback["validation"]["ok"])

    def test_ask_json_repairs_and_analyze_round_falls_back_safely(self):
        b = _fake_brain()
        b.configure_v7(enabled=True)
        b.ask = lambda prompt, **kw: '```json\n{"summary":"ok","findings":[],"next_payloads":[]}\n```'
        res = b.ask_json("prompt", ANALYZE_ROUND_SCHEMA)
        self.assertTrue(res["ok"])
        self.assertEqual(res["value"]["summary"], "ok")

        with tempfile.TemporaryDirectory() as tmp:
            b.configure_v7(enabled=True, cache_path=os.path.join(tmp, "cache.json"))
            with v7_env(brain=True):
                out, text = b.analyze_round(
                    {"keyword": "FUZZ", "target": "http://t.example/"},
                    round_num=1,
                    hits=[{"payload": "'", "status": 500, "length": 100,
                           "signals": ["sql_error_signature:SQLITE_ERROR"], "body_snippet": "SQLITE_ERROR"}],
                    next_count=0,
                )
            self.assertFalse(out.get("rejected"))
            self.assertEqual(out["summary"], "ok")
            self.assertTrue(out.get("json_repaired"))

            b2 = _fake_brain()
            b2.configure_v7(enabled=True)
            b2.ask = lambda prompt, **kw: "garbage not json"
            with v7_env(brain=True):
                bad, raw = b2.analyze_round(
                    {"keyword": "FUZZ", "target": "http://t.example/"},
                    round_num=1,
                    hits=[{"payload": "'", "status": 500, "length": 100,
                           "signals": ["sql_error_signature:SQLITE_ERROR"]}],
                    next_count=0,
                )
            self.assertTrue(bad["rejected"])
            self.assertEqual(bad["reason"], "invalid_structured_json")
            self.assertEqual(bad["findings"], [])
            self.assertEqual(bad["next_payloads"], [])

    def test_context_overflow_summary_and_bounded_prompt(self):
        ctx = {
            "goal": "find SQLi",
            "signal": "sql_error_signature confirmed evidence",
            "huge": "A" * 20000,
            "history": [{"step": i, "text": "noise " * 100} for i in range(30)],
        }
        summary = summarize_context_overflow(ctx, max_chars=1200, query="sqli signal evidence", max_items=4)
        self.assertTrue(summary["bounded"])
        self.assertIn("retained_keys", summary)
        self.assertIn("omitted_counts", summary)
        self.assertGreater(summary["omitted_counts"]["items"], 0)
        self.assertTrue(summary["high_signal_lines"])
        self.assertLess(len(json.dumps(summary)), 4000)

        b = _fake_brain()
        prompt = b._build_bounded_prompt(["A" * 20000, "B" * 20000], "bounded", max_chars=1200)
        self.assertLessEqual(len(prompt), 1200)
        self.assertIn("trimmed to context budget", prompt)
        self.assertIn("context_overflow_summary", prompt)
        self.assertIn("retained_keys", prompt)
        self.assertLessEqual(len(b._build_bounded_prompt(["X" * (MAX_PROMPT_CHARS * 2)], "x")), MAX_PROMPT_CHARS + 100)

    def test_no_full_recon_history_repeated_between_rounds(self):
        b = _fake_brain()
        b.configure_v7(enabled=True)
        prompts = []

        def fake_ask(prompt, title=None, model_override=None, tier="cheap", timeout=None):
            prompts.append(prompt)
            return json.dumps({"summary": "ok", "findings": [], "next_payloads": []})

        b.ask = fake_ask
        ctx = {
            "keyword": "FUZZ",
            "target": "http://t.example/app",
            "fuzz_in_url": True,
            "recon_history": [{"marker": "UNIQUE_RECON_HISTORY_MARKER", "body": "Z" * 3000}],
        }
        hits = [{"payload": "'", "status": 500, "length": 100, "signals": ["sql_error_signature:SQLITE_ERROR"]}]
        with v7_env(brain=True):
            b.analyze_round(dict(ctx), 1, hits, next_count=0)
            b.analyze_round(dict(ctx), 2, hits, next_count=0)
        self.assertEqual(len(prompts), 2)
        self.assertIn("CTX_DELTA", prompts[0])
        self.assertIn("CTX_DELTA", prompts[1])
        self.assertNotIn("UNIQUE_RECON_HISTORY_MARKER", prompts[1])
        self.assertLess(len(prompts[1]), len(prompts[0]))

    def test_intent_cache_canonical_aliases_and_persistent_analyze_round(self):
        k1 = canonical_intent_cache_key(
            "choose_next",
            {"url": "http://t.example/x", "objective": "find sqli", "parameter": "q", "param_location": "query", "history": [1, 2]},
        )
        k2 = canonical_intent_cache_key(
            "choose_next_test",
            {"target": "http://t.example/x", "goal": "find sqli", "param": "q", "location": "query", "history": [1, 2]},
        )
        self.assertEqual(k1, k2)
        k3 = canonical_intent_cache_key(
            "choose_next_test",
            {"target": "http://t.example/x", "goal": "find sqli", "param": "q", "location": "query", "history": [9]},
        )
        self.assertNotEqual(k1, k3)
        self.assertEqual(Brain.decision_cache_key("choose_next", {"target": "http://t.example/x"}),
                         Brain.decision_cache_key("choose_next_test", {"url": "http://t.example/x"}))

        with tempfile.TemporaryDirectory() as tmp:
            cache_path = os.path.join(tmp, "brain_cache.json")
            b1 = _fake_brain()
            b1.configure_v7(enabled=True, cache_path=cache_path)
            calls = []

            def fake_ask(prompt, title=None, model_override=None, tier="cheap", timeout=None):
                calls.append(prompt)
                return json.dumps({"summary": "cached", "findings": [{"title": "SQLi", "category": "sqli"}], "next_payloads": []})

            b1.ask = fake_ask
            ctx = {"keyword": "FUZZ", "target": "http://t.example/search", "goal": "find sqli"}
            hits = [{"payload": "'", "status": 500, "length": 100, "signals": ["sql_error_signature:SQLITE_ERROR"]}]
            with v7_env(brain=True):
                r1, _ = b1.analyze_round(dict(ctx), 1, hits, next_count=0)
                r1b, _ = b1.analyze_round(dict(ctx), 1, hits, next_count=0)
            self.assertEqual(len(calls), 1)
            self.assertTrue(r1b.get("cache_hit"))
            self.assertEqual(r1["summary"], "cached")
            self.assertTrue(os.path.exists(cache_path))

            b2 = _fake_brain()
            b2.ask = mock.Mock(side_effect=AssertionError("persistent analyze cache should be reused"))
            b2.configure_v7(enabled=True, cache_path=cache_path)
            with v7_env(brain=True):
                r2, _ = b2.analyze_round(dict(ctx), 1, hits, next_count=0)
            self.assertTrue(r2.get("cache_hit"))
            self.assertEqual(r2["summary"], "cached")
            b2.ask.assert_not_called()

        # Kind aliases can store/retrieve when v7 is on.
        b3 = _fake_brain()
        b3.configure_v7(enabled=True)
        with v7_env(brain=True):
            b3.store_decision("choose_next", {"target": "http://t.example/x", "param": "q"}, {"action": "stop"})
            got = b3.cached_decision("choose_next_test", {"url": "http://t.example/x", "parameter": "q"})
        self.assertEqual(got, {"action": "stop"})

    def test_v7_disabled_preserves_legacy_behavior(self):
        b = _fake_brain()
        b.configure_v7(enabled=False)
        prompts = []

        def fake_ask(prompt, title=None, model_override=None, tier="cheap", timeout=None):
            prompts.append(prompt)
            return json.dumps({
                "action": "send", "stage": "normal", "family": "sqli", "payload": "'",
                "technique": "t", "decision": "conditional_variant", "rationale": "r",
            })

        b.ask = fake_ask
        with v7_env(master=False):
            ctx = {"latest": {"status": 200, "baseline_like": True, "signals": []}}
            r1 = b.choose_next_test(ctx, ledger_entry={"steps": []})
            r2 = b.choose_next_test(ctx, ledger_entry={"steps": []})
        self.assertEqual(r1["action"], "send")
        self.assertEqual(r2["action"], "send")
        self.assertEqual(len(prompts), 2)
        self.assertNotIn("pre_triage", r1)
        self.assertEqual(b.v7_cache, {})


class SchedulerV7NewTests(unittest.TestCase):
    def test_phase_novelty_conditional_on_evidence_and_gaps(self):
        early_plain = select_exploration_phase(0, 10)
        early_evidence = select_exploration_phase(0, 10, evidence=3)
        middle_no_gap = select_exploration_phase(5, 10, evidence=1, pending_gaps=0)
        middle_gap = select_exploration_phase(5, 10, evidence=1, pending_gaps=3)
        late = select_exploration_phase(9, 10)
        for state in (early_plain, early_evidence, middle_no_gap, middle_gap, late):
            self.assertIn("novelty", state["allocations"])
            self.assertIn("novelty_allocation", state)
        self.assertGreater(early_plain["allocations"]["novelty"], early_evidence["allocations"]["novelty"])
        self.assertGreater(middle_gap["allocations"]["novelty"], middle_no_gap["allocations"]["novelty"])
        self.assertGreater(early_plain["allocations"]["novelty"], late["allocations"]["novelty"])
        self.assertGreater(early_plain["allocations"]["discovery"], early_plain["allocations"]["verification"])
        self.assertIn("novelty allocation", early_plain["rationale"])

    def test_chain_bound_evidence_provenance_dedup_and_activity(self):
        sched = ChainScheduler(["http://t.example"], max_depth=2, resource_budget={"max_tasks": 10, "max_requests": 20, "max_activity_entries": 5})
        unbound = {"finding_id": "f-str", "verified": True, "evidence_ids": ["ev1", "ev2"]}
        r = sched.check(unbound, {"url": "http://t.example/b"})
        self.assertFalse(r["allowed"])
        self.assertEqual(r["reason"], "prerequisite_missing_bound_evidence")

        verified = _verified_finding("f1", "http://t.example/a")
        cand = {
            "url": "http://t.example/b",
            "method": "POST",
            "stage": "xss_confirm",
            "parent_chain_ids": ["chain-parent"],
            "payload": "x",
            "evidence_refs": [{
                "request": {"method": "POST", "url": "http://t.example/b"},
                "response": {"status": 200, "body": "reflected"},
            }],
        }
        chk = sched.schedule_chain(verified, cand, depth=1)
        self.assertTrue(chk["allowed"])
        self.assertIn("chain_id", chk)
        prov = sched.provenance_records()
        self.assertEqual(len(prov), 1)
        rec = prov[0]
        self.assertEqual(rec["root_finding"], "f1")
        self.assertEqual(rec["parent_chain_ids"], ["chain-parent"])
        self.assertEqual(rec["depth"], 1)
        self.assertEqual(rec["target"], "http://t.example/b")
        self.assertIn("timestamps", rec)
        self.assertIn("created_at", rec["timestamps"])
        self.assertIn("request", rec["transition_evidence"]["prerequisite"][0])
        self.assertIn("response", rec["transition_evidence"]["prerequisite"][0])
        self.assertTrue(rec["transition_evidence"]["candidate"]["bound_evidence"])
        self.assertEqual(rec["status"], "scheduled")

        dup = sched.schedule_chain(verified, dict(cand))
        self.assertFalse(dup["allowed"])
        self.assertEqual(dup["reason"], "chain_duplicate")
        self.assertEqual(dup["dedup_key"], chk["dedup_key"])

        # Different stage is not deduplicated against the first chain.
        cand2 = dict(cand, stage="xss_verify")
        ok2 = sched.schedule_chain(verified, cand2, depth=1)
        self.assertTrue(ok2["allowed"])
        self.assertNotEqual(ok2["chain_id"], chk["chain_id"])

        # Activity log is serializable and bounded to configured max entries.
        activity = sched.activity()
        self.assertLessEqual(len(activity), 5)
        json.dumps(activity)
        snapshot = sched.snapshot()
        json.dumps(snapshot)
        self.assertIn("provenance", snapshot)

    def test_filter_behavior_planning_authorization_scope_and_research(self):
        trigger = detect_filter_behavior({"status": 403, "body": "Request blocked by WAF"})
        self.assertTrue(trigger["triggered"])
        self.assertIn("status_403", trigger["reasons"])
        self.assertFalse(detect_filter_behavior({"status": 200, "body": "ok"})["triggered"])

        sched = ChainScheduler(["http://t.example"])
        resp = {"status": 406, "body": "Not Acceptable: malicious input blocked", "url": "http://t.example/search?q=x"}
        unauth = sched.plan_filter_behavior_probes(resp, target_url="http://t.example/search?q=x", authorized=False)
        self.assertFalse(unauth["allowed"])
        self.assertEqual(unauth["reason"], "filter_probe_requires_authorization")
        self.assertEqual(unauth["probes"], [])
        self.assertEqual(unauth["network_sends"], 0)

        auth = sched.plan_filter_behavior_probes(
            resp, target_url="http://t.example/search?q=x",
            authorized={"authorized_test_environment": True}, limit=2,
        )
        self.assertTrue(auth["allowed"])
        self.assertEqual(len(auth["probes"]), 2)
        self.assertTrue(all(p["origin"] == "http://t.example" for p in auth["probes"]))
        self.assertTrue(all(p["non_destructive"] and not p["destructive"] for p in auth["probes"]))
        self.assertEqual(auth["network_sends"], 0)

        out_scope = sched.plan_filter_behavior_probes(
            resp, target_url="http://evil.example/search", authorized=True,
        )
        self.assertFalse(out_scope["allowed"])
        self.assertEqual(out_scope["reason"], "filter_probe_out_of_scope")

        research = sched.plan_waf_polyglot_research(
            target_url="http://t.example/search?q=x", response=resp, authorized=True, limit=3,
        )
        self.assertTrue(research["allowed"])
        self.assertTrue(research["bounded"])
        self.assertEqual(research["network_sends"], 0)
        self.assertFalse(research["destructive"])
        self.assertTrue(research["filter_behavior_probes"])
        self.assertTrue(research["polyglot_research"])
        self.assertLessEqual(len(research["filter_behavior_probes"]), 3)
        self.assertLessEqual(len(research["polyglot_research"]), 4)
        unauthorized_research = sched.plan_waf_polyglot_research(
            target_url="http://t.example/search?q=x", response=resp, authorized=False,
        )
        self.assertFalse(unauthorized_research["allowed"])
        self.assertEqual(unauthorized_research["polyglot_research"], [])
        self.assertEqual(unauthorized_research["network_sends"], 0)

    def test_adaptive_scheduler_exposes_activity_phase_novelty_gap_tasks_and_filter_tasks(self):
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
            sched = AdaptiveExplorationScheduler(
                ledger,
                target_url="http://t.example/search?q=FUZZ",
                resource_budget={"max_activity_entries": 8},
            )
            plan = sched.plan(
                iteration=5,
                total=10,
                evidence=0,
                filter_response={"status": 403, "body": "blocked by WAF", "url": "http://t.example/search?q=x"},
                authorized=True,
            )
            self.assertIn("phase", plan)
            self.assertIn("tasks", plan)
            self.assertIn("chain_scheduler", plan)
            self.assertIn("novelty_allocation", plan)
            self.assertGreater(plan["novelty_allocation"], 0.0)
            self.assertIn("novelty", plan["phase"]["allocations"])
            self.assertIn("gap_tasks", plan)
            self.assertTrue(any(t["source"] == "coverage_ledger" for t in plan["gap_tasks"]))
            self.assertTrue(any(t["source"] == "filter_behavior" for t in plan["tasks"]))
            self.assertTrue(all(t["gap_type"] == "filter_behavior_probe" for t in plan["tasks"] if t["source"] == "filter_behavior"))
            self.assertTrue(sched.activity())
            self.assertLessEqual(len(sched.activity()), 8)
            json.dumps(plan["activity_log"])
            self.assertEqual(len(plan["activity_log"]), len(sched.activity_log_entries()))
            self.assertTrue(sched.gap_tasks(limit=3))
            self.assertGreater(sched.novelty_allocation(), 0.0)
            # Unauthorized filter response yields no filter tasks.
            plan2 = sched.plan(
                iteration=5, total=10, evidence=0,
                filter_response={"status": 403, "body": "blocked", "url": "http://t.example/search?q=x"},
                authorized=False,
            )
            self.assertFalse(any(t["source"] == "filter_behavior" for t in plan2["tasks"]))
            # Existing plan contract keys remain.
            self.assertEqual(set(("phase", "tasks", "chain_scheduler")).issubset(plan2.keys()), True)

    def test_chain_schedule_via_adaptive_and_regression_reasons(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = CoverageLedger(os.path.join(tmp, "cl.json"), target="http://t.example/")
            sched = AdaptiveExplorationScheduler(ledger, target_url="http://t.example/")
            verified = _verified_finding("f1", "http://t.example/a")
            out = sched.can_chain(verified, {"url": "http://t.example/b"}, depth=1, consume=True)
            self.assertTrue(out["allowed"])
            self.assertTrue(sched.activity())
            json.dumps(sched.activity())
            # Regression of legacy rejection reasons.
            self.assertEqual(sched.can_chain({"verified": False}, {"url": "http://t.example/b"})["reason"], "prerequisite_not_verified")
            self.assertEqual(sched.can_chain({"verified": True}, {"url": "http://t.example/b"})["reason"], "prerequisite_missing_bound_evidence")
            self.assertEqual(sched.can_chain(verified, {"url": "http://evil.example/b"})["reason"], "chain_candidate_out_of_scope")
            self.assertEqual(sched.can_chain(verified, {"url": "http://t.example/c"}, depth=3)["reason"], "chain_depth_exceeded")


if __name__ == "__main__":
    unittest.main()
