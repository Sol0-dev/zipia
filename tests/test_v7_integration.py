"""Integration checks for the consolidated ZIPIA v7 modules and runtime hooks."""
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

import zipia
import zipia_coverage
import zipia_discovery
import zipia_evidence
import zipia_state
from zipia import ZipiaTaskEngine, _v7_init_state_store, _v7_state_snapshot
from zipia_mapping import map_target_surface


@contextlib.contextmanager
def v7_env(master=True, **features):
    env = {k: v for k, v in os.environ.items() if not k.startswith("ZIPIA_V7")}
    env["ZIPIA_V7"] = "1" if master else "0"
    for feat, val in features.items():
        env[f"ZIPIA_V7_{feat.upper()}"] = "1" if val else "0"
    with mock.patch.dict(os.environ, env, clear=True):
        yield


class CanonicalModuleIntegrationTests(unittest.TestCase):
    def test_runtime_rebinds_canonical_modules(self):
        self.assertIs(zipia.CoverageLedger, zipia_coverage.CoverageLedger)
        self.assertIs(zipia_discovery.CoverageLedger, zipia_coverage.CoverageLedger)
        with v7_env(evidence=True):
            for name in (
                "evaluate_evidence",
                "assign_promotion_tier",
                "apply_evidence_intelligence",
                "merge_findings",
                "normalize_finding",
                "baseline_drift_check",
                "OutcomeFeedbackStore",
                "root_cause_key",
            ):
                fn = getattr(zipia, name)
                self.assertIs(getattr(fn, "_canonical", fn), getattr(zipia_evidence, name), name)
        # New evidence confidence helpers are exposed on the main module too.
        for name in ("confidence_level", "classify_confidence_level", "retest_anomaly", "precision_summary"):
            self.assertTrue(hasattr(zipia, name), name)

    def test_state_store_init_and_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            store, migration = _v7_init_state_store(tmp, legacy_root=tmp)
            self.assertEqual(store.state_dir, os.path.abspath(os.path.join(tmp, "state")))
            self.assertIsInstance(migration, dict)
            store.save_testability({"decisions": []})
            store.checkpoint_task("t1", status="in_progress", phase="map")
            snap = _v7_state_snapshot(store, recovered_tasks=0)
            self.assertEqual(snap["tasks"]["total"], 1)
            self.assertTrue(snap["artifacts"]["testability"]["exists"])
            self.assertEqual(snap["artifacts"]["coverage_ledger"]["path"], store.coverage_ledger_path)

    def test_task_engine_checkpoints_and_mirrors_state(self):
        with tempfile.TemporaryDirectory() as tmp, v7_env(testability=True, coverage=True):
            store, _ = _v7_init_state_store(tmp)
            engine = object.__new__(ZipiaTaskEngine)
            engine.work_root = tmp
            engine.args = SimpleNamespace(v7_phase="")
            engine.primary = SimpleNamespace(authenticated=False, cookies={}, headers={})
            engine.testability_ledger = None
            engine.coverage_ledger = zipia_coverage.CoverageLedger(
                os.path.join(tmp, "coverage_ledger.json"), target="http://t.example/"
            )
            engine._findings_store_ref = None
            engine.state_store = store
            res = engine(
                {"id": "i:skip", "data": {"direction": "fuzz", "target": "http://t.example/logout?q=FUZZ", "method": "GET"}},
                None,
            )
            self.assertEqual(res["status"], "skipped")
            task = store.get_task("intent:i:skip")
            self.assertIsNotNone(task)
            self.assertEqual(task["status"], "skipped")
            self.assertTrue(store.exists("testability"))
            self.assertTrue(store.exists("task_state"))
            # Successful dispatch path marks the intent completed and mirrors coverage.
            engine._run_dispatch = lambda intent, worker: {
                "status": "completed",
                "summary": "ok",
                "facts": [],
                "assets": [{"url": "http://t.example/api", "method": "GET", "tested": True, "params": []}],
                "findings": [],
            }
            res2 = engine(
                {"id": "i:ok", "data": {"direction": "map", "target": "http://t.example/api", "method": "GET"}},
                None,
            )
            self.assertEqual(res2["status"], "completed")
            self.assertEqual(store.get_task("intent:i:ok")["status"], "completed")
            self.assertTrue(store.exists("coverage_ledger"))

    def test_cross_endpoint_root_cause_groups_affected_endpoints(self):
        def proof(url, param="q"):
            return {
                "title": "SQL injection",
                "category": "sqli",
                "severity": "high",
                "confidence": 0.85,
                "payload": url + "'",
                "evidence": "HTTP 500 SQLITE_ERROR",
                "evidence_refs": [{
                    "purpose": "proof",
                    "verified": True,
                    "request": {"method": "GET", "url": url, "headers": {}},
                    "response": {"status": 500, "length": 40, "body": "SQLITE_ERROR", "headers": {}},
                }],
                "data": {"param": param, "location": "query"},
            }

        items = [proof(f"http://t.example/api/e{i}?{param}='", param) for i, param in enumerate(["q", "q", "q", "q", "id"])]
        merged = zipia_evidence.merge_findings([], items)
        self.assertEqual(len(merged), 2)
        q_finding = next(f for f in merged if f["root_cause_key"].startswith("sqli|q"))
        self.assertEqual(len(q_finding["affected_endpoints"]), 4)
        self.assertEqual(len(q_finding["occurrences"]), 4)


class VerifierRegressionTests(unittest.TestCase):
    def test_coverage_skipped_does_not_complete_and_tasks_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = zipia_coverage.CoverageLedger(os.path.join(tmp, "cl.json"), target="http://t.example/search?q=FUZZ")
            ledger.record_mapping({"endpoints": [{"method": "GET", "url": "http://t.example/search", "path": "/search", "params": [{"name": "q", "location": "query"}]}]})
            for cat in ("sqli", "xss", "ssti"):
                res = ledger.record_execution(
                    url="http://t.example/search", method="GET", path="/search",
                    param="q", location="query", category=cat, status="skipped",
                )
                self.assertFalse(res.get("executed"))
            self.assertFalse(ledger.completion()["complete"])
            tasks = ledger.generate_gap_tasks(limit=100, phase="early")
            self.assertTrue(tasks)
            key = tasks[0]["dedupe_key"]
            released = ledger.release_gap_task(key, reason="planner_rejected")
            self.assertEqual(released["status"], "released")
            self.assertTrue(ledger.generate_gap_tasks(limit=100, phase="early"))

    def test_discovery_gate_budget_and_openapi_and_exposure_safety(self):
        from zipia_mapping import (
            DiscoveryCandidateGate,
            compare_openapi_observed,
            inventory_exposure_candidates,
        )

        gate = DiscoveryCandidateGate(
            "http://t.example", request_budget=1,
            probe=lambda u: {"status": 200, "reachable": True},
        )
        self.assertIsNone(gate.admit({"url": "http://t.example/api/a"}, source="js_route"))
        self.assertLessEqual(gate.budget["used"], 1)
        diff = compare_openapi_observed(
            [{"method": "GET", "url": "http://t.example/api/unreachable"}],
            [{"method": "GET", "url": "http://t.example/api/unreachable", "status": 404}],
        )
        self.assertEqual(diff["summary"]["documented_only"], 1)
        self.assertEqual(diff["summary"]["matched"], 0)
        exp = inventory_exposure_candidates(
            "https://t.example", candidates=["/docs/"],
            probe=lambda u, **k: {"status": 200, "headers": {"content-type": "text/html"}, "body": "<html>spa</html>"},
            max_probes=2,
        )
        self.assertFalse(exp["verified"])

    def test_evidence_rejects_weak_observed_hits_and_legacy_flag_off(self):
        from zipia_evidence import evaluate_evidence

        ev_base = evaluate_evidence(
            {"title": "SQLi", "category": "sqli", "payload": "'"},
            observed_hit={"status": 200, "baseline_like": True, "signals": [], "payload": "'", "url": "http://t.example/x"},
        )
        self.assertFalse(ev_base["confirmed"])
        ev_404 = evaluate_evidence(
            {"title": "SQLi", "category": "sqli", "payload": "'"},
            observed_hit={"status": 404, "signals": ["sql_error_signature:X"], "payload": "'", "url": "http://t.example/x"},
        )
        self.assertFalse(ev_404["confirmed"])
        ev_mismatch = evaluate_evidence(
            {"title": "SQLi", "category": "sqli", "payload": "'"},
            observed_hit={"status": 500, "signals": ["sql_error_signature:X"], "payload": "other", "url": "http://t.example/x"},
        )
        self.assertFalse(ev_mismatch["confirmed"])
        with v7_env(master=False):
            off = zipia.evaluate_evidence({"title": "X", "category": "xss", "payload": "<x>"})
            self.assertNotIn("confidence_level", off)

    def test_testability_score_feedback_and_observability(self):
        from zipia_mapping import decide_testability

        d1 = decide_testability(
            {"url": "http://t.example/api?id=1", "method": "GET", "param": "id", "location": "query"},
            scope_origins=["http://t.example"],
        )
        self.assertEqual(d1.decision, "TEST")
        self.assertGreater(d1.score, 0)
        self.assertTrue(d1.reasons)
        d2 = decide_testability(
            {"url": "http://t.example/api?id=1", "method": "GET"},
            scope_origins=["http://t.example"], context={"historical_feedback": -4},
        )
        self.assertEqual(d2.decision, "DEFER")
        self.assertIn("historical_low_precision", d2.codes)
        d3 = decide_testability(
            {"url": "http://t.example/api?id=1", "method": "GET"},
            scope_origins=["http://t.example"], context={"observable": False},
        )
        self.assertEqual(d3.decision, "DEFER")
        self.assertIn("not_observable", d3.codes)

    def test_new_fullstack_web_workspace_wired(self):
        import zipia_web

        self.assertIs(zipia_discovery.build_graph_html, zipia_web.build_graph_html)
        self.assertIs(zipia_discovery.start_graph_server, zipia_web.start_graph_server)
        self.assertIs(zipia_discovery.graph_ui_payload, zipia_web.graph_ui_payload)
        html = zipia_discovery.build_graph_html({"nodes": [], "edges": []}, target_url="http://t.example/", version="v7")
        for needle in ("Overview", "Graph", "Findings &amp; Leads", "Coverage", "Activity", "Evidence &amp; State"):
            self.assertIn(needle, html)


class MappingHistoricalIntegrationTests(unittest.TestCase):
    def test_map_target_surface_reports_subdomains_historical_diff(self):
        import requests

        class Resp:
            def __init__(self, status, text, headers, url):
                self.status_code = status
                self.text = text
                self.headers = headers
                self.url = url
                self.content = text.encode("utf-8")

            def close(self):
                pass

        def fake_get(self, url, **kwargs):
            if url.endswith("/static/app.js"):
                return Resp(200, "fetch('/api/users')", {"content-type": "application/javascript"}, url)
            if url.rstrip("/") == "http://t.example":
                return Resp(200, '<html><script src="/static/app.js"></script></html>', {"content-type": "text/html"}, url)
            if url.endswith("/api/historical"):
                return Resp(404, "not found", {"content-type": "text/plain"}, url)
            return Resp(404, "not found", {"content-type": "text/plain"}, url)

        with tempfile.TemporaryDirectory() as tmp:
            hist = os.path.join(tmp, "hist.txt")
            with open(hist, "w", encoding="utf-8") as fh:
                fh.write("/api/historical\n/api/removed\n")
            with v7_env(discovery=True, testability=False):
                with mock.patch.object(requests.Session, "get", fake_get):
                    sm = map_target_surface(
                        {"url": "http://t.example/search?q=FUZZ", "method": "GET", "keyword": "FUZZ"},
                        timeout=2,
                        max_pages=3,
                        max_endpoints=12,
                        max_targets=4,
                        request_budget=40,
                        scope_origins=["http://t.example"],
                        historical_urls=hist,
                    )
        disc = sm["discovery"]
        self.assertIn("subdomains", disc)
        self.assertIn("historical", disc)
        self.assertEqual(disc["historical"]["urls"], ["http://t.example/api/historical", "http://t.example/api/removed"])
        diff = disc["historical_diff"]
        self.assertIn("summary", diff)
        self.assertGreaterEqual(diff["summary"]["historical"], 2)
        self.assertGreaterEqual(disc["summary"]["historical_urls"], 2)
        self.assertGreaterEqual(disc["summary"]["subdomains"], 1)


if __name__ == "__main__":
    unittest.main()
