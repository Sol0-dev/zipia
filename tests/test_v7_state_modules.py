#!/usr/bin/env python3
"""Tests for the standalone ZIPIA v7 state, coverage and evidence modules."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import zipia_coverage
import zipia_evidence
import zipia_state
from zipia_coverage import CoverageLedger, TEST_CLASS_MATRIX
from zipia_evidence import (
    BaselineTracker,
    OutcomeFeedbackStore,
    apply_evidence_intelligence,
    assign_promotion_tier,
    baseline_drift_check,
    cheap_anomaly_retest,
    classify_confidence_level,
    compute_precision,
    confidence_level,
    enforce_baseline_drift_protection,
    evaluate_evidence,
    finding_bound_evidence,
    independent_corroboration,
    merge_findings,
    normalize_finding,
    oracle_corroboration,
    precision_summary,
    record_reproduction,
    record_retest_feedback,
    reproduction_history,
    retest_anomaly,
    root_cause_key,
)
from zipia_state import (
    ARTIFACTS,
    StateStore,
    atomic_read_json,
    atomic_write_json,
    migrate_state,
)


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
                "response": {
                    "status": 500,
                    "length": 40,
                    "body": "SQLITE_ERROR near query",
                    "headers": {"Content-Type": "text/plain"},
                },
            }
        ],
        "data": {"param": "q", "location": "query"},
    }
    f.update(extra)
    return f


class StateStoreTests(unittest.TestCase):
    def test_atomic_json_write_read_and_schema(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "nested", "state.json")
            atomic_write_json(path, {"b": 2, "a": 1}, schema_version=zipia_state.SCHEMA_VERSION)
            self.assertTrue(os.path.exists(path))
            data = atomic_read_json(path)
            self.assertEqual(data["a"], 1)
            self.assertEqual(data["schema_version"], 1)
            leftovers = [n for n in os.listdir(os.path.dirname(path)) if n.endswith(".tmp")]
            self.assertEqual(leftovers, [])
            # Corrupt file -> default, never raises.
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("{broken")
            self.assertEqual(atomic_read_json(path, default={"fallback": True}), {"fallback": True})
            self.assertIsNone(atomic_read_json(os.path.join(tmp, "missing.json")))

    def test_store_explicit_paths_and_five_accessors(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = {name: os.path.join(tmp, "custom", f"{name}.json") for name in ARTIFACTS}
            paths["coverage"] = os.path.join(tmp, "custom", "coverage_ledger.json")
            store = StateStore(paths=paths)
            self.assertEqual(store.testability_path, paths["testability"])
            self.assertEqual(store.coverage_ledger_path, paths["coverage"])
            self.assertEqual(store.outcome_ledger_path, paths["outcome_ledger"])
            self.assertEqual(store.novelty_cache_path, paths["novelty_cache"])
            self.assertEqual(store.task_state_path, paths["task_state"])
            self.assertTrue(store.save_testability({"decisions": [{"decision": "TEST"}]}))
            self.assertTrue(store.save_coverage_ledger({"endpoints": {}}))
            self.assertTrue(store.save_outcome_ledger({"records": [{"outcome": "confirmed"}]}))
            self.assertTrue(store.save_novelty_cache({"entries": {"k": 1}}))
            self.assertTrue(store.save_task_state({"tasks": {}}))
            for name in ARTIFACTS:
                self.assertTrue(store.exists(name))
            self.assertEqual(store.testability()["decisions"][0]["decision"], "TEST")
            self.assertEqual(store.coverage()["schema_version"], 1)
            self.assertEqual(store.outcomes()["records"][0]["outcome"], "confirmed")
            self.assertEqual(store.novelty()["entries"]["k"], 1)
            self.assertEqual(store.tasks()["kind"], "zipia_task_state")

    def test_state_dir_defaults_and_task_checkpoint_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(tmp)
            for name in ARTIFACTS:
                self.assertEqual(
                    os.path.basename(store.artifact_path(name)),
                    zipia_state.ARTIFACT_FILENAMES[name],
                )
            store.checkpoint_task(
                "t1",
                status="in_progress",
                phase="scan",
                progress=0.25,
                intent={"direction": "fuzz"},
                metadata={"round": 1},
                now=1000,
            )
            store.checkpoint_task("t2", status="completed", result={"ok": True}, now=1001)
            store.checkpoint_task("t3", status="in_progress", phase="verify", now=1001)
            task = store.get_task("t1")
            self.assertEqual(task["status"], "in_progress")
            self.assertEqual(task["progress"], 0.25)
            self.assertEqual(task["metadata"]["round"], 1)
            self.assertEqual(task["checkpoints"], 1)

            interrupted = store.record_interrupted_tasks(reason="sigterm", now=1002)
            self.assertEqual({t["task_id"] for t in interrupted}, {"t1", "t3"})
            state = store.task_state()
            self.assertEqual(state["tasks"]["t1"]["status"], "interrupted")
            self.assertEqual(state["tasks"]["t2"]["status"], "completed")
            self.assertTrue(state["interrupted"])

            # Fresh store (reload from disk) and stale recovery.
            store2 = StateStore(tmp)
            recovered = store2.recover_interrupted_tasks(max_age_seconds=0, now=1010)
            self.assertEqual({t["task_id"] for t in recovered}, {"t1", "t3"})
            self.assertTrue(all(t["status"] == "pending" for t in recovered))
            self.assertEqual(store2.get_task("t1")["resume_count"], 1)
            self.assertEqual(store2.get_task("t3")["attempts"], 1)

    def test_resume_stale_only_older_than_threshold(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(tmp)
            store.checkpoint_task("old", status="in_progress", now=1000)
            store.checkpoint_task("new", status="in_progress", now=1100)
            resumed = store.resume_stale_tasks(max_age_seconds=50, now=1100)
            self.assertEqual([t["task_id"] for t in resumed], ["old"])
            self.assertEqual(store.get_task("old")["status"], "pending")
            self.assertEqual(store.get_task("new")["status"], "in_progress")

    def test_migration_backfill_from_legacy_filenames(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "findings"), exist_ok=True)
            os.makedirs(os.path.join(tmp, "brain"), exist_ok=True)
            with open(os.path.join(tmp, "testability_ledger.json"), "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "schema_version": 1,
                        "kind": "zipia_testability_ledger",
                        "decisions": [{"decision": "DEFER"}],
                        "deferred": [{"candidate": {"url": "http://t.example/a"}}],
                    },
                    fh,
                )
            with open(os.path.join(tmp, "findings", "outcome_feedback.json"), "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "schema_version": 1,
                        "kind": "zipia_outcome_feedback",
                        "records": [{"outcome": "confirmed", "category": "sqli"}],
                    },
                    fh,
                )
            with open(os.path.join(tmp, "brain", "decision_cache.json"), "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "schema_version": 1,
                        "kind": "zipia_decision_cache",
                        "entries": {"analyze_round:abc": {"decision": {"x": 1}}},
                    },
                    fh,
                )
            store = StateStore(tmp)
            report = store.migrate()
            self.assertEqual(set(report["migrated"]), {"testability", "outcome_ledger", "novelty_cache"})
            self.assertTrue(store.exists("testability"))
            self.assertTrue(store.exists("outcome_ledger"))
            self.assertTrue(store.exists("novelty_cache"))
            testability = store.testability()
            self.assertEqual(testability["decisions"][0]["decision"], "DEFER")
            self.assertEqual(testability["migrated_from"], "testability_ledger.json")
            outcomes = store.outcome_ledger()
            self.assertEqual(outcomes["kind"], "zipia_outcome_ledger")
            self.assertEqual(outcomes["records"][0]["outcome"], "confirmed")
            novelty = store.novelty_cache()
            self.assertEqual(novelty["kind"], "zipia_novelty_cache")
            self.assertIn("analyze_round:abc", novelty["entries"])
            # Legacy files remain in place (copy/backfill, not delete).
            self.assertTrue(os.path.exists(os.path.join(tmp, "testability_ledger.json")))
            # Second run skips existing destinations.
            report2 = store.migrate()
            self.assertEqual(report2["migrated"], {})
            self.assertEqual(report2["skipped"]["testability"]["reason"], "destination_exists")
            # Standalone wrapper works with explicit state dir.
            with tempfile.TemporaryDirectory() as tmp2:
                store2 = StateStore(tmp2)
                store2.save_testability({"decisions": []})
                rep = migrate_state(tmp2, legacy_root=tmp)
                self.assertIn("outcome_ledger", rep["migrated"])
                self.assertEqual(rep["skipped"]["testability"]["reason"], "destination_exists")


class CoverageLedgerTests(unittest.TestCase):
    def _map_all_locations(self):
        return {
            "origin": "http://t.example",
            "endpoints": [
                {
                    "method": "POST",
                    "url": "http://t.example/api/items?filter=1",
                    "path": "/api/items",
                    "sources": ["seed"],
                    "risk_score": 60,
                    "params": [
                        {"name": "filter", "location": "query", "tags": ["search"]},
                        {"name": "item_id", "location": "path"},
                        {"name": "payload", "location": "json"},
                        {"name": "title", "location": "form"},
                        {"name": "X-Api-Key", "location": "header"},
                        {"name": "session", "location": "cookie"},
                    ],
                },
                {
                    "method": "GET",
                    "url": "http://t.example/admin",
                    "path": "/admin",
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

    def test_six_locations_required_matrix_and_completion(self):
        self.assertEqual(set(TEST_CLASS_MATRIX), {"query", "path", "json", "form", "header", "cookie"})
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "coverage_ledger.json")
            ledger = CoverageLedger(path, target="http://t.example/api/items?filter=FUZZ")
            ledger.record_mapping(
                self._map_all_locations(),
                auth_contexts=[{"name": "primary", "authenticated": True, "required": True}],
            )
            locations = {p["location"] for p in ledger.data["parameters"].values()}
            self.assertEqual(locations, {"query", "path", "json", "form", "header", "cookie"})
            self.assertTrue(ledger.data["headers"]["x-api-key"]["tested"] is False)
            self.assertTrue(ledger.data["cookies"]["session"]["tested"] is False)
            self.assertIn("x-trace", ledger.data["headers"])
            self.assertFalse(ledger.is_complete())
            gaps = ledger.gaps()
            gap_types = {g["type"] for g in gaps}
            self.assertIn("parameter_unexecuted", gap_types)
            self.assertIn("category_untested", gap_types)
            self.assertIn("header_untested", gap_types)
            self.assertIn("cookie_untested", gap_types)
            self.assertIn("auth_context_missing", gap_types)
            # Required matrix categories are represented in gaps.
            cats_by_param = {
                (g["location"], g["category"])
                for g in gaps
                if g["type"] == "category_untested" and g.get("category")
            }
            self.assertIn(("json", "nosql"), cats_by_param)
            self.assertIn(("form", "csrf"), cats_by_param)
            self.assertIn(("header", "crlf"), cats_by_param)
            self.assertIn(("cookie", "authz"), cats_by_param)

            # Execute every parameter/test class, headers, cookies and auth context.
            for p in list(ledger.data["parameters"].values()):
                for cat in p["required_categories"]:
                    ledger.record_execution(
                        url=p["url"],
                        method=p["method"],
                        path=p["path"] if "path" in p else "/api/items",
                        param=p["name"],
                        location=p["location"],
                        category=cat,
                        auth_context="primary",
                        status="executed",
                    )
                ledger.record_verification(
                    verified=True,
                    url=p["url"],
                    method=p["method"],
                    path="/api/items",
                    param=p["name"],
                    location=p["location"],
                    category=p["required_categories"][0],
                    auth_context="primary",
                    promotion_tier="confirmed",
                )
            # Close remaining header/cookie categories and anonymous context.
            for hname in ["x-api-key", "x-trace"]:
                for cat in TEST_CLASS_MATRIX["header"]:
                    ledger.record_execution(
                        url="http://t.example/api/items",
                        method="POST",
                        path="/api/items",
                        param=ledger.data["headers"][hname]["name"],
                        location="header",
                        category=cat,
                        auth_context="primary",
                    )
            for cat in TEST_CLASS_MATRIX["cookie"]:
                ledger.record_execution(
                    url="http://t.example/api/items",
                    method="POST",
                    path="/api/items",
                    param="session",
                    location="cookie",
                    category=cat,
                    auth_context="primary",
                )
            # Anonymous + primary auth contexts both need execution.
            for ep in list(ledger.data["endpoints"].values()):
                ledger.record_execution(
                    url=ep["url"],
                    method=ep["method"],
                    path=ep["path"],
                    category="generic",
                    auth_context="anonymous",
                )
                ledger.record_execution(
                    url=ep["url"],
                    method=ep["method"],
                    path=ep["path"],
                    category="generic",
                    auth_context="primary",
                )
            ledger.data["headers"]["x-trace"]["tested"] = True
            # Ensure all header/cookie category gaps closed via execution above.
            completion = ledger.completion()
            self.assertTrue(completion["complete"], completion)
            self.assertTrue(ledger.is_complete())
            self.assertTrue(ledger.summary()["complete"])

    def test_gap_task_dedup_persistence_recovery_and_completion_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "cl.json")
            ledger = CoverageLedger(path, target="http://t.example/search?q=FUZZ")
            ledger.record_mapping(
                {
                    "endpoints": [
                        {
                            "method": "GET",
                            "url": "http://t.example/search",
                            "path": "/search",
                            "params": [{"name": "q", "location": "query", "tags": ["search"]}],
                            "request_headers": ["X-Api-Key"],
                        }
                    ]
                },
                auth_contexts=[{"name": "primary", "authenticated": True, "required": True}],
            )
            tasks = ledger.generate_gap_tasks(limit=20, phase="early")
            self.assertTrue(tasks)
            self.assertTrue(all(t["source"] == "coverage_ledger" for t in tasks))
            self.assertTrue(all(t["dedupe_key"].startswith("coverage:") for t in tasks))
            self.assertIn("tasks", ledger.to_dict())
            # Second call in-process and after reload does not duplicate active tasks.
            self.assertEqual(ledger.generate_gap_tasks(limit=20, phase="early"), [])
            reloaded = CoverageLedger(path)
            self.assertEqual(reloaded.generate_gap_tasks(limit=20, phase="early"), [])

            # Mark an issued task in progress, interrupt, recover, then re-issue.
            first_key = tasks[0]["dedupe_key"]
            ledger.checkpoint_task(first_key, status="in_progress", phase="early")
            interrupted = ledger.record_interrupted_tasks([first_key], reason="crash", now=1000)
            self.assertEqual(len(interrupted), 1)
            self.assertEqual(interrupted[0]["status"], "interrupted")
            # Not recovered yet -> still deduped (interrupted included? default
            # generate includes interrupted only once recovered/eligible, so
            # explicitly recover first).
            recovered = ledger.recover_interrupted_tasks(now=1010)
            self.assertEqual(len(recovered), 1)
            self.assertEqual(recovered[0]["status"], "recovered")
            reissued = ledger.generate_gap_tasks(limit=20, phase="early")
            self.assertTrue(reissued)
            self.assertEqual(reissued[0]["gap_id"], tasks[0]["gap_id"])
            self.assertEqual(ledger.data["tasks"][first_key]["attempts"], 2)

            # Complete one task/status API.
            completed = ledger.record_task_status(first_key, "completed", note="done")
            self.assertEqual(completed["status"], "completed")
            # Clearing a task via record_execution with gap_id.
            ledger.record_execution(
                url="http://t.example/search",
                method="GET",
                path="/search",
                param="q",
                location="query",
                category="sqli",
                gap_id=first_key,
            )
            self.assertGreaterEqual(ledger.summary()["tasks"]["completed"], 1)

    def test_existing_compatibility_api(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "coverage_ledger.json")
            ledger = CoverageLedger(path, target="http://t.example/search?q=FUZZ")
            ledger.record_mapping(
                {
                    "origin": "http://t.example",
                    "endpoints": [
                        {
                            "id": "ep1",
                            "method": "GET",
                            "url": "http://t.example/api/items?id=1",
                            "path": "/api/items",
                            "sources": ["seed"],
                            "risk_score": 50,
                            "params": [
                                {
                                    "name": "id",
                                    "location": "query",
                                    "source": "seed",
                                    "tags": ["bola-candidate", "object-id"],
                                }
                            ],
                            "request_headers": ["X-Api-Key"],
                            "response_headers": ["X-Trace"],
                        }
                    ],
                },
                auth_contexts=[{"name": "primary", "authenticated": True, "required": True}],
            )
            summary = ledger.summary()
            self.assertEqual(summary["endpoints"]["total"], 1)
            self.assertEqual(summary["parameters"]["total"], 1)
            tasks = ledger.generate_gap_tasks(limit=20, phase="early")
            param_task = next(t for t in tasks if t["gap_type"] == "parameter_unexecuted")
            self.assertEqual(param_task["param"], "id")
            self.assertEqual(param_task["location"], "query")
            self.assertEqual(param_task["direction"], "authz")
            self.assertIn("FUZZ", param_task["target"])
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
            param = list(ledger.data["parameters"].values())[0]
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
                finding={
                    "verified": True,
                    "category": "authz",
                    "identity": "primary",
                    "promotion_tier": "confirmed",
                },
            )
            self.assertEqual(
                list(ledger.data["parameters"].values())[0]["verification_status"], "verified"
            )
            reloaded = CoverageLedger(path)
            self.assertEqual(reloaded.summary()["parameters"]["verified"], 1)
            self.assertTrue(reloaded.data["history"])


class EvidenceIntelligenceTests(unittest.TestCase):
    def test_confidence_levels_and_promotion_compatibility(self):
        unsupported = {
            "title": "Reflected XSS",
            "category": "xss",
            "severity": "medium",
            "confidence": 0.95,
            "payload": "<script>",
            "evidence": "page changed",
        }
        ev = evaluate_evidence(unsupported)
        self.assertFalse(ev["supported"])
        self.assertFalse(ev["confirmed"])
        self.assertEqual(ev["promotion_tier"], "lead")
        self.assertEqual(ev["confidence_level"], "lead")
        self.assertEqual(classify_confidence_level(ev), "lead")

        single = _proof_finding()
        ev_single = evaluate_evidence(single)
        self.assertTrue(ev_single["confirmed"])
        self.assertEqual(ev_single["confidence_level"], "likely")
        tiered_single = assign_promotion_tier(single, ev_single)
        self.assertEqual(tiered_single["confidence_level"], "likely")
        self.assertTrue(tiered_single["verified"])
        self.assertIn(tiered_single["promotion_tier"], ("observed", "corroborated", "confirmed"))
        self.assertIn("root_cause_key", tiered_single)
        self.assertEqual(canonical_confidence(tiered_single), "likely")

        # Strong deterministic signal / independent corroboration -> confirmed.
        hit = {
            "payload": "'",
            "status": 500,
            "length": 80,
            "body_snippet": "SQLITE_ERROR",
            "url": "http://t.example/search?q='",
            "target_method": "GET",
            "signals": ["sql_error_signature:SQLITE_ERROR"],
        }
        ev_hit = evaluate_evidence(
            {"title": "SQL injection", "category": "sqli", "payload": "'", "evidence": "error"},
            observed_hit=hit,
        )
        self.assertEqual(ev_hit["promotion_tier"], "confirmed")
        self.assertEqual(ev_hit["confidence_level"], "confirmed")

        corroborated = _proof_finding(payload="' OR 1=1--")
        corroborated["confidence"] = 0.6
        corroborated["evidence_refs"].append(
            {
                "purpose": "proof",
                "verified": True,
                "payload": "1' AND '1'='1",
                "request": {"method": "GET", "url": "http://t.example/search?q=1%27", "headers": {}},
                "response": {
                    "status": 500,
                    "length": 42,
                    "body": "SQLITE_ERROR near id",
                    "headers": {},
                },
            }
        )
        corr = independent_corroboration(corroborated)
        self.assertTrue(corr["corroborated"])
        self.assertGreaterEqual(corr["independent_count"], 2)
        ev_corr = evaluate_evidence(corroborated)
        self.assertEqual(ev_corr["confidence_level"], "confirmed")
        tiered = assign_promotion_tier(corroborated, ev_corr)
        self.assertTrue(tiered["verified"])
        self.assertIn(tiered["promotion_tier"], zipia_evidence.PROMOTION_TIERS)
        self.assertIn("evidence_evaluation", tiered)

        # Explicit oracle corroboration.
        oc = oracle_corroboration(
            {"title": "SSRF", "category": "ssrf"},
            [{"name": "oast", "confirmed": True}, {"name": "differential", "confirmed": True}],
        )
        self.assertTrue(oc["oracle_corroborated"])
        self.assertEqual(oc["independent_count"], 2)

    def test_precision_tracking_and_retest_feedback(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "outcome_ledger.json")
            store = OutcomeFeedbackStore(path)
            store.record(category="sqli", technique="error", outcome="confirmed", confidence_level="confirmed")
            store.record(category="sqli", technique="error", outcome="confirmed", confidence_level="confirmed")
            store.record(category="xss", technique="reflection", outcome="false_positive", confidence_level="lead")
            store.record(category="xss", technique="reflection", outcome="not_reproducible", confidence_level="lead")
            store.record(category="lfi", outcome="failed")  # ignored by precision denominator
            self.assertEqual(store.summary()["precision"], 0.5)
            prec = store.precision_summary()
            self.assertEqual(prec["confirmed"], 2)
            self.assertEqual(prec["false_positive"], 2)
            self.assertEqual(prec["denominator"], 4)
            self.assertEqual(prec["precision"], 0.5)
            self.assertEqual(prec["by_category"]["sqli"]["precision"], 1.0)
            self.assertEqual(prec["by_category"]["xss"]["precision"], 0.0)
            self.assertEqual(compute_precision(store.records)["precision"], 0.5)
            self.assertEqual(precision_summary(path and store)["confirmed"], 2)
            reloaded = OutcomeFeedbackStore(path)
            self.assertEqual(reloaded.precision_summary()["precision"], 0.5)
            self.assertEqual(
                compute_precision([{"outcome": "confirmed"}, {"outcome": "false_positive"}])["precision"],
                0.5,
            )
            self.assertEqual(compute_precision([])["precision"], 0.0)

            # Retest feedback records into store and finding.
            finding = _proof_finding()
            result = {
                "attempts": 2,
                "reproduced": True,
                "baseline_drift": False,
                "responses": [{"status": 500}, {"status": 500}],
                "reasons": ["retest_consistent"],
                "outcome": "confirmed",
            }
            entry = record_retest_feedback(store, finding, result)
            self.assertEqual(entry["outcome"], "confirmed")
            self.assertEqual(entry["source"], "retest")
            self.assertTrue(finding["retest_feedback"])
            self.assertEqual(finding["reproduction_history"][-1]["outcome"], "confirmed")
            self.assertEqual(store.precision_summary()["confirmed"], 3)
            # list target also works
            bucket = []
            e2 = record_retest_feedback(
                bucket, finding, {**result, "reproduced": False, "outcome": "not_reproduced"}
            )
            self.assertEqual(e2["outcome"], "not_reproducible")
            self.assertEqual(len(bucket), 1)
            self.assertTrue(os.path.exists(path))

    def test_cheap_anomaly_retesting_injectable_bounded_and_drift(self):
        finding = _proof_finding()
        calls = []

        def fake_request(req):
            calls.append(req)
            return {"status": 500, "body": "SQLITE_ERROR near query", "headers": {}}

        result = retest_anomaly(finding, fake_request, attempts=2)
        self.assertTrue(result["attempted"])
        self.assertEqual(result["attempts"], 2)
        self.assertEqual(len(calls), 2)
        self.assertTrue(result["reproduced"])
        self.assertEqual(result["outcome"], "confirmed")
        self.assertEqual(result["confidence_level"], "confirmed")
        self.assertFalse(result["baseline_drift"])
        self.assertEqual(calls[0]["url"], "http://t.example/search?q='")
        self.assertEqual(calls[0]["method"], "GET")

        # Bound attempts to MAX_RETEST_ATTEMPTS.
        calls.clear()
        result_bounded = cheap_anomaly_retest(finding, fake_request, attempts=99)
        self.assertEqual(result_bounded["attempts"], zipia_evidence.MAX_RETEST_ATTEMPTS)
        self.assertEqual(len(calls), zipia_evidence.MAX_RETEST_ATTEMPTS)

        # Conventional (method, url) request function.
        def fake_multi(method, url, headers=None, body=None, timeout=None):
            self.assertEqual(method, "GET")
            self.assertTrue(url.startswith("http://t.example/"))
            return {"status": 500, "body": "SQLITE_ERROR near query"}

        multi = retest_anomaly(finding, fake_multi, attempts=1)
        self.assertTrue(multi["reproduced"])
        self.assertEqual(multi["attempts"], 1)

        # Baseline drift: retest returns a normal 200 page -> not reproduced.
        def drifting(req):
            return {"status": 200, "body": "normal page"}

        drift = retest_anomaly(finding, drifting, attempts=2)
        self.assertFalse(drift["reproduced"])
        self.assertTrue(drift["baseline_drift"])
        self.assertEqual(drift["outcome"], "baseline_drift")
        self.assertIn("status_changed", drift["drift_reasons"])

        # Missing bound evidence -> no attempt and no request call.
        missing = retest_anomaly({"title": "XSS", "category": "xss"}, fake_request)
        self.assertFalse(missing["attempted"])
        self.assertEqual(missing["attempts"], 0)
        self.assertEqual(missing["outcome"], "no_evidence")

    def test_dedup_reproduction_baseline_and_apply_intelligence(self):
        a = normalize_finding(
            _proof_finding(url="http://t.example/api/items?id=1", payload="http://t.example/api/items?id='")
        )
        b = normalize_finding(
            _proof_finding(url="http://t.example/api/items?id=2", payload="http://t.example/api/items?id=1'")
        )
        c = normalize_finding(
            _proof_finding(
                url="http://t.example/api/items?name=x",
                payload="http://t.example/api/items?name='",
                data={"param": "name", "location": "query"},
            )
        )
        self.assertEqual(a["root_cause_key"], b["root_cause_key"])
        merged = merge_findings([], [a, b])
        self.assertEqual(len(merged), 1)
        self.assertEqual(len(merged[0]["occurrences"]), 2)
        merged2 = merge_findings(merged, [c])
        self.assertEqual(len(merged2), 2)
        self.assertNotEqual(root_cause_key(merged2[0]), root_cause_key(merged2[1]))

        # Reproduction history bounded.
        f = _proof_finding()
        for i in range(25):
            record_reproduction(f, "still_reproducible", status=500, note=f"run {i}")
        self.assertEqual(len(reproduction_history(f)), 20)
        self.assertEqual(f["reproduction_count"], 20)
        self.assertEqual(f["reproduction_status"], "reproduced")

        # Baseline drift check/tracker/protection.
        saved = {"status": 200, "length": 1000, "norm_hash": "aaa", "shape_signature": "s1"}
        changed = {"status": 500, "length": 4000, "norm_hash": "bbb", "shape_signature": "s2"}
        self.assertFalse(baseline_drift_check(saved, dict(saved))["drift"])
        drift = baseline_drift_check(saved, changed)
        self.assertTrue(drift["drift"])
        self.assertIn("status_changed", drift["reasons"])
        tracker = BaselineTracker(saved)
        self.assertTrue(tracker.update(changed)["drift"])
        self.assertEqual(len(tracker.history), 1)
        findings = [assign_promotion_tier(_proof_finding())]
        leads = []
        prot = enforce_baseline_drift_protection(findings, leads, saved, changed)
        self.assertEqual(len(findings), 0)
        self.assertEqual(prot["demoted_count"], 1)
        self.assertEqual(leads[0]["promotion_tier"], "needs_revalidation")
        self.assertEqual(leads[0]["confidence_level"], "lead")
        self.assertTrue(leads[0]["baseline_drift"])
        self.assertFalse(leads[0]["verified"])
        self.assertEqual(leads[0]["reproduction_history"][-1]["outcome"], "baseline_drift")

        # apply_evidence_intelligence separates confirmed/likely/lead and honors drift.
        good = _proof_finding()
        bad = {
            "title": "SSRF",
            "category": "ssrf",
            "severity": "high",
            "confidence": 0.9,
            "payload": "http://169.254.169.254",
            "evidence": "maybe",
        }
        lead_list = []
        res = apply_evidence_intelligence([good, bad], lead_list)
        self.assertEqual(len(res["confirmed"]), 1)
        self.assertEqual(len(res["leads"]), 1)
        self.assertEqual(res["confirmed"][0]["confidence_level"], "likely")
        self.assertTrue(res["confirmed"][0]["verified"])
        self.assertTrue(res["confirmed"][0]["reproduction_history"])
        self.assertEqual(res["leads"][0]["promotion_tier"], "lead")
        self.assertEqual(res["leads"][0]["confidence_level"], "lead")
        self.assertEqual(res["decisions"][0]["confidence_level"], "likely")
        drift_res = apply_evidence_intelligence(
            [_proof_finding()], [], baseline=saved, baseline_current=changed
        )
        self.assertEqual(len(drift_res["confirmed"]), 0)
        self.assertEqual(len(drift_res["leads"]), 1)
        self.assertTrue(drift_res["demoted_by_baseline_drift"])


def canonical_confidence(value):
    return confidence_level(value)


if __name__ == "__main__":
    unittest.main()
