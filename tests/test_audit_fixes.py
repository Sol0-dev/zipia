"""Focused regression tests for the audit fixes (generic fixtures only)."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import requests

import zipia
import zipia_coverage
import zipia_frontier
from agent.findings import (
    FindingsStore,
    calibrate_severity,
    finding_request_fingerprints,
    validate_report_snapshot,
)
from agent.graph import AssetGraph, ExplorationGraph, TraceStore
from agent.primitives import evaluate_primitive_response
from agent.worker import Worker
from zipia import RequestTemplate, ZipiaTaskEngine
from zipia_mapping import SAFE_METHODS, decide_testability, map_target_surface
from zipia_wordlists import sibling_route_paths


GENERIC_FLAG = "flag{generic_demo_value}"
GENERIC_CRED_BODY = '{"credentials":"demo_user:demo_pass","flag":"' + GENERIC_FLAG + '"}'


def _engine(tmp, *, ledger=None, outcome=None, store=None):
    engine = object.__new__(ZipiaTaskEngine)
    engine.args = SimpleNamespace(timeout=2, insecure=True, count=4, max_analyze_hits=4)
    engine.verify_tls = False
    engine.primary = SimpleNamespace(authenticated=False, cookies={}, headers={}, name="primary")
    engine.secondary = None
    engine.base_cookie = mock.Mock(return_value="") if False else ""
    engine.brain = None
    engine.work_root = tmp
    engine.coverage_ledger = ledger
    engine.outcome_store = outcome
    engine.state_store = None
    engine.testability_ledger = None
    engine._findings_store_ref = store
    engine._finalized_finding_ids = set()
    engine._finalized_lead_ids = set()
    engine._finalized_lock = threading.Lock()
    engine._surface_cache = None
    engine.tmpl = RequestTemplate("http://example.test/", method="GET")
    return engine


class BaselineExposureTests(unittest.TestCase):
    def test_generic_flag_and_credential_signals(self):
        signals = zipia.canary_signals(
            "x",
            GENERIC_CRED_BODY,
            headers={"content-type": "application/json"},
        )
        self.assertIn("flag_exposure", signals)
        self.assertIn("sensitive_credential_material", signals)
        self.assertIn("flag_exposure", zipia.DETERMINISTIC_CONTENT_SIGNALS)
        req = {"method": "GET", "url": "http://example.test/api/docs", "headers": {}, "body": None}
        resp = {"status": 200, "headers": {"content-type": "application/json"}, "body": GENERIC_CRED_BODY, "length": len(GENERIC_CRED_BODY)}
        hit = {
            "payload": "",
            "status": 200,
            "length": len(GENERIC_CRED_BODY),
            "signals": ["flag_exposure", "sensitive_credential_material"],
            "signal_markers": {},
            "baseline_like": False,
            "body_snippet": GENERIC_CRED_BODY,
            "target_label": "http://example.test/api/docs",
            "url": "http://example.test/api/docs",
            "_request": req,
            "_response": resp,
        }
        det = zipia.promote_deterministic_findings([hit], [], "http://example.test/api/docs")
        self.assertTrue(det)
        self.assertEqual(det[0]["category"], "sensitive_data_exposure")

    def test_response_exposure_finding_binds_exact_request_response(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine = _engine(tmp)
            req = {"method": "GET", "url": "http://example.test/api/docs?x=baseline", "headers": {}, "body": None}
            resp = {
                "status": 200,
                "headers": {"content-type": "application/json"},
                "body": GENERIC_CRED_BODY,
                "length": len(GENERIC_CRED_BODY),
            }
            item = engine._response_exposure_finding(req, resp, target_url=req["url"], payload="")
            self.assertIsNotNone(item)
            self.assertEqual(item["category"], "sensitive_data_exposure")
            self.assertTrue(item["verified"])
            self.assertTrue(item["traffic"])
            self.assertEqual(item["traffic"][0]["request"]["url"], req["url"])
            self.assertIn(GENERIC_FLAG, json.dumps(item))

            graph = ExplorationGraph(os.path.join(tmp, "exp.json"), task_id="t", goal="g")
            graph.add_goal("g")
            ag = AssetGraph(os.path.join(tmp, "assets.json"), company="example.test")
            store = FindingsStore(os.path.join(tmp, "task"), task_id="t")
            ts = TraceStore(os.path.join(tmp, "trace.jsonl"))
            worker = Worker("w1", graph, ag, store, ts, lambda i, w: {}, task_id="t")
            gid = graph.goals()[0]["id"]
            iid, _ = graph.add_intent("probe", {"direction": "probe", "target": req["url"]}, goal_id=gid)
            worker.current_intent = graph.nodes[iid]
            res = worker._write_finding(iid, item, [])
            self.assertTrue(str(res.get("finding_id") or "").startswith("f"), res)
            stored = store.get(res["finding_id"])
            self.assertTrue(stored and stored["verified"] and stored["evidence_refs"])

    def test_disjoint_gates_accept_only_store_confirmed_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = zipia_coverage.CoverageLedger(os.path.join(tmp, "cl.json"), target="http://example.test/")
            outcome = zipia.OutcomeFeedbackStore(os.path.join(tmp, "outcome.json"))
            store = FindingsStore(os.path.join(tmp, "task"), task_id="t")
            engine = _engine(tmp, ledger=ledger, outcome=outcome, store=store)
            lead_id = store.add_finding(
                title="Header anomaly (x-test)",
                category="header_injection",
                severity="medium",
                verified=False,
                data={"url": "http://example.test/api"},
            )
            self.assertTrue(lead_id.startswith("l"))
            proof = {
                "request": {"method": "GET", "url": "http://example.test/api?q=1", "headers": {}, "body": None},
                "response": {"status": 200, "headers": {}, "body": GENERIC_CRED_BODY, "length": len(GENERIC_CRED_BODY)},
                "purpose": "proof",
                "verified": True,
            }
            fid = store.add_finding(
                title="Sensitive credential exposure",
                category="sensitive_data_exposure",
                severity="high",
                verified=True,
                evidence_entries=[proof],
                data={"url": "http://example.test/api"},
            )
            self.assertTrue(fid.startswith("f"))
            result = {"leads": [{"title": "header anomaly", "category": "header_injection"}]}
            with mock.patch.dict(os.environ, {"ZIPIA_V7_CHEAP_RETEST": "0"}):
                engine.on_findings_stored(
                    {"id": "intent:1", "data": {}},
                    result,
                    [
                        {"finding_id": fid, "duplicate": False},
                        {"finding_id": fid, "duplicate": True},
                        {"lead_id": lead_id, "finding_id": ""},
                    ],
                    worker=SimpleNamespace(findings_store=store),
                )
            confirmed = [r for r in outcome.records if r.get("outcome") == "confirmed"]
            self.assertEqual(len(confirmed), 1)
            self.assertTrue(all(r.get("category") != "header_injection" for r in confirmed))
            self.assertEqual(ledger.data["categories"].get("header_injection", {}).get("verified", 0), 0)
            self.assertGreaterEqual(ledger.data["categories"].get("sensitive_data_exposure", {}).get("verified", 0), 1)

    def test_passive_blindspot_review_flags_baseline_exposures(self):
        review = zipia.passive_blindspot_review(
            "http://example.test/api/docs",
            RequestTemplate("http://example.test/api/docs", method="GET"),
            {"status": 200, "_raw_body": GENERIC_CRED_BODY, "_raw_headers": {"content-type": "application/json"}},
            mapped={"endpoints": [{"path": "/api/docs", "params": []}]},
        )
        self.assertTrue(review["checks"]["baseline_flag_exposure"])
        self.assertTrue(review["checks"]["baseline_credential_exposure"])
        self.assertTrue(review["checks"]["api_surface"])
        self.assertIn("baseline_exposure_check_required", review["blindspots"])


class FormRequestTests(unittest.TestCase):
    def test_gap_tasks_preserve_form_fields_and_replace_query_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = zipia_coverage.CoverageLedger(os.path.join(tmp, "cl.json"), target="http://example.test/")
            surface_map = {
                "origin": "http://example.test",
                "endpoints": [
                    {
                        "id": "ep1",
                        "method": "POST",
                        "url": "http://example.test/api/submit",
                        "path": "/api/submit",
                        "status": 200,
                        "sources": ["form"],
                        "form_kind": "form",
                        "form_fields": [
                            {"name": "url", "value": "test"},
                            {"name": "mode", "value": "preview"},
                        ],
                        "params": [{"name": "url", "location": "form", "tags": ["ssrf-candidate"]}],
                    },
                    {
                        "id": "ep2",
                        "method": "GET",
                        "url": "http://example.test/api/search?page=2&q=old",
                        "path": "/api/search",
                        "status": 200,
                        "sources": ["crawl"],
                        "params": [{"name": "q", "location": "query", "tags": ["search"]}],
                    },
                ],
                "targets": [
                    {
                        "method": "POST",
                        "url": "http://example.test/api/submit",
                        "headers": [["Content-Type", "application/x-www-form-urlencoded"]],
                        "data": "url=FUZZ&mode=preview",
                        "keyword": "FUZZ",
                        "param": "url",
                        "location": "form",
                        "endpoint": "http://example.test/api/submit",
                        "endpoint_id": "ep1",
                        "source": "form",
                    },
                    {
                        "method": "GET",
                        "url": "http://example.test/api/search?page=2&q=FUZZ",
                        "headers": [],
                        "data": None,
                        "keyword": "FUZZ",
                        "param": "q",
                        "location": "query",
                        "endpoint": "http://example.test/api/search",
                        "endpoint_id": "ep2",
                        "source": "crawl",
                    },
                ],
            }
            ledger.record_mapping(surface_map)
            tasks = ledger.generate_gap_tasks(limit=50, phase="early")
            by_point = {(t.get("method"), t.get("param"), t.get("location")): t for t in tasks}
            form_task = by_point[("POST", "url", "form")]
            hdrs = form_task["target_spec"]["headers"] or []
            self.assertTrue(any(str(h[0]).lower() == "content-type" and "x-www-form-urlencoded" in str(h[1]).lower() for h in hdrs))
            self.assertIn("mode=preview", form_task["target_spec"]["data"])
            self.assertIn("url=FUZZ", form_task["target_spec"]["data"])
            query_task = by_point[("GET", "q", "query")]
            self.assertEqual(query_task["target_spec"]["url"], "http://example.test/api/search?page=2&q=FUZZ")
            self.assertEqual(query_task["target_spec"]["url"].count("q="), 1)

            # Engine template construction preserves companion fields + header.
            engine = _engine(tmp)
            target = engine._make_template({"id": "i:form", "data": dict(form_task)})
            self.assertEqual(target.template.method, "POST")
            ctypes = [str(v).lower() for k, v in target.template.headers if str(k).lower() == "content-type"]
            self.assertTrue(any("x-www-form-urlencoded" in v for v in ctypes))
            self.assertIn("url=FUZZ", str(target.template.data))
            self.assertIn("mode=preview", str(target.template.data))

            # Minimal gap spec without a mapped target still gets form content-type.
            minimal = {
                "id": "i:1",
                "data": {
                    "target_spec": {
                        "url": "http://example.test/api/submit",
                        "method": "POST",
                        "param": "url",
                        "location": "form",
                    }
                },
            }
            t2 = engine._make_template(minimal)
            self.assertIn("url=FUZZ", str(t2.template.data))
            self.assertTrue(any("x-www-form-urlencoded" in str(v).lower() for k, v in t2.template.headers if k.lower() == "content-type"))

    def test_planner_passive_form_parameter_uses_form_encoding(self):
        from agent.planner import Planner

        with tempfile.TemporaryDirectory() as tmp:
            graph = ExplorationGraph(os.path.join(tmp, "exp.json"), task_id="t", goal="g")
            ag = AssetGraph(os.path.join(tmp, "assets.json"), company="example.test")
            graph.enqueue_discovery("parameter", "http://example.test/api/submit", method="POST", param="url", location="body")
            planner = Planner(graph, ag, None, max_intents=4, target_url="http://example.test/")
            res = planner.plan_once("graph_change")
            added = [graph.nodes[i] for i in res.get("intents_added") or []]
            self.assertTrue(added)
            data = added[0].get("data") or {}
            spec = data.get("target_spec") or {}
            self.assertEqual(spec.get("location"), "form")
            self.assertIn("x-www-form-urlencoded", json.dumps(spec.get("headers") or []))


class CoverageGapExecutionTests(unittest.TestCase):
    def test_unreachable_and_404_endpoints_are_not_executable_gaps(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = zipia_coverage.CoverageLedger(os.path.join(tmp, "cl.json"), target="http://example.test/")
            ledger.record_mapping(
                {
                    "origin": "http://example.test",
                    "endpoints": [
                        {"id": "a", "method": "GET", "url": "http://example.test/missing", "path": "/missing", "status": 404, "params": [{"name": "x", "location": "query"}]},
                        {"id": "b", "method": "GET", "url": "http://example.test/unknown", "path": "/unknown", "status": None, "params": []},
                        {"id": "c", "method": "GET", "url": "http://example.test/live", "path": "/live", "status": 200, "params": []},
                    ],
                }
            )
            gap_ids = {g["id"] for g in ledger.gaps()}
            self.assertNotIn("endpoint_unexecuted:GET example.test/missing", gap_ids)
            self.assertNotIn("endpoint_unexecuted:GET example.test/unknown", gap_ids)
            self.assertIn("endpoint_unexecuted:GET example.test/live", gap_ids)
            self.assertFalse(any("missing|" in gid for gid in gap_ids))
            tasks = ledger.generate_gap_tasks(limit=20, phase="early")
            live_task = next(t for t in tasks if t["gap_type"] == "endpoint_unexecuted")
            self.assertEqual(live_task["direction"], "probe")
            self.assertEqual(live_task["target_spec"]["url"], "http://example.test/live")
            self.assertNotIn("FUZZ", live_task["target_spec"]["url"])

    def test_endpoint_probe_executes_directly_and_updates_ledger(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = zipia_coverage.CoverageLedger(os.path.join(tmp, "cl.json"), target="http://example.test/")
            ledger.record_mapping(
                {
                    "origin": "http://example.test",
                    "endpoints": [
                        {"id": "ep", "method": "GET", "url": "http://example.test/live", "path": "/live", "status": 200, "params": []}
                    ],
                }
            )
            engine = _engine(tmp, ledger=ledger)
            class Resp:
                status_code = 200
                content = b"ok"
                text = "ok"
                headers = {"content-type": "text/plain"}
            activities = []
            class FakeWorker:
                worker_id = "w1"
                def activity(self, *a, **k):
                    activities.append((a, k))
                def observe_response(self, *a, **k):
                    pass
            with mock.patch.object(zipia.zipia_egress, "request", return_value=Resp()) as req_call:
                res = engine._run_endpoint_probe(
                    {"id": "intent:1", "data": {"gap_type": "endpoint_unexecuted", "target_spec": {"url": "http://example.test/live", "method": "GET"}}},
                    FakeWorker(),
                )
            self.assertEqual(req_call.call_count, 1)
            self.assertEqual(res["status"], "completed")
            self.assertTrue(res["facts"][0]["data"]["reachable"])
            ep = ledger.data["endpoints"]["GET example.test/live"]
            self.assertEqual(ep["status"], 200)
            self.assertEqual(ep["execution_status"], "executed")
            self.assertGreaterEqual(ep["attempts"], 1)

    def test_auth_gaps_only_when_configured_and_terminal_after_retries(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = zipia_coverage.CoverageLedger(os.path.join(tmp, "cl.json"), target="http://example.test/")
            ledger.record_mapping(
                {"endpoints": [{"id": "e", "method": "GET", "url": "http://example.test/", "path": "/", "status": 200, "params": []}]},
                auth_contexts=[{"name": "primary", "authenticated": False, "required": True}],
            )
            self.assertFalse(any(g["type"] == "auth_context_missing" for g in ledger.gaps()))
            ledger.record_auth_context("authenticated_user", authenticated=True, required=True)
            gaps = [g for g in ledger.gaps() if g["type"] == "auth_context_missing"]
            self.assertTrue(gaps)
            for _ in range(4):
                tasks = ledger.generate_gap_tasks(limit=50, phase="early")
                for t in tasks:
                    if t["gap_type"] == "auth_context_missing":
                        ledger.release_gap_task(t["dedupe_key"], reason="not accepted")
            self.assertFalse(any(g["type"] == "auth_context_missing" for g in ledger.gaps()))
            ctx = ledger.data["auth_contexts"]["authenticated_user"]
            self.assertTrue(ctx.get("terminal"))

    def test_sibling_file_paths_skipped_and_options_allowed(self):
        self.assertEqual(sibling_route_paths("/robots.txt"), [])
        self.assertEqual(sibling_route_paths("/assets/config.json"), [])
        self.assertIn("/api/v1/users/1", sibling_route_paths("/api/v1/users"))
        self.assertIn("OPTIONS", SAFE_METHODS)
        self.assertIn("HEAD", SAFE_METHODS)
        dec = decide_testability(
            {"url": "http://example.test/api", "method": "OPTIONS"},
            scope_origins=["http://example.test"],
        )
        self.assertNotIn("unsupported_method", dec.codes)

    def test_mapping_fails_fast_on_connection_reset(self):
        with mock.patch.object(requests.Session, "get", side_effect=requests.ConnectionError("reset")):
            sm = map_target_surface(
                {"url": "http://example.test/", "method": "GET", "keyword": "FUZZ"},
                timeout=1,
                scope_origins=["http://example.test"],
            )
        self.assertEqual(sm["status"], "failed")
        self.assertEqual(sm["endpoints"], [])
        self.assertEqual(sm["targets"], [])


class CanonicalCoverageTests(unittest.TestCase):
    def test_record_execution_from_hit_uses_canonical_template(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = zipia_coverage.CoverageLedger(os.path.join(tmp, "cl.json"), target="http://example.test/FUZZ")
            hit = {
                "url": "http://example.test/../../etc/passwd",
                "url_template": "http://example.test/FUZZ",
                "endpoint": "http://example.test/FUZZ",
                "target_method": "GET",
                "payload": "../../etc/passwd",
                "status": 200,
                "signals": [],
                "target_location": "path",
            }
            ledger.record_execution_from_hit(hit)
            endpoint_keys = list(ledger.data["endpoints"].keys())
            self.assertEqual(endpoint_keys, ["GET example.test/FUZZ"])
            self.assertFalse(any("etc/passwd" in key for key in endpoint_keys))

    def test_404_execution_not_counted_as_active_coverage(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = zipia_coverage.CoverageLedger(os.path.join(tmp, "cl.json"))
            ledger.record_mapping({"endpoints": [{"method": "GET", "url": "http://example.test/missing", "path": "/missing", "status": 404, "params": []}]})
            ledger.record_execution(url="http://example.test/missing", method="GET", path="/missing", http_status=404)
            summary = ledger.summary()
            self.assertEqual(summary["endpoints"]["executed"], 0)

    def test_fuzz_target_dedupe_and_seed_placeholder_skip(self):
        tmpl1 = RequestTemplate("http://example.test/FUZZ", method="GET")
        tmpl2 = RequestTemplate("http://example.test/test/FUZZ", method="GET")
        tmpl3 = RequestTemplate("http://example.test/FUZZ", method="GET")
        t1 = zipia.seed_fuzz_target(tmpl1)
        t2 = zipia.seed_fuzz_target(tmpl2)
        t3 = zipia.seed_fuzz_target(tmpl3)
        out = zipia._dedupe_fuzz_targets([t1, t2, t3], "http://example.test/FUZZ")
        self.assertEqual([t.template.url for t in out], ["http://example.test/FUZZ"])


class DuplicateSeverityTests(unittest.TestCase):
    def test_cross_category_duplicate_by_bound_request_response_fingerprint(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = FindingsStore(os.path.join(tmp, "task"), task_id="t")
            proof = {
                "request": {"method": "GET", "url": "http://example.test/items?id=2&id=1", "headers": {}, "body": None},
                "response": {"status": 200, "headers": {}, "body": GENERIC_CRED_BODY, "length": len(GENERIC_CRED_BODY)},
                "purpose": "proof",
                "verified": True,
            }
            a = store.add_finding(
                title="Object access issue",
                category="idor",
                severity="high",
                verified=True,
                evidence_entries=[proof],
                data={"url": "http://example.test/items"},
            )
            b = store.add_finding(
                title="Parameter pollution issue",
                category="authz",
                severity="high",
                verified=True,
                evidence_entries=[proof],
                data={"url": "http://example.test/items"},
            )
            self.assertEqual(a, b)
            self.assertEqual(len(store.findings), 1)
            self.assertEqual(len(store.findings[a]["evidence_refs"]), 1)

    def test_chain_branch_identical_bound_request_is_rejected(self):
        parent = {"method": "GET", "url": "http://example.test/items?id=1&id=1", "headers": {}, "body": None}
        branch = {"method": "GET", "url": "http://example.test/items?id=1&id=FUZZ", "data": None, "keyword": "FUZZ"}
        self.assertTrue(
            ZipiaTaskEngine._chain_branch_duplicates_parent(parent, branch, [{"payload": "1"}])
        )
        branch_new = {"method": "GET", "url": "http://example.test/items?id=FUZZ", "data": None, "keyword": "FUZZ"}
        self.assertFalse(
            ZipiaTaskEngine._chain_branch_duplicates_parent(parent, branch_new, [{"payload": "2"}])
        )

    def test_authz_severity_requires_differential_evidence(self):
        flag_proof = {
            "request": {"method": "GET", "url": "http://example.test/items?id=1", "headers": {}},
            "response": {"status": 200, "headers": {}, "body": '{"flag":"' + GENERIC_FLAG + '"}', "length": 80},
        }
        cal = calibrate_severity(
            {
                "title": "Object enumeration exposes confidential item",
                "category": "idor",
                "severity": "critical",
                "evidence": "confidential record",
                "data": {"signals": []},
            },
            [flag_proof],
        )
        self.assertEqual(cal["severity"], "high")
        self.assertNotIn("cross-identity", cal["severity_basis"])
        self.assertNotIn("privileged/admin", cal["severity_basis"])
        diff_proofs = [
            dict(flag_proof, request={"method": "GET", "url": "http://example.test/items?id=1", "headers": {"Cookie": "sid=user_a"}}),
            dict(flag_proof, request={"method": "GET", "url": "http://example.test/items?id=1", "headers": {"Cookie": "sid=user_b"}}),
        ]
        cal2 = calibrate_severity(
            {
                "title": "Cross identity item access",
                "category": "idor",
                "severity": "critical",
                "evidence": "secondary identity accessed item",
                "data": {"identities": ["user_a", "user_b"]},
            },
            diff_proofs,
        )
        self.assertEqual(cal2["severity"], "critical")
        self.assertIn("cross-identity", cal2["severity_basis"])


class PrimitiveTests(unittest.TestCase):
    def test_volatile_header_diff_is_not_strong(self):
        baseline = {"status": 200, "length": 20, "body": "<html>ok</html>", "headers": {"date": "old", "etag": "a"}, "content_type": "text/html"}
        response = {"status": 200, "length": 20, "body": "<html>ok</html>", "headers": {"date": "new", "etag": "b"}, "content_type": "text/html"}
        j = evaluate_primitive_response(
            baseline,
            response,
            "zipia-canary-value",
            primitive="header",
            baseline_headers={"date": "old", "etag": "a"},
        )
        self.assertNotEqual(j.get("evidence_level"), "strong")
        self.assertFalse(any(str(s).startswith("header_canary_reflected:") for s in (j.get("signals") or [])))
        self.assertNotIn("header_injection_response_change", j.get("signals") or [])

    def test_reflected_canary_header_is_strong(self):
        baseline = {"status": 200, "length": 20, "body": "<html>ok</html>", "headers": {}, "content_type": "text/html"}
        response = {"status": 200, "length": 20, "body": "<html>ok</html>", "headers": {"x-echo": "zipia-canary-value"}, "content_type": "text/html"}
        j = evaluate_primitive_response(
            baseline,
            response,
            "zipia-canary-value",
            primitive="header",
            baseline_headers={},
        )
        self.assertEqual(j.get("evidence_level"), "strong")
        self.assertTrue(any(str(s).startswith("header_canary_reflected:") for s in (j.get("signals") or [])))

    def test_merged_header_lead_title_lists_variants(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = FindingsStore(os.path.join(tmp, "task"), task_id="t")
            a = store.add_finding(
                title="Request header handling anomaly (X-One) on /api/example",
                category="header_injection",
                severity="medium",
                verified=False,
                data={"url": "http://example.test/api/example"},
            )
            b = store.add_finding(
                title="Request header handling anomaly (X-Two) on /api/example",
                category="header_injection",
                severity="medium",
                verified=False,
                data={"url": "http://example.test/api/example"},
            )
            self.assertEqual(a, b)
            lead = store.leads[a]
            self.assertIn("X-One", lead["title"])
            self.assertIn("X-Two", lead["title"])
            self.assertEqual(lead["claim_count"], 2)


class StateIsolationAndArtifactsTests(unittest.TestCase):
    def test_company_origin_includes_scheme_host_port(self):
        a = zipia._derive_company_name("http://example.test:8080/")
        b = zipia._derive_company_name("http://example.test:9090/")
        c = zipia._derive_company_name("https://example.test:8080/")
        self.assertNotEqual(a, b)
        self.assertNotEqual(a, c)

    def test_default_goal_does_not_bleed_across_origins(self):
        fake = {
            "task_id": "default",
            "goal": "old target goal",
            "links": [
                {"target": "http://other.example:8080/", "goal": "old target goal"},
            ],
            "scopes": {"http://other.example:8080": {"goal": "old target goal"}},
        }
        with mock.patch.object(zipia, "load_default_task", return_value=fake):
            goal_other = zipia.resolve_goal_with_default(None, "http://example.test/", "Find issues")
            goal_same = zipia.resolve_goal_with_default(None, "http://other.example:8080/a", "Find issues")
        self.assertNotIn("old target goal", goal_other)
        self.assertIn("example.test", goal_other)
        self.assertEqual(goal_same, "old target goal")

    def test_early_interrupt_writes_report_summary_findings_and_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            args = SimpleNamespace(
                output=tmp,
                url="http://example.test/",
                goal="find issues",
                task_id="",
                silent=True,
            )
            with mock.patch.object(zipia, "_run_task_command_impl", side_effect=KeyboardInterrupt()):
                rc = zipia.run_task_command(args)
            self.assertEqual(rc, 130)
            for rel in (
                "report.md",
                "report.json",
                "report.html",
                "agent/summary.json",
                "findings/findings.json",
                "findings/findings_workflow.json",
                "exploration_graph.json",
                "state/task_state.json",
            ):
                self.assertTrue(os.path.exists(os.path.join(tmp, rel)), rel)
            summary = json.load(open(os.path.join(tmp, "agent", "summary.json"), encoding="utf-8"))
            self.assertEqual(summary["status"], "interrupted")
            state = json.load(open(os.path.join(tmp, "state", "task_state.json"), encoding="utf-8"))
            task = state["tasks"][f"task:{os.path.basename(tmp)}"]
            self.assertEqual(task["status"], "interrupted")

    def test_report_snapshot_counts_and_evidence_dedupe(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = FindingsStore(os.path.join(tmp, "task"), task_id="t")
            proof = {
                "request": {"method": "GET", "url": "http://example.test/search?q=%27", "headers": {}, "body": None},
                "response": {"status": 500, "headers": {}, "body": "SQLITE_ERROR near q", "length": 20},
                "purpose": "proof",
                "verified": True,
            }
            fid = store.add_finding(
                title="SQL injection",
                category="sqli",
                severity="high",
                verified=True,
                evidence_entries=[proof],
                data={"url": "http://example.test/search"},
            )
            store.bind_evidence(fid, request=proof["request"], response=proof["response"], purpose="proof", verified=True)
            self.assertEqual(len(store.get(fid)["evidence_refs"]), 1)
            report = validate_report_snapshot(
                {
                    "findings": store.public_findings(),
                    "leads": [],
                    "observations": ["missing content-security-policy header"],
                    "observed_hits": [],
                }
            )
            self.assertEqual(report["leads_count"], 0)
            self.assertEqual(report["counts"]["observations"], 1)
            self.assertEqual(report["counts"]["leads"], 0)

    def test_cleanup_stale_tmp_files(self):
        from agent.graph import cleanup_stale_temp_files

        with tempfile.TemporaryDirectory() as tmp:
            stale = os.path.join(tmp, "asset_graph.json.tmp.123")
            fresh = os.path.join(tmp, "asset_graph.json.tmp.456")
            open(stale, "w").write("{}")
            open(fresh, "w").write("{}")
            old = time.time() - 3600
            os.utime(stale, (old, old))
            removed = cleanup_stale_temp_files(tmp, max_age_seconds=60)
            self.assertEqual(removed, 1)
            self.assertFalse(os.path.exists(stale))
            self.assertTrue(os.path.exists(fresh))


class OrchestratorInterruptTests(unittest.TestCase):
    def test_mid_run_interrupt_finalizes_report_and_reconciles_state(self):
        import signal
        from agent.orchestrator import TaskConfig, TaskRunner
        from zipia_state import StateStore

        with tempfile.TemporaryDirectory() as tmp:
            state = StateStore(os.path.join(tmp, "state"))
            root_key = f"task:{os.path.basename(tmp)}"
            state.checkpoint_task(root_key, status="in_progress")

            class Executor:
                def __init__(self, st):
                    self.state_store = st

                def __call__(self, intent, worker):
                    time.sleep(0.02)
                    return {
                        "status": "completed",
                        "summary": "ok",
                        "facts": [{"summary": "f", "data": {"surface_map": False}, "verified": True}],
                        "assets": [],
                    }

            cfg = TaskConfig(
                goal="g",
                target_url="http://example.test/?q=FUZZ",
                work_dir=tmp,
                max_workers=1,
                max_planner_rounds=50,
                timeout_sec=10.0,
                continuous=False,
                planner_debounce=0.0,
                retest=False,
            )
            runner = TaskRunner(cfg, Executor(state), brain=None)
            timer = threading.Timer(0.05, lambda: os.kill(os.getpid(), signal.SIGINT))
            timer.daemon = True
            timer.start()
            try:
                summary = runner.run()
            finally:
                timer.cancel()
            self.assertEqual(summary["status"], "interrupted")
            self.assertTrue(os.path.exists(os.path.join(tmp, "report.json")))
            self.assertTrue(os.path.exists(os.path.join(tmp, "agent", "summary.json")))
            graph = json.load(open(os.path.join(tmp, "exploration_graph.json"), encoding="utf-8"))
            self.assertEqual(graph["status"], "interrupted")
            ts = json.load(open(os.path.join(tmp, "state", "task_state.json"), encoding="utf-8"))
            self.assertEqual(ts["tasks"][root_key]["status"], "interrupted")
            running = [
                k for k, v in ts["tasks"].items()
                if k.startswith("intent:") and v.get("status") in ("in_progress", "running")
            ]
            self.assertEqual(running, [])


class FrontierTests(unittest.TestCase):
    def test_frontier_states_require_evidence_and_are_bounded(self):
        frontier = zipia_frontier.CoverageFrontier(max_attempts=2)
        frontier.ensure_cell("sqli", "GET /api/search [query:q]", "anonymous", risk_score=80)
        frontier.ensure_cell("xss", "GET /api/search [query:q]", "anonymous", risk_score=50)
        open_cells = frontier.open_cells()
        self.assertEqual(open_cells[0]["risk_class"], "sqli")
        key = open_cells[0]["key"]
        claimed = frontier.claim(key)
        self.assertIsNotNone(claimed)
        self.assertFalse(frontier.mark_verified(key, vulnerable=True, evidence={}, reason="no proof"))
        self.assertEqual(frontier.cells[key]["state"], "blocked")
        key2 = frontier.open_cells()[0]["key"]
        frontier.claim(key2)
        self.assertTrue(
            frontier.mark_verified(
                key2,
                vulnerable=False,
                evidence={"request": {"method": "GET", "url": "http://example.test/api/search?q=1"}, "response": {"status": 200, "body": "ok"}},
                reason="tested clean",
            )
        )
        self.assertEqual(frontier.cells[key2]["state"], "verified_clean")
        # Bounded retries end in terminal state.
        frontier.ensure_cell("lfi", "GET /api/file", "anonymous")
        k3 = frontier.cell_key("lfi", "GET /api/file")
        self.assertIsNotNone(frontier.claim(k3))
        frontier.record_no_progress(k3, reason="same response")
        self.assertIsNotNone(frontier.claim(k3))
        frontier.record_no_progress(k3, reason="same response")
        self.assertEqual(frontier.cells[k3]["state"], "terminal")
        self.assertIsNone(frontier.claim(k3))

    def test_fail_loop_and_intent_suppression(self):
        frontier = zipia_frontier.CoverageFrontier(max_attempts=3)
        fp = "intent-fingerprint-example"
        self.assertTrue(frontier.should_emit_intent(fp))
        for _ in range(3):
            frontier.note_intent(fp, reason="no progress")
            frontier.record_no_progress(None, intent_fingerprint=fp, reason="same response")
        self.assertFalse(frontier.should_emit_intent(fp))
        self.assertGreaterEqual(frontier.stats()["fail_loops"], 1)

    def test_frontier_from_ledger_marks_unreachable_terminal(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = zipia_coverage.CoverageLedger(os.path.join(tmp, "cl.json"))
            ledger.record_mapping(
                {
                    "endpoints": [
                        {"method": "GET", "url": "http://example.test/gone", "path": "/gone", "status": 410, "params": []}
                    ],
                    "parameters": [
                        {"name": "q", "location": "query", "url": "http://example.test/search", "method": "GET", "path": "/search", "desired_categories": ["sqli"]}
                    ],
                }
            )
            summary = ledger.summary()
            self.assertIn("frontier", summary)
            cells = zipia_frontier.CoverageFrontier.from_ledger(ledger.data).cells
            self.assertTrue(any(c["state"] == "terminal" and "unreachable" in c.get("reason", "") for c in cells.values()))


class MappingTemplateCompatTests(unittest.TestCase):
    def test_public_endpoint_exposes_form_metadata(self):
        from zipia_mapping import _EndpointStore

        store = _EndpointStore(max_endpoints=5)
        ep = store.add_form_fields("POST", "http://example.test/submit", [("url", "test"), ("mode", "preview")], source="form")
        self.assertIsNotNone(ep)
        pub = ep.public()
        self.assertEqual(pub["form_kind"], "form")
        self.assertTrue(pub["form_fields"])
        self.assertIn("Content-Type", pub["extra_headers"])


if __name__ == "__main__":
    unittest.main()
