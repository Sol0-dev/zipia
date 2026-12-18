"""Regression tests for finalized evaluator updates (U0 + requests 1-8)."""
from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import zipia
from agent.findings import (
    FindingsStore,
    calibrate_severity,
    promote_anomaly_finding,
    validate_finding_fields,
    validate_report_snapshot,
)
from agent.graph import AssetGraph, ExplorationGraph, classify_endpoint_node, endpoint_priority, rank_endpoint_nodes
from agent.orchestrator import TaskConfig, TaskRunner, compute_chain_metrics
from agent.planner import Planner
from agent.primitives import (
    active_header_injection_tests,
    cookie_jwt_tests,
    evaluate_primitive_response,
    json_auth_tests,
    json_body_param_tests,
    parse_set_cookies,
    primitive_tests_from_discovery,
)
from agent.workflow import (
    TestLedger,
    injection_point_key,
    is_deterministic_500,
    judge_response,
    next_workflow_step,
    run_sequential_workflow,
    select_normal_payload,
)
from zipia_brain import Brain
from zipia_discovery import build_graph_html


def _engine_stub(tmp, brain=None):
    from zipia_auth import Identity

    engine = object.__new__(zipia.ZipiaTaskEngine)
    engine.args = SimpleNamespace(count=5, timeout=2, insecure=True, max_analyze_hits=4)
    engine.verify_tls = False
    engine.primary = Identity(name="primary")
    engine.secondary = None
    engine.base_cookie = ""
    engine.brain = brain
    engine.work_root = tmp
    engine.vault = None
    engine._findings_store_ref = None
    engine._surface_cache = None
    engine._payload_lock = threading.Lock()
    engine._seen_payloads = {}
    engine._vault_matches = {}
    engine._workflow_candidates = {}
    engine._workflow_ledger = None
    engine._workflow_lock = threading.Lock()
    return engine


def _template(url="http://t.example/search?q=FUZZ"):
    return zipia.RequestTemplate(url=url, method="GET", headers=[], data=None, keyword="FUZZ")


class SequentialWorkflowTests(unittest.TestCase):
    def test_no_default_polyglot_or_mixed_family_batch(self):
        class FakeBrain:
            def generate_payloads(self, context, count=8, focus=None, avoid=None, extra_rules=None, reasoning_tier="cheap"):
                return (
                    [
                        {"payload": "'\"{{7*7}}<svg onload=alert(1)>../../etc/passwd", "category": "polyglot", "technique": "polyglot first"},
                        {"payload": "' OR 1=1--", "category": "sqli", "technique": "sqli"},
                        {"payload": "<svg onload=alert(1)>", "category": "xss", "technique": "xss"},
                    ],
                    "raw",
                )

        with tempfile.TemporaryDirectory() as tmp:
            engine = _engine_stub(tmp, FakeBrain())
            intent = {"id": "intent:1", "label": "test q for sqli", "data": {"focus": "sqli", "param": "q", "location": "query"}}
            payloads, _sec, source = engine._payload_plan(_template(), {"status": 200}, intent, SimpleNamespace(activity=lambda *a, **k: None), "intent:1")
            self.assertEqual(source, "brain")
            self.assertEqual(len(payloads), 1)
            self.assertNotEqual(payloads[0]["category"], "polyglot")
            self.assertNotIn("{{7*7}}", payloads[0]["payload"])
            self.assertFalse(payloads[0].get("encoding"))
            # Planner sanitizes mixed-family payload batches down to one normal payload.
            graph = ExplorationGraph(os.path.join(tmp, "exp.json"), task_id="t", goal="g")
            graph.add_goal("g")
            planner = Planner(graph, None, None, max_intents=4, target_url="http://t.example/search?q=FUZZ")
            res = planner._apply_decision(
                {
                    "intents": [
                        {
                            "summary": "test q",
                            "direction": "fuzz",
                            "target": "http://t.example/search?q=FUZZ",
                            "param": "q",
                            "location": "query",
                            "payloads": [["'", "sqli", "q"], ["<svg onload=alert(1)>", "xss", "x"], ["{{7*7}}", "ssti", "s"]],
                            "priority": 7,
                        }
                    ]
                }
            )
            self.assertEqual(len(res["intents_added"]), 1)
            node = graph.nodes[res["intents_added"][0]]
            self.assertEqual(node["data"].get("workflow_mode"), "sequential_judge_gated")
            self.assertTrue(node["data"].get("payload_batch_reduced"))
            self.assertEqual(len(node["data"].get("payloads") or []), 1)

    def test_baseline_normal_judge_conditional_encoded_polyglot_targeted(self):
        baseline = {"status": 200, "headers": {"content-type": "text/html"}, "body": "<html>search page ok</html>", "length": 29, "duration_ms": 10}
        # Weak reflection on normal payload -> conditional URL-encoded -> polyglot -> targeted.
        rec = {"status": 200, "headers": {"content-type": "text/html"}, "body": "<html>echo: zipia-probe-1</html>", "length": 35, "duration_ms": 11}
        j_weak = judge_response(baseline, rec, "zipia-probe-1", category="xss", focus="xss")
        self.assertEqual(j_weak["evidence_level"], "weak")
        self.assertIn("reflection", [p["name"] for p in j_weak["predicates"] if p["passed"]])
        point = {"endpoint": "http://t.example/search", "url": "http://t.example/search?q=FUZZ", "method": "GET", "param": "q", "location": "query"}
        key = injection_point_key(point["endpoint"], "GET", "q", "query")
        entry = {"steps": [{"stage": "normal", "payload": "zipia-probe-1", "category": "xss", "judgment": j_weak}], "skipped_stages": []}
        nxt = next_workflow_step(entry, point=point, focus="xss")
        self.assertEqual(nxt["action"], "send")
        self.assertEqual(nxt["stage"], "url_encoded")
        self.assertEqual(nxt["branch"], "conditional")
        # Inert baseline -> stop with skipped stages.
        j_inert = judge_response(baseline, baseline, "zipia-probe-1", category="xss")
        self.assertEqual(j_inert["evidence_level"], "inert")
        entry_inert = {"steps": [{"stage": "normal", "payload": "zipia-probe-1", "category": "xss", "judgment": j_inert}], "skipped_stages": []}
        stop = next_workflow_step(entry_inert, point=point, focus="xss")
        self.assertEqual(stop["action"], "stop")
        self.assertEqual(stop["decision"], "stop_no_signal")
        self.assertIn("url_encoded", stop["skipped_stages"])
        self.assertIn("polyglot", stop["skipped_stages"])

    def test_evidence_jump_and_ledger_persistence(self):
        point = {"endpoint": "http://t.example/search", "url": "http://t.example/search?q=FUZZ", "method": "GET", "param": "q", "location": "query"}
        key = injection_point_key(point["endpoint"], "GET", "q", "query")
        baseline = {"status": 200, "headers": {"content-type": "text/html"}, "body": "ok", "length": 2, "duration_ms": 5}
        responses = {
            "'": {"status": 500, "headers": {"content-type": "text/html"}, "body": "<pre>syntax error near input</pre>", "length": 33, "duration_ms": 8},
        }

        def send(record):
            payload = record["payload"]
            if payload not in responses:
                responses[payload] = dict(responses["'"])
            return {"method": "GET", "url": f"http://t.example/search?q={payload}", "headers": {}}, responses[payload]

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.json")
            ledger = TestLedger(path, task_id="t")
            result = run_sequential_workflow(
                key=key,
                point=point,
                baseline=baseline,
                ledger=ledger,
                send=send,
                focus="sqli",
            )
            steps = result["steps"]
            self.assertEqual(steps[0]["stage"], "normal")
            self.assertEqual(steps[0]["judgment"]["evidence_level"], "strong")
            # Evidence-driven jump: next stage is targeted, skipping encoded/polyglot.
            self.assertEqual(steps[1]["stage"], "targeted")
            self.assertEqual(steps[1]["branch"], "jump")
            self.assertTrue(any("url_encoded" in (s.get("skipped_stages") or []) for s in steps))
            self.assertEqual(result["ledger_telemetry"]["steps_judged"], len(steps))
            self.assertGreaterEqual(result["ledger_telemetry"]["jumps"], 1)
            self.assertGreaterEqual(result["ledger_telemetry"]["steps_skipped"], 2)
            # Persisted per-parameter ledger reloads with step/judgment/rationale/expected observable.
            reloaded = TestLedger(path, task_id="t")
            entry = reloaded.entry(key)
            self.assertIsNotNone(entry)
            self.assertTrue(entry["steps"])
            self.assertTrue(all(st.get("expected_observable") for st in entry["steps"]))
            self.assertTrue(all((st.get("judgment") or {}).get("predicates") for st in entry["steps"]))
            self.assertTrue(entry["steps"][0].get("rationale"))
            self.assertTrue(entry["skipped_stages"])


class ChainReplayAnd500Tests(unittest.TestCase):
    def test_chain_context_preserved_and_deterministic_500_disambiguated(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = FindingsStore(os.path.join(tmp, "task"), task_id="t")
            req = {
                "method": "POST",
                "url": "http://t.example/api/items?q=%27",
                "headers": {"X-Trace": "keep-me", "Content-Type": "application/json"},
                "body": '{"q":"\'","keep":"value"}',
            }
            evidence = {
                "request": req,
                "response": {"status": 500, "headers": {}, "body": "syntax error near query", "length": 25},
                "purpose": "proof",
                "verified": True,
                "reproduce": {"contains": ["syntax error"]},
            }
            fid = store.add_finding(
                title="SQL injection",
                category="sqli",
                severity="high",
                payload="'",
                verified=True,
                evidence_entries=[evidence],
                data={"param": "q", "location": "query"},
                reproduce={"contains": ["syntax error"]},
            )
            self.assertTrue(fid.startswith("f"))
            graph = ExplorationGraph(os.path.join(tmp, "exp.json"), task_id="t", goal="chain")
            graph.add_goal("chain")
            gid = graph.goals()[0]["id"]
            iid, _ = graph.add_intent("orig", {"direction": "verify", "target": req["url"]}, goal_id=gid)
            fnode = graph.add_finding(
                iid,
                "SQL injection",
                data={"finding_id": fid, "category": "sqli", "path_key": "t.example/api/items", "verified": True},
                verified=True,
                evidence_ids=["ev1"],
                finding_id=fid,
            )
            cid, _ = graph.add_intent(
                "chain unrelated xss",
                {
                    "direction": "exploit",
                    "target": "http://t.example/api/items?q=FUZZ",
                    "chain_stage": "chain:xss",
                    "chain_intent": True,
                    "chain_family": "xss",
                    "chain_from_finding_id": fid,
                },
                parent_ids=[fnode],
                goal_id=gid,
            )
            chain_intent = graph.nodes[cid]

            class FakeWorker:
                worker_id = "w1"
                findings_store = store

                def __init__(self):
                    self.graph = graph
                    self.vault = None

                def activity(self, *a, **k):
                    pass

                def observe_response(self, *a, **k):
                    pass

            worker = FakeWorker()
            engine = _engine_stub(tmp)
            calls = {"replay": 0, "requests": []}

            def fake_replay(request):
                calls["replay"] += 1
                calls["requests"].append(dict(request))
                return {"status": 500, "headers": {}, "body": "syntax error near query", "length": 25, "content_type": "", "error": ""}

            captured = {}

            def fake_fuzz(branch_intent, w):
                captured["data"] = branch_intent["data"]
                return {"status": "completed", "summary": "branched", "facts": [{"summary": "branch probe", "data": {}}], "findings": [], "assets": []}

            engine._replay_stored_request = fake_replay
            engine._run_fuzz = fake_fuzz
            result = engine._run_chain(chain_intent, worker)
            self.assertEqual(calls["replay"], 1)
            # Exact originating request is replayed (method/url/headers/body preserved).
            self.assertEqual(calls["requests"][0]["method"], "POST")
            self.assertEqual(calls["requests"][0]["url"], req["url"])
            self.assertEqual(calls["requests"][0]["headers"], req["headers"])
            self.assertEqual(calls["requests"][0]["body"], req["body"])
            lineage = result["chain_lineage"]
            self.assertEqual(lineage["chain_family"], "sqli")  # matching class, not xss
            self.assertEqual(lineage["replay_outcome"], "stable_500")
            self.assertTrue(lineage["still_live"])
            self.assertTrue(lineage["disambiguation"])
            self.assertTrue(lineage["context_preserved"])
            data = captured["data"]
            spec = data["target_spec"]
            self.assertEqual(spec["method"], "POST")
            self.assertIn("FUZZ", spec["url"])
            self.assertEqual(spec["param"], "q")
            self.assertEqual(spec["location"], "query")
            headers = {k: v for k, v in spec["headers"]}
            self.assertEqual(headers.get("X-Trace"), "keep-me")
            self.assertEqual(spec["data"], '{"q":"FUZZ","keep":"value"}')
            # Exactly one minimal disambiguating same-class variant, no polyglot.
            payloads = data["payloads"]
            self.assertEqual(len(payloads), 1)
            self.assertEqual(payloads[0]["category"], "sqli")
            self.assertNotEqual(payloads[0]["category"], "polyglot")
            self.assertTrue(payloads[0].get("disambiguation"))
            self.assertTrue(payloads[0].get("expected_observable"))
            self.assertEqual(store.get(fid)["retest_status"], "still_reproducible")
            # Direct deterministic-500 outcome never returns cannot_confirm.
            outcome = engine._chain_replay_outcome(store.get(fid), {"status": 500, "body": "syntax error near query", "length": 25})
            self.assertTrue(outcome[0])
            self.assertEqual(outcome[1], "stable_500")

    def test_retest_deterministic_500_is_stable_not_cannot_confirm(self):
        from agent.retester import Retester

        with tempfile.TemporaryDirectory() as tmp:
            store = FindingsStore(os.path.join(tmp, "task"), task_id="t")
            ev = {
                "request": {"method": "POST", "url": "http://t.example/api/x", "headers": {}, "body": "q=%27"},
                "response": {"status": 500, "headers": {}, "body": "syntax error near input", "length": 24},
                "purpose": "proof",
                "verified": True,
                "reproduce": {"contains": ["syntax error"]},
            }
            fid = store.add_finding(
                title="SQLi",
                category="sqli",
                severity="high",
                payload="'",
                evidence_entries=[ev],
                verified=True,
                reproduce={"contains": ["syntax error"]},
            )
            self.assertTrue(fid.startswith("f"))
            retester = Retester(
                store,
                sender=lambda req: {"status": 500, "headers": {}, "body": "syntax error near input", "length": 24, "content_type": "", "error": ""},
            )
            # Markers present normally confirms; also verify stable-500 branch when marker body shifts slightly.
            out = retester.retest_finding(fid)
            self.assertEqual(out["status"], "still_reproducible")
            store.set_retest(fid, "pending", note="reset")
            retester2 = Retester(
                store,
                sender=lambda req: {"status": 500, "headers": {}, "body": "syntax error near input (trace id changed)", "length": 48, "content_type": "", "error": ""},
            )
            out2 = retester2.retest_finding(fid)
            self.assertNotEqual(out2["status"], "cannot_confirm")
            self.assertEqual(out2["status"], "still_reproducible")

    def test_deterministic_500_helper(self):
        base = {"status": 500, "headers": {}, "body": "same failure", "length": 12}
        resp = {"status": 500, "headers": {}, "body": "same failure", "length": 12}
        self.assertTrue(is_deterministic_500(base, resp, "x"))
        self.assertFalse(is_deterministic_500({"status": 200, "body": "ok"}, {"status": 200, "body": "ok"}, "x"))


class FindingValidationTests(unittest.TestCase):
    def test_binding_severity_dedupe_and_anomaly_promotion(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = FindingsStore(os.path.join(tmp, "task"), task_id="t")
            payload = "<script>alert(1)</script>"
            ev = {
                "request": {"method": "GET", "url": "http://t.example/search?q=%3Cscript%3Ealert%281%29%3C%2Fscript%3E", "headers": {}},
                "response": {"status": 200, "headers": {}, "body": f"<html>{payload}</html>"},
                "purpose": "proof",
                "verified": True,
            }
            fid = store.add_finding(
                title="Reflected XSS",
                category="xss",
                severity="critical",
                payload=payload,
                evidence="HTTP 200, 35B; raw reflection of payload",
                evidence_entries=[ev],
                verified=True,
            )
            self.assertTrue(fid.startswith("f"))
            stored = store.get(fid)
            # Severity calibrated down to demonstrated consequence (raw reflection medium).
            self.assertEqual(stored["severity"], "medium")
            self.assertEqual(stored["severity_original"], "critical")
            self.assertTrue(stored["severity_adjusted"])
            self.assertTrue(stored["poc"]["ready"])
            # Mismatched payload/narrative evidence is rejected to leads.
            ev_bad = {
                "request": {"method": "GET", "url": "http://t.example/api?q=1", "headers": {}},
                "response": {"status": 500, "headers": {}, "body": "syntax error near query"},
                "purpose": "proof",
                "verified": True,
            }
            lid = store.add_finding(
                title="SQL injection",
                category="sqli",
                severity="high",
                payload="' OR '1'='1' --",
                evidence_entries=[ev_bad],
                verified=True,
            )
            self.assertTrue(lid.startswith("l"))
            self.assertEqual(store.list_leads()[-1]["reason"], "payload_evidence_mismatch")
            # Narrative status claim that contradicts every bound response is rejected.
            same_payload_bad_narrative = {
                "request": {"method": "GET", "url": "http://t.example/search?q=%3Cscript%3Ealert%281%29%3C%2Fscript%3E", "headers": {}},
                "response": {"status": 500, "headers": {}, "body": f"<html>{payload}</html>"},
                "purpose": "proof",
                "verified": True,
            }
            bad = validate_finding_fields(
                {
                    "title": "XSS",
                    "category": "xss",
                    "severity": "high",
                    "payload": payload,
                    "evidence": "Observed HTTP 200, 34158B tautology response",
                },
                [same_payload_bad_narrative],
            )
            self.assertFalse(bad["ok"])
            self.assertIn("narrative_evidence_status_mismatch", bad["errors"])
            # Same-root-cause dedupe merges occurrences.
            payload2 = "<svg/onload=alert(1)>"
            ev2 = {
                "request": {"method": "GET", "url": "http://t.example/search?q=%3Csvg%2Fonload%3Dalert%281%29%3E", "headers": {}},
                "response": {"status": 200, "headers": {}, "body": f"<html>{payload2}</html>"},
                "purpose": "proof",
                "verified": True,
            }
            fid2 = store.add_finding(
                title="Reflected XSS in search",
                category="xss",
                severity="high",
                payload=payload2,
                evidence_entries=[ev2],
                verified=True,
            )
            self.assertEqual(fid2, fid)
            self.assertEqual(len(store.list_findings()), 1)
            self.assertGreaterEqual(len(store.get(fid).get("occurrences") or []), 1)
            # Severity calibration for unsupported high claim without consequence.
            cal = calibrate_severity(
                {"title": "Reflected XSS", "category": "xss", "severity": "critical", "evidence": "reflected payload"},
                [{"request": {"url": "http://t.example/?q=x"}, "response": {"status": 200, "body": "plain reflected"}}],
            )
            self.assertNotEqual(cal["severity"], "critical")
            # Verbose error/stack anomaly is promoted instead of dropped.
            anomaly = promote_anomaly_finding(
                {
                    "payload": "'",
                    "status": 500,
                    "length": 120,
                    "baseline_status": 200,
                    "delta_length": 70,
                    "body_snippet": "Traceback (most recent call last): stack trace at app.py:10",
                    "signals": [],
                    "judge": {"evidence_level": "strong", "signals": ["error:stack_trace"]},
                },
                "t.example/api",
            )
            self.assertIsNotNone(anomaly)
            self.assertEqual(anomaly["category"], "information_disclosure")
            self.assertEqual(anomaly["severity"], "medium")
            self.assertTrue(anomaly["anomaly_promoted"])
            # Zipia deterministic promotion also promotes generic verbose error hits.
            promoted = zipia.promote_deterministic_findings(
                [{
                    "payload": "abc",
                    "status": 500,
                    "length": 120,
                    "baseline_status": 200,
                    "delta_length": 100,
                    "body_snippet": "Exception: stack trace at handler.py:42",
                    "signals": [],
                    "baseline_like": False,
                    "judge": {"evidence_level": "strong", "signals": ["error:exception"]},
                }],
                [],
                "http://t.example/api",
            )
            self.assertTrue(any(f.get("category") == "information_disclosure" for f in promoted), promoted)


class CoverageAndPrimitiveTests(unittest.TestCase):
    def test_honest_coverage_and_prioritization(self):
        with tempfile.TemporaryDirectory() as tmp:
            ag = AssetGraph(os.path.join(tmp, "assets.json"), company="t")
            real = ag.ensure_url_ancestry("http://t.example/api/items?id=1", method="GET", source="js-discovered")["endpoint"]
            ag.nodes[real]["discovered"] = True
            ag.nodes[real]["is_api"] = True
            ag.nodes[real]["params"] = [{"name": "id", "location": "query"}, {"name": "<script>", "location": "query"}]
            ag.nodes[real]["discovered_headers"] = [{"name": "X-Custom"}]
            ag.nodes[real]["cookies"] = [{"name": "session", "looks_like": "jwt"}]
            secret = ag.ensure_url_ancestry("http://t.example/api/secret", method="GET")["endpoint"]
            static = ag.ensure_url_ancestry("http://t.example/app.js", method="GET")["endpoint"]
            probe = ag.ensure_url_ancestry("http://t.example/__zipia_probe", method="GET")["endpoint"]
            root = ag.ensure_url_ancestry("http://t.example/", method="GET")["endpoint"]
            # Active tested anchor on real endpoint with parameter/header/cookie/auth metadata.
            ag.anchor("intent:1", real, "task", kind="tested", meta={
                "param": "id",
                "headers_tested": ["X-Custom"],
                "cookies_tested": ["session"],
                "auth_identities": [{"name": "primary"}, {"name": "secondary"}],
            })
            # Evidence-only and graph-derived anchors must NOT count as tested.
            ag.anchor("fact:1", secret, "task", kind="evidence")
            ag.anchor("intent:2", root, "task", kind="targeted")
            ag.anchor("intent:2", static, "task", kind="tested")
            # Repeated remapping anchors do not inflate tested count.
            ag.anchor("intent:3", real, "task", kind="tested", meta={"param": "id"})
            cov = ag.coverage("task")
            self.assertEqual(cov["endpoints_tested"], 1)
            self.assertEqual(cov["endpoints_mapped"], 2)  # real API endpoints only; static/probe/root excluded
            self.assertEqual(cov["raw_endpoints_mapped"], 5)
            self.assertEqual(cov["excluded_endpoints"], 3)
            self.assertEqual(cov["parameters_mapped"], 1)  # payload-named param excluded
            self.assertEqual(cov["parameters_tested"], 1)
            dims = cov["dimensions"]
            self.assertEqual(dims["endpoint"]["active_tested"], 1)
            self.assertGreaterEqual(dims["endpoint"]["discovered"], 1)
            self.assertGreaterEqual(dims["endpoint"]["graph_derived"], 1)
            self.assertEqual(dims["header"]["active_tested"], 1)
            self.assertEqual(dims["cookie"]["active_tested"], 1)
            self.assertEqual(dims["cookie"]["mapped"], 1)
            self.assertTrue(dims["auth"]["active_tested"])
            self.assertEqual(dims["auth"]["identities_observed"], 2)
            self.assertGreaterEqual(cov["evidence_only_anchors"], 1)
            # Prioritize real API/JS-discovered endpoint over static/root/probe.
            ranked = rank_endpoint_nodes(list(ag.nodes.values()))
            self.assertEqual(ranked[0]["id"], real)
            self.assertGreater(endpoint_priority(ag.nodes[real]), endpoint_priority(ag.nodes[static]))
            self.assertEqual(classify_endpoint_node(ag.nodes[static]), "static")
            self.assertEqual(classify_endpoint_node(ag.nodes[probe]), "self_generated")

    def test_active_header_cookie_jwt_json_primitives(self):
        header_tests = active_header_injection_tests(["X-Custom"])
        names = {t["header_name"] for t in header_tests}
        self.assertIn("X-Custom", names)
        self.assertIn("X-Forwarded-For", names)
        self.assertTrue(all(t["expected_observable"] for t in header_tests))
        # Header canary reflected in response header -> strong signal.
        j = evaluate_primitive_response(
            {"status": 200, "headers": {"content-type": "text/plain"}, "body": "ok", "length": 2},
            {"status": 200, "headers": {"content-type": "text/plain", "X-Echo": "zipia-header-canary-1"}, "body": "ok", "length": 2},
            "zipia-header-canary-1",
            primitive="header",
            baseline_headers={"content-type": "text/plain"},
        )
        self.assertEqual(j["evidence_level"], "strong")
        self.assertTrue(any(str(s).startswith("header_canary_reflected:") for s in j["signals"]))
        # Cookie flags and JWT claim analysis + mutations.
        import base64

        def b64(obj):
            return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode().rstrip("=")

        token = f"{b64({'alg': 'HS256', 'typ': 'JWT'})}.{b64({'role': 'user', 'sub': '1', 'exp': 9999999999})}.c2ln"
        headers = {"set-cookie": f"session={token}; Path=/"}
        cookies = parse_set_cookies(headers)
        self.assertEqual(cookies[0]["name"], "session")
        self.assertTrue(cookies[0]["looks_like_jwt"])
        self.assertIn("missing_secure", cookies[0]["issues"])
        self.assertIn("missing_httponly", cookies[0]["issues"])
        tests = cookie_jwt_tests(headers)
        self.assertTrue(any(t["mutation"] == "alg_none" for t in tests), tests)
        self.assertTrue(any(t["mutation"] == "claim_tamper" for t in tests), tests)
        # JSON body parameter tests preserve other fields.
        jb = json_body_param_tests({"id": 1, "role": "user"}, "role", "<svg onload=alert(1)>")
        self.assertGreaterEqual(len(jb), 2)
        parsed = json.loads(jb[0]["body"])
        self.assertEqual(parsed["id"], 1)
        self.assertEqual(parsed["role"], "<svg onload=alert(1)>")
        # JSON login/register tests from discovered endpoints.
        ja = json_auth_tests([{"url": "http://t.example/api/login", "method": "POST"}, {"url": "http://t.example/api/register", "method": "POST"}], username="u", password="p")
        kinds = {t["auth_kind"] for t in ja}
        self.assertEqual(kinds, {"login", "register"})
        self.assertTrue(all(json.loads(t["body"]) for t in ja))
        # Discovery wiring produces primitive groups.
        wired = primitive_tests_from_discovery(
            {
                "custom_headers": [{"name": "X-Custom"}],
                "cookies": [{"name": "session", "looks_like": "jwt", "decoded_claims": {"role_claims": ["role"]}}],
                "parameters": [{"name": "role", "location": "json"}, {"name": "userId", "location": "query"}],
                "endpoints": [{"url": "http://t.example/api/login", "method": "POST"}],
            },
            "http://t.example/api/items",
            username="u",
            password="p",
        )
        self.assertTrue(wired["header_tests"])
        self.assertTrue(wired["cookie_jwt_tests"])
        self.assertTrue(wired["json_body_tests"])
        self.assertTrue(wired["authz_tests"])
        self.assertTrue(wired["json_auth_tests"])


class ChainMetricTests(unittest.TestCase):
    def test_graph_derived_vs_confirmed_multi_endpoint_chains(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = ExplorationGraph(os.path.join(tmp, "exp.json"), task_id="t", goal="chain metrics")
            graph.add_goal("chain metrics")
            gid = graph.goals()[0]["id"]
            iid, _ = graph.add_intent("probe", {"direction": "fuzz", "target": "http://t.example/api/a"}, goal_id=gid)
            fnode = graph.add_finding(
                iid,
                "SQLi",
                data={"finding_id": "f1", "category": "sqli", "verified": True, "signal_family": "sqli", "path_key": "t.example/api/a"},
                verified=True,
                evidence_ids=["ev1"],
                finding_id="f1",
            )
            ag = AssetGraph(os.path.join(tmp, "assets.json"), company="t")
            ep1 = ag.ensure_url_ancestry("http://t.example/api/a", method="GET")["endpoint"]
            ep2 = ag.ensure_url_ancestry("http://t.example/api/b", method="POST")["endpoint"]
            ag.anchor(fnode, ep1, "t", kind="tested")
            ag.anchor(fnode, ep2, "t", kind="tested")
            # Connected topology but no multi-endpoint bound evidence yet.
            metrics = compute_chain_metrics(graph, ag, None)
            self.assertGreaterEqual(metrics["mapped_chain_depth"], 2)
            self.assertEqual(metrics["multi_endpoint_chains"], 0)
            self.assertEqual(metrics["cross_endpoint_chain_depth"], 0)
            # Add a verified finding with bound request/response evidence across two endpoints + auth transition.
            store = FindingsStore(os.path.join(tmp, "task"), task_id="t")
            evidence_entries = [
                {
                    "request": {"method": "POST", "url": "http://t.example/auth/login", "headers": {}, "body": '{"u":"a"}'},
                    "response": {"status": 200, "headers": {}, "body": '{"token":"t"}'},
                    "purpose": "proof",
                    "verified": True,
                },
                {
                    "request": {"method": "GET", "url": "http://t.example/api/items/1", "headers": {"Cookie": "session=t"}, "body": None},
                    "response": {"status": 200, "headers": {}, "body": '{"item":1}'},
                    "purpose": "proof",
                    "verified": True,
                },
            ]
            fid = store.add_finding(
                title="Auth session transition exploit",
                category="broken_access_control",
                severity="high",
                evidence_entries=evidence_entries,
                verified=True,
            )
            self.assertTrue(fid.startswith("f"))
            metrics2 = compute_chain_metrics(graph, ag, store)
            self.assertEqual(metrics2["multi_endpoint_chains"], 1)
            self.assertEqual(metrics2["cross_endpoint_chain_depth"], 2)
            self.assertEqual(metrics2["confirmed_chains"][0]["endpoint_count"], 2)
            self.assertTrue(metrics2["confirmed_chains"][0]["has_auth_transition"])
            self.assertGreaterEqual(metrics2["confirmed_chains"][0]["bound_evidence_count"], 2)
            self.assertEqual(metrics2["mapped_chain_depth"], metrics2["graph_derived_chain_depth"])


class PlannerAndBrainGovernanceTests(unittest.TestCase):
    def test_intent_dedupe_low_value_and_telemetry(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = ExplorationGraph(os.path.join(tmp, "exp.json"), task_id="t", goal="g")
            graph.add_goal("g")
            planner = Planner(graph, None, None, max_intents=8, target_url="http://t.example/")
            decision = {
                "intents": [
                    {"summary": "probe api", "direction": "fuzz", "target": "http://t.example/api/items?id=FUZZ", "param": "id", "payloads": [["1", "authz", "id"]], "dedupe_key": "a"},
                    {"summary": "probe api reworded", "direction": "fuzz", "target": "http://t.example/api/items?id=FUZZ", "param": "id", "payloads": [["2", "authz", "id"]], "dedupe_key": "b"},
                    {"summary": "static asset", "direction": "probe", "target": "http://t.example/app.js", "payloads": [["x", "generic", "x"]], "dedupe_key": "c"},
                    {"summary": "payload param", "direction": "fuzz", "target": "http://t.example/api/x?<svg>=FUZZ", "param": "<svg>", "payloads": [["x", "xss", "x"]], "dedupe_key": "d"},
                    {"summary": "root probe", "direction": "probe", "target": "http://t.example/", "payloads": [["x", "generic", "x"]], "dedupe_key": "e"},
                ],
                "todos": [{"content": "test", "status": "in_progress"}],
            }
            result = planner._apply_decision(decision)
            self.assertEqual(len(result["intents_added"]), 1)
            reasons = {s.get("reason") for s in result["intents_skipped"]}
            self.assertTrue(any(r in reasons for r in ("duplicate_active_intent", "duplicate_explored_intent")))
            self.assertIn("static_asset_target", reasons)
            self.assertIn("payload_named_parameter", reasons)
            self.assertIn("root_target_low_priority", reasons)
            # Planner telemetry keys exposed from plan_once.
            res = planner.plan_once("graph_change")
            self.assertIn("telemetry", res)
            self.assertIn("round_seconds", res["telemetry"])
            self.assertIn("skipped_reasons", res["telemetry"])
            self.assertIn("intents_added", res["telemetry"])

    def test_brain_choose_next_test_single_best(self):
        brain = object.__new__(Brain)
        brain.escalation_model = None
        captured = {}

        def fake_ask(prompt, title=None, model_override=None, tier="cheap", timeout=None):
            captured["prompt"] = prompt
            return json.dumps(
                {
                    "action": "send",
                    "stage": "targeted",
                    "family": "sqli",
                    "payload": "' OR '1'='1' --",
                    "technique": "tautology",
                    "expected_observable": "boolean/error delta",
                    "decision": "escalate_targeted",
                    "rationale": "syntax error observed",
                }
            )

        brain.ask = fake_ask
        out = brain.choose_next_test(
            {"injection_point": {"param": "q"}, "latest": {"signals": ["error:syntax_error"]}},
            ledger_entry={"steps": [{"stage": "normal", "payload": "'", "category": "sqli", "judgment": {"signals": ["error:syntax_error"], "evidence_level": "strong"}}]},
            focus="sqli",
        )
        self.assertEqual(out["action"], "send")
        self.assertEqual(out["stage"], "targeted")
        self.assertEqual(out["payload"], "' OR '1'='1' --")
        self.assertIn("SINGLE best next test", captured["prompt"])
        self.assertIn("never a mixed-family batch", captured["prompt"])


class ReportAndSilentTests(unittest.TestCase):
    def test_report_snapshot_consistency(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = FindingsStore(tmp, task_id="t")
            ev = {
                "request": {"method": "GET", "url": "http://t.example/search?q=%27", "headers": {}},
                "response": {"status": 500, "headers": {}, "body": "syntax error near query", "length": 25},
                "purpose": "proof",
                "verified": True,
            }
            fid = store.add_finding(
                title="SQL injection",
                category="sqli",
                severity="high",
                payload="'",
                evidence="HTTP 500, 25B; syntax error observed",
                evidence_entries=[ev],
                verified=True,
            )
            self.assertTrue(fid.startswith("f"))
            base = {
                "findings": [],
                "counts": {"findings": 99, "verified_findings": 0},
                "todos": [{"content": "stalled", "status": "in_progress"}],
                "rounds": [],
                "intents": {"intents_completed": 0, "intents_failed": 0},
                "telemetry": {"input_tokens": 10, "output_tokens": 20, "reasoning_tokens": 5, "total_tokens": 1},
                "brain_usage": {"input_tokens": 10, "output_tokens": 20, "reasoning_tokens": 5, "total_tokens": 1},
                "chaining": {"multi_endpoint_chains": 1, "mapped_chain_depth": 3},
                "chain_metrics": {"multi_endpoint_chains": 0, "mapped_chain_depth": 3, "confirmed_chains": []},
                "mapping": {"multi_endpoint_chains": 1},
                "coverage": {"capabilities": {"adaptive_chaining": True, "reproducible_poc_per_finding": True}},
            }
            paths = store.write_exports(base_report=base)
            report = json.load(open(paths["report_json"], encoding="utf-8"))
            self.assertEqual(report["counts"]["findings"], 1)
            self.assertEqual(report["counts"]["verified_findings"], 1)
            self.assertEqual(report["counts"]["leads"], 0)
            self.assertEqual(report["todos"][0]["status"], "pending")
            self.assertEqual(report["telemetry"]["total_tokens"], 35)
            self.assertEqual(report["telemetry"]["token_accounting"], "input+output+reasoning")
            self.assertEqual(report["chaining"]["multi_endpoint_chains"], 0)
            self.assertEqual(report["chaining"]["mapped_chain_depth"], 3)
            self.assertEqual(report["mapping"]["multi_endpoint_chains"], 0)
            self.assertFalse(report["coverage"]["capabilities"]["adaptive_chaining"])
            self.assertTrue(report["snapshot_validation"]["ok"])
            self.assertTrue(report["snapshot_validation"]["single_snapshot"])
            # findings.json matches the report snapshot exactly.
            findings_json = json.load(open(paths["findings_json"], encoding="utf-8"))
            self.assertEqual(findings_json, report["findings"])
            self.assertIn("SQL injection", open(paths["report_md"], encoding="utf-8").read())

    def test_silent_quiet_equivalence_zero_output_and_bounded_silent_task(self):
        captured_args = []

        def fake_task(args):
            captured_args.append(args)
            # Deliberately emit noise; silent mode must suppress both streams.
            sys.stdout.write("noise stdout\n")
            sys.stderr.write("noise stderr\n")
            return 0

        for flag in ("-q", "--quiet", "--silent"):
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(sys, "argv", ["zipia", "task", "-u", "http://t.example/search?q=FUZZ", "--goal", "g", "--output", tempfile.mkdtemp(), flag]), \
                 mock.patch.object(zipia, "run_task_command", side_effect=fake_task), \
                 mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", err):
                rc = zipia.main()
            self.assertEqual(rc, 0)
            self.assertEqual(out.getvalue(), "")
            self.assertEqual(err.getvalue(), "")
            self.assertTrue(captured_args[-1].silent)
            self.assertEqual(captured_args[-1].command, "task")
        # Global quiet flag before subcommand is accepted equivalently.
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "argv", ["zipia", "--quiet", "task", "-u", "http://t.example/search?q=FUZZ", "--goal", "g", "--output", tempfile.mkdtemp()]), \
             mock.patch.object(zipia, "run_task_command", side_effect=fake_task), \
             mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", err):
            rc = zipia.main()
        self.assertEqual(rc, 0)
        self.assertTrue(captured_args[-1].silent)
        # --silent-verify is accepted and implies silent semantics.
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "argv", ["zipia", "task", "-u", "http://t.example/search?q=FUZZ", "--goal", "g", "--output", tempfile.mkdtemp(), "--silent-verify"]), \
             mock.patch.object(zipia, "run_task_command", side_effect=fake_task), \
             mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", err):
            rc = zipia.main()
        self.assertEqual(rc, 0)
        self.assertTrue(captured_args[-1].silent)
        self.assertTrue(captured_args[-1].silent_verify)
        # Bounded fast silent verification run self-terminates and writes artifacts.
        with tempfile.TemporaryDirectory() as tmp:
            def executor(intent, worker):
                return {
                    "status": "completed",
                    "summary": "checked",
                    "facts": [{"summary": "fact", "data": {"surface_map": False}, "verified": True}],
                    "assets": [],
                }
            cfg = TaskConfig(
                goal="verify",
                target_url="http://t.example/search?q=FUZZ",
                work_dir=tmp,
                max_workers=1,
                max_planner_rounds=2,
                max_intents_per_round=2,
                timeout_sec=5.0,
                continuous=False,
                fast_silent_verify=True,
                verification_reserve_sec=1.0,
                planner_debounce=0.0,
                retest=False,
            )
            runner = TaskRunner(cfg, executor, brain=None)
            summary = runner.run()
            self.assertIn(summary["status"], ("done", "blocked"))
            self.assertTrue(os.path.exists(os.path.join(tmp, "report.json")))
            self.assertTrue(os.path.exists(os.path.join(tmp, "report.md")))
            report = json.load(open(os.path.join(tmp, "report.json"), encoding="utf-8"))
            self.assertIn("governance", report)
            self.assertTrue(report["governance"]["fast_silent_verify"])
            self.assertGreater(report["governance"]["verification_reserve_sec"], 0)


class SanitizationTests(unittest.TestCase):
    def test_graph_ui_has_no_example_findings_and_neutral_empty_state(self):
        html = build_graph_html({"nodes": [], "edges": [], "summary": {}}, target_url="http://t.example", version="vtest", generated_at="now")
        self.assertNotIn("Reflected XSS in search query parameter", html)
        self.assertNotIn("Missing security headers on application responses", html)
        self.assertNotIn("EXAMPLE_FINDINGS", html)
        self.assertIn("No live findings yet.", html)
        src = open(os.path.join(ROOT, "zipia_discovery.py"), encoding="utf-8").read()
        self.assertNotIn("Reflected XSS in search query parameter", src)
        self.assertNotIn("Missing security headers on application responses", src)
        self.assertNotIn("EXAMPLE_FINDINGS", src)


class AdversarialRegressionTests(unittest.TestCase):
    def test_worker_probe_intent_completes_and_does_not_mark_map_as_tested(self):
        from agent.graph import TraceStore
        from agent.worker import Worker

        with tempfile.TemporaryDirectory() as tmp:
            graph = ExplorationGraph(os.path.join(tmp, "exp.json"), task_id="t", goal="g")
            gid = graph.goals()[0]["id"]
            iid, _ = graph.add_intent(
                "probe search q",
                data={"direction": "probe", "target": "http://t.example/search?q=FUZZ", "method": "GET", "param": "q", "location": "query"},
                goal_id=gid,
            )
            ag = AssetGraph(os.path.join(tmp, "assets.json"), company="t")
            store = FindingsStore(os.path.join(tmp, "task"), task_id="t")
            ts = TraceStore(os.path.join(tmp, "activities.jsonl"))

            def executor(intent, worker):
                return {
                    "status": "completed",
                    "summary": "probed",
                    "facts": [{"summary": "mapped fact", "verified": True, "data": {"surface_map": True}, "urls": ["http://t.example/search"]}],
                    "assets": [{"url": "http://t.example/search", "method": "GET", "tested": True, "params": [{"name": "q", "location": "query"}]}],
                    "params_tested": [{"name": "q", "location": "query"}],
                    "payloads_tested": 1,
                    "responses": 1,
                }

            res = Worker("w1", graph, ag, store, ts, executor, task_id="t").run_one_intent()
            self.assertEqual(res["status"], "completed")
            self.assertEqual(graph.nodes[iid]["status"], "completed")
            self.assertEqual(graph.running_count(), 0)
            cov = ag.coverage("t")
            self.assertGreaterEqual(cov["endpoints_tested"], 1)
            self.assertGreaterEqual(cov["parameters_tested"], 1)
            # Facts from mapping anchor as mapped/evidence, never tested.
            fact_anchors = [a for a in ag.anchors if str(a.get("exploration_node_id", "")).startswith("fact:")]
            self.assertTrue(fact_anchors)
            self.assertTrue(all(a.get("kind") != "tested" for a in fact_anchors))

    def test_css_stacktrace_and_preexisting_payload_are_not_signals(self):
        from agent.workflow import error_signatures

        html = "<html><head><style>#stacktrace { margin-left: 60px; }</style></head><body>parent .. link ok</body></html>"
        self.assertEqual(error_signatures(html), [])
        self.assertIn("stack_trace", error_signatures("<pre>Error\\nat /srv/app/server.js:42:9</pre>"))
        baseline = {"status": 200, "headers": {"content-type": "text/html"}, "body": html, "length": len(html), "duration_ms": 10}
        resp = dict(baseline)
        j = judge_response(baseline, resp, "..", category="lfi")
        self.assertEqual(j["evidence_level"], "inert")
        self.assertEqual(j["decision"], "stop_no_signal")
        self.assertFalse(j["delta"]["body_changed"])
        self.assertFalse(j["delta"]["reflection"].get("raw"))
        self.assertNotIn("error:stack_trace", j["signals"])

    def test_generic_directory_listing_detection(self):
        body = (
            "<html><head><title>listing directory /files/</title></head>"
            "<body><h1>listing directory /files/</h1><a href='../'>Parent directory</a>"
            "<a href='a.txt'>a.txt</a><a href='sub/'>sub/</a></body></html>"
        )
        self.assertEqual(zipia.detect_directory_listing_marker(body), "listing directory /files/")
        markers = zipia.extract_signal_markers(body)
        self.assertIn("directory_listing_detected", markers)

    def test_post_json_payload_routes_to_body_not_query(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine = _engine_stub(tmp)
            engine.tmpl = zipia.RequestTemplate(url="http://t.example/", method="GET", headers=[], data=None, keyword="FUZZ")
            intent = {
                "id": "intent:9",
                "data": {
                    "target": "http://t.example/api/session",
                    "method": "POST",
                    "payloads": [['{"username":"\' OR 1=1--","password":"x"}', "sqli", "planner"]],
                },
            }
            target = engine._make_template(intent)
            self.assertEqual(target.template.method, "POST")
            self.assertNotIn("?q=", target.template.url)
            self.assertEqual(target.template.data, "FUZZ")
            self.assertEqual(target.location, "json")
            self.assertTrue(any(k.lower() == "content-type" and "json" in v.lower() for k, v in target.template.headers))
            with mock.patch.object(zipia, "perform_request", return_value={
                "status": 401, "length": 2, "words": 1, "lines": 1, "content_type": "application/json",
                "location": "", "headers": {}, "body": "{}", "error": "",
            }) as fake:
                base = zipia.probe_baseline(target.template, _engine_stub(tmp).primary, "", 2, False)
            self.assertEqual(fake.call_args[0][3], "{}")
            self.assertEqual(base["_baseline_payload"], "{}")

    def test_baseline_error_not_promoted_and_real_errors_are_promoted(self):
        hit_base = {
            "payload": "'", "status": 500, "length": 2420, "baseline_status": 500, "delta_length": 12,
            "shape_changed": False, "body_snippet": "Error: Unexpected path\\nat /srv/app/routes/x.js:18:18",
            "judge": {"signals": [], "predicate": []}, "signals": [],
        }
        self.assertIsNone(promote_anomaly_finding(hit_base, "http://t.example/x"))
        hit_new = dict(hit_base)
        hit_new["judge"] = {"signals": ["error:stack_trace"], "evidence_level": "strong"}
        hit_new["baseline_status"] = 200
        hit_new["status"] = 500
        promoted = promote_anomaly_finding(hit_new, "http://t.example/x")
        self.assertIsNotNone(promoted)
        self.assertEqual(promoted["category"], "information_disclosure")

    def test_sensitive_data_and_auth_bypass_severity_calibration(self):
        cred = {
            "title": "Sensitive credential material exposed in HTTP response",
            "category": "sensitive_data_exposure",
            "severity": "high",
            "payload": "",
            "summary": "response includes credentials",
            "evidence": 'HTTP 200, 100B; snippet={"password":"$2b$10$abcdefghijklmnopqrstuvwxyz0123456789"}',
            "data": {"signals": ["sensitive_credential_material"]},
        }
        cal = calibrate_severity(cred, [])
        self.assertEqual(cal["severity"], "high")
        bypass = {
            "title": "Authentication bypass on login",
            "category": "authentication_bypass",
            "severity": "high",
            "payload": '{"username":"\' OR 1=1--"}',
            "summary": "denied baseline returned token",
            "evidence": 'HTTP 200; response {"token":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"}',
            "data": {"signals": ["possible_auth_bypass"]},
        }
        cal2 = calibrate_severity(bypass, [])
        self.assertIn(cal2["severity"], ("high", "critical"))

    def test_seclists_and_payloadsallthethings_integration_intact(self):
        from zipia_wordlists import collect_wordlists
        from zipia_discovery import _corpus_lines

        with tempfile.TemporaryDirectory() as tmp:
            rel = os.path.join("Fuzzing", "Databases", "SQLi", "Generic-SQLi.txt")
            full = os.path.join(tmp, rel)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w", encoding="utf-8") as fh:
                fh.write("' OR 1=1--\n' UNION SELECT NULL--\n")
            args = SimpleNamespace(
                wordlist=None,
                wordlist_limit=100,
                no_seclists=False,
                seclists=True,
                seclists_dir=tmp,
                seclists_category="sqli",
                seclists_count=5,
            )
            tmpl = SimpleNamespace(url="http://t.example/search?q=FUZZ")
            wl = collect_wordlists(args, tmpl, {"owasp": ["A03"], "apisec": []})
            self.assertTrue(wl["seclists"]["detected"])
            self.assertGreater(wl["seclists"]["added"], 0)
            self.assertTrue(wl["payloads"])
            self.assertTrue(all(p.get("payload") for p in wl["payloads"]))
            corpus, sources = _corpus_lines(seclists_dir=tmp, limit=50)
            self.assertTrue(corpus)
            self.assertTrue(any("SecLists" in str(s) or "seclists" in str(s).lower() for s in (sources or [])) or sources)
            self.assertTrue(any("PayloadsAllTheThings" in str(x) for x in zipia.OWASP_REFERENCE_SOURCES))

    def test_retester_requires_marker_or_semantic_signal_on_500(self):
        from agent.retester import Retester

        with tempfile.TemporaryDirectory() as tmp:
            store = FindingsStore(os.path.join(tmp, "task"), task_id="t")
            req = {"method": "GET", "url": "http://t.example/x?q=%27", "headers": {}, "body": None}
            resp = {"status": 500, "headers": {}, "body": "MARKER server oops", "length": 17}
            ev = {"request": req, "response": resp, "purpose": "proof", "verified": True, "reproduce": {"contains": ["MARKER"]}}
            fid = store.add_finding(
                title="SQL injection", category="sqli", severity="high", payload="'",
                verified=True, evidence_entries=[ev], reproduce={"contains": ["MARKER"]},
            )
            retester = Retester(
                store,
                sender=lambda request: {"status": 500, "headers": {}, "body": "XXXXXX server oops", "length": 17},
            )
            out = retester.retest_finding(fid)
            self.assertEqual(out["status"], "cannot_confirm")


if __name__ == "__main__":
    unittest.main()
