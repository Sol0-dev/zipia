"""Regression tests for task-flow updates: leases, proof gating, retest sync, traces."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from agent.findings import FindingsStore, RETEST_FIXED, RETEST_DISPLAY, RETEST_STILL_REPRODUCIBLE
from agent.retester import Retester
from agent.graph import AssetGraph, ExplorationGraph, TraceStore
from agent.orchestrator import TaskConfig, TaskRunner
from agent.worker import Worker


class IntentLeaseTests(unittest.TestCase):
    def test_claim_lease_heartbeat_reclaim_and_fencing(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = ExplorationGraph(os.path.join(tmp, "exp.json"), task_id="t", goal="g")
            graph.claim_ttl_sec = 0.2
            gid = graph.goals()[0]["id"]
            iid, _ = graph.add_intent("probe q", {"direction": "probe", "target": "http://t.example/?q=FUZZ", "param": "q"}, goal_id=gid)

            claimed = graph.claim_intent("w1")
            self.assertIsNotNone(claimed)
            token1 = claimed["data"]["claim_token"]
            self.assertTrue(token1)
            self.assertEqual(claimed["data"]["attempts"], 1)
            self.assertTrue(graph.claim_valid(iid, token1, "w1"))

            # Live heartbeat renews the lease without bumping the graph revision.
            rev_before = graph.revision
            old_hb = graph.nodes[iid]["data"]["heartbeat_at"]
            self.assertTrue(graph.heartbeat_intent(iid, "w1", token1))
            self.assertEqual(graph.revision, rev_before)
            self.assertNotEqual(graph.nodes[iid]["data"]["heartbeat_at"], old_hb)
            self.assertFalse(graph.heartbeat_intent(iid, "w2", "wrong-token"))

            # Force expiry, reclaim, and verify the new claim fences out the old worker.
            graph.nodes[iid]["data"]["heartbeat_at"] = "2000-01-01T00:00:00+00:00"
            graph.nodes[iid]["data"]["lease_expires_at"] = "2000-01-01T00:00:00+00:00"
            self.assertEqual(graph.reclaim_expired_intents(), 1)
            node = graph.nodes[iid]
            self.assertEqual(node["status"], "queued")
            self.assertEqual(node["data"]["previous_worker_id"], "w1")
            self.assertNotIn("claim_token", node["data"])

            claimed2 = graph.claim_intent("w2")
            token2 = claimed2["data"]["claim_token"]
            self.assertNotEqual(token1, token2)
            self.assertEqual(claimed2["data"]["attempts"], 2)
            self.assertFalse(graph.complete_intent(iid, status="completed", claim_token=token1))
            self.assertEqual(graph.nodes[iid]["status"], "running")
            self.assertTrue(graph.complete_intent(iid, status="completed", claim_token=token2))
            self.assertEqual(graph.nodes[iid]["status"], "completed")

    def test_worker_heartbeat_keeps_lease_alive_under_reclaim_loop(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = ExplorationGraph(os.path.join(tmp, "exp.json"), task_id="t", goal="g")
            graph.claim_ttl_sec = 0.25
            graph.heartbeat_interval_sec = 0.05
            gid = graph.goals()[0]["id"]
            iid, _ = graph.add_intent("slow probe", {"direction": "probe", "target": "http://t.example/?q=FUZZ"}, goal_id=gid)
            ag = AssetGraph(os.path.join(tmp, "assets.json"), company="t")
            store = FindingsStore(os.path.join(tmp, "task"), task_id="t")
            ts = TraceStore(os.path.join(tmp, "activities.jsonl"))

            def slow_executor(intent, worker):
                time.sleep(0.45)
                return {"status": "completed", "summary": "done", "payloads_tested": 1, "responses": 1}

            stop_reclaim = threading.Event()

            def reclaim_loop():
                while not stop_reclaim.wait(0.04):
                    graph.reclaim_expired_intents()

            th = threading.Thread(target=reclaim_loop, daemon=True)
            th.start()
            try:
                res = Worker("w1", graph, ag, store, ts, slow_executor, task_id="t").run_one_intent()
            finally:
                stop_reclaim.set()
                th.join(timeout=1.0)
            self.assertEqual(res["status"], "completed")
            self.assertEqual(graph.nodes[iid]["status"], "completed")
            self.assertEqual(int(graph.nodes[iid]["data"].get("attempts") or 0), 1)

    def test_workers_can_search_each_others_traces(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = ExplorationGraph(os.path.join(tmp, "exp.json"), task_id="t", goal="g")
            ag = AssetGraph(os.path.join(tmp, "assets.json"), company="t")
            store = FindingsStore(os.path.join(tmp, "task"), task_id="t")
            ts = TraceStore(os.path.join(tmp, "activities.jsonl"))
            ts.record("w1", "intent:1", 1, "probe", target="http://t.example/api?q=1", summary="observed needle-token-42")
            w2 = Worker("w2", graph, ag, store, ts, lambda i, w: {}, task_id="t")
            hits = w2.search_traces("needle-token-42")
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["worker_id"], "w1")


class ProofAndRetestSyncTests(unittest.TestCase):
    def _runner(self, tmp):
        cfg = TaskConfig(
            goal="prove it",
            target_url="http://t.example/search?q=FUZZ",
            work_dir=tmp,
            max_workers=1,
            max_planner_rounds=1,
            timeout_sec=5.0,
            retest=False,
            planner_debounce=0.0,
        )
        return TaskRunner(cfg, lambda intent, worker: {"status": "completed", "summary": "noop"})

    def test_prove_goal_requires_bound_matching_store_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = self._runner(tmp)
            graph = runner.exploration_graph
            store = runner.findings_store
            gid = graph.goals()[0]["id"]
            iid, _ = graph.add_intent("probe", {"direction": "probe", "target": "http://t.example/search?q=FUZZ"}, goal_id=gid)
            proof = {
                "request": {"method": "GET", "url": "http://t.example/search?q=%27", "headers": {}},
                "response": {"status": 500, "headers": {}, "body": "SQLITE_ERROR near q"},
                "purpose": "proof",
                "verified": True,
            }
            fid = store.add_finding(
                title="SQL injection", category="sqli", severity="high", verified=True,
                evidence_entries=[proof], data={"url": "http://t.example/search"},
            )
            fnode = graph.add_finding(
                iid, "SQL injection",
                data={"finding_id": fid, "category": "sqli", "url": "http://t.example/search"},
                verified=True, evidence_ids=["ev1"], finding_id=fid,
            )
            self.assertTrue(graph.prove_goal(gid, fnode, reason="bound proof"))

            # A finding whose bound proof host does not match its linked target is rejected.
            bad_proof = {
                "request": {"method": "GET", "url": "http://evil.example/x?q=%27", "headers": {}},
                "response": {"status": 500, "headers": {}, "body": "SQLITE_ERROR near q"},
                "purpose": "proof",
                "verified": True,
            }
            bad_fid = store.add_finding(
                title="SQL injection bad host", category="sqli", severity="high", verified=True,
                evidence_entries=[bad_proof], data={"url": "http://t.example/search", "path": "/other"},
            )
            bad_node = graph.add_finding(
                iid, "SQL injection bad host",
                data={"finding_id": bad_fid, "category": "sqli", "url": "http://t.example/search", "path_key": "/other"},
                verified=True, evidence_ids=["ev1"], finding_id=bad_fid,
            )
            gid2 = graph.add_goal("second goal")
            with self.assertRaises(ValueError):
                graph.prove_goal(gid2, bad_node, reason="must reject host mismatch")

            # Unknown store finding ids are also refused.
            fake_node = graph.add_finding(iid, "fake", data={"finding_id": "f999", "category": "sqli"}, verified=True, evidence_ids=["ev1"], finding_id="f999")
            with self.assertRaises(ValueError):
                graph.prove_goal(gid2, fake_node, reason="must reject missing store record")

    def test_retest_status_syncs_to_graph_finding_node(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = self._runner(tmp)
            graph = runner.exploration_graph
            store = runner.findings_store
            gid = graph.goals()[0]["id"]
            iid, _ = graph.add_intent("probe", {"direction": "probe", "target": "http://t.example/search?q=FUZZ"}, goal_id=gid)
            proof = {
                "request": {"method": "GET", "url": "http://t.example/search?q=%27", "headers": {}},
                "response": {"status": 500, "headers": {}, "body": "SQLITE_ERROR near q"},
                "purpose": "proof",
                "verified": True,
            }
            fid = store.add_finding(
                title="SQL injection", category="sqli", severity="high", verified=True,
                evidence_entries=[proof], data={"url": "http://t.example/search"},
            )
            fnode = graph.add_finding(
                iid, "SQL injection",
                data={"finding_id": fid, "category": "sqli", "url": "http://t.example/search"},
                verified=True, evidence_ids=["ev1"], finding_id=fid,
            )
            store.set_retest(fid, RETEST_FIXED, note="patched")
            self.assertEqual(runner._sync_finding_nodes(), 1)
            d = graph.nodes[fnode]["data"]
            self.assertEqual(d.get("retest_status"), RETEST_FIXED)
            self.assertEqual(d.get("retest_display"), RETEST_DISPLAY[RETEST_FIXED])


class WorkflowEvidenceReplayTests(unittest.TestCase):
    def test_workflow_store_keeps_replay_headers_while_exports_are_redacted(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = FindingsStore(tmp, task_id="t")
            proof = {
                "request": {
                    "method": "GET",
                    "url": "http://t.example/search?q=%27",
                    "headers": {"Cookie": "lab_session=RAWCOOKIE123", "X-Trace": "ok"},
                },
                "response": {"status": 200, "headers": {}, "body": "SQLITE_ERROR near q"},
                "purpose": "proof",
                "verified": True,
            }
            fid = store.add_finding(
                title="SQL injection", category="sqli", severity="high", verified=True,
                evidence_entries=[proof], data={"url": "http://t.example/search", "verify_contains": ["SQLITE_ERROR"]},
            )
            paths = store.write_exports(extra={"target": "http://t.example", "goal": "g"})
            report = json.load(open(paths["report_json"], encoding="utf-8"))
            self.assertEqual(report["findings"][0]["evidence_refs"][0]["request"]["headers"]["Cookie"], "***REDACTED***")
            reloaded = FindingsStore(tmp, task_id="t")
            stored = reloaded.get(fid)
            self.assertEqual(stored["evidence_refs"][0]["request"]["headers"]["Cookie"], "lab_session=RAWCOOKIE123")

            seen = {}

            def sender(req):
                seen["cookie"] = (req.get("headers") or {}).get("Cookie")
                return {"status": 200, "headers": {"content-type": "text/html"}, "body": "Database error: SQLITE_ERROR near q", "length": 40}

            res = Retester(reloaded, sender=sender).retest_finding(fid)
            self.assertEqual(seen.get("cookie"), "lab_session=RAWCOOKIE123")
            self.assertEqual(res["status"], RETEST_STILL_REPRODUCIBLE)
            self.assertEqual(res["display"], RETEST_DISPLAY[RETEST_STILL_REPRODUCIBLE])
            # Retest evidence is also saved raw for future replay, not redacted.
            after = FindingsStore(tmp, task_id="t").get(fid)
            retest_refs = [r for r in after["evidence_refs"] if r.get("purpose") == "retest"]
            self.assertTrue(retest_refs)
            self.assertEqual(retest_refs[-1]["request"]["headers"]["Cookie"], "lab_session=RAWCOOKIE123")


if __name__ == "__main__":
    unittest.main()
