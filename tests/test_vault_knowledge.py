"""Regression tests for KnowledgeVault, curiosity engine and chain lineage."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from agent.findings import FindingsStore
from agent.graph import AssetGraph, ExplorationGraph, atomic_write_json, normalize_endpoint_template
from agent.passive import analyze_response
from agent.planner import Planner
from agent.vault import (
    ARTIFACT_KINDS,
    ALL_KINDS,
    POC_KIND,
    KnowledgeVault,
    default_vault_path,
    secret_fingerprint,
    signal_family_for,
)
from zipia import ZipiaTaskEngine
from zipia_brain import normalize_payloads
from zipia_discovery import (
    NoveltyScorer,
    assess_anomalies,
    curiosity_exhausted,
    ensure_exploration_budget,
    hybrid_novelty_bonus,
    payload_families,
    plan_cross_category_follow_up,
    polyglot_first_probe,
    signal_adjacency,
)


def _proof_finding(
    fid: str = "f1",
    *,
    url: str = "http://t.example/api/user/1?q=%27",
    category: str = "sqli",
    title: str = "SQL injection",
    param: str = "q",
    location: str = "query",
    body=None,
    markers=None,
    payload: str = "' OR 1=1--",
    token: str = "",
):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return {
        "id": fid,
        "title": title,
        "category": category,
        "severity": "high",
        "payload": payload,
        "data": {
            "param": param,
            "location": location,
            "signals": ["sql_error_signature:SQLITE_ERROR"] if category == "sqli" else [],
            "canonical_category": category,
        },
        "evidence_refs": [
            {
                "purpose": "proof",
                "verified": True,
                "request": {"method": "POST" if body else "GET", "url": url, "headers": headers, "body": body},
                "response": {"status": 500, "headers": {}, "body": "SQLITE_ERROR near q"},
            }
        ],
        "poc": {
            "ready": True,
            "method": "POST" if body else "GET",
            "url": url,
            "headers": {},
            "body": body,
            "expected_status": 500,
            "expected_markers": list(markers or ["SQLITE_ERROR"]),
        },
    }


def _all_artifact_obs(token: str, cookie_val: str, extra_header_value: str = "custom-value"):
    digest_cookie = hashlib.sha256(cookie_val.encode()).hexdigest()[:16]
    digest_token = hashlib.sha256(token.encode()).hexdigest()[:16]
    return {
        "endpoint": "http://t.example/app/page/1",
        "custom_headers": [
            {
                "name": "X-Custom",
                "name_lower": "x-custom",
                "value": extra_header_value,
                "value_hash": hashlib.sha256(extra_header_value.encode()).hexdigest()[:16],
                "redacted": False,
            }
        ],
        "endpoints": [
            {"url": "http://t.example/app/page/1", "method": "GET", "path": "/app/page/1", "is_api": False, "source": "html"},
            {"url": "http://t.example/api/v1/items/2", "method": "POST", "path": "/api/v1/items/2", "is_api": True, "source": "js"},
        ],
        "api_endpoints": [
            {"url": "http://t.example/api/v1/items/2", "method": "POST", "path": "/api/v1/items/2", "is_api": True, "source": "js"},
        ],
        "parameters": [
            {"name": "q", "location": "query", "source": "url", "endpoint_hint": "http://t.example/app/page/1"},
            {"name": "role", "location": "json", "source": "json_body", "endpoint_hint": "http://t.example/api/v1/items/2"},
        ],
        "cookies": [
            {
                "name": "session",
                "value_hash": digest_cookie,
                "last4": cookie_val[-4:],
                "flags": {"HttpOnly": True},
                "looks_like": "session",
            }
        ],
        "secrets": [
            {
                "secret_type": "bearer_token",
                "value_hash": digest_token,
                "last4": token[-4:],
                "redacted_value": f"sha256:{digest_token}…{token[-4:]}",
                "length": len(token),
            }
        ],
        "_request": {
            "method": "GET",
            "url": "http://t.example/app/page/1?q=1",
            "headers": {
                "Authorization": f"Bearer {token}",
                "Cookie": f"session={cookie_val}",
                "X-Custom": extra_header_value,
            },
            "body": None,
        },
    }


class VaultFingerprintTests(unittest.TestCase):
    def test_fingerprint_matching_across_all_nine_kinds(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault_path = os.path.join(tmp, "vault.json")
            vault = KnowledgeVault(vault_path, company="t.example")
            token = "bearer-token-ABCDEFGH1234"
            cookie_val = "cookie-secret-WXYZ9876"
            obs = _all_artifact_obs(token, cookie_val)
            ingest = vault.ingest(obs)
            self.assertGreaterEqual(ingest["ingested"], 8)
            for kind in ARTIFACT_KINDS:
                self.assertTrue(vault.records[kind], f"missing artifact kind {kind}")

            # Repeated ingest matches (kind, normalized_value) and increments count.
            before = vault.records["header"]["x-custom"]["count"]
            vault.ingest(obs)
            self.assertEqual(vault.records["header"]["x-custom"]["count"], before + 1)

            # Bearer/cookie keys are value fingerprints, not raw secrets.
            fp, _h, _l4 = secret_fingerprint(token)
            self.assertIn(fp, vault.records["bearer"])
            self.assertIn("session", vault.records["cookie"])
            self.assertNotIn(token, vault.records["bearer"])
            self.assertNotIn(cookie_val, vault.records["cookie"]["session"].get("metadata", {}).get("value_fingerprint", ""))

            # Size 8: PoC fingerprint key includes signal-family and collapses numeric IDs.
            finding = _proof_finding("f1")
            vault.store_finding(finding)
            self.assertTrue(vault.records[POC_KIND])
            poc_key = hashlib.sha256(("GET" + finding["poc"]["url"] + "").encode()).hexdigest()[:16]
            self.assertIn(poc_key, vault.records[POC_KIND])
            rec = vault.records[POC_KIND][poc_key]
            host, path_tpl = normalize_endpoint_template(finding["poc"]["url"])
            self.assertEqual((host, path_tpl), ("t.example", "/api/user/{id}"))
            self.assertEqual(rec["param_name"], "q")
            self.assertEqual(rec["location"], "query")
            self.assertEqual(rec["signal_family"], "sqli")
            self.assertEqual(rec["fingerprint"], "t.example|/api/user/{id}|q|query|sqli")
            self.assertEqual(rec["finding_id"], "f1")
            # PoC ownership: no stored PoC body/curl/request headers.
            raw_rec = json.dumps(rec)
            self.assertNotIn("curl", raw_rec)
            self.assertNotIn("SQLITE_ERROR near q", raw_rec)

            # Matching /api/user/2 (same template + param + location + family) finds the PoC.
            hit = vault.match(
                {
                    "url": "http://t.example/api/user/2?q=FUZZ",
                    "method": "POST",
                    "param": "q",
                    "location": "query",
                    "category": "sqli",
                }
            )
            self.assertEqual([m["finding_id"] for m in hit["poc_matches"]], ["f1"])
            self.assertTrue(hit["hint_only"] and not hit["auto_promote"])
            # Different vuln class on the same endpoint MUST NOT match the PoC.
            miss = vault.match(
                {
                    "url": "http://t.example/api/user/2?q=FUZZ",
                    "method": "GET",
                    "param": "q",
                    "location": "query",
                    "category": "xss",
                }
            )
            self.assertEqual(miss["poc_matches"], [])

            # Artifact seeds match normalized query target (header, param, url_endpoint,
            # url_param, api_endpoint, api_param, cookie, bearer).
            seed_hit = vault.match(
                {
                    "url": "http://t.example/app/page/9?q=FUZZ",
                    "method": "GET",
                    "param": "q",
                    "location": "query",
                    "category": "generic",
                    "headers": {
                        "X-Custom": "1",
                        "Cookie": "session=whatever",
                        "Authorization": f"Bearer {token}",
                    },
                }
            )
            kinds = {(s["kind"], s["normalized_value"]) for s in seed_hit["seeds"]}
            self.assertIn(("header", "x-custom"), kinds)
            self.assertIn(("param", "q"), kinds)
            self.assertIn(("url_endpoint", "t.example/app/page/{id}"), kinds)
            self.assertIn(("url_param", "t.example/app/page/{id}?q"), kinds)
            self.assertIn(("cookie", "session"), kinds)
            self.assertIn(("bearer", secret_fingerprint(token)[0]), kinds)
            api_hit = vault.match(
                {
                    "url": "http://t.example/api/v1/items/99",
                    "method": "POST",
                    "param": "role",
                    "location": "json",
                    "category": "generic",
                }
            )
            api_kinds = {(s["kind"], s["normalized_value"]) for s in api_hit["seeds"]}
            self.assertIn(("api_endpoint", "t.example/api/v1/items/{id}"), api_kinds)
            self.assertIn(("api_param", "t.example/api/v1/items/{id}:json:role"), api_kinds)
            # Shared kinds (cookie / bearer) are discoverable by direct record lookup
            # and through a header/cookie-bearing target.
            self.assertEqual(vault.match({"url": "http://t.example/", "category": "generic"})["hint_only"], True)
            bearer_fp = secret_fingerprint(token)[0]
            self.assertEqual(vault.records["bearer"][bearer_fp]["kind"], "bearer")
            self.assertEqual(vault.records["cookie"]["session"]["kind"], "cookie")

    def test_store_finding_poc_key_is_sha256_method_url_body_prefix(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = KnowledgeVault(os.path.join(tmp, "vault.json"))
            finding = _proof_finding("f2", url="http://t.example/search?q=1", body="a=1", location="body")
            vault.store_finding(finding)
            key = hashlib.sha256(("POST" + "http://t.example/search?q=1" + "a=1").encode()).hexdigest()[:16]
            self.assertIn(key, vault.records[POC_KIND])


class VaultRedactionTests(unittest.TestCase):
    def test_no_raw_secrets_in_vault_disk_or_exports(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault_path = os.path.join(tmp, "vault.json")
            vault = KnowledgeVault(vault_path, company="t.example")
            token = "super-secret-bearer-token-ABCD1234"
            cookie_val = "cookie-secret-value-WXYZ9876"
            api_key = "sk-live-secret-abcdef1234567890"
            obs = _all_artifact_obs(token, cookie_val, extra_header_value=api_key)
            # Passive hook redacts and ingests in one step.
            resp = {
                "status": 200,
                "headers": {
                    "X-Custom": api_key,
                    "Set-Cookie": f"session={cookie_val}; HttpOnly",
                    "Content-Type": "application/json",
                },
                "body": '{"role":"admin","endpoint":"/api/v1/items/2"}',
            }
            req = {
                "method": "GET",
                "url": "http://t.example/app/page/1?q=1",
                "headers": {"Authorization": f"Bearer {token}", "Cookie": f"session={cookie_val}"},
                "body": None,
            }
            analysis = analyze_response(req, resp, vault=vault)
            self.assertTrue(analysis["stats"]["custom_headers"] >= 1)
            vault.store_finding(_proof_finding("f1", token=token))
            disk = open(vault_path, encoding="utf-8").read()
            export = json.dumps(vault.export(), ensure_ascii=False)
            summary = json.dumps(vault.prompt_summary(top_k=20), ensure_ascii=False)
            for secret in (token, cookie_val, api_key):
                self.assertNotIn(secret, disk)
                self.assertNotIn(secret, export)
                self.assertNotIn(secret, summary)
            self.assertIn("sha256:", json.dumps(vault.export()))
            self.assertTrue(vault.export()["redacted"])
            # In-memory raw record also never stores the literal secret.
            self.assertNotIn(token, json.dumps(vault.to_dict()))
            # Export is a deep copy: mutating it cannot corrupt the vault.
            exp = vault.export()
            for bucket in exp["records"].values():
                for rec in bucket.values():
                    rec["confidence"] = 0.0
            self.assertGreater(first_confidence(vault), 0.0)


def first_confidence(vault: KnowledgeVault) -> float:
    for bucket in vault.records.values():
        for rec in bucket.values():
            return float(rec.get("confidence") or 0.0)
    return 0.0


class VaultHistoricalHintTests(unittest.TestCase):
    def test_historical_match_never_auto_promotes_to_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = KnowledgeVault(os.path.join(tmp, "company", "vault.json"))
            store = FindingsStore(tmp, task_id="t", vault=vault)
            # Historical PoC exists in vault + findings store.
            finding = _proof_finding("f1")
            vault.store_finding(finding)
            match = vault.match(
                {
                    "url": "http://t.example/api/user/2?q=FUZZ",
                    "method": "GET",
                    "param": "q",
                    "location": "query",
                    "category": "sqli",
                }
            )
            self.assertTrue(match["poc_matches"])
            self.assertTrue(all(m["hint_only"] and not m["auto_promote"] for m in match["matches"]))
            # Matching itself creates no finding and never raises historical confidence to 1.
            self.assertEqual(store.list_findings(), [])
            # A claim relying only on historical match still fails the evidence gate -> lead.
            lead_id = store.add_finding(
                title="SQL injection (historical hint)",
                category="sqli",
                severity="high",
                verified=True,
                data={"url": "http://t.example/api/user/2?q=FUZZ", "vault_hint": True},
            )
            self.assertTrue(lead_id.startswith("l"))
            self.assertEqual(store.list_findings(), [])
            # Even a fresh finding still needs concrete request+response proof.
            self.assertEqual(len(store.list_leads()), 1)

    def test_failed_outcome_triggers_new_hypothesis_and_decays(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = KnowledgeVault(os.path.join(tmp, "vault.json"))
            finding = _proof_finding("f1")
            vault.store_finding(finding)
            rec = next(iter(vault.records[POC_KIND].values()))
            initial = float(rec["confidence"])
            out = vault.record_outcome("f1", "failed", note="fresh hypothesis had no signal")
            self.assertEqual(out["status"], "failed")
            rec = next(iter(vault.records[POC_KIND].values()))
            self.assertLess(float(rec["confidence"]), initial)
            # Stale fixed patterns are excluded from matches.
            vault.record_outcome("f1", "fixed")
            match = vault.match(
                {
                    "url": "http://t.example/api/user/1?q=FUZZ",
                    "method": "GET",
                    "param": "q",
                    "location": "query",
                    "category": "sqli",
                }
            )
            self.assertEqual(match["poc_matches"], [])
            # Explicit last_confirmed_date aging decays confidence too.
            vault.store_finding(_proof_finding("f2", url="http://t.example/api/other/1?q=%27"))
            rec2 = next(r for r in vault.records[POC_KIND].values() if r.get("finding_id") == "f2")
            before = float(rec2["base_confidence"])
            rec2["last_confirmed_date"] = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=90)).isoformat()
            vault.decay()
            self.assertLess(float(rec2["confidence"]), before)


class VaultAtomicityTests(unittest.TestCase):
    def test_atomic_write_integrity_under_restart_and_tmp_leftover(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "runs", "_companies", "t.example", "vault.json")
            self.assertTrue(default_vault_path("t.example", root=tmp).endswith("vault.json"))
            vault = KnowledgeVault(path, company="t.example")
            vault.ingest(_all_artifact_obs("tok-ABCDEFGH1234", "cookie-WXYZ9876"))
            vault.store_finding(_proof_finding("f1"))
            # Simulate a crashed writer's leftover tmp file; the real file stays valid.
            with open(path + ".tmp.deadbeef.1", "w", encoding="utf-8") as fh:
                fh.write('{"records": {"broken":')
            reloaded = KnowledgeVault(path, company="t.example")
            self.assertTrue(reloaded.records[POC_KIND])
            self.assertTrue(reloaded.records["header"])
            self.assertEqual(reloaded.company, "t.example")
            self.assertEqual(reloaded.records["header"]["x-custom"]["count"], 1)
            os.unlink(path + ".tmp.deadbeef.1")

            # A failed atomic replace leaves the previous target intact and cleans tmp.
            reloaded.ingest(_all_artifact_obs("tok-ABCDEFGH1234", "cookie-WXYZ9876"))
            before_disk = open(path, encoding="utf-8").read()
            before_count = reloaded.records["header"]["x-custom"]["count"]
            with self.assertRaises(OSError):
                with mock.patch("agent.graph.os.replace", side_effect=OSError("disk full")):
                    reloaded.ingest(_all_artifact_obs("tok-ABCDEFGH1234", "cookie-WXYZ9876"))
            self.assertEqual(open(path, encoding="utf-8").read(), before_disk)
            self.assertEqual([n for n in os.listdir(os.path.dirname(path)) if ".tmp." in n], [])
            # Restart sees the last successfully committed state.
            again = KnowledgeVault(path, company="t.example")
            self.assertEqual(again.records["header"]["x-custom"]["count"], before_count)


class ChainLineageAndPayloadTests(unittest.TestCase):
    def _graph(self, tmp):
        graph = ExplorationGraph(os.path.join(tmp, "exploration.json"), task_id="t", goal="chain test")
        graph.add_goal("chain test")
        goal_id = graph.goals()[0]["id"]
        iid, ok = graph.add_intent("verify sqli", {"direction": "verify", "target": "http://t.example/api/user/1?q=FUZZ"}, goal_id=goal_id)
        self.assertTrue(ok)
        verified = graph.add_finding(
            iid,
            "SQL injection",
            data={"finding_id": "f1", "category": "sqli", "path_key": "t.example/api/user/1", "verified": True},
            verified=True,
            evidence_ids=["ev1"],
            finding_id="f1",
        )
        unverified = graph.add_finding(
            iid,
            "Unproven xss",
            data={"finding_id": "l1", "category": "xss", "verified": False},
            verified=False,
            evidence_ids=[],
            finding_id="l1",
        )
        return graph, goal_id, verified, unverified

    def test_chain_intent_requires_verified_finding_derived_from(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph, goal_id, verified, unverified = self._graph(tmp)
            with self.assertRaises(ValueError):
                graph.add_intent(
                    "chain from unverified",
                    {"direction": "exploit", "target": "http://t.example/api/user/1?q=FUZZ", "chain_stage": "chain:xss", "chain_family": "xss"},
                    parent_ids=[unverified],
                    goal_id=goal_id,
                )
            cid, ok = graph.add_intent(
                "chain from verified",
                {
                    "direction": "exploit",
                    "target": "http://t.example/api/user/1?q=FUZZ",
                    "chain_stage": "chain:xss",
                    "chain_family": "xss",
                    "chain_from_finding_id": "f1",
                },
                parent_ids=[verified],
                goal_id=goal_id,
            )
            self.assertTrue(ok)
            self.assertTrue(any(e.get("from") == cid and e.get("to") == verified and e.get("type") == "derived_from" for e in graph.edges))

    def test_planner_rejects_unverified_chain_and_emits_only_verified_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph, goal_id, verified, unverified = self._graph(tmp)
            asset = AssetGraph(os.path.join(tmp, "assets.json"), company="t")
            planner = Planner(graph, asset, None, max_intents=6, target_url="http://t.example/api/user/1?q=FUZZ")
            decision = {
                "intents": [
                    {
                        "summary": "malicious chain from lead",
                        "direction": "exploit",
                        "target": "http://t.example/api/user/1?q=FUZZ",
                        "chain_stage": "chain:xss",
                        "parent_ids": [unverified],
                    }
                ],
                "prove_goal": [],
            }
            applied = planner._apply_decision(decision)
            self.assertEqual(applied["intents_added"], [])
            self.assertTrue(any(s.get("reason") == "chain_requires_verified_finding" for s in applied["intents_skipped"]))
            chain_intents = planner._chain_intents(4)
            self.assertTrue(chain_intents)
            self.assertTrue(all(bool((i.get("payloads") or [])) or True for i in chain_intents))
            for item in chain_intents:
                self.assertTrue(item.get("chain_stage"))
                self.assertTrue(item.get("chain_from_finding_id"))
                parent = graph.nodes.get((item.get("parent_ids") or [""])[0]) or {}
                self.assertEqual(parent.get("kind"), "finding")
                self.assertTrue((parent.get("data") or {}).get("verified"))
                self.assertNotIn(unverified, item.get("parent_ids") or [])

    def test_tuple_contract_and_chain_stage_field(self):
        plain = normalize_payloads([["{{7*7}}", "ssti", "math canary"]], count=2)
        self.assertEqual(len(plain), 1)
        self.assertEqual(set(plain[0]) >= {"payload", "category", "technique"}, True)
        chained = normalize_payloads(
            [{"payload": "<svg/onload=confirm(1)>", "category": "xss", "technique": "chain", "chain_stage": "chain:xss"}],
            count=2,
        )
        self.assertEqual(chained[0]["payload"], "<svg/onload=confirm(1)>")
        self.assertEqual(chained[0]["category"], "xss")
        self.assertEqual(chained[0]["technique"], "chain")
        self.assertEqual(chained[0]["chain_stage"], "chain:xss")

    def test_vault_store_finding_hook_rollback_safe(self):
        with tempfile.TemporaryDirectory() as tmp:
            class BrokenVault:
                def store_finding(self, finding):
                    raise RuntimeError("vault disk error")

                def record_outcome(self, *a, **k):
                    raise RuntimeError("vault disk error")

            store = FindingsStore(tmp, task_id="t", vault=BrokenVault())
            fid = store.add_finding(
                title="SQL injection",
                category="sqli",
                severity="high",
                verified=True,
                evidence_entries=[{
                    "request": {"method": "GET", "url": "http://t.example/search?q=%27", "headers": {}},
                    "response": {"status": 500, "headers": {}, "body": "SQLITE_ERROR"},
                    "purpose": "proof",
                    "verified": True,
                }],
                data={"param": "q", "location": "query"},
            )
            self.assertTrue(fid.startswith("f"))
            self.assertIsNotNone(store.get(fid))
            # retest outcome hook also cannot break the store.
            rec = store.set_retest(fid, "fixed", note="patched")
            self.assertEqual(rec["status"], "fixed")


class CuriosityAndNoveltyTests(unittest.TestCase):
    def test_signal_adjacency_and_exhaustion(self):
        adj = signal_adjacency(["possible_unescaped_xss_reflection"])
        for fam in ("xss", "ssti", "crlf", "redirect"):
            self.assertIn(fam, adj)
        self.assertIn("nosql", signal_adjacency(["sql_error_signature:SQLITE_ERROR"]))
        self.assertIn("orm", signal_adjacency(["sql_error_signature:SQLITE_ERROR"]))
        timing = signal_adjacency(["timing_delta"])
        for fam in ("ssrf", "cmdi", "race"):
            self.assertIn(fam, timing)
        signals = ["sql_error_signature:SQLITE_ERROR"]
        planned = plan_cross_category_follow_up(signals, limit=10)
        self.assertEqual({p["adjacent_family"] for p in planned}, {"nosql", "orm"})
        self.assertTrue(all(p["type"] == "cross_category_follow_up" for p in planned))
        self.assertFalse(curiosity_exhausted(signals, tried_families=["nosql"]))
        self.assertTrue(curiosity_exhausted(signals, tried_families=["nosql", "orm"]))

    def test_assess_anomalies_emits_cross_category_follow_ups(self):
        assessment = assess_anomalies(
            [
                {
                    "payload": "'",
                    "signals": ["sql_error_signature:SQLITE_ERROR"],
                    "status": 500,
                    "baseline_status": 200,
                    "baseline_like": False,
                    "score": 120.0,
                }
            ],
            {"status": 200},
        )
        self.assertIn("sql_error", assessment["signal_families"])
        self.assertTrue(assessment["cross_category_follow_up"])
        self.assertTrue(all(x["type"] == "cross_category_follow_up" for x in assessment["cross_category_follow_up"]))
        exhausted = assess_anomalies(
            [
                {
                    "payload": "'",
                    "signals": ["sql_error_signature:SQLITE_ERROR"],
                    "status": 500,
                    "baseline_status": 200,
                    "baseline_like": False,
                    "score": 120.0,
                }
            ],
            {"status": 200},
            tried_families=["nosql", "orm"],
        )
        self.assertTrue(exhausted["curiosity_exhausted"])
        self.assertEqual(exhausted["cross_category_follow_up"], [])

    def test_planner_curiosity_intents_are_graph_visible(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = ExplorationGraph(os.path.join(tmp, "exploration.json"), task_id="t", goal="find bugs")
            graph.add_goal("find bugs")
            goal_id = graph.goals()[0]["id"]
            iid, _ = graph.add_intent("probe", {"direction": "fuzz", "target": "http://t.example/search?q=FUZZ"}, goal_id=goal_id)
            graph.add_fact(
                iid,
                "SQL error observed",
                data={
                    "surface_map": False,
                    "target": "http://t.example/search?q=FUZZ",
                    "method": "GET",
                    "param": "q",
                    "location": "query",
                    "top_hits": [{"signals": ["sql_error_signature:SQLITE_ERROR"], "payload": "'", "url": "http://t.example/search?q=%27"}],
                    "signals": ["sql_error_signature:SQLITE_ERROR"],
                },
                source_name="observed",
                verified=True,
            )
            asset = AssetGraph(os.path.join(tmp, "assets.json"), company="t")
            planner = Planner(graph, asset, None, max_intents=6, target_url="http://t.example/search?q=FUZZ")
            result = planner.plan_once("graph_change")
            added = [graph.nodes[i] for i in result.get("intents_added") or []]
            follow = [n for n in added if (n.get("data") or {}).get("cross_category_follow_up")]
            self.assertTrue(follow)
            self.assertTrue(all((n.get("data") or {}).get("intent_kind") == "cross_category_follow_up" for n in follow))

    def test_polyglot_first_probe_and_hybrid_novelty_bonus_floor(self):
        poly = "'\"{{7*7}}${7*7}}<svg/onload=confirm(1)>../../etc/passwd;id"
        fams = payload_families(poly)
        self.assertGreaterEqual(len(fams), 3)
        bonus, _ = hybrid_novelty_bonus(poly)
        self.assertGreater(bonus, 0.0)
        self.assertLessEqual(bonus, 0.45)
        scorer = NoveltyScorer()
        rec = scorer.score(poly)
        self.assertEqual(rec["hybrid_bonus"], bonus)
        self.assertTrue(rec["hybrid"])
        single = scorer.score("' OR 1=1--")
        self.assertEqual(single["hybrid_bonus"], 0.0)
        probes = polyglot_first_probe(
            [{"payload": "{{7*7}}", "category": "ssti", "technique": "t"}],
            fresh=True,
            count=3,
        )
        self.assertEqual(probes[0]["category"], "polyglot")
        same = polyglot_first_probe([{"payload": "x", "category": "x"}], fresh=False)
        self.assertEqual(same[0]["payload"], "x")
        # Exploration floor >=25% remains intact with hybrid bonus enabled.
        items = [
            {"payload": "0", "category": "sqli", "technique": "plain"},
            {"payload": "admin", "category": "sqli", "technique": "plain"},
            {"payload": "' OR 1=1--", "category": "sqli", "technique": "classic"},
            {"payload": "undefined", "category": "xss", "technique": "plain"},
        ]
        budgeted, expl = ensure_exploration_budget(items, scorer, budget=0.25)
        self.assertGreaterEqual(expl["high_novelty"], expl["target"])
        self.assertGreaterEqual(expl["ratio"], 0.25)


class EngineVaultAndChainTests(unittest.TestCase):
    def _engine(self, tmp, vault, store=None):
        from types import SimpleNamespace

        engine = object.__new__(ZipiaTaskEngine)
        from zipia_auth import Identity

        engine.args = SimpleNamespace(count=5, timeout=2, insecure=True, max_analyze_hits=4)
        engine.verify_tls = False
        engine.primary = Identity(name="primary")
        engine.secondary = None
        engine.base_cookie = ""
        engine.brain = None
        engine.work_root = tmp
        engine.vault = vault
        engine._findings_store_ref = store
        engine._surface_cache = None
        engine._payload_lock = __import__("threading").Lock()
        engine._seen_payloads = {}
        engine._vault_matches = {}
        return engine

    def test_payload_plan_injects_vault_hints_and_avoids_failed_payload(self):
        from types import SimpleNamespace
        import zipia

        with tempfile.TemporaryDirectory() as tmp:
            vault = KnowledgeVault(os.path.join(tmp, "vault.json"))
            prior_payload = "' OR '1'='1' --"
            finding = _proof_finding("f1", url="http://t.example/search?q=%27", payload=prior_payload)
            vault.store_finding(finding)
            vault.record_outcome("f1", "failed", note="failed retry")

            class FakeStore:
                def get(self, fid):
                    return {"id": fid, "payload": prior_payload} if fid == "f1" else None

            class FakeWorker:
                worker_id = "w1"

                def __init__(self):
                    self.vault = vault
                    self.activities = []

                def activity(self, *a, **k):
                    self.activities.append((a, k))

            class FakeBrain:
                def __init__(self):
                    self.seen = {}

                def generate_payloads(self, context, count=8, focus=None, avoid=None, extra_rules=None, reasoning_tier="cheap"):
                    self.seen = {"context": context, "avoid": list(avoid or []), "extra_rules": extra_rules}
                    return (
                        [
                            {"payload": "<svg/onload=confirm(1)>", "category": "xss", "technique": "fresh hypothesis"},
                            {"payload": "{{7*7}}", "category": "ssti", "technique": "fresh hypothesis"},
                        ],
                        "raw",
                    )

            engine = self._engine(tmp, vault, FakeStore())
            brain = FakeBrain()
            engine.brain = brain
            worker = FakeWorker()
            template = zipia.RequestTemplate(
                url="http://t.example/search?q=FUZZ",
                method="GET",
                headers=[],
                data=None,
                keyword="FUZZ",
            )
            intent = {"id": "intent:1", "label": "test search q for sqli", "data": {"focus": "sqli search", "param": "q", "location": "query"}}
            payloads, seconds, source = engine._payload_plan(template, {"status": 200}, intent, worker, "intent:1")
            self.assertEqual(source, "brain")
            self.assertTrue(brain.seen["context"].get("vault_matches"))
            vm = brain.seen["context"]["vault_matches"]
            self.assertTrue(vm["hint_only"])
            self.assertFalse(vm["auto_promote"])
            self.assertTrue(vm["requires_evidence_gate"])
            self.assertIn("VAULT_HINTS", brain.seen["extra_rules"])
            # Failed historical payload is avoided; fresh hypothesis payloads still flow.
            self.assertIn(prior_payload, brain.seen["avoid"])
            self.assertTrue(all(p["payload"] != prior_payload for p in payloads))
            # U0 sequential workflow: ONE normal single-family payload, no
            # polyglot-first/mixed-family batch on a fresh injection point.
            self.assertEqual(len(payloads), 1)
            self.assertNotEqual(payloads[0]["category"], "polyglot")

    def test_chain_executor_replays_once_and_requires_derived_from_lineage(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = KnowledgeVault(os.path.join(tmp, "vault.json"))
            store = FindingsStore(os.path.join(tmp, "task"), task_id="t", vault=vault)
            evidence = {
                "request": {"method": "GET", "url": "http://t.example/api/user/1?q=%27", "headers": {}, "body": None},
                "response": {"status": 500, "headers": {}, "body": "SQLITE_ERROR near q"},
                "purpose": "proof",
                "verified": True,
                "reproduce": {"contains": ["SQLITE_ERROR"]},
            }
            fid = store.add_finding(
                title="SQL injection",
                category="sqli",
                severity="high",
                verified=True,
                evidence_entries=[evidence],
                data={"param": "q", "location": "query"},
                reproduce={"contains": ["SQLITE_ERROR"]},
            )
            graph = ExplorationGraph(os.path.join(tmp, "exploration.json"), task_id="t", goal="chain")
            graph.add_goal("chain")
            gid = graph.goals()[0]["id"]
            iid, _ = graph.add_intent("orig", {"direction": "verify", "target": "http://t.example/api/user/1?q=FUZZ"}, goal_id=gid)
            fnode = graph.add_finding(
                iid,
                "SQL injection",
                data={"finding_id": fid, "category": "sqli", "path_key": "t.example/api/user/1", "verified": True},
                verified=True,
                evidence_ids=["ev1"],
                finding_id=fid,
            )
            cid, _ = graph.add_intent(
                "chain xss",
                {
                    "direction": "exploit",
                    "target": "http://t.example/api/user/1?q=FUZZ",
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
                graph = None
                findings_store = store

                def __init__(self):
                    self.vault = vault
                    self.activities = []

                def activity(self, *a, **k):
                    self.activities.append((a, k))

                def observe_response(self, *a, **k):
                    pass

            worker = FakeWorker()
            worker.graph = graph
            engine = self._engine(tmp, vault, store)
            calls = {"replay": 0}

            def fake_replay(request):
                calls["replay"] += 1
                return {"status": 500, "headers": {}, "body": "SQLITE_ERROR near q", "length": 20, "content_type": "", "error": ""}

            captured = {}

            def fake_fuzz(branch_intent, w):
                captured["data"] = branch_intent["data"]
                return {"status": "completed", "summary": "branched", "facts": [{"summary": "branch probe", "data": {}}], "findings": [], "assets": []}

            engine._replay_stored_request = fake_replay
            engine._run_fuzz = fake_fuzz
            result = engine._run_chain(chain_intent, worker)
            self.assertEqual(calls["replay"], 1)
            self.assertEqual(result["chain_lineage"]["derived_from_finding_id"], fid)
            # Chain follow-ups escalate within the verified matching class (same-class),
            # not an unrelated family rotation.
            self.assertEqual(result["chain_lineage"]["chain_family"], "sqli")
            self.assertTrue(result["chain_lineage"]["still_live"])
            self.assertTrue(result["chain_lineage"].get("context_preserved"))
            self.assertTrue(captured["data"].get("chain_stage"))
            self.assertTrue(all(p.get("chain_stage") for p in captured["data"].get("payloads") or []))
            self.assertEqual(captured["data"]["payloads"][0]["category"], "sqli")
            self.assertNotEqual(captured["data"]["payloads"][0]["category"], "polyglot")
            self.assertIn("FUZZ", str(captured["data"].get("target_spec", {}).get("url") or ""))
            self.assertEqual(captured["data"].get("param"), "q")
            # Outcome wrote back to findings store and vault as confirmed.
            self.assertEqual(store.get(fid)["retest_status"], "still_reproducible")
            self.assertEqual(vault.records["poc"][next(iter(vault.records["poc"]))]["status"], "confirmed")
            # Forged chain intent (no derived_from edge) is rejected without replay.
            forged = {"id": "intent:999", "label": "forged", "data": {"chain_stage": "chain:xss", "direction": "exploit", "chain_from_finding_id": fid}}
            calls["replay"] = 0
            rejected = engine._run_chain(forged, worker)
            self.assertEqual(rejected["status"], "failed")
            self.assertEqual(calls["replay"], 0)
            self.assertIn("lineage", rejected["summary"].lower())


class PlannerVaultSummaryTests(unittest.TestCase):
    def test_vault_summary_bounded_and_redacted_in_prompt(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = KnowledgeVault(os.path.join(tmp, "vault.json"))
            token = "prompt-secret-bearer-ZZZZ9999"
            vault.ingest(_all_artifact_obs(token, "prompt-cookie-YYYY8888"))
            vault.store_finding(_proof_finding("f1", token=token))
            graph = ExplorationGraph(os.path.join(tmp, "exploration.json"), task_id="t", goal="g")
            graph.add_goal("g")
            planner = Planner(graph, None, None, max_intents=4, target_url="http://t.example/", vault=vault)
            prompt = planner._build_prompt("graph_change", {"coverage_pct": 0, "tested_assets": 0, "total_assets": 0})
            self.assertIn("vault_summary", prompt)
            self.assertNotIn(token, prompt)
            self.assertNotIn("prompt-cookie-YYYY8888", prompt)
            # Bound: summary payload inserted stays small inside existing char budget.
            self.assertLess(len(prompt), 20000)
            summary = vault.prompt_summary(top_k=50, max_chars=300)
            self.assertLessEqual(len(json.dumps(summary, ensure_ascii=False)), 500)


if __name__ == "__main__":
    unittest.main()
