"""Tests for the lightweight ZIPIA full-stack web workspace (zipia_web)."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import zipia_web


class WebTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.output_dir = self.tmp.name
        self.servers = []

    def tearDown(self):
        for srv in self.servers:
            try:
                srv["server"].shutdown()
            except Exception:
                pass
            try:
                srv["server"].server_close()
            except Exception:
                pass
        self.tmp.cleanup()

    def start(self, graph=None, *, target_url="http://t.example/", version="vtest", port=0):
        srv = zipia_web.start_graph_server(
            self.output_dir,
            port=port,
            target_url=target_url,
            version=version,
            graph=graph or {},
        )
        self.servers.append(srv)
        self.base = f"http://127.0.0.1:{srv['port']}"
        return srv

    def write_json(self, rel, data):
        path = os.path.join(self.output_dir, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh)

    def request(self, path):
        url = self.base + path
        try:
            with urllib.request.urlopen(url, timeout=6) as resp:
                return resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read()

    def get_json(self, path):
        status, headers, body = self.request(path)
        return status, headers, json.loads(body.decode("utf-8"))


class BuildHtmlTests(unittest.TestCase):
    def test_build_graph_html_contains_views_and_safe_escaped_target(self):
        graph = {
            "nodes": [
                {"id": "n1", "type": "endpoint", "label": "GET /search", "risk_tags": ["xss"]},
                {"id": "f1", "kind": "finding", "label": "Reflected issue <b>test</b>", "data": {"severity": "high", "verified": True}},
            ],
            "edges": [{"from": "n1", "to": "f1", "type": "supports", "label": "evidence"}],
        }
        evil_target = 'http://t.example/?q="><script>alert(1)</script>'
        html = zipia_web.build_graph_html(
            graph, target_url=evil_target, version="vtest", generated_at="2026-01-01T00:00:00Z", live=False, revision=7
        )
        self.assertIsInstance(html, str)
        self.assertTrue(html.lstrip().lower().startswith("<!doctype html>"))
        for needle in (
            "Overview", "Graph", "Findings &amp; Leads", "Coverage", "Activity", "Evidence &amp; State",
            "overview-kpis", "graph-canvas", "graph-inspector", "findings-list", "coverage-gaps",
            "activity-list", "state-artifacts", "api/events", "prefers-color-scheme",
            "zipia-initial-data", "aria-label", "No live findings yet.",
        ):
            self.assertIn(needle, html, needle)
        # The unsafe target must not be injected raw into HTML or the data island.
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
        # Injected initial payload is parseable JSON and preserves the graph nodes.
        marker = '<script id="zipia-initial-data" type="application/json">'
        start = html.index(marker) + len(marker)
        end = html.index("</script>", start)
        payload = json.loads(html[start:end])
        self.assertEqual(payload["target"], evil_target)
        self.assertEqual(payload["revision"], 7)
        ids = {n["id"] for n in payload["nodes"]}
        self.assertEqual(ids, {"n1", "f1"})
        # All node payloads include both type and kind for compatibility.
        for node in payload["nodes"]:
            self.assertIn("type", node)
            self.assertIn("kind", node)
            self.assertEqual(node["type"], node["kind"])
        # No sample/fake findings should be baked into the app.
        self.assertNotIn("Reflected XSS in search query parameter", html)
        self.assertNotIn("Missing security headers on application responses", html)
        self.assertNotIn("EXAMPLE_FINDINGS", html)


class UiPolishTests(unittest.TestCase):
    def _html(self, graph=None):
        return zipia_web.build_graph_html(
            graph or {"nodes": [], "edges": []},
            target_url="http://t.example/",
            version="vtest",
            generated_at="2026-01-01T00:00:00Z",
            live=True,
            revision=1,
        )

    def test_dark_theme_default_with_obvious_light_toggle_and_persistence(self):
        html = self._html()
        self.assertIn('<html lang="en" data-theme="dark">', html)
        self.assertIn('id="theme-btn"', html)
        self.assertIn('class="theme-toggle"', html)
        self.assertIn('id="theme-label"', html)
        self.assertIn("Light theme", html)
        self.assertIn('html[data-theme="light"]', zipia_web.UI_CSS)
        self.assertIn("--bg: #000000", zipia_web.UI_CSS)
        # Preference is applied before paint and saved on toggle.
        self.assertIn("localStorage.getItem('zipia-theme')", html)
        self.assertIn("localStorage.setItem('zipia-theme'", html)
        self.assertIn("APP.theme === 'dark' ? 'light' : 'dark'", zipia_web.UI_JS)

    def test_no_em_dash_in_ui_sources_or_rendered_html(self):
        html = self._html()
        bad_tokens = (chr(0x2014), "&" + "mdash;", "\\" + "u2014")
        for token in bad_tokens:
            self.assertNotIn(token, html)
            for source in (
                zipia_web.UI_CSS,
                zipia_web.UI_BODY,
                zipia_web.UI_JS,
                zipia_web.HTML_TEMPLATE,
            ):
                self.assertNotIn(token, source)

    def test_inspector_connections_are_grouped_deduplicated_and_limited(self):
        js = zipia_web.UI_JS
        self.assertIn("CONNECTION_PREVIEW_LIMIT = 8", js)
        self.assertIn("APP.showAllConnections", js)
        self.assertIn("renderConnections", js)
        self.assertIn("connection-group", js)
        self.assertIn("Outgoing", js)
        self.assertIn("Incoming", js)
        self.assertIn("Show all ", js)
        self.assertIn("Show fewer", js)
        self.assertIn("seen.has(key)", js)
        self.assertNotIn("Showing first 60 connections", js)

    def test_inspector_uses_collapsible_long_text_and_context_sections(self):
        html = self._html()
        for needle in (
            "Fact details", "Intent details", "Parameter details",
            "Discovered parameters", "Show full summary", "Show evidence",
            "Show HTTP request", "Show HTTP response", "Show all ",
        ):
            self.assertIn(needle, html, needle)


class FactIntentPayloadTests(WebTestBase):
    def _graph(self):
        return {
            "nodes": [
                {
                    "id": "fact:surface",
                    "kind": "fact",
                    "label": "Mapped target surface",
                    "data": {
                        "surface_map": True,
                        "origin": "http://t.example",
                        "endpoints": [
                            {"method": "GET", "path": "/search", "url": "http://t.example/search", "params": [{"name": "q", "location": "query"}]},
                        ],
                        "parameters": [
                            {"name": "q", "location": "query", "method": "GET", "path": "/search", "url": "http://t.example/search?q=1"},
                            {"name": "next", "location": "query", "method": "GET", "path": "/login", "url": "http://t.example/login?next=1"},
                        ],
                        "targets": [
                            {"method": "GET", "url": "http://t.example/search?q=FUZZ", "param": "q", "location": "query"},
                        ],
                    },
                },
                {
                    "id": "fact:test",
                    "kind": "fact",
                    "label": "Tested GET /search",
                    "status": "observed",
                    "data": {
                        "target": "http://t.example/search?q=FUZZ",
                        "method": "GET",
                        "param": "q",
                        "location": "query",
                        "payload_count": 6,
                        "anomalous_responses": 2,
                        "finding_count": 0,
                        "signals": ["reflection"],
                        "analysis_summary": "Response differed on payload 2.",
                    },
                },
                {
                    "id": "intent:1",
                    "kind": "intent",
                    "label": "Test discovered parameter q",
                    "status": "completed",
                    "data": {
                        "direction": "fuzz",
                        "target": "http://t.example/search?q=FUZZ",
                        "method": "GET",
                        "param": "q",
                        "location": "query",
                        "focus": "Check reflection and SQL errors.",
                        "priority": 7,
                        "payloads": ["a", "b", "c"],
                    },
                },
            ],
            "edges": [{"from": "intent:1", "to": "fact:test", "type": "yields"}],
        }

    def test_graph_payload_facts_and_intents_include_concrete_parameter_details(self):
        payload = zipia_web.graph_ui_payload(self._graph(), target_url="http://t.example/", version="vtest")
        nodes = {n["id"]: n for n in payload["nodes"]}
        surface = nodes["fact:surface"]
        self.assertIn("Discovered parameters", surface["summary"])
        self.assertIn("q", surface["summary"])
        self.assertIn("/search", surface["summary"])
        self.assertIn("next", surface["summary"])
        surface_json = json.dumps(surface)
        for needle in ("q", "query", "/search", "next", "/login"):
            self.assertIn(needle, surface_json, needle)
        self.assertEqual(surface["fact"]["parameters"][0]["name"], "q")

        tested = nodes["fact:test"]
        self.assertIn("parameter q", tested["summary"])
        self.assertIn("query", tested["summary"])
        self.assertIn("GET", tested["summary"])
        self.assertIn("6 payload", tested["summary"])
        self.assertIn("2 anomalous", tested["summary"])
        self.assertEqual(tested["fact"]["parameter"], "q")
        self.assertEqual(tested["fact"]["location"], "query")
        self.assertEqual(tested["fact"]["method"], "GET")
        self.assertIn("/search", tested["fact"]["endpoint"])
        self.assertIn("http://t.example/search?q=FUZZ", tested["fact"]["target"])
        self.assertIn("2 anomalous", tested["fact"]["result"])

        intent = nodes["intent:1"]
        self.assertIn("parameter q", intent["summary"])
        self.assertIn("query", intent["summary"])
        self.assertIn("GET", intent["summary"])
        self.assertIn("completed", intent["summary"])
        self.assertIn("Check reflection and SQL errors.", intent["summary"])
        self.assertEqual(intent["intent"]["parameter"], "q")
        self.assertEqual(intent["intent"]["location"], "query")
        self.assertEqual(intent["intent"]["method"], "GET")
        self.assertEqual(intent["intent"]["direction"], "fuzz")
        self.assertEqual(intent["intent"]["status"], "completed")
        self.assertEqual(intent["intent"]["payload_count"], 3)

    def test_node_detail_and_api_surface_fact_intent_context(self):
        self.start(self._graph())
        status, _, detail = self.get_json("/api/node/fact%3Atest")
        self.assertEqual(status, 200)
        node = detail["node"]
        self.assertIn("parameter q", node["summary"])
        self.assertIn("query", node["summary"])
        self.assertIn("GET", node["summary"])
        self.assertEqual(node["fact"]["parameter"], "q")
        self.assertEqual(node["fact"]["location"], "query")
        self.assertEqual(node["fact"]["method"], "GET")
        self.assertIn("/search", node["fact"]["endpoint"])
        self.assertIn("2 anomalous", node["fact"]["result"])
        self.assertTrue(node.get("parameters"))

        status, _, detail = self.get_json("/api/node/intent%3A1")
        self.assertEqual(status, 200)
        self.assertIn("parameter q", detail["node"]["summary"])
        self.assertEqual(detail["node"]["intent"]["parameter"], "q")
        self.assertEqual(detail["node"]["intent"]["location"], "query")
        self.assertIn("http://t.example/search", detail["node"]["intent"]["target"])

        status, _, graph_data = self.get_json("/api/graph")
        self.assertEqual(status, 200)
        by_id = {n["id"]: n for n in graph_data["nodes"]}
        self.assertIn("Discovered parameters", by_id["fact:surface"]["summary"])
        self.assertIn("parameter q", by_id["fact:test"]["summary"])
        self.assertIn("parameter q", by_id["intent:1"]["summary"])


class ServerContractTests(WebTestBase):
    def _graph(self):
        return {
            "nodes": [
                {"id": "ep:1", "type": "endpoint", "label": "GET /api/items", "risk_tags": ["api"]},
                {
                    "id": "finding:1",
                    "type": "finding",
                    "label": "SQL injection in items",
                    "risk_tags": ["high"],
                    "extra": {
                        "severity": "high",
                        "category": "sqli",
                        "verified": True,
                        "confidence_level": "confirmed",
                        "evidence": "SQL syntax error near q",
                        "url": "http://t.example/api/items?q=1'",
                        "method": "GET",
                        "poc": {
                            "curl": "curl -i \"http://t.example/api/items?q=1'\"",
                            "steps": ["send payload", "observe SQL error"],
                            "http_request": "GET /api/items?q=1' HTTP/1.1",
                            "response_snippet": "HTTP/1.1 500 SQLITE_ERROR",
                        },
                        "affected_endpoints": ["http://t.example/api/items"],
                    },
                },
            ],
            "edges": [{"from": "ep:1", "to": "finding:1", "type": "supports", "label": "evidence"}],
            "summary": {"status": "running", "findings": 1},
            "sequences": [{"id": "seq:1"}],
        }

    def test_server_contract_and_all_endpoints(self):
        srv = self.start(self._graph())
        for key in ("server", "thread", "host", "port", "url", "local_url", "publish", "activity", "state"):
            self.assertIn(key, srv)
        self.assertEqual(srv["host"], "0.0.0.0")
        self.assertGreater(srv["port"], 0)
        self.assertIn("/graph.html", srv["url"])
        self.assertIn("127.0.0.1", srv["local_url"])
        self.assertTrue(callable(srv["publish"]))
        self.assertTrue(callable(srv["activity"]))

        status, headers, body = self.request("/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", headers.get("Content-Type", ""))
        self.assertIn("no-store", headers.get("Cache-Control", ""))
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertIn(b"ZIPIA", body)
        status, _headers, html_body = self.request("/graph.html")
        self.assertEqual(status, 200)
        self.assertEqual(html_body, body)

        status, headers, data = self.get_json("/api/health")
        self.assertEqual(status, 200)
        self.assertIn("no-store", headers.get("Cache-Control", ""))
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        for key in ("status", "revision", "seq", "target", "version", "started_at"):
            self.assertIn(key, data)
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["target"], "http://t.example/")
        self.assertEqual(data["version"], "vtest")

        status, headers, data = self.get_json("/api/graph")
        self.assertEqual(status, 200)
        for key in ("nodes", "edges", "summary", "sequences", "target", "version", "generated_at", "live", "revision"):
            self.assertIn(key, data)
        self.assertEqual(len(data["nodes"]), 2)
        self.assertEqual(data["revision"], 0)
        for node in data["nodes"]:
            self.assertIn("type", node)
            self.assertIn("kind", node)
            self.assertEqual(node["type"], node["kind"])
        self.assertEqual(data["edges"][0]["label"], "evidence")

        status, headers, data = self.get_json("/api/findings")
        self.assertEqual(status, 200)
        self.assertEqual(data["count"], 1)
        self.assertEqual(data["leads_count"], 0)
        finding = data["findings"][0]
        for key in (
            "id", "title", "severity", "category", "payload", "evidence", "confidence", "payload_short",
            "verified", "url", "method", "parameter", "poc", "steps_to_reproduce", "request", "response",
            "confidence_level", "affected_endpoints", "recommendation",
        ):
            self.assertIn(key, finding)
        self.assertEqual(finding["severity"], "high")
        self.assertTrue(finding["verified"])
        self.assertEqual(finding["confidence_level"], "confirmed")
        self.assertIn("curl -i", finding["poc"])
        self.assertEqual(finding["steps_to_reproduce"], ["send payload", "observe SQL error"])
        self.assertIn("SQLITE_ERROR", finding["response"])
        self.assertIn("http://t.example/api/items", finding["affected_endpoints"])
        self.assertEqual(data["confidence_levels"]["confirmed"], 1)

        status, headers, data = self.get_json("/api/coverage")
        self.assertEqual(status, 200)
        for key in ("counts", "node_types", "edge_types", "summary", "target", "version", "generated_at", "revision", "coverage_ledger"):
            self.assertIn(key, data)
        self.assertEqual(data["counts"]["nodes"], 2)
        self.assertEqual(data["counts"]["edges"], 1)
        self.assertEqual(data["node_types"].get("endpoint"), 1)
        self.assertEqual(data["edge_types"].get("supports"), 1)
        self.assertFalse(data["coverage_ledger"]["available"])
        self.assertEqual(data["coverage_pct"], 0.0)
        self.assertEqual(data["gaps"], [])

        status, headers, data = self.get_json("/api/activity")
        self.assertEqual(status, 200)
        self.assertIn("activity", data)
        self.assertIn("revision", data)
        self.assertGreaterEqual(len(data["activity"]), 1)
        self.assertEqual(data["activity"][0]["kind"], "server")

        status, headers, data = self.get_json("/api/overview")
        self.assertEqual(status, 200)
        for key in ("target", "version", "status", "revision", "generated_at", "summary", "metrics", "precision", "phases", "tasks"):
            self.assertIn(key, data)
        metrics = data["metrics"]
        for key in (
            "nodes", "edges", "findings", "leads", "endpoints", "parameters", "coverage_pct",
            "gaps", "verified", "likely", "lead", "confidence_levels", "precision", "tasks", "task_state",
        ):
            self.assertIn(key, metrics)
        self.assertEqual(metrics["nodes"], 2)
        self.assertEqual(metrics["edges"], 1)
        self.assertEqual(metrics["findings"], 1)
        self.assertEqual(metrics["verified"], 1)
        self.assertEqual(metrics["confirmed"], 1)
        self.assertEqual(metrics["endpoints"], 1)
        self.assertEqual(data["target"], "http://t.example/")

        status, headers, data = self.get_json("/api/state")
        self.assertEqual(status, 200)
        for key in ("artifacts", "testability", "coverage", "outcome", "novelty", "task_state", "precision", "phases", "scheduler"):
            self.assertIn(key, data)
        for artifact in ("testability", "coverage_ledger", "outcome_ledger", "novelty_cache", "task_state"):
            self.assertIn(artifact, data["artifacts"])
            self.assertFalse(data["artifacts"][artifact]["exists"])

        status, headers, data = self.get_json("/api/search?q=ITEMS")
        self.assertEqual(status, 200)
        self.assertGreater(data["total"], 0)
        kinds = {r["kind"] for r in data["results"]}
        self.assertIn("finding", kinds)
        self.assertTrue(any("items" in r["title"].lower() for r in data["results"]))
        status, _, data = self.get_json("/api/search?q=items&limit=1")
        self.assertEqual(len(data["results"]), 1)
        self.assertEqual(data["limit"], 1)
        status, _, data = self.get_json("/api/search?q=")
        self.assertEqual(data["results"], [])
        self.assertEqual(data["total"], 0)

        status, headers, data = self.get_json("/api/node/ep%3A1")
        self.assertEqual(status, 200)
        self.assertEqual(data["node"]["id"], "ep:1")
        self.assertIn("type", data["node"])
        self.assertEqual(len(data["edges"]), 1)
        self.assertEqual(data["edges"][0]["to"], "finding:1")

        status, headers, data = self.get_json("/api/node/missing-node")
        self.assertEqual(status, 404)
        self.assertIn("error", data)

        status, headers, body = self.request("/does-not-exist")
        self.assertEqual(status, 404)
        status, headers, body = self.request("/api/unknown")
        self.assertEqual(status, 404)

    def test_publish_and_activity_revision_updates_are_thread_safe(self):
        srv = self.start({"nodes": [], "edges": []})
        status, _, health0 = self.get_json("/api/health")
        self.assertEqual(health0["revision"], 0)
        self.assertEqual(health0["seq"], 0)

        graph1 = {
            "nodes": [
                {"id": "n1", "kind": "endpoint", "label": "/one", "data": {"status": "tested", "method": "GET"}},
                {"id": "n2", "kind": "endpoint", "label": "/two"},
            ],
            "edges": [{"from": "n1", "to": "n2", "type": "links"}],
        }
        ui = srv["publish"](graph1, message="Graph changed")
        self.assertEqual(ui["revision"], 1)
        self.assertEqual(len(ui["nodes"]), 2)
        self.assertEqual(ui["nodes"][0]["kind"], "endpoint")
        self.assertEqual(ui["nodes"][0]["type"], "endpoint")
        self.assertEqual(ui["nodes"][0]["extra"]["status"], "tested")

        status, _, health1 = self.get_json("/api/health")
        self.assertEqual(health1["revision"], 1)
        self.assertEqual(health1["seq"], 1)
        event = srv["activity"]("Working on /two", "task")
        self.assertEqual(event["message"], "Working on /two")
        self.assertEqual(event["kind"], "task")
        status, _, health2 = self.get_json("/api/health")
        self.assertEqual(health2["revision"], 1)
        self.assertEqual(health2["seq"], 2)
        status, _, activity = self.get_json("/api/activity")
        self.assertEqual(activity["activity"][0]["message"], "Working on /two")
        self.assertEqual(activity["activity"][0]["kind"], "task")

        # Concurrent publishes/activities should remain consistent and bounded.
        errors = []
        def worker(tag):
            try:
                for i in range(15):
                    g = {"nodes": [{"id": f"{tag}:{i}", "type": "fact", "label": f"{tag}-{i}"}], "edges": []}
                    srv["publish"](g, message=f"{tag}-{i}")
                    srv["activity"](f"activity {tag} {i}", "info")
            except Exception as exc:  # pragma: no cover - failure path
                errors.append(exc)
        threads = [threading.Thread(target=worker, args=(t,)) for t in range(4)]
        for th in threads:
            th.start()
        for th in threads:
            th.join(timeout=8)
        self.assertEqual(errors, [])
        status, _, health3 = self.get_json("/api/health")
        self.assertEqual(health3["revision"], 1 + 4 * 15)
        self.assertEqual(health3["seq"], 2 + 4 * 15 * 2)
        status, _, activity2 = self.get_json("/api/activity")
        self.assertLessEqual(len(activity2["activity"]), 300)
        status, _, graph_now = self.get_json("/api/graph")
        self.assertEqual(len(graph_now["nodes"]), 1)
        self.assertEqual(graph_now["revision"], health3["revision"])

    def test_graph_nodes_dict_kind_data_findings_and_leads(self):
        graph = {
            "nodes": {
                "endpoint:a": {"type": "endpoint", "label": "/a", "method": "POST"},
                "finding:a": {
                    "kind": "finding",
                    "label": "IDOR on /orders",
                    "data": {
                        "severity": "medium",
                        "category": "idor",
                        "verified": True,
                        "summary": "other user's order returned",
                        "evidence": "HTTP 200 body of user 2",
                        "url": "http://t.example/orders/2",
                        "confidence": 0.88,
                        "poc": {"curl": "curl http://t.example/orders/2", "steps": ["login as user 1", "fetch order 2"]},
                    },
                },
                "lead:a": {
                    "kind": "lead",
                    "label": "Possible SSTI in template param",
                    "data": {"severity": "low", "summary": "template rendering hint", "confidence": 0.42, "url": "http://t.example/render?t=x"},
                },
            },
            "edges": {"e1": {"source": "finding:a", "target": "endpoint:a", "relation": "affects"}},
        }
        srv = self.start(graph, port=0)
        status, _, g = self.get_json("/api/graph")
        self.assertEqual(len(g["nodes"]), 3)
        self.assertEqual(g["edges"][0]["type"], "affects")
        by_id = {n["id"]: n for n in g["nodes"]}
        self.assertEqual(by_id["finding:a"]["kind"], "finding")
        self.assertEqual(by_id["finding:a"]["extra"]["severity"], "medium")

        status, _, findings = self.get_json("/api/findings")
        self.assertEqual(findings["count"], 1)
        self.assertEqual(findings["leads_count"], 1)
        f = findings["findings"][0]
        self.assertEqual(f["id"], "finding:a")
        self.assertEqual(f["severity"], "medium")
        self.assertEqual(f["confidence_level"], "confirmed")
        self.assertEqual(f["poc"], "curl http://t.example/orders/2")
        self.assertEqual(f["steps_to_reproduce"], ["login as user 1", "fetch order 2"])
        self.assertIn("http://t.example/orders/2", f["affected_endpoints"])
        lead = findings["leads"][0]
        self.assertEqual(lead["id"], "lead:a")
        self.assertEqual(lead["confidence_level"], "lead")
        self.assertFalse(lead["verified"])
        self.assertTrue(lead["lead"])
        self.assertEqual(findings["confidence_levels"], {"confirmed": 1, "likely": 0, "lead": 1})

        status, _, node = self.get_json("/api/node/finding%3Aa")
        self.assertEqual(status, 200)
        self.assertEqual(node["node"]["kind"], "finding")
        self.assertEqual(node["node"]["finding"]["id"], "finding:a")
        self.assertIn("IDOR", node["node"]["finding"]["title"])
        self.assertEqual(len(node["edges"]), 1)

        status, _, overview = self.get_json("/api/overview")
        self.assertEqual(overview["metrics"]["findings"], 1)
        self.assertEqual(overview["metrics"]["leads"], 1)
        self.assertEqual(overview["metrics"]["endpoints"], 1)
        self.assertEqual(overview["metrics"]["confirmed"], 1)
        self.assertEqual(overview["metrics"]["lead"], 1)
        self.assertEqual(overview["metrics"]["precision"]["precision_available"], False)


class WorkspaceFileIngestionTests(WebTestBase):
    def test_state_report_coverage_and_findings_ingestion_with_redaction(self):
        self.write_json(
            "findings/findings.json",
            [
                {
                    "id": "f1",
                    "title": "Auth token leaked in debug response",
                    "severity": "HIGH",
                    "category": "sensitive-data",
                    "verified": True,
                    "status": "verified",
                    "confidence": 0.92,
                    "summary": "Debug endpoint leaks a token",
                    "evidence": "Authorization: Bearer supersecret123\nCookie: session=abc987\npassword=topsecretpw",
                    "recommendation": "Remove debug output",
                    "url": "http://t.example/api/debug",
                    "method": "GET",
                    "exploration_node_id": "finding:1",
                    "affected_endpoints": ["http://t.example/api/debug"],
                    "poc": {
                        "curl": "curl -i -H 'Authorization: Bearer curlsecret999' http://t.example/api/debug",
                        "steps": ["call /api/debug", "observe leaked header"],
                        "http_request": "GET /api/debug HTTP/1.1\nAuthorization: Bearer reqsecret777",
                        "response_snippet": "HTTP/1.1 200 OK\n{\"token\":\"respsecret555\"}",
                    },
                    "evidence_refs": [
                        {
                            "evidence_id": "ev1",
                            "purpose": "proof",
                            "verified": True,
                            "request": {"method": "GET", "url": "http://t.example/api/debug", "headers": {"Authorization": "Bearer refsecret444"}},
                            "response": {"status": 200, "length": 42, "headers": {"Set-Cookie": "sid=cookiesecret333"}, "body": "token=bodysecret222"},
                        }
                    ],
                }
            ],
        )
        self.write_json(
            "findings/leads.json",
            [
                {
                    "id": "l1",
                    "title": "Possible open redirect in next parameter",
                    "severity": "low",
                    "category": "open-redirect",
                    "confidence": 0.4,
                    "url": "http://t.example/login?next=//evil.example",
                    "summary": "next parameter accepted an external URL candidate",
                }
            ],
        )
        self.write_json(
            "coverage_ledger.json",
            {
                "schema_version": 1,
                "kind": "zipia_coverage_ledger",
                "target": "http://t.example/",
                "updated_at": "2026-01-02T03:04:05Z",
                "endpoints": {
                    "GET t.example/": {
                        "method": "GET", "url": "http://t.example/", "path": "/",
                        "execution_status": "executed", "verification_status": "verified",
                        "risk_score": 5, "attempts": 2, "sources": ["seed"],
                    },
                    "GET t.example/search": {
                        "method": "GET", "url": "http://t.example/search", "path": "/search",
                        "execution_status": "mapped", "verification_status": "unverified",
                        "risk_score": 10, "sources": ["javascript"],
                    },
                    "GET t.example/unused": {
                        "method": "GET", "url": "http://t.example/unused", "path": "/unused",
                        "execution_status": "mapped", "verification_status": "unverified",
                        "risk_score": 1, "sources": ["wordlist"],
                    },
                },
                "parameters": {
                    "GET t.example/search|query:q": {
                        "key": "GET t.example/search|query:q", "endpoint_key": "GET t.example/search",
                        "endpoint": "/search", "url": "http://t.example/search?q=test", "method": "GET",
                        "name": "q", "location": "query", "execution_status": "executed",
                        "verification_status": "needs_verification", "attempts": 7,
                        "categories": {"sqli": {"status": "executed", "attempts": 2, "signals": 1}, "xss": {"status": "executed", "attempts": 2, "signals": 0}},
                    }
                },
                "headers": {"x-custom": {"name": "X-Custom", "direction": "request", "tested": False}},
                "cookies": {},
                "categories": {
                    "sqli": {"name": "sqli", "status": "tested", "executions": 2, "verified": 1},
                    "xss": {"name": "xss", "status": "tested", "executions": 2, "verified": 0},
                },
                "auth_contexts": {"anonymous": {"executions": 9, "verified": 1, "required": True}, "primary": {"executions": 0, "verified": 0, "required": True}},
                "tasks": {
                    "gap1": {"gap_id": "gap1", "status": "issued", "phase": "middle", "attempts": 1, "task": {"summary": "test q for ssti", "direction": "fuzz", "target": "http://t.example/search?q=FUZZ"}}
                },
            },
        )
        self.write_json(
            "state/testability.json",
            {
                "schema_version": 1,
                "kind": "zipia_testability_ledger",
                "decisions": [
                    {"decision": "TEST", "rationale": "in scope and budgeted", "confidence": 0.8, "codes": ["in_scope"]},
                    {"decision": "DEFER", "rationale": "request budget exhausted", "candidate": {"url": "http://t.example/deep"}},
                    {"decision": "SKIP", "rationale": "static asset", "codes": ["static_asset"]},
                ],
                "deferred": [{"candidate": {"url": "http://t.example/deep"}, "rationale": "request budget exhausted"}],
            },
        )
        self.write_json(
            "state/outcome_ledger.json",
            {
                "kind": "zipia_outcome_ledger",
                "records": [
                    {"outcome": "confirmed", "category": "sqli", "confidence_level": "confirmed", "endpoint": "/search", "note": "SQL error"},
                    {"outcome": "false_positive", "category": "sqli", "confidence_level": "likely", "endpoint": "/search", "note": "noise"},
                    {"outcome": "false_positive", "category": "xss", "confidence_level": "lead", "endpoint": "/search", "note": "reflection only"},
                ],
            },
        )
        self.write_json(
            "state/novelty_cache.json",
            {
                "kind": "zipia_novelty_cache",
                "entries": {"cache-key-1": {"payload": "' OR 1=1--", "category": "sqli"}, "cache-key-2": "seen payload"},
                "seen": ["a", "b", "c"],
                "hashes": ["h1"],
                "pre_triage": {"reviewed": 12, "skipped": 3},
            },
        )
        self.write_json(
            "state/task_state.json",
            {
                "kind": "zipia_task_state",
                "tasks": {
                    "intent:1": {"task_id": "intent:1", "status": "completed", "phase": "map", "checkpoints": 2, "attempts": 1},
                    "intent:4": {"task_id": "intent:4", "status": "interrupted", "phase": "fuzz", "checkpoints": 1, "reason": "operator interrupt"},
                    "intent:5": {"task_id": "intent:5", "status": "pending", "phase": "verify", "resume_count": 1, "recovered": True},
                },
                "interrupted": [{"task_id": "intent:4", "at": "2026-01-01T00:00:00Z", "reason": "operator interrupt", "previous_status": "in_progress"}],
                "recovered": [{"task_id": "intent:5", "at": "2026-01-01T00:01:00Z", "previous_status": "interrupted", "resume_count": 1}],
                "checkpoint_history": [{"task_id": "intent:4", "status": "running", "phase": "fuzz", "at": "2026-01-01T00:00:00Z"}],
            },
        )
        self.write_json(
            "report.json",
            {
                "tool": "zipia",
                "version": "2.5.0",
                "status": "interrupted",
                "task_status": "interrupted",
                "closed_reason": "interrupted_by_operator",
                "target": "http://t.example/",
                "goal": "Find and prove vulnerabilities",
                "elapsed_seconds": 42.5,
                "partial": True,
                "counts": {"findings": 1, "leads": 1},
                "v7": {
                    "phases": [
                        {"round": 1, "phase": "early", "progress": 0.0, "focus": "discovery_and_broad_coverage", "allocations": {"discovery": 0.4, "coverage": 0.3}, "rationale": "start broad"},
                        {"round": 2, "phase": "middle", "progress": 0.5, "focus": "evidence_backed_investigation", "evidence_count": 1, "pending_gaps": 5},
                    ],
                    "flags": {"master": True, "features": {"brain": True, "coverage": True}},
                    "decision_cache": {"entries": 2, "pre_triage": {"reviewed": 12, "skipped": 3}},
                },
            },
        )
        self.write_json(
            "findings/findings_workflow.json",
            {"kind": "zipia_findings_workflow", "findings": [{"id": "f1", "title": "Auth token leaked in debug response"}]},
        )
        graph = {
            "nodes": [
                {"id": "finding:1", "type": "finding", "label": "Auth token leaked in debug response", "extra": {"severity": "high"}},
                {"id": "endpoint:1", "type": "endpoint", "label": "GET /api/debug"},
            ],
            "edges": [],
        }
        srv = self.start(graph)

        status, headers, raw = self.request("/api/findings")
        self.assertEqual(status, 200)
        text = raw.decode("utf-8")
        for secret in ("supersecret123", "abc987", "topsecretpw", "curlsecret999", "reqsecret777", "respsecret555", "refsecret444", "cookiesecret333", "bodysecret222"):
            self.assertNotIn(secret, text, f"secret leaked: {secret}")
        self.assertIn("[REDACTED]", text)
        data = json.loads(text)
        self.assertEqual(data["count"], 1)
        self.assertEqual(data["leads_count"], 1)
        f = data["findings"][0]
        self.assertEqual(f["id"], "f1")
        self.assertEqual(f["severity"], "high")
        self.assertEqual(f["confidence_level"], "confirmed")
        self.assertTrue(f["verified"])
        self.assertIn("curl -i -H", f["poc"])
        self.assertEqual(f["steps_to_reproduce"], ["call /api/debug", "observe leaked header"])
        self.assertIn("GET /api/debug", f["request"])
        self.assertIn("200 OK", f["response"])
        self.assertIn("http://t.example/api/debug", f["affected_endpoints"])
        self.assertEqual(len(f["evidence_refs"]), 1)
        self.assertEqual(f["evidence_refs"][0]["evidence_id"], "ev1")
        self.assertEqual(f["evidence_refs"][0]["request"]["headers"].get("Authorization"), "[REDACTED]")
        self.assertEqual(data["leads"][0]["id"], "l1")
        self.assertEqual(data["leads"][0]["confidence_level"], "lead")
        self.assertEqual(data["confidence_levels"], {"confirmed": 1, "likely": 0, "lead": 1})

        status, _, cov = self.get_json("/api/coverage")
        self.assertEqual(status, 200)
        self.assertTrue(cov["coverage_ledger"]["available"])
        self.assertEqual(cov["coverage_ledger"]["source"], "coverage_ledger.json")
        summary = cov["coverage_ledger"]["summary"]
        self.assertEqual(summary["endpoints"], {"total": 3, "executed": 1, "verified": 1})
        self.assertEqual(summary["parameters"], {"total": 1, "tested": 1, "verified": 0})
        self.assertEqual(summary["headers"], {"total": 1, "tested": 0})
        self.assertEqual(summary["categories"]["total"], 2)
        self.assertAlmostEqual(cov["coverage_pct"], 33.3, places=1)
        self.assertEqual(cov["parameter_coverage_pct"], 100.0)
        gap_types = cov["gap_types"]
        self.assertGreater(gap_types.get("endpoint_unexecuted", 0), 0)
        self.assertGreater(gap_types.get("verification_pending", 0), 0)
        self.assertGreater(gap_types.get("category_untested", 0), 0)
        self.assertGreater(gap_types.get("header_untested", 0), 0)
        self.assertGreater(gap_types.get("auth_context_missing", 0), 0)
        self.assertTrue(cov["gaps"])
        self.assertTrue(any(g["type"] == "param_verification_pending" or g["type"] == "verification_pending" for g in cov["gaps"]))
        self.assertEqual(cov["endpoints"][0]["key"], "GET t.example/")
        self.assertEqual(cov["parameters"][0]["name"], "q")
        self.assertEqual(cov["tasks"][0]["gap_id"], "gap1")
        self.assertEqual(cov["counts"]["endpoints"], 1)  # graph node count
        self.assertEqual(cov["coverage"]["tasks"]["total"], 1)
        self.assertTrue(any(tc["location"] == "query" for tc in cov["required_test_classes"]))

        status, _, state = self.get_json("/api/state")
        self.assertEqual(status, 200)
        for name in ("testability", "coverage_ledger", "outcome_ledger", "novelty_cache", "task_state"):
            self.assertTrue(state["artifacts"][name]["exists"], name)
            self.assertTrue(state["artifacts"][name]["valid"], name)
            self.assertFalse(str(state["artifacts"][name]["source"]).startswith("/"))
        self.assertEqual(state["testability"]["counts"], {"TEST": 1, "SKIP": 1, "DEFER": 1})
        self.assertEqual(state["testability"]["deferred_pending"], 1)
        self.assertIn("request budget exhausted", state["testability"]["reasons"])
        self.assertEqual(len(state["testability"]["deferred"]), 1)
        self.assertEqual(state["outcome"]["total"], 3)
        self.assertEqual(state["outcome"]["confirmed"], 1)
        self.assertEqual(state["outcome"]["false_positive"], 2)
        self.assertAlmostEqual(state["outcome"]["precision"], 0.3333, places=4)
        self.assertTrue(state["outcome"]["precision_available"])
        self.assertEqual(state["precision"]["precision"], state["outcome"]["precision"])
        self.assertEqual(state["novelty"]["entries_count"], 2)
        self.assertEqual(state["novelty"]["seen_count"], 3)
        self.assertEqual(state["novelty"]["pre_triage"]["reviewed"], 12)
        self.assertEqual(state["task_state"]["total"], 3)
        self.assertEqual(state["task_state"]["completed"], 1)
        self.assertEqual(state["task_state"]["interrupted"], 1)
        self.assertEqual(state["task_state"]["recovered"], 1)
        self.assertEqual(state["task_state"]["interrupted_events"][0]["task_id"], "intent:4")
        self.assertEqual(len(state["task_state"]["tasks"]), 3)
        self.assertEqual(len(state["phases"]), 2)
        self.assertEqual(state["phase_counts"], {"early": 1, "middle": 1})
        self.assertEqual(state["report"]["status"], "interrupted")
        self.assertEqual(state["flags"]["master"], True)

        status, _, ov = self.get_json("/api/overview")
        self.assertEqual(status, 200)
        m = ov["metrics"]
        self.assertEqual(m["findings"], 1)
        self.assertEqual(m["leads"], 1)
        self.assertEqual(m["endpoints"], 3)
        self.assertEqual(m["parameters"], 1)
        self.assertAlmostEqual(m["coverage_pct"], 33.3, places=1)
        self.assertGreater(m["gaps"], 0)
        self.assertEqual(m["verified"], 1)
        self.assertEqual(m["confidence_levels"], {"confirmed": 1, "likely": 0, "lead": 1})
        self.assertAlmostEqual(m["precision"]["precision"], 0.3333, places=4)
        self.assertEqual(m["phase_counts"], {"early": 1, "middle": 1})
        self.assertEqual(m["tasks"]["total"], 3)
        self.assertEqual(m["task_state"]["interrupted"], 1)
        self.assertEqual(ov["status"], "interrupted")

        status, _, search = self.get_json("/api/search?q=budget")
        self.assertEqual(status, 200)
        # Search does not scan raw state files; it covers graph, findings, endpoints, parameters, activity.
        status, _, search2 = self.get_json("/api/search?q=debug")
        self.assertGreater(search2["total"], 0)
        self.assertTrue(any(r["kind"] == "finding" for r in search2["results"]))

    def test_corrupt_and_empty_files_degrade_gracefully(self):
        os.makedirs(os.path.join(self.output_dir, "state"), exist_ok=True)
        with open(os.path.join(self.output_dir, "state", "testability.json"), "w", encoding="utf-8") as fh:
            fh.write("{broken json")
        with open(os.path.join(self.output_dir, "findings.json"), "w", encoding="utf-8") as fh:
            fh.write("not json")
        os.makedirs(os.path.join(self.output_dir, "findings"), exist_ok=True)
        with open(os.path.join(self.output_dir, "findings", "findings.json"), "w", encoding="utf-8") as fh:
            fh.write("[invalid")
        srv = self.start({"nodes": [{"id": "n1", "type": "endpoint", "label": "/"}], "edges": []})
        for path in ("/api/overview", "/api/findings", "/api/coverage", "/api/state", "/api/activity", "/api/graph", "/api/search?q=/", "/api/health"):
            status, _, _ = self.get_json(path)
            self.assertEqual(status, 200, path)
        status, _, state = self.get_json("/api/state")
        self.assertTrue(state["artifacts"]["testability"]["exists"])
        self.assertFalse(state["artifacts"]["testability"]["valid"])
        self.assertEqual(state["artifacts"]["testability"]["error"], "invalid_json")
        self.assertEqual(state["testability"]["counts"], {"TEST": 0, "SKIP": 0, "DEFER": 0})
        status, _, findings = self.get_json("/api/findings")
        self.assertEqual(findings["count"], 0)
        self.assertEqual(findings["leads_count"], 0)

    def test_artifact_allowlist_and_path_safety(self):
        self.write_json("report.json", {"status": "done", "target": "http://t.example/", "secret": "do-not-leak"})
        with open(os.path.join(self.output_dir, "outside.txt"), "w", encoding="utf-8") as fh:
            fh.write("OUTSIDE_SECRET")
        self.write_json("state/novelty_cache.json", {"entries": {"k": "v"}})
        self.start({"nodes": [], "edges": []})
        status, _, data = self.get_json("/api/artifact?name=report")
        self.assertEqual(status, 200)
        self.assertEqual(data["name"], "report")
        self.assertEqual(data["artifact"], "report.json")
        self.assertEqual(data["data"]["status"], "done")
        self.assertEqual(data["data"]["secret"], "[REDACTED]")
        status, _, data = self.get_json("/api/artifact?name=novelty_cache")
        self.assertEqual(status, 200)
        self.assertEqual(data["data"]["entries"], {"k": "v"})
        # Missing allowed artifact returns 404.
        status, _, data = self.get_json("/api/artifact?name=findings")
        self.assertEqual(status, 404)
        # Traversal / arbitrary / absolute names are rejected and never read.
        for bad in (
            "/api/artifact?name=../outside.txt",
            "/api/artifact?name=../../etc/passwd",
            "/api/artifact?name=/etc/passwd",
            "/api/artifact?name=outside.txt",
            "/api/artifact?name=..%2F..%2Fetc%2Fpasswd",
            "/api/artifact?name=",
            "/api/artifact",
            "/api/artifact?path=report.json",
        ):
            status, _, body = self.request(bad)
            self.assertIn(status, (400, 404), bad)
            self.assertNotIn(b"OUTSIDE_SECRET", body)
            self.assertNotIn(b"root:", body)
        # Node endpoint with encoded traversal is just an unknown node id.
        status, _, body = self.request("/api/node/..%2F..%2Fetc%2Fpasswd")
        self.assertEqual(status, 404)
        self.assertNotIn(b"root:", body)
        status, _, body = self.request("/outside.txt")
        self.assertEqual(status, 404)
        self.assertNotIn(b"OUTSIDE_SECRET", body)

    def test_empty_output_dir_degrades_gracefully(self):
        self.start({"nodes": [], "edges": [], "summary": {}})
        status, _, overview = self.get_json("/api/overview")
        self.assertEqual(status, 200)
        self.assertEqual(overview["metrics"]["nodes"], 0)
        self.assertEqual(overview["metrics"]["findings"], 0)
        self.assertFalse(overview["precision"]["precision_available"])
        status, _, findings = self.get_json("/api/findings")
        self.assertEqual(findings["findings"], [])
        self.assertEqual(findings["leads"], [])
        status, _, coverage = self.get_json("/api/coverage")
        self.assertFalse(coverage["coverage_ledger"]["available"])
        self.assertEqual(coverage["gaps"], [])
        status, _, state = self.get_json("/api/state")
        self.assertEqual(state["task_state"]["total"], 0)
        self.assertEqual(state["novelty"]["entries"], 0)
        self.assertEqual(state["phases"], [])


if __name__ == "__main__":
    unittest.main()
