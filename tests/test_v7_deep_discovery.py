"""Focused tests for ZIPIA v7 deep discovery and exposure intelligence."""
from __future__ import annotations

import json
import os
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import zipia_egress
import zipia_mapping
from zipia_mapping import (
    SENSITIVE_FILE_CANDIDATES,
    compare_current_historical_endpoints,
    detect_frameworks,
    extract_js_routes,
    extract_js_routes_ast,
    inventory_exposure_candidates,
    map_target_surface,
)
from zipia_wordlists import (
    collect_historical_urls,
    common_endpoint_candidates,
    inventory_subdomains,
    normalize_hostname,
)


class SubdomainInventoryTests(unittest.TestCase):
    def test_passive_callback_inventory_normalizes_dedupes_and_bounds(self):
        seen_probe = []

        def historical(root):
            return ["API.example.com", "api.example.com", "https://staging.example.com/x", "evil.example.org"]

        def ct(root):
            return [{"host": "ct.example.com"}, "preview.example.com"]

        result = inventory_subdomains(
            "https://Example.COM/path",
            wordlist=["api", "www", "*.api"],
            historical_callbacks=[historical],
            ct_callbacks=[ct],
            limit=5,
        )
        self.assertEqual(result["root"], "example.com")
        self.assertEqual(result["live"], [])
        self.assertEqual(result["dead"], [])
        self.assertTrue(all(c["status"] == "unknown" for c in result["candidates"]))
        self.assertFalse(result["probe_allowed"])
        self.assertEqual(seen_probe, [])
        self.assertIn("api.example.com", result["hosts"])
        self.assertIn("ct.example.com", result["hosts"])
        self.assertNotIn("evil.example.org", result["hosts"])
        # Normalized/deduplicated and bounded deterministically (root + 4).
        self.assertEqual(len(result["hosts"]), len(set(result["hosts"])))
        self.assertLessEqual(len(result["hosts"]), 5)
        self.assertTrue(result["bounded"])
        self.assertTrue(result["truncated"])
        self.assertEqual(result["hosts"], sorted(result["hosts"], key=lambda h: (h != "example.com", h)))

    def test_probe_classifies_live_dead_only_when_allowed(self):
        calls = []

        def probe(host):
            calls.append(host)
            if host in ("example.com", "api.example.com"):
                return {"status": 200, "reachable": True}
            if host == "www.example.com":
                return 503
            return False

        result = inventory_subdomains(
            "example.com",
            wordlist=["api", "www"],
            probe=probe,
            limit=10,
        )
        self.assertTrue(result["probe_allowed"])
        self.assertEqual(result["live"], ["api.example.com", "example.com"])
        self.assertEqual(result["dead"], ["www.example.com"])
        self.assertEqual(result["counts"]["unknown"], 0)
        self.assertIn("example.com", calls)

        calls.clear()
        blocked = inventory_subdomains(
            "example.com", wordlist=["api"], probe=probe, allow_probe=False, limit=10
        )
        self.assertFalse(blocked["probe_allowed"])
        self.assertEqual(calls, [])
        self.assertTrue(all(c["status"] == "unknown" for c in blocked["candidates"]))
        self.assertEqual(normalize_hostname("*.Dev.Example.com:443"), "dev.example.com")


class HistoricalUrlTests(unittest.TestCase):
    def test_collect_historical_urls_dedupes_and_scope_filters(self):
        result = collect_historical_urls(
            "https://api.example.com",
            providers=[
                lambda host: [
                    "/api/users",
                    "https://api.example.com/api/users#frag",
                    "https://api.example.com/orders",
                    "https://evil.example.net/admin",
                ]
            ],
            wordlist=["admin/panel", "https://other.example.com/x"],
            sitemap_hints="<urlset><url><loc>https://api.example.com/sitemap-page</loc></url></urlset>",
            scope_origins=["https://api.example.com"],
            limit=10,
        )
        self.assertEqual(
            result["urls"],
            [
                "https://api.example.com/admin/panel",
                "https://api.example.com/api/users",
                "https://api.example.com/orders",
                "https://api.example.com/sitemap-page",
            ],
        )
        self.assertTrue(all(u.startswith("https://api.example.com/") for u in result["urls"]))
        self.assertGreaterEqual(result["counts"]["out_of_scope"], 2)
        self.assertEqual(result["counts"]["unique"], 4)
        self.assertFalse(result["truncated"])
        limited = collect_historical_urls(
            "api.example.com",
            wordlist=["/a", "/b", "/c"],
            scope_origins=["https://api.example.com"],
            limit=2,
        )
        self.assertEqual(len(limited["urls"]), 2)
        self.assertTrue(limited["truncated"])

    def test_current_vs_historical_comparison_is_deterministic(self):
        current = {
            "origin": "https://api.example.com",
            "endpoints": [
                {"method": "GET", "url": "https://api.example.com/api/users/1"},
                {"method": "POST", "url": "https://api.example.com/api/orders"},
                {"method": "GET", "url": "https://api.example.com/api/current-only"},
            ],
            "urls": [{"method": "GET", "url": "https://api.example.com/api/users/1"}],
        }
        historical = collect_historical_urls(
            "https://api.example.com",
            providers=[lambda host: ["/api/users/2", "/api/old", "/api/orders"]],
            scope_origins=["https://api.example.com"],
        )
        first = compare_current_historical_endpoints(current, historical)
        second = compare_current_historical_endpoints(current, historical)
        self.assertEqual(first, second)
        self.assertEqual([n["path"] for n in first["new"]], ["/api/old", "/api/orders"])
        self.assertEqual([r["path"] for r in first["removed"]], ["/api/current-only", "/api/orders"])
        self.assertEqual(first["matched"][0]["path"], "/api/users/1")
        self.assertEqual(first["matched"][0]["key"], "GET /api/users/{id}")
        self.assertTrue(first["matched"][0]["changed"])
        self.assertIn("changed", first["summary"])
        self.assertEqual(first["summary"]["new"], 2)
        self.assertEqual(first["summary"]["removed"], 2)
        self.assertEqual(first["summary"]["matched"], 1)
        self.assertGreaterEqual(first["summary"]["changed"], 1)


class JsAstRouteTests(unittest.TestCase):
    def test_ast_lexer_extracts_contexts_and_ignores_comments_and_strings(self):
        js = r"""
        // fetch('/api/commented-out')
        /* axios.get('/api/block-commented') */
        const decoy = "fetch('/api/inside-string')";
        const re = /fetch\('\/api\/regex'\)/;
        const API_BASE = '/api/v1';
        fetch(`${API_BASE}/users/${id}`);
        axios.get(API_BASE + '/orders');
        axios.create({ baseURL: '/base' });
        xhr.open('POST', '/api/xhr');
        new URL('/api/url', location.origin);
        new XMLHttpRequest();
        router.get('/v2/items', handler);
        router.push('/dashboard');
        window.location.href = '/account/settings';
        const nav = { path: '/admin/panel' };
        const link = <Link href="/docs/page" />;
        //# sourceMappingURL=app.js.map
        """
        out = extract_js_routes(js, "http://t.example/static/app.js")
        ast = extract_js_routes_ast(js, "http://t.example/static/app.js")
        self.assertEqual(out["routes"], ast["routes"])
        route_set = set(out["routes"])
        expected = {
            "http://t.example/api/v1/users/1",
            "http://t.example/api/v1/orders",
            "http://t.example/api/xhr",
            "http://t.example/api/url",
            "http://t.example/v2/items",
            "http://t.example/dashboard",
            "http://t.example/account/settings",
            "http://t.example/admin/panel",
            "http://t.example/docs/page",
        }
        self.assertTrue(expected.issubset(route_set), expected - route_set)
        self.assertFalse(any("commented" in u or "decoy" in u or "inside-string" in u or "regex" in u for u in out["routes"]))
        self.assertEqual(out["source_maps"][0]["url"], "http://t.example/static/app.js.map")
        self.assertIn("http://t.example/api/v1/users/1", out["dynamic_routes"])
        methods = {d["url"]: d["method"] for d in out["route_details"]}
        self.assertEqual(methods["http://t.example/api/xhr"], "POST")
        self.assertEqual(methods["http://t.example/v2/items"], "GET")
        self.assertEqual(out["route_count"], len(out["routes"]))
        self.assertIn("base_urls", out)

    def test_js_routes_reject_external_and_static_assets(self):
        js = """
        fetch('https://evil.example/steal');
        const css = '/static/app.css';
        app.get('/api/public', handler);
        """
        out = extract_js_routes(js, "http://t.example/assets/app.js")
        self.assertEqual(out["routes"], ["http://t.example/api/public"])


class FrameworkDetectionTests(unittest.TestCase):
    def test_detects_frameworks_with_confidence_and_probe_paths(self):
        result = detect_frameworks(
            headers={
                "X-Powered-By": "Next.js",
                "Set-Cookie": "laravel_session=abc; Path=/",
                "Server": "Werkzeug/2.0",
            },
            html='<div id="__next"></div><script src="/_next/static/chunks/main.js"></script>',
            js='const API_BASE="/api"; fetch(`${API_BASE}/users`); createApp({});',
            api_paths=["/_next/data", "/graphql", "/wp-json", "/api/users"],
            cookies=["csrftoken", "laravel_session"],
            origin="https://t.example",
        )
        ids = result["ids"]
        for expected in ("nextjs", "laravel", "graphql", "django", "flask"):
            self.assertIn(expected, ids)
        self.assertEqual(ids, [f["id"] for f in result["frameworks"]])
        confidences = [f["confidence"] for f in result["frameworks"]]
        self.assertEqual(confidences, sorted(confidences, reverse=True))
        by_id = {f["id"]: f for f in result["frameworks"]}
        self.assertIn("/_next/data", by_id["nextjs"]["probe_paths"])
        self.assertIn("/wp-json", by_id["wordpress"]["probe_paths"] if "wordpress" in by_id else ["/wp-json"])
        self.assertTrue(any(p["path"] == "/graphql" for p in result["probe_candidates"]))
        self.assertTrue(all(p["url"].startswith("https://t.example/") for p in result["probe_candidates"]))
        self.assertTrue(all(0.3 <= f["confidence"] <= 0.99 for f in result["frameworks"]))
        # Deterministic ordering across repeated calls.
        again = detect_frameworks(
            headers={"X-Powered-By": "Next.js", "Set-Cookie": "laravel_session=abc; Path=/", "Server": "Werkzeug/2.0"},
            html='<div id="__next"></div><script src="/_next/static/chunks/main.js"></script>',
            js='const API_BASE="/api"; fetch(`${API_BASE}/users`); createApp({});',
            api_paths=["/_next/data", "/graphql", "/wp-json", "/api/users"],
            cookies=["csrftoken", "laravel_session"],
            origin="https://t.example",
        )
        self.assertEqual(result, again)


class ExposureInventoryTests(unittest.TestCase):
    def test_exposure_inventory_verifies_signatures_without_retaining_bodies(self):
        secret = "DB_PASSWORD=super-secret-value-123"
        git_head = "ref: refs/heads/main\n"
        calls = []

        def probe(url, **kwargs):
            calls.append((url, kwargs.get("method")))
            if url.endswith("/.env"):
                return {"status": 200, "headers": {"content-type": "text/plain"}, "body": secret}
            if url.endswith("/.git/HEAD"):
                return {"status": 200, "headers": {"content-type": "text/plain"}, "body": git_head}
            if url.endswith("/package.json"):
                return {"status": 200, "headers": {"content-type": "text/html"}, "body": "<html>soft 404</html>"}
            if url.endswith("/backup.zip"):
                return {"status": 206, "headers": {"content-type": "application/zip"}, "body": b"PK\x03\x04rest-of-archive"}
            if url.endswith("/openapi.json"):
                return {"status": 200, "headers": {"content-type": "application/json"}, "body": '{"openapi":"3.0.0","paths":{}}'}
            if url.endswith("/api-docs"):
                return {"status": 401, "headers": {"content-type": "text/plain"}, "body": "auth required"}
            return {"status": 404, "headers": {"content-type": "text/html"}, "body": "not found"}

        candidates = ["/.env", "/.git/HEAD", "/package.json", "/backup.zip", "/openapi.json", "/api-docs"]
        result = inventory_exposure_candidates(
            "https://t.example", candidates=candidates, probe=probe, max_probes=10
        )
        by_path = {c["candidate"]: c for c in result["candidates"]}
        self.assertTrue(by_path["/.env"]["verified"])
        self.assertIn("dotenv", by_path["/.env"]["reason"])
        self.assertTrue(by_path["/.git/HEAD"]["verified"])
        self.assertIn("git_head", by_path["/.git/HEAD"]["reason"])
        self.assertFalse(by_path["/package.json"]["verified"])
        self.assertEqual(by_path["/package.json"]["reason"], "soft_404_html")
        self.assertTrue(by_path["/backup.zip"]["verified"])
        self.assertTrue(by_path["/openapi.json"]["verified"])
        self.assertFalse(by_path["/api-docs"]["verified"])
        self.assertEqual(by_path["/api-docs"]["reason"], "access_restricted")
        dumped = json.dumps(result)
        self.assertNotIn(secret, dumped)
        self.assertNotIn("super-secret-value-123", dumped)
        self.assertNotIn("PK\\u0003\\u0004rest", dumped)
        for candidate in result["candidates"]:
            self.assertNotIn("body", candidate)
            self.assertNotIn("prefix", candidate)
            self.assertNotIn("content", candidate)
        self.assertTrue(all(c["safety"] for c in result["candidates"]))
        self.assertEqual(result["summary"]["probed"], len(candidates))
        self.assertEqual(result["summary"]["verified"], 4)
        self.assertEqual(len(calls), len(candidates))

    def test_exposure_inventory_is_bounded_and_no_probe_means_no_network(self):
        result = inventory_exposure_candidates(
            "https://t.example",
            candidates=["/.env", "/.git/HEAD", "/Dockerfile", "/backup.zip"],
            max_candidates=2,
            max_probes=0,
        )
        self.assertEqual(len(result["candidates"]), 2)
        self.assertTrue(result["summary"]["truncated"])
        self.assertEqual(result["summary"]["probed"], 0)
        self.assertFalse(result["summary"]["probe_used"])
        self.assertTrue(all(not c["verified"] for c in result["candidates"]))
        self.assertTrue(all(c["reason"] == "not_probed" for c in result["candidates"]))
        self.assertTrue(all("path" in c and "kind" in c for c in SENSITIVE_FILE_CANDIDATES))
        kinds = {c["kind"] for c in SENSITIVE_FILE_CANDIDATES}
        self.assertTrue({"config", "source-control", "deployment", "backup", "document"}.issubset(kinds))

    def test_egress_safe_probe_discards_body_and_uses_bounded_range_get(self):
        calls = []

        class FakeResp:
            status_code = 206
            headers = {
                "Content-Type": "text/plain",
                "Content-Length": "4096",
                "Content-Range": "bytes 0-63/4096",
                "Set-Cookie": "session=secret-cookie",
            }

            def iter_content(self, chunk_size=None):
                yield b"DB_PASSWORD=egress-secret\n"
                yield b"X" * 5000

            def close(self):
                pass

        class FakeSession:
            def request(self, method, url, **kwargs):
                calls.append((method, url, dict(kwargs.get("headers") or {})))
                return FakeResp()

        res = zipia_egress.safe_probe(
            "https://t.example/.env",
            session=FakeSession(),
            max_bytes=64,
            matcher=lambda prefix, ctype="": "dotenv_assignment" if b"DB_PASSWORD=" in prefix else "",
        )
        self.assertEqual(calls[0][0], "HEAD")
        self.assertEqual(calls[1][0], "GET")
        self.assertIn("Range", calls[1][2])
        self.assertEqual(calls[1][2]["Range"], "bytes=0-63")
        self.assertTrue(res["range_used"])
        self.assertLessEqual(res["bytes_read"], 64)
        self.assertEqual(res["signature_label"], "dotenv_assignment")
        self.assertFalse(res["body_retained"])
        self.assertNotIn("Set-Cookie", json.dumps(res))
        self.assertNotIn("egress-secret", json.dumps(res))
        self.assertNotIn("session=secret-cookie", json.dumps(res))


class MappingV7IntegrationTests(unittest.TestCase):
    def test_map_target_surface_integrates_frameworks_common_paths_and_exposure_candidates(self):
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
                return Resp(
                    200,
                    '<html><div id="__next"></div><a href="/api/users">u</a>'
                    '<script src="/static/app.js"></script></html>',
                    {"content-type": "text/html", "x-powered-by": "Next.js"},
                    url,
                )
            if url.endswith("/graphql"):
                return Resp(200, '{"data":{"ok":true}}', {"content-type": "application/json"}, url)
            if url.endswith("/_next/data"):
                return Resp(200, "{}", {"content-type": "application/json"}, url)
            if url.endswith("/api/users"):
                return Resp(200, '{"ok":1}', {"content-type": "application/json"}, url)
            return Resp(404, "not found", {"content-type": "text/plain"}, url)

        env = {k: v for k, v in os.environ.items() if not k.startswith("ZIPIA_V7")}
        env["ZIPIA_V7"] = "1"
        seed = {"url": "http://t.example/search?q=FUZZ", "method": "GET", "keyword": "FUZZ"}
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(requests.Session, "get", fake_get):
            sm = map_target_surface(
                seed,
                timeout=2,
                max_pages=24,
                max_endpoints=40,
                max_targets=5,
                max_js_assets=3,
                request_budget=80,
                scope_origins=["http://t.example"],
            )
        self.assertEqual(sm["status"], "completed")
        self.assertIn("discovery", sm)
        self.assertIn("nextjs", sm["frameworks"]["ids"])
        self.assertEqual(sm["frameworks"]["ids"], sm["discovery"]["framework_ids"])
        self.assertIn("http://t.example/graphql", sm["discovery"]["common_paths"])
        self.assertTrue(
            any(p["url"].endswith("/_next/data") for p in sm["discovery"]["framework_probes"])
        )
        paths = {e["path"] for e in sm["endpoints"]}
        self.assertIn("/graphql", paths)
        self.assertIn("/_next/data", paths)
        self.assertIn("exposure", sm)
        self.assertEqual(sm["exposure"]["summary"]["probed"], 0)
        self.assertTrue(sm["exposure"]["candidates"])
        self.assertTrue(all("body" not in c for c in sm["exposure"]["candidates"]))
        # Deterministic ordering of discovery additions.
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(requests.Session, "get", fake_get):
            sm2 = map_target_surface(
                seed,
                timeout=2,
                max_pages=24,
                max_endpoints=40,
                max_targets=5,
                max_js_assets=3,
                request_budget=80,
                scope_origins=["http://t.example"],
            )
        self.assertEqual(sm["discovery"]["common_paths"], sm2["discovery"]["common_paths"])
        self.assertEqual(sm["discovery"]["framework_probes"], sm2["discovery"]["framework_probes"])
        self.assertEqual(sm["frameworks"]["ids"], sm2["frameworks"]["ids"])

    def test_discovery_disabled_keeps_legacy_shape(self):
        import requests

        class Resp:
            def __init__(self, status, text, headers, url):
                self.status_code = status
                self.text = text
                self.headers = headers
                self.url = url
                self.content = text.encode("utf-8")

        def fake_get(self, url, **kwargs):
            return Resp(200, "<html></html>", {"content-type": "text/html"}, url)

        env = {k: v for k, v in os.environ.items() if not k.startswith("ZIPIA_V7")}
        env["ZIPIA_V7"] = "1"
        env["ZIPIA_V7_DISCOVERY"] = "0"
        seed = {"url": "http://t.example/", "method": "GET", "keyword": "FUZZ"}
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(requests.Session, "get", fake_get):
            sm = map_target_surface(seed, timeout=2, max_pages=3, max_endpoints=5, max_targets=2, scope_origins=["http://t.example"])
        self.assertNotIn("discovery", sm)
        self.assertNotIn("frameworks", sm)
        self.assertNotIn("exposure", sm)


class PublicExportTests(unittest.TestCase):
    def test_new_apis_are_exported(self):
        for name in (
            "inventory_subdomains",
            "collect_historical_urls",
            "inventory_exposure_candidates",
            "detect_frameworks",
            "extract_js_routes_ast",
            "compare_current_historical_endpoints",
        ):
            self.assertIn(name, zipia_mapping.__all__)
        for name in (
            "normalize_hostname",
            "inventory_subdomains",
            "collect_historical_urls",
            "common_endpoint_candidates",
        ):
            self.assertIn(name, __import__("zipia_wordlists").__all__)
        for name in ("safe_probe", "bounded_probe", "probe_metadata"):
            self.assertIn(name, zipia_egress.__all__)


if __name__ == "__main__":
    unittest.main()
