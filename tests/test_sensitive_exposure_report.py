"""Regression tests for sensitive JSON exposure reporting and report cleanup."""
from __future__ import annotations

import copy
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from agent.findings import FindingsStore, analyze_json_sensitive_exposure, render_report_html

FULL_SECRETS = [
    "6edd9d726cbdc873c539e41ae8757b8c",
    "9283f1b2e9669749081963be0462e466",
    "efe2f1599e2d93440d5243a1ffaf5a413b70cf3ac97156bd6fab9b5ddfcbe0e4",
    "2c17c6393771ee3048ae34d6b380c5ec",
    "b49b30b294d8c76f5a34fc243b9b9cccb057b3f675b07a5782276a547957f8ff",
    "00479e957b6b42c459ee5746478e4d45",
    "402f1c4a75e316afec5a6ea63147f739",
]
MASKED_ADMIN_PASSWORD = "6edd9d72...757b8c"
MASKED_DELUXE_PASSWORD = "9283f1b2...62e466"
MASKED_DELUXE_TOKEN = "efe2f159...cbe0e4"
TITLE = "Unauthenticated exposure of password hashes, admin role, and deluxe tokens at /rest/memories"
EXPECTED_REFS = [
    "API3:2023",
    "OWASP-Top10-2025-A01",
    "OWASP-Top10-2025-A04",
    "WSTG-v42-ATHZ-02",
    "WSTG-APIT-03",
    "CWE-200",
    "CWE-522",
    "CWE-916",
    "CWE-359",
]
FORBIDDEN_REFS = ["API8:2023", "OWASP-Top10-2025-A05", "WSTG-v42-CONF-07", "CWE-538"]


def sample_body() -> str:
    fields = {
        "id": 13,
        "username": "",
        "email": "bjoern@owasp.org",
        "password": "9283f1b2e9669749081963be0462e466",
        "role": "deluxe",
        "deluxeToken": "efe2f1599e2d93440d5243a1ffaf5a413b70cf3ac97156bd6fab9b5ddfcbe0e4",
        "lastLoginIp": "",
        "profileImage": "assets/public/images/uploads/13.jpg",
        "totpSecret": "",
        "isActive": True,
        "createdAt": "2026-12-18T11:33:40.303Z",
        "updatedAt": "2026-12-18T11:33:40.303Z",
        "deletedAt": None,
    }
    records = [
        {"UserId": 13, "id": 1, "caption": "one", **{"User": dict(fields)}},
        {
            "UserId": 4,
            "id": 2,
            "caption": "two",
            "User": {
                **fields,
                "id": 4,
                "username": "bkimminich",
                "email": "bjoern.kimminich@gmail.com",
                "password": "6edd9d726cbdc873c539e41ae8757b8c",
                "role": "admin",
                "deluxeToken": "",
                "profileImage": "assets/public/images/uploads/4.jpg",
            },
        },
        {
            "UserId": 4,
            "id": 3,
            "caption": "three",
            "User": {
                **fields,
                "id": 4,
                "username": "bkimminich",
                "email": "bjoern.kimminich@gmail.com",
                "password": "6edd9d726cbdc873c539e41ae8757b8c",
                "role": "admin",
                "deluxeToken": "",
            },
        },
        {
            "UserId": 21,
            "id": 4,
            "caption": "four",
            "User": {
                **fields,
                "id": 21,
                "username": "evmrox",
                "email": "ethereum@juice-sh.op",
                "password": "2c17c6393771ee3048ae34d6b380c5ec",
                "role": "deluxe",
                "deluxeToken": "b49b30b294d8c76f5a34fc243b9b9cccb057b3f675b07a5782276a547957f8ff",
            },
        },
    ]
    for i in range(4, 8):
        records.append({"UserId": 13, "id": i + 1, "caption": f"dup{i}", "User": dict(fields)})
    records.append(
        {
            "UserId": 18,
            "id": 9,
            "caption": "eight",
            "User": {
                **fields,
                "id": 18,
                "username": "j0hNny",
                "email": "john@juice-sh.op",
                "password": "00479e957b6b42c459ee5746478e4d45",
                "role": "customer",
                "deluxeToken": "",
            },
        }
    )
    records.append(
        {
            "UserId": 19,
            "id": 10,
            "caption": "nine",
            "User": {
                **fields,
                "id": 19,
                "username": "E=ma²",
                "email": "emma@juice-sh.op",
                "password": "402f1c4a75e316afec5a6ea63147f739",
                "role": "customer",
                "deluxeToken": "",
            },
        }
    )
    return json.dumps({"status": "success", "data": records}, ensure_ascii=False)


def sample_evidence() -> dict:
    return {
        "request": {
            "method": "GET",
            "url": "http://127.0.0.1:3000/rest/memories?q=__zipia_baseline__",
            "headers": {},
        },
        "response": {
            "status": 200,
            "headers": {"access-control-allow-origin": "*", "content-type": "application/json; charset=utf-8"},
            "body": sample_body(),
            "length": len(sample_body()),
        },
        "purpose": "proof",
        "verified": True,
    }


class SensitiveExposureReportTests(unittest.TestCase):
    def test_analyzer_masks_secrets_and_counts_embedded_objects(self):
        exposure = analyze_json_sensitive_exposure(sample_body(), {"access-control-allow-origin": "*"})
        self.assertIsNotNone(exposure)
        assert exposure is not None
        self.assertEqual(exposure["record_count"], 10)
        self.assertEqual(exposure["embedded_object_key"], "User")
        self.assertEqual(exposure["embedded_object_count"], 10)
        self.assertEqual(exposure["unique_account_count"], 5)
        self.assertEqual(exposure["weak_md5_password_count"], 10)
        self.assertEqual(exposure["admin_account_count"], 1)
        self.assertEqual(exposure["admin_role_occurrences"], 2)
        self.assertEqual(exposure["deluxe_token_value_count"], 6)
        self.assertEqual(exposure["unique_deluxe_token_count"], 2)
        self.assertTrue(exposure["cors_wildcard"])
        for field in (
            "id",
            "username",
            "email",
            "password",
            "role",
            "deluxeToken",
            "lastLoginIp",
            "profileImage",
            "totpSecret",
            "isActive",
            "createdAt",
            "updatedAt",
            "deletedAt",
        ):
            self.assertIn(field, exposure["embedded_field_names"])
        self.assertEqual(exposure["representative_admin"]["password"], MASKED_ADMIN_PASSWORD)
        self.assertEqual(exposure["representative_deluxe"]["deluxeToken"], MASKED_DELUXE_TOKEN)
        dumped = json.dumps(exposure)
        for secret in FULL_SECRETS:
            self.assertNotIn(secret, dumped)
        for masked in (MASKED_ADMIN_PASSWORD, MASKED_DELUXE_PASSWORD, MASKED_DELUXE_TOKEN):
            self.assertIn(masked, dumped)

    def test_export_enriches_existing_finding_and_strips_harness_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = FindingsStore(tmp, task_id="t")
            fid = store.add_finding(
                title="Sensitive credential material exposed in HTTP response at /rest/memories",
                category="sensitive_data_exposure",
                severity="high",
                summary="old scanner summary",
                payload="",
                evidence='HTTP 200, 6183B; signal=sensitive_credential_material; marker="password":; old',
                recommendation="old generic rotate recommendation",
                owasp_refs=["WSTG-v42-CONF-07", "API8:2023", "OWASP-Top10-2025-A05", "CWE-538"],
                data={"signals": ["sensitive_credential_material"]},
                evidence_entries=[sample_evidence()],
                verified=True,
                poe=True,
            )
            self.assertTrue(fid.startswith("f"))
            stored = store.get(fid)
            assert stored is not None
            self.assertEqual(stored["title"], TITLE)
            self.assertEqual(stored["owasp_refs"], EXPECTED_REFS)
            # Simulate a pre-fix stored finding and ensure write_exports corrects it.
            stored["title"] = "Sensitive credential material exposed in HTTP response at /rest/memories"
            stored["summary"] = "old scanner summary"
            stored["evidence"] = 'marker="password":'
            stored["recommendation"] = "old generic rotate recommendation"
            stored["owasp_refs"] = ["WSTG-v42-CONF-07", "API8:2023", "OWASP-Top10-2025-A05", "CWE-538"]
            stored["poc"] = {
                "ready": True,
                "method": "GET",
                "url": "http://127.0.0.1:3000/rest/memories?q=__zipia_baseline__",
                "curl": "curl -i -sS -X GET 'http://127.0.0.1:3000/rest/memories?q=__zipia_baseline__'",
                "http_request": "GET /rest/memories?q=__zipia_baseline__ HTTP/1.1\nHost: 127.0.0.1:3000",
                "steps": ["Confirm the response is HTTP 200 and contains: \"password\":."],
            }
            store.findings[fid] = stored
            base = {
                "target": "http://127.0.0.1:3000/",
                "goal": "Find and verify vulnerabilities with proof",
                "task_status": "done",
                "coverage": {"coverage_pct": 3.1, "tested_assets": 7, "total_assets": 224},
                "telemetry": {
                    "elapsed_seconds": 101.4,
                    "total_tokens": 34178,
                    "input_tokens": 21768,
                    "output_tokens": 2466,
                    "reasoning_tokens": 9944,
                    "brain_calls": 9,
                    "activity_steps": 52,
                },
                "agent_graph": {"planner_rounds": 3, "workers_used": 7, "counts": {"goals": 1, "intents": 7}},
                "rounds": [{"intent_id": "intent:7", "payloads_tested": 1, "summary": "tested /rest/memories"}],
                "chaining": {"rounds_executed": 7, "graph_derived_chain_depth": 112},
                "artifacts": {"run_dir": tmp, "report_md": os.path.join(tmp, "report.md")},
                "leads": [{"title": "Unconfirmed scanner lead", "severity": "low", "category": "info"}],
                "snapshot_validation": {"ok": True, "single_snapshot": True, "errors": [], "warnings": ["x"]},
                "errors": [],
                "warnings": ["stale warning"],
            }
            paths = store.write_exports(base_report=base)
            report_json = json.load(open(paths["report_json"], encoding="utf-8"))
            findings_json = json.load(open(paths["findings_json"], encoding="utf-8"))
            report_md = open(paths["report_md"], encoding="utf-8").read()
            report_html = render_report_html(report_json)
            workflow_text = open(paths["findings_workflow"], encoding="utf-8").read()

            # Title / impact / root cause / remediation / references.
            self.assertEqual(report_json["findings"][0]["title"], TITLE)
            self.assertIn(TITLE, report_md)
            impact = report_json["findings"][0]["impact"]
            self.assertIn("admin account", impact)
            self.assertIn("unsalted MD5", impact)
            self.assertIn("cracked offline", impact)
            self.assertIn("replayed directly", impact)
            self.assertIn("PII", impact)
            root = report_json["findings"][0]["root_cause"]
            self.assertIn("lacks authentication and object-level authorization", root)
            self.assertIn("field allowlist", root)
            self.assertIn("DTO", root)
            self.assertIn("Access-Control-Allow-Origin: *", root)
            rec = report_json["findings"][0]["recommendation"]
            for needle in (
                "authentication and object-level authorization",
                "DTOs/field allowlists",
                "Argon2id",
                "rotate/invalidate",
                "explicit trusted origins",
                "regression tests",
            ):
                self.assertIn(needle, rec)
            self.assertEqual(report_json["findings"][0]["owasp_refs"], EXPECTED_REFS)
            self.assertEqual(findings_json[0]["owasp_refs"], EXPECTED_REFS)
            for bad in FORBIDDEN_REFS:
                self.assertNotIn(bad, report_md)
                self.assertNotIn(bad, report_json["findings"][0]["owasp_refs"])

            # Evidence shows sanitized concrete values and structured summary.
            evidence = report_json["findings"][0]["evidence"]
            for needle in (
                "10 records",
                "User",
                "deluxeToken",
                "totpSecret",
                "lastLoginIp",
                "bkimminich",
                "id=4",
                "role=admin",
                MASKED_ADMIN_PASSWORD,
                MASKED_DELUXE_PASSWORD,
                MASKED_DELUXE_TOKEN,
                "Representative sanitized admin object",
                "Representative sanitized deluxe-token object",
            ):
                self.assertIn(needle, evidence)
                self.assertIn(needle, report_md)
            for needle in (MASKED_ADMIN_PASSWORD, MASKED_DELUXE_PASSWORD, MASKED_DELUXE_TOKEN):
                self.assertIn(needle, report_html)
            exp = report_json["findings"][0]["data"]["sensitive_exposure"]
            self.assertEqual(exp["record_count"], 10)
            self.assertEqual(exp["unique_account_count"], 5)
            self.assertEqual(exp["weak_md5_password_count"], 10)
            self.assertEqual(exp["admin_account_count"], 1)
            self.assertEqual(exp["deluxe_token_value_count"], 6)
            self.assertEqual(exp["unique_deluxe_token_count"], 2)
            self.assertTrue(exp["cors_wildcard"])

            # Clean PoC, no scanner baseline parameter anywhere in public outputs.
            poc = report_json["findings"][0]["poc"]
            self.assertEqual(poc["curl"], "curl -i -sS 'http://127.0.0.1:3000/rest/memories'")
            self.assertEqual(poc["http_request"], "GET /rest/memories HTTP/1.1\nHost: 127.0.0.1:3000")
            steps_text = "\n".join(poc["steps"])
            for needle in (
                "without any authentication",
                "HTTP 200",
                "10 records",
                "User",
                "id=4",
                "bkimminich",
                "admin",
                MASKED_ADMIN_PASSWORD,
                "deluxeToken",
                MASKED_DELUXE_TOKEN,
                "Access-Control-Allow-Origin: *",
            ):
                self.assertIn(needle, steps_text)
            for public_text in (
                report_md,
                report_html,
                open(paths["report_json"], encoding="utf-8").read(),
                open(paths["findings_json"], encoding="utf-8").read(),
            ):
                self.assertNotIn("__zipia_baseline__", public_text)
                for secret in FULL_SECRETS:
                    self.assertNotIn(secret, public_text)
            for submitted in (report_md, report_html):
                for heading in (
                    "## Coverage",
                    "## Telemetry",
                    "## Agent Graph",
                    "## Chaining",
                    "## Snapshot Validation",
                    "## Artifacts",
                    "## Fuzzing Rounds",
                    "## Findings Workflow",
                    "## Unconfirmed Leads",
                    "## Overview",
                ):
                    self.assertNotIn(heading, submitted)
                for noise in (
                    "event-driven planner",
                    "worker intents",
                    "34178",
                    "Unconfirmed scanner lead",
                    "graph_derived_chain_depth",
                ):
                    self.assertNotIn(noise, submitted)
            # Full metadata stays available in report.json.
            self.assertEqual(report_json["telemetry"]["total_tokens"], 34178)
            self.assertIn("coverage", report_json)
            self.assertTrue(report_json["snapshot_validation"]["ok"])
            # Raw internal evidence refs remain for retest; workflow may keep raw body.
            self.assertIn("__zipia_baseline__", workflow_text)
            self.assertIn(FULL_SECRETS[0], workflow_text)

    def test_derive_owasp_refs_specific_exposure_mapping(self):
        import zipia
        import zipia_evidence

        for mod in (zipia, zipia_evidence):
            refs = mod.derive_owasp_refs("sensitive_data_exposure", TITLE)
            self.assertEqual(refs, EXPECTED_REFS, mod.__name__)
            for bad in FORBIDDEN_REFS:
                self.assertNotIn(bad, refs)
            # Generic .env credential branch remains unchanged for existing flows.
            env_refs = mod.derive_owasp_refs(
                "sensitive_data_exposure", "Sensitive credential material exposed in HTTP response at /.env"
            )
            self.assertIn("CWE-200", env_refs)

    def test_plain_poc_strips_internal_baseline_marker(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = FindingsStore(tmp, task_id="t")
            fid = store.add_finding(
                title="SQL injection",
                category="sqli",
                severity="high",
                payload="'",
                evidence="HTTP 500, 25B; syntax error observed",
                evidence_entries=[
                    {
                        "request": {
                            "method": "GET",
                            "url": "http://t.example/search?q=%27&x=__zipia_baseline__",
                            "headers": {},
                        },
                        "response": {"status": 500, "headers": {}, "body": "syntax error near query", "length": 25},
                        "purpose": "proof",
                        "verified": True,
                    }
                ],
                verified=True,
            )
            stored = store.get(fid)
            assert stored is not None
            self.assertNotIn("__zipia_baseline__", stored["poc"]["url"])
            self.assertNotIn("__zipia_baseline__", stored["poc"]["curl"])
            self.assertNotIn("__zipia_baseline__", stored["poc"]["http_request"])


if __name__ == "__main__":
    unittest.main()
