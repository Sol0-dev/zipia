"""Retester agent: re-run bound evidence later and classify each finding.

Outcomes:
    Still reproducible / Fixed / Cannot confirm
"""
from __future__ import annotations

import re
import time
from typing import Any, Callable, Dict, List, Optional

from .findings import (
    FLAG_RE,
    RETEST_CANNOT_CONFIRM,
    RETEST_DISPLAY,
    RETEST_FIXED,
    RETEST_STILL_REPRODUCIBLE,
    FindingsStore,
    _has_credential_value,
)
from .workflow import error_signatures


def _default_sender(request: Dict[str, Any], timeout: float = 10.0, verify_tls: bool = True) -> Dict[str, Any]:
    try:
        import requests
        import zipia_egress
    except Exception as exc:  # pragma: no cover
        return {"status": 0, "headers": {}, "body": "", "length": 0, "error": f"requests unavailable: {exc}"}
    method = str(request.get("method") or "GET").upper()
    url = str(request.get("url") or "")
    headers = request.get("headers") if isinstance(request.get("headers"), dict) else {}
    body = request.get("body")
    try:
        resp = zipia_egress.request(
            method,
            url,
            headers=headers,
            data=body,
            timeout=timeout,
            allow_redirects=False,
            verify=verify_tls,
        )
    except requests.RequestException as exc:
        return {"status": 0, "headers": {}, "body": "", "length": 0, "error": str(exc)[:400]}
    text = resp.text if resp.text is not None else (resp.content or b"").decode("utf-8", "replace")
    return {
        "status": resp.status_code,
        "headers": {k.lower(): v for k, v in resp.headers.items()},
        "content_type": resp.headers.get("content-type", ""),
        "length": len(resp.content or b""),
        "body": text,
        "error": "",
    }


class Retester:
    def __init__(
        self,
        findings_store: FindingsStore,
        *,
        sender: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
        timeout: float = 10.0,
        verify_tls: bool = True,
        delay: float = 0.0,
        auth_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        self.store = findings_store
        self.timeout = timeout
        self.verify_tls = verify_tls
        self.delay = max(0.0, float(delay or 0.0))
        self.auth_headers = dict(auth_headers or {})
        if sender is None:
            self.sender = lambda req: _default_sender(req, timeout=self.timeout, verify_tls=self.verify_tls)
        else:
            self.sender = sender

    def _proof_ref(self, finding: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        refs = finding.get("evidence_refs") or []
        for purpose in ("proof", "poe", "exploit", "retest"):
            for ref in refs:
                if ref.get("purpose") == purpose and isinstance(ref.get("request"), dict) and ref["request"].get("url"):
                    return ref
        for ref in refs:
            if isinstance(ref.get("request"), dict) and ref["request"].get("url"):
                return ref
        return None

    def _markers_for(self, finding: Dict[str, Any], ref: Dict[str, Any]) -> List[str]:
        markers: List[str] = []
        reproduce = finding.get("reproduce") if isinstance(finding.get("reproduce"), dict) else {}
        for key in ("contains", "markers", "verify_contains"):
            val = reproduce.get(key)
            if isinstance(val, list):
                markers.extend(str(x) for x in val if x)
            elif isinstance(val, str) and val:
                markers.append(val)
        data = finding.get("data") if isinstance(finding.get("data"), dict) else {}
        for key in ("verify_contains", "reproduce_markers"):
            val = data.get(key)
            if isinstance(val, list):
                markers.extend(str(x) for x in val if x)
        orig_body = str((ref.get("response") or {}).get("body") or (ref.get("response") or {}).get("body_snippet") or "")
        flag = data.get("flag") or finding.get("flag")
        if flag:
            markers.append(str(flag))
        else:
            m = FLAG_RE.search(orig_body)
            if m:
                markers.append(m.group(0))
        if not markers:
            ev = str(finding.get("evidence") or "")
            m = FLAG_RE.search(ev)
            if m:
                markers.append(m.group(0))
        # Dedupe small safe markers; ignore huge strings.
        out: List[str] = []
        for marker in markers:
            if marker and len(marker) <= 400 and marker not in out:
                out.append(marker)
        return out[:8]

    def retest_finding(self, finding_id: str) -> Dict[str, Any]:
        finding = self.store.get(finding_id)
        if not finding:
            return {"finding_id": finding_id, "status": RETEST_CANNOT_CONFIRM, "display": RETEST_DISPLAY[RETEST_CANNOT_CONFIRM], "note": "finding not found"}
        ref = self._proof_ref(finding)
        if not ref:
            rec = self.store.set_retest(
                finding_id,
                RETEST_CANNOT_CONFIRM,
                note="no bound request/response evidence to replay",
            )
            return {"finding_id": finding_id, **(rec or {})}
        request = dict(ref.get("request") or {})
        if self.auth_headers:
            headers = dict(request.get("headers") or {})
            override_names = {str(k).lower() for k in self.auth_headers}
            for name in list(headers):
                if str(name).lower() in override_names:
                    headers.pop(name, None)
            headers.update(self.auth_headers)
            request["headers"] = headers
        orig_response = dict(ref.get("response") or {})
        if self.delay:
            time.sleep(self.delay)
        new_response = self.sender(request)
        new_body = str(new_response.get("body") or new_response.get("body_snippet") or "")
        orig_body = str(orig_response.get("body") or orig_response.get("body_snippet") or "")
        new_status = new_response.get("status")
        orig_status = orig_response.get("status")
        markers = self._markers_for(finding, ref)
        evidence = {
            "request": request,
            "response": {
                "status": new_status,
                "headers": new_response.get("headers") or {},
                "content_type": new_response.get("content_type") or "",
                "length": new_response.get("length"),
                "body": new_body[:8000],
                "body_snippet": new_body[:800],
                "error": new_response.get("error") or "",
            },
        }
        def _stable_500() -> bool:
            if int(new_status or 0) != 500 or int(orig_status or 0) != 500:
                return False
            if new_body == orig_body:
                return True
            try:
                nlen = int(new_response.get("length") or len(new_body))
                olen = int(orig_response.get("length") or len(orig_body))
            except Exception:
                return False
            return abs(nlen - olen) <= max(32, int(0.05 * max(1, olen)))
        # Semantic predicate check: a finding must be confirmed by the same
        # vulnerability signal remaining present, not merely by status/length.
        orig_sigs = set(error_signatures(orig_body))
        new_sigs = set(error_signatures(new_body))
        semantic_ok = bool(orig_sigs and new_sigs and (orig_sigs & new_sigs))
        try:
            title_low = str(finding.get("title") or "").lower()
            cat_low = str(finding.get("category") or "").lower()
            if ("credential" in title_low or "sensitive_data" in cat_low or "credential" in cat_low or "pii" in cat_low) and _has_credential_value(orig_body) and _has_credential_value(new_body):
                semantic_ok = True
        except Exception:
            pass
        if new_response.get("error") or not new_status:
            status = RETEST_CANNOT_CONFIRM
            note = f"replay failed: {new_response.get('error') or 'no HTTP status'}"
        elif markers:
            present = [m for m in markers if m in new_body]
            denied = new_status in (401, 403, 404, 410)
            if len(present) == len(markers) and not denied:
                status = RETEST_STILL_REPRODUCIBLE
                note = f"all {len(markers)} reproduction marker(s) still present"
            elif _stable_500() and semantic_ok:
                status = RETEST_STILL_REPRODUCIBLE
                note = "deterministic HTTP 500 still exposes the original error signature"
            elif _stable_500():
                status = RETEST_CANNOT_CONFIRM
                note = "HTTP 500 is stable but reproduction marker(s) are missing; cannot confirm"
            elif not present and (denied or new_status != orig_status or (isinstance(new_status, int) and new_status < 400)):
                status = RETEST_FIXED
                note = "reproduction marker(s) no longer present"
            else:
                status = RETEST_CANNOT_CONFIRM
                note = f"reproduction ambiguous ({len(present)}/{len(markers)} marker(s) present, HTTP {new_status})"
        else:
            if semantic_ok:
                status = RETEST_STILL_REPRODUCIBLE
                note = "same semantic vulnerability signal still present in replay"
            elif new_status == orig_status and new_body == orig_body:
                status = RETEST_STILL_REPRODUCIBLE
                note = "response body is identical to bound evidence"
            elif new_status in (401, 403, 404, 410) or (orig_status and new_status != orig_status):
                status = RETEST_FIXED
                note = f"response changed (HTTP {orig_status} -> {new_status})"
            else:
                status = RETEST_CANNOT_CONFIRM
                note = "response changed or lacks a verifiable vulnerability predicate"
        rec = self.store.set_retest(finding_id, status, note=note, evidence=evidence)
        return {
            "finding_id": finding_id,
            "status": status,
            "display": RETEST_DISPLAY[status],
            "note": note,
            "record": rec,
        }

    def retest_all(self, *, verified_only: bool = True) -> Dict[str, Any]:
        results: List[Dict[str, Any]] = []
        findings = self.store.list_findings(verified=True if verified_only else None)
        for finding in findings:
            try:
                results.append(self.retest_finding(str(finding.get("id"))))
            except Exception as exc:
                results.append(
                    {
                        "finding_id": finding.get("id"),
                        "status": RETEST_CANNOT_CONFIRM,
                        "display": RETEST_DISPLAY[RETEST_CANNOT_CONFIRM],
                        "note": f"retester error: {exc}",
                    }
                )
        counts: Dict[str, int] = {}
        for r in results:
            counts[r["display"]] = counts.get(r["display"], 0) + 1
        return {"retested": len(results), "results": results, "by_status": counts}
