"""Single-intent Zipia worker.

A Worker claims exactly one intent from the frontier, executes it through the
configured Zipia executor, writes facts / assets / findings and per-step
activity back into the shared graphs and stores, then stops.  Multiple Worker
instances run concurrently and can search each other's traces.
"""
from __future__ import annotations

import copy
import threading
import time
from typing import Any, Callable, Dict, List, Optional

from . import passive
from .findings import FLAG_RE, FindingsStore, canonical_category, finding_path_key
from .graph import AssetGraph, ExplorationGraph, TraceStore, utcnow
from .sleep import clamp_sleep_seconds, run_sleep


class Worker:
    def __init__(
        self,
        worker_id: str,
        graph: ExplorationGraph,
        asset_graph: Optional[AssetGraph],
        findings_store: FindingsStore,
        trace_store: Optional[TraceStore],
        executor: Callable[[Dict[str, Any], "Worker"], Dict[str, Any]],
        *,
        task_id: Optional[str] = None,
        verbose: bool = False,
        cancel_event: Optional[threading.Event] = None,
        vault: Optional[Any] = None,
    ) -> None:
        self.worker_id = str(worker_id)
        self.graph = graph
        self.asset_graph = asset_graph
        self.findings_store = findings_store
        self.trace_store = trace_store
        self.executor = executor
        self.task_id = task_id or graph.task_id
        self.verbose = verbose
        self.cancel_event = cancel_event
        self.vault = vault
        self.current_intent: Optional[Dict[str, Any]] = None
        self._step = 0
        self._ran = False
        self.sleeping = False
        self.sleep_reason = ""
        self.sleep_started_at = ""
        self.sleep_until = ""
        self._last_sleep: Dict[str, Any] = {}
        # Passive response-analysis discoveries accumulated for this intent.
        self._passive_observed = 0
        self._passive_counts: Dict[str, int] = {}
        self._passive_new: Dict[str, List[Dict[str, Any]]] = {
            "endpoints": [],
            "parameters": [],
            "jwt_cookies": [],
            "secrets": [],
            "ssrf_probes": [],
        }
        self._passive_headers: set = set()
        self._passive_cookies: List[Dict[str, Any]] = []
        self._passive_asset_ids: List[str] = []

    # ------------------------------------------------------------------
    # Passive response analysis (runs on every observed response)
    # ------------------------------------------------------------------
    def observe_response(
        self,
        request: Optional[Dict[str, Any]],
        response: Optional[Dict[str, Any]],
        *,
        elapsed_ms: Optional[float] = None,
        baseline_ms: Optional[float] = None,
        baseline_body: str = "",
        oob_confirmed: bool = False,
        evidence_ref: str = "",
        source: str = "passive",
    ) -> Dict[str, Any]:
        """Extract discovery data from one response and persist to asset graph."""
        if not isinstance(response, dict):
            return {}
        try:
            analysis = passive.analyze_response(
                request if isinstance(request, dict) else {},
                response,
                elapsed_ms=elapsed_ms,
                baseline_ms=baseline_ms,
                baseline_body=baseline_body,
                oob_confirmed=oob_confirmed,
                evidence_ref=evidence_ref,
                vault=self.vault,
            )
        except Exception:
            return {}
        self._passive_observed += 1
        for k, v in (analysis.get("stats") or {}).items():
            try:
                self._passive_counts[k] = int(self._passive_counts.get(k) or 0) + int(v or 0)
            except Exception:
                pass
        for h in analysis.get("custom_headers") or []:
            if isinstance(h, dict) and h.get("name"):
                self._passive_headers.add(str(h["name"]).lower())
        for c in analysis.get("cookies") or []:
            if isinstance(c, dict) and c.get("name"):
                self._passive_cookies.append(
                    {
                        "name": str(c.get("name")),
                        "looks_like": str(c.get("looks_like") or "unknown"),
                        "flags": dict(c.get("flags") or {}),
                    }
                )
        recorded: Dict[str, Any] = {}
        if self.asset_graph is not None:
            try:
                recorded = self.asset_graph.record_response_discoveries(
                    analysis,
                    request=request if isinstance(request, dict) else {},
                    response=response,
                    task_id=self.task_id,
                    worker_id=self.worker_id,
                    source=str(source or "passive"),
                )
            except Exception as exc:
                self.activity(
                    str(self.current_intent.get("id") if self.current_intent else ""),
                    "passive_discovery_error",
                    status="warning",
                    summary=f"{type(exc).__name__}: {exc}"[:300],
                )
                recorded = {}
        if isinstance(recorded, dict):
            for e in recorded.get("new_endpoints") or []:
                self._passive_new["endpoints"].append(e)
                if e.get("asset_id"):
                    self._passive_asset_ids.append(str(e["asset_id"]))
            for p in recorded.get("new_parameters") or []:
                self._passive_new["parameters"].append(p)
            for j in recorded.get("new_jwt_cookies") or []:
                self._passive_new["jwt_cookies"].append(j)
            for s in recorded.get("new_secrets") or []:
                self._passive_new["secrets"].append(s)
            for sp in recorded.get("new_ssrf_probes") or []:
                self._passive_new["ssrf_probes"].append(sp)
        return recorded

    def _write_passive_discoveries(self, intent_id: str) -> List[str]:
        """Write one discovery fact per intent and queue planner follow-ups."""
        if not self._passive_observed:
            return []
        new_eps = self._passive_new.get("endpoints") or []
        new_params = self._passive_new.get("parameters") or []
        jwt_cookies = self._passive_new.get("jwt_cookies") or []
        new_secrets = self._passive_new.get("secrets") or []
        ssrf_probes = self._passive_new.get("ssrf_probes") or []
        summary = (
            f"Passive response analysis ({self._passive_observed} response(s)): "
            f"{len(new_eps)} new endpoint(s), {len(new_params)} new parameter(s), "
            f"{len(jwt_cookies)} JWT role cookie(s), {len(new_secrets)} secret(s), "
            f"{len(ssrf_probes)} SSRF probe signal(s)"
        )
        fact_id = ""
        data: Dict[str, Any] = {
            "surface_map": False,
            "passive_discovery": True,
            "responses_analyzed": self._passive_observed,
            "counts": dict(self._passive_counts),
            "custom_headers": sorted(self._passive_headers)[:40],
            "cookies": self._passive_cookies[:30],
            "new_endpoints": new_eps[:30],
            "new_parameters": new_params[:40],
            "jwt_role_cookies": jwt_cookies[:20],
            # Secret facts carry only redacted metadata (hash/last-4).
            "secrets": [
                {
                    "id": s.get("id"),
                    "secret_type": s.get("secret_type"),
                    "value_hash": s.get("value_hash"),
                    "endpoint": s.get("endpoint"),
                }
                for s in new_secrets[:20]
            ],
            "ssrf_probes": ssrf_probes[:20],
            "queue_policy": "new endpoint->map, new parameter->fuzz, jwt role cookie->authz, secrets flag-only",
        }
        try:
            fact_id = self.graph.add_fact(
                intent_id,
                summary,
                data=data,
                source_name="passive_response_analysis",
                verified=True,
                asset_ids=self._passive_asset_ids[:20],
            )
            self._anchor_node(fact_id, self._passive_asset_ids[:20], kind="evidence")
            self.activity(
                intent_id,
                "passive_discovery",
                status="observed",
                summary=summary,
                extra={"fact_id": fact_id, "counts": dict(self._passive_counts)},
            )
        except Exception:
            fact_id = ""
        parent_ids = [fact_id] if fact_id else []
        for e in new_eps[:10]:
            try:
                self.graph.enqueue_discovery(
                    "endpoint",
                    str(e.get("url") or ""),
                    method=str(e.get("method") or "GET"),
                    parent_ids=parent_ids,
                    source="passive",
                    meta={
                        "asset_id": e.get("asset_id"),
                        "source": e.get("source"),
                        "custom_headers": sorted(self._passive_headers)[:12],
                        "cookies": [
                            {"name": c.get("name"), "looks_like": c.get("looks_like"), "flags": c.get("flags")}
                            for c in (self._passive_cookies or [])[:8]
                            if isinstance(c, dict) and c.get("name")
                        ],
                        "passive_analysis": True,
                    },
                )
            except Exception:
                pass
        for p in new_params[:10]:
            try:
                self.graph.enqueue_discovery(
                    "parameter",
                    str(p.get("url") or ""),
                    method=str(p.get("method") or "GET"),
                    param=str(p.get("name") or ""),
                    location=str(p.get("location") or "query"),
                    parent_ids=parent_ids,
                    source="passive",
                    meta={"source": p.get("source")},
                )
            except Exception:
                pass
        for j in jwt_cookies[:6]:
            try:
                self.graph.enqueue_discovery(
                    "jwt_authz",
                    str(j.get("endpoint_url") or ""),
                    method=str(j.get("method") or "GET"),
                    parent_ids=parent_ids,
                    source="passive",
                    meta={
                        "cookie": j.get("cookie"),
                        "role_claims": list(j.get("role_claims") or []),
                        "claim_names": list(j.get("claim_names") or []),
                    },
                )
            except Exception:
                pass
        # Secrets are flag-only: never auto-queued/auto-used.
        self._passive_observed = 0
        self._passive_counts = {}
        self._passive_new = {"endpoints": [], "parameters": [], "jwt_cookies": [], "secrets": [], "ssrf_probes": []}
        self._passive_headers = set()
        self._passive_cookies = []
        self._passive_asset_ids = []
        return [fact_id] if fact_id else []

    # ------------------------------------------------------------------
    # Interruptible sleep (agent `sleep` tool)
    # ------------------------------------------------------------------
    def sleep(self, intent_id: Any, seconds: Any = 1, cancel: Any = None, reason: str = "tool") -> str:
        """Sleep for ``seconds`` (1-3600) unless the worker/task is stopped.

        Records a ``sleep`` activity step and an observable per-worker sleep
        state while waiting, then clears it. Returns the tool result text:
        ``slept Ns`` or ``sleep interrupted``.
        """
        wait_seconds = clamp_sleep_seconds(seconds)
        signal = cancel if cancel is not None else self.cancel_event
        self.sleeping = True
        self.sleep_reason = str(reason or "tool")[:120]
        self.sleep_started_at = utcnow()
        self.sleep_until = time.strftime(
            "%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + wait_seconds)
        )
        try:
            text = run_sleep(wait_seconds, signal)
        finally:
            self.sleeping = False
            self.sleep_reason = ""
            self.sleep_started_at = ""
            self.sleep_until = ""
        interrupted = text == "sleep interrupted"
        self._last_sleep = {
            "seconds": wait_seconds,
            "text": text,
            "interrupted": interrupted,
            "reason": str(reason or "tool")[:120],
        }
        try:
            self.activity(
                str(intent_id) if intent_id is not None else "",
                "sleep",
                status="interrupted" if interrupted else "ok",
                summary=text,
                extra={"seconds": wait_seconds, "interrupted": interrupted, "reason": str(reason or "tool")[:120]},
            )
        except Exception:
            pass
        return text

    # ------------------------------------------------------------------
    # Trace helpers
    # ------------------------------------------------------------------
    def activity(
        self,
        intent_id: str,
        action: str,
        *,
        step: Any = None,
        target: str = "",
        payload: str = "",
        status: Any = None,
        summary: str = "",
        extra: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        self._step += 1
        step_val = step if step is not None else self._step
        if not self.trace_store:
            return None
        return self.trace_store.record(
            self.worker_id,
            intent_id,
            step_val,
            action,
            target=target,
            payload=payload,
            status=status,
            summary=summary,
            extra=extra,
        )

    def search_traces(self, query: str = "", limit: int = 20, *, intent_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Search all workers' traces (including other concurrent workers)."""
        if not self.trace_store:
            return []
        return self.trace_store.search(query, intent_id=intent_id, limit=limit)

    # ------------------------------------------------------------------
    # Write-back helpers
    # ------------------------------------------------------------------
    def _register_asset(self, item: Dict[str, Any]) -> List[str]:
        if not self.asset_graph or not isinstance(item, dict):
            return []
        ids: List[str] = []
        try:
            if item.get("url"):
                anc = self.asset_graph.ensure_url_ancestry(
                    str(item["url"]),
                    method=str(item.get("method") or "GET"),
                    params=item.get("params") if isinstance(item.get("params"), list) else None,
                    source=str(item.get("source") or "worker"),
                    status=item.get("status"),
                    risk_tags=item.get("risk_tags"),
                    risk_score=item.get("risk_score"),
                )
                ids.extend(anc.get("ids") or [anc["endpoint"]])
                if item.get("tested", True):
                    for aid in anc.get("ids") or [anc["endpoint"]]:
                        self.asset_graph.anchor(
                            str(item.get("anchor_node") or ""),
                            aid,
                            self.task_id,
                            kind=str(item.get("anchor_kind") or "tested"),
                            meta={"worker_id": self.worker_id, "source": "worker"},
                        ) if item.get("anchor_node") else None
                return ids
            if item.get("kind") and item.get("label"):
                parent = item.get("parent")
                parent_id = ""
                if isinstance(parent, str) and parent in self.asset_graph.nodes:
                    parent_id = parent
                elif isinstance(parent, dict) and parent.get("url"):
                    anc = self.asset_graph.ensure_url_ancestry(str(parent["url"]), method=str(parent.get("method") or "GET"))
                    parent_id = anc["endpoint"]
                aid = self.asset_graph.add_node(
                    str(item["kind"]),
                    str(item["label"]),
                    parent_id=parent_id or None,
                    **{k: v for k, v in item.items() if k not in ("kind", "label", "parent")},
                )
                ids.append(aid)
        except Exception:
            pass
        return ids

    def _resolve_asset_ids(self, raw: Any, fallback_urls: Optional[List[str]] = None) -> List[str]:
        ids: List[str] = []
        if isinstance(raw, str):
            raw = [raw]
        if isinstance(raw, list):
            for aid in raw:
                if isinstance(aid, str) and self.asset_graph and aid in self.asset_graph.nodes:
                    if aid not in ids:
                        ids.append(aid)
        for url in fallback_urls or []:
            if not url or not self.asset_graph:
                continue
            try:
                anc = self.asset_graph.ensure_url_ancestry(str(url), method="GET")
                for aid in anc.get("ids") or []:
                    if aid not in ids:
                        ids.append(aid)
            except Exception:
                pass
        return ids

    def _anchor_node(self, node_id: str, asset_ids: List[str], kind: str = "evidence") -> None:
        if not self.asset_graph or not node_id:
            return
        for aid in asset_ids:
            try:
                self.asset_graph.anchor(node_id, aid, self.task_id, kind=kind, meta={"worker_id": self.worker_id})
            except Exception:
                pass

    def _write_finding(self, intent_id: str, item: Dict[str, Any], fallback_asset_ids: List[str]) -> Dict[str, Any]:
        traffic = item.get("evidence") if isinstance(item.get("evidence"), list) else []
        evidence_entries: List[Dict[str, Any]] = []
        if isinstance(item.get("traffic"), list):
            traffic = list(traffic) + list(item.get("traffic") or [])
        if item.get("request") or item.get("response"):
            traffic = list(traffic) + [{"request": item.get("request") or {}, "response": item.get("response") or {}, "purpose": item.get("purpose") or "proof"}]
        for ev in traffic:
            if not isinstance(ev, dict):
                continue
            req = ev.get("request") if isinstance(ev.get("request"), dict) else {}
            resp = ev.get("response") if isinstance(ev.get("response"), dict) else {}
            if not req and not resp:
                continue
            evidence_entries.append(
                {
                    "request": req,
                    "response": resp,
                    "purpose": ev.get("purpose") or "proof",
                    "verified": bool(ev.get("verified", item.get("verified", False))),
                    "note": ev.get("note") or "",
                    "reproduce": ev.get("reproduce"),
                }
            )
        asset_ids = self._resolve_asset_ids(
            item.get("asset_ids"),
            fallback_urls=[str(item.get("url") or "")] if item.get("url") else None,
        )
        for aid in fallback_asset_ids:
            if aid not in asset_ids:
                asset_ids.append(aid)
        reproduce = item.get("reproduce") if isinstance(item.get("reproduce"), dict) else {}
        if not reproduce:
            markers = []
            for key in ("reproduce_markers", "verify_contains"):
                val = item.get(key)
                if isinstance(val, list):
                    markers.extend(str(x) for x in val if x)
            for ev in evidence_entries:
                body = str((ev.get("response") or {}).get("body") or (ev.get("response") or {}).get("body_snippet") or "")
                m = FLAG_RE.search(body)
                if m:
                    markers.append(m.group(0))
                if ev.get("reproduce") and isinstance(ev.get("reproduce"), dict):
                    reproduce.update(copy.deepcopy(ev["reproduce"]))
            if markers:
                reproduce["contains"] = list(dict.fromkeys(markers))[:8]
        data = copy.deepcopy(item.get("data") or {})
        data.update(
            {
                "verified": bool(item.get("verified", False)),
                "poe": bool(item.get("poe", False)),
                "payload": item.get("payload") or "",
                "reproduce": reproduce,
                "worker_id": self.worker_id,
            }
        )
        if item.get("flag"):
            data["flag"] = item.get("flag")
        canonical_cat = canonical_category(item.get("category"), item.get("title"))
        path_key = finding_path_key(evidence_entries, data)
        data["canonical_category"] = canonical_cat
        data["path_key"] = path_key
        dedupe_into = None
        if path_key:
            try:
                dedupe_into = self.graph.find_related_finding(
                    intent_id, category=canonical_cat, path_key=path_key
                )
            except Exception:
                dedupe_into = None
        existing_ids = set(self.findings_store.findings.keys())
        finding_store_id = self.findings_store.add_finding(
            title=str(item.get("title") or "Untitled finding"),
            severity=str(item.get("severity") or "info"),
            category=str(item.get("category") or "generic"),
            summary=str(item.get("summary") or item.get("evidence") or ""),
            payload=str(item.get("payload") or ""),
            evidence=str(item.get("evidence_text") or (item.get("evidence") if isinstance(item.get("evidence"), str) else "") or item.get("summary") or ""),
            recommendation=str(item.get("recommendation") or ""),
            confidence=float(item.get("confidence") or 0.8),
            owasp_refs=item.get("owasp_refs") if isinstance(item.get("owasp_refs"), list) else None,
            asset_ids=asset_ids,
            intent_id=intent_id,
            verified=bool(item.get("verified", False)),
            poe=bool(item.get("poe", False)),
            reproduce=reproduce,
            data=data,
            evidence_entries=evidence_entries,
            dedupe_into=dedupe_into,
        )
        if self.findings_store.is_lead(finding_store_id):
            lead = self.findings_store.leads.get(finding_store_id) or {}
            lead_fact_id = ""
            try:
                lead_fact_id = self.graph.add_fact(
                    intent_id,
                    f"Unconfirmed lead: {lead.get('title')} ({lead.get('reason')})",
                    data={
                        "lead": True,
                        "lead_id": finding_store_id,
                        "reason": lead.get("reason") or "missing_request_response_proof",
                        "category": lead.get("category"),
                        "canonical_category": lead.get("canonical_category"),
                        "path_key": lead.get("path_key"),
                        "evidence_gate": "rejected: request+response proof required",
                        "worker_id": self.worker_id,
                    },
                    source_name="model_claim",
                    verified=False,
                    asset_ids=asset_ids,
                )
                self._anchor_node(lead_fact_id, asset_ids, kind="evidence")
            except Exception:
                lead_fact_id = ""
            self.activity(
                intent_id,
                "lead",
                target=str(item.get("url") or item.get("target") or ""),
                payload=str(item.get("payload") or "")[:200],
                status="lead",
                summary=f"{finding_store_id}: {lead.get('title')} routed to leads ({lead.get('reason')})",
            )
            return {
                "finding_id": "",
                "lead_id": finding_store_id,
                "node_id": lead_fact_id,
                "verified": False,
                "poe": False,
                "evidence_ids": [],
                "title": lead.get("title") or item.get("title"),
                "duplicate": False,
            }
        stored = self.findings_store.get(finding_store_id) or {}
        verified = bool(stored.get("verified"))
        poe = bool(stored.get("poe"))
        evidence_ids = list(stored.get("evidence_ids") or [])
        poc = stored.get("poc") or {}
        existing_node_id = ""
        for nid, n in self.graph.nodes.items():
            if n.get("kind") == "finding" and str((n.get("data") or {}).get("finding_id") or "") == str(finding_store_id):
                existing_node_id = nid
                break
        node_id = self.graph.add_finding(
            intent_id,
            str(stored.get("title") or item.get("title") or "Untitled finding"),
            data={
                **data,
                "finding_id": finding_store_id,
                "severity": stored.get("severity") or item.get("severity") or "info",
                "category": stored.get("category") or item.get("category") or "generic",
                "canonical_category": canonical_cat,
                "path_key": path_key,
                "summary": str(stored.get("summary") or item.get("summary") or "")[:800],
                "evidence": str(stored.get("evidence") or item.get("evidence_text") or item.get("summary") or "")[:1200],
                "payload": str(stored.get("payload") or item.get("payload") or "")[:500],
                "evidence_ids": evidence_ids,
                "asset_ids": asset_ids,
                "poc": copy.deepcopy(poc),
                "has_poc": bool(poc.get("ready")),
            },
            verified=verified,
            poe=poe,
            evidence_ids=evidence_ids,
            asset_ids=asset_ids,
            finding_id=finding_store_id,
        )
        self.findings_store.set_exploration_node(finding_store_id, node_id)
        self._anchor_node(node_id, asset_ids, kind="evidence")
        if existing_node_id or finding_store_id in existing_ids:
            # Same root cause/endpoint already reported: evidence was merged into
            # the existing finding, so no duplicate graph finding node was created.
            self.activity(
                intent_id,
                "finding_duplicate",
                target=str(item.get("url") or item.get("target") or ""),
                payload=str(item.get("payload") or "")[:200],
                status="merged",
                summary=f"merged duplicate into {finding_store_id}: {stored.get('title')}",
            )
            return {
                "finding_id": finding_store_id,
                "node_id": existing_node_id or node_id,
                "verified": verified,
                "poe": poe,
                "evidence_ids": evidence_ids,
                "poc_ready": bool(poc.get("ready")),
                "title": stored.get("title"),
                "duplicate": True,
            }
        self.activity(
            intent_id,
            "finding",
            target=str(item.get("url") or item.get("target") or ""),
            payload=str(item.get("payload") or "")[:200],
            status="verified" if verified else "candidate",
            summary=(
                f"{finding_store_id}: {stored.get('title')} [{stored.get('severity', 'info')}] "
                f"verified={verified} evidence={len(evidence_ids)} poc={'yes' if poc.get('ready') else 'no'}"
            ),
        )
        return {
            "finding_id": finding_store_id,
            "node_id": node_id,
            "verified": verified,
            "poe": poe,
            "evidence_ids": evidence_ids,
            "poc_ready": bool(poc.get("ready")),
            "title": stored.get("title") or item.get("title"),
        }

    # ------------------------------------------------------------------
    # Execute one claimed intent
    # ------------------------------------------------------------------
    def run_one_intent(self) -> Optional[Dict[str, Any]]:
        if self._ran:
            return None
        self._ran = True
        intent = self.graph.claim_intent(self.worker_id)
        if not intent:
            return None
        self.current_intent = intent
        intent_id = intent["id"]
        data = intent.get("data") or {}
        claim_token = str(data.get("claim_token") or "")
        summary = str(intent.get("label") or data.get("summary") or "")
        target = str(data.get("target") or data.get("url") or "")
        self.activity(
            intent_id,
            "claim",
            target=target,
            summary=f"claimed intent by {self.worker_id}: {summary[:200]}",
            extra={"claim_token": claim_token[:12], "attempt": int(data.get("attempts") or 1)},
        )
        # Renew the claim lease while this worker is busy. Heartbeats do not
        # bump the graph revision, so they never cause planner churn.
        stop_hb = threading.Event()
        hb_interval = max(0.05, float(getattr(self.graph, "heartbeat_interval_sec", 15.0) or 15.0))

        def _heartbeat_loop() -> None:
            while not stop_hb.wait(hb_interval):
                if not self.graph.heartbeat_intent(intent_id, self.worker_id, claim_token):
                    break

        def _stop_heartbeat() -> None:
            stop_hb.set()
            if hb_thread is not None:
                hb_thread.join(timeout=0.2)

        hb_thread: Optional[threading.Thread] = None
        if claim_token:
            hb_thread = threading.Thread(
                target=_heartbeat_loop,
                name=f"zipia-heartbeat-{self.worker_id}-{intent_id}",
                daemon=True,
            )
            hb_thread.start()
        # Anchor execution target before running so failed intents still show tested/targeted coverage.
        pre_asset_ids: List[str] = []
        if target.startswith(("http://", "https://")) and self.asset_graph:
            try:
                anc = self.asset_graph.ensure_url_ancestry(target, method=str(data.get("method") or "GET"))
                pre_asset_ids = list(anc.get("ids") or [anc["endpoint"]])
                pre_meta: Dict[str, Any] = {"worker_id": self.worker_id, "phase": "execution"}
                spec = data.get("target_spec") if isinstance(data.get("target_spec"), dict) else {}
                param_name = data.get("param") or spec.get("param")
                if param_name and str(data.get("direction") or "") != "map":
                    pre_meta["param"] = str(param_name)
                    pre_meta["param_location"] = data.get("location") or spec.get("location") or "query"
                for aid in pre_asset_ids:
                    # Execution target is anchored as targeted until an active
                    # request actually succeeds; mapping alone is not tested coverage.
                    self.asset_graph.anchor(intent_id, aid, self.task_id, kind="targeted", meta=pre_meta)
            except Exception:
                pre_asset_ids = []

        result: Dict[str, Any] = {}
        try:
            result = self.executor(intent, self) or {}
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"
            self.activity(intent_id, "error", target=target, status="error", summary=err[:500])
            _stop_heartbeat()
            self.graph.complete_intent(
                intent_id,
                status="failed",
                summary=f"worker error: {err}",
                result={"error": err},
                source="worker",
                claim_token=claim_token or None,
            )
            return {"intent_id": intent_id, "status": "failed", "error": err, "worker_id": self.worker_id}

        if not isinstance(result, dict):
            result = {"summary": str(result)}
        # Fenced write-back: if this worker's lease expired and another worker
        # reclaimed the intent, do not write facts/findings into the graph.
        if claim_token and not self.graph.claim_valid(intent_id, claim_token, self.worker_id):
            _stop_heartbeat()
            self.activity(intent_id, "claim_lost", target=target, status="error", summary="intent lease expired; write-back skipped")
            return {
                "intent_id": intent_id,
                "status": "cancelled",
                "error": "claim_lost",
                "worker_id": self.worker_id,
            }
        # Resolve the terminal intent status before any coverage/write-back logic
        # reads it.  Previously this was assigned near the end of the method,
        # which raised UnboundLocalError for every non-map intent after the
        # executor had already performed its requests.
        status = str(result.get("status") or "completed")
        if status not in ("completed", "failed", "cancelled"):
            status = "completed"
        direction_for_anchor = str(data.get("direction") or "fuzz").lower()
        active_responses = int(result.get("responses") or 0) > 0 or int(result.get("payloads_tested") or 0) > 0

        # Write back assets first so facts/findings can anchor to them.
        asset_id_map: Dict[str, List[str]] = {}
        for item in result.get("assets") or []:
            if isinstance(item, dict):
                anc = self._register_asset(item)
                if direction_for_anchor == "map" or item.get("tested") is False:
                    anchor_kind = "mapped"
                elif active_responses:
                    anchor_kind = "tested"
                else:
                    anchor_kind = "targeted"
                for aid in anc:
                    try:
                        self._anchor_node(intent_id, [aid], kind=anchor_kind)
                    except Exception:
                        pass
                asset_id_map[str(item.get("url") or item.get("label") or "")] = anc

        # Write back facts.
        fact_ids: List[str] = []
        for fact in result.get("facts") or []:
            if not isinstance(fact, dict):
                continue
            fsummary = str(fact.get("summary") or fact.get("text") or "").strip()
            if not fsummary:
                continue
            f_assets = self._resolve_asset_ids(fact.get("asset_ids"))
            for url in fact.get("urls") or []:
                f_assets += [a for a in self._resolve_asset_ids([], fallback_urls=[str(url)]) if a not in f_assets]
            for aid in f_assets:
                if aid not in pre_asset_ids:
                    pre_asset_ids.append(aid)
            fdata = copy.deepcopy(fact.get("data") if isinstance(fact.get("data"), dict) else {})
            if fact.get("url"):
                fdata.setdefault("url", fact.get("url"))
            node_id = self.graph.add_fact(
                intent_id,
                fsummary,
                data=fdata,
                source_name=str(fact.get("source") or "worker"),
                verified=bool(fact.get("verified", True)),
                asset_ids=f_assets,
            )
            fact_ids.append(node_id)
            fact_data = fact.get("data") if isinstance(fact.get("data"), dict) else {}
            if fact_data.get("surface_map"):
                fact_anchor_kind = "mapped"
            elif fact.get("verified", True):
                fact_anchor_kind = "evidence"
            else:
                fact_anchor_kind = "evidence"
            try:
                self._anchor_node(node_id, f_assets, kind=fact_anchor_kind)
            except Exception:
                pass
            self.activity(
                intent_id,
                "fact",
                target=str(fact.get("url") or ""),
                summary=fsummary[:300],
                extra={"fact_id": node_id, "assets": f_assets[:6]},
            )

        # Write back findings (evidence-bound workflow).
        finding_ids: List[Dict[str, Any]] = []
        for item in result.get("findings") or []:
            if not isinstance(item, dict):
                continue
            try:
                finding_ids.append(self._write_finding(intent_id, item, pre_asset_ids))
            except Exception as exc:
                self.activity(intent_id, "finding_error", status="error", summary=str(exc)[:400])
        # Disjoint evidence gate: retrospective outcome/coverage ledgers may
        # only mark confirmed/verified AFTER the authoritative findings store
        # has accepted the finding (leads never count as confirmed).
        hook = getattr(self.executor, "on_findings_stored", None)
        if callable(hook):
            try:
                hook(intent, result, finding_ids, self)
            except Exception as exc:
                self.activity(intent_id, "ledger_hook_error", status="warning", summary=str(exc)[:300])

        # Append executor-provided activities (worker helpers may already have logged some).
        for act in result.get("activities") or []:
            if not isinstance(act, dict):
                continue
            self.activity(
                intent_id,
                str(act.get("action") or "step"),
                step=act.get("step"),
                target=str(act.get("target") or ""),
                payload=str(act.get("payload") or "")[:400],
                status=act.get("status"),
                summary=str(act.get("summary") or "")[:600],
                extra=act.get("extra") if isinstance(act.get("extra"), dict) else None,
            )

        # Mark the intent target assets as tested coverage, including explicit parameters tested.
        params_tested = []
        if isinstance(result.get("params_tested"), list):
            for p in result.get("params_tested"):
                if isinstance(p, dict) and p.get("name"):
                    params_tested.append({"name": str(p.get("name")), "location": str(p.get("location") or "query")})
                elif isinstance(p, str) and p:
                    params_tested.append({"name": p, "location": "query"})
        if pre_asset_ids and self.asset_graph:
            direction_name = direction_for_anchor
            if direction_name == "map":
                anchor_kind = "mapped"
            elif status == "completed" and active_responses:
                anchor_kind = "tested"
            else:
                anchor_kind = "targeted"
            for aid in pre_asset_ids:
                meta: Dict[str, Any] = {"worker_id": self.worker_id, "phase": "completion"}
                spec = data.get("target_spec") if isinstance(data.get("target_spec"), dict) else {}
                param_name = data.get("param") or spec.get("param")
                if param_name and direction_name != "map":
                    meta["param"] = str(param_name)
                    meta["param_location"] = data.get("location") or spec.get("location") or "query"
                if params_tested:
                    meta["params_tested"] = params_tested
                for key in ("headers_tested", "cookies_tested", "auth_identities"):
                    if isinstance(result.get(key), list) and result.get(key):
                        meta[key] = copy.deepcopy(result.get(key))
                try:
                    self.asset_graph.anchor(intent_id, aid, self.task_id, kind=anchor_kind, meta=meta)
                except Exception:
                    pass
        # Passive response analysis runs on every observed response; write its
        # fact and queue planner follow-ups before the intent completes.
        try:
            passive_fact_ids = self._write_passive_discoveries(intent_id)
        except Exception:
            passive_fact_ids = []
        for pf in passive_fact_ids:
            if pf and pf not in fact_ids:
                fact_ids.append(pf)
        accepted = [x for x in finding_ids if isinstance(x, dict) and x.get("finding_id")]
        lead_claims = [x for x in finding_ids if isinstance(x, dict) and x.get("lead_id")]
        final_summary = str(result.get("summary") or f"executed {len(fact_ids)} fact(s), {len(accepted)} finding(s)")[:1000]
        result_stats = {
            "facts": len(fact_ids),
            "fact_ids": fact_ids,
            "findings": len(accepted),
            "leads": len(lead_claims),
            "findings_detail": finding_ids,
            "assets": len(pre_asset_ids),
            "payloads_tested": int(result.get("payloads_tested") or 0),
            "responses": int(result.get("responses") or 0),
            "signals": int(result.get("signals") or 0),
            "anomalous_responses": int(result.get("anomalous_responses") or 0),
            "baseline_like_responses": int(result.get("baseline_like_responses") or 0),
            "hits_sent_to_brain": int(result.get("hits_sent_to_brain") or 0),
            "ffuf_seconds": result.get("ffuf_seconds") or 0.0,
            "workflow_seconds": result.get("workflow_seconds") or 0.0,
            "brain_seconds": result.get("brain_seconds") or 0.0,
            "duration_seconds": result.get("duration_seconds") or 0.0,
            "workflow_steps": result.get("workflow_steps") or [],
            "workflow_final": result.get("workflow_final") or {},
            "ledger_telemetry": result.get("ledger_telemetry") or {},
            "cost_telemetry": {
                "duration_seconds": float(result.get("duration_seconds") or 0.0),
                "brain_seconds": float(result.get("brain_seconds") or 0.0),
                "workflow_seconds": float(result.get("workflow_seconds") or 0.0),
                "payloads_tested": int(result.get("payloads_tested") or 0),
                "responses": int(result.get("responses") or 0),
                "signals": int(result.get("signals") or 0),
            },
        }
        _stop_heartbeat()
        settled = self.graph.complete_intent(
            intent_id,
            status=status,
            summary=final_summary,
            result=result_stats,
            source="worker",
            claim_token=claim_token or None,
        )
        self.activity(
            intent_id,
            "complete" if settled else "claim_lost",
            status=status if settled else "error",
            summary=final_summary[:300] if settled else "intent lease expired before settlement",
            extra={"facts": len(fact_ids), "findings": len(accepted), "leads": len(lead_claims)},
        )
        return {
            "intent_id": intent_id,
            "worker_id": self.worker_id,
            "status": status,
            "summary": final_summary,
            "facts": fact_ids,
            "findings": [x for x in finding_ids if isinstance(x, dict) and x.get("finding_id")],
            "leads": [x for x in finding_ids if isinstance(x, dict) and x.get("lead_id")],
            "assets": pre_asset_ids,
        }
