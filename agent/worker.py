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

from .findings import FLAG_RE, FindingsStore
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
        self.current_intent: Optional[Dict[str, Any]] = None
        self._step = 0
        self._ran = False
        self.sleeping = False
        self.sleep_reason = ""
        self.sleep_started_at = ""
        self.sleep_until = ""
        self._last_sleep: Dict[str, Any] = {}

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
        )
        verified = bool(self.findings_store.get(finding_store_id).get("verified"))
        poe = bool(self.findings_store.get(finding_store_id).get("poe"))
        evidence_ids = list((self.findings_store.get(finding_store_id) or {}).get("evidence_ids") or [])
        if finding_store_id in existing_ids:
            # Same root cause/endpoint already reported: evidence was merged into
            # the existing finding, so do not create a duplicate graph finding node.
            existing = self.findings_store.get(finding_store_id) or {}
            self.activity(
                intent_id,
                "finding_duplicate",
                target=str(item.get("url") or item.get("target") or ""),
                payload=str(item.get("payload") or "")[:200],
                status="merged",
                summary=f"merged duplicate into {finding_store_id}: {existing.get('title')}",
            )
            return {
                "finding_id": finding_store_id,
                "node_id": existing.get("exploration_node_id") or "",
                "verified": verified,
                "poe": poe,
                "evidence_ids": evidence_ids,
                "title": existing.get("title"),
                "duplicate": True,
            }
        node_id = self.graph.add_finding(
            intent_id,
            str(item.get("title") or "Untitled finding"),
            data={
                **data,
                "finding_id": finding_store_id,
                "severity": item.get("severity") or "info",
                "category": item.get("category") or "generic",
                "summary": str(item.get("summary") or "")[:800],
                "evidence": str(item.get("evidence_text") or item.get("summary") or "")[:1200],
                "payload": str(item.get("payload") or "")[:500],
                "evidence_ids": evidence_ids,
                "asset_ids": asset_ids,
            },
            verified=verified,
            poe=poe,
            evidence_ids=evidence_ids,
            asset_ids=asset_ids,
            finding_id=finding_store_id,
        )
        self.findings_store.set_exploration_node(finding_store_id, node_id)
        self._anchor_node(node_id, asset_ids, kind="evidence")
        self.activity(
            intent_id,
            "finding",
            target=str(item.get("url") or item.get("target") or ""),
            payload=str(item.get("payload") or "")[:200],
            status="verified" if verified else "candidate",
            summary=f"{finding_store_id}: {item.get('title')} [{item.get('severity', 'info')}] verified={verified} evidence={len(evidence_ids)}",
        )
        return {
            "finding_id": finding_store_id,
            "node_id": node_id,
            "verified": verified,
            "evidence_ids": evidence_ids,
            "title": item.get("title"),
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
        summary = str(intent.get("label") or data.get("summary") or "")
        target = str(data.get("target") or data.get("url") or "")
        self.activity(
            intent_id,
            "claim",
            target=target,
            summary=f"claimed intent by {self.worker_id}: {summary[:200]}",
        )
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
                    self.asset_graph.anchor(intent_id, aid, self.task_id, kind="tested", meta=pre_meta)
            except Exception:
                pre_asset_ids = []

        result: Dict[str, Any] = {}
        try:
            result = self.executor(intent, self) or {}
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"
            self.activity(intent_id, "error", target=target, status="error", summary=err[:500])
            self.graph.complete_intent(intent_id, status="failed", summary=f"worker error: {err}", result={"error": err}, source="worker")
            return {"intent_id": intent_id, "status": "failed", "error": err, "worker_id": self.worker_id}

        if not isinstance(result, dict):
            result = {"summary": str(result)}

        # Write back assets first so facts/findings can anchor to them.
        asset_id_map: Dict[str, List[str]] = {}
        for item in result.get("assets") or []:
            if isinstance(item, dict):
                anc = self._register_asset(item)
                for aid in anc:
                    self._anchor_node(intent_id, [aid], kind="tested")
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
            self._anchor_node(node_id, f_assets, kind="tested" if fact.get("verified", True) else "evidence")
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
            for aid in pre_asset_ids:
                meta: Dict[str, Any] = {"worker_id": self.worker_id}
                spec = data.get("target_spec") if isinstance(data.get("target_spec"), dict) else {}
                param_name = data.get("param") or spec.get("param")
                if param_name and str(data.get("direction") or "") != "map":
                    meta["param"] = str(param_name)
                    meta["param_location"] = data.get("location") or spec.get("location") or "query"
                if params_tested:
                    meta["params_tested"] = params_tested
                self.asset_graph.anchor(intent_id, aid, self.task_id, kind="tested", meta=meta)

        status = str(result.get("status") or "completed")
        if status not in ("completed", "failed", "cancelled"):
            status = "completed"
        for fitem in result.get("findings") or []:
            if isinstance(fitem, dict) and fitem.get("verified") and not fitem.get("traffic") and not fitem.get("request"):
                # No bound evidence -> cannot count as verified.
                pass
        final_summary = str(result.get("summary") or f"executed {len(fact_ids)} fact(s), {len(finding_ids)} finding(s)")[:1000]
        result_stats = {
            "facts": len(fact_ids),
            "fact_ids": fact_ids,
            "findings": len(finding_ids),
            "findings_detail": finding_ids,
            "assets": len(pre_asset_ids),
            "payloads_tested": int(result.get("payloads_tested") or 0),
            "responses": int(result.get("responses") or 0),
            "signals": int(result.get("signals") or 0),
            "anomalous_responses": int(result.get("anomalous_responses") or 0),
            "baseline_like_responses": int(result.get("baseline_like_responses") or 0),
            "hits_sent_to_brain": int(result.get("hits_sent_to_brain") or 0),
            "ffuf_seconds": result.get("ffuf_seconds") or 0.0,
            "brain_seconds": result.get("brain_seconds") or 0.0,
            "duration_seconds": result.get("duration_seconds") or 0.0,
        }
        self.graph.complete_intent(intent_id, status=status, summary=final_summary, result=result_stats, source="worker")
        self.activity(
            intent_id,
            "complete",
            status=status,
            summary=final_summary[:300],
            extra={"facts": len(fact_ids), "findings": len(finding_ids)},
        )
        return {
            "intent_id": intent_id,
            "worker_id": self.worker_id,
            "status": status,
            "summary": final_summary,
            "facts": fact_ids,
            "findings": finding_ids,
            "assets": pre_asset_ids,
        }
