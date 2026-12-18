"""Event-driven task orchestrator for Zipia agent runs.

Flow:
    task goal -> planner reads exploration graph + coverage/scope
    -> planner dispatches intents into frontier queue
    -> workers claim one intent each and execute Zipia
    -> workers write back facts / assets / findings + per-step activity
    -> graph change wakes planner (debounced)
    -> repeat until prove_goal closes the task.

The planner is the only intent generator. Task inputs stay strictly
black-box: this module only receives the task goal, target URL and context.
"""
from __future__ import annotations

import copy
import datetime as dt
import json
import os
import re
import shutil
import signal
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlparse

from .findings import (
    DEFAULT_REFERENCES,
    FindingsStore,
    RETEST_DISPLAY,
    RETEST_PENDING,
    evidence_request_ok,
    evidence_response_ok,
)
from .graph import AssetGraph, ExplorationGraph, TraceStore, atomic_write_json, cleanup_stale_temp_files, utcnow
from .planner import Planner
from .retester import Retester
from .vault import KnowledgeVault
from .worker import Worker


@dataclass
class TaskConfig:
    goal: str
    target_url: str = ""
    work_dir: str = ""
    task_id: str = ""
    company: str = "default"
    company_dir: str = ""
    max_workers: int = 3
    max_planner_rounds: int = 8
    max_intents_per_round: int = 4
    max_idle_wakes: int = 2
    timeout_sec: float = 300.0
    continuous: bool = False
    fast_silent_verify: bool = False
    verification_reserve_sec: float = 0.0
    max_low_yield_rounds: int = 3
    continuous_idle_backoff: float = 2.0
    continuous_idle_backoff_max: float = 30.0
    planner_debounce: float = 0.25
    worker_grace_sec: float = 5.0
    intent_claim_ttl_sec: float = 90.0
    intent_heartbeat_interval_sec: float = 15.0
    retest: bool = True
    retest_delay: float = 0.0
    retest_timeout: float = 10.0
    verify_tls: bool = True
    verbose: bool = False
    user_instructions: str = ""
    task_context: str = ""
    tool_version: str = ""
    auth_public: Dict[str, Any] = field(default_factory=dict)
    extra_report: Dict[str, Any] = field(default_factory=dict)


def compute_chain_metrics(
    graph: ExplorationGraph,
    asset_graph: Optional[AssetGraph],
    findings_store: Optional[FindingsStore],
) -> Dict[str, Any]:
    """Separate graph-derived topology depth from confirmed chain evidence.

    ``mapped_chain_depth`` is graph topology only and NEVER equals verified
    ``multi_endpoint_chains``.  A confirmed multi-endpoint chain requires
    observed bound request/response evidence spanning >=2 real endpoints
    (e.g. discovery/auth endpoint -> exploit/proof endpoint), optionally with
    session/auth transitions.
    """
    nodes = graph.nodes
    node_endpoints: Dict[str, set] = {nid: set() for nid in nodes}
    if asset_graph:
        endpoint_ids = {nid for nid, n in asset_graph.nodes.items() if n.get("kind") == "endpoint"}
        for anchor in asset_graph.anchors:
            en = anchor.get("exploration_node_id")
            aid = anchor.get("asset_id")
            if en in node_endpoints and aid in endpoint_ids:
                node_endpoints[en].add(aid)
    for nid, n in nodes.items():
        d = n.get("data") or {}
        for aid in d.get("asset_ids") or []:
            if isinstance(aid, str) and aid.startswith("endpoint:"):
                node_endpoints[nid].add(aid)

    def is_surface_hub(nid: str) -> bool:
        n = nodes.get(nid) or {}
        d = n.get("data") or {}
        return bool(d.get("surface_map")) or (n.get("kind") == "intent" and d.get("direction") == "map")

    adjacency: Dict[str, set] = {nid: set() for nid in nodes}
    for edge in graph.edges:
        a, b = edge.get("from"), edge.get("to")
        if a not in nodes or b not in nodes or a == b:
            continue
        if is_surface_hub(a) or is_surface_hub(b):
            continue
        adjacency[a].add(b)
        adjacency[b].add(a)

    seen = set()
    mapped_depths = []
    for nid in nodes:
        if nid in seen:
            continue
        stack = [nid]
        seen.add(nid)
        comp = []
        while stack:
            cur = stack.pop()
            comp.append(cur)
            for nxt in adjacency.get(cur) or ():
                if nxt not in seen:
                    seen.add(nxt)
                    stack.append(nxt)
        endpoints = set()
        for cur in comp:
            endpoints.update(node_endpoints.get(cur) or set())
        # Include endpoints only anchored on a single map hub component in mapped depth.
        if not endpoints:
            hub_eps = set()
            for cur in comp:
                if is_surface_hub(cur):
                    hub_eps.update(node_endpoints.get(cur) or set())
            if hub_eps:
                endpoints = hub_eps
        if endpoints:
            mapped_depths.append(len(endpoints))
    endpoint_total = (
        sum(1 for n in asset_graph.nodes.values() if n.get("kind") == "endpoint") if asset_graph else 0
    )
    verified_findings = 0
    findings_list: List[Dict[str, Any]] = []
    if findings_store:
        findings_list = findings_store.list_findings(verified=True)
        verified_findings = len(findings_list)

    def _endpoint_key(url: str) -> str:
        raw = str(url or "")
        if not raw:
            return ""
        try:
            parsed = urlparse(raw)
            host = (parsed.hostname or "").lower()
            if parsed.port and not ((parsed.scheme == "http" and parsed.port == 80) or (parsed.scheme == "https" and parsed.port == 443)):
                host = f"{host}:{parsed.port}"
            path = re.sub(r"/+", "/", parsed.path or "/")
            # Collapse numeric object identifiers so the same resource family
            # is one endpoint, while distinct routes remain distinct.
            path = re.sub(r"(?<=/)\d+(?=/|$)", "{id}", path)
            return f"{host}{path}"
        except Exception:
            return raw[:240]

    def _auth_signature(request: Dict[str, Any], evidence: Dict[str, Any]) -> str:
        headers = request.get("headers") if isinstance(request.get("headers"), dict) else {}
        auth = ""
        cookie = ""
        for k, v in headers.items():
            lk = str(k).lower()
            if lk == "authorization":
                auth = str(v)
            elif lk == "cookie":
                cookie = str(v)
        ident = str(evidence.get("identity") or evidence.get("ident") or "")
        # Never expose raw secret value in chain metrics; just a short hash tag.
        import hashlib as _hl

        blob = f"{auth}|{cookie}|{ident}"
        if not blob.strip("|"):
            return "anonymous"
        return "auth:" + _hl.sha1(blob.encode("utf-8", "replace")).hexdigest()[:8]

    def _evidence_steps(finding: Dict[str, Any]) -> List[Dict[str, Any]]:
        steps: List[Dict[str, Any]] = []
        for ref in finding.get("evidence_refs") or []:
            if not isinstance(ref, dict):
                continue
            req = ref.get("request")
            resp = ref.get("response")
            if not (evidence_request_ok(req) and evidence_response_ok(resp)):
                continue
            ep = _endpoint_key(str(req.get("url") or ""))
            if not ep:
                continue
            steps.append(
                {
                    "finding_id": str(finding.get("id") or ""),
                    "evidence_id": str(ref.get("evidence_id") or ""),
                    "endpoint": ep,
                    "method": str(req.get("method") or "GET").upper(),
                    "url": str(req.get("url") or "")[:400],
                    "status": int(resp.get("status") or 0),
                    "length": int(resp.get("length") or len(str(resp.get("body") or "")) or 0),
                    "purpose": str(ref.get("purpose") or "proof"),
                    "verified": bool(ref.get("verified", True)),
                    "identity": _auth_signature(req, ref),
                    "bound": True,
                }
            )
        return steps

    steps_by_finding: Dict[str, List[Dict[str, Any]]] = {}
    findings_by_id: Dict[str, Dict[str, Any]] = {}
    for f in findings_list:
        fid = str(f.get("id") or "")
        if not fid:
            continue
        findings_by_id[fid] = f
        steps_by_finding[fid] = _evidence_steps(f)

    # Build root chains supporting derived-from/chain lineage across findings.
    confirmed_chains: List[Dict[str, Any]] = []
    used_roots: set = set()
    for fid, finding in findings_by_id.items():
        parent = str(
            (finding.get("data") or {}).get("derived_from_finding_id")
            or (finding.get("data") or {}).get("chain_from_finding_id")
            or ""
        )
        root = fid
        guard = 0
        while parent and parent in findings_by_id and guard < 8:
            root = parent
            parent = str(
                (findings_by_id[root].get("data") or {}).get("derived_from_finding_id")
                or (findings_by_id[root].get("data") or {}).get("chain_from_finding_id")
                or ""
            )
            guard += 1
        if root in used_roots:
            continue
        # Collect lineage members whose ancestor chain reaches this root.
        members = []
        for mid, mf in findings_by_id.items():
            cur = mid
            chain_guard = 0
            while cur and chain_guard < 8:
                if cur == root:
                    members.append(mid)
                    break
                cur = str(
                    (findings_by_id.get(cur, {}).get("data") or {}).get("derived_from_finding_id")
                    or (findings_by_id.get(cur, {}).get("data") or {}).get("chain_from_finding_id")
                    or ""
                )
                chain_guard += 1
        steps: List[Dict[str, Any]] = []
        for mid in members:
            steps.extend(steps_by_finding.get(mid) or [])
        # Deduplicate identical bound steps but preserve order for transitions.
        uniq_steps: List[Dict[str, Any]] = []
        seen_step = set()
        for st in steps:
            key = (st["finding_id"], st["method"], st["url"], st["status"], st["evidence_id"])
            if key in seen_step:
                continue
            seen_step.add(key)
            uniq_steps.append(st)
        endpoints_ordered: List[str] = []
        for st in uniq_steps:
            if st["endpoint"] not in endpoints_ordered:
                endpoints_ordered.append(st["endpoint"])
        if len(endpoints_ordered) < 2 or not all(st.get("bound") for st in uniq_steps):
            continue
        used_roots.add(root)
        auth_transitions: List[Dict[str, Any]] = []
        prev_sig = ""
        prev_ep = ""
        for st in uniq_steps:
            if prev_sig and st["identity"] != prev_sig:
                auth_transitions.append(
                    {
                        "from_endpoint": prev_ep,
                        "to_endpoint": st["endpoint"],
                        "from_identity": prev_sig,
                        "to_identity": st["identity"],
                        "evidence_id": st["evidence_id"],
                    }
                )
            prev_sig = st["identity"]
            prev_ep = st["endpoint"]
        confirmed_chains.append(
            {
                "root_finding_id": root,
                "finding_ids": members,
                "endpoints": endpoints_ordered,
                "endpoint_count": len(endpoints_ordered),
                "steps": uniq_steps[:24],
                "auth_transitions": auth_transitions,
                "has_auth_transition": bool(auth_transitions),
                "bound_evidence_count": len(uniq_steps),
                "verified": True,
            }
        )
    cross_depth = max([c["endpoint_count"] for c in confirmed_chains] or [0])
    return {
        "cross_endpoint_chain_depth": cross_depth,
        "multi_endpoint_chains": len(confirmed_chains),
        "confirmed_multi_endpoint_chains": len(confirmed_chains),
        "confirmed_chains": confirmed_chains,
        "mapped_chain_depth": max(mapped_depths or ([1] if endpoint_total else [0])),
        "graph_derived_chain_depth": max(mapped_depths or ([1] if endpoint_total else [0])),
        "endpoints_in_graph": endpoint_total,
        "verified_findings": verified_findings,
        "chain_metric_semantics": {
            "multi_endpoint_chains": "verified chains with bound request/response evidence spanning >=2 distinct endpoints",
            "mapped_chain_depth": "graph topology depth only; never counted as a verified multi-endpoint chain",
            "auth_transitions_supported": True,
        },
    }


class TaskRunner:
    def __init__(
        self,
        config: TaskConfig,
        executor: Callable[[Dict[str, Any], Worker], Dict[str, Any]],
        *,
        brain: Any = None,
        asset_graph: Optional[AssetGraph] = None,
        exploration_graph: Optional[ExplorationGraph] = None,
        findings_store: Optional[FindingsStore] = None,
        trace_store: Optional[TraceStore] = None,
        retester: Optional[Retester] = None,
    ) -> None:
        self.config = config
        self.executor = executor
        self.brain = brain
        stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        self.task_id = config.task_id or f"{stamp}-{uuid.uuid4().hex[:8]}"
        self.task_dir = os.path.abspath(config.work_dir or os.path.join(os.getcwd(), "runs", f"task_{self.task_id}"))
        os.makedirs(self.task_dir, mode=0o700, exist_ok=True)
        os.makedirs(os.path.join(self.task_dir, "state"), exist_ok=True)
        os.makedirs(os.path.join(self.task_dir, "agent"), exist_ok=True)
        os.makedirs(os.path.join(self.task_dir, "findings"), exist_ok=True)
        os.makedirs(os.path.join(self.task_dir, "traces"), exist_ok=True)
        self.company = config.company or "default"
        self.company_dir = os.path.abspath(config.company_dir) if config.company_dir else os.path.join(self.task_dir, "company")
        os.makedirs(self.company_dir, mode=0o700, exist_ok=True)
        try:
            cleanup_stale_temp_files(self.task_dir)
            cleanup_stale_temp_files(self.company_dir)
        except Exception:
            pass
        self.vault = KnowledgeVault(
            os.path.join(self.company_dir, "vault.json"),
            company=self.company,
        )
        self.asset_graph = asset_graph or AssetGraph(
            os.path.join(self.company_dir, "asset_graph.json"), company=self.company
        )
        self.exploration_graph = exploration_graph or ExplorationGraph(
            os.path.join(self.task_dir, "exploration_graph.json"),
            task_id=self.task_id,
            goal="",
            company=self.company,
        )
        try:
            self.exploration_graph.claim_ttl_sec = max(1.0, float(config.intent_claim_ttl_sec or 90.0))
            self.exploration_graph.heartbeat_interval_sec = max(
                0.05, float(config.intent_heartbeat_interval_sec or 15.0)
            )
        except Exception:
            pass
        # If a graph was passed in, make sure it has our task goal.
        if config.goal and not self.exploration_graph.goals():
            self.exploration_graph.add_goal(
                config.goal,
                data={"target": config.target_url, "blackbox": True},
                source="orchestrator",
            )
        self.findings_store = findings_store or FindingsStore(self.task_dir, task_id=self.task_id, vault=self.vault)
        if getattr(self.findings_store, "vault", None) is None:
            try:
                self.findings_store.set_vault(self.vault)
            except Exception:
                pass
        try:
            setattr(self.executor, "vault", self.vault)
        except Exception:
            pass
        self.trace_store = trace_store or TraceStore(os.path.join(self.task_dir, "traces", "activities.jsonl"))
        self.retester = retester
        self.exploration_graph.continuous = bool(config.continuous)
        if config.continuous:
            self.exploration_graph.ensure_continuous_open(source="orchestrator")
        self.planner = Planner(
            self.exploration_graph,
            self.asset_graph,
            brain,
            trace_store=self.trace_store,
            max_intents=config.max_intents_per_round,
            max_rounds=0 if config.continuous else config.max_planner_rounds,
            verbose=config.verbose,
            target_url=config.target_url,
            user_instructions=config.user_instructions,
            task_context=config.task_context,
            auth_public=config.auth_public,
            vault=self.vault,
        )
        self._stop = threading.Event()
        self._operator_interrupt = False
        if brain is not None:
            try:
                brain.cancel_event = self._stop
            except Exception:
                pass
        self._sleeping = False
        self._sleep_reason = ""
        self._last_sleep: Dict[str, Any] = {}
        self._worker_counter = 0
        self._worker_lock = threading.Lock()
        self._worker_results: List[Dict[str, Any]] = []
        self._low_yield_stop_reason = ""
        self._planner_results: List[Dict[str, Any]] = []
        self._planner_error = ""
        self._errors: List[str] = []
        self._warnings: List[str] = []
        # Server-side proof check: a graph finding can only prove a goal when
        # its standalone finding record has complete bound traffic evidence
        # whose request host matches the finding's linked asset/target host.
        try:
            self.exploration_graph.set_finding_verifier(self._build_finding_verifier())
        except Exception:
            pass
        self._activate_seed_scope()

    def _root_task_key(self) -> str:
        tid = str(getattr(self.config, "task_id", "") or "")
        if not tid:
            tid = os.path.basename(os.path.abspath(self.task_dir))
        return f"task:{tid}"

    def _mark_root_interrupted(self) -> None:
        try:
            graph = self.exploration_graph
            if graph.status == "running":
                graph.set_status("interrupted", reason="interrupted_by_operator", source="orchestrator")
        except Exception:
            pass
        store = getattr(self.executor, "state_store", None)
        if store is not None:
            try:
                key = self._root_task_key()
                existing = store.get_task(key) if hasattr(store, "get_task") else None
                if isinstance(existing, dict) and str(existing.get("status") or "").lower() == "interrupted":
                    return
                store.record_interrupted_task(
                    key,
                    reason="interrupted_by_operator",
                    details={"source": "orchestrator"},
                )
            except Exception:
                try:
                    store.complete_task(
                        self._root_task_key(),
                        status="interrupted",
                        result={"status": "interrupted"},
                    )
                except Exception:
                    pass

    def _reconcile_terminal_state(self) -> None:
        """Reconcile running intent nodes/todos/task_state with terminal graph."""
        graph = self.exploration_graph
        if graph.status == "running":
            return
        store = getattr(self.executor, "state_store", None)
        if store is not None:
            try:
                ts = store.task_state() if hasattr(store, "task_state") else {}
                tasks = ts.get("tasks") if isinstance(ts, dict) else {}
                if isinstance(tasks, dict):
                    for node in list(graph.nodes.values()):
                        if not isinstance(node, dict) or node.get("kind") != "intent":
                            continue
                        nid = str(node.get("id") or "")
                        if not nid:
                            continue
                        tid = nid if nid.startswith("intent:") else f"intent:{nid}"
                        tentry = tasks.get(tid)
                        if not isinstance(tentry, dict):
                            continue
                        tst = str(tentry.get("status") or "").lower()
                        if tst in ("in_progress", "running"):
                            nst = str(node.get("status") or "").lower()
                            if nst in ("completed", "failed", "cancelled"):
                                new_status = nst
                            elif graph.status in ("interrupted", "failed"):
                                new_status = "cancelled"
                            else:
                                new_status = "failed"
                            try:
                                store.complete_task(tid, status=new_status, result={"status": new_status, "reconciled": True})
                            except Exception:
                                pass
            except Exception:
                pass
        changed = False
        try:
            todos = graph.todos
            if isinstance(todos, list):
                for todo in todos:
                    if isinstance(todo, dict) and str(todo.get("status") or "").lower() in ("in_progress", "doing", "active", "running"):
                        if graph.status in ("interrupted", "failed", "cancelled"):
                            todo["status"] = "cancelled"
                        else:
                            todo["status"] = "completed"
                        todo["reconciled_at"] = utcnow()
                        changed = True
        except Exception:
            pass
        if changed:
            try:
                graph.save()
            except Exception:
                pass

    @staticmethod
    def _ignore_signals_for_finalization() -> Dict[int, Any]:
        prev: Dict[int, Any] = {}
        if threading.current_thread() is not threading.main_thread():
            return prev
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                prev[sig] = signal.getsignal(sig)
                signal.signal(sig, signal.SIG_IGN)
            except Exception:
                pass
        return prev

    @staticmethod
    def _restore_signals(prev: Dict[int, Any]) -> None:
        if not prev or threading.current_thread() is not threading.main_thread():
            return
        for sig, handler in prev.items():
            try:
                signal.signal(sig, handler)
            except Exception:
                pass

    def _sync_finding_nodes(self) -> int:
        """Mirror finding-store verification/POE/retest state onto graph nodes."""
        synced = 0
        try:
            for f in self.findings_store.list_findings():
                if self.exploration_graph.update_finding_metadata(
                    str(f.get("id") or ""),
                    verified=bool(f.get("verified")),
                    poe=bool(f.get("poe")),
                    evidence_ids=list(f.get("evidence_ids") or []),
                    retest_status=f.get("retest_status"),
                    retest_display=f.get("retest_display"),
                    severity=f.get("severity"),
                ):
                    synced += 1
        except Exception:
            pass
        return synced

    def _build_finding_verifier(self) -> Callable[[Dict[str, Any]], Optional[str]]:
        store = self.findings_store
        asset_graph = self.asset_graph
        target_host = (urlparse(str(self.config.target_url or "")).hostname or "").lower()

        def _host_from(value: Any) -> str:
            raw = str(value or "").strip()
            if not raw:
                return ""
            try:
                u = urlparse(raw if "://" in raw else f"//{raw}")
                return (u.hostname or "").lower()
            except Exception:
                return ""

        def verify(fdata: Dict[str, Any]) -> Optional[str]:
            fid = str((fdata or {}).get("finding_id") or "")
            if not fid:
                return "finding node has no standalone finding_id"
            stored = store.get(fid)
            if not stored:
                return f"finding record {fid} not found in findings store"
            if not stored.get("verified"):
                return f"finding record {fid} is not verified"
            if not store.has_bound_proof(fid):
                return f"finding record {fid} has no complete verified request/response proof"
            proof_hosts: set = set()
            for ref in stored.get("evidence_refs") or []:
                if not (isinstance(ref, dict) and ref.get("verified")):
                    continue
                req = ref.get("request") if isinstance(ref.get("request"), dict) else {}
                resp = ref.get("response") if isinstance(ref.get("response"), dict) else {}
                if not (evidence_request_ok(req) and evidence_response_ok(resp)):
                    continue
                host = _host_from(req.get("url"))
                if host:
                    proof_hosts.add(host)
            if not proof_hosts:
                return "bound evidence has no request host"
            allowed_hosts: set = set()
            root_suffixes: set = set()
            for aid in list(fdata.get("asset_ids") or []) + list(stored.get("asset_ids") or []):
                node = (asset_graph.nodes.get(str(aid)) or {}) if asset_graph is not None else {}
                for key in ("url", "host", "domain", "label"):
                    host = _host_from(node.get(key))
                    if host:
                        if node.get("kind") == "root_domain" and key in ("domain", "label", "host"):
                            root_suffixes.add(host)
                        else:
                            allowed_hosts.add(host)
            for value in (
                fdata.get("url"),
                fdata.get("target"),
                (stored.get("data") or {}).get("url"),
                (stored.get("data") or {}).get("target"),
            ):
                host = _host_from(value)
                if host:
                    allowed_hosts.add(host)
            if target_host:
                allowed_hosts.add(target_host)
            if not allowed_hosts and not root_suffixes:
                return "finding has no linked asset or target host to match evidence against"

            def _matches(host: str) -> bool:
                if host in allowed_hosts:
                    return True
                for root in root_suffixes:
                    if host == root or host.endswith("." + root):
                        return True
                return False

            if not any(_matches(h) for h in proof_hosts):
                return "bound evidence request host does not match finding asset/target host"
            return None

        return verify

    def _activate_seed_scope(self) -> None:
        if not self.config.target_url:
            return
        goal = next((g for g in self.exploration_graph.goals() if g.get("status") != "met"), None)
        if not goal:
            return
        try:
            anc = self.asset_graph.ensure_url_ancestry(
                self.config.target_url,
                method="GET",
                source="task_seed",
            )
            self.asset_graph.anchor(
                goal["id"],
                anc["endpoint"],
                self.task_id,
                kind="targeted",
                meta={"reason": "task_seed_scope"},
            )
        except Exception as exc:
            self._warnings.append(f"seed scope anchor failed: {exc}")

    # ------------------------------------------------------------------
    # Interruptible task sleep / cooldown
    # ------------------------------------------------------------------
    def sleep(
        self,
        seconds: float,
        *,
        reason: str = "cooldown",
        wake_on_change: bool = True,
        deadline: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Sleep up to ``seconds``, interruptible by stop/timeout/graph change.

        The task graph exposes an observable sleep state (``sleeping``,
        ``sleep_reason``, ``sleep_until``) while waiting. Returns a small status
        dict; never raises on interruption.
        """
        try:
            duration = max(0.0, float(seconds or 0.0))
        except (TypeError, ValueError):
            duration = 0.0
        started = time.monotonic()
        wake_at = started + duration
        self._sleeping = True
        self._sleep_reason = str(reason or "cooldown")[:160]
        try:
            self.exploration_graph.begin_sleep(duration, reason=self._sleep_reason, source="orchestrator")
        except Exception:
            pass
        interrupted = False
        woke_on_change = False
        try:
            while not self._stop.is_set():
                if self.exploration_graph.status != "running":
                    interrupted = True
                    break
                now = time.monotonic()
                if deadline is not None and now >= deadline:
                    interrupted = True
                    break
                remaining = wake_at - now
                if remaining <= 0:
                    break
                if deadline is not None:
                    remaining = min(remaining, max(0.0, deadline - now))
                before = self.exploration_graph.worker_rev
                self.exploration_graph.wait_for_worker_change(
                    self.exploration_graph.worker_rev, timeout=min(0.25, remaining)
                )
                if wake_on_change and self.exploration_graph.worker_rev != before:
                    woke_on_change = True
                    break
            if self._stop.is_set():
                interrupted = True
        finally:
            self._sleeping = False
            self._sleep_reason = ""
            try:
                self.exploration_graph.end_sleep(
                    reason="interrupted" if interrupted else ("woke" if woke_on_change else "elapsed"),
                    source="orchestrator",
                )
            except Exception:
                pass
        elapsed = round(time.monotonic() - started, 3)
        result = {
            "seconds": round(duration, 3),
            "elapsed": elapsed,
            "interrupted": interrupted,
            "woke_on_change": woke_on_change,
            "reason": str(reason or "cooldown")[:160],
        }
        self._last_sleep = dict(result)
        return result

    # ------------------------------------------------------------------
    # Planner loop (event-driven + debounced)
    # ------------------------------------------------------------------
    def _planner_loop(self, deadline: float) -> None:
        graph = self.exploration_graph
        continuous = bool(self.config.continuous)
        last_worker_rev = -1
        need_plan = True
        idle_wakes = 0
        low_yield_rounds = 0
        debounce = max(0.0, float(self.config.planner_debounce or 0.0))
        while not self._stop.is_set() and graph.status == "running":
            if time.monotonic() >= deadline:
                break
            if not need_plan:
                if graph.worker_rev != last_worker_rev:
                    # Debounce bursty graph writes: wait until quiet for `debounce`.
                    quiet_deadline = time.monotonic() + debounce
                    while not self._stop.is_set() and graph.status == "running":
                        remaining = quiet_deadline - time.monotonic()
                        if remaining <= 0:
                            break
                        before = graph.worker_rev
                        graph.wait_for_worker_change(graph.worker_rev, timeout=min(0.05, remaining))
                        if graph.worker_rev != before:
                            quiet_deadline = time.monotonic() + debounce
                    need_plan = True
                elif graph.queued_count() == 0 and graph.running_count() == 0:
                    if not continuous and idle_wakes >= max(1, int(self.config.max_idle_wakes or 2)):
                        graph.set_status("blocked", reason="planner produced no intents and no active work")
                        break
                    before = graph.worker_rev
                    graph.wait_for_worker_change(last_worker_rev, timeout=0.35)
                    if self._stop.is_set() or graph.status != "running":
                        break
                    if graph.worker_rev != before:
                        continue
                    need_plan = True
                else:
                    graph.wait_for_worker_change(last_worker_rev, timeout=0.2)
                    continue
            if not need_plan:
                continue
            if self._stop.is_set() or graph.status != "running" or time.monotonic() >= deadline:
                break
            wr_before = graph.worker_rev
            try:
                result = self.planner.plan_once(trigger="graph_change")
            except Exception as exc:
                if self._stop.is_set() or "interrupted" in str(exc).lower():
                    break
                self._planner_error = f"{type(exc).__name__}: {exc}"
                self._errors.append(f"planner failed: {self._planner_error}")
                graph.set_status("failed", reason=f"planner error: {self._planner_error}")
                break
            last_worker_rev = wr_before
            need_plan = False
            self._planner_results.append(result)
            if self.config.verbose:
                print(
                    f"[planner] round={result.get('round')} source={result.get('source')} "
                    f"added={len(result.get('intents_added') or [])} proved={len(result.get('proved') or [])} "
                    f"queued={graph.queued_count()} running={graph.running_count()}",
                    file=sys.stderr,
                    flush=True,
                )
            if result.get("closed") or graph.all_goals_met():
                if continuous:
                    # Goal proof is only a milestone in continuous mode.
                    graph.ensure_continuous_open(source="planner")
                else:
                    if graph.status == "running":
                        graph.set_status("done", reason="goal proven")
                    break
            added = result.get("intents_added") or []
            if added:
                idle_wakes = 0
                low_yield_rounds = 0
            elif not result.get("proved"):
                low_yield_rounds += 1
                if (
                    low_yield_rounds >= max(1, int(getattr(self.config, "max_low_yield_rounds", 3) or 3))
                    and graph.queued_count() == 0
                    and graph.running_count() == 0
                ):
                    self._low_yield_stop_reason = "redundant_remap_or_low_yield_loop"
                    if getattr(self.config, "fast_silent_verify", False):
                        graph.set_status("done", reason="silent_verify_low_yield_stop")
                    else:
                        graph.set_status("blocked", reason="redundant_remap_or_low_yield_loop")
                    break
            if not continuous and self.planner.rounds >= max(1, int(self.config.max_planner_rounds or 8)):
                if getattr(self.config, "fast_silent_verify", False):
                    graph.set_status("done", reason="silent_verify_round_budget_complete")
                else:
                    graph.set_status("timeout", reason="planner round budget exhausted")
                break
            if continuous:
                # Never close on empty/proof-only rounds: back off briefly and
                # replan until the operator interrupts (or an explicit timeout).
                if not added and graph.queued_count() == 0 and graph.running_count() == 0:
                    if result.get("curiosity_exhausted"):
                        graph.set_status("done", reason="curiosity-exhausted")
                        break
                    idle_wakes += 1
                    graph.ensure_continuous_open(source="planner")
                    base = max(0.25, float(self.config.continuous_idle_backoff or 2.0))
                    cap = max(base, float(self.config.continuous_idle_backoff_max or 30.0))
                    delay = min(cap, base * (2 ** min(idle_wakes - 1, 4)))
                    if self.config.verbose:
                        print(
                            f"[planner] continuous idle={idle_wakes} cooldown={delay:.1f}s; waiting for changes or Ctrl+C",
                            file=sys.stderr,
                            flush=True,
                        )
                    self.sleep(
                        delay,
                        reason=f"continuous idle cooldown {delay:.1f}s",
                        wake_on_change=True,
                        deadline=deadline,
                    )
                    if self._stop.is_set() or graph.status != "running" or time.monotonic() >= deadline:
                        break
                    need_plan = True
                    continue
            elif not added and not result.get("proved") and graph.queued_count() == 0 and graph.running_count() == 0:
                idle_wakes += 1
                if idle_wakes >= max(1, int(self.config.max_idle_wakes or 2)):
                    graph.set_status("blocked", reason="planner returned no new intents")
                    break

    # ------------------------------------------------------------------
    # Worker dispatch
    # ------------------------------------------------------------------
    def _start_worker(self) -> threading.Thread:
        with self._worker_lock:
            self._worker_counter += 1
            wid = f"w{self._worker_counter}"

        def target() -> None:
            worker = Worker(
                wid,
                self.exploration_graph,
                self.asset_graph,
                self.findings_store,
                self.trace_store,
                self.executor,
                task_id=self.task_id,
                verbose=self.config.verbose,
                cancel_event=self._stop,
                vault=self.vault,
            )
            result = None
            try:
                result = worker.run_one_intent()
            except Exception as exc:
                self._errors.append(f"worker {wid} crashed: {type(exc).__name__}: {exc}")
                intent_id = ""
                try:
                    cur = worker.current_intent if isinstance(worker.current_intent, dict) else {}
                    intent_id = str(cur.get("id") or "")
                    if intent_id:
                        node = self.exploration_graph.nodes.get(intent_id) or {}
                        if str(node.get("status") or "") == "running":
                            self.exploration_graph.complete_intent(
                                intent_id,
                                status="failed",
                                summary=f"worker {wid} crashed: {type(exc).__name__}: {exc}",
                                result={"error": f"{type(exc).__name__}: {exc}"},
                                source="orchestrator",
                            )
                except Exception:
                    pass
                result = {"worker_id": wid, "intent_id": intent_id, "status": "failed", "error": str(exc)}
            with self._worker_lock:
                if result:
                    self._worker_results.append(result)
            if self.config.verbose and result:
                print(
                    f"[worker {wid}] intent={result.get('intent_id')} status={result.get('status')} "
                    f"summary={str(result.get('summary') or '')[:160]}",
                    file=sys.stderr,
                    flush=True,
                )

        th = threading.Thread(target=target, name=f"zipia-worker-{wid}", daemon=True)
        th.start()
        return th

    # ------------------------------------------------------------------
    # Run
    # ------------------------------------------------------------------
    def run(self) -> Dict[str, Any]:
        started = time.monotonic()
        cfg = self.config
        hard_deadline = started + float(cfg.timeout_sec or 0) if float(cfg.timeout_sec or 0) > 0 else float("inf")
        # Reserve verification budget (retester/finalization) so silent/fast
        # verification is never starved by mapping/low-yield probing.
        reserve = max(0.0, float(getattr(cfg, "verification_reserve_sec", 0.0) or 0.0))
        if reserve and hard_deadline != float("inf"):
            deadline = max(started, hard_deadline - reserve)
        else:
            deadline = hard_deadline
        graph = self.exploration_graph
        if graph.status in ("created",):
            graph.set_status("running", reason="task_started", source="orchestrator")
        if graph.sleeping:
            graph.end_sleep("resumed", source="orchestrator")
        planner_thread = threading.Thread(
            target=self._planner_loop, args=(deadline,), name="zipia-planner", daemon=True
        )
        planner_thread.start()
        active: List[threading.Thread] = []
        last_reclaim = 0.0
        try:
            while not self._stop.is_set():
                active = [t for t in active if t.is_alive()]
                now_mono = time.monotonic()
                if now_mono - last_reclaim >= 1.0:
                    last_reclaim = now_mono
                    try:
                        reclaimed = graph.reclaim_expired_intents()
                    except Exception:
                        reclaimed = 0
                    if reclaimed and self.config.verbose:
                        print(f"[orchestrator] reclaimed {reclaimed} expired intent claim(s)", file=sys.stderr, flush=True)
                if graph.status != "running":
                    # Stop dispatching new work but let already-running workers
                    # finish their current intent before cancellation is set.
                    break
                if time.monotonic() >= deadline:
                    if getattr(cfg, "fast_silent_verify", False):
                        graph.set_status("done", reason="silent_verify_budget_complete")
                    else:
                        graph.set_status("timeout", reason=f"task timeout after {cfg.timeout_sec}s")
                    self._stop.set()
                    break
                while len(active) < max(1, int(cfg.max_workers or 1)) and graph.queued_count() > 0:
                    active.append(self._start_worker())
                if not active and graph.queued_count() == 0 and not planner_thread.is_alive():
                    if graph.status == "running":
                        graph.set_status("blocked", reason="planner stopped with no active work")
                    self._stop.set()
                    break
                time.sleep(0.04)
                if graph.status != "running":
                    break
                if graph.status == "running":
                    graph.wait_for_change(graph.revision, timeout=0.02)
        except KeyboardInterrupt:
            # Operator pressed Ctrl+C/SIGTERM: stop gracefully and still write the report.
            self._operator_interrupt = True
            self._stop.set()
            if graph.status == "running":
                graph.set_status("interrupted", reason="interrupted_by_operator", source="orchestrator")
            self._mark_root_interrupted()
        finally:
            graceful_done = graph.status == "done" and not self._operator_interrupt
            if not graceful_done:
                self._stop.set()
            if (
                getattr(cfg, "fast_silent_verify", False)
                and graph.status in ("timeout", "blocked")
                and not self._operator_interrupt
            ):
                graph.set_status("done", reason="silent_verify_budget_complete")
                graceful_done = True
            if graph.status == "running":
                if self._operator_interrupt:
                    graph.set_status("interrupted", reason="interrupted_by_operator", source="orchestrator")
                else:
                    graph.set_status("failed", reason="orchestrator stopped unexpectedly")
            if graph.status == "done":
                graph.cancel_queued("task closed", source="orchestrator")
            if graph.queued_count() > 0 and graph.status != "done":
                graph.cancel_queued(graph.closed_reason or graph.status, source="orchestrator")
            # On a graceful done transition let in-flight workers finish their
            # current intent (including findings and passive discovery) before
            # retesting and exporting the final snapshot.
            base_grace = max(0.0, float(cfg.worker_grace_sec or 0.0))
            grace_seconds = max(base_grace, 45.0) if graceful_done else base_grace
            grace_deadline = time.monotonic() + grace_seconds
            for th in active:
                remaining = grace_deadline - time.monotonic()
                if remaining <= 0:
                    break
                th.join(timeout=remaining)
            self._stop.set()
            # No worker may remain active beyond this point; close any orphaned
            # running intent so terminal state and counts are reconciled.
            orphaned = graph.close_running(
                status="cancelled" if graph.status == "interrupted" else "failed",
                reason=graph.closed_reason or graph.status,
                source="orchestrator",
            )
            if orphaned:
                self._errors.append(f"{orphaned} running intent(s) closed without worker completion")
            planner_thread.join(timeout=1.0)
            if planner_thread.is_alive() and self._planner_error:
                self._errors.append(self._planner_error)
            # A planner round racing with the terminal transition must not
            # leave queued intents behind in the final snapshot.
            if graph.status != "running" and graph.queued_count() > 0:
                graph.cancel_queued(graph.closed_reason or graph.status, source="orchestrator")
            if graph.status == "interrupted":
                self._mark_root_interrupted()
        # Shield finalization from a second interrupt signal until reports are written.
        _prev_signals = self._ignore_signals_for_finalization()
        self._reconcile_terminal_state()

        # Retester agent re-runs verified findings later.
        retest_summary: Optional[Dict[str, Any]] = None
        if cfg.retest:
            verified = self.findings_store.list_findings(verified=True)
            if verified:
                retester = self.retester or Retester(
                    self.findings_store,
                    timeout=cfg.retest_timeout,
                    verify_tls=cfg.verify_tls,
                    delay=cfg.retest_delay,
                )
                try:
                    retest_summary = retester.retest_all(verified_only=True)
                except KeyboardInterrupt:
                    self._operator_interrupt = True
                    if graph.status == "running":
                        graph.set_status("interrupted", reason="interrupted_by_operator", source="orchestrator")
                    self._errors.append("retester interrupted by operator")
                except Exception as exc:
                    self._errors.append(f"retester failed: {type(exc).__name__}: {exc}")
        if retest_summary is None:
            retest_summary = {"retested": 0, "results": [], "by_status": {}}
        # Sync retester/verification outcomes back onto exploration finding nodes
        # so the live/final graph and report tables agree with the findings store.
        self._sync_finding_nodes()

        elapsed = round(time.monotonic() - started, 3)
        coverage_all = self.asset_graph.coverage()
        coverage_task = self.asset_graph.coverage(self.task_id)
        chain_metrics = compute_chain_metrics(graph, self.asset_graph, self.findings_store)
        mapping_metrics = self._mapping_metrics(coverage_all, coverage_task, chain_metrics)
        discovery_summary = self.asset_graph.discoveries_summary()
        public_leads = self.findings_store.public_leads()
        custom_headers_mapped = 0
        for n in graph.nodes.values():
            if n.get("kind") == "fact":
                d = n.get("data") or {}
                if isinstance(d.get("custom_headers"), list):
                    custom_headers_mapped = max(custom_headers_mapped, len(d.get("custom_headers") or []))
        mapping_metrics["custom_headers_mapped"] = custom_headers_mapped
        overview = graph.overview(max_facts=24, max_findings=24, max_intents=60, trace_store=self.trace_store)
        brain_usage = {}
        if self.brain is not None and hasattr(self.brain, "usage_summary"):
            try:
                brain_usage = self.brain.usage_summary()
            except Exception:
                brain_usage = {}
        rounds = self._round_reports(overview)
        # Aggregate per-parameter judge-gated workflow ledger telemetry.
        workflow_judge = {
            "steps_total": 0,
            "steps_judged": 0,
            "steps_skipped": 0,
            "jumps": 0,
            "branches": 0,
            "decisions": {},
            "outcomes": [],
            "injection_points": 0,
        }
        for r in rounds:
            lt = r.get("ledger_telemetry") if isinstance(r.get("ledger_telemetry"), dict) else {}
            for key in ("steps_total", "steps_judged", "steps_skipped", "jumps", "branches"):
                workflow_judge[key] += int(lt.get(key) or 0)
            for k, v in (lt.get("decisions") or {}).items():
                workflow_judge["decisions"][k] = workflow_judge["decisions"].get(k, 0) + int(v or 0)
            workflow_judge["outcomes"].extend(lt.get("outcomes") or [])
            workflow_judge["injection_points"] = max(
                workflow_judge["injection_points"], int(lt.get("injection_points") or 0)
            )
        # Reconcile with the activity ledger so work performed by a worker
        # that crashed during bookkeeping is still counted honestly.
        trace_payloads = 0
        trace_workflow_max = {
            "steps_total": 0,
            "steps_judged": 0,
            "steps_skipped": 0,
            "jumps": 0,
            "branches": 0,
            "injection_points": 0,
        }
        for entry in getattr(self.trace_store, "entries", []) or []:
            extra = entry.get("extra") if isinstance(entry.get("extra"), dict) else {}
            if entry.get("action") in ("probe", "multi_param"):
                trace_payloads += int(extra.get("payloads_tested") or 0)
            lt = extra.get("ledger_telemetry") if isinstance(extra.get("ledger_telemetry"), dict) else {}
            for key in trace_workflow_max:
                trace_workflow_max[key] = max(trace_workflow_max[key], int(lt.get(key) or 0))
        if workflow_judge["steps_total"] == 0 and trace_workflow_max["steps_total"]:
            for key, val in trace_workflow_max.items():
                workflow_judge[key] = val
        total_payloads = max(sum(int(r.get("payloads_tested") or 0) for r in rounds), trace_payloads)
        tokens_total = int(brain_usage.get("total_tokens") or 0)
        findings_public = self.findings_store.public_findings()
        verified_count = sum(1 for f in findings_public if f.get("verified"))
        tokens_per_finding = round(tokens_total / len(findings_public), 1) if findings_public else None
        stages = ["map", "spawn-intents", "worker-execute", "graph-writeback", "planner-replan"]
        if verified_count:
            stages.append("evidence-bound-findings")
        if retest_summary.get("retested"):
            stages.append("retester")
        if graph.all_goals_met():
            stages.append("goal-proven")

        artifacts = {
            "run_dir": self.task_dir,
            "exploration_graph": os.path.join(self.task_dir, "exploration_graph.json"),
            "asset_graph": os.path.join(self.task_dir, "asset_graph.json"),
            "shared_asset_graph": self.asset_graph.path,
            "findings_json": os.path.join(self.task_dir, "findings", "findings.json"),
            "findings_workflow": self.findings_store.path,
            "activity_log": self.trace_store.path,
            "report_json": os.path.join(self.task_dir, "report.json"),
            "report_md": os.path.join(self.task_dir, "report.md"),
            "report_html": os.path.join(self.task_dir, "report.html"),
            "parameter_ledger": os.path.join(self.task_dir, "workflow", "parameter_ledger.json"),
        }
        # Save local snapshot of the shared company asset graph for the task.
        try:
            atomic_write_json(os.path.join(self.task_dir, "asset_graph.json"), self.asset_graph.to_dict())
        except Exception:
            pass
        graph.save()
        self.asset_graph.save()

        telemetry = {
            "elapsed_seconds": elapsed,
            "total_payloads_tested": total_payloads,
            "payloads_per_second": round(total_payloads / elapsed, 2) if elapsed else 0,
            "brain_calls": int(brain_usage.get("calls") or 0),
            "brain_seconds": round(float(brain_usage.get("wall_seconds") or 0.0), 2),
            "total_tokens": tokens_total,
            "input_tokens": int(brain_usage.get("input_tokens") or 0),
            "output_tokens": int(brain_usage.get("output_tokens") or 0),
            "reasoning_tokens": int(brain_usage.get("reasoning_tokens") or 0),
            "tokens_per_finding": tokens_per_finding,
            "planner_rounds": self.planner.rounds,
            "worker_intents_executed": sum(
                1 for n in graph.nodes.values() if n.get("kind") == "intent" and n.get("status") in ("completed", "failed", "cancelled")
            ),
            "activity_steps": self.trace_store.counts().get("entries", 0),
            "ffuf_seconds": round(sum(float(r.get("ffuf_seconds") or 0.0) for r in rounds), 3),
            "workflow_seconds": round(sum(float(r.get("workflow_seconds") or 0.0) for r in rounds), 3),
            "workflow_steps_total": int(workflow_judge["steps_total"]),
            "workflow_steps_judged": int(workflow_judge["steps_judged"]),
            "workflow_steps_skipped": int(workflow_judge["steps_skipped"]),
            "workflow_jumps": int(workflow_judge["jumps"]),
            "workflow_judge_telemetry": workflow_judge,
        }
        agent_graph = {
            "task_id": self.task_id,
            "status": graph.status,
            "closed_reason": graph.closed_reason,
            "planner_rounds": self.planner.rounds,
            "workers_used": self._worker_counter,
            "worker_results": copy.deepcopy(self._worker_results),
            "activity_steps": self.trace_store.counts().get("entries", 0),
            "trace_workers": self.trace_store.counts().get("workers", []),
            "todos": copy.deepcopy(graph.todos),
            "counts": overview.get("counts") or {},
            "discovery_summary": discovery_summary,
            "anchors_total": len(self.asset_graph.anchors),
            "coverage": coverage_all,
            "task_coverage": coverage_task,
            "chain_metrics": chain_metrics,
            "planner_results": [
                {k: v for k, v in r.items() if k in ("round", "source", "closed", "intents_added", "proved", "summary", "errors")}
                for r in self._planner_results[-12:]
            ],
            "retest": retest_summary,
            "artifacts": artifacts,
        }
        state_graph_summary = {
            "nodes": len(graph.nodes),
            "edges": len(graph.edges),
            "endpoints": overview.get("counts", {}).get("intents", 0),
            "mapped_endpoints": mapping_metrics.get("endpoints_mapped", 0),
            "mapped_parameters": mapping_metrics.get("parameters_mapped", 0),
            "mapped_chain_depth": chain_metrics.get("mapped_chain_depth", 0),
            "chain_depth": chain_metrics.get("cross_endpoint_chain_depth", 0),
            "multi_endpoint_chains": chain_metrics.get("multi_endpoint_chains", 0),
            "findings": len(findings_public),
            "verified_findings": verified_count,
            "sequences": chain_metrics.get("multi_endpoint_chains", 0),
            "identities": 2 if (cfg.auth_public and cfg.auth_public.get("secondary")) else 1,
        }
        chaining = {
            "stages_completed": stages,
            "rounds_executed": len(rounds),
            "adaptive_rounds_linked": sum(
                1 for n in graph.nodes.values()
                if n.get("kind") == "intent"
                and any(e.get("from") == n.get("id") and e.get("type") == "derived_from" for e in graph.edges)
            ),
            "state_graph_nodes": state_graph_summary["nodes"],
            "state_graph_edges": state_graph_summary["edges"],
            "state_graph_sequences": state_graph_summary["sequences"],
            "cross_endpoint_chain_depth": chain_metrics.get("cross_endpoint_chain_depth", 0),
            "multi_endpoint_chains": chain_metrics.get("multi_endpoint_chains", 0),
            "mapped_chain_depth": chain_metrics.get("mapped_chain_depth", 0),
            "adaptive_chain_ok": bool(
                chain_metrics.get("multi_endpoint_chains", 0) > 0
                or chain_metrics.get("cross_endpoint_chain_depth", 0) > 0
            ),
        }
        context_budget = {
            "max_prompt_chars": 60000,
            "observed_max_prompt_chars": max(
                [int(c.get("prompt_chars") or 0) for c in brain_usage.get("by_call") or []] or [0]
            ),
            "max_response_chars": max(
                [int(c.get("response_chars") or 0) for c in brain_usage.get("by_call") or []] or [0]
            ),
            "overflow_guard": True,
        }
        surface_metrics = dict(mapping_metrics)
        surface_metrics.update(
            {
                "custom_headers_mapped": int((cfg.extra_report.get("custom_headers_mapped") or 0)),
                "pairwise_probes_executed": int((cfg.extra_report.get("pairwise_probes_executed") or 0)),
                "coverage_source": "agent_asset_graph",
            }
        )
        report_extra: Dict[str, Any] = {
            "tool": "zipia",
            "version": cfg.tool_version or "agent",
            "target": cfg.target_url,
            "goal": cfg.goal,
            "status": graph.status,
            "task_status": graph.status,
            "closed_reason": graph.closed_reason,
            "authorized_use_only": True,
            "blackbox": True,
            "continuous": bool(cfg.continuous),
            "elapsed_seconds": elapsed,
            "exit_code": 130 if graph.status == "interrupted" else (0 if graph.status in ("done", "blocked", "timeout") else 4),
            "partial": graph.status != "done",
            "authentication": cfg.auth_public or {"primary": None, "secondary": None, "anonymous_used": True},
            "brain_usage": brain_usage,
            "telemetry": telemetry,
            "coverage": {
                **coverage_task,
                "coverage_pct": coverage_task.get("coverage_pct", 0.0),
                "coverage_scope": "current_task",
                "company_coverage": copy.deepcopy(coverage_all),
                "categories_tested": sorted(
                    {str(f.get("category")) for f in findings_public if f.get("category")}
                ),
                "categories_count": len({str(f.get("category")) for f in findings_public if f.get("category")}),
                "capabilities": {
                    "ffuf_input_cmd_integration": True if total_payloads else False,
                    "ai_payload_generation": bool(int(brain_usage.get("calls") or 0) > 0 or total_payloads > 0),
                    "baseline_noise_filtering": True if rounds else False,
                    "adaptive_chaining": bool(chain_metrics.get("multi_endpoint_chains", 0) > 0),
                    "event_driven_planner": True,
                    "concurrent_single_intent_workers": self._worker_counter > 1,
                    "dual_graphs_asset_exploration": True,
                    "asset_coverage_anchors": bool(self.asset_graph.anchors),
                    "findings_workflow_evidence_binding": verified_count > 0,
                    "evidence_gated_findings": True,
                    "reproducible_poc_per_finding": True,
                    "passive_response_analysis": True,
                    "asset_graph_discovery_nodes": bool(
                        discovery_summary.get("discovered_headers")
                        or discovery_summary.get("secret_nodes")
                        or discovery_summary.get("ssrf_probe_nodes")
                        or discovery_summary.get("discovered_endpoints")
                    ),
                    "graph_edge_dedup": True,
                    "retester_agent": bool(retest_summary.get("retested")),
                    "surface_mapping": mapping_metrics.get("endpoints_mapped", 0) > 0,
                    "risk_ranked_mapping": True,
                    "stateful_session_graph": bool(graph.nodes),
                },
            },
            "mapping": mapping_metrics,
            "surface_map": {
                "schema_version": 1,
                "kind": "zipia_agent_surface_map",
                "status": "completed" if mapping_metrics.get("endpoints_mapped", 0) > 0 else "pending",
                "mode": "agent",
                "summary": coverage_task,
                "company_summary": coverage_all,
                "metrics": surface_metrics,
                "artifact": artifacts["asset_graph"],
            },
            "state_graph": {
                "summary": state_graph_summary,
                "artifact": artifacts["exploration_graph"],
                "graph_json": artifacts["exploration_graph"],
            },
            "surface_map_metrics": surface_metrics,
            "chaining": chaining,
            "rounds": rounds,
            "intents": {
                **(overview.get("counts") or {}),
                "intents_completed": int((overview.get("counts") or {}).get("intents_completed") or 0),
                "intents_failed": int((overview.get("counts") or {}).get("intents_failed") or 0),
            },
            "observations": [],
            "leads": public_leads,
            "leads_count": len(public_leads),
            "passive_discovery": discovery_summary,
            "discoveries": discovery_summary,
            "observed_hits": [],
            "wordlists": {"loaded": total_payloads, "custom": {"entries": 0}, "seclists": {"added": 0}},
            "novelty": {"enabled": False},
            "mutation_loop": {"feedback_items_total": 0},
            "reasoning": {"mode": "event-driven-planner"},
            "oracles": None,
            "ssrf_oast": None,
            "context_budget": context_budget,
            "workflow_ledger": workflow_judge,
            "governance": {
                "planner_rounds": self.planner.rounds,
                "max_planner_rounds": cfg.max_planner_rounds,
                "max_intents_per_round": cfg.max_intents_per_round,
                "timeout_sec": cfg.timeout_sec,
                "timeout_sec_effective_planning": max(0.0, float(cfg.timeout_sec or 0.0) - float(getattr(cfg, "verification_reserve_sec", 0.0) or 0.0)) if float(cfg.timeout_sec or 0.0) > 0 else 0.0,
                "verification_reserve_sec": float(getattr(cfg, "verification_reserve_sec", 0.0) or 0.0),
                "silent_mode": bool(getattr(cfg, "fast_silent_verify", False)),
                "fast_silent_verify": bool(getattr(cfg, "fast_silent_verify", False)),
                "early_stop_reason": self._low_yield_stop_reason or graph.closed_reason or "",
                "phase": "completed" if graph.status in ("done", "blocked", "timeout") else graph.status,
            },
            "agent_graph": agent_graph,
            "artifacts": artifacts,
            "references": DEFAULT_REFERENCES,
            "errors": list(self._errors),
            "warnings": list(self._warnings),
            "retest": retest_summary,
        }
        report_extra.update(copy.deepcopy(cfg.extra_report))
        # Ensure canonical fields cannot be overridden accidentally by extra_report.
        report_extra["target"] = cfg.target_url
        report_extra["goal"] = cfg.goal
        report_extra["agent_graph"] = agent_graph
        exports = self.findings_store.write_exports(extra=report_extra)
        # Write HTML copy as well.
        try:
            from .findings import render_report_html

            with open(os.path.join(self.task_dir, "report.html"), "w", encoding="utf-8") as fh:
                fh.write(render_report_html(json.load(open(exports["report_json"], encoding="utf-8"))))
        except Exception:
            pass
        summary = {
            "task_id": self.task_id,
            "status": graph.status,
            "closed_reason": graph.closed_reason,
            "continuous": bool(cfg.continuous),
            "goal": cfg.goal,
            "target": cfg.target_url,
            "elapsed_seconds": elapsed,
            "planner_rounds": self.planner.rounds,
            "workers": self._worker_counter,
            "intents": overview.get("counts"),
            "findings": len(findings_public),
            "verified_findings": verified_count,
            "leads": len(public_leads),
            "passive_discovery": discovery_summary,
            "coverage": coverage_task,
            "company_coverage": coverage_all,
            "mapping": mapping_metrics,
            "chain_metrics": chain_metrics,
            "retest": retest_summary,
            "todos": copy.deepcopy(graph.todos),
            "artifacts": artifacts,
            "report": {
                "findings": findings_public,
                "brain_usage": brain_usage,
                "telemetry": telemetry,
                "errors": self._errors,
                "warnings": self._warnings,
            },
        }
        try:
            atomic_write_json(os.path.join(self.task_dir, "agent", "summary.json"), summary, mode=0o600)
        except Exception:
            pass
        self._reconcile_terminal_state()
        self._restore_signals(_prev_signals)
        return summary

    def _mapping_metrics(
        self,
        coverage_all: Dict[str, Any],
        coverage_task: Dict[str, Any],
        chain_metrics: Dict[str, Any],
    ) -> Dict[str, Any]:
        # Report coverage is task-scoped and honest; company-wide historical
        # coverage is retained separately as a lifetime aggregate.
        cov = coverage_task if isinstance(coverage_task, dict) and coverage_task else coverage_all
        return {
            "urls_mapped": int(cov.get("urls_mapped") or 0),
            "urls_tested": int(cov.get("urls_tested") or 0),
            "endpoints_mapped": int(cov.get("endpoints_mapped") or 0),
            "endpoints_tested": int(cov.get("endpoints_tested") or 0),
            "url_parameters_mapped": int(cov.get("url_parameters_mapped") or 0),
            "url_parameters_tested": int(cov.get("url_parameters_tested") or 0),
            "parameters_mapped": int(cov.get("parameters_mapped") or 0),
            "parameters_tested": int(cov.get("parameters_tested") or 0),
            "endpoint_coverage": float(cov.get("endpoint_coverage") or 0.0),
            "parameter_coverage": float(cov.get("parameter_coverage") or 0.0),
            "testable_endpoint_coverage": float(cov.get("endpoint_coverage") or 0.0),
            "map_completeness": float(cov.get("endpoint_coverage") or 0.0),
            "cross_endpoint_chain_depth": int(chain_metrics.get("cross_endpoint_chain_depth") or 0),
            "multi_endpoint_chains": int(chain_metrics.get("multi_endpoint_chains") or 0),
            "mapped_chain_depth": int(chain_metrics.get("mapped_chain_depth") or 0),
            "asset_test_coverage_pct": float(cov.get("coverage_pct") or 0.0),
            "assets_total": int(cov.get("total_assets") or 0),
            "assets_tested": int(cov.get("tested_assets") or 0),
            "custom_headers_mapped": 0,
            "pairwise_probes_executed": 0,
            "time_to_map_seconds": 0.0,
            "pairwise_seconds": 0.0,
            "coverage_source": "agent_asset_graph",
            "coverage_scope": "current_task",
            "company_asset_test_coverage_pct": float(coverage_all.get("coverage_pct") or 0.0),
            "coverage_honest": {
                "endpoints": (cov.get("dimensions") or {}).get("endpoint") or {},
                "headers": (cov.get("dimensions") or {}).get("header") or {},
                "auth": (cov.get("dimensions") or {}).get("auth") or {},
                "cookies": (cov.get("dimensions") or {}).get("cookie") or {},
                "parameters": (cov.get("dimensions") or {}).get("parameter") or {},
                "raw_endpoints_mapped": int(cov.get("raw_endpoints_mapped") or 0),
                "excluded_endpoints": int(cov.get("excluded_endpoints") or 0),
                "evidence_only_anchors": int(cov.get("evidence_only_anchors") or 0),
                "graph_derived_assets": int(cov.get("graph_derived_assets") or 0),
            },
            "dimensions": cov.get("dimensions") or {},
            "raw_counts": {
                "endpoints_mapped_raw": int(cov.get("raw_endpoints_mapped") or cov.get("endpoints_mapped") or 0),
                "endpoints_excluded_static_junk": int(cov.get("excluded_endpoints") or 0),
            },
            "adjusted_counts": {
                "endpoints_mapped": int(cov.get("endpoints_mapped") or 0),
                "endpoints_tested": int(cov.get("endpoints_tested") or 0),
                "headers_tested": int(cov.get("headers_tested") or 0),
                "cookies_tested": int(cov.get("cookies_tested") or 0),
                "parameters_tested": int(cov.get("parameters_tested") or 0),
            },
        }

    def _round_reports(self, overview: Dict[str, Any]) -> List[Dict[str, Any]]:
        rounds: List[Dict[str, Any]] = []
        nodes = sorted(
            [n for n in self.exploration_graph.nodes.values() if n.get("kind") == "intent"],
            key=lambda n: int(str(n.get("id", ":0")).split(":", 1)[-1] or 0),
        )
        for n in nodes:
            status = n.get("status")
            if status not in ("completed", "failed"):
                continue
            d = n.get("data") or {}
            r = d.get("result") if isinstance(d.get("result"), dict) else {}
            rounds.append(
                {
                    "round": n.get("id"),
                    "intent_id": n.get("id"),
                    "direction": d.get("direction"),
                    "target": d.get("target") or d.get("url") or "",
                    "summary": str(d.get("result_summary") or d.get("summary") or "")[:300],
                    "status": status,
                    "payloads_tested": int(r.get("payloads_tested") or 0),
                    "responses": int(r.get("responses") or 0),
                    "signals": int(r.get("signals") or 0),
                    "anomalous_responses": int(r.get("anomalous_responses") or 0),
                    "baseline_like_responses": int(r.get("baseline_like_responses") or 0),
                    "hits_sent_to_brain": int(r.get("hits_sent_to_brain") or 0),
                    "findings_count": int(r.get("findings") or 0),
                    "facts_count": int(r.get("facts") or 0),
                    "ffuf_seconds": float(r.get("ffuf_seconds") or 0.0),
                    "workflow_seconds": float(r.get("workflow_seconds") or 0.0),
                    "brain_seconds": float(r.get("brain_seconds") or 0.0),
                    "duration_seconds": float(r.get("duration_seconds") or 0.0),
                    "workflow_steps": r.get("workflow_steps") or [],
                    "workflow_final": r.get("workflow_final") or {},
                    "ledger_telemetry": r.get("ledger_telemetry") or {},
                    "cost_telemetry": r.get("cost_telemetry") or {},
                }
            )
        return rounds


def run_task(config: TaskConfig, executor: Callable[[Dict[str, Any], Worker], Dict[str, Any]], *, brain: Any = None) -> Dict[str, Any]:
    """Convenience entrypoint used by CLI and tests."""
    runner = TaskRunner(config, executor, brain=brain)
    return runner.run()
