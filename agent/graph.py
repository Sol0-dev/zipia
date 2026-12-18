"""Dual graphs for Zipia agent runs.

AssetGraph (shared per company):
    root_domain -> subdomain -> service -> app -> endpoint

ExplorationGraph (per task):
    goal -> intent -> fact -> finding
    edges: spawns / derived_from / yields / proves

Anchors live on the asset graph and connect exploration nodes to asset nodes so
asset test coverage can be computed across tasks.  TraceStore keeps per-step
worker activity searchable across concurrent workers.
"""
from __future__ import annotations

import copy
import datetime as dt
import hashlib
import json
import os
import re
import threading
import time
import uuid
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qsl, urlparse

KIND_HIERARCHY = ("root_domain", "subdomain", "service", "app", "endpoint")
# Claim leases: a busy worker renews its intent lease well before it expires;
# a crashed worker's claim expires and the intent goes back to the frontier.
DEFAULT_INTENT_CLAIM_TTL_SEC = 90.0
DEFAULT_INTENT_HEARTBEAT_INTERVAL_SEC = 15.0
EDGE_FOR_CHILD = {
    "subdomain": "has_subdomain",
    "service": "exposes_service",
    "app": "hosts_app",
    "endpoint": "has_endpoint",
}
# Evidence-only anchors (kind="evidence") document artifacts but do NOT count
# as actively tested coverage.
TESTED_ANCHOR_KINDS = ("tested", "verified", "proven")

STATIC_ASSET_EXTENSIONS = (
    ".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp",
    ".ico", ".bmp", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".webm",
    ".mp3", ".wav", ".ogg", ".pdf", ".zip", ".tar", ".gz", ".br", ".wasm",
)
API_HINT_RE = re.compile(r"(?i)(?:^|/)(?:api|rest|graphql|gql|v\d+|ajax|rpc|json|internal|admin)(?:/|$)")
SELF_GENERATED_MARKERS = (
    "__zipia", "zipia_probe", "zipia-probe", "zipia_", "/probe/", "/canary/",
    "fuZZ".lower() + "=", "fuzz=",
)
PAYLOAD_PARAM_MARKERS = ("__zipia", "fuzz", "%", "<", ">", "'", '"', "{", "}", "../", ";", "|", "`")


def is_static_asset_path(path: str) -> bool:
    clean = (str(path or "").split("?", 1)[0] or "").lower()
    return any(clean.endswith(ext) for ext in STATIC_ASSET_EXTENSIONS)


def is_self_generated_probe_path(path: str) -> bool:
    low = str(path or "").lower()
    if not low:
        return False
    if any(marker in low for marker in SELF_GENERATED_MARKERS):
        return True
    if "/fu" + "zz" in low or "%3cscript" in low or "<script" in low or "etc/passwd" in low:
        return True
    if re.search(r"(?:^|/)__", low):
        return True
    return False


def is_payload_named_param(name: str) -> bool:
    raw = str(name or "")
    if not raw:
        return False
    low = raw.lower()
    if len(raw) > 60:
        return True
    if any(marker in low for marker in PAYLOAD_PARAM_MARKERS):
        return True
    if re.search(r"[^A-Za-z0-9_.\-\[\]]", raw):
        return True
    return False


def classify_endpoint_node(node: Dict[str, Any]) -> str:
    path = str(node.get("path") or "")
    label = str(node.get("label") or "")
    if is_static_asset_path(path):
        return "static"
    if is_self_generated_probe_path(path) or is_self_generated_probe_path(label):
        return "self_generated"
    if (path or "/") == "/":
        return "root"
    if len(path) > 240:
        return "junk"
    return "real"


def endpoint_priority(node: Dict[str, Any]) -> int:
    """Priority score for real JS/API-discovered endpoints over junk/static."""
    cls = classify_endpoint_node(node)
    if cls in ("static", "self_generated", "junk"):
        return 0
    score = 5
    source = str(node.get("source") or node.get("discovered_from") or "").lower()
    path = str(node.get("path") or "")
    if cls == "root":
        score = 1
    if API_HINT_RE.search(path):
        score += 3
    if node.get("is_api"):
        score += 3
    if "js" in source or "api" in source or "discovered" in source:
        score += 2
    if node.get("params") or node.get("discovered_params") or node.get("query_params"):
        score += 1
    if node.get("discovered") and not node.get("tested"):
        score += 1
    return min(10, score)


def rank_endpoint_nodes(nodes: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    items = [n for n in nodes if isinstance(n, dict) and n.get("kind") == "endpoint"]
    items.sort(key=lambda n: (endpoint_priority(n), int(n.get("risk_score") or 0), str(n.get("path") or "")), reverse=True)
    return items


def utcnow() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def atomic_write_json(path: str, data: Any, mode: Optional[int] = None) -> None:
    """Write JSON via tmp + fsync + atomic rename so restarts never see partial files."""
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}.{threading.get_ident()}"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        if mode is not None:
            os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def cleanup_stale_temp_files(directory: str, *, max_age_seconds: float = 300.0) -> int:
    """Remove stale ``*.tmp.*`` atomic-write leftovers from a run/company dir."""
    removed = 0
    try:
        if not directory or not os.path.isdir(directory):
            return 0
        now = time.time()
        for name in os.listdir(directory):
            if ".tmp." not in name and not name.startswith("."):
                continue
            if name.startswith(".") and ".tmp" not in name:
                continue
            path = os.path.join(directory, name)
            try:
                if not os.path.isfile(path):
                    continue
                age = now - os.path.getmtime(path)
                if max_age_seconds is not None and age < float(max_age_seconds):
                    continue
                os.unlink(path)
                removed += 1
            except OSError:
                continue
    except Exception:
        return removed
    return removed


def normalize_endpoint_template(raw: str) -> Tuple[str, str]:
    """Return ``(host[:port], path_template)`` using Zipia's intent normalization.

    Numeric path segments and the FUZZ placeholder collapse to ``{id}`` so
    ``/api/user/1`` and ``/api/user/2`` share one template.  Reused by the
    exploration graph intent dedup key and the knowledge vault PoC fingerprint.
    """
    text = str(raw or "").strip()
    if not text:
        return "", "/"
    try:
        p = urlparse(text)
        host = (p.hostname or "").lower()
        port = p.port
        if port and not ((p.scheme == "http" and port == 80) or (p.scheme == "https" and port == 443)):
            host = f"{host}:{port}"
        segments = [s for s in re.sub(r"/+", "/", p.path or "/").split("/")]
        norm_segments = []
        for seg in segments:
            if not seg:
                continue
            if seg.upper() == "FUZZ" or seg.isdigit():
                norm_segments.append("{id}")
            else:
                norm_segments.append(seg)
        path = "/" + "/".join(norm_segments)
        return host, path
    except Exception:
        return "", "/" + text.strip("/")[:200]


def _slug(value: str) -> str:
    text = re.sub(r"[^A-Za-z0-9_.-]+", "-", str(value or "default")).strip("-.")
    return text[:96] or "default"


def _node_id(kind: str, key: str) -> str:
    digest = hashlib.sha1(key.encode("utf-8", "replace")).hexdigest()[:12]
    return f"{kind}:{digest}"


def _host_root_domain(host: str) -> str:
    host = host.lower().strip(".")
    try:
        import ipaddress

        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    parts = [p for p in host.split(".") if p]
    if len(parts) <= 2:
        return host
    # Common two-label public suffixes (keeps the model deterministic and simple).
    if len(parts[-1]) == 2 and parts[-2] in ("co", "com", "net", "org", "gov", "edu", "ac"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


class AssetGraph:
    """Shared per-company asset graph plus exploration<->asset anchors."""

    def __init__(self, path: str, company: str = "default", autosave: bool = True) -> None:
        self.path = os.path.abspath(path)
        self.company = company or "default"
        self.autosave = autosave
        self._lock = threading.RLock()
        self.nodes: Dict[str, Dict[str, Any]] = {}
        self.edges: List[Dict[str, Any]] = []
        self.anchors: List[Dict[str, Any]] = []
        self.created_at = utcnow()
        self.updated_at = self.created_at
        self._load()

    def _load(self) -> None:
        if not os.path.exists(self.path):
            return
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except Exception:
            return
        if not isinstance(data, dict):
            return
        self.company = str(data.get("company") or self.company)
        self.nodes = data.get("nodes") if isinstance(data.get("nodes"), dict) else {}
        self.edges = data.get("edges") if isinstance(data.get("edges"), list) else []
        self.anchors = data.get("anchors") if isinstance(data.get("anchors"), list) else []
        self.created_at = str(data.get("created_at") or self.created_at)
        self.updated_at = str(data.get("updated_at") or self.updated_at)

    def to_dict(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "schema_version": 1,
                "kind": "zipia_asset_graph",
                "company": self.company,
                "created_at": self.created_at,
                "updated_at": self.updated_at,
                "nodes": copy.deepcopy(self.nodes),
                "edges": copy.deepcopy(self.edges),
                "anchors": copy.deepcopy(self.anchors),
            }

    def save(self) -> None:
        with self._lock:
            self.updated_at = utcnow()
            if self.autosave:
                atomic_write_json(self.path, self.to_dict())

    def _changed(self) -> None:
        self.updated_at = utcnow()
        if self.autosave:
            atomic_write_json(self.path, self.to_dict())

    def add_node(
        self,
        kind: str,
        label: str,
        parent_id: Optional[str] = None,
        edge_type: Optional[str] = None,
        **attrs: Any,
    ) -> str:
        with self._lock:
            label = str(label).strip() or "unknown"
            node_key = str(attrs.pop("key", "") or label)
            nid = str(attrs.pop("id", "") or _node_id(kind, node_key))
            existing = self.nodes.get(nid)
            if existing is None:
                node = {
                    "id": nid,
                    "kind": kind,
                    "label": label[:300],
                    "created_at": utcnow(),
                    "updated_at": utcnow(),
                }
                node.update({k: v for k, v in attrs.items() if v is not None})
                self.nodes[nid] = node
            else:
                existing["updated_at"] = utcnow()
                existing["label"] = existing.get("label") or label[:300]
                for k, v in attrs.items():
                    if v is None:
                        continue
                    if k == "params" and isinstance(v, list):
                        merged = list(existing.get("params") or [])
                        seen_params = {
                            (str(p.get("name") or ""), str(p.get("location") or ""))
                            for p in merged
                            if isinstance(p, dict)
                        }
                        for p in v:
                            if not isinstance(p, dict) or not p.get("name"):
                                continue
                            key = (str(p.get("name")), str(p.get("location") or "query"))
                            if key not in seen_params:
                                seen_params.add(key)
                                merged.append(p)
                        existing["params"] = merged
                    else:
                        existing[k] = v
            if parent_id and parent_id in self.nodes:
                etype = edge_type or EDGE_FOR_CHILD.get(kind, "contains")
                edge = {"from": parent_id, "to": nid, "type": etype}
                if edge not in self.edges:
                    self.edges.append(edge)
            self._changed()
            return nid

    def ensure_url_ancestry(
        self,
        url: str,
        method: str = "GET",
        *,
        params: Optional[List[Any]] = None,
        source: str = "",
        **endpoint_attrs: Any,
    ) -> Dict[str, Any]:
        """Create/reuse root_domain -> subdomain -> service -> app -> endpoint."""
        parsed = urlparse(str(url or ""))
        scheme = (parsed.scheme or "http").lower()
        host = (parsed.hostname or parsed.netloc or "unknown").lower().strip(".")
        port = parsed.port or (443 if scheme == "https" else 80)
        root = _host_root_domain(host)
        origin = f"{scheme}://{host}:{port}"
        path = parsed.path or "/"
        method = str(method or "GET").upper()
        query_params: List[str] = []
        if parsed.query:
            for part in parsed.query.split("&"):
                if "=" in part:
                    name = part.split("=", 1)[0].strip()
                    if name and name not in query_params:
                        query_params.append(name)
        with self._lock:
            root_id = self.add_node(
                "root_domain",
                root,
                key=f"root|{root}",
                domain=root,
            )
            sub_id = self.add_node(
                "subdomain",
                host,
                parent_id=root_id,
                key=f"sub|{host}",
                hostname=host,
                root_domain=root,
            )
            svc_id = self.add_node(
                "service",
                origin,
                parent_id=sub_id,
                key=f"svc|{origin}",
                scheme=scheme,
                host=host,
                port=port,
                origin=origin,
            )
            app_id = self.add_node(
                "app",
                origin,
                parent_id=svc_id,
                key=f"app|{origin}",
                origin=origin,
                host=host,
                scheme=scheme,
            )
            ep_label = f"{method} {path}"
            ep_attrs: Dict[str, Any] = {
                "method": method,
                "path": path,
                "url": str(url),
                "host": host,
                "scheme": scheme,
                "port": port,
                "origin": origin,
                "query_params": query_params,
            }
            if params is not None:
                ep_attrs["params"] = copy.deepcopy(params)
            if source:
                ep_attrs["source"] = source
            for k, v in endpoint_attrs.items():
                if v is not None:
                    ep_attrs[k] = v
            ep_id = self.add_node(
                "endpoint",
                ep_label,
                parent_id=app_id,
                key=f"ep|{method}|{origin}|{path}",
                **ep_attrs,
            )
            return {
                "root_domain": root_id,
                "subdomain": sub_id,
                "service": svc_id,
                "app": app_id,
                "endpoint": ep_id,
                "ids": [root_id, sub_id, svc_id, app_id, ep_id],
                "url": str(url),
                "method": method,
                "path": path,
                "origin": origin,
                "host": host,
            }

    def endpoint_node_id(self, url: str, method: str = "GET") -> str:
        parsed = urlparse(str(url or ""))
        scheme = (parsed.scheme or "http").lower()
        host = (parsed.hostname or parsed.netloc or "unknown").lower().strip(".")
        port = parsed.port or (443 if scheme == "https" else 80)
        origin = f"{scheme}://{host}:{port}"
        path = parsed.path or "/"
        return _node_id("endpoint", f"ep|{str(method or 'GET').upper()}|{origin}|{path}")

    def record_response_discoveries(
        self,
        analysis: Dict[str, Any],
        *,
        request: Optional[Dict[str, Any]] = None,
        response: Optional[Dict[str, Any]] = None,
        task_id: str = "",
        worker_id: str = "",
        source: str = "passive",
    ) -> Dict[str, Any]:
        """Persist passive response-analysis results into the asset graph.

        Returns only *new* discoveries so callers can queue planner intents
        without re-queuing known endpoints/parameters/cookies.
        """
        req = request if isinstance(request, dict) else {}
        resp = response if isinstance(response, dict) else {}
        result: Dict[str, Any] = {
            "new_endpoints": [],
            "new_parameters": [],
            "new_jwt_cookies": [],
            "new_secrets": [],
            "new_ssrf_probes": [],
            "custom_headers_added": 0,
            "cookies_added": 0,
            "parameters_added": 0,
        }
        req_url = str(req.get("url") or resp.get("url") or analysis.get("endpoint") or "")
        if not req_url.startswith(("http://", "https://")):
            return result
        method = str(req.get("method") or "GET").upper()
        now = utcnow()
        with self._lock:
            try:
                anc = self.ensure_url_ancestry(
                    req_url,
                    method=method,
                    source=source,
                    last_seen_run=task_id,
                    last_seen_at=now,
                )
            except Exception:
                return result
            ep_id = anc["endpoint"]
            ep = self.nodes.get(ep_id)
            if not ep:
                return result
            endpoint_url = f"{anc.get('origin')}{anc.get('path')}"
            request_id = ""
            for hk, hv in (resp.get("headers") or {}).items():
                if str(hk).lower() == "x-request-id":
                    request_id = str(hv)[:120]
                    break

            # Custom response headers -> discovered_headers on endpoint node.
            headers_list = list(ep.get("discovered_headers") or [])
            h_seen = {
                (str(h.get("name") or "").lower(), str(h.get("value_hash") or ""))
                for h in headers_list
                if isinstance(h, dict)
            }
            for h in analysis.get("custom_headers") or []:
                if not isinstance(h, dict) or not h.get("name"):
                    continue
                key = (str(h.get("name")).lower(), str(h.get("value_hash") or ""))
                if key in h_seen:
                    continue
                h_seen.add(key)
                headers_list.append(
                    {
                        "name": str(h.get("name"))[:120],
                        "value": str(h.get("value") or "")[:240],
                        "value_hash": str(h.get("value_hash") or ""),
                        "redacted": bool(h.get("redacted")),
                        "first_seen_run": task_id,
                        "first_seen_at": now,
                        "example_request_id": request_id,
                        "endpoint": endpoint_url,
                    }
                )
                result["custom_headers_added"] += 1
            if len(headers_list) > 80:
                headers_list = headers_list[-80:]
            ep["discovered_headers"] = headers_list

            # Cookies -> cookies on endpoint node; JWT role cookies queue authz.
            cookie_list = list(ep.get("cookies") or [])
            c_seen = {
                (str(c.get("name") or "").lower(), str(c.get("value_hash") or ""))
                for c in cookie_list
                if isinstance(c, dict)
            }
            for c in analysis.get("cookies") or []:
                if not isinstance(c, dict) or not c.get("name"):
                    continue
                key = (str(c.get("name")).lower(), str(c.get("value_hash") or ""))
                if key in c_seen:
                    continue
                c_seen.add(key)
                item = {
                    "name": str(c.get("name"))[:120],
                    "flags": dict(c.get("flags") or {}),
                    "looks_like": str(c.get("looks_like") or "unknown"),
                    "value_hash": str(c.get("value_hash") or ""),
                    "last4": str(c.get("last4") or ""),
                    "redacted_value": str(c.get("redacted_value") or ""),
                    "first_seen_run": task_id,
                    "endpoint": endpoint_url,
                }
                if isinstance(c.get("decoded_claims"), dict):
                    item["decoded_claims"] = copy.deepcopy(c["decoded_claims"])
                cookie_list.append(item)
                result["cookies_added"] += 1
                claims = item.get("decoded_claims") or {}
                if item["looks_like"] == "jwt" and claims.get("role_claims"):
                    result["new_jwt_cookies"].append(
                        {
                            "cookie": item["name"],
                            "endpoint_url": endpoint_url,
                            "method": method,
                            "role_claims": list(claims.get("role_claims") or []),
                            "claim_names": list(claims.get("claim_names") or []),
                        }
                    )
            if len(cookie_list) > 50:
                cookie_list = cookie_list[-50:]
            ep["cookies"] = cookie_list

            # Parameters -> discovered_params; new ones queue fuzz intents.
            known_params = {
                (str(p.get("name") or "").lower(), str(p.get("location") or "query").lower())
                for p in (ep.get("params") or [])
                if isinstance(p, dict)
            }
            disc_params = list(ep.get("discovered_params") or [])
            p_seen = {
                (str(p.get("name") or "").lower(), str(p.get("location") or "query").lower())
                for p in disc_params
                if isinstance(p, dict)
            }
            for p in analysis.get("parameters") or []:
                if not isinstance(p, dict) or not p.get("name"):
                    continue
                loc = str(p.get("location") or "query").lower()
                key = (str(p.get("name")).lower(), loc)
                if key in p_seen:
                    continue
                p_seen.add(key)
                entry = {
                    "name": str(p.get("name"))[:80],
                    "location": loc,
                    "source": str(p.get("source") or "passive")[:40],
                    "type_guess": str(p.get("type_guess") or "string")[:30],
                    "first_seen_run": task_id,
                    "endpoint": endpoint_url,
                }
                disc_params.append(entry)
                result["parameters_added"] += 1
                if key not in known_params:
                    result["new_parameters"].append(
                        {
                            "name": entry["name"],
                            "location": loc,
                            "url": endpoint_url,
                            "method": method,
                            "source": entry["source"],
                        }
                    )
            if len(disc_params) > 100:
                disc_params = disc_params[-100:]
            ep["discovered_params"] = disc_params

            # New same-origin endpoints/API routes -> new endpoint nodes.
            current_ep = self.endpoint_node_id(req_url, method)
            for e in analysis.get("endpoints") or []:
                if not isinstance(e, dict) or not e.get("url"):
                    continue
                e_url = str(e["url"])
                e_method = str(e.get("method") or "GET").upper()
                try:
                    eid = self.endpoint_node_id(e_url, e_method)
                except Exception:
                    continue
                if eid == current_ep or eid in self.nodes:
                    continue
                try:
                    e_anc = self.ensure_url_ancestry(
                        e_url,
                        method=e_method,
                        source=str(e.get("source") or source),
                        discovered=True,
                        discovered_from=str(e.get("source") or source),
                        first_seen_run=task_id,
                        first_seen_at=now,
                        discovered_by_worker=worker_id,
                        is_api=bool(e.get("is_api")),
                    )
                except Exception:
                    continue
                result["new_endpoints"].append(
                    {
                        "url": e_url,
                        "method": e_method,
                        "path": e.get("path") or urlparse(e_url).path or "/",
                        "source": e.get("source") or source,
                        "is_api": bool(e.get("is_api")),
                        "asset_id": e_anc.get("endpoint") or eid,
                    }
                )

            # Secret nodes: hash + last4 only, never raw values.
            for sec in analysis.get("secrets") or []:
                if not isinstance(sec, dict) or not sec.get("value_hash"):
                    continue
                vh = str(sec.get("value_hash"))
                existing_secret = None
                for nid, n in self.nodes.items():
                    if n.get("kind") == "secret" and str(n.get("value_hash") or "") == vh:
                        existing_secret = n
                        break
                loc = dict(sec.get("location") or {})
                loc["endpoint"] = loc.get("endpoint") or endpoint_url
                loc["worker_id"] = worker_id
                if existing_secret is not None:
                    locs = list(existing_secret.get("locations") or [])
                    loc_key = (str(loc.get("endpoint")), str(loc.get("where")), str(loc.get("offset")))
                    if not any((str(x.get("endpoint")), str(x.get("where")), str(x.get("offset"))) == loc_key for x in locs):
                        locs.append(loc)
                    existing_secret["locations"] = locs[-20:]
                    existing_secret["last_seen_run"] = task_id
                    existing_secret["updated_at"] = now
                    continue
                sid = self.add_node(
                    "secret",
                    f"{sec.get('secret_type') or sec.get('type') or 'secret'} {sec.get('redacted_value')}",
                    parent_id=ep_id,
                    key=f"secret|{vh}",
                    secret_type=str(sec.get("secret_type") or sec.get("type") or "secret"),
                    pattern_matched=str(sec.get("pattern_matched") or ""),
                    entropy_score=float(sec.get("entropy_score") or 0.0),
                    location=loc,
                    locations=[loc],
                    redacted_value=str(sec.get("redacted_value") or f"sha256:{vh}"),
                    value_hash=vh,
                    last4=str(sec.get("last4") or ""),
                    length=int(sec.get("length") or 0),
                    first_seen_run=task_id,
                    first_seen_at=now,
                )
                result["new_secrets"].append(
                    {"id": sid, "secret_type": sec.get("secret_type"), "value_hash": vh, "endpoint": endpoint_url}
                )

            # SSRF probe nodes: supporting signals vs OOB-confirmed proof.
            rank = {"suspected": 1, "likely": 2, "confirmed": 3}
            for probe in analysis.get("ssrf_probes") or analysis.get("ssrf_indicators") or []:
                if not isinstance(probe, dict):
                    continue
                payload = str(probe.get("target_payload") or "")[:300]
                injection = str(probe.get("injection_point") or "unknown")[:80]
                sig = str(probe.get("signal_type") or "in_band_reflected")
                conf = str(probe.get("confidence") or "suspected")
                pkey = _node_id("ssrf_probe", f"ssrf|{injection}|{payload}")
                existing = self.nodes.get(pkey)
                if existing is not None:
                    old_conf = str(existing.get("confidence") or "suspected")
                    if rank.get(conf, 0) > rank.get(old_conf, 0):
                        existing["confidence"] = conf
                        existing["signal_type"] = sig
                    sigs = list(existing.get("signals") or [])
                    entry = {"signal_type": sig, "confidence": conf, "detail": str(probe.get("detail") or "")[:400], "evidence_ref": str(probe.get("evidence_ref") or "")[:200]}
                    if entry not in sigs:
                        sigs.append(entry)
                    existing["signals"] = sigs[-10:]
                    existing["updated_at"] = now
                    continue
                pid = self.add_node(
                    "ssrf_probe",
                    f"SSRF probe {injection} -> {payload or 'oob'} [{sig}/{conf}]",
                    parent_id=ep_id,
                    key=f"ssrf|{injection}|{payload}",
                    target_payload=payload,
                    injection_point=injection,
                    signal_type=sig,
                    confidence=conf,
                    evidence_ref=str(probe.get("evidence_ref") or "")[:200],
                    detail=str(probe.get("detail") or "")[:400],
                    signals=[
                        {
                            "signal_type": sig,
                            "confidence": conf,
                            "detail": str(probe.get("detail") or "")[:400],
                            "evidence_ref": str(probe.get("evidence_ref") or "")[:200],
                        }
                    ],
                    endpoint=endpoint_url,
                    first_seen_run=task_id,
                    first_seen_at=now,
                )
                result["new_ssrf_probes"].append(
                    {"id": pid, "signal_type": sig, "confidence": conf, "injection_point": injection}
                )
            ep["last_seen_run"] = task_id
            ep["last_seen_at"] = now
            self._changed()
        return result

    def discoveries_summary(self) -> Dict[str, Any]:
        with self._lock:
            header_names = set()
            param_names = set()
            cookie_names = set()
            for n in self.nodes.values():
                if n.get("kind") != "endpoint":
                    continue
                for h in n.get("discovered_headers") or []:
                    if isinstance(h, dict) and h.get("name"):
                        header_names.add(str(h["name"]).lower())
                for p in n.get("discovered_params") or []:
                    if isinstance(p, dict) and p.get("name"):
                        param_names.add(str(p["name"]).lower())
                for c in n.get("cookies") or []:
                    if isinstance(c, dict) and c.get("name"):
                        cookie_names.add(str(c["name"]).lower())
            secret_nodes = [n for n in self.nodes.values() if n.get("kind") == "secret"]
            ssrf_nodes = [n for n in self.nodes.values() if n.get("kind") == "ssrf_probe"]
            return {
                "discovered_headers": len(header_names),
                "discovered_parameters": len(param_names),
                "discovered_cookies": len(cookie_names),
                "discovered_endpoints": sum(1 for n in self.nodes.values() if n.get("kind") == "endpoint" and n.get("discovered")),
                "secret_nodes": len(secret_nodes),
                "secrets_by_type": {
                    t: sum(1 for n in secret_nodes if str(n.get("secret_type") or "") == t)
                    for t in sorted({str(n.get("secret_type") or "secret") for n in secret_nodes})
                },
                "ssrf_probe_nodes": len(ssrf_nodes),
                "ssrf_confirmed": sum(1 for n in ssrf_nodes if n.get("confidence") == "confirmed"),
                "ssrf_supporting": sum(1 for n in ssrf_nodes if n.get("confidence") in ("suspected", "likely")),
                "jwt_cookies": sum(
                    1 for n in self.nodes.values() if n.get("kind") == "endpoint"
                    for c in (n.get("cookies") or []) if isinstance(c, dict) and c.get("looks_like") == "jwt"
                ),
            }

    def anchor(
        self,
        exploration_node_id: str,
        asset_id: str,
        task_id: str,
        kind: str = "tested",
        meta: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        if not exploration_node_id or not asset_id:
            return None
        with self._lock:
            if asset_id not in self.nodes:
                return None
            key = (str(exploration_node_id), str(asset_id), str(task_id), str(kind))
            for existing in self.anchors:
                if (
                    existing.get("exploration_node_id") == key[0]
                    and existing.get("asset_id") == key[1]
                    and existing.get("task_id") == key[2]
                    and existing.get("kind") == key[3]
                ):
                    if meta:
                        existing.setdefault("meta", {}).update(meta)
                        existing["updated_at"] = utcnow()
                        self._changed()
                    return copy.deepcopy(existing)
            entry = {
                "id": "anc:" + hashlib.sha1("|".join(key).encode("utf-8")).hexdigest()[:12],
                "exploration_node_id": str(exploration_node_id),
                "asset_id": str(asset_id),
                "task_id": str(task_id),
                "kind": str(kind),
                "created_at": utcnow(),
            }
            if meta:
                entry["meta"] = dict(meta)
            self.anchors.append(entry)
            self._changed()
            return copy.deepcopy(entry)

    def anchors_for_task(self, task_id: str) -> List[Dict[str, Any]]:
        with self._lock:
            return [copy.deepcopy(a) for a in self.anchors if a.get("task_id") == str(task_id)]

    def coverage(self, task_id: Optional[str] = None) -> Dict[str, Any]:
        with self._lock:
            all_anchors = list(self.anchors)
            anchors = all_anchors
            if task_id:
                anchors = [a for a in anchors if a.get("task_id") == str(task_id)]
            all_endpoints = [n for n in self.nodes.values() if n.get("kind") == "endpoint"]
            classification = {n.get("id"): classify_endpoint_node(n) for n in all_endpoints}
            excluded_ep_ids = {nid for nid, cls in classification.items() if cls != "real"}
            tested_ids = {
                a.get("asset_id")
                for a in anchors
                if a.get("asset_id") in self.nodes
                and str(a.get("kind") or "") in TESTED_ANCHOR_KINDS
                and a.get("asset_id") not in excluded_ep_ids
            }
            anchored_ids = {a.get("asset_id") for a in anchors if a.get("asset_id") in self.nodes}
            evidence_only_ids = {
                a.get("asset_id")
                for a in anchors
                if a.get("asset_id") in self.nodes
                and str(a.get("kind") or "") == "evidence"
                and a.get("asset_id") not in tested_ids
            }
            graph_derived_ids = {
                a.get("asset_id")
                for a in anchors
                if a.get("asset_id") in self.nodes
                and str(a.get("kind") or "") in ("evidence", "targeted", "mapped", "graph_derived")
                and a.get("asset_id") not in tested_ids
            }
            by_kind: Dict[str, Dict[str, Any]] = {}
            for kind in KIND_HIERARCHY:
                nodes = [n for n in self.nodes.values() if n.get("kind") == kind]
                tested = [n for n in nodes if n.get("id") in tested_ids]
                by_kind[kind] = {
                    "total": len(nodes),
                    "anchored": sum(1 for n in nodes if n.get("id") in anchored_ids),
                    "tested": len(tested),
                    "coverage": round(len(tested) / len(nodes), 3) if nodes else 0.0,
                }
            real_endpoints = [n for n in all_endpoints if classification.get(n.get("id")) == "real"]
            excluded_endpoints = [n for n in all_endpoints if classification.get(n.get("id")) != "real"]
            tested_eps = [n for n in real_endpoints if n.get("id") in tested_ids]
            discovered_eps = [
                n for n in real_endpoints
                if n.get("discovered")
                or any(tok in str(n.get("source") or n.get("discovered_from") or "").lower() for tok in ("passive", "discovered", "js", "api"))
            ]
            passive_only_eps = [n for n in discovered_eps if n.get("id") not in tested_ids]
            graph_derived_eps = [
                n for n in real_endpoints
                if n.get("id") in graph_derived_ids and n.get("id") not in tested_ids
            ]
            urls = {n.get("url") for n in real_endpoints if n.get("url")}
            tested_urls = {n.get("url") for n in tested_eps if n.get("url")}
            # Header / cookie / auth dimensions (mapped + active-tested anchors).
            headers_mapped: set = set()
            cookies_mapped: set = set()
            active_headers: set = set()
            active_cookies: set = set()
            auth_modes_tested: set = set()
            identity_bound_anchors = 0
            param_keys = set()
            tested_param_keys = set()
            url_param_keys = set()
            url_tested_param_keys = set()
            param_ep_index: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
            for ep in real_endpoints:
                ep_path = ep.get("path") or ""
                ep_base = (ep.get("method") or "GET", ep.get("host") or "", ep_path)
                param_ep_index[ep_base] = ep
                for h in ep.get("discovered_headers") or []:
                    if isinstance(h, dict) and h.get("name"):
                        headers_mapped.add(str(h["name"]).lower())
                for c in ep.get("cookies") or []:
                    if isinstance(c, dict) and c.get("name"):
                        cookies_mapped.add(str(c["name"]).lower())
                for p in ep.get("params") or []:
                    if isinstance(p, dict) and p.get("name") and not is_payload_named_param(str(p.get("name"))):
                        key = ep_base + (str(p.get("name")),)
                        param_keys.add(key)
                        if str(p.get("location") or "").lower() == "query":
                            url_param_keys.add(key)
                for name in ep.get("query_params") or []:
                    if name and is_payload_named_param(str(name)):
                        continue
                    key = ep_base + (str(name),)
                    param_keys.add(key)
                    url_param_keys.add(key)
                for p in ep.get("discovered_params") or []:
                    if isinstance(p, dict) and p.get("name") and not is_payload_named_param(str(p.get("name"))):
                        key = ep_base + (str(p.get("name")),)
                        param_keys.add(key)
                        if str(p.get("location") or "query").lower() == "query":
                            url_param_keys.add(key)
            # Parameter/header/cookie/auth test coverage is explicit from active
            # tested anchors only (evidence-only anchors excluded).
            for anchor in anchors:
                aid = anchor.get("asset_id")
                if aid not in tested_ids:
                    continue
                # Only metadata from active-tested anchors counts; a targeted/
                # mapped/evidence anchor on the same asset must not inflate
                # parameter/header/cookie/auth coverage.
                if str(anchor.get("kind") or "") not in TESTED_ANCHOR_KINDS:
                    continue
                ep = self.nodes.get(aid) or {}
                if ep.get("kind") != "endpoint":
                    continue
                if classification.get(aid) != "real":
                    continue
                ep_base = (ep.get("method") or "GET", ep.get("host") or "", ep.get("path") or "")
                meta = anchor.get("meta") if isinstance(anchor.get("meta"), dict) else {}
                names = []
                if meta.get("param"):
                    names.append(str(meta.get("param")))
                if meta.get("header"):
                    active_headers.add(str(meta.get("header")).lower())
                if isinstance(meta.get("headers_tested"), list):
                    for h in meta.get("headers_tested"):
                        if isinstance(h, dict) and h.get("name"):
                            active_headers.add(str(h["name"]).lower())
                        elif isinstance(h, str) and h:
                            active_headers.add(h.lower())
                if meta.get("cookie"):
                    active_cookies.add(str(meta.get("cookie")).lower())
                if isinstance(meta.get("cookies_tested"), list):
                    for c in meta.get("cookies_tested"):
                        if isinstance(c, dict) and c.get("name"):
                            active_cookies.add(str(c["name"]).lower())
                        elif isinstance(c, str) and c:
                            active_cookies.add(c.lower())
                if (
                    meta.get("identity")
                    or meta.get("identities")
                    or meta.get("auth_identities")
                    or meta.get("authz") is True
                ):
                    identity_bound_anchors += 1
                    for ident in ([meta.get("identity")] if isinstance(meta.get("identity"), str) else []):
                        auth_modes_tested.add(ident)
                    for key_name in ("identities", "auth_identities"):
                        for ident in meta.get(key_name) or []:
                            if isinstance(ident, dict):
                                auth_modes_tested.add(str(ident.get("name") or ident.get("mode") or "identity"))
                            elif ident:
                                auth_modes_tested.add(str(ident))
                if isinstance(meta.get("params_tested"), list):
                    for p in meta.get("params_tested"):
                        if isinstance(p, dict) and p.get("name"):
                            names.append(str(p.get("name")))
                        elif isinstance(p, str):
                            names.append(p)
                for name in names:
                    if is_payload_named_param(str(name)):
                        continue
                    key = ep_base + (name,)
                    if key in param_keys:
                        tested_param_keys.add(key)
                        if key in url_param_keys:
                            url_tested_param_keys.add(key)
            untested = [
                {
                    "id": n.get("id"),
                    "kind": n.get("kind"),
                    "label": n.get("label"),
                    "url": n.get("url"),
                    "priority": endpoint_priority(n) if n.get("kind") == "endpoint" else None,
                    "classification": classification.get(n.get("id")),
                }
                for n in self.nodes.values()
                if n.get("id") not in tested_ids
                and n.get("kind") in ("app", "endpoint")
                and (n.get("kind") != "endpoint" or classification.get(n.get("id")) == "real")
            ]
            untested.sort(key=lambda x: int(x.get("priority") or 0), reverse=True)
            untested = untested[:60]
            total = len(self.nodes)
            tested_total = len(tested_ids)
            headers_mapped = headers_mapped | active_headers
            cookies_mapped = cookies_mapped | active_cookies
            # Dimension breakdown (active tested vs mapped/discovered/excluded).
            dimensions = {
                "endpoint": {
                    "mapped": len(real_endpoints),
                    "active_tested": len(tested_eps),
                    "discovered": len(discovered_eps),
                    "passive_only": len(passive_only_eps),
                    "graph_derived": len(graph_derived_eps),
                    "excluded_static_junk": len(excluded_endpoints),
                    "raw_mapped_including_excluded": len(all_endpoints),
                },
                "header": {
                    "mapped": len(headers_mapped),
                    "active_tested": len(active_headers),
                    "passive_only": max(0, len(headers_mapped) - len(active_headers)),
                },
                "auth": {
                    "identities_observed": len(auth_modes_tested) if auth_modes_tested else (1 if identity_bound_anchors else 0),
                    "identity_bound_anchors": identity_bound_anchors,
                    "active_tested": bool(auth_modes_tested),
                    "modes": sorted(auth_modes_tested),
                },
                "cookie": {
                    "mapped": len(cookies_mapped),
                    "active_tested": len(active_cookies),
                    "passive_only": max(0, len(cookies_mapped) - len(active_cookies)),
                },
                "parameter": {
                    "mapped": len(param_keys),
                    "active_tested": len(tested_param_keys),
                    "url_mapped": len(url_param_keys),
                    "url_active_tested": len(url_tested_param_keys),
                },
            }
            return {
                "company": self.company,
                "total_assets": total,
                "anchored_assets": len(anchored_ids),
                "tested_assets": tested_total,
                "coverage": round(tested_total / total, 3) if total else 0.0,
                "coverage_pct": round(100.0 * tested_total / total, 1) if total else 0.0,
                "by_kind": by_kind,
                "urls_mapped": len(urls),
                "urls_tested": len(tested_urls),
                "endpoints_mapped": len(real_endpoints),
                "endpoints_tested": len(tested_eps),
                "url_parameters_mapped": len(url_param_keys),
                "url_parameters_tested": len(url_tested_param_keys),
                "parameters_mapped": len(param_keys),
                "parameters_tested": len(tested_param_keys),
                "headers_mapped": len(headers_mapped),
                "headers_tested": len(active_headers),
                "cookies_mapped": len(cookies_mapped),
                "cookies_tested": len(active_cookies),
                "auth_identity_anchors": identity_bound_anchors,
                "auth_modes_tested": sorted(auth_modes_tested),
                "endpoint_coverage": round(len(tested_eps) / len(real_endpoints), 3) if real_endpoints else 0.0,
                "parameter_coverage": round(len(tested_param_keys) / len(param_keys), 3) if param_keys else 0.0,
                "raw_endpoints_mapped": len(all_endpoints),
                "excluded_endpoints": len(excluded_endpoints),
                "actively_tested_endpoints": len(tested_eps),
                "mapped_real_endpoints": len(real_endpoints),
                "discovered_endpoints": len(discovered_eps),
                "passive_only_endpoints": len(passive_only_eps),
                "graph_derived_endpoints": len(graph_derived_eps),
                "evidence_only_anchors": len(evidence_only_ids),
                "graph_derived_assets": len(graph_derived_ids),
                "active_vs_mapped": {
                    "active_tested": "anchors with tested/verified/proven kinds on real assets",
                    "mapped": "real endpoints/parameters after excluding static/self-generated/payload artifacts",
                    "discovered": "real endpoints discovered via JS/API/passive responses",
                    "passive_only": "discovered or header/cookie mapped but not actively tested",
                    "graph_derived": "referenced in graph/evidence anchors but not actively tested",
                },
                "dimensions": dimensions,
                "untested_assets": untested,
                "anchors_total": len(anchors),
            }

    def counts(self) -> Dict[str, int]:
        with self._lock:
            return {
                "nodes": len(self.nodes),
                "edges": len(self.edges),
                "anchors": len(self.anchors),
                "endpoints": sum(1 for n in self.nodes.values() if n.get("kind") == "endpoint"),
            }


class ExplorationGraph:
    """Per-task exploration graph, frontier queue, todolist and change signal."""

    def __init__(
        self,
        path: str,
        task_id: str,
        goal: str = "",
        company: str = "default",
        autosave: bool = True,
    ) -> None:
        self.path = os.path.abspath(path)
        self.task_id = str(task_id)
        self.company = company or "default"
        self.autosave = autosave
        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self.nodes: Dict[str, Dict[str, Any]] = {}
        self.edges: List[Dict[str, Any]] = []
        self.todos: List[Dict[str, Any]] = []
        self.discovery_queue: List[Dict[str, Any]] = []
        self.discovery_seen: List[str] = []
        self.counters: Dict[str, int] = {}
        self.status = "created"
        self.closed_reason = ""
        self.created_at = utcnow()
        self.updated_at = self.created_at
        self.revision = 0
        self.worker_rev = 0
        self.last_change_reason = ""
        # Continuous mode keeps the task alive across goal-proof cycles until
        # the operator interrupts it; goals are renewed instead of closing.
        self.continuous = False
        self.claim_ttl_sec = float(DEFAULT_INTENT_CLAIM_TTL_SEC)
        self.heartbeat_interval_sec = float(DEFAULT_INTENT_HEARTBEAT_INTERVAL_SEC)
        # Optional server-side proof validator wired by the orchestrator when a
        # FindingsStore is available: callable(finding_node_data) -> error|None.
        self.finding_verifier: Optional[Any] = None
        self.sleeping = False
        self.sleep_reason = ""
        self.sleep_started_at = ""
        self.sleep_until = ""
        self._load()
        if goal and not self.goals():
            self.add_goal(goal, source="orchestrator")

    def _load(self) -> None:
        if not os.path.exists(self.path):
            return
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except Exception:
            return
        if not isinstance(data, dict):
            return
        self.nodes = data.get("nodes") if isinstance(data.get("nodes"), dict) else {}
        self.edges = data.get("edges") if isinstance(data.get("edges"), list) else []
        self.todos = data.get("todos") if isinstance(data.get("todos"), list) else []
        self.discovery_queue = data.get("discovery_queue") if isinstance(data.get("discovery_queue"), list) else []
        self.discovery_seen = data.get("discovery_seen") if isinstance(data.get("discovery_seen"), list) else []
        self.counters = data.get("counters") if isinstance(data.get("counters"), dict) else {}
        self.revision = int(data.get("revision") or 0)
        self.worker_rev = int(data.get("worker_rev") or self.revision)
        self.status = str(data.get("status") or "created")
        self.closed_reason = str(data.get("closed_reason") or "")
        self.created_at = str(data.get("created_at") or self.created_at)
        self.updated_at = str(data.get("updated_at") or self.updated_at)
        self.last_change_reason = str(data.get("last_change_reason") or "")
        sleep_state = data.get("sleep") if isinstance(data.get("sleep"), dict) else {}
        self.sleeping = bool(sleep_state.get("active"))
        self.sleep_reason = str(sleep_state.get("reason") or "")
        self.sleep_started_at = str(sleep_state.get("started_at") or "")
        self.sleep_until = str(sleep_state.get("until") or "")

    def to_dict(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "schema_version": 1,
                "kind": "zipia_exploration_graph",
                "task_id": self.task_id,
                "company": self.company,
                "status": self.status,
                "closed_reason": self.closed_reason,
                "created_at": self.created_at,
                "updated_at": self.updated_at,
                "revision": self.revision,
                "worker_rev": self.worker_rev,
                "last_change_reason": self.last_change_reason,
                "sleep": {
                    "active": bool(self.sleeping),
                    "reason": self.sleep_reason,
                    "started_at": self.sleep_started_at,
                    "until": self.sleep_until,
                },
                "nodes": copy.deepcopy(self.nodes),
                "edges": copy.deepcopy(self.edges),
                "todos": copy.deepcopy(self.todos),
                "discovery_queue": copy.deepcopy(self.discovery_queue),
                "discovery_seen": list(self.discovery_seen[-2000:]),
                "counters": copy.deepcopy(self.counters),
            }

    def save(self) -> None:
        with self._lock:
            if self.autosave:
                atomic_write_json(self.path, self.to_dict())

    def _touch(self, source: str = "worker", reason: str = "") -> None:
        self.updated_at = utcnow()
        self.revision += 1
        if source != "planner":
            self.worker_rev += 1
        self.last_change_reason = f"{source}:{reason}" if reason else source
        self._cond.notify_all()
        if self.autosave:
            atomic_write_json(self.path, self.to_dict())

    def _next_id(self, kind: str) -> str:
        n = int(self.counters.get(kind) or 0) + 1
        self.counters[kind] = n
        return f"{kind}:{n}"

    def _add_edge(self, src: str, dst: str, etype: str, **meta: Any) -> None:
        edge = {"from": src, "to": dst, "type": etype}
        if meta:
            edge.update(meta)
        for existing in self.edges:
            if existing.get("from") == src and existing.get("to") == dst and existing.get("type") == etype:
                # Edge identity is (from, to, type); merge new metadata without
                # duplicating identical derived_from / proves edges.
                for k, v in (meta or {}).items():
                    if v not in (None, "") and existing.get(k) != v:
                        existing[k] = v
                return
        self.edges.append(edge)

    # ------------------------------------------------------------------
    # Nodes / goals
    # ------------------------------------------------------------------
    def add_goal(self, label: str, data: Optional[Dict[str, Any]] = None, source: str = "orchestrator") -> str:
        with self._lock:
            gid = self._next_id("goal")
            now = utcnow()
            self.nodes[gid] = {
                "id": gid,
                "kind": "goal",
                "label": str(label)[:1000],
                "status": "open",
                "data": dict(data or {}),
                "created_at": now,
                "updated_at": now,
            }
            if self.status == "created":
                self.status = "running"
            self._touch(source, "goal_added")
            return gid

    def goals(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [copy.deepcopy(n) for n in self.nodes.values() if n.get("kind") == "goal"]

    def open_goals(self) -> List[Dict[str, Any]]:
        return [g for g in self.goals() if g.get("status") != "met"]

    def all_goals_met(self) -> bool:
        with self._lock:
            gs = [n for n in self.nodes.values() if n.get("kind") == "goal"]
            return bool(gs) and all(g.get("status") == "met" for g in gs)

    def set_goal_met(self, goal_id: str, evidence_id: str, reason: str = "", source: str = "planner") -> None:
        self.prove_goal(goal_id, evidence_id, reason=reason, source=source)

    def _renew_met_goals_locked(self, now: str, source: str = "planner") -> None:
        """Archive proof milestones and reopen met goals for another continuous cycle."""
        for g in self.nodes.values():
            if g.get("kind") != "goal" or g.get("status") != "met":
                continue
            d = g.setdefault("data", {})
            cycle = int(d.get("continuous_cycle") or 1)
            proof = {
                "cycle": cycle,
                "evidence_id": str(d.get("proven_by") or ""),
                "reason": str(d.get("prove_reason") or "")[:300],
                "proven_at": str(d.get("proven_at") or now),
            }
            hist = list(d.get("proof_history") or [])
            hist.append(proof)
            d["proof_history"] = hist[-20:]
            d["continuous_cycle"] = cycle + 1
            d["last_proven_by"] = str(d.get("proven_by") or "")
            d["last_proven_reason"] = str(d.get("prove_reason") or "")[:600]
            d["last_proven_at"] = str(d.get("proven_at") or now)
            for key in ("proven_by", "prove_reason", "proven_at"):
                d.pop(key, None)
            g["status"] = "open"
            g["updated_at"] = now
        self.status = "running"
        self.closed_reason = ""
        self._touch(source, "goal_cycle_renewed")

    def ensure_continuous_open(self, source: str = "orchestrator") -> bool:
        """In continuous mode reopen proven goals and keep task status running."""
        if not getattr(self, "continuous", False):
            return False
        with self._lock:
            changed = False
            met = [
                n for n in self.nodes.values()
                if n.get("kind") == "goal" and n.get("status") == "met"
            ]
            if met:
                self._renew_met_goals_locked(utcnow(), source=source)
                changed = True
            if self.status != "running":
                self.status = "running"
                self.closed_reason = ""
                self._touch(source, "continuous_reopened")
                changed = True
            return changed

    def prove_goal(self, goal_id: str, evidence_id: str, reason: str = "", source: str = "planner") -> bool:
        with self._lock:
            goal = self.nodes.get(goal_id)
            if not goal or goal.get("kind") != "goal":
                raise ValueError(f"unknown goal: {goal_id}")
            if goal.get("status") == "met":
                return True
            ev = self.nodes.get(evidence_id)
            if not ev:
                raise ValueError(f"unknown evidence node: {evidence_id}")
            kind = ev.get("kind")
            data = ev.get("data") or {}
            if kind == "finding":
                if not data.get("verified"):
                    raise ValueError(f"finding {evidence_id} is not verified")
                bound = data.get("evidence_ids") or data.get("evidence_refs") or []
                if not bound:
                    raise ValueError(f"finding {evidence_id} has no bound request/response evidence")
                verifier = getattr(self, "finding_verifier", None)
                if callable(verifier):
                    try:
                        verify_error = verifier(data)
                    except Exception as exc:
                        verify_error = f"proof verification error: {type(exc).__name__}: {exc}"
                    if verify_error:
                        raise ValueError(f"finding {evidence_id} proof rejected: {verify_error}")
            elif kind == "fact":
                if data.get("source") == "target_response":
                    raise ValueError(f"fact {evidence_id} comes from target_response and cannot prove a goal")
                if not data.get("verified", False):
                    raise ValueError(f"fact {evidence_id} is not verified/observed")
            else:
                raise ValueError(f"{kind} node {evidence_id} cannot prove a goal")
            now = utcnow()
            goal["status"] = "met"
            goal.setdefault("data", {}).update(
                {"proven_by": evidence_id, "prove_reason": str(reason)[:600], "proven_at": now}
            )
            goal["updated_at"] = now
            self._add_edge(evidence_id, goal_id, "proves", reason=str(reason)[:600])
            if self.all_goals_met():
                if getattr(self, "continuous", False):
                    # Keep digging: archive the milestone and reopen the goal
                    # for the next cycle instead of closing the task.
                    self._renew_met_goals_locked(now, source=source)
                else:
                    self.status = "done"
                    self.closed_reason = "all_goals_proven"
            self._touch(source, "goal_proved")
            return True

    # ------------------------------------------------------------------
    # Intents (frontier queue)
    # ------------------------------------------------------------------
    @staticmethod
    def intent_target_key(data: Optional[Dict[str, Any]]) -> str:
        """Canonical endpoint+parameter+direction key for intent dedup.

        This catches a planner re-exploring the same endpoint under a reworded
        summary/intent: the canonical key ignores wording and dedupe_key noise.
        Continuous deep-probe intents are exempt by callers because they rotate
        deliberately with unique keys.
        """
        d = data if isinstance(data, dict) else {}
        spec = d.get("target_spec") if isinstance(d.get("target_spec"), dict) else {}
        direction = str(d.get("direction") or "fuzz").lower().strip()
        raw = str(d.get("target") or d.get("url") or spec.get("url") or d.get("endpoint") or "").strip()
        if not raw:
            return ""
        method = str(d.get("method") or spec.get("method") or "GET").upper()
        param = str(d.get("param") or spec.get("param") or "")
        location = str(d.get("location") or spec.get("location") or "").lower()
        try:
            p = urlparse(raw)
            host, path = normalize_endpoint_template(raw)
            query_names = sorted({k for k, _v in parse_qsl(p.query, keep_blank_values=True)})
        except Exception:
            host, path, query_names = "", str(raw)[:200], []
        if not param and query_names:
            param = "+".join(query_names)
            location = location or "query"
        category = str(d.get("category") or spec.get("category") or "").strip().lower()
        cat_suffix = f"|cat:{category}" if category and category not in ("generic",) else ""
        return f"{direction}|{method}|{host}{path}|{location}:{param}{cat_suffix}".lower()

    def check_duplicate_intent(self, summary: str, data: Optional[Dict[str, Any]]) -> Optional[Dict[str, str]]:
        """Return {'id', 'reason'} when an intent would duplicate prior work."""
        d = data if isinstance(data, dict) else {}
        summary_key = str(summary or "").strip().lower()
        dedupe_key = str(d.get("dedupe_key") or "")
        canon = self.intent_target_key(d)
        exempt_canon = bool(
            d.get("continuous_probe")
            or d.get("allow_repeat")
            or d.get("retest")
            or d.get("cross_category_follow_up")
            or d.get("chain_intent")
        )
        with self._lock:
            for n in self.nodes.values():
                if n.get("kind") != "intent":
                    continue
                status = n.get("status")
                if status not in ("queued", "running", "completed"):
                    continue
                nd = n.get("data") or {}
                if status in ("queued", "running") and summary_key and summary_key == str(
                    nd.get("summary") or n.get("label") or ""
                ).strip().lower():
                    return {"id": str(n.get("id")), "reason": "duplicate_active_intent"}
                if dedupe_key and dedupe_key == str(nd.get("dedupe_key") or ""):
                    return {"id": str(n.get("id")), "reason": "duplicate_intent_key"}
                if exempt_canon or canon == "":
                    continue
                if bool(
                    nd.get("continuous_probe")
                    or nd.get("allow_repeat")
                    or nd.get("retest")
                    or nd.get("cross_category_follow_up")
                    or nd.get("chain_intent")
                ):
                    continue
                if canon == self.intent_target_key(nd):
                    reason = "duplicate_active_intent" if status in ("queued", "running") else "duplicate_explored_intent"
                    return {"id": str(n.get("id")), "reason": reason}
        return None

    def find_duplicate_intent(self, summary: str, data: Optional[Dict[str, Any]]) -> Optional[str]:
        dup = self.check_duplicate_intent(summary, data)
        return dup.get("id") if dup else None

    def add_intent(
        self,
        summary: str,
        data: Optional[Dict[str, Any]] = None,
        parent_ids: Optional[Iterable[str]] = None,
        priority: int = 5,
        goal_id: Optional[str] = None,
        todo_index: Optional[int] = None,
        source: str = "planner",
    ) -> Tuple[str, bool]:
        with self._lock:
            summary = str(summary or "").strip()
            if not summary:
                raise ValueError("intent summary is required")
            d = dict(data or {})
            d["summary"] = summary
            try:
                d["priority"] = max(0, min(10, int(priority)))
            except Exception:
                d["priority"] = 5
            if todo_index is not None:
                d["todo_index"] = todo_index
            if self.check_duplicate_intent(summary, d):
                return "", False
            canon = self.intent_target_key(d)
            if canon:
                d["canonical_key"] = canon
            parent_list = list(parent_ids or [])
            if isinstance(parent_ids, str):
                parent_list = [parent_ids]
            if d.get("chain_stage") or d.get("chain_intent"):
                verified_parents = []
                for pid in parent_list:
                    pnode = self.nodes.get(pid) or {}
                    pdata = pnode.get("data") or {}
                    if (
                        pnode.get("kind") == "finding"
                        and bool(pdata.get("verified"))
                        and bool(pdata.get("evidence_ids") or pdata.get("evidence_refs"))
                    ):
                        verified_parents.append(pid)
                if not verified_parents:
                    raise ValueError("chain intents may only spawn from a verified finding via derived_from")
                if not d.get("chain_from_finding_id"):
                    d["chain_from_finding_id"] = str((self.nodes.get(verified_parents[0]).get("data") or {}).get("finding_id") or "")
                d["chain_parent_node_id"] = verified_parents[0]
            gid = goal_id
            if not gid:
                gs = [n for n in self.nodes.values() if n.get("kind") == "goal"]
                gid = gs[0]["id"] if gs else ""
            iid = self._next_id("intent")
            now = utcnow()
            self.nodes[iid] = {
                "id": iid,
                "kind": "intent",
                "label": summary[:500],
                "status": "queued",
                "data": d,
                "priority": d["priority"],
                "created_at": now,
                "updated_at": now,
            }
            if gid and gid in self.nodes:
                self._add_edge(gid, iid, "spawns")
            for pid in parent_list:
                if pid and pid in self.nodes and pid != gid:
                    self._add_edge(iid, pid, "derived_from")
            self._touch(source, "intent_added")
            return iid, True

    @staticmethod
    def _parse_ts(value: Any) -> Optional[float]:
        if not value:
            return None
        try:
            return dt.datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
        except Exception:
            return None

    def _lease_deadline(self, now_ts: Optional[float] = None) -> str:
        base = time.time() if now_ts is None else float(now_ts)
        return dt.datetime.fromtimestamp(base + float(self.claim_ttl_sec or 0.0), tz=dt.timezone.utc).isoformat()

    def claim_intent(self, worker_id: str, source: str = "worker") -> Optional[Dict[str, Any]]:
        with self._lock:
            candidates = [
                n for n in self.nodes.values() if n.get("kind") == "intent" and n.get("status") == "queued"
            ]
            if not candidates:
                return None

            def sort_key(n: Dict[str, Any]) -> Tuple[int, int]:
                try:
                    tid = int(str(n.get("id", ":0")).split(":", 1)[-1])
                except Exception:
                    tid = 0
                return (-int(n.get("priority") or 5), tid)

            intent = sorted(candidates, key=sort_key)[0]
            now_ts = time.time()
            now = utcnow()
            token = uuid.uuid4().hex
            intent["status"] = "running"
            intent["updated_at"] = now
            d = intent.setdefault("data", {})
            d.update(
                {
                    "worker_id": worker_id,
                    "claimed_at": now,
                    "claim_token": token,
                    "heartbeat_at": now,
                    "lease_expires_at": self._lease_deadline(now_ts),
                    "attempts": int(d.get("attempts") or 0) + 1,
                }
            )
            self._touch(source, f"intent_claimed:{intent['id']}")
            return copy.deepcopy(intent)

    def claim_valid(self, intent_id: str, claim_token: str = "", worker_id: str = "") -> bool:
        with self._lock:
            node = self.nodes.get(intent_id) or {}
            if node.get("kind") != "intent" or node.get("status") != "running":
                return False
            d = node.get("data") or {}
            if claim_token and str(d.get("claim_token") or "") != str(claim_token):
                return False
            if worker_id and str(d.get("worker_id") or "") != str(worker_id):
                return False
            return True

    def heartbeat_intent(self, intent_id: str, worker_id: str = "", claim_token: str = "") -> bool:
        """Renew a running intent's lease without waking the planner."""
        with self._lock:
            node = self.nodes.get(intent_id) or {}
            if node.get("kind") != "intent" or node.get("status") != "running":
                return False
            d = node.setdefault("data", {})
            if claim_token and str(d.get("claim_token") or "") != str(claim_token):
                return False
            if worker_id and str(d.get("worker_id") or "") != str(worker_id):
                return False
            now_ts = time.time()
            now = utcnow()
            d["heartbeat_at"] = now
            d["lease_expires_at"] = self._lease_deadline(now_ts)
            node["updated_at"] = now
            # Heartbeats must not bump revision/worker_rev: they are liveness
            # signals, not graph changes the planner needs to re-plan on.
            if self.autosave:
                atomic_write_json(self.path, self.to_dict())
            return True

    def reclaim_expired_intents(self, ttl_sec: Optional[float] = None, source: str = "orchestrator") -> int:
        """Return expired running intents to the frontier.

        A claim is live while its heartbeat is younger than the TTL (default
        ``claim_ttl_sec``).  Expired claims belong to crashed or hung workers
        and are re-queued with their claim token cleared so the old worker can
        no longer settle the intent.
        """
        ttl = float(self.claim_ttl_sec if ttl_sec is None else ttl_sec)
        if ttl <= 0:
            return 0
        cutoff = time.time() - ttl
        with self._lock:
            count = 0
            now = utcnow()
            for n in self.nodes.values():
                if n.get("kind") != "intent" or n.get("status") != "running":
                    continue
                d = n.setdefault("data", {})
                last = self._parse_ts(d.get("heartbeat_at") or d.get("claimed_at") or n.get("updated_at") or n.get("created_at"))
                if last is not None and last > cutoff:
                    continue
                prev_worker = str(d.get("worker_id") or "")
                d["previous_worker_id"] = prev_worker
                d["reclaimed_at"] = now
                d["reclaim_count"] = int(d.get("reclaim_count") or 0) + 1
                for key in ("worker_id", "claimed_at", "claim_token", "heartbeat_at", "lease_expires_at"):
                    d.pop(key, None)
                n["status"] = "queued"
                n["updated_at"] = now
                count += 1
            if count:
                self._touch(source, f"intents_reclaimed:{count}")
            return count

    def complete_intent(
        self,
        intent_id: str,
        status: str = "completed",
        summary: str = "",
        result: Optional[Dict[str, Any]] = None,
        source: str = "worker",
        claim_token: Optional[str] = None,
    ) -> bool:
        with self._lock:
            node = self.nodes.get(intent_id)
            if not node or node.get("kind") != "intent":
                return False
            d = node.setdefault("data", {})
            if claim_token is not None and str(d.get("claim_token") or "") != str(claim_token):
                # Fenced write: the claim expired and another worker may own it.
                return False
            now = utcnow()
            node["status"] = status if status in ("completed", "failed", "cancelled") else "completed"
            node["updated_at"] = now
            d["finished_at"] = now
            for key in ("claim_token", "heartbeat_at", "lease_expires_at"):
                d.pop(key, None)
            if summary:
                d["result_summary"] = str(summary)[:1200]
            if result:
                d["result"] = copy.deepcopy(result)
            self._touch(source, f"intent_{node['status']}:{intent_id}")
            return True

    def cancel_queued(self, reason: str = "cancelled", source: str = "orchestrator") -> int:
        with self._lock:
            count = 0
            for n in self.nodes.values():
                if n.get("kind") == "intent" and n.get("status") == "queued":
                    n["status"] = "cancelled"
                    n.setdefault("data", {})["cancel_reason"] = reason
                    n["updated_at"] = utcnow()
                    count += 1
            if count:
                self._touch(source, "queued_cancelled")
            return count

    def close_running(self, status: str = "failed", reason: str = "task_closed", source: str = "orchestrator") -> int:
        """Transition any still-running intents to a terminal status.

        Called after the worker grace period so a worker crash, timeout or
        operator interrupt can never leave the final graph with running
        intents that block governance and misreport execution counts.
        """
        terminal = status if status in ("completed", "failed", "cancelled") else "failed"
        with self._lock:
            count = 0
            now = utcnow()
            for n in self.nodes.values():
                if n.get("kind") == "intent" and n.get("status") == "running":
                    n["status"] = terminal
                    n["updated_at"] = now
                    d = n.setdefault("data", {})
                    d["finished_at"] = now
                    d["cancel_reason"] = str(reason or terminal)[:300]
                    if not d.get("result_summary"):
                        d["result_summary"] = f"closed without worker completion ({reason})"[:300]
                    count += 1
            if count:
                self._touch(source, f"running_closed:{terminal}")
            return count

    def queued_count(self) -> int:
        with self._lock:
            return sum(1 for n in self.nodes.values() if n.get("kind") == "intent" and n.get("status") == "queued")

    def running_count(self) -> int:
        with self._lock:
            return sum(1 for n in self.nodes.values() if n.get("kind") == "intent" and n.get("status") == "running")

    # ------------------------------------------------------------------
    # Facts / findings
    # ------------------------------------------------------------------
    def add_fact(
        self,
        intent_id: Optional[str],
        summary: str,
        data: Optional[Dict[str, Any]] = None,
        source_name: str = "worker",
        verified: bool = True,
        asset_ids: Optional[Iterable[str]] = None,
        source: str = "worker",
    ) -> str:
        with self._lock:
            fid = self._next_id("fact")
            now = utcnow()
            d = dict(data or {})
            d.update(
                {
                    "summary": str(summary)[:1200],
                    "source": source_name,
                    "verified": bool(verified),
                    "asset_ids": list(asset_ids or d.get("asset_ids") or []),
                }
            )
            self.nodes[fid] = {
                "id": fid,
                "kind": "fact",
                "label": str(summary)[:500],
                "status": "observed" if verified else "unverified",
                "data": d,
                "created_at": now,
                "updated_at": now,
            }
            if intent_id and intent_id in self.nodes:
                self._add_edge(intent_id, fid, "yields")
            self._touch(source, "fact_added")
            return fid

    def set_finding_verifier(self, verifier: Optional[Any]) -> None:
        """Wire an optional server-side finding proof validator (callable -> error|None)."""
        with self._lock:
            self.finding_verifier = verifier if callable(verifier) else None

    def update_finding_metadata(self, finding_id: str, **fields: Any) -> bool:
        """Sync standalone finding-store state (verification/POE/retest) onto graph nodes."""
        if not finding_id:
            return False
        with self._lock:
            changed = False
            now = utcnow()
            for n in self.nodes.values():
                if n.get("kind") != "finding":
                    continue
                d = n.setdefault("data", {})
                if str(d.get("finding_id") or "") != str(finding_id):
                    continue
                for key, value in fields.items():
                    if value is not None:
                        d[key] = copy.deepcopy(value)
                n["updated_at"] = now
                changed = True
            if changed:
                self._touch("orchestrator", f"finding_synced:{finding_id}")
            return changed

    def add_finding(
        self,
        intent_id: Optional[str],
        title: str,
        data: Optional[Dict[str, Any]] = None,
        verified: bool = False,
        poe: bool = False,
        evidence_ids: Optional[Iterable[str]] = None,
        asset_ids: Optional[Iterable[str]] = None,
        finding_id: Optional[str] = None,
        source: str = "worker",
    ) -> str:
        with self._lock:
            now = utcnow()
            ev_ids = list(evidence_ids or (data or {}).get("evidence_ids") or [])
            # Dedup via graph edges: never create a second finding node for the
            # same finding-store id. Link the new intent to the existing node.
            if finding_id:
                for existing_id, n in self.nodes.items():
                    if n.get("kind") != "finding":
                        continue
                    nd = n.get("data") or {}
                    if str(nd.get("finding_id") or "") == str(finding_id):
                        if intent_id and intent_id in self.nodes:
                            self._add_edge(intent_id, existing_id, "yields", duplicate=True)
                        self._touch(source, "finding_duplicate")
                        return existing_id
            # Evidence gate: a finding node cannot be verified without bound
            # request/response evidence ids.
            verified = bool(verified and ev_ids)
            poe = bool(poe and verified)
            fid = self._next_id("finding")
            d = dict(data or {})
            d.update(
                {
                    "title": str(title)[:300],
                    "verified": verified,
                    "poe": poe,
                    "evidence_ids": ev_ids,
                    "asset_ids": list(asset_ids or d.get("asset_ids") or []),
                    "proof_complete": bool(ev_ids),
                }
            )
            if finding_id:
                d["finding_id"] = str(finding_id)
            self.nodes[fid] = {
                "id": fid,
                "kind": "finding",
                "label": str(title)[:500],
                "status": "verified" if verified else "lead",
                "data": d,
                "created_at": now,
                "updated_at": now,
            }
            if intent_id and intent_id in self.nodes:
                self._add_edge(intent_id, fid, "yields")
            self._touch(source, "finding_added")
            return fid

    def find_related_finding(
        self,
        intent_id: Optional[str],
        *,
        category: str,
        path_key: str,
    ) -> Optional[str]:
        """Find an accepted finding-store id related through derived_from/proves edges.

        Matching requires the same canonical category + endpoint path and at
        least one graph relationship: an outgoing ``proves`` edge, being a
        ``derived_from`` ancestor of this intent, or being yielded by an intent
        in that derived_from ancestry.  This is the edge-backed dedup that stops
        reworded planner intents from creating near-duplicate findings.
        """
        if not path_key:
            return None
        try:
            from .findings import canonical_category as _canon_cat
        except Exception:
            def _canon_cat(c: Any, t: Any = "") -> str:
                return str(c or "").lower().replace("-", "_").replace(" ", "_")
        want_cat = _canon_cat(category)
        with self._lock:
            ancestors = set()
            if intent_id and intent_id in self.nodes:
                ancestors.add(str(intent_id))
                frontier = [str(intent_id)]
                while frontier:
                    cur = frontier.pop()
                    for e in self.edges:
                        if e.get("type") != "derived_from":
                            continue
                        nxt = None
                        if e.get("from") == cur and e.get("to") in self.nodes:
                            nxt = str(e.get("to"))
                        elif e.get("to") == cur and e.get("from") in self.nodes:
                            nxt = str(e.get("from"))
                        if nxt and nxt not in ancestors:
                            ancestors.add(nxt)
                            frontier.append(nxt)
            proves_sources = {
                str(e.get("from")) for e in self.edges if e.get("type") == "proves" and e.get("from") in self.nodes
            }
            yield_sources: Dict[str, set] = {}
            for e in self.edges:
                if e.get("type") == "yields" and e.get("to") in self.nodes:
                    src = self.nodes.get(e.get("from")) or {}
                    if src.get("kind") == "intent":
                        yield_sources.setdefault(str(e.get("to")), set()).add(str(e.get("from")))
            candidates: List[Tuple[int, str, str]] = []
            for nid, n in self.nodes.items():
                if n.get("kind") != "finding":
                    continue
                d = n.get("data") or {}
                ncat = _canon_cat(d.get("category"), d.get("title"))
                npath = str(d.get("path_key") or "")
                if ncat != want_cat or npath != path_key:
                    continue
                related = (
                    nid in proves_sources
                    or nid in ancestors
                    or bool(yield_sources.get(nid, set()) & ancestors)
                )
                if not related:
                    continue
                store_id = str(d.get("finding_id") or "")
                if store_id:
                    candidates.append((1 if nid in proves_sources else 0, nid, store_id))
            if not candidates:
                return None
            candidates.sort(key=lambda x: (-x[0], x[1]))
            return candidates[0][2]
        return None

    def enqueue_discovery(
        self,
        kind: str,
        target: str,
        *,
        method: str = "GET",
        param: str = "",
        location: str = "",
        parent_ids: Optional[Iterable[str]] = None,
        source: str = "passive",
        meta: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """Queue a passive-discovery item for the planner to turn into an intent."""
        kind = str(kind or "").strip().lower()
        target = str(target or "").strip()
        if kind not in ("endpoint", "parameter", "jwt_authz") or not target:
            return False
        key = f"{kind}|{method.upper()}|{target}|{location.lower()}:{param}"
        with self._lock:
            if key in self.discovery_seen or any(str(q.get("key")) == key for q in self.discovery_queue):
                return False
            synthetic_data: Dict[str, Any] = {
                "direction": "map" if kind == "endpoint" else ("authz" if kind == "jwt_authz" else "fuzz"),
                "target": target,
                "method": str(method or "GET").upper(),
            }
            if kind == "parameter":
                synthetic_data["param"] = param
                synthetic_data["location"] = location or "query"
            if self.check_duplicate_intent("", synthetic_data):
                self.discovery_seen.append(key)
                self.discovery_seen = self.discovery_seen[-2000:]
                return False
            self.discovery_queue.append(
                {
                    "key": key,
                    "kind": kind,
                    "target": target,
                    "method": str(method or "GET").upper(),
                    "param": param,
                    "location": location or ("query" if kind == "parameter" else ""),
                    "parent_ids": list(parent_ids or []),
                    "source": source,
                    "meta": dict(meta or {}),
                    "queued_at": utcnow(),
                }
            )
            self.discovery_queue = self.discovery_queue[-100:]
            self.discovery_seen.append(key)
            self.discovery_seen = self.discovery_seen[-2000:]
            self._touch("worker", f"discovery_queued:{kind}")
            return True

    def pop_discoveries(self, limit: int = 4) -> List[Dict[str, Any]]:
        with self._lock:
            n = max(0, int(limit or 0))
            if not n or not self.discovery_queue:
                return []
            out = copy.deepcopy(self.discovery_queue[:n])
            self.discovery_queue = self.discovery_queue[n:]
            self._touch("planner", "discoveries_consumed")
            return out

    def pending_discovery_count(self) -> int:
        with self._lock:
            return len(self.discovery_queue)

    # ------------------------------------------------------------------
    # Todos (persistent per-task planner scratchpad)
    # ------------------------------------------------------------------
    def record_todos(self, items: Iterable[Any], source: str = "planner") -> List[Dict[str, Any]]:
        with self._lock:
            normalized: List[Dict[str, Any]] = []
            for item in items or []:
                if isinstance(item, str):
                    content = item.strip()
                    status = "pending"
                    note = ""
                elif isinstance(item, dict):
                    content = str(item.get("content") or item.get("text") or item.get("title") or "").strip()
                    status = str(item.get("status") or "pending").lower().strip().replace("-", "_")
                    note = str(item.get("note") or "")[:300]
                else:
                    continue
                if not content:
                    continue
                if status in ("in_progress", "doing", "active"):
                    status = "in_progress"
                elif status in ("completed", "complete", "done"):
                    status = "completed"
                else:
                    status = "pending"
                normalized.append({"content": content[:300], "status": status, "note": note})
            self.todos = normalized[:30]
            self._touch(source, "todos_updated")
            return copy.deepcopy(self.todos)

    # ------------------------------------------------------------------
    # Status / waiting / overview
    # ------------------------------------------------------------------
    def set_status(self, status: str, reason: str = "", source: str = "orchestrator") -> None:
        with self._lock:
            if self.status == status and (not reason or self.closed_reason == reason):
                return
            self.status = status
            if reason:
                self.closed_reason = reason
            self._touch(source, f"status:{status}")

    def begin_sleep(self, seconds: float, reason: str = "cooldown", source: str = "orchestrator") -> None:
        """Enter an observable interruptible sleep/cooldown state."""
        with self._lock:
            self.sleeping = True
            self.sleep_reason = str(reason or "cooldown")[:160]
            self.sleep_started_at = utcnow()
            try:
                until_ts = time.time() + max(0.0, float(seconds or 0.0))
            except (TypeError, ValueError):
                until_ts = time.time()
            self.sleep_until = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(until_ts))
            self._touch(source, "sleep_started")

    def end_sleep(self, reason: str = "woke", source: str = "orchestrator") -> None:
        """Leave the sleep/cooldown state (idempotent)."""
        with self._lock:
            if not self.sleeping and not self.sleep_reason:
                return
            self.sleeping = False
            self.sleep_reason = ""
            self.sleep_started_at = ""
            self.sleep_until = ""
            self._touch(source, f"sleep_ended:{str(reason or 'woke')[:80]}")

    def sleep_state(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "active": bool(self.sleeping),
                "reason": self.sleep_reason,
                "started_at": self.sleep_started_at,
                "until": self.sleep_until,
            }

    def wait_for_change(self, since_rev: int, timeout: Optional[float] = None) -> int:
        with self._cond:
            if self.revision != since_rev:
                return self.revision
            self._cond.wait(timeout=timeout)
            return self.revision

    def wait_for_worker_change(self, since_worker_rev: int, timeout: Optional[float] = None) -> int:
        with self._cond:
            if self.worker_rev != since_worker_rev:
                return self.worker_rev
            self._cond.wait(timeout=timeout)
            return self.worker_rev

    def notify(self, reason: str = "tick", source: str = "orchestrator") -> None:
        with self._lock:
            self._touch(source, reason)

    def snapshot(self) -> Dict[str, Any]:
        return self.to_dict()

    def overview(
        self,
        *,
        max_facts: int = 18,
        max_findings: int = 12,
        max_intents: int = 20,
        max_traces: int = 16,
        trace_store: Optional["TraceStore"] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            goals = [copy.deepcopy(n) for n in self.nodes.values() if n.get("kind") == "goal"]
            intents = [copy.deepcopy(n) for n in self.nodes.values() if n.get("kind") == "intent"]
            facts = [copy.deepcopy(n) for n in self.nodes.values() if n.get("kind") == "fact"]
            findings = [copy.deepcopy(n) for n in self.nodes.values() if n.get("kind") == "finding"]
            intent_rows = []
            for n in intents[-max_intents:]:
                d = n.get("data") or {}
                intent_rows.append(
                    {
                        "id": n["id"],
                        "status": n.get("status"),
                        "summary": n.get("label"),
                        "worker_id": d.get("worker_id"),
                        "direction": d.get("direction"),
                        "target": d.get("target") or d.get("url"),
                        "result_summary": str(d.get("result_summary") or "")[:260],
                        "result": d.get("result") or {},
                    }
                )
            fact_rows = []
            for n in facts[-max_facts:]:
                d = n.get("data") or {}
                fact_rows.append(
                    {
                        "id": n["id"],
                        "summary": n.get("label"),
                        "verified": bool(d.get("verified")),
                        "source": d.get("source"),
                        "asset_ids": (d.get("asset_ids") or [])[:8],
                        "data": _clip_obj(d, 1400),
                    }
                )
            finding_rows = []
            for n in findings[-max_findings:]:
                d = n.get("data") or {}
                finding_rows.append(
                    {
                        "id": n["id"],
                        "title": d.get("title") or n.get("label"),
                        "severity": d.get("severity"),
                        "category": d.get("category"),
                        "verified": bool(d.get("verified")),
                        "poe": bool(d.get("poe")),
                        "evidence_ids": d.get("evidence_ids") or [],
                        "retest_status": d.get("retest_status"),
                        "asset_ids": (d.get("asset_ids") or [])[:8],
                        "summary": str(d.get("summary") or d.get("evidence") or "")[:360],
                        "flag": d.get("flag"),
                    }
                )
            traces = trace_store.search("", limit=max_traces) if trace_store else []
            trace_rows = [
                {
                    "worker_id": t.get("worker_id"),
                    "intent_id": t.get("intent_id"),
                    "step": t.get("step"),
                    "action": t.get("action"),
                    "summary": str(t.get("summary") or "")[:180],
                }
                for t in traces
            ]
            return {
                "task_id": self.task_id,
                "status": self.status,
                "closed_reason": self.closed_reason,
                "sleep": {"active": bool(self.sleeping), "reason": self.sleep_reason, "started_at": self.sleep_started_at, "until": self.sleep_until},
                "goals": [
                    {
                        "id": g["id"],
                        "label": g.get("label"),
                        "status": g.get("status"),
                        "data": _clip_obj(g.get("data") or {}, 600),
                    }
                    for g in goals
                ],
                "intents": intent_rows,
                "facts": fact_rows,
                "findings": finding_rows,
                "todos": copy.deepcopy(self.todos),
                "counts": {
                    "goals": len(goals),
                    "intents": len(intents),
                    "intents_queued": sum(1 for n in intents if n.get("status") == "queued"),
                    "intents_running": sum(1 for n in intents if n.get("status") == "running"),
                    "intents_completed": sum(1 for n in intents if n.get("status") == "completed"),
                    "intents_failed": sum(1 for n in intents if n.get("status") == "failed"),
                    "facts": len(facts),
                    "findings": len(findings),
                    "findings_verified": sum(1 for n in findings if (n.get("data") or {}).get("verified")),
                    "edges": len(self.edges),
                },
                "recent_traces": trace_rows,
                "revision": self.revision,
                "worker_rev": self.worker_rev,
            }


class TraceStore:
    """Searchable per-step worker activity log (shared across workers)."""

    def __init__(self, path: str) -> None:
        self.path = os.path.abspath(path)
        self._lock = threading.RLock()
        self.entries: List[Dict[str, Any]] = []
        self._counter = 0
        self._load()

    def _load(self) -> None:
        if not os.path.exists(self.path):
            return
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        entry = json.loads(line)
                    except Exception:
                        continue
                    if isinstance(entry, dict):
                        self.entries.append(entry)
                if self.entries:
                    self._counter = max(
                        [int(str(e.get("id", "a0")).lstrip("a") or 0) for e in self.entries] or [0]
                    )
        except OSError:
            pass

    def record(
        self,
        worker_id: str,
        intent_id: str,
        step: Any,
        action: str,
        target: str = "",
        payload: str = "",
        status: Any = None,
        summary: str = "",
        extra: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            self._counter += 1
            entry = {
                "id": f"a{self._counter}",
                "ts": utcnow(),
                "worker_id": str(worker_id or ""),
                "intent_id": str(intent_id or ""),
                "step": step,
                "action": str(action or "step"),
                "target": str(target or "")[:500],
                "payload": str(payload or "")[:500],
                "status": status,
                "summary": str(summary or "")[:800],
            }
            if extra:
                entry["extra"] = entry.get("extra") or {}
                entry["extra"].update(_clip_obj(extra, 1200))
            self.entries.append(entry)
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
            return copy.deepcopy(entry)

    def search(
        self,
        query: str = "",
        *,
        worker_id: Optional[str] = None,
        intent_id: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        with self._lock:
            q = str(query or "").lower().strip()
            out: List[Dict[str, Any]] = []
            for entry in reversed(self.entries):
                if worker_id and entry.get("worker_id") != worker_id:
                    continue
                if intent_id and entry.get("intent_id") != intent_id:
                    continue
                if q and q not in json.dumps(entry, ensure_ascii=False).lower():
                    continue
                out.append(copy.deepcopy(entry))
                if len(out) >= limit:
                    break
            return out

    def list(self, limit: int = 100) -> List[Dict[str, Any]]:
        return self.search("", limit=limit)

    def counts(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "entries": len(self.entries),
                "workers": sorted({str(e.get("worker_id")) for e in self.entries if e.get("worker_id")}),
            }


def _clip_obj(obj: Any, max_chars: int) -> Any:
    """Bound nested planner context objects without throwing."""
    try:
        raw = json.dumps(obj, ensure_ascii=False)
    except Exception:
        return str(obj)[:max_chars]
    if len(raw) <= max_chars:
        return copy.deepcopy(obj)
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            if len(json.dumps(out, ensure_ascii=False)) >= max_chars - 80:
                out["_clipped"] = True
                break
            if isinstance(v, str) and len(v) > 400:
                out[k] = v[:400] + "..."
            elif isinstance(v, list) and len(v) > 8:
                out[k] = v[:8]
            else:
                out[k] = v
        return out
    if isinstance(obj, list):
        return obj[:8]
    return str(obj)[:max_chars]
