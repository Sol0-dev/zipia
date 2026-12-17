"""Company-scoped knowledge vault for Zipia agent runs.

Persists *redacted* artifact memories and PoC fingerprints under
``runs/_companies/<company>/vault.json`` using atomic tmp+replace writes.

Design invariants:
  * Keys are ``(kind, normalized_value)`` for eight artifact kinds
    (header, bearer, cookie, param, url_endpoint, url_param, api_endpoint,
    api_param) plus a ninth ``poc`` kind keyed by
    ``sha256(method + url + body)[:16]``.
  * Raw secrets are NEVER persisted: bearer/cookie values become
    ``sha256[:16] + last4`` fingerprints plus shape/claim-names only.
  * PoC ownership stays in FindingsStore: the vault stores only the PoC
    fingerprint ``(host, path-template, param-name, location, signal-family)``
    and a finding_id reference, never the request/response/PoC body.
  * Historical matches are hints only.  They feed candidate context into
    prompts and never become findings without a fresh canary/evidence gate.
  * Confidence decays from ``last_confirmed_date``; retest/chain outcomes
    (confirmed / failed / fixed / cannot_confirm) write back to drive decay.
"""
from __future__ import annotations

import copy
import datetime as dt
import hashlib
import json
import os
import re
import threading
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qsl, urlparse

from .findings import canonical_category, finding_path_key, _redact_text
from .graph import atomic_write_json, normalize_endpoint_template, utcnow

ARTIFACT_KINDS = (
    "header",
    "bearer",
    "cookie",
    "param",
    "url_endpoint",
    "url_param",
    "api_endpoint",
    "api_param",
)
POC_KIND = "poc"
ALL_KINDS = ARTIFACT_KINDS + (POC_KIND,)
SENSITIVE_HEADER_NAMES = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
}
SENSITIVE_META_KEYS = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?key|authorization|cookie|credential|signature|private[_-]?key)"
)
DEFAULT_HALF_LIFE_DAYS = 30.0
STATUS_HALF_LIFE_DAYS = {
    "active": 30.0,
    "confirmed": 30.0,
    "cannot_confirm": 14.0,
    "failed": 14.0,
    "fixed": 7.0,
}
STALE_CONFIDENCE_THRESHOLD = 0.35
PHONEY_CLAIM_LIMIT = 40


def _safe_slug(value: Any) -> str:
    text = re.sub(r"[^A-Za-z0-9_.-]+", "-", str(value or "default")).strip("-.")
    return text[:96] or "default"


def default_vault_path(company: str = "default", *, root: Optional[str] = None) -> str:
    """Return ``<cwd>/runs/_companies/<company>/vault.json`` (or under root)."""
    base = os.path.abspath(root or os.getcwd())
    return os.path.join(base, "runs", "_companies", _safe_slug(company), "vault.json")


def secret_fingerprint(value: Any) -> Tuple[str, str, str]:
    """Return ``(sha256[:16]+last4 fingerprint, hash16, last4)`` for a secret."""
    raw = str(value or "")
    digest = hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:16]
    last4 = raw[-4:] if len(raw) >= 8 else ""
    fingerprint = f"sha256:{digest}…{last4}" if last4 else f"sha256:{digest}"
    return fingerprint, digest, last4


def _token_shape(value: Any) -> str:
    raw = str(value or "").strip()
    if not raw:
        return "empty"
    if raw.count(".") == 2 and raw.startswith("eyJ"):
        return "jwt"
    if re.fullmatch(r"[0-9a-fA-F]+", raw):
        return "hex"
    if re.fullmatch(r"[A-Za-z0-9_\-+/=]+", raw):
        return "base64url" if any(c in raw for c in "-_") else "opaque"
    return "other"


def _jwt_meta(value: Any) -> Dict[str, Any]:
    raw = str(value or "").strip()
    if raw.count(".") != 2 or not raw.startswith("eyJ"):
        return {}
    try:
        from .passive import decode_jwt_unverified

        decoded = decode_jwt_unverified(raw)
    except Exception:
        return {}
    if not isinstance(decoded, dict):
        return {}
    return {
        "alg": str(decoded.get("alg") or ""),
        "claim_names": list(decoded.get("claim_names") or [])[:PHONEY_CLAIM_LIMIT],
        "role_claims": list(decoded.get("role_claims") or [])[:20],
    }


def signal_family_for(
    category: Any = "",
    title: Any = "",
    signals: Optional[Iterable[Any]] = None,
) -> str:
    """Normalize a finding/observation into a stable signal-family key.

    Signal-family is part of the PoC match key so a PoC from ``/api/user/1``
    (e.g. SQLi) never false-matches ``/api/user/2`` of a different class.
    """
    cat = canonical_category(category, title)
    raw_cat = str(category or "").lower().replace("-", "_").replace(" ", "_")
    joined = " ".join(
        [raw_cat, cat, str(title or "").lower()]
        + [str(s or "").lower() for s in (signals or [])]
    )
    rules = (
        ("nosql", ("nosql", "nosqli", "$ne", "$where", "$regex")),
        ("ssti", ("ssti", "template_injection", "template math", "template_math")),
        ("xss", ("xss", "unescaped_xss", "cross-site scripting")),
        ("lfi", ("lfi", "path_traversal", "local_file", "traversal")),
        ("command_injection", ("command_injection", "cmdi", "rce", "command injection")),
        ("crlf", ("crlf", "header_injection", "response_splitting")),
        ("ssrf", ("ssrf", "metadata_response")),
        ("open_redirect", ("open_redirect", "redirect")),
        ("prototype_pollution", ("prototype_pollution", "prototype pollution", "__proto__")),
        ("race", ("race", "toctou")),
        ("authz", ("broken_access_control", "broken-access-control", "access_control", "idor", "bola", "authz", "authorization")),
        ("sqli", ("sql_injection", "sqli", "sql_error", "sql syntax", "sql injection", "sqli")),
        ("information_disclosure", ("information_disclosure", "info_disclosure", "sensitive_credential", "private_key")),
    )
    for family, needles in rules:
        if any(n in joined for n in needles):
            return family
    return cat or "generic"


def _parse_dt(value: Any) -> Optional[dt.datetime]:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        parsed = dt.datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except Exception:
        return None


def _now_dt() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _clamp_conf(value: Any, default: float = 0.5) -> float:
    try:
        return max(0.0, min(1.0, float(value)))
    except (TypeError, ValueError):
        return default


def _redact_record_obj(obj: Any, depth: int = 0) -> Any:
    """Recursively redact export/summary objects; fingerprints stay intact."""
    if depth > 6:
        return "…"
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            key = str(k)
            if SENSITIVE_META_KEYS.search(key) and isinstance(v, (str, bytes)):
                raw = str(v)
                if raw.startswith("sha256:") or raw == "***REDACTED***":
                    out[key] = raw
                else:
                    out[key] = "***REDACTED***"
                continue
            out[key] = _redact_record_obj(v, depth + 1)
        return out
    if isinstance(obj, list):
        return [_redact_record_obj(x, depth + 1) for x in obj[:60]]
    if isinstance(obj, str):
        return _redact_text(obj, 600)
    return obj


class KnowledgeVault:
    """Company-scoped redacted artifact + PoC fingerprint store."""

    def __init__(
        self,
        path: Optional[str] = None,
        *,
        company: str = "default",
        autosave: bool = True,
    ) -> None:
        self.path = os.path.abspath(path or default_vault_path(company))
        self.company = str(company or "default")
        self.autosave = bool(autosave)
        self._lock = threading.RLock()
        self.records: Dict[str, Dict[str, Dict[str, Any]]] = {k: {} for k in ALL_KINDS}
        self.created_at = utcnow()
        self.updated_at = self.created_at
        self._load()

    # ------------------------------------------------------------------
    # Persistence (atomic tmp + replace)
    # ------------------------------------------------------------------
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
        self.created_at = str(data.get("created_at") or self.created_at)
        self.updated_at = str(data.get("updated_at") or self.updated_at)
        raw_records = data.get("records") if isinstance(data.get("records"), dict) else {}
        for kind in ALL_KINDS:
            bucket = raw_records.get(kind)
            if not isinstance(bucket, dict):
                continue
            clean: Dict[str, Dict[str, Any]] = {}
            for norm_value, rec in bucket.items():
                if isinstance(rec, dict):
                    rec = copy.deepcopy(rec)
                    rec["kind"] = kind
                    rec["normalized_value"] = str(norm_value)
                    rec.setdefault("first_seen", self.created_at)
                    rec.setdefault("last_seen", rec.get("first_seen"))
                    rec.setdefault("count", 1)
                    rec.setdefault("source_finding_ids", [])
                    rec.setdefault(
                        "last_confirmed_date",
                        rec.get("last_seen") or rec.get("first_seen") or utcnow(),
                    )
                    rec.setdefault("confidence", 0.5)
                    rec.setdefault("base_confidence", rec["confidence"])
                    rec.setdefault("status", "active")
                    clean[str(norm_value)] = rec
            self.records[kind] = clean

    def to_dict(self, *, public: bool = False) -> Dict[str, Any]:
        with self._lock:
            records = copy.deepcopy(self.records)
            if public:
                records = _redact_record_obj(records)
                for kind in ALL_KINDS:
                    for rec in (records.get(kind) or {}).values():
                        rec.pop("_request", None)
            return {
                "version": 1,
                "company": self.company,
                "created_at": self.created_at,
                "updated_at": self.updated_at,
                "redacted": bool(public),
                "counts": {k: len(self.records.get(k) or {}) for k in ALL_KINDS},
                "records": records,
            }

    def _save_locked(self) -> None:
        self.updated_at = utcnow()
        atomic_write_json(self.path, self.to_dict(public=False), mode=0o600)

    def save(self) -> None:
        with self._lock:
            self._save_locked()

    def export(self) -> Dict[str, Any]:
        """Redacted export safe for reports/summaries (no raw secrets)."""
        with self._lock:
            self.decay(save=False)
            return self.to_dict(public=True)

    # ------------------------------------------------------------------
    # Decay / confidence / outcomes
    # ------------------------------------------------------------------
    def _effective_confidence_locked(self, rec: Dict[str, Any], now: Optional[dt.datetime] = None) -> float:
        now_dt = now or _now_dt()
        status = str(rec.get("status") or "active")
        half_life = STATUS_HALF_LIFE_DAYS.get(status, DEFAULT_HALF_LIFE_DAYS)
        confirmed = _parse_dt(rec.get("last_confirmed_date") or rec.get("last_seen") or rec.get("first_seen"))
        base = _clamp_conf(rec.get("base_confidence", rec.get("confidence", 0.5)))
        if confirmed is None:
            return base
        days = max(0.0, (now_dt - confirmed).total_seconds() / 86400.0)
        factor = 0.5 ** (days / max(0.5, half_life))
        return max(0.0, min(1.0, base * factor))

    def effective_confidence(self, record_or_key: Any, now: Optional[dt.datetime] = None) -> float:
        with self._lock:
            if isinstance(record_or_key, dict):
                return self._effective_confidence_locked(record_or_key, now)
            rec = self._find_record_locked(str(record_or_key or ""))
            return self._effective_confidence_locked(rec, now) if rec else 0.0

    def decay(self, now: Optional[str] = None, *, save: bool = True) -> Dict[str, Any]:
        """Apply time-based confidence decay to every record."""
        now_dt = _parse_dt(now) or _now_dt()
        changed = 0
        stale = 0
        total = 0
        with self._lock:
            for kind in ALL_KINDS:
                for rec in (self.records.get(kind) or {}).values():
                    total += 1
                    before = float(rec.get("confidence") or 0.0)
                    eff = self._effective_confidence_locked(rec, now_dt)
                    if abs(eff - before) > 1e-4:
                        rec["confidence"] = round(eff, 4)
                        changed += 1
                    rec["stale"] = bool(eff < STALE_CONFIDENCE_THRESHOLD or rec.get("status") == "fixed")
                    if rec["stale"]:
                        stale += 1
            if save and changed and self.autosave:
                self._save_locked()
        return {"total": total, "decayed": changed, "stale": stale}

    def record_outcome(
        self,
        finding_id: Optional[str] = None,
        outcome: str = "failed",
        *,
        poc_key: Optional[str] = None,
        note: str = "",
        now: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Write a confirmation/failure/fixed/cannot_confirm outcome back.

        Confirmed outcomes refresh ``last_confirmed_date``; fixed/failed/
        cannot_confirm outcomes decay confidence and status so stale patterns
        stop being trusted as seeds.
        """
        norm = str(outcome or "failed").strip().lower().replace("-", "_").replace(" ", "_")
        if norm in ("still_reproducible", "still_repro", "confirmed", "verified", "reproducible", "open"):
            status = "confirmed"
        elif norm in ("fixed", "resolved", "patched", "not_reproducible", "gone"):
            status = "fixed"
        elif norm in ("cannot_confirm", "unconfirmed", "ambiguous"):
            status = "cannot_confirm"
        else:
            status = "failed"
        now_iso = str(now or utcnow())
        updated = 0
        with self._lock:
            targets: List[Dict[str, Any]] = []
            for kind in ALL_KINDS:
                for key, rec in (self.records.get(kind) or {}).items():
                    if poc_key and kind == POC_KIND and key == str(poc_key):
                        targets.append(rec)
                        continue
                    if finding_id and (
                        str(rec.get("finding_id") or "") == str(finding_id)
                        or str(finding_id) in [str(x) for x in (rec.get("source_finding_ids") or [])]
                    ):
                        targets.append(rec)
            for rec in targets:
                updated += 1
                base = _clamp_conf(rec.get("base_confidence", rec.get("confidence", 0.5)))
                rec["status"] = status
                if status == "confirmed":
                    rec["last_confirmed_date"] = now_iso
                    rec["base_confidence"] = round(min(1.0, max(base, 0.8) + 0.05), 4)
                elif status == "fixed":
                    rec["base_confidence"] = round(base * 0.15, 4)
                elif status == "cannot_confirm":
                    rec["base_confidence"] = round(base * 0.6, 4)
                else:
                    rec["base_confidence"] = round(base * 0.5, 4)
                rec["confidence"] = round(self._effective_confidence_locked(rec, _parse_dt(now_iso) or _now_dt()), 4)
                rec["stale"] = bool(rec["confidence"] < STALE_CONFIDENCE_THRESHOLD or status == "fixed")
                history = list(rec.get("outcomes") or [])
                history.append({"at": now_iso, "status": status, "note": str(note or "")[:300]})
                rec["outcomes"] = history[-20:]
            if updated and self.autosave:
                self._save_locked()
        return {"updated": updated, "status": status}

    # ------------------------------------------------------------------
    # Normalization / record upsert
    # ------------------------------------------------------------------
    @staticmethod
    def poc_content_key(method: Any, url: Any, body: Any = "") -> str:
        """Ninth-kind key: ``sha256(method + url + body)[:16]``."""
        raw = f"{str(method or 'GET').upper()}{str(url or '')}{'' if body is None else str(body)}"
        return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:16]

    @staticmethod
    def normalized_endpoint(url: Any) -> str:
        text = str(url or "").strip()
        if not text:
            return ""
        if text.startswith(("http://", "https://")):
            host, path = normalize_endpoint_template(text)
            return f"{host}{path}".lower()
        # Already-normalized key form: host/path or /host/path.
        return text.lstrip("/").lower()

    @classmethod
    def normalize_value(cls, kind: str, value: Any) -> str:
        kind = str(kind or "").lower()
        raw = str(value or "").strip()
        if not raw:
            return ""
        if kind in ("header", "cookie", "param"):
            return raw.lower()[:160]
        if kind in ("url_endpoint", "api_endpoint"):
            return cls.normalized_endpoint(raw)
        if kind in ("url_param", "api_param"):
            if "?" in raw and "=" not in raw.split("?", 1)[1]:
                endpoint, param = raw.split("?", 1)
                return f"{cls.normalized_endpoint(endpoint)}?{param.lower()}"
            return raw.lower()[:300]
        if kind == "bearer":
            if raw.startswith("sha256:"):
                return raw
            fp, _h, _l4 = secret_fingerprint(raw)
            return fp
        if kind == POC_KIND:
            return raw[:64]
        return raw.lower()[:240]

    def _new_record_locked(
        self,
        kind: str,
        normalized_value: str,
        *,
        confidence: float,
        now_iso: str,
        finding_id: str = "",
        metadata: Optional[Dict[str, Any]] = None,
        signal_family: str = "",
        first_seen: Optional[str] = None,
    ) -> Dict[str, Any]:
        conf = _clamp_conf(confidence, 0.5)
        rec = {
            "kind": kind,
            "normalized_value": normalized_value,
            "first_seen": str(first_seen or now_iso),
            "last_seen": now_iso,
            "last_confirmed_date": now_iso,
            "count": 1,
            "source_finding_ids": [str(finding_id)] if finding_id else [],
            "finding_id": str(finding_id or ""),
            "confidence": round(conf, 4),
            "base_confidence": round(conf, 4),
            "status": "active",
            "stale": False,
            "metadata": copy.deepcopy(metadata or {}),
            "outcomes": [],
        }
        if signal_family:
            rec["signal_family"] = str(signal_family)
        return rec

    def _upsert_locked(
        self,
        kind: str,
        normalized_value: str,
        *,
        confidence: float = 0.5,
        finding_id: str = "",
        metadata: Optional[Dict[str, Any]] = None,
        signal_family: str = "",
        now_iso: Optional[str] = None,
    ) -> Dict[str, Any]:
        kind = str(kind or "").lower()
        if kind not in ALL_KINDS or not normalized_value:
            return {}
        now_iso = now_iso or utcnow()
        bucket = self.records.setdefault(kind, {})
        existing = bucket.get(normalized_value)
        if existing is not None:
            existing["last_seen"] = now_iso
            existing["count"] = int(existing.get("count") or 0) + 1
            # Presence observation refreshes the decay anchor, capped so stale
            # low-confidence memories don't snap back to full trust.
            existing["last_confirmed_date"] = now_iso
            base = _clamp_conf(existing.get("base_confidence", existing.get("confidence", 0.5)))
            existing["base_confidence"] = round(min(1.0, max(base, _clamp_conf(confidence, 0.5))), 4)
            existing["confidence"] = round(
                self._effective_confidence_locked(existing, _parse_dt(now_iso) or _now_dt()), 4
            )
            if finding_id:
                ids = list(existing.get("source_finding_ids") or [])
                if str(finding_id) not in [str(x) for x in ids]:
                    ids.append(str(finding_id))
                existing["source_finding_ids"] = ids[-50:]
                existing["finding_id"] = str(finding_id)
            if metadata:
                meta = dict(existing.get("metadata") or {})
                for k, v in metadata.items():
                    if v not in (None, "", [], {}):
                        meta[k] = copy.deepcopy(v)
                existing["metadata"] = _redact_record_obj(meta)
            if signal_family:
                existing["signal_family"] = str(signal_family)
            return existing
        rec = self._new_record_locked(
            kind,
            normalized_value,
            confidence=confidence,
            now_iso=now_iso,
            finding_id=finding_id,
            metadata=_redact_record_obj(metadata or {}),
            signal_family=signal_family,
        )
        bucket[normalized_value] = rec
        return rec

    # ------------------------------------------------------------------
    # Passive observation ingestion
    # ------------------------------------------------------------------
    def ingest(self, obs: Any, *, finding_id: str = "") -> Dict[str, Any]:
        """Ingest one passive response-analysis observation (redacted).

        ``obs`` is the dict returned by ``agent.passive.analyze_response``; an
        optional private ``_request`` snapshot (added by the passive hook) is
        used for request auth/header/query artifacts.  Only metadata and secret
        fingerprints are persisted.
        """
        if not isinstance(obs, dict):
            return {"ingested": 0, "kinds": {}}
        now_iso = utcnow()
        counts: Dict[str, int] = {}
        ingested = 0
        touched: set = set()

        def add(kind: str, value: str, *, confidence: float = 0.5, metadata: Optional[Dict[str, Any]] = None) -> None:
            nonlocal ingested
            norm = self.normalize_value(kind, value)
            if not norm:
                return
            key = (kind, norm)
            if key in touched:
                # Count one hit per artifact per observation, not per duplicate source.
                return
            touched.add(key)
            rec = self._upsert_locked(
                kind,
                norm,
                confidence=confidence,
                finding_id=finding_id,
                metadata=metadata,
                now_iso=now_iso,
            )
            if rec is not None:
                ingested += 1
                counts[kind] = counts.get(kind, 0) + 1

        endpoint_raw = str(obs.get("endpoint") or "")
        endpoint_norm = self.normalized_endpoint(endpoint_raw)
        api_endpoint_norms: set = set()

        # --- Headers (response custom headers) -------------------------
        for h in obs.get("custom_headers") or []:
            if not isinstance(h, dict):
                continue
            name = str(h.get("name_lower") or h.get("name") or "").strip().lower()
            if not name:
                continue
            val = h.get("value")
            value_hash = str(h.get("value_hash") or "")
            last4 = str(h.get("last4") or "")
            if value_hash:
                fp = f"sha256:{value_hash[:16]}…{last4}" if last4 else f"sha256:{value_hash[:16]}"
            elif val not in (None, ""):
                fp, _h16, last4 = secret_fingerprint(val)
            else:
                fp = ""
            if h.get("redacted") and isinstance(val, str) and "…" in val and not last4:
                last4 = val.rsplit("…", 1)[-1][:4]
            add(
                "header",
                name,
                confidence=0.45,
                metadata={
                    "value_fingerprint": fp,
                    "last4": last4,
                    "redacted": bool(h.get("redacted")),
                    "endpoint": endpoint_norm,
                },
            )

        # --- Cookies (response Set-Cookie metadata) --------------------
        for c in obs.get("cookies") or []:
            if not isinstance(c, dict):
                continue
            name = str(c.get("name") or "").strip().lower()
            if not name:
                continue
            decoded = c.get("decoded_claims") if isinstance(c.get("decoded_claims"), dict) else {}
            claim_names = list(decoded.get("claim_names") or [])[:PHONEY_CLAIM_LIMIT]
            role_claims = list(decoded.get("role_claims") or [])[:20]
            value_hash = str(c.get("value_hash") or "")
            last4 = str(c.get("last4") or "")
            raw_cookie_value = c.get("value")
            if value_hash:
                cookie_fp = f"sha256:{value_hash[:16]}…{last4}" if last4 else f"sha256:{value_hash[:16]}"
            elif raw_cookie_value not in (None, ""):
                cookie_fp, _ch16, last4 = secret_fingerprint(raw_cookie_value)
            else:
                cookie_fp = ""
            add(
                "cookie",
                name,
                confidence=0.5,
                metadata={
                    "value_fingerprint": cookie_fp,
                    "last4": last4,
                    "shape": "jwt" if str(c.get("looks_like") or "") == "jwt" else "cookie",
                    "flags": dict(c.get("flags") or {}),
                    "looks_like": str(c.get("looks_like") or "unknown"),
                    "claim_names": claim_names,
                    "role_claims": role_claims,
                    "endpoint": endpoint_norm,
                },
            )

        # --- Endpoints (URL + API) -------------------------------------
        seen_eps: set = set()
        for e in list(obs.get("endpoints") or []) + list(obs.get("api_endpoints") or []):
            if not isinstance(e, dict):
                continue
            url = str(e.get("url") or "")
            ep = self.normalized_endpoint(url)
            if not ep:
                continue
            is_api = bool(e.get("is_api")) or "/api/" in (urlparse(url).path or "").lower() or "/api/" in ep
            kind = "api_endpoint" if is_api else "url_endpoint"
            if (kind, ep) in seen_eps:
                continue
            seen_eps.add((kind, ep))
            if is_api:
                api_endpoint_norms.add(ep)
            meta = {
                "method": str(e.get("method") or "GET").upper(),
                "source": str(e.get("source") or ""),
                "is_api": is_api,
                "path": str(e.get("path") or ""),
            }
            add(kind, ep, confidence=0.5, metadata=meta)

        # --- Parameters (generic + URL/API scoped) ---------------------
        for p in obs.get("parameters") or []:
            if not isinstance(p, dict):
                continue
            name = str(p.get("name") or "").strip().lower()
            if not name:
                continue
            location = str(p.get("location") or "query").lower()
            hint_url = str(p.get("endpoint_hint") or obs.get("endpoint") or "")
            ep = self.normalized_endpoint(hint_url) or endpoint_norm
            source = str(p.get("source") or "")
            add(
                "param",
                name,
                confidence=0.5,
                metadata={"location": location, "source": source, "endpoint": ep},
            )
            if location in ("query", "url") or source == "url":
                if ep:
                    add(
                        "url_param",
                        f"{ep}?{name}",
                        confidence=0.5,
                        metadata={"location": location, "source": source},
                    )
            is_api_param = (
                location in ("json", "body")
                or ep in api_endpoint_norms
                or ep.endswith("/api")
                or "/api/" in ep
                or source == "json_body"
            )
            if is_api_param and ep:
                add(
                    "api_param",
                    f"{ep}:{location}:{name}",
                    confidence=0.5,
                    metadata={"location": location, "source": source},
                )

        # --- Token-like secrets -> bearer fingerprints only ------------
        for s in obs.get("secrets") or []:
            if not isinstance(s, dict):
                continue
            stype = str(s.get("secret_type") or "").lower()
            if not any(tok in stype for tok in ("token", "jwt", "bearer")):
                continue
            value_hash = str(s.get("value_hash") or "")
            last4 = str(s.get("last4") or "")
            redacted = str(s.get("redacted_value") or "")
            raw_secret_value = s.get("value")
            if not value_hash and not redacted and raw_secret_value not in (None, ""):
                fp, value_hash, last4 = secret_fingerprint(raw_secret_value)
            elif not value_hash and not redacted:
                continue
            else:
                fp = redacted or (f"sha256:{value_hash[:16]}…{last4}" if last4 else f"sha256:{value_hash[:16]}")
            add(
                "bearer",
                fp,
                confidence=0.45,
                metadata={
                    "value_hash": value_hash[:16],
                    "last4": last4,
                    "shape": str(s.get("secret_type") or "token"),
                    "length": s.get("length"),
                    "endpoint": endpoint_norm,
                },
            )

        # --- Request snapshot auth headers / cookies / query -----------
        req = obs.get("_request") if isinstance(obs.get("_request"), dict) else None
        if req:
            req_url = str(req.get("url") or endpoint_raw)
            req_ep = self.normalized_endpoint(req_url)
            headers = req.get("headers") if isinstance(req.get("headers"), dict) else {}
            for raw_name, raw_val in headers.items():
                name = str(raw_name or "").strip().lower()
                if not name:
                    continue
                val = str(raw_val if not isinstance(raw_val, list) else (raw_val[0] if raw_val else ""))
                if name == "authorization":
                    scheme = ""
                    token = val
                    if " " in val.strip():
                        scheme, token = val.strip().split(" ", 1)
                    if scheme.lower() == "bearer" and token.strip():
                        raw_token = token.strip()
                        fp, h16, l4 = secret_fingerprint(raw_token)
                        jwt_meta = _jwt_meta(raw_token)
                        add(
                            "bearer",
                            fp,
                            confidence=0.55,
                            metadata={
                                "value_hash": h16,
                                "last4": l4,
                                "shape": _token_shape(raw_token),
                                "length": len(raw_token),
                                "claim_names": jwt_meta.get("claim_names") or [],
                                "role_claims": jwt_meta.get("role_claims") or [],
                                "alg": jwt_meta.get("alg") or "",
                                "endpoint": req_ep,
                            },
                        )
                    add(
                        "header",
                        "authorization",
                        confidence=0.45,
                        metadata={"scheme": scheme[:24], "endpoint": req_ep},
                    )
                    continue
                if name == "cookie":
                    for part in val.split(";"):
                        part = part.strip()
                        if "=" not in part:
                            continue
                        cname, cval = part.split("=", 1)
                        cname = cname.strip().lower()
                        cval = cval.strip()
                        if not cname:
                            continue
                        fp, h16, l4 = secret_fingerprint(cval)
                        jwt_meta = _jwt_meta(cval)
                        add(
                            "cookie",
                            cname,
                            confidence=0.5,
                            metadata={
                                "value_fingerprint": fp,
                                "last4": l4,
                                "shape": "jwt" if jwt_meta else _token_shape(cval),
                                "claim_names": jwt_meta.get("claim_names") or [],
                                "role_claims": jwt_meta.get("role_claims") or [],
                                "endpoint": req_ep,
                            },
                        )
                    continue
                fp, h16, l4 = secret_fingerprint(val)
                sensitive_header = bool(SENSITIVE_META_KEYS.search(name)) or name in SENSITIVE_HEADER_NAMES
                add(
                    "header",
                    name,
                    confidence=0.4,
                    metadata={
                        "value_fingerprint": fp if sensitive_header else "",
                        "last4": l4 if sensitive_header else "",
                        "endpoint": req_ep,
                    },
                )
            if req_ep:
                is_api = "/api/" in req_ep
                add(
                    "api_endpoint" if is_api else "url_endpoint",
                    req_ep,
                    confidence=0.45,
                    metadata={"method": str(req.get("method") or "GET").upper(), "source": "request"},
                )
                try:
                    for qname, _qval in parse_qsl(urlparse(req_url).query, keep_blank_values=True)[:40]:
                        q = str(qname or "").strip().lower()
                        if not q:
                            continue
                        add("param", q, confidence=0.45, metadata={"location": "query", "endpoint": req_ep})
                        add("url_param", f"{req_ep}?{q}", confidence=0.45, metadata={"location": "query"})
                        if is_api:
                            add("api_param", f"{req_ep}:query:{q}", confidence=0.45, metadata={"location": "query"})
                except Exception:
                    pass

        if ingested and self.autosave:
            with self._lock:
                self._save_locked()
        return {"ingested": ingested, "kinds": counts}

    # ------------------------------------------------------------------
    # Finding / PoC storage (fingerprint + finding_id ref only)
    # ------------------------------------------------------------------
    @classmethod
    def poc_fingerprint(
        cls,
        *,
        url: Any,
        param: str = "",
        location: str = "",
        signal_family: str = "",
        method: str = "GET",
        body: Any = "",
        category: Any = "",
        title: Any = "",
        signals: Optional[Iterable[Any]] = None,
    ) -> Dict[str, Any]:
        raw_url = str(url or "")
        host, path_template = normalize_endpoint_template(raw_url)
        if not host and raw_url:
            raw_key = finding_path_key([], {"url": raw_url})
            host = raw_key.split("/", 1)[0] if raw_key else ""
        try:
            query_names = sorted({k.lower() for k, _v in parse_qsl(urlparse(raw_url).query, keep_blank_values=True)})
        except Exception:
            query_names = []
        param_norm = str(param or "").strip().lower()
        if not param_norm and query_names:
            param_norm = "+".join(query_names)
        loc_norm = str(location or "").strip().lower()
        if not loc_norm:
            loc_norm = "query" if query_names else "path"
        fam = str(signal_family or "").strip().lower() or signal_family_for(category, title, signals)
        match_tuple = [host.lower(), path_template, param_norm, loc_norm, fam]
        fingerprint = "|".join(
            [match_tuple[0], match_tuple[1], param_norm, loc_norm, fam]
        ).lower()
        return {
            "host": host.lower(),
            "path_template": path_template,
            "param_name": param_norm,
            "location": loc_norm,
            "signal_family": fam,
            "match_tuple": match_tuple,
            "fingerprint": fingerprint,
            "poc_key": cls.poc_content_key(method, raw_url, body),
        }

    def store_finding(self, finding: Any) -> Optional[Dict[str, Any]]:
        """Store a PoC fingerprint + finding_id reference (never PoC content)."""
        if not isinstance(finding, dict):
            return None
        finding_id = str(finding.get("id") or "").strip()
        poc = finding.get("poc") if isinstance(finding.get("poc"), dict) else {}
        request: Dict[str, Any] = {}
        for ref in finding.get("evidence_refs") or []:
            if isinstance(ref, dict) and isinstance(ref.get("request"), dict):
                request = ref["request"]
                if ref.get("purpose") in ("proof", "poe", "exploit") or ref.get("verified"):
                    break
        method = str(poc.get("method") or request.get("method") or "GET").upper()
        url = str(poc.get("url") or request.get("url") or "")
        body = poc.get("body") if poc.get("body") is not None else request.get("body")
        if not url:
            return None
        data = finding.get("data") if isinstance(finding.get("data"), dict) else {}
        param = str(data.get("param") or "")
        if not param:
            target_spec = data.get("target_spec") if isinstance(data.get("target_spec"), dict) else {}
            param = str(target_spec.get("param") or "")
        if not param:
            params = data.get("params") if isinstance(data.get("params"), list) else []
            names = [str(p.get("name") if isinstance(p, dict) else p) for p in params if p]
            param = "+".join(n for n in names if n)
        target_spec = data.get("target_spec") if isinstance(data.get("target_spec"), dict) else {}
        location = str(data.get("location") or target_spec.get("location") or "")
        signals = data.get("signals") if isinstance(data.get("signals"), list) else []
        fp = self.poc_fingerprint(
            url=url,
            param=param,
            location=location,
            method=method,
            body=body,
            category=finding.get("category"),
            title=finding.get("title"),
            signals=signals,
        )
        now_iso = utcnow()
        # Stored metadata deliberately excludes URL/body/headers/PoC content.
        metadata = {
            "host": fp["host"],
            "path_template": fp["path_template"],
            "param_name": fp["param_name"],
            "location": fp["location"],
            "signal_family": fp["signal_family"],
            "fingerprint": fp["fingerprint"],
            "category": canonical_category(finding.get("category"), finding.get("title")),
            "source_finding_id": finding_id,
        }
        with self._lock:
            rec = self._upsert_locked(
                POC_KIND,
                fp["poc_key"],
                confidence=0.8,
                finding_id=finding_id,
                metadata=metadata,
                signal_family=fp["signal_family"],
                now_iso=now_iso,
            )
            # Keep explicit top-level fingerprint fields for matching/inspection.
            for key in ("host", "path_template", "param_name", "location", "signal_family", "fingerprint"):
                rec[key] = fp[key]
            rec["match_tuple"] = list(fp["match_tuple"])
            rec["finding_id"] = finding_id
            if finding_id:
                ids = list(rec.get("source_finding_ids") or [])
                if finding_id not in ids:
                    ids.append(finding_id)
                rec["source_finding_ids"] = ids[-50:]
            if self.autosave:
                self._save_locked()
            return _redact_record_obj(copy.deepcopy(rec))

    # ------------------------------------------------------------------
    # Matching (hints only, never findings)
    # ------------------------------------------------------------------
    def _find_record_locked(self, needle: str) -> Optional[Dict[str, Any]]:
        for kind in ALL_KINDS:
            for key, rec in (self.records.get(kind) or {}).items():
                if key == needle or str(rec.get("finding_id") or "") == needle:
                    return rec
        return None

    def _public_seed(self, rec: Dict[str, Any], now_dt: dt.datetime) -> Dict[str, Any]:
        eff = self._effective_confidence_locked(rec, now_dt)
        out = {
            "kind": rec.get("kind"),
            "normalized_value": rec.get("normalized_value"),
            "confidence": round(eff, 4),
            "count": int(rec.get("count") or 0),
            "status": str(rec.get("status") or "active"),
            "stale": bool(eff < STALE_CONFIDENCE_THRESHOLD or rec.get("status") == "fixed"),
            "first_seen": rec.get("first_seen"),
            "last_seen": rec.get("last_seen"),
            "last_confirmed_date": rec.get("last_confirmed_date"),
            "finding_id": str(rec.get("finding_id") or ""),
            "source_finding_ids": list(rec.get("source_finding_ids") or [])[-10:],
            "signal_family": str(rec.get("signal_family") or ""),
            "hint_only": True,
            "auto_promote": False,
            "requires_evidence_gate": True,
            "redacted": True,
        }
        if rec.get("kind") == POC_KIND:
            out.update(
                {
                    "poc_key": rec.get("normalized_value"),
                    "host": rec.get("host"),
                    "path_template": rec.get("path_template"),
                    "param_name": rec.get("param_name"),
                    "location": rec.get("location"),
                    "fingerprint": rec.get("fingerprint"),
                    "match_tuple": list(rec.get("match_tuple") or []),
                }
            )
        meta = rec.get("metadata") if isinstance(rec.get("metadata"), dict) else {}
        if meta:
            out["metadata"] = _redact_record_obj(meta)
        return out

    def match(self, target: Any, *, limit: int = 12) -> Dict[str, Any]:
        """Return redacted historical seeds + PoC markers for a target.

        Matching uses the PoC key ``(host, path-template, param-name, location,
        signal-family)`` plus exact normalized artifact keys.  Every returned
        item is marked ``hint_only`` / ``auto_promote=False``: callers must
        re-run canary signals and the evidence gate from scratch.
        """
        t = dict(target or {}) if isinstance(target, dict) else {}
        if isinstance(t.get("data"), dict):
            merged = dict(t["data"])
            merged.update({k: v for k, v in t.items() if k != "data"})
            t = merged
        url = str(t.get("url") or t.get("target") or t.get("endpoint") or "")
        method = str(t.get("method") or "GET").upper()
        param = str(t.get("param") or "")
        location = str(t.get("location") or "")
        signals = t.get("signals") if isinstance(t.get("signals"), list) else []
        family = str(t.get("signal_family") or "")
        if not family:
            family = signal_family_for(t.get("category"), t.get("title") or t.get("focus"), signals)
        fp = self.poc_fingerprint(
            url=url,
            param=param,
            location=location,
            signal_family=family,
            method=method,
            body=t.get("body") or "",
            category=t.get("category"),
            title=t.get("title"),
            signals=signals,
        )
        now_dt = _now_dt()
        now_iso = utcnow()
        with self._lock:
            self.decay(now=now_iso, save=False)
            seeds: List[Dict[str, Any]] = []
            # Exact artifact matches for this target surface.
            ep = fp["host"] + fp["path_template"]
            if ep:
                for kind in ("url_endpoint", "api_endpoint"):
                    rec = (self.records.get(kind) or {}).get(ep.lower())
                    if rec is not None:
                        seeds.append(self._public_seed(rec, now_dt))
            pname = fp["param_name"].split("+")[0] if fp["param_name"] else ""
            if pname:
                rec = (self.records.get("param") or {}).get(pname.lower())
                if rec is not None:
                    seeds.append(self._public_seed(rec, now_dt))
                if ep:
                    for kind, key in (
                        ("url_param", f"{ep.lower()}?{pname.lower()}"),
                        ("api_param", f"{ep.lower()}:{fp['location']}:{pname.lower()}"),
                    ):
                        rec = (self.records.get(kind) or {}).get(key)
                        if rec is not None:
                            seeds.append(self._public_seed(rec, now_dt))
            # Header / cookie / bearer artifacts matched from target headers/cookies.
            raw_headers = t.get("headers") if isinstance(t.get("headers"), dict) else {}
            header_names: set = set()
            cookie_names: set = set()
            for hk, hv in raw_headers.items():
                hname = str(hk or "").strip().lower()
                hval = str(hv if not isinstance(hv, list) else (hv[0] if hv else ""))
                if not hname:
                    continue
                header_names.add(hname)
                if hname == "authorization":
                    scheme = ""
                    token = hval
                    if " " in hval.strip():
                        scheme, token = hval.strip().split(" ", 1)
                    if scheme.lower() == "bearer" and token.strip():
                        bfp, _bh, _bl = secret_fingerprint(token.strip())
                        rec = (self.records.get("bearer") or {}).get(bfp)
                        if rec is not None:
                            seeds.append(self._public_seed(rec, now_dt))
                if hname == "cookie":
                    for part in hval.split(";"):
                        if "=" in part:
                            cname = part.split("=", 1)[0].strip().lower()
                            if cname:
                                cookie_names.add(cname)
            for cookie_item in t.get("cookies") or []:
                if isinstance(cookie_item, dict) and cookie_item.get("name"):
                    cookie_names.add(str(cookie_item["name"]).lower())
                elif isinstance(cookie_item, str) and cookie_item:
                    cookie_names.add(cookie_item.lower())
            if fp["location"] == "header" and pname:
                header_names.add(pname.lower())
            if fp["location"] == "cookie" and pname:
                cookie_names.add(pname.lower())
            for hname in sorted(header_names):
                rec = (self.records.get("header") or {}).get(hname)
                if rec is not None:
                    seeds.append(self._public_seed(rec, now_dt))
            for cname in sorted(cookie_names):
                rec = (self.records.get("cookie") or {}).get(cname)
                if rec is not None:
                    seeds.append(self._public_seed(rec, now_dt))
            # PoC fingerprint matches: signal-family MUST match too.
            poc_matches: List[Dict[str, Any]] = []
            for rec in (self.records.get(POC_KIND) or {}).values():
                status = str(rec.get("status") or "active")
                if status == "fixed":
                    continue
                r_host = str(rec.get("host") or "").lower()
                r_path = str(rec.get("path_template") or "")
                r_param = str(rec.get("param_name") or "")
                r_loc = str(rec.get("location") or "")
                r_fam = str(rec.get("signal_family") or "").lower()
                if r_host != fp["host"] or r_path != fp["path_template"]:
                    continue
                if r_loc != fp["location"]:
                    continue
                if r_fam != fp["signal_family"].lower():
                    continue
                if fp["param_name"] and r_param and r_param != fp["param_name"]:
                    continue
                # If target carries no explicit param, allow path/body PoCs with any param.
                seed = self._public_seed(rec, now_dt)
                seed["historical"] = True
                poc_matches.append(seed)
            poc_matches.sort(key=lambda x: (-float(x.get("confidence") or 0.0), str(x.get("poc_key") or "")))
            seeds.sort(key=lambda x: (-float(x.get("confidence") or 0.0), str(x.get("kind") or ""), str(x.get("normalized_value") or "")))
            combined = (poc_matches + seeds)[: max(1, int(limit or 12))]
            return {
                "target_key": {
                    "host": fp["host"],
                    "path_template": fp["path_template"],
                    "param_name": fp["param_name"],
                    "location": fp["location"],
                    "signal_family": fp["signal_family"],
                    "fingerprint": fp["fingerprint"],
                    "poc_key": fp["poc_key"],
                },
                "seeds": [s for s in combined if s.get("kind") != POC_KIND],
                "poc_matches": poc_matches[: max(1, int(limit or 12))],
                "matches": combined,
                "poc_markers": [
                    {
                        "finding_id": m.get("finding_id"),
                        "poc_key": m.get("poc_key"),
                        "fingerprint": m.get("fingerprint"),
                        "signal_family": m.get("signal_family"),
                        "path_template": m.get("path_template"),
                        "confidence": m.get("confidence"),
                        "status": m.get("status"),
                        "stale": m.get("stale"),
                    }
                    for m in poc_matches[: max(1, int(limit or 12))]
                ],
                "hint_only": True,
                "auto_promote": False,
                "requires_evidence_gate": True,
            }

    def prompt_summary(self, *, top_k: int = 8, max_chars: int = 1600) -> Dict[str, Any]:
        """Bounded, redacted top-k vault summary for planner/payload prompts."""
        with self._lock:
            self.decay(save=False)
            now_dt = _now_dt()
            rows: List[Dict[str, Any]] = []
            for kind in ALL_KINDS:
                for key, rec in (self.records.get(kind) or {}).items():
                    if str(rec.get("status") or "") == "fixed":
                        continue
                    eff = self._effective_confidence_locked(rec, now_dt)
                    if eff < 0.05:
                        continue
                    row = {
                        "kind": kind,
                        "value": key if kind in ("bearer", "poc") else str(key)[:160],
                        "confidence": round(eff, 3),
                        "status": str(rec.get("status") or "active"),
                        "signal_family": str(rec.get("signal_family") or ""),
                        "finding_id": str(rec.get("finding_id") or ""),
                    }
                    if kind == POC_KIND:
                        row["path_template"] = rec.get("path_template")
                        row["param_name"] = rec.get("param_name")
                        row["fingerprint"] = rec.get("fingerprint")
                    rows.append(row)
            rows.sort(key=lambda r: (-float(r.get("confidence") or 0.0), str(r.get("kind") or ""), str(r.get("value") or "")))
            top = rows[: max(1, int(top_k or 8))]
            summary: Dict[str, Any] = {
                "redacted": True,
                "hint_only": True,
                "auto_promote": False,
                "counts": {k: len(self.records.get(k) or {}) for k in ALL_KINDS},
                "total": sum(len(self.records.get(k) or {}) for k in ALL_KINDS),
                "top": _redact_record_obj(top),
            }
            # Bound the serialized summary to the prompt char budget.
            if max_chars and len(json.dumps(summary, ensure_ascii=False)) > max_chars:
                while summary["top"] and len(json.dumps(summary, ensure_ascii=False)) > max_chars:
                    summary["top"].pop()
                summary["truncated"] = True
            return summary

    def summary(self, *, top_k: int = 8) -> Dict[str, Any]:
        return self.prompt_summary(top_k=top_k)
