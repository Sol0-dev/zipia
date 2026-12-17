#!/usr/bin/env python3
"""Automatic authentication / registration helpers for zipia.

Handles:
- raw cookie / bearer / api-key / basic auth injection
- login form discovery + CSRF hidden fields + cookie/token capture
- JSON token extraction (Authorization: Bearer ...)
- automatic account registration on authorized targets (--register)
- session verification and re-login
"""
from __future__ import annotations

import hashlib
import json
import random
import re
import secrets
import string
import sys
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import requests

import zipia_egress
from bs4 import BeautifulSoup

USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) zipia/1.0"

LOGIN_PATHS = [
    "/login",
    "/signin",
    "/sign-in",
    "/auth/login",
    "/account/login",
    "/users/sign_in",
    "/session/new",
    "/api/login",
    "/api/auth/login",
]
REGISTER_PATHS = [
    "/register",
    "/signup",
    "/sign-up",
    "/join",
    "/auth/register",
    "/account/register",
    "/users/sign_up",
    "/api/register",
    "/api/auth/register",
]
# JSON/API endpoints commonly used by SPA/REST applications (e.g. OWASP Juice Shop).
JSON_LOGIN_PATHS = [
    "/rest/user/login",
    "/api/login",
    "/api/auth/login",
    "/api/v1/login",
    "/api/v2/login",
    "/auth/login",
    "/users/login",
    "/api/session",
    "/session",
    "/api/token",
    "/login",
]
JSON_REGISTER_PATHS = [
    "/api/Users",
    "/api/users",
    "/api/register",
    "/api/auth/register",
    "/rest/user/register",
    "/api/v1/users",
    "/api/v1/register",
    "/signup",
    "/register",
]

TOKEN_KEYS = {
    "token",
    "access_token",
    "accesstoken",
    "jwt",
    "id_token",
    "idtoken",
    "auth_token",
    "authtoken",
}
CSRF_NAMES = {
    "csrf",
    "csrf_token",
    "csrfmiddlewaretoken",
    "_token",
    "authenticity_token",
    "__requestverificationtoken",
    "xsrf_token",
}


def credential_fingerprint(material: str) -> str:
    """Non-reversible short fingerprint for credential material (never raw)."""
    if not material:
        return ""
    return hashlib.sha256(material.encode("utf-8", "replace")).hexdigest()[:16]


def identity_credential_fingerprint(identity: Optional["Identity"]) -> str:
    """Return the stored fingerprint or derive one from available secret material."""
    if identity is None:
        return ""
    if getattr(identity, "credential_fingerprint", ""):
        return identity.credential_fingerprint
    parts: List[str] = []
    if identity.username or identity.password:
        parts.append(f"credential:{identity.username or ''}\x00{identity.password or ''}")
    for k, v in identity.headers.items():
        lk = str(k).lower()
        if lk == "authorization":
            if str(v).lower().startswith("bearer "):
                parts.append("bearer:" + str(v).split(None, 1)[1].strip())
            else:
                parts.append("authorization:" + str(v))
        elif lk in ("x-api-key", "api-key") or "token" in lk:
            parts.append(f"header:{lk}={v}")
    if identity.cookies:
        canon = ";".join(f"{k}={identity.cookies[k]}" for k in sorted(identity.cookies))
        parts.append("cookie:" + canon)
    if identity.basic_auth:
        parts.append("basic:" + f"{identity.basic_auth[0]}:{identity.basic_auth[1]}")
    return credential_fingerprint("\x00".join(p for p in parts if p))


def infer_auth_mode(identity: Optional["Identity"]) -> str:
    if identity is None:
        return "anonymous"
    if getattr(identity, "auth_mode", "") and identity.auth_mode != "anonymous":
        return identity.auth_mode
    for k, v in identity.headers.items():
        if str(k).lower() == "authorization" and str(v).lower().startswith("bearer "):
            return "bearer"
    if identity.cookies:
        return "cookie"
    if identity.headers or identity.basic_auth or identity.username or identity.password:
        return "credential"
    return "anonymous"


@dataclass
class Identity:
    name: str
    username: Optional[str] = None
    password: Optional[str] = None
    login_url: Optional[str] = None
    cookies: Dict[str, str] = field(default_factory=dict)
    headers: Dict[str, str] = field(default_factory=dict)
    basic_auth: Optional[Tuple[str, str]] = None
    verified: bool = False
    authenticated: bool = False
    notes: List[str] = field(default_factory=list)
    generated: bool = False
    auth_mode: str = "anonymous"
    credential_fingerprint: str = ""
    cookie_override: bool = False

    def public(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "username": self.username,
            "authenticated": self.authenticated,
            "verified": self.verified,
            "auth_mode": infer_auth_mode(self),
            "credential_fingerprint": identity_credential_fingerprint(self),
            "cookie_names": sorted(self.cookies.keys()),
            "header_names": sorted(self.headers.keys()),
            "login_url": self.login_url,
            "notes": self.notes[-5:],
        }

    def to_storage(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "username": self.username,
            "password": self.password,
            "login_url": self.login_url,
            "cookies": self.cookies,
            "headers": self.headers,
            "basic_auth": list(self.basic_auth) if self.basic_auth else None,
            "verified": self.verified,
            "authenticated": self.authenticated,
            "auth_mode": infer_auth_mode(self),
            "credential_fingerprint": identity_credential_fingerprint(self),
            "notes": self.notes,
            "generated": self.generated,
        }


def new_session(verify: bool = True) -> requests.Session:
    s = requests.Session()
    s.headers.update({"User-Agent": USER_AGENT})
    s.verify = verify
    try:
        zipia_egress.govern_session(s, namespace="auth")
    except Exception:
        pass
    return s


def parse_forms(html: str, page_url: str) -> List[Dict[str, Any]]:
    soup = BeautifulSoup(html, "html.parser")
    forms: List[Dict[str, Any]] = []
    for form in soup.find_all("form"):
        action = form.get("action") or page_url
        method = (form.get("method") or "GET").upper()
        inputs: List[Dict[str, Any]] = []
        for inp in form.find_all(["input", "select", "textarea"]):
            name = inp.get("name")
            if not name:
                continue
            itype = (inp.get("type") or inp.name or "text").lower()
            value = inp.get("value") or ""
            if inp.name == "textarea":
                value = inp.get_text() or ""
            if inp.name == "select":
                opt = inp.find("option", selected=True) or inp.find("option")
                value = opt.get("value", opt.get_text()) if opt else ""
            inputs.append({"name": name, "type": itype, "value": value})
        forms.append(
            {
                "page_url": page_url,
                "action": urljoin(page_url, action),
                "method": method,
                "inputs": inputs,
            }
        )
    return forms


def _form_has_password(form: Dict[str, Any]) -> bool:
    return any(i["type"] == "password" for i in form["inputs"])


def _guess_username_field(form: Dict[str, Any]) -> Optional[str]:
    candidates: List[Tuple[int, str]] = []
    for inp in form["inputs"]:
        if inp["type"] in ("password", "hidden", "submit", "checkbox", "radio", "file"):
            continue
        n = inp["name"].lower()
        score = 0
        if inp["type"] in ("email",):
            score += 50
        if any(k in n for k in ("user", "login", "email", "account", "identifier", "name")):
            score += 30
        if inp["type"] in ("text", "email", "tel"):
            score += 10
        if score:
            candidates.append((score, inp["name"]))
    candidates.sort(reverse=True)
    return candidates[0][1] if candidates else None


def _guess_password_field(form: Dict[str, Any]) -> Optional[str]:
    for inp in form["inputs"]:
        if inp["type"] == "password":
            return inp["name"]
        if "pass" in inp["name"].lower():
            return inp["name"]
    return None


def _hidden_fields(form: Dict[str, Any]) -> Dict[str, str]:
    return {
        inp["name"]: inp["value"]
        for inp in form["inputs"]
        if inp["type"] == "hidden"
    }


def _fetch_page(session: requests.Session, url: str, timeout: int = 10) -> Optional[requests.Response]:
    try:
        return session.get(url, timeout=timeout, allow_redirects=True)
    except requests.RequestException:
        return None


def _candidate_urls(base_url: str, paths: List[str]) -> List[str]:
    parsed = urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    return [origin + p for p in paths]


def _discover_form(
    session: requests.Session,
    target_url: str,
    explicit_url: Optional[str],
    kind: str,
) -> Optional[Tuple[str, str, Dict[str, Any]]]:
    """Return (page_url, html, login_or_signup_form)."""
    candidates: List[str] = []
    if explicit_url:
        candidates.append(explicit_url)
    # Check links on the target/root page first.
    for page in [target_url, urlparse(target_url).scheme + "://" + urlparse(target_url).netloc + "/"]:
        resp = _fetch_page(session, page)
        if not resp or resp.status_code >= 400:
            continue
        soup = BeautifulSoup(resp.text, "html.parser")
        for a in soup.find_all("a", href=True):
            text = (a.get_text() or "").lower()
            href = a["href"]
            if kind == "login" and ("login" in href.lower() or "sign in" in text or "log in" in text):
                candidates.append(urljoin(page, href))
            if kind == "register" and (
                any(k in href.lower() for k in ("register", "signup", "sign-up"))
                or "sign up" in text
                or "register" in text
            ):
                candidates.append(urljoin(page, href))
        break
    paths = LOGIN_PATHS if kind == "login" else REGISTER_PATHS
    candidates.extend(_candidate_urls(target_url, paths))
    # Same-origin only, dedupe preserving order.
    parsed = urlparse(target_url)
    origin = (parsed.scheme, parsed.netloc)
    seen = set()
    for url in candidates:
        p = urlparse(url)
        if (p.scheme, p.netloc) != origin:
            continue
        if url in seen:
            continue
        seen.add(url)
        resp = _fetch_page(session, url)
        if resp is None or resp.status_code >= 400:
            continue
        forms = parse_forms(resp.text, resp.url)
        for form in forms:
            if _form_has_password(form):
                return resp.url, resp.text, form
    return None


def _extract_token(obj: Any) -> Optional[str]:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in TOKEN_KEYS and isinstance(v, str) and len(v) > 8:
                return v
        for v in obj.values():
            token = _extract_token(v)
            if token:
                return token
    elif isinstance(obj, list):
        for v in obj:
            token = _extract_token(v)
            if token:
                return token
    return None


def _sync_session_to_identity(session: requests.Session, identity: Identity, resp: Optional[requests.Response] = None) -> None:
    identity.cookies = {c.name: c.value for c in session.cookies}
    if resp is not None:
        ctype = (resp.headers.get("content-type") or "").lower()
        if "json" in ctype or resp.text.lstrip().startswith(("{", "[")):
            try:
                token = _extract_token(resp.json())
                if token:
                    identity.headers["Authorization"] = f"Bearer {token}"
                    identity.notes.append("captured bearer token from login response")
            except Exception:
                pass
    # Make CSRF tokens usable on subsequent state-changing requests.
    for name, value in identity.cookies.items():
        if name.lower() in ("csrftoken", "xsrf-token", "csrf_token"):
            identity.headers.setdefault("X-CSRFToken", value)
            identity.headers.setdefault("X-XSRF-TOKEN", value)
            break


def _is_login_page(url: str, resp: requests.Response) -> bool:
    path = urlparse(resp.url).path.lower()
    if any(x in path for x in ("login", "signin", "sign-in", "session")):
        return True
    ct = (resp.headers.get("content-type") or "").lower()
    if "html" in ct and "password" in resp.text.lower() and ("login" in resp.text.lower() or "sign in" in resp.text.lower()):
        return True
    return False


def verify_identity(
    identity: Identity,
    target_url: str,
    keyword: str = "FUZZ",
    timeout: int = 10,
    verify_tls: bool = True,
) -> bool:
    """Check whether the identity is accepted by the target."""
    session = new_session(verify_tls)
    session.cookies.update(identity.cookies)
    session.headers.update(identity.headers)
    if identity.basic_auth:
        session.auth = identity.basic_auth
    # Use target without keyword replaced by a harmless marker.
    url = target_url.replace(keyword, "__zipia_check__")
    try:
        resp = session.get(url, timeout=timeout, allow_redirects=True)
    except requests.RequestException as exc:
        identity.notes.append(f"verify error: {exc}")
        identity.verified = False
        return False
    denied = resp.status_code in (401, 403) or _is_login_page(target_url, resp)
    # A fresh anonymous request could also return 403 for a protected endpoint.
    if denied:
        identity.verified = False
        identity.notes.append(f"verify got {resp.status_code} at {resp.url}")
        return False
    identity.verified = True
    return True


def _submit_login_form(
    session: requests.Session,
    identity: Identity,
    page_url: str,
    html: str,
    form: Dict[str, Any],
    timeout: int = 10,
) -> requests.Response:
    data: Dict[str, str] = {}
    for inp in form["inputs"]:
        if inp["type"] == "hidden":
            data[inp["name"]] = inp["value"]
    user_fields = []
    for inp in form["inputs"]:
        n = inp["name"].lower()
        if inp["type"] == "password":
            continue
        if inp["type"] == "email" or inp["type"] in ("text", "tel") or any(
            k in n for k in ("user", "email", "login", "account", "identifier")
        ):
            if any(k in n for k in ("user", "email", "login", "account", "identifier")) or inp["type"] == "email" or len(
                [i for i in form["inputs"] if i["type"] in ("text", "email")]
            ) == 1:
                user_fields.append(inp["name"])
    pass_fields = [i["name"] for i in form["inputs"] if i["type"] == "password"]
    if not pass_fields:
        raise RuntimeError("login form has no password field")
    if not user_fields:
        guessed = _guess_username_field(form)
        if guessed:
            user_fields = [guessed]
    for uf in user_fields:
        data[uf] = identity.username or ""
    for pf in pass_fields:
        data[pf] = identity.password or ""
    method = form["method"] if form["method"] in ("POST", "GET") else "POST"
    if method == "GET":
        resp = session.get(form["action"], params=data, timeout=timeout, allow_redirects=True)
    else:
        resp = session.post(form["action"], data=data, timeout=timeout, allow_redirects=True)
    identity.notes.append(
        f"submitted login form at {form['action']} user_fields={user_fields} pass_fields={pass_fields} hidden={list(_hidden_fields(form))}"
    )
    return resp


def _same_origin(url: str, target_url: str) -> bool:
    a = urlparse(url)
    b = urlparse(target_url)
    return (a.scheme, a.netloc) == (b.scheme, b.netloc)


def _json_login(
    session: requests.Session,
    identity: Identity,
    target_url: str,
    explicit_url: Optional[str],
    timeout: int = 10,
) -> Optional[requests.Response]:
    """Try common JSON login endpoints and field combinations."""
    candidates: List[str] = []
    if explicit_url:
        candidates.append(explicit_url)
    parsed = urlparse(target_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    candidates.extend(origin + p for p in JSON_LOGIN_PATHS)
    seen = set()
    username = identity.username or ""
    password = identity.password or ""
    combos = [
        {"email": username, "password": password},
        {"username": username, "password": password},
    ]
    for url in candidates:
        if url in seen or not _same_origin(url, target_url):
            continue
        seen.add(url)
        for combo in combos:
            try:
                resp = session.post(url, json=combo, timeout=timeout, allow_redirects=False)
            except requests.RequestException:
                continue
            if resp.status_code in (404, 405):
                break  # wrong endpoint; do not try more payload shapes
            ctype = (resp.headers.get("content-type") or "").lower()
            has_token = False
            if "json" in ctype or resp.text.lstrip().startswith(("{", "[")):
                try:
                    has_token = bool(_extract_token(resp.json()))
                except Exception:
                    has_token = False
            new_cookie = any(c.name not in identity.cookies for c in session.cookies)
            if resp.status_code in (200, 201, 202) and (has_token or new_cookie or bool(session.cookies)):
                # Avoid false success on a login page returned by a wrong endpoint.
                if not _is_login_page(url, resp) or has_token:
                    identity.notes.append(
                        f"authenticated via JSON endpoint {url} fields={list(combo)} status={resp.status_code}"
                    )
                    return resp
            if resp.status_code in (401, 403, 400):
                # Endpoint exists but this field combo failed; try the next combo.
                continue
    return None


def _generate_credentials(identity: Identity, is_email: bool = True) -> None:
    suffix = secrets.token_hex(4)
    if not identity.username:
        identity.username = f"zipia_{suffix}@example.local" if is_email else f"zipia_{suffix}"
    if not identity.password:
        alphabet = string.ascii_letters + string.digits
        identity.password = "Zipia_" + "".join(secrets.choice(alphabet) for _ in range(18)) + "!"
    identity.generated = True


def _json_register(
    session: requests.Session,
    identity: Identity,
    target_url: str,
    explicit_url: Optional[str],
    timeout: int = 10,
) -> Optional[requests.Response]:
    candidates: List[str] = []
    if explicit_url:
        candidates.append(explicit_url)
    parsed = urlparse(target_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    candidates.extend(origin + p for p in JSON_REGISTER_PATHS)
    username = identity.username or ""
    if "@" not in username:
        email = f"{username}@example.local"
    else:
        email = username
    password = identity.password or ""
    combos = [
        {"email": email, "password": password, "passwordRepeat": password},
        {"username": username, "email": email, "password": password, "passwordRepeat": password},
        {"username": username, "email": email, "password": password},
        {"username": username, "password": password},
    ]
    seen = set()
    for url in candidates:
        if url in seen or not _same_origin(url, target_url):
            continue
        seen.add(url)
        for combo in combos:
            try:
                resp = session.post(url, json=combo, timeout=timeout, allow_redirects=False)
            except requests.RequestException:
                continue
            if resp.status_code in (404, 405):
                break
            if 200 <= resp.status_code < 300:
                identity.notes.append(
                    f"registered via JSON endpoint {url} fields={list(combo)} status={resp.status_code}"
                )
                return resp
            # 400 validation error: try another shape; 409/other means already exists/user issue.
            if resp.status_code in (400, 422):
                continue
            if resp.status_code in (409, 403):
                return None
    return None


def authenticate(
    identity: Identity,
    target_url: str,
    login_url: Optional[str] = None,
    timeout: int = 10,
    verify_tls: bool = True,
    brain: Any = None,
    keyword: str = "FUZZ",
) -> Identity:
    """Attempt authentication for an identity using its credentials or raw tokens."""
    if (
        identity.cookies
        or identity.headers.get("Authorization")
        or identity.headers.get("X-API-Key")
        or identity.basic_auth
    ) and not identity.password:
        # Raw credentials already supplied (no username/password to perform a form login with).
        identity.authenticated = bool(identity.cookies or identity.headers or identity.basic_auth)
        verify_identity(identity, target_url, keyword=keyword, timeout=timeout, verify_tls=verify_tls)
        return identity
    if not identity.username or not identity.password:
        identity.notes.append("no credentials supplied")
        return identity

    session = new_session(verify_tls)
    found = _discover_form(session, target_url, login_url, "login")
    if found:
        page_url, html, form = found
        identity.login_url = page_url
        try:
            resp = _submit_login_form(session, identity, page_url, html, form, timeout=timeout)
            _sync_session_to_identity(session, identity, resp)
            ok = bool(identity.cookies or identity.headers.get("Authorization")) and not _is_login_page(page_url, resp)
            if not ok and brain is not None:
                try:
                    plan = brain.propose_login(page_url, html[:1500], [form], identity.username or "")
                    fields = plan.get("fields") if isinstance(plan, dict) else None
                    if isinstance(fields, dict):
                        data: Dict[str, str] = {}
                        for fname, token in fields.items():
                            if token in ("username", "email"):
                                data[fname] = identity.username or ""
                            elif token in ("password", "confirm_password"):
                                data[fname] = identity.password or ""
                            else:
                                data[fname] = str(token)
                        method = str(plan.get("method") or "POST").upper()
                        ctype = str(plan.get("content_type") or "form").lower()
                        url = urljoin(page_url, str(plan.get("login_url") or page_url))
                        if ctype == "json":
                            resp = session.post(url, json=data, timeout=timeout, allow_redirects=True)
                        elif method == "GET":
                            resp = session.get(url, params=data, timeout=timeout, allow_redirects=True)
                        else:
                            resp = session.post(url, data=data, timeout=timeout, allow_redirects=True)
                        _sync_session_to_identity(session, identity, resp)
                        identity.notes.append("used AI-proposed login mapping")
                        ok = bool(identity.cookies or identity.headers.get("Authorization")) and not _is_login_page(page_url, resp)
                except Exception as exc:
                    identity.notes.append(f"AI login mapping failed: {exc}")
            if ok and (identity.cookies or identity.headers.get("Authorization")):
                identity.authenticated = True
                verify_identity(identity, target_url, keyword=keyword, timeout=timeout, verify_tls=verify_tls)
                if identity.verified:
                    identity.notes.append("verified authenticated session")
                return identity
        except Exception as exc:
            identity.notes.append(f"login form request failed: {exc}")
    if not found:
        identity.notes.append("no HTML login form found; trying JSON API login discovery")

    # Fallback: JSON/REST login endpoints (SPA apps, Juice Shop, etc.).
    json_session = new_session(verify_tls)
    jresp = _json_login(json_session, identity, target_url, login_url, timeout=timeout)
    if jresp is not None:
        identity.cookies = {c.name: c.value for c in json_session.cookies}
        identity.headers.pop("Authorization", None)
        _sync_session_to_identity(json_session, identity, jresp)
        identity.authenticated = bool(identity.cookies or identity.headers.get("Authorization"))
        verify_identity(identity, target_url, keyword=keyword, timeout=timeout, verify_tls=verify_tls)
        if identity.verified:
            identity.notes.append("verified authenticated session")
        return identity
    identity.notes.append("could not authenticate via HTML form or JSON API")
    return identity


def register_identity(
    identity: Identity,
    target_url: str,
    register_url: Optional[str] = None,
    timeout: int = 10,
    verify_tls: bool = True,
    brain: Any = None,
    keyword: str = "FUZZ",
) -> Identity:
    """Register a new account on the target and then authenticate it."""
    session = new_session(verify_tls)
    found = _discover_form(session, target_url, register_url, "register")
    registered = False
    if found:
        page_url, html, form = found
        fields = {i["name"]: i for i in form["inputs"]}
        password_fields = [i["name"] for i in form["inputs"] if i["type"] == "password"]
        if password_fields:
            is_email_form = any(
                i["type"] == "email" or "email" in i["name"].lower() for i in form["inputs"]
            )
            _generate_credentials(identity, is_email=is_email_form)
            data: Dict[str, str] = {}
            for inp in form["inputs"]:
                if inp["type"] == "hidden":
                    data[inp["name"]] = inp["value"]
            for inp in form["inputs"]:
                n = inp["name"].lower()
                typ = inp["type"]
                if typ in ("hidden", "password", "submit", "checkbox", "radio", "file"):
                    continue
                if n in data:
                    continue
                if typ == "email" or "email" in n:
                    data[inp["name"]] = identity.username or ""
                elif any(k in n for k in ("user", "login", "account", "identifier")):
                    data[inp["name"]] = identity.username or ""
                elif typ in ("text", "tel"):
                    # Fallback identifier field.
                    if "first" in n or n in ("fname", "given_name"):
                        data[inp["name"]] = "Ffuf"
                    elif "last" in n or n in ("lname", "family_name", "surname"):
                        data[inp["name"]] = "Agent"
                    elif not any(k in key.lower() for key in data for k in ("user", "email", "login")):
                        data[inp["name"]] = identity.username or ""
            for pf in password_fields:
                data[pf] = identity.password or ""
            method = form["method"] if form["method"] in ("POST", "GET") else "POST"
            try:
                if method == "GET":
                    resp = session.get(form["action"], params=data, timeout=timeout, allow_redirects=True)
                else:
                    resp = session.post(form["action"], data=data, timeout=timeout, allow_redirects=True)
                identity.notes.append(f"submitted registration form at {form['action']} fields={list(data)}")
                _sync_session_to_identity(session, identity, resp)
                registered = 200 <= resp.status_code < 400
            except Exception as exc:
                identity.notes.append(f"registration form request failed: {exc}")

    if not registered:
        # Fallback: JSON/REST registration endpoints.
        _generate_credentials(identity, is_email=True)
        json_session = new_session(verify_tls)
        jresp = _json_register(json_session, identity, target_url, register_url, timeout=timeout)
        if jresp is None:
            identity.notes.append("could not register via HTML form or JSON API")
            return identity
        _sync_session_to_identity(json_session, identity, jresp)

    # If registration logged us in, verify; otherwise perform login.
    if identity.cookies or identity.headers.get("Authorization"):
        verify_identity(identity, target_url, keyword=keyword, timeout=timeout, verify_tls=verify_tls)
        if identity.verified:
            identity.authenticated = True
            identity.notes.append("registration session verified")
            return identity
    # Clear any pre-registration/session cookies before logging in with the new credentials.
    identity.cookies = {}
    if identity.password:
        identity.headers.pop("Authorization", None)
    return authenticate(
        identity,
        target_url,
        login_url=None,
        timeout=timeout,
        verify_tls=verify_tls,
        brain=brain,
        keyword=keyword,
    )


def identity_headers_for_ffuf(identity: Optional[Identity]) -> List[Tuple[str, str]]:
    """Return headers needed to reproduce this identity in ffuf / requests."""
    if identity is None:
        return []
    headers: List[Tuple[str, str]] = []
    for k, v in identity.headers.items():
        if k.lower() == "cookie":
            continue
        headers.append((k, v))
    if identity.cookies:
        cookie_val = "; ".join(f"{k}={v}" for k, v in identity.cookies.items())
        headers.append(("Cookie", cookie_val))
    return headers


def merge_cookie_header(base_cookie: str, identity: Optional[Identity]) -> str:
    cookies: Dict[str, str] = {}
    cookie_override = bool(identity is not None and getattr(identity, "cookie_override", False))
    if base_cookie and not cookie_override:
        for part in base_cookie.split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                cookies[k] = v
    if identity:
        cookies.update(identity.cookies)
    return "; ".join(f"{k}={v}" for k, v in cookies.items())
