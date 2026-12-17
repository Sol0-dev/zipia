#!/usr/bin/env python3
"""Local intentionally-vulnerable lab for testing ffuf-ai end-to-end.

Only for localhost testing. Features:
- CSRF-protected login and registration forms with session cookies
- Auth-required /search with SSTI, SQL error and XSS canaries
- Auth-required /files with fake /etc/passwd LFI
- /api/notes/<id> with IDOR/BOLA (any logged-in user can read any note)
- /api/admin with role check
- /api/me for identity checks
"""
from __future__ import annotations

import argparse
import html
import json
import re
import secrets
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USERS = {
    "alice": {"password": "alicepass", "role": "user", "email": "alice@example.local"},
    "bob": {"password": "bobpass", "role": "user", "email": "bob@example.local"},
    "admin": {"password": "adminpass", "role": "admin", "email": "admin@example.local"},
}
EMAIL_INDEX = {u["email"]: name for name, u in USERS.items()}
SESSIONS: dict[str, str] = {}
CSRF: dict[str, str] = {}
NOTES = {
    "1": {"id": 1, "owner": "alice", "note": "Alice private note: project phoenix launch code 4417"},
    "2": {"id": 2, "owner": "bob", "note": "Bob private note: bank transfer approval token 9821"},
    "3": {"id": 3, "owner": "carol", "note": "Carol private note: HR salary review"},
}
FAKE_PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
)


def page(title: str, body: str) -> bytes:
    return (
        f"<!doctype html><html><head><title>{html.escape(title)}</title></head>"
        f"<body>{body}</body></html>"
    ).encode()


class LabHandler(BaseHTTPRequestHandler):
    server_version = "FfufLab/1.0"

    def log_message(self, fmt: str, *args) -> None:
        if self.server.verbose:  # type: ignore[attr-defined]
            sys.stderr.write("[lab] " + (fmt % args) + "\n")

    # -- helpers ---------------------------------------------------------
    def _cookies(self) -> dict[str, str]:
        out: dict[str, str] = {}
        raw = self.headers.get("Cookie", "")
        for part in raw.split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                out[k] = v
        return out

    def _session_user(self) -> str | None:
        token = self._cookies().get("lab_session")
        return SESSIONS.get(token) if token else None

    def _send(self, status: int, body: bytes, ctype: str = "text/html; charset=utf-8", headers: dict | None = None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, location: str, extra_headers: dict | None = None):
        hdrs = {"Location": location}
        hdrs.update(extra_headers or {})
        self._send(302, b"", "text/plain", hdrs)

    def _read_form(self) -> dict[str, str]:
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        ctype = self.headers.get("Content-Type", "")
        if "application/json" in ctype:
            try:
                data = json.loads(raw)
                return {str(k): str(v) for k, v in data.items()}
            except Exception:
                return {}
        return {k: v[0] for k, v in urllib.parse.parse_qs(raw, keep_blank_values=True).items()}

    def _csrf_for(self) -> str:
        pre = self._cookies().get("lab_pre")
        if not pre or pre not in CSRF:
            pre = secrets.token_hex(8)
            CSRF[pre] = secrets.token_hex(16)
        return pre, CSRF[pre]

    def _pre_cookie_header(self, pre: str) -> str:
        return f"lab_pre={pre}; Path=/; HttpOnly"

    def _check_csrf(self, form: dict[str, str]) -> bool:
        pre = self._cookies().get("lab_pre")
        token = form.get("csrf_token")
        return bool(pre and token and CSRF.get(pre) == token)

    def _form_page(self, title: str, action: str, fields: str, pre: str, csrf: str) -> bytes:
        body = f"<h1>{html.escape(title)}</h1><form method='POST' action='{action}'>"
        body += fields
        body += f"<input type='hidden' name='csrf_token' value='{csrf}'>"
        body += "<button type='submit'>Submit</button></form>"
        return page(title, body)

    # -- GET -------------------------------------------------------------
    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        if path == "/":
            self._send(
                200,
                page(
                    "Ffuf Lab",
                    "<h1>Ffuf Lab</h1><a href='/login'>login</a> | <a href='/register'>register</a>",
                ),
            )
            return
        if path == "/login":
            pre, csrf = self._csrf_for()
            fields = (
                "<input name='username' type='text'>"
                "<input name='password' type='password'>"
            )
            body = self._form_page("Login", "/login", fields, pre, csrf)
            self._send(200, body, headers={"Set-Cookie": self._pre_cookie_header(pre)})
            return
        if path == "/register":
            pre, csrf = self._csrf_for()
            fields = (
                "<input name='username' type='text'>"
                "<input name='email' type='email'>"
                "<input name='password' type='password'>"
                "<input name='confirm_password' type='password'>"
            )
            body = self._form_page("Register", "/register", fields, pre, csrf)
            self._send(200, body, headers={"Set-Cookie": self._pre_cookie_header(pre)})
            return
        if path == "/logout":
            token = self._cookies().get("lab_session")
            if token:
                SESSIONS.pop(token, None)
            self._redirect("/login")
            return
        if path == "/api/me":
            user = self._session_user()
            if not user:
                self._send(401, json.dumps({"error": "unauthorized"}).encode(), "application/json")
                return
            info = USERS[user]
            self._send(
                200,
                json.dumps({"username": user, "role": info["role"], "email": info["email"]}).encode(),
                "application/json",
            )
            return

        # Auth-required endpoints below.
        user = self._session_user()
        if not user:
            if path.startswith("/api/"):
                self._send(401, json.dumps({"error": "unauthorized"}).encode(), "application/json")
            else:
                self._redirect("/login")
            return

        if path == "/profile":
            info = USERS[user]
            self._send(
                200,
                page(
                    "Profile",
                    f"<h1>Welcome {html.escape(user)}</h1><p>role={info['role']} email={info['email']}</p>",
                ),
            )
            return
        if path == "/search":
            q = qs.get("q", [""])[0]
            rendered = q
            # Simulate template evaluation for common arithmetic probes.
            rendered = re.sub(r"\{\{\s*7\s*\*\s*7\s*\}\}", "49", rendered)
            rendered = re.sub(r"\$\{\s*7\s*\*\s*7\s*\}", "49", rendered)
            rendered = re.sub(r"<%=\s*7\s*\*\s*7\s*%>", "49", rendered)
            # Simulate a SQL error on a raw quote.
            if "'" in q and "\\'" not in q:
                body = page(
                    "Search error",
                    "<h1>Database error</h1><pre>sqlite3.OperationalError: near \"'\": syntax error</pre>"
                    f"<p>Query: SELECT * FROM items WHERE name LIKE '%{q}%'</p>",
                )
                self._send(200, body)
                return
            body = page(
                "Search",
                f"<h1>Search</h1><div class='result'>Results for: {rendered}</div>",
            )
            self._send(200, body)
            return
        if path == "/files":
            name = qs.get("name", [""])[0]
            low = urllib.parse.unquote(name).lower()
            if ".." in low and "passwd" in low:
                self._send(200, FAKE_PASSWD.encode(), "text/plain")
                return
            self._send(200, f"File not found: {name}".encode(), "text/plain")
            return
        if path.startswith("/api/notes/"):
            note_id = path.rsplit("/", 1)[-1]
            note = NOTES.get(note_id)
            if not note:
                self._send(404, json.dumps({"error": "not found"}).encode(), "application/json")
                return
            self._send(200, json.dumps(note).encode(), "application/json")
            return
        if path == "/api/admin":
            if USERS[user]["role"] != "admin":
                self._send(403, json.dumps({"error": "forbidden", "user": user}).encode(), "application/json")
                return
            self._send(200, json.dumps({"admin": True, "users": list(USERS)}).encode(), "application/json")
            return
        self._send(404, page("Not Found", "<h1>404 Not Found</h1>"))

    # -- POST ------------------------------------------------------------
    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        form = self._read_form()
        if path in ("/login", "/register"):
            if not self._check_csrf(form):
                self._send(403, page("CSRF", "<h1>Invalid CSRF token</h1>"))
                return
        if path == "/login":
            identifier = form.get("username", "")
            password = form.get("password", "")
            username = identifier if identifier in USERS else EMAIL_INDEX.get(identifier)
            if not username or USERS[username]["password"] != password:
                self._send(401, page("Login", "<h1>Invalid credentials</h1>"))
                return
            token = secrets.token_hex(16)
            SESSIONS[token] = username
            self._redirect(
                "/profile",
                {"Set-Cookie": f"lab_session={token}; Path=/; HttpOnly; SameSite=Lax"},
            )
            return
        if path == "/register":
            identifier = form.get("username") or form.get("email") or ""
            email = form.get("email") or identifier
            password = form.get("password", "")
            if len(identifier) < 3 or len(password) < 6:
                self._send(400, page("Register", "<h1>Invalid registration data</h1>"))
                return
            if identifier in USERS or email in EMAIL_INDEX:
                self._send(409, page("Register", "<h1>User already exists</h1>"))
                return
            USERS[identifier] = {"password": password, "role": "user", "email": email}
            EMAIL_INDEX[email] = identifier
            self._redirect("/login")
            return
        self._send(404, page("Not Found", "<h1>404 Not Found</h1>"))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8899)
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()
    srv = ThreadingHTTPServer((args.host, args.port), LabHandler)
    srv.verbose = args.verbose  # type: ignore[attr-defined]
    print(f"[lab] listening on http://{args.host}:{args.port}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
