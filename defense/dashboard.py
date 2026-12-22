"""A small web dashboard: alerts, blocks, agents. No JavaScript, no dependency."""
import secrets
import threading
import time
from datetime import datetime
from html import escape
from urllib.parse import parse_qs

from .accounts import check_password
from .server import Handler, Server

SESSION = 8 * 3600
COOKIE = "sentinelle_session"
ATTEMPTS, ATTEMPTS_WINDOW = 5, 300
HEADERS = [
    ("Content-Type", "text/html; charset=utf-8"),
    ("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; "
                                "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Cache-Control", "no-store"),
]
STYLE = """
:root{color-scheme:light dark;--line:#8884}
body{font:15px/1.5 system-ui,sans-serif;max-width:62rem;margin:2rem auto;padding:0 1rem}
header{display:flex;justify-content:space-between;align-items:center;gap:1rem;flex-wrap:wrap}
section{overflow-x:auto}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:.35rem .6rem;border-bottom:1px solid var(--line)}
.critical{color:#d33;font-weight:600}.high{color:#c70}
form{display:inline}input,button{font:inherit;padding:.3rem .6rem}
.login{display:grid;gap:.6rem;max-width:18rem}
"""


def when(timestamp):
    return datetime.fromtimestamp(timestamp).strftime("%Y-%m-%d %H:%M:%S")


def page(body, refresh=False):
    meta = '<meta http-equiv="refresh" content="30">' if refresh else ""
    return (f'<!doctype html><html lang="en"><meta charset="utf-8">{meta}'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            f"<title>Sentinelle Defense</title><style>{STYLE}</style>{body}</html>").encode()


def table(title, headings, rows):
    """Cells are (text, css class) or ready-made HTML wrapped in a list."""
    if not rows:
        return f"<section><h2>{title}</h2><p>Nothing yet.</p></section>"
    head = "".join(f"<th>{h}</th>" for h in headings)
    body = ""
    for row in rows:
        cells = ""
        for cell in row:
            if isinstance(cell, list):
                cells += f"<td>{cell[0]}</td>"
            else:
                text, css = cell if isinstance(cell, tuple) else (cell, "")
                # account names come from attackers: everything is escaped
                cells += f'<td class="{css}">{escape(str(text))}</td>'
        body += f"<tr>{cells}</tr>"
    return f"<section><h2>{title}</h2><table><tr>{head}</tr>{body}</table></section>"


def login_page(message=""):
    return page(f"<h1>Sentinelle Defense</h1><p>{escape(message)}</p>"
                '<form class="login" method="post" action="/login">'
                '<input name="name" placeholder="User" required autocomplete="username">'
                '<input name="password" type="password" placeholder="Password" required '
                'autocomplete="current-password"><button>Sign in</button></form>')


def overview(store, name, role, csrf):
    token = f'<input type="hidden" name="csrf" value="{csrf}">'
    blocks = []
    for ip, seconds in sorted(store.blocks().items()):
        row = [ip, f"{seconds // 60} min"]
        if role == "admin":
            row.append([f'<form method="post" action="/unblock">{token}'
                        f'<input type="hidden" name="ip" value="{escape(ip)}">'
                        "<button>Unblock</button></form>"])
        blocks.append(row)
    alerts = [(when(last), (severity, severity), rule, ip or "several", account[:64], count)
              for severity, rule, ip, account, _, last, count in reversed(store.alerts(100))]
    now = time.time()
    machines = [(machine, when(seen), "ok" if now - seen < 60 else ("silent", "critical"))
                for machine, seen in store.machines()]
    body = (f"<header><h1>Sentinelle Defense</h1><div>{escape(name)} ({role}) "
            f'<form method="post" action="/logout">{token}<button>Sign out</button></form>'
            "</div></header>"
            + table("Blocked addresses",
                    ["Address", "Remaining"] + ([""] if role == "admin" else []), blocks)
            + table("Latest alerts",
                    ["Last seen", "Severity", "Rule", "Address", "Account", "Count"], alerts)
            + table("Agents", ["Machine", "Last contact", "Status"], machines))
    if role == "admin":
        body += table("Audit log", ["Date", "Who", "Action", "Detail"],
                      [(when(d), who, action, detail)
                       for d, who, action, detail in store.audit_log(30)])
    return page(body, refresh=True)


def create_dashboard(address, store, cert=None, tls_key=None):
    sessions = {}  # token -> (name, password hash, csrf, expiry)
    attempts = {}  # client address -> times of recent login attempts
    lock = threading.Lock()

    class Dashboard(Handler):
        def html(self, status, body, extra=()):
            self.reply(status, body, HEADERS + list(extra))

        def redirect(self, extra=()):
            self.reply(303, headers=[("Location", "/")] + list(extra))

        def cookie(self, token, age):
            secure = "; Secure" if self.server.secure else ""
            return ("Set-Cookie", f"{COOKIE}={token}; Max-Age={age}; Path=/; HttpOnly; "
                                  f"SameSite=Strict{secure}")

        def session(self):
            """(token, name, role, csrf) if signed in, else None."""
            # by hand: cookies ignore ports, and SimpleCookie gives up on the whole header
            # as soon as another application on localhost sets one it dislikes
            pairs = (p.strip().partition("=") for p in self.headers.get("Cookie", "").split(";"))
            token = next((value for key, _, value in pairs if key == COOKIE), None)
            if token not in sessions:
                return None
            name, password, csrf, expiry = sessions[token]
            user = store.user(name)
            # removed user or changed password: the session dies with it
            if not user or user[1] != password or time.time() > expiry:
                sessions.pop(token, None)
                return None
            return token, name, user[0], csrf

        def do_GET(self):
            if self.path != "/":
                return self.html(404, page("<p>Not found.</p>"))
            session = self.session()
            self.html(200, overview(store, *session[1:]) if session else login_page())

        def do_POST(self):
            try:
                size = int(self.headers.get("Content-Length", ""))
                if not 0 < size <= 4096:
                    return self.html(400, page("<p>Bad request.</p>"))
                form = {k: v[0] for k, v in parse_qs(self.rfile.read(size).decode()).items()}
            except ValueError:
                return self.html(400, page("<p>Bad request.</p>"))
            if self.path == "/login":
                return self.login(form.get("name", ""), form.get("password", ""))

            session = self.session()
            if not session or not secrets.compare_digest(form.get("csrf", "").encode(),
                                                         session[3].encode()):
                return self.html(403, page("<p>Forbidden.</p>"))
            token, name, role, _ = session
            if self.path == "/logout":
                sessions.pop(token, None)
                return self.redirect([self.cookie("", 0)])
            if self.path == "/unblock" and role == "admin":
                store.unblock(form.get("ip", ""), who=name)
                return self.redirect()
            self.html(403, page("<p>Forbidden.</p>"))

        def login(self, name, password):
            client, now = self.client_address[0], time.time()
            # counted before the slow hash, so parallel attempts cannot slip through
            with lock:
                recent = [t for t in attempts.get(client, []) if now - t < ATTEMPTS_WINDOW]
                allowed = len(recent) < ATTEMPTS
                if allowed:
                    attempts[client] = recent + [now]
            if not allowed:
                return self.html(429, login_page("Too many attempts, try again later."))
            user = store.user(name)
            if not check_password(password, user[1] if user else None):
                store.audit(name[:64], "failed login", client)
                return self.html(401, login_page("Wrong user or password."))
            attempts.pop(client, None)
            for old, value in list(sessions.items()):
                if value[3] < now:
                    sessions.pop(old, None)
            token = secrets.token_urlsafe(32)
            sessions[token] = (name, user[1], secrets.token_urlsafe(32), now + SESSION)
            store.audit(name, "login", client)
            self.redirect([self.cookie(token, SESSION)])

    return Server(address, Dashboard, cert, tls_key, maximum=20)
