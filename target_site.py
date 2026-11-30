"""Target website: a hosting control-panel login that attackers can brute-force.

Every login attempt (IP, username, outcome, user agent; never the password) goes into the shared CyberShield DB.
When one IP enters WEB_BRUTE_FORCE_THRESHOLD wrong passwords within WEB_BRUTE_FORCE_WINDOW_SECONDS, an alert
opens on the dashboard's "Website Brute Force" page (plus a desktop pop-up) and keeps counting every further
try. Nothing is blocked automatically:
IPs the owner blocks on that page are refused here with HTTP 403, which also works for LAN and tunnel visitors.

SQL injection: the login username and the plan search box (/search?q=) are inspected by src/sqli_detector.py.
Suspicious input is logged to sql_injection_events (IP, endpoint, field, reason, severity, user agent, excerpt and
fingerprint, never the password) and opens an alert on the dashboard's "SQL Injection Monitoring" page. The input is
still only ever used as a parameter of a parameterized query, so it is never executed as SQL. Nothing is blocked
automatically; IPs the owner blocks on any dashboard page get HTTP 403.

XSS: the same two inputs are also inspected by src/xss_detector.py (HTML/JavaScript injection). Suspicious input is
logged to xss_events and opens an alert on the dashboard's "XSS Monitoring" page. The site never executes or renders
it as markup: every value is HTML-escaped before it goes into a page.

Run:  python target_site.py              same Wi-Fi + any network (Cloudflare tunnel link printed in the terminal)
      python target_site.py --no-tunnel  same Wi-Fi only
Listens on TARGET_SITE_HOST:TARGET_SITE_PORT (default 0.0.0.0:5000). Login: admin / admin@123.
"""
import hmac
import html
import ipaddress
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from src import sqli_detector, xss_detector
from src.config import (
    DESKTOP_ALERTS,
    SITE_CATALOG_DB,
    SQLI_REPEAT_THRESHOLD,
    SQLI_REPEAT_WINDOW_SECONDS,
    TARGET_SITE_HOST,
    TARGET_SITE_PORT,
    TRUST_PROXY_HEADERS,
    WEB_BRUTE_FORCE_THRESHOLD,
    WEB_BRUTE_FORCE_WINDOW_SECONDS,
    XSS_REPEAT_THRESHOLD,
    XSS_REPEAT_WINDOW_SECONDS,
)
from src.database import SecurityDB
from src.notifier import show_desktop_alert
from src.response_engine import get_protected_ips

SITE_USER = os.getenv("TARGET_SITE_USER", "admin")
SITE_PASSWORD = os.getenv("TARGET_SITE_PASSWORD", "admin@123")  # demo login: admin / admin@123
MAX_BODY_BYTES = 4096
MAX_SEARCH_CHARS = 200

db = SecurityDB()

# The website's own dummy plan catalog, separate from the SOC database
CATALOG_PLANS = [
    ("Starter", "Shared hosting, 1 website, 10 GB SSD, free SSL", 2.99),
    ("WordPress Pro", "Managed WordPress, daily backups, staging site", 6.99),
    ("Business", "Shared hosting, 50 websites, 100 GB SSD, business email", 9.99),
    ("VPS 2", "2 vCPU, 4 GB RAM, 80 GB NVMe, full root access", 19.99),
    ("VPS 4", "4 vCPU, 8 GB RAM, 160 GB NVMe, full root access", 34.99),
    ("Dedicated", "8-core server, 32 GB RAM, 2 x 1 TB SSD, DDoS protection", 129.00),
]
CATALOG_URI = SITE_CATALOG_DB.as_uri() + "?mode=ro"  # searches can only read


def ensure_catalog():
    with closing(sqlite3.connect(SITE_CATALOG_DB)) as conn, conn:
        conn.execute("CREATE TABLE IF NOT EXISTS plans (id INTEGER PRIMARY KEY, name TEXT NOT NULL, "
                     "description TEXT NOT NULL, price REAL NOT NULL)")
        if not conn.execute("SELECT 1 FROM plans LIMIT 1").fetchone():
            conn.executemany("INSERT INTO plans (name, description, price) VALUES (?, ?, ?)", CATALOG_PLANS)


def search_plans(term: str) -> list:
    """Parameterized LIKE search on a read-only connection: the term is always data, never SQL."""
    pattern = "%" + term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    with closing(sqlite3.connect(CATALOG_URI, uri=True, timeout=5)) as conn:
        return conn.execute(
            "SELECT name, description, price FROM plans "
            "WHERE name LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\' ORDER BY price LIMIT 20",
            (pattern, pattern),
        ).fetchall()


ensure_catalog()

PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>NimbusHost - Control Panel</title>
<style>
  body {{ margin:0; font-family:Segoe UI, Arial, sans-serif; background:#0f172a; color:#e2e8f0;
         display:flex; min-height:100vh; align-items:center; justify-content:center; }}
  .card {{ background:#1e293b; padding:36px 32px; border-radius:12px; width:min(320px, calc(100vw - 96px));
          box-shadow:0 10px 30px #0006; }}
  h1 {{ font-size:20px; margin:0 0 4px; }} p.sub {{ margin:0 0 22px; color:#94a3b8; font-size:13px; }}
  label {{ font-size:13px; color:#cbd5e1; }}
  /* 16px stops iPhone Safari zooming into the field on focus */
  input {{ width:100%; box-sizing:border-box; padding:10px; margin:6px 0 14px; border-radius:6px; font-size:16px;
          border:1px solid #334155; background:#0f172a; color:#e2e8f0; }}
  button {{ width:100%; padding:11px; border:0; border-radius:6px; background:#3b82f6; color:white;
           font-weight:600; cursor:pointer; }}
  .msg {{ color:#f87171; font-size:13px; min-height:18px; margin-top:12px; }}
  .foot {{ font-size:13px; margin:14px 0 0; }} a {{ color:#93c5fd; }}
</style></head>
<body><div class="card">
  <h1>NimbusHost</h1><p class="sub">Hosting control panel - sign in</p>
  <form method="POST" action="/login">
    <label for="u">Username</label><input id="u" name="username" autocomplete="username" autocapitalize="none" autocorrect="off" spellcheck="false" maxlength="256" required>
    <label for="p">Password</label><input id="p" name="password" type="password" autocomplete="current-password" maxlength="128" required>
    <button type="submit">Sign in</button>
  </form>
  <div class="msg" role="alert">{msg}</div>
  <p class="foot"><a href="/search">Browse hosting plans</a></p>
</div></body></html>"""

SEARCH_PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>NimbusHost - Hosting plans</title>
<style>
  body {{ margin:0; font-family:Segoe UI, Arial, sans-serif; background:#0f172a; color:#e2e8f0;
         display:flex; justify-content:center; }}
  .card {{ background:#1e293b; padding:32px; border-radius:12px; width:min(640px, calc(100vw - 96px)); margin:8vh 0;
          box-shadow:0 10px 30px #0006; }}
  h1 {{ font-size:20px; margin:0 0 4px; }} p.sub {{ margin:0 0 22px; color:#94a3b8; font-size:13px; }}
  label {{ font-size:13px; color:#cbd5e1; }} .row {{ display:flex; gap:8px; margin:6px 0 14px; }}
  input {{ flex:1; min-width:0; padding:10px; font-size:16px; border-radius:6px; border:1px solid #334155; background:#0f172a; color:#e2e8f0; }}
  button {{ padding:10px 18px; border:0; border-radius:6px; background:#3b82f6; color:white; font-weight:600; cursor:pointer; }}
  table {{ width:100%; border-collapse:collapse; font-size:14px; }}
  th, td {{ text-align:left; padding:8px 6px; border-bottom:1px solid #334155; }} th {{ color:#94a3b8; font-weight:600; }}
  .msg {{ color:#cbd5e1; font-size:13px; min-height:18px; margin-bottom:8px; }}
  .foot {{ font-size:13px; margin:18px 0 0; }} a {{ color:#93c5fd; }}
</style></head>
<body><div class="card">
  <h1>NimbusHost</h1><p class="sub">Find a hosting plan</p>
  <form method="GET" action="/search" role="search">
    <label for="q">Search plans</label>
    <div class="row"><input id="q" name="q" value="{q}" maxlength="200" placeholder="e.g. WordPress, VPS, SSD"><button type="submit">Search</button></div>
  </form>
  <div class="msg" role="status">{msg}</div>
  {results}
  <p class="foot"><a href="/">Back to sign in</a></p>
</div></body></html>"""

BLOCKED_PAGE = """<!DOCTYPE html><html><head><meta charset="utf-8"><title>Access blocked</title></head>
<body style="font-family:Segoe UI,Arial;background:#0f172a;color:#e2e8f0;text-align:center;padding-top:15vh">
<h1>403 - Access blocked</h1><p>Your IP address ({ip}) has been blocked by CyberShield AI after suspicious activity.</p>
</body></html>"""

WELCOME_PAGE = b"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>Dashboard</title></head>
<body style="font-family:Segoe UI,Arial;background:#0f172a;color:#e2e8f0;text-align:center;padding-top:15vh">
<h1>Welcome back</h1><p>Signed in to the NimbusHost control panel.</p></body></html>"""


PROTECTED_IPS = get_protected_ips()  # this PC's own addresses, gateways and DNS: never refused, like the OS firewall guard


def is_blocked(ip: str) -> bool:
    # Only the owner's blocks from the dashboard's website pages count, never the SOC's automatic ones
    if ip in PROTECTED_IPS:
        return False
    try:
        return db.is_web_blocked(ip)
    except Exception as exc:  # a locked/busy DB must not leave the visitor with no page at all
        print(f"[WARN] block check failed for {ip}: {exc}")
        return False


def alert_if_brute_force(ip: str):
    alert = db.raise_web_alert_if_due(ip, WEB_BRUTE_FORCE_THRESHOLD, WEB_BRUTE_FORCE_WINDOW_SECONDS)
    if not alert:
        return
    msg = f"{ip} entered {alert['failures']} wrong passwords (usernames: {alert['usernames'] or '-'})"
    if ip in PROTECTED_IPS:
        msg += " [this PC's own address: it can't be blocked, test from another device]"
    print(f"[ALERT  ] {msg} - block it on the dashboard's Website Brute Force page")
    if DESKTOP_ALERTS:
        show_desktop_alert("NimbusHost: brute-force alert", f"{msg}. Open the dashboard to block this IP.")


# Each injection check: detector, its suspicious event type, repeat rule, alert wording and dashboard page
INJECTION_CHECKS = {
    "sqli": {"detector": sqli_detector, "event": "suspicious_syntax", "found": "suspicious SQL",
             "repeat": (SQLI_REPEAT_THRESHOLD, SQLI_REPEAT_WINDOW_SECONDS), "name": "SQL injection",
             "page": "SQL Injection Monitoring"},
    "xss": {"detector": xss_detector, "event": "suspicious_xss", "found": "suspicious HTML/JavaScript",
            "repeat": (XSS_REPEAT_THRESHOLD, XSS_REPEAT_WINDOW_SECONDS), "name": "XSS", "page": "XSS Monitoring"},
}


def report_injection(kind: str, ip: str, endpoint: str, field: str, value: str, user_agent: str):
    """Inspects one user-controlled value (never a password) with the `kind` detector. Suspicious input is logged
    and alerted on the dashboard; the request itself carries on unchanged (parameterized queries, HTML-escaped
    output), and nothing is blocked here."""
    check = INJECTION_CHECKS[kind]
    finding = check["detector"].inspect(value)
    if not finding:
        return None
    db.log_injection_event(kind, ip, endpoint, field, check["event"], finding.severity, finding.reason,
                           ",".join(finding.indicators), finding.fingerprint, finding.excerpt, user_agent)
    alert = db.raise_injection_alert_if_due(kind, ip, *check["repeat"])  # before any print
    print(f"[{kind.upper():7}] {ip} {endpoint} {field}: {finding.severity} - {finding.reason}")
    if alert:
        if alert["new"]:
            msg = f"{ip} sent {check['found']} in '{field}' on {endpoint} ({finding.severity})"
        else:
            msg = f"{ip} made {alert['events']} {check['name']} attempts (repeated, {alert['max_severity']})"
        if ip in PROTECTED_IPS:
            msg += " [this PC's own address: it can't be blocked, test from another device]"
        print(f"[ALERT  ] {msg} - block or dismiss it on the dashboard's {check['page']} page")
        if DESKTOP_ALERTS:
            show_desktop_alert(f"NimbusHost: {check['name']} alert", f"{msg}. Open the dashboard to review this IP.")
    return finding


def report_db_error(ip: str, endpoint: str, field: str, value: str, exc: Exception, finding, user_agent: str):
    """An unexpected error from a parameterized query: logged for the owner, never shown to the visitor."""
    reason = f"unexpected database error during a parameterized query ({type(exc).__name__}: {str(exc)[:120]})"
    if finding:
        reason += "; the input was also flagged as suspicious"
    db.log_sqli_event(ip, endpoint, field, "db_error", finding.severity if finding else "Medium", reason,
                      ",".join(finding.indicators) if finding else "",
                      finding.fingerprint if finding else "", (finding.excerpt if finding else value[:80]), user_agent)
    print(f"[DBERROR] {ip} {endpoint}: {type(exc).__name__}")


class LoginHandler(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""
    timeout = 10  # a client that sends half a body can't hold a thread forever

    def client_ip(self) -> str:
        peer = self.client_address[0].split("%", 1)[0]  # IPv6 link-local peers carry a %scope suffix
        # Proxy headers are only believed from a local tunnel agent (cloudflared/ngrok); remote clients could forge them
        if TRUST_PROXY_HEADERS and peer in ("127.0.0.1", "::1"):
            # CF-Connecting-IP is set by Cloudflare's edge; a client can pre-fill X-Forwarded-For but the proxy
            # appends the real address, so take its last entry
            hops = [h.strip() for h in self.headers.get("X-Forwarded-For", "").split(",") if h.strip()]
            for candidate in (self.headers.get("CF-Connecting-IP", "").strip(), hops[-1] if hops else ""):
                try:
                    # anything that isn't an IP is ignored; an IPv6 %scope is dropped so one host has one key
                    return str(ipaddress.ip_address(candidate.split("%", 1)[0]))
                except ValueError:
                    continue
        return peer

    def _send(self, code: int, body: bytes):
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _refuse_if_blocked(self, ip: str) -> bool:
        if not is_blocked(ip):
            return False
        self._record(ip, "", "blocked")
        self._send(403, BLOCKED_PAGE.format(ip=ip).encode())
        return True

    def _record(self, ip: str, username: str, outcome: str):
        try:
            db.log_login_attempt(ip, username, outcome, self.headers.get("User-Agent", ""))
        except Exception as exc:  # keep serving even if the DB is busy
            print(f"[WARN] could not record attempt from {ip}: {exc}")
        print(f"[{outcome.upper():7}] {ip} user={username!r}")

    def _inspect(self, ip: str, endpoint: str, field: str, value: str):
        """Runs every injection check on one value. Returns the SQL injection finding (for database errors)."""
        findings = {}
        for kind, check in INJECTION_CHECKS.items():
            try:
                findings[kind] = report_injection(kind, ip, endpoint, field, value, self.headers.get("User-Agent", ""))
            except Exception as exc:  # a detection failure must not break the page
                print(f"[WARN] {check['name']} check failed for {ip}: {exc}")
        return findings.get("sqli")

    def _search(self, ip: str, query: str):
        term = parse_qs(query).get("q", [""])[0].strip()[:MAX_SEARCH_CHARS]
        rows, msg = [], ""
        if term:
            finding = self._inspect(ip, "/search", "q", term)
            try:
                rows = search_plans(term)
            except sqlite3.Error as exc:
                try:
                    report_db_error(ip, "/search", "q", term, exc, finding, self.headers.get("User-Agent", ""))
                except Exception as log_exc:
                    print(f"[WARN] could not record database error from {ip}: {log_exc}")
                self._send(500, SEARCH_PAGE.format(q=html.escape(term), results="",
                                                   msg="Search is temporarily unavailable.").encode())
                return
            print(f"[SEARCH ] {ip} q={term!r} -> {len(rows)} plan(s)")
            msg = f"{len(rows)} plan(s) found" if rows else "No plans match that search."
        results = "".join(
            f"<tr><td>{html.escape(name)}</td><td>{html.escape(desc)}</td><td>${price:.2f}/mo</td></tr>"
            for name, desc, price in rows
        )
        table = f"<table><tr><th>Plan</th><th>Includes</th><th>Price</th></tr>{results}</table>" if rows else ""
        self._send(200, SEARCH_PAGE.format(q=html.escape(term), results=table, msg=msg).encode())

    def do_GET(self):
        ip = self.client_ip()
        if self._refuse_if_blocked(ip):
            return
        path, _, query = self.path.partition("?")
        if path == "/search":
            self._search(ip, query)
            return
        if path not in ("/", "/login"):
            self._send(404, b"Not found")
            return
        self._send(200, PAGE.format(msg="").encode())

    def do_POST(self):
        ip = self.client_ip()
        if self._refuse_if_blocked(ip):
            return
        if self.path.partition("?")[0] not in ("/", "/login"):
            self._send(404, b"Not found")
            return
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            length = 0
        if length <= 0 or length > MAX_BODY_BYTES:
            self._send(413 if length > MAX_BODY_BYTES else 400, b"Bad request")
            return
        data = parse_qs(self.rfile.read(length).decode("utf-8", errors="ignore"))
        user = data.get("username", [""])[0].strip()  # phone keyboards append a space after autocomplete
        pwd = data.get("password", [""])[0]  # never inspected, logged or stored
        if user:
            self._inspect(ip, "/login", "username", user)

        ok = hmac.compare_digest(user.encode(), SITE_USER.encode()) and hmac.compare_digest(pwd.encode(), SITE_PASSWORD.encode())
        self._record(ip, user, "success" if ok else "failed")
        if not ok:
            try:
                alert_if_brute_force(ip)
            except Exception as exc:  # an alert failure must not break the login page
                print(f"[WARN] alert check failed for {ip}: {exc}")
        if ok:
            self._send(200, WELCOME_PAGE)
        else:
            self._send(401, PAGE.format(msg="Invalid username or password").encode())

    def log_message(self, fmt, *args):  # per-request lines are printed by _record instead
        pass


TUNNEL_LINK = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com")
tunnel_proc = None


def lan_ip() -> str:
    """This PC's address on the Wi-Fi/LAN (the interface that routes to the internet; nothing is sent)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def keep_public_tunnel():
    """Keeps a Cloudflare quick tunnel open so devices on any network can reach the site, and prints its link.

    Quick-tunnel links stop working when Cloudflare drops them (e.g. after the PC sleeps or the network changes);
    the tunnel is then reopened and the new link printed.
    """
    global tunnel_proc
    exe = shutil.which("cloudflared") or r"C:\Program Files (x86)\cloudflared\cloudflared.exe"
    while True:
        try:
            tunnel_proc = subprocess.Popen(
                [exe, "tunnel", "--no-autoupdate", "--url", f"http://127.0.0.1:{TARGET_SITE_PORT}"],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, errors="replace",
            )
        except OSError:
            print("[TUNNEL] cloudflared not found: install it (winget install Cloudflare.cloudflared) for "
                  "access from other networks. Same Wi-Fi access still works.", flush=True)
            return
        for line in tunnel_proc.stderr:
            link = TUNNEL_LINK.search(line)
            if link:
                print(f"\n  Any network (share this): {link.group(0)}\n", flush=True)
            elif "Tunnel not found" in line:
                print("[TUNNEL] Cloudflare dropped the public link, opening a new one...", flush=True)
                tunnel_proc.kill()
                break
        tunnel_proc.wait()
        print("[TUNNEL] tunnel stopped, restarting in 5s...", flush=True)
        time.sleep(5)


if __name__ == "__main__":
    server = ThreadingHTTPServer((TARGET_SITE_HOST, TARGET_SITE_PORT), LoginHandler)
    sys.stdout.reconfigure(errors="backslashreplace")  # an attacker's Unicode in a log line must not kill the request
    shown = SITE_PASSWORD if SITE_PASSWORD == "admin@123" else "(TARGET_SITE_PASSWORD from .env)"  # never echo .env
    print(f"Target website live (Ctrl+C to stop). Login: {SITE_USER} / {shown}")
    print(f"  This PC:            http://localhost:{TARGET_SITE_PORT}")
    print(f"  Same Wi-Fi:         http://{lan_ip()}:{TARGET_SITE_PORT}")
    print(f"  Plan search:        http://localhost:{TARGET_SITE_PORT}/search")
    print(f"Alert after {WEB_BRUTE_FORCE_THRESHOLD} wrong passwords from one IP within {WEB_BRUTE_FORCE_WINDOW_SECONDS}s; IPs you block on the dashboard get HTTP 403.")
    print("SQL injection checks on the login username and plan search: alerts on the dashboard's SQL Injection Monitoring page.")
    print("XSS checks on the same inputs (always shown HTML-escaped): alerts on the dashboard's XSS Monitoring page.")
    if "--no-tunnel" not in sys.argv:
        print("  Any network:        opening Cloudflare tunnel, the link appears below in a few seconds...", flush=True)
        threading.Thread(target=keep_public_tunnel, daemon=True).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if tunnel_proc and tunnel_proc.poll() is None:
            tunnel_proc.kill()  # don't leave the public link open after the site stops
