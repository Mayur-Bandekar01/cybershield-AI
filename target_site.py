"""Target website: a hosting control-panel login that attackers can brute-force.

Every login attempt (IP, username, outcome, user agent; never the password) goes into the shared CyberShield DB.
When one IP enters WEB_BRUTE_FORCE_THRESHOLD wrong passwords within WEB_BRUTE_FORCE_WINDOW_SECONDS, an alert
opens on the dashboard's "Website Brute Force" page (plus a desktop pop-up) and keeps counting every further
try. Nothing is blocked automatically:
IPs the owner blocks on that page are refused here with HTTP 403, which also works for LAN and tunnel visitors.

Run:  python target_site.py     (listens on TARGET_SITE_HOST:TARGET_SITE_PORT, default 0.0.0.0:5000)
"""
import hmac
import ipaddress
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from src.config import (
    DESKTOP_ALERTS,
    TARGET_SITE_HOST,
    TARGET_SITE_PORT,
    TRUST_PROXY_HEADERS,
    WEB_BRUTE_FORCE_THRESHOLD,
    WEB_BRUTE_FORCE_WINDOW_SECONDS,
)
from src.database import SecurityDB
from src.notifier import show_desktop_alert
from src.response_engine import get_protected_ips

SITE_USER = os.getenv("TARGET_SITE_USER", "admin")
SITE_PASSWORD = os.getenv("TARGET_SITE_PASSWORD", "SuperSecret2026")
MAX_BODY_BYTES = 4096

db = SecurityDB()

PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>NimbusHost - Control Panel</title>
<style>
  body {{ margin:0; font-family:Segoe UI, Arial, sans-serif; background:#0f172a; color:#e2e8f0;
         display:flex; min-height:100vh; align-items:center; justify-content:center; }}
  .card {{ background:#1e293b; padding:36px 32px; border-radius:12px; width:320px; box-shadow:0 10px 30px #0006; }}
  h1 {{ font-size:20px; margin:0 0 4px; }} p.sub {{ margin:0 0 22px; color:#94a3b8; font-size:13px; }}
  label {{ font-size:13px; color:#cbd5e1; }}
  input {{ width:100%; box-sizing:border-box; padding:10px; margin:6px 0 14px; border-radius:6px;
          border:1px solid #334155; background:#0f172a; color:#e2e8f0; }}
  button {{ width:100%; padding:11px; border:0; border-radius:6px; background:#3b82f6; color:white;
           font-weight:600; cursor:pointer; }}
  .msg {{ color:#f87171; font-size:13px; min-height:18px; margin-top:12px; }}
</style></head>
<body><div class="card">
  <h1>NimbusHost</h1><p class="sub">Hosting control panel - sign in</p>
  <form method="POST" action="/login">
    <label for="u">Username</label><input id="u" name="username" autocomplete="username" required>
    <label for="p">Password</label><input id="p" name="password" type="password" autocomplete="current-password" required>
    <button type="submit">Sign in</button>
  </form>
  <div class="msg" role="alert">{msg}</div>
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
    # Only the owner's blocks from the Website Brute Force page count, never the SOC's automatic ones
    return ip not in PROTECTED_IPS and db.is_web_blocked(ip)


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


class LoginHandler(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

    def client_ip(self) -> str:
        peer = self.client_address[0]
        # Proxy headers are only believed from a local tunnel agent (cloudflared/ngrok); remote clients could forge them
        if TRUST_PROXY_HEADERS and peer in ("127.0.0.1", "::1"):
            # CF-Connecting-IP is set by Cloudflare's edge; a client can pre-fill X-Forwarded-For but the proxy
            # appends the real address, so take its last entry
            hops = [h.strip() for h in self.headers.get("X-Forwarded-For", "").split(",") if h.strip()]
            for candidate in (self.headers.get("CF-Connecting-IP", "").strip(), hops[-1] if hops else ""):
                try:
                    return str(ipaddress.ip_address(candidate))  # anything that isn't an IP is ignored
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

    def do_GET(self):
        ip = self.client_ip()
        if self._refuse_if_blocked(ip):
            return
        if self.path.split("?")[0] not in ("/", "/login"):
            self._send(404, b"Not found")
            return
        self._send(200, PAGE.format(msg="").encode())

    def do_POST(self):
        ip = self.client_ip()
        if self._refuse_if_blocked(ip):
            return
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            length = 0
        if length <= 0 or length > MAX_BODY_BYTES:
            self._send(413 if length > MAX_BODY_BYTES else 400, b"Bad request")
            return
        data = parse_qs(self.rfile.read(length).decode("utf-8", errors="ignore"))
        user = data.get("username", [""])[0]
        pwd = data.get("password", [""])[0]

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


if __name__ == "__main__":
    print(f"Target website live on http://{TARGET_SITE_HOST}:{TARGET_SITE_PORT}  (Ctrl+C to stop)")
    print(f"Alert after {WEB_BRUTE_FORCE_THRESHOLD} wrong passwords from one IP within {WEB_BRUTE_FORCE_WINDOW_SECONDS}s; IPs you block on the dashboard get HTTP 403.")
    try:
        ThreadingHTTPServer((TARGET_SITE_HOST, TARGET_SITE_PORT), LoginHandler).serve_forever()
    except KeyboardInterrupt:
        pass
