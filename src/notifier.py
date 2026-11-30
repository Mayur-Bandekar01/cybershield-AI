"""Desktop pop-up alerts for attacks the daemon detects (Windows toast, or notify-send on Linux).

The daemon alerts on brute-force incidents (RDP/SSH logs) with a per-IP cooldown, so a long attack or a noisy
host doesn't flood the screen; target_site.py alerts on website logins. No extra dependencies: on Windows
the toast is shown through PowerShell's built-in WinRT notification API.
"""
import base64
import platform
import shutil
import subprocess
import time
from typing import Any, Dict

from src.config import ALERT_COOLDOWN_SECONDS, DESKTOP_ALERTS

# Values reach PowerShell as environment variables, never as script text, so attacker-influenced strings can't inject code
_TOAST_PS = r"""
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$xml = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
$lines = $xml.GetElementsByTagName('text')
$lines.Item(0).AppendChild($xml.CreateTextNode($env:CS_ALERT_TITLE)) | Out-Null
$lines.Item(1).AppendChild($xml.CreateTextNode($env:CS_ALERT_BODY)) | Out-Null
$appId = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show([Windows.UI.Notifications.ToastNotification]::new($xml))
"""
_TOAST_ARG = base64.b64encode(_TOAST_PS.encode("utf-16-le")).decode()


def show_desktop_alert(title: str, body: str) -> bool:
    """Fire-and-forget pop-up; never blocks or raises, so the daemon loop can't stall on it."""
    import os

    try:
        if "windows" in platform.system().lower():
            env = {**os.environ, "CS_ALERT_TITLE": title[:120], "CS_ALERT_BODY": body[:300]}
            subprocess.Popen(
                ["powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-EncodedCommand", _TOAST_ARG],
                env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            return True
        if shutil.which("notify-send"):
            subprocess.Popen(["notify-send", "-u", "critical", title, body])
            return True
    except Exception:
        pass
    return False


class AttackAlerter:
    def __init__(self, db, enabled: bool = DESKTOP_ALERTS, cooldown: int = ALERT_COOLDOWN_SECONDS):
        self.db = db
        self.enabled = enabled
        self.cooldown = cooldown
        self.last_alert: Dict[str, float] = {}

    @staticmethod
    def is_alertable(rec: Dict[str, Any]) -> bool:
        # Brute force only: the packet sniffer rates routine LAN DNS as Critical zero-days, which would pop up constantly
        return rec["predicted_category"].startswith("Brute Force")

    def maybe_alert(self, rec: Dict[str, Any]) -> bool:
        """Returns True when an alert was raised (printed, and popped up if desktop alerts are on)."""
        if not self.is_alertable(rec):
            return False
        ip, now = rec["src_ip"], time.time()
        if now - self.last_alert.get(ip, 0) < self.cooldown:
            return False
        self.last_alert[ip] = now

        blocked = self.db.is_ip_blocked(ip)
        what = "Brute-force attack" if rec["predicted_category"].startswith("Brute Force") else "Critical threat"
        title = f"CyberShield AI: {what} {'blocked' if blocked else 'detected'}"
        body = (
            f"{ip} -> port {rec['dst_port']} | {rec['predicted_category']} | {rec['severity']} "
            f"(risk {rec['risk_score']}) | "
            + ("Blocked - see the dashboard to unblock." if blocked else f"Action: {rec['response_action']}")
        )
        print(f"[ALERT] {title} | {body}")
        if self.enabled:
            show_desktop_alert(title, body)
        return True
