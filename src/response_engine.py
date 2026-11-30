import ipaddress
import platform
import socket
import subprocess
from typing import Dict, List, Set, Tuple

import psutil
import requests

from src.config import (
    ALLOW_PRIVATE_LAN_AUTOBLOCK,
    BLOCK_TTL_MINUTES,
    ENFORCE_REAL_FIREWALL,
    TRUSTED_CDN_CIDRS,
)
from src.database import SecurityDB


def get_protected_ips() -> Set[str]:
    protected = {
        "127.0.0.1", "0.0.0.0", "::1", "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1",
        "LOCALHOST", "LOCAL_CONSOLE", "UNSW-NB15-FLOW",
    }
    for addrs in psutil.net_if_addrs().values():
        for a in addrs:
            if a.family == socket.AF_INET6:
                protected.add(a.address.split("%")[0])  # own IPv6 (seen when testing through the tunnel)
            if a.family == socket.AF_INET:
                protected.add(a.address)
                parts = a.address.split(".")
                if len(parts) == 4:
                    protected.add(f"{parts[0]}.{parts[1]}.{parts[2]}.1")
    return protected


def load_trusted_networks() -> List[ipaddress.IPv4Network]:
    cidrs = list(TRUSTED_CDN_CIDRS)
    # Sync live Cloudflare IPv4 proxy ranges at startup (safe 3s timeout fallback)
    try:
        resp = requests.get("https://www.cloudflare.com/ips-v4", timeout=3)
        if resp.status_code == 200:
            for line in resp.text.splitlines():
                line = line.strip()
                if line and "/" in line:
                    cidrs.append(line)
    except Exception:
        pass

    networks: List[ipaddress.IPv4Network] = []
    seen = set()
    for c in cidrs:
        if c not in seen:
            try:
                networks.append(ipaddress.ip_network(c, strict=False))
                seen.add(c)
            except ValueError:
                pass
    return networks


class IncidentResponseEngine:
    def __init__(self, db: SecurityDB):
        self.db = db
        self.protected_ips = get_protected_ips()
        self.trusted_networks = load_trusted_networks()

    def is_trusted_cdn_ip(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
            if isinstance(addr, ipaddress.IPv4Address):
                return any(addr in net for net in self.trusted_networks)
        except ValueError:
            return False
        return False

    def _can_auto_block(self, ip: str, allow_trusted_override: bool = False) -> Tuple[bool, str]:
        if ip in self.protected_ips:
            return False, f"Protected host/DNS IP ({ip}) skipped to prevent self-lockout."
        try:
            addr = ipaddress.ip_address(ip)
            if addr.is_loopback or addr.is_multicast or addr.is_unspecified:
                return False, f"Non-routable IP ({ip}) skipped."
            if addr.is_private and not ALLOW_PRIVATE_LAN_AUTOBLOCK:
                return False, f"Private LAN IP ({ip}) requires manual approval before OS block."
        except ValueError:
            return False, f"Non-IP source ({ip}) — logged recommendation only."

        if not allow_trusted_override and self.is_trusted_cdn_ip(ip):
            return False, f"Shared Cloud/CDN IP ({ip}) protected by allowlist — routed to human approval."
        return True, "OK"

    @staticmethod
    def build_block_args(ip: str) -> Tuple[list, str]:
        if "windows" in platform.system().lower():
            rule = f"CyberShield_Block_{ip}"
            args = [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule}", "dir=in", "action=block", f"remoteip={ip}",
            ]
            return args, " ".join(args)
        args = ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"]
        return args, " ".join(args)

    @staticmethod
    def build_unblock_args(ip: str) -> Tuple[list, str]:
        if "windows" in platform.system().lower():
            rule = f"CyberShield_Block_{ip}"
            args = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule}"]
            return args, " ".join(args)
        args = ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"]
        return args, " ".join(args)

    def execute_real_block(
        self,
        ip: str,
        reason: str,
        ttl_minutes: int = BLOCK_TTL_MINUTES,
        manual_override: bool = False,
    ) -> Tuple[bool, str, str]:
        ok, msg = self._can_auto_block(ip, allow_trusted_override=manual_override)
        if not ok:
            _, cmd_str = self.build_block_args(ip)
            self.db.block_ip(ip, f"{reason} ({msg})", cmd_str, enforced_in_os=False, ttl_minutes=0)
            return False, cmd_str, msg

        args, cmd_str = self.build_block_args(ip)
        if not ENFORCE_REAL_FIREWALL:
            self.db.block_ip(ip, reason, cmd_str, enforced_in_os=False, ttl_minutes=ttl_minutes)
            return False, cmd_str, "Recommended block logged (ENFORCE_REAL_FIREWALL=false)"

        try:
            proc = subprocess.run(args, capture_output=True, text=True, timeout=10)
            output = (proc.stdout + " " + proc.stderr).strip()
            if proc.returncode == 0:
                self.db.block_ip(ip, reason, cmd_str, enforced_in_os=True, ttl_minutes=ttl_minutes)
                ttl_label = f"{ttl_minutes}m auto-expire" if ttl_minutes > 0 else "manual"
                return True, cmd_str, f"REAL OS FIREWALL RULE APPLIED ({ttl_label}): {output or 'OK'}"
            self.db.block_ip(ip, reason, cmd_str, enforced_in_os=False, ttl_minutes=ttl_minutes)
            return False, cmd_str, f"OS Firewall requires Administrator/root: {output}"
        except Exception as exc:
            return False, cmd_str, f"Execution failed: {exc}"

    def execute_real_unblock(self, ip: str) -> Tuple[bool, str]:
        args, _ = self.build_unblock_args(ip)
        msg = "Removed from blocklist."
        if ENFORCE_REAL_FIREWALL:
            try:
                proc = subprocess.run(args, capture_output=True, text=True, timeout=10)
                out = (proc.stdout + " " + proc.stderr).strip()
                msg = f"OS Firewall rule removed: {out or 'OK'}" if proc.returncode == 0 else f"OS unblock note: {out}"
            except Exception as exc:
                msg = f"OS unblock error: {exc}"
        self.db.unblock_ip(ip)
        return True, msg

    def expire_stale_blocks(self) -> List[str]:
        """Automatically removes expired temporary firewall rules to prevent permanent lockouts."""
        unblocked = []
        for entry in self.db.get_expired_blocks():
            ip = entry["ip"]
            self.execute_real_unblock(ip)
            unblocked.append(ip)
        return unblocked

    def decide_and_execute(
        self, src_ip: str, severity: str, category: str, auto_execute: bool = True
    ) -> Dict[str, str]:
        if severity in ("Critical", "High"):
            playbook = "BLOCK_IP_AND_ISOLATE" if severity == "Critical" else "BLOCK_IP"
            if auto_execute and not self.db.is_ip_blocked(src_ip):
                enforced, cmd_str, out = self.execute_real_block(
                    src_ip,
                    f"{severity} {category} detected by CyberShield AI",
                    ttl_minutes=BLOCK_TTL_MINUTES,
                    manual_override=False,
                )
                status = (
                    f"{playbook} (ENFORCED TTL {BLOCK_TTL_MINUTES}m)"
                    if enforced
                    else f"{playbook} (PENDING APPROVAL / GUARDED)"
                )
                return {
                    "response_action": status,
                    "firewall_command": cmd_str,
                    "enforcement_output": out,
                }
            _, cmd_str = self.build_block_args(src_ip)
            return {
                "response_action": f"{playbook} (Already Tracked / Awaiting Approval)",
                "firewall_command": cmd_str,
                "enforcement_output": "No duplicate OS rule needed.",
            }

        if severity == "Medium":
            return {
                "response_action": "RATE_LIMIT_AND_MONITOR",
                "firewall_command": "No permanent block (Medium risk — continuous watch)",
                "enforcement_output": "Elevated SOC monitoring active.",
            }

        return {
            "response_action": "LOG_ONLY",
            "firewall_command": "None",
            "enforcement_output": "Benign baseline activity logged.",
        }