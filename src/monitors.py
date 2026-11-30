import json
import platform
import re
import socket
import struct
import subprocess
import threading
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

import numpy as np
import psutil

from src.config import BPF_FILTER

PORT_SERVICE_MAP = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 25: "smtp", 53: "dns",
    67: "dhcp", 80: "http", 110: "pop3", 123: "ntp", 143: "imap",
    161: "snmp", 443: "https", 445: "smb", 1433: "sql", 3306: "sql",
    3389: "rdp", 8080: "http",
}
IP_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
MAX_ACTIVE_FLOWS = 500


def get_local_ips() -> Set[str]:
    ips = {"127.0.0.1", "::1"}
    for addrs in psutil.net_if_addrs().values():
        for a in addrs:
            if a.family == socket.AF_INET:
                ips.add(a.address)
    return ips


def extract_tls_sni(payload: bytes) -> str:
    """Extracts plaintext SNI hostname from TLS 1.2/1.3 ClientHello without decryption."""
    try:
        if len(payload) < 46 or payload[0] != 0x16 or payload[5] != 0x01:
            return ""
        idx = 43
        sid_len = payload[idx]
        idx += 1 + sid_len
        if idx + 2 > len(payload):
            return ""
        cs_len = struct.unpack("!H", payload[idx : idx + 2])[0]
        idx += 2 + cs_len
        if idx + 1 > len(payload):
            return ""
        cm_len = payload[idx]
        idx += 1 + cm_len
        if idx + 2 > len(payload):
            return ""
        ext_end = idx + 2 + struct.unpack("!H", payload[idx : idx + 2])[0]
        idx += 2
        while idx + 4 <= min(ext_end, len(payload)):
            ext_type, ext_len = struct.unpack("!HH", payload[idx : idx + 4])
            idx += 4
            if ext_type == 0x0000 and idx + 5 <= len(payload):
                name_type = payload[idx + 2]
                name_len = struct.unpack("!H", payload[idx + 3 : idx + 5])[0]
                if name_type == 0x00 and idx + 5 + name_len <= len(payload):
                    return payload[idx + 5 : idx + 5 + name_len].decode("ascii", errors="ignore")
            idx += ext_len
    except Exception:
        return ""
    return ""


class LivePacketMonitor:
    """Kernel-BPF filtered Scapy sniffer with TLS SNI/DNS visibility and psutil fallback."""

    def __init__(self, iface: Optional[str] = None):
        self.iface = iface
        self.local_ips = get_local_ips()
        self.lock = threading.Lock()
        self.flows: Dict[Tuple, Dict] = {}
        self.packets_captured = 0
        self.sniffer = None
        self.mode = "initializing"
        self.prev_io = psutil.net_io_counters()
        self.prev_io_time = time.time()

    def start(self) -> str:
        try:
            from scapy.all import AsyncSniffer  # type: ignore

            self.sniffer = AsyncSniffer(
                iface=self.iface,
                filter=BPF_FILTER,
                prn=self._on_packet,
                store=False,
            )
            self.sniffer.start()
            self.mode = f"Scapy BPF Sniffer ({self.iface or 'default NIC'})"
        except Exception as exc:
            self.sniffer = None
            self.mode = f"Live OS Socket Monitor (psutil fallback: {exc})"
        return self.mode

    def stop(self):
        if self.sniffer is not None:
            try:
                self.sniffer.stop()
            except Exception:
                pass

    def _on_packet(self, pkt):
        from scapy.layers.dns import DNSQR  # type: ignore
        from scapy.layers.inet import ICMP, IP, TCP, UDP  # type: ignore
        from scapy.packet import Raw  # type: ignore

        if not pkt.haslayer(IP):
            return
        ip_layer = pkt[IP]
        src_ip, dst_ip = ip_layer.src, ip_layer.dst
        pkt_len, ttl = len(pkt), int(ip_layer.ttl)
        now = time.time()

        proto, sport, dport, win, flags, domain = "other", 0, 0, 0, "", ""
        if pkt.haslayer(TCP):
            proto = "tcp"
            tcp = pkt[TCP]
            sport, dport, win, flags = int(tcp.sport), int(tcp.dport), int(tcp.window), str(tcp.flags)
            if pkt.haslayer(Raw) and (dport in (443, 8443) or sport in (443, 8443)):
                domain = extract_tls_sni(bytes(pkt[Raw].load))
        elif pkt.haslayer(UDP):
            proto = "udp"
            udp = pkt[UDP]
            sport, dport = int(udp.sport), int(udp.dport)
            if pkt.haslayer(DNSQR):
                try:
                    domain = pkt[DNSQR].qname.decode("ascii", errors="ignore").rstrip(".")
                except Exception:
                    domain = ""
        elif pkt.haslayer(ICMP):
            proto = "icmp"

        fwd = (src_ip, dst_ip, sport, dport, proto)
        rev = (dst_ip, src_ip, dport, sport, proto)

        with self.lock:
            self.packets_captured += 1
            if fwd in self.flows:
                f = self.flows[fwd]
                f["spkts"] += 1
                f["sbytes"] += pkt_len
                f["s_times"].append(now)
                f["sttl"] = ttl
                f["swin"] = win or f["swin"]
                f["last_seen"] = now
                if domain and not f["tls_sni"]:
                    f["tls_sni"] = domain
                if "F" in flags or "R" in flags:
                    f["state"] = "FIN" if "F" in flags else "RST"
                elif "A" in flags:
                    f["state"] = "CON"
            elif rev in self.flows:
                f = self.flows[rev]
                f["dpkts"] += 1
                f["dbytes"] += pkt_len
                f["d_times"].append(now)
                f["dttl"] = ttl
                f["dwin"] = win or f["dwin"]
                f["last_seen"] = now
                if domain and not f["tls_sni"]:
                    f["tls_sni"] = domain
                if "S" in flags and "A" in flags and f["syn_time"]:
                    f["synack"] = max(0.0, now - f["syn_time"])
                if "A" in flags:
                    f["state"] = "CON"
            elif len(self.flows) < MAX_ACTIVE_FLOWS:
                state = "REQ" if "S" in flags else ("CON" if proto == "tcp" else "INT")
                self.flows[fwd] = {
                    "src_ip": src_ip, "dst_ip": dst_ip, "sport": sport, "dport": dport,
                    "proto": proto, "start_time": now, "last_seen": now,
                    "spkts": 1, "dpkts": 0, "sbytes": pkt_len, "dbytes": 0,
                    "sttl": ttl, "dttl": 0, "swin": win, "dwin": 0,
                    "s_times": [now], "d_times": [], "tls_sni": domain,
                    "syn_time": now if "S" in flags else None, "synack": 0.0, "state": state,
                }

    def flush_flows(self) -> List[Dict]:
        if self.sniffer is None:
            return self._capture_psutil_flows()

        with self.lock:
            snapshot = list(self.flows.values())
            self.flows.clear()
        if not snapshot:
            return []

        src_counts = defaultdict(int)
        dst_counts = defaultdict(int)
        pair_counts = defaultdict(int)
        for f in snapshot:
            src_counts[f["src_ip"]] += 1
            dst_counts[f["dst_ip"]] += 1
            pair_counts[(f["src_ip"], f["dst_ip"])] += 1

        events: List[Dict] = []
        for f in snapshot:
            dur = max(f["last_seen"] - f["start_time"], 0.001)
            sp, dp, sb, db = f["spkts"], f["dpkts"], f["sbytes"], f["dbytes"]
            s_iat = np.diff(f["s_times"]) * 1000.0 if len(f["s_times"]) > 1 else np.array([0.0])
            d_iat = np.diff(f["d_times"]) * 1000.0 if len(f["d_times"]) > 1 else np.array([0.0])
            service = PORT_SERVICE_MAP.get(f["dport"], PORT_SERVICE_MAP.get(f["sport"], "none"))
            synack = float(f["synack"])
            tcprtt = synack * 1.8 if synack > 0 else 0.0

            remote_ip = f["src_ip"] if f["src_ip"] not in self.local_ips else f["dst_ip"]
            target_ip = f["dst_ip"] if remote_ip == f["src_ip"] else f["src_ip"]

            events.append({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "source_mode": "Live Scapy BPF Sniffer",
                "src_ip": remote_ip,
                "dst_ip": target_ip,
                "dst_port": f["dport"],
                "tls_sni": f.get("tls_sni", ""),
                "features": {
                    "proto": f["proto"], "service": service, "state": f["state"],
                    "dur": round(dur, 5), "spkts": sp, "dpkts": dp, "sbytes": sb, "dbytes": db,
                    "rate": round((sp + dp) / dur, 2), "sttl": f["sttl"], "dttl": f["dttl"],
                    "sload": round((sb * 8.0) / dur, 2), "dload": round((db * 8.0) / dur, 2),
                    "sloss": 0, "dloss": 0,
                    "sinpkt": round(float(np.mean(s_iat)), 3), "dinpkt": round(float(np.mean(d_iat)), 3),
                    "sjit": round(float(np.std(s_iat)), 3), "djit": round(float(np.std(d_iat)), 3),
                    "swin": f["swin"], "dwin": f["dwin"],
                    "tcprtt": round(tcprtt, 4), "synack": round(synack, 4),
                    "ackdat": round(max(0.0, tcprtt - synack), 4),
                    "smean": int(sb / max(sp, 1)), "dmean": int(db / max(dp, 1)) if dp > 0 else 0,
                    "ct_srv_src": src_counts[f["src_ip"]], "ct_state_ttl": 1 if f["state"] == "CON" else 2,
                    "ct_dst_ltm": dst_counts[f["dst_ip"]], "ct_src_ltm": src_counts[f["src_ip"]],
                    "ct_dst_src_ltm": pair_counts[(f["src_ip"], f["dst_ip"])],
                    "is_sm_ips_ports": int(f["src_ip"] == f["dst_ip"] and f["sport"] == f["dport"]),
                },
            })
        return events

    def _capture_psutil_flows(self) -> List[Dict]:
        now = time.time()
        dt = max(now - self.prev_io_time, 0.5)
        curr_io = psutil.net_io_counters()
        dsb = max(0, curr_io.bytes_sent - self.prev_io.bytes_sent)
        ddb = max(0, curr_io.bytes_recv - self.prev_io.bytes_recv)
        dsp = max(1, curr_io.packets_sent - self.prev_io.packets_sent)
        ddp = max(0, curr_io.packets_recv - self.prev_io.packets_recv)
        self.prev_io, self.prev_io_time = curr_io, now

        try:
            conns = [c for c in psutil.net_connections(kind="inet") if c.raddr and c.laddr]
        except psutil.AccessDenied:
            return []

        total = max(len(conns), 1)
        events = []
        for c in conns[:20]:
            proto = "tcp" if c.type == socket.SOCK_STREAM else "udp"
            r_ip, r_port = c.raddr.ip, c.raddr.port
            l_ip, l_port = c.laddr.ip, c.laddr.port
            service = PORT_SERVICE_MAP.get(r_port, PORT_SERVICE_MAP.get(l_port, "none"))
            sb, db = int(dsb / total) + 64, int(ddb / total) + 64
            sp, dp = max(1, int(dsp / total)), max(0, int(ddp / total))
            events.append({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "source_mode": "Live OS Socket Monitor (psutil)",
                "src_ip": r_ip, "dst_ip": l_ip, "dst_port": r_port, "tls_sni": "",
                "features": {
                    "proto": proto, "service": service, "state": "CON",
                    "dur": round(dt, 4), "spkts": sp, "dpkts": dp, "sbytes": sb, "dbytes": db,
                    "rate": round((sp + dp) / dt, 2), "sttl": 64, "dttl": 64,
                    "sload": round((sb * 8.0) / dt, 2), "dload": round((db * 8.0) / dt, 2),
                    "sloss": 0, "dloss": 0, "sinpkt": round((dt * 1000.0) / sp, 3),
                    "dinpkt": round((dt * 1000.0) / max(dp, 1), 3),
                    "sjit": 1.0, "djit": 1.0, "swin": 255 if proto == "tcp" else 0,
                    "dwin": 255 if proto == "tcp" else 0, "tcprtt": 0.02, "synack": 0.01, "ackdat": 0.01,
                    "smean": int(sb / sp), "dmean": int(db / max(dp, 1)),
                    "ct_srv_src": sum(1 for x in conns if x.raddr.ip == r_ip),
                    "ct_state_ttl": 1, "ct_dst_ltm": 1,
                    "ct_src_ltm": sum(1 for x in conns if x.raddr.ip == r_ip),
                    "ct_dst_src_ltm": 1, "is_sm_ips_ports": 0,
                },
            })
        return events


class SystemLogMonitor:
    """Monitors real Windows Security Event Log (4625/4740) or Linux auth.log."""

    def __init__(self):
        self.seen_records: Set[str] = set()
        self.checks_run = 0

    def poll_security_events(self) -> List[Dict]:
        self.checks_run += 1
        if "windows" in platform.system().lower():
            return self._poll_windows()
        return self._poll_linux()

    def _poll_windows(self) -> List[Dict]:
        ps_cmd = (
            "Get-WinEvent -LogName Security -FilterXPath "
            "\"*[System[(EventID=4625 or EventID=4740)]]\" -MaxEvents 15 -ErrorAction SilentlyContinue | "
            "Select-Object RecordId, Id, TimeCreated, Message | ConvertTo-Json -Compress"
        )
        try:
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_cmd],
                capture_output=True, text=True, timeout=8,
            )
            raw = proc.stdout.strip()
            if not raw:
                return []
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                parsed = [parsed]
        except Exception:
            return []

        bursts: Counter = Counter()
        for ev in parsed:
            rid = f"win-{ev.get('RecordId')}"
            if rid in self.seen_records:
                continue
            self.seen_records.add(rid)
            ips = [ip for ip in IP_REGEX.findall(str(ev.get("Message", ""))) if not ip.startswith(("127.", "0."))]
            bursts[ips[0] if ips else "LOCAL_CONSOLE"] += 1

        return self._to_events(bursts, "Windows Security Event Log (4625/4740)", 3389)

    def _poll_linux(self) -> List[Dict]:
        log_path = Path("/var/log/auth.log")
        if not log_path.exists():
            log_path = Path("/var/log/secure")
        if not log_path.exists():
            return []
        try:
            lines = log_path.read_text(encoding="utf-8", errors="ignore").splitlines()[-50:]
        except PermissionError:
            return []

        bursts: Counter = Counter()
        for line in lines:
            if "Failed password" in line or "Invalid user" in line:
                key = f"lin-{hash(line)}"
                if key in self.seen_records:
                    continue
                self.seen_records.add(key)
                ips = [ip for ip in IP_REGEX.findall(line) if not ip.startswith("127.")]
                if ips:
                    bursts[ips[0]] += 1

        return self._to_events(bursts, "Linux Auth Log (SSH Failed Logon)", 22)

    @staticmethod
    def _to_events(bursts: Counter, source_mode: str, port: int,
                   category: str = "Brute Force (OS Log)", min_count: int = 2) -> List[Dict]:
        service = {3389: "rdp", 22: "ssh"}.get(port, "http")
        events = []
        for ip, count in bursts.items():
            if count < min_count:
                continue
            events.append({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "source_mode": source_mode,
                "src_ip": ip, "dst_ip": "LOCALHOST", "dst_port": port, "tls_sni": "",
                "force_category": category,
                "features": {
                    "proto": "tcp", "service": service, "state": "REQ",
                    "dur": 2.0, "spkts": count * 4, "dpkts": count * 2,
                    "sbytes": count * 512, "dbytes": count * 256, "rate": float(count * 10),
                    "sttl": 128, "dttl": 128, "sload": float(count * 2048), "dload": float(count * 1024),
                    "sloss": 0, "dloss": 0, "sinpkt": 100.0, "dinpkt": 100.0,
                    "sjit": 5.0, "djit": 5.0, "swin": 255, "dwin": 255,
                    "tcprtt": 0.03, "synack": 0.015, "ackdat": 0.015,
                    "smean": 128, "dmean": 128, "ct_srv_src": count,
                    "ct_state_ttl": 2, "ct_dst_ltm": count, "ct_src_ltm": count,
                    "ct_dst_src_ltm": count, "is_sm_ips_ports": 0,
                },
            })
        return events
