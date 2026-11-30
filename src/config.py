import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
MODEL_DIR = BASE_DIR / "models"
REPORT_DIR = BASE_DIR / "reports"
DB_PATH = DATA_DIR / "cybershield_live.db"

for d in (DATA_DIR, MODEL_DIR, REPORT_DIR):
    d.mkdir(parents=True, exist_ok=True)

ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "").strip()
# Lead Investigator agent: uses Google Gemini when a key is set, otherwise a rule-based policy over the same tools
GOOGLE_API_KEY = (os.getenv("GOOGLE_API_KEY", "") or os.getenv("GEMINI_API_KEY", "")).strip()
LLM_MODEL = os.getenv("CYBERSHIELD_LLM_MODEL", "gemini-3.1-flash-lite").strip()
# Target website (login portal) that attackers brute-force; every attempt is recorded in the shared DB
TARGET_SITE_HOST = os.getenv("TARGET_SITE_HOST", "0.0.0.0").strip()
TARGET_SITE_PORT = int(os.getenv("TARGET_SITE_PORT", "5000"))
# Read the visitor's real IP from tunnel headers (cloudflared). Only honoured for connections from this
# machine (the tunnel agent), so direct visitors can't forge their address.
# shortcut: assumes the local proxy is cloudflared; ngrok passes a client's CF-Connecting-IP through, so set false there
TRUST_PROXY_HEADERS = os.getenv("TRUST_PROXY_HEADERS", "true").lower() == "true"
# Website alert: this many wrong passwords from one IP within the window. The owner blocks from the dashboard.
WEB_BRUTE_FORCE_THRESHOLD = int(os.getenv("WEB_BRUTE_FORCE_THRESHOLD", "3"))
WEB_BRUTE_FORCE_WINDOW_SECONDS = int(os.getenv("WEB_BRUTE_FORCE_WINDOW_SECONDS", "300"))
# SQL injection: an alert opens on an IP's first suspicious input; this many within the window is also logged as
# "repeated attempts". The owner blocks from the dashboard, never automatically.
SQLI_REPEAT_THRESHOLD = int(os.getenv("SQLI_REPEAT_THRESHOLD", "3"))
SQLI_REPEAT_WINDOW_SECONDS = int(os.getenv("SQLI_REPEAT_WINDOW_SECONDS", "300"))
# XSS: same rule as SQL injection, for HTML/JavaScript injection attempts in the same website inputs
XSS_REPEAT_THRESHOLD = int(os.getenv("XSS_REPEAT_THRESHOLD", "3"))
XSS_REPEAT_WINDOW_SECONDS = int(os.getenv("XSS_REPEAT_WINDOW_SECONDS", "300"))
# The NimbusHost website's own plan catalog (searched read-only with parameterized queries), separate from the SOC DB
SITE_CATALOG_DB = DATA_DIR / "nimbushost_site.db"
# Desktop pop-up when the daemon detects a brute-force attack (one per IP per cooldown)
DESKTOP_ALERTS = os.getenv("DESKTOP_ALERTS", "true").lower() == "true"
ALERT_COOLDOWN_SECONDS = int(os.getenv("ALERT_COOLDOWN_SECONDS", "120"))
LLM_MAX_CALLS_PER_MINUTE = int(os.getenv("LLM_MAX_CALLS_PER_MINUTE", "4"))
# Safe defaults: real OS blocking and LAN auto-blocking must be opted into via .env
ENFORCE_REAL_FIREWALL = os.getenv("ENFORCE_REAL_FIREWALL", "false").lower() == "true"
ALLOW_PRIVATE_LAN_AUTOBLOCK = os.getenv("ALLOW_PRIVATE_LAN_AUTOBLOCK", "false").lower() == "true"
BLOCK_TTL_MINUTES = int(os.getenv("BLOCK_TTL_MINUTES", "15"))
NETWORK_INTERFACE = os.getenv("NETWORK_INTERFACE", "").strip() or None
FLOW_WINDOW_SECONDS = int(os.getenv("FLOW_WINDOW_SECONDS", "5"))

# Kernel-level BPF filter drops noisy LAN multicast/broadcast/mDNS/SSDP before Python sees it
BPF_FILTER = "ip and not multicast and not broadcast and not port 5353 and not port 1900"

# Trusted shared CDN/DNS CIDRs guarded from blind autonomous firewall blocking
TRUSTED_CDN_CIDRS = [
    "1.1.1.0/24", "1.0.0.0/24", "8.8.8.0/24", "8.8.4.0/24",
    "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "104.16.0.0/13", "104.24.0.0/14", "108.162.192.0/18",
    "131.0.72.0/22", "141.101.64.0/18", "162.158.0.0/15",
    "172.64.0.0/13", "173.245.48.0/20", "188.114.96.0/20",
    "190.93.240.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "142.250.0.0/15", "172.217.0.0/16", "216.58.192.0/19",
]

TRAIN_CSV = DATA_DIR / "UNSW_NB15_training-set.csv"
TEST_CSV = DATA_DIR / "UNSW_NB15_testing-set.csv"
MODEL_BUNDLE_PATH = MODEL_DIR / "cybershield_bundle.joblib"
BLOCKLIST_JSON = DATA_DIR / "blocked_ips.json"

CATEGORICAL_COLS = ["proto", "service", "state"]
NUMERIC_COLS = [
    "dur", "spkts", "dpkts", "sbytes", "dbytes", "rate",
    "sttl", "dttl", "sload", "dload", "sloss", "dloss",
    "sinpkt", "dinpkt", "sjit", "djit", "swin", "dwin",
    "tcprtt", "synack", "ackdat", "smean", "dmean",
    "ct_srv_src", "ct_state_ttl", "ct_dst_ltm", "ct_src_ltm",
    "ct_dst_src_ltm", "is_sm_ips_ports",
]
FEATURE_COLS = CATEGORICAL_COLS + NUMERIC_COLS

ATTACK_CRITICALITY = {
    "Normal": 5,
    "Reconnaissance": 48,
    "Analysis": 52,
    "Fuzzers": 62,
    "Generic": 72,
    "Brute Force (OS Log)": 84,
    "Brute Force (Web Login)": 84,
    "DoS": 85,
    "Exploits": 90,
    "Shellcode": 94,
    "Backdoor": 96,
    "Worms": 98,
    "Zero-Day Anomaly": 88,
}

MITRE_MAP = {
    "Reconnaissance": {
        "tactic": "Reconnaissance (TA0043)",
        "technique": "Active Scanning (T1595)",
        "stage": 1,
        "next_likely": "Fuzzers or Exploits",
        "mitigations": [
            "Drop unsolicited inbound SYN probes at the perimeter firewall.",
            "Enable port-scan rate limiting and disable service banners.",
            "Audit publicly exposed TCP/UDP ports on the host.",
        ],
    },
    "Analysis": {
        "tactic": "Discovery (TA0007)",
        "technique": "Network Service Discovery (T1046)",
        "stage": 1,
        "next_likely": "Exploits",
        "mitigations": [
            "Segment internal subnets to restrict east-west service enumeration.",
            "Restrict administrative ports (SMB/RDP/SSH) via host firewall rules.",
        ],
    },
    "Fuzzers": {
        "tactic": "Initial Access (TA0001)",
        "technique": "Exploit Public-Facing Application (T1190)",
        "stage": 2,
        "next_likely": "Exploits or Shellcode",
        "mitigations": [
            "Enforce strict protocol input validation and throttle malformed packet bursts.",
            "Review service crash logs and apply latest security updates.",
        ],
    },
    "Brute Force (Web Login)": {
        "tactic": "Credential Access (TA0006)",
        "technique": "Brute Force: Password Guessing (T1110.001)",
        "stage": 2,
        "next_likely": "Valid Accounts / Exploits",
        "mitigations": [
            "Block the offending source IP at the web tier and OS firewall.",
            "Enforce account lockout, CAPTCHA after repeated failures, and MFA on the login portal.",
        ],
    },
    "Brute Force (OS Log)": {
        "tactic": "Credential Access (TA0006)",
        "technique": "Brute Force (T1110)",
        "stage": 2,
        "next_likely": "Valid Accounts / Lateral Movement",
        "mitigations": [
            "Block offending source IP immediately at OS firewall.",
            "Enforce account lockout thresholds, MFA, and key-only SSH / NLA RDP.",
            "Audit Windows Event ID 4625 / Linux auth.log for targeted usernames.",
        ],
    },
    "Exploits": {
        "tactic": "Execution (TA0002)",
        "technique": "Exploitation for Client/Service Execution (T1203)",
        "stage": 3,
        "next_likely": "Shellcode or Backdoor",
        "mitigations": [
            "Block offending source IP immediately and patch the targeted service CVE.",
            "Inspect running processes and active sockets for unauthorized child shells.",
            "Verify OS exploit mitigations (ASLR, DEP) are active.",
        ],
    },
    "Shellcode": {
        "tactic": "Execution (TA0002)",
        "technique": "Command and Scripting Interpreter (T1059)",
        "stage": 4,
        "next_likely": "Backdoor",
        "mitigations": [
            "Isolate host immediately and capture volatile memory artifacts.",
            "Terminate suspicious child processes and rotate local/service credentials.",
        ],
    },
    "Backdoor": {
        "tactic": "Persistence (TA0003)",
        "technique": "Server Software Component / Implant (T1505)",
        "stage": 5,
        "next_likely": "Data Exfiltration / Lateral Movement",
        "mitigations": [
            "Quarantine affected host from the network immediately.",
            "Audit startup items, scheduled tasks, services, and authorized SSH keys.",
            "Re-image host from a verified clean backup.",
        ],
    },
    "DoS": {
        "tactic": "Impact (TA0040)",
        "technique": "Network Denial of Service (T1498)",
        "stage": 3,
        "next_likely": "Service Outage / Distraction for Intrusion",
        "mitigations": [
            "Drop high-rate source IP/subnet at the firewall immediately.",
            "Enable SYN cookies and per-IP connection rate limits.",
        ],
    },
    "Worms": {
        "tactic": "Lateral Movement (TA0008)",
        "technique": "Exploitation of Remote Services (T1210)",
        "stage": 4,
        "next_likely": "Network-Wide Compromise",
        "mitigations": [
            "Block SMB (445), RPC (135), and RDP (3389) across untrusted segments.",
            "Isolate infected host and deploy emergency security patches.",
        ],
    },
    "Generic": {
        "tactic": "Credential Access (TA0006)",
        "technique": "Brute Force / Protocol Abuse (T1110)",
        "stage": 2,
        "next_likely": "Exploits or Backdoor",
        "mitigations": [
            "Block repeat offending IPs and enforce TLS 1.3 and strong authentication.",
        ],
    },
    "Zero-Day Anomaly": {
        "tactic": "Defense Evasion / Unknown Threat (TA0005)",
        "technique": "Behavioral Anomaly Outside Known Signatures",
        "stage": 3,
        "next_likely": "Unclassified Exploitation",
        "mitigations": [
            "Capture full PCAP for forensic inspection and restrict source IP.",
            "Correlate flow destination port with local process PID via psutil/netstat.",
        ],
    },
    "Normal": {
        "tactic": "Benign Activity",
        "technique": "None",
        "stage": 0,
        "next_likely": "None",
        "mitigations": ["Continue continuous baseline monitoring."],
    },
}