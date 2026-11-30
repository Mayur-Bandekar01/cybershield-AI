import ipaddress
import socket
import time
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Any, Dict, Optional

import requests

from src.config import ABUSEIPDB_API_KEY, MITRE_MAP
from src.database import SecurityDB

# gethostbyaddr ignores socket timeouts, so PTR lookups run in a pool. Real PTR answers take <0.2s, missing records
# ~4.6s on Windows, so the first wait is short; a late answer is picked up by the next flow from that IP
_PTR_POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix="ptr")
FAILED_LOOKUP_RETRY_SECONDS = 300


class ThreatIntelClient:
    ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
    GEOIP_URL = "http://ip-api.com/json/{ip}?fields=status,countryCode,isp"

    def __init__(self, db: Optional[SecurityDB] = None, cache_ttl_seconds: int = 3600):
        self.db = db
        self.cache_ttl = cache_ttl_seconds
        self._mem_cache: Dict[str, Dict[str, Any]] = {}
        # shortcut: one entry per public IP seen, never evicted; fine for a demo daemon, add expiry for weeks-long runs
        self._ptr_lookups: Dict[str, Future] = {}
        self.quota_remaining: Optional[int] = None
        self.quota_reset_ts: float = 0.0

    @staticmethod
    def _is_private(ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
            return addr.is_private or addr.is_loopback or addr.is_reserved or addr.is_multicast
        except ValueError:
            return True

    def resolve_ptr(self, ip: str) -> str:
        """Reverse DNS (PTR) for deep investigation, looked up once per IP.

        Most IPs have no PTR record, so retrying cost a wait on every flow from them. Later flows reuse the answer
        (or the failure) without waiting, and pick up a slow answer once it arrives.
        """
        lookup = self._ptr_lookups.get(ip)
        wait = 0.0
        if lookup is None:
            lookup = self._ptr_lookups[ip] = _PTR_POOL.submit(socket.gethostbyaddr, ip)
            wait = 0.5
        try:
            return lookup.result(timeout=wait)[0]
        except Exception:  # still running, no PTR record, or lookup error
            return ""

    def lookup_ip(self, ip: str, resolve_dns: bool = False) -> Dict[str, Any]:
        # 1. Check in-memory cache
        mem = self._mem_cache.get(ip)
        if mem and (time.time() - mem["_ts"]) < self.cache_ttl:
            if resolve_dns and not mem.get("ptr_domain") and not self._is_private(ip):
                mem["ptr_domain"] = self.resolve_ptr(ip)
            return mem

        # 2. Check persistent SQLite cache (prevents wasting 1,000/day quota across restarts)
        if self.db:
            db_hit = self.db.get_cached_ti(ip, ttl_seconds=self.cache_ttl)
            if db_hit:
                db_hit["_ts"] = time.time()
                if resolve_dns and not db_hit.get("ptr_domain") and not self._is_private(ip):
                    db_hit["ptr_domain"] = self.resolve_ptr(ip)
                    self.db.set_cached_ti(db_hit)
                self._mem_cache[ip] = db_hit
                return db_hit

        if self._is_private(ip):
            result = {
                "_ts": time.time(),
                "ip": ip,
                "source": "Local RFC1918 / Host Network",
                "abuse_confidence": 0,
                "total_reports": 0,
                "country": "LOCAL",
                "isp": "Private LAN / Localhost",
                "ptr_domain": "",
            }
            self._mem_cache[ip] = result
            return result

        source = "Unenriched Public IP"
        abuse_confidence = 0
        total_reports = 0
        country = "UNK"
        isp = "Unknown ISP"
        ptr_domain = self.resolve_ptr(ip) if resolve_dns else ""

        # 3. Live AbuseIPDB v2 check with automatic X-RateLimit-Remaining protection
        can_query_abuse = bool(ABUSEIPDB_API_KEY) and (
            self.quota_remaining is None
            or self.quota_remaining > 0
            or time.time() >= self.quota_reset_ts
        )
        if can_query_abuse:
            try:
                r = requests.get(
                    self.ABUSEIPDB_URL,
                    headers={"Accept": "application/json", "Key": ABUSEIPDB_API_KEY},
                    params={"ipAddress": ip, "maxAgeInDays": "90"},
                    timeout=5,
                )
                rem = r.headers.get("X-RateLimit-Remaining")
                rst = r.headers.get("X-RateLimit-Reset")
                if rem is not None and rem.isdigit():
                    self.quota_remaining = int(rem)
                if rst is not None and rst.isdigit():
                    self.quota_reset_ts = float(rst)

                if r.status_code == 200:
                    d = r.json().get("data", {})
                    abuse_confidence = int(d.get("abuseConfidenceScore", 0))
                    total_reports = int(d.get("totalReports", 0))
                    country = d.get("countryCode") or country
                    isp = d.get("isp") or isp
                    quota_txt = f" ({self.quota_remaining} left)" if self.quota_remaining is not None else ""
                    source = f"AbuseIPDB API v2{quota_txt}"
                elif r.status_code == 429:
                    self.quota_remaining = 0
                    source = "AbuseIPDB Quota Reached (Paused)"
            except requests.RequestException:
                pass

        if country == "UNK":
            try:
                g = requests.get(self.GEOIP_URL.format(ip=ip), timeout=4).json()
                if g.get("status") == "success":
                    country = g.get("countryCode") or country
                    isp = g.get("isp") or isp
                    if source == "Unenriched Public IP":
                        source = "Live GeoIP/ISP"
            except Exception:
                pass

        # Only a real answer may be cached as "clean"; with a key configured, GeoIP alone is a failed AbuseIPDB check
        enriched = source.startswith("AbuseIPDB API v2") or (
            source == "Live GeoIP/ISP" and not ABUSEIPDB_API_KEY
        )
        result = {
            # Failed lookups stay in memory only, and expire after FAILED_LOOKUP_RETRY_SECONDS
            "_ts": time.time() if enriched else time.time() - self.cache_ttl + FAILED_LOOKUP_RETRY_SECONDS,
            "ip": ip,
            "source": source,
            "abuse_confidence": abuse_confidence,
            "total_reports": total_reports,
            "country": country,
            "isp": isp,
            "ptr_domain": ptr_domain,
        }
        self._mem_cache[ip] = result
        if self.db and enriched:
            self.db.set_cached_ti(result)
        return result

    def enrich_incident(
        self, src_ip: str, predicted_category: str, resolve_dns: bool = False
    ) -> Dict[str, Any]:
        ip_intel = self.lookup_ip(src_ip, resolve_dns=resolve_dns)
        mitre = MITRE_MAP.get(predicted_category, MITRE_MAP["Zero-Day Anomaly"])
        return {
            **ip_intel,
            "mitre_tactic": mitre["tactic"],
            "mitre_technique": mitre["technique"],
            "mitigations": mitre["mitigations"],
        }