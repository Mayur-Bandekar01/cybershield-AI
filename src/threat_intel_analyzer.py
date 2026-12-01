"""Enhanced Threat Intelligence Analyzer for Monitoring Pages

Provides comprehensive IP reputation analysis and attack pattern detection for
suspicious IPs detected on Website Brute Force, SQL Injection, and XSS monitoring pages.

Features:
- Multi-source threat intelligence (AbuseIPDB, GeoIP, WHOIS)
- Attack pattern analysis across all monitoring types
- Historical behavior tracking
- Risk scoring and recommendations
- Automated enrichment for dashboard display
"""

import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from src.config import ABUSEIPDB_API_KEY
from src.database import SecurityDB
from src.threat_intel import ThreatIntelClient


SEVERITY_RANK = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}


class ThreatIntelAnalyzer:
    """Advanced threat intelligence analysis for monitoring dashboard IPs"""
    
    def __init__(self, db: SecurityDB):
        self.db = db
        self.ti_client = ThreatIntelClient(db=db, cache_ttl_seconds=3600)
    
    def analyze_ip(self, ip: str, include_patterns: bool = True) -> Dict[str, Any]:
        """
        Comprehensive threat intelligence analysis for a single IP.
        
        Returns enriched data including:
        - Basic TI (AbuseIPDB, GeoIP, ISP)
        - Attack patterns across all monitoring types
        - Risk assessment
        - Recommendations
        """
        # 1. Get base threat intelligence
        ti_data = self.ti_client.lookup_ip(ip, resolve_dns=True)
        
        # 2. Analyze attack patterns if requested
        patterns = {}
        if include_patterns:
            patterns = self._analyze_attack_patterns(ip)
        
        # 3. Calculate composite risk score
        risk_data = self._calculate_risk_score(ip, ti_data, patterns)
        
        # 4. Generate actionable recommendations
        recommendations = self._generate_recommendations(ti_data, patterns, risk_data)
        
        return {
            **ti_data,
            "patterns": patterns,
            "risk_assessment": risk_data,
            "recommendations": recommendations,
            "analyzed_at": datetime.now(timezone.utc).isoformat(),
        }
    
    def _analyze_attack_patterns(self, ip: str) -> Dict[str, Any]:
        """Analyze attack patterns across all monitoring types"""
        
        # Brute force patterns
        brute_force = self._get_brute_force_pattern(ip)
        
        # SQL injection patterns
        sqli_pattern = self._get_injection_pattern(ip, "sqli")
        
        # XSS patterns
        xss_pattern = self._get_injection_pattern(ip, "xss")
        
        # Temporal analysis
        temporal = self._analyze_temporal_patterns(ip)
        
        # Cross-module correlation
        correlation = self._analyze_cross_module_correlation(ip)
        
        return {
            "brute_force": brute_force,
            "sql_injection": sqli_pattern,
            "xss": xss_pattern,
            "temporal_analysis": temporal,
            "cross_module_correlation": correlation,
            "total_attack_types": sum(1 for p in [brute_force, sqli_pattern, xss_pattern] if p["detected"]),
        }
    
    def _get_brute_force_pattern(self, ip: str) -> Dict[str, Any]:
        """Analyze brute force attack patterns"""
        # Get login attempts from database
        with self.db._connect() as conn:
            attempts = conn.execute(
                """SELECT COUNT(*) as total, 
                          SUM(CASE WHEN outcome = 'failed' THEN 1 ELSE 0 END) as failed,
                          SUM(CASE WHEN outcome = 'success' THEN 1 ELSE 0 END) as success,
                          MIN(ts) as first_seen,
                          MAX(ts) as last_seen,
                          COUNT(DISTINCT username) as unique_usernames
                   FROM login_attempts 
                   WHERE ip = ?""",
                (ip,)
            ).fetchone()
        
        if not attempts or not attempts[0]:
            return {"detected": False}
        
        # Get username distribution
        with self.db._connect() as conn:
            usernames = conn.execute(
                """SELECT username, COUNT(*) as count 
                   FROM login_attempts 
                   WHERE ip = ? AND username != '' 
                   GROUP BY username 
                   ORDER BY count DESC 
                   LIMIT 10""",
                (ip,)
            ).fetchall()
        
        return {
            "detected": True,
            "total_attempts": attempts[0],
            "failed_attempts": attempts[1],
            "successful_attempts": attempts[2],
            "first_seen": attempts[3],
            "last_seen": attempts[4],
            "unique_usernames": attempts[5],
            "top_usernames": [{"username": u[0], "count": u[1]} for u in usernames],
            "success_rate": (attempts[2] / attempts[0] * 100) if attempts[0] > 0 else 0,
        }
    
    def _get_injection_pattern(self, ip: str, kind: str) -> Dict[str, Any]:
        """Analyze SQL injection or XSS attack patterns"""
        from src.database import INJECTION_KINDS
        
        events_table = INJECTION_KINDS[kind][0]
        
        # Get event statistics
        with self.db._connect() as conn:
            stats = conn.execute(
                f"""SELECT COUNT(*) as total,
                           COUNT(DISTINCT endpoint) as unique_endpoints,
                           COUNT(DISTINCT field) as unique_fields,
                           MIN(ts) as first_seen,
                           MAX(ts) as last_seen,
                           MAX(severity) as max_severity
                    FROM {events_table}
                    WHERE ip = ? AND source = 'live'""",
                (ip,)
            ).fetchone()
        
        if not stats or not stats[0]:
            return {"detected": False}
        
        # Get severity distribution
        with self.db._connect() as conn:
            severity_dist = conn.execute(
                f"""SELECT severity, COUNT(*) as count
                    FROM {events_table}
                    WHERE ip = ? AND source = 'live'
                    GROUP BY severity""",
                (ip,)
            ).fetchall()
        
        # Get indicator distribution
        with self.db._connect() as conn:
            indicators = conn.execute(
                f"""SELECT indicators, COUNT(*) as count
                    FROM {events_table}
                    WHERE ip = ? AND source = 'live' AND indicators != ''
                    GROUP BY indicators
                    ORDER BY count DESC
                    LIMIT 5""",
                (ip,)
            ).fetchall()
        
        # Get targeted endpoints
        with self.db._connect() as conn:
            endpoints = conn.execute(
                f"""SELECT endpoint, COUNT(*) as count
                    FROM {events_table}
                    WHERE ip = ? AND source = 'live'
                    GROUP BY endpoint
                    ORDER BY count DESC""",
                (ip,)
            ).fetchall()
        
        return {
            "detected": True,
            "total_attempts": stats[0],
            "unique_endpoints": stats[1],
            "unique_fields": stats[2],
            "first_seen": stats[3],
            "last_seen": stats[4],
            "max_severity": max((s[0] for s in severity_dist), key=lambda s: SEVERITY_RANK.get(s, -1), default=stats[5]),
            "severity_distribution": {s[0]: s[1] for s in severity_dist},
            "top_indicators": [{"indicator": i[0], "count": i[1]} for i in indicators],
            "targeted_endpoints": [{"endpoint": e[0], "count": e[1]} for e in endpoints],
        }
    
    def _analyze_temporal_patterns(self, ip: str) -> Dict[str, Any]:
        """Analyze temporal attack patterns"""
        
        # Get all timestamps across all attack types
        all_events = []
        
        # Login attempts
        with self.db._connect() as conn:
            login_times = conn.execute(
                "SELECT ts FROM login_attempts WHERE ip = ? AND outcome = 'failed'",
                (ip,)
            ).fetchall()
        all_events.extend([(t[0], "brute_force") for t in login_times])
        
        # SQL injection
        with self.db._connect() as conn:
            sqli_times = conn.execute(
                "SELECT ts FROM sql_injection_events WHERE ip = ? AND source = 'live'",
                (ip,)
            ).fetchall()
        all_events.extend([(t[0], "sql_injection") for t in sqli_times])
        
        # XSS
        with self.db._connect() as conn:
            xss_times = conn.execute(
                "SELECT ts FROM xss_events WHERE ip = ? AND source = 'live'",
                (ip,)
            ).fetchall()
        all_events.extend([(t[0], "xss") for t in xss_times])
        
        if not all_events:
            return {"has_data": False}
        
        # Sort by timestamp
        all_events.sort(key=lambda x: x[0])
        
        # Calculate time between attacks
        timestamps = [datetime.fromisoformat(e[0]) for e in all_events]
        if len(timestamps) > 1:
            intervals = [(timestamps[i+1] - timestamps[i]).total_seconds() 
                        for i in range(len(timestamps)-1)]
            avg_interval = sum(intervals) / len(intervals)
            min_interval = min(intervals)
            max_interval = max(intervals)
        else:
            avg_interval = min_interval = max_interval = 0
        
        # Detect burst patterns (many attacks in short time)
        burst_threshold = 60  # 60 seconds
        burst_count = sum(1 for i in intervals if i < burst_threshold) if len(timestamps) > 1 else 0
        
        # Time-of-day analysis
        hours = [datetime.fromisoformat(e[0]).hour for e in all_events]
        hour_distribution = Counter(hours)
        most_active_hour = hour_distribution.most_common(1)[0] if hour_distribution else (0, 0)
        
        return {
            "has_data": True,
            "total_events": len(all_events),
            "first_seen": all_events[0][0],
            "last_seen": all_events[-1][0],
            "avg_interval_seconds": avg_interval,
            "min_interval_seconds": min_interval,
            "max_interval_seconds": max_interval,
            "burst_attacks": burst_count,
            "is_automated": burst_count > 5 or (avg_interval < 10 and len(timestamps) > 10),
            "most_active_hour": most_active_hour[0],
            "attack_sequence": [(e[1], e[0]) for e in all_events[-10:]],  # Last 10 attacks
        }
    
    def _analyze_cross_module_correlation(self, ip: str) -> Dict[str, Any]:
        """Analyze if IP attacks multiple modules (indicates sophisticated attacker)"""
        
        attack_types = []
        
        # Check each module
        with self.db._connect() as conn:
            has_brute_force = bool(conn.execute(
                "SELECT 1 FROM login_attempts WHERE ip = ? AND outcome = 'failed' LIMIT 1",
                (ip,)
            ).fetchone())
        if has_brute_force:
            attack_types.append("brute_force")
        
        with self.db._connect() as conn:
            has_sqli = bool(conn.execute(
                "SELECT 1 FROM sql_injection_events WHERE ip = ? AND source = 'live' LIMIT 1",
                (ip,)
            ).fetchone())
        if has_sqli:
            attack_types.append("sql_injection")
        
        with self.db._connect() as conn:
            has_xss = bool(conn.execute(
                "SELECT 1 FROM xss_events WHERE ip = ? AND source = 'live' LIMIT 1",
                (ip,)
            ).fetchone())
        if has_xss:
            attack_types.append("xss")
        
        # Determine attacker sophistication
        num_attack_types = len(attack_types)
        if num_attack_types >= 3:
            sophistication = "High - Multi-vector attack"
        elif num_attack_types == 2:
            sophistication = "Medium - Cross-module probing"
        elif num_attack_types == 1:
            sophistication = "Low - Single attack type"
        else:
            sophistication = "None"
        
        return {
            "attack_types": attack_types,
            "num_attack_types": num_attack_types,
            "sophistication_level": sophistication,
            "is_multi_vector": num_attack_types >= 2,
        }
    
    def _calculate_risk_score(self, ip: str, ti_data: Dict, patterns: Dict) -> Dict[str, Any]:
        """
        Calculate composite risk score (0-100) based on multiple factors.
        
        Factors:
        - AbuseIPDB confidence (0-100)
        - Attack pattern severity
        - Attack frequency
        - Multi-vector attacks
        - Temporal patterns (automated vs manual)
        """
        
        # Base score from AbuseIPDB
        base_score = ti_data.get("abuse_confidence", 0)
        
        # Pattern-based scoring
        pattern_score = 0
        if patterns:
            # Attack type diversity (0-20 points)
            pattern_score += patterns.get("total_attack_types", 0) * 7
            
            # Temporal patterns (0-15 points)
            temporal = patterns.get("temporal_analysis", {})
            if temporal.get("is_automated"):
                pattern_score += 15
            elif temporal.get("burst_attacks", 0) > 0:
                pattern_score += 10
            
            # Sophistication (0-10 points)
            correlation = patterns.get("cross_module_correlation", {})
            if correlation.get("is_multi_vector"):
                pattern_score += 10
            
            # Severity (0-10 points)
            for attack_type in ["brute_force", "sql_injection", "xss"]:
                attack_data = patterns.get(attack_type, {})
                if attack_data.get("detected"):
                    if attack_data.get("max_severity") == "Critical":
                        pattern_score += 10
                        break
                    elif attack_data.get("max_severity") == "High":
                        pattern_score += 5
        
        # Composite score
        composite_score = min(100, base_score + pattern_score)
        
        # Risk level
        if composite_score >= 75:
            risk_level = "Critical"
            risk_color = "🔴"
        elif composite_score >= 50:
            risk_level = "High"
            risk_color = "🟠"
        elif composite_score >= 25:
            risk_level = "Medium"
            risk_color = "🟡"
        else:
            risk_level = "Low"
            risk_color = "🟢"
        
        return {
            "composite_score": composite_score,
            "abuseipdb_score": base_score,
            "pattern_score": pattern_score,
            "risk_level": risk_level,
            "risk_color": risk_color,
            "confidence": "High" if ti_data.get("source", "").startswith("AbuseIPDB") else "Medium",
        }
    
    def _generate_recommendations(self, ti_data: Dict, patterns: Dict, risk_data: Dict) -> List[str]:
        """Generate actionable recommendations based on analysis"""
        
        recommendations = []
        
        composite_score = risk_data["composite_score"]
        
        # Immediate blocking recommendations
        if composite_score >= 75:
            recommendations.append("🚨 IMMEDIATE ACTION: Block this IP immediately across all services")
        elif composite_score >= 50:
            recommendations.append("⚠️ HIGH PRIORITY: Consider blocking this IP after review")
        elif composite_score >= 25:
            recommendations.append("⚠️ MONITOR: Keep this IP under close observation")
        
        # Pattern-specific recommendations
        if patterns:
            correlation = patterns.get("cross_module_correlation", {})
            if correlation.get("is_multi_vector"):
                recommendations.append("🎯 Multi-vector attack detected - Likely sophisticated attacker or bot")
            
            temporal = patterns.get("temporal_analysis", {})
            if temporal.get("is_automated"):
                recommendations.append("🤖 Automated attack pattern detected - Consider rate limiting")
            
            # Attack-specific recommendations
            if patterns.get("brute_force", {}).get("detected"):
                bf = patterns["brute_force"]
                if bf.get("unique_usernames", 0) > 10:
                    recommendations.append("🔐 Brute force: Many username attempts - Credential stuffing attack")
                elif bf.get("success_rate", 0) > 0:
                    recommendations.append("⚠️ Brute force: Successful login detected - Verify user activity")
            
            if patterns.get("sql_injection", {}).get("detected"):
                sqli = patterns["sql_injection"]
                if sqli.get("max_severity") == "Critical":
                    recommendations.append("💉 SQL Injection: Critical severity - Verify database security")
            
            if patterns.get("xss", {}).get("detected"):
                xss = patterns["xss"]
                if xss.get("max_severity") == "Critical":
                    recommendations.append("📜 XSS: Critical severity - Verify input validation and output encoding")
        
        # Threat intelligence recommendations
        abuse_conf = ti_data.get("abuse_confidence", 0)
        if abuse_conf >= 90:
            recommendations.append("🌐 AbuseIPDB: Known malicious IP (90%+ confidence)")
        elif abuse_conf >= 50:
            recommendations.append("🌐 AbuseIPDB: Suspicious IP with moderate confidence")
        
        # Geolocation recommendations
        country = ti_data.get("country", "")
        if country and country not in ["US", "LOCAL", "UNK"]:
            recommendations.append(f"🌍 International traffic from {country} - Verify if expected")
        
        # Default if no specific recommendations
        if not recommendations:
            recommendations.append("✅ Low risk - Continue monitoring")
        
        return recommendations
    
    def bulk_analyze_ips(self, ips: List[str]) -> Dict[str, Dict[str, Any]]:
        """Analyze multiple IPs and return summary"""
        
        results = {}
        for ip in ips:
            try:
                results[ip] = self.analyze_ip(ip, include_patterns=True)
            except Exception as e:
                results[ip] = {"error": str(e)}
        
        return results
    
    def get_top_threats(self, limit: int = 10) -> List[Dict[str, Any]]:
        """Get top threat IPs across all monitoring types"""
        
        # Get all unique IPs from all sources
        all_ips = set()
        
        # From login attempts
        with self.db._connect() as conn:
            login_ips = conn.execute(
                "SELECT DISTINCT ip FROM login_attempts WHERE outcome = 'failed'"
            ).fetchall()
        all_ips.update(ip[0] for ip in login_ips)
        
        # From SQL injection
        with self.db._connect() as conn:
            sqli_ips = conn.execute(
                "SELECT DISTINCT ip FROM sql_injection_events WHERE source = 'live'"
            ).fetchall()
        all_ips.update(ip[0] for ip in sqli_ips)
        
        # From XSS
        with self.db._connect() as conn:
            xss_ips = conn.execute(
                "SELECT DISTINCT ip FROM xss_events WHERE source = 'live'"
            ).fetchall()
        all_ips.update(ip[0] for ip in xss_ips)
        
        # Analyze each IP and sort by risk score
        threats = []
        for ip in all_ips:
            analysis = self.analyze_ip(ip, include_patterns=True)
            threats.append({
                "ip": ip,
                "risk_score": analysis["risk_assessment"]["composite_score"],
                "risk_level": analysis["risk_assessment"]["risk_level"],
                "attack_types": analysis["patterns"]["total_attack_types"],
                "analysis": analysis,
            })
        
        # Sort by risk score descending
        threats.sort(key=lambda x: x["risk_score"], reverse=True)
        
        return threats[:limit]
