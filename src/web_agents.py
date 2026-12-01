"""Multi-agent analysis of one website attacker IP (brute force, SQL injection, XSS).

Seven agents share one WebIncident and each adds its finding to the trace; later agents work from earlier ones' output:
  1. Log Monitoring Agent       the IP's website activity from the logs (login attempts, SQL injection, XSS events)
  2. Threat Intelligence Agent  AbuseIPDB reputation, country and ISP
  3. Attack Pattern Agent       timing (bursts, automation) and how many of the three systems the IP attacked
  4. Risk Assessment Agent      composite risk score and severity (Low/Medium/High/Critical) and recommendations
  5. Lead Investigator Agent    cross-checks agents 1-4, notes where they disagree, and may raise the severity by one
                                level, only when at least two independent signals back it up
  6. Response Agent             explainable AI recommendation; never acts (SEMI_AUTOMATIC), blocking stays the owner's click
  7. Report Agent               incident report with the trace and mitigation recommendations

Rule-based and local: nothing here executes payloads, stores request bodies or blocks an IP.
"""
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.auto_response import AutomatedResponseEngine, AutomationLevel
from src.config import SQLI_REPEAT_THRESHOLD, WEB_BRUTE_FORCE_THRESHOLD, XSS_REPEAT_THRESHOLD
from src.explainable_ai import ExplainableAI
from src.threat_intel_analyzer import SEVERITY_RANK, ThreatIntelAnalyzer

LEVELS = ["Low", "Medium", "High", "Critical"]
LEVEL_FLOOR = {"Low": 0, "Medium": 25, "High": 50, "Critical": 75}  # the analyzer's score bands
LEVEL_COLOR = {"Low": "🟢", "Medium": "🟡", "High": "🟠", "Critical": "🔴"}
KIND_PATTERN = {"brute_force": "brute_force", "sqli": "sql_injection", "xss": "xss"}

# Baseline mitigations per attack kind, added to every report after the analysis' own recommendations
REPORT_MITIGATIONS = {
    "brute_force": ["Rate-limit and temporarily lock accounts after repeated failed logins",
                    "Enable multi-factor authentication for the admin account and enforce strong passwords",
                    "Review any successful logins from this IP and reset that account's password if unexpected"],
    "sqli": ["Keep every database call parameterized; never build SQL from request input",
             "Run the website's database account with least privilege (no schema changes, no admin rights)",
             "Validate input length and type at the server, and review the logged requests for this IP"],
    "xss": ["Keep contextual output encoding on every page that shows user input",
            "Add a Content-Security-Policy that blocks inline scripts, and mark session cookies HttpOnly",
            "Allow only http(s) URLs in links built from user input"],
}
REPORT_TITLES = {"brute_force": "Website Brute Force", "sqli": "SQL Injection", "xss": "Cross-Site Scripting (XSS)"}


@dataclass
class WebIncident:
    ip: str
    kind: str  # the page that asked: brute_force, sqli or xss
    is_blocked: bool = False
    is_protected: bool = False
    patterns: Dict[str, Any] = field(default_factory=dict)
    intel: Dict[str, Any] = field(default_factory=dict)
    risk: Dict[str, Any] = field(default_factory=dict)
    recommendations: List[str] = field(default_factory=list)
    investigation: Dict[str, Any] = field(default_factory=dict)
    decision: Any = None  # auto_response.AutomatedAction
    report: str = ""
    trace: List[Dict[str, str]] = field(default_factory=list)

    def add_trace(self, agent: str, finding: str):
        self.trace.append({"agent": agent, "finding": finding})

    @property
    def analysis(self) -> Dict[str, Any]:
        """The ThreatIntelAnalyzer.analyze_ip shape, which ExplainableAI and the dashboard read."""
        return {**self.intel, "patterns": self.patterns, "risk_assessment": self.risk,
                "recommendations": self.recommendations}


def _severity_of(pattern: Dict[str, Any]) -> Optional[str]:
    return pattern.get("max_severity") if pattern.get("detected") else None


class LogMonitoringAgent:
    name = "1. Log Monitoring Agent"

    def __init__(self, analyzer: ThreatIntelAnalyzer):
        self.analyzer = analyzer

    def run(self, inc: WebIncident):
        bf = self.analyzer._get_brute_force_pattern(inc.ip)
        sqli = self.analyzer._get_injection_pattern(inc.ip, "sqli")
        xss = self.analyzer._get_injection_pattern(inc.ip, "xss")
        inc.patterns.update(brute_force=bf, sql_injection=sqli, xss=xss,
                            total_attack_types=sum(1 for p in (bf, sqli, xss) if p["detected"]))
        parts = [f"{bf.get('failed_attempts') or 0} failed / {bf.get('successful_attempts') or 0} successful logins"
                 if bf["detected"] else "no login attempts"]
        for label, p in (("SQL injection", sqli), ("XSS", xss)):
            if p["detected"]:
                top = p["top_indicators"][0]["indicator"] if p["top_indicators"] else "n/a"
                parts.append(f"{p['total_attempts']} {label} event(s), worst {p['max_severity']}, "
                             f"top indicator '{top}'")
            else:
                parts.append(f"no {label} events")
        inc.add_trace(self.name, f"Website logs for {inc.ip}: " + "; ".join(parts) + ".")


class ThreatIntelligenceAgent:
    name = "2. Threat Intelligence Agent"

    def __init__(self, analyzer: ThreatIntelAnalyzer):
        self.analyzer = analyzer

    def run(self, inc: WebIncident):
        inc.intel = self.analyzer.ti_client.lookup_ip(inc.ip, resolve_dns=True)
        i = inc.intel
        inc.add_trace(self.name, f"{i.get('country', 'Unknown')} | {i.get('isp', 'Unknown')} via "
                                 f"{i.get('source', 'n/a')}: AbuseIPDB {i.get('abuse_confidence', 0)}/100 "
                                 f"({i.get('total_reports', 0)} reports).")


class AttackPatternAgent:
    name = "3. Attack Pattern Agent"

    def __init__(self, analyzer: ThreatIntelAnalyzer):
        self.analyzer = analyzer

    def run(self, inc: WebIncident):
        temporal = self.analyzer._analyze_temporal_patterns(inc.ip)
        corr = self.analyzer._analyze_cross_module_correlation(inc.ip)
        inc.patterns.update(temporal_analysis=temporal, cross_module_correlation=corr)
        timing = (f"{temporal['total_events']} events, {temporal['burst_attacks']} within 60 s of the previous one, "
                  f"{'automated tool likely' if temporal['is_automated'] else 'not clearly automated'}"
                  if temporal.get("has_data") else "no timed events")
        inc.add_trace(self.name, f"{timing}. Systems attacked: {', '.join(corr['attack_types']) or 'none'} "
                                 f"({corr['sophistication_level']}).")


class RiskAssessmentAgent:
    name = "4. Risk Assessment Agent"

    def __init__(self, analyzer: ThreatIntelAnalyzer):
        self.analyzer = analyzer

    def run(self, inc: WebIncident):
        inc.risk = self.analyzer._calculate_risk_score(inc.ip, inc.intel, inc.patterns)
        inc.recommendations = self.analyzer._generate_recommendations(inc.intel, inc.patterns, inc.risk)
        r = inc.risk
        inc.add_trace(self.name, f"Composite risk {r['composite_score']}/100 = AbuseIPDB {r['abuseipdb_score']} + "
                                 f"pattern points {r['pattern_score']} -> {r['risk_level']}.")


class LeadInvestigatorAgent:
    """Reviews the other agents' findings. Raises severity by at most one level, and only with two or more
    independent signals, because a strong local detection with a clean reputation is common for new attackers."""
    name = "5. Lead Investigator Agent"

    def signals(self, inc: WebIncident) -> List[str]:
        p, s = inc.patterns, []
        worst = max((sev for sev in map(_severity_of, (p["sql_injection"], p["xss"])) if sev),
                    key=lambda v: SEVERITY_RANK.get(v, -1), default=None)
        if worst == "Critical":
            s.append("a Critical-severity payload was detected")
        failed = p["brute_force"].get("failed_attempts") or 0
        if failed >= WEB_BRUTE_FORCE_THRESHOLD:
            s.append(f"{failed} failed logins (alert threshold {WEB_BRUTE_FORCE_THRESHOLD})")
        for label, key, limit in (("SQL injection", "sql_injection", SQLI_REPEAT_THRESHOLD),
                                  ("XSS", "xss", XSS_REPEAT_THRESHOLD)):
            n = p[key].get("total_attempts", 0) if p[key].get("detected") else 0
            if n >= limit:
                s.append(f"{n} repeated {label} attempts")
        if p["temporal_analysis"].get("is_automated"):
            s.append("automated timing")
        if p["cross_module_correlation"].get("is_multi_vector"):
            s.append("attacks on more than one system")
        if inc.intel.get("abuse_confidence", 0) >= 25:
            s.append(f"AbuseIPDB reputation {inc.intel['abuse_confidence']}/100")
        return s

    def run(self, inc: WebIncident):
        before = inc.risk["risk_level"]
        signals = self.signals(inc)
        notes = []
        own = inc.patterns[KIND_PATTERN[inc.kind]]
        if not own.get("detected"):
            notes.append("this page's own logs have no activity from this IP; the findings come from the other systems")
        if signals and inc.intel.get("abuse_confidence", 0) == 0:
            notes.append("local logs show attack activity but AbuseIPDB has no reports: likely a new or unlisted "
                         "attacker, so the local evidence is weighted over the clean reputation")
        after = before
        if len(signals) >= 2 and before != "Critical":
            after = LEVELS[LEVELS.index(before) + 1]
            inc.risk = {**inc.risk, "risk_level": after, "risk_color": LEVEL_COLOR[after],
                        "composite_score": max(inc.risk["composite_score"], LEVEL_FLOOR[after]),
                        "adjusted_by": self.name}
        if inc.is_protected:
            notes.append("this is a protected address (this PC) and can never be blocked")
        if inc.is_blocked:
            notes.append("the IP is already blocked on the website")
        notes.append("detection is heuristic: it does not show that any payload ran or any login succeeded")
        inc.investigation = {"severity_before": before, "severity_after": after, "signals": signals, "notes": notes}
        change = (f"raised severity {before} -> {after}" if after != before else f"kept severity {before}")
        why = f" ({len(signals)} independent signal(s): {'; '.join(signals)})" if signals else " (no corroborating signals)"
        inc.add_trace(self.name, f"Reviewed agents 1-4 and {change}{why}. Notes: {'; '.join(notes)}.")


class ResponseAgent:
    name = "6. Response Agent (Explainable AI)"

    def __init__(self, responder: AutomatedResponseEngine):
        self.responder = responder

    def run(self, inc: WebIncident):
        inc.decision = self.responder.process_incident(
            ip=inc.ip, threat_analysis=inc.analysis,
            alert_data={"type": inc.kind, "is_blocked": inc.is_blocked, "severity": inc.risk["risk_level"]})
        d = inc.decision.ai_decision
        inc.add_trace(self.name, f"Recommends {inc.decision.action_type.value.replace('_', ' ')} "
                                 f"({d.confidence:.0%} confidence): {d.primary_reason} Nothing was executed; any "
                                 "block is the owner's click.")


class ReportAgent:
    name = "7. Report Agent"

    def run(self, inc: WebIncident):
        inc.report = incident_report_md(inc)
        inc.add_trace(self.name, f"Compiled the incident report with "
                                 f"{len(inc.recommendations) + len(REPORT_MITIGATIONS[inc.kind])} mitigation "
                                 "recommendations.")


def incident_report_md(inc: WebIncident) -> str:
    """Markdown incident report: analysis results only, never request bodies or passwords."""
    risk, d = inc.risk, inc.decision.ai_decision
    corr = inc.patterns.get("cross_module_correlation", {})
    inv = inc.investigation
    factors = "\n".join(f"| {f.name} | {f.value} | {f.weight:.0%} | {f.impact} | {f.explanation} |" for f in d.factors)
    trace = "\n".join(f"- **{t['agent']}:** {t['finding']}" for t in inc.trace)
    recs = list(inc.recommendations) + REPORT_MITIGATIONS[inc.kind]
    blocked = "Blocked" if inc.is_blocked else "Not blocked (blocking stays the owner's decision)"
    return (
        f"# CyberShield AI - {REPORT_TITLES[inc.kind]} Incident Report\n\n"
        f"- **Source IP:** `{inc.ip}`\n"
        f"- **Generated (UTC):** {datetime.now(timezone.utc):%Y-%m-%d %H:%M:%S}\n"
        f"- **Severity:** **{risk.get('risk_level', 'Unknown')}** (composite risk score "
        f"{risk.get('composite_score', 0)}/100; risk agent said {inv.get('severity_before', 'n/a')})\n"
        f"- **Website block status:** {blocked}\n\n"
        f"## 1. Threat Intelligence\n"
        f"| Field | Value |\n| :--- | :--- |\n"
        f"| Country | {inc.intel.get('country', 'Unknown')} |\n"
        f"| ISP | {inc.intel.get('isp', 'Unknown')} |\n"
        f"| AbuseIPDB score | {risk.get('abuseipdb_score', 0)}/100 ({inc.intel.get('total_reports', 0)} reports) |\n"
        f"| Attack types seen | {', '.join(corr.get('attack_types', [])) or 'None'} |\n"
        f"| Multi-vector | {'Yes' if corr.get('is_multi_vector') else 'No'} |\n\n"
        f"## 2. Multi-Agent Investigation\n{trace}\n\n"
        f"## 3. Explainable AI Analysis\n"
        f"- **Recommended action:** {inc.decision.action_type.value.replace('_', ' ').title()} "
        f"(confidence {d.confidence:.0%})\n"
        f"- **Primary reason:** {d.primary_reason}\n"
        f"- **Expected impact:** {d.expected_impact}\n\n"
        f"| Factor | Value | Weight | Impact | Explanation |\n| :--- | :--- | :--- | :--- | :--- |\n{factors}\n\n"
        f"## 4. Response Steps\n" + "\n".join(f"{i}. {s}" for i, s in enumerate(d.execution_steps, 1)) + "\n\n"
        f"## 5. Mitigation Recommendations\n" + "\n".join(f"{i}. {r}" for i, r in enumerate(recs, 1)) + "\n\n"
        "_Detection is heuristic: a flagged request does not prove an attack succeeded._\n"
    )


class WebIncidentOrchestrator:
    """Runs the seven agents in order on one IP. Reuse one instance: it keeps the threat intel cache."""

    def __init__(self, db, protected_ips=frozenset()):
        self.db = db
        self.protected_ips = protected_ips
        analyzer = ThreatIntelAnalyzer(db)
        responder = AutomatedResponseEngine(db, ExplainableAI(), automation_level=AutomationLevel.SEMI_AUTOMATIC)
        self.agents = [LogMonitoringAgent(analyzer), ThreatIntelligenceAgent(analyzer), AttackPatternAgent(analyzer),
                       RiskAssessmentAgent(analyzer), LeadInvestigatorAgent(), ResponseAgent(responder), ReportAgent()]

    def investigate(self, ip: str, kind: str) -> WebIncident:
        inc = WebIncident(ip=ip, kind=kind, is_blocked=self.db.is_web_blocked(ip),
                          is_protected=ip in self.protected_ips)
        for agent in self.agents:
            agent.run(inc)
        return inc
