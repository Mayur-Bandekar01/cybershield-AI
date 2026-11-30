import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List

from src.config import ATTACK_CRITICALITY
from src.database import SecurityDB
from src.forecasting import KillChainPredictor
from src.investigator import InvestigatorAgent
from src.ml_engine import CyberShieldML
from src.response_engine import IncidentResponseEngine
from src.threat_intel import ThreatIntelClient


@dataclass
class IncidentState:
    incident_id: str
    event: Dict[str, Any]
    ml_result: Dict[str, Any] = field(default_factory=dict)
    prediction: Dict[str, Any] = field(default_factory=dict)
    intel: Dict[str, Any] = field(default_factory=dict)
    risk: Dict[str, Any] = field(default_factory=dict)
    response: Dict[str, Any] = field(default_factory=dict)
    investigation: Dict[str, Any] = field(default_factory=dict)
    narrative: str = ""
    investigation_passes: int = 1
    agent_trace: List[Dict[str, str]] = field(default_factory=list)

    def add_trace(self, agent_name: str, summary: str):
        self.agent_trace.append({"agent": agent_name, "finding": summary})


class NetworkMonitorAgent:
    name = "1. Network & Log Monitor Agent"

    def run(self, state: IncidentState) -> IncidentState:
        ev = state.event
        f = ev["features"]
        sni_txt = f", TLS/DNS='{ev['tls_sni']}'" if ev.get("tls_sni") else ""
        state.add_trace(
            self.name,
            f"[{ev['source_mode']}] {str(f.get('proto', 'tcp')).upper()}/{f.get('service', 'none')} "
            f"{ev['src_ip']} -> {ev['dst_ip']}:{ev['dst_port']} "
            f"(bytes={f.get('sbytes', 0)}/{f.get('dbytes', 0)}, rate={f.get('rate', 0)} pkt/s{sni_txt}).",
        )
        return state


class ThreatDetectionAgent:
    name = "2. ML Detection & Predictive Agent"

    def __init__(self, ml_engine: CyberShieldML, forecaster: KillChainPredictor):
        self.ml_engine = ml_engine
        self.forecaster = forecaster

    def run(self, state: IncidentState) -> IncidentState:
        ml_res = self.ml_engine.predict_and_explain(
            state.event["features"], force_category=state.event.get("force_category", "")
        )
        pred = self.forecaster.forecast(state.event["src_ip"], ml_res)
        state.ml_result = ml_res
        state.prediction = pred

        top = ml_res["shap_top_features"][0] if ml_res["shap_top_features"] else {}
        driver_txt = (
            f"Top SHAP driver: {top.get('feature')}={top.get('value')} ({top.get('impact'):+.3f})"
            if top else "No SHAP features"
        )
        state.add_trace(
            self.name,
            f"Classified as {ml_res['predicted_category']} "
            f"(ML={ml_res['attack_probability']*100:.1f}%, Zero-Day Anomaly={ml_res['anomaly_score']*100:.1f}%). "
            f"Escalation Risk={pred['escalation_probability']*100:.1f}% -> Next: {pred['predicted_next_stage']}. "
            f"{driver_txt}.",
        )
        return state


class ThreatIntelAgent:
    name = "3. Threat Intelligence Agent"

    def __init__(self, intel_client: ThreatIntelClient):
        self.intel_client = intel_client

    def run(self, state: IncidentState, deep_pass: bool = False) -> IncidentState:
        intel = self.intel_client.enrich_incident(
            state.event["src_ip"], state.ml_result["predicted_category"], resolve_dns=deep_pass
        )
        state.intel = intel
        ptr = f", PTR='{intel['ptr_domain']}'" if intel.get("ptr_domain") else ""
        prefix = "[Pass 2 Deep Enrichment] " if deep_pass else ""
        state.add_trace(
            self.name,
            f"{prefix}IP {intel['ip']} ({intel['country']} | {intel['isp']}{ptr}) via {intel['source']}: "
            f"AbuseIPDB={intel['abuse_confidence']}/100 ({intel['total_reports']} reports). "
            f"MITRE ATT&CK: {intel['mitre_tactic']} / {intel['mitre_technique']}.",
        )
        return state


class RiskAssessmentAgent:
    name = "4. Risk Assessment Agent"

    def __init__(self, response_engine: IncidentResponseEngine):
        self.response_engine = response_engine

    def needs_deep_investigation(self, state: IncidentState) -> bool:
        """Triggers a 2nd agentic pass when ML and Threat Intel disagree."""
        ml_high = state.ml_result["attack_probability"] >= 0.55 or state.ml_result["is_zero_day"]
        ti_low = state.intel["abuse_confidence"] < 15
        ti_high = state.intel["abuse_confidence"] >= 45
        ml_low = state.ml_result["attack_probability"] < 0.45
        return (ml_high and ti_low) or (ti_high and ml_low)

    def run(self, state: IncidentState, recent_ip_alerts: int = 0) -> IncidentState:
        ml, pred, intel = state.ml_result, state.prediction, state.intel
        cat = ml["predicted_category"]
        src_ip = state.event["src_ip"]

        cat_weight = ATTACK_CRITICALITY.get(cat, 65)
        ml_score = max(
            ml["attack_probability"], ml["anomaly_score"] if ml["is_zero_day"] else 0.0
        ) * 100.0
        ti_score = float(intel["abuse_confidence"])
        pred_score = pred["escalation_probability"] * 100.0
        history_boost = min(15.0, recent_ip_alerts * 3.5)

        # Domain-shift false-positive guard: dampen ML-only alerts on allowlisted CDN HTTPS with 0 abuse & no history
        is_benign_cdn_https = (
            self.response_engine.is_trusted_cdn_ip(src_ip)
            and ti_score == 0
            and recent_ip_alerts == 0
            and str(state.event["features"].get("service", "")) in ("https", "http", "dns")
            and not state.event.get("force_category")
        )

        if cat == "Normal" and not ml["is_zero_day"] and ml["attack_probability"] < 0.45 and ti_score < 40:
            risk_score = min(28.0, 0.50 * ml_score + 0.30 * ti_score + 0.20 * pred_score)
        else:
            risk_score = (
                0.38 * ml_score
                + 0.24 * cat_weight
                + 0.20 * ti_score
                + 0.13 * pred_score
                + 0.05 * (history_boost * 5.0)
            )
            if is_benign_cdn_https:
                risk_score = min(risk_score * 0.55, 42.0)

        risk_score = round(min(100.0, max(0.0, risk_score)), 1)
        if risk_score >= 80:
            severity = "Critical"
        elif risk_score >= 60:
            severity = "High"
        elif risk_score >= 35:
            severity = "Medium"
        else:
            severity = "Low"

        state.risk = {"risk_score": risk_score, "severity": severity, "cdn_dampened": is_benign_cdn_https}
        notes = []
        if recent_ip_alerts > 0:
            notes.append(f"cross-alert history={recent_ip_alerts} prior threats in 10m")
        if is_benign_cdn_https:
            notes.append("CDN domain-shift false-positive dampening applied")
        note_str = f" ({'; '.join(notes)})" if notes else ""

        state.add_trace(
            self.name,
            f"Composite Risk Score = {risk_score}/100 -> Severity classified as {severity.upper()}{note_str}.",
        )
        return state


class IncidentResponseAgent:
    name = "6. Autonomous Response & XAI Agent"

    def __init__(self, response_engine: IncidentResponseEngine):
        self.response_engine = response_engine

    def run(self, state: IncidentState, auto_execute: bool = True) -> IncidentState:
        resp = self.response_engine.decide_and_execute(
            src_ip=state.event["src_ip"],
            severity=state.risk["severity"],
            category=state.ml_result["predicted_category"],
            auto_execute=auto_execute,
        )
        state.response = resp

        shap_text = "; ".join(
            f"{s['feature']}={s['value']} ({s['direction']}, SHAP {s['impact']:+.3f})"
            for s in state.ml_result["shap_top_features"][:3]
        )
        sni_part = f" [TLS/DNS: {state.event['tls_sni']}]" if state.event.get("tls_sni") else ""
        inv = state.investigation
        inv_part = (
            f" Lead Investigator ({inv['brain']}): {inv['verdict'].replace('_', ' ')} - {inv['summary']}"
            if inv else ""
        )
        state.narrative = (
            f"Detected {state.ml_result['predicted_category']} ({state.risk['severity']} severity, "
            f"Risk {state.risk['risk_score']}/100 after {state.investigation_passes} agent pass(es)) "
            f"from {state.event['src_ip']} ({state.intel['country']} / {state.intel['isp']}){sni_part} "
            f"targeting {state.event['dst_ip']}:{state.event['dst_port']}. "
            f"Explainable AI (SHAP) primary drivers: {shap_text}. "
            f"Threat Intelligence reports AbuseIPDB confidence {state.intel['abuse_confidence']}/100, "
            f"mapped to {state.intel['mitre_technique']}. "
            f"Predictive forecast: {state.prediction['prediction_reason']} "
            f"Response: {resp['response_action']} ({resp['enforcement_output']})."
            f"{inv_part}"
        )
        state.add_trace(
            self.name,
            f"Playbook: {resp['response_action']} | Result: {resp['enforcement_output']}",
        )
        return state


class CyberShieldOrchestrator:
    """Stateful multi-agent coordinator with dynamic 2-pass conflict re-investigation."""

    def __init__(self, ml_engine: CyberShieldML, db: SecurityDB):
        self.db = db
        self.response_engine = IncidentResponseEngine(db)
        self.monitor_agent = NetworkMonitorAgent()
        self.forecaster = KillChainPredictor(db=db)
        self.detection_agent = ThreatDetectionAgent(ml_engine, self.forecaster)
        self.intel_agent = ThreatIntelAgent(ThreatIntelClient(db=db))
        self.risk_agent = RiskAssessmentAgent(self.response_engine)
        self.investigator = InvestigatorAgent(db, self.intel_agent, self.risk_agent, self.response_engine)
        self.response_agent = IncidentResponseAgent(self.response_engine)

    def process_flow(self, event: Dict[str, Any], auto_execute: bool = True) -> Dict[str, Any]:
        state = IncidentState(incident_id=f"INC-{uuid.uuid4().hex[:8].upper()}", event=event)

        # Pass 1: Standard multi-agent pipeline
        state = self.monitor_agent.run(state)
        state = self.detection_agent.run(state)
        state = self.intel_agent.run(state, deep_pass=False)

        # Dynamic Agentic Re-Investigation Loop when ML and Threat Intel disagree
        recent_alerts = 0
        if self.risk_agent.needs_deep_investigation(state):
            state.investigation_passes = 2
            recent_alerts = self.db.count_recent_ip_alerts(event["src_ip"], minutes=10)
            state.add_trace(
                "Agentic Coordinator (Pass 2 Triggered)",
                f"Detected signal conflict between ML ({state.ml_result['attack_probability']*100:.1f}%) "
                f"and Threat Intel ({state.intel['abuse_confidence']}/100). "
                f"Running reverse-DNS PTR resolution and 10-minute cross-alert correlation ({recent_alerts} prior threats).",
            )
            state = self.intel_agent.run(state, deep_pass=True)

        state = self.risk_agent.run(state, recent_ip_alerts=recent_alerts)
        # Lead Investigator directs the other agents for suspicious incidents and may adjust severity by one level
        state = self.investigator.run(state)
        state = self.response_agent.run(state, auto_execute=auto_execute)

        record = {
            "incident_id": state.incident_id,
            "timestamp": event["timestamp"],
            "source_mode": event["source_mode"],
            "src_ip": event["src_ip"],
            "dst_ip": event["dst_ip"],
            "dst_port": event["dst_port"],
            "proto": event["features"].get("proto", "tcp"),
            "tls_sni": event.get("tls_sni", ""),
            "predicted_category": state.ml_result["predicted_category"],
            "ml_probability": state.ml_result["attack_probability"],
            "anomaly_score": state.ml_result["anomaly_score"],
            "is_zero_day": state.ml_result["is_zero_day"],
            "escalation_probability": state.prediction["escalation_probability"],
            "predicted_next_stage": state.prediction["predicted_next_stage"],
            "abuse_confidence": state.intel["abuse_confidence"],
            "isp": state.intel.get("isp", ""),
            "country": state.intel.get("country", ""),
            "mitre_tactic": state.intel["mitre_tactic"],
            "mitre_technique": state.intel["mitre_technique"],
            "risk_score": state.risk["risk_score"],
            "severity": state.risk["severity"],
            "investigation_passes": state.investigation_passes,
            "response_action": state.response["response_action"],
            "firewall_command": state.response["firewall_command"],
            "enforcement_output": state.response["enforcement_output"],
            "shap_top_features": state.ml_result["shap_top_features"],
            "agent_trace": state.agent_trace,
            "narrative": state.narrative,
            "raw_flow": event["features"],
            "investigation": state.investigation,
            "next_stage_distribution": state.prediction.get("next_stage_distribution", []),
        }
        self.db.log_incident(record)
        return record