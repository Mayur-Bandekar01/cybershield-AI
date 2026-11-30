from pathlib import Path
from typing import Any, Dict, Tuple

from fpdf import FPDF

from src.config import MITRE_MAP, REPORT_DIR


def _ascii_safe(text: str) -> str:
    return str(text).encode("latin-1", "replace").decode("latin-1")


def _write_block(pdf: FPDF, text: str, h: float = 6.0):
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(pdf.epw, h, _ascii_safe(text), new_x="LMARGIN", new_y="NEXT")


def generate_markdown_report(incident: Dict[str, Any]) -> Tuple[Path, str]:
    cat = incident["predicted_category"]
    mitigations = MITRE_MAP.get(cat, MITRE_MAP["Zero-Day Anomaly"])["mitigations"]
    fence = "`" * 3

    shap_lines = "\n".join(
        f"| `{s['feature']}` | `{s['value']}` | `{s['impact']:+.4f}` | {s['direction']} |"
        for s in incident.get("shap_top_features", [])
    )
    trace_lines = "\n".join(
        f"- **{t['agent']}:** {t['finding']}"
        for t in incident.get("agent_trace", [])
    )
    mitigation_lines = "\n".join(f"{i + 1}. {m}" for i, m in enumerate(mitigations))

    md = (
        f"# CyberShield AI - Security Incident Report\n\n"
        f"- **Incident ID:** `{incident['incident_id']}`\n"
        f"- **Timestamp (UTC):** `{incident['timestamp']}`\n"
        f"- **Telemetry Source:** {incident['source_mode']}\n"
        f"- **Severity:** **{incident['severity'].upper()}** (Risk Score: **{incident['risk_score']}/100**)\n"
        f"- **Classification:** `{cat}` (ML: {incident['ml_probability']*100:.1f}%, Zero-Day Anomaly: {incident['anomaly_score']*100:.1f}%)\n\n"
        f"## 1. Explainable AI Threat Analysis\n"
        f"{incident['narrative']}\n\n"
        f"## 2. Network & Threat Intelligence Summary\n"
        f"| Field | Value |\n"
        f"| :--- | :--- |\n"
        f"| Source IP | `{incident['src_ip']}` ({incident.get('country', '')} / {incident.get('isp', '')}) |\n"
        f"| Destination | `{incident['dst_ip']}:{incident['dst_port']}` ({str(incident['proto']).upper()}) |\n"
        f"| AbuseIPDB Confidence | `{incident['abuse_confidence']}/100` |\n"
        f"| MITRE ATT&CK | {incident['mitre_tactic']} - {incident['mitre_technique']} |\n"
        f"| Predictive Escalation | {incident['escalation_probability']*100:.1f}% -> {incident['predicted_next_stage']} |\n\n"
        f"## 3. SHAP Feature Contributions\n"
        f"| Feature | Observed Value | SHAP Impact | Interpretation |\n"
        f"| :--- | :--- | :--- | :--- |\n"
        f"{shap_lines}\n\n"
        f"## 4. Multi-Agent Investigation Trace\n"
        f"{trace_lines}\n\n"
        f"## 5. Incident Response & Containment\n"
        f"- **Action:** {incident['response_action']}\n"
        f"- **Execution Result:** {incident.get('enforcement_output', '')}\n"
        f"- **Firewall Command:**\n"
        f"{fence}bash\n"
        f"{incident['firewall_command']}\n"
        f"{fence}\n\n"
        f"## 6. Recommended Mitigation Playbook\n"
        f"{mitigation_lines}\n"
    )

    out_path = REPORT_DIR / f"{incident['incident_id']}.md"
    out_path.write_text(md, encoding="utf-8")
    return out_path, md


def generate_pdf_report(incident: Dict[str, Any]) -> Tuple[Path, bytes]:
    cat = incident["predicted_category"]
    mitigations = MITRE_MAP.get(cat, MITRE_MAP["Zero-Day Anomaly"])["mitigations"]

    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    pdf.set_font("Helvetica", "B", 16)
    _write_block(pdf, f"CyberShield AI Incident Report - {incident['incident_id']}", h=10)

    pdf.set_font("Helvetica", "", 10)
    meta = (
        f"Timestamp: {incident['timestamp']} | Source: {incident['source_mode']}\n"
        f"Severity: {incident['severity'].upper()} ({incident['risk_score']}/100) | Category: {cat}\n"
        f"Flow: {incident['src_ip']} ({incident.get('country', '')}) -> {incident['dst_ip']}:{incident['dst_port']} ({str(incident['proto']).upper()})\n"
        f"Threat Intel: AbuseIPDB={incident['abuse_confidence']}/100 | MITRE: {incident['mitre_technique']}\n"
        f"Predictive Escalation: {incident['escalation_probability']*100:.1f}% -> {incident['predicted_next_stage']}"
    )
    _write_block(pdf, meta)
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 12)
    _write_block(pdf, "1. Explainable AI Threat Analysis", h=8)
    pdf.set_font("Helvetica", "", 10)
    _write_block(pdf, incident["narrative"])
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 12)
    _write_block(pdf, "2. Top SHAP Feature Drivers", h=8)
    pdf.set_font("Helvetica", "", 10)
    for s in incident.get("shap_top_features", []):
        _write_block(pdf, f"- {s['feature']} = {s['value']} | SHAP: {s['impact']:+.4f} ({s['direction']})")
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 12)
    _write_block(pdf, "3. Multi-Agent Investigation Trace", h=8)
    pdf.set_font("Helvetica", "", 10)
    for t in incident.get("agent_trace", []):
        _write_block(pdf, f"[{t['agent']}] {t['finding']}")
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 12)
    _write_block(pdf, "4. Containment & Mitigation Recommendations", h=8)
    pdf.set_font("Helvetica", "", 10)
    _write_block(pdf, f"Action: {incident['response_action']}")
    _write_block(pdf, f"Command: {incident['firewall_command']}")
    _write_block(pdf, f"Result: {incident.get('enforcement_output', '')}")
    for idx, m in enumerate(mitigations, 1):
        _write_block(pdf, f"{idx}. {m}")

    out_path = REPORT_DIR / f"{incident['incident_id']}.pdf"
    pdf_bytes = bytes(pdf.output())
    out_path.write_bytes(pdf_bytes)
    return out_path, pdf_bytes