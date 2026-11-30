import sys
from datetime import datetime, timezone

import numpy as np
import pandas as pd

from src.agents import CyberShieldOrchestrator
from src.config import (
    ABUSEIPDB_API_KEY,
    CATEGORICAL_COLS,
    FEATURE_COLS,
    MODEL_BUNDLE_PATH,
    NUMERIC_COLS,
    TEST_CSV,
)
from src.database import SecurityDB
from src.ml_engine import CyberShieldML
from src.monitors import LivePacketMonitor, SystemLogMonitor
from src.report_generator import generate_markdown_report, generate_pdf_report
from src.threat_intel import ThreatIntelClient


def main():
    results = []
    db = SecurityDB()

    # Outcome 1: Real Network & OS Log Monitoring
    hb = db.get_heartbeat()
    net_ok = hb is not None and (hb["packets_captured"] > 0 or hb["flows_processed"] > 0)
    # Pass only if the daemon has actually captured traffic; polling the log here proves nothing on its own
    o1_pass = net_ok
    o1_detail = (
        f"Daemon sensor='{hb['sensor_mode']}', packets={hb['packets_captured']}, log_polls={hb['os_logs_checked']}"
        if hb else "Daemon heartbeat not found (start monitor_daemon.py as Admin)"
    )
    results.append(("1. Network & System Log Monitoring", o1_pass, o1_detail))

    # Outcome 2: ML Detection on Official Real UNSW-NB15 Data
    if not MODEL_BUNDLE_PATH.exists() or not TEST_CSV.exists():
        results.append(("2. ML Malicious Activity Detection", False, "Missing trained model or UNSW_NB15_testing-set.csv"))
        _print_scorecard(results)
        sys.exit(1)

    ml = CyberShieldML()
    metrics = ml.load()
    acc = metrics.get("binary_report", {}).get("accuracy", 0.0) * 100
    df = pd.read_csv(TEST_CSV, nrows=500, low_memory=False)
    df.columns = [c.strip().lower() for c in df.columns]
    for col in CATEGORICAL_COLS:
        df[col] = df[col].fillna("unknown").astype(str).str.strip().replace("-", "none")
    for col in NUMERIC_COLS:
        df[col] = pd.to_numeric(df[col], errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0.0)

    attack_rows = df[df["label"] == 1]
    sample_row = attack_rows.iloc[0] if len(attack_rows) else df.iloc[0]
    features = {col: sample_row[col] for col in FEATURE_COLS}
    ml_out = ml.predict_and_explain(features)
    o2_pass = ml_out["predicted_category"] != "Normal" or ml_out["attack_probability"] >= 0.5
    results.append((
        "2. ML Malicious Activity Detection",
        o2_pass,
        f"Model test acc={acc:.2f}% | Sample real attack classified as '{ml_out['predicted_category']}' ({ml_out['attack_probability']*100:.1f}%)",
    ))

    # Run a real UNSW-NB15 attack flow through the full 5-agent pipeline with documented AbuseIPDB test IP
    orch = CyberShieldOrchestrator(ml, db)
    test_event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_mode": "Real-World Audit (UNSW-NB15 + Live TI)",
        "src_ip": "118.25.6.39",
        "dst_ip": "LOCALHOST",
        "dst_port": 80,
        "features": features,
    }
    rec1 = orch.process_flow(test_event, auto_execute=False)
    rec2 = orch.process_flow(test_event, auto_execute=False)

    # Outcome 3: Predictive Identification (kill-chain model + walk-forward backtest)
    dist = rec2.get("next_stage_distribution", [])
    bt = orch.forecaster.backtest()
    o3_pass = rec2["escalation_probability"] > 0 and rec2["predicted_next_stage"] != "None" and len(dist) > 0
    dist_txt = ", ".join(f"{d['category']} {d['probability']*100:.0f}%" for d in dist)
    results.append((
        "3. Predictive Threat Identification",
        o3_pass,
        f"Escalation={rec2['escalation_probability']*100:.1f}% | Next: {dist_txt} | "
        f"Backtest top-1={bt.get('top1_accuracy', 0)}% top-3={bt.get('top3_accuracy', 0)}% (n={bt['evaluated']})",
    ))

    # Outcome 4: Multi-Agent Collaboration (6 agents incl. the tool-using Lead Investigator)
    agents = {t["agent"].split(" -> ")[0].split(" [")[0] for t in rec2["agent_trace"] if t["agent"][:1].isdigit()}
    inv = rec2.get("investigation") or {}
    tool_calls = sum(1 for t in rec2["agent_trace"] if " -> tool:" in t["agent"])
    o4_pass = len(agents) >= 6 and bool(inv)
    results.append((
        "4. Multi-Agent Collaboration",
        o4_pass,
        f"{len(agents)} agents | Investigator ({inv.get('brain', 'not invoked')}) made {tool_calls} tool calls, "
        f"verdict={inv.get('verdict', '-')}, severity {inv.get('severity_before', '-')}->{inv.get('severity_after', '-')}",
    ))

    # Outcome 5: Real Threat Intelligence Integration (AbuseIPDB v2 + MITRE)
    ti = ThreatIntelClient().enrich_incident("118.25.6.39", rec2["predicted_category"])
    o5_pass = bool(ti["mitre_technique"]) and (
        ("AbuseIPDB API v2" in ti["source"]) if ABUSEIPDB_API_KEY else ("Live GeoIP" in ti["source"])
    )
    results.append((
        "5. Threat Intelligence Integration",
        o5_pass,
        f"Source='{ti['source']}', AbuseScore={ti['abuse_confidence']}/100, MITRE={ti['mitre_technique']}",
    ))

    # Outcome 6: Risk Assessment & Severity Classification
    o6_pass = rec2["severity"] in ("Low", "Medium", "High", "Critical") and 0 <= rec2["risk_score"] <= 100
    results.append((
        "6. Risk Assessment & Severity",
        o6_pass,
        f"Risk={rec2['risk_score']}/100 -> Severity='{rec2['severity']}'",
    ))

    # Outcome 7: Automated / Recommended Incident Response
    o7_pass = bool(rec2["response_action"]) and bool(rec2["firewall_command"])
    results.append((
        "7. Incident Response Actions",
        o7_pass,
        f"Action='{rec2['response_action']}' | Cmd='{rec2['firewall_command'][:60]}'",
    ))

    # Outcome 8: Explainable AI (SHAP + Narrative)
    o8_pass = len(rec2["shap_top_features"]) >= 5 and len(rec2["narrative"]) > 40
    top_f = rec2["shap_top_features"][0] if rec2["shap_top_features"] else {}
    results.append((
        "8. Explainable AI (SHAP) Analysis",
        o8_pass,
        f"{len(rec2['shap_top_features'])} SHAP drivers | Top: {top_f.get('feature')} ({top_f.get('impact'):+.4f})",
    ))

    # Outcome 9: Centralized Security Dashboard Data Store
    recent = db.get_recent_incidents(limit=10)
    o9_pass = len(recent) >= 2
    results.append((
        "9. Centralized SOC Dashboard DB",
        o9_pass,
        f"{len(recent)} recent incidents ready for live Streamlit display",
    ))

    # Outcome 10: Incident Reports (PDF + Markdown + Mitigations)
    md_path, md_text = generate_markdown_report(rec2)
    pdf_path, pdf_bytes = generate_pdf_report(rec2)
    o10_pass = md_path.exists() and pdf_path.exists() and len(pdf_bytes) > 500 and "Recommended Mitigation" in md_text
    results.append((
        "10. Incident Reports & Mitigations",
        o10_pass,
        f"Generated {pdf_path.name} ({len(pdf_bytes):,} bytes) & {md_path.name}",
    ))

    _print_scorecard(results)


def _print_scorecard(results):
    print("\n" + "=" * 95)
    print("  CYBERSHIELD AI — REAL-WORLD 10-OUTCOME VERIFICATION SCORECARD")
    print("=" * 95)
    passed = 0
    for name, ok, detail in results:
        tag = "PASS" if ok else "FAIL"
        if ok:
            passed += 1
        print(f"  [{tag}] {name:<36} | {detail}")
    print("=" * 95)
    print(f"  TOTAL PASSED: {passed} / {len(results)}")
    print("=" * 95 + "\n")


if __name__ == "__main__":
    main()