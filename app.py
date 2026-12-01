from datetime import datetime, timezone

import pandas as pd
import plotly.express as px
import streamlit as st

from src.config import (
    SQLI_REPEAT_THRESHOLD,
    SQLI_REPEAT_WINDOW_SECONDS,
    WEB_BRUTE_FORCE_THRESHOLD,
    WEB_BRUTE_FORCE_WINDOW_SECONDS,
    XSS_REPEAT_THRESHOLD,
    XSS_REPEAT_WINDOW_SECONDS,
)
from src import sqli_lab, xss_lab
from src.database import SecurityDB
from src.sqli_detector import EVENT_TYPES
from src.xss_detector import EVENT_TYPES as XSS_EVENT_TYPES
from src.response_engine import IncidentResponseEngine

st.set_page_config(page_title="CyberShield AI - Website Security", layout="wide")


@st.cache_resource
def init_resources():
    db = SecurityDB()
    return db, IncidentResponseEngine(db)  # the responder only supplies the protected (never blocked) IPs


db, responder = init_resources()

LOCAL_TZ = datetime.now().astimezone().tzinfo
DEVICES = {"iPhone": "iPhone", "iPad": "iPad", "Android": "Android", "Windows": "Windows PC", "Macintosh": "Mac", "Linux": "Linux"}


def _device(ua):
    ua = ua or ""
    return next((name for key, name in DEVICES.items() if key in ua), ua[:40] or "unknown")


def _local(ts):
    return pd.to_datetime(ts, utc=True, format="ISO8601").tz_convert(LOCAL_TZ).strftime("%d %b %H:%M:%S")


@st.fragment(run_every=3)
def website_console():
    """Real login data from target_site.py only (no ML model): who tried, from which IP, and the owner's block decision."""
    st.title("Website Brute Force Monitor")
    st.caption(
        f"NimbusHost login page (`python target_site.py`, port 5000). An alert opens when one IP enters "
        f"{WEB_BRUTE_FORCE_THRESHOLD} wrong passwords within {WEB_BRUTE_FORCE_WINDOW_SECONDS // 60} min, and keeps "
        "counting every further try. The attacker can keep trying until you click Block; blocked IPs get HTTP 403."
    )
    open_alerts = db.get_web_alerts(["open"])
    blocked = db.get_web_alerts(["blocked"])
    blocked_set = {b["ip"] for b in blocked}
    blocks = _website_blocks()  # the site refuses IPs blocked on any page
    protected = responder.protected_ips

    per_ip = pd.DataFrame(db.get_login_stats_by_ip(), columns=[
        "ip", "attempts", "wrong_passwords", "successful_logins", "refused_403", "usernames_tried", "user_agent",
        "first_seen", "last_seen",
    ])
    m1, m2, m3, m4, m5 = st.columns(5)
    m1.metric("Login Attempts", int(per_ip["attempts"].sum()))
    m2.metric("Wrong Passwords", int(per_ip["wrong_passwords"].sum()))
    m3.metric("Visitor IPs", len(per_ip))
    m4.metric("Open Alerts", len(open_alerts))
    m5.metric("Blocked IPs", len(blocked))

    st.subheader(f"Alerts needing your action ({len(open_alerts)})")
    for a in open_alerts:
        with st.container(border=True):
            info, c_block, c_dismiss = st.columns([6, 1, 1])
            # st.text, not markdown: usernames and user agents are typed by the attacker
            info.text(
                f"IP {a['ip']}  |  {a['failures']} wrong passwords so far "
                f"({_blocked_elsewhere(a['ip'], blocks, 'brute force') or 'still allowed to try'})  |  "
                f"alert at {_local(a['raised_at'])}, last try {_local(a['updated_at'])}\n"
                f"Usernames tried: {a['usernames'] or '-'}\nDevice: {_device(a['user_agent'])}  ({(a['user_agent'] or '-')[:90]})"
            )
            is_protected = a["ip"] in protected
            if c_block.button("Block IP", key=f"web_block_{a['id']}", type="primary", disabled=is_protected,
                              help="This PC's own address can't be blocked" if is_protected else None):
                db.web_block_ip(a["ip"])
                st.rerun()
            if c_dismiss.button("Dismiss", key=f"web_dismiss_{a['id']}"):
                db.set_web_alert_status(a["ip"], "open", "dismissed")
                st.rerun()

    st.subheader(f"Blocked IPs ({len(blocked)})")
    if not blocked:
        st.caption("No IPs blocked on the website.")
    for b in blocked:
        info, c_unblock = st.columns([7, 1])
        info.text(f"{b['ip']}  |  blocked at {_local(b['updated_at'])}  |  usernames tried: {b['usernames'] or '-'}")
        if c_unblock.button("Unblock", key=f"web_unblock_{b['id']}"):
            db.set_web_alert_status(b["ip"], "blocked", "unblocked")
            st.rerun()

    if per_ip.empty:
        st.info("No login attempts yet. Open the website and try signing in.")
        return

    head, c_clear = st.columns([5, 1])
    head.subheader("Visitors by IP")
    with c_clear.popover("Clear visitor history", width="stretch"):
        st.write(f"Delete all {int(per_ip['attempts'].sum() + per_ip['refused_403'].sum())} login records from "
                 f"{len(per_ip)} IPs and their old alerts? Blocked IPs stay blocked. This can't be undone.")
        if st.button("Yes, clear history", key="web_clear_history", type="primary"):
            db.clear_web_history()
            st.rerun()
    open_ips = {a["ip"] for a in open_alerts}
    per_ip["usernames_tried"] = per_ip["usernames_tried"].fillna("").str.replace(",", ", ").str.slice(0, 120)
    per_ip["device"] = per_ip.pop("user_agent").map(_device)
    per_ip["status"] = per_ip["ip"].map(lambda ip: _block_status(ip, blocks, open_ips))
    per_ip["first_seen"] = per_ip["first_seen"].map(_local)
    per_ip["last_seen"] = per_ip["last_seen"].map(_local)
    st.dataframe(per_ip, width="stretch", hide_index=True)

    candidates = [ip for ip in per_ip["ip"] if ip not in set().union(*blocks.values()) and ip not in protected]
    if candidates:
        c_ip, c_btn = st.columns([4, 1])
        sel = c_ip.selectbox("Block any IP manually", candidates, key="web_manual_ip")
        if c_btn.button("Block selected IP", key="web_manual_block", width="stretch"):
            row = per_ip.loc[per_ip["ip"] == sel].iloc[0]
            db.web_block_ip(sel, int(row["wrong_passwords"]), row["usernames_tried"])
            st.rerun()

    st.subheader("Latest login attempts")
    latest = pd.DataFrame(db.get_recent_login_attempts(limit=100))
    latest["time"] = latest["ts"].map(_local)
    latest["result"] = latest["outcome"].map({"failed": "wrong password", "success": "signed in", "blocked": "refused (403)"})
    latest["device"] = latest["user_agent"].map(_device)
    st.dataframe(latest[["time", "ip", "username", "result", "device", "user_agent"]], width="stretch", hide_index=True)
    ai_analysis_section("brute_force", per_ip["ip"].tolist())


BLOCK_PAGES = {"brute force": "Website Brute Force page", "SQL injection": "SQL Injection Monitoring page",
               "XSS": "XSS Monitoring page"}
INJECTION_PAGES = {"sqli": {"label": "SQL injection", "events": EVENT_TYPES},
                   "xss": {"label": "XSS", "events": XSS_EVENT_TYPES}}


def _website_blocks():
    """IPs the website refuses (HTTP 403), by the page that blocked them; target_site honours all three."""
    blocks = {"brute force": {b["ip"] for b in db.get_web_alerts(["blocked"])}}
    for kind, spec in INJECTION_PAGES.items():
        blocks[spec["label"]] = {b["ip"] for b in db.get_injection_alerts(kind, ["blocked"])}
    return blocks


def _block_status(ip, blocks, open_ips):
    by = [name for name, ips in blocks.items() if ip in ips]
    return f"BLOCKED ({', '.join(by)})" if by else "ALERT" if ip in open_ips else "not blocked"


def _blocked_elsewhere(ip, blocks, own):
    """'blocked on the ... page' for blocks made on the other pages, else ''."""
    pages = [BLOCK_PAGES[name] for name, ips in blocks.items() if name != own and ip in ips]
    return f"blocked on the {' and the '.join(pages)}" if pages else ""


# Each page's AI "Block" is the same owner-controlled website block as its own Block IP button
AI_BLOCKS = {"brute_force": lambda ip: db.web_block_ip(ip),
             "sqli": lambda ip: db.sqli_block_ip(ip, reason="Blocked from the SQL Injection page's AI analysis"),
             "xss": lambda ip: db.xss_block_ip(ip, reason="Blocked from the XSS page's AI analysis")}
ACTION_EMOJI = {"block_ip": "🚫", "rate_limit": "⏱️", "escalate": "🚨", "alert_team": "📢", "monitor": "👁️",
                "dismiss": "✅"}


def _action_label(action):
    return f"{ACTION_EMOJI.get(action.value, '📋')} {action.value.replace('_', ' ').title()}"


# Baseline mitigations per attack kind, added to every incident report after the analysis' own recommendations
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


def incident_report_md(kind: str, ip: str, analysis: dict, ai_decision) -> str:
    """Markdown incident report for one analysed IP: risk, threat intelligence, the explainable AI's decision and the
    mitigation recommendations. Only analysis results, never request bodies or passwords."""
    risk, d = analysis.get("risk_assessment", {}), ai_decision.ai_decision
    corr = analysis.get("patterns", {}).get("cross_module_correlation", {})
    factors = "\n".join(f"| {f.name} | {f.value} | {f.weight:.0%} | {f.impact} | {f.explanation} |" for f in d.factors)
    recs = list(analysis.get("recommendations", [])) + REPORT_MITIGATIONS[kind]
    return (
        f"# CyberShield AI - {REPORT_TITLES[kind]} Incident Report\n\n"
        f"- **Source IP:** `{ip}`\n"
        f"- **Generated (UTC):** {datetime.now(timezone.utc):%Y-%m-%d %H:%M:%S}\n"
        f"- **Severity:** **{risk.get('risk_level', 'Unknown')}** (composite risk score {risk.get('composite_score', 0)}/100)\n"
        f"- **Website block status:** {'Blocked' if db.is_web_blocked(ip) else 'Not blocked (blocking stays the owner\'s decision)'}\n\n"
        f"## 1. Threat Intelligence\n"
        f"| Field | Value |\n| :--- | :--- |\n"
        f"| Country | {analysis.get('country', 'Unknown')} |\n"
        f"| ISP | {analysis.get('isp', 'Unknown')} |\n"
        f"| AbuseIPDB score | {risk.get('abuseipdb_score', 0)}/100 ({analysis.get('total_reports', 0)} reports) |\n"
        f"| Attack types seen | {', '.join(corr.get('attack_types', [])) or 'None'} |\n"
        f"| Multi-vector | {'Yes' if corr.get('is_multi_vector') else 'No'} |\n\n"
        f"## 2. Explainable AI Analysis\n"
        f"- **Recommended action:** {ai_decision.action_type.value.replace('_', ' ').title()} "
        f"(confidence {d.confidence:.0%})\n"
        f"- **Primary reason:** {d.primary_reason}\n"
        f"- **Expected impact:** {d.expected_impact}\n\n"
        f"| Factor | Value | Weight | Impact | Explanation |\n| :--- | :--- | :--- | :--- | :--- |\n{factors}\n\n"
        f"## 3. Response Steps\n" + "\n".join(f"{i}. {s}" for i, s in enumerate(d.execution_steps, 1)) + "\n\n"
        f"## 4. Mitigation Recommendations\n" + "\n".join(f"{i}. {r}" for i, r in enumerate(recs, 1)) + "\n\n"
        "_Detection is heuristic: a flagged request does not prove an attack succeeded._\n"
    )


def ai_analysis_section(kind: str, ips: list):
    """Threat intelligence (AbuseIPDB/GeoIP and the IP's activity across all three detectors) and the explainable AI's
    recommended response for one IP. It only recommends: blocking stays the owner's click."""
    from src.auto_response import ActionType, AutomatedResponseEngine, AutomationLevel
    from src.explainable_ai import ExplainableAI
    from src.threat_intel_analyzer import ThreatIntelAnalyzer

    if "threat_analyzer" not in st.session_state:
        st.session_state.threat_analyzer = ThreatIntelAnalyzer(db)
    if "ai_engine" not in st.session_state:
        st.session_state.ai_engine = ExplainableAI()
    if "auto_responder" not in st.session_state:  # SEMI_AUTOMATIC never executes an action itself
        st.session_state.auto_responder = AutomatedResponseEngine(
            db, st.session_state.ai_engine, automation_level=AutomationLevel.SEMI_AUTOMATIC)

    st.markdown("---")
    st.markdown("## 🛡️ Threat Intelligence & AI Analysis")
    with st.expander("🔬 Analyze Specific IP", expanded=False):
        analyze_ip = st.selectbox("Select IP to analyze", ips, key=f"{kind}_analyze_ip_select")
        if st.button("🚀 Run Threat Intelligence & AI Analysis", key=f"{kind}_run_ti_analysis", type="primary"):
            with st.spinner(f"Analyzing {analyze_ip} with AI..."):
                analysis = st.session_state.threat_analyzer.analyze_ip(analyze_ip, include_patterns=True)
                decision = st.session_state.auto_responder.process_incident(
                    ip=analyze_ip, threat_analysis=analysis,
                    alert_data={"type": kind, "is_blocked": db.is_web_blocked(analyze_ip),
                                "severity": analysis.get("risk_assessment", {}).get("risk_level", "UNKNOWN")})
            # kept so the 3 s page refresh shows the result without analysing (and logging an action) again
            st.session_state[f"{kind}_analysis_result"] = {"ip": analyze_ip, "analysis": analysis, "decision": decision}

        result = st.session_state.get(f"{kind}_analysis_result")
        if not result or "decision" not in result:
            return
        analyze_ip, analysis, ai_decision = result["ip"], result["analysis"], result["decision"]
        st.markdown(f"### 📊 Analysis Results for {analyze_ip}")

        st.markdown("#### 🎯 Risk Assessment")
        risk = analysis["risk_assessment"]
        r1, r2, r3, r4 = st.columns(4)
        r1.metric("Composite Score", f"{risk['composite_score']}/100")
        r2.metric("Risk Level", f"{risk['risk_color']} {risk['risk_level']}")
        r3.metric("AbuseIPDB", f"{risk['abuseipdb_score']}/100")
        r4.metric("Pattern Score", f"+{risk['pattern_score']}")

        st.markdown("#### 🌐 Threat Intelligence")
        t1, t2, t3 = st.columns(3)
        t1.metric("Country", analysis.get("country", "Unknown"))
        t2.metric("ISP", analysis.get("isp", "Unknown")[:30])
        t3.metric("Reports", analysis.get("total_reports", 0))

        patterns = analysis.get("patterns", {})
        if patterns:
            st.markdown("#### 🎯 Attack Patterns")
            col1, col2 = st.columns(2)
            with col1:
                st.markdown("**Attack Profile**")
                corr = patterns.get("cross_module_correlation", {})
                st.caption(f"**Sophistication:** {corr.get('sophistication_level', 'Unknown')}")
                st.caption(f"**Attack Types:** {', '.join(corr.get('attack_types', []))}")
                st.caption(f"**Multi-vector:** {'Yes ⚠️' if corr.get('is_multi_vector') else 'No'}")
            with col2:
                st.markdown("**Temporal Analysis**")
                temporal = patterns.get("temporal_analysis", {})
                if temporal.get("has_data"):
                    st.caption(f"**Total Events:** {temporal.get('total_events', 0)}")
                    st.caption(f"**Automated:** {'Yes 🤖' if temporal.get('is_automated') else 'No'}")
                    st.caption(f"**Burst Attacks:** {temporal.get('burst_attacks', 0)}")

        st.markdown("---")
        st.markdown("### 🤖 AI-Powered Incident Response (Explainable AI)")
        d = ai_decision.ai_decision
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Recommended Action", _action_label(ai_decision.action_type))
        c2.metric("AI Confidence", f"{d.confidence:.0%}")
        c3.metric("Confidence Level", d.confidence_level.value.replace("_", " ").title())
        c4.metric("Action Status", ai_decision.status.value.replace("_", " ").title())

        st.markdown("#### 💡 AI Decision Explanation")
        st.info(f"**Primary Reason:** {d.primary_reason}")
        with st.expander("🔍 Decision Factors (Explainable AI)", expanded=True):
            st.markdown("*Understanding the AI's decision-making process:*")
            for i, factor in enumerate(d.factors, 1):
                mark = "⚠️" if factor.impact == "negative" else "✅" if factor.impact == "positive" else "○"
                f1, f2 = st.columns([3, 1])
                f1.markdown(f"**{i}. {mark} {factor.name}**")
                f1.caption(factor.explanation)
                f2.caption(f"**Value:** {factor.value}")
                f2.caption(f"**Weight:** {factor.weight:.0%}")
                f2.caption(f"**Impact:** {factor.impact}")
                if i < len(d.factors):
                    st.markdown("---")

        st.markdown("#### 📊 Expected Impact")
        st.warning(d.expected_impact)
        if d.alternative_actions:
            with st.expander("🔄 Alternative Actions"):
                st.markdown("*Other actions you might consider:*")
                for alt_action, reason in d.alternative_actions:
                    st.markdown(f"**{_action_label(alt_action)}**")
                    st.caption(f"└─ {reason}")
        with st.expander("📋 Execution Steps", expanded=False):
            st.markdown("*Follow these steps to execute the recommended action:*")
            for step in d.execution_steps:
                st.markdown(f"- {step}")
        st.download_button("Download incident report", incident_report_md(kind, analyze_ip, analysis, ai_decision),
                           file_name=f"{kind}_incident_{analyze_ip.replace(':', '-')}.md", mime="text/markdown",
                           key=f"{kind}_report_{analyze_ip}", icon=":material/download:")

        st.markdown("#### ⚡ Take Action")
        if db.is_web_blocked(analyze_ip):
            st.info("🚫 This IP is already blocked on the website")
        elif ai_decision.action_type == ActionType.BLOCK_IP:
            is_protected = analyze_ip in responder.protected_ips
            if st.button(f"🚫 Block {analyze_ip} on the website", type="primary", key=f"{kind}_ai_block_{analyze_ip}",
                         disabled=is_protected, help="This PC's own address can't be blocked" if is_protected else None):
                AI_BLOCKS[kind](analyze_ip)
                st.rerun()
        else:
            st.caption("The AI does not recommend blocking this IP. You can still block it with the page's Block "
                       "buttons above.")


@st.fragment(run_every=3)
def sqli_monitor():
    """Live SQL injection events from target_site.py (source='live'), and the owner's block decision."""
    open_alerts = db.get_sqli_alerts(["open"])
    blocked = db.get_sqli_alerts(["blocked"])
    all_alerts = db.get_sqli_alerts(["open", "dismissed", "blocked", "unblocked"])
    sqli_blocked = {b["ip"] for b in blocked}
    blocks = _website_blocks()
    protected = responder.protected_ips

    per_ip = pd.DataFrame(db.get_sqli_stats_by_ip(), columns=[
        "ip", "suspicious_inputs", "db_errors", "repeated", "endpoints", "user_agent", "first_seen", "last_seen",
        "max_severity",
    ])
    m1, m2, m3, m4, m5 = st.columns(5)
    m1.metric("SQL Injection Alerts (total)", sum(1 for a in all_alerts if a["endpoints"]))  # not manual blocks
    m2.metric("Unique Source IPs", len(per_ip))
    m3.metric("Suspicious Inputs", int(per_ip["suspicious_inputs"].sum()))
    m4.metric("Open Alerts", len(open_alerts))
    m5.metric("Blocked IPs", len(blocked))

    st.subheader(f"Alerts needing your action ({len(open_alerts)})")
    for a in open_alerts:
        with st.container(border=True):
            info, c_block, c_dismiss = st.columns([6, 1, 1])
            # st.text, not markdown: reasons, endpoints and user agents come from attacker-controlled requests
            info.text(
                f"IP {a['ip']}  |  {a['events']} suspicious input(s)  |  severity {a['max_severity']}"
                f"{'  |  REPEATED ATTEMPTS' if a['repeated'] else ''}  |  "
                f"{_blocked_elsewhere(a['ip'], blocks, 'SQL injection') or 'still allowed to visit'}\n"
                f"First at {_local(a['raised_at'])}, last at {_local(a['updated_at'])}  |  endpoints: {a['endpoints'] or '-'}\n"
                f"Last reason: {a['last_reason']}\nDevice: {_device(a['user_agent'])}  ({(a['user_agent'] or '-')[:90]})"
            )
            is_protected = a["ip"] in protected
            if c_block.button("Block IP", key=f"sqli_block_{a['id']}", type="primary", disabled=is_protected,
                              help="This PC's own address can't be blocked" if is_protected else None):
                db.sqli_block_ip(a["ip"])
                st.rerun()
            if c_dismiss.button("Dismiss", key=f"sqli_dismiss_{a['id']}"):
                db.set_sqli_alert_status(a["ip"], "open", "dismissed")
                st.rerun()

    st.subheader(f"Blocked IPs ({len(blocked)})")
    if not blocked:
        st.caption("No IPs blocked from this page.")
    for b in blocked:
        info, c_unblock = st.columns([7, 1])
        also = _blocked_elsewhere(b["ip"], blocks, "SQL injection")
        info.text(f"{b['ip']}  |  blocked at {_local(b['updated_at'])}  |  severity {b['max_severity']}"
                  f"{'  |  also ' + also if also else ''}")
        if c_unblock.button("Unblock", key=f"sqli_unblock_{b['id']}"):
            db.set_sqli_alert_status(b["ip"], "blocked", "unblocked")
            st.rerun()

    if per_ip.empty:
        st.info("No SQL injection attempts yet. Open the website's login or plan search page to test.")
        return

    head, c_clear = st.columns([5, 1])
    head.subheader("Source IPs")
    with c_clear.popover("Clear SQLi history", width="stretch"):
        st.write(f"Delete all live SQL injection events from {len(per_ip)} IPs and their old alerts? "
                 "Blocked IPs stay blocked. Lab events are kept. This can't be undone.")
        if st.button("Yes, clear history", key="sqli_clear_history", type="primary"):
            db.clear_sqli_history("live")
            st.rerun()
    open_ips = {a["ip"] for a in open_alerts}
    per_ip["repeated"] = per_ip["repeated"].map({1: "yes", 0: "no"})
    per_ip["device"] = per_ip.pop("user_agent").map(_device)
    per_ip["block_status"] = per_ip["ip"].map(lambda ip: _block_status(ip, blocks, open_ips))
    per_ip["first_seen"] = per_ip["first_seen"].map(_local)
    per_ip["last_seen"] = per_ip["last_seen"].map(_local)
    st.dataframe(per_ip, width="stretch", hide_index=True)

    candidates = [ip for ip in per_ip["ip"] if ip not in sqli_blocked and ip not in protected]
    if candidates:
        c_ip, c_btn = st.columns([4, 1])
        sel = c_ip.selectbox("Block any IP manually", candidates, key="sqli_manual_ip")
        if c_btn.button("Block selected IP", key="sqli_manual_block", width="stretch"):
            row = per_ip.loc[per_ip["ip"] == sel].iloc[0]
            db.sqli_block_ip(sel, int(row["suspicious_inputs"]), "Blocked manually from the SQL Injection page",
                             severity=row["max_severity"])
            st.rerun()

    st.subheader("Recent suspicious events")
    events = pd.DataFrame(db.get_sqli_events("live", limit=200))
    events["time"] = events["ts"].map(_local)
    events["event"] = events["event_type"].map(EVENT_TYPES)
    events["block_status"] = events["ip"].map(lambda ip: _block_status(ip, blocks, open_ips))
    events["device"] = events["user_agent"].map(_device)
    st.dataframe(
        events[["time", "ip", "endpoint", "field", "event", "severity", "reason", "excerpt", "fingerprint",
                "block_status", "device"]],
        width="stretch", hide_index=True,
    )
    st.caption("Times are local; the database stores UTC. Excerpts are trimmed, printable-only copies of the input; "
               "passwords are never inspected or stored.")
    ai_analysis_section("sqli", per_ip["ip"].tolist())


@st.fragment(run_every=3)
def xss_monitor():
    """Live XSS events from target_site.py (source='live'), and the owner's block decision."""
    open_alerts = db.get_xss_alerts(["open"])
    blocked = db.get_xss_alerts(["blocked"])
    all_alerts = db.get_xss_alerts(["open", "dismissed", "blocked", "unblocked"])
    xss_blocked = {b["ip"] for b in blocked}
    blocks = _website_blocks()
    protected = responder.protected_ips

    per_ip = pd.DataFrame(db.get_xss_stats_by_ip(), columns=[
        "ip", "suspicious_inputs", "db_errors", "repeated", "endpoints", "user_agent", "first_seen", "last_seen",
        "max_severity",
    ])
    m1, m2, m3, m4, m5 = st.columns(5)
    m1.metric("XSS Alerts (total)", sum(1 for a in all_alerts if a["endpoints"]))  # not manual blocks
    m2.metric("Unique Source IPs", len(per_ip))
    m3.metric("Suspicious Inputs", int(per_ip["suspicious_inputs"].sum()))
    m4.metric("Open Alerts", len(open_alerts))
    m5.metric("Blocked IPs", len(blocked))

    st.subheader(f"Alerts needing your action ({len(open_alerts)})")
    for a in open_alerts:
        with st.container(border=True):
            info, c_block, c_dismiss = st.columns([6, 1, 1])
            info.text(
                f"IP {a['ip']}  |  {a['events']} suspicious input(s)  |  severity {a['max_severity']}"
                f"{'  |  REPEATED ATTEMPTS' if a['repeated'] else ''}  |  "
                f"{_blocked_elsewhere(a['ip'], blocks, 'XSS') or 'still allowed to visit'}\n"
                f"First at {_local(a['raised_at'])}, last at {_local(a['updated_at'])}  |  endpoints: {a['endpoints'] or '-'}\n"
                f"Last reason: {a['last_reason']}\nDevice: {_device(a['user_agent'])}  ({(a['user_agent'] or '-')[:90]})"
            )
            is_protected = a["ip"] in protected
            if c_block.button("Block IP", key=f"xss_block_{a['id']}", type="primary", disabled=is_protected,
                              help="This PC's own address can't be blocked" if is_protected else None):
                db.xss_block_ip(a["ip"])
                st.rerun()
            if c_dismiss.button("Dismiss", key=f"xss_dismiss_{a['id']}"):
                db.set_xss_alert_status(a["ip"], "open", "dismissed")
                st.rerun()

    st.subheader(f"Blocked IPs ({len(blocked)})")
    if not blocked:
        st.caption("No IPs blocked from this page.")
    for b in blocked:
        info, c_unblock = st.columns([7, 1])
        also = _blocked_elsewhere(b["ip"], blocks, "XSS")
        info.text(f"{b['ip']}  |  blocked at {_local(b['updated_at'])}  |  severity {b['max_severity']}"
                  f"{'  |  also ' + also if also else ''}")
        if c_unblock.button("Unblock", key=f"xss_unblock_{b['id']}"):
            db.set_xss_alert_status(b["ip"], "blocked", "unblocked")
            st.rerun()

    if per_ip.empty:
        st.info("No XSS attempts yet. Open the website's login or plan search page to test.")
        return

    head, c_clear = st.columns([5, 1])
    head.subheader("Source IPs")
    with c_clear.popover("Clear XSS history", width="stretch"):
        st.write(f"Delete all live XSS events from {len(per_ip)} IPs and their old alerts? "
                 "Blocked IPs stay blocked. Lab events are kept. This can't be undone.")
        if st.button("Yes, clear history", key="xss_clear_history", type="primary"):
            db.clear_xss_history("live")
            st.rerun()
    open_ips = {a["ip"] for a in open_alerts}
    per_ip["repeated"] = per_ip["repeated"].map({1: "yes", 0: "no"})
    per_ip["device"] = per_ip.pop("user_agent").map(_device)
    per_ip["block_status"] = per_ip["ip"].map(lambda ip: _block_status(ip, blocks, open_ips))
    per_ip["first_seen"] = per_ip["first_seen"].map(_local)
    per_ip["last_seen"] = per_ip["last_seen"].map(_local)
    st.dataframe(per_ip, width="stretch", hide_index=True)

    candidates = [ip for ip in per_ip["ip"] if ip not in xss_blocked and ip not in protected]
    if candidates:
        c_ip, c_btn = st.columns([4, 1])
        sel = c_ip.selectbox("Block any IP manually", candidates, key="xss_manual_ip")
        if c_btn.button("Block selected IP", key="xss_manual_block", width="stretch"):
            row = per_ip.loc[per_ip["ip"] == sel].iloc[0]
            db.xss_block_ip(sel, int(row["suspicious_inputs"]), "Blocked manually from the XSS page",
                            severity=row["max_severity"])
            st.rerun()

    st.subheader("Recent suspicious events")
    events = pd.DataFrame(db.get_xss_events("live", limit=200))
    events["time"] = events["ts"].map(_local)
    events["event"] = events["event_type"].map(XSS_EVENT_TYPES)
    events["block_status"] = events["ip"].map(lambda ip: _block_status(ip, blocks, open_ips))
    events["device"] = events["user_agent"].map(_device)
    st.dataframe(
        events[["time", "ip", "endpoint", "field", "event", "severity", "reason", "excerpt", "fingerprint",
                "block_status", "device"]],
        width="stretch", hide_index=True,
    )
    st.caption("Times are local; the database stores UTC. Excerpts are trimmed, printable-only copies of the input; "
               "passwords are never inspected or stored.")
    ai_analysis_section("xss", per_ip["ip"].tolist())


@st.fragment
def sqli_lab_panel():
    """Educational lab: harmless test inputs against deliberately vulnerable demo code in a throwaway sandbox."""
    st.warning(
        "Educational lab, isolated from the website. Each run uses a new in-memory SQLite database with dummy data "
        "(read-only, restricted functions, 1 s time limit). Lab events are labelled `lab`, come from `lab-sandbox`, "
        "and never raise alerts or block anyone."
    )
    c_sc, c_pre = st.columns(2)
    scenario = c_sc.selectbox("Scenario", list(sqli_lab.SCENARIOS), key="lab_scenario",
                              format_func=lambda s: sqli_lab.SCENARIOS[s]["title"])
    presets = sqli_lab.preset_inputs(scenario) + [("Custom input", "")]
    idx = c_pre.selectbox("Test input", range(len(presets)), format_func=lambda i: presets[i][0],
                          key=f"lab_preset_{scenario}")
    value = st.text_input("Input sent to both implementations", value=presets[idx][1],
                          max_chars=sqli_lab.MAX_INPUT_CHARS, key=f"lab_value_{scenario}_{idx}")
    if st.button("Run in sandbox", type="primary", key="lab_run"):
        st.session_state.lab_result = sqli_lab.run_lab(scenario, value, db)

    r = st.session_state.get("lab_result")
    if r is not None:
        show = {"confirmed_vulnerability": st.error, "db_error": st.warning, "suspicious_syntax": st.warning}
        show.get(r.event_type, st.success)(r.verdict)
        if r.detection:
            st.caption(f"Detector: {r.detection.severity} | {', '.join(r.detection.indicators)} | "
                       f"fingerprint {r.detection.fingerprint}")
        left, right = st.columns(2)
        for col, title, sql, res in (
            (left, "Vulnerable: input pasted into the SQL text", r.vulnerable_sql, r.vulnerable),
            (right, "Secure: parameterized query", f"{r.secure_sql}\n-- params: {r.secure_params!r}", r.secure),
        ):
            with col:
                st.markdown(f"**{title}**")
                st.code(sql, language="sql")
                if not r.executed:
                    st.caption("Not run.")
                elif res["error"]:
                    st.text(f"Error: {res['error']}")
                else:
                    st.caption(f"{len(res['rows'])} row(s)")
                    st.dataframe(pd.DataFrame(res["rows"], columns=res["columns"]).astype(str),
                                 width="stretch", hide_index=True)

    lab_events = pd.DataFrame(db.get_sqli_events("lab", limit=50))
    if not lab_events.empty:
        head, c_clear = st.columns([5, 1])
        head.subheader("Lab events (educational, not real visitors)")
        if c_clear.button("Clear lab events", key="lab_clear", width="stretch"):
            db.clear_sqli_history("lab")
            st.rerun()
        lab_events["time"] = lab_events["ts"].map(_local)
        lab_events["event"] = lab_events["event_type"].map(EVENT_TYPES)
        st.dataframe(lab_events[["time", "source", "endpoint", "event", "severity", "excerpt", "reason"]],
                     width="stretch", hide_index=True)


@st.fragment
def xss_lab_panel():
    """Educational lab: harmless test inputs against deliberately vulnerable demo code."""
    st.warning(
        "Educational lab, isolated from the website. Each run demonstrates XSS detection without executing scripts. "
        "Lab events are labelled `lab`, come from `lab-sandbox`, "
        "and never raise alerts or block anyone."
    )
    c_sc, c_pre = st.columns(2)
    scenario = c_sc.selectbox("Scenario", list(xss_lab.SCENARIOS), key="xss_lab_scenario",
                              format_func=lambda s: xss_lab.SCENARIOS[s]["title"])
    presets = xss_lab.preset_inputs(scenario) + [("Custom input", "")]
    idx = c_pre.selectbox("Test input", range(len(presets)), format_func=lambda i: presets[i][0],
                          key=f"xss_lab_preset_{scenario}")
    value = st.text_input("Input sent for XSS detection", value=presets[idx][1],
                          max_chars=xss_lab.MAX_INPUT_CHARS, key=f"xss_lab_value_{scenario}_{idx}")
    if st.button("Run in sandbox", type="primary", key="xss_lab_run"):
        st.session_state.xss_lab_result = xss_lab.run_lab(scenario, value, db)

    r = st.session_state.get("xss_lab_result")
    if r is not None:
        show = {"confirmed_xss": st.error, "suspicious_xss": st.warning}
        show.get(r.event_type, st.success)(r.verdict)
        if r.detection:
            st.caption(f"Detector: {r.detection.severity} | {', '.join(r.detection.indicators)} | "
                       f"fingerprint {r.detection.fingerprint}")

        left, right = st.columns(2)
        for col, title, code, is_vulnerable in (
            (left, "Vulnerable: input pasted into the HTML", r.vulnerable_html, True),
            (right, "Secure: contextual output encoding", r.secure_html, False),
        ):
            with col:
                st.markdown(f"**{title}**")
                st.code(code, language="html")  # shown as text, never rendered
                if not is_vulnerable:
                    st.caption("✅ The input stays text" if r.secure_safe else "⚠️ The secure version changed the markup")
                elif r.event_type == "confirmed_xss":
                    st.caption("⚠️ Adds script a browser would run (lab structure check; nothing is executed here)")
                elif r.added:
                    st.caption(f"Changes the markup ({', '.join(r.added)[:120]}) but adds no script")
                else:
                    st.caption("Markup unchanged: the input stays text")

    lab_events = pd.DataFrame(db.get_xss_events("lab", limit=50))
    if not lab_events.empty:
        head, c_clear = st.columns([5, 1])
        head.subheader("Lab events (educational, not real visitors)")
        if c_clear.button("Clear lab events", key="xss_lab_clear", width="stretch"):
            db.clear_xss_history("lab")
            st.rerun()
        lab_events["time"] = lab_events["ts"].map(_local)
        lab_events["event"] = lab_events["event_type"].map(XSS_EVENT_TYPES)
        st.dataframe(lab_events[["time", "source", "endpoint", "event", "severity", "excerpt", "reason"]],
                     width="stretch", hide_index=True)


def sqli_page():
    st.title("SQL Injection Monitoring")
    st.caption(
        "NimbusHost login username and plan search (`python target_site.py`). An alert opens on an IP's first "
        f"suspicious input; {SQLI_REPEAT_THRESHOLD} within {SQLI_REPEAT_WINDOW_SECONDS // 60} min are also logged as "
        "repeated attempts. The site keeps answering normally (parameterized queries, nothing is executed) until you "
        "click Block; blocked IPs get HTTP 403 on every page."
    )
    tab_live, tab_lab = st.tabs(["Live monitoring (real visitors)", "Educational lab (isolated)"])
    with tab_live:
        sqli_monitor()
    with tab_lab:
        sqli_lab_panel()


def xss_page():
    st.title("XSS Monitoring")
    st.caption(
        "Cross-Site Scripting (XSS) detection on NimbusHost login username and plan search (`python target_site.py`). "
        f"An alert opens on an IP's first suspicious script; {XSS_REPEAT_THRESHOLD} within "
        f"{XSS_REPEAT_WINDOW_SECONDS // 60} min are also logged as repeated attempts. The site sanitizes all output "
        "(nothing is executed) until you click Block; blocked IPs get HTTP 403 on every page."
    )
    tab_live, tab_lab = st.tabs(["Live monitoring (real visitors)", "Educational lab (isolated)"])
    with tab_live:
        xss_monitor()
    with tab_lab:
        xss_lab_panel()


SEVERITY_RANK = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}
SYSTEM_ICONS = {"Brute force": ("lock", "--tertiary"), "SQL injection": ("database", "--err"), "XSS": ("code", "--primary")}
# The Security Overview design (its colours are also the theme in .streamlit/config.toml). Icons use the Material
# Symbols font Streamlit already bundles.
DESIGN_CSS = """
:root{--surf-c:#1B2024;--surf-ch:#252B2F;--outline-v:#3E4850;--on-surf-v:#BEC8D2;--primary:#89CEFF;
--tertiary:#FFB86E;--err:#FFB4AB;--err-c:#93000A;--on-err-c:#FFDAD6;--ok:#15803D;--ok-c:#052E16;--on-ok-c:#86EFAC;
--head:"Red Hat Display",sans-serif}
.ms{font-family:"Material Symbols Rounded";font-weight:normal;font-style:normal;font-size:20px;line-height:1;
display:inline-block;vertical-align:middle;white-space:nowrap;font-feature-settings:"liga";user-select:none}
.ov-head{display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap}
.ov-head h1{font-family:var(--head);font-size:36px;line-height:44px;letter-spacing:-.5px;font-weight:700;margin:0;
padding:0}
.pill{display:inline-flex;align-items:center;gap:8px;padding:4px 16px;border-radius:9999px;background:var(--ok-c);
color:var(--on-ok-c);border:1px solid var(--ok);font-size:12px;font-weight:700;letter-spacing:.25px}
.pill .dot{width:8px;height:8px;border-radius:50%;background:var(--on-ok-c)}
.ov-desc{color:var(--on-surf-v);max-width:48rem;margin:8px 0 0;font-size:15px;line-height:22px}
.ov-desc code{font-size:13px;padding:2px 8px;border-radius:4px;background:var(--surf-ch);color:var(--primary)}
.kpi-grid{display:grid;grid-template-columns:repeat(5,1fr);gap:16px}
.kpi{background:var(--surf-c);border:1px solid var(--outline-v);border-radius:12px;padding:24px;display:flex;
flex-direction:column;justify-content:space-between;gap:8px}
.kpi-head{display:flex;align-items:center;justify-content:space-between;gap:8px;color:var(--on-surf-v);font-size:12px;
font-weight:700;letter-spacing:.25px}
.kpi-val,.num{font-family:var(--head);font-weight:700;font-variant-numeric:tabular-nums}
.kpi-val{font-size:36px;line-height:44px}
@media (max-width:1024px){.kpi-grid{grid-template-columns:repeat(2,1fr)}.kpi:last-child{grid-column:span 2}}
.sec-head{display:flex;align-items:center;justify-content:space-between;gap:16px;margin-top:16px}
.sec-head h2{font-family:var(--head);font-size:20px;line-height:26px;font-weight:600;margin:0;padding:0}
.sec-head span{color:var(--on-surf-v);font-size:13px}
[class*="st-key-syscard"]{background:var(--surf-c);border-radius:12px;padding:24px}
.sys-head{display:flex;align-items:center;justify-content:space-between;gap:8px}
.sys-title{display:flex;align-items:center;gap:8px;font-family:var(--head);font-size:16px;font-weight:600}
.sys-icon{width:36px;height:36px;border-radius:8px;background:var(--surf-ch);display:inline-flex;align-items:center;
justify-content:center;font-size:24px}
.badge{padding:4px 8px;border-radius:4px;background:var(--err-c);color:var(--on-err-c);font-size:12px;font-weight:700}
.badge.none{background:var(--surf-ch);color:var(--on-surf-v)}
.sys-stats{display:grid;grid-template-columns:repeat(3,1fr);gap:16px;margin-top:16px}
.sys-stats span{display:block}.lbl{color:var(--on-surf-v);font-size:13px;line-height:18px}
.num{font-size:28px;line-height:34px}
[class*="st-key-syscard"] [data-testid="stPageLink"]{border-top:1px solid var(--outline-v);padding-top:12px}
[class*="st-key-syscard"] [data-testid="stPageLink"] *{color:var(--primary)}
[class*="st-key-banner_"]{background:var(--err-c);border:1px solid var(--err);border-radius:12px;padding:6px 8px 6px 16px;
gap:8px}
[class*="st-key-banner_"] *{color:var(--on-err-c)}
[class*="st-key-banner_"] > [data-testid="stElementContainer"]:first-child{flex:1}
[class*="st-key-banner_"] [data-testid="stMarkdownContainer"]{margin-bottom:0}
[class*="st-key-banner_"] [data-testid="stMarkdownContainer"] p{margin:0}
[class*="st-key-banner_"] [data-testid="stMarkdownContainer"] [data-testid="stIconMaterial"]{color:var(--err)}
[class*="st-key-banner_"] [data-testid="stPageLink"] span{text-decoration:underline;font-weight:700}
[class*="st-key-banner_"] button{background:transparent;border:none}
[data-testid="stMetric"]{background:var(--surf-c);border:1px solid var(--outline-v);border-radius:12px;
padding:16px 24px}
"""
ALL_STATUSES = ["open", "dismissed", "blocked", "unblocked"]


def _bf_severity(wrong_passwords):
    """Brute-force alerts carry no severity of their own: High once an IP doubles the alert threshold."""
    n, t = wrong_passwords, WEB_BRUTE_FORCE_THRESHOLD
    return "High" if n >= 2 * t else "Medium" if n >= t else "Low"


def _all_alerts():
    """Every alert from the three website detectors, in one shape."""
    rows = [{"system": "Brute force", "ip": a["ip"], "status": a["status"], "severity": _bf_severity(a["failures"]),
             "activity": f"{a['failures']} wrong password(s)", "raised_at": a["raised_at"],
             "updated_at": a["updated_at"], "user_agent": a["user_agent"]} for a in db.get_web_alerts(ALL_STATUSES)]
    for kind, spec in INJECTION_PAGES.items():
        rows += [{"system": spec["label"], "ip": a["ip"], "status": a["status"], "severity": a["max_severity"],
                  "activity": f"{a['events']} suspicious input(s){', repeated' if a['repeated'] else ''}",
                  "raised_at": a["raised_at"], "updated_at": a["updated_at"], "user_agent": a["user_agent"]}
                 for a in db.get_injection_alerts(kind, ALL_STATUSES)]
    return rows


def _threats_by_ip():
    """Per IP and system: how many detections (wrong passwords or suspicious inputs), worst severity, last seen."""
    rows = [{"ip": s["ip"], "system": "Brute force", "detections": s["wrong_passwords"],
             "severity": _bf_severity(s["wrong_passwords"]), "last_seen": s["last_seen"], "user_agent": s["user_agent"]}
            for s in db.get_login_stats_by_ip() if s["wrong_passwords"]]
    for kind, spec in INJECTION_PAGES.items():
        rows += [{"ip": s["ip"], "system": spec["label"], "detections": s["suspicious_inputs"],
                  "severity": s["max_severity"], "last_seen": s["last_seen"], "user_agent": s["user_agent"]}
                 for s in db.get_injection_stats_by_ip(kind) if s["suspicious_inputs"]]
    return pd.DataFrame(rows, columns=["ip", "system", "detections", "severity", "last_seen", "user_agent"])


def _recent_detections(limit=500):
    """The latest wrong passwords and suspicious inputs (live visitors only), newest first."""
    rows = [{"ts": r["ts"], "system": "Brute force", "ip": r["ip"], "event": "Wrong password", "severity": "-",
             "endpoint": "/login", "user_agent": r["user_agent"]}
            for r in db.get_recent_login_attempts(limit=limit) if r["outcome"] == "failed"]
    for kind, spec in INJECTION_PAGES.items():
        rows += [{"ts": e["ts"], "system": spec["label"], "ip": e["ip"],
                  "event": spec["events"].get(e["event_type"], e["event_type"]), "severity": e["severity"],
                  "endpoint": e["endpoint"], "user_agent": e["user_agent"]}
                 for e in db.get_injection_events(kind, "live", limit=limit)]
    df = pd.DataFrame(rows, columns=["ts", "system", "ip", "event", "severity", "endpoint", "user_agent"])
    return df.sort_values("ts", ascending=False)


@st.fragment(run_every=3)
def security_overview():
    """All three website detectors in one read-only view; blocking stays on each system's own page."""
    st.html('<div class="ov-head"><h1>Security Overview</h1><span class="pill"><span class="dot"></span>Live visitors '
            'only</span></div><p class="ov-desc">Brute force, SQL injection and XSS on the NimbusHost website (<code>'
            'python target_site.py</code>), live visitors only (lab runs are left out). Block, unblock or dismiss on '
            "each system's page; nothing is blocked automatically, and this PC's own address is never blocked.</p>")
    alerts, threats, blocks = _all_alerts(), _threats_by_ip(), _website_blocks()
    open_alerts = [a for a in alerts if a["status"] == "open"]

    kpis = [("Open Alerts", len(open_alerts), "notifications_active", "--err"),
            ("Critical / High Open", sum(a["severity"] in ("Critical", "High") for a in open_alerts), "warning",
             "--tertiary"),
            ("Attacking IPs", threats["ip"].nunique(), "public", "--primary"),
            ("Blocked IPs", len(set().union(*blocks.values())), "block", "--on-surf-v"),
            ("Detections", int(threats["detections"].sum()), "radar", "--primary")]
    st.html('<div class="kpi-grid">' + "".join(
        f'<div class="kpi"><div class="kpi-head"><span>{label}</span><span class="ms" style="color:var({color})">'
        f'{icon}</span></div><div class="kpi-val">{int(value)}</div></div>' for label, value, icon, color in kpis)
        + "</div>")

    st.html('<div class="sec-head"><h2>Monitoring Systems</h2><span>Manual block &amp; dismiss per module</span></div>')
    for i, (col, (name, (block_key, page_ref))) in enumerate(zip(st.columns(3), SYSTEM_PAGES.items())):
        n_open = sum(a["system"] == name for a in open_alerts)
        stats = [("Open alerts", n_open), ("Blocked IPs", len(blocks[block_key])),
                 ("Detections", int(threats.loc[threats["system"] == name, "detections"].sum()))]
        icon, color = SYSTEM_ICONS[name]
        with col.container(border=True, key=f"syscard_{i}"):
            st.html(f'<div class="sys-head"><div class="sys-title"><span class="sys-icon ms" style="color:var({color})">'
                    f'{icon}</span>{name}</div><span class="badge{"" if n_open else " none"}">{n_open} Open</span>'
                    '</div><div class="sys-stats">' + "".join(
                        f'<div><span class="lbl">{label}</span><span class="num">{value}</span></div>'
                        for label, value in stats) + "</div>")
            st.page_link(page_ref, label=f"Open {BLOCK_PAGES[block_key]}", icon=":material/arrow_forward:")

    open_ips = {a["ip"] for a in open_alerts}
    st.subheader(f"Open alerts, all systems ({len(open_alerts)})")
    if open_alerts:
        df = pd.DataFrame(open_alerts)
        df["rank"] = df["severity"].map(SEVERITY_RANK)
        df = df.sort_values(["rank", "updated_at"], ascending=False)
        df["block_status"] = df["ip"].map(lambda ip: _block_status(ip, blocks, open_ips))
        df["raised"] = df["raised_at"].map(_local)
        df["last_activity"] = df["updated_at"].map(_local)
        df["device"] = df["user_agent"].map(_device)
        st.dataframe(df[["system", "ip", "severity", "activity", "raised", "last_activity", "block_status", "device"]],
                     width="stretch", hide_index=True)
    else:
        st.success("No open alerts on any system.")

    if threats.empty:
        st.info("No attacks seen yet. Wrong passwords, suspicious SQL and suspicious HTML/JavaScript on the website "
                "will show up here.")
        return

    st.subheader("Top attacking IPs")
    threats["rank"] = threats["severity"].map(SEVERITY_RANK)
    top = (threats.sort_values("rank").groupby("ip", as_index=False)
           .agg(systems=("system", lambda s: ", ".join(sorted(set(s)))), detections=("detections", "sum"),
                worst_severity=("severity", "last"), rank=("rank", "max"), last_seen=("last_seen", "max"),
                user_agent=("user_agent", "last"))
           .sort_values(["rank", "detections"], ascending=False).head(15))
    top["block_status"] = top["ip"].map(lambda ip: _block_status(ip, blocks, open_ips))
    top["last_seen"] = top["last_seen"].map(_local)
    top["device"] = top["user_agent"].map(_device)
    st.dataframe(top[["ip", "systems", "detections", "worst_severity", "last_seen", "block_status", "device"]],
                 width="stretch", hide_index=True)

    recent = _recent_detections()
    if recent.empty:
        return
    recent["time"] = pd.to_datetime(recent["ts"], utc=True, format="ISO8601").dt.tz_convert(LOCAL_TZ)
    st.subheader("Detections over time")
    fig = px.histogram(recent, x="time", color="system", nbins=40,
                       color_discrete_map={"Brute force": "#FFB86E", "SQL injection": "#FFB4AB", "XSS": "#89CEFF"})
    fig.update_layout(height=280, margin=dict(l=0, r=0, t=10, b=0), bargap=0.1, yaxis_title="detections",
                      xaxis_title=None, legend_title_text=None)
    st.plotly_chart(fig, width="stretch")

    st.subheader("Latest detections, all systems")
    recent["time"] = recent["ts"].map(_local)
    recent["device"] = recent["user_agent"].map(_device)
    st.dataframe(recent[["time", "system", "ip", "event", "severity", "endpoint", "device"]].head(200),
                 width="stretch", hide_index=True)
    st.caption("Times are local. The chart and the list show the latest 500 detections per system; the counts above "
               "cover everything stored. Passwords are never stored.")


def _hide_banner(name: str, alert_ids: frozenset):
    st.session_state[f"hidden_{name}"] = alert_ids


def _alert_banner(name: str, text: str, alert_ids: frozenset, page_ref):
    """Red banner while alerts are open, linking to the page that handles them. Its X hides it for this session until
    a new alert opens; the alerts themselves (block/dismiss, logs) are untouched."""
    if not alert_ids or alert_ids <= st.session_state.get(f"hidden_{name}", frozenset()):
        return
    with st.container(horizontal=True, vertical_alignment="center", key=f"banner_{name}"):
        st.markdown(f":material/error: {text}")
        st.page_link(page_ref, label="Open page")
        st.button("", icon=":material/close:", key=f"hide_{name}", help="Hide this notice. The alert stays open.",
                  on_click=_hide_banner, args=(name, alert_ids))


@st.fragment(run_every=3)
def web_alert_notifier():
    """Website notifications shown on every page (toast once per alert, banner while any is open)."""
    open_alerts = db.get_web_alerts(["open"])
    seen = st.session_state.setdefault("seen_web_alerts", set())
    for a in open_alerts:
        if a["id"] not in seen:
            seen.add(a["id"])
            st.toast(f"Website brute-force alert: {a['ip']} entered {a['failures']} wrong passwords", icon="🚨")
    _alert_banner("web", f"{len(open_alerts)} website brute-force alert(s): block or dismiss them on the Website "
                  "Brute Force page", frozenset(a["id"] for a in open_alerts), website_page)

    sqli_open = db.get_sqli_alerts(["open"])
    seen_sqli = st.session_state.setdefault("seen_sqli_alerts", set())
    for a in sqli_open:
        if (a["id"], a["repeated"]) not in seen_sqli:  # toast again when the alert becomes "repeated"
            seen_sqli.add((a["id"], a["repeated"]))
            what = "repeated SQL injection attempts" if a["repeated"] else "suspicious SQL input"
            st.toast(f"SQL injection alert: {what} from {a['ip']} ({a['max_severity']})", icon="💉")
    _alert_banner("sqli", f"{len(sqli_open)} SQL injection alert(s): block or dismiss them on the SQL Injection "
                  "Monitoring page", frozenset(a["id"] for a in sqli_open), sqli_page_ref)

    xss_open = db.get_xss_alerts(["open"])
    seen_xss = st.session_state.setdefault("seen_xss_alerts", set())
    for a in xss_open:
        if (a["id"], a["repeated"]) not in seen_xss:
            seen_xss.add((a["id"], a["repeated"]))
            what = "repeated XSS attempts" if a["repeated"] else "suspicious HTML/JavaScript input"
            st.toast(f"XSS alert: {what} from {a['ip']} ({a['max_severity']})", icon="📜")
    _alert_banner("xss", f"{len(xss_open)} XSS alert(s): block or dismiss them on the XSS Monitoring page",
                  frozenset(a["id"] for a in xss_open), xss_page_ref)


# Separate pages in a top bar, each with its own URL (/overview, /website-brute-force, /sql-injection and
# /xss-monitoring)
website_page = st.Page(website_console, title="Website Brute Force", icon=":material/lock:",
                       url_path="website-brute-force")
sqli_page_ref = st.Page(sqli_page, title="SQL Injection Monitoring", icon=":material/database:",
                        url_path="sql-injection")
xss_page_ref = st.Page(xss_page, title="XSS Monitoring", icon=":material/code:", url_path="xss-monitoring")
overview_page = st.Page(security_overview, title="Security Overview", icon=":material/dashboard:", url_path="overview",
                        default=True)
SYSTEM_PAGES = {"Brute force": ("brute force", website_page), "SQL injection": ("SQL injection", sqli_page_ref),
                "XSS": ("XSS", xss_page_ref)}
page = st.navigation(
    [overview_page, website_page, sqli_page_ref, xss_page_ref],
    position="top",
)
st.html(f"<style>{DESIGN_CSS}</style>")
web_alert_notifier()
page.run()
