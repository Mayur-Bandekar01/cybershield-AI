import random
from datetime import datetime, timezone

import numpy as np
import pandas as pd
import plotly.express as px
import streamlit as st

from src.agents import CyberShieldOrchestrator
from src.config import (
    BLOCK_TTL_MINUTES,
    CATEGORICAL_COLS,
    ENFORCE_REAL_FIREWALL,
    FEATURE_COLS,
    FLOW_WINDOW_SECONDS,
    GOOGLE_API_KEY,
    LLM_MODEL,
    MITRE_MAP,
    NUMERIC_COLS,
    SQLI_REPEAT_THRESHOLD,
    SQLI_REPEAT_WINDOW_SECONDS,
    TEST_CSV,
    WEB_BRUTE_FORCE_THRESHOLD,
    WEB_BRUTE_FORCE_WINDOW_SECONDS,
)
from src import sqli_lab
from src.database import SecurityDB
from src.sqli_detector import EVENT_TYPES
from src.ml_engine import CyberShieldML
from src.report_generator import generate_markdown_report, generate_pdf_report
from src.response_engine import IncidentResponseEngine

st.set_page_config(page_title="CyberShield AI - Autonomous SOC", layout="wide")


@st.cache_resource
def init_resources():
    db = SecurityDB()
    responder = IncidentResponseEngine(db)
    ml = CyberShieldML()
    ml.load()
    orchestrator = CyberShieldOrchestrator(ml, db)

    unsw_test = None
    if TEST_CSV.exists():
        df = pd.read_csv(TEST_CSV, low_memory=False)
        df.columns = [c.strip().lower() for c in df.columns]
        for col in CATEGORICAL_COLS:
            df[col] = df[col].fillna("unknown").astype(str).str.strip().replace("-", "none")
        for col in NUMERIC_COLS:
            df[col] = pd.to_numeric(df[col], errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0.0)
        unsw_test = df
    return db, responder, orchestrator, unsw_test


db, responder, orchestrator, unsw_test = init_resources()

if "unsw_cursor" not in st.session_state:
    st.session_state.unsw_cursor = 0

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
    sqli_blocked = {b["ip"] for b in db.get_sqli_alerts(["blocked"])}  # the site refuses these too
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
                f"({'blocked on the SQL Injection page' if a['ip'] in sqli_blocked else 'still allowed to try'})  |  "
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
    per_ip["status"] = per_ip["ip"].map(lambda ip: "BLOCKED" if ip in blocked_set else "BLOCKED (SQL injection)"
                                        if ip in sqli_blocked else "ALERT" if ip in open_ips else "ok")
    per_ip["first_seen"] = per_ip["first_seen"].map(_local)
    per_ip["last_seen"] = per_ip["last_seen"].map(_local)
    st.dataframe(per_ip, width="stretch", hide_index=True)

    candidates = [ip for ip in per_ip["ip"] if ip not in blocked_set | sqli_blocked and ip not in protected]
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


def _sqli_status(ip, sqli_blocked, web_blocked, open_ips):
    if ip in sqli_blocked:
        return "BLOCKED (SQL injection)"
    if ip in web_blocked:
        return "BLOCKED (brute force)"
    return "ALERT" if ip in open_ips else "not blocked"


@st.fragment(run_every=3)
def sqli_monitor():
    """Live SQL injection events from target_site.py (source='live'), and the owner's block decision."""
    open_alerts = db.get_sqli_alerts(["open"])
    blocked = db.get_sqli_alerts(["blocked"])
    all_alerts = db.get_sqli_alerts(["open", "dismissed", "blocked", "unblocked"])
    sqli_blocked = {b["ip"] for b in blocked}
    web_blocked = {b["ip"] for b in db.get_web_alerts(["blocked"])}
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
                f"{'blocked on the Website Brute Force page' if a['ip'] in web_blocked else 'still allowed to visit'}\n"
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
        also = "  |  also blocked on the Website Brute Force page" if b["ip"] in web_blocked else ""
        info.text(f"{b['ip']}  |  blocked at {_local(b['updated_at'])}  |  severity {b['max_severity']}{also}")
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
    per_ip["block_status"] = per_ip["ip"].map(lambda ip: _sqli_status(ip, sqli_blocked, web_blocked, open_ips))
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
    events["block_status"] = events["ip"].map(lambda ip: _sqli_status(ip, sqli_blocked, web_blocked, open_ips))
    events["device"] = events["user_agent"].map(_device)
    st.dataframe(
        events[["time", "ip", "endpoint", "field", "event", "severity", "reason", "excerpt", "fingerprint",
                "block_status", "device"]],
        width="stretch", hide_index=True,
    )
    st.caption("Times are local; the database stores UTC. Excerpts are trimmed, printable-only copies of the input; "
               "passwords are never inspected or stored.")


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


def _hide_banner(name: str, alert_ids: frozenset):
    st.session_state[f"hidden_{name}"] = alert_ids


def _alert_banner(name: str, text: str, alert_ids: frozenset, closable: bool):
    """Red banner while alerts are open. With closable, an X hides it for this session until a new alert opens;
    the alerts themselves (block/dismiss, logs) are untouched."""
    if not alert_ids:
        return
    if not closable:
        st.error(text)
    elif not alert_ids <= st.session_state.get(f"hidden_{name}", frozenset()):
        with st.container(horizontal=True, wrap=False, vertical_alignment="center"):
            st.error(text)
            st.button("✕", key=f"hide_{name}", help="Hide this notice. The alert stays open.",
                      on_click=_hide_banner, args=(name, alert_ids))


@st.fragment(run_every=3)
def web_alert_notifier(closable: bool = False):
    """Website notifications shown on every page (toast once per alert, banner while any is open).
    closable: the SOC Console's banners get an X; the two monitoring pages keep theirs."""
    open_alerts = db.get_web_alerts(["open"])
    seen = st.session_state.setdefault("seen_web_alerts", set())
    for a in open_alerts:
        if a["id"] not in seen:
            seen.add(a["id"])
            st.toast(f"Website brute-force alert: {a['ip']} entered {a['failures']} wrong passwords", icon="🚨")
    _alert_banner("web", f"{len(open_alerts)} website brute-force alert(s): block or dismiss them on the Website "
                  "Brute Force page", frozenset(a["id"] for a in open_alerts), closable)

    sqli_open = db.get_sqli_alerts(["open"])
    seen_sqli = st.session_state.setdefault("seen_sqli_alerts", set())
    for a in sqli_open:
        if (a["id"], a["repeated"]) not in seen_sqli:  # toast again when the alert becomes "repeated"
            seen_sqli.add((a["id"], a["repeated"]))
            what = "repeated SQL injection attempts" if a["repeated"] else "suspicious SQL input"
            st.toast(f"SQL injection alert: {what} from {a['ip']} ({a['max_severity']})", icon="💉")
    _alert_banner("sqli", f"{len(sqli_open)} SQL injection alert(s): block or dismiss them on the SQL Injection "
                  "Monitoring page", frozenset(a["id"] for a in sqli_open), closable)


def _soc_page():
    """The SOC console is the rest of this script, below the navigation."""


# Separate pages in a top bar, each with its own URL (/, /website-brute-force and /sql-injection)
website_page = st.Page(website_console, title="Website Brute Force", icon="🔐", url_path="website-brute-force")
sqli_page_ref = st.Page(sqli_page, title="SQL Injection Monitoring", icon="💉", url_path="sql-injection")
page = st.navigation(
    [st.Page(_soc_page, title="SOC Console", icon="🛡️", url_path="soc", default=True), website_page, sqli_page_ref],
    position="top",
)
web_alert_notifier(closable=page.url_path not in ("website-brute-force", "sql-injection"))
page.run()
if page.url_path in ("website-brute-force", "sql-injection"):
    st.stop()

# --- Sidebar ---
st.sidebar.title("CyberShield AI SOC")
st.sidebar.page_link(website_page, label="Check Website Brute Force", icon="🔐")
st.sidebar.page_link(sqli_page_ref, label="Check SQL Injection", icon="💉")
live_refresh = st.sidebar.toggle("Auto-Stream Live Updates (3s)", value=True)
st.sidebar.caption(
    f"Firewall: {'REAL ENFORCEMENT' if ENFORCE_REAL_FIREWALL else 'RECOMMENDED'} (TTL {BLOCK_TTL_MINUTES}m)"
)

hb = db.get_heartbeat()
hb_age = (
    (datetime.now(timezone.utc) - datetime.fromisoformat(hb["last_heartbeat"])).total_seconds()
    if hb and hb.get("last_heartbeat") else None
)
# Daemon writes a heartbeat every window; allow slack for slow threat-intel lookups
if hb_age is not None and hb_age <= max(30, 6 * FLOW_WINDOW_SECONDS):
    st.sidebar.success("Monitoring Daemon: ONLINE")
    st.sidebar.caption(f"Sensor: {hb['sensor_mode']}")
    st.sidebar.caption(f"Packets Sniffed: {hb['packets_captured']:,}")
    st.sidebar.caption(f"Flows Analyzed: {hb['flows_processed']:,}")
    st.sidebar.caption(f"OS Log Polls: {hb['os_logs_checked']:,}")
else:
    last_seen = f" (last heartbeat {int(hb_age)}s ago)" if hb_age is not None else ""
    st.sidebar.warning(f"Daemon Offline{last_seen} — Run `python monitor_daemon.py` as Administrator")

svc_ports = {"http": 80, "https": 443, "dns": 53, "ssh": 22, "ftp": 21, "smtp": 25, "smb": 445}
KILL_CHAIN_CAMPAIGNS = [
    ["Reconnaissance", "Reconnaissance", "Fuzzers", "Exploits", "Shellcode", "Backdoor"],
    ["Reconnaissance", "Analysis", "Exploits", "Backdoor"],
    ["Reconnaissance", "Exploits", "Worms"],
    ["Fuzzers", "Exploits", "Shellcode"],
    ["Reconnaissance", "DoS", "DoS"],
]

if unsw_test is not None:
    st.sidebar.divider()
    st.sidebar.markdown("**Real UNSW-NB15 Test Stream**")
    replay_n = st.sidebar.slider("Real Test Flows per Batch", 1, 15, 5)
    if st.sidebar.button("Analyze Real UNSW-NB15 Batch", width="stretch"):
        start = st.session_state.unsw_cursor
        end = min(start + replay_n, len(unsw_test))
        if start >= len(unsw_test):
            start, end = 0, replay_n
        for i in range(start, end):
            row = unsw_test.iloc[i]
            event = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "source_mode": "Official UNSW-NB15 Test Flow",
                "src_ip": str(row["srcip"]) if "srcip" in row and pd.notna(row["srcip"]) else "UNSW-NB15-FLOW",
                "dst_ip": str(row["dstip"]) if "dstip" in row and pd.notna(row["dstip"]) else "LOCALHOST",
                "dst_port": int(row["dsport"]) if "dsport" in row and pd.notna(row["dsport"]) else svc_ports.get(str(row["service"]), 0),
                "tls_sni": "",
                "features": {col: row[col] for col in FEATURE_COLS},
            }
            orchestrator.process_flow(event, auto_execute=ENFORCE_REAL_FIREWALL)
        st.session_state.unsw_cursor = end % len(unsw_test)
        st.rerun()

    st.sidebar.markdown("**Multi-Stage Attack Campaign**")
    st.sidebar.caption("Replays real dataset flows from one attacker in kill-chain order so the forecaster can learn and be scored.")
    if st.sidebar.button("Simulate Kill-Chain Campaign", width="stretch"):
        # RFC 5737 documentation range: never a real host, and treated as non-public by the response guards
        attacker = f"203.0.113.{random.randint(2, 254)}"
        stages = random.choice(KILL_CHAIN_CAMPAIGNS)
        for cat in stages:
            pool = unsw_test[unsw_test["attack_cat"] == cat]
            if pool.empty:
                continue
            row = pool.sample(1).iloc[0]
            orchestrator.process_flow(
                {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "source_mode": "Simulated Kill-Chain Campaign (UNSW-NB15 flows)",
                    "src_ip": attacker,
                    "dst_ip": "LOCALHOST",
                    "dst_port": svc_ports.get(str(row["service"]), 0),
                    "tls_sni": "",
                    "features": {col: row[col] for col in FEATURE_COLS},
                },
                auto_execute=ENFORCE_REAL_FIREWALL,
            )
        st.sidebar.success(f"Campaign from {attacker}: {' -> '.join(stages)}")
        st.rerun()

st.sidebar.divider()
st.sidebar.caption(
    f"Lead Investigator: {'Gemini (' + LLM_MODEL + ')' if GOOGLE_API_KEY else 'rule-based policy (set GOOGLE_API_KEY in .env for Gemini)'}"
)

st.sidebar.divider()
st.sidebar.markdown("**Manual OS Firewall Block (Human Approval)**")
manual_ip = st.sidebar.text_input("Public IP to Block", value="")
manual_ttl = st.sidebar.number_input("TTL Minutes (0 = Permanent)", min_value=0, max_value=1440, value=BLOCK_TTL_MINUTES)
manual_reason = st.sidebar.text_input("Justification", value="Manual SOC containment")
if st.sidebar.button("Execute Real OS Block", width="stretch"):
    if manual_ip.strip():
        ok, _, out = responder.execute_real_block(
            manual_ip.strip(), manual_reason, ttl_minutes=int(manual_ttl), manual_override=True
        )
        st.sidebar.success(out) if ok else st.sidebar.warning(out)
        st.rerun()

st.title("CyberShield AI — Predictive Threat Intelligence & Autonomous Incident Response")
with st.container(border=True):
    st.markdown("**Website Brute Force check** — see every login attempt on the NimbusHost site by IP, "
                "get alerts on repeated wrong passwords, and block or unblock IPs.")
    st.page_link(website_page, label="Open Website Brute Force page", icon="🔐")
    st.markdown("**SQL Injection Monitoring** — suspicious SQL in the website's login and search inputs, by IP, "
                "with owner-controlled blocking and an isolated educational lab.")
    st.page_link(sqli_page_ref, label="Open SQL Injection Monitoring page", icon="💉")


@st.fragment(run_every=(3 if live_refresh else None))
def soc_console():
    incidents = db.get_recent_incidents(limit=250)
    blocked_ips = db.get_blocked_ips()
    inc_df = pd.DataFrame(incidents) if incidents else pd.DataFrame()

    total = len(inc_df)
    threats = len(inc_df[inc_df["predicted_category"] != "Normal"]) if total else 0
    high_crit = len(inc_df[inc_df["severity"].isin(["High", "Critical"])]) if total else 0
    avg_esc = f"{inc_df['escalation_probability'].mean()*100:.1f}%" if total else "0.0%"

    k1, k2, k3, k4, k5 = st.columns(5)
    k1.metric("Flows Analyzed", total)
    k2.metric("Detected Threats", threats)
    k3.metric("High / Critical Alerts", high_crit)
    k4.metric("Avg Escalation Risk", avg_esc)
    k5.metric("Active / Pending Blocks", len(blocked_ips))

    tab1, tab2, tab3, tab4, tab5 = st.tabs(
        [
            "Live Alerts & Telemetry",
            "Multi-Agent & SHAP XAI",
            "Predictive Threat Radar",
            "Incident Response & Blocklist",
            "Incident Reports (PDF/MD)",
        ]
    )

    with tab1:
        if inc_df.empty:
            st.info("Start `python monitor_daemon.py` (as Administrator) or click **Analyze Real UNSW-NB15 Batch**.")
        else:
            c1, c2 = st.columns(2)
            sev_counts = inc_df["severity"].value_counts().reset_index()
            sev_counts.columns = ["Severity", "Count"]
            c1.plotly_chart(
                px.bar(
                    sev_counts, x="Severity", y="Count", color="Severity",
                    color_discrete_map={"Critical": "#d62728", "High": "#ff7f0e", "Medium": "#f1c40f", "Low": "#2ca02c"},
                    title="Alerts by Severity (Low / Medium / High / Critical)",
                ),
                width="stretch",
            )

            cat_counts = inc_df["predicted_category"].value_counts().reset_index()
            cat_counts.columns = ["Category", "Count"]
            c2.plotly_chart(
                px.pie(cat_counts, names="Category", values="Count", title="Detected Threat Categories"),
                width="stretch",
            )

            cols = [
                "incident_id", "timestamp", "source_mode", "src_ip", "country", "tls_sni",
                "dst_port", "predicted_category", "risk_score", "severity",
                "investigation_passes", "abuse_confidence", "response_action",
            ]
            st.dataframe(inc_df[cols], width="stretch", hide_index=True)

    with tab2:
        if inc_df.empty:
            st.info("No incidents analyzed yet.")
        else:
            sel_id = st.selectbox("Select Incident", inc_df["incident_id"].tolist(), key="xai_sel")
            sel = db.get_incident_by_id(sel_id)
            st.subheader(
                f"{sel['incident_id']} — {sel['predicted_category']} "
                f"({sel['severity']} | Risk {sel['risk_score']}/100 | Passes: {sel['investigation_passes']})"
            )
            st.info(sel["narrative"])

            left, right = st.columns([1.1, 1])
            with left:
                st.markdown("### Multi-Agent Investigation Trace")
                for step in sel["agent_trace"]:
                    st.markdown(f"**{step['agent']}**\n\n{step['finding']}")
                    st.divider()
            with right:
                st.markdown("### Explainable AI (SHAP Feature Drivers)")
                shap_df = pd.DataFrame(sel["shap_top_features"])
                if not shap_df.empty:
                    fig_shap = px.bar(
                        shap_df, x="impact", y="feature", orientation="h",
                        color="direction",
                        color_discrete_map={
                            "Increases Threat Risk": "#e74c3c",
                            "Reduces Threat Risk": "#3498db",
                        },
                        hover_data=["value"],
                        title="Per-Incident SHAP Feature Attribution",
                    )
                    fig_shap.update_layout(yaxis={"categoryorder": "total ascending"})
                    st.plotly_chart(fig_shap, width="stretch")
                    st.dataframe(shap_df, width="stretch", hide_index=True)

    with tab3:
        if inc_df.empty:
            st.info("Waiting for telemetry.")
        else:
            ordered = inc_df.sort_values("timestamp").copy()
            ordered["Escalation Risk (%)"] = ordered["escalation_probability"] * 100.0
            ordered["Risk Score (0-100)"] = ordered["risk_score"]
            st.plotly_chart(
                px.line(
                    ordered,
                    x="timestamp",
                    y=["Risk Score (0-100)", "Escalation Risk (%)"],
                    title="Risk Score vs. Predictive Threat Escalation Trend (%)",
                ),
                width="stretch",
            )
            high_pred = inc_df[inc_df["escalation_probability"] >= 0.55][
                [
                    "incident_id", "src_ip", "country", "predicted_category",
                    "escalation_probability", "predicted_next_stage", "mitre_tactic",
                ]
            ]
            st.markdown("### Predicted Potential Cyber Threat Escalations")
            st.dataframe(high_pred, width="stretch", hide_index=True)

        st.markdown("### Kill-Chain Forecaster: Walk-Forward Accuracy")
        bt = orchestrator.forecaster.backtest()
        b1, b2, b3, b4 = st.columns(4)
        b1.metric("Stage Changes Evaluated", bt["evaluated"])
        b2.metric("Top-1 Next-Stage Accuracy", f"{bt.get('top1_accuracy', 0)}%")
        b3.metric("Top-3 Next-Stage Accuracy", f"{bt.get('top3_accuracy', 0)}%")
        b4.metric("Static MITRE Baseline (Top-1)", f"{bt.get('static_mitre_baseline', 0)}%")
        st.caption(
            "Each attacker's next distinct attack stage is predicted using only the history known at that moment, "
            "then the model learns from it. Run kill-chain campaigns or live monitoring to grow the sample."
        )

        orchestrator.forecaster.sync()
        cats = [c for c in MITRE_MAP if c != "Normal"]
        matrix = [[orchestrator.forecaster.distribution(src)[0][dst] for dst in cats] for src in cats]
        fig_tm = px.imshow(
            matrix, x=cats, y=cats, zmin=0, zmax=1, color_continuous_scale="Reds", text_auto=".0%",
            labels={"x": "Predicted next stage", "y": "Current stage", "color": "P(next)"},
            title="Learned Kill-Chain Transition Probabilities (MITRE prior + observed campaigns)",
        )
        st.plotly_chart(fig_tm, width="stretch")

    with tab4:
        st.markdown("### Active OS Firewall Blocklist & Pending Human Approvals")
        if blocked_ips:
            st.dataframe(pd.DataFrame(blocked_ips), width="stretch", hide_index=True)
            c_app, c_rem = st.columns(2)
            target_ip = st.selectbox("Select IP", [b["ip"] for b in blocked_ips], key="unblock_sel")
            if c_app.button("Approve & Enforce OS Block (Override Guard)", width="stretch"):
                ok, _, out = responder.execute_real_block(
                    target_ip, "Analyst approved override", ttl_minutes=BLOCK_TTL_MINUTES, manual_override=True
                )
                st.success(out) if ok else st.warning(out)
                st.rerun()
            if c_rem.button("Remove OS Firewall Rule / Unblock", width="stretch"):
                _, msg = responder.execute_real_unblock(target_ip)
                st.success(msg)
                st.rerun()
        else:
            st.success("No IPs are currently blocked or awaiting approval.")

    with tab5:
        if inc_df.empty:
            st.info("No incidents available for reporting yet.")
        else:
            rep_id = st.selectbox("Select Incident to Export", inc_df["incident_id"].tolist(), key="rep_sel")
            rep = db.get_incident_by_id(rep_id)
            md_path, md_content = generate_markdown_report(rep)
            pdf_path, pdf_bytes = generate_pdf_report(rep)

            d1, d2 = st.columns(2)
            d1.download_button(
                "Download Formal PDF Report", data=pdf_bytes,
                file_name=pdf_path.name, mime="application/pdf", width="stretch",
            )
            d2.download_button(
                "Download Markdown Report", data=md_content,
                file_name=md_path.name, mime="text/markdown", width="stretch",
            )
            st.markdown("---")
            st.markdown(md_content)


soc_console()