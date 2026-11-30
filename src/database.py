import json
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from src.config import BLOCKLIST_JSON, DB_PATH
from src.sqli_detector import SEVERITY_ORDER


def _json_default(obj: Any):
    if hasattr(obj, "item"):
        return obj.item()
    return str(obj)


def _printable(text: str, limit: int) -> str:
    """Attacker-typed text: no newlines or terminal escape codes, bounded length."""
    return "".join(c for c in (text or "") if c.isprintable())[:limit]


def _severity_rank(severity: str) -> int:
    return SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else -1


class SecurityDB:
    def __init__(self, db_path=DB_PATH):
        self.db_path = str(db_path)
        self.init_db()

    def _connect(self):
        conn = sqlite3.connect(self.db_path, timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def init_db(self):
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    source_mode TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT NOT NULL,
                    dst_port INTEGER,
                    proto TEXT,
                    tls_sni TEXT DEFAULT '',
                    predicted_category TEXT NOT NULL,
                    ml_probability REAL NOT NULL,
                    anomaly_score REAL NOT NULL,
                    is_zero_day INTEGER NOT NULL,
                    escalation_probability REAL NOT NULL,
                    predicted_next_stage TEXT,
                    abuse_confidence INTEGER NOT NULL,
                    isp TEXT DEFAULT '',
                    country TEXT DEFAULT '',
                    mitre_tactic TEXT,
                    mitre_technique TEXT,
                    risk_score REAL NOT NULL,
                    severity TEXT NOT NULL,
                    investigation_passes INTEGER DEFAULT 1,
                    response_action TEXT NOT NULL,
                    firewall_command TEXT,
                    enforcement_output TEXT DEFAULT '',
                    shap_json TEXT,
                    agent_trace_json TEXT,
                    narrative TEXT,
                    raw_flow_json TEXT
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS blocked_ips (
                    ip TEXT PRIMARY KEY,
                    blocked_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    firewall_command TEXT NOT NULL,
                    enforced_in_os INTEGER NOT NULL,
                    status TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ti_cache (
                    ip TEXT PRIMARY KEY,
                    cached_at REAL NOT NULL,
                    source TEXT NOT NULL,
                    abuse_confidence INTEGER NOT NULL,
                    total_reports INTEGER NOT NULL,
                    country TEXT NOT NULL,
                    isp TEXT NOT NULL,
                    ptr_domain TEXT DEFAULT ''
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS login_attempts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    username TEXT,
                    outcome TEXT NOT NULL,
                    user_agent TEXT
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_login_ip ON login_attempts(ip)")
            # Website brute-force alerts and the owner's website blocks. status: open -> blocked -> unblocked, or open -> dismissed
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS web_alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip TEXT NOT NULL,
                    raised_at TEXT NOT NULL,
                    counted_from TEXT NOT NULL,
                    failures INTEGER NOT NULL,
                    usernames TEXT,
                    user_agent TEXT,
                    status TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_web_alerts_ip ON web_alerts(ip)")
            # SQL injection events, kept apart from login_attempts. source: 'live' = real website visitor,
            # 'lab' = educational sandbox test (never alerted or blocked). Never holds passwords or request bodies.
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sql_injection_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    source TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    endpoint TEXT NOT NULL,
                    field TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    indicators TEXT,
                    fingerprint TEXT,
                    excerpt TEXT,
                    user_agent TEXT
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_sqli_events_ip ON sql_injection_events(ip)")
            # raise_sqli_alert_if_due aggregates one IP's episode under the write lock: keep that an index range scan
            conn.execute("CREATE INDEX IF NOT EXISTS idx_sqli_events_episode "
                         "ON sql_injection_events(ip, source, event_type, ts)")
            # SQL injection alerts and the owner's blocks, same lifecycle as web_alerts:
            # open -> blocked -> unblocked, or open -> dismissed
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sqli_alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip TEXT NOT NULL,
                    raised_at TEXT NOT NULL,
                    counted_from TEXT NOT NULL,
                    events INTEGER NOT NULL,
                    max_severity TEXT NOT NULL,
                    last_reason TEXT,
                    endpoints TEXT,
                    user_agent TEXT,
                    repeated INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_sqli_alerts_ip ON sqli_alerts(ip)")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS daemon_status (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    sensor_mode TEXT,
                    last_heartbeat TEXT,
                    packets_captured INTEGER DEFAULT 0,
                    flows_processed INTEGER DEFAULT 0,
                    os_logs_checked INTEGER DEFAULT 0
                )
                """
            )
            conn.commit()

    def update_heartbeat(self, sensor_mode: str, packets: int, flows: int, os_logs: int):
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO daemon_status (id, sensor_mode, last_heartbeat, packets_captured, flows_processed, os_logs_checked)
                VALUES (1, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    sensor_mode=excluded.sensor_mode,
                    last_heartbeat=excluded.last_heartbeat,
                    packets_captured=excluded.packets_captured,
                    flows_processed=excluded.flows_processed,
                    os_logs_checked=excluded.os_logs_checked
                """,
                (sensor_mode, now, packets, flows, os_logs),
            )
            conn.commit()

    def get_heartbeat(self) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM daemon_status WHERE id = 1").fetchone()
        return dict(row) if row else None

    def get_cached_ti(self, ip: str, ttl_seconds: int = 3600) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM ti_cache WHERE ip = ?", (ip,)).fetchone()
        if not row:
            return None
        item = dict(row)
        if (datetime.now(timezone.utc).timestamp() - float(item["cached_at"])) > ttl_seconds:
            return None
        return item

    def set_cached_ti(self, data: Dict[str, Any]):
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO ti_cache
                (ip, cached_at, source, abuse_confidence, total_reports, country, isp, ptr_domain)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    data["ip"],
                    datetime.now(timezone.utc).timestamp(),
                    data["source"],
                    int(data["abuse_confidence"]),
                    int(data["total_reports"]),
                    data["country"],
                    data["isp"],
                    data.get("ptr_domain", ""),
                ),
            )
            conn.commit()

    def count_recent_ip_alerts(self, src_ip: str, minutes: int = 10) -> int:
        cutoff = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat()
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM incidents
                WHERE src_ip = ? AND timestamp >= ? AND predicted_category != 'Normal'
                """,
                (src_ip, cutoff),
            ).fetchone()
        return int(row["cnt"]) if row else 0

    def get_incident_events_since(self, rowid: int) -> List[Dict[str, Any]]:
        """Lightweight (rowid, src_ip, timestamp, category) stream in insertion order, for the predictor."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT rowid, src_ip, timestamp, predicted_category FROM incidents WHERE rowid > ? ORDER BY rowid",
                (rowid,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_ip_incidents(self, src_ip: str, limit: int = 10) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT timestamp, predicted_category, severity, risk_score, dst_port, response_action
                FROM incidents WHERE src_ip = ? ORDER BY timestamp DESC LIMIT ?
                """,
                (src_ip, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def log_incident(self, record: Dict[str, Any]):
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO incidents (
                    incident_id, timestamp, source_mode, src_ip, dst_ip, dst_port, proto,
                    tls_sni, predicted_category, ml_probability, anomaly_score, is_zero_day,
                    escalation_probability, predicted_next_stage, abuse_confidence,
                    isp, country, mitre_tactic, mitre_technique,
                    risk_score, severity, investigation_passes, response_action,
                    firewall_command, enforcement_output, shap_json, agent_trace_json,
                    narrative, raw_flow_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["incident_id"],
                    record["timestamp"],
                    record["source_mode"],
                    record["src_ip"],
                    record["dst_ip"],
                    int(record.get("dst_port", 0)),
                    str(record.get("proto", "tcp")),
                    str(record.get("tls_sni", "")),
                    record["predicted_category"],
                    float(record["ml_probability"]),
                    float(record["anomaly_score"]),
                    int(record["is_zero_day"]),
                    float(record["escalation_probability"]),
                    record.get("predicted_next_stage", "None"),
                    int(record["abuse_confidence"]),
                    str(record.get("isp", "")),
                    str(record.get("country", "")),
                    record.get("mitre_tactic", ""),
                    record.get("mitre_technique", ""),
                    float(record["risk_score"]),
                    record["severity"],
                    int(record.get("investigation_passes", 1)),
                    record["response_action"],
                    record.get("firewall_command", ""),
                    record.get("enforcement_output", ""),
                    json.dumps(record.get("shap_top_features", []), default=_json_default),
                    json.dumps(record.get("agent_trace", []), default=_json_default),
                    record.get("narrative", ""),
                    json.dumps(record.get("raw_flow", {}), default=_json_default),
                ),
            )
            conn.commit()

    def get_recent_incidents(self, limit: int = 250) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM incidents ORDER BY timestamp DESC LIMIT ?", (limit,)
            ).fetchall()
        results = []
        for r in rows:
            item = dict(r)
            item["shap_top_features"] = json.loads(item["shap_json"] or "[]")
            item["agent_trace"] = json.loads(item["agent_trace_json"] or "[]")
            item["raw_flow"] = json.loads(item["raw_flow_json"] or "{}")
            results.append(item)
        return results

    def get_incident_by_id(self, incident_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)
            ).fetchone()
        if not row:
            return None
        item = dict(row)
        item["shap_top_features"] = json.loads(item["shap_json"] or "[]")
        item["agent_trace"] = json.loads(item["agent_trace_json"] or "[]")
        item["raw_flow"] = json.loads(item["raw_flow_json"] or "{}")
        return item

    # ---- web login portal ----------------------------------------------------------------------
    def log_login_attempt(self, ip: str, username: str, outcome: str, user_agent: str = ""):
        """outcome: 'failed', 'success' or 'blocked'. Passwords are never stored."""
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO login_attempts (ts, ip, username, outcome, user_agent) VALUES (?, ?, ?, ?, ?)",
                (datetime.now(timezone.utc).isoformat(), ip, _printable(username, 64), outcome, _printable(user_agent, 200)),
            )
            conn.commit()

    def get_login_attempts_since(self, last_id: int) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM login_attempts WHERE id > ? ORDER BY id", (last_id,)).fetchall()
        return [dict(r) for r in rows]

    def get_login_stats_by_ip(self) -> List[Dict[str, Any]]:
        """Per-IP totals over the whole log, so a flood from one IP can't push others out of view."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT ip,
                       SUM(outcome IN ('failed', 'success')) AS attempts,
                       SUM(outcome = 'failed') AS wrong_passwords,
                       SUM(outcome = 'success') AS successful_logins,
                       SUM(outcome = 'blocked') AS refused_403,
                       GROUP_CONCAT(DISTINCT NULLIF(username, '')) AS usernames_tried,
                       MAX(user_agent) AS user_agent,
                       MIN(ts) AS first_seen,
                       MAX(ts) AS last_seen
                FROM login_attempts GROUP BY ip ORDER BY last_seen DESC
                """
            ).fetchall()
        return [dict(r) for r in rows]

    def get_recent_login_attempts(self, limit: int = 500) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM login_attempts ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def raise_web_alert_if_due(self, ip: str, threshold: int, window_seconds: int) -> Optional[Dict[str, Any]]:
        """Call after each failed login. Opens one alert when `ip` has `threshold` failed logins within the window,
        counted since its last alert was dismissed or unblocked. The attacker is never stopped here: while the alert
        stays open it is recounted on every further failure (count, usernames, device) until the owner blocks or
        dismisses it. Returns the alert only when it is newly opened, else None."""
        now = datetime.now(timezone.utc).isoformat()
        cutoff = (datetime.now(timezone.utc) - timedelta(seconds=window_seconds)).isoformat()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")  # parallel requests from one attacker must not open two alerts
            last = conn.execute("SELECT * FROM web_alerts WHERE ip = ? ORDER BY id DESC LIMIT 1", (ip,)).fetchone()
            if last and last["status"] == "blocked":
                return None
            is_open = bool(last) and last["status"] == "open"
            since = last["counted_from"] if is_open else max(cutoff, last["updated_at"]) if last else cutoff
            # Recount from the log rather than adding 1: concurrent requests may already be in the count
            rows = conn.execute(
                "SELECT username, user_agent FROM login_attempts WHERE ip = ? AND outcome = 'failed' AND ts > ? ORDER BY id",
                (ip, since),
            ).fetchall()
            if not is_open and len(rows) < threshold:
                return None
            alert = {
                "failures": len(rows),
                "usernames": ", ".join(dict.fromkeys(r["username"] for r in rows if r["username"]))[:200],
                "user_agent": (rows[-1]["user_agent"] or "") if rows else "", "updated_at": now,
            }
            if is_open:
                conn.execute(
                    "UPDATE web_alerts SET failures = :failures, usernames = :usernames, user_agent = :user_agent, "
                    "updated_at = :updated_at WHERE id = :id",
                    {**alert, "id": last["id"]},
                )
                return None
            alert.update(ip=ip, raised_at=now, counted_from=since, status="open")
            alert["id"] = conn.execute(
                """INSERT INTO web_alerts (ip, raised_at, counted_from, failures, usernames, user_agent, status, updated_at)
                   VALUES (:ip, :raised_at, :counted_from, :failures, :usernames, :user_agent, :status, :updated_at)""",
                alert,
            ).lastrowid
        return alert

    def get_web_alerts(self, statuses: List[str]) -> List[Dict[str, Any]]:
        marks = ",".join("?" * len(statuses))
        with self._connect() as conn:
            rows = conn.execute(f"SELECT * FROM web_alerts WHERE status IN ({marks}) ORDER BY id DESC", statuses).fetchall()
        return [dict(r) for r in rows]

    def set_web_alert_status(self, ip: str, from_status: str, to_status: str) -> int:
        with self._connect() as conn:
            return conn.execute(
                "UPDATE web_alerts SET status = ?, updated_at = ? WHERE ip = ? AND status = ?",
                (to_status, datetime.now(timezone.utc).isoformat(), ip, from_status),
            ).rowcount

    def clear_web_history(self) -> int:
        """Deletes all website login attempts and alerts, but keeps blocked IPs blocked. Returns attempts deleted."""
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")  # same lock as raise_web_alert_if_due, so no half-cleared alert state
            deleted = conn.execute("DELETE FROM login_attempts").rowcount
            conn.execute("DELETE FROM web_alerts WHERE status != 'blocked'")
        return deleted

    def web_block_ip(self, ip: str, failures: int = 0, usernames: str = "", user_agent: str = ""):
        """Owner's website block: turns the IP's open alert into a block, or records a new block without one."""
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")  # same lock as raise_web_alert_if_due, so no alert slips in between
            if conn.execute("SELECT 1 FROM web_alerts WHERE ip = ? AND status = 'blocked'", (ip,)).fetchone():
                return
            if conn.execute(
                "UPDATE web_alerts SET status = 'blocked', updated_at = ? WHERE ip = ? AND status = 'open'", (now, ip)
            ).rowcount:
                return
            conn.execute(
                """INSERT INTO web_alerts (ip, raised_at, counted_from, failures, usernames, user_agent, status, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, 'blocked', ?)""",
                (ip, now, now, failures, usernames[:200], user_agent[:200], now),
            )

    def is_web_blocked(self, ip: str) -> bool:
        """The owner's website blocks, from the Website Brute Force or the SQL Injection page."""
        with self._connect() as conn:
            return conn.execute(
                "SELECT 1 FROM web_alerts WHERE ip = ? AND status = 'blocked' "
                "UNION ALL SELECT 1 FROM sqli_alerts WHERE ip = ? AND status = 'blocked' LIMIT 1",
                (ip, ip),
            ).fetchone() is not None

    # ---- SQL injection (website + isolated lab) --------------------------------------------------------
    def log_sqli_event(self, ip: str, endpoint: str, field: str, event_type: str, severity: str, reason: str,
                       indicators: str = "", fingerprint: str = "", excerpt: str = "", user_agent: str = "",
                       source: str = "live") -> int:
        """event_type: suspicious_syntax, repeated_attempts, db_error or confirmed_vulnerability (lab only).
        Stores a short printable excerpt of the suspicious value, never a password or a request body."""
        with self._connect() as conn:
            event_id = conn.execute(
                """INSERT INTO sql_injection_events (ts, source, event_type, ip, endpoint, field, severity, reason,
                   indicators, fingerprint, excerpt, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                # ip unchanged: it's a parsed address (or the lab's label), and alert/block lookups use the same string
                (datetime.now(timezone.utc).isoformat(), source, event_type, ip,
                 _printable(endpoint, 100), _printable(field, 40), severity, _printable(reason, 500),
                 _printable(indicators, 200), _printable(fingerprint, 64), _printable(excerpt, 120),
                 _printable(user_agent, 200)),
            ).lastrowid
            conn.commit()
        return event_id

    def raise_sqli_alert_if_due(self, ip: str, repeat_threshold: int, window_seconds: int) -> Optional[Dict[str, Any]]:
        """Call after logging a live suspicious_syntax event. Opens an alert on the IP's first suspicious input
        (counted since its last alert was dismissed or unblocked) and keeps it current while it stays open. When
        that episode reaches `repeat_threshold` suspicious inputs within the window, one repeated_attempts event
        is logged. Never blocks: the owner decides. Returns the alert when it is new or just became repeated."""
        now_dt = datetime.now(timezone.utc)
        now, cutoff = now_dt.isoformat(), (now_dt - timedelta(seconds=window_seconds)).isoformat()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")  # parallel requests from one attacker must not open two alerts
            last = conn.execute("SELECT * FROM sqli_alerts WHERE ip = ? ORDER BY id DESC LIMIT 1", (ip,)).fetchone()
            if last and last["status"] == "blocked":
                return None
            is_open = bool(last) and last["status"] == "open"
            since = last["counted_from"] if is_open else last["updated_at"] if last else ""
            # Recount from the log rather than adding 1: concurrent requests may already be in the count.
            # Aggregated in SQL so a flood of events doesn't hold the write lock while rows load into Python.
            episode = "ip = ? AND source = 'live' AND event_type = 'suspicious_syntax' AND ts > ?"
            agg = conn.execute(
                f"SELECT COUNT(*) AS n, SUM(ts > ?) AS recent, GROUP_CONCAT(DISTINCT endpoint) AS endpoints, "
                f"MAX(CASE severity WHEN 'Critical' THEN 2 WHEN 'High' THEN 1 WHEN 'Medium' THEN 0 ELSE -1 END) AS rank "
                f"FROM sql_injection_events WHERE {episode}",
                (cutoff, ip, since),
            ).fetchone()
            if not agg["n"]:
                return None
            latest = conn.execute(
                f"SELECT endpoint, reason, user_agent FROM sql_injection_events WHERE {episode} ORDER BY id DESC LIMIT 1",
                (ip, since),
            ).fetchone()
            already = is_open and bool(last["repeated"])
            repeated = agg["recent"] >= repeat_threshold and not already
            alert = {
                "events": agg["n"],
                "max_severity": SEVERITY_ORDER[agg["rank"]] if agg["rank"] >= 0 else "Medium",
                "last_reason": latest["reason"],
                "endpoints": (agg["endpoints"] or "").replace(",", ", ")[:200],
                "user_agent": latest["user_agent"] or "",
                "repeated": int(repeated or already),
                "updated_at": now,
            }
            if alert["repeated"]:  # every update of a repeated episode, or the severity would drop back to Medium
                alert["max_severity"] = max(alert["max_severity"], "High", key=_severity_rank)
            if repeated:
                conn.execute(
                    """INSERT INTO sql_injection_events (ts, source, event_type, ip, endpoint, field, severity, reason,
                       indicators, fingerprint, excerpt, user_agent)
                       VALUES (?, 'live', 'repeated_attempts', ?, ?, '-', ?, ?, '', '', '', ?)""",
                    (now, ip, latest["endpoint"], alert["max_severity"],
                     f"{agg['recent']} suspicious SQL inputs from this IP within {max(1, window_seconds // 60)} min",
                     alert["user_agent"][:200]),
                )
            if is_open:
                conn.execute(
                    "UPDATE sqli_alerts SET events = :events, max_severity = :max_severity, last_reason = :last_reason, "
                    "endpoints = :endpoints, user_agent = :user_agent, repeated = :repeated, updated_at = :updated_at "
                    "WHERE id = :id",
                    {**alert, "id": last["id"]},
                )
                return {**dict(last), **alert, "new": False} if repeated else None
            alert.update(ip=ip, raised_at=now, counted_from=since, status="open")
            alert["id"] = conn.execute(
                """INSERT INTO sqli_alerts (ip, raised_at, counted_from, events, max_severity, last_reason, endpoints,
                   user_agent, repeated, status, updated_at)
                   VALUES (:ip, :raised_at, :counted_from, :events, :max_severity, :last_reason, :endpoints,
                   :user_agent, :repeated, :status, :updated_at)""",
                alert,
            ).lastrowid
        return {**alert, "new": True}

    def get_sqli_alerts(self, statuses: List[str]) -> List[Dict[str, Any]]:
        marks = ",".join("?" * len(statuses))
        with self._connect() as conn:
            rows = conn.execute(f"SELECT * FROM sqli_alerts WHERE status IN ({marks}) ORDER BY id DESC", statuses).fetchall()
        return [dict(r) for r in rows]

    def set_sqli_alert_status(self, ip: str, from_status: str, to_status: str) -> int:
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")  # stamp after taking the lock: events logged meanwhile aren't skipped
            return conn.execute(
                "UPDATE sqli_alerts SET status = ?, updated_at = ? WHERE ip = ? AND status = ?",
                (to_status, datetime.now(timezone.utc).isoformat(), ip, from_status),
            ).rowcount

    def sqli_block_ip(self, ip: str, events: int = 0, reason: str = "", user_agent: str = "",
                      severity: str = "Medium"):
        """Owner's website block from the SQL Injection page: turns the IP's open alert into a block, or records a
        new block without one. The website enforces it through is_web_blocked."""
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")  # same lock as raise_sqli_alert_if_due, so no alert slips in between
            if conn.execute("SELECT 1 FROM sqli_alerts WHERE ip = ? AND status = 'blocked'", (ip,)).fetchone():
                return
            if conn.execute(
                "UPDATE sqli_alerts SET status = 'blocked', updated_at = ? WHERE ip = ? AND status = 'open'", (now, ip)
            ).rowcount:
                return
            conn.execute(
                """INSERT INTO sqli_alerts (ip, raised_at, counted_from, events, max_severity, last_reason, endpoints,
                   user_agent, repeated, status, updated_at) VALUES (?, ?, ?, ?, ?, ?, '', ?, 0, 'blocked', ?)""",
                (ip, now, now, events, severity if severity in SEVERITY_ORDER else "Medium", _printable(reason, 500),
                 _printable(user_agent, 200), now),
            )

    def get_sqli_events(self, source: str = "live", limit: int = 200) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM sql_injection_events WHERE source = ? ORDER BY id DESC LIMIT ?", (source, limit)
            ).fetchall()
        return [dict(r) for r in rows]

    def get_sqli_stats_by_ip(self) -> List[Dict[str, Any]]:
        """Per-IP totals of live SQL injection events over the whole log."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT ip,
                       SUM(event_type = 'suspicious_syntax') AS suspicious_inputs,
                       SUM(event_type = 'db_error') AS db_errors,
                       SUM(event_type = 'repeated_attempts') > 0 AS repeated,
                       MAX(CASE severity WHEN 'Critical' THEN 2 WHEN 'High' THEN 1 WHEN 'Medium' THEN 0 ELSE -1 END)
                           AS severity_rank,
                       GROUP_CONCAT(DISTINCT endpoint) AS endpoints,
                       MAX(user_agent) AS user_agent,
                       MIN(ts) AS first_seen,
                       MAX(ts) AS last_seen
                FROM sql_injection_events WHERE source = 'live' GROUP BY ip ORDER BY last_seen DESC
                """
            ).fetchall()
        stats = [dict(r) for r in rows]
        for s in stats:
            rank = s.pop("severity_rank")
            s["max_severity"] = SEVERITY_ORDER[rank] if rank is not None and rank >= 0 else "-"
        return stats

    def clear_sqli_history(self, source: str = "live") -> int:
        """Deletes SQL injection events of one source; for 'live' also its old alerts. Blocked IPs stay blocked."""
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")  # same lock as raise_sqli_alert_if_due
            deleted = conn.execute("DELETE FROM sql_injection_events WHERE source = ?", (source,)).rowcount
            if source == "live":
                conn.execute("DELETE FROM sqli_alerts WHERE status != 'blocked'")
        return deleted

    def block_ip(
        self,
        ip: str,
        reason: str,
        firewall_command: str,
        enforced_in_os: bool,
        ttl_minutes: int = 15,
    ):
        now_dt = datetime.now(timezone.utc)
        expires_at = (
            (now_dt + timedelta(minutes=ttl_minutes)).isoformat()
            if ttl_minutes > 0
            else "MANUAL_PERMANENT"
        )
        status = "ENFORCED_OS_FIREWALL" if enforced_in_os else "RECOMMENDED_PENDING_APPROVAL"
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO blocked_ips
                (ip, blocked_at, expires_at, reason, firewall_command, enforced_in_os, status)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (ip, now_dt.isoformat(), expires_at, reason, firewall_command, int(enforced_in_os), status),
            )
            conn.commit()
        self._sync_blocklist_json()

    def get_expired_blocks(self) -> List[Dict[str, Any]]:
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM blocked_ips
                WHERE expires_at != 'MANUAL_PERMANENT' AND expires_at <= ?
                """,
                (now_iso,),
            ).fetchall()
        return [dict(r) for r in rows]

    def unblock_ip(self, ip: str):
        with self._connect() as conn:
            conn.execute("DELETE FROM blocked_ips WHERE ip = ?", (ip,))
            conn.commit()
        self._sync_blocklist_json()

    def get_blocked_ips(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM blocked_ips ORDER BY blocked_at DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    def is_ip_blocked(self, ip: str) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT 1 FROM blocked_ips WHERE ip = ?", (ip,)).fetchone()
        return row is not None

    def _sync_blocklist_json(self):
        BLOCKLIST_JSON.write_text(
            json.dumps(self.get_blocked_ips(), indent=2, default=_json_default),
            encoding="utf-8",
        )