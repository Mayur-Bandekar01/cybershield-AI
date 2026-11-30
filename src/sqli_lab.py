"""Isolated educational SQL injection lab: deliberately vulnerable demo code beside its secure version.

Nothing here touches the NimbusHost catalog or the CyberShield database. Every run:
- builds a fresh in-memory SQLite database with dummy rows, then closes it (no file is written);
- makes it read-only (PRAGMA query_only) and installs an authorizer that allows only reads and a short list of
  harmless functions (no randomblob, load_extension, ATTACH, PRAGMA, writes or recursive queries);
- stops any query after LAB_TIMEOUT_SECONDS, caps value sizes, and runs a single statement (the sqlite3 driver
  refuses stacked queries);
- refuses input the detector rates Critical (destructive SQL) before running any query.

Lab events are stored with source='lab' and IP 'lab-sandbox'. They never raise alerts or block anyone.
Only this lab can record a "confirmed_vulnerability": the vulnerable query returned different rows than the
parameterized query for the same input, which shows that the input changed the query's logic.
"""
import itertools
import sqlite3
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from src import sqli_detector

LAB_IP = "lab-sandbox"
LAB_TIMEOUT_SECONDS = 1.0
MAX_VM_INSTRUCTIONS = 2_000_000  # the demo queries need a few thousand; this stops a cross join within ~0.1 s
MAX_ROWS = 25
MAX_INPUT_CHARS = 300
WRONG_PASSWORD_HASH = "lab-hash-wrong"  # the login demo always checks a wrong dummy password

SEED = """
CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, role TEXT, password_hash TEXT);
INSERT INTO users VALUES (1, 'alice', 'customer', 'lab-hash-a1'), (2, 'bob', 'customer', 'lab-hash-b2'),
                         (3, 'admin', 'administrator', 'lab-hash-ad'), (4, 'o''brien', 'customer', 'lab-hash-ob');
CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL);
INSERT INTO products VALUES (1, 'Starter hosting', 2.99), (2, 'WordPress Pro', 6.99), (3, 'VPS 2', 19.99),
                            (4, 'VPS 4', 34.99);
CREATE TABLE secret_notes (id INTEGER PRIMARY KEY, title TEXT, secret TEXT);
INSERT INTO secret_notes VALUES (1, 'Dummy API key', 'LAB-KEY-0000-NOT-REAL'),
                                (2, 'Admin note', 'LAB-FLAG{union-select-reached-this-table}');
"""

# Each scenario: the vulnerable query (input pasted into the SQL text) and the secure one (input as a parameter)
SCENARIOS: Dict[str, Dict[str, Any]] = {
    "user_lookup": {
        "title": "Account lookup by username",
        "vulnerable": "SELECT id, username, role FROM users WHERE username = '{value}'",
        "secure": "SELECT id, username, role FROM users WHERE username = ?",
        "params": lambda v: (v,),
        "presets": {
            "Normal user (alice)": "alice",
            "Name with an apostrophe (o'brien)": "o'brien",
            "Tautology: ' OR '1'='1": "' OR '1'='1",
            "UNION SELECT from another table": "' UNION SELECT id, title, secret FROM secret_notes--",
        },
    },
    "login_check": {
        "title": "Login check (username + a wrong dummy password)",
        "vulnerable": "SELECT id, username, role FROM users WHERE username = '{value}' "
                      f"AND password_hash = '{WRONG_PASSWORD_HASH}'",
        "secure": "SELECT id, username, role FROM users WHERE username = ? AND password_hash = ?",
        "params": lambda v: (v, WRONG_PASSWORD_HASH),
        "presets": {
            "Normal login attempt (alice)": "alice",
            "Comment out the password check: admin'--": "admin'--",
            "Tautology: ' OR 1=1 --": "' OR 1=1 --",
        },
    },
    "product_search": {
        "title": "Product search (LIKE)",
        "vulnerable": "SELECT name, price FROM products WHERE name LIKE '%{value}%'",
        "secure": "SELECT name, price FROM products WHERE name LIKE '%' || ? || '%'",
        "params": lambda v: (v,),
        "presets": {
            "Normal search (VPS)": "VPS",
            "UNION SELECT secrets": "' UNION SELECT title, secret FROM secret_notes--",
            "Read the schema catalog": "' AND 1=2 UNION SELECT name, sql FROM sqlite_master--",
        },
    },
}

_ALLOWED_FUNCTIONS = {
    "lower", "upper", "length", "substr", "substring", "abs", "coalesce", "ifnull", "hex", "typeof", "count", "max",
    "min", "sum", "avg", "total", "group_concat", "replace", "trim", "ltrim", "rtrim", "instr", "like", "glob", "char",
    "unicode", "sqlite_version", "printf", "format", "quote", "round", "nullif", "iif", "concat", "concat_ws",
}


def _authorizer(action, arg1, arg2, db_name, trigger):
    if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ):
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_FUNCTION and (arg2 or "").lower() in _ALLOWED_FUNCTIONS:
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def _sandbox() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.executescript(SEED)  # our own constant seed, never user input
    conn.execute("PRAGMA temp_store = MEMORY")  # sorts and temp b-trees stay in RAM: no temp files on disk
    conn.execute("PRAGMA query_only = ON")
    conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 1_000)  # no value (or row) longer than 1 KB: bounds memory per row
    conn.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
    conn.set_authorizer(_authorizer)
    deadline = time.monotonic() + LAB_TIMEOUT_SECONDS
    steps = itertools.count(1)  # an instruction budget bounds memory too (a big cross-join sort), unlike time alone
    conn.set_progress_handler(
        lambda: int(next(steps) * 10_000 > MAX_VM_INSTRUCTIONS or time.monotonic() > deadline), 10_000)
    return conn


def _run(sql: str, params: Tuple = ()) -> Dict[str, Any]:
    conn = _sandbox()
    try:
        cur = conn.execute(sql, params)  # a single statement: the driver rejects a second one
        return {"columns": [d[0] for d in cur.description or []],
                "rows": [list(r) for r in cur.fetchmany(MAX_ROWS)], "error": ""}
    except (sqlite3.Error, ValueError, OverflowError) as exc:
        return {"columns": [], "rows": [], "error": f"{type(exc).__name__}: {exc}"}
    finally:
        conn.close()


@dataclass
class LabResult:
    scenario: str
    value: str
    detection: Optional[sqli_detector.Detection]
    executed: bool
    vulnerable_sql: str
    vulnerable: Dict[str, Any]
    secure_sql: str
    secure_params: Tuple
    secure: Dict[str, Any]
    event_type: Optional[str]  # what was logged (source='lab'), or None for a benign run
    severity: Optional[str]
    verdict: str


def run_lab(scenario: str, value: str, db=None) -> LabResult:
    """Runs one input through the vulnerable and the secure implementation of `scenario` in the sandbox, compares
    them, and logs one lab event to `db` (a SecurityDB) when there is something to report."""
    spec = SCENARIOS[scenario]
    value = value[:MAX_INPUT_CHARS]
    detection = sqli_detector.inspect(value)
    vulnerable_sql = spec["vulnerable"].replace("{value}", value)  # deliberately vulnerable: input pasted into SQL
    params = spec["params"](value)
    empty = {"columns": [], "rows": [], "error": ""}

    if detection and detection.severity == "Critical":
        event_type, severity = "suspicious_syntax", "Critical"
        verdict = ("Refused: the detector rates this input Critical (destructive or system-level SQL), so the lab "
                   "does not run it. " + detection.reason)
        result = LabResult(scenario, value, detection, False, vulnerable_sql, empty, spec["secure"], params, empty,
                           event_type, severity, verdict)
    else:
        vulnerable, secure = _run(vulnerable_sql), _run(spec["secure"], params)
        differs = (vulnerable["columns"], vulnerable["rows"]) != (secure["columns"], secure["rows"])
        # Confirm only when the input changed the query's token structure: "o''brien" differs merely because
        # SQL reads '' inside the literal as one quote, which is not an injection
        kinds = [t.kind for t in sqli_detector.tokenize(vulnerable_sql)]
        structure_changed = kinds != [t.kind for t in sqli_detector.tokenize(spec["vulnerable"].replace("{value}", "x"))]
        if not vulnerable["error"] and differs and not structure_changed:
            event_type, severity = (("suspicious_syntax", detection.severity) if detection else (None, None))
            verdict = ("The results differ only because the vulnerable code reads '' inside the string as one quote; "
                       "the input stayed inside the string literal, so the query's logic did not change. "
                       "No injection is confirmed.")
        elif not vulnerable["error"] and differs:
            event_type, severity = "confirmed_vulnerability", "Critical"
            verdict = (f"Confirmed in the sandbox: the vulnerable query returned {len(vulnerable['rows'])} row(s), the "
                       f"parameterized query {len(secure['rows'])}. The input changed the vulnerable query's logic; "
                       "the parameterized query treated it as plain text.")
        elif vulnerable["error"] and not secure["error"]:
            event_type, severity = "db_error", detection.severity if detection else "Medium"
            blocked = "not authorized" in vulnerable["error"] or "interrupted" in vulnerable["error"]
            verdict = (f"The vulnerable query failed ({vulnerable['error']}): the input broke out of the SQL text, so "
                       "this code is injectable" + (" (the sandbox stopped the call)" if blocked else "")
                       + ". The parameterized query ran normally.")
        elif detection:
            event_type, severity = "suspicious_syntax", detection.severity
            verdict = ("Suspicious SQL detected, but both implementations returned the same result here, so no "
                       "manipulation is confirmed. " + detection.reason)
        else:
            event_type, severity = None, None
            verdict = "No SQL injection indicator, and both implementations returned the same result."
        result = LabResult(scenario, value, detection, True, vulnerable_sql, vulnerable, spec["secure"], params, secure,
                           event_type, severity, verdict)

    if db is not None and event_type:
        db.log_sqli_event(
            LAB_IP, f"lab/{scenario}", "value", event_type, severity, verdict[:500],
            ",".join(detection.indicators) if detection else "", detection.fingerprint if detection else "",
            detection.excerpt if detection else value[:80], "CyberShield educational lab", source="lab",
        )
    return result


def preset_inputs(scenario: str) -> List[Tuple[str, str]]:
    return list(SCENARIOS[scenario]["presets"].items())
