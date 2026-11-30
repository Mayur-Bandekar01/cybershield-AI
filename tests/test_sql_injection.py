"""Regression tests for SQL injection detection and response. Run: python -m unittest discover -s tests -v

Each test uses its own throwaway SecurityDB; the website runs on a random local port. Visitor IPs come from the
CF-Connecting-IP header (trusted only from 127.0.0.1, as behind the tunnel) and use RFC 5737 documentation ranges.
"""
import http.client
import sqlite3
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from urllib.parse import quote, urlencode

import target_site
from src import sqli_detector, sqli_lab
from src.database import SecurityDB

ATTACKER, OTHER, PROTECTED = "203.0.113.50", "203.0.113.51", "198.51.100.7"
PASSWORD_MARKER = "pw-marker-7f3a"

ATTACKS = {  # value -> expected minimum severity
    "admin'--": "High",
    "' OR '1'='1": "High",
    "' OR 1=1 --": "High",
    "1 OR 1=1": "High",
    "' UNION SELECT username, password FROM users--": "High",
    "'; DROP TABLE users--": "Critical",
    "1; DELETE FROM accounts": "Critical",
    "' AND SLEEP(5)--": "High",
    "1' AND (SELECT COUNT(*) FROM sqlite_master)>0--": "High",
    "%27%20OR%20%271%27%3D%271": "High",  # URL-encoded
    "' UN/**/ION SEL/**/ECT 1,2--": "High",  # keywords split by comments
    "\uff07 OR \uff071\uff07=\uff071": "High",  # fullwidth quotes (NFKC)
    "' AND 1=2 UNION SELECT name, sql FROM sqlite_master--": "High",
    "' OR username IS NOT NULL --": "High",  # OR + truncation, condition on a real column
    "' UNION SELECT(1) --": "High",
    "admin'\x0cOR\x0c1=1--": "High",  # form feed as whitespace
    "x'; VACUUM INTO '/tmp/x.db' --": "Critical",
    "'='": "Medium", "'<>'": "Medium", "' HAVING 1=1 --": "Medium",
    "admin’—": "High",  # iPhone Smart Punctuation turns admin'-- into admin’—
    "’ or ‘1’=’1": "High", "admin’ – ": "High",  # en dash pasted from Word
    "%27' OR 1 --": "High", "&#39;' OR 1 --": "High",  # a real quote next to an encoded one
}
BENIGN = [
    "admin", "O'Brien", "o'brien", "it's a select few", "Let's go; select a plan", "Meeting at 5; delete old files",
    "union select committee", "I need sleep (8 hours)", "50% off", "VPS", "Dedicated", "rock 'n' roll",
    "user@example.com", "John Smith-Jones", "C:\\Program Files", "100 GB SSD", "\"quoted name\"", "drop-shipping store",
    "WordPress Pro", "Q&A forum", "", "   ",
    "I can't decide between plan 1 or 2", "don't know, plan 3 or 4 maybe", "cheap; select (best plan)",
    "O’Brien", "Plans — VPS", "Tom’s “best” plan — cheap", "can’t login — help",
    "I can’t decide between plan 1 or 2 — help", "it’s 1 or 2—whichever", "2019–2020",
]
RANK = {s: i for i, s in enumerate(sqli_detector.SEVERITY_ORDER)}


class SiteTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        cls.saved = {k: getattr(target_site, k) for k in ("db", "DESKTOP_ALERTS", "PROTECTED_IPS", "TRUST_PROXY_HEADERS")}
        target_site.DESKTOP_ALERTS = False
        target_site.PROTECTED_IPS = {"127.0.0.1", "::1", PROTECTED}
        target_site.TRUST_PROXY_HEADERS = True
        target_site.print = lambda *a, **k: None  # keep test output clean
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), target_site.LoginHandler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        for k, v in cls.saved.items():
            setattr(target_site, k, v)
        del target_site.print
        cls.tmp.cleanup()

    def setUp(self):
        self.db = SecurityDB(Path(self.tmp.name) / f"{self.id().rsplit('.', 1)[-1]}.db")
        target_site.db = self.db

    def request(self, method, path, ip=ATTACKER, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=10)
        headers = {"CF-Connecting-IP": ip, "User-Agent": "Mozilla/5.0 (Windows NT 10.0) TestAgent"}
        if body is not None:
            body = urlencode(body)
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        result = resp.status, resp.read().decode()
        conn.close()
        return result

    def login(self, username, password="wrong", ip=ATTACKER):
        return self.request("POST", "/login", ip, {"username": username, "password": password})[0]

    def search(self, q, ip=ATTACKER):
        return self.request("GET", "/search?q=" + quote(q), ip)

    def live_events(self):
        return self.db.get_sqli_events("live")


class TestWebsite(SiteTest):
    def test_normal_login_and_search(self):
        self.assertEqual(self.login("admin", "admin@123"), 200)
        self.assertEqual(self.login("alice", "nope"), 401)
        code, page = self.search("VPS")
        self.assertEqual(code, 200)
        self.assertIn("2 plan(s) found", page)
        self.assertEqual(self.live_events(), [])
        self.assertEqual(self.db.get_sqli_alerts(["open"]), [])

    def test_login_injection_is_logged_with_context(self):
        code = self.login("admin'--", password=PASSWORD_MARKER)
        self.assertEqual(code, 401)  # the attacker sees the ordinary wrong-password reply
        [ev] = self.live_events()
        self.assertEqual((ev["ip"], ev["endpoint"], ev["field"], ev["event_type"]),
                         (ATTACKER, "/login", "username", "suspicious_syntax"))
        self.assertEqual(ev["severity"], "High")
        self.assertIn("comment_truncation", ev["indicators"])
        self.assertIn("TestAgent", ev["user_agent"])
        self.assertTrue(ev["ts"].endswith("+00:00"))  # UTC
        self.assertTrue(ev["fingerprint"] and ev["excerpt"] and ev["reason"])
        [alert] = self.db.get_sqli_alerts(["open"])
        self.assertEqual(alert["ip"], ATTACKER)

    def test_post_to_other_paths_is_not_a_login(self):
        code, _ = self.request("POST", "/search", body={"username": "admin'--", "password": "x"})
        self.assertEqual(code, 404)
        self.assertEqual(self.live_events(), [])
        self.assertEqual(self.db.get_recent_login_attempts(), [])
        self.assertEqual(self.request("POST", "/login?next=/", body={"username": "admin", "password": "admin@123"})[0], 200)

    def test_password_is_never_inspected_or_stored(self):
        self.login("bob", password="' OR 1=1 -- " + PASSWORD_MARKER)
        self.assertEqual(self.live_events(), [])
        with sqlite3.connect(self.db.db_path) as conn:
            for (table,) in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall():
                for row in conn.execute(f"SELECT * FROM {table}"):
                    self.assertNotIn(PASSWORD_MARKER, " ".join(map(str, row)), table)

    def test_search_stays_parameterized(self):
        for payload in ("' OR '1'='1", "' UNION SELECT name, description, price FROM plans--", "%", "_"):
            code, page = self.search(payload)
            self.assertEqual(code, 200)
            self.assertIn("No plans match", page, payload)  # the payload is plain text, never part of the SQL
            self.assertNotIn("<script", page)
        self.assertEqual(self.search("VPS")[0], 200)  # the catalog is intact
        self.assertEqual(len(target_site.search_plans("")), 6)

    def test_search_output_is_escaped(self):
        code, page = self.search("<script>alert(1)</script>")
        self.assertEqual(code, 200)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)

    def test_benign_inputs_do_not_alert(self):
        for value in ("O'Brien", "rock 'n' roll", "50% off", "it's a select few"):
            self.login(value)
            self.search(value)
        self.assertEqual(self.live_events(), [])

    def test_ip_identification(self):
        self.login("' OR 1=1 --", ip=ATTACKER)
        self.search("' UNION SELECT 1,2,3--", ip=OTHER)
        stats = {s["ip"]: s for s in self.db.get_sqli_stats_by_ip()}
        self.assertEqual(set(stats), {ATTACKER, OTHER})
        self.assertEqual(stats[ATTACKER]["endpoints"], "/login")
        self.assertEqual(stats[OTHER]["endpoints"], "/search")

    def test_repeated_attempts_logged_once_per_episode(self):
        for p in ("admin'--", "' OR 1=1 --", "' UNION SELECT 1--", "x' OR 'a'='a"):
            self.login(p)
        types = [e["event_type"] for e in self.live_events()]
        self.assertEqual(types.count("suspicious_syntax"), 4)
        self.assertEqual(types.count("repeated_attempts"), 1)
        [alert] = self.db.get_sqli_alerts(["open"])
        self.assertEqual((alert["events"], alert["repeated"]), (4, 1))
        # an injection attempt is still a wrong password, so brute-force detection also sees it (by design)
        self.assertEqual(len(self.db.get_web_alerts(["open"])), 1)

    def test_repeated_episode_keeps_high_severity_and_clean_endpoints(self):
        self.login("'-'")  # Medium-only inputs, on two endpoints
        self.search("'<>'")
        self.login("' HAVING 1=1 --")
        self.search("'='")  # an update after the episode became repeated
        [alert] = self.db.get_sqli_alerts(["open"])
        self.assertEqual((alert["events"], alert["repeated"], alert["max_severity"]), (4, 1, "High"))
        [rep] = [e for e in self.live_events() if e["event_type"] == "repeated_attempts"]
        self.assertIn(rep["endpoint"], ("/login", "/search"))  # one endpoint, not a joined list
        [stats] = self.db.get_sqli_stats_by_ip()
        self.assertEqual(sorted(stats["endpoints"].split(",")), ["/login", "/search"])

    def test_scoped_ipv6_is_one_address(self):
        self.search("' OR '1'='1", ip="2001:db8::5%eth0")
        self.assertEqual(self.live_events()[0]["ip"], "2001:db8::5")
        self.db.sqli_block_ip("2001:db8::5")
        self.assertEqual(self.search("VPS", ip="2001:db8::5%eth0")[0], 403)

    def test_never_blocks_automatically(self):
        for _ in range(8):
            self.login("admin'--")
        self.assertFalse(self.db.is_web_blocked(ATTACKER))
        self.assertEqual(self.search("VPS")[0], 200)

    def test_block_dismiss_unblock(self):
        self.search("' OR '1'='1")
        self.db.sqli_block_ip(ATTACKER)
        self.assertEqual(self.search("VPS")[0], 403)
        self.assertEqual(self.login("admin", "admin@123"), 403)
        self.assertEqual(self.search("VPS", ip=OTHER)[0], 200)  # only that IP
        self.db.sqli_block_ip(ATTACKER)  # idempotent
        self.assertEqual(len(self.db.get_sqli_alerts(["blocked"])), 1)

        self.assertEqual(self.db.set_sqli_alert_status(ATTACKER, "blocked", "unblocked"), 1)
        self.assertEqual(self.search("VPS")[0], 200)

        self.search("' OR '1'='1")  # a new episode opens a new alert
        [alert] = self.db.get_sqli_alerts(["open"])
        self.assertEqual(alert["events"], 1)
        self.assertEqual(self.db.set_sqli_alert_status(ATTACKER, "open", "dismissed"), 1)
        self.assertEqual(self.db.get_sqli_alerts(["open"]), [])
        self.assertFalse(self.db.is_web_blocked(ATTACKER))

    def test_manual_block_without_alert(self):
        self.db.sqli_block_ip(OTHER, reason="manual")
        self.assertEqual(self.search("VPS", ip=OTHER)[0], 403)

    def test_protected_ip_is_never_refused(self):
        self.login("admin'--", ip=PROTECTED)
        self.db.sqli_block_ip(PROTECTED)  # even if a block were recorded, the site keeps serving it
        self.assertFalse(target_site.is_blocked(PROTECTED))
        self.assertEqual(self.search("VPS", ip=PROTECTED)[0], 200)

    def test_brute_force_still_works_and_stays_separate(self):
        for _ in range(target_site.WEB_BRUTE_FORCE_THRESHOLD):
            self.assertEqual(self.login("admin", "wrong"), 401)
        [web_alert] = self.db.get_web_alerts(["open"])
        self.assertEqual(web_alert["failures"], target_site.WEB_BRUTE_FORCE_THRESHOLD)
        self.assertEqual(self.live_events(), [])  # wrong passwords are not SQL injection events
        self.assertEqual(self.db.get_sqli_alerts(["open"]), [])
        self.db.web_block_ip(ATTACKER)
        self.assertEqual(self.search("VPS")[0], 403)
        self.db.set_web_alert_status(ATTACKER, "blocked", "unblocked")
        self.assertEqual(self.login("admin", "admin@123"), 200)

    def test_sqli_unblock_keeps_brute_force_block(self):
        self.db.web_block_ip(ATTACKER)
        self.db.sqli_block_ip(ATTACKER)
        self.db.set_sqli_alert_status(ATTACKER, "blocked", "unblocked")
        self.assertEqual(self.search("VPS")[0], 403)

    def test_failed_block_check_still_answers(self):
        with mock.patch.object(self.db, "is_web_blocked", side_effect=sqlite3.OperationalError("database is locked")):
            self.assertEqual(self.request("GET", "/")[0], 200)
            self.assertEqual(self.login("admin'--"), 401)
        self.assertEqual(len(self.live_events()), 1)

    def test_database_error_is_logged_not_shown(self):
        saved = target_site.CATALOG_URI
        target_site.CATALOG_URI = (Path(self.tmp.name) / "missing" / "nope.db").as_uri() + "?mode=ro"
        try:
            code, page = self.search("VPS")
        finally:
            target_site.CATALOG_URI = saved
        self.assertEqual(code, 500)
        self.assertIn("temporarily unavailable", page)
        self.assertNotIn("OperationalError", page)
        [ev] = self.live_events()
        self.assertEqual((ev["event_type"], ev["endpoint"]), ("db_error", "/search"))
        self.assertEqual(self.db.get_sqli_alerts(["open"]), [])  # errors alone don't open alerts

    def test_clear_history_keeps_blocks_and_lab_events(self):
        self.search("' OR '1'='1")
        self.search("' OR '1'='1", ip=OTHER)
        self.db.sqli_block_ip(OTHER)
        sqli_lab.run_lab("user_lookup", "' OR '1'='1", self.db)
        self.db.clear_sqli_history("live")
        self.assertEqual(self.live_events(), [])
        self.assertEqual(self.db.get_sqli_alerts(["open"]), [])
        self.assertTrue(self.db.is_web_blocked(OTHER))
        self.assertEqual(len(self.db.get_sqli_events("lab")), 1)


class TestDetector(unittest.TestCase):
    def test_attack_payloads_detected(self):
        for value, minimum in ATTACKS.items():
            d = sqli_detector.inspect(value)
            self.assertIsNotNone(d, value)
            self.assertGreaterEqual(RANK[d.severity], RANK[minimum], f"{value}: {d.severity} {d.indicators}")
            self.assertLessEqual(len(d.excerpt), 83)

    def test_benign_inputs_not_flagged(self):
        for value in BENIGN:
            self.assertIsNone(sqli_detector.inspect(value), value)

    def test_fingerprint_groups_payload_shapes(self):
        a, b = sqli_detector.inspect("' OR 1=1 --"), sqli_detector.inspect("' or 1=1 --")
        self.assertEqual(a.fingerprint, sqli_detector.inspect("' OR 1=1 --").fingerprint)  # same payload
        self.assertEqual(a.fingerprint.split(":")[0], b.fingerprint.split(":")[0])  # same shape, other spelling
        self.assertNotEqual(a.fingerprint.split(":")[0], sqli_detector.inspect("admin'--").fingerprint.split(":")[0])

    def test_hostile_inputs_are_fast_and_never_go_unlogged(self):
        start = time.perf_counter()
        self.assertIsNotNone(sqli_detector.inspect("' OR 'a' LIKE '" + "%a" * 50 + "b"))  # was a ReDoS freeze
        self.assertLess(time.perf_counter() - start, 1.0)
        self.assertIsNotNone(sqli_detector.inspect("' OR 0x" + "f" * 300 + " = 1 --"))  # was an OverflowError
        self.assertIsNotNone(sqli_detector.inspect("x" * 3000 + "' OR 1=1 --"))  # payload behind padding
        with mock.patch.object(sqli_detector, "_scan", side_effect=RuntimeError):
            d = sqli_detector.inspect("anything")
        self.assertEqual((d.severity, d.indicators), ("Medium", ("analysis_error",)))

    def test_excerpt_is_printable(self):
        d = sqli_detector.inspect("' OR 1=1 --\x00\x1b[31m" + "A" * 500)
        self.assertTrue(d.excerpt.isprintable())
        self.assertLessEqual(len(d.excerpt), 83)


class TestLab(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.db = SecurityDB(Path(self.tmp.name) / "lab.db")

    def tearDown(self):
        self.tmp.cleanup()

    def test_tautology_confirmed_only_in_lab(self):
        r = sqli_lab.run_lab("user_lookup", "' OR '1'='1", self.db)
        self.assertEqual(r.event_type, "confirmed_vulnerability")
        self.assertEqual(len(r.vulnerable["rows"]), 4)
        self.assertEqual(r.secure["rows"], [])  # the parameterized query treats it as a name
        [ev] = self.db.get_sqli_events("lab")
        self.assertEqual((ev["source"], ev["ip"], ev["event_type"]), ("lab", sqli_lab.LAB_IP, "confirmed_vulnerability"))
        self.assertEqual(self.db.get_sqli_events("live"), [])
        self.assertEqual(self.db.get_sqli_alerts(["open", "blocked"]), [])  # lab never alerts or blocks
        self.assertEqual(self.db.get_sqli_stats_by_ip(), [])

    def test_login_bypass_and_union_confirmed(self):
        self.assertEqual(sqli_lab.run_lab("login_check", "admin'--").vulnerable["rows"], [[3, "admin", "administrator"]])
        r = sqli_lab.run_lab("product_search", "' UNION SELECT title, secret FROM secret_notes--")
        self.assertEqual(r.event_type, "confirmed_vulnerability")
        self.assertEqual(r.secure["rows"], [])

    def test_benign_input_same_result(self):
        r = sqli_lab.run_lab("product_search", "VPS", self.db)
        self.assertIsNone(r.event_type)
        self.assertEqual(r.vulnerable["rows"], r.secure["rows"])
        self.assertEqual(self.db.get_sqli_events("lab"), [])

    def test_destructive_input_is_refused(self):
        r = sqli_lab.run_lab("user_lookup", "'; DROP TABLE users--", self.db)
        self.assertFalse(r.executed)
        self.assertEqual(r.severity, "Critical")
        self.assertEqual(self.db.get_sqli_events("lab")[0]["event_type"], "suspicious_syntax")

    def test_sandbox_denies_writes_and_heavy_functions(self):
        for sql in ("DELETE FROM users", "UPDATE users SET role = 'x'", "SELECT randomblob(1000000000)",
                    "ATTACH DATABASE 'x.db' AS x", "PRAGMA table_info(users)", "SELECT load_extension('x')",
                    "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT count(*) FROM c"):
            self.assertTrue(sqli_lab._run(sql)["error"], sql)
        self.assertFalse(Path("x.db").exists())

    def test_sandbox_rejects_stacked_queries(self):
        self.assertTrue(sqli_lab._run("SELECT 1; SELECT 2")["error"])

    def test_escaped_quote_is_not_confirmed(self):
        r = sqli_lab.run_lab("user_lookup", "o''brien", self.db)  # SQL reads '' as one quote: no injection
        self.assertEqual((len(r.vulnerable["rows"]), len(r.secure["rows"])), (1, 0))
        self.assertIsNone(r.event_type)
        self.assertEqual(self.db.get_sqli_events("lab"), [])

    def test_cross_join_is_stopped_quickly(self):
        tables = ", ".join(f"products t{i}" for i in range(12))
        start = time.perf_counter()
        r = sqli_lab.run_lab("product_search", f"' UNION SELECT t0.name||t1.name, t2.price FROM {tables} ORDER BY 1 --")
        self.assertLess(time.perf_counter() - start, 0.5)
        self.assertIn("interrupted", r.vulnerable["error"])

    def test_each_run_starts_fresh(self):
        sqli_lab.run_lab("user_lookup", "' OR '1'='1")
        self.assertEqual(len(sqli_lab._run("SELECT * FROM users")["rows"]), 4)


if __name__ == "__main__":
    unittest.main()
