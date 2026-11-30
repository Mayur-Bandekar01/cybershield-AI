"""XSS module end to end: website monitoring (target_site.py), the shared database alerts/blocks, and the lab.
Run: python -m unittest tests.test_xss_integration   (or pytest)"""
import sqlite3
import tempfile
import unittest
from pathlib import Path

import target_site
from src import xss_lab
from src.database import SecurityDB
from tests.test_sql_injection import ATTACKER, OTHER, PASSWORD_MARKER, PROTECTED, SiteTest

SCRIPT = "<script>alert(1)</script>"
ALL_STATUSES = ["open", "dismissed", "blocked", "unblocked"]


class TestXSSWebsite(SiteTest):
    def xss_events(self):
        return self.db.get_injection_events("xss", "live")

    def test_search_xss_is_logged_alerted_and_shown_escaped(self):
        code, page = self.search(SCRIPT)
        self.assertEqual(code, 200)  # answered normally, not executed or blocked
        self.assertNotIn(SCRIPT, page)
        self.assertIn("&lt;script&gt;", page)
        [ev] = self.xss_events()
        self.assertEqual((ev["ip"], ev["endpoint"], ev["field"], ev["event_type"], ev["severity"]),
                         (ATTACKER, "/search", "q", "suspicious_xss", "Critical"))
        self.assertIn("TestAgent", ev["user_agent"])
        self.assertTrue(ev["fingerprint"] and ev["reason"] and len(ev["excerpt"]) <= 83)
        [alert] = self.db.get_injection_alerts("xss", ["open"])
        self.assertEqual(alert["ip"], ATTACKER)

    def test_login_username_checked_password_never(self):
        self.assertEqual(self.login("<img src=x onerror=alert(1)>", password=SCRIPT + PASSWORD_MARKER), 401)
        [ev] = self.xss_events()
        self.assertEqual((ev["endpoint"], ev["field"]), ("/login", "username"))
        with sqlite3.connect(self.db.db_path) as conn:
            for (table,) in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall():
                for row in conn.execute(f"SELECT * FROM {table}"):
                    self.assertNotIn(PASSWORD_MARKER, " ".join(map(str, row)), table)

    def test_benign_inputs_do_not_alert(self):
        for value in ("a < b", "Tom & Jerry", "O'Brien", "VPS", "turn the lights on=off", "x > 5"):
            self.login(value)
            self.search(value)
        self.assertEqual(self.xss_events(), [])

    def test_repeated_attempts_logged_once_per_episode(self):
        payloads = [SCRIPT, "<svg onload=alert(1)>", "<a href='javascript:alert(1)'>x</a>", "<img src=x onerror=x>"]
        for p in payloads:
            self.search(p)
        types = [e["event_type"] for e in self.xss_events()]
        self.assertEqual(types.count("suspicious_xss"), 4)
        self.assertEqual(types.count("repeated_xss_attempts"), 1)
        [alert] = self.db.get_injection_alerts("xss", ["open"])
        self.assertEqual((alert["events"], alert["repeated"], alert["max_severity"]), (4, 1, "Critical"))

    def test_never_blocks_automatically_then_owner_block_is_enforced(self):
        for _ in range(6):
            self.search(SCRIPT)
        self.assertEqual(self.search("VPS")[0], 200)
        self.db.injection_block_ip("xss", ATTACKER)
        self.assertEqual(self.search("VPS")[0], 403)
        self.assertEqual(self.login("admin", "admin@123"), 403)
        self.assertEqual(self.search("VPS", ip=OTHER)[0], 200)  # only that IP
        self.assertEqual(self.db.set_injection_alert_status("xss", ATTACKER, "blocked", "unblocked"), 1)
        self.assertEqual(self.search("VPS")[0], 200)

    def test_protected_ip_is_never_refused(self):
        self.search(SCRIPT, ip=PROTECTED)
        self.db.injection_block_ip("xss", PROTECTED)
        self.assertFalse(target_site.is_blocked(PROTECTED))
        self.assertEqual(self.search("VPS", ip=PROTECTED)[0], 200)

    def test_kinds_stay_separate(self):
        self.search(SCRIPT)
        self.assertEqual(self.db.get_sqli_alerts(ALL_STATUSES), [])  # no SQL injection alert for pure HTML
        self.db.sqli_block_ip(ATTACKER)
        self.db.injection_block_ip("xss", ATTACKER)
        self.db.set_injection_alert_status("xss", ATTACKER, "blocked", "unblocked")
        self.assertEqual(self.search("VPS")[0], 403)  # the SQL injection block still holds
        self.db.clear_injection_history("xss", "live")
        self.assertEqual(self.xss_events(), [])
        self.assertTrue(self.db.is_web_blocked(ATTACKER))

    def test_sql_injection_still_detected(self):
        self.login("admin'--")
        self.assertEqual(len(self.db.get_sqli_events("live")), 1)
        self.assertEqual(self.xss_events(), [])

    def test_failed_xss_check_still_answers(self):
        saved = target_site.INJECTION_CHECKS["xss"]["detector"]
        target_site.INJECTION_CHECKS["xss"]["detector"] = None  # .inspect raises AttributeError
        try:
            self.assertEqual(self.login("admin'--"), 401)
            self.assertEqual(self.search(SCRIPT)[0], 200)
        finally:
            target_site.INJECTION_CHECKS["xss"]["detector"] = saved
        self.assertEqual(len(self.db.get_sqli_events("live")), 1)  # the other check still ran


class TestXSSLab(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.db = SecurityDB(Path(self.tmp.name) / "lab.db")

    def tearDown(self):
        self.tmp.cleanup()

    def test_script_confirmed_only_in_lab(self):
        r = xss_lab.run_lab("search_results", SCRIPT, self.db)
        self.assertEqual((r.event_type, r.severity), ("confirmed_xss", "Critical"))
        self.assertIn("<script>", r.vulnerable_html)
        self.assertNotIn("<script>", r.secure_html)
        self.assertTrue(r.secure_safe)
        [ev] = self.db.get_injection_events("xss", "lab")
        self.assertEqual((ev["ip"], ev["source"], ev["endpoint"]), (xss_lab.LAB_IP, "lab", "lab/search_results"))
        self.assertEqual(self.db.get_injection_events("xss", "live"), [])
        self.assertEqual(self.db.get_injection_alerts("xss", ALL_STATUSES), [])  # the lab never alerts or blocks

    def test_attribute_breakout_and_javascript_link_confirmed(self):
        for scenario, value in (("search_box", '" autofocus onfocus="alert(1)'),
                                ("profile_link", "javascript:alert(1)"),
                                ("profile_link", "JaVa\tScRiPt:alert(1)"),
                                ("profile_link", 'https://x.example" onmouseover="alert(1)')):
            r = xss_lab.run_lab(scenario, value)
            self.assertEqual(r.event_type, "confirmed_xss", (scenario, value))
            self.assertTrue(r.secure_safe, (scenario, value))
        self.assertIn('href="#"', xss_lab.run_lab("profile_link", "javascript:alert(1)").secure_html)

    def test_html_injection_without_script_is_not_confirmed(self):
        r = xss_lab.run_lab("search_results", "<b>cheapest</b>")
        self.assertEqual(r.event_type, "suspicious_xss")
        self.assertEqual(r.added, ["<b>", "</b>"])

    def test_only_markup_a_browser_would_run_is_confirmed(self):
        for value in ("<p onfoo=alert(1)>x</p>", "<p online>x</p>", "<img src=x onerror=>",
                      "<noscript><img src=x onerror=alert(1)></noscript>", '<iframe srcdoc="hello"></iframe>',
                      '<a href="data:text/html,hi">x</a>'):
            r = xss_lab.run_lab("search_results", value)
            self.assertEqual(r.event_type, "suspicious_xss", value)
        for value in ('<iframe srcdoc="&lt;script&gt;alert(1)&lt;/script&gt;"></iframe>',
                      '<noscript><p title="</noscript><img src=x onerror=alert(1)>"></noscript>',
                      "<svg><a href='java&#9;script:alert(1)'>x</a></svg>"):
            r = xss_lab.run_lab("search_results", value)
            self.assertEqual(r.event_type, "confirmed_xss", value)

    def test_markup_kept_as_text_is_not_confirmed(self):
        r = xss_lab.run_lab("profile_link", SCRIPT)  # inside a quoted attribute, so the structure is unchanged
        self.assertEqual((r.event_type, r.added), ("suspicious_xss", []))
        self.assertNotIn("Confirmed", r.verdict)

    def test_benign_inputs_log_nothing(self):
        for scenario, value in (("search_results", "a < b"), ("search_box", "O'Brien"),
                                ("profile_link", "https://example.com/?a=1&b=2")):
            r = xss_lab.run_lab(scenario, value, self.db)
            self.assertIsNone(r.event_type, (scenario, value))
            self.assertTrue(r.secure_safe)
        self.assertEqual(self.db.get_injection_events("xss", "lab"), [])

    def test_every_preset_keeps_the_secure_version_safe(self):
        for scenario in xss_lab.SCENARIOS:
            for name, value in xss_lab.preset_inputs(scenario):
                self.assertTrue(xss_lab.run_lab(scenario, value).secure_safe, (scenario, name))

    def test_input_is_capped(self):
        r = xss_lab.run_lab("search_results", "a" * 1000)
        self.assertEqual(len(r.value), xss_lab.MAX_INPUT_CHARS)

    def test_clearing_lab_keeps_live_events(self):
        self.db.log_injection_event("xss", ATTACKER, "/search", "q", "suspicious_xss", "Critical", "r")
        xss_lab.run_lab("search_results", SCRIPT, self.db)
        self.db.clear_injection_history("xss", "lab")
        self.assertEqual(self.db.get_injection_events("xss", "lab"), [])
        self.assertEqual(len(self.db.get_injection_events("xss", "live")), 1)


if __name__ == "__main__":
    unittest.main()
