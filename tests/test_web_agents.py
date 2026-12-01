"""Multi-agent analysis of website attacker IPs (src/web_agents.py). No network: threat intel lookups are stubbed.
Run: python -m unittest tests.test_web_agents   (or pytest)"""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from src.database import SecurityDB
from src.threat_intel import ThreatIntelClient
from src.web_agents import WebIncidentOrchestrator

IP, OTHER, OWN = "203.0.113.90", "203.0.113.91", "127.0.0.1"
SCRIPT = "<script>alert(1)</script>"


def intel(abuse=0):
    return lambda self, ip, resolve_dns=False: {"ip": ip, "source": "stub", "abuse_confidence": abuse,
                                                "total_reports": 3 if abuse else 0, "country": "ZZ", "isp": "Test ISP",
                                                "ptr_domain": ""}


class TestWebAgents(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.db = SecurityDB(Path(self.tmp.name) / "agents.db")
        self.agents = WebIncidentOrchestrator(self.db, protected_ips={OWN})

    def tearDown(self):
        self.tmp.cleanup()

    def xss(self, ip, severity="Critical", n=1):
        for _ in range(n):
            self.db.log_injection_event("xss", ip, "/search", "q", "suspicious_xss", severity, "r", "script_element",
                                        "f", SCRIPT[:80], "UA")

    def investigate(self, ip, kind="xss", abuse=0):
        with mock.patch.object(ThreatIntelClient, "lookup_ip", intel(abuse)):
            return self.agents.investigate(ip, kind)

    def test_seven_agents_run_in_order_and_never_block(self):
        self.xss(IP, n=3)
        inc = self.investigate(IP)
        self.assertEqual([t["agent"][:2] for t in inc.trace], ["1.", "2.", "3.", "4.", "5.", "6.", "7."])
        self.assertIn("3 XSS event(s), worst Critical", inc.trace[0]["finding"])
        self.assertTrue({"patterns", "risk_assessment", "recommendations", "abuse_confidence"} <= set(inc.analysis))
        self.assertFalse(self.db.is_web_blocked(IP))
        self.assertEqual(self.db.get_blocked_ips(), [])

    def test_investigator_raises_one_level_only_with_two_signals(self):
        self.xss(IP, n=3)  # Critical payload + repeated attempts
        inc = self.investigate(IP)
        before, after = inc.investigation["severity_before"], inc.investigation["severity_after"]
        self.assertEqual(["Low", "Medium", "High", "Critical"].index(after) - ["Low", "Medium", "High", "Critical"].index(before), 1)
        self.assertEqual(inc.risk["risk_level"], after)
        self.assertGreaterEqual(len(inc.investigation["signals"]), 2)

        self.xss(OTHER, severity="Medium")  # one Medium probe: nothing to corroborate
        inc = self.investigate(OTHER)
        self.assertEqual(inc.investigation["severity_before"], inc.investigation["severity_after"])

    def test_worst_severity_and_reputation_reach_the_explainable_ai(self):
        self.xss(IP, severity="Medium")
        self.xss(IP, severity="Critical")  # SQL MAX() would pick "Medium" alphabetically
        inc = self.investigate(IP, abuse=90)
        self.assertEqual(inc.patterns["xss"]["max_severity"], "Critical")
        factors = {f.name: f.value for f in inc.decision.ai_decision.factors}
        self.assertEqual(factors["Attack Severity"], "CRITICAL")
        self.assertIn(90, factors.values())  # AbuseIPDB score is read, not 0

    def test_protected_and_blocked_ips_are_noted(self):
        self.xss(OWN)
        self.assertTrue(any("protected" in n for n in self.investigate(OWN).investigation["notes"]))
        self.xss(IP)
        self.db.injection_block_ip("xss", IP)
        inc = self.investigate(IP)
        self.assertEqual(inc.decision.action_type.value, "monitor")
        self.assertIn("already blocked", " ".join(inc.investigation["notes"]))

    def test_report_has_every_section_and_no_payload(self):
        self.xss(IP, n=3)
        report = self.investigate(IP).report
        for part in ("## 1. Threat Intelligence", "## 2. Multi-Agent Investigation", "5. Lead Investigator Agent",
                     "## 3. Explainable AI Analysis", "## 4. Response Steps", "## 5. Mitigation Recommendations",
                     "Content-Security-Policy"):
            self.assertIn(part, report)
        self.assertNotIn(SCRIPT, report)


if __name__ == "__main__":
    unittest.main()
