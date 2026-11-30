"""Complete XSS Implementation Verification Script

This script verifies that all XSS components are properly integrated:
1. Detection engine works
2. Database tables exist and are functional
3. Website integration is active
4. Lab isolation is correct
5. Dashboard can be started
6. Tests pass

Run: python verify_xss_complete.py
"""
import sys
import sqlite3
import tempfile
from pathlib import Path

def colored(text, color):
    """ANSI color output"""
    colors = {"green": "\033[92m", "red": "\033[91m", "yellow": "\033[93m", "reset": "\033[0m"}
    return f"{colors.get(color, '')}{text}{colors['reset']}"

def check(description, func):
    """Run a check and print result"""
    try:
        func()
        print(colored(f"✓ {description}", "green"))
        return True
    except AssertionError as e:
        print(colored(f"✗ {description}: {e}", "red"))
        return False
    except Exception as e:
        print(colored(f"⚠ {description}: {e}", "yellow"))
        return False

def verify_detector():
    """Verify XSS detector module"""
    from src import xss_detector
    
    # Test basic script detection
    det = xss_detector.inspect("<script>alert(1)</script>")
    assert det is not None, "Should detect script tag"
    assert det.severity == "Critical", f"Expected Critical, got {det.severity}"
    assert "script_element" in det.indicators, "Should have script_element indicator"
    
    # Test benign input (no false positive)
    det = xss_detector.inspect("a < b")
    assert det is None, "Should NOT flag 'a < b'"
    
    # Test normalization
    det = xss_detector.inspect("%3Cscript%3Ealert(1)%3C%2Fscript%3E")
    assert det is not None, "Should detect URL-encoded script"
    
    # Test fingerprint format
    det = xss_detector.inspect("<script>alert(1)</script>")
    assert ":" in det.fingerprint, "Fingerprint should have format 'signature:hash'"
    parts = det.fingerprint.split(":")
    assert len(parts) == 2, "Fingerprint should be 'signature:hash'"
    assert len(parts[1]) == 12, "Hash should be 12 hex chars"

def verify_database_schema():
    """Verify database schema has XSS tables"""
    from src.database import SecurityDB
    
    with tempfile.TemporaryDirectory() as tmpdir:
        db = SecurityDB(Path(tmpdir) / "test.db")
        conn = sqlite3.connect(db.db_path)
        
        # Check xss_events table exists
        tables = [row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()]
        assert "xss_events" in tables, "xss_events table missing"
        assert "xss_alerts" in tables, "xss_alerts table missing"
        
        # Check xss_events columns
        cols = [row[1] for row in conn.execute("PRAGMA table_info(xss_events)").fetchall()]
        required = ["id", "ts", "source", "event_type", "ip", "endpoint", "field",
                   "severity", "reason", "indicators", "fingerprint", "excerpt", "user_agent"]
        for col in required:
            assert col in cols, f"xss_events missing column: {col}"
        
        # Check xss_alerts columns
        cols = [row[1] for row in conn.execute("PRAGMA table_info(xss_alerts)").fetchall()]
        required = ["id", "ip", "raised_at", "counted_from", "events", "max_severity",
                   "last_reason", "endpoints", "user_agent", "repeated", "status", "updated_at"]
        for col in required:
            assert col in cols, f"xss_alerts missing column: {col}"
        
        conn.close()

def verify_database_operations():
    """Verify database XSS operations work"""
    from src.database import SecurityDB
    
    with tempfile.TemporaryDirectory() as tmpdir:
        db = SecurityDB(Path(tmpdir) / "test.db")
        
        # Log XSS event
        event_id = db.log_injection_event(
            "xss", "192.168.1.100", "/search", "q", "suspicious_xss",
            "Critical", "script tag detected", "script_tag",
            "T=script:abc123", "<script>alert(1)</script>",
            "Mozilla/5.0", source="live"
        )
        assert event_id > 0, "Event ID should be positive"
        
        # Verify event stored
        events = db.get_injection_events("xss", "live")
        assert len(events) == 1, "Should have 1 event"
        assert events[0]["ip"] == "192.168.1.100"
        assert events[0]["severity"] == "Critical"
        
        # Raise alert
        alert = db.raise_injection_alert_if_due("xss", "192.168.1.100", 1, 300)
        assert alert is not None, "Should create alert"
        assert alert["new"] == True, "Should be new alert"
        
        # Verify alert stored
        alerts = db.get_injection_alerts("xss", ["open"])
        assert len(alerts) == 1, "Should have 1 open alert"
        assert alerts[0]["ip"] == "192.168.1.100"
        
        # Block IP
        db.injection_block_ip("xss", "192.168.1.100")
        
        # Verify blocked
        alerts = db.get_injection_alerts("xss", ["blocked"])
        assert len(alerts) == 1, "Should have 1 blocked alert"
        assert db.is_web_blocked("192.168.1.100"), "IP should be blocked"

def verify_lab_isolation():
    """Verify lab events don't trigger alerts"""
    from src.database import SecurityDB
    from src import xss_lab
    
    with tempfile.TemporaryDirectory() as tmpdir:
        db = SecurityDB(Path(tmpdir) / "test.db")
        
        # Run lab test
        result = xss_lab.run_lab("search_results", "<script>alert('lab')</script>", db)
        
        # Verify lab event logged
        lab_events = db.get_injection_events("xss", "lab")
        assert len(lab_events) == 1, "Should have 1 lab event"
        assert lab_events[0]["ip"] == "lab-sandbox"
        assert lab_events[0]["event_type"] == "confirmed_xss"
        
        # Verify no alert created
        alerts = db.get_injection_alerts("xss", ["open", "blocked"])
        assert len(alerts) == 0, "Lab should not create alerts"
        
        # Verify not blocked
        assert not db.is_web_blocked("lab-sandbox"), "Lab IP should not be blocked"
        
        # Verify live events separate
        live_events = db.get_injection_events("xss", "live")
        assert len(live_events) == 0, "Lab events should not appear in live"

def verify_lab_scenarios():
    """Verify all lab scenarios work"""
    from src import xss_lab
    
    for scenario in xss_lab.SCENARIOS:
        # Get presets
        presets = xss_lab.preset_inputs(scenario)
        assert len(presets) > 0, f"Scenario {scenario} should have presets"
        
        # Test first preset
        name, value = presets[0]
        result = xss_lab.run_lab(scenario, value)
        assert result is not None, f"Lab run failed for {scenario}"
        assert result.secure_safe, f"Secure version should be safe for {scenario}"

def verify_target_site_integration():
    """Verify target_site.py has XSS checks"""
    import target_site
    
    # Check INJECTION_CHECKS has xss
    assert "xss" in target_site.INJECTION_CHECKS, "target_site.py missing XSS in INJECTION_CHECKS"
    
    # Check detector is set
    xss_check = target_site.INJECTION_CHECKS["xss"]
    assert xss_check["detector"] is not None, "XSS detector not set in target_site"
    assert xss_check["event"] == "suspicious_xss", "Wrong event type"
    assert xss_check["name"] == "XSS", "Wrong name"
    
    # Verify detector function exists
    from src import xss_detector
    assert xss_check["detector"] is xss_detector, "Should use xss_detector module"

def verify_cross_module_blocking():
    """Verify XSS blocking works with other modules"""
    from src.database import SecurityDB
    
    with tempfile.TemporaryDirectory() as tmpdir:
        db = SecurityDB(Path(tmpdir) / "test.db")
        
        # Block IP on XSS page
        db.injection_block_ip("xss", "192.168.1.100")
        
        # Verify is_web_blocked returns True
        assert db.is_web_blocked("192.168.1.100"), "Should be blocked via xss_alerts"
        
        # Block same IP on SQLi page (redundant but allowed)
        db.sqli_block_ip("192.168.1.100")
        
        # Still blocked
        assert db.is_web_blocked("192.168.1.100"), "Should still be blocked"
        
        # Unblock from XSS page
        db.set_injection_alert_status("xss", "192.168.1.100", "blocked", "unblocked")
        
        # Still blocked (SQLi block remains)
        assert db.is_web_blocked("192.168.1.100"), "Should still be blocked (sqli_alerts)"
        
        # Unblock from SQLi page
        db.set_sqli_alert_status("192.168.1.100", "blocked", "unblocked")
        
        # Now not blocked
        assert not db.is_web_blocked("192.168.1.100"), "Should not be blocked anymore"

def verify_tests_exist():
    """Verify test files exist and have tests"""
    test_files = [
        Path("tests/test_xss.py"),
        Path("tests/test_xss_integration.py")
    ]
    
    for test_file in test_files:
        assert test_file.exists(), f"Test file missing: {test_file}"
        content = test_file.read_text()
        assert "def test_" in content, f"No tests found in {test_file}"
        assert "import pytest" in content or "import unittest" in content, \
            f"No test framework import in {test_file}"

def verify_dashboard_pages():
    """Verify dashboard has XSS page registered"""
    # Import without running
    import app
    
    # Check INJECTION_PAGES has xss
    assert "xss" in app.INJECTION_PAGES, "app.py missing XSS in INJECTION_PAGES"
    
    xss_spec = app.INJECTION_PAGES["xss"]
    assert xss_spec["label"] == "XSS"
    assert xss_spec["title"] == "XSS"
    assert xss_spec["icon"] == "📜"

def verify_documentation():
    """Verify documentation files exist"""
    docs = [
        "XSS_DASHBOARD_GUIDE.md",
        "XSS_DEMO_GUIDE.md",
        "XSS_IMPLEMENTATION_SUMMARY.md"
    ]
    
    for doc in docs:
        path = Path(doc)
        assert path.exists(), f"Documentation missing: {doc}"
        content = path.read_text()
        assert len(content) > 1000, f"{doc} seems too short"

def run_pytest():
    """Run pytest on XSS tests"""
    import subprocess
    result = subprocess.run(
        ["python", "-m", "pytest", "tests/test_xss.py", "tests/test_xss_integration.py",
         "-v", "--tb=short"],
        capture_output=True, text=True, timeout=60
    )
    assert result.returncode == 0, f"Tests failed:\n{result.stdout}\n{result.stderr}"
    
    # Count passed tests
    output = result.stdout
    if "passed" in output:
        # Extract test count
        import re
        match = re.search(r"(\d+) passed", output)
        if match:
            count = int(match.group(1))
            assert count >= 158, f"Expected at least 158 tests, got {count}"

def main():
    print("=" * 70)
    print("CyberShield AI — XSS Implementation Verification")
    print("=" * 70)
    print()
    
    checks = [
        ("XSS detector module works", verify_detector),
        ("Database schema includes XSS tables", verify_database_schema),
        ("Database XSS operations work", verify_database_operations),
        ("Lab isolation is correct", verify_lab_isolation),
        ("All lab scenarios work", verify_lab_scenarios),
        ("Target website has XSS integration", verify_target_site_integration),
        ("Cross-module blocking works", verify_cross_module_blocking),
        ("Test files exist", verify_tests_exist),
        ("Dashboard has XSS page", verify_dashboard_pages),
        ("Documentation exists", verify_documentation),
    ]
    
    results = []
    for desc, func in checks:
        results.append(check(desc, func))
    
    print()
    print("-" * 70)
    
    # Optional: Run pytest (can be slow)
    print("\nRunning pytest (this may take 30-60 seconds)...")
    pytest_passed = check("All XSS tests pass", run_pytest)
    results.append(pytest_passed)
    
    print()
    print("=" * 70)
    passed = sum(results)
    total = len(results)
    
    if passed == total:
        print(colored(f"✓ ALL CHECKS PASSED ({passed}/{total})", "green"))
        print()
        print("XSS Implementation Status: ✅ COMPLETE AND VERIFIED")
        print()
        print("Next Steps:")
        print("  1. Start target website:  python target_site.py")
        print("  2. Start dashboard:       streamlit run app.py")
        print("  3. Navigate to:           http://localhost:8501/xss")
        print("  4. Run demonstrations:    See XSS_DEMO_GUIDE.md")
        return 0
    else:
        print(colored(f"✗ SOME CHECKS FAILED ({passed}/{total})", "red"))
        print()
        print("Review the errors above and fix issues before proceeding.")
        return 1

if __name__ == "__main__":
    sys.exit(main())
