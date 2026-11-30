"""Tests for the Stage 1 XSS detector (src/xss_detector.py). Run: python -m unittest discover -s tests -v

Payloads are plain strings handed to the detector. Nothing here renders or executes them.
"""
import ast
import time
import unittest
from pathlib import Path
from unittest import mock

from src import sqli_detector, xss_detector

RANK = {s: i for i, s in enumerate(xss_detector.SEVERITY_ORDER)}

CRITICAL = {
    "<script>alert(1)</script>": "script_element",
    "<script src=//example.invalid/x.js></script>": "script_element",
    "<<script>alert(1)//<</script>": "script_element",
    "<img src=x onerror=alert(1)>": "event_handler",
    "<img src=x onerror=&#x61;lert(1)>": "event_handler",  # entity inside the code: still a handler, not evasion
    "<body onload=alert(1)>": "event_handler",
    "<details open ontoggle=alert(1)>": "event_handler",
    "<x onclick=alert(1)>click me": "event_handler",
    "<svg onload=alert(1)//": "event_handler",  # unclosed: the page's next '>' closes it
    "<svg><set attributeName=onmouseover to=alert(1) />": "event_handler",
    '" onmouseover="alert(1)': "event_handler",  # double-quoted attribute breakout
    "' autofocus onfocus='alert(1)": "event_handler",  # single-quoted attribute breakout
    "x onerror=alert(1)": "event_handler",  # unquoted attribute breakout
    "javascript:alert(1)": "dangerous_url",  # the whole value lands in href=
    "vbscript:msgbox(1)": "dangerous_url",
    '<a href="javascript:alert(1)">x</a>': "dangerous_url",
    "<iframe src=javascript:alert(1)>": "dangerous_url",
    "<form><button formaction=javascript:alert(1)>go</button></form>": "dangerous_url",
    '<div style="background:url(javascript:alert(1))">': "dangerous_url",
    '<meta http-equiv="refresh" content="0;url=javascript:alert(1)">': "dangerous_url",
    '<math><maction xlink:href="javascript:alert(2)">x</maction></math>': "dangerous_url",
    "<svg><animate attributeName=href values=javascript:alert(1) />": "dangerous_url",
}
HIGH = {
    '"><b>hi</b>': "attribute_breakout",
    'x" style="color:red': "attribute_breakout",
    "<iframe src=\"https://example.com\"></iframe>": "embedded_content",
    "<object data=movie.swf></object>": "embedded_content",
    "<embed src=movie.swf>": "embedded_content",
    "data:text/html,<b>x</b>": "data_html_url",
    '<a href="data:text/html;base64,PGI+eDwvYj4=">x</a>': "data_html_url",
    '<base href="https://evil.example/">': "base_element",
    '<meta http-equiv="refresh" content="0;url=https://evil.example/">': "meta_refresh",
    '<div style="width:expression(alert(1))">': "css_expression",
    "<style>p{x:expression(alert(1))}</style>": "css_expression",
    "width:expression(alert(1))": "css_expression",  # the whole value lands in style=
    '<svg><use href="data:image/svg+xml;base64,AAAA#x"/></svg>': "svg_mathml_active",
}
MEDIUM = {
    "<svg><circle r=4 /></svg>": "markup_probe",
    "<math><mi>x</mi></math>": "markup_probe",
    "<form action=/login>": "markup_probe",
    "<input name=q>": "markup_probe",
    "<img src=x>": "markup_probe",
    "</textarea>": "markup_probe",
    "</title>": "markup_probe",
    "<style>p{color:red}</style>": "markup_probe",
    "<marquee>hi</marquee>": "markup_probe",
}
URL_ENCODED = {
    "%3Cscript%3Ealert(1)%3C%2Fscript%3E": "Critical",
    "%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E": "Critical",
    "%253Cscript%253Ealert(1)%253C%252Fscript%253E": "Critical",  # double-encoded
    "javascript%3Aalert(1)": "Critical",
    "%22%20onmouseover%3D%22alert(1)": "Critical",
    "%3Ciframe%20src%3Dhttps%3A%2F%2Fexample.com%3E": "High",
}
ENTITY_ENCODED = {
    "&lt;script&gt;alert(1)&lt;/script&gt;": "Critical",
    "&#60;script&#62;alert(1)&#60;/script&#62;": "Critical",
    "&#x3C;img src=x onerror=alert(1)&#x3E;": "Critical",
    '<a href="&#106;avascript:alert(1)">x</a>': "Critical",
    "<a href=javascript&colon;alert(1)>x</a>": "Critical",
    "<img src=x &#x6f;nerror=alert(1)>": "Critical",  # the entity hides the handler name itself
    "&amp;lt;script&amp;gt;alert(1)&amp;lt;/script&amp;gt;": "Critical",  # double-encoded
}
OBFUSCATED = {
    "<ScRiPt>alert(1)</sCrIpT>": "Critical",
    "<IMG SRC=x OnErRoR=alert(1)>": "Critical",
    "<IMG SRC=JaVaScRiPt:alert(1)>": "Critical",
    "<svg/onload=alert(1)>": "Critical",
    '<a href="jav&#x09;ascript:alert(1)">x</a>': "Critical",
    '<a href="java&#x0A;script:alert(1)">x</a>': "Critical",
    "<scr<script>ipt>alert(1)</scr</script>ipt>": "Critical",
    "javajavascript:script:alert(1)": "Critical",
    "<scr\x00ipt>alert(1)</scr\x00ipt>": "Critical",
    "\uff1cscript\uff1ealert(1)\uff1c/script\uff1e": "Critical",  # fullwidth < >
    "\\u003cscript\\u003ealert(1)\\u003c/script\\u003e": "Critical",  # JavaScript escapes
    "\\x3cimg src=x onerror=alert(1)\\x3e": "Critical",
    "<style>p{x:ex/**/pression(alert(1))}</style>": "High",
    "<div style=\"x:\\65xpression(alert(1))\">": "High",
    "<img/src=x/onerror=alert(1)>": "High",  # not executable as written, but an evasive probe
    "<iframe srcdoc=\"&lt;script&gt;alert(1)&lt;/script&gt;\">": "Critical",
}
BENIGN = [
    "a < b", "<3", "I <3 you & you <3 me", "Tom & Jerry", "Tom &amp; Jerry", "O'Brien", "O\u2019Brien", "5 > 3",
    "x<y and y>z", "if (a<b) { c>d }", '27" monitor', "it's \"great\"", "Rock 'n' Roll", 'He said "x=1"',
    '"Quote" then <em>x</em> and <b>y</b>', "<p>Hello <b>world</b></p>", "<ul><li>one</li></ul>", "<br>",
    '<a href="https://example.com">docs</a>', '<img src="https://example.com/logo.png" alt="Logo">',
    '<div style="color: red">x</div>', "regular expression(s)", "Note: expression(s)", "javascript tutorial",
    "javascript: the good parts", "javascript: what's new (2024)", "email <me@example.com>", "C:\\Users\\x64",
    "Is one=1 in python?", "I am online=yes now", "100% sure", "50%25 off", "AT&T", "SELECT * FROM t WHERE a<>b",
]


class TestXssDetector(unittest.TestCase):
    def check(self, value, minimum, code=None):
        d = xss_detector.inspect(value)
        self.assertIsNotNone(d, value)
        self.assertGreaterEqual(RANK[d.severity], RANK[minimum], f"{value!r}: {d.severity} {d.indicators}")
        if code:
            self.assertIn(code, d.indicators, value)
        self.assertLessEqual(len(d.excerpt), 80)
        # one reason per rule code, plus one per evasion note (all under the single "evasion" indicator)
        self.assertEqual(sum(not r.startswith("evasion: ") for r in d.reasons),
                         sum(i != "evasion" for i in d.indicators))
        self.assertEqual(any(r.startswith("evasion: ") for r in d.reasons), "evasion" in d.indicators)
        return d

    def test_critical(self):
        for value, code in CRITICAL.items():
            self.assertEqual(self.check(value, "Critical", code).severity, "Critical", value)

    def test_high(self):
        for value, code in HIGH.items():
            self.assertEqual(self.check(value, "High", code).severity, "High", value)

    def test_medium(self):
        for value, code in MEDIUM.items():
            d = self.check(value, "Medium", code)
            self.assertEqual((d.severity, d.indicators), ("Medium", (code,)), value)

    def test_encoded_and_obfuscated(self):
        for group in (URL_ENCODED, ENTITY_ENCODED, OBFUSCATED):
            for value, minimum in group.items():
                d = self.check(value, minimum)
                self.assertIn("evasion", d.indicators, value)

    def test_incidental_encoding_is_not_evasion(self):
        d = self.check("<form action=/search?a=1&amp;b=2>", "Medium", "markup_probe")
        self.assertEqual(d.severity, "Medium")  # the &amp; hides nothing, so it must not raise the severity

    def test_evasion_raises_medium_to_high(self):
        self.assertEqual(xss_detector.inspect("<svg>").severity, "Medium")
        self.assertEqual(xss_detector.inspect("%3Csvg%3E").severity, "High")

    def test_benign_inputs_not_flagged(self):
        for value in BENIGN:
            self.assertIsNone(xss_detector.inspect(value), value)

    def test_empty_input(self):
        for value in ("", "   ", "\n\t", None):
            self.assertIsNone(xss_detector.inspect(value), repr(value))

    def test_oversized_input_is_fast_and_capped(self):
        start = time.perf_counter()
        d = xss_detector.inspect("<script>alert(1)</script>" + "A" * 1_000_000)
        self.assertEqual(d.severity, "Critical")
        self.assertIsNone(xss_detector.inspect("A" * 5000 + "<script>alert(1)</script>"))  # past the 4096-char cap
        for hostile in ("<" * 5000, "<!--" * 2000, "\"'" * 3000, "<a " + "x " * 3000,
                        ('<i srcdoc="' + "&lt;b srcdoc=&quot;x&quot; onclick=alert(1)&gt;" * 40 + '">') * 3):
            xss_detector.inspect(hostile)
        self.assertLess(time.perf_counter() - start, 2.0)

    def test_fingerprint_is_stable(self):
        plain = xss_detector.inspect("<script>alert(1)</script>").fingerprint
        self.assertEqual(plain, xss_detector.inspect("<script>alert(1)</script>").fingerprint)
        for variant in ("%3Cscript%3Ealert(1)%3C%2Fscript%3E", "&lt;script&gt;alert(1)&lt;/script&gt;"):
            self.assertEqual(plain, xss_detector.inspect(variant).fingerprint, variant)  # one payload, one group
        a = xss_detector.inspect("<img src=x onerror=alert(1)>").fingerprint
        b = xss_detector.inspect("<img src=x onerror=alert(2)>").fingerprint
        self.assertEqual(a.split(":")[0], b.split(":")[0])  # same structure
        self.assertNotEqual(a, b)
        self.assertNotEqual(plain.split(":")[0], a.split(":")[0])

    def test_excerpt_is_printable_and_short(self):
        d = xss_detector.inspect("<script>alert(1)</script>\x00\x1b[31m" + "A" * 500)
        self.assertTrue(d.excerpt.isprintable())
        self.assertEqual(len(d.excerpt), 80)
        self.assertTrue(d.excerpt.endswith("..."))
        long_name = "on" + "x" * 3000
        d = xss_detector.inspect(f"<b {long_name}=alert(1)>")
        self.assertTrue(all(len(r) < 120 for r in d.reasons))  # attacker names are not copied whole into reasons

    def test_reuses_sqli_detection_type(self):
        d = xss_detector.inspect("<script>alert(1)</script>")
        self.assertIsInstance(d, sqli_detector.Detection)
        self.assertIs(xss_detector.SEVERITY_ORDER, sqli_detector.SEVERITY_ORDER)
        self.assertIn("<script> element", d.reason)

    def test_analysis_error_is_still_reported(self):
        with mock.patch.object(xss_detector, "_scan", side_effect=RuntimeError):
            d = xss_detector.inspect("anything")
        self.assertEqual((d.severity, d.indicators), ("Medium", ("analysis_error",)))

    def test_never_executes_input(self):
        tree = ast.parse(Path(xss_detector.__file__).read_text(encoding="utf-8"))
        calls = {n.func.id for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
        self.assertFalse(calls & {"eval", "exec", "compile", "__import__"})
        imported = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        imported |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        self.assertFalse(imported & {"subprocess", "os", "webbrowser", "selenium", "playwright", "ctypes"})

    def test_any_on_attribute_and_url_whitespace(self):
        for value in ("<div onmousemove=alert(1)>x", "<marquee onstart=alert(1)>", "<body onresize=alert(1)>",
                      "<a href='java\tscript:alert(1)'>x</a>", "<a href='java\nscript:alert(1)'>x</a>"):
            self.check(value, "Critical")
        for value in ("Turn the lights on=off", "<p online>x</p>", "Our onboarding guide", '"John" <john@example.com>'):
            self.assertIsNone(xss_detector.inspect(value), value)

    def test_fingerprint_has_one_colon(self):
        for value in ("<svg><a xlink:href='javascript:alert(1)'>x</a></svg>", '<div style="x:expression(alert(1))">'):
            self.assertEqual(xss_detector.inspect(value).fingerprint.count(":"), 1, value)


if __name__ == "__main__":
    unittest.main()
