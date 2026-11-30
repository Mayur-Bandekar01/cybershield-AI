"""Isolated educational XSS lab: deliberately vulnerable HTML templates beside their secure versions.

Nothing here is served to a browser, rendered or executed. Each run only:
- builds two HTML strings from a small template: the input pasted in raw (vulnerable), and the input HTML-escaped
  (plus an http(s)-only check where the template puts it in a link) (secure);
- parses both with the stdlib HTMLParser (no browser engine, no eval/exec) and compares them with the structure the
  same template has for a harmless placeholder.
The dashboard shows the generated HTML as source text only.

Lab events are stored with source='lab' and IP 'lab-sandbox'. They never raise alerts or block anyone.
Only this lab can record "confirmed_xss": the input added a script element, an event handler or a javascript:-style
URL to the vulnerable page, while the secure page kept it as plain text. That shows the vulnerable code is
injectable; it does not mean any script ran.
"""
import html
from collections import Counter
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import List, Optional, Tuple
from urllib.parse import urlsplit

from src import xss_detector
from src.xss_detector import SCRIPT_SCHEMES, URL_ATTRS, _url_scheme

LAB_IP = "lab-sandbox"
MAX_INPUT_CHARS = 300
PLACEHOLDER = "x"  # a harmless value: the template's normal structure
# Event attributes a browser actually runs. The website detector flags any on* name (a heuristic); the lab only
# confirms real ones, so <p onfoo=x> or <p online> stay "suspicious".
# shortcut: not every event in the HTML spec, an unlisted one is reported as suspicious; add it here if needed.
BROWSER_EVENTS = set("""
abort afterprint animationcancel animationend animationiteration animationstart auxclick beforeinput beforeprint
beforetoggle beforeunload begin blur cancel canplay canplaythrough change click close contextmenu copy cuechange cut
dblclick drag dragend dragenter dragleave dragover dragstart drop durationchange emptied end ended error finish focus
focusin focusout formdata gotpointercapture hashchange input invalid keydown keypress keyup load loadeddata
loadedmetadata loadstart lostpointercapture message mousedown mouseenter mouseleave mousemove mouseout mouseover
mouseup offline online pagehide pageshow paste pause play playing pointercancel pointerdown pointerenter pointerleave
pointermove pointerout pointerover pointerrawupdate pointerup popstate progress ratechange repeat reset resize scroll
scrollend search seeked seeking select selectionchange selectstart show stalled start storage submit suspend
timeupdate toggle touchcancel touchend touchmove touchstart transitioncancel transitionend transitionrun
transitionstart unload volumechange waiting wheel
""".split())


def _escape(value: str) -> str:
    return html.escape(value, quote=True)


def _safe_link(value: str) -> str:
    """Escaping alone doesn't stop javascript: in a link, so only http(s) URLs are kept."""
    try:
        scheme = urlsplit(value.strip()).scheme.lower()
    except ValueError:
        scheme = ""
    return _escape(value) if scheme in ("http", "https") else "#"


# Each scenario: one HTML template, the input pasted in raw (vulnerable) or encoded (secure)
SCENARIOS = {
    "search_results": {
        "title": "Search results message (HTML text)",
        "template": "<p>No plans match '{value}'.</p>",
        "secure": _escape,
        "secure_title": "Secure: HTML-escaped",
        "presets": {
            "Normal search (VPS)": "VPS",
            "Maths in text (a < b)": "a < b",
            "Script element": "<script>alert('lab')</script>",
            "Image with an onerror handler": "<img src=x onerror=alert('lab')>",
            "Bold text only (HTML injection, no script)": "<b>cheapest</b>",
        },
    },
    "search_box": {
        "title": "Search box value (quoted attribute)",
        "template": '<input type="search" name="q" value="{value}">',
        "secure": _escape,
        "secure_title": "Secure: HTML-escaped (quotes too)",
        "presets": {
            "Normal search (VPS)": "VPS",
            "Name with an apostrophe (O'Brien)": "O'Brien",
            "Break out of the quotes: event handler": "\" autofocus onfocus=\"alert('lab')",
            "Break out and close the tag": "\"><script>alert('lab')</script>",
        },
    },
    "profile_link": {
        "title": "Profile website link (href)",
        "template": '<a href="{value}">Visit my website</a>',
        "secure": _safe_link,
        "secure_title": "Secure: HTML-escaped, http(s) links only",
        "presets": {
            "Normal link": "https://example.com",
            "javascript: URL": "javascript:alert('lab')",
            "Break out of the quotes: event handler": "https://example.com\" onmouseover=\"alert('lab')",
            "Markup inside a quoted attribute (stays text)": "<script>alert('lab')</script>",
        },
    },
}


class _Structure(HTMLParser):
    """The elements and attributes a browser would build from the page, and which of them can run script.
    Character references stay text, and <noscript> content is raw text, as in a browser with JavaScript on."""

    def __init__(self, page: str):
        super().__init__(convert_charrefs=True, scripting=True)
        self.markup: List[str] = []
        self.active: List[str] = []
        self.feed(page)
        self.close()

    def handle_starttag(self, tag, attrs):
        self.markup.append(f"<{' '.join([tag, *sorted(name for name, _ in attrs)])}>")
        if tag == "script":
            self.active.append("a script element")
        for name, value in attrs:
            value = (value or "").strip()
            if name.startswith("on") and name[2:] in BROWSER_EVENTS and value:  # a known name, so safe to show
                self.active.append(f"an {name} event handler")
            elif name in URL_ATTRS and (url := _url_scheme(value)) and url[0] in SCRIPT_SCHEMES:
                self.active.append(f"a script URL in {name}")
            elif name == "srcdoc" and _Structure(value).active:  # the embedded document itself runs script
                self.active.append("script inside an srcdoc document")

    handle_startendtag = handle_starttag

    def handle_endtag(self, tag):
        self.markup.append(f"</{tag}>")


@dataclass
class LabResult:
    scenario: str
    value: str
    detection: Optional[xss_detector.Detection]
    vulnerable_html: str
    secure_html: str
    added: List[str]  # markup the input added to the vulnerable page
    secure_safe: bool  # the secure page kept the template's normal structure
    event_type: Optional[str]  # what was logged (source='lab'), or None for a benign run
    severity: Optional[str]
    verdict: str


def run_lab(scenario: str, value: str, db=None) -> LabResult:
    """Places one input into the vulnerable and the secure version of `scenario`'s template, compares their parsed
    structure with the placeholder's, and logs one lab event to `db` (a SecurityDB) when there is something to report."""
    spec = SCENARIOS[scenario]
    value = value[:MAX_INPUT_CHARS]
    detection = xss_detector.inspect(value)
    vulnerable_html = spec["template"].replace("{value}", value)  # deliberately vulnerable: input pasted into HTML
    secure_html = spec["template"].replace("{value}", spec["secure"](value))
    base = _Structure(spec["template"].replace("{value}", PLACEHOLDER))
    vulnerable, secure = _Structure(vulnerable_html), _Structure(secure_html)
    added = list((Counter(vulnerable.markup) - Counter(base.markup)).elements())
    new_active = [a for a in vulnerable.active if a not in base.active]
    secure_safe = secure.markup == base.markup and not secure.active

    if new_active:
        event_type, severity = "confirmed_xss", "Critical"
        verdict = (f"Confirmed in the lab: the input added {', '.join(dict.fromkeys(new_active))} to the vulnerable "
                   "page. Nothing was run here, but a browser loading that page would treat it as code. The secure "
                   "version kept the input as plain text.")
    elif vulnerable.markup != base.markup:
        event_type, severity = "suspicious_xss", detection.severity if detection else "Medium"
        verdict = ("The input changed the vulnerable page's markup (HTML injection), but added no script, event "
                   "handler or script URL here. The secure version kept it as plain text.")
    elif detection:
        event_type, severity = "suspicious_xss", detection.severity
        verdict = ("Suspicious HTML/JavaScript detected, but in this context the vulnerable template kept it as text "
                   "(the page's structure did not change), so nothing is confirmed. " + detection.reason)
    else:
        event_type, severity = None, None
        verdict = "No XSS indicator, and the input did not change the page's structure."
    if not secure_safe:  # self-check of the secure template, should never happen
        verdict += " Warning: the secure version's structure changed too."

    if db is not None and event_type:
        db.log_injection_event(
            "xss", LAB_IP, f"lab/{scenario}", "value", event_type, severity, verdict[:500],
            ",".join(detection.indicators) if detection else "", detection.fingerprint if detection else "",
            detection.excerpt if detection else value[:80], "CyberShield educational lab", source="lab",
        )
    return LabResult(scenario, value, detection, vulnerable_html, secure_html, added, secure_safe, event_type,
                     severity, verdict)


def preset_inputs(scenario: str) -> List[Tuple[str, str]]:
    return list(SCENARIOS[scenario]["presets"].items())
