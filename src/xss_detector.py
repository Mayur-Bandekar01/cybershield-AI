"""Cross-site scripting (XSS) indicator detection for user-controlled website input. Stage 1: the detector only.

Every value goes through four steps. Markup is parsed with the standard-library HTMLParser, not matched by
regular expressions; nothing submitted is ever rendered, evaluated or executed.

1. Normalize. Up to 3 rounds of URL, HTML-entity and JavaScript-escape (\\xHH, \\uHHHH, \\u{...}) decoding,
   Unicode NFKC (fullwidth < becomes <) and removal of control characters. At most 4096 characters are analysed.
2. Parse the value in each place a page could reflect it: as page text, inside a "double-quoted" attribute,
   inside a 'single-quoted' attribute and inside an unquoted attribute. A value that never leaves its quotes,
   such as O'Brien or 27" monitor, cannot change the page and is never flagged.
3. Check the parsed tags and attributes, plus the value itself as a URL and as CSS, against structure rules.
4. Simulate a naive single-pass filter (strip <script>, comments, "javascript:" once) and parse again, to catch
   payloads split so the filter reassembles them, such as <scr<script>ipt>.

Severity
  Critical  executable script: a <script> element, an inline event handler (onerror=, onload=, ...), or a
            javascript:/vbscript: URL in a link, frame, form, CSS url() or meta refresh
  High      attribute breakout (closing the quote to add attributes or markup), embedded content (iframe,
            object, embed, srcdoc), data:text/html URLs, <base href>, meta refresh, CSS expression() and
            bindings, and SVG/MathML carrying active content
  Medium    markup probes with no executable part: <svg>, <form>, <input>, <style>, an <img> with a broken
            source, closing tags such as </textarea> that try to escape a raw-text block
Evasion (extra encoding, lookalike Unicode, control characters, mixed-case names, '/' instead of a space,
whitespace inside a URL scheme, CSS comments or escapes, split tags) is listed as a reason and raises Medium to
High. Nothing below Medium is reported: harmless text returns None, the same convention as sqli_detector.

A detection is a heuristic: the input looks like an XSS attempt. It never proves that script ran in a browser.
The Detection keeps an excerpt of at most 80 printable characters and a hash, never the full payload.
"""
import hashlib
import html
import re
import unicodedata
from html.parser import HTMLParser
from typing import List, Optional, Tuple
from urllib.parse import unquote

from src.sqli_detector import MAX_ANALYZED_CHARS, SEVERITY_ORDER, Detection

EXCERPT_CHARS = 80
SCRIPT_SCHEMES = ("javascript", "vbscript", "livescript")
EMBED_TAGS = {"iframe", "frame", "frameset", "object", "embed", "applet", "portal"}
PROBE_TAGS = {"html", "head", "body", "title", "link", "form", "input", "button", "textarea", "select", "isindex",
              "keygen", "xmp", "plaintext", "noscript", "noembed", "noframes", "template", "marquee", "bgsound",
              "xml", "import", "xss"}
RAWTEXT_TAGS = {"script", "style", "textarea", "title", "noscript", "xmp", "iframe", "noembed", "noframes",
                "template", "plaintext"}
URL_ATTRS = {"href", "src", "action", "formaction", "xlink:href", "data", "background", "poster", "lowsrc",
             "dynsrc", "codebase"}
ANIMATION_TAGS = {"animate", "set", "animatemotion", "animatetransform"}
SVG_ACTIVE_TAGS = {"script", "foreignobject", "handler", "listener"}
EVENT_TYPES = {  # event_type -> label, same shape as sqli_detector.EVENT_TYPES
    "suspicious_xss": "Suspicious XSS pattern detected",
    "repeated_xss_attempts": "Repeated XSS injection attempts",
    "confirmed_xss": "Confirmed XSS (isolated lab test)",
}

_PCT = re.compile(r"%[0-9a-fA-F]{2}")
_JS_ESCAPE = re.compile(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|u\{([0-9a-fA-F]{1,6})\})")
_URL_JUNK = re.compile(r"[\x00-\x20\x7f]+")  # browsers drop these inside a URL scheme: java&#9;script:
_JS_CODE = re.compile(r"\s*(?:[(\[`'\"/!+~{-]|[\w$.]+\s*[(`=\[])")  # "alert(1)", not "the good parts"
_CODEISH = re.compile(r"[(`=;\[]")
_CSS_COMMENT = re.compile(r"/\*.*?(?:\*/|$)", re.S)
_CSS_HEX = re.compile(r"\\([0-9a-fA-F]{1,6})[ \t\r\n\f]?")
_CSS_CHAR = re.compile(r"\\(.)", re.S)
_CSS_SCRIPT_URL = re.compile(r"(?:url\(|@import)(?:javascript|vbscript|livescript):")
_CSS_EXPR_CODE = re.compile(r":expression\([^)]*[(=`]")  # value-level: "Note: expression(s)" is prose
_TAG_OPEN = re.compile(r"<[^\W\d_]")
_NEW_QUOTED_ATTR = re.compile(r"[\s/]+[^\s\"'>/=]+\s*=\s*[\"']")
_CLOSES_TAG = re.compile(r"\s*/?\s*>")
_SLASH_AFTER_NAME = re.compile(r"<[^\s/>]+/(?!>)")
# A naive filter that deletes these once: whatever it leaves behind is what the browser would get.
_FILTER_ONCE = re.compile(r"<!--.*?-->|<\s*/?\s*(?:script|iframe|object|embed|svg|math|style|img|body|meta|base|link"
                          r"|frame|frameset|applet)\b[^>]*>|javascript:|vbscript:", re.I | re.S)


class _Markup(HTMLParser):
    """Collects start tags (name, attributes, raw text), end tags and <style> contents. Executes nothing."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags: List[Tuple[str, list, str]] = []
        self.end_tags: List[str] = []
        self.css: List[str] = []
        self._in_style = False

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, attrs, self.get_starttag_text() or ""))
        self._in_style = tag == "style"

    def handle_endtag(self, tag):
        self.end_tags.append(tag)
        self._in_style = False

    def handle_data(self, data):
        if self._in_style:
            self.css.append(data)


class _Found:
    def __init__(self):
        self.hits: List[Tuple[str, str, str, str]] = []  # (code, severity, reason, signature token)
        self.evasion: List[str] = []

    def hit(self, code: str, severity: str, why: str, token: str):
        self.hits.append((code, severity, why, token))

    def note(self, evasion: str):
        if evasion not in self.evasion:
            self.evasion.append(evasion)


def _short(name: str) -> str:
    """An attacker-chosen name, made printable and short enough for a reason line."""
    return "".join(ch for ch in name if ch.isprintable())[:24]


def _mixed(s: str) -> bool:
    return s not in (s.lower(), s.upper(), s.title())


def _js_char(m: re.Match) -> str:
    cp = int(m.group(1) or m.group(2) or m.group(3), 16)
    return chr(cp) if cp <= 0x10FFFF else m.group()


def normalize(value: str) -> Tuple[str, List[str]]:
    """Decoded text plus the evasion steps that changed it."""
    text, evasion, layers = value[:MAX_ANALYZED_CHARS], [], []
    for _ in range(3):
        start = text
        for name, decode in (("URL", lambda s: unquote(s) if _PCT.search(s) else s), ("HTML entity", html.unescape),
                             ("JavaScript escape", lambda s: _JS_ESCAPE.sub(_js_char, s))):
            decoded = decode(text)
            if decoded != text:
                text = decoded
                if name not in layers:
                    layers.append(name)
        if text == start:
            break
    if layers:
        evasion.append(f"payload hidden by {' + '.join(layers)} encoding")
    nfkc = unicodedata.normalize("NFKC", text)
    if nfkc != text:
        text = nfkc
        evasion.append("lookalike Unicode characters (e.g. fullwidth < >)")
    clean = "".join(ch if ch.isprintable() or ch in " \t\r\n" else " " if ch.isspace() else "" for ch in text)
    if clean != text:
        text = clean
        evasion.append("control characters or null bytes inside the input")
    return text, evasion


def _parse(text: str) -> _Markup:
    p = _Markup()
    p.feed(text)
    # "<svg onload=alert(1)//" has no ">": in a page the next ">" closes it, so close it here too
    for closer in (">", '">', "'>"):
        if "<" not in p.rawdata:
            break
        p.feed(closer)
    p.close()
    return p


def _url_scheme(value: str) -> Optional[Tuple[str, str, str]]:
    """(scheme, rest, raw scheme text) of a URL value, with the whitespace and control characters browsers ignore
    removed from the scheme."""
    i = value.find(":", 0, 64)
    if i < 0:
        return None
    head = value[:i]
    return _URL_JUNK.sub("", head).lower(), value[i + 1:], head


def _check_url(value: str, where: str, token: str, found: _Found, need_code: bool = False) -> bool:
    parsed = _url_scheme(value)
    if not parsed:
        return False
    scheme, rest, head = parsed
    if scheme in SCRIPT_SCHEMES and (not need_code or _JS_CODE.match(rest)):
        found.hit("dangerous_url", "Critical", f"{scheme}: URL {where} runs script when followed or loaded",
                  f"{token}={scheme}")
    elif scheme == "data" and _URL_JUNK.sub("", rest[:40]).lower().startswith("text/html"):
        found.hit("data_html_url", "High", f"data:text/html URL {where} loads attacker-written HTML", f"{token}=data")
    else:
        return False
    if _URL_JUNK.sub("", head) != head.strip():
        found.note("whitespace or control characters inside the URL scheme")
    if _mixed(_URL_JUNK.sub("", head)):
        found.note("mixed-case tag, attribute or scheme names")
    return True


def _css_flat(css: str) -> str:
    s = _CSS_COMMENT.sub("", css)
    s = _CSS_HEX.sub(lambda m: chr(int(m.group(1), 16)) if 0 < int(m.group(1), 16) <= 0x10FFFF else "\ufffd", s)
    s = _CSS_CHAR.sub(r"\1", s)
    return re.sub(r"[\s'\"]+", "", s).lower()


def _check_css(css: str, where: str, token: str, found: _Found, markup: bool = True) -> bool:
    """markup=True: CSS the input itself placed in a style attribute or element. False: the bare value, as it
    would land inside a page's own style attribute, where only code-shaped matches count."""
    flat = _css_flat(css)
    n = len(found.hits)
    if _CSS_SCRIPT_URL.search(flat):
        found.hit("dangerous_url", "Critical", f"script URL inside CSS {where}", f"{token}:url")
    if ("expression(" in flat) if markup else _CSS_EXPR_CODE.search(flat):
        found.hit("css_expression", "High", f"CSS expression() {where} runs script in old Internet Explorer",
                  f"{token}:expression")
    if "-moz-binding:url(" in flat or "behavior:url(" in flat:
        found.hit("css_expression", "High", f"CSS binding (-moz-binding / behavior) {where} loads script",
                  f"{token}:binding")
    if len(found.hits) > n and ("/*" in css or "\\" in css):
        found.note("CSS comments or escapes hide the keyword")
    return len(found.hits) > n


def _is_handler(name: str) -> bool:
    return len(name) > 2 and name.startswith("on") and name[2:].isalpha()


def _check_attrs(tag: Optional[str], attrs: list, raw: str, found: _Found, need_code: bool, depth: int):
    """tag=None: attributes injected into a page's own tag by an attribute breakout."""
    on = f"on <{tag}>" if tag else "injected into a page's tag"
    for name, value in attrs:
        if value is None:
            continue
        n = len(found.hits)
        label = f"{tag or 'attr'}@{_short(name)}"
        if _is_handler(name) and value.strip() and (not need_code or _CODEISH.search(value)):
            found.hit("event_handler", "Critical", f"inline event handler {_short(name)}= {on} runs JavaScript", label)
        elif name in URL_ATTRS or (tag in ANIMATION_TAGS and name in ("values", "to", "from", "by")):
            parts = value.split(";") if tag in ANIMATION_TAGS else [value]
            any(_check_url(part, f"in {_short(name)}= {on}", label, found) for part in parts)
        elif name == "style":
            _check_css(value, f"in style= {on}", label, found)
        elif name == "srcdoc":
            found.hit("embedded_content", "High", f"srcdoc= {on} embeds a separate HTML document", label)
            if depth < 2:
                _check_markup(_parse(value), found, depth=depth + 1)
        if len(found.hits) > n and (m := re.search(re.escape(name), raw, re.I)) and _mixed(m.group()):
            found.note("mixed-case tag, attribute or scheme names")


def _check_markup(p: _Markup, found: _Found, skip_first: bool = False, depth: int = 0):
    """Rules for every parsed tag. skip_first: tag 0 is the wrapper standing in for the page's own tag."""
    tags = p.tags[1:] if skip_first else p.tags
    start = len(found.hits)
    active = False
    css_hit = bool(p.css) and _check_css("".join(p.css), "in a <style> element", "style", found)
    for tag, attrs, raw in tags:
        n = len(found.hits)
        values = {k: v or "" for k, v in reversed(attrs)}  # a browser keeps the first of duplicate attributes
        _check_attrs(tag, attrs, raw, found, False, depth)
        if tag == "script":
            found.hit("script_element", "Critical", "<script> element", "script")
        elif tag in EMBED_TAGS:
            found.hit("embedded_content", "High", f"<{tag}> embeds another document or plugin", tag)
        elif tag == "base" and values.get("href"):
            found.hit("base_element", "High", "<base href> redirects every relative link and script on the page",
                      "base")
        elif tag == "meta" and values.get("http-equiv", "").strip().lower() == "refresh":
            found.hit("meta_refresh", "High", "meta refresh redirects the visitor", "meta@refresh")
            content = values.get("content", "")
            if m := re.search(r"url\s*=\s*['\"]?", content, re.I):
                _check_url(content[m.end():], "in a meta refresh", "meta@refresh", found)
        if tag in ANIMATION_TAGS:
            target = values.get("attributename", "").strip().lower()
            if _is_handler(target):
                found.hit("event_handler", "Critical", f"SVG <{tag}> sets the {_short(target)} event handler",
                          f"{tag}@{_short(target)}")
            if target in ("href", "xlink:href") or len(found.hits) > n:
                active = True
        if tag in SVG_ACTIVE_TAGS or (tag == "use" and not (values.get("href") or values.get("xlink:href")
                                                            or "#").lstrip().startswith("#")):
            active = True
        if len(found.hits) == n:
            if tag in PROBE_TAGS or tag in ("meta", "base") or (tag == "style" and not css_hit):
                found.hit("markup_probe", "Medium", f"<{tag}> markup (probing whether HTML is rendered)", tag)
            elif tag in ("img", "image") and "." not in values.get("src", ""):
                found.hit("markup_probe", "Medium", f"<{tag}> with a missing or broken source (error-handler probe)",
                          tag)
        if len(found.hits) > n:
            if _mixed(raw[1:1 + len(tag)]):
                found.note("mixed-case tag, attribute or scheme names")
            if _SLASH_AFTER_NAME.match(raw):
                found.note("'/' instead of a space after the tag name")
    opened = {t[0] for t in tags}
    for tag in p.end_tags:
        if tag in RAWTEXT_TAGS and tag not in opened:
            found.hit("markup_probe", "Medium", f"closing </{tag}> tag (tries to escape a raw-text block)", f"/{tag}")
    svgmath = next((t[0] for t in tags if t[0] in ("svg", "math")), None)
    if svgmath:
        if active or any(h[1] == "Critical" for h in found.hits[start:]):
            found.hit("svg_mathml_active", "High", f"<{svgmath}> carries active content (script, handler, animation "
                                                   "or external reference)", svgmath)
        else:
            found.hit("markup_probe", "Medium", f"inline <{svgmath}> markup (probing whether it is rendered)", svgmath)


def _check_breakout(text: str, quote: str, found: _Found):
    """The value placed inside a page's attribute: <x a="VALUE">, <x a='VALUE'> or <x a=VALUE>."""
    p = _parse(f"<x a={quote}{text}{quote}>")
    if not p.tags or p.tags[0][0] != "x":
        return
    _, attrs, raw = p.tags[0]
    n = len(found.hits)
    # unquoted: "Is one=1 in python?" must not count, so a handler there needs code-like characters
    _check_attrs(None, attrs[1:], raw, found, not quote, 0)
    dangerous = len(found.hits) > n
    _check_markup(p, found, skip_first=True)
    if quote:
        after = text[text.find(quote) + 1:]
        if dangerous or _NEW_QUOTED_ATTR.match(after) or (_CLOSES_TAG.match(after) and len(p.tags) > 1):
            kind = "double" if quote == '"' else "single"
            found.hit("attribute_breakout", "High",
                      f"closes a {kind}-quoted attribute and injects new attributes or markup", f"breakout{quote}")


def _scan(text: str, found: _Found):
    _check_markup(_parse(text), found)
    for quote in ("\"", "'", ""):
        i = text.find(quote) if quote else next((k for k, ch in enumerate(text) if ch.isspace()), -1)
        # a value that opens its own tag first is page text, not a breakout: <a href="https://example.com">
        if i >= 0 and not _TAG_OPEN.search(text, 0, i):
            _check_breakout(text, quote, found)
    _check_url(text.lstrip(), "as the whole value", "url", found, need_code=True)
    _check_css(text, "as the whole value", "css", found, markup=False)


def inspect(value: str) -> Optional[Detection]:
    """Detection for one user-controlled value, or None when it shows no XSS indicator."""
    try:
        return _inspect(value)
    except Exception as exc:  # input that breaks the analyser is itself suspicious; never let it go unlogged
        text = value[:MAX_ANALYZED_CHARS]
        return Detection("Medium", ("analysis_error",), (f"input could not be fully analysed ({type(exc).__name__})",),
                         "?:" + hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:12], _excerpt(text))


def _excerpt(text: str) -> str:
    printable = "".join(ch for ch in text if ch.isprintable())
    return printable if len(printable) <= EXCERPT_CHARS else printable[:EXCERPT_CHARS - 3] + "..."


def _inspect(value: str) -> Optional[Detection]:
    if not value or not value.strip():
        return None
    raw = value[:MAX_ANALYZED_CHARS]
    text, evasion = normalize(value)
    found, raw_found = _Found(), _Found()
    _scan(text, found)
    if raw != text:
        # the value as a string filter sees it: "&" escaped so the parser keeps entities literal
        _scan(raw.replace("&", "&amp;"), raw_found)
        if not {h[3] for h in found.hits} - {h[3] for h in raw_found.hits}:
            evasion = []  # decoding revealed nothing new: the encoding was incidental, not evasion
        for e in raw_found.evasion:
            found.note(e)
    stripped = _FILTER_ONCE.sub("", text)
    if stripped != text:
        split = _Found()
        _scan(stripped, split)
        known = {h[0] for h in found.hits}
        new = [h for h in split.hits if h[0] not in known]
        if new:
            found.hits += new
            for e in split.evasion + ["tags or comments split to survive a single-pass filter"]:
                found.note(e)
    if not found.hits and not raw_found.hits:
        return None

    best: dict = {}
    order: List[str] = []
    for code, sev, why, _ in found.hits + raw_found.hits:
        if code not in best:
            order.append(code)
        if code not in best or SEVERITY_ORDER.index(sev) > SEVERITY_ORDER.index(best[code][0]):
            best[code] = (sev, why)
    # signature from the decoded text, so plain, URL-encoded and entity-encoded copies of a payload group together
    tokens = list(dict.fromkeys(h[3] for h in found.hits or raw_found.hits))
    evasion += [e for e in found.evasion if e not in evasion]
    severity = max((best[c][0] for c in order), key=SEVERITY_ORDER.index)
    if evasion and severity == "Medium":
        severity = "High"
    digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:12]
    return Detection(
        severity=severity,
        indicators=tuple(order) + (("evasion",) if evasion else ()),
        reasons=tuple(best[c][1] for c in order) + tuple(f"evasion: {e}" for e in evasion),
        fingerprint=f"{','.join(tokens).replace(':', '_')[:40]}:{digest}",  # one ":" (xlink:href, css:url)
        excerpt=_excerpt(text),
    )
