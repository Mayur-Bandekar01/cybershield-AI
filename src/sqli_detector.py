"""SQL injection indicator detection for user-controlled website input (never passwords).

This is not a character blocklist or a single regular expression. Each value goes through four steps:

1. Normalize. Up to 3 rounds of URL and HTML-entity decoding, Unicode NFKC (fullwidth quotes become ASCII
   quotes), removal of control characters, and unwrapping of MySQL executable comments (/*!50000 ... */).
   Any change is noted as evasion.
2. Tokenize with a small SQL lexer: strings with '' escapes, numbers, words, operators, comments.
3. Analyse the value in each place it could land in a query: bare (numeric), inside '...' and inside "...".
   In a quoted context, only what follows the attacker closing the string (the "breakout") is code. A value
   that never leaves the string, such as O'Brien, it's or Rock 'n' Roll, cannot change a query and is never
   flagged.
4. Report SQL structures, not characters. In a bare value only high-signal structures count; after a
   breakout the full rule set applies.

Severity
  Critical  destructive or system-level SQL: a stacked DROP, DELETE, UPDATE, INSERT, ALTER or ATTACH
            statement, or file and command access (LOAD_FILE, INTO OUTFILE, xp_cmdshell, load_extension)
  High      data extraction or login bypass: UNION SELECT, an always-true condition, a stacked SELECT,
            a subquery, a time-delay function, reading the schema catalog, comment truncation right after
            a breakout
  Medium    probing: a lone OR/AND after a breakout, constant true/false probes, database fingerprint
            functions, ORDER BY column counting, mentioning a catalog table
Evasion (extra encoding, inline comments, CHAR() or hex string building, mixed-case keywords) is listed as a
reason and raises Medium to High. Nothing below Medium is reported.

A detection means the input looks like an injection attempt. It never means an attack succeeded: the website
only runs parameterized queries.
"""
import fnmatch
import hashlib
import html
import re
import unicodedata
from dataclasses import dataclass
from typing import List, Optional, Tuple
from urllib.parse import unquote

MAX_ANALYZED_CHARS = 4096  # covers target_site's whole 4 KB request body, so padding can't push a payload out
SEVERITY_ORDER = ("Medium", "High", "Critical")  # ascending
EVENT_TYPES = {
    "suspicious_syntax": "Suspicious SQL syntax detected",
    "repeated_attempts": "Repeated SQL injection attempts",
    "db_error": "Unexpected database query error",
    "confirmed_vulnerability": "Confirmed SQL injection vulnerability (isolated lab test)",
}

LOGIC_OR = {"OR", "||", "XOR"}
LOGIC_AND = {"AND", "&&"}
OBJECT_KINDS = {"TABLE", "DATABASE", "VIEW", "INDEX", "TRIGGER", "SCHEMA", "USER", "PROCEDURE", "FUNCTION",
                "TEMP", "TEMPORARY", "VIRTUAL", "UNIQUE", "LOGIN"}
TIME_FUNCS = {"SLEEP", "PG_SLEEP", "PG_SLEEP_FOR", "BENCHMARK", "RANDOMBLOB", "DBMS_LOCK.SLEEP",
              "DBMS_PIPE.RECEIVE_MESSAGE"}
FILE_FUNCS = {"LOAD_FILE", "LOAD_EXTENSION", "READFILE", "WRITEFILE", "XP_CMDSHELL", "SP_OACREATE", "SYS_EXEC",
              "SYS_EVAL", "LO_IMPORT", "LO_EXPORT", "PG_READ_FILE", "UTL_HTTP.REQUEST", "UTL_INADDR.GET_HOST_ADDRESS"}
PROBE_FUNCS = {"SQLITE_VERSION", "VERSION", "DATABASE", "USER", "CURRENT_USER", "SYSTEM_USER", "SESSION_USER",
               "DB_NAME", "SCHEMA", "EXTRACTVALUE", "UPDATEXML", "GTID_SUBSET", "CONVERT", "CAST"}
CATALOGS = ("SQLITE_MASTER", "SQLITE_SCHEMA", "SQLITE_TEMP_MASTER", "INFORMATION_SCHEMA", "PG_CATALOG",
            "PG_TABLES", "PG_SHADOW", "PG_USER", "MYSQL.USER", "SYSOBJECTS", "SYSCOLUMNS", "SYS.TABLES",
            "SYS.OBJECTS", "SYS.COLUMNS", "ALL_TABLES", "USER_TABLES", "DBA_USERS", "MSYSOBJECTS")
SQL_KEYWORDS = {"SELECT", "UNION", "FROM", "WHERE", "INSERT", "UPDATE", "DELETE", "DROP", "CREATE", "ALTER", "TABLE",
                "INTO", "VALUES", "SET", "ORDER", "GROUP", "BY", "HAVING", "LIMIT", "OFFSET", "JOIN", "LIKE", "NULL",
                "NOT", "IS", "AS", "EXEC", "EXECUTE", "WAITFOR", "DELAY", "ATTACH", "PRAGMA", "CASE", "WHEN", "THEN",
                "ELSE", "END", "ALL", "DISTINCT", "TRUE", "FALSE", "DECLARE", "TRUNCATE", "OR", "AND", "XOR",
                "SLEEP", "BENCHMARK"}

_PCT = re.compile(r"%[0-9a-fA-F]{2}")
# iPhone/Mac "Smart Punctuation" (and Word) rewrite typed quotes and "--"; some databases best-fit them back
_SMART_PUNCT = str.maketrans({"‘": "'", "’": "'", "‚": "'", "‛": "'", "ʼ": "'",
                              "“": '"', "”": '"', "„": '"'})
# a dash is a comment only right after a quote (admin’—); elsewhere it is prose ("plan 1 or 2 — help")
_QUOTE_DASH = re.compile(r"(['\"]\s*)[–—]")
_EXEC_COMMENT = re.compile(r"/\*!\d*(.*?)\*/", re.S)
_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.S)
_WORD = re.compile(r"@{0,2}[^\W\d][\w$]*(?:\.[^\W\d][\w$]*)*")
_NUM = re.compile(r"0[xX][0-9a-fA-F]+|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?")
_NUM_PREFIX = re.compile(r"\s*[+-]?\d+(?:\.\d+)?")
_NOT_LITERAL = object()


@dataclass(frozen=True)
class Tok:
    kind: str            # str, num, word, op, punct, comment, other
    text: str
    closed: bool = True  # strings and block comments: ended before the input did


@dataclass(frozen=True)
class Detection:
    severity: str                  # Medium, High or Critical
    indicators: Tuple[str, ...]    # rule codes, e.g. ("tautology", "comment_truncation")
    reasons: Tuple[str, ...]       # one plain-language sentence per indicator
    fingerprint: str               # token signature + short hash, groups payloads without storing them
    excerpt: str                   # printable, truncated, decoded input

    @property
    def reason(self) -> str:
        return "; ".join(self.reasons)


def tokenize(s: str) -> List[Tok]:
    toks, i, n = [], 0, len(s)
    while i < n:
        c = s[i]
        if c.isspace():
            i += 1
        elif c in "'\"":
            j = i + 1
            while j < n and not (s[j] == c and s[j + 1:j + 2] != c):
                j += 2 if s[j] == c else 1  # a doubled quote inside a string is an escaped quote
            toks.append(Tok("str", s[i + 1:j], j < n))
            i = j + 1
        elif c == "`":
            j = s.find("`", i + 1)
            j = n if j < 0 else j
            toks.append(Tok("word", s[i + 1:j]))
            i = j + 1
        elif s.startswith("--", i) or c == "#":
            j = s.find("\n", i)
            j = n if j < 0 else j
            toks.append(Tok("comment", s[i:j]))
            i = j
        elif s.startswith("/*", i):
            j = s.find("*/", i + 2)
            end = n if j < 0 else j + 2
            toks.append(Tok("comment", s[i:end], j >= 0))
            i = end
        elif m := _NUM.match(s, i):
            toks.append(Tok("num", m.group()))
            i = m.end()
        elif m := _WORD.match(s, i):
            toks.append(Tok("word", m.group()))
            i = m.end()
        elif s[i:i + 2] in ("<=", ">=", "<>", "!=", "==", "||", "&&"):
            toks.append(Tok("op", s[i:i + 2]))
            i += 2
        else:
            toks.append(Tok("op" if c in "=<>+-*/%|&^~!" else "punct" if c in "(),;" else "other", c))
            i += 1
    return toks


def normalize(value: str) -> Tuple[str, List[str]]:
    """Decoded text plus the evasion steps that changed it."""
    text, evasion = value[:MAX_ANALYZED_CHARS], []
    for _ in range(3):
        decoded = html.unescape(unquote(text) if _PCT.search(text) else text)
        if decoded == text:
            break
        text = decoded
        if not evasion:
            evasion.append("input was URL- or HTML-encoded to hide SQL")
    nfkc = unicodedata.normalize("NFKC", text)
    if nfkc != text:
        text = nfkc
        evasion.append("lookalike Unicode characters (e.g. fullwidth quotes)")
    # not counted as evasion: the keyboard did it, so a phone scores the same as a laptop
    text = _QUOTE_DASH.sub(r"\1--", text.translate(_SMART_PUNCT))
    # Form feed / vertical tab are SQL whitespace: turn them into spaces so 'OR\x0c1=1' doesn't fuse into one word
    clean = "".join(ch if ch.isprintable() or ch in " \t\r\n" else " " if ch.isspace() else "" for ch in text)
    if clean != text:
        text = clean
        evasion.append("control characters or null bytes inside the input")
    unwrapped = _EXEC_COMMENT.sub(r" \1 ", text)
    if unwrapped != text:
        text = unwrapped
        evasion.append("MySQL executable comments (/*! ... */)")
    return text, evasion


def _literal(tok: Tok):
    if tok.kind == "num":
        try:
            return float(int(tok.text, 16)) if tok.text[:2].lower() == "0x" else float(tok.text)
        except OverflowError:  # a hex literal beyond float range
            return float("inf")
    if tok.kind == "str":
        return tok.text
    word = tok.text.upper() if tok.kind == "word" else ""
    return {"TRUE": 1.0, "FALSE": 0.0, "NULL": None}.get(word, _NOT_LITERAL)


def _fmt(v) -> str:
    return str(int(v)) if isinstance(v, float) and v.is_integer() else str(v)


def _truthy(v) -> bool:
    if v is None:
        return False
    if isinstance(v, float):
        return v != 0
    m = _NUM_PREFIX.match(v)  # SQL reads a string as its leading number, else 0
    return bool(m) and float(m.group()) != 0


def _compare(a, op: str, b) -> Optional[bool]:
    if a is None or b is None:
        both = a is None and b is None
        return both if op == "IS" else (not both) if op == "IS NOT" else False
    if op in ("LIKE", "NOT LIKE"):
        # fnmatch, not a hand-built regex: '%a%a%a...b' must not backtrack exponentially (ReDoS)
        pattern = "".join("*" if c == "%" else "?" if c == "_" else f"[{c}]" if c in "[]*?" else c
                          for c in _fmt(b).lower())
        hit = fnmatch.fnmatchcase(_fmt(a).lower(), pattern)
        return hit if op == "LIKE" else not hit
    if op == "GLOB":
        return fnmatch.fnmatchcase(_fmt(a), _fmt(b))
    try:
        x, y = float(a), float(b)
    except (TypeError, ValueError):
        x, y = _fmt(a), _fmt(b)
    return {"=": x == y, "==": x == y, "IS": x == y, "!=": x != y, "<>": x != y, "IS NOT": x != y,
            "<": x < y, ">": x > y, "<=": x <= y, ">=": x >= y}.get(op)


def _comparison_op(code: List[Tok], i: int) -> Tuple[Optional[str], int]:
    if i >= len(code):
        return None, i
    t = code[i]
    if t.kind == "op" and t.text in ("=", "==", "!=", "<>", "<", ">", "<=", ">="):
        return t.text, i + 1
    w = t.text.upper() if t.kind == "word" else ""
    nxt = code[i + 1].text.upper() if i + 1 < len(code) and code[i + 1].kind == "word" else ""
    if w == "IS" and nxt == "NOT":
        return "IS NOT", i + 2
    if w == "NOT" and nxt == "LIKE":
        return "NOT LIKE", i + 2
    if w in ("IS", "LIKE", "GLOB"):
        return w, i + 1
    return None, i


def _condition(code: List[Tok], i: int):
    """A constant condition starting at code[i]: ("cmp", bool) for comparisons, ("lit", bool) for a lone
    literal such as OR 1, or None when it depends on real data."""
    negate = False
    while i < len(code) and (code[i].text in ("(", "!") or code[i].kind == "word" and code[i].text.upper() == "NOT"):
        negate ^= code[i].text != "("
        i += 1
    if i >= len(code):
        return None
    left = _literal(code[i])
    op, j = _comparison_op(code, i + 1)
    if op:
        if j >= len(code):
            return None
        right = _literal(code[j])
        if left is _NOT_LITERAL or right is _NOT_LITERAL:
            same_column = (left is _NOT_LITERAL and right is _NOT_LITERAL and code[i].kind == code[j].kind == "word"
                           and code[i].text.lower() == code[j].text.lower())
            if not (same_column and op in ("=", "==", "IS", "LIKE")):
                return None
            return "cmp", not negate  # username = username
        result = _compare(left, op, right)
        return None if result is None else ("cmp", result != negate)
    if left is _NOT_LITERAL:
        return None
    nxt = code[i + 1] if i + 1 < len(code) else None
    # An unclosed string after the literal (the query's own quote) is a syntax error, not a working condition:
    # "I can't decide, plan 1 or 2" must not count as OR 2
    ends_here = nxt is None or nxt.text in (")", ";") or (
        nxt.kind == "word" and nxt.text.upper() in ("LIMIT", "ORDER", "GROUP", "UNION", "OR", "AND"))
    return ("lit", _truthy(left) != negate) if ends_here else None


def _is_select(code: List[Tok], i: int) -> bool:
    """code[i] is SELECT: does real SQL follow (a value list, *, a function call, or a FROM clause)?"""
    j = i + 1
    while j < len(code) and code[j].kind == "word" and code[j].text.upper() in ("ALL", "DISTINCT"):
        j += 1
    while j < len(code) and code[j].text == "(":  # SELECT(1), SELECT((1)) - judged by what's inside
        j += 1
    if j >= len(code):
        return False
    t = code[j]
    if t.kind in ("num", "str") or t.text == "*" or t.text.upper() == "NULL" or t.text.startswith("@@"):
        return True
    if t.kind == "word" and j + 1 < len(code) and code[j + 1].text == "(":
        return True
    return any(code[k].kind == "word" and code[k].text.upper() == "FROM" for k in range(j + 1, len(code)))


def _statement(code: List[Tok], i: int) -> Optional[Tuple[str, str]]:
    """(keyword, severity) when code[i] starts a real SQL statement, judged by its grammar, not one word."""
    def kw(k):
        return code[k].text.upper() if 0 <= k < len(code) and code[k].kind == "word" else ""

    w, nxt = kw(i), kw(i + 1)
    is_name = i + 1 < len(code) and code[i + 1].kind in ("word", "str")
    if w == "SELECT" and _is_select(code, i):
        return w, "High"
    if (w in ("DROP", "CREATE", "ALTER") and nxt in OBJECT_KINDS) or (w == "TRUNCATE" and is_name) \
            or (w == "DELETE" and nxt == "FROM") or (w in ("INSERT", "REPLACE") and nxt == "INTO") \
            or (w == "UPDATE" and is_name and kw(i + 2) == "SET") or (w == "ATTACH" and (nxt == "DATABASE" or is_name)) \
            or (w in ("EXEC", "EXECUTE", "GRANT", "REVOKE") and is_name) or w == "SHUTDOWN" \
            or (w == "VACUUM" and "INTO" in (nxt, kw(i + 2))):  # VACUUM INTO writes a copy of the database to a file
        return w, "Critical"
    if (w == "PRAGMA" and is_name) or (w == "DECLARE" and code[i + 1].text.startswith("@") if is_name else False):
        return w, "High"
    return None


def _analyze(tokens: List[Tok], breakout: bool) -> List[Tuple[str, str, str]]:
    """Indicators in one context. `tokens` is everything after the breakout (or the whole bare value)."""
    hits = []
    code = [t for t in tokens if t.kind != "comment"]  # comments act as whitespace in SQL

    def kw(k):
        return code[k].text.upper() if 0 <= k < len(code) and code[k].kind == "word" else ""

    def txt(k):
        return code[k].text if 0 <= k < len(code) else ""

    if breakout:
        j = 0
        while j < len(tokens) and tokens[j].text == ")":
            j += 1
        first = tokens[j] if j < len(tokens) else None
        if first and first.kind == "comment" and (
                not first.text.startswith("/*") or not first.closed or j == len(tokens) - 1):
            hits.append(("comment_truncation", "High",
                         "closes the string and comments out the rest of the query (login-bypass pattern)"))

    for i, t in enumerate(code):
        w = kw(i)
        logic = w if w in LOGIC_OR | LOGIC_AND else t.text if t.kind == "op" and t.text in ("||", "&&") else ""
        if logic:
            cond = _condition(code, i + 1)
            if cond and logic in LOGIC_OR and cond[1] and (cond[0] == "cmp" or breakout):
                hits.append(("tautology", "High", f"always-true condition after {logic} (returns every row)"))
            elif cond and breakout:
                hits.append(("boolean_probe", "Medium", "constant true/false condition (boolean-based blind probe)"))
        if w == "UNION":
            j = i + 1
            while kw(j) in ("ALL", "DISTINCT") or txt(j) == "(":
                j += 1
            if kw(j) == "SELECT" and _is_select(code, j):
                hits.append(("union_select", "High", "UNION SELECT appends attacker-chosen rows to the result"))
        if t.kind == "punct" and t.text == ";":
            stmt = _statement(code, i + 1)
            if stmt:
                hits.append(("stacked_query", stmt[1], f"';' starts a second statement ({stmt[0]})"))
        if w in TIME_FUNCS and txt(i + 1) == "(" and i + 2 < len(code) and code[i + 2].kind in ("num", "str"):
            # SLEEP(5), BENCHMARK(9999999, ...), or RANDOMBLOB(<huge>) - not prose like "sleep (8 hours)"
            if txt(i + 3) in (")", ",") if w != "RANDOMBLOB" else (
                    code[i + 2].kind == "num" and _literal(code[i + 2]) >= 100000):
                hits.append(("time_delay", "High", f"time-delay function {w}() (time-based blind injection)"))
        if w == "WAITFOR" and kw(i + 1) in ("DELAY", "TIME"):
            hits.append(("time_delay", "High", "WAITFOR DELAY (time-based blind injection)"))
        if (w in FILE_FUNCS and i + 1 < len(code) and (txt(i + 1) == "(" or code[i + 1].kind == "str")) or (
                w == "INTO" and kw(i + 1) in ("OUTFILE", "DUMPFILE")):
            hits.append(("file_or_command", "Critical", f"file or OS command access ({w})"))
        if any(w == c or w.startswith(c + ".") for c in CATALOGS):
            if kw(i - 1) == "FROM":
                hits.append(("schema_catalog", "High", f"reads the database schema catalog ({t.text})"))
            elif breakout:
                hits.append(("schema_catalog", "Medium", f"references the schema catalog ({t.text})"))
        if breakout:
            if t.text == "(" and kw(i + 1) == "SELECT" and _is_select(code, i + 1):
                hits.append(("subquery", "High", "injects a subquery (SELECT ...)"))
            if (w in PROBE_FUNCS and txt(i + 1) == "(") or (t.kind == "word" and t.text.startswith("@@")):
                hits.append(("db_probe", "Medium", f"database fingerprint or error-based function ({t.text})"))
            if w in ("ORDER", "GROUP") and kw(i + 1) == "BY" and i + 2 < len(code) and code[i + 2].kind == "num":
                hits.append(("column_probe", "Medium", f"{w} BY <number> (column-count probing)"))
            if w == "HAVING" and (cond := _condition(code, i + 1)) and cond[0] == "cmp":
                hits.append(("column_probe", "Medium", "HAVING with a constant condition (error-based column probing)"))

    if breakout and not hits:  # only when nothing more specific explains the breakout
        j = 0
        while j < len(code) and code[j].text == ")":
            j += 1
        last = tokens[-1] if tokens else None
        truncated = last is not None and last.kind == "comment" and (last.text[:1] in "-#" or not last.closed)
        if kw(j) in LOGIC_OR | LOGIC_AND or txt(j) in ("||", "&&"):
            if truncated and kw(j) in LOGIC_OR | {"||"}:  # ' OR username IS NOT NULL --
                hits.append(("logic_after_breakout", "High",
                             "closes the string, adds an OR condition and comments out the rest (login-bypass pattern)"))
            else:
                hits.append(("logic_after_breakout", "Medium", "closes the string and continues with OR/AND logic"))
        elif txt(j) in ("=", "==", "<>", "!=", "<", ">", "-") and j + 1 < len(code) and code[j + 1].kind == "str":
            hits.append(("logic_after_breakout", "Medium",
                         f"closes the string and compares it again ('{txt(j)}' login-bypass family)"))
    return hits


def _evasion_in(tokens: List[Tok]) -> List[str]:
    found = []
    code = [t for t in tokens if t.kind != "comment"]
    if any(t.kind == "comment" and t.text.startswith("/*") and t.closed and 0 < k < len(tokens) - 1
           for k, t in enumerate(tokens)):
        found.append("inline comments used as whitespace")
    for k, t in enumerate(code):
        w = t.text.upper() if t.kind == "word" else ""
        nxt = code[k + 1].text if k + 1 < len(code) else ""
        if (w in ("CHAR", "CHR", "NCHAR", "CONCAT") and nxt == "(") or (t.kind == "num" and t.text[:2].lower() == "0x") \
                or (t.text == "||" and k and code[k - 1].kind == "str" and k + 1 < len(code) and code[k + 1].kind == "str"):
            found.append("string built from CHAR(), hex or concatenation")
            break
    if any(t.kind == "word" and t.text.upper() in SQL_KEYWORDS and t.text not in (t.text.lower(), t.text.upper(), t.text.title())
           for t in code):
        found.append("mixed-case SQL keywords")
    return found


def _signature(tokens: List[Tok]) -> str:
    def cls(t: Tok) -> str:
        if t.kind == "word":
            w = t.text.upper()
            return "&" if w in LOGIC_OR | LOGIC_AND else "k" if w in SQL_KEYWORDS or w in TIME_FUNCS else "n"
        if t.kind == "op":
            return "&" if t.text in ("||", "&&") else "o"
        return {"str": "s", "num": "1", "comment": "c", "punct": t.text}.get(t.kind, "?")
    return "".join(cls(t) for t in tokens)[:20]


def _scan(text: str):
    """Yields (hits, tokens, breakout) for the bare value and each quote it can break out of."""
    yield _analyze(tokenize(text), False), tokenize(text), False
    for q in "'\"":
        if q in text:
            toks = tokenize(q + text + q)  # the query's own closing quote follows the value
            if len(toks) > 1 and toks[0].closed:
                yield _analyze(toks[1:], True), toks, True


def inspect(value: str) -> Optional[Detection]:
    """Detection for one user-controlled value, or None when it shows no SQL injection indicator."""
    try:
        return _inspect(value)
    except Exception as exc:  # input that breaks the analyser is itself suspicious; never let it go unlogged
        text = value[:MAX_ANALYZED_CHARS]
        printable = "".join(ch for ch in text if ch.isprintable())
        return Detection("Medium", ("analysis_error",), (f"input could not be fully analysed ({type(exc).__name__})",),
                         "?:" + hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:12],
                         printable[:80] + ("..." if len(printable) > 80 else ""))


def _inspect(value: str) -> Optional[Detection]:
    if not value or not value.strip():
        return None
    text, evasion = normalize(value)
    best: dict = {}
    order: List[str] = []
    strongest_tokens: List[Tok] = []
    top_rank = -1

    def collect(source_text: str, split_by_comments: bool):
        nonlocal strongest_tokens, top_rank
        for hits, toks, _ in _scan(source_text):
            if not hits:
                continue
            for e in _evasion_in(toks):
                if e not in evasion:
                    evasion.append(e)
            for code, sev, why in hits:
                if code not in best:
                    order.append(code)
                    if split_by_comments and "keywords split by inline comments" not in evasion:
                        evasion.append("keywords split by inline comments")
                if code not in best or SEVERITY_ORDER.index(sev) > SEVERITY_ORDER.index(best[code][0]):
                    best[code] = (sev, why)
                if SEVERITY_ORDER.index(sev) > top_rank:
                    top_rank, strongest_tokens = SEVERITY_ORDER.index(sev), toks

    collect(text, False)
    if value[:MAX_ANALYZED_CHARS] != text:
        collect(value[:MAX_ANALYZED_CHARS], False)  # "%27' OR 1 --" decodes to an escaped '' but the raw ' still breaks out
    if "/*" in text:
        collect(_BLOCK_COMMENT.sub("", text), True)  # UN/**/ION -> UNION, a filter-evasion trick
    if not best:
        return None

    severity = SEVERITY_ORDER[top_rank]
    if evasion and severity == "Medium":
        severity = "High"
    reasons = [best[c][1] for c in order] + [f"evasion: {e}" for e in evasion]
    digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:12]
    printable = "".join(ch for ch in text if ch.isprintable())
    excerpt = printable[:80] + ("..." if len(printable) > 80 else "")
    return Detection(
        severity=severity,
        indicators=tuple(order) + (("evasion",) if evasion else ()),
        reasons=tuple(reasons),
        fingerprint=f"{_signature(strongest_tokens)}:{digest}",
        excerpt=excerpt,
    )
