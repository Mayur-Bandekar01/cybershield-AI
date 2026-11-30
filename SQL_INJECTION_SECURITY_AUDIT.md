# SQL Injection Detection and Response: Security Audit

Scope: the SQL injection feature of CyberShield AI and the NimbusHost demo site, built for a college project.
It is only for testing your own site on your own machine and network. Do not point it at anyone else's site,
and do not expose the dashboard (port 8501) to the internet.

| Part | File |
|---|---|
| Detector | `src/sqli_detector.py` |
| Website integration | `target_site.py` (login username, plan search `/search?q=`) |
| Storage and owner actions | `src/database.py` (`sql_injection_events`, `sqli_alerts`) |
| Dashboard | `app.py`, page **SQL Injection Monitoring** (`/sql-injection`) |
| Educational lab | `src/sqli_lab.py`, tab **Educational lab (isolated)** |
| Settings | `src/config.py`: `SQLI_REPEAT_THRESHOLD`, `SQLI_REPEAT_WINDOW_SECONDS`, `SITE_CATALOG_DB` |
| Tests | `tests/test_sql_injection.py` |

## 1. How a request is handled

```
visitor ──► target_site.py
             │ 1. blocked by the owner (either dashboard page) and not a protected IP? ──► 403, stop
             │ 2. inspect the username / search term with sqli_detector.inspect()   (password: never)
             │      suspicious ──► log suspicious_syntax event ──► open/update alert ──► toast + pop-up
             │ 3. carry on as normal: the value is only ever a bound parameter (?)
             │      sqlite3.Error ──► log db_error event, visitor sees a generic 500 page
             ▼
           the normal reply (wrong password / search results). Nothing reveals that the input was flagged.
```

The site never blocks anyone by itself. Only the owner's **Block IP** click does, and the site enforces it with
`is_web_blocked()`, which reads both the brute-force blocks (`web_alerts`) and the SQL injection blocks
(`sqli_alerts`).

## 2. Inputs inspected

| Endpoint | Field | Database use |
|---|---|---|
| `POST /login` | `username` (only if not empty) | compared in memory; recorded in `login_attempts` with a parameterized INSERT |
| `GET /search` | `q` (at most 200 characters) | `search_plans()`: parameterized `LIKE ? ESCAPE '\'` on a **read-only** connection (`?mode=ro`) to the site's own catalog `data/nimbushost_site.db` |
| `POST /login` | `password` | **never inspected, logged or stored** |

The site has no other database-backed inputs. Every SQL statement it runs uses `?` placeholders. The search
escapes `%`, `_` and `\`, so `50%` matches the text "50%" and is not treated as a wildcard.

## 3. Detection logic (`src/sqli_detector.py`)

This is not a list of bad characters or one regular expression. A quote, a semicolon or a SQL word is never
enough on its own. Each value goes through four steps:

1. **Normalize.** Up to 3 rounds of URL decoding and HTML-entity decoding, Unicode NFKC (fullwidth `＇` becomes
   `'`), form feed and vertical tab turned into spaces (they are SQL whitespace), removal of other control
   characters, and unwrapping of MySQL `/*! ... */` comments. Each of these counts as evasion. Smart quotes are
   also mapped back to `'` and `"`, and an em/en dash right after a quote is read as `--` (iPhone Smart
   Punctuation types `admin'--` as `admin’—`). That is the keyboard, not evasion, and a dash elsewhere is prose
   and left alone. The value as typed is scanned too: `%27' OR 1 --` decodes to an escaped `''`, but its real
   `'` still breaks out. At most 4096 characters are analysed: the site's whole request-body limit, so padding
   cannot push a payload out of view.
2. **Tokenize** with a small SQL lexer: strings (with `''` escapes), numbers, words, operators, comments.
3. **Analyse each place the value could land in a query:** bare (numeric context), inside `'...'`, and inside
   `"..."`. In a quoted context, only what comes after the attacker closes the string (the "breakout") is
   code. `O'Brien`, `it's` or `rock 'n' roll` never leave the string, so they cannot change a query and are
   not flagged.
4. **Report SQL structures**, checked a second time with `/* */` comments removed so that `UN/**/ION` is
   caught. A bare value only counts high-signal structures; after a breakout the full rule set applies.

The analyser is itself hardened against hostile input: `LIKE` patterns are evaluated with `fnmatch` (no
backtracking regex, so `'%a%a%a…b'` cannot freeze the site), huge hex literals don't overflow, and if any input
still makes the analysis fail, `inspect()` reports it as a Medium `analysis_error` instead of letting it pass
unlogged. A 4 KB worst case takes under 30 ms.

| Indicator | Severity | When |
|---|---|---|
| `file_or_command` | Critical | `LOAD_FILE(`, `INTO OUTFILE/DUMPFILE`, `xp_cmdshell`, `load_extension(` and similar |
| `stacked_query` | Critical / High | `;` followed by a real statement: DROP/DELETE/UPDATE/INSERT/ALTER/ATTACH/`VACUUM INTO`… is Critical, SELECT/PRAGMA is High. `Let's go; select a plan` is not a statement. |
| `union_select` | High | `UNION [ALL] SELECT` with a select list (also `SELECT(1)`) |
| `tautology` | High | always-true condition after OR (`OR 1=1`, `OR 'a'='a'`); in a bare value only a real comparison counts |
| `comment_truncation` | High | breakout followed immediately by `--`, `#` or an unclosed `/*` (`admin'--`) |
| `time_delay` | High | `SLEEP(5)`, `BENCHMARK(`, `PG_SLEEP(`, `WAITFOR DELAY`, `RANDOMBLOB(≥100000)`; not prose like `sleep (8 hours)` |
| `schema_catalog` | High / Medium | `FROM sqlite_master` / `information_schema` (High); the name mentioned after a breakout (Medium) |
| `subquery` | High | `(SELECT ...)` after a breakout |
| `boolean_probe` | Medium | a constant true/false condition after AND, or after a breakout |
| `db_probe` | Medium | version or error functions, `@@version`, after a breakout |
| `column_probe` | Medium | `ORDER BY 3` or `HAVING 1=1` after a breakout |
| `logic_after_breakout` | High / Medium | breakout plus OR/AND, when nothing more specific matched: High when an OR is followed by a trailing comment (`' OR username IS NOT NULL --`), else Medium. Also Medium for the `'='`, `'-'`, `'<>'` login-bypass family. |
| `analysis_error` | Medium | the input made the analyser fail (see above) |
| `evasion` | raises Medium to High | encoding, inline comments, `CHAR()`/hex/concatenation, mixed-case keywords |

**Severity scale.** *Critical*: destructive or system-level SQL. *High*: data extraction or login bypass.
*Medium*: probing. Nothing below Medium is reported.

**What is stored per detection.** Reasons (plain English), indicator codes, a **fingerprint**
(`<token-shape signature>:<sha256 prefix>`, which groups payloads of the same shape and identifies an exact
payload without keeping it), and an **excerpt**: the decoded value, printable characters only, at most 80
characters.

A detection means the input *looks like* an injection attempt. It never means an attack succeeded, and the
dashboard never says so.

## 4. Event types

| `event_type` | Source | Meaning | Opens an alert? |
|---|---|---|---|
| `suspicious_syntax` | live, lab | the detector flagged an input | live: yes |
| `repeated_attempts` | live | `SQLI_REPEAT_THRESHOLD` suspicious inputs from one IP within `SQLI_REPEAT_WINDOW_SECONDS`; logged once per alert episode, at least High (and the alert stays at least High for the rest of the episode) | marks the alert "repeated" |
| `db_error` | live, lab | a query raised an unexpected `sqlite3.Error`. On the live site the query is parameterized, so this means an operational fault (for example a missing catalog). It is logged with the error type, and the visitor sees a generic page. | no |
| `confirmed_vulnerability` | **lab only** | the input changed the vulnerable query's token structure (it left the string literal) **and** that query returned different rows than the parameterized one. `o''brien` returns different rows only because SQL reads `''` as one quote, so it is not confirmed. | no |

`source` is `live` for real visitors and `lab` for the educational lab (IP `lab-sandbox`). Lab events never
open alerts, never block, and are not counted in the live per-IP statistics.

## 5. Alerts and owner response

* **Alert lifecycle** (`sqli_alerts`): `open → blocked → unblocked` or `open → dismissed`. An alert opens on an
  IP's first suspicious input and stays current while it is open (count, highest severity, last reason,
  endpoints, device). After a dismiss or unblock, a new suspicious input opens a new episode.
* **Concurrency:** state changes run under `BEGIN IMMEDIATE` and recount from the event log, so parallel
  requests from one attacker cannot open two alerts or log `repeated_attempts` twice. The recount is one
  aggregate query on an index over `(ip, source, event_type, ts)`, so a flood of events does not hold the
  write lock long enough to starve the brute-force logging.
* **One key per IP:** events store the IP exactly as the site parsed it, and an IPv6 `%scope` suffix is
  dropped, so alerts, blocks and statistics all match the same address.
* **Block / Dismiss / Unblock** are buttons on the SQL Injection Monitoring page. **Block IP** is also available
  for any listed IP through a manual block selector. A block applies to the whole site (HTTP 403).
  Unblocking on this page does not remove a brute-force block on the same IP; the table shows which block
  applies. Both pages show the other page's blocks (`BLOCKED (SQL injection)` / `BLOCKED (brute force)`),
  don't offer an already-blocked IP for a manual block, and alert cards say when the IP is blocked elsewhere.
  The "SQL Injection Alerts (total)" metric counts detection alerts only, not manual blocks.
* **Protected IPs** (this PC's addresses, gateways and DNS from `get_protected_ips()`): the **Block IP** button is
  disabled for them, the manual selector does not list them, and the site never refuses them even if a block
  row exists.
* **Never automatic:** detection only logs and notifies (dashboard toast and banner, plus a Windows pop-up if
  `DESKTOP_ALERTS`).
* **Separation from brute force:** SQL injection data lives in its own tables. `login_attempts` and
  `web_alerts` are unchanged; the only shared piece is the read-only `is_web_blocked()` check. An injection
  attempt on the login form is still a wrong password, so it also counts toward the brute-force threshold:
  three SQLi logins from one IP open both an SQLi alert and a brute-force alert.

## 6. Educational lab (`src/sqli_lab.py`)

It shows *why* parameterized queries matter by running each input through two implementations:

| Scenario | Vulnerable (input pasted into the SQL text) | Secure (input bound as a parameter) |
|---|---|---|
| Account lookup | `... WHERE username = '{value}'` | `... WHERE username = ?` |
| Login check (with a wrong dummy password) | `... WHERE username = '{value}' AND password_hash = '...'` | `... = ? AND password_hash = ?` |
| Product search | `... WHERE name LIKE '%{value}%'` | `... LIKE '%' \|\| ? \|\| '%'` |

Isolation and safety controls:

* Every run gets a **new in-memory SQLite database** seeded with dummy rows (`users`, `products`,
  `secret_notes` containing fake values), which is closed afterwards. It never opens the NimbusHost catalog
  or the CyberShield database, and no file is written.
* `PRAGMA query_only = ON` and an **authorizer allow-list**: only SELECT and READ plus a short list of harmless
  functions. Writes, PRAGMA, ATTACH, recursive CTEs, `randomblob`, `zeroblob` and `load_extension` are all
  denied. `SQLITE_LIMIT_ATTACHED = 0`, `SQLITE_LIMIT_LENGTH = 1000` (no value or row over 1 KB) and
  `PRAGMA temp_store = MEMORY` (sorts never spill to temp files on disk) are also set.
* A **budget of 2,000,000 SQLite VM instructions and a 1-second deadline** through the progress handler, at most
  25 rows returned, and inputs capped at 300 characters. The instruction budget bounds memory as well as time:
  a 12-table cross join sorted with `ORDER BY` is stopped in about 0.04 s at about 15 MB above baseline.
* **One statement only:** `sqlite3.execute()` rejects stacked statements.
* Inputs the detector rates **Critical** are refused before any query runs.
* Each run logs at most one event, with `source='lab'`.

## 7. Safety invariants and how they are enforced

| Requirement | Enforcement | Test |
|---|---|---|
| Parameterized SQL only on the site | `search_plans()`, `log_login_attempt()`, read-only catalog URI | `test_search_stays_parameterized` |
| Never execute suspicious input as SQL | the site has no string-built SQL; the lab's vulnerable code runs only in the sandbox | `test_sandbox_*`, `test_destructive_input_is_refused` |
| No passwords stored | the password is never passed to the detector or the DB | `test_password_is_never_inspected_or_stored` (scans every table) |
| No automatic blocking | no code path blocks except the owner's buttons | `test_never_blocks_automatically` |
| Protected IPs never blocked | `is_blocked()` skips them; UI disables the buttons | `test_protected_ip_is_never_refused` |
| Lab separate from real events | `source='lab'`, IP `lab-sandbox`, excluded from stats and alerts | `test_tautology_confirmed_only_in_lab`, `test_clear_history_keeps_blocks_and_lab_events` |
| Brute force unchanged | separate tables; same thresholds and lifecycle | `test_brute_force_still_works_and_stays_separate` |
| Attacker text is not rendered | the dashboard shows it with `st.text`/`st.dataframe`; the site HTML-escapes it | `test_search_output_is_escaped` |
| Errors not leaked | generic 500 page, details only in the event log | `test_database_error_is_logged_not_shown` |
| `.env` values not exposed | no new code reads or prints secrets; the site's start-up banner shows the login password only when it is the built-in demo default, never a `TARGET_SITE_PASSWORD` from `.env` | review |
| Detector can't be used to knock the site over | no backtracking regex, overflow-safe literals, `analysis_error` fallback; alerts are raised before any console print, and stdout uses `errors="backslashreplace"` | `test_hostile_inputs_are_fast_and_never_go_unlogged` |
| Firewall protections unchanged | the feature only touches website blocks, not the OS firewall code | review |

## 8. Verification

```powershell
python -m unittest discover -s tests -v
```

```powershell
python verify_all_10_outcomes.py
```

The 34 regression tests cover: normal login and search; POSTs to paths other than `/login` refused, not
counted as logins; the page still answering when the block check's database read fails; detection of 25 attack
payloads (including encoded, comment-split, fullwidth, smart-quote, mixed raw-and-encoded quote and form-feed
ones); 32 benign inputs with no false positive (including sentences like "I can't decide
between plan 1 or 2" and "O’Brien"); detector speed and failure handling on hostile input;
parameterized search; event fields (IP, UTC time, endpoint, field, reason, severity, user agent, excerpt,
fingerprint); per-IP identification, including scoped IPv6; repeated attempts, with severity kept High and
clean endpoint lists; block, dismiss and unblock; manual block; protected IPs; database errors; clearing
history; brute force; and the lab (confirmation, the `o''brien` non-confirmation, refusal, sandbox limits, the
cross-join bound, fresh state per run). `verify_all_10_outcomes.py` still reports 10/10.

The findings of an adversarial review (a ReDoS in `LIKE` evaluation, an overflow that skipped logging, a
false-positive pattern, form-feed and padding evasion, a false lab confirmation, the lab's temp-file spill,
lock hold time under a flood, a severity drop, IP key mismatch for scoped IPv6, and cross-page block status)
are all fixed and covered by the tests above.

## 9. Limitations

* **Signature-based.** The detector recognises known SQL injection structures. A novel or heavily obfuscated
  payload can be missed, and an unusual benign input can still be flagged, especially in the bare (numeric)
  context. Detection is an alerting aid; the protection itself is parameterized queries. Known gaps:
  numeric-context probes without a quote (for example `1 AND 1=2`, rated only when a real comparison follows
  OR) and function names written as quoted identifiers (`[load_extension](...)`). The lab's authorizer
  still denies such functions.
* **Only two inputs** are inspected because the site has no others. Any new database-backed field must call
  `report_sql_injection()` and use parameters.
* **SQLi logins also count as wrong passwords** (see section 5), so one test run can open a brute-force alert
  as well. Dismiss or block it on the Website Brute Force page.
* **Refused requests are also logged as brute force.** A 403 to a blocked IP (from either page) is recorded in
  `login_attempts` as outcome `blocked`, which is the existing brute-force behaviour.
* **Proxy headers.** `CF-Connecting-IP` / `X-Forwarded-For` are trusted only from `127.0.0.1` (the tunnel agent).
  Without a tunnel, `TRUST_PROXY_HEADERS=false` is safer.
* **Lab confirmation** is a row comparison between the two implementations. It proves the vulnerable *demo*
  code is injectable, and nothing about the real site, which has no vulnerable code.
* The dashboard has no login of its own: keep it on `localhost`.
