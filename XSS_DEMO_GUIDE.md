# XSS Detection & Response Demonstration Guide

## Overview

This guide provides **step-by-step demonstrations** of CyberShield AI's XSS monitoring capabilities using the NimbusHost target website and the educational lab.

All demonstrations use:
- **Local target website** (`target_site.py`)
- **CyberShield dashboard** (`app.py`)
- **Controlled test clients** (browser, curl, Python)
- **Safe educational lab** (never executes payloads)

**No external websites are targeted.**

---

## Prerequisites

### 1. Start the Target Website

```powershell
python target_site.py
```

**Output:**
```
Target website live (Ctrl+C to stop). Login: admin / admin@123
  This PC:            http://localhost:5000
  Same Wi-Fi:         http://192.168.1.100:5000
  Plan search:        http://localhost:5000/search
Alert after 5 wrong passwords from one IP within 300s...
XSS checks on the same inputs (always shown HTML-escaped): alerts on the dashboard's XSS Monitoring page.
```

**Verification:**
- Open `http://localhost:5000` in a browser
- You should see the NimbusHost login page
- Login works: username `admin`, password `admin@123`

### 2. Start the CyberShield Dashboard

```powershell
streamlit run app.py
```

**Output:**
```
  You can now view your Streamlit app in your browser.
  Local URL: http://localhost:8501
```

**Verification:**
- Dashboard opens automatically
- Navigate to **XSS Monitoring** (top menu or sidebar link)
- Should show "No XSS attempts yet"

---

## Demonstration Scenarios

### Scenario A: Normal Input (No Alert)

**Objective:** Verify benign inputs do not trigger false positives

#### Test Cases

| Input | Context | Expected Result |
|-------|---------|-----------------|
| `Mayur` | Login username | No alert |
| `VPS` | Plan search | No alert |
| `a < b` | Plan search | No alert (math comparison) |
| `Tom & Jerry` | Plan search | No alert (ampersand text) |
| `O'Brien` | Login username | No alert (apostrophe) |
| `100 GB SSD` | Plan search | No alert |

#### Steps

1. **Test normal login:**
   - Open `http://localhost:5000`
   - Enter username: `Mayur`
   - Enter password: `test123` (wrong password is fine)
   - Click "Sign in"
   - Result: "Invalid username or password" message, no XSS alert

2. **Test plan search:**
   - Click "Browse hosting plans" link
   - Enter search: `VPS`
   - Click "Search"
   - Result: Shows VPS plans, no XSS alert

3. **Test math comparison:**
   - Search: `a < b`
   - Result: "No plans match" message, no XSS alert

4. **Test ampersand:**
   - Search: `Tom & Jerry`
   - Result: No matches, no XSS alert

5. **Test apostrophe:**
   - Login username: `O'Brien`
   - Result: No XSS alert

#### Dashboard Verification

Navigate to **XSS Monitoring** page:
- **Open Alerts**: 0
- **Suspicious Inputs**: 0
- **Recent suspicious events**: Empty table
- Status: "No XSS attempts yet"

**✅ Pass Criteria:**
- All five inputs processed normally
- Zero XSS alerts generated
- Zero events in XSS events table
- Website remains accessible

---

### Scenario B: Basic Script Injection Attempt

**Objective:** Detect and log a classic XSS payload

#### Test Payload

```html
<script>alert('XSS')</script>
```

#### Steps

1. **Inject via plan search:**
   - Open `http://localhost:5000/search`
   - Enter search query: `<script>alert('XSS')</script>`
   - Click "Search"

2. **Observe website response:**
   - Page loads normally (no JavaScript alert box appears)
   - Search results show: "No plans match '&lt;script&gt;alert('XSS')&lt;/script&gt;'"
   - Payload is **HTML-escaped** (shown as text, not executed)
   - Page source shows: `<p>No plans match '&lt;script&gt;...`

3. **Check target website console output:**
   ```
   [XSS    ] 127.0.0.1 /search q: Critical - script element allows arbitrary JavaScript execution
   [ALERT  ] 127.0.0.1 sent suspicious HTML/JavaScript in 'q' on /search (Critical) - block or dismiss it on the dashboard's XSS Monitoring page
   ```

4. **Dashboard verification:**
   - Navigate to **XSS Monitoring** page
   - **Open Alerts**: 1
   - Alert shows:
     - IP: `127.0.0.1`
     - Suspicious inputs: 1
     - Severity: **Critical**
     - Endpoint: `/search`
     - Last reason: "script element allows arbitrary JavaScript execution"
     - Device: Browser name (e.g., "Windows PC", "Chrome")

5. **Check Recent Suspicious Events table:**
   - Row appears with:
     - Event: "Suspicious XSS pattern detected"
     - Severity: Critical
     - Reason: "script element allows arbitrary JavaScript execution"
     - Excerpt: `<script>alert('XSS')</script>` (truncated if longer)
     - Fingerprint: `T=script:a1b2c3d4e5f6` (example)
     - Block status: "ALERT"

#### Desktop Notification (if enabled)

Pop-up appears (Windows Action Center, macOS Notification Center):
```
NimbusHost: XSS alert
127.0.0.1 sent suspicious HTML/JavaScript in 'q' on /search (Critical). Open the dashboard to review this IP.
```

**✅ Pass Criteria:**
- Payload never executed (no alert box in browser)
- Payload shown HTML-escaped in page
- XSS event logged to database
- Alert appears on dashboard
- Severity correctly identified as **Critical**
- Detection reason explains the threat
- Desktop notification appears (if enabled)

---

### Scenario C: HTML Event Handler Attempt

**Objective:** Detect event-handler-based XSS

#### Test Payload

```html
<img src=x onerror=alert(1)>
```

#### Steps

1. **Inject via login username:**
   - Open `http://localhost:5000`
   - Enter username: `<img src=x onerror=alert(1)>`
   - Enter any password
   - Click "Sign in"

2. **Observe response:**
   - Login fails (invalid username)
   - Username shown HTML-escaped in any error context
   - No `onerror` event fires (image never loaded as markup)

3. **Dashboard verification:**
   - **XSS Monitoring** page
   - New alert appears (or existing alert count increases)
   - Severity: **Critical**
   - Detection reason: "event handler onerror executes JavaScript on user interaction"
   - Indicators: `onerror_handler`

4. **Recent events table:**
   - Endpoint: `/login`
   - Field: `username`
   - Excerpt shows the payload (printable chars only)

**✅ Pass Criteria:**
- Handler payload detected as Critical
- No actual onerror event execution
- Alert increments suspicious input count
- Fingerprint groups similar payloads (e.g., all img+onerror combos)

---

### Scenario D: JavaScript URL Attempt

**Objective:** Detect dangerous URL schemes

#### Test Payloads

```
javascript:alert(1)
vbscript:msgbox(1)
data:text/html,<script>alert(1)</script>
```

#### Steps

1. **Test javascript: URL in search:**
   - Search query: `javascript:alert(1)`
   - Dashboard shows:
     - Severity: **Critical**
     - Reason: "dangerous URL scheme (javascript:/vbscript:/data:text/html)"
     - Indicators: may include breakout or scheme detection

2. **Test vbscript: URL:**
   - Login username: `vbscript:msgbox(1)`
   - Dashboard shows similar Critical alert

3. **Test data:text/html URL:**
   - Search: `data:text/html,<script>alert(1)</script>`
   - Detected as Critical (data:text/html scheme)

**✅ Pass Criteria:**
- All three URL schemes detected as Critical
- Website never navigates to the URLs
- Excerpts preserve scheme in fingerprint

---

### Scenario E: Encoded XSS Attempt

**Objective:** Demonstrate evasion detection (normalization)

#### Test Payloads

| Encoding | Payload |
|----------|---------|
| URL-encoded | `%3Cscript%3Ealert(1)%3C%2Fscript%3E` |
| HTML entities | `&lt;script&gt;alert(1)&lt;/script&gt;` |
| Mixed case | `<ScRiPt>alert(1)</ScRiPt>` |
| Fullwidth Unicode | `＜script＞alert(1)＜/script＞` |

#### Steps

1. **URL-encoded payload:**
   - Search: `%3Cscript%3Ealert(1)%3C%2Fscript%3E`
   - Detector normalizes to `<script>alert(1)</script>`
   - Alert reason includes: "evasion: input was URL- or HTML-encoded to hide XSS"
   - Severity raised from Medium to **High** (or stays Critical if script tag)

2. **HTML entity encoded:**
   - Search: `&lt;script&gt;alert(1)&lt;/script&gt;`
   - Normalized and detected
   - Evasion noted in reasons

3. **Mixed case:**
   - Search: `<ScRiPt>alert(1)</ScRiPt>`
   - Detected (HTMLParser is case-insensitive)
   - May note mixed-case evasion

4. **Unicode fullwidth:**
   - Search: `＜script＞alert(1)＜/script＞`
   - NFKC normalization converts to ASCII
   - Detection reasons include: "lookalike Unicode characters"

**✅ Pass Criteria:**
- All encoded variants detected
- Normalization logs explain evasion techniques
- Fingerprints may match (same structure after decoding)
- Severity appropriately elevated for evasion

---

### Scenario F: False-Positive Verification

**Objective:** Confirm benign inputs with special characters are not flagged

#### Test Cases

| Input | Why It's Benign | Expected |
|-------|-----------------|----------|
| `a < b` | Math comparison | No alert |
| `<3` | Heart emoticon | No alert |
| `Tom & Jerry` | Ampersand in text | No alert |
| `O'Brien` | Apostrophe in name | No alert |
| `5 < 10 and 20 > 15` | Multiple comparisons | No alert |
| `Q&A forum` | Ampersand abbreviation | No alert |
| `Plans — VPS` | Em dash (Unicode) | No alert |

#### Steps

1. **Run all test cases** through search or login
2. **Dashboard check:** No XSS alerts generated
3. **Events table:** Empty or only previous malicious attempts

**✅ Pass Criteria:**
- Zero false positives from the list
- Website processes inputs normally
- No events logged for benign inputs

---

## Practical Attack Demonstration: Manual IP Blocking

**Objective:** Show full XSS detection → alert → manual block → enforcement workflow

### Setup

Use a **separate test client** (not your primary browser):
- Different browser profile
- Incognito/private window
- Another device on the same network
- curl command line tool

**Why?** Blocking `127.0.0.1` could lock you out of the website for testing.

### Workflow

#### Step 1: Generate XSS Alert

From the test client:
1. Open `http://localhost:5000/search` (or use network IP if testing from another device)
2. Submit XSS payload: `<script>alert('test')</script>`
3. Verify payload is HTML-escaped in response
4. Dashboard shows new alert for the test client's IP

#### Step 2: Verify Alert Appears

Dashboard → **XSS Monitoring** page:
- **Alerts needing your action** section shows the test client IP
- Review:
  - Severity: Critical
  - Endpoint: /search
  - Detection reason
  - User agent (should match test client)

#### Step 3: Block the IP

1. Click **"Block IP"** button in the alert card
2. Alert moves from "Alerts needing your action" to "Blocked IPs" section
3. Status changes from "open" to "blocked"

#### Step 4: Verify Enforcement

From the test client:
1. Try accessing any page: `http://localhost:5000`
2. **Result:** HTTP 403 Forbidden page
3. Page shows: "403 - Access blocked. Your IP address (X.X.X.X) has been blocked by CyberShield AI after suspicious activity."
4. Try login page: `http://localhost:5000/login` → Same 403
5. Try search: `http://localhost:5000/search?q=VPS` → Same 403

From your primary browser (different IP):
1. Access `http://localhost:5000` → Works normally
2. Only the blocked IP is refused

#### Step 5: Unblock the IP

Dashboard → **Blocked IPs** section:
1. Find the test client IP
2. Click **"Unblock"** button
3. IP removed from blocked list

#### Step 6: Verify Access Restored

From the test client:
1. Refresh `http://localhost:5000`
2. **Result:** Login page loads normally
3. Can log in, search, etc.

**✅ Pass Criteria:**
- XSS payload generates alert
- Manual block prevents all access (HTTP 403)
- Other IPs unaffected
- Unblock restores access immediately
- Block/unblock cycle completes without errors

---

## Cross-Module Blocking Demonstration

**Objective:** Show that blocking on one page affects the entire website

### Scenario

1. **Generate XSS alert** (Scenario B)
2. **Generate SQL injection alert** on the same IP
   - Login username: `admin'--`
   - Now have alerts on **both** monitoring pages

3. **Block IP on XSS Monitoring page**
   - IP gets HTTP 403 on all requests

4. **Check SQL Injection Monitoring page**
   - Same IP shown as "BLOCKED (XSS)" in the status column
   - SQL Injection alert still open (not auto-dismissed)
   - Can separately block from SQL Injection page (redundant but harmless)

5. **Unblock from XSS Monitoring page**
   - IP no longer blocked on that page
   - **But:** If also blocked on SQL Injection page, still gets 403
   - Must unblock on **every page** where it was blocked

**✅ Pass Criteria:**
- Block on one page affects website access
- Other pages show block status
- Alerts remain independent
- Full access restored only when unblocked everywhere

---

## Protected IP Demonstration

**Objective:** Verify local/protected IPs cannot be blocked

### Your Protected IPs

The system automatically protects:
- `127.0.0.1` and `::1` (localhost IPv4 and IPv6)
- Your LAN IP (e.g., `192.168.1.100`)
- Your default gateway (router)
- Your DNS servers

### Steps

1. **Generate XSS alert from localhost:**
   - Use your primary browser on `http://localhost:5000`
   - Submit XSS payload: `<script>alert(1)</script>`
   - Alert appears on dashboard

2. **Attempt to block:**
   - **Block IP** button is **disabled** (grayed out)
   - Hover tooltip: "This PC's own address can't be blocked"
   - Alert text includes: "[this PC's own address: it can't be blocked, test from another device]"

3. **Programmatic block attempt (backend):**
   - Even if database records the block, `is_blocked()` returns `False`
   - Website never refuses protected IPs

**Why?** Prevents accidental lockout during development/testing.

**✅ Pass Criteria:**
- Localhost alerts appear
- Block button disabled
- Website always allows protected IPs
- Warning message shown in alert

---

## Educational Lab Demonstrations

**Objective:** Safe XSS testing without alerts or blocking

### Lab Scenario A: Script Element Injection

1. **Navigate to XSS Monitoring → Educational Lab tab**

2. **Select scenario:** "Search results message (HTML text)"

3. **Select preset:** "Script element"
   - Input auto-fills: `<script>alert('lab')</script>`

4. **Click "Run in lab"**

5. **Result:**
   - **Verdict:** 🔴 "Confirmed in the lab: the input added a script element to the vulnerable page. Nothing was run here, but a browser loading that page would treat it as code."
   - **Detector:** Critical | script_tag | fingerprint shown
   - **Left (Vulnerable HTML):**
     ```html
     <p>No plans match '<script>alert('lab')</script>'.</p>
     ```
   - **Right (Secure HTML):**
     ```html
     <p>No plans match '&lt;script&gt;alert('lab')&lt;/script&gt;'.</p>
     ```
   - **Markup added:** `['<script>', '</script>']`

6. **Verify safety:**
   - No browser alert box appears (HTML shown as text only)
   - Lab events table shows one entry (source: "lab")
   - **No alert** on Live Monitoring tab
   - IP shown as "lab-sandbox"

**✅ Pass Criteria:**
- Lab detects vulnerability confirmation
- Vulnerable vs secure comparison clear
- Nothing executed (shown as source code)
- Lab events separate from live
- Zero impact on alerts/blocking

---

### Lab Scenario B: Attribute Breakout

1. **Select scenario:** "Search box value (quoted attribute)"

2. **Select preset:** "Break out of the quotes: event handler"
   - Input: `" autofocus onfocus="alert('lab')`

3. **Click "Run in lab"**

4. **Result:**
   - **Verdict:** 🔴 Confirmed (onfocus handler added)
   - **Vulnerable HTML:**
     ```html
     <input type="search" name="q" value="" autofocus onfocus="alert('lab')">
     ```
     - Input closed the value attribute and injected `onfocus`
   - **Secure HTML:**
     ```html
     <input type="search" name="q" value="&quot; autofocus onfocus=&quot;alert('lab')">
     ```
     - Quotes escaped, stays inside value attribute

**✅ Pass Criteria:**
- Breakout detected as confirmed XSS
- Secure version shows proper escaping
- Structural difference explained

---

### Lab Scenario C: JavaScript URL

1. **Select scenario:** "Profile website link (href)"

2. **Select preset:** "javascript: URL"
   - Input: `javascript:alert('lab')`

3. **Click "Run in lab"**

4. **Result:**
   - **Verdict:** 🔴 Confirmed (dangerous URL in href)
   - **Vulnerable HTML:**
     ```html
     <a href="javascript:alert('lab')">Visit my website</a>
     ```
   - **Secure HTML:**
     ```html
     <a href="#">Visit my website</a>
     ```
     - Non-HTTP(S) schemes replaced with `#`

**✅ Pass Criteria:**
- Lab confirms javascript: URL threat
- Secure version neutralizes with `href="#"`
- Detection explains the risk

---

### Lab Scenario D: Benign Input

1. **Select scenario:** "Search results message"

2. **Select preset:** "Normal search (VPS)"
   - Input: `VPS`

3. **Click "Run in lab"**

4. **Result:**
   - **Verdict:** 🟢 "No XSS indicator, and the input did not change the page's structure."
   - **Detector:** None (no detection)
   - **Vulnerable HTML:**
     ```html
     <p>No plans match 'VPS'.</p>
     ```
   - **Secure HTML:**
     ```html
     <p>No plans match 'VPS'.</p>
     ```
   - Both identical, no markup added

5. **Lab events table:** Empty (benign inputs not logged)

**✅ Pass Criteria:**
- No false positive
- Both versions identical
- No lab event created
- Clear green verdict

---

## End-to-End Test Workflow

**Complete demonstration: Detection → Alert → Block → Lab Verification**

### Part 1: Live Detection (10 minutes)

1. Start target website and dashboard
2. Run Scenario B (script injection) → Verify alert
3. Run Scenario C (event handler) → Alert increments
4. Run Scenario D (javascript: URL) → Alert increments
5. Dashboard shows:
   - 3 suspicious inputs
   - Severity: Critical
   - Repeated: Yes (after 3rd attempt)

### Part 2: Manual Block (5 minutes)

6. Block the test client IP
7. Verify HTTP 403 enforcement
8. Check SQL Injection page → Shows "BLOCKED (XSS)"
9. Check Website Brute Force page → Shows "BLOCKED (XSS)"

### Part 3: Lab Verification (5 minutes)

10. Switch to Educational Lab tab
11. Run script injection scenario → Confirmed
12. Run breakout scenario → Confirmed
13. Run benign input → No detection
14. Review lab events table → 2 entries (confirmed only)

### Part 4: Cleanup (2 minutes)

15. Unblock test client IP
16. Clear XSS history (keeps blocked IPs if desired)
17. Verify dashboard reset

**✅ Full Pass Criteria:**
- All 4 scenarios detected correctly
- Blocking works across all pages
- Lab isolation verified
- No false positives
- Cleanup successful

---

## Troubleshooting

### No XSS alerts appearing

**Check:**
1. Target website running? → `python target_site.py` should be active
2. Using correct URL? → `http://localhost:5000` or network IP
3. Input actually malicious? → Try `<script>alert(1)</script>`
4. Dashboard on XSS page? → Click "XSS Monitoring" in top menu
5. Database issue? → Check `data/cybershield_live.db` exists

### Website still executes XSS

**This should NEVER happen.** The website always HTML-escapes user input.

**If you see a JavaScript alert box:**
1. Close all browser tabs
2. Clear browser cache (Ctrl+Shift+Delete)
3. Restart target website
4. Try again with fresh payload
5. If still executing → Report as critical bug (target_site.py has a flaw)

### Blocked IP still accessing website

**Checks:**
1. Protected IP? → Localhost/LAN addresses cannot be blocked
2. Browser cache? → Hard refresh (Ctrl+Shift+R)
3. Different IP? → Mobile data vs Wi-Fi have different IPs
4. Actually blocked? → Check "Blocked IPs" section on dashboard

### Lab not confirming XSS

**Expected behavior:**
- Not all suspicious inputs are "confirmed" in the lab
- **Confirmed** = input added executable code to vulnerable page
- **Suspicious** = detector flagged it, but template kept it as text
- **Example:** `<script>alert(1)</script>` in an href attribute (quoted) stays text

### Desktop notifications not appearing

**Enable them:**
1. Edit `.env` file
2. Set `DESKTOP_ALERTS=True`
3. Restart dashboard
4. Check OS notification settings (Windows: Focus Assist off)

---

## Command Reference

### Start Target Website

```powershell
# Default (with Cloudflare tunnel for remote access)
python target_site.py

# Local network only (no tunnel)
python target_site.py --no-tunnel
```

### Start Dashboard

```powershell
streamlit run app.py
```

### Run Tests

```powershell
# XSS detector tests (141 tests)
python -m pytest tests/test_xss.py -v

# XSS integration tests (17 tests)
python -m pytest tests/test_xss_integration.py -v

# All XSS tests
python -m pytest tests/test_xss*.py -v
```

### Database Queries

```powershell
# View XSS events
sqlite3 data/cybershield_live.db "SELECT * FROM xss_events ORDER BY id DESC LIMIT 10;"

# View XSS alerts
sqlite3 data/cybershield_live.db "SELECT * FROM xss_alerts ORDER BY id DESC;"

# Check blocked IPs
sqlite3 data/cybershield_live.db "SELECT ip, status FROM xss_alerts WHERE status='blocked';"
```

---

## Demonstration Checklist

Before presenting:
- [ ] Target website running (`python target_site.py`)
- [ ] Dashboard running (`streamlit run app.py`)
- [ ] Database cleared (or clean state)
- [ ] Test client ready (separate browser/device)
- [ ] Network connectivity verified
- [ ] Desktop alerts enabled (optional)

During demonstration:
- [ ] Show normal input (no alert)
- [ ] Show script injection (Critical alert)
- [ ] Show event handler (Critical alert)
- [ ] Show encoded payload (evasion detection)
- [ ] Manual block from test client
- [ ] Verify HTTP 403 enforcement
- [ ] Unblock and restore access
- [ ] Educational lab (3 scenarios)
- [ ] Clear history

Success metrics:
- [ ] Zero false positives from benign inputs
- [ ] 100% detection of test payloads
- [ ] Block/unblock cycle works
- [ ] Lab isolation confirmed
- [ ] Cross-module blocking shown
- [ ] Protected IP handling verified

---

## Safety Reminders

1. **Never test against external websites** — Only use `localhost:5000`
2. **Never execute actual XSS** — The website escapes everything
3. **Never store real passwords** — Use dummy data only
4. **Never share victim IPs** — This is for demonstration, not production
5. **Always warn audience** — "This is a controlled test environment"

---

## Support

For issues or questions:
- Review implementation: `src/xss_detector.py`, `target_site.py`
- Check test cases: `tests/test_xss_integration.py`
- Read dashboard guide: `XSS_DASHBOARD_GUIDE.md`
- Inspect database: `data/cybershield_live.db`

**Next Steps:** See `XSS_IMPLEMENTATION_SUMMARY.md` for technical architecture details.
