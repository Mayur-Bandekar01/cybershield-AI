# XSS Monitoring Dashboard Guide

## Overview

The **XSS Monitoring** page in CyberShield AI provides real-time monitoring, alerting, and manual IP blocking for Cross-Site Scripting (XSS) attack attempts detected on the NimbusHost target website.

XSS detection covers:
- **Login username** field (`/login`)
- **Plan search** field (`/search`)

The detector identifies suspicious HTML/JavaScript patterns using structural analysis, not simple character filtering. Normal inputs like `a < b`, `Tom & Jerry`, or `O'Brien` are never flagged.

---

## Accessing the XSS Monitoring Page

### From the SOC Console
1. Start the dashboard: `streamlit run app.py`
2. Click **"XSS Monitoring"** in the top navigation bar
3. Or click the **📜 Check XSS** link in the sidebar

### Direct URL
Navigate to: `http://localhost:8501/xss`

---

## Dashboard Layout

The XSS Monitoring page has two tabs:

### **Tab 1: Live Monitoring (Real Visitors)**
Monitors actual website traffic for XSS attempts

### **Tab 2: Educational Lab (Isolated)**
Safe testing environment with deliberately vulnerable code (never rendered)

---

## Live Monitoring Tab

### Overview Statistics (Auto-refreshes every 3 seconds)

Five metrics displayed at the top:

1. **XSS Alerts (total)** — All alerts ever generated (open, dismissed, blocked, unblocked)
2. **Unique Source IPs** — Number of distinct IP addresses that triggered XSS detection
3. **Suspicious Inputs** — Total count of XSS attempts detected
4. **Open Alerts** — Alerts awaiting your action (block or dismiss)
5. **Blocked IPs** — Currently blocked IP addresses

---

## Alert Management

### Alerts Needing Your Action

Each open alert shows:
- **IP Address** — Source of the attack
- **Suspicious Input Count** — Number of XSS attempts from this IP
- **Severity** — Critical / High / Medium
  - **Critical**: Script tags, event handlers (onerror, onload), javascript:/vbscript: URLs
  - **High**: iframe/object/embed elements, CSS expression(), attribute breakout attempts
  - **Medium**: Bare tags without dangerous attributes (probes)
- **REPEATED ATTEMPTS** indicator (appears after threshold is reached)
- **Block Status** — Shows if IP is blocked on another page (SQL Injection, Brute Force)
- **Alert Timestamps** — When first detected and last updated
- **Endpoints** — Which URLs were targeted (/login, /search)
- **Last Reason** — Detection reasoning from the XSS detector
- **Device** — User agent summary (iPhone, Windows PC, etc.)

### Actions on Open Alerts

**Block IP** (Blue button)
- Blocks the IP address immediately
- Target website will refuse all requests from this IP with HTTP 403
- Block is enforced across **all monitoring pages** (XSS, SQL Injection, Brute Force)
- Protected IPs (your local addresses, gateways, DNS) cannot be blocked

**Dismiss** (Gray button)
- Closes the alert without blocking
- IP can continue accessing the website
- Alert moves to "dismissed" status and disappears from the open list

---

### Blocked IPs Section

Lists all currently blocked IPs with:
- **IP Address**
- **Block Timestamp** — When the block was applied
- **Usernames Tried** — If the IP also had brute-force attempts

**Unblock** button
- Removes this IP from the XSS block list
- **Important**: If the same IP is blocked on another page (SQL Injection, Brute Force), those blocks remain independent
- IP will still get HTTP 403 until unblocked on **all pages** where it was blocked

---

## Source IPs Table

Shows aggregated statistics for every IP that triggered XSS detection:

| Column | Description |
|--------|-------------|
| **ip** | Source IP address |
| **suspicious_inputs** | Count of XSS attempts (suspicious_xss events) |
| **repeated** | "yes" if threshold was exceeded (triggers repeated_xss_attempts event) |
| **max_severity** | Highest severity seen from this IP (Critical/High/Medium) |
| **endpoints** | Targeted URLs (comma-separated) |
| **device** | User agent summary |
| **block_status** | ALERT (open), BLOCKED (this page), BLOCKED (SQL Injection), BLOCKED (brute force), or "not blocked" |
| **first_seen** | First detection timestamp (local time) |
| **last_seen** | Most recent detection timestamp |

### Manual Block

Below the table:
1. Select an IP from the dropdown (shows non-blocked IPs only)
2. Click **"Block selected IP"**
3. Alert is created with current statistics and status set to "blocked"

---

## Recent Suspicious Events Table

Shows the last 200 XSS events detected:

| Column | Description |
|--------|-------------|
| **time** | Detection timestamp (local time) |
| **ip** | Source IP |
| **endpoint** | Target URL (/login or /search) |
| **field** | Input field (username or q) |
| **event** | Event type (Suspicious XSS pattern / Repeated XSS attempts) |
| **severity** | Critical / High / Medium |
| **reason** | Detection explanation (why this was flagged) |
| **excerpt** | First 80 printable characters of the input |
| **fingerprint** | Structural signature for grouping similar payloads |
| **block_status** | Current state of this IP |
| **device** | User agent summary |

**Notes:**
- **Timestamps are local** — Database stores UTC, dashboard converts to your timezone
- **Excerpts are sanitized** — Printable characters only, truncated to 80 chars
- **Passwords are never stored** — Only the username field is inspected on `/login`
- **Fingerprints group similar payloads** — Format: `signature:hash` (e.g., `T=script|A=src:a1b2c3d4e5f6`)

---

## Clear XSS History

**Three-dot menu** (top-right of "Source IPs" section):
- Opens a confirmation dialog
- **Deletes all live XSS events** from the database
- **Removes old alerts** (open, dismissed, unblocked)
- **Blocked IPs stay blocked** — Manual unblocking required
- **Lab events are preserved** — Only live (source='live') records are cleared
- **Cannot be undone**

Use this to reset the monitoring view after testing or reviewing incidents.

---

## Educational Lab Tab

### Purpose

Safe environment to test XSS detection without affecting:
- Real website traffic
- Alert generation
- IP blocking

The lab:
1. Builds two HTML pages (vulnerable and secure)
2. Parses them with Python's HTMLParser (never renders in a browser)
3. Compares structure to detect if input became executable code
4. Shows the generated HTML **as source text only** (never executed)

### Test Scenarios

**1. Search Results Message (HTML Text)**
- Template: `<p>No plans match '{value}'.</p>`
- Tests: Can the input break out of the paragraph and inject tags?

**2. Search Box Value (Quoted Attribute)**
- Template: `<input type="search" name="q" value="{value}">`
- Tests: Can the input escape quotes and inject event handlers?

**3. Profile Website Link (href Attribute)**
- Template: `<a href="{value}">Visit my website</a>`
- Tests: Can the input use javascript: URLs or break out?

### Running a Test

1. **Select Scenario** — Choose from dropdown
2. **Select Test Input** — Presets provided, or choose "Custom input"
3. **Enter Input** — Type or paste test payload (max 300 characters)
4. **Click "Run in lab"**

### Results Display

**Verdict** (Color-coded):
- 🔴 **Red (Confirmed XSS)** — Input added script/handler/javascript: URL to vulnerable page
- 🟡 **Yellow (Suspicious)** — Input changed markup but no executable code confirmed
- 🟢 **Green (Benign)** — No XSS indicator, structure unchanged

**Detector Info** (if flagged):
- Severity level
- Detection indicators (script_tag, onerror_handler, etc.)
- Fingerprint

**Side-by-Side HTML** (source text, not rendered):
- **Left**: Vulnerable version (input pasted raw into template)
- **Right**: Secure version (input HTML-escaped or href sanitized)

**Markup Added** — Tags the input introduced to the vulnerable page

### Lab Events Table

Shows last 50 lab runs with:
- Timestamp
- Source: "lab"
- Scenario name
- Event type (confirmed_xss / suspicious_xss / none)
- Severity
- Verdict summary

**Clear Lab Events** button — Removes lab history (live events unaffected)

---

## Cross-Module Blocking Behavior

### Shared Blocking Mechanism

The target website checks `is_web_blocked(ip)` which returns `True` if the IP is blocked on **any** of these pages:
- Website Brute Force
- SQL Injection Monitoring
- **XSS Monitoring** (this page)

### Independent Block Management

Blocking an IP on the XSS page:
- ✅ Prevents access to the entire website (HTTP 403)
- ✅ Shows as "BLOCKED (XSS)" on other monitoring pages
- ❌ Does **not** dismiss alerts on other pages

Unblocking an IP on the XSS page:
- ✅ Removes the XSS block
- ❌ IP still blocked if SQL Injection or Brute Force block exists
- ⚠️ IP must be unblocked on **every page** where it was blocked

### Protected IPs

Your own addresses (localhost, LAN IP, gateway, DNS) are **never** blocked:
- Block button is disabled
- `is_web_blocked()` returns `False`
- Alert shows: **"[this PC's own address: it can't be blocked, test from another device]"**

---

## Notification System

### Desktop Alerts (Optional)

When enabled in `.env` (`DESKTOP_ALERTS=True`):
- 🖥️ **Pop-up** appears on first suspicious input from an IP
- 🖥️ **Pop-up** appears again when repeated threshold is reached
- Message format: `"XSS alert: suspicious HTML/JavaScript input from {ip} (Critical)"`

### Dashboard Banners

Red banner appears on **every page** when XSS alerts are open:
- Shows alert count
- Directs you to this monitoring page
- **X button** (on SOC Console only) — Hides banner for this session, alerts stay open

### In-App Toasts

Small toast notification (bottom-right):
- Appears once per alert (or twice if it becomes "repeated")
- Icon: 📜
- Auto-dismisses after a few seconds

---

## Detection Threshold Configuration

Configured in `.env` or `src/config.py`:

```env
XSS_REPEAT_THRESHOLD=3           # Number of suspicious inputs to trigger "repeated attempts"
XSS_REPEAT_WINDOW_SECONDS=300    # Time window (5 minutes default)
```

**Behavior:**
1. First suspicious input → Alert opens (status: "open")
2. Alert stays open, counting every new XSS attempt
3. When count reaches threshold within window → One `repeated_xss_attempts` event logged
4. Alert's `repeated` field becomes `1`, severity raised to at least "High"

---

## Common Workflows

### 1. Reviewing an XSS Attack

1. Navigate to **XSS Monitoring** page
2. Check **"Alerts needing your action"** section
3. Review IP, severity, endpoints, and detection reason
4. Scroll to **"Recent suspicious events"** table
5. Find events from that IP, check excerpts and reasons
6. Decide: Block or Dismiss

### 2. Blocking a Persistent Attacker

1. Find the IP in "Alerts needing your action"
2. Verify it's not a false positive (check excerpts, reasons)
3. Click **"Block IP"** button
4. Alert moves to "Blocked IPs" section
5. Attacker gets HTTP 403 on all future requests
6. Test: Try accessing the website from that IP → Should see "403 - Access blocked" page

### 3. Unblocking an IP

1. Find IP in **"Blocked IPs"** section
2. Click **"Unblock"** button
3. If IP was also blocked on SQL Injection or Brute Force pages, unblock there too
4. Test: Access should be restored

### 4. Testing XSS Detection Safely

1. Go to **Educational Lab** tab
2. Select scenario (e.g., "Search results message")
3. Try a preset like "Script element"
4. Click **"Run in lab"**
5. Review verdict and HTML comparison
6. No alerts generated, no IP blocked

### 5. Clearing Historical Data

1. Click three-dot menu next to "Source IPs" heading
2. Read confirmation (shows event count and IP count)
3. Click **"Yes, clear history"**
4. All live events and old alerts deleted
5. Blocked IPs stay blocked (manual unblock required)

---

## Troubleshooting

### "No XSS attempts yet"

**Possible causes:**
- Target website not running → Start it: `python target_site.py`
- No traffic yet → Open `http://localhost:5000` and try logging in or searching
- Only benign inputs tested → Try `<script>alert(1)</script>` in search box

### Alert not appearing after XSS attempt

**Checks:**
1. Was input actually suspicious? → Check "Recent suspicious events" table
2. Alert already open for this IP? → Check "Alerts needing your action"
3. IP already blocked? → Check "Blocked IPs" section
4. Lab mode instead of live? → Lab never creates alerts

### Blocked IP still accessing website

**Checks:**
1. Is it a protected IP (localhost, your LAN address)? → Block button disabled
2. Browser cache → Force refresh (Ctrl+Shift+R)
3. Different IP? → Mobile data vs Wi-Fi have different IPs
4. Unblocked on wrong page? → Check all three monitoring pages

### False positives (benign input flagged)

**Expected benign inputs should NOT be flagged:**
- `a < b`, `<3`, `Tom & Jerry`, `O'Brien`, `x > 5`, `Q&A forum`

**If flagged, it's a detector issue** → Report with:
- Exact input value
- Detection reason shown
- Context (login/search field)

### Dashboard not auto-refreshing

**Solution:**
- Toggle **"Auto-Stream Live Updates"** in the sidebar
- When enabled, page refreshes every 3 seconds
- Disable it to freeze the view for analysis

---

## Security Notes

### What XSS Monitoring Detects

✅ **Structural patterns** in HTML/JavaScript (script tags, event handlers, dangerous URLs)  
✅ **Evasion techniques** (URL-encoding, HTML entities, Unicode lookalikes, mixed case)  
✅ **Attribute breakout attempts** (quote escaping, tag injection)  

❌ **Does NOT detect execution** — The website never runs the payload  
❌ **Does NOT analyze responses** — Only user-supplied input is checked  
❌ **Does NOT guarantee safety** — Detection is heuristic, not proof of vulnerability  

### Website Safety Measures

The target website is **always safe**:
1. **HTML escaping** — All user input is escaped with `html.escape()` before rendering
2. **Parameterized queries** — SQL is never constructed from strings
3. **No eval/exec** — User input is never executed as code
4. **HTTP-only links** — JavaScript: URLs are replaced with `#`

**XSS detection is a monitoring tool**, not the primary defense.

### Data Privacy

**Stored in database:**
- Timestamp, IP address, endpoint, field name
- Severity, detection reason, indicators
- Excerpt (first 80 printable characters)
- Fingerprint (structural signature)
- User agent

**Never stored:**
- Passwords
- Complete request bodies
- Cookies or session tokens
- Full payloads (only excerpts)

**Never exposed:**
- Complete malicious payloads in the UI (excerpts only)
- Passwords in any log, table, or alert
- Executable code in lab results (shown as source text)

---

## Configuration Reference

### Environment Variables (.env)

```env
# XSS Detection Thresholds
XSS_REPEAT_THRESHOLD=3                    # Attempts before "repeated" event
XSS_REPEAT_WINDOW_SECONDS=300             # Window for counting (5 min)

# Notifications
DESKTOP_ALERTS=True                       # Enable desktop pop-ups
ALERT_COOLDOWN_SECONDS=300                # Min time between pop-ups for same IP

# Website Blocking
TRUST_PROXY_HEADERS=True                  # Trust X-Forwarded-For from cloudflared tunnel
```

### Database Schema

**xss_events** table:
```sql
id, ts, source, event_type, ip, endpoint, field, severity, reason, 
indicators, fingerprint, excerpt, user_agent
```

**xss_alerts** table:
```sql
id, ip, raised_at, counted_from, events, max_severity, last_reason,
endpoints, user_agent, repeated, status, updated_at
```

**Event types:**
- `suspicious_xss` — Individual XSS attempt
- `repeated_xss_attempts` — Threshold exceeded
- `confirmed_xss` — Lab only (input became executable code)

**Alert statuses:**
- `open` — Needs action
- `dismissed` — Reviewed, not a threat
- `blocked` — IP blocked on this page
- `unblocked` — Was blocked, now cleared

---

## Support & Further Reading

- **XSS Detector Implementation**: `src/xss_detector.py`
- **Target Website Integration**: `target_site.py` (search for `xss_detector`)
- **Database Layer**: `src/database.py` (search for `injection_`)
- **Lab Implementation**: `src/xss_lab.py`
- **Tests**: `tests/test_xss.py`, `tests/test_xss_integration.py`

For demonstration workflows and attack scenarios, see **XSS_DEMO_GUIDE.md**.
