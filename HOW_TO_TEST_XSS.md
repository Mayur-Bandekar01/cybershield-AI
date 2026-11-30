# How to Test XSS Detection — Step-by-Step Guide

## ✅ System Status

Both services are **currently running**:
- 🌐 **Target Website:** http://localhost:5000
- 📊 **Dashboard:** http://localhost:8502

---

## 🎯 Quick Test (5 Minutes)

### Step 1: Open the Target Website

**Click this link or copy to browser:**
```
http://localhost:5000
```

You should see:
- **NimbusHost** login page
- Blue background with white card
- Username and password fields
- "Browse hosting plans" link at bottom

---

### Step 2: Try XSS on Search Page

1. **Click** "Browse hosting plans" link (or go to http://localhost:5000/search)

2. **In the search box**, type this XSS payload:
   ```html
   <script>alert('XSS')</script>
   ```

3. **Click "Search" button**

4. **What you should see:**
   - ✅ Page loads normally (no JavaScript alert box)
   - ✅ Your input appears as **plain text**: `No plans match '<script>alert('XSS')</script>'`
   - ✅ Payload is **HTML-escaped** (safe, not executed)

---

### Step 3: Check the Dashboard

1. **Open dashboard** (new tab):
   ```
   http://localhost:8502/xss
   ```
   Or click **"XSS Monitoring"** in the top menu

2. **Look for red banner at top:**
   ```
   🔴 1 XSS alert(s): block or dismiss them on the XSS Monitoring page [✕]
   ```

3. **Scroll down to "Alerts needing your action"**

   You should see a card with:
   - **IP:** 127.0.0.1 (your localhost)
   - **Suspicious inputs:** 1
   - **Severity:** Critical 🔴
   - **Endpoint:** /search
   - **Last reason:** "script element allows arbitrary JavaScript execution"
   - **Device:** Your browser (e.g., Windows PC, Chrome)

4. **Scroll to "Recent suspicious events" table**

   You should see:
   - **Event:** Suspicious XSS pattern detected
   - **Severity:** Critical
   - **Reason:** script element allows arbitrary JavaScript execution
   - **Excerpt:** `<script>alert('XSS')</script>`
   - **Fingerprint:** T=script:xxxxxx (unique hash)

---

## 🧪 More XSS Tests

### Test 2: Event Handler Attack

**Where:** Search box at http://localhost:5000/search

**Payload:**
```html
<img src=x onerror=alert(1)>
```

**Expected Result:**
- ✅ No image loads, no alert box
- ✅ Dashboard shows **Critical** alert
- ✅ Reason: "event handler onerror executes JavaScript on user interaction"

---

### Test 3: JavaScript URL

**Where:** Search box

**Payload:**
```
javascript:alert(1)
```

**Expected Result:**
- ✅ Treated as search term (not executed)
- ✅ Dashboard shows **Critical** alert
- ✅ Reason: "dangerous URL scheme (javascript:/vbscript:/data:text/html)"

---

### Test 4: Encoded XSS (Evasion Test)

**Where:** Search box

**Payload (URL-encoded):**
```
%3Cscript%3Ealert(1)%3C%2Fscript%3E
```

**Expected Result:**
- ✅ Detector normalizes to `<script>alert(1)</script>`
- ✅ Dashboard shows **Critical** (or **High** due to evasion)
- ✅ Reason mentions: "evasion: input was URL- or HTML-encoded to hide XSS"

---

### Test 5: Benign Input (Should NOT Alert)

**Where:** Search box

**Try these normal searches:**
```
VPS
WordPress hosting
a < b
Tom & Jerry
O'Brien
100 GB SSD
```

**Expected Result:**
- ✅ All search normally
- ✅ **NO alerts** in dashboard
- ✅ No XSS events logged

---

## 🔐 Test IP Blocking

### Step 1: Generate Multiple Alerts

1. Submit 3 different XSS payloads:
   - `<script>alert(1)</script>`
   - `<img src=x onerror=alert(2)>`
   - `<svg onload=alert(3)>`

2. Dashboard should show:
   - **3 suspicious inputs**
   - **REPEATED ATTEMPTS** indicator

---

### Step 2: Block Your IP

1. **On XSS Monitoring page**, find your alert card

2. **Click "Block IP" button** (blue button)

3. Alert moves to **"Blocked IPs"** section

---

### Step 3: Test Block Enforcement

1. **Try to access website:** http://localhost:5000

2. **Expected Result:**
   ```
   403 - Access blocked
   Your IP address (127.0.0.1) has been blocked by CyberShield AI
   after suspicious activity.
   ```

3. **All pages blocked:**
   - Login page: Blocked ❌
   - Search page: Blocked ❌
   - Any endpoint: Blocked ❌

---

### Step 4: Unblock Your IP

1. **Return to dashboard:** http://localhost:8502/xss

2. **In "Blocked IPs" section**, find your IP

3. **Click "Unblock" button**

4. **Try website again:** http://localhost:5000
   - ✅ Access restored
   - ✅ Website works normally

---

## 🧪 Educational Lab Testing

### Safe Testing Environment (No Alerts, No Blocking)

1. **Go to XSS Monitoring page:** http://localhost:8502/xss

2. **Click "Educational Lab (Isolated)" tab**

3. **Try a test scenario:**
   - **Scenario:** "Search results message (HTML text)"
   - **Preset:** "Script element"
   - **Input:** `<script>alert('lab')</script>` (auto-filled)
   - **Click "Run in lab"**

4. **Review results:**
   - **Verdict:** 🔴 "Confirmed in the lab" (red box)
   - **Left side (Vulnerable):** Shows `<script>` tags in HTML
   - **Right side (Secure):** Shows `&lt;script&gt;` (escaped)
   - **Markup added:** `['<script>', '</script>']`

5. **Important:**
   - ✅ Nothing executed (shown as source code only)
   - ✅ No alert on "Live Monitoring" tab
   - ✅ IP not blocked
   - ✅ Safe learning environment

---

## 📊 Dashboard Features to Check

### 1. Overview Statistics (Top of page)

Should update in real-time:
- **XSS Alerts (total):** Increases with each test
- **Unique Source IPs:** Shows 1 (127.0.0.1)
- **Suspicious Inputs:** Count of XSS attempts
- **Open Alerts:** Alerts needing action
- **Blocked IPs:** Count of blocked addresses

---

### 2. Source IPs Table

Shows per-IP aggregated data:
- **ip:** 127.0.0.1
- **suspicious_inputs:** Total count
- **repeated:** "yes" or "no"
- **max_severity:** Highest seen (Critical/High/Medium)
- **endpoints:** /search, /login
- **block_status:** "ALERT" or "BLOCKED"

---

### 3. Dismissible Banners (NEW!)

**Red banner with 'X' button:**
```
🔴 1 XSS alert(s): block or dismiss them on the XSS Monitoring page [✕]
```

**Test dismissal:**
1. Click **'✕'** button
2. Banner disappears
3. Alert still in "Alerts needing your action" section
4. Hover 'X': Tooltip says "Hide this notice. The alert stays open."

---

## 🎓 What You're Learning

### 1. **XSS Detection Works**
- ✅ Structural analysis (not just character filtering)
- ✅ Normalization handles encoded payloads
- ✅ No false positives on benign input

### 2. **Website is Safe**
- ✅ HTML escaping prevents execution
- ✅ Parameterized SQL prevents injection
- ✅ Detection is monitoring, not prevention

### 3. **Dashboard is Real-Time**
- ✅ Events logged to database
- ✅ Alerts aggregate by IP
- ✅ Manual blocking enforced (HTTP 403)

### 4. **Lab is Isolated**
- ✅ Safe testing without affecting real monitoring
- ✅ Shows vulnerable vs. secure code comparison
- ✅ Educational, not production

---

## 🚨 Common Issues

### Issue 1: "No XSS attempts yet"

**Solutions:**
- Ensure target website is running (http://localhost:5000)
- Try the script payload: `<script>alert(1)</script>`
- Check you're on XSS Monitoring page (not SQL Injection)

---

### Issue 2: "Can't access website (403)"

**Cause:** You blocked your own IP (127.0.0.1)

**Solution:**
1. Go to dashboard: http://localhost:8502/xss
2. Find "Blocked IPs" section
3. Click "Unblock" button
4. Try website again

---

### Issue 3: "Alert not appearing"

**Check:**
- Dashboard URL correct? http://localhost:8502/xss
- Auto-refresh enabled? (toggle in sidebar)
- Payload actually malicious? (try `<script>alert(1)</script>`)

---

### Issue 4: "Website executes XSS"

**This should NEVER happen!**

The website always escapes HTML. If you see a JavaScript alert box:
1. Clear browser cache (Ctrl+Shift+Delete)
2. Close all tabs
3. Restart target website
4. If still executing → Report as critical bug

---

## 🎯 Success Checklist

After testing, you should have verified:

- [ ] XSS payload detected (script tag)
- [ ] Alert appears on dashboard
- [ ] Severity is Critical
- [ ] Detection reason explains threat
- [ ] Benign inputs pass through (no false positives)
- [ ] Manual IP blocking works (HTTP 403)
- [ ] Unblocking restores access
- [ ] Educational lab runs safely
- [ ] Dismissible banner has 'X' button
- [ ] Banner hides on click

---

## 📸 Visual Guide

### What You Should See

**1. Target Website (Before XSS):**
```
┌─────────────────────────────────┐
│ NimbusHost                      │
│ Hosting control panel - sign in│
│ ┌─────────────────────────────┐│
│ │ Search: [____________]  🔍  ││
│ └─────────────────────────────┘│
└─────────────────────────────────┘
```

**2. Dashboard Alert (After XSS):**
```
┌────────────────────────────────────────────┐
│ 🔴 1 XSS alert(s): block or dismiss... [✕]│
└────────────────────────────────────────────┘

Alerts needing your action (1)
┌────────────────────────────────────────────┐
│ IP 127.0.0.1 | 1 suspicious input(s)      │
│ Severity: Critical 🔴 | /search            │
│ Reason: script element allows arbitrary... │
│ [ Block IP ]  [ Dismiss ]                  │
└────────────────────────────────────────────┘
```

**3. Blocked Access (After blocking):**
```
┌────────────────────────────────────────────┐
│ 403 - Access blocked                       │
│                                             │
│ Your IP address (127.0.0.1) has been      │
│ blocked by CyberShield AI after            │
│ suspicious activity.                        │
└────────────────────────────────────────────┘
```

---

## 🎓 Advanced Testing (Optional)

### Test Cross-Module Blocking

1. **Generate XSS alert** (as above)
2. **Go to SQL Injection page:** http://localhost:8502/sql-injection
3. **Submit SQL injection:** Login with username `admin'--`
4. **Now you have alerts on BOTH pages**
5. **Block IP on XSS page**
6. **Check SQL Injection page:** Shows "BLOCKED (XSS)"
7. **Both modules share blocking!**

---

### Test Protected IP

**Note:** 127.0.0.1 (localhost) is a protected IP by default.

**What this means:**
- Block button may be **disabled** on dashboard
- Alert text shows: "[this PC's own address: it can't be blocked, test from another device]"
- Even if blocked in database, `is_blocked()` returns False
- Website always allows access

**To test real blocking:**
- Use a different device on your network
- Or use a separate browser profile
- Or disable protected IP list (not recommended)

---

## 🔧 Commands Reference

### Start Services
```powershell
# Terminal 1: Target Website
python target_site.py

# Terminal 2: Dashboard
python -m streamlit run app.py
```

### Stop Services
```powershell
# Press Ctrl+C in each terminal
```

### Run Tests
```powershell
# XSS detector tests
python -m pytest tests/test_xss.py -v

# Integration tests
python -m pytest tests/test_xss_integration.py -v
```

---

## 📚 Documentation

For more information:
- **Dashboard Guide:** `XSS_DASHBOARD_GUIDE.md`
- **Demo Guide:** `XSS_DEMO_GUIDE.md`
- **Implementation:** `XSS_IMPLEMENTATION_SUMMARY.md`
- **New Feature:** `DISMISSIBLE_BANNERS_FEATURE.md`

---

## ✅ You're Ready!

**Everything is set up and running:**
- ✅ Target website: http://localhost:5000
- ✅ Dashboard: http://localhost:8502/xss
- ✅ Both services running
- ✅ Ready for testing

**Start with the Quick Test above, then explore more advanced scenarios!**

---

**Happy Testing! 🚀**
