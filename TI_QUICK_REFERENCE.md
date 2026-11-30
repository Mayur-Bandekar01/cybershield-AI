# Threat Intelligence Quick Reference

## 🚀 Quick Start

### Access TI Dashboard
1. Open CyberShield: http://127.0.0.1:8502
2. Navigate to any monitoring page (Brute Force, SQL Injection, or XSS)
3. Scroll to bottom - expand threat intelligence sections

### Check Top Threats
```
📍 Expand: "🎯 Top Threats Across All Modules"
✅ Review: Highest risk IPs first
📊 Action: Click "Show Full Analysis" for details
```

### Analyze Specific IP
```
📍 Expand: "🔍 Analyze Specific IP"
📝 Enter: IP address (e.g., 192.168.1.100)
🔍 Click: "Analyze IP" button
📊 Review: Comprehensive threat report
```

## 🎯 Risk Levels

| Level | Score | Symbol | Action |
|-------|-------|--------|--------|
| CRITICAL | 80-100 | 🔴 | Block immediately |
| HIGH | 60-79 | 🟠 | Block recommended |
| MEDIUM | 40-59 | 🟡 | Monitor closely |
| LOW | 0-39 | 🟢 | Continue monitoring |

## 📊 What You Get

### External Intelligence
- ✅ **AbuseIPDB**: Abuse reports & confidence
- ✅ **GeoIP**: Location, ISP, organization
- ✅ **WHOIS**: Registration details

### Attack Analysis
- ✅ **Pattern Detection**: Attack types & techniques
- ✅ **Cross-Module**: Multi-vector correlation
- ✅ **Temporal**: Timing, frequency, evolution
- ✅ **Sophistication**: Attacker skill assessment

### Actionable Output
- ✅ **Risk Score**: Composite 0-100 rating
- ✅ **Recommendations**: Specific actions to take
- ✅ **Context**: Geographic, organizational data

## 🔧 Key Features by Page

### Website Brute Force (Page 2)
```
📊 Shows: Failed login patterns
🔍 Detects: Username enumeration, credential stuffing
💡 Suggests: IP blocking, rate limiting
```

### SQL Injection (Page 3)
```
📊 Shows: Injection attempt patterns
🔍 Detects: Union-based, error-based, blind SQLi
💡 Suggests: WAF rules, input validation
```

### XSS Monitoring (Page 4)
```
📊 Shows: Script injection patterns
🔍 Detects: Stored, reflected, DOM-based XSS
💡 Suggests: Output encoding, CSP headers
```

## ⚡ Common Actions

### Block High-Risk IP
```
1. Find IP in alert list or top threats
2. Click "Block IP" button
3. IP added to blocklist automatically
4. All future requests from IP denied
```

### Dismiss False Positive
```
1. Review IP analysis carefully
2. If legitimate (LOW risk + valid source):
3. Click "Dismiss" on alert
4. Alert removed from active list
```

### Investigate Pattern
```
1. Open full IP analysis
2. Review "Attack Patterns" section
3. Check temporal analysis for timing
4. Look for multi-vector attacks
```

## 📈 Risk Score Components

```
Composite Score = 
  External Intelligence (40%) +
  Attack Patterns (35%) +
  Temporal Factors (25%)
```

**External (40%):**
- AbuseIPDB confidence score
- Historical abuse reports

**Patterns (35%):**
- Number of attack types
- Attack sophistication
- Target distribution

**Temporal (25%):**
- Attack frequency
- Recent vs. old activity
- Burst vs. sustained

## 🎨 Multi-Vector Attack Indicators

| Attack Types | Sophistication | Priority |
|--------------|----------------|----------|
| 1 type | Basic | Standard |
| 2 types | Moderate | Elevated |
| 3 types | High | URGENT ⚠️ |

**Example URGENT scenario:**
```
IP: 203.0.113.50
✓ Brute Force: 50 attempts
✓ SQL Injection: 15 attempts  
✓ XSS: 8 attempts
→ Sophistication: HIGH
→ Risk Level: CRITICAL
→ Action: BLOCK IMMEDIATELY
```

## 💡 Recommendations by Risk Level

### 🔴 CRITICAL (80-100)
```
✅ Block IP immediately
✅ Deploy WAF rules specific to observed patterns
✅ Enable aggressive rate limiting
✅ Notify security team
✅ Review access logs for successful breaches
✅ Consider blocking entire subnet if pattern continues
```

### 🟠 HIGH (60-79)
```
⚠️ Strong recommendation to block IP
⚠️ Enable enhanced monitoring
⚠️ Review recent activity from this IP
⚠️ Consider temporary ban
⚠️ Alert security team
```

### 🟡 MEDIUM (40-59)
```
📋 Monitor this IP closely
📋 Set up alerts for increased activity
📋 Document observed behavior
📋 Review if activity escalates
```

### 🟢 LOW (0-39)
```
✓ Continue standard monitoring
✓ No immediate action required
```

## 🔍 Temporal Pattern Indicators

### Burst Attack (High Risk)
```
📊 Many attempts in short time
⏱️ < 1 minute between attacks
🎯 Automated attack tool detected
→ Risk: +15 points
```

### Sustained Attack (High Risk)
```
📊 Continuous attempts over time
⏱️ Hours or days duration
🎯 Persistent attacker
→ Risk: +10 points
```

### Sporadic (Lower Risk)
```
📊 Occasional attempts
⏱️ > 1 hour between attacks
🎯 Manual probing or false positive
→ Risk: Normal scoring
```

## 🌍 Geographic Intelligence

### High-Risk Indicators
- Data center / hosting provider
- Known VPN/proxy service
- Mismatch: US IP, non-US TLD
- Recent registration (< 6 months)

### Low-Risk Indicators
- Residential ISP
- Established organization
- Consistent geographic data
- Long registration history

## 📱 Integration Workflow

```
┌─────────────┐
│ Alert       │
│ Generated   │
└──────┬──────┘
       │
       ▼
┌─────────────┐
│ TI          │
│ Enrichment  │◄─── AbuseIPDB, GeoIP, WHOIS
└──────┬──────┘
       │
       ▼
┌─────────────┐
│ Risk        │
│ Scoring     │◄─── Pattern + Temporal Analysis
└──────┬──────┘
       │
       ▼
┌─────────────┐
│ Recommend   │
│ Actions     │
└──────┬──────┘
       │
       ▼
┌─────────────┐
│ Manual      │
│ Review      │◄─── Security Analyst
└──────┬──────┘
       │
       ▼
┌─────────────┐
│ Take        │
│ Action      │  → Block / Dismiss / Escalate
└─────────────┘
```

## 🛠️ Troubleshooting

### No TI Data Shown
```
✓ Check: Alerts exist on the page
✓ Check: .env has ABUSEIPDB_KEY set
✓ Check: Internet connection active
✓ Check: Terminal 4 for error messages
```

### API Rate Limit
```
⚠️ Symptom: "Rate limit exceeded" error
✓ Solution: Wait 24 hours (free tier resets daily)
✓ Solution: Use cached data (1 hour cache)
✓ Alternative: Upgrade to paid tier
```

### Slow Performance
```
⚠️ Symptom: TI section loads slowly
✓ Check: Number of alerts (clear old ones)
✓ Check: Database size
✓ Check: Network latency to APIs
✓ Solution: Reduce top threats limit
```

## 📞 Quick Commands

### View All Alerts
```python
from app import init_resources
db, _, _ = init_resources()

# Brute force
web_alerts = db.get_web_alerts(['open'])

# SQL Injection
sqli_alerts = db.get_injection_alerts('sqli', ['open'])

# XSS
xss_alerts = db.get_injection_alerts('xss', ['open'])
```

### Manual IP Analysis
```python
from app import init_resources
_, _, threat_analyzer = init_resources()

analysis = threat_analyzer.analyze_ip('192.168.1.100')
print(f"Risk: {analysis['risk_assessment']['composite_score']}")
print(f"Level: {analysis['risk_assessment']['risk_level']}")
```

### Get Top 10 Threats
```python
from app import init_resources
_, _, threat_analyzer = init_resources()

threats = threat_analyzer.get_top_threats(limit=10)
for t in threats:
    print(f"{t['ip']}: {t['risk_score']}/100 - {t['risk_level']}")
```

## 🎯 Pro Tips

1. **Check TI First**: Always review threat intelligence before blocking
2. **Look for Patterns**: Multiple attack types = higher priority
3. **Verify Location**: Unexpected geography = suspicious
4. **Review Timing**: Burst attacks = automated tools
5. **Cross-Reference**: Check multiple data sources
6. **Document Everything**: Log all decisions for audit trail
7. **Update Regularly**: Review threats daily
8. **Test Scenarios**: Use lab features to understand patterns

## 📚 Related Documentation

- **Full Guide**: THREAT_INTELLIGENCE_GUIDE.md
- **Testing**: HOW_TO_TEST_XSS.md
- **SQL Injection**: SQL_INJECTION_SECURITY_AUDIT.md
- **XSS Overview**: XSS_DASHBOARD_GUIDE.md

## 🚨 Emergency Response

### CRITICAL Threat Detected

```
⏰ Response Time: < 5 minutes

1. ✅ Block IP immediately (click "Block IP")
2. ✅ Check access logs for breaches
3. ✅ Review all recent activity from IP
4. ✅ Notify security team
5. ✅ Document incident details
6. ✅ Monitor for related IPs (same subnet)
7. ✅ Update WAF rules if needed
```

### Multi-Vector Attack Detected

```
⚠️ Sophistication Level: HIGH

1. ✅ Block all involved IPs
2. ✅ Check for coordinated attack (IP subnet)
3. ✅ Enable aggressive rate limiting
4. ✅ Review application security posture
5. ✅ Consider blocking entire subnet
6. ✅ Escalate to security operations center
```

---

**Version**: 1.1  
**Last Updated**: December 1, 2026  
**Status**: Production Ready ✅

**Quick Access**: http://127.0.0.1:8502
