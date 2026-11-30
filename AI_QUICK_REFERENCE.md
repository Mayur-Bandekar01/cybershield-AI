# Explainable AI Quick Reference

## 🚀 Quick Access

### View AI Decision
1. Navigate to any monitoring page (Brute Force, SQL Injection, XSS)
2. Scroll to "🔍 Analyze Specific IP"
3. Select IP and click "Run Threat Intelligence Analysis"
4. Scroll to "🤖 AI-Powered Incident Response"

## 📊 Action Types

| Action | Symbol | When Used | Auto-Execute |
|--------|--------|-----------|--------------|
| Block IP | 🚫 | Risk ≥ 80 | Yes (85%+ conf) |
| Rate Limit | ⏱️ | Risk 40-79 + volume | Yes (75%+ conf) |
| Escalate | 🚨 | Multi-vector | No |
| Alert Team | 📢 | Risk 40-79 | No |
| Monitor | 👁️ | Risk 20-59 | No |
| Dismiss | ✅ | Risk < 20 | No |

## 🎯 Confidence Levels

| Level | Range | Action |
|-------|-------|--------|
| Very High | 90-100% | Execute immediately |
| High | 75-89% | Quick review, then execute |
| Medium | 50-74% | Careful review required |
| Low | 25-49% | Seek more info |
| Very Low | 0-24% | Do not execute |

## 🔍 Decision Factors

### Weight Distribution

```
Composite Risk Score    30% ████████████
AbuseIPDB Reputation   25% ██████████
Attack Diversity       15% ██████
Attack Volume          10% ████
Attack Severity        10% ████
Attack Pattern         10% ████
IP Usage Type           5% ██
```

### Factor Impact Symbols

- ⚠️ **Negative**: Increases risk (e.g., high abuse confidence)
- ✅ **Positive**: Decreases risk (e.g., whitelisted)
- ○ **Neutral**: No significant impact

## ⚡ Common Workflows

### High-Confidence Block

```
Risk: 92/100 (CRITICAL)
Confidence: 95% (Very High)
Action: 🚫 Block IP

Steps:
1. Review primary reason
2. Check top 3 factors
3. Click "Execute: Block IP"
4. Done ✅
```

### Medium-Confidence Uncertainty

```
Risk: 55/100 (MEDIUM)
Confidence: 68% (Medium)
Action: 👁️ Monitor

Steps:
1. Review all factors
2. Check alternative actions
3. Consider rate limiting instead
4. Set enhanced monitoring
5. Review in 30 minutes
```

### Low-Risk Dismissal

```
Risk: 15/100 (LOW)
Confidence: 60% (Medium)
Action: ✅ Dismiss

Steps:
1. Verify low attack volume
2. Check if internal IP
3. Review AbuseIPDB (should be 0%)
4. Click "Dismiss"
5. Done ✅
```

## 🛡️ Safety Checks

| Check | Purpose | Override |
|-------|---------|----------|
| Whitelist | Never block whitelisted IPs | No |
| Protected Country | High confidence needed (95%+) | Yes |
| Residential ISP | Careful with home users | Yes |
| Rate Limit | Max 20 blocks/hour | No |
| Subnet Limit | Max 5 blocks per /24 | No |

## 📋 UI Sections

### Decision Overview (Always Visible)

```
┌─────────────────────────────────────┐
│ Recommended Action: 🚫 Block IP    │
│ AI Confidence: 92%                  │
│ Confidence Level: Very High         │
│ Action Status: Approved             │
└─────────────────────────────────────┘
```

### Decision Factors (Expandable)

```
🔍 Decision Factors (Explainable AI)

⚠️ 1. AbuseIPDB Reputation
   Value: 85
   Weight: 25%
   Explanation: IP has 85% abuse confidence (high threat)

⚠️ 2. Attack Diversity
   Value: 3
   Weight: 15%
   Explanation: IP attacks 3 vectors (highly sophisticated)

[... more factors ...]
```

### Expected Impact (Always Visible)

```
📊 Expected Impact

HIGH IMPACT: All traffic from this IP will be blocked.
This will immediately stop the attack but may affect
legitimate users if false positive. Review before executing.
```

### Alternative Actions (Expandable)

```
🔄 Alternative Actions

⏱️ Rate Limit: Less disruptive, allows some traffic
👁️ Monitor: Conservative if need more info
🚨 Escalate: Manual security team review
```

### Execution Steps (Expandable)

```
📋 Execution Steps

1. Click 'Block IP' button for 192.168.1.100
2. IP added to blocklist immediately
3. All future requests return 403 Forbidden
4. Monitor blocked_ips.json for confirmation
5. Review access logs for breaches
6. Document blocking decision
```

### Action Buttons (Always Visible)

```
┌────────────┬────────────┬────────────┐
│ 🚫 Execute │ 📄 Report  │ 👁️ Monitor │
│ Block IP   │ Generate   │ Enhanced   │
└────────────┴────────────┴────────────┘
```

## 🎨 Visual Indicators

### Risk Level Colors

- 🔴 **CRITICAL** (80-100): Red background
- 🟠 **HIGH** (60-79): Orange background
- 🟡 **MEDIUM** (40-59): Yellow background
- 🟢 **LOW** (0-39): Green background

### Action Status

- ✅ **Approved**: Ready to execute
- ⏳ **Pending**: Awaiting review
- ✔️ **Executed**: Already done
- ❌ **Rejected**: Safety check failed
- 🔄 **Rolled Back**: Action reversed

## 💡 Pro Tips

### 1. Trust High Confidence

```
If confidence ≥ 85% and risk ≥ 80:
→ Execute immediately ✅
```

### 2. Question Medium Confidence

```
If confidence 50-74%:
→ Review alternatives
→ Check factor breakdown
→ Consider less aggressive action
```

### 3. Watch for Multi-Vector

```
If attack_types ≥ 3:
→ Sophistication: HIGH
→ Priority: URGENT ⚠️
→ Action: Block or escalate
```

### 4. Protect Residential IPs

```
If ISP type contains "Residential":
→ Require confidence > 90%
→ Check for false positives
→ Consider rate limiting first
```

### 5. Use Alternatives

```
Blocking too aggressive?
→ Try rate limiting first ⏱️

Need second opinion?
→ Escalate to security team 🚨

Want more data?
→ Set enhanced monitoring 👁️
```

## 🔧 Quick Commands

### Python API

```python
# Get AI decision
from app import auto_responder, ai_engine, threat_analyzer

# Analyze IP
analysis = threat_analyzer.analyze_ip("192.168.1.100")

# Get AI decision
alert_data = {"type": "sqli", "severity": "HIGH", "is_blocked": False}
decision = auto_responder.process_incident(
    ip="192.168.1.100",
    threat_analysis=analysis,
    alert_data=alert_data
)

# View decision
print(ai_engine.explain_decision(decision.ai_decision))

# Execute action
executed = auto_responder.execute_manual_action(decision)
print(f"Status: {executed.status.value}")

# Rollback if needed
result = auto_responder.rollback_action(decision.action_id)
print(result)
```

### View History

```python
# Decision history
history = ai_engine.get_decision_history(limit=10)

# Action history
actions = auto_responder.get_action_history(limit=50)

# Statistics
stats = auto_responder.get_statistics()
print(f"Total actions: {stats['total']}")
print(f"Executed: {stats['executed']}")
print(f"Execution rate: {stats['execution_rate']:.1%}")
```

## 📈 Decision Matrix

| Risk Score | Attack Types | Confidence | Recommended Action |
|------------|--------------|------------|--------------------|
| 80-100 | Any | 90%+ | 🚫 Block (auto) |
| 80-100 | Any | 75-89% | 🚫 Block (manual) |
| 60-79 | 3 | Any | 🚨 Escalate |
| 60-79 | 1-2 | 75%+ | 🚫 Block (manual) |
| 60-79 | 1-2 | <75% | ⏱️ Rate Limit |
| 40-59 | Any + Volume | 75%+ | ⏱️ Rate Limit |
| 40-59 | Any | <75% | 👁️ Monitor |
| 20-39 | Any | Any | 👁️ Monitor |
| 0-19 | Low volume | Any | ✅ Dismiss |

## 🎯 Example Scenarios

### Scenario A: Automated Attack Bot

```
Input:
- IP: 203.0.113.50
- Risk: 95/100
- Attacks: Brute force (100), SQLi (20), XSS (10)
- AbuseIPDB: 95%
- Pattern: Burst

AI Decision:
✅ Action: BLOCK IP
✅ Confidence: 97% (Very High)
✅ Primary: Multi-vector automated attack
✅ Status: Can auto-execute

Your Action: Click "Execute" ✅
```

### Scenario B: Residential IP, Low Confidence

```
Input:
- IP: 10.20.30.40
- Risk: 65/100
- Attacks: Failed logins (12)
- AbuseIPDB: 30%
- ISP: Residential

AI Decision:
⚠️ Action: MONITOR
⚠️ Confidence: 62% (Medium)
⚠️ Primary: Moderate risk, residential ISP
⚠️ Status: Review required

Your Action:
1. Check alternatives
2. Try rate limiting ⏱️
3. Set monitoring 👁️
```

### Scenario C: False Positive

```
Input:
- IP: 192.168.1.5
- Risk: 12/100
- Attacks: 2 failed logins
- AbuseIPDB: 0%
- ISP: Corporate

AI Decision:
✅ Action: DISMISS
✅ Confidence: 65% (Medium)
✅ Primary: Low risk, likely false positive
✅ Status: Safe to dismiss

Your Action: Click "Dismiss" ✅
```

## 📞 Need Help?

### Documentation

- **Full Guide**: EXPLAINABLE_AI_GUIDE.md
- **Threat Intel**: THREAT_INTELLIGENCE_GUIDE.md
- **Testing**: HOW_TO_TEST_XSS.md

### Common Questions

**Q: Can I override AI decision?**
A: Yes, always. AI provides recommendations, you decide.

**Q: What if I disagree with AI?**
A: Check alternative actions, review factors, choose different action.

**Q: Can I undo blocking?**
A: Yes, use rollback feature or manually unblock IP.

**Q: Is my data logged?**
A: Yes, full audit trail for every decision and action.

---

**Quick Access**: http://127.0.0.1:8502  
**Version**: 1.0  
**Last Updated**: December 1, 2026
