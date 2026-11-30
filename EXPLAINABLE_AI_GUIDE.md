# Explainable AI & Automated Incident Response Guide

## Overview

CyberShield AI now features advanced **Explainable AI (XAI)** and **Automated Incident Response** capabilities that provide transparent, interpretable security decisions with clear explanations of *why* specific actions are recommended.

## 🎯 Key Features

### 1. Explainable AI Decision-Making

Every security incident analyzed by CyberShield receives an AI-powered decision with:

- **Transparent Reasoning**: Clear explanation of why each action is recommended
- **Factor Breakdown**: Detailed analysis of all contributing factors
- **Confidence Scoring**: Percentage confidence with confidence level classification
- **Alternative Options**: Other actions you might consider
- **Expected Impact**: What will happen if you execute the action
- **Step-by-Step Guidance**: Exact execution steps

### 2. Automated Incident Response

Three levels of automation:

- **Fully Automatic**: System executes critical actions immediately (requires 85%+ confidence)
- **Semi-Automatic** (Default): System recommends and prepares actions for user execution
- **Manual Only**: System provides recommendations without any automation

### 3. Safety Mechanisms

Built-in safety checks prevent false positives:

- **Whitelist Verification**: Never block whitelisted IPs
- **Geographic Protection**: Higher confidence required for protected countries
- **ISP Protection**: Careful handling of residential/mobile IPs
- **Rate Limiting**: Maximum blocks per hour to prevent blocking floods
- **Subnet Protection**: Limits on blocks per subnet
- **Rollback Capability**: Undo automated actions if needed

## 🧠 How AI Decisions Work

### Decision Process

```
1. Threat Intelligence Gathering
   ↓
2. Feature Extraction (20+ features)
   ↓
3. Factor Analysis (7 key factors)
   ↓
4. Risk Score Calculation (0-100)
   ↓
5. Action Determination
   ↓
6. Confidence Assessment
   ↓
7. Safety Checks
   ↓
8. Recommendation Generation
```

### Decision Factors (Weighted)

| Factor | Weight | Description |
|--------|--------|-------------|
| **Composite Risk Score** | 30% | Overall risk assessment from TI |
| **AbuseIPDB Reputation** | 25% | External abuse reports and confidence |
| **Attack Diversity** | 15% | Number of different attack vectors |
| **Attack Volume** | 10% | Total number of attack attempts |
| **Attack Severity** | 10% | Maximum severity detected |
| **Attack Pattern** | 10% | Burst vs sustained vs sporadic |
| **IP Usage Type** | 5% | Data center, VPN, residential, etc. |

### Action Types

| Action | When Recommended | Automation Level |
|--------|------------------|------------------|
| **Block IP** 🚫 | Risk ≥ 80 (CRITICAL) | Can auto-execute at 85%+ confidence |
| **Rate Limit** ⏱️ | Risk 40-79 + high volume | Can auto-execute at 75%+ confidence |
| **Escalate** 🚨 | Risk ≥ 60 + multi-vector | Requires manual review |
| **Alert Team** 📢 | Risk 40-79 + moderate threat | Manual notification |
| **Monitor** 👁️ | Risk 20-59 | Automated monitoring |
| **Dismiss** ✅ | Risk < 20 + low activity | Manual dismissal |

## 📊 Using Explainable AI in Dashboard

### Step-by-Step Workflow

#### 1. Navigate to Monitoring Page

Choose any monitoring page:
- Website Brute Force (Page 2)
- SQL Injection (Page 3)
- XSS Monitoring (Page 4)

#### 2. Access Threat Intelligence

Scroll to bottom, expand **"🔍 Analyze Specific IP"**

#### 3. Run Analysis

- Select IP from dropdown or enter manually
- Click **"Run Threat Intelligence Analysis"**

#### 4. Review AI Decision

New section appears: **"🤖 AI-Powered Incident Response"**

**Decision Overview:**
```
Recommended Action: 🚫 Block IP
AI Confidence: 92%
Confidence Level: Very High
Action Status: Approved
```

**Primary Reason:**
```
"Blocking recommended: IP has 85% abuse confidence on AbuseIPDB 
(high threat). Additional concerns: Attack Diversity, Attack Volume"
```

#### 5. Understand Decision Factors

Expand **"🔍 Decision Factors (Explainable AI)"**

Each factor shows:
- **Name**: E.g., "AbuseIPDB Reputation"
- **Value**: E.g., 85 (abuse confidence score)
- **Weight**: E.g., 25% (importance in decision)
- **Impact**: negative/positive/neutral
- **Explanation**: Why this factor matters

**Example Factor:**
```
⚠️ 1. AbuseIPDB Reputation
   Value: 85
   Weight: 25%
   Impact: negative
   IP has 85% abuse confidence on AbuseIPDB (high threat)
```

#### 6. Review Expected Impact

```
HIGH IMPACT: All traffic from this IP will be blocked. This will 
immediately stop the attack but may affect legitimate users if this 
is a false positive. Review before executing.
```

#### 7. Consider Alternatives

Expand **"🔄 Alternative Actions"**

```
⏱️ Rate Limit: Less disruptive than blocking, allows some legitimate traffic through
👁️ Monitor: Conservative approach if you need more information before acting
🚨 Escalate: Involve security team for manual review and comprehensive response
```

#### 8. Execute Action

Three action buttons:

**🚫 Execute: Block [IP]**
- Executes the recommended blocking
- IP immediately added to blocklist
- Future requests return 403 Forbidden

**📄 Generate Incident Report**
- Creates detailed PDF report
- Includes AI decision and reasoning
- For audit trail and documentation

**👁️ Set Enhanced Monitoring**
- Increases alert sensitivity for this IP
- Sets up automated notifications
- Tracks future activity

### Example Scenarios

#### Scenario 1: Critical Multi-Vector Attack

**Situation:**
- IP: 203.0.113.50
- Attacks: Brute force (50 attempts) + SQL injection (15) + XSS (8)
- Risk Score: 92/100
- AbuseIPDB: 90% confidence

**AI Decision:**
```
Action: 🚫 BLOCK IP
Confidence: 95% (Very High)
Status: Approved

Primary Reason:
"Blocking recommended: Sophisticated multi-vector attack detected 
(3 attack types). IP has 90% abuse confidence on AbuseIPDB."

Key Factors:
⚠️ Attack Diversity (15%): 3 different vectors (highly sophisticated)
⚠️ AbuseIPDB Reputation (25%): 90% confidence (high threat)
⚠️ Composite Risk Score (30%): 92/100 (CRITICAL)
⚠️ Attack Pattern (10%): Burst attack (automated tool)

Expected Impact:
HIGH IMPACT - Immediate blocking recommended. All traffic stopped.

Execution Steps:
1. Click 'Block IP' button
2. IP added to blocklist
3. Monitor blocked_ips.json
4. Review access logs
5. Document decision
```

**User Action:**
✅ Click "Execute: Block IP" - System blocks immediately

#### Scenario 2: Moderate Risk with Uncertainty

**Situation:**
- IP: 192.168.1.100
- Attacks: SQL injection only (8 attempts)
- Risk Score: 55/100
- AbuseIPDB: 40% confidence
- ISP: Residential

**AI Decision:**
```
Action: 👁️ MONITOR
Confidence: 68% (Medium)
Status: Pending

Primary Reason:
"Continued monitoring recommended: Moderate risk level detected. 
Watch for escalation in attack patterns."

Key Factors:
⚠️ Attack Volume (10%): 8 attempts (low volume)
○ AbuseIPDB Reputation (25%): 40% confidence (moderate)
○ IP Usage Type (5%): Residential ISP
○ Composite Risk Score (30%): 55/100 (MEDIUM)

Expected Impact:
MINIMAL IMPACT - No active response, just enhanced monitoring. 
Attack activity will continue unchanged.

Alternative Actions:
⏱️ Rate Limit: Slow down attacker while allowing legitimate traffic
🚫 Block IP: More aggressive if risk is underestimated
📢 Alert Team: Get second opinion from security team

Execution Steps:
1. Mark IP for enhanced monitoring
2. Set alert threshold: 5 more attempts within 1 hour
3. Document current activity
4. Review again in 30 minutes
```

**User Action:**
✅ Click "Set Enhanced Monitoring" - Continue observing

#### Scenario 3: False Positive Detection

**Situation:**
- IP: 10.0.0.50
- Attacks: 2 failed login attempts
- Risk Score: 15/100
- AbuseIPDB: 0% confidence
- ISP: Corporate network

**AI Decision:**
```
Action: ✅ DISMISS
Confidence: 60% (Medium)
Status: Pending

Primary Reason:
"Safe to dismiss: Low risk score with minimal attack activity. 
Likely false positive or probe."

Key Factors:
○ Attack Volume (10%): 2 attempts (very low)
○ AbuseIPDB Reputation (25%): 0% confidence (clean IP)
○ Composite Risk Score (30%): 15/100 (LOW)
○ Attack Pattern (10%): Sporadic (manual probing)

Expected Impact:
NO IMPACT - Alert will be dismissed with no action taken. 
Appropriate for false positives or very low risk events.

Execution Steps:
1. Review final assessment
2. Confirm low risk
3. Click 'Dismiss' button
4. Alert archived
5. No blocking applied
```

**User Action:**
✅ Dismiss alert - Likely legitimate user with typo

## 🔧 Configuration

### Automation Level

Set in `app.py` initialization:

```python
# Full automation (dangerous - use with caution)
auto_responder = AutomatedResponseEngine(
    db, ai_engine, 
    automation_level=AutomationLevel.FULLY_AUTOMATIC
)

# Semi-automatic (recommended - default)
auto_responder = AutomatedResponseEngine(
    db, ai_engine, 
    automation_level=AutomationLevel.SEMI_AUTOMATIC
)

# Manual only (conservative)
auto_responder = AutomatedResponseEngine(
    db, ai_engine, 
    automation_level=AutomationLevel.MANUAL_ONLY
)
```

### Safety Thresholds

Customize in `src/auto_response.py`:

```python
safety_thresholds = {
    # Confidence requirements
    "min_confidence_auto_block": 0.85,  # 85% for auto-blocking
    "min_confidence_auto_rate_limit": 0.75,  # 75% for auto rate-limit
    
    # Risk requirements
    "auto_block_min_risk": 80,  # Risk ≥ 80 for auto-block
    "rate_limit_min_risk": 60,  # Risk ≥ 60 for rate-limit
    
    # Volume limits
    "max_blocks_per_hour": 20,  # Max 20 blocks/hour
    "max_blocks_per_subnet": 5,  # Max 5 blocks per /24 subnet
    
    # Geographic protection
    "protected_countries": ["US", "CA", "GB", "AU"],
    
    # ISP protection
    "protected_isp_types": ["Residential", "Mobile"]
}
```

### Feature Weights

Adjust importance of factors in `src/explainable_ai.py`:

```python
feature_weights = {
    "abuseipdb_confidence": 0.25,  # 25% weight
    "abuseipdb_reports": 0.10,     # 10% weight
    "usage_type": 0.05,            # 5% weight
    "attack_types_count": 0.15,    # 15% weight
    "attack_volume": 0.10,         # 10% weight
    "attack_severity": 0.10,       # 10% weight
    "attack_frequency": 0.10,      # 10% weight
    "attack_recency": 0.08,        # 8% weight
    "attack_duration": 0.07,       # 7% weight
}
```

## 📈 Understanding Confidence Levels

| Level | Confidence Range | Meaning | Recommendation |
|-------|------------------|---------|----------------|
| **Very High** | 90-100% | Extremely confident | Execute immediately |
| **High** | 75-89% | Confident | Execute with quick review |
| **Medium** | 50-74% | Moderately confident | Review carefully before executing |
| **Low** | 25-49% | Uncertain | Seek additional information |
| **Very Low** | 0-24% | Very uncertain | Do not execute without thorough review |

## 🛡️ Safety Features

### Whitelist Protection

```python
if abuseipdb.get("isWhitelisted", False):
    return {
        "safe": False,
        "reason": "IP is whitelisted on AbuseIPDB - manual review required"
    }
```

### Geographic Protection

```python
if country in protected_countries and confidence < 0.95:
    return {
        "safe": False,
        "reason": "IP from protected country - require 95%+ confidence"
    }
```

### Rate Limiting

```python
if recent_blocks >= max_blocks_per_hour:
    return {
        "safe": False,
        "reason": f"Rate limit: {recent_blocks} blocks in last hour"
    }
```

### Subnet Protection

```python
if subnet_blocks >= max_blocks_per_subnet:
    return {
        "safe": False,
        "reason": f"Subnet limit: {subnet_blocks} blocks in /24"
    }
```

## 🔄 Rollback Capabilities

If you execute an action by mistake:

### Via Dashboard (Coming Soon)

```
1. Navigate to Action History
2. Find the action by ID
3. Click "Rollback Action"
4. Confirm rollback
5. Action reversed (IP unblocked, etc.)
```

### Via Python

```python
from app import auto_responder

# Rollback by action ID
result = auto_responder.rollback_action("AUTO-20261201040000-168100")

if result["success"]:
    print(f"✅ {result['message']}")
else:
    print(f"❌ {result['error']}")
```

## 📊 Action History & Audit Trail

Every automated action is logged with full audit trail:

```python
{
    "action_id": "AUTO-20261201040000-168100",
    "ip": "192.168.1.100",
    "action_type": "block_ip",
    "automation_level": "semi_automatic",
    "status": "executed",
    "executed_at": "2026-12-01T04:00:00Z",
    "executed_by": "dashboard_user",
    "result": "IP blocked successfully",
    "audit_trail": [
        {
            "timestamp": "2026-12-01T03:59:50Z",
            "event": "action_created",
            "details": "AI recommended: block_ip"
        },
        {
            "timestamp": "2026-12-01T03:59:52Z",
            "event": "safety_checks_passed",
            "details": "All safety checks passed"
        },
        {
            "timestamp": "2026-12-01T04:00:00Z",
            "event": "action_executed",
            "details": "IP added to blocklist"
        }
    ]
}
```

## 🎓 Best Practices

### 1. Always Review AI Decisions

Even with high confidence, review:
- Decision factors
- Expected impact
- Alternative actions

### 2. Start Conservative

Begin with `SEMI_AUTOMATIC` or `MANUAL_ONLY` mode until you trust the system.

### 3. Verify False Positives

If confidence < 80%, verify before blocking:
- Check if IP is from your organization
- Review recent legitimate activity
- Consider geographic origin

### 4. Use Alternatives for Uncertainty

When AI confidence is medium (50-74%):
- Try rate limiting instead of blocking
- Set up enhanced monitoring
- Alert security team for review

### 5. Document Decisions

For audit compliance:
- Generate incident reports
- Save AI explanations
- Note why you chose to override AI

### 6. Monitor Automation

Regularly review:
- Action history
- False positive rate
- Blocked IPs that should be unblocked

## 🔬 Technical Details

### Feature Extraction

20+ features extracted for decision-making:

**Risk Metrics:**
- risk_score (0-100)
- risk_level (LOW/MEDIUM/HIGH/CRITICAL)

**External Intelligence:**
- abuseipdb_confidence (0-100)
- abuseipdb_reports (count)
- abuseipdb_users (distinct reporters)
- usage_type (data center, residential, etc.)
- is_whitelisted (boolean)

**Attack Patterns:**
- attack_types_count (1-3)
- has_brute_force, has_sql_injection, has_xss
- brute_force_total, sqli_total, xss_total
- max_severity (CRITICAL/HIGH/MEDIUM/LOW)

**Temporal:**
- is_burst_attack, is_sustained_attack
- avg_time_between (seconds)
- total_events (count)

### Risk Score Calculation

```python
risk_score = (
    external_intelligence * 0.40 +
    attack_patterns * 0.35 +
    temporal_factors * 0.25
)

# External intelligence (40%)
external = abuseipdb_confidence * 0.40

# Attack patterns (35%)
pattern_base = min(attack_types_count * 20, 60)
multi_vector_bonus = 15 if attack_types_count >= 3 else 0
sophistication_bonus = 10 if is_burst_attack else 0
volume_bonus = min(total_volume / 10, 15)
patterns = (pattern_base + multi_vector_bonus + sophistication_bonus + volume_bonus) * 0.35

# Temporal factors (25%)
frequency = min(total_events * 2, 40)
recency = 10 if recent_activity else 0
duration = -5 if long_duration else 0
temporal = (frequency + recency + duration) * 0.25

final_risk = min(100, external + patterns + temporal)
```

## 📞 Support

### Common Issues

**Q: AI confidence too low for my liking?**
A: Adjust feature weights in `src/explainable_ai.py` or override with manual decision

**Q: Too many false positives?**
A: Increase `min_confidence_auto_block` threshold or use MANUAL_ONLY mode

**Q: Want to auto-block at lower confidence?**
A: Decrease `min_confidence_auto_block` (not recommended below 0.75)

**Q: How to export AI decision?**
A: Use `ai_engine.export_decision(decision, format="json")` or `format="text"`

### Debugging

```python
# View decision history
from app import ai_engine
history = ai_engine.get_decision_history(limit=10)

# View automation statistics
from app import auto_responder
stats = auto_responder.get_statistics()
print(stats)

# Get specific action
action = auto_responder.get_action_by_id("AUTO-20261201040000-168100")
print(action.audit_trail)
```

---

**Version**: 1.0  
**Last Updated**: December 1, 2026  
**Status**: Production Ready ✅  

**Dashboard**: http://127.0.0.1:8502
