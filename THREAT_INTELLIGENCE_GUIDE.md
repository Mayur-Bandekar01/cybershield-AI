# Threat Intelligence Integration Guide

## Overview

The Threat Intelligence (TI) system provides advanced analysis of suspicious IPs and attack patterns across all CyberShield monitoring modules. It combines multiple data sources to provide comprehensive threat assessment with actionable recommendations.

## Features

### 1. Multi-Source Data Enrichment

Each suspicious IP is enriched with:

- **AbuseIPDB**: Abuse reports, confidence scores, and historical data
- **GeoIP**: Geographic location, ISP, organization details
- **WHOIS**: Registration information and network details
- **Attack Patterns**: Cross-module attack correlation
- **Temporal Analysis**: Attack timing, frequency, and evolution

### 2. Composite Risk Scoring

Risk scores (0-100) are calculated from:

- **External Intelligence** (40%): AbuseIPDB confidence scores
- **Attack Patterns** (35%): Attack types, sophistication, targeting
- **Temporal Factors** (25%): Attack frequency, duration, recency

**Risk Levels:**
- 🔴 **CRITICAL** (80-100): Immediate action required
- 🟠 **HIGH** (60-79): High priority response needed
- 🟡 **MEDIUM** (40-59): Monitor closely, consider blocking
- 🟢 **LOW** (0-39): Low threat, continue monitoring

### 3. Cross-Module Correlation

Detects sophisticated attackers targeting multiple vectors:

- **Brute Force** login attempts
- **SQL Injection** attacks
- **XSS (Cross-Site Scripting)** attempts

Multi-vector attacks indicate higher attacker sophistication and urgency.

### 4. Pattern Analysis

Identifies attack characteristics:

- **Username enumeration** in brute force attacks
- **SQL injection techniques** (union-based, error-based, time-based)
- **XSS payload types** (stored, reflected, DOM-based)
- **Targeted endpoints** and attack distribution
- **Temporal patterns** (burst vs. sustained attacks)

## User Interface

### Location

Threat intelligence sections appear on all three monitoring pages:

1. **Website Brute Force** (Page 2) - Bottom of page
2. **SQL Injection Monitoring** (Page 3) - Bottom of page
3. **XSS Monitoring** (Page 4) - Bottom of page

### UI Components

Each TI section includes expandable panels:

#### 🎯 Top Threats Overview

Lists the most dangerous IPs currently attacking:

```
Top 5 Threats Across All Modules

IP: 192.168.1.100
Risk Score: 85/100 (CRITICAL)
Attack Types: 3 (brute_force, sql_injection, xss)
Location: United States
```

**Features:**
- Sorted by risk score (highest first)
- Shows attack type count and risk level
- Quick overview of geographic location
- Expandable for full analysis

#### 🔍 Individual IP Analysis

Deep-dive analysis for any IP with alerts:

```
Analyze Specific IP Address
Enter IP: [192.168.1.100] [Analyze]

--- Analysis Results ---
Risk Assessment: CRITICAL (85/100)

AbuseIPDB Intelligence:
- Confidence: 90%
- Total Reports: 150
- Distinct Users: 45
- Usage Type: Data Center/Web Hosting/Transit

GeoIP Information:
- Country: United States
- City: New York
- ISP: Example Hosting Inc.

Attack Patterns:
✓ Brute Force (45 attempts, 3 usernames)
✓ SQL Injection (12 attempts, HIGH severity)
✓ XSS (8 attempts, MEDIUM severity)
```

#### 📊 Attack Patterns

Detailed pattern breakdown:

- **Attack sophistication level**
- **Temporal analysis** (burst vs. sustained)
- **Target distribution**
- **Indicator analysis**

#### 💡 Recommendations

Automated, actionable recommendations based on risk level:

**CRITICAL:**
- ✅ Immediate IP blocking
- ✅ Deploy WAF rules
- ✅ Enable rate limiting
- ✅ Notify security team
- ✅ Review access logs

**HIGH:**
- ⚠️ Consider IP blocking
- ⚠️ Enable enhanced monitoring
- ⚠️ Review recent activity

**MEDIUM:**
- 📋 Monitor closely
- 📋 Document behavior

**LOW:**
- ✓ Continue monitoring

## Usage Guide

### Basic Workflow

1. **Navigate to Monitoring Page**
   - Choose Website Brute Force, SQL Injection, or XSS page

2. **Review Top Threats**
   - Expand "🎯 Top Threats Across All Modules"
   - Review highest risk IPs first
   - Click "Show Full Analysis" for details

3. **Analyze Specific IPs**
   - Expand "🔍 Analyze Specific IP"
   - Enter IP address
   - Click "Analyze IP"
   - Review comprehensive report

4. **Take Action**
   - Review recommendations section
   - Block high-risk IPs via "Block IP" button
   - Dismiss alerts if false positive
   - Escalate CRITICAL threats to security team

### Advanced Usage

#### Bulk Analysis

Analyze multiple IPs from alert list:

```python
# Example: Get all alerted IPs
from app import init_resources
db, ti_client, threat_analyzer = init_resources()

# Get top threats
top_threats = threat_analyzer.get_top_threats(limit=20)

for threat in top_threats:
    print(f"{threat['ip']}: {threat['risk_score']}/100")
```

#### Custom Risk Thresholds

Adjust monitoring based on your security posture:

- **Strict**: Block at MEDIUM (40+)
- **Balanced**: Block at HIGH (60+)
- **Permissive**: Block at CRITICAL (80+)

#### Pattern Detection

Use pattern analysis to identify:

- **APT Campaigns**: Multiple IPs, same patterns
- **Bot Networks**: Similar user agents, timing
- **Targeted Attacks**: Specific endpoint focus

## Technical Details

### Data Sources

#### AbuseIPDB
- **API**: https://api.abuseipdb.com/api/v2
- **Rate Limit**: 1000 requests/day (free tier)
- **Cache**: 1 hour TTL to minimize API calls
- **Data**: Abuse reports, confidence scores, usage types

#### GeoIP (ip-api.com)
- **API**: http://ip-api.com/json/
- **Rate Limit**: 45 requests/minute (free tier)
- **Cache**: 1 hour TTL
- **Data**: Country, city, ISP, organization, coordinates

#### WHOIS
- **Library**: python-whois
- **Cache**: 24 hour TTL (registration data rarely changes)
- **Data**: Registrar, creation date, expiration, nameservers

#### Local Database
- **Source**: SQLite (cybershield_live.db)
- **Tables**: login_attempts, sql_injection_events, xss_events
- **Real-time**: No caching, live query results

### Risk Score Calculation

```python
def _calculate_risk_score(self, ti_data, patterns):
    # External intelligence (40%)
    external_score = abuseipdb_confidence * 0.4
    
    # Attack patterns (35%)
    pattern_score = (
        base_score +
        multi_vector_bonus +
        sophistication_bonus +
        volume_bonus
    ) * 0.35
    
    # Temporal factors (25%)
    temporal_score = (
        frequency_score +
        recency_bonus +
        duration_penalty
    ) * 0.25
    
    return min(100, external_score + pattern_score + temporal_score)
```

### Performance Considerations

#### Caching Strategy

- **TI Data**: 1 hour cache (balances freshness vs. API limits)
- **Pattern Analysis**: No cache (real-time attack data)
- **Top Threats**: Computed on-demand (small dataset)

#### Optimization Tips

1. **Limit Top Threats**: Default 5, adjust based on needs
2. **Background Processing**: Consider async TI enrichment
3. **Database Indices**: Ensure IP columns are indexed
4. **API Quota**: Monitor AbuseIPDB usage

## Configuration

### Environment Variables

Add to `.env` file:

```bash
# AbuseIPDB API Key (required)
ABUSEIPDB_KEY=your_api_key_here

# Optional: Custom cache TTL (seconds)
TI_CACHE_TTL=3600

# Optional: Risk threshold for auto-blocking
AUTO_BLOCK_THRESHOLD=80
```

### Database Schema

Required tables (automatically created):

```sql
-- TI cache
CREATE TABLE ti_cache (
    ip TEXT PRIMARY KEY,
    data TEXT,  -- JSON
    cached_at TEXT
);

-- Attack events (existing tables)
-- login_attempts, sql_injection_events, xss_events
```

## Troubleshooting

### Common Issues

#### 1. "AttributeError: 'SecurityDB' object has no attribute 'conn'"

**Cause**: Direct database connection access
**Solution**: Fixed in v1.1 - use `with self.db._connect() as conn:` pattern

#### 2. No threat intelligence data shown

**Causes:**
- No alerts generated yet
- API key not configured
- Network connectivity issues

**Solutions:**
- Generate test attacks (see HOW_TO_TEST_XSS.md)
- Verify ABUSEIPDB_KEY in .env
- Check internet connection

#### 3. API rate limit exceeded

**Cause**: Too many TI requests
**Solution**: 
- Increase cache TTL
- Reduce top threats limit
- Upgrade to paid AbuseIPDB tier

#### 4. Slow performance

**Causes:**
- Large number of alerts
- Uncached TI lookups
- Database not optimized

**Solutions:**
- Clear old alerts periodically
- Pre-warm cache for known IPs
- Add database indices:
  ```sql
  CREATE INDEX idx_login_ip ON login_attempts(ip);
  CREATE INDEX idx_sqli_ip ON sql_injection_events(ip);
  CREATE INDEX idx_xss_ip ON xss_events(ip);
  ```

## API Reference

### ThreatIntelAnalyzer Class

#### Methods

##### `analyze_ip(ip: str, include_patterns: bool = True) -> Dict`

Comprehensive IP analysis.

**Parameters:**
- `ip`: IP address to analyze
- `include_patterns`: Include attack pattern analysis (default: True)

**Returns:**
```python
{
    "ip": "192.168.1.100",
    "timestamp": "2024-01-15T10:30:00Z",
    "external_intelligence": {
        "abuseipdb": {...},
        "geoip": {...},
        "whois": {...}
    },
    "patterns": {
        "brute_force": {...},
        "sql_injection": {...},
        "xss": {...},
        "total_attack_types": 3,
        "correlation": {...}
    },
    "temporal_analysis": {...},
    "risk_assessment": {
        "composite_score": 85,
        "risk_level": "CRITICAL",
        "breakdown": {...}
    },
    "recommendations": [...]
}
```

##### `get_top_threats(limit: int = 10) -> List[Dict]`

Get highest risk IPs across all modules.

**Parameters:**
- `limit`: Maximum number of threats to return (default: 10)

**Returns:**
```python
[
    {
        "ip": "192.168.1.100",
        "risk_score": 85,
        "risk_level": "CRITICAL",
        "attack_types": 3,
        "analysis": {...}
    },
    ...
]
```

##### `batch_analyze(ips: List[str]) -> Dict[str, Dict]`

Analyze multiple IPs efficiently.

**Parameters:**
- `ips`: List of IP addresses

**Returns:**
```python
{
    "192.168.1.100": {...analysis...},
    "192.168.1.101": {...analysis...}
}
```

## Best Practices

### Security Operations

1. **Regular Review**: Check threat intelligence daily
2. **Prioritization**: Focus on CRITICAL and HIGH risks first
3. **Documentation**: Log all blocking decisions
4. **Validation**: Verify before blocking legitimate users
5. **Escalation**: Report persistent threats to ISP/authorities

### Integration Workflow

```
Alert Generated → TI Enrichment → Risk Scoring → 
Recommendation → Manual Review → Action (Block/Dismiss)
```

### Response Times

- **CRITICAL (80-100)**: Immediate (< 5 minutes)
- **HIGH (60-79)**: Within 1 hour
- **MEDIUM (40-59)**: Within 24 hours
- **LOW (0-39)**: Routine monitoring

## Future Enhancements

Planned features:

1. **Automated Blocking**: Auto-block CRITICAL threats
2. **Threat Feed Export**: Share intel with other tools
3. **Historical Tracking**: Long-term threat trends
4. **ML Enhancement**: Improve risk scoring with ML
5. **Custom Rules**: User-defined risk factors
6. **Alert Integration**: Email/Slack notifications
7. **API Endpoints**: REST API for external tools

## Support

For issues or questions:

1. Check error logs in Streamlit dashboard
2. Review this documentation
3. Consult HOW_TO_TEST_XSS.md for testing
4. Check database with: `sqlite3 data/cybershield_live.db`

## Version History

- **v1.1** (Current): Fixed database connection pattern, stable release
- **v1.0**: Initial threat intelligence integration

---

**Last Updated**: December 1, 2026
**Status**: Production Ready ✅
