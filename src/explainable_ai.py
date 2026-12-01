"""Explainable AI Module for CyberShield

Provides transparent, interpretable decision-making for security incidents with
clear explanations of why actions are recommended.

Features:
- Decision tree-based rule explanation
- Feature importance analysis
- Natural language explanations
- Confidence scoring with reasoning
- Automated incident response recommendations
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple
import json


class ActionType(Enum):
    """Types of automated incident response actions"""
    BLOCK_IP = "block_ip"
    RATE_LIMIT = "rate_limit"
    ALERT_TEAM = "alert_team"
    MONITOR = "monitor"
    DISMISS = "dismiss"
    ESCALATE = "escalate"
    QUARANTINE = "quarantine"
    DEPLOY_WAF = "deploy_waf"


class ConfidenceLevel(Enum):
    """Confidence levels for AI recommendations"""
    VERY_HIGH = "very_high"  # 90-100%
    HIGH = "high"            # 75-89%
    MEDIUM = "medium"        # 50-74%
    LOW = "low"              # 25-49%
    VERY_LOW = "very_low"    # 0-24%


@dataclass
class DecisionFactor:
    """Individual factor contributing to a decision"""
    name: str
    value: Any
    weight: float  # 0-1, importance of this factor
    impact: str    # positive, negative, neutral
    explanation: str


@dataclass
class AIDecision:
    """Explainable AI decision with full reasoning"""
    action: ActionType
    confidence: float  # 0-1
    confidence_level: ConfidenceLevel
    primary_reason: str
    factors: List[DecisionFactor]
    risk_score: float
    expected_impact: str
    alternative_actions: List[Tuple[ActionType, str]]  # (action, reason)
    execution_steps: List[str]
    timestamp: str


class ExplainableAI:
    """Explainable AI engine for security incident response"""
    
    def __init__(self):
        self.decision_history = []
        self.feature_weights = self._initialize_feature_weights()
    
    def _initialize_feature_weights(self) -> Dict[str, float]:
        """Initialize feature importance weights based on security research"""
        return {
            # External intelligence (40% total)
            "abuseipdb_confidence": 0.25,
            "abuseipdb_reports": 0.10,
            "usage_type": 0.05,
            
            # Attack patterns (35% total)
            "attack_types_count": 0.15,
            "attack_volume": 0.10,
            "attack_severity": 0.10,
            
            # Temporal factors (25% total)
            "attack_frequency": 0.10,
            "attack_recency": 0.08,
            "attack_duration": 0.07,
        }
    
    def analyze_incident(
        self,
        ip: str,
        threat_analysis: Dict[str, Any],
        alert_data: Dict[str, Any]
    ) -> AIDecision:
        """
        Analyze an incident and provide explainable AI-based decision.
        
        Args:
            ip: IP address under analysis
            threat_analysis: Output from ThreatIntelAnalyzer.analyze_ip()
            alert_data: Alert metadata (type, severity, timestamp, etc.)
        
        Returns:
            AIDecision with full explanation and reasoning
        """
        # Extract key features
        features = self._extract_features(threat_analysis, alert_data)
        
        # Calculate decision factors
        factors = self._calculate_decision_factors(features)
        
        # Determine recommended action
        action, confidence = self._determine_action(features, factors)
        
        # Generate explanation
        primary_reason = self._generate_primary_reason(action, factors)
        
        # Calculate expected impact
        expected_impact = self._calculate_impact(action, features)
        
        # Suggest alternatives
        alternatives = self._generate_alternatives(action, features, factors)
        
        # Create execution steps
        execution_steps = self._generate_execution_steps(action, ip, features)
        
        # Determine confidence level
        confidence_level = self._get_confidence_level(confidence)
        
        decision = AIDecision(
            action=action,
            confidence=confidence,
            confidence_level=confidence_level,
            primary_reason=primary_reason,
            factors=factors,
            risk_score=threat_analysis.get("risk_assessment", {}).get("composite_score", 0),
            expected_impact=expected_impact,
            alternative_actions=alternatives,
            execution_steps=execution_steps,
            timestamp=datetime.now(timezone.utc).isoformat()
        )
        
        # Store in history
        self.decision_history.append({
            "ip": ip,
            "decision": decision,
            "timestamp": decision.timestamp
        })
        
        return decision
    
    def _extract_features(
        self,
        threat_analysis: Dict[str, Any],
        alert_data: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Extract relevant features for decision-making"""
        
        # Extract from threat analysis
        risk_assessment = threat_analysis.get("risk_assessment", {})
        external_intel = threat_analysis.get("external_intelligence", {})
        patterns = threat_analysis.get("patterns", {})
        temporal = threat_analysis.get("temporal_analysis") or patterns.get("temporal_analysis", {})
        is_burst = temporal.get("pattern_type") == "burst" or bool(temporal.get("is_automated")) or \
            temporal.get("burst_attacks", 0) >= 3
        
        # AbuseIPDB data
        abuseipdb = external_intel.get("abuseipdb", {})
        
        # Attack pattern counts
        brute_force = patterns.get("brute_force", {})
        sql_injection = patterns.get("sql_injection", {})
        xss = patterns.get("xss", {})
        
        return {
            # Risk metrics
            "risk_score": risk_assessment.get("composite_score", 0),
            "risk_level": risk_assessment.get("risk_level", "unknown"),
            
            # External intelligence
            "abuseipdb_confidence": abuseipdb.get("abuseConfidenceScore", threat_analysis.get("abuse_confidence", 0)),
            "abuseipdb_reports": abuseipdb.get("totalReports", threat_analysis.get("total_reports", 0)),
            "abuseipdb_users": abuseipdb.get("numDistinctUsers", 0),
            "usage_type": abuseipdb.get("usageType", "Unknown"),
            "is_whitelisted": abuseipdb.get("isWhitelisted", False),
            
            # Geographic
            "country": external_intel.get("geoip", {}).get("country", threat_analysis.get("country", "Unknown")),
            "isp": external_intel.get("geoip", {}).get("isp", threat_analysis.get("isp", "Unknown")),
            
            # Attack patterns
            "attack_types_count": patterns.get("total_attack_types", 0),
            "has_brute_force": brute_force.get("detected", False),
            "has_sql_injection": sql_injection.get("detected", False),
            "has_xss": xss.get("detected", False),
            "brute_force_total": brute_force.get("total_attempts", 0),
            "sqli_total": sql_injection.get("total_attempts", 0),
            "xss_total": xss.get("total_attempts", 0),
            "max_severity": self._get_max_severity(patterns),
            
            # Temporal
            "is_burst_attack": is_burst,
            "is_sustained_attack": temporal.get("pattern_type") == "sustained" or
                                   (not is_burst and temporal.get("total_events", 0) >= 10),
            "avg_time_between": temporal.get("avg_time_between_attacks", 999999),
            "total_events": temporal.get("total_events", 0),
            
            # Alert metadata
            "alert_type": alert_data.get("type", "unknown"),
            "alert_severity": alert_data.get("severity", "unknown"),
            "is_blocked": alert_data.get("is_blocked", False),
        }
    
    def _get_max_severity(self, patterns: Dict) -> str:
        """Get maximum severity across all attack types"""
        severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
        
        for severity in severities:
            for attack_type in ["brute_force", "sql_injection", "xss"]:
                attack = patterns.get(attack_type, {})
                if str(attack.get("max_severity", "")).upper() == severity:
                    return severity
        
        return "UNKNOWN"
    
    def _calculate_decision_factors(self, features: Dict[str, Any]) -> List[DecisionFactor]:
        """Calculate all factors contributing to the decision"""
        factors = []
        
        # Factor 1: AbuseIPDB Reputation
        abuse_confidence = features["abuseipdb_confidence"]
        if abuse_confidence > 75:
            impact = "negative"
            explanation = f"IP has {abuse_confidence}% abuse confidence on AbuseIPDB (high threat)"
        elif abuse_confidence > 50:
            impact = "negative"
            explanation = f"IP has {abuse_confidence}% abuse confidence on AbuseIPDB (moderate threat)"
        else:
            impact = "neutral"
            explanation = f"IP has {abuse_confidence}% abuse confidence on AbuseIPDB (low threat)"
        
        factors.append(DecisionFactor(
            name="AbuseIPDB Reputation",
            value=abuse_confidence,
            weight=self.feature_weights["abuseipdb_confidence"],
            impact=impact,
            explanation=explanation
        ))
        
        # Factor 2: Attack Type Diversity
        attack_count = features["attack_types_count"]
        if attack_count >= 3:
            impact = "negative"
            explanation = f"IP attacks {attack_count} different vectors (highly sophisticated attacker)"
        elif attack_count == 2:
            impact = "negative"
            explanation = f"IP attacks {attack_count} different vectors (moderate sophistication)"
        elif attack_count == 1:
            impact = "negative"
            explanation = f"IP attacks {attack_count} vector (basic attack pattern)"
        else:
            impact = "neutral"
            explanation = "No attack patterns detected"
        
        factors.append(DecisionFactor(
            name="Attack Diversity",
            value=attack_count,
            weight=self.feature_weights["attack_types_count"],
            impact=impact,
            explanation=explanation
        ))
        
        # Factor 3: Attack Volume
        total_volume = (
            features["brute_force_total"] +
            features["sqli_total"] +
            features["xss_total"]
        )
        
        if total_volume > 100:
            impact = "negative"
            explanation = f"{total_volume} total attack attempts (very high volume)"
        elif total_volume > 50:
            impact = "negative"
            explanation = f"{total_volume} total attack attempts (high volume)"
        elif total_volume > 20:
            impact = "negative"
            explanation = f"{total_volume} total attack attempts (moderate volume)"
        else:
            impact = "negative"
            explanation = f"{total_volume} total attack attempts (low volume)"
        
        factors.append(DecisionFactor(
            name="Attack Volume",
            value=total_volume,
            weight=self.feature_weights["attack_volume"],
            impact=impact,
            explanation=explanation
        ))
        
        # Factor 4: Attack Severity
        severity = features["max_severity"]
        severity_scores = {"CRITICAL": 1.0, "HIGH": 0.75, "MEDIUM": 0.5, "LOW": 0.25, "UNKNOWN": 0.0}
        severity_score = severity_scores.get(severity, 0.0)
        
        factors.append(DecisionFactor(
            name="Attack Severity",
            value=severity,
            weight=self.feature_weights["attack_severity"],
            impact="negative" if severity_score > 0.5 else "neutral",
            explanation=f"Maximum attack severity: {severity}"
        ))
        
        # Factor 5: Attack Pattern (Burst vs Sustained)
        if features["is_burst_attack"]:
            impact = "negative"
            explanation = "Burst attack pattern detected (automated attack tool)"
        elif features["is_sustained_attack"]:
            impact = "negative"
            explanation = "Sustained attack pattern detected (persistent attacker)"
        else:
            impact = "neutral"
            explanation = "Sporadic attack pattern (manual probing or false positive)"
        
        factors.append(DecisionFactor(
            name="Attack Pattern",
            value="burst" if features["is_burst_attack"] else "sustained" if features["is_sustained_attack"] else "sporadic",
            weight=self.feature_weights["attack_frequency"],
            impact=impact,
            explanation=explanation
        ))
        
        # Factor 6: Usage Type (Hosting/VPN/Residential)
        usage_type = features["usage_type"]
        if "Data Center" in usage_type or "Hosting" in usage_type:
            impact = "negative"
            explanation = f"IP from {usage_type} (commonly used for attacks)"
        elif "VPN" in usage_type or "Proxy" in usage_type:
            impact = "negative"
            explanation = f"IP from {usage_type} (anonymization service)"
        else:
            impact = "neutral"
            explanation = f"IP from {usage_type}"
        
        factors.append(DecisionFactor(
            name="IP Usage Type",
            value=usage_type,
            weight=self.feature_weights["usage_type"],
            impact=impact,
            explanation=explanation
        ))
        
        # Factor 7: Risk Score
        risk_score = features["risk_score"]
        factors.append(DecisionFactor(
            name="Composite Risk Score",
            value=risk_score,
            weight=0.30,  # High weight for overall assessment
            impact="negative" if risk_score > 60 else "neutral",
            explanation=f"Overall risk assessment: {risk_score}/100"
        ))
        
        return factors
    
    def _determine_action(
        self,
        features: Dict[str, Any],
        factors: List[DecisionFactor]
    ) -> Tuple[ActionType, float]:
        """Determine the recommended action with confidence score"""
        
        risk_score = features["risk_score"]
        attack_count = features["attack_types_count"]
        is_blocked = features["is_blocked"]
        abuse_confidence = features["abuseipdb_confidence"]
        total_volume = (
            features["brute_force_total"] +
            features["sqli_total"] +
            features["xss_total"]
        )
        
        # Already blocked - recommend monitoring
        if is_blocked:
            return ActionType.MONITOR, 0.95
        
        # Critical risk - immediate blocking
        if risk_score >= 80:
            confidence = 0.90 + min(0.10, (risk_score - 80) / 200)
            return ActionType.BLOCK_IP, confidence
        
        # High risk with multi-vector attack - escalate
        if risk_score >= 60 and attack_count >= 3:
            return ActionType.ESCALATE, 0.88
        
        # High risk - block with high confidence
        if risk_score >= 60:
            confidence = 0.80 + min(0.15, (risk_score - 60) / 100)
            return ActionType.BLOCK_IP, confidence
        
        # Medium risk with high volume - rate limit
        if risk_score >= 40 and total_volume > 50:
            return ActionType.RATE_LIMIT, 0.75
        
        # Medium risk - depends on other factors
        if risk_score >= 40:
            if abuse_confidence > 70:
                return ActionType.BLOCK_IP, 0.70
            elif attack_count >= 2:
                return ActionType.ALERT_TEAM, 0.72
            else:
                return ActionType.MONITOR, 0.68
        
        # Low risk with some activity - monitor
        if risk_score >= 20:
            return ActionType.MONITOR, 0.65
        
        # Very low risk - consider dismissing
        if risk_score < 20 and total_volume < 5:
            return ActionType.DISMISS, 0.60
        
        # Default - monitor
        return ActionType.MONITOR, 0.50
    
    def _generate_primary_reason(
        self,
        action: ActionType,
        factors: List[DecisionFactor]
    ) -> str:
        """Generate primary human-readable reason for the decision"""
        
        # Sort factors by impact (negative factors with high weight first)
        negative_factors = [
            f for f in factors
            if f.impact == "negative"
        ]
        negative_factors.sort(key=lambda f: f.weight * f.value if isinstance(f.value, (int, float)) else f.weight, reverse=True)
        
        if action == ActionType.BLOCK_IP:
            if negative_factors:
                top_factor = negative_factors[0]
                return f"Blocking recommended: {top_factor.explanation}. Additional concerns: " + \
                       ", ".join([f.name for f in negative_factors[1:3]])
            return "Blocking recommended based on overall risk assessment"
        
        elif action == ActionType.ESCALATE:
            return f"Escalation required: Sophisticated multi-vector attack detected. " + \
                   f"Manual security review needed for comprehensive response."
        
        elif action == ActionType.RATE_LIMIT:
            return f"Rate limiting recommended: High attack volume detected without critical severity. " + \
                   f"This will slow down the attacker while allowing legitimate traffic."
        
        elif action == ActionType.ALERT_TEAM:
            return f"Security team notification recommended: Suspicious activity requires investigation. " + \
                   ", ".join([f.explanation for f in negative_factors[:2]])
        
        elif action == ActionType.MONITOR:
            return f"Continued monitoring recommended: Moderate risk level detected. " + \
                   f"Watch for escalation in attack patterns."
        
        elif action == ActionType.DISMISS:
            return f"Safe to dismiss: Low risk score with minimal attack activity. " + \
                   f"Likely false positive or probe."
        
        else:
            return f"Standard response recommended based on current threat assessment"
    
    def _calculate_impact(self, action: ActionType, features: Dict[str, Any]) -> str:
        """Calculate expected impact of the action"""
        
        if action == ActionType.BLOCK_IP:
            return (
                "HIGH IMPACT: All traffic from this IP will be blocked. "
                "This will immediately stop the attack but may affect legitimate users "
                "if this is a false positive. Review before executing."
            )
        
        elif action == ActionType.ESCALATE:
            return (
                "VARIABLE IMPACT: Security team will be notified for manual review. "
                "Response time depends on team availability. "
                "Consider temporary blocking while awaiting review."
            )
        
        elif action == ActionType.RATE_LIMIT:
            return (
                "MEDIUM IMPACT: Request rate from this IP will be limited. "
                "This slows down attacks while allowing some legitimate traffic. "
                "Lower disruption risk than full blocking."
            )
        
        elif action == ActionType.ALERT_TEAM:
            return (
                "LOW IMPACT: Security team will be notified but no immediate blocking. "
                "Allows time for investigation before taking action. "
                "Attack may continue during investigation."
            )
        
        elif action == ActionType.MONITOR:
            return (
                "MINIMAL IMPACT: No active response, just enhanced monitoring. "
                "Attack activity will continue unchanged. "
                "Recommended when risk is moderate or uncertain."
            )
        
        elif action == ActionType.DISMISS:
            return (
                "NO IMPACT: Alert will be dismissed with no action taken. "
                "Appropriate for false positives or very low risk events."
            )
        
        return "Impact assessment not available for this action type"
    
    def _generate_alternatives(
        self,
        primary_action: ActionType,
        features: Dict[str, Any],
        factors: List[DecisionFactor]
    ) -> List[Tuple[ActionType, str]]:
        """Generate alternative actions with reasons"""
        
        alternatives = []
        risk_score = features["risk_score"]
        
        # Always show alternatives
        if primary_action != ActionType.BLOCK_IP:
            alternatives.append((
                ActionType.BLOCK_IP,
                f"More aggressive approach if risk is underestimated (current risk: {risk_score}/100)"
            ))
        
        if primary_action != ActionType.RATE_LIMIT:
            alternatives.append((
                ActionType.RATE_LIMIT,
                "Less disruptive than blocking, allows some legitimate traffic through"
            ))
        
        if primary_action != ActionType.MONITOR:
            alternatives.append((
                ActionType.MONITOR,
                "Conservative approach if you need more information before acting"
            ))
        
        if primary_action != ActionType.ESCALATE and risk_score > 50:
            alternatives.append((
                ActionType.ESCALATE,
                "Involve security team for manual review and comprehensive response"
            ))
        
        if primary_action != ActionType.DISMISS and risk_score < 30:
            alternatives.append((
                ActionType.DISMISS,
                "Safe to dismiss if you believe this is a false positive"
            ))
        
        return alternatives[:3]  # Return top 3 alternatives
    
    def _generate_execution_steps(
        self,
        action: ActionType,
        ip: str,
        features: Dict[str, Any]
    ) -> List[str]:
        """Generate step-by-step execution instructions"""
        
        if action == ActionType.BLOCK_IP:
            return [
                f"1. Click 'Block IP' button for {ip}",
                "2. IP will be added to blocklist immediately",
                "3. All future requests from this IP will return 403 Forbidden",
                "4. Monitor blocked_ips.json for confirmation",
                "5. Review access logs for any successful breaches before blocking",
                "6. Document the blocking decision in incident log"
            ]
        
        elif action == ActionType.ESCALATE:
            return [
                f"1. Document all evidence for {ip}",
                "2. Click 'Generate Report' to create incident PDF",
                "3. Notify security team with report attached",
                "4. Consider temporary blocking while awaiting review",
                "5. Set up enhanced monitoring for this IP",
                "6. Schedule follow-up review meeting"
            ]
        
        elif action == ActionType.RATE_LIMIT:
            return [
                f"1. Configure rate limiting for {ip}",
                "2. Set threshold: 10 requests per minute (recommended)",
                "3. Apply to all endpoints accessed by this IP",
                "4. Monitor effectiveness over next 15 minutes",
                "5. Escalate to blocking if attacks continue",
                "6. Document rate limit settings"
            ]
        
        elif action == ActionType.ALERT_TEAM:
            return [
                f"1. Generate incident report for {ip}",
                "2. Send notification to security team",
                "3. Include: threat analysis, attack patterns, recommendations",
                "4. Continue monitoring while awaiting response",
                "5. Set alert for increased activity",
                "6. Prepare to escalate if attacks intensify"
            ]
        
        elif action == ActionType.MONITOR:
            return [
                f"1. Mark {ip} for enhanced monitoring",
                "2. Set alert threshold: 5 more attempts within 1 hour",
                "3. Document current activity level",
                "4. Review again in 30 minutes",
                "5. Escalate if risk increases",
                "6. Consider dismissing if no further activity"
            ]
        
        elif action == ActionType.DISMISS:
            return [
                f"1. Review final assessment for {ip}",
                "2. Confirm low risk score and minimal activity",
                "3. Click 'Dismiss' button to remove alert",
                "4. Alert will be archived for historical reference",
                "5. IP will not be blocked",
                "6. Standard monitoring continues"
            ]
        
        return ["No specific execution steps defined for this action"]
    
    def _get_confidence_level(self, confidence: float) -> ConfidenceLevel:
        """Convert confidence score to confidence level"""
        if confidence >= 0.90:
            return ConfidenceLevel.VERY_HIGH
        elif confidence >= 0.75:
            return ConfidenceLevel.HIGH
        elif confidence >= 0.50:
            return ConfidenceLevel.MEDIUM
        elif confidence >= 0.25:
            return ConfidenceLevel.LOW
        else:
            return ConfidenceLevel.VERY_LOW
    
    def explain_decision(self, decision: AIDecision) -> str:
        """Generate detailed natural language explanation of the decision"""
        
        explanation = []
        
        # Header
        explanation.append(f"=== AI DECISION ANALYSIS ===\n")
        explanation.append(f"Recommended Action: {decision.action.value.upper()}")
        explanation.append(f"Confidence: {decision.confidence:.1%} ({decision.confidence_level.value})")
        explanation.append(f"Risk Score: {decision.risk_score:.1f}/100\n")
        
        # Primary reasoning
        explanation.append(f"PRIMARY REASON:")
        explanation.append(f"{decision.primary_reason}\n")
        
        # Factor breakdown
        explanation.append(f"DECISION FACTORS:")
        for i, factor in enumerate(decision.factors, 1):
            symbol = "⚠️" if factor.impact == "negative" else "✓" if factor.impact == "positive" else "○"
            explanation.append(
                f"{i}. {symbol} {factor.name} (weight: {factor.weight:.0%})"
            )
            explanation.append(f"   Value: {factor.value}")
            explanation.append(f"   {factor.explanation}")
        
        explanation.append("")
        
        # Expected impact
        explanation.append(f"EXPECTED IMPACT:")
        explanation.append(f"{decision.expected_impact}\n")
        
        # Alternative actions
        if decision.alternative_actions:
            explanation.append(f"ALTERNATIVE ACTIONS:")
            for alt_action, reason in decision.alternative_actions:
                explanation.append(f"• {alt_action.value}: {reason}")
            explanation.append("")
        
        # Execution steps
        explanation.append(f"EXECUTION STEPS:")
        for step in decision.execution_steps:
            explanation.append(step)
        
        return "\n".join(explanation)
    
    def get_decision_history(self, limit: int = 10) -> List[Dict]:
        """Get recent decision history"""
        return self.decision_history[-limit:]
    
    def export_decision(self, decision: AIDecision, format: str = "json") -> str:
        """Export decision in specified format"""
        
        if format == "json":
            return json.dumps({
                "action": decision.action.value,
                "confidence": decision.confidence,
                "confidence_level": decision.confidence_level.value,
                "primary_reason": decision.primary_reason,
                "risk_score": decision.risk_score,
                "factors": [
                    {
                        "name": f.name,
                        "value": f.value,
                        "weight": f.weight,
                        "impact": f.impact,
                        "explanation": f.explanation
                    }
                    for f in decision.factors
                ],
                "expected_impact": decision.expected_impact,
                "alternative_actions": [
                    {"action": a.value, "reason": r}
                    for a, r in decision.alternative_actions
                ],
                "execution_steps": decision.execution_steps,
                "timestamp": decision.timestamp
            }, indent=2)
        
        elif format == "text":
            return self.explain_decision(decision)
        
        else:
            raise ValueError(f"Unsupported format: {format}")
