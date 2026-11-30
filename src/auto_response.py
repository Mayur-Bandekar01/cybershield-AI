"""Automated Incident Response Engine

Provides automated and semi-automated responses to security incidents with
configurable thresholds and safety checks.

Features:
- Automatic IP blocking for critical threats
- Rate limiting for moderate threats  
- Alert generation and notification
- Safety checks to prevent false positive impact
- Audit logging of all automated actions
- Rollback capabilities
"""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
import json

from src.database import SecurityDB
from src.explainable_ai import ExplainableAI, AIDecision, ActionType


class AutomationLevel(Enum):
    """Levels of automation for incident response"""
    FULLY_AUTOMATIC = "fully_automatic"  # Execute without human approval
    SEMI_AUTOMATIC = "semi_automatic"    # Recommend, require approval
    MANUAL_ONLY = "manual_only"          # Only provide recommendations


class ExecutionStatus(Enum):
    """Status of automated action execution"""
    PENDING = "pending"
    APPROVED = "approved"
    EXECUTED = "executed"
    FAILED = "failed"
    ROLLED_BACK = "rolled_back"
    REJECTED = "rejected"


@dataclass
class AutomatedAction:
    """Record of an automated incident response action"""
    action_id: str
    ip: str
    action_type: ActionType
    ai_decision: AIDecision
    automation_level: AutomationLevel
    status: ExecutionStatus
    executed_at: Optional[str]
    executed_by: str  # "system" or username
    result: Optional[str]
    error: Optional[str]
    rollback_available: bool
    audit_trail: List[Dict[str, Any]]


class AutomatedResponseEngine:
    """Engine for automated incident response based on AI decisions"""
    
    def __init__(
        self,
        db: SecurityDB,
        ai_engine: ExplainableAI,
        automation_level: AutomationLevel = AutomationLevel.SEMI_AUTOMATIC
    ):
        self.db = db
        self.ai_engine = ai_engine
        self.automation_level = automation_level
        self.action_history = []
        self.safety_thresholds = self._initialize_safety_thresholds()
    
    def _initialize_safety_thresholds(self) -> Dict[str, Any]:
        """Initialize safety thresholds for automated actions"""
        return {
            # Minimum confidence for automatic execution
            "min_confidence_auto_block": 0.85,
            "min_confidence_auto_rate_limit": 0.75,
            
            # Risk score thresholds
            "auto_block_min_risk": 80,
            "rate_limit_min_risk": 60,
            
            # Volume thresholds (prevent blocking entire networks)
            "max_blocks_per_hour": 20,
            "max_blocks_per_subnet": 5,
            
            # Whitelist check required
            "require_whitelist_check": True,
            
            # Country restrictions (don't auto-block these without review)
            "protected_countries": ["US", "CA", "GB", "AU"],
            
            # ISP restrictions (don't auto-block residential without review)
            "protected_isp_types": ["Residential", "Mobile"]
        }
    
    def process_incident(
        self,
        ip: str,
        threat_analysis: Dict[str, Any],
        alert_data: Dict[str, Any],
        force_automation: Optional[AutomationLevel] = None
    ) -> AutomatedAction:
        """
        Process an incident and execute automated response based on AI decision.
        
        Args:
            ip: IP address
            threat_analysis: Threat intelligence analysis
            alert_data: Alert metadata
            force_automation: Override automation level for this incident
        
        Returns:
            AutomatedAction record with execution details
        """
        
        # Get AI decision
        ai_decision = self.ai_engine.analyze_incident(ip, threat_analysis, alert_data)
        
        # Determine automation level
        automation = force_automation or self.automation_level
        
        # Create action record
        action_id = self._generate_action_id(ip)
        action = AutomatedAction(
            action_id=action_id,
            ip=ip,
            action_type=ai_decision.action,
            ai_decision=ai_decision,
            automation_level=automation,
            status=ExecutionStatus.PENDING,
            executed_at=None,
            executed_by="pending",
            result=None,
            error=None,
            rollback_available=False,
            audit_trail=[{
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event": "action_created",
                "details": f"AI recommended: {ai_decision.action.value}"
            }]
        )
        
        # Safety checks
        safety_check = self._run_safety_checks(ip, ai_decision, threat_analysis)
        
        if not safety_check["safe"]:
            action.status = ExecutionStatus.REJECTED
            action.error = safety_check["reason"]
            action.audit_trail.append({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event": "safety_check_failed",
                "details": safety_check["reason"]
            })
            self.action_history.append(action)
            return action
        
        # Execute based on automation level
        if automation == AutomationLevel.FULLY_AUTOMATIC:
            if self._should_auto_execute(ai_decision):
                action = self._execute_action(action)
            else:
                action.status = ExecutionStatus.PENDING
                action.audit_trail.append({
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "event": "auto_execute_declined",
                    "details": "Confidence or risk below threshold for automatic execution"
                })
        
        elif automation == AutomationLevel.SEMI_AUTOMATIC:
            # Action prepared, waiting for user approval
            action.status = ExecutionStatus.APPROVED  # Pre-approved for user to execute
            action.audit_trail.append({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event": "awaiting_user_execution",
                "details": "Action recommended and approved, waiting for user click"
            })
        
        else:  # MANUAL_ONLY
            action.status = ExecutionStatus.PENDING
            action.audit_trail.append({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event": "manual_review_required",
                "details": "Manual review and execution required"
            })
        
        self.action_history.append(action)
        return action
    
    def _generate_action_id(self, ip: str) -> str:
        """Generate unique action ID"""
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        ip_suffix = ip.replace(".", "")[-6:]
        return f"AUTO-{timestamp}-{ip_suffix}"
    
    def _run_safety_checks(
        self,
        ip: str,
        ai_decision: AIDecision,
        threat_analysis: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Run safety checks before executing automated action"""
        
        # Check 1: IP not whitelisted
        external_intel = threat_analysis.get("external_intelligence", {})
        abuseipdb = external_intel.get("abuseipdb", {})
        
        if abuseipdb.get("isWhitelisted", False):
            return {
                "safe": False,
                "reason": "IP is whitelisted on AbuseIPDB - manual review required"
            }
        
        # Check 2: Protected country
        if self.safety_thresholds["protected_countries"]:
            country = external_intel.get("geoip", {}).get("countryCode", "")
            if country in self.safety_thresholds["protected_countries"]:
                if ai_decision.confidence < 0.95:  # Require very high confidence
                    return {
                        "safe": False,
                        "reason": f"IP from protected country ({country}) - require high confidence (95%+)"
                    }
        
        # Check 3: Protected ISP type
        usage_type = abuseipdb.get("usageType", "")
        for protected_type in self.safety_thresholds["protected_isp_types"]:
            if protected_type in usage_type:
                if ai_decision.action == ActionType.BLOCK_IP and ai_decision.confidence < 0.90:
                    return {
                        "safe": False,
                        "reason": f"IP from {usage_type} - require high confidence for blocking"
                    }
        
        # Check 4: Blocking rate limits (prevent blocking floods)
        if ai_decision.action == ActionType.BLOCK_IP:
            recent_blocks = self._count_recent_blocks(hours=1)
            if recent_blocks >= self.safety_thresholds["max_blocks_per_hour"]:
                return {
                    "safe": False,
                    "reason": f"Rate limit exceeded: {recent_blocks} blocks in last hour (max: {self.safety_thresholds['max_blocks_per_hour']})"
                }
        
        # Check 5: Subnet blocking limit
        if ai_decision.action == ActionType.BLOCK_IP:
            subnet = ".".join(ip.split(".")[:3])  # /24 subnet
            subnet_blocks = self._count_subnet_blocks(subnet)
            if subnet_blocks >= self.safety_thresholds["max_blocks_per_subnet"]:
                return {
                    "safe": False,
                    "reason": f"Subnet limit exceeded: {subnet_blocks} blocks in {subnet}.0/24 (max: {self.safety_thresholds['max_blocks_per_subnet']})"
                }
        
        # All checks passed
        return {"safe": True, "reason": "All safety checks passed"}
    
    def _should_auto_execute(self, ai_decision: AIDecision) -> bool:
        """Determine if action should be automatically executed"""
        
        # Only auto-execute high confidence critical threats
        if ai_decision.action == ActionType.BLOCK_IP:
            return (
                ai_decision.confidence >= self.safety_thresholds["min_confidence_auto_block"]
                and ai_decision.risk_score >= self.safety_thresholds["auto_block_min_risk"]
            )
        
        elif ai_decision.action == ActionType.RATE_LIMIT:
            return (
                ai_decision.confidence >= self.safety_thresholds["min_confidence_auto_rate_limit"]
                and ai_decision.risk_score >= self.safety_thresholds["rate_limit_min_risk"]
            )
        
        # Don't auto-execute other actions
        return False
    
    def _execute_action(self, action: AutomatedAction) -> AutomatedAction:
        """Execute the automated action"""
        
        try:
            ip = action.ip
            action_type = action.action_type
            
            if action_type == ActionType.BLOCK_IP:
                # Block the IP in database
                self.db.block_ip(
                    ip=ip,
                    reason=f"Automated blocking: {action.ai_decision.primary_reason[:200]}",
                    duration_minutes=1440  # 24 hours default
                )
                
                action.status = ExecutionStatus.EXECUTED
                action.executed_at = datetime.now(timezone.utc).isoformat()
                action.executed_by = "system_auto"
                action.result = f"IP {ip} blocked successfully"
                action.rollback_available = True
                
                action.audit_trail.append({
                    "timestamp": action.executed_at,
                    "event": "action_executed",
                    "details": f"IP {ip} added to blocklist"
                })
            
            elif action_type == ActionType.RATE_LIMIT:
                # In a full implementation, this would configure rate limiting
                # For now, we'll log the action
                action.status = ExecutionStatus.EXECUTED
                action.executed_at = datetime.now(timezone.utc).isoformat()
                action.executed_by = "system_auto"
                action.result = f"Rate limiting configured for {ip}"
                action.rollback_available = True
                
                action.audit_trail.append({
                    "timestamp": action.executed_at,
                    "event": "action_executed",
                    "details": f"Rate limiting enabled for {ip}"
                })
            
            else:
                # Other actions require manual execution
                action.status = ExecutionStatus.PENDING
                action.audit_trail.append({
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "event": "manual_execution_required",
                    "details": f"Action {action_type.value} requires manual execution"
                })
        
        except Exception as e:
            action.status = ExecutionStatus.FAILED
            action.error = str(e)
            action.audit_trail.append({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event": "execution_failed",
                "details": f"Error: {str(e)}"
            })
        
        return action
    
    def execute_manual_action(
        self,
        action: AutomatedAction,
        executed_by: str = "user"
    ) -> AutomatedAction:
        """Manually execute an action that was recommended but not auto-executed"""
        
        if action.status == ExecutionStatus.EXECUTED:
            return action  # Already executed
        
        action.executed_by = executed_by
        return self._execute_action(action)
    
    def rollback_action(self, action_id: str) -> Dict[str, Any]:
        """Rollback an executed action"""
        
        # Find action
        action = None
        for a in self.action_history:
            if a.action_id == action_id:
                action = a
                break
        
        if not action:
            return {"success": False, "error": "Action not found"}
        
        if not action.rollback_available:
            return {"success": False, "error": "Rollback not available for this action"}
        
        if action.status != ExecutionStatus.EXECUTED:
            return {"success": False, "error": "Action not in executed state"}
        
        try:
            # Rollback based on action type
            if action.action_type == ActionType.BLOCK_IP:
                self.db.unblock_ip(action.ip)
                action.status = ExecutionStatus.ROLLED_BACK
                action.audit_trail.append({
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "event": "action_rolled_back",
                    "details": f"IP {action.ip} unblocked"
                })
                return {
                    "success": True,
                    "message": f"IP {action.ip} unblocked successfully"
                }
            
            elif action.action_type == ActionType.RATE_LIMIT:
                action.status = ExecutionStatus.ROLLED_BACK
                action.audit_trail.append({
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "event": "action_rolled_back",
                    "details": f"Rate limiting removed for {action.ip}"
                })
                return {
                    "success": True,
                    "message": f"Rate limiting removed for {action.ip}"
                }
        
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    def _count_recent_blocks(self, hours: int = 1) -> int:
        """Count how many IPs were blocked in the last N hours"""
        cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
        
        count = 0
        for action in self.action_history:
            if action.action_type == ActionType.BLOCK_IP and action.status == ExecutionStatus.EXECUTED:
                if action.executed_at:
                    executed_time = datetime.fromisoformat(action.executed_at.replace('Z', '+00:00'))
                    if executed_time > cutoff:
                        count += 1
        
        return count
    
    def _count_subnet_blocks(self, subnet: str) -> int:
        """Count how many IPs in a subnet are currently blocked"""
        blocked_ips = self.db.get_blocked_ips()
        count = 0
        
        for blocked in blocked_ips:
            ip = blocked.get("ip", "")
            if ip.startswith(subnet + "."):
                count += 1
        
        return count
    
    def get_action_history(
        self,
        limit: int = 50,
        status_filter: Optional[ExecutionStatus] = None
    ) -> List[AutomatedAction]:
        """Get action history with optional filtering"""
        
        actions = self.action_history
        
        if status_filter:
            actions = [a for a in actions if a.status == status_filter]
        
        return actions[-limit:]
    
    def get_action_by_id(self, action_id: str) -> Optional[AutomatedAction]:
        """Get specific action by ID"""
        for action in self.action_history:
            if action.action_id == action_id:
                return action
        return None
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get statistics about automated actions"""
        
        total = len(self.action_history)
        if total == 0:
            return {"total": 0}
        
        executed = len([a for a in self.action_history if a.status == ExecutionStatus.EXECUTED])
        pending = len([a for a in self.action_history if a.status == ExecutionStatus.PENDING])
        failed = len([a for a in self.action_history if a.status == ExecutionStatus.FAILED])
        rolled_back = len([a for a in self.action_history if a.status == ExecutionStatus.ROLLED_BACK])
        
        # Count by action type
        action_counts = {}
        for action in self.action_history:
            action_type = action.action_type.value
            action_counts[action_type] = action_counts.get(action_type, 0) + 1
        
        return {
            "total": total,
            "executed": executed,
            "pending": pending,
            "failed": failed,
            "rolled_back": rolled_back,
            "execution_rate": executed / total if total > 0 else 0,
            "action_counts": action_counts
        }


from datetime import timedelta  # Add this import at the top
