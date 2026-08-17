"""
SecureWatch AI - Log Analysis Engine
SIEM-style correlation rules and threat detection
"""
import re
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional, Tuple
from motor.motor_asyncio import AsyncIOMotorDatabase
from loguru import logger

from app.models.alert import (
    Alert, AlertSeverity, AlertStatus, AlertType, MitreAttack
)
from app.services.alert_service import create_alert_from_detection
import uuid


# ── Correlation Rule Definitions ──────────────────────────────────────────────
class CorrelationRule:
    """Base class for SIEM correlation rules."""
    rule_id: str = ""
    name: str = ""
    description: str = ""
    severity: AlertSeverity = AlertSeverity.MEDIUM
    mitre: Optional[Dict] = None

    async def evaluate(self, db: AsyncIOMotorDatabase, log: dict) -> Optional[dict]:
        """Evaluate the rule against a log entry. Return alert dict or None."""
        raise NotImplementedError


class BruteForceRule(CorrelationRule):
    rule_id = "RULE-001"
    name = "Brute Force Attack Detected"
    description = "Detects multiple failed login attempts from the same source IP"
    severity = AlertSeverity.HIGH
    mitre = {"technique_id": "T1110", "technique_name": "Brute Force",
              "tactic": "Credential Access", "tactic_id": "TA0006"}
    THRESHOLD = 5
    WINDOW_MINUTES = 5

    async def evaluate(self, db: AsyncIOMotorDatabase, log: dict) -> Optional[dict]:
        if log.get("event_type") not in ("authentication", "brute_force"):
            return None
        if log.get("event_id") not in ("4625",) and "failed" not in log.get("message", "").lower():
            return None

        src_ip = log.get("source_ip")
        if not src_ip:
            return None

        window_start = datetime.utcnow() - timedelta(minutes=self.WINDOW_MINUTES)
        count = await db.logs.count_documents({
            "source_ip": src_ip,
            "event_type": {"$in": ["authentication", "brute_force"]},
            "event_id": "4625",
            "timestamp": {"$gte": window_start},
        })

        if count >= self.THRESHOLD:
            return {
                "title": f"Brute Force Attack from {src_ip}",
                "description": (
                    f"Source IP {src_ip} made {count} failed login attempts "
                    f"within {self.WINDOW_MINUTES} minutes against "
                    f"{log.get('hostname', 'unknown')}."
                ),
                "alert_type": AlertType.BRUTE_FORCE.value,
                "severity": self.severity.value,
                "source_ip": src_ip,
                "destination_ip": log.get("destination_ip"),
                "hostname": log.get("hostname"),
                "username": log.get("username"),
                "source_country": log.get("source_country"),
                "mitre": self.mitre,
                "rule_name": self.name,
                "rule_id": self.rule_id,
                "confidence_score": min(0.99, 0.5 + count * 0.05),
                "risk_score": min(100, count * 2.0),
            }
        return None


class ImpossibleTravelRule(CorrelationRule):
    rule_id = "RULE-002"
    name = "Impossible Travel Detected"
    description = "Same user authenticated from two geographically distant locations in short time"
    severity = AlertSeverity.HIGH
    mitre = {"technique_id": "T1078", "technique_name": "Valid Accounts",
              "tactic": "Initial Access", "tactic_id": "TA0001"}

    async def evaluate(self, db: AsyncIOMotorDatabase, log: dict) -> Optional[dict]:
        if log.get("event_id") != "4624":
            return None
        username = log.get("username")
        country = log.get("source_country")
        if not username or not country:
            return None

        window_start = datetime.utcnow() - timedelta(hours=1)
        recent = await db.logs.find({
            "username": username,
            "event_id": "4624",
            "timestamp": {"$gte": window_start},
            "source_country": {"$ne": country, "$exists": True, "$ne": None},
        }).to_list(1)

        if recent:
            prev = recent[0]
            return {
                "title": f"Impossible Travel: {username}",
                "description": (
                    f"User {username} authenticated from {country} and "
                    f"{prev.get('source_country')} within 1 hour. "
                    "Possible account compromise."
                ),
                "alert_type": AlertType.IMPOSSIBLE_TRAVEL.value,
                "severity": self.severity.value,
                "source_ip": log.get("source_ip"),
                "hostname": log.get("hostname"),
                "username": username,
                "source_country": country,
                "mitre": self.mitre,
                "rule_name": self.name,
                "rule_id": self.rule_id,
                "confidence_score": 0.92,
                "risk_score": 85.0,
            }
        return None


class MaliciousIPRule(CorrelationRule):
    rule_id = "RULE-003"
    name = "Known Malicious IP Communication"
    description = "Network communication with a known malicious IP address"
    severity = AlertSeverity.HIGH
    mitre = {"technique_id": "T1071", "technique_name": "Application Layer Protocol",
              "tactic": "Command and Control", "tactic_id": "TA0011"}

    async def evaluate(self, db: AsyncIOMotorDatabase, log: dict) -> Optional[dict]:
        if not log.get("is_malicious"):
            return None
        src_ip = log.get("source_ip", "")
        dst_ip = log.get("destination_ip", "")

        # Check if either IP is in threat intel database
        threat = await db.threat_intel.find_one({
            "$or": [
                {"ip_address": src_ip},
                {"ip_address": dst_ip},
            ],
            "is_malicious": True,
        })

        if threat or log.get("is_malicious"):
            malicious_ip = (
                src_ip if src_ip in (threat or {}).get("ip_address", "") else dst_ip
            )
            return {
                "title": f"Malicious IP Communication: {malicious_ip}",
                "description": (
                    f"Network traffic detected involving known malicious IP {malicious_ip}. "
                    f"Threat score: {(threat or {}).get('threat_score', 'N/A')}."
                ),
                "alert_type": AlertType.SUSPICIOUS_IP.value,
                "severity": self.severity.value,
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "hostname": log.get("hostname"),
                "source_country": log.get("source_country"),
                "mitre": self.mitre,
                "rule_name": self.name,
                "rule_id": self.rule_id,
                "confidence_score": 0.95,
                "risk_score": 90.0,
            }
        return None


class DataExfiltrationRule(CorrelationRule):
    rule_id = "RULE-004"
    name = "Data Exfiltration Attempt"
    description = "Large outbound data transfer to external/malicious destination"
    severity = AlertSeverity.CRITICAL
    mitre = {"technique_id": "T1048", "technique_name": "Exfiltration Over Alternative Protocol",
              "tactic": "Exfiltration", "tactic_id": "TA0010"}

    async def evaluate(self, db: AsyncIOMotorDatabase, log: dict) -> Optional[dict]:
        if log.get("event_type") != "data_exfiltration":
            return None
        return {
            "title": f"Data Exfiltration: {log.get('source_ip')} → {log.get('destination_ip')}",
            "description": (
                f"Potential data exfiltration detected from {log.get('source_ip')} "
                f"to external IP {log.get('destination_ip')}. "
                f"User: {log.get('username', 'unknown')}."
            ),
            "alert_type": AlertType.DATA_EXFILTRATION.value,
            "severity": self.severity.value,
            "source_ip": log.get("source_ip"),
            "destination_ip": log.get("destination_ip"),
            "hostname": log.get("hostname"),
            "username": log.get("username"),
            "mitre": self.mitre,
            "rule_name": self.name,
            "rule_id": self.rule_id,
            "confidence_score": 0.90,
            "risk_score": 95.0,
        }


class PhishingRule(CorrelationRule):
    rule_id = "RULE-005"
    name = "Phishing URL Access"
    description = "User accessed a known or suspected phishing URL"
    severity = AlertSeverity.HIGH
    mitre = {"technique_id": "T1566", "technique_name": "Phishing",
              "tactic": "Initial Access", "tactic_id": "TA0001"}

    async def evaluate(self, db: AsyncIOMotorDatabase, log: dict) -> Optional[dict]:
        if log.get("event_type") != "phishing":
            return None
        return {
            "title": f"Phishing Attempt: {log.get('username', 'unknown')}",
            "description": log.get("message", "Phishing URL detected"),
            "alert_type": AlertType.PHISHING.value,
            "severity": self.severity.value,
            "source_ip": log.get("source_ip"),
            "hostname": log.get("hostname"),
            "username": log.get("username"),
            "mitre": self.mitre,
            "rule_name": self.name,
            "rule_id": self.rule_id,
            "confidence_score": 0.88,
            "risk_score": 80.0,
        }


class PrivilegeEscalationRule(CorrelationRule):
    rule_id = "RULE-006"
    name = "Privilege Escalation Detected"
    description = "User account was granted elevated privileges"
    severity = AlertSeverity.CRITICAL
    mitre = {"technique_id": "T1078", "technique_name": "Valid Accounts",
              "tactic": "Privilege Escalation", "tactic_id": "TA0004"}

    async def evaluate(self, db: AsyncIOMotorDatabase, log: dict) -> Optional[dict]:
        if log.get("event_type") != "privilege_escalation":
            return None
        return {
            "title": f"Privilege Escalation: {log.get('username')} on {log.get('hostname')}",
            "description": log.get("message", "Privilege escalation detected"),
            "alert_type": AlertType.PRIVILEGE_ESCALATION.value,
            "severity": self.severity.value,
            "source_ip": log.get("source_ip"),
            "hostname": log.get("hostname"),
            "username": log.get("username"),
            "mitre": self.mitre,
            "rule_name": self.name,
            "rule_id": self.rule_id,
            "confidence_score": 0.94,
            "risk_score": 92.0,
        }


class MalwareRule(CorrelationRule):
    rule_id = "RULE-007"
    name = "Malware Detected"
    description = "Malware or malicious code execution detected on endpoint"
    severity = AlertSeverity.CRITICAL
    mitre = {"technique_id": "T1059", "technique_name": "Command and Scripting Interpreter",
              "tactic": "Execution", "tactic_id": "TA0002"}

    async def evaluate(self, db: AsyncIOMotorDatabase, log: dict) -> Optional[dict]:
        if log.get("event_type") != "malware":
            return None
        return {
            "title": f"Malware Detected on {log.get('hostname')}",
            "description": log.get("message", "Malware activity detected"),
            "alert_type": AlertType.MALWARE.value,
            "severity": self.severity.value,
            "source_ip": log.get("source_ip"),
            "destination_ip": log.get("destination_ip"),
            "hostname": log.get("hostname"),
            "username": log.get("username"),
            "mitre": self.mitre,
            "rule_name": self.name,
            "rule_id": self.rule_id,
            "confidence_score": 0.97,
            "risk_score": 98.0,
        }


class SuspiciousPowerShellRule(CorrelationRule):
    rule_id = "RULE-008"
    name = "Suspicious PowerShell Execution"
    description = "Obfuscated or suspicious PowerShell command executed"
    severity = AlertSeverity.HIGH
    mitre = {"technique_id": "T1059.001",
              "technique_name": "PowerShell",
              "tactic": "Execution", "tactic_id": "TA0002"}

    async def evaluate(self, db: AsyncIOMotorDatabase, log: dict) -> Optional[dict]:
        if "suspicious_powershell" not in log.get("threat_indicators", []):
            return None
        return {
            "title": f"Suspicious PowerShell on {log.get('hostname')}",
            "description": log.get("message", "Suspicious PowerShell detected"),
            "alert_type": AlertType.SUSPICIOUS_POWERSHELL.value,
            "severity": self.severity.value,
            "source_ip": log.get("source_ip"),
            "hostname": log.get("hostname"),
            "username": log.get("username"),
            "mitre": self.mitre,
            "rule_name": self.name,
            "rule_id": self.rule_id,
            "confidence_score": 0.86,
            "risk_score": 78.0,
        }


class PortScanRule(CorrelationRule):
    rule_id = "RULE-009"
    name = "Port Scan / Network Reconnaissance"
    description = "Systematic port scanning activity detected"
    severity = AlertSeverity.MEDIUM
    mitre = {"technique_id": "T1046", "technique_name": "Network Service Scanning",
              "tactic": "Discovery", "tactic_id": "TA0007"}

    async def evaluate(self, db: AsyncIOMotorDatabase, log: dict) -> Optional[dict]:
        if log.get("event_type") != "port_scan":
            return None
        return {
            "title": f"Port Scan from {log.get('source_ip')}",
            "description": log.get("message", "Port scanning activity detected"),
            "alert_type": AlertType.PORT_SCAN.value,
            "severity": self.severity.value,
            "source_ip": log.get("source_ip"),
            "destination_ip": log.get("destination_ip"),
            "hostname": log.get("hostname"),
            "source_country": log.get("source_country"),
            "mitre": self.mitre,
            "rule_name": self.name,
            "rule_id": self.rule_id,
            "confidence_score": 0.82,
            "risk_score": 65.0,
        }


# ── Analysis Engine ───────────────────────────────────────────────────────────
CORRELATION_RULES: List[CorrelationRule] = [
    BruteForceRule(),
    ImpossibleTravelRule(),
    MaliciousIPRule(),
    DataExfiltrationRule(),
    PhishingRule(),
    PrivilegeEscalationRule(),
    MalwareRule(),
    SuspiciousPowerShellRule(),
    PortScanRule(),
]


async def analyze_log(db: AsyncIOMotorDatabase, log: dict) -> List[dict]:
    """
    Run all correlation rules against a log entry.
    Returns list of alert dicts that should be created.
    """
    alerts = []
    for rule in CORRELATION_RULES:
        try:
            alert_data = await rule.evaluate(db, log)
            if alert_data:
                # Check for duplicate alert within last 10 minutes
                duplicate_window = datetime.utcnow() - timedelta(minutes=10)
                existing = await db.alerts.find_one({
                    "alert_type": alert_data["alert_type"],
                    "source_ip": alert_data.get("source_ip"),
                    "username": alert_data.get("username"),
                    "timestamp": {"$gte": duplicate_window},
                })
                if not existing:
                    alerts.append(alert_data)
        except Exception as e:
            logger.error(f"Rule {rule.rule_id} evaluation error: {e}")
    return alerts


async def analyze_log_batch(db: AsyncIOMotorDatabase, logs: List[dict]) -> int:
    """Analyze a batch of logs and persist any triggered alerts."""
    total_alerts = 0
    for log in logs:
        triggered = await analyze_log(db, log)
        for alert_data in triggered:
            await create_alert_from_detection(db, alert_data)
            total_alerts += 1
    return total_alerts
