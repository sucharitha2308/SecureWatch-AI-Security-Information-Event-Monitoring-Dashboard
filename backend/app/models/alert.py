"""
SecureWatch AI - Alert & Incident Models
"""
from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any
from datetime import datetime
from enum import Enum


class AlertSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class AlertStatus(str, Enum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    CLOSED = "closed"
    FALSE_POSITIVE = "false_positive"
    ESCALATED = "escalated"


class AlertType(str, Enum):
    BRUTE_FORCE = "brute_force"
    IMPOSSIBLE_TRAVEL = "impossible_travel"
    SUSPICIOUS_IP = "suspicious_ip"
    PORT_SCAN = "port_scan"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    MALWARE = "malware"
    DATA_EXFILTRATION = "data_exfiltration"
    PHISHING = "phishing"
    LATERAL_MOVEMENT = "lateral_movement"
    COMMAND_CONTROL = "command_control"
    ANOMALY = "anomaly"
    POLICY_VIOLATION = "policy_violation"
    RANSOMWARE = "ransomware"
    SQL_INJECTION = "sql_injection"
    XSS = "xss"
    DOS_DDOS = "dos_ddos"
    INSIDER_THREAT = "insider_threat"
    CREDENTIAL_STUFFING = "credential_stuffing"
    SUSPICIOUS_POWERSHELL = "suspicious_powershell"
    UNAUTHORIZED_ACCESS = "unauthorized_access"


class MitreAttack(BaseModel):
    technique_id: str
    technique_name: str
    tactic: str
    tactic_id: str
    url: Optional[str] = None


class AlertNote(BaseModel):
    analyst_id: str
    analyst_name: str
    note: str
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    is_private: bool = False


class Alert(BaseModel):
    id: Optional[str] = Field(default=None, alias="_id")
    alert_id: str = Field(default="")
    title: str
    description: str
    alert_type: AlertType
    severity: AlertSeverity
    status: AlertStatus = AlertStatus.OPEN
    timestamp: datetime = Field(default_factory=datetime.utcnow)

    # Network Info
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: Optional[str] = None

    # Identity Info
    hostname: Optional[str] = None
    username: Optional[str] = None
    domain: Optional[str] = None

    # Geo Info
    source_country: Optional[str] = None
    source_city: Optional[str] = None

    # MITRE ATT&CK
    mitre: Optional[MitreAttack] = None

    # Related Data
    related_log_ids: List[str] = []
    related_alert_ids: List[str] = []
    incident_id: Optional[str] = None

    # Analyst Assignment
    assigned_analyst_id: Optional[str] = None
    assigned_analyst_name: Optional[str] = None
    assigned_at: Optional[datetime] = None

    # Investigation
    notes: List[AlertNote] = []
    tags: List[str] = []
    false_positive_reason: Optional[str] = None
    resolution_summary: Optional[str] = None

    # ML Analysis
    confidence_score: float = 0.0
    anomaly_score: Optional[float] = None
    risk_score: float = 0.0

    # Metadata
    rule_name: Optional[str] = None
    rule_id: Optional[str] = None
    raw_evidence: Optional[Dict[str, Any]] = {}

    # Timestamps
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow)
    resolved_at: Optional[datetime] = None
    closed_at: Optional[datetime] = None

    class Config:
        populate_by_name = True
        arbitrary_types_allowed = True
        use_enum_values = True


class IncidentStatus(str, Enum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    CONTAINED = "contained"
    ERADICATED = "eradicated"
    RECOVERED = "recovered"
    CLOSED = "closed"
    POST_INCIDENT = "post_incident"


class IncidentSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class TimelineEvent(BaseModel):
    timestamp: datetime
    event_type: str
    description: str
    actor: Optional[str] = None
    source_ip: Optional[str] = None
    evidence: Optional[Dict[str, Any]] = {}


class Incident(BaseModel):
    id: Optional[str] = Field(default=None, alias="_id")
    incident_id: str = Field(default="")
    title: str
    description: str
    severity: IncidentSeverity
    status: IncidentStatus = IncidentStatus.OPEN

    # Classification
    incident_type: str
    attack_vector: Optional[str] = None
    affected_systems: List[str] = []
    affected_users: List[str] = []

    # MITRE ATT&CK
    mitre_techniques: List[MitreAttack] = []

    # Related data
    alert_ids: List[str] = []
    log_ids: List[str] = []

    # Assignment
    lead_analyst_id: Optional[str] = None
    lead_analyst_name: Optional[str] = None
    team_members: List[str] = []

    # Investigation
    timeline: List[TimelineEvent] = []
    notes: str = ""
    investigation_notes: List[AlertNote] = []
    evidence: List[Dict[str, Any]] = []

    # Response
    playbook_used: Optional[str] = None
    remediation_steps: List[str] = []
    containment_actions: List[str] = []
    recommendations: List[str] = []

    # Impact
    impact_assessment: Optional[str] = None
    business_impact: Optional[str] = None
    data_compromised: bool = False
    estimated_loss: Optional[float] = None

    # Timestamps
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow)
    detected_at: Optional[datetime] = None
    contained_at: Optional[datetime] = None
    resolved_at: Optional[datetime] = None
    closed_at: Optional[datetime] = None

    class Config:
        populate_by_name = True
        arbitrary_types_allowed = True
        use_enum_values = True
