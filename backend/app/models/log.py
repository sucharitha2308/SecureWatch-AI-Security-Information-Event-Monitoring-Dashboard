"""
SecureWatch AI - Log Entry Model
"""
from pydantic import BaseModel, Field
from typing import Optional, Dict, Any, List
from datetime import datetime
from enum import Enum


class LogSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class LogSource(str, Enum):
    WINDOWS_EVENT = "windows_event"
    LINUX_SYSLOG = "linux_syslog"
    FIREWALL = "firewall"
    APACHE = "apache"
    NGINX = "nginx"
    CSV = "csv"
    JSON = "json"
    SIMULATED = "simulated"
    API = "api"
    NETWORK = "network"
    ENDPOINT = "endpoint"


class LogEventType(str, Enum):
    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    NETWORK_TRAFFIC = "network_traffic"
    FILE_ACCESS = "file_access"
    PROCESS_EXECUTION = "process_execution"
    REGISTRY_CHANGE = "registry_change"
    USER_MANAGEMENT = "user_management"
    SYSTEM_EVENT = "system_event"
    MALWARE = "malware"
    INTRUSION = "intrusion"
    DATA_EXFILTRATION = "data_exfiltration"
    PHISHING = "phishing"
    BRUTE_FORCE = "brute_force"
    PORT_SCAN = "port_scan"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    LATERAL_MOVEMENT = "lateral_movement"
    PERSISTENCE = "persistence"
    COMMAND_CONTROL = "command_control"


class LogEntry(BaseModel):
    id: Optional[str] = Field(default=None, alias="_id")
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    source: LogSource = LogSource.SIMULATED
    event_type: LogEventType = LogEventType.SYSTEM_EVENT
    severity: LogSeverity = LogSeverity.INFO
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    hostname: Optional[str] = None
    username: Optional[str] = None
    event_id: Optional[str] = None
    message: str = ""
    raw_log: Optional[str] = None
    parsed_data: Optional[Dict[str, Any]] = {}
    # Geo data
    source_country: Optional[str] = None
    source_city: Optional[str] = None
    source_latitude: Optional[float] = None
    source_longitude: Optional[float] = None
    # Analysis results
    is_malicious: bool = False
    threat_indicators: List[str] = []
    mitre_technique: Optional[str] = None
    mitre_tactic: Optional[str] = None
    confidence_score: Optional[float] = None
    anomaly_score: Optional[float] = None
    tags: List[str] = []
    # Metadata
    log_hash: Optional[str] = None
    batch_id: Optional[str] = None
    analyst_reviewed: bool = False
    reviewed_by: Optional[str] = None
    reviewed_at: Optional[datetime] = None
    created_at: datetime = Field(default_factory=datetime.utcnow)

    class Config:
        populate_by_name = True
        arbitrary_types_allowed = True
        use_enum_values = True
