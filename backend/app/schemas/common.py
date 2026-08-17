"""
SecureWatch AI - Common Response Schemas
"""
from pydantic import BaseModel
from typing import Any, Optional, List, Generic, TypeVar
from datetime import datetime

T = TypeVar("T")


class APIResponse(BaseModel):
    success: bool = True
    message: str = "OK"
    data: Optional[Any] = None
    errors: Optional[List[str]] = None
    timestamp: datetime = datetime.utcnow()


class PaginatedResponse(BaseModel):
    items: List[Any] = []
    total: int = 0
    page: int = 1
    page_size: int = 20
    total_pages: int = 0
    has_next: bool = False
    has_prev: bool = False


class DashboardStats(BaseModel):
    total_logs: int = 0
    critical_alerts: int = 0
    high_alerts: int = 0
    medium_alerts: int = 0
    low_alerts: int = 0
    malicious_ips: int = 0
    failed_logins: int = 0
    brute_force_attempts: int = 0
    phishing_attempts: int = 0
    malware_alerts: int = 0
    open_incidents: int = 0
    resolved_incidents: int = 0
    # System Health
    cpu_usage: float = 0.0
    memory_usage: float = 0.0
    disk_usage: float = 0.0
    # Trends (percentage change vs previous period)
    logs_trend: float = 0.0
    alerts_trend: float = 0.0
    incidents_trend: float = 0.0
    timestamp: datetime = datetime.utcnow()


class SystemHealth(BaseModel):
    cpu_usage: float
    memory_usage: float
    disk_usage: float
    network_in_mbps: float = 0.0
    network_out_mbps: float = 0.0
    db_connections: int = 0
    uptime_seconds: float = 0.0
    timestamp: datetime = datetime.utcnow()
