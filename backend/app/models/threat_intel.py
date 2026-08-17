"""
SecureWatch AI - Threat Intelligence Model
"""
from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any
from datetime import datetime
from enum import Enum


class ThreatCategory(str, Enum):
    MALWARE = "malware"
    BOTNET = "botnet"
    PHISHING = "phishing"
    TOR_EXIT = "tor_exit"
    VPN = "vpn"
    SCANNER = "scanner"
    SPAM = "spam"
    RANSOMWARE = "ransomware"
    APT = "apt"
    PROXY = "proxy"
    UNKNOWN = "unknown"


class ThreatIntelEntry(BaseModel):
    id: Optional[str] = Field(default=None, alias="_id")
    ip_address: str
    domain: Optional[str] = None
    threat_score: float = 0.0          # 0-100
    confidence: float = 0.0            # 0-100
    is_malicious: bool = False
    is_tor_exit: bool = False
    is_vpn: bool = False
    is_proxy: bool = False

    # Categorization
    categories: List[ThreatCategory] = []
    tags: List[str] = []

    # Geo Info
    country: Optional[str] = None
    country_code: Optional[str] = None
    city: Optional[str] = None
    region: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    asn: Optional[str] = None
    isp: Optional[str] = None
    organization: Optional[str] = None

    # Reputation Sources
    abuseipdb_score: Optional[float] = None
    virustotal_score: Optional[float] = None
    shodan_data: Optional[Dict[str, Any]] = None

    # Reports
    total_reports: int = 0
    last_reported: Optional[datetime] = None
    report_sources: List[str] = []

    # Associated IOCs
    associated_domains: List[str] = []
    associated_malware: List[str] = []
    associated_campaigns: List[str] = []

    # MITRE ATT&CK
    mitre_techniques: List[str] = []

    # Metadata
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    cached_at: datetime = Field(default_factory=datetime.utcnow)
    cache_expires: Optional[datetime] = None

    class Config:
        populate_by_name = True
        arbitrary_types_allowed = True
        use_enum_values = True


class KnownMaliciousIP(BaseModel):
    """Pre-seeded list of known malicious IPs and ranges."""
    id: Optional[str] = Field(default=None, alias="_id")
    ip_address: str
    ip_range: Optional[str] = None
    category: ThreatCategory
    description: str
    source: str
    added_at: datetime = Field(default_factory=datetime.utcnow)
    is_active: bool = True

    class Config:
        populate_by_name = True
        use_enum_values = True
