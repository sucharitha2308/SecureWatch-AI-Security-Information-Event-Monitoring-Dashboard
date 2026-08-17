"""
SecureWatch AI - Log Simulator
Generates realistic security logs for demonstration and testing
"""
import random
import uuid
import hashlib
from datetime import datetime, timedelta
from typing import List, Dict, Any
from faker import Faker
from app.models.log import LogEntry, LogSeverity, LogSource, LogEventType

fake = Faker()
Faker.seed(42)

# ── Realistic Data Sets ───────────────────────────────────────────────────────
KNOWN_MALICIOUS_IPS = [
    "185.220.101.45", "194.165.16.11", "45.142.212.100", "89.248.167.131",
    "80.82.77.139", "193.56.255.179", "5.188.86.172", "146.190.62.39",
    "185.156.73.134", "192.241.234.187", "62.233.50.11", "91.92.109.210",
    "45.33.32.156", "142.93.204.250", "198.199.119.0", "159.89.119.14",
]

INTERNAL_IPS = [
    f"192.168.1.{i}" for i in range(1, 50)
] + [
    f"10.0.0.{i}" for i in range(1, 30)
] + [
    f"172.16.0.{i}" for i in range(1, 20)
]

HOSTNAMES = [
    "DC01", "WEB-SRV01", "WEB-SRV02", "DB-SRV01", "DB-SRV02",
    "WORKSTATION-001", "WORKSTATION-002", "WORKSTATION-003",
    "MAIL-SRV01", "FILE-SRV01", "PROXY-SRV01", "BACKUP-SRV01",
    "DEV-SRV01", "TEST-SRV01", "INFRA-SRV01",
]

USERNAMES = [
    "john.doe", "jane.smith", "admin", "administrator", "root",
    "svc_backup", "svc_monitor", "david.wilson", "sarah.johnson",
    "mike.chen", "emily.davis", "robert.brown", "lisa.anderson",
    "james.taylor", "guest", "testuser", "operator",
]

MITRE_TECHNIQUES = [
    {"id": "T1110", "name": "Brute Force", "tactic": "Credential Access", "tactic_id": "TA0006"},
    {"id": "T1078", "name": "Valid Accounts", "tactic": "Persistence", "tactic_id": "TA0003"},
    {"id": "T1059", "name": "Command and Scripting Interpreter", "tactic": "Execution", "tactic_id": "TA0002"},
    {"id": "T1046", "name": "Network Service Scanning", "tactic": "Discovery", "tactic_id": "TA0007"},
    {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access", "tactic_id": "TA0001"},
    {"id": "T1566", "name": "Phishing", "tactic": "Initial Access", "tactic_id": "TA0001"},
    {"id": "T1071", "name": "Application Layer Protocol", "tactic": "Command and Control", "tactic_id": "TA0011"},
    {"id": "T1048", "name": "Exfiltration Over Alternative Protocol", "tactic": "Exfiltration", "tactic_id": "TA0010"},
    {"id": "T1055", "name": "Process Injection", "tactic": "Defense Evasion", "tactic_id": "TA0005"},
    {"id": "T1053", "name": "Scheduled Task/Job", "tactic": "Persistence", "tactic_id": "TA0003"},
    {"id": "T1021", "name": "Remote Services", "tactic": "Lateral Movement", "tactic_id": "TA0008"},
    {"id": "T1003", "name": "OS Credential Dumping", "tactic": "Credential Access", "tactic_id": "TA0006"},
    {"id": "T1562", "name": "Impair Defenses", "tactic": "Defense Evasion", "tactic_id": "TA0005"},
    {"id": "T1486", "name": "Data Encrypted for Impact", "tactic": "Impact", "tactic_id": "TA0040"},
    {"id": "T1105", "name": "Ingress Tool Transfer", "tactic": "Command and Control", "tactic_id": "TA0011"},
]

COUNTRIES = [
    ("United States", "US"), ("China", "CN"), ("Russia", "RU"),
    ("North Korea", "KP"), ("Iran", "IR"), ("Brazil", "BR"),
    ("Germany", "DE"), ("France", "FR"), ("United Kingdom", "GB"),
    ("India", "IN"), ("Ukraine", "UA"), ("Netherlands", "NL"),
    ("Romania", "RO"), ("Vietnam", "VN"), ("Indonesia", "ID"),
]

SUSPICIOUS_USER_AGENTS = [
    "sqlmap/1.7.8#stable (https://sqlmap.org)",
    "Nikto/2.1.6",
    "Mozilla/5.0 (compatible; Masscan/1.3)",
    "python-requests/2.28.0",
    "curl/7.68.0",
    "Nmap Scripting Engine",
    "Go-http-client/1.1",
    "zgrab/0.x",
    "WhatWeb/0.5.5",
]

POWERSHELL_SUSPICIOUS = [
    "powershell.exe -exec bypass -enc JABjAG0AZAA9AE4AZQB3AC0ATwBiAGoA",
    "powershell -w hidden -nop -c IEX(New-Object Net.WebClient).DownloadString",
    "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand",
    "powershell Invoke-Mimikatz -Command '\"sekurlsa::logonpasswords\"'",
    "powershell.exe -c \"[System.Reflection.Assembly]::LoadWithPartialName('Microsoft.CSharp')\"",
]


def _make_log_hash(data: str) -> str:
    return hashlib.sha256(data.encode()).hexdigest()[:16]


def _random_mitre() -> Dict:
    return random.choice(MITRE_TECHNIQUES)


def _random_country():
    return random.choice(COUNTRIES)


def _gen_failed_login(timestamp: datetime) -> dict:
    src_ip = random.choice(KNOWN_MALICIOUS_IPS + INTERNAL_IPS[:10])
    username = random.choice(USERNAMES)
    hostname = random.choice(HOSTNAMES)
    country, code = _random_country()
    is_mal = src_ip in KNOWN_MALICIOUS_IPS
    return {
        "timestamp": timestamp,
        "source": LogSource.WINDOWS_EVENT.value,
        "event_type": LogEventType.AUTHENTICATION.value,
        "severity": LogSeverity.MEDIUM.value if not is_mal else LogSeverity.HIGH.value,
        "source_ip": src_ip,
        "destination_ip": random.choice(INTERNAL_IPS[-10:]),
        "source_port": random.randint(1024, 65535),
        "destination_port": random.choice([22, 3389, 445, 443]),
        "hostname": hostname,
        "username": username,
        "event_id": "4625",
        "message": f"An account failed to log on. Subject: {username} Source: {src_ip}",
        "source_country": country,
        "is_malicious": is_mal,
        "threat_indicators": ["failed_login"] + (["known_malicious_ip"] if is_mal else []),
        "mitre_technique": "T1110",
        "mitre_tactic": "Credential Access",
        "confidence_score": round(random.uniform(0.7, 0.99), 2),
        "tags": ["authentication", "failed_login"],
        "log_hash": _make_log_hash(f"{src_ip}{username}{timestamp}"),
    }


def _gen_brute_force(timestamp: datetime) -> dict:
    src_ip = random.choice(KNOWN_MALICIOUS_IPS)
    username = random.choice(USERNAMES)
    hostname = random.choice(HOSTNAMES)
    country, code = _random_country()
    return {
        "timestamp": timestamp,
        "source": LogSource.WINDOWS_EVENT.value,
        "event_type": LogEventType.BRUTE_FORCE.value,
        "severity": LogSeverity.HIGH.value,
        "source_ip": src_ip,
        "destination_ip": random.choice(INTERNAL_IPS[-10:]),
        "source_port": random.randint(1024, 65535),
        "destination_port": random.choice([22, 3389, 445]),
        "hostname": hostname,
        "username": username,
        "event_id": "4625",
        "message": f"Brute force attack detected: {src_ip} attempted {random.randint(50,200)} failed logins against {username}",
        "source_country": country,
        "is_malicious": True,
        "threat_indicators": ["brute_force", "known_malicious_ip", "high_frequency_auth"],
        "mitre_technique": "T1110",
        "mitre_tactic": "Credential Access",
        "confidence_score": round(random.uniform(0.85, 0.99), 2),
        "tags": ["brute_force", "credential_attack"],
        "log_hash": _make_log_hash(f"bf{src_ip}{username}{timestamp}"),
    }


def _gen_malware(timestamp: datetime) -> dict:
    hostname = random.choice(HOSTNAMES)
    username = random.choice(USERNAMES)
    malware_names = [
        "Emotet", "TrickBot", "Ryuk", "WannaCry", "NotPetya",
        "Cobalt Strike", "Mimikatz", "Metasploit", "BlackCat",
    ]
    malware = random.choice(malware_names)
    return {
        "timestamp": timestamp,
        "source": LogSource.ENDPOINT.value,
        "event_type": LogEventType.MALWARE.value,
        "severity": LogSeverity.CRITICAL.value,
        "source_ip": random.choice(INTERNAL_IPS),
        "destination_ip": random.choice(KNOWN_MALICIOUS_IPS),
        "hostname": hostname,
        "username": username,
        "event_id": "1116",
        "message": f"Malware detected: {malware} on {hostname} by user {username}",
        "is_malicious": True,
        "threat_indicators": ["malware_detected", "malicious_process", "c2_communication"],
        "mitre_technique": "T1059",
        "mitre_tactic": "Execution",
        "confidence_score": round(random.uniform(0.9, 1.0), 2),
        "tags": ["malware", malware.lower().replace(" ", "_"), "endpoint"],
        "log_hash": _make_log_hash(f"mal{hostname}{malware}{timestamp}"),
    }


def _gen_port_scan(timestamp: datetime) -> dict:
    src_ip = random.choice(KNOWN_MALICIOUS_IPS + INTERNAL_IPS[:5])
    country, code = _random_country()
    is_mal = src_ip in KNOWN_MALICIOUS_IPS
    return {
        "timestamp": timestamp,
        "source": LogSource.FIREWALL.value,
        "event_type": LogEventType.PORT_SCAN.value,
        "severity": LogSeverity.HIGH.value if is_mal else LogSeverity.MEDIUM.value,
        "source_ip": src_ip,
        "destination_ip": random.choice(INTERNAL_IPS[-15:]),
        "source_port": random.randint(1024, 65535),
        "destination_port": random.choice([22, 80, 443, 3389, 445, 8080, 8443, 3306]),
        "hostname": random.choice(HOSTNAMES),
        "event_id": "FW-DROP",
        "message": f"Port scan detected from {src_ip}, scanned {random.randint(100, 1000)} ports",
        "source_country": country,
        "is_malicious": is_mal,
        "threat_indicators": ["port_scan", "reconnaissance"],
        "mitre_technique": "T1046",
        "mitre_tactic": "Discovery",
        "confidence_score": round(random.uniform(0.75, 0.95), 2),
        "tags": ["port_scan", "reconnaissance"],
        "log_hash": _make_log_hash(f"ps{src_ip}{timestamp}"),
    }


def _gen_data_exfil(timestamp: datetime) -> dict:
    src_ip = random.choice(INTERNAL_IPS)
    dst_ip = random.choice(KNOWN_MALICIOUS_IPS)
    hostname = random.choice(HOSTNAMES)
    username = random.choice(USERNAMES)
    bytes_out = random.randint(500_000, 50_000_000)
    return {
        "timestamp": timestamp,
        "source": LogSource.FIREWALL.value,
        "event_type": LogEventType.DATA_EXFILTRATION.value,
        "severity": LogSeverity.CRITICAL.value,
        "source_ip": src_ip,
        "destination_ip": dst_ip,
        "destination_port": random.choice([443, 80, 21, 22, 53]),
        "hostname": hostname,
        "username": username,
        "event_id": "FW-EXFIL",
        "message": f"Large outbound transfer: {bytes_out:,} bytes from {src_ip} to {dst_ip} (known malicious)",
        "is_malicious": True,
        "threat_indicators": ["data_exfiltration", "large_outbound_transfer", "known_malicious_dst"],
        "mitre_technique": "T1048",
        "mitre_tactic": "Exfiltration",
        "confidence_score": round(random.uniform(0.8, 0.99), 2),
        "tags": ["exfiltration", "data_loss"],
        "log_hash": _make_log_hash(f"exf{src_ip}{dst_ip}{timestamp}"),
    }


def _gen_phishing(timestamp: datetime) -> dict:
    src_ip = random.choice(KNOWN_MALICIOUS_IPS)
    username = random.choice(USERNAMES)
    phish_domains = [
        "secure-login-microsoft.phish.tk", "paypal-verify.evil.ru",
        "bank-confirm.suspicious.cn", "update-account.fake.io",
    ]
    return {
        "timestamp": timestamp,
        "source": LogSource.APACHE.value,
        "event_type": LogEventType.PHISHING.value,
        "severity": LogSeverity.HIGH.value,
        "source_ip": src_ip,
        "destination_ip": random.choice(INTERNAL_IPS[-5:]),
        "destination_port": 443,
        "username": username,
        "event_id": "PHI-001",
        "message": f"Phishing URL accessed by {username}: {random.choice(phish_domains)}",
        "is_malicious": True,
        "threat_indicators": ["phishing_url", "known_malicious_ip"],
        "mitre_technique": "T1566",
        "mitre_tactic": "Initial Access",
        "confidence_score": round(random.uniform(0.8, 0.98), 2),
        "tags": ["phishing", "social_engineering"],
        "log_hash": _make_log_hash(f"phi{src_ip}{username}{timestamp}"),
    }


def _gen_privilege_escalation(timestamp: datetime) -> dict:
    hostname = random.choice(HOSTNAMES)
    username = random.choice(USERNAMES[2:])  # Not admin
    return {
        "timestamp": timestamp,
        "source": LogSource.WINDOWS_EVENT.value,
        "event_type": LogEventType.PRIVILEGE_ESCALATION.value,
        "severity": LogSeverity.CRITICAL.value,
        "source_ip": random.choice(INTERNAL_IPS),
        "hostname": hostname,
        "username": username,
        "event_id": "4672",
        "message": f"Privilege escalation: User {username} assigned administrator privileges on {hostname}",
        "is_malicious": True,
        "threat_indicators": ["privilege_escalation", "admin_rights_granted"],
        "mitre_technique": "T1078",
        "mitre_tactic": "Privilege Escalation",
        "confidence_score": round(random.uniform(0.85, 0.99), 2),
        "tags": ["privilege_escalation", "identity"],
        "log_hash": _make_log_hash(f"pe{hostname}{username}{timestamp}"),
    }


def _gen_normal_auth(timestamp: datetime) -> dict:
    src_ip = random.choice(INTERNAL_IPS)
    username = random.choice(USERNAMES[3:])
    hostname = random.choice(HOSTNAMES)
    return {
        "timestamp": timestamp,
        "source": LogSource.WINDOWS_EVENT.value,
        "event_type": LogEventType.AUTHENTICATION.value,
        "severity": LogSeverity.INFO.value,
        "source_ip": src_ip,
        "hostname": hostname,
        "username": username,
        "event_id": "4624",
        "message": f"Successful logon: {username} from {src_ip}",
        "is_malicious": False,
        "threat_indicators": [],
        "tags": ["authentication", "successful_login"],
        "log_hash": _make_log_hash(f"auth{src_ip}{username}{timestamp}"),
    }


def _gen_network_traffic(timestamp: datetime) -> dict:
    src_ip = random.choice(INTERNAL_IPS)
    dst_ip = random.choice(INTERNAL_IPS + KNOWN_MALICIOUS_IPS[:3])
    is_mal = dst_ip in KNOWN_MALICIOUS_IPS
    return {
        "timestamp": timestamp,
        "source": LogSource.FIREWALL.value,
        "event_type": LogEventType.NETWORK_TRAFFIC.value,
        "severity": LogSeverity.LOW.value if not is_mal else LogSeverity.HIGH.value,
        "source_ip": src_ip,
        "destination_ip": dst_ip,
        "source_port": random.randint(1024, 65535),
        "destination_port": random.choice([80, 443, 8080, 22, 3306, 5432]),
        "hostname": random.choice(HOSTNAMES),
        "event_id": "FW-ALLOW",
        "message": f"Network traffic: {src_ip} -> {dst_ip}:{random.choice([80,443,22])}",
        "is_malicious": is_mal,
        "threat_indicators": (["known_malicious_destination"] if is_mal else []),
        "tags": ["network", "firewall"],
        "log_hash": _make_log_hash(f"net{src_ip}{dst_ip}{timestamp}"),
    }


def _gen_suspicious_powershell(timestamp: datetime) -> dict:
    hostname = random.choice(HOSTNAMES)
    username = random.choice(USERNAMES)
    cmd = random.choice(POWERSHELL_SUSPICIOUS)
    return {
        "timestamp": timestamp,
        "source": LogSource.WINDOWS_EVENT.value,
        "event_type": LogEventType.PROCESS_EXECUTION.value,
        "severity": LogSeverity.HIGH.value,
        "source_ip": random.choice(INTERNAL_IPS),
        "hostname": hostname,
        "username": username,
        "event_id": "4104",
        "message": f"Suspicious PowerShell execution on {hostname}: {cmd[:80]}...",
        "is_malicious": True,
        "threat_indicators": ["suspicious_powershell", "obfuscated_command"],
        "mitre_technique": "T1059",
        "mitre_tactic": "Execution",
        "confidence_score": round(random.uniform(0.8, 0.97), 2),
        "tags": ["powershell", "execution", "suspicious"],
        "log_hash": _make_log_hash(f"ps{hostname}{username}{timestamp}"),
    }


# ── Generator Map ─────────────────────────────────────────────────────────────
_GENERATORS = [
    (_gen_failed_login, 25),
    (_gen_brute_force, 10),
    (_gen_malware, 5),
    (_gen_port_scan, 10),
    (_gen_data_exfil, 3),
    (_gen_phishing, 5),
    (_gen_privilege_escalation, 3),
    (_gen_normal_auth, 30),
    (_gen_network_traffic, 20),
    (_gen_suspicious_powershell, 4),
]

_GEN_POOL = []
for gen_fn, weight in _GENERATORS:
    _GEN_POOL.extend([gen_fn] * weight)


def generate_log_batch(count: int = 50, hours_back: int = 24) -> List[dict]:
    """Generate a batch of realistic simulated log entries."""
    logs = []
    now = datetime.utcnow()
    for _ in range(count):
        gen_fn = random.choice(_GEN_POOL)
        # Spread timestamps across the time range
        minutes_back = random.randint(0, hours_back * 60)
        ts = now - timedelta(minutes=minutes_back)
        log = gen_fn(ts)
        logs.append(log)
    # Sort by timestamp descending
    logs.sort(key=lambda x: x["timestamp"], reverse=True)
    return logs


def generate_realtime_log() -> dict:
    """Generate a single real-time log entry (for WebSocket streaming)."""
    gen_fn = random.choice(_GEN_POOL)
    return gen_fn(datetime.utcnow())
