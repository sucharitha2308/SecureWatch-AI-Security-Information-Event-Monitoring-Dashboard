# SecureWatch AI — System Architecture

## High-Level Architecture

```
                          ┌─────────────────────────────────┐
                          │         End Users               │
                          │  SOC Analysts · Admin · Viewer  │
                          └──────────────┬──────────────────┘
                                         │ HTTPS
                          ┌──────────────▼──────────────────┐
                          │         Nginx Reverse Proxy     │
                          │         (Port 80/443)           │
                          └──────┬───────────────┬──────────┘
                                 │               │
               ┌─────────────────▼──┐    ┌───────▼─────────────────┐
               │  React Frontend    │    │    FastAPI Backend       │
               │  Vite + Tailwind   │    │    Python 3.11+          │
               │  Port 3000         │    │    Port 8000             │
               │                   │    │                          │
               │  • Dashboard       │◄──►│  • Auth & JWT            │
               │  • Alerts          │    │  • Log Ingestion         │
               │  • Incidents       │    │  • Analysis Engine       │
               │  • Threat Intel    │    │  • Alert Engine          │
               │  • Visualization   │    │  • Threat Intel          │
               │  • ML Analytics    │    │  • ML Anomaly Det.       │
               │  • Reports         │    │  • Report Generator      │
               │  • Search          │    │  • Search Engine         │
               └────────────────────┘    └──────────┬──────────────┘
                                                    │ Motor (async)
                                         ┌──────────▼──────────────┐
                                         │      MongoDB            │
                                         │  Port 27017             │
                                         │                         │
                                         │  Collections:           │
                                         │  • users                │
                                         │  • logs                 │
                                         │  • alerts               │
                                         │  • incidents            │
                                         │  • threat_intel         │
                                         │  • audit_logs           │
                                         └─────────────────────────┘
```

## Backend Layer Architecture

```
backend/app/
├── main.py                    ← FastAPI app, middleware, lifespan
│
├── core/                      ← Infrastructure
│   ├── config.py              ← Pydantic Settings (env-driven)
│   ├── database.py            ← Motor async MongoDB client
│   └── logging.py             ← Loguru configuration
│
├── security/                  ← Auth & access control
│   ├── auth.py                ← JWT creation/validation, RBAC deps
│   └── validators.py          ← OWASP input sanitization
│
├── models/                    ← Pydantic MongoDB document models
│   ├── user.py                ← UserInDB, UserRole, UserStatus
│   ├── log.py                 ← LogEntry, LogSeverity, LogSource
│   ├── alert.py               ← Alert, Incident, MITRE
│   └── threat_intel.py        ← ThreatIntelEntry, KnownMaliciousIP
│
├── schemas/                   ← Request/Response DTOs
│   ├── auth.py                ← LoginRequest, TokenResponse, etc.
│   └── common.py              ← PaginatedResponse, DashboardStats
│
├── services/                  ← Business logic layer
│   ├── log_simulator.py       ← Realistic log generation (10 types)
│   ├── analysis_engine.py     ← 9 SIEM correlation rules
│   ├── alert_service.py       ← Alert CRUD & lifecycle
│   ├── threat_intel_service.py← IP reputation, IOC management
│   ├── dashboard_service.py   ← KPI aggregations, system health
│   ├── report_service.py      ← ReportLab PDF, CSV export
│   └── search_service.py      ← Full-text cross-collection search
│
├── ml/
│   └── anomaly_detector.py    ← Isolation Forest + heuristic fallback
│
└── api/routes/                ← HTTP layer (thin controllers)
    ├── auth.py
    ├── dashboard.py
    ├── logs.py
    ├── alerts.py
    ├── incidents.py
    ├── threats.py
    ├── ml.py
    ├── reports.py
    └── search.py
```

## Data Flow Diagrams

### Log Ingestion Flow

```
Log Source         Backend                    MongoDB
(upload/simulate)
     │                │                          │
     ├──POST /logs──► │                          │
     │                ├── Parse & validate       │
     │                ├── Enrich (geo, hash)     │
     │                ├── INSERT logs ──────────►│
     │                │                          │
     │                ├── Analysis Engine        │
     │                │   ├── BruteForce Rule    │
     │                │   ├── MaliciousIP Rule   │
     │                │   ├── Exfiltration Rule  │
     │                │   └── ... (9 rules)      │
     │                │                          │
     │                ├── [if triggered]         │
     │                ├── INSERT alerts ────────►│
     │◄── 200 OK ─────┤                          │
     │  {logs, alerts}│                          │
```

### Authentication Flow

```
Client             FastAPI              MongoDB
  │                   │                    │
  ├─ POST /auth/login─►                   │
  │  {username, pwd}  │                    │
  │                   ├── find user ──────►│
  │                   │◄── user doc ───────┤
  │                   ├── bcrypt.verify()  │
  │                   ├── create JWT       │
  │                   ├── update last_login►│
  │◄── 200 OK ────────┤                    │
  │  {access_token,   │                    │
  │   refresh_token,  │                    │
  │   user}           │                    │
  │                   │                    │
  ├─ GET /api/* ──────►                   │
  │  Authorization:   │                    │
  │  Bearer <token>   ├── decode_token()   │
  │                   ├── get_current_user►│
  │                   ├── check role/perm  │
  │◄── 200 OK ────────┤                    │
```

### ML Anomaly Detection Flow

```
Every 15 minutes:

MongoDB ──► _compute_window_stats() ──► Feature Vector (12 dims)
                                              │
                                        IsolationForest
                                        predict(features)
                                              │
                                    ┌────────┴────────┐
                                    │                 │
                              is_anomaly=True    is_anomaly=False
                                    │                 │
                               Create Alert      Log to metrics
                               (HIGH/CRITICAL)
```

## Database Schema

### Users Collection
```json
{
  "_id": "ObjectId",
  "username": "string (unique)",
  "email": "string (unique)",
  "full_name": "string",
  "hashed_password": "bcrypt hash",
  "role": "admin|soc_analyst|incident_responder|threat_hunter|viewer",
  "status": "active|inactive|locked|pending",
  "is_active": "boolean",
  "failed_login_attempts": "number",
  "locked_until": "datetime|null",
  "last_login": "datetime",
  "last_login_ip": "string",
  "refresh_token": "string|null",
  "permissions": ["string"],
  "preferences": { "theme": "dark", "notifications_enabled": true },
  "created_at": "datetime",
  "updated_at": "datetime"
}
```

### Logs Collection
```json
{
  "_id": "ObjectId",
  "timestamp": "datetime",
  "source": "windows_event|linux_syslog|firewall|apache|nginx|simulated",
  "event_type": "authentication|brute_force|malware|port_scan|...",
  "severity": "critical|high|medium|low|info",
  "source_ip": "string",
  "destination_ip": "string",
  "source_port": "number",
  "destination_port": "number",
  "hostname": "string",
  "username": "string",
  "event_id": "string",
  "message": "string",
  "is_malicious": "boolean",
  "threat_indicators": ["string"],
  "mitre_technique": "string",
  "mitre_tactic": "string",
  "confidence_score": "float",
  "source_country": "string",
  "tags": ["string"],
  "batch_id": "string",
  "created_at": "datetime"
}
```

### Alerts Collection
```json
{
  "_id": "ObjectId",
  "alert_id": "ALT-20240101-ABCD1234",
  "title": "string",
  "description": "string",
  "alert_type": "brute_force|malware|phishing|...",
  "severity": "critical|high|medium|low",
  "status": "open|investigating|resolved|closed|false_positive|escalated",
  "timestamp": "datetime",
  "source_ip": "string",
  "destination_ip": "string",
  "hostname": "string",
  "username": "string",
  "source_country": "string",
  "mitre": {
    "technique_id": "T1110",
    "technique_name": "Brute Force",
    "tactic": "Credential Access",
    "tactic_id": "TA0006",
    "url": "https://attack.mitre.org/techniques/T1110"
  },
  "assigned_analyst_id": "string|null",
  "assigned_analyst_name": "string|null",
  "notes": [{ "analyst_id": "string", "note": "string", "timestamp": "datetime" }],
  "confidence_score": "float",
  "risk_score": "float",
  "rule_name": "string",
  "rule_id": "string",
  "incident_id": "string|null",
  "created_at": "datetime",
  "updated_at": "datetime"
}
```

### Incidents Collection
```json
{
  "_id": "ObjectId",
  "incident_id": "INC-20240101-ABCDEF",
  "title": "string",
  "description": "string",
  "severity": "critical|high|medium|low",
  "status": "open|in_progress|contained|eradicated|recovered|closed",
  "incident_type": "malware|brute_force|phishing|ransomware|...",
  "affected_systems": ["string"],
  "affected_users": ["string"],
  "alert_ids": ["string"],
  "mitre_techniques": [{ "technique_id": "string", "technique_name": "string" }],
  "lead_analyst_id": "string",
  "lead_analyst_name": "string",
  "timeline": [{ "timestamp": "datetime", "event_type": "string", "description": "string" }],
  "playbook_used": "string",
  "remediation_steps": ["string"],
  "data_compromised": "boolean",
  "created_at": "datetime",
  "detected_at": "datetime",
  "contained_at": "datetime|null",
  "resolved_at": "datetime|null"
}
```

### Threat Intel Collection
```json
{
  "_id": "ObjectId",
  "ip_address": "string (unique)",
  "threat_score": "float (0-100)",
  "confidence": "float (0-100)",
  "is_malicious": "boolean",
  "is_tor_exit": "boolean",
  "is_vpn": "boolean",
  "categories": ["malware|botnet|phishing|tor_exit|scanner|..."],
  "country": "string",
  "asn": "string",
  "isp": "string",
  "abuseipdb_score": "float|null",
  "virustotal_score": "float|null",
  "total_reports": "number",
  "last_reported": "datetime",
  "cached_at": "datetime",
  "cache_expires": "datetime"
}
```

## Security Architecture

```
Request ──► Nginx (TLS termination)
              │
              ▼
           FastAPI
              │
              ├── Rate Limiter (slowapi) ── 60 req/min
              ├── CORS Middleware ── allowlist origins
              ├── Security Headers ── X-Frame-Options, CSP, etc.
              ├── Request Logger
              │
              ▼
           Route Handler
              │
              ├── JWT Validation (python-jose)
              │   └── decode_token() ── verify signature & expiry
              │
              ├── get_current_user()
              │   └── fetch user from MongoDB ── check active/locked
              │
              ├── RBAC Check (require_role / require_permission)
              │   └── ROLE_PERMISSIONS map
              │
              ├── Input Validation (Pydantic)
              │   └── sanitize_string(), validate_ip(), etc.
              │
              ▼
           Business Logic / Service Layer
              │
              ▼
           MongoDB (parameterized queries via Motor)
```

## MITRE ATT&CK Coverage

| Tactic              | Techniques Detected |
|---------------------|---------------------|
| Initial Access      | T1190, T1566 (Phishing) |
| Execution           | T1059, T1059.001 (PowerShell) |
| Persistence         | T1078, T1053 |
| Privilege Escalation | T1078 |
| Defense Evasion     | T1562 |
| Credential Access   | T1110 (Brute Force), T1003 |
| Discovery           | T1046 (Port Scan) |
| Lateral Movement    | T1021 |
| Command & Control   | T1071 |
| Exfiltration        | T1048 |
| Impact              | T1486 (Ransomware) |
