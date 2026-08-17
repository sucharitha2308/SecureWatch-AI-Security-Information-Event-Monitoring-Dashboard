# SecureWatch AI — Enterprise SIEM Dashboard

<div align="center">

```
███████╗███████╗ ██████╗██╗   ██╗██████╗ ███████╗██╗    ██╗ █████╗ ████████╗ ██████╗██╗  ██╗     █████╗ ██╗
██╔════╝██╔════╝██╔════╝██║   ██║██╔══██╗██╔════╝██║    ██║██╔══██╗╚══██╔══╝██╔════╝██║  ██║    ██╔══██╗██║
███████╗█████╗  ██║     ██║   ██║██████╔╝█████╗  ██║ █╗ ██║███████║   ██║   ██║     ███████║    ███████║██║
╚════██║██╔══╝  ██║     ██║   ██║██╔══██╗██╔══╝  ██║███╗██║██╔══██║   ██║   ██║     ██╔══██║    ██╔══██║██║
███████║███████╗╚██████╗╚██████╔╝██║  ██║███████╗╚███╔███╔╝██║  ██║   ██║   ╚██████╗██║  ██║    ██║  ██║██║
╚══════╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚══════╝ ╚══╝╚══╝ ╚═╝  ╚═╝  ╚═╝    ╚═════╝╚═╝  ╚═╝    ╚═╝  ╚═╝╚═╝
```

**Production-ready Security Information & Event Management Platform**

[![FastAPI](https://img.shields.io/badge/FastAPI-0.111-009688?style=flat-square&logo=fastapi)](https://fastapi.tiangolo.com)
[![React](https://img.shields.io/badge/React-18.3-61DAFB?style=flat-square&logo=react)](https://reactjs.org)
[![MongoDB](https://img.shields.io/badge/MongoDB-7.0-47A248?style=flat-square&logo=mongodb)](https://mongodb.com)
[![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=flat-square&logo=python)](https://python.org)
[![TailwindCSS](https://img.shields.io/badge/Tailwind-3.4-38B2AC?style=flat-square&logo=tailwind-css)](https://tailwindcss.com)
[![License](https://img.shields.io/badge/License-MIT-blue?style=flat-square)](LICENSE)

</div>

---

## Overview

**SecureWatch AI** is an enterprise-grade Security Information & Event Management (SIEM) platform built for Security Operations Centers (SOC). It provides real-time threat detection, ML-powered anomaly detection, incident response workflows, MITRE ATT&CK mapping, and comprehensive security analytics — comparable to Splunk, Microsoft Sentinel, and IBM QRadar.

### Key Capabilities

| Module | Description |
|--------|-------------|
| 🔍 **Log Collection** | Ingest Windows, Linux, Firewall, Apache, Nginx, CSV, JSON logs |
| 🧠 **Analysis Engine** | 9 SIEM correlation rules detecting brute force, malware, exfiltration, etc. |
| 🚨 **Alert Management** | Auto-generated alerts with MITRE ATT&CK mapping and analyst workflow |
| 🛡️ **Threat Intelligence** | IP reputation scoring, TOR exit node detection, malicious domain tracking |
| 🤖 **ML Engine** | Isolation Forest anomaly detection with 12-dimensional feature extraction |
| 📊 **Visualization** | Interactive charts, attack heatmaps, MITRE ATT&CK matrix |
| 🔥 **Incident Response** | Full IR workflow with timelines, playbooks, and runbooks |
| 🔎 **Search Engine** | Universal search across logs, alerts, and incidents |
| 📄 **Reports** | PDF + CSV report generation (daily/weekly/monthly) |
| 🔐 **Security** | JWT auth, RBAC, bcrypt hashing, rate limiting, CSRF protection |

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        SecureWatch AI                           │
├──────────────────────────┬──────────────────────────────────────┤
│   Frontend (React)       │   Backend (FastAPI)                  │
│   ├── Dashboard          │   ├── /api/v1/auth                   │
│   ├── Log Collection     │   ├── /api/v1/dashboard              │
│   ├── Alert Management   │   ├── /api/v1/logs                   │
│   ├── Incident Response  │   ├── /api/v1/alerts                 │
│   ├── Threat Intel       │   ├── /api/v1/incidents              │
│   ├── Visualization      │   ├── /api/v1/threats                │
│   ├── Search             │   ├── /api/v1/ml                     │
│   ├── ML / AI            │   ├── /api/v1/reports                │
│   ├── Reports            │   └── /api/v1/search                 │
│   └── Settings           │                                      │
├──────────────────────────┴──────────────────────────────────────┤
│                     MongoDB Database                            │
│   Collections: users, logs, alerts, incidents, threat_intel,   │
│                audit_logs                                       │
└─────────────────────────────────────────────────────────────────┘
```

---

## Tech Stack

### Backend
- **Python 3.11+** — Core language
- **FastAPI** — High-performance async REST API framework
- **Motor** — Async MongoDB driver
- **MongoDB** — Document database for security events
- **python-jose** — JWT token management
- **passlib/bcrypt** — Password hashing
- **scikit-learn** — Isolation Forest ML model
- **ReportLab** — PDF report generation
- **slowapi** — Rate limiting
- **loguru** — Structured logging

### Frontend
- **React 18** — Component-based UI
- **Tailwind CSS 3** — Utility-first dark theme styling
- **Recharts** — Interactive security charts
- **React Router 6** — Client-side routing
- **Axios** — HTTP client with JWT interceptors
- **Framer Motion** — Smooth animations
- **React Hot Toast** — Notification system
- **date-fns** — Date formatting

### Infrastructure
- **Docker + Docker Compose** — Containerization
- **Nginx** — Reverse proxy
- **MongoDB Atlas** — Cloud database (production)
- **Render** — Backend deployment
- **Vercel** — Frontend deployment

---

## Project Structure

```
SecureWatch AI/
├── backend/
│   ├── app/
│   │   ├── api/routes/          # REST API endpoints
│   │   │   ├── auth.py          # Authentication & user management
│   │   │   ├── dashboard.py     # Dashboard statistics
│   │   │   ├── logs.py          # Log collection & analysis
│   │   │   ├── alerts.py        # Alert management
│   │   │   ├── incidents.py     # Incident response
│   │   │   ├── threats.py       # Threat intelligence
│   │   │   ├── ml.py            # ML anomaly detection
│   │   │   ├── reports.py       # Report generation
│   │   │   └── search.py        # Universal search
│   │   ├── core/
│   │   │   ├── config.py        # App configuration (Pydantic Settings)
│   │   │   ├── database.py      # MongoDB connection & indexes
│   │   │   └── logging.py       # Loguru configuration
│   │   ├── models/
│   │   │   ├── user.py          # User model & roles
│   │   │   ├── log.py           # Log entry model
│   │   │   ├── alert.py         # Alert & incident models
│   │   │   └── threat_intel.py  # Threat intelligence model
│   │   ├── schemas/
│   │   │   ├── auth.py          # Request/response schemas
│   │   │   └── common.py        # Shared schemas
│   │   ├── security/
│   │   │   ├── auth.py          # JWT, RBAC, dependencies
│   │   │   └── validators.py    # Input validation & sanitization
│   │   ├── services/
│   │   │   ├── log_simulator.py     # Realistic log generation
│   │   │   ├── analysis_engine.py   # SIEM correlation rules
│   │   │   ├── alert_service.py     # Alert lifecycle management
│   │   │   ├── threat_intel_service.py # IP reputation & IOC
│   │   │   ├── dashboard_service.py # KPI aggregations
│   │   │   ├── report_service.py    # PDF/CSV generation
│   │   │   └── search_service.py    # Full-text search
│   │   ├── ml/
│   │   │   └── anomaly_detector.py  # Isolation Forest engine
│   │   └── main.py              # FastAPI app entry point
│   ├── requirements.txt
│   ├── .env.example
│   └── run.py
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   │   ├── layout/          # Sidebar, Topbar, Layout
│   │   │   └── common/          # StatCard, SeverityBadge, etc.
│   │   ├── context/
│   │   │   └── AuthContext.jsx  # Global auth state
│   │   ├── hooks/
│   │   │   └── usePolling.js    # Auto-refresh hook
│   │   ├── pages/
│   │   │   ├── auth/            # Login page
│   │   │   ├── dashboard/       # Main SOC dashboard
│   │   │   ├── logs/            # Log collection & viewer
│   │   │   ├── alerts/          # Alert management
│   │   │   ├── incidents/       # Incident response
│   │   │   ├── threats/         # Threat intelligence
│   │   │   ├── visualization/   # Charts & analytics
│   │   │   ├── search/          # Universal search
│   │   │   ├── ml/              # ML anomaly detection
│   │   │   ├── reports/         # Report generation
│   │   │   └── settings/        # User & system settings
│   │   ├── services/
│   │   │   └── api.js           # Axios API client
│   │   └── App.jsx
│   ├── tailwind.config.js
│   ├── vite.config.js
│   └── package.json
├── docs/
│   ├── API.md                   # API documentation
│   ├── ARCHITECTURE.md          # System architecture
│   └── DEPLOYMENT.md            # Deployment guide
├── docker-compose.yml
├── docker-compose.prod.yml
├── nginx/nginx.conf
└── .github/workflows/ci.yml
```

---

## Quick Start

### Prerequisites
- Python 3.11+
- Node.js 18+
- MongoDB 7.0 (local) or MongoDB Atlas account
- Git

### 1. Clone the Repository

```bash
git clone https://github.com/yourusername/securewatch-ai.git
cd securewatch-ai
```

### 2. Backend Setup

```bash
cd backend

# Create virtual environment
python -m venv venv
source venv/bin/activate       # Linux/Mac
# venv\Scripts\activate        # Windows

# Install dependencies
pip install -r requirements.txt

# Configure environment
cp .env.example .env
# Edit .env with your MongoDB URL and secret key

# Start MongoDB locally (or use Atlas)
# mongod --dbpath ./data/db

# Run the backend
python run.py
```

Backend runs at: `http://localhost:8000`
API Docs: `http://localhost:8000/api/v1/docs`

### 3. Frontend Setup

```bash
cd frontend

# Install dependencies
npm install

# Configure environment
cp .env.example .env
# Set VITE_API_URL=http://localhost:8000/api/v1

# Start development server
npm run dev
```

Frontend runs at: `http://localhost:3000`

### 4. Docker (Recommended)

```bash
# Development
docker compose up -d

# Production
docker compose -f docker-compose.prod.yml up -d
```

### 5. First Login

| Field    | Value                        |
|----------|------------------------------|
| Username | `admin`                      |
| Password | `Admin@SecureWatch2024!`     |

> **Change the default password immediately after first login.**

### 6. Generate Demo Data

After logging in, go to **Dashboard** and click **"Simulate Logs"** to generate realistic security events, alerts, and incidents.

---

## SIEM Correlation Rules

SecureWatch AI includes 9 built-in detection rules:

| Rule ID  | Rule Name                        | Severity | MITRE Technique |
|----------|----------------------------------|----------|-----------------|
| RULE-001 | Brute Force Attack               | HIGH     | T1110           |
| RULE-002 | Impossible Travel                | HIGH     | T1078           |
| RULE-003 | Known Malicious IP               | HIGH     | T1071           |
| RULE-004 | Data Exfiltration                | CRITICAL | T1048           |
| RULE-005 | Phishing URL Access              | HIGH     | T1566           |
| RULE-006 | Privilege Escalation             | CRITICAL | T1078           |
| RULE-007 | Malware Detected                 | CRITICAL | T1059           |
| RULE-008 | Suspicious PowerShell            | HIGH     | T1059.001       |
| RULE-009 | Port Scan / Reconnaissance       | MEDIUM   | T1046           |

---

## User Roles & Permissions

| Role                | Permissions |
|--------------------|-------------|
| **Admin**          | Full access — user management, all modules, delete |
| **SOC Analyst**    | View/write logs, alerts, incidents, reports, ML |
| **Incident Responder** | View logs, write/manage alerts and incidents |
| **Threat Hunter**  | View/write logs & threats, view ML and reports |
| **Viewer**         | Read-only access to all data |

---

## API Endpoints Summary

```
Authentication
  POST   /api/v1/auth/login              Login
  POST   /api/v1/auth/logout             Logout
  GET    /api/v1/auth/me                 Current user profile
  POST   /api/v1/auth/refresh            Refresh JWT token
  POST   /api/v1/auth/change-password    Change password

Dashboard
  GET    /api/v1/dashboard/stats         KPI statistics
  GET    /api/v1/dashboard/health        System health metrics
  GET    /api/v1/dashboard/timeline      Alert timeline
  GET    /api/v1/dashboard/top-attackers Top threat sources

Logs
  GET    /api/v1/logs                    List logs (paginated)
  POST   /api/v1/logs/simulate           Generate simulated logs
  POST   /api/v1/logs/upload             Upload log file

Alerts
  GET    /api/v1/alerts                  List alerts
  GET    /api/v1/alerts/{id}             Get alert detail
  PUT    /api/v1/alerts/{id}/status      Update status
  PUT    /api/v1/alerts/{id}/assign      Assign analyst
  POST   /api/v1/alerts/{id}/notes       Add investigation note

Incidents
  GET    /api/v1/incidents               List incidents
  POST   /api/v1/incidents               Create incident
  GET    /api/v1/incidents/{id}          Get incident detail
  POST   /api/v1/incidents/{id}/timeline Add timeline event
  GET    /api/v1/incidents/{id}/playbook Get IR playbook

Threat Intelligence
  GET    /api/v1/threats/ip/{ip}         IP reputation check
  GET    /api/v1/threats/stats           Threat statistics

Machine Learning
  GET    /api/v1/ml/anomaly/current      Current anomaly analysis
  POST   /api/v1/ml/anomaly/retrain      Retrain model

Reports
  POST   /api/v1/reports/generate/pdf    Generate PDF report
  POST   /api/v1/reports/generate/csv    Export CSV data

Search
  GET    /api/v1/search?q={query}        Universal search
```

---

## Resume Highlights

This project demonstrates proficiency in:

- **SIEM** — Log ingestion, correlation rules, alert lifecycle management
- **SOC Operations** — Incident response, playbooks, analyst workflows
- **Threat Intelligence** — IP reputation, IOC tracking, MITRE ATT&CK mapping
- **Machine Learning** — Isolation Forest anomaly detection, feature engineering
- **Backend** — FastAPI, async Python, REST API design, JWT auth, RBAC
- **Frontend** — React 18, Tailwind CSS, Recharts, real-time polling
- **Database** — MongoDB with Motor (async), indexes, aggregation pipelines
- **Security** — OWASP Top 10, input validation, bcrypt, rate limiting
- **DevOps** — Docker, Docker Compose, Nginx, CI/CD with GitHub Actions

---

## License

MIT License — see [LICENSE](LICENSE) for details.

---

<div align="center">
Built for enterprise security operations · SecureWatch AI v1.0.0
</div>
