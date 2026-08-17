"""
SecureWatch AI - Dashboard Aggregation Service
Real-time statistics, charts, and system health data
"""
import psutil
import time
from datetime import datetime, timedelta
from typing import Dict, Any, List
from motor.motor_asyncio import AsyncIOMotorDatabase

_start_time = time.time()


async def get_dashboard_stats(db: AsyncIOMotorDatabase) -> Dict[str, Any]:
    """Aggregate all dashboard KPI metrics."""
    now = datetime.utcnow()
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    yesterday = today - timedelta(days=1)
    week_ago = today - timedelta(days=7)

    # Current period counts
    total_logs    = await db.logs.count_documents({"timestamp": {"$gte": today}})
    critical_alerts = await db.alerts.count_documents({"severity": "critical", "created_at": {"$gte": today}})
    high_alerts     = await db.alerts.count_documents({"severity": "high",     "created_at": {"$gte": today}})
    medium_alerts   = await db.alerts.count_documents({"severity": "medium",   "created_at": {"$gte": today}})
    low_alerts      = await db.alerts.count_documents({"severity": "low",      "created_at": {"$gte": today}})

    malicious_ips   = await db.logs.count_documents({"is_malicious": True, "timestamp": {"$gte": today}})
    failed_logins   = await db.logs.count_documents({"event_id": "4625", "timestamp": {"$gte": today}})
    brute_force     = await db.alerts.count_documents({"alert_type": "brute_force", "created_at": {"$gte": today}})
    phishing        = await db.alerts.count_documents({"alert_type": "phishing", "created_at": {"$gte": today}})
    malware_alerts  = await db.alerts.count_documents({"alert_type": "malware", "created_at": {"$gte": today}})
    open_incidents  = await db.incidents.count_documents({"status": {"$nin": ["closed", "resolved"]}})
    resolved_incidents = await db.incidents.count_documents({"status": {"$in": ["resolved", "closed"]}})

    # Previous period for trend calculation
    prev_logs    = await db.logs.count_documents({"timestamp": {"$gte": yesterday, "$lt": today}})
    prev_alerts  = await db.alerts.count_documents({"created_at": {"$gte": yesterday, "$lt": today}})

    def trend(current, previous):
        if previous == 0:
            return 100.0 if current > 0 else 0.0
        return round(((current - previous) / previous) * 100, 1)

    # System health
    health = get_system_health()

    return {
        "total_logs": total_logs,
        "critical_alerts": critical_alerts,
        "high_alerts": high_alerts,
        "medium_alerts": medium_alerts,
        "low_alerts": low_alerts,
        "malicious_ips": malicious_ips,
        "failed_logins": failed_logins,
        "brute_force_attempts": brute_force,
        "phishing_attempts": phishing,
        "malware_alerts": malware_alerts,
        "open_incidents": open_incidents,
        "resolved_incidents": resolved_incidents,
        "logs_trend": trend(total_logs, prev_logs),
        "alerts_trend": trend(critical_alerts + high_alerts, prev_alerts),
        "cpu_usage": health["cpu_usage"],
        "memory_usage": health["memory_usage"],
        "disk_usage": health["disk_usage"],
        "timestamp": now.isoformat(),
    }


def get_system_health() -> Dict[str, Any]:
    """Real-time system resource metrics."""
    try:
        cpu = psutil.cpu_percent(interval=0.1)
        mem = psutil.virtual_memory()
        disk = psutil.disk_usage("/")
        net = psutil.net_io_counters()
        uptime = time.time() - _start_time

        return {
            "cpu_usage": round(cpu, 1),
            "memory_usage": round(mem.percent, 1),
            "memory_used_gb": round(mem.used / 1e9, 2),
            "memory_total_gb": round(mem.total / 1e9, 2),
            "disk_usage": round(disk.percent, 1),
            "disk_used_gb": round(disk.used / 1e9, 2),
            "disk_total_gb": round(disk.total / 1e9, 2),
            "network_bytes_sent": net.bytes_sent,
            "network_bytes_recv": net.bytes_recv,
            "uptime_seconds": round(uptime, 0),
            "timestamp": datetime.utcnow().isoformat(),
        }
    except Exception:
        return {
            "cpu_usage": 0.0, "memory_usage": 0.0, "disk_usage": 0.0,
            "uptime_seconds": 0.0, "timestamp": datetime.utcnow().isoformat(),
        }


async def get_alert_timeline(
    db: AsyncIOMotorDatabase, hours: int = 24
) -> List[Dict]:
    """Hourly alert counts for the timeline chart."""
    now = datetime.utcnow()
    start = now - timedelta(hours=hours)

    pipeline = [
        {"$match": {"created_at": {"$gte": start}}},
        {
            "$group": {
                "_id": {
                    "hour": {"$dateToString": {"format": "%Y-%m-%dT%H:00:00", "date": "$created_at"}},
                    "severity": "$severity",
                },
                "count": {"$sum": 1},
            }
        },
        {"$sort": {"_id.hour": 1}},
    ]
    results = await db.alerts.aggregate(pipeline).to_list(None)

    # Pivot to hour-keyed structure
    timeline: Dict[str, Dict] = {}
    for r in results:
        hour = r["_id"]["hour"]
        sev = r["_id"]["severity"]
        if hour not in timeline:
            timeline[hour] = {"time": hour, "critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0}
        timeline[hour][sev] = timeline[hour].get(sev, 0) + r["count"]
        timeline[hour]["total"] += r["count"]

    return sorted(timeline.values(), key=lambda x: x["time"])


async def get_top_attack_sources(
    db: AsyncIOMotorDatabase, limit: int = 10
) -> List[Dict]:
    """Top IPs by malicious event count."""
    pipeline = [
        {"$match": {"is_malicious": True, "source_ip": {"$ne": None}}},
        {"$group": {"_id": "$source_ip", "count": {"$sum": 1},
                    "country": {"$first": "$source_country"}}},
        {"$sort": {"count": -1}},
        {"$limit": limit},
    ]
    results = await db.logs.aggregate(pipeline).to_list(None)
    return [{"ip": r["_id"], "count": r["count"], "country": r.get("country", "Unknown")}
            for r in results]


async def get_attack_map_data(db: AsyncIOMotorDatabase) -> List[Dict]:
    """Geo-coded attack source data for world map."""
    pipeline = [
        {
            "$match": {
                "is_malicious": True,
                "source_latitude": {"$exists": True, "$ne": None},
            }
        },
        {
            "$group": {
                "_id": {
                    "ip": "$source_ip",
                    "country": "$source_country",
                    "lat": "$source_latitude",
                    "lon": "$source_longitude",
                },
                "count": {"$sum": 1},
                "last_seen": {"$max": "$timestamp"},
            }
        },
        {"$sort": {"count": -1}},
        {"$limit": 200},
    ]
    results = await db.logs.aggregate(pipeline).to_list(None)
    return [
        {
            "ip": r["_id"]["ip"],
            "country": r["_id"].get("country", "Unknown"),
            "lat": r["_id"].get("lat", 0),
            "lon": r["_id"].get("lon", 0),
            "count": r["count"],
            "last_seen": r["last_seen"].isoformat() if isinstance(r["last_seen"], datetime) else None,
        }
        for r in results
    ]


async def get_severity_distribution(db: AsyncIOMotorDatabase) -> Dict:
    """Pie chart data: alert distribution by severity."""
    pipeline = [
        {"$group": {"_id": "$severity", "count": {"$sum": 1}}},
    ]
    results = await db.alerts.aggregate(pipeline).to_list(None)
    return {r["_id"]: r["count"] for r in results}


async def get_mitre_heatmap(db: AsyncIOMotorDatabase) -> List[Dict]:
    """MITRE ATT&CK technique frequency data."""
    pipeline = [
        {"$match": {"mitre_technique": {"$ne": None}}},
        {"$group": {"_id": "$mitre_technique", "count": {"$sum": 1}}},
        {"$sort": {"count": -1}},
        {"$limit": 20},
    ]
    logs_res = await db.logs.aggregate(pipeline).to_list(None)
    return [{"technique": r["_id"], "count": r["count"]} for r in logs_res]


async def get_recent_incidents(db: AsyncIOMotorDatabase, limit: int = 5) -> List[Dict]:
    """Recent security incidents for dashboard widget."""
    cursor = db.incidents.find({}).sort("created_at", -1).limit(limit)
    incidents = await cursor.to_list(limit)
    for i in incidents:
        i["_id"] = str(i["_id"])
        if isinstance(i.get("created_at"), datetime):
            i["created_at"] = i["created_at"].isoformat()
    return incidents
