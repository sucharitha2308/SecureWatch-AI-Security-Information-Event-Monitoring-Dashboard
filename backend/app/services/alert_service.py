"""
SecureWatch AI - Alert Service
Alert creation, management, and lifecycle
"""
import uuid
from datetime import datetime
from typing import Optional, List, Dict, Any
from motor.motor_asyncio import AsyncIOMotorDatabase
from loguru import logger

from app.models.alert import AlertStatus, AlertSeverity, MitreAttack


def _generate_alert_id() -> str:
    """Generate a unique, human-readable alert ID."""
    ts = datetime.utcnow().strftime("%Y%m%d")
    uid = str(uuid.uuid4())[:8].upper()
    return f"ALT-{ts}-{uid}"


async def create_alert_from_detection(db: AsyncIOMotorDatabase, alert_data: dict) -> str:
    """Persist an auto-generated alert from the analysis engine."""
    mitre_raw = alert_data.pop("mitre", None)
    mitre_obj = None
    if mitre_raw:
        mitre_obj = {
            "technique_id": mitre_raw.get("technique_id", ""),
            "technique_name": mitre_raw.get("technique_name", ""),
            "tactic": mitre_raw.get("tactic", ""),
            "tactic_id": mitre_raw.get("tactic_id", ""),
            "url": f"https://attack.mitre.org/techniques/{mitre_raw.get('technique_id', '').replace('.', '/')}",
        }

    alert_doc = {
        "alert_id": _generate_alert_id(),
        "title": alert_data.get("title", "Untitled Alert"),
        "description": alert_data.get("description", ""),
        "alert_type": alert_data.get("alert_type", "anomaly"),
        "severity": alert_data.get("severity", AlertSeverity.MEDIUM.value),
        "status": AlertStatus.OPEN.value,
        "timestamp": datetime.utcnow(),
        "source_ip": alert_data.get("source_ip"),
        "destination_ip": alert_data.get("destination_ip"),
        "source_port": alert_data.get("source_port"),
        "destination_port": alert_data.get("destination_port"),
        "protocol": alert_data.get("protocol"),
        "hostname": alert_data.get("hostname"),
        "username": alert_data.get("username"),
        "domain": alert_data.get("domain"),
        "source_country": alert_data.get("source_country"),
        "source_city": alert_data.get("source_city"),
        "mitre": mitre_obj,
        "related_log_ids": alert_data.get("related_log_ids", []),
        "related_alert_ids": [],
        "incident_id": None,
        "assigned_analyst_id": None,
        "assigned_analyst_name": None,
        "notes": [],
        "tags": alert_data.get("tags", []),
        "confidence_score": alert_data.get("confidence_score", 0.5),
        "risk_score": alert_data.get("risk_score", 50.0),
        "rule_name": alert_data.get("rule_name"),
        "rule_id": alert_data.get("rule_id"),
        "raw_evidence": alert_data.get("raw_evidence", {}),
        "created_at": datetime.utcnow(),
        "updated_at": datetime.utcnow(),
    }

    result = await db.alerts.insert_one(alert_doc)
    logger.info(f"Alert created: {alert_doc['alert_id']} [{alert_doc['severity']}] {alert_doc['title']}")
    return str(result.inserted_id)


async def get_alerts(
    db: AsyncIOMotorDatabase,
    page: int = 1,
    page_size: int = 20,
    severity: Optional[str] = None,
    status: Optional[str] = None,
    alert_type: Optional[str] = None,
    source_ip: Optional[str] = None,
    username: Optional[str] = None,
    date_from: Optional[datetime] = None,
    date_to: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Retrieve paginated alerts with optional filters."""
    query = {}
    if severity:
        query["severity"] = severity
    if status:
        query["status"] = status
    if alert_type:
        query["alert_type"] = alert_type
    if source_ip:
        query["source_ip"] = source_ip
    if username:
        query["username"] = {"$regex": username, "$options": "i"}
    if date_from or date_to:
        query["timestamp"] = {}
        if date_from:
            query["timestamp"]["$gte"] = date_from
        if date_to:
            query["timestamp"]["$lte"] = date_to

    total = await db.alerts.count_documents(query)
    skip = (page - 1) * page_size

    cursor = db.alerts.find(query).sort("timestamp", -1).skip(skip).limit(page_size)
    alerts = await cursor.to_list(page_size)
    for a in alerts:
        a["_id"] = str(a["_id"])

    return {
        "items": alerts,
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": (total + page_size - 1) // page_size,
        "has_next": (page * page_size) < total,
        "has_prev": page > 1,
    }


async def update_alert_status(
    db: AsyncIOMotorDatabase,
    alert_id: str,
    new_status: str,
    analyst_id: Optional[str] = None,
    analyst_name: Optional[str] = None,
    note: Optional[str] = None,
) -> bool:
    """Update alert status and optionally add a note."""
    update = {
        "$set": {
            "status": new_status,
            "updated_at": datetime.utcnow(),
        }
    }

    if new_status == "resolved":
        update["$set"]["resolved_at"] = datetime.utcnow()
    elif new_status == "closed":
        update["$set"]["closed_at"] = datetime.utcnow()

    if analyst_id and new_status == "investigating":
        update["$set"]["assigned_analyst_id"] = analyst_id
        update["$set"]["assigned_analyst_name"] = analyst_name
        update["$set"]["assigned_at"] = datetime.utcnow()

    if note:
        update["$push"] = {
            "notes": {
                "analyst_id": analyst_id or "system",
                "analyst_name": analyst_name or "System",
                "note": note,
                "timestamp": datetime.utcnow(),
                "is_private": False,
            }
        }

    result = await db.alerts.update_one(
        {"$or": [{"alert_id": alert_id}, {"_id": alert_id}]},
        update,
    )
    return result.modified_count > 0


async def assign_alert(
    db: AsyncIOMotorDatabase,
    alert_id: str,
    analyst_id: str,
    analyst_name: str,
) -> bool:
    """Assign an alert to an analyst."""
    result = await db.alerts.update_one(
        {"$or": [{"alert_id": alert_id}, {"_id": alert_id}]},
        {
            "$set": {
                "assigned_analyst_id": analyst_id,
                "assigned_analyst_name": analyst_name,
                "assigned_at": datetime.utcnow(),
                "status": AlertStatus.INVESTIGATING.value,
                "updated_at": datetime.utcnow(),
            }
        },
    )
    return result.modified_count > 0


async def get_alert_stats(db: AsyncIOMotorDatabase) -> Dict[str, Any]:
    """Aggregate alert statistics for the dashboard."""
    pipeline = [
        {
            "$group": {
                "_id": "$severity",
                "count": {"$sum": 1},
            }
        }
    ]
    severity_counts = await db.alerts.aggregate(pipeline).to_list(None)
    counts = {item["_id"]: item["count"] for item in severity_counts}

    status_pipeline = [
        {"$group": {"_id": "$status", "count": {"$sum": 1}}}
    ]
    status_counts = await db.alerts.aggregate(status_pipeline).to_list(None)
    statuses = {item["_id"]: item["count"] for item in status_counts}

    return {
        "by_severity": counts,
        "by_status": statuses,
        "total": sum(counts.values()),
        "critical": counts.get("critical", 0),
        "high": counts.get("high", 0),
        "medium": counts.get("medium", 0),
        "low": counts.get("low", 0),
    }
