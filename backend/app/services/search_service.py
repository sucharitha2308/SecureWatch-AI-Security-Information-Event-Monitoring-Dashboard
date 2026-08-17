"""
SecureWatch AI - Universal Search Service
Full-text and field-specific search across logs, alerts, incidents
"""
from datetime import datetime
from typing import Dict, Any, List, Optional
from motor.motor_asyncio import AsyncIOMotorDatabase
from app.security.validators import sanitize_search_query


async def universal_search(
    db: AsyncIOMotorDatabase,
    query: str,
    search_type: str = "all",   # all | logs | alerts | incidents
    filters: Optional[Dict] = None,
    page: int = 1,
    page_size: int = 20,
    date_from: Optional[datetime] = None,
    date_to: Optional[datetime] = None,
) -> Dict[str, Any]:
    """
    Universal search across all security data.
    Supports IP, username, hostname, keyword, event_id, severity.
    """
    q = sanitize_search_query(query)
    results = {"logs": [], "alerts": [], "incidents": []}
    totals = {"logs": 0, "alerts": 0, "incidents": 0}
    filters = filters or {}

    skip = (page - 1) * page_size

    # ── Build time range filter ───────────────────────────────────────────────
    time_filter = {}
    if date_from or date_to:
        time_filter = {}
        if date_from:
            time_filter["$gte"] = date_from
        if date_to:
            time_filter["$lte"] = date_to

    # ── Logs Search ───────────────────────────────────────────────────────────
    if search_type in ("all", "logs"):
        log_query = _build_log_query(q, filters, time_filter)
        totals["logs"] = await db.logs.count_documents(log_query)
        cursor = db.logs.find(log_query).sort("timestamp", -1).skip(skip).limit(page_size)
        logs = await cursor.to_list(page_size)
        for l in logs:
            l["_id"] = str(l["_id"])
        results["logs"] = logs

    # ── Alerts Search ─────────────────────────────────────────────────────────
    if search_type in ("all", "alerts"):
        alert_query = _build_alert_query(q, filters, time_filter)
        totals["alerts"] = await db.alerts.count_documents(alert_query)
        cursor = db.alerts.find(alert_query).sort("timestamp", -1).skip(skip).limit(page_size)
        alerts = await cursor.to_list(page_size)
        for a in alerts:
            a["_id"] = str(a["_id"])
        results["alerts"] = alerts

    # ── Incidents Search ──────────────────────────────────────────────────────
    if search_type in ("all", "incidents"):
        incident_query = _build_incident_query(q, filters, time_filter)
        totals["incidents"] = await db.incidents.count_documents(incident_query)
        cursor = db.incidents.find(incident_query).sort("created_at", -1).skip(skip).limit(page_size)
        incidents = await cursor.to_list(page_size)
        for i in incidents:
            i["_id"] = str(i["_id"])
        results["incidents"] = incidents

    total_all = sum(totals.values())

    return {
        "query": q,
        "search_type": search_type,
        "results": results,
        "totals": totals,
        "total": total_all,
        "page": page,
        "page_size": page_size,
        "has_next": (skip + page_size) < total_all,
        "has_prev": page > 1,
    }


def _build_log_query(q: str, filters: Dict, time_filter: Dict) -> Dict:
    """Build MongoDB query for log search."""
    conditions = []

    if q:
        # IP match (exact)
        import re
        ip_pattern = r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"
        if re.match(ip_pattern, q):
            conditions.append({
                "$or": [
                    {"source_ip": q},
                    {"destination_ip": q},
                ]
            })
        else:
            conditions.append({
                "$or": [
                    {"username": {"$regex": q, "$options": "i"}},
                    {"hostname": {"$regex": q, "$options": "i"}},
                    {"message": {"$regex": q, "$options": "i"}},
                    {"event_id": {"$regex": q, "$options": "i"}},
                    {"event_type": {"$regex": q, "$options": "i"}},
                    {"source_country": {"$regex": q, "$options": "i"}},
                    {"mitre_technique": {"$regex": q, "$options": "i"}},
                    {"tags": {"$elemMatch": {"$regex": q, "$options": "i"}}},
                ]
            })

    if filters.get("severity"):
        conditions.append({"severity": filters["severity"]})
    if filters.get("event_type"):
        conditions.append({"event_type": filters["event_type"]})
    if filters.get("source"):
        conditions.append({"source": filters["source"]})
    if filters.get("is_malicious") is not None:
        conditions.append({"is_malicious": filters["is_malicious"]})
    if time_filter:
        conditions.append({"timestamp": time_filter})

    return {"$and": conditions} if conditions else {}


def _build_alert_query(q: str, filters: Dict, time_filter: Dict) -> Dict:
    """Build MongoDB query for alert search."""
    conditions = []

    if q:
        import re
        ip_pattern = r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"
        if re.match(ip_pattern, q):
            conditions.append({
                "$or": [
                    {"source_ip": q},
                    {"destination_ip": q},
                ]
            })
        else:
            conditions.append({
                "$or": [
                    {"title": {"$regex": q, "$options": "i"}},
                    {"description": {"$regex": q, "$options": "i"}},
                    {"username": {"$regex": q, "$options": "i"}},
                    {"hostname": {"$regex": q, "$options": "i"}},
                    {"alert_id": {"$regex": q, "$options": "i"}},
                    {"rule_name": {"$regex": q, "$options": "i"}},
                    {"alert_type": {"$regex": q, "$options": "i"}},
                ]
            })

    if filters.get("severity"):
        conditions.append({"severity": filters["severity"]})
    if filters.get("status"):
        conditions.append({"status": filters["status"]})
    if time_filter:
        conditions.append({"timestamp": time_filter})

    return {"$and": conditions} if conditions else {}


def _build_incident_query(q: str, filters: Dict, time_filter: Dict) -> Dict:
    """Build MongoDB query for incident search."""
    conditions = []

    if q:
        conditions.append({
            "$or": [
                {"title": {"$regex": q, "$options": "i"}},
                {"description": {"$regex": q, "$options": "i"}},
                {"incident_id": {"$regex": q, "$options": "i"}},
                {"incident_type": {"$regex": q, "$options": "i"}},
                {"affected_systems": {"$elemMatch": {"$regex": q, "$options": "i"}}},
                {"affected_users": {"$elemMatch": {"$regex": q, "$options": "i"}}},
            ]
        })

    if filters.get("severity"):
        conditions.append({"severity": filters["severity"]})
    if filters.get("status"):
        conditions.append({"status": filters["status"]})
    if time_filter:
        conditions.append({"created_at": time_filter})

    return {"$and": conditions} if conditions else {}
