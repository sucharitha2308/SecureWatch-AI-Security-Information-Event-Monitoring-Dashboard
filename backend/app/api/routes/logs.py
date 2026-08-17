"""
SecureWatch AI - Log Collection & Management Routes
"""
import json
import csv
import io
import uuid
from datetime import datetime
from typing import Optional
from fastapi import APIRouter, Depends, UploadFile, File, HTTPException, Query
from motor.motor_asyncio import AsyncIOMotorDatabase

from app.core.database import get_database
from app.security.auth import get_current_user, require_role
from app.models.user import UserRole
from app.models.log import LogSource
from app.services.log_simulator import generate_log_batch, generate_realtime_log
from app.services.analysis_engine import analyze_log_batch

router = APIRouter(prefix="/logs", tags=["Log Collection"])


@router.get("")
async def list_logs(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=200),
    severity: Optional[str] = None,
    event_type: Optional[str] = None,
    source_ip: Optional[str] = None,
    username: Optional[str] = None,
    hostname: Optional[str] = None,
    is_malicious: Optional[bool] = None,
    source: Optional[str] = None,
    date_from: Optional[datetime] = None,
    date_to: Optional[datetime] = None,
    _: dict = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    query = {}
    if severity:       query["severity"] = severity
    if event_type:     query["event_type"] = event_type
    if source_ip:      query["source_ip"] = source_ip
    if username:       query["username"] = {"$regex": username, "$options": "i"}
    if hostname:       query["hostname"] = {"$regex": hostname, "$options": "i"}
    if is_malicious is not None: query["is_malicious"] = is_malicious
    if source:         query["source"] = source
    if date_from or date_to:
        query["timestamp"] = {}
        if date_from: query["timestamp"]["$gte"] = date_from
        if date_to:   query["timestamp"]["$lte"] = date_to

    total = await db.logs.count_documents(query)
    skip = (page - 1) * page_size
    cursor = db.logs.find(query).sort("timestamp", -1).skip(skip).limit(page_size)
    logs = await cursor.to_list(page_size)
    for l in logs:
        l["_id"] = str(l["_id"])

    return {
        "items": logs,
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": (total + page_size - 1) // page_size,
        "has_next": (page * page_size) < total,
        "has_prev": page > 1,
    }


@router.get("/{log_id}")
async def get_log(
    log_id: str,
    _: dict = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    from bson import ObjectId
    try:
        log = await db.logs.find_one({"_id": ObjectId(log_id)})
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid log ID")
    if not log:
        raise HTTPException(status_code=404, detail="Log not found")
    log["_id"] = str(log["_id"])
    return log


@router.post("/simulate")
async def simulate_logs(
    count: int = Query(100, ge=1, le=5000),
    hours_back: int = Query(24, ge=1, le=720),
    run_analysis: bool = Query(True),
    current_user: dict = Depends(require_role(UserRole.ADMIN, UserRole.SOC_ANALYST)),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    """Generate and store simulated security logs."""
    batch_id = str(uuid.uuid4())
    logs = generate_log_batch(count=count, hours_back=hours_back)

    # Tag with batch ID
    for log in logs:
        log["batch_id"] = batch_id
        if isinstance(log.get("timestamp"), datetime):
            pass  # already datetime
        else:
            log["timestamp"] = datetime.utcnow()

    result = await db.logs.insert_many(logs)
    inserted = len(result.inserted_ids)

    alerts_generated = 0
    if run_analysis:
        alerts_generated = await analyze_log_batch(db, logs)

    return {
        "message": f"Generated {inserted} simulated logs",
        "batch_id": batch_id,
        "logs_inserted": inserted,
        "alerts_generated": alerts_generated,
    }


@router.post("/upload")
async def upload_logs(
    file: UploadFile = File(...),
    source: str = Query(LogSource.CSV.value),
    run_analysis: bool = Query(True),
    current_user: dict = Depends(require_role(UserRole.ADMIN, UserRole.SOC_ANALYST)),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    """Upload log files (CSV, JSON, syslog)."""
    content = await file.read()
    filename = file.filename or ""
    batch_id = str(uuid.uuid4())
    logs_to_insert = []

    try:
        if filename.endswith(".json") or file.content_type == "application/json":
            data = json.loads(content.decode("utf-8"))
            if isinstance(data, list):
                for item in data:
                    item["source"] = source
                    item["batch_id"] = batch_id
                    item.setdefault("timestamp", datetime.utcnow())
                    item.setdefault("is_malicious", False)
                    logs_to_insert.append(item)
            else:
                data["source"] = source
                data["batch_id"] = batch_id
                logs_to_insert.append(data)

        elif filename.endswith(".csv") or file.content_type == "text/csv":
            reader = csv.DictReader(io.StringIO(content.decode("utf-8", errors="replace")))
            for row in reader:
                row["source"] = source
                row["batch_id"] = batch_id
                row.setdefault("is_malicious", False)
                if "timestamp" not in row:
                    row["timestamp"] = datetime.utcnow()
                else:
                    try:
                        row["timestamp"] = datetime.fromisoformat(row["timestamp"])
                    except Exception:
                        row["timestamp"] = datetime.utcnow()
                logs_to_insert.append(dict(row))

        else:
            # Plain text / syslog
            lines = content.decode("utf-8", errors="replace").strip().split("\n")
            for line in lines:
                if line.strip():
                    logs_to_insert.append({
                        "timestamp": datetime.utcnow(),
                        "source": source,
                        "event_type": "system_event",
                        "severity": "info",
                        "message": line.strip(),
                        "raw_log": line.strip(),
                        "batch_id": batch_id,
                        "is_malicious": False,
                    })

    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to parse file: {str(e)}")

    if not logs_to_insert:
        raise HTTPException(status_code=400, detail="No valid log entries found in file")

    result = await db.logs.insert_many(logs_to_insert)
    inserted = len(result.inserted_ids)

    alerts_generated = 0
    if run_analysis and inserted > 0:
        alerts_generated = await analyze_log_batch(db, logs_to_insert)

    return {
        "message": f"Uploaded and processed {inserted} log entries",
        "filename": filename,
        "batch_id": batch_id,
        "logs_inserted": inserted,
        "alerts_generated": alerts_generated,
    }


@router.delete("/batch/{batch_id}")
async def delete_batch(
    batch_id: str,
    current_user: dict = Depends(require_role(UserRole.ADMIN)),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    result = await db.logs.delete_many({"batch_id": batch_id})
    return {"message": f"Deleted {result.deleted_count} logs from batch {batch_id}"}


@router.get("/stats/summary")
async def log_stats(
    _: dict = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    """Log statistics for dashboard widgets."""
    pipeline_sev = [{"$group": {"_id": "$severity", "count": {"$sum": 1}}}]
    pipeline_src = [{"$group": {"_id": "$source", "count": {"$sum": 1}}}]
    pipeline_type = [{"$group": {"_id": "$event_type", "count": {"$sum": 1}}}]

    sev = await db.logs.aggregate(pipeline_sev).to_list(None)
    src = await db.logs.aggregate(pipeline_src).to_list(None)
    typ = await db.logs.aggregate(pipeline_type).to_list(None)
    total = await db.logs.count_documents({})
    malicious = await db.logs.count_documents({"is_malicious": True})

    return {
        "total": total,
        "malicious": malicious,
        "by_severity": {d["_id"]: d["count"] for d in sev},
        "by_source": {d["_id"]: d["count"] for d in src},
        "by_event_type": {d["_id"]: d["count"] for d in typ},
    }
