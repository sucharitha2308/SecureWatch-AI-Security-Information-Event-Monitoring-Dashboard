"""
SecureWatch AI - Alert Management Routes
"""
from datetime import datetime
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from motor.motor_asyncio import AsyncIOMotorDatabase
from bson import ObjectId

from app.core.database import get_database
from app.security.auth import get_current_user, require_role
from app.models.user import UserRole
from app.services.alert_service import (
    get_alerts, update_alert_status, assign_alert, get_alert_stats,
    create_alert_from_detection,
)

router = APIRouter(prefix="/alerts", tags=["Alert Management"])


class UpdateAlertRequest(BaseModel):
    status: str
    note: Optional[str] = None
    false_positive_reason: Optional[str] = None
    resolution_summary: Optional[str] = None


class AssignAlertRequest(BaseModel):
    analyst_id: str
    analyst_name: str


class AddNoteRequest(BaseModel):
    note: str
    is_private: bool = False


@router.get("")
async def list_alerts(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=200),
    severity: Optional[str] = None,
    status: Optional[str] = None,
    alert_type: Optional[str] = None,
    source_ip: Optional[str] = None,
    username: Optional[str] = None,
    date_from: Optional[datetime] = None,
    date_to: Optional[datetime] = None,
    _: dict = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    return await get_alerts(
        db, page, page_size, severity, status,
        alert_type, source_ip, username, date_from, date_to,
    )


@router.get("/stats")
async def alert_stats(
    _: dict = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    return await get_alert_stats(db)


@router.get("/{alert_id}")
async def get_alert(
    alert_id: str,
    _: dict = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    alert = await db.alerts.find_one({
        "$or": [
            {"alert_id": alert_id},
            {"_id": ObjectId(alert_id) if len(alert_id) == 24 else None},
        ]
    })
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert["_id"] = str(alert["_id"])
    return alert


@router.put("/{alert_id}/status")
async def update_status(
    alert_id: str,
    body: UpdateAlertRequest,
    current_user: dict = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    valid_statuses = {"open", "investigating", "resolved", "closed", "false_positive", "escalated"}
    if body.status not in valid_statuses:
        raise HTTPException(status_code=400, detail=f"Invalid status. Must be one of: {valid_statuses}")

    updated = await update_alert_status(
        db, alert_id, body.status,
        analyst_id=current_user["_id"],
        analyst_name=current_user["full_name"],
        note=body.note,
    )
    if not updated:
        raise HTTPException(status_code=404, detail="Alert not found")

    # Extra fields for specific statuses
    extra = {}
    if body.status == "false_positive" and body.false_positive_reason:
        extra["false_positive_reason"] = body.false_positive_reason
    if body.status in ("resolved", "closed") and body.resolution_summary:
        extra["resolution_summary"] = body.resolution_summary

    if extra:
        await db.alerts.update_one(
            {"$or": [{"alert_id": alert_id}, {"_id": ObjectId(alert_id) if len(alert_id) == 24 else None}]},
            {"$set": extra},
        )

    return {"message": f"Alert status updated to {body.status}"}


@router.put("/{alert_id}/assign")
async def assign_to_analyst(
    alert_id: str,
    body: AssignAlertRequest,
    current_user: dict = Depends(require_role(UserRole.ADMIN, UserRole.SOC_ANALYST)),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    updated = await assign_alert(db, alert_id, body.analyst_id, body.analyst_name)
    if not updated:
        raise HTTPException(status_code=404, detail="Alert not found")
    return {"message": f"Alert assigned to {body.analyst_name}"}


@router.post("/{alert_id}/notes")
async def add_note(
    alert_id: str,
    body: AddNoteRequest,
    current_user: dict = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    note_doc = {
        "analyst_id": current_user["_id"],
        "analyst_name": current_user["full_name"],
        "note": body.note,
        "timestamp": datetime.utcnow(),
        "is_private": body.is_private,
    }
    result = await db.alerts.update_one(
        {"$or": [{"alert_id": alert_id}, {"_id": ObjectId(alert_id) if len(alert_id) == 24 else None}]},
        {"$push": {"notes": note_doc}, "$set": {"updated_at": datetime.utcnow()}},
    )
    if result.modified_count == 0:
        raise HTTPException(status_code=404, detail="Alert not found")
    return {"message": "Note added"}


@router.post("/{alert_id}/escalate")
async def escalate_alert(
    alert_id: str,
    reason: str = "",
    current_user: dict = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    updated = await update_alert_status(
        db, alert_id, "escalated",
        analyst_id=current_user["_id"],
        analyst_name=current_user["full_name"],
        note=f"Escalated: {reason}" if reason else "Alert escalated",
    )
    if not updated:
        raise HTTPException(status_code=404, detail="Alert not found")
    return {"message": "Alert escalated"}


@router.delete("/{alert_id}")
async def delete_alert(
    alert_id: str,
    current_user: dict = Depends(require_role(UserRole.ADMIN)),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    result = await db.alerts.delete_one({
        "$or": [
            {"alert_id": alert_id},
            {"_id": ObjectId(alert_id) if len(alert_id) == 24 else None},
        ]
    })
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Alert not found")
    return {"message": "Alert deleted"}
