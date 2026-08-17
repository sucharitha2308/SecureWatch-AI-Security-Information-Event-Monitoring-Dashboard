"""
SecureWatch AI - Threat Intelligence Routes
"""
from fastapi import APIRouter, Depends, HTTPException, Query
from motor.motor_asyncio import AsyncIOMotorDatabase
from app.core.database import get_database
from app.security.auth import get_current_user
from app.services.threat_intel_service import (
    check_ip_reputation, get_top_malicious_ips, get_threat_stats,
)

router = APIRouter(prefix="/threats", tags=["Threat Intelligence"])


@router.get("/ip/{ip_address}")
async def ip_reputation(
    ip_address: str,
    _: dict = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    """Check reputation and threat score of an IP address."""
    import re
    if not re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", ip_address):
        raise HTTPException(status_code=400, detail="Invalid IP address format")
    return await check_ip_reputation(db, ip_address)


@router.get("/top-malicious")
async def top_malicious(
    limit: int = Query(10, ge=1, le=100),
    _: dict = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    return await get_top_malicious_ips(db, limit)


@router.get("/stats")
async def threat_stats(
    _: dict = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    return await get_threat_stats(db)


@router.get("")
async def list_threat_intel(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    is_malicious: bool = True,
    category: str = None,
    min_score: float = Query(0.0, ge=0, le=100),
    _: dict = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    query = {}
    if is_malicious is not None:
        query["is_malicious"] = is_malicious
    if category:
        query["categories"] = {"$elemMatch": {"$eq": category}}
    if min_score > 0:
        query["threat_score"] = {"$gte": min_score}

    total = await db.threat_intel.count_documents(query)
    skip = (page - 1) * page_size
    cursor = db.threat_intel.find(query).sort("threat_score", -1).skip(skip).limit(page_size)
    items = await cursor.to_list(page_size)
    for i in items:
        i["_id"] = str(i["_id"])

    return {
        "items": items, "total": total,
        "page": page, "page_size": page_size,
        "total_pages": (total + page_size - 1) // page_size,
    }
