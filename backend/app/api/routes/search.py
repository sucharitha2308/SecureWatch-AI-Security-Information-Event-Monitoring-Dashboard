"""
SecureWatch AI - Search Routes
"""
from datetime import datetime
from typing import Optional
from fastapi import APIRouter, Depends, Query
from motor.motor_asyncio import AsyncIOMotorDatabase
from app.core.database import get_database
from app.security.auth import get_current_user
from app.services.search_service import universal_search

router = APIRouter(prefix="/search", tags=["Search"])


@router.get("")
async def search(
    q: str = Query(..., min_length=1, max_length=200),
    type: str = Query("all", description="all | logs | alerts | incidents"),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    severity: Optional[str] = None,
    status: Optional[str] = None,
    event_type: Optional[str] = None,
    date_from: Optional[datetime] = None,
    date_to: Optional[datetime] = None,
    _: dict = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    filters = {}
    if severity:    filters["severity"] = severity
    if status:      filters["status"] = status
    if event_type:  filters["event_type"] = event_type

    return await universal_search(
        db=db,
        query=q,
        search_type=type,
        filters=filters,
        page=page,
        page_size=page_size,
        date_from=date_from,
        date_to=date_to,
    )
