"""
SecureWatch AI - Dashboard Routes
GET /dashboard/stats, /dashboard/timeline, /dashboard/map, etc.
"""
from fastapi import APIRouter, Depends
from motor.motor_asyncio import AsyncIOMotorDatabase
from app.core.database import get_database
from app.security.auth import get_current_user
from app.services.dashboard_service import (
    get_dashboard_stats, get_system_health, get_alert_timeline,
    get_top_attack_sources, get_attack_map_data,
    get_severity_distribution, get_mitre_heatmap, get_recent_incidents,
)

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("/stats")
async def dashboard_stats(
    _: dict = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    return await get_dashboard_stats(db)


@router.get("/health")
async def system_health(_: dict = Depends(get_current_user)):
    return get_system_health()


@router.get("/timeline")
async def alert_timeline(
    hours: int = 24,
    _: dict = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    return await get_alert_timeline(db, hours)


@router.get("/top-attackers")
async def top_attackers(
    limit: int = 10,
    _: dict = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    return await get_top_attack_sources(db, limit)


@router.get("/attack-map")
async def attack_map(
    _: dict = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    return await get_attack_map_data(db)


@router.get("/severity-distribution")
async def severity_distribution(
    _: dict = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    return await get_severity_distribution(db)


@router.get("/mitre-heatmap")
async def mitre_heatmap(
    _: dict = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    return await get_mitre_heatmap(db)


@router.get("/recent-incidents")
async def recent_incidents(
    limit: int = 5,
    _: dict = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    return await get_recent_incidents(db, limit)
