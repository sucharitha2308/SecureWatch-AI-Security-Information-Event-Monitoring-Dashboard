"""
SecureWatch AI - Machine Learning Routes
"""
from fastapi import APIRouter, Depends
from motor.motor_asyncio import AsyncIOMotorDatabase
from app.core.database import get_database
from app.security.auth import get_current_user, require_role
from app.models.user import UserRole
from app.ml.anomaly_detector import analyze_current_window, retrain_model, detector

router = APIRouter(prefix="/ml", tags=["Machine Learning"])


@router.get("/anomaly/current")
async def current_anomaly(
    _: dict = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    """Analyze current 15-minute window for anomalies."""
    return await analyze_current_window(db)


@router.post("/anomaly/retrain")
async def retrain(
    current_user: dict = Depends(require_role(UserRole.ADMIN, UserRole.SOC_ANALYST)),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    """Retrain the anomaly detection model."""
    return await retrain_model(db)


@router.get("/model/status")
async def model_status(_: dict = Depends(get_current_user)):
    """Get ML model training status."""
    return {
        "is_trained": detector.is_trained,
        "model_type": "IsolationForest" if detector.is_trained else "Heuristic",
        "threshold": 0.85,
        "features": [
            "hour_of_day", "day_of_week", "failed_login_count",
            "success_login_count", "distinct_ips", "distinct_usernames",
            "malicious_ip_hits", "port_scan_events", "data_transfer_events",
            "privilege_escalation_events", "unusual_hour_flag", "weekend_flag",
        ],
    }
