"""
SecureWatch AI - Reports Routes
"""
import os
from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from fastapi.responses import FileResponse
from motor.motor_asyncio import AsyncIOMotorDatabase
from app.core.database import get_database
from app.security.auth import get_current_user, require_role
from app.models.user import UserRole
from app.services.report_service import generate_pdf_report, generate_csv_export

router = APIRouter(prefix="/reports", tags=["Reports"])


@router.post("/generate/pdf")
async def generate_pdf(
    report_type: str = "weekly",
    period_days: int = 7,
    background_tasks: BackgroundTasks = None,
    current_user: dict = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    """Generate a PDF security report."""
    valid_types = {"daily": 1, "weekly": 7, "monthly": 30}
    if report_type not in valid_types and period_days not in range(1, 366):
        raise HTTPException(status_code=400, detail=f"Invalid report_type. Use: {list(valid_types.keys())}")

    actual_days = valid_types.get(report_type, period_days)
    filepath = await generate_pdf_report(
        db,
        report_type=report_type,
        period_days=actual_days,
        generated_by=current_user.get("full_name", "Unknown"),
    )

    if not os.path.exists(filepath):
        raise HTTPException(status_code=500, detail="Report generation failed")

    return FileResponse(
        path=filepath,
        media_type="application/pdf",
        filename=os.path.basename(filepath),
    )


@router.post("/generate/csv")
async def generate_csv(
    export_type: str = "alerts",
    period_days: int = 7,
    current_user: dict = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    """Generate a CSV data export."""
    if export_type not in ("alerts", "logs"):
        raise HTTPException(status_code=400, detail="export_type must be 'alerts' or 'logs'")

    filepath = await generate_csv_export(db, export_type=export_type, period_days=period_days)

    if not os.path.exists(filepath):
        raise HTTPException(status_code=500, detail="CSV export failed")

    return FileResponse(
        path=filepath,
        media_type="text/csv",
        filename=os.path.basename(filepath),
    )


@router.get("/list")
async def list_reports(
    _: dict = Depends(get_current_user),
):
    """List available generated reports."""
    reports_dir = "./reports"
    if not os.path.exists(reports_dir):
        return {"reports": []}

    files = []
    for f in os.listdir(reports_dir):
        path = os.path.join(reports_dir, f)
        if os.path.isfile(path):
            stat = os.stat(path)
            files.append({
                "filename": f,
                "size_kb": round(stat.st_size / 1024, 1),
                "created_at": stat.st_mtime,
                "type": "pdf" if f.endswith(".pdf") else "csv",
            })

    files.sort(key=lambda x: x["created_at"], reverse=True)
    return {"reports": files}
