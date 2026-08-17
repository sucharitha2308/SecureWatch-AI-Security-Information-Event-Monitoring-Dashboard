"""
SecureWatch AI - Report Generation Service
PDF, CSV report generation for security incidents and trends
"""
import os
import csv
import io
from datetime import datetime, timedelta
from typing import Dict, Any, List, Optional
from motor.motor_asyncio import AsyncIOMotorDatabase
from loguru import logger
from reportlab.lib.pagesizes import A4, letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch, cm
from reportlab.lib import colors
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak
)
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT

REPORTS_DIR = "./reports"
os.makedirs(REPORTS_DIR, exist_ok=True)

# ── Color Palette ─────────────────────────────────────────────────────────────
DARK_BG     = colors.HexColor("#0f172a")
ACCENT_BLUE = colors.HexColor("#3b82f6")
ACCENT_RED  = colors.HexColor("#ef4444")
ACCENT_YEL  = colors.HexColor("#f59e0b")
ACCENT_GRN  = colors.HexColor("#10b981")
LIGHT_GRAY  = colors.HexColor("#e2e8f0")
MID_GRAY    = colors.HexColor("#64748b")
TEXT_DARK   = colors.HexColor("#1e293b")


def _build_styles():
    styles = getSampleStyleSheet()
    custom = {
        "title": ParagraphStyle(
            "ReportTitle",
            parent=styles["Title"],
            fontSize=24, textColor=TEXT_DARK, spaceAfter=6,
            fontName="Helvetica-Bold",
        ),
        "subtitle": ParagraphStyle(
            "ReportSubtitle",
            parent=styles["Normal"],
            fontSize=12, textColor=MID_GRAY, spaceAfter=20,
        ),
        "heading1": ParagraphStyle(
            "Heading1",
            parent=styles["Heading1"],
            fontSize=14, textColor=ACCENT_BLUE, spaceBefore=16, spaceAfter=8,
            fontName="Helvetica-Bold",
        ),
        "body": ParagraphStyle(
            "Body",
            parent=styles["Normal"],
            fontSize=10, textColor=TEXT_DARK, spaceAfter=6, leading=14,
        ),
        "small": ParagraphStyle(
            "Small",
            parent=styles["Normal"],
            fontSize=8, textColor=MID_GRAY,
        ),
        "critical": ParagraphStyle(
            "Critical",
            parent=styles["Normal"],
            fontSize=10, textColor=ACCENT_RED, fontName="Helvetica-Bold",
        ),
    }
    return custom


def _severity_color(severity: str) -> colors.HexColor:
    m = {
        "critical": ACCENT_RED,
        "high":     colors.HexColor("#f97316"),
        "medium":   ACCENT_YEL,
        "low":      ACCENT_GRN,
        "info":     ACCENT_BLUE,
    }
    return m.get(severity.lower(), MID_GRAY)


def _header_footer(canvas, doc):
    """Draw consistent header/footer on every page."""
    canvas.saveState()
    w, h = A4

    # Header bar
    canvas.setFillColor(TEXT_DARK)
    canvas.rect(0, h - 50, w, 50, fill=1, stroke=0)
    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica-Bold", 14)
    canvas.drawString(30, h - 32, "SecureWatch AI")
    canvas.setFont("Helvetica", 9)
    canvas.drawRightString(w - 30, h - 32, f"CONFIDENTIAL — Page {doc.page}")

    # Footer
    canvas.setFillColor(LIGHT_GRAY)
    canvas.rect(0, 0, w, 25, fill=1, stroke=0)
    canvas.setFillColor(MID_GRAY)
    canvas.setFont("Helvetica", 8)
    canvas.drawString(30, 8, f"Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}")
    canvas.drawCentredString(w / 2, 8, "SecureWatch AI — Security Operations Center Platform")
    canvas.restoreState()


async def _collect_report_data(
    db: AsyncIOMotorDatabase, period_days: int = 7
) -> Dict[str, Any]:
    """Collect all data needed for report generation."""
    now = datetime.utcnow()
    period_start = now - timedelta(days=period_days)
    query_range = {"timestamp": {"$gte": period_start}}

    # Counts
    total_logs    = await db.logs.count_documents(query_range)
    total_alerts  = await db.alerts.count_documents({"created_at": {"$gte": period_start}})
    open_incidents = await db.incidents.count_documents({"status": {"$nin": ["closed"]}})

    # Alerts by severity
    sev_pipeline = [
        {"$match": {"created_at": {"$gte": period_start}}},
        {"$group": {"_id": "$severity", "count": {"$sum": 1}}},
    ]
    sev_data = await db.alerts.aggregate(sev_pipeline).to_list(None)
    by_severity = {d["_id"]: d["count"] for d in sev_data}

    # Top source IPs
    ip_pipeline = [
        {"$match": {**query_range, "is_malicious": True}},
        {"$group": {"_id": "$source_ip", "count": {"$sum": 1}}},
        {"$sort": {"count": -1}},
        {"$limit": 10},
    ]
    top_ips = await db.logs.aggregate(ip_pipeline).to_list(None)

    # Recent critical alerts
    recent_alerts = await db.alerts.find(
        {"severity": {"$in": ["critical", "high"]},
         "created_at": {"$gte": period_start}}
    ).sort("created_at", -1).limit(20).to_list(20)

    # Recent incidents
    recent_incidents = await db.incidents.find(
        {"created_at": {"$gte": period_start}}
    ).sort("created_at", -1).limit(10).to_list(10)

    # Failed logins
    failed_logins = await db.logs.count_documents(
        {**query_range, "event_id": "4625"}
    )

    # Malicious IPs
    malicious_ips = await db.logs.count_documents(
        {**query_range, "is_malicious": True}
    )

    return {
        "period_start": period_start,
        "period_end": now,
        "period_days": period_days,
        "total_logs": total_logs,
        "total_alerts": total_alerts,
        "open_incidents": open_incidents,
        "by_severity": by_severity,
        "top_ips": top_ips,
        "recent_alerts": recent_alerts,
        "recent_incidents": recent_incidents,
        "failed_logins": failed_logins,
        "malicious_ips": malicious_ips,
        "critical": by_severity.get("critical", 0),
        "high": by_severity.get("high", 0),
        "medium": by_severity.get("medium", 0),
        "low": by_severity.get("low", 0),
    }


async def generate_pdf_report(
    db: AsyncIOMotorDatabase,
    report_type: str = "weekly",
    period_days: int = 7,
    generated_by: str = "System",
) -> str:
    """Generate a PDF security report and return the file path."""
    data = await _collect_report_data(db, period_days)
    styles = _build_styles()

    ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = f"securewatch_{report_type}_report_{ts}.pdf"
    filepath = os.path.join(REPORTS_DIR, filename)

    doc = SimpleDocTemplate(
        filepath,
        pagesize=A4,
        topMargin=70, bottomMargin=40,
        leftMargin=40, rightMargin=40,
    )

    story = []
    period_label = f"{data['period_start'].strftime('%b %d, %Y')} – {data['period_end'].strftime('%b %d, %Y')}"

    # ── Cover ─────────────────────────────────────────────────────────────────
    story.append(Spacer(1, 30))
    story.append(Paragraph("SECURITY OPERATIONS CENTER", styles["subtitle"]))
    story.append(Paragraph(f"{report_type.upper()} SECURITY REPORT", styles["title"]))
    story.append(Paragraph(period_label, styles["subtitle"]))
    story.append(HRFlowable(width="100%", thickness=2, color=ACCENT_BLUE, spaceAfter=20))

    # ── Executive Summary ─────────────────────────────────────────────────────
    story.append(Paragraph("Executive Summary", styles["heading1"]))
    summary_text = (
        f"During the reporting period (<b>{period_label}</b>), SecureWatch AI monitored and analyzed "
        f"<b>{data['total_logs']:,}</b> security log events. The system generated "
        f"<b>{data['total_alerts']:,}</b> security alerts, of which "
        f"<b>{data['critical']}</b> were classified as <font color='red'>CRITICAL</font> and "
        f"<b>{data['high']}</b> as <font color='orange'>HIGH</font> severity. "
        f"There are currently <b>{data['open_incidents']}</b> open security incidents under investigation."
    )
    story.append(Paragraph(summary_text, styles["body"]))
    story.append(Spacer(1, 12))

    # ── KPI Summary Table ─────────────────────────────────────────────────────
    story.append(Paragraph("Key Performance Indicators", styles["heading1"]))
    kpi_data = [
        ["Metric", "Value", "Status"],
        ["Total Log Events", f"{data['total_logs']:,}", "Monitored"],
        ["Total Security Alerts", f"{data['total_alerts']:,}", "Reviewed"],
        ["Critical Alerts", str(data["critical"]), "⚠ Immediate Action"],
        ["High Alerts", str(data["high"]), "Action Required"],
        ["Medium Alerts", str(data["medium"]), "Monitor"],
        ["Low Alerts", str(data["low"]), "Informational"],
        ["Failed Login Attempts", f"{data['failed_logins']:,}", "Investigated"],
        ["Malicious IP Events", f"{data['malicious_ips']:,}", "Blocked/Monitored"],
        ["Open Incidents", str(data["open_incidents"]), "In Progress"],
    ]
    kpi_table = Table(kpi_data, colWidths=[3 * inch, 2 * inch, 2.5 * inch])
    kpi_table.setStyle(TableStyle([
        ("BACKGROUND",   (0, 0), (-1, 0), TEXT_DARK),
        ("TEXTCOLOR",    (0, 0), (-1, 0), colors.white),
        ("FONTNAME",     (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE",     (0, 0), (-1, 0), 11),
        ("ALIGN",        (0, 0), (-1, -1), "CENTER"),
        ("FONTSIZE",     (0, 1), (-1, -1), 9),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
        ("GRID",         (0, 0), (-1, -1), 0.5, LIGHT_GRAY),
        ("TOPPADDING",   (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING",(0, 0), (-1, -1), 6),
        # Highlight critical row
        ("TEXTCOLOR",    (0, 3), (-1, 3), ACCENT_RED),
        ("FONTNAME",     (0, 3), (-1, 3), "Helvetica-Bold"),
    ]))
    story.append(kpi_table)
    story.append(Spacer(1, 20))

    # ── Top Attacking IPs ─────────────────────────────────────────────────────
    if data["top_ips"]:
        story.append(Paragraph("Top Threat Sources", styles["heading1"]))
        ip_table_data = [["Rank", "Source IP", "Event Count", "Classification"]]
        for i, ip_entry in enumerate(data["top_ips"][:10], 1):
            ip_table_data.append([
                str(i),
                ip_entry.get("_id", "N/A"),
                str(ip_entry.get("count", 0)),
                "Malicious",
            ])
        ip_table = Table(ip_table_data, colWidths=[0.7*inch, 2*inch, 1.5*inch, 2.3*inch])
        ip_table.setStyle(TableStyle([
            ("BACKGROUND",   (0, 0), (-1, 0), ACCENT_BLUE),
            ("TEXTCOLOR",    (0, 0), (-1, 0), colors.white),
            ("FONTNAME",     (0, 0), (-1, 0), "Helvetica-Bold"),
            ("ALIGN",        (0, 0), (-1, -1), "CENTER"),
            ("FONTSIZE",     (0, 0), (-1, -1), 9),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
            ("GRID",         (0, 0), (-1, -1), 0.5, LIGHT_GRAY),
            ("TOPPADDING",   (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING",(0, 0), (-1, -1), 5),
        ]))
        story.append(ip_table)
        story.append(Spacer(1, 20))

    # ── Recent Critical Alerts ────────────────────────────────────────────────
    if data["recent_alerts"]:
        story.append(PageBreak())
        story.append(Paragraph("Recent Critical & High Alerts", styles["heading1"]))
        alert_table_data = [["Alert ID", "Title", "Severity", "Source IP", "Timestamp"]]
        for alert in data["recent_alerts"][:15]:
            sev = alert.get("severity", "low")
            alert_table_data.append([
                alert.get("alert_id", "N/A")[:15],
                (alert.get("title", "")[:40] + "...") if len(alert.get("title", "")) > 40 else alert.get("title", ""),
                sev.upper(),
                alert.get("source_ip", "N/A"),
                alert.get("timestamp", datetime.utcnow()).strftime("%m/%d %H:%M") if isinstance(alert.get("timestamp"), datetime) else "N/A",
            ])
        alert_table = Table(
            alert_table_data,
            colWidths=[1.2*inch, 2.5*inch, 0.9*inch, 1.3*inch, 1.1*inch],
        )
        alert_table.setStyle(TableStyle([
            ("BACKGROUND",   (0, 0), (-1, 0), TEXT_DARK),
            ("TEXTCOLOR",    (0, 0), (-1, 0), colors.white),
            ("FONTNAME",     (0, 0), (-1, 0), "Helvetica-Bold"),
            ("ALIGN",        (0, 0), (-1, -1), "CENTER"),
            ("FONTSIZE",     (0, 0), (-1, -1), 8),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
            ("GRID",         (0, 0), (-1, -1), 0.5, LIGHT_GRAY),
            ("TOPPADDING",   (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING",(0, 0), (-1, -1), 4),
        ]))
        story.append(alert_table)

    # ── Recommendations ───────────────────────────────────────────────────────
    story.append(Spacer(1, 20))
    story.append(Paragraph("Security Recommendations", styles["heading1"]))
    recommendations = [
        "Immediately investigate all CRITICAL severity alerts and ensure containment actions are taken.",
        "Review and update firewall rules to block identified malicious IP addresses.",
        "Enable MFA for all privileged accounts to reduce credential compromise risk.",
        "Conduct user awareness training focused on phishing and social engineering attacks.",
        "Review and patch all systems with outstanding vulnerabilities identified during this period.",
        "Ensure all SIEM detection rules are tuned to reduce false positive rates.",
        "Verify backup integrity and test incident response runbooks for ransomware scenarios.",
    ]
    for i, rec in enumerate(recommendations, 1):
        story.append(Paragraph(f"{i}. {rec}", styles["body"]))

    # ── Footer Info ───────────────────────────────────────────────────────────
    story.append(Spacer(1, 30))
    story.append(HRFlowable(width="100%", thickness=1, color=LIGHT_GRAY))
    story.append(Paragraph(
        f"Report generated by: {generated_by} | Classification: CONFIDENTIAL | "
        f"SecureWatch AI v1.0.0",
        styles["small"],
    ))

    doc.build(story, onFirstPage=_header_footer, onLaterPages=_header_footer)
    logger.success(f"PDF report generated: {filepath}")
    return filepath


async def generate_csv_export(
    db: AsyncIOMotorDatabase,
    export_type: str = "alerts",
    period_days: int = 7,
) -> str:
    """Generate a CSV export of alerts or logs."""
    now = datetime.utcnow()
    period_start = now - timedelta(days=period_days)
    ts = now.strftime("%Y%m%d_%H%M%S")
    filename = f"securewatch_{export_type}_export_{ts}.csv"
    filepath = os.path.join(REPORTS_DIR, filename)

    output = io.StringIO()

    if export_type == "alerts":
        items = await db.alerts.find(
            {"created_at": {"$gte": period_start}}
        ).sort("created_at", -1).to_list(5000)

        fieldnames = [
            "alert_id", "title", "severity", "status", "alert_type",
            "source_ip", "destination_ip", "hostname", "username",
            "source_country", "confidence_score", "risk_score",
            "rule_name", "timestamp", "created_at",
        ]
        writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for item in items:
            item["_id"] = str(item.get("_id", ""))
            if isinstance(item.get("timestamp"), datetime):
                item["timestamp"] = item["timestamp"].isoformat()
            if isinstance(item.get("created_at"), datetime):
                item["created_at"] = item["created_at"].isoformat()
            writer.writerow({k: item.get(k, "") for k in fieldnames})

    elif export_type == "logs":
        items = await db.logs.find(
            {"timestamp": {"$gte": period_start}}
        ).sort("timestamp", -1).to_list(10000)

        fieldnames = [
            "timestamp", "source", "event_type", "severity", "source_ip",
            "destination_ip", "source_port", "destination_port", "hostname",
            "username", "event_id", "message", "is_malicious",
            "source_country", "mitre_technique",
        ]
        writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for item in items:
            if isinstance(item.get("timestamp"), datetime):
                item["timestamp"] = item["timestamp"].isoformat()
            writer.writerow({k: item.get(k, "") for k in fieldnames})

    with open(filepath, "w", newline="", encoding="utf-8") as f:
        f.write(output.getvalue())

    logger.success(f"CSV export generated: {filepath}")
    return filepath
