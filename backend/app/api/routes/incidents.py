"""
SecureWatch AI - Incident Response Routes
"""
import uuid
from datetime import datetime
from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from motor.motor_asyncio import AsyncIOMotorDatabase
from bson import ObjectId

from app.core.database import get_database
from app.security.auth import get_current_user, require_role
from app.models.user import UserRole

router = APIRouter(prefix="/incidents", tags=["Incident Response"])

PLAYBOOKS = {
    "brute_force": {
        "name": "Brute Force Response Playbook",
        "steps": [
            "Block source IP at perimeter firewall immediately",
            "Reset password for all targeted accounts",
            "Enable account lockout policy if not already active",
            "Review successful logins from the source IP",
            "Check for lateral movement from compromised accounts",
            "File incident report and notify stakeholders",
        ],
        "mitre_techniques": ["T1110"],
    },
    "malware": {
        "name": "Malware Incident Response Playbook",
        "steps": [
            "Isolate the affected system from the network immediately",
            "Preserve forensic image of the infected system",
            "Identify malware family and IOCs",
            "Block C2 IPs and domains at perimeter",
            "Scan all systems for same IOCs",
            "Eradicate malware and restore from clean backup",
            "Monitor for re-infection indicators",
        ],
        "mitre_techniques": ["T1059", "T1105", "T1071"],
    },
    "data_exfiltration": {
        "name": "Data Exfiltration Response Playbook",
        "steps": [
            "Block outbound connection to suspicious destination immediately",
            "Identify what data was accessed and exfiltrated",
            "Preserve network logs and PCAP evidence",
            "Notify legal and compliance teams",
            "Assess data sensitivity and breach notification requirements",
            "Implement DLP rules to prevent recurrence",
            "Conduct post-incident root cause analysis",
        ],
        "mitre_techniques": ["T1048", "T1041"],
    },
    "phishing": {
        "name": "Phishing Response Playbook",
        "steps": [
            "Remove phishing email from all mailboxes",
            "Block sender domain and IP",
            "Identify all users who opened/clicked the email",
            "Reset credentials for affected users",
            "Check for credential use after phishing",
            "Conduct phishing awareness training",
        ],
        "mitre_techniques": ["T1566"],
    },
    "ransomware": {
        "name": "Ransomware Response Playbook",
        "steps": [
            "IMMEDIATELY isolate all affected systems",
            "Disconnect affected network segments",
            "Do NOT restart or shut down affected systems",
            "Preserve evidence – do not attempt to decrypt",
            "Identify ransomware strain and IOCs",
            "Notify senior management and legal",
            "Restore from clean offline backups",
            "Report to law enforcement (FBI IC3)",
        ],
        "mitre_techniques": ["T1486", "T1490"],
    },
}


def _generate_incident_id():
    ts = datetime.utcnow().strftime("%Y%m%d")
    uid = str(uuid.uuid4())[:6].upper()
    return f"INC-{ts}-{uid}"


class CreateIncidentRequest(BaseModel):
    title: str
    description: str
    severity: str
    incident_type: str
    affected_systems: List[str] = []
    affected_users: List[str] = []
    alert_ids: List[str] = []
    attack_vector: Optional[str] = None


class UpdateIncidentRequest(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    severity: Optional[str] = None
    status: Optional[str] = None
    affected_systems: Optional[List[str]] = None
    affected_users: Optional[List[str]] = None
    notes: Optional[str] = None
    remediation_steps: Optional[List[str]] = None
    containment_actions: Optional[List[str]] = None
    recommendations: Optional[List[str]] = None
    business_impact: Optional[str] = None
    data_compromised: Optional[bool] = None


class AddTimelineEventRequest(BaseModel):
    event_type: str
    description: str
    actor: Optional[str] = None
    source_ip: Optional[str] = None


class AssignIncidentRequest(BaseModel):
    analyst_id: str
    analyst_name: str


@router.get("")
async def list_incidents(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    status: Optional[str] = None,
    severity: Optional[str] = None,
    _: dict = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    query = {}
    if status:   query["status"] = status
    if severity: query["severity"] = severity
    total = await db.incidents.count_documents(query)
    skip = (page - 1) * page_size
    cursor = db.incidents.find(query).sort("created_at", -1).skip(skip).limit(page_size)
    items = await cursor.to_list(page_size)
    for i in items:
        i["_id"] = str(i["_id"])
    return {"items": items, "total": total, "page": page, "page_size": page_size}


@router.post("", status_code=201)
async def create_incident(
    body: CreateIncidentRequest,
    current_user: dict = Depends(require_role(UserRole.ADMIN, UserRole.SOC_ANALYST, UserRole.INCIDENT_RESPONDER)),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    incident_type = body.incident_type.lower().replace(" ", "_")
    playbook = PLAYBOOKS.get(incident_type, PLAYBOOKS.get("malware"))

    doc = {
        "incident_id": _generate_incident_id(),
        "title": body.title,
        "description": body.description,
        "severity": body.severity,
        "status": "open",
        "incident_type": body.incident_type,
        "attack_vector": body.attack_vector,
        "affected_systems": body.affected_systems,
        "affected_users": body.affected_users,
        "alert_ids": body.alert_ids,
        "mitre_techniques": [],
        "lead_analyst_id": current_user["_id"],
        "lead_analyst_name": current_user["full_name"],
        "team_members": [current_user["_id"]],
        "timeline": [{
            "timestamp": datetime.utcnow(),
            "event_type": "incident_created",
            "description": f"Incident created by {current_user['full_name']}",
            "actor": current_user["full_name"],
        }],
        "notes": "",
        "investigation_notes": [],
        "evidence": [],
        "playbook_used": playbook["name"] if playbook else None,
        "remediation_steps": playbook["steps"] if playbook else [],
        "containment_actions": [],
        "recommendations": [],
        "impact_assessment": None,
        "business_impact": None,
        "data_compromised": False,
        "created_at": datetime.utcnow(),
        "updated_at": datetime.utcnow(),
        "detected_at": datetime.utcnow(),
    }

    # Link alerts → incident
    for alert_id in body.alert_ids:
        await db.alerts.update_one(
            {"$or": [{"alert_id": alert_id}, {"_id": ObjectId(alert_id) if len(alert_id) == 24 else None}]},
            {"$set": {"incident_id": doc["incident_id"], "status": "investigating"}},
        )

    result = await db.incidents.insert_one(doc)
    return {"message": "Incident created", "incident_id": doc["incident_id"], "id": str(result.inserted_id)}


@router.get("/{incident_id}")
async def get_incident(
    incident_id: str,
    _: dict = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    incident = await db.incidents.find_one({
        "$or": [
            {"incident_id": incident_id},
            {"_id": ObjectId(incident_id) if len(incident_id) == 24 else None},
        ]
    })
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    incident["_id"] = str(incident["_id"])
    return incident


@router.put("/{incident_id}")
async def update_incident(
    incident_id: str,
    body: UpdateIncidentRequest,
    current_user: dict = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    update_data = body.model_dump(exclude_none=True)
    update_data["updated_at"] = datetime.utcnow()

    # Status-specific timestamps
    if body.status == "contained":
        update_data["contained_at"] = datetime.utcnow()
    elif body.status in ("resolved",):
        update_data["resolved_at"] = datetime.utcnow()
    elif body.status == "closed":
        update_data["closed_at"] = datetime.utcnow()

    result = await db.incidents.update_one(
        {"$or": [
            {"incident_id": incident_id},
            {"_id": ObjectId(incident_id) if len(incident_id) == 24 else None},
        ]},
        {"$set": update_data},
    )
    if result.modified_count == 0:
        raise HTTPException(status_code=404, detail="Incident not found")
    return {"message": "Incident updated"}


@router.post("/{incident_id}/timeline")
async def add_timeline_event(
    incident_id: str,
    body: AddTimelineEventRequest,
    current_user: dict = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    event = {
        "timestamp": datetime.utcnow(),
        "event_type": body.event_type,
        "description": body.description,
        "actor": body.actor or current_user["full_name"],
        "source_ip": body.source_ip,
    }
    result = await db.incidents.update_one(
        {"$or": [
            {"incident_id": incident_id},
            {"_id": ObjectId(incident_id) if len(incident_id) == 24 else None},
        ]},
        {"$push": {"timeline": event}, "$set": {"updated_at": datetime.utcnow()}},
    )
    if result.modified_count == 0:
        raise HTTPException(status_code=404, detail="Incident not found")
    return {"message": "Timeline event added"}


@router.put("/{incident_id}/assign")
async def assign_incident(
    incident_id: str,
    body: AssignIncidentRequest,
    current_user: dict = Depends(require_role(UserRole.ADMIN, UserRole.SOC_ANALYST)),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    result = await db.incidents.update_one(
        {"$or": [
            {"incident_id": incident_id},
            {"_id": ObjectId(incident_id) if len(incident_id) == 24 else None},
        ]},
        {"$set": {
            "lead_analyst_id": body.analyst_id,
            "lead_analyst_name": body.analyst_name,
            "status": "in_progress",
            "updated_at": datetime.utcnow(),
        }},
    )
    if result.modified_count == 0:
        raise HTTPException(status_code=404, detail="Incident not found")
    return {"message": f"Incident assigned to {body.analyst_name}"}


@router.get("/{incident_id}/playbook")
async def get_playbook(
    incident_id: str,
    _: dict = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    incident = await db.incidents.find_one(
        {"$or": [
            {"incident_id": incident_id},
            {"_id": ObjectId(incident_id) if len(incident_id) == 24 else None},
        ]},
        {"incident_type": 1},
    )
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    inc_type = incident.get("incident_type", "").lower().replace(" ", "_")
    playbook = PLAYBOOKS.get(inc_type, {
        "name": "Generic Incident Response Playbook",
        "steps": [
            "Identify scope and impact",
            "Contain the threat",
            "Collect evidence",
            "Eradicate root cause",
            "Recover and restore",
            "Document lessons learned",
        ],
        "mitre_techniques": [],
    })
    return playbook
