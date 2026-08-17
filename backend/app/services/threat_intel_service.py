"""
SecureWatch AI - Threat Intelligence Service
IP reputation checks, malicious domain detection, TOR node detection
"""
import asyncio
import ipaddress
from datetime import datetime, timedelta
from typing import Optional, Dict, Any, List
import httpx
from loguru import logger
from motor.motor_asyncio import AsyncIOMotorDatabase
from app.core.config import settings


# ── Known Malicious IP Seed Data ──────────────────────────────────────────────
SEED_MALICIOUS_IPS = [
    {"ip": "185.220.101.45", "category": "tor_exit", "threat_score": 95, "description": "TOR Exit Node"},
    {"ip": "194.165.16.11",  "category": "scanner",  "threat_score": 88, "description": "Known Port Scanner"},
    {"ip": "45.142.212.100", "category": "botnet",   "threat_score": 92, "description": "Botnet C2 Server"},
    {"ip": "89.248.167.131", "category": "scanner",  "threat_score": 85, "description": "Shodan Mass Scanner"},
    {"ip": "80.82.77.139",   "category": "scanner",  "threat_score": 82, "description": "Rapid7 Scanner"},
    {"ip": "193.56.255.179", "category": "malware",  "threat_score": 97, "description": "Malware Distribution"},
    {"ip": "5.188.86.172",   "category": "botnet",   "threat_score": 91, "description": "Mirai Botnet"},
    {"ip": "146.190.62.39",  "category": "malware",  "threat_score": 89, "description": "Cobalt Strike C2"},
    {"ip": "185.156.73.134", "category": "ransomware","threat_score": 98, "description": "Ransomware C2"},
    {"ip": "192.241.234.187","category": "phishing", "threat_score": 87, "description": "Phishing Infrastructure"},
    {"ip": "62.233.50.11",   "category": "spam",     "threat_score": 75, "description": "Spam Source"},
    {"ip": "91.92.109.210",  "category": "apt",      "threat_score": 99, "description": "APT Group Infrastructure"},
    {"ip": "45.33.32.156",   "category": "scanner",  "threat_score": 70, "description": "Nmap Online Scanner"},
    {"ip": "142.93.204.250", "category": "botnet",   "threat_score": 88, "description": "DDoS Botnet Node"},
    {"ip": "198.199.119.0",  "category": "proxy",    "threat_score": 65, "description": "Open Proxy"},
    {"ip": "159.89.119.14",  "category": "malware",  "threat_score": 93, "description": "Emotet Distribution"},
    {"ip": "104.21.14.110",  "category": "phishing", "threat_score": 80, "description": "Phishing Site"},
    {"ip": "185.234.218.41", "category": "tor_exit", "threat_score": 90, "description": "TOR Exit Node"},
    {"ip": "207.154.238.81", "category": "botnet",   "threat_score": 86, "description": "IRC Botnet"},
    {"ip": "77.247.181.165", "category": "tor_exit", "threat_score": 94, "description": "TOR Exit Node"},
]

MALICIOUS_DOMAINS = [
    "malware-host.ru", "phishing-paypal.tk", "ransomware-c2.onion",
    "botnet-controller.xyz", "evil-domain.biz", "credential-harvest.ml",
    "fake-microsoft-login.cf", "trojan-dropper.top",
]

CACHE_TTL_HOURS = 24


async def seed_threat_intel(db: AsyncIOMotorDatabase):
    """Populate initial threat intelligence data."""
    count = await db.threat_intel.count_documents({})
    if count > 0:
        return

    docs = []
    for entry in SEED_MALICIOUS_IPS:
        doc = {
            "ip_address": entry["ip"],
            "threat_score": entry["threat_score"],
            "confidence": 85.0,
            "is_malicious": True,
            "is_tor_exit": entry["category"] == "tor_exit",
            "is_vpn": entry["category"] == "vpn",
            "is_proxy": entry["category"] == "proxy",
            "categories": [entry["category"]],
            "tags": [entry["category"], "known_bad"],
            "country": _guess_country(entry["ip"]),
            "abuseipdb_score": entry["threat_score"],
            "total_reports": entry["threat_score"] // 5,
            "last_reported": datetime.utcnow() - timedelta(hours=1),
            "report_sources": ["SecureWatch-Seed", "AbuseIPDB"],
            "description": entry["description"],
            "first_seen": datetime.utcnow() - timedelta(days=30),
            "last_seen": datetime.utcnow(),
            "cached_at": datetime.utcnow(),
            "cache_expires": datetime.utcnow() + timedelta(hours=CACHE_TTL_HOURS),
        }
        docs.append(doc)

    if docs:
        try:
            await db.threat_intel.insert_many(docs, ordered=False)
            logger.success(f"Seeded {len(docs)} threat intelligence records")
        except Exception as e:
            logger.warning(f"Threat intel seeding (some may already exist): {e}")


def _guess_country(ip: str) -> str:
    """Rough geolocation for seed data (demo purposes)."""
    first_octet = int(ip.split(".")[0])
    country_map = {
        range(1, 50): "United States",
        range(50, 100): "China",
        range(100, 150): "Russia",
        range(150, 200): "Germany",
        range(200, 256): "Brazil",
    }
    for r, country in country_map.items():
        if first_octet in r:
            return country
    return "Unknown"


def _is_private_ip(ip: str) -> bool:
    """Check if IP is RFC1918 private."""
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


async def check_ip_reputation(
    db: AsyncIOMotorDatabase, ip: str
) -> Dict[str, Any]:
    """
    Check IP reputation from cached data, seed list, and optionally external APIs.
    Returns a threat intelligence report.
    """
    if _is_private_ip(ip):
        return {
            "ip_address": ip,
            "is_malicious": False,
            "threat_score": 0,
            "confidence": 100,
            "categories": [],
            "tags": ["private_ip", "rfc1918"],
            "description": "Private/Internal IP address",
            "is_private": True,
        }

    # Check cache
    cached = await db.threat_intel.find_one({
        "ip_address": ip,
        "cache_expires": {"$gt": datetime.utcnow()},
    })
    if cached:
        cached["_id"] = str(cached["_id"])
        cached["from_cache"] = True
        return cached

    # Check seed list / existing records
    existing = await db.threat_intel.find_one({"ip_address": ip})
    if existing:
        existing["_id"] = str(existing["_id"])
        return existing

    # Query external APIs (if configured)
    result = await _query_external_apis(ip)

    # Store in database
    doc = {
        "ip_address": ip,
        "threat_score": result.get("threat_score", 0),
        "confidence": result.get("confidence", 50),
        "is_malicious": result.get("threat_score", 0) >= 70,
        "is_tor_exit": result.get("is_tor_exit", False),
        "is_vpn": result.get("is_vpn", False),
        "is_proxy": result.get("is_proxy", False),
        "categories": result.get("categories", []),
        "tags": result.get("tags", []),
        "country": result.get("country", "Unknown"),
        "abuseipdb_score": result.get("abuseipdb_score"),
        "virustotal_score": result.get("virustotal_score"),
        "total_reports": result.get("total_reports", 0),
        "last_reported": result.get("last_reported"),
        "report_sources": result.get("report_sources", []),
        "first_seen": datetime.utcnow(),
        "last_seen": datetime.utcnow(),
        "cached_at": datetime.utcnow(),
        "cache_expires": datetime.utcnow() + timedelta(hours=CACHE_TTL_HOURS),
    }

    try:
        await db.threat_intel.update_one(
            {"ip_address": ip},
            {"$set": doc},
            upsert=True,
        )
    except Exception as e:
        logger.warning(f"Failed to cache threat intel for {ip}: {e}")

    return doc


async def _query_external_apis(ip: str) -> Dict[str, Any]:
    """Query external threat intel APIs (AbuseIPDB, VirusTotal)."""
    result = {
        "threat_score": 0,
        "confidence": 30,
        "categories": [],
        "tags": [],
        "report_sources": [],
        "total_reports": 0,
    }

    # AbuseIPDB
    if settings.ABUSEIPDB_API_KEY:
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    params={"ipAddress": ip, "maxAgeInDays": 90},
                    headers={"Key": settings.ABUSEIPDB_API_KEY, "Accept": "application/json"},
                )
                if resp.status_code == 200:
                    data = resp.json().get("data", {})
                    score = data.get("abuseConfidenceScore", 0)
                    result["abuseipdb_score"] = score
                    result["threat_score"] = max(result["threat_score"], score)
                    result["total_reports"] = data.get("totalReports", 0)
                    result["country"] = data.get("countryCode", "Unknown")
                    result["isp"] = data.get("isp", "")
                    result["confidence"] = max(result["confidence"], 70)
                    result["report_sources"].append("AbuseIPDB")
                    if score >= 70:
                        result["tags"].append("abusive_ip")
                        result["categories"].append("malware")
        except Exception as e:
            logger.debug(f"AbuseIPDB query failed for {ip}: {e}")

    # VirusTotal
    if settings.VIRUSTOTAL_API_KEY:
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.get(
                    f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                    headers={"x-apikey": settings.VIRUSTOTAL_API_KEY},
                )
                if resp.status_code == 200:
                    data = resp.json().get("data", {}).get("attributes", {})
                    stats = data.get("last_analysis_stats", {})
                    malicious = stats.get("malicious", 0)
                    total = sum(stats.values()) or 1
                    vt_score = (malicious / total) * 100
                    result["virustotal_score"] = vt_score
                    result["threat_score"] = max(result["threat_score"], vt_score)
                    result["report_sources"].append("VirusTotal")
        except Exception as e:
            logger.debug(f"VirusTotal query failed for {ip}: {e}")

    return result


async def get_top_malicious_ips(
    db: AsyncIOMotorDatabase, limit: int = 10
) -> List[Dict]:
    """Return top malicious IPs by threat score."""
    cursor = db.threat_intel.find(
        {"is_malicious": True}
    ).sort("threat_score", -1).limit(limit)
    results = await cursor.to_list(limit)
    for r in results:
        r["_id"] = str(r["_id"])
    return results


async def get_threat_stats(db: AsyncIOMotorDatabase) -> Dict[str, Any]:
    """Return threat intelligence statistics."""
    total = await db.threat_intel.count_documents({})
    malicious = await db.threat_intel.count_documents({"is_malicious": True})
    tor = await db.threat_intel.count_documents({"is_tor_exit": True})
    high_risk = await db.threat_intel.count_documents({"threat_score": {"$gte": 80}})

    return {
        "total_tracked": total,
        "malicious_ips": malicious,
        "tor_exits": tor,
        "high_risk": high_risk,
        "clean_ips": total - malicious,
    }
