"""
SecureWatch AI - Database Connection Manager
Async MongoDB connection using Motor
"""
from motor.motor_asyncio import AsyncIOMotorClient, AsyncIOMotorDatabase
from typing import Optional
from loguru import logger
from app.core.config import settings


class DatabaseManager:
    client: Optional[AsyncIOMotorClient] = None
    database: Optional[AsyncIOMotorDatabase] = None


db_manager = DatabaseManager()


async def connect_to_mongo():
    """Initialize MongoDB connection on application startup."""
    logger.info(f"Connecting to MongoDB at {settings.MONGODB_URL}")
    try:
        db_manager.client = AsyncIOMotorClient(
            settings.MONGODB_URL,
            serverSelectionTimeoutMS=5000,
            maxPoolSize=50,
            minPoolSize=10,
        )
        db_manager.database = db_manager.client[settings.MONGODB_DB_NAME]
        # Verify connection
        await db_manager.client.admin.command("ping")
        logger.success(f"Connected to MongoDB — database: {settings.MONGODB_DB_NAME}")
        # Create indexes
        await create_indexes()
    except Exception as e:
        logger.error(f"Failed to connect to MongoDB: {e}")
        raise


async def close_mongo_connection():
    """Close MongoDB connection on application shutdown."""
    if db_manager.client:
        db_manager.client.close()
        logger.info("MongoDB connection closed")


async def create_indexes():
    """Create performance and uniqueness indexes."""
    db = db_manager.database
    try:
        # Users
        await db.users.create_index("email", unique=True)
        await db.users.create_index("username", unique=True)

        # Logs
        await db.logs.create_index([("timestamp", -1)])
        await db.logs.create_index("source_ip")
        await db.logs.create_index("event_type")
        await db.logs.create_index("severity")
        await db.logs.create_index("username")
        await db.logs.create_index("hostname")
        await db.logs.create_index([("timestamp", -1), ("severity", 1)])

        # Alerts
        await db.alerts.create_index([("timestamp", -1)])
        await db.alerts.create_index("severity")
        await db.alerts.create_index("status")
        await db.alerts.create_index("source_ip")
        await db.alerts.create_index("assigned_analyst")

        # Incidents
        await db.incidents.create_index([("created_at", -1)])
        await db.incidents.create_index("status")
        await db.incidents.create_index("severity")

        # Threat Intelligence
        await db.threat_intel.create_index("ip_address", unique=True)
        await db.threat_intel.create_index("threat_score")

        # Audit Logs
        await db.audit_logs.create_index([("timestamp", -1)])
        await db.audit_logs.create_index("user_id")
        await db.audit_logs.create_index("action")

        logger.success("Database indexes created successfully")
    except Exception as e:
        logger.warning(f"Index creation warning: {e}")


def get_database() -> AsyncIOMotorDatabase:
    """Dependency injection for database access."""
    return db_manager.database
