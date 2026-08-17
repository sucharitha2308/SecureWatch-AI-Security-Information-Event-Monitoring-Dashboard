"""
SecureWatch AI - FastAPI Application Entry Point
"""
import time
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from loguru import logger

from app.core.config import settings
from app.core.database import connect_to_mongo, close_mongo_connection
from app.core.logging import setup_logging
from app.security.validators import SECURITY_HEADERS

# ── Routes ────────────────────────────────────────────────────────────────────
from app.api.routes.auth import router as auth_router
from app.api.routes.dashboard import router as dashboard_router
from app.api.routes.logs import router as logs_router
from app.api.routes.alerts import router as alerts_router
from app.api.routes.incidents import router as incidents_router
from app.api.routes.threats import router as threats_router
from app.api.routes.ml import router as ml_router
from app.api.routes.reports import router as reports_router
from app.api.routes.search import router as search_router


# ── Rate Limiter ──────────────────────────────────────────────────────────────
limiter = Limiter(key_func=get_remote_address)


# ── Lifespan ──────────────────────────────────────────────────────────────────
@asynccontextmanager
async def lifespan(app: FastAPI):
    setup_logging()
    logger.info("=" * 60)
    logger.info(f"  {settings.APP_NAME} v{settings.APP_VERSION} starting...")
    logger.info(f"  Environment: {settings.APP_ENV}")
    logger.info("=" * 60)

    await connect_to_mongo()

    # Seed initial data
    from app.core.database import get_database
    from app.services.threat_intel_service import seed_threat_intel
    from app.security.auth import hash_password
    from app.models.user import UserStatus
    from datetime import datetime

    db = get_database()

    # Seed threat intel
    await seed_threat_intel(db)

    # Create default admin if not exists
    admin = await db.users.find_one({"username": settings.ADMIN_USERNAME})
    if not admin:
        await db.users.insert_one({
            "username": settings.ADMIN_USERNAME,
            "email": settings.ADMIN_EMAIL,
            "full_name": "System Administrator",
            "hashed_password": hash_password(settings.ADMIN_PASSWORD),
            "role": "admin",
            "status": UserStatus.ACTIVE.value,
            "is_active": True,
            "is_verified": True,
            "department": "Security Operations",
            "failed_login_attempts": 0,
            "permissions": ["read:all", "write:all", "delete:all", "manage:users"],
            "preferences": {"theme": "dark", "notifications_enabled": True, "email_alerts": True, "sound_alerts": True},
            "created_at": datetime.utcnow(),
            "updated_at": datetime.utcnow(),
        })
        logger.success(f"Default admin account created: {settings.ADMIN_USERNAME}")

    logger.success("SecureWatch AI is ready")
    yield

    await close_mongo_connection()
    logger.info("SecureWatch AI shutdown complete")


# ── App Instance ──────────────────────────────────────────────────────────────
app = FastAPI(
    title=settings.APP_NAME,
    description=(
        "Enterprise SIEM Dashboard — Real-time security monitoring, "
        "threat detection, incident response, and analytics platform."
    ),
    version=settings.APP_VERSION,
    docs_url=f"{settings.API_V1_PREFIX}/docs" if settings.DEBUG else None,
    redoc_url=f"{settings.API_V1_PREFIX}/redoc" if settings.DEBUG else None,
    lifespan=lifespan,
)

# ── Rate Limiting ─────────────────────────────────────────────────────────────
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# ── CORS ──────────────────────────────────────────────────────────────────────
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"],
    allow_headers=["*"],
    expose_headers=["X-Total-Count", "X-Request-ID"],
)


# ── Security Headers Middleware ───────────────────────────────────────────────
@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    start = time.time()
    response = await call_next(request)
    process_time = time.time() - start

    for header, value in SECURITY_HEADERS.items():
        response.headers[header] = value
    response.headers["X-Process-Time"] = str(round(process_time * 1000, 2))
    response.headers["X-App-Version"] = settings.APP_VERSION
    return response


# ── Request Logging Middleware ────────────────────────────────────────────────
@app.middleware("http")
async def log_requests(request: Request, call_next):
    logger.debug(f"{request.method} {request.url.path}")
    response = await call_next(request)
    if response.status_code >= 400:
        logger.warning(f"{request.method} {request.url.path} -> {response.status_code}")
    return response


# ── Global Exception Handler ──────────────────────────────────────────────────
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.error(f"Unhandled exception: {exc}", exc_info=True)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"success": False, "message": "Internal server error", "detail": str(exc) if settings.DEBUG else "An unexpected error occurred"},
    )


# ── Register Routers ──────────────────────────────────────────────────────────
prefix = settings.API_V1_PREFIX
app.include_router(auth_router,       prefix=prefix)
app.include_router(dashboard_router,  prefix=prefix)
app.include_router(logs_router,       prefix=prefix)
app.include_router(alerts_router,     prefix=prefix)
app.include_router(incidents_router,  prefix=prefix)
app.include_router(threats_router,    prefix=prefix)
app.include_router(ml_router,         prefix=prefix)
app.include_router(reports_router,    prefix=prefix)
app.include_router(search_router,     prefix=prefix)


# ── Health Check ──────────────────────────────────────────────────────────────
@app.get("/health", tags=["System"])
async def health_check():
    return {
        "status": "healthy",
        "app": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "environment": settings.APP_ENV,
    }


@app.get("/", tags=["System"])
async def root():
    return {
        "message": f"Welcome to {settings.APP_NAME}",
        "version": settings.APP_VERSION,
        "docs": f"{settings.API_V1_PREFIX}/docs",
    }
