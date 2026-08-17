"""
SecureWatch AI - Authentication & Authorization
JWT token management, password hashing, RBAC
"""
from datetime import datetime, timedelta
from typing import Optional, Union
from jose import JWTError, jwt
import bcrypt
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, HTTPBearer, HTTPAuthorizationCredentials
from motor.motor_asyncio import AsyncIOMotorDatabase
from bson import ObjectId
from loguru import logger

from app.core.config import settings
from app.core.database import get_database
from app.models.user import UserRole


# ── OAuth2 Scheme ─────────────────────────────────────────────────────────────
oauth2_scheme = OAuth2PasswordBearer(tokenUrl=f"{settings.API_V1_PREFIX}/auth/login")
security_bearer = HTTPBearer(auto_error=False)

# ── Role Permissions Map ──────────────────────────────────────────────────────
ROLE_PERMISSIONS = {
    UserRole.ADMIN: [
        "read:all", "write:all", "delete:all",
        "manage:users", "manage:roles", "manage:settings",
        "view:logs", "write:logs", "delete:logs",
        "view:alerts", "write:alerts", "delete:alerts",
        "view:incidents", "write:incidents", "delete:incidents",
        "view:threats", "write:threats",
        "view:reports", "generate:reports",
        "view:ml", "train:ml",
        "view:audit", "view:dashboard",
    ],
    UserRole.SOC_ANALYST: [
        "view:logs", "write:logs",
        "view:alerts", "write:alerts",
        "view:incidents", "write:incidents",
        "view:threats",
        "view:reports", "generate:reports",
        "view:ml",
        "view:dashboard",
    ],
    UserRole.INCIDENT_RESPONDER: [
        "view:logs",
        "view:alerts", "write:alerts",
        "view:incidents", "write:incidents",
        "view:threats",
        "view:reports",
        "view:dashboard",
    ],
    UserRole.THREAT_HUNTER: [
        "view:logs", "write:logs",
        "view:alerts",
        "view:incidents",
        "view:threats", "write:threats",
        "view:ml",
        "view:reports",
        "view:dashboard",
    ],
    UserRole.VIEWER: [
        "view:logs",
        "view:alerts",
        "view:incidents",
        "view:threats",
        "view:dashboard",
    ],
}


def hash_password(password: str) -> str:
    """Hash a plain-text password using bcrypt."""
    pw_bytes = password.encode("utf-8")[:72]
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(pw_bytes, salt).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a password against its bcrypt hash."""
    try:
        pw_bytes = plain_password.encode("utf-8")[:72]
        return bcrypt.checkpw(pw_bytes, hashed_password.encode("utf-8"))
    except Exception:
        return False


def create_access_token(
    data: dict,
    expires_delta: Optional[timedelta] = None
) -> str:
    """Create a signed JWT access token."""
    to_encode = data.copy()
    expire = datetime.utcnow() + (
        expires_delta or timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    to_encode.update({"exp": expire, "type": "access"})
    return jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def create_refresh_token(data: dict) -> str:
    """Create a signed JWT refresh token with longer expiry."""
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    to_encode.update({"exp": expire, "type": "refresh"})
    return jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def decode_token(token: str) -> dict:
    """Decode and validate a JWT token."""
    try:
        payload = jwt.decode(
            token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM]
        )
        return payload
    except JWTError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )


async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security_bearer),
    db: AsyncIOMotorDatabase = Depends(get_database),
) -> dict:
    """Dependency: extract and validate the current user from JWT."""
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )

    if not credentials:
        raise credentials_exception

    token = credentials.credentials
    try:
        payload = jwt.decode(
            token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM]
        )
        user_id: str = payload.get("sub")
        token_type: str = payload.get("type")
        if user_id is None or token_type != "access":
            raise credentials_exception
    except JWTError:
        raise credentials_exception

    user = await db.users.find_one({"_id": ObjectId(user_id)})
    if user is None:
        raise credentials_exception

    if not user.get("is_active", False):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is inactive",
        )

    if user.get("status") == "locked":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is locked",
        )

    user["_id"] = str(user["_id"])
    return user


async def get_current_active_user(
    current_user: dict = Depends(get_current_user),
) -> dict:
    """Dependency: ensure user is active."""
    if not current_user.get("is_active"):
        raise HTTPException(status_code=400, detail="Inactive user")
    return current_user


def require_role(*roles: UserRole):
    """Dependency factory: restrict endpoint to specific roles."""
    async def role_checker(
        current_user: dict = Depends(get_current_user),
    ) -> dict:
        user_role = current_user.get("role")
        if user_role not in [r.value for r in roles]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied. Required roles: {[r.value for r in roles]}",
            )
        return current_user
    return role_checker


def require_permission(permission: str):
    """Dependency factory: restrict endpoint by permission string."""
    async def permission_checker(
        current_user: dict = Depends(get_current_user),
    ) -> dict:
        user_role = UserRole(current_user.get("role", "viewer"))
        allowed = ROLE_PERMISSIONS.get(user_role, [])
        if permission not in allowed and "write:all" not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission denied: {permission}",
            )
        return current_user
    return permission_checker


def get_user_permissions(role: str) -> list:
    """Return the list of permissions for a given role."""
    try:
        return ROLE_PERMISSIONS.get(UserRole(role), [])
    except ValueError:
        return []
