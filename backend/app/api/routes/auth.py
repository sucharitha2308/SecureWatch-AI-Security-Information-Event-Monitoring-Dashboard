"""
SecureWatch AI - Authentication Routes
POST /auth/login, /auth/register, /auth/refresh, /auth/logout, etc.
"""
from datetime import datetime, timedelta
from fastapi import APIRouter, Depends, HTTPException, status, Request
from motor.motor_asyncio import AsyncIOMotorDatabase
from bson import ObjectId
from loguru import logger

from app.core.database import get_database
from app.core.config import settings
from app.schemas.auth import (
    LoginRequest, RegisterRequest, TokenResponse,
    RefreshTokenRequest, ChangePasswordRequest,
    ForgotPasswordRequest, ResetPasswordRequest,
    UserPublic, UserUpdateRequest, CreateUserRequest,
)
from app.security.auth import (
    hash_password, verify_password,
    create_access_token, create_refresh_token,
    decode_token, get_current_user,
    require_role, get_user_permissions,
)
from app.models.user import UserRole, UserStatus

router = APIRouter(prefix="/auth", tags=["Authentication"])

MAX_FAILED_ATTEMPTS = 5
LOCK_DURATION_MINUTES = 30


def _user_to_public(user: dict) -> dict:
    return {
        "id": str(user["_id"]),
        "username": user["username"],
        "email": user["email"],
        "full_name": user["full_name"],
        "role": user["role"],
        "status": user.get("status", "active"),
        "is_active": user.get("is_active", True),
        "department": user.get("department"),
        "avatar": user.get("avatar"),
        "last_login": user.get("last_login"),
        "permissions": get_user_permissions(user.get("role", "viewer")),
        "preferences": user.get("preferences", {}),
        "created_at": user.get("created_at", datetime.utcnow()),
    }


async def _write_audit(db, user_id: str, action: str, details: str, ip: str):
    await db.audit_logs.insert_one({
        "user_id": user_id,
        "action": action,
        "details": details,
        "ip_address": ip,
        "timestamp": datetime.utcnow(),
    })


@router.post("/login", response_model=TokenResponse)
async def login(
    request: Request,
    body: LoginRequest,
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    client_ip = request.client.host if request.client else "unknown"

    # Find user by username or email
    user = await db.users.find_one({
        "$or": [
            {"username": body.username},
            {"email": body.username},
        ]
    })

    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )

    # Check account lock
    locked_until = user.get("locked_until")
    if locked_until and isinstance(locked_until, datetime) and locked_until > datetime.utcnow():
        mins_left = int((locked_until - datetime.utcnow()).seconds / 60)
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail=f"Account locked. Try again in {mins_left} minutes.",
        )

    # Verify password
    if not verify_password(body.password, user["hashed_password"]):
        # Increment failed attempts
        new_attempts = user.get("failed_login_attempts", 0) + 1
        update = {"failed_login_attempts": new_attempts, "updated_at": datetime.utcnow()}
        if new_attempts >= MAX_FAILED_ATTEMPTS:
            update["locked_until"] = datetime.utcnow() + timedelta(minutes=LOCK_DURATION_MINUTES)
            update["status"] = UserStatus.LOCKED.value
            logger.warning(f"Account locked after {new_attempts} failed attempts: {user['username']}")
        await db.users.update_one({"_id": user["_id"]}, {"$set": update})
        await _write_audit(db, str(user["_id"]), "LOGIN_FAILED", "Invalid password", client_ip)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    if not user.get("is_active", True):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account inactive")

    # Successful login — reset failed attempts
    user_id = str(user["_id"])
    token_data = {"sub": user_id, "role": user["role"], "username": user["username"]}
    access_token = create_access_token(token_data)
    refresh_token = create_refresh_token({"sub": user_id})

    await db.users.update_one(
        {"_id": user["_id"]},
        {"$set": {
            "failed_login_attempts": 0,
            "last_login": datetime.utcnow(),
            "last_login_ip": client_ip,
            "refresh_token": refresh_token,
            "status": UserStatus.ACTIVE.value,
            "locked_until": None,
            "updated_at": datetime.utcnow(),
        }},
    )

    await _write_audit(db, user_id, "LOGIN_SUCCESS", "Successful login", client_ip)
    logger.info(f"User logged in: {user['username']} from {client_ip}")

    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "expires_in": settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        "user": _user_to_public(user),
    }


@router.post("/register", status_code=status.HTTP_201_CREATED)
async def register(
    body: RegisterRequest,
    current_user: dict = Depends(require_role(UserRole.ADMIN)),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    """Admin-only: register a new SOC user."""
    existing = await db.users.find_one({
        "$or": [{"username": body.username}, {"email": body.email}]
    })
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username or email already exists",
        )

    user_doc = {
        "username": body.username,
        "email": body.email,
        "full_name": body.full_name,
        "hashed_password": hash_password(body.password),
        "role": body.role.value if hasattr(body.role, "value") else body.role,
        "status": UserStatus.ACTIVE.value,
        "is_active": True,
        "is_verified": True,
        "department": body.department,
        "failed_login_attempts": 0,
        "permissions": get_user_permissions(body.role),
        "preferences": {"theme": "dark", "notifications_enabled": True, "email_alerts": True, "sound_alerts": True},
        "created_at": datetime.utcnow(),
        "updated_at": datetime.utcnow(),
    }
    result = await db.users.insert_one(user_doc)
    logger.info(f"New user registered: {body.username} (role: {body.role}) by {current_user['username']}")
    return {"message": "User created successfully", "user_id": str(result.inserted_id)}


@router.post("/refresh")
async def refresh_token(
    body: RefreshTokenRequest,
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    payload = decode_token(body.refresh_token)
    if payload.get("type") != "refresh":
        raise HTTPException(status_code=401, detail="Invalid refresh token")

    user = await db.users.find_one({"_id": ObjectId(payload["sub"])})
    if not user or user.get("refresh_token") != body.refresh_token:
        raise HTTPException(status_code=401, detail="Refresh token revoked or invalid")

    user_id = str(user["_id"])
    token_data = {"sub": user_id, "role": user["role"], "username": user["username"]}
    new_access = create_access_token(token_data)
    new_refresh = create_refresh_token({"sub": user_id})

    await db.users.update_one(
        {"_id": user["_id"]},
        {"$set": {"refresh_token": new_refresh, "updated_at": datetime.utcnow()}},
    )

    return {
        "access_token": new_access,
        "refresh_token": new_refresh,
        "token_type": "bearer",
        "expires_in": settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    }


@router.post("/logout")
async def logout(
    current_user: dict = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    await db.users.update_one(
        {"_id": ObjectId(current_user["_id"])},
        {"$set": {"refresh_token": None, "updated_at": datetime.utcnow()}},
    )
    return {"message": "Logged out successfully"}


@router.get("/me", response_model=UserPublic)
async def get_me(current_user: dict = Depends(get_current_user)):
    return _user_to_public(current_user)


@router.put("/me")
async def update_me(
    body: UserUpdateRequest,
    current_user: dict = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    update_data = body.model_dump(exclude_none=True)
    update_data["updated_at"] = datetime.utcnow()
    await db.users.update_one({"_id": ObjectId(current_user["_id"])}, {"$set": update_data})
    return {"message": "Profile updated successfully"}


@router.post("/change-password")
async def change_password(
    body: ChangePasswordRequest,
    current_user: dict = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    if not verify_password(body.current_password, current_user["hashed_password"]):
        raise HTTPException(status_code=400, detail="Current password is incorrect")

    new_hash = hash_password(body.new_password)
    await db.users.update_one(
        {"_id": ObjectId(current_user["_id"])},
        {"$set": {
            "hashed_password": new_hash,
            "password_changed_at": datetime.utcnow(),
            "updated_at": datetime.utcnow(),
        }},
    )
    return {"message": "Password changed successfully"}


# ── User Management (Admin) ───────────────────────────────────────────────────
@router.get("/users")
async def list_users(
    page: int = 1,
    page_size: int = 20,
    current_user: dict = Depends(require_role(UserRole.ADMIN)),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    skip = (page - 1) * page_size
    total = await db.users.count_documents({})
    cursor = db.users.find({}, {"hashed_password": 0, "refresh_token": 0}).skip(skip).limit(page_size)
    users = await cursor.to_list(page_size)
    for u in users:
        u["_id"] = str(u["_id"])
    return {"items": users, "total": total, "page": page, "page_size": page_size}


@router.post("/users")
async def create_user(
    body: CreateUserRequest,
    current_user: dict = Depends(require_role(UserRole.ADMIN)),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    existing = await db.users.find_one({
        "$or": [{"username": body.username}, {"email": body.email}]
    })
    if existing:
        raise HTTPException(status_code=409, detail="Username or email already exists")

    user_doc = {
        "username": body.username,
        "email": body.email,
        "full_name": body.full_name,
        "hashed_password": hash_password(body.password),
        "role": body.role.value if hasattr(body.role, "value") else body.role,
        "status": UserStatus.ACTIVE.value,
        "is_active": body.is_active,
        "is_verified": True,
        "department": body.department,
        "failed_login_attempts": 0,
        "permissions": get_user_permissions(body.role),
        "preferences": {"theme": "dark", "notifications_enabled": True},
        "created_at": datetime.utcnow(),
        "updated_at": datetime.utcnow(),
    }
    result = await db.users.insert_one(user_doc)
    return {"message": "User created", "user_id": str(result.inserted_id)}


@router.put("/users/{user_id}/role")
async def update_user_role(
    user_id: str,
    role: UserRole,
    current_user: dict = Depends(require_role(UserRole.ADMIN)),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    result = await db.users.update_one(
        {"_id": ObjectId(user_id)},
        {"$set": {"role": role.value, "updated_at": datetime.utcnow()}},
    )
    if result.modified_count == 0:
        raise HTTPException(status_code=404, detail="User not found")
    return {"message": "Role updated"}


@router.put("/users/{user_id}/status")
async def update_user_status(
    user_id: str,
    is_active: bool,
    current_user: dict = Depends(require_role(UserRole.ADMIN)),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    result = await db.users.update_one(
        {"_id": ObjectId(user_id)},
        {"$set": {
            "is_active": is_active,
            "status": UserStatus.ACTIVE.value if is_active else UserStatus.INACTIVE.value,
            "updated_at": datetime.utcnow(),
        }},
    )
    if result.modified_count == 0:
        raise HTTPException(status_code=404, detail="User not found")
    return {"message": "User status updated"}


@router.delete("/users/{user_id}")
async def delete_user(
    user_id: str,
    current_user: dict = Depends(require_role(UserRole.ADMIN)),
    db: AsyncIOMotorDatabase = Depends(get_database),
):
    if user_id == current_user["_id"]:
        raise HTTPException(status_code=400, detail="Cannot delete your own account")
    result = await db.users.delete_one({"_id": ObjectId(user_id)})
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="User not found")
    return {"message": "User deleted"}
