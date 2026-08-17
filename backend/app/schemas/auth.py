"""
SecureWatch AI - Authentication Schemas (Request/Response)
"""
from pydantic import BaseModel, EmailStr, Field, validator
from typing import Optional, List
from datetime import datetime
from app.models.user import UserRole, UserStatus
from app.security.validators import validate_password, validate_username


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    password: str = Field(..., min_length=8, max_length=128)
    remember_me: bool = False


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    email: EmailStr
    full_name: str = Field(..., min_length=2, max_length=100)
    password: str = Field(..., min_length=8, max_length=128)
    role: UserRole = UserRole.VIEWER
    department: Optional[str] = None

    @validator("username")
    def username_valid(cls, v):
        if not validate_username(v):
            raise ValueError("Username must be 3-50 alphanumeric chars, underscores or hyphens")
        return v

    @validator("password")
    def password_valid(cls, v):
        if not validate_password(v):
            raise ValueError(
                "Password must be 8-128 chars with uppercase, lowercase, digit and special char"
            )
        return v


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    user: "UserPublic"


class RefreshTokenRequest(BaseModel):
    refresh_token: str


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str = Field(..., min_length=8, max_length=128)

    @validator("new_password")
    def password_valid(cls, v):
        if not validate_password(v):
            raise ValueError("Password does not meet complexity requirements")
        return v


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ResetPasswordRequest(BaseModel):
    token: str
    new_password: str = Field(..., min_length=8, max_length=128)

    @validator("new_password")
    def password_valid(cls, v):
        if not validate_password(v):
            raise ValueError("Password does not meet complexity requirements")
        return v


class UserPublic(BaseModel):
    id: str
    username: str
    email: str
    full_name: str
    role: UserRole
    status: UserStatus
    is_active: bool
    department: Optional[str] = None
    avatar: Optional[str] = None
    last_login: Optional[datetime] = None
    permissions: List[str] = []
    preferences: dict = {}
    created_at: datetime

    class Config:
        use_enum_values = True


class UserUpdateRequest(BaseModel):
    full_name: Optional[str] = Field(None, min_length=2, max_length=100)
    email: Optional[EmailStr] = None
    department: Optional[str] = None
    phone: Optional[str] = None
    preferences: Optional[dict] = None
    avatar: Optional[str] = None


class CreateUserRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    email: EmailStr
    full_name: str = Field(..., min_length=2, max_length=100)
    password: str = Field(..., min_length=8, max_length=128)
    role: UserRole = UserRole.VIEWER
    department: Optional[str] = None
    is_active: bool = True

    @validator("username")
    def username_valid(cls, v):
        if not validate_username(v):
            raise ValueError("Invalid username format")
        return v

    @validator("password")
    def password_valid(cls, v):
        if not validate_password(v):
            raise ValueError("Password does not meet complexity requirements")
        return v
