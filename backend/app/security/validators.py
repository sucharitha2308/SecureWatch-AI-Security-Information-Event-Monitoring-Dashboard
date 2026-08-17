"""
SecureWatch AI - Input Validation & Security Utilities
OWASP-aligned input sanitization
"""
import re
import ipaddress
from typing import Optional
from fastapi import HTTPException, status


# ── Password Validation ───────────────────────────────────────────────────────
PASSWORD_MIN_LENGTH = 8
PASSWORD_PATTERN = re.compile(
    r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&\-_#^])[A-Za-z\d@$!%*?&\-_#^]{8,128}$"
)


def validate_password(password: str) -> bool:
    """
    Validate password meets complexity requirements:
    - Minimum 8 characters, maximum 128
    - At least one uppercase, lowercase, digit, and special character
    """
    return bool(PASSWORD_PATTERN.match(password))


def validate_email(email: str) -> bool:
    """Basic email format validation."""
    pattern = re.compile(r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$")
    return bool(pattern.match(email)) and len(email) <= 254


def validate_ip_address(ip: str) -> bool:
    """Validate IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def validate_username(username: str) -> bool:
    """
    Validate username:
    - 3-50 characters
    - alphanumeric, underscores, hyphens only
    """
    pattern = re.compile(r"^[a-zA-Z0-9_\-]{3,50}$")
    return bool(pattern.match(username))


def sanitize_string(value: str, max_length: int = 500) -> str:
    """Remove potentially dangerous characters from string input."""
    if not value:
        return ""
    # Remove null bytes
    value = value.replace("\x00", "")
    # Truncate to max length
    value = value[:max_length]
    # Strip leading/trailing whitespace
    return value.strip()


def sanitize_search_query(query: str) -> str:
    """Sanitize search input to prevent injection attacks."""
    # Remove MongoDB operators and regex special chars
    dangerous = ["$", "{", "}", "\\", "/"]
    for char in dangerous:
        query = query.replace(char, "")
    return sanitize_string(query, max_length=200)


def validate_port(port: int) -> bool:
    """Validate TCP/UDP port range."""
    return 0 <= port <= 65535


# ── Security Headers ──────────────────────────────────────────────────────────
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "X-XSS-Protection": "1; mode=block",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' 'unsafe-eval'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: https:; "
        "connect-src 'self' ws: wss:;"
    ),
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
}


def raise_if_invalid_password(password: str):
    if not validate_password(password):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                "Password must be 8-128 characters and contain at least one uppercase "
                "letter, lowercase letter, digit, and special character (@$!%*?&-_#^)"
            ),
        )
