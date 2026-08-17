"""
SecureWatch AI - Logging Configuration
Structured logging using Loguru
"""
import sys
import os
from loguru import logger
from app.core.config import settings


def setup_logging():
    """Configure application-wide logging."""
    os.makedirs(os.path.dirname(settings.LOG_FILE), exist_ok=True)

    # Remove default handler
    logger.remove()

    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    # Console handler with colors
    logger.add(
        sys.stdout,
        colorize=True,
        format=(
            "<green>{time:YYYY-MM-DD HH:mm:ss}</green> | "
            "<level>{level: <8}</level> | "
            "<cyan>{name}</cyan>:<cyan>{function}</cyan>:<cyan>{line}</cyan> | "
            "<level>{message}</level>"
        ),
        level=settings.LOG_LEVEL,
    )

    # File handler with rotation
    logger.add(
        settings.LOG_FILE,
        rotation="10 MB",
        retention="30 days",
        compression="zip",
        format="{time:YYYY-MM-DD HH:mm:ss} | {level: <8} | {name}:{function}:{line} | {message}",
        level=settings.LOG_LEVEL,
        enqueue=True,
    )

    logger.info(f"Logging initialized — level: {settings.LOG_LEVEL}")
    return logger
