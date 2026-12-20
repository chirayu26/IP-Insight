"""Application configuration loaded from environment variables and defaults."""

from __future__ import annotations

import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


def _resolve_db_path(raw_path: str | None) -> str:
    """Resolve database path relative to the project root unless absolute."""
    if not raw_path:
        return str(BASE_DIR / "data" / "ip_insight.db")
    candidate = Path(raw_path)
    if not candidate.is_absolute():
        candidate = BASE_DIR / candidate
    return str(candidate)


class Config:
    """Default configuration for IP Insight."""

    SECRET_KEY: str = os.getenv("SECRET_KEY", "dev-secret-key-change-me")
    DATABASE_PATH: str = _resolve_db_path(os.getenv("DATABASE_PATH"))
    CACHE_TTL_SECONDS: int = int(os.getenv("CACHE_TTL_SECONDS", "86400"))
    RATE_LIMIT_PER_MINUTE: int = int(os.getenv("RATE_LIMIT_PER_MINUTE", "30"))
    IP_API_BASE_URL: str = os.getenv("IP_API_BASE_URL", "http://ip-api.com/json").rstrip("/")
    IP_API_KEY: str = os.getenv("IP_API_KEY", "")
    REQUEST_TIMEOUT_SECONDS: float = float(os.getenv("REQUEST_TIMEOUT_SECONDS", "5"))
    DNS_TIMEOUT_SECONDS: float = float(os.getenv("DNS_TIMEOUT_SECONDS", "3"))
    BULK_MAX_IPS: int = int(os.getenv("BULK_MAX_IPS", "1000"))
    BULK_REQUEST_DELAY: float = float(os.getenv("BULK_REQUEST_DELAY", "1.4"))
    HISTORY_PAGE_SIZE: int = int(os.getenv("HISTORY_PAGE_SIZE", "15"))
    MAX_CONTENT_LENGTH: int = 2 * 1024 * 1024  # 2 MB upload limit
    TESTING: bool = False
