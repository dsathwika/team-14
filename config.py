
"""Application configuration for the Digital Forensic Timeline Reconstruction System."""

from __future__ import annotations

import os
import secrets
from datetime import datetime, timezone
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


def _parse_int(value: str | None, default: int) -> int:
    try:
        return int(value) if value not in (None, "") else default
    except ValueError:
        return default


def _parse_extensions(value: str | None) -> set[str]:
    """Return an extension allowlist, or an empty set for unrestricted extensions."""

    if not value:
        return set()

    return {
        ext.strip().lower().lstrip(".")
        for ext in value.split(",")
        if ext.strip()
    }


class Config:
    """Centralized application configuration."""

    APP_NAME: str = "Digital Forensic Timeline Reconstruction System"
    APP_TAGLINE: str = "From scattered digital evidence to a unified, intelligence-driven investigation timeline."
    APP_VERSION: str = "1.0.0"

    BASE_DIR: Path = BASE_DIR
    SECRET_KEY: str = os.getenv("SECRET_KEY") or secrets.token_hex(32)
    HOST: str = os.getenv("HOST", "127.0.0.1")
    PORT: int = _parse_int(os.getenv("PORT"), 5000)
    DEBUG: bool = os.getenv("FLASK_DEBUG", "False").lower() in ("true", "1", "yes")

    DATABASE_PATH: Path = Path(
        os.getenv("DATABASE_PATH") or (BASE_DIR / "forensic_timeline.db")
    )

    if not DATABASE_PATH.is_absolute():
        DATABASE_PATH = BASE_DIR / DATABASE_PATH

    SQLALCHEMY_DATABASE_URI: str = (
        os.getenv("DATABASE_URL", "").strip()
        or f"sqlite:///{DATABASE_PATH.as_posix()}"
    )

    UPLOAD_FOLDER: Path = BASE_DIR / "uploads"
    PROCESSED_FOLDER: Path = BASE_DIR / "processed"
    REPORTS_FOLDER: Path = BASE_DIR / "generated_reports"
    SAMPLES_FOLDER: Path = BASE_DIR / "samples"

    MAX_UPLOAD_SIZE_MB: int = _parse_int(os.getenv("MAX_UPLOAD_SIZE_MB"), 50)
    MAX_CONTENT_LENGTH: int = MAX_UPLOAD_SIZE_MB * 1024 * 1024
    INGESTION_BATCH_SIZE: int = max(
        100,
        _parse_int(os.getenv("INGESTION_BATCH_SIZE"), 500),
    )
    ALLOWED_EXTENSIONS: set[str] = _parse_extensions(
        os.getenv("ALLOWED_EXTENSIONS")
    )

    DEFAULT_CORRELATION_WINDOW_MINUTES: int = _parse_int(
        os.getenv("DEFAULT_CORRELATION_WINDOW_MINUTES"), 15
    )

    CLOCK_DISCREPANCY_THRESHOLD_SECONDS: int = _parse_int(
        os.getenv("CLOCK_DISCREPANCY_THRESHOLD_SECONDS"), 120
    )

    INVESTIGATOR_NAME: str = os.getenv(
        "INVESTIGATOR_NAME", "Lead Forensic Investigator"
    )
    APP_ACCESS_PIN: str = os.getenv("APP_ACCESS_PIN", "").strip()

    @staticmethod
    def ensure_directories() -> None:
        """Create required application directories if they do not exist."""

        directories = (
            Config.UPLOAD_FOLDER,
            Config.PROCESSED_FOLDER,
            Config.REPORTS_FOLDER,
            Config.SAMPLES_FOLDER,
            Config.DATABASE_PATH.parent,
        )

        for directory in directories:
            directory.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def get_investigation_reference_time() -> datetime:
        """Return investigation reference UTC time (from env or current UTC)."""

        raw = os.getenv("INVESTIGATION_REFERENCE_TIME_UTC", "").strip()

        if raw:
            try:
                parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))

                if parsed.tzinfo is None:
                    return parsed.replace(tzinfo=timezone.utc)

                return parsed.astimezone(timezone.utc)

            except ValueError:
                pass

        return datetime.now(timezone.utc)
