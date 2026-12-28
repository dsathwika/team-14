
"""Private Supabase Storage operations for forensic evidence and reports."""

from __future__ import annotations

import hashlib
import os
from functools import lru_cache
from pathlib import Path, PurePosixPath
from typing import Any

from dotenv import load_dotenv
from supabase import create_client

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

EVIDENCE_PREFIX = "evidence/original/"
REPORT_PREFIX = "reports/"


@lru_cache(maxsize=1)
def get_storage_client():
    url = (os.getenv("SUPABASE_URL") or "").strip()
    secret_key = (os.getenv("SUPABASE_SECRET_KEY") or "").strip()

    if not url or not secret_key:
        raise RuntimeError(
            "SUPABASE_URL or SUPABASE_SECRET_KEY is missing."
        )

    if not url.startswith("https://"):
        raise RuntimeError("SUPABASE_URL must use HTTPS.")

    return create_client(url, secret_key)


def get_bucket():
    bucket = (os.getenv("SUPABASE_BUCKET") or "forensic-files").strip()

    if not bucket:
        raise RuntimeError("SUPABASE_BUCKET is missing.")

    return get_storage_client().storage.from_(bucket)


def validate_object_key(object_key: str) -> str:
    key = str(object_key).replace("\\", "/").strip("/")
    parts = PurePosixPath(key).parts

    if (
        not key
        or not parts
        or any(part in ("", ".", "..") for part in parts)
        or not (
            key.startswith(EVIDENCE_PREFIX)
            or key.startswith(REPORT_PREFIX)
        )
    ):
        raise ValueError("Invalid Storage object key.")

    return key


def is_storage_object_key(value: str | None) -> bool:
    if not value:
        return False

    normalized = str(value).replace("\\", "/").lstrip("/")

    return (
        normalized.startswith(EVIDENCE_PREFIX)
        or normalized.startswith(REPORT_PREFIX)
    )


def upload_file(
    local_path: str | Path,
    object_key: str,
    content_type: str = "application/octet-stream",
):
    path = Path(local_path)

    if not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")

    key = validate_object_key(object_key)

    with path.open("rb") as file:
        return get_bucket().upload(
            path=key,
            file=file,
            file_options={
                "content-type": content_type,
                "upsert": "false",
            },
        )


def download_file(object_key: str) -> bytes:
    key = validate_object_key(object_key)
    response = get_bucket().download(key)

    if isinstance(response, bytes):
        return response

    if hasattr(response, "data") and isinstance(response.data, bytes):
        return response.data

    raise RuntimeError(
        "Storage returned an unexpected download response."
    )


def download_sha256(object_key: str) -> str:
    return hashlib.sha256(download_file(object_key)).hexdigest()


def delete_file(object_key: str) -> Any:
    """Delete one validated object from the private evidence bucket."""
    key = validate_object_key(object_key)

    # Supabase raises on API failures. Do not silently treat a failed
    # Storage request as a successful evidence deletion.
    return get_bucket().remove([key])
