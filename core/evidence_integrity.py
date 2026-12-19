"""Evidence integrity, SHA-256 hashing, secure file copy, and verification utilities."""

from __future__ import annotations

import hashlib
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


CHUNK_SIZE = 65536


def calculate_sha256(file_path: str | Path) -> str:
    """Compute SHA-256 hexadecimal digest of a file in streaming chunks."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"Evidence file not found for hashing: {path}")

    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(CHUNK_SIZE):
            hasher.update(chunk)
    return hasher.hexdigest()


def calculate_bytes_sha256(data: bytes) -> str:
    """Compute SHA-256 hexadecimal digest for raw bytes."""
    return hashlib.sha256(data).hexdigest()


def create_working_copy(original_path: str | Path, working_path: str | Path) -> Path:
    """Create an isolated working copy so original uploaded evidence stays untouched."""
    src = Path(original_path)
    dst = Path(working_path)
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    return dst


def verify_file_integrity(file_path: str | Path, expected_sha256: str) -> dict[str, Any]:
    """Recalculate SHA-256 on the preserved evidence file and compare with stored digest."""
    path = Path(file_path)
    checked_at = datetime.now(timezone.utc).replace(tzinfo=None)

    if not path.is_file():
        return {
            "verified": False,
            "status": "MISSING_FILE",
            "expected_sha256": expected_sha256,
            "actual_sha256": None,
            "checked_at": checked_at,
            "message": f"Preserved original evidence file is missing at {path.name}.",
        }

    actual_hash = calculate_sha256(path)
    matches = actual_hash.lower() == (expected_sha256 or "").lower()
    return {
        "verified": matches,
        "status": "VERIFIED" if matches else "MISMATCH",
        "expected_sha256": expected_sha256,
        "actual_sha256": actual_hash,
        "checked_at": checked_at,
        "message": (
            "SHA-256 digest matches original recorded evidence hash."
            if matches
            else "INTEGRITY ALERT: Recalculated SHA-256 digest does NOT match stored hash!"
        ),
    }
