"""Filesystem metadata extractor using pathlib, os, and datetime."""

from __future__ import annotations

import os
import platform
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _format_stat_utc(epoch_seconds: float | None) -> str | None:
    if epoch_seconds is None:
        return None
    dt = datetime.fromtimestamp(epoch_seconds, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def extract_file_metadata(
    file_path: str | Path,
    *,
    original_filename: str | None = None,
    relative_path: str | None = None,
) -> dict[str, Any]:
    """
    Extract filesystem metadata safely without assuming cross-OS birthtime guarantees.

    Note:
        - On Windows, `st_birthtime` (Python 3.12+) or `st_ctime` represents file creation time.
        - On Linux/POSIX, `st_ctime` represents inode metadata change time (not creation time),
          and `st_birthtime` is only available on select filesystems/kernels.
    """
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"File not found for metadata extraction: {path}")

    stat_res = path.stat()
    system_name = platform.system()

    birthtime = getattr(stat_res, "st_birthtime", None)
    creation_supported = birthtime is not None or system_name == "Windows"
    creation_epoch = birthtime if birthtime is not None else (stat_res.st_ctime if system_name == "Windows" else None)

    creation_note = (
        "Supported via filesystem birthtime/Windows st_ctime."
        if creation_supported
        else "Creation time unavailable on this OS/filesystem (st_ctime reflects metadata change time only)."
    )

    return {
        "filename": original_filename or path.name,
        "file_extension": path.suffix.lower().lstrip("."),
        "file_size_bytes": stat_res.st_size,
        "creation_time_utc": _format_stat_utc(creation_epoch),
        "creation_time_supported": creation_supported,
        "creation_time_note": creation_note,
        "modification_time_utc": _format_stat_utc(stat_res.st_mtime),
        "access_time_utc": _format_stat_utc(stat_res.st_atime),
        "inode_change_time_utc": _format_stat_utc(stat_res.st_ctime) if system_name != "Windows" else None,
        "relative_path": relative_path or path.name,
        "host_os_observed": system_name,
    }


def build_metadata_events(
    metadata: dict[str, Any],
    *,
    operating_system: str = "Generic",
) -> list[dict[str, Any]]:
    """
    Convert extracted filesystem MAC timestamps into event records clearly
    distinguished from internal log event timestamps.
    """
    events: list[dict[str, Any]] = []
    filename = metadata.get("filename", "unknown_file")
    rel_path = metadata.get("relative_path", filename)

    mac_entries = [
        (
            "FILESYSTEM_MAC_MODIFIED",
            metadata.get("modification_time_utc"),
            f"Filesystem metadata mtime recorded for uploaded evidence '{filename}' ({metadata.get('file_size_bytes', 0)} bytes).",
        ),
        (
            "FILESYSTEM_MAC_ACCESSED",
            metadata.get("access_time_utc"),
            f"Filesystem metadata atime recorded for uploaded evidence '{filename}'.",
        ),
    ]

    if metadata.get("creation_time_supported") and metadata.get("creation_time_utc"):
        mac_entries.append(
            (
                "FILESYSTEM_MAC_CREATED",
                metadata["creation_time_utc"],
                f"Filesystem metadata creation/birthtime recorded for '{filename}' ({metadata.get('creation_time_note')}).",
            )
        )

    for idx, (event_type, ts_val, desc) in enumerate(mac_entries, start=1):
        if not ts_val:
            continue
        events.append(
            {
                "source_type": "file_metadata",
                "operating_system": operating_system,
                "event_type": event_type,
                "record_number": idx,
                "timestamp": ts_val,
                "inherent_utc": True,
                "inherent_tz_label": "Filesystem Stat Epoch (UTC)",
                "file_path": rel_path,
                "description": desc,
                "severity": "INFO",
                "additional_metadata": {
                    "metadata_category": "FILESYSTEM_TIMESTAMP",
                    "distinction_note": "Filesystem MAC timestamp of evidence container, distinct from internal event log timestamps.",
                    "file_size_bytes": metadata.get("file_size_bytes"),
                    "creation_time_supported": metadata.get("creation_time_supported"),
                },
                "raw_record": str(metadata),
            }
        )

    return events
