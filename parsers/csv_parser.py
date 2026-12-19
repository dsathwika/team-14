"""CSV event evidence parser using Pandas with flexible schema mapping."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pandas as pd


COLUMN_SYNONYMS: dict[str, tuple[str, ...]] = {
    "timestamp": (
        "timestamp",
        "event_timestamp",
        "time",
        "datetime",
        "date",
        "event_time",
        "utc_time",
        "created_at",
        "@timestamp",
    ),
    "timezone": ("timezone", "tz", "tz_offset", "time_zone"),
    "source": ("source", "source_type", "log_source", "provider", "channel"),
    "operating_system": ("operating_system", "os", "platform"),
    "event_type": ("event_type", "event_id", "type", "action", "category", "event"),
    "username": ("username", "user", "account", "actor", "subject_user", "target_user"),
    "ip_address": ("ip_address", "ip", "src_ip", "source_ip", "client_ip", "remote_ip"),
    "hostname": ("hostname", "host", "computer", "machine", "device"),
    "process": ("process", "process_name", "program", "service", "application"),
    "process_id": ("process_id", "pid"),
    "severity": ("severity", "level", "priority", "risk"),
    "description": ("description", "message", "details", "summary", "msg"),
    "file_path": ("file_path", "path", "filepath", "target_path"),
}


def _resolve_columns(columns: list[str]) -> dict[str, str]:
    normalized_lookup = {col.strip().lower(): col for col in columns}
    resolved: dict[str, str] = {}
    for canonical, candidates in COLUMN_SYNONYMS.items():
        for cand in candidates:
            if cand in normalized_lookup:
                resolved[canonical] = normalized_lookup[cand]
                break
    return resolved


def parse_csv_evidence(file_path: str | Path) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """
    Parse a CSV file into normalized intermediate event dictionaries.

    Raises:
        ValueError: If the file cannot be read as CSV or lacks required columns.
    """
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"CSV file not found: {path}")

    try:
        df = pd.read_csv(path, dtype=str, keep_default_na=False)
    except Exception as exc:
        raise ValueError(f"Failed to parse CSV file '{path.name}': {exc}") from exc

    if df.empty and len(df.columns) == 0:
        raise ValueError(f"CSV file '{path.name}' is empty or has no header row.")

    col_map = _resolve_columns(list(df.columns))
    missing_required: list[str] = []
    if "timestamp" not in col_map:
        missing_required.append("timestamp (or time/datetime/event_time)")
    if not any(k in col_map for k in ("description", "event_type", "source")):
        missing_required.append("description, event_type, or source")

    if missing_required:
        raise ValueError(
            f"CSV validation failed for '{path.name}'. Missing required column(s): {', '.join(missing_required)}. "
            f"Found columns: {', '.join(df.columns)}."
        )

    events: list[dict[str, Any]] = []
    rejected: list[dict[str, str]] = []
    mapped_col_names = set(col_map.values())

    for row_idx, row in df.iterrows():
        row_num = int(row_idx) + 2  # 1-based CSV file line including header
        row_dict = {str(k): str(v).strip() for k, v in row.items()}

        # Reject completely blank rows
        if not any(row_dict.values()):
            rejected.append(
                {
                    "record_reference": f"CSV Row {row_num}",
                    "message": "Blank CSV row skipped.",
                    "raw_snippet": "",
                }
            )
            continue

        ts_val = row_dict.get(col_map["timestamp"], "")
        tz_val = row_dict.get(col_map["timezone"], "") if "timezone" in col_map else ""
        if tz_val and ts_val and tz_val not in ts_val:
            ts_val = f"{ts_val} {tz_val}".strip()

        src_val = row_dict.get(col_map["source"], "") if "source" in col_map else ""
        os_val = row_dict.get(col_map["operating_system"], "") if "operating_system" in col_map else ""
        if not os_val:
            lower_src = src_val.lower()
            if "win" in lower_src or "evtx" in lower_src:
                os_val = "Windows"
            elif "linux" in lower_src or "syslog" in lower_src or "auth" in lower_src:
                os_val = "Linux"
            else:
                os_val = "Generic"

        event_type = row_dict.get(col_map["event_type"], "") if "event_type" in col_map else ""
        desc = row_dict.get(col_map["description"], "") if "description" in col_map else ""
        if not desc:
            desc = f"{event_type or 'CSV_EVENT'} from {src_val or path.name}"

        extra_fields = {k: v for k, v in row_dict.items() if k not in mapped_col_names and v != ""}

        events.append(
            {
                "source_type": src_val or "csv_event_log",
                "operating_system": os_val,
                "event_type": event_type or "CSV_EVENT",
                "record_number": row_num,
                "timestamp": ts_val,
                "inherent_utc": False,
                "username": row_dict.get(col_map["username"], "") if "username" in col_map else None,
                "ip_address": row_dict.get(col_map["ip_address"], "") if "ip_address" in col_map else None,
                "hostname": row_dict.get(col_map["hostname"], "") if "hostname" in col_map else None,
                "process_name": row_dict.get(col_map["process"], "") if "process" in col_map else None,
                "process_id": row_dict.get(col_map["process_id"], "") if "process_id" in col_map else None,
                "file_path": row_dict.get(col_map["file_path"], "") if "file_path" in col_map else None,
                "description": desc,
                "severity": row_dict.get(col_map["severity"], "INFO") if "severity" in col_map else "INFO",
                "additional_metadata": extra_fields,
                "raw_record": str(row_dict),
            }
        )

    return events, rejected
