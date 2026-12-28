
"""Streaming CSV event evidence parser with flexible schema mapping."""

from __future__ import annotations

import csv
import io
from pathlib import Path
from typing import Any, Iterator


COLUMN_SYNONYMS: dict[str, tuple[str, ...]] = {
    "timestamp": (
        "timestamp", "event_timestamp", "time", "datetime", "date",
        "event_time", "utc_time", "created_at", "@timestamp",
    ),
    "timezone": ("timezone", "tz", "tz_offset", "time_zone"),
    "source": ("source", "source_type", "log_source", "provider", "channel"),
    "operating_system": ("operating_system", "os", "platform"),
    "event_type": (
        "event_type", "event_id", "type", "action", "category", "event",
    ),
    "username": (
        "username", "user", "account", "actor", "subject_user", "target_user",
    ),
    "ip_address": (
        "ip_address", "ip", "src_ip", "source_ip", "client_ip", "remote_ip",
    ),
    "hostname": ("hostname", "host", "computer", "machine", "device"),
    "process": ("process", "process_name", "program", "service", "application"),
    "process_id": ("process_id", "pid"),
    "severity": ("severity", "level", "priority", "risk"),
    "description": ("description", "message", "details", "summary", "msg"),
    "file_path": ("file_path", "path", "filepath", "target_path"),
}


def _resolve_columns(columns: list[str]) -> dict[str, str]:
    normalized_lookup = {
        col.strip().lower(): col for col in columns
    }

    resolved: dict[str, str] = {}

    for canonical, candidates in COLUMN_SYNONYMS.items():
        for candidate in candidates:
            if candidate in normalized_lookup:
                resolved[canonical] = normalized_lookup[candidate]
                break

    return resolved


def _validate_header(path: Path, headers: list[str]) -> dict[str, str]:
    if not headers:
        raise ValueError(
            f"CSV file '{path.name}' is empty or has no header row."
        )

    col_map = _resolve_columns(headers)

    missing_required: list[str] = []

    if "timestamp" not in col_map:
        missing_required.append(
            "timestamp (or time/datetime/event_time)"
        )

    if not any(
        key in col_map for key in ("description", "event_type", "source")
    ):
        missing_required.append(
            "description, event_type, or source"
        )

    if missing_required:
        raise ValueError(
            f"CSV validation failed for '{path.name}'. "
            f"Missing required column(s): {', '.join(missing_required)}. "
            f"Found columns: {', '.join(headers)}."
        )

    return col_map


def _make_event(
    row_dict: dict[str, str],
    col_map: dict[str, str],
    mapped_col_names: set[str],
    row_number: int,
    filename: str,
) -> dict[str, Any]:
    timestamp = row_dict.get(col_map["timestamp"], "")

    timezone_value = (
        row_dict.get(col_map["timezone"], "")
        if "timezone" in col_map else ""
    )

    if (
        timezone_value
        and timestamp
        and timezone_value not in timestamp
    ):
        timestamp = f"{timestamp} {timezone_value}".strip()

    source = (
        row_dict.get(col_map["source"], "")
        if "source" in col_map else ""
    )

    operating_system = (
        row_dict.get(col_map["operating_system"], "")
        if "operating_system" in col_map else ""
    )

    if not operating_system:
        lower_source = source.lower()

        if "win" in lower_source or "evtx" in lower_source:
            operating_system = "Windows"
        elif any(
            value in lower_source
            for value in ("linux", "syslog", "auth")
        ):
            operating_system = "Linux"
        else:
            operating_system = "Generic"

    event_type = (
        row_dict.get(col_map["event_type"], "")
        if "event_type" in col_map else ""
    )

    description = (
        row_dict.get(col_map["description"], "")
        if "description" in col_map else ""
    )

    if not description:
        description = (
            f"{event_type or 'CSV_EVENT'} from {source or filename}"
        )

    extra_fields = {
        key: value
        for key, value in row_dict.items()
        if key not in mapped_col_names and value != ""
    }

    def optional_value(key: str) -> str | None:
        if key not in col_map:
            return None
        value = row_dict.get(col_map[key], "")
        return value or None

    return {
        "source_type": source or "csv_event_log",
        "operating_system": operating_system,
        "event_type": event_type or "CSV_EVENT",
        "record_number": row_number,
        "timestamp": timestamp,
        "inherent_utc": False,
        "username": optional_value("username"),
        "ip_address": optional_value("ip_address"),
        "hostname": optional_value("hostname"),
        "process_name": optional_value("process"),
        "process_id": optional_value("process_id"),
        "file_path": optional_value("file_path"),
        "description": description,
        "severity": (
            row_dict.get(col_map["severity"], "INFO")
            if "severity" in col_map else "INFO"
        ),
        "additional_metadata": extra_fields,
        "raw_record": str(row_dict),
    }


def iter_csv_evidence(
    file_path: str | Path,
) -> Iterator[tuple[dict[str, Any] | None, dict[str, str] | None]]:
    """Yield CSV event records and rejected rows incrementally."""

    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError(f"CSV file not found: {path}")

    try:
        with path.open(
            "r",
            encoding="utf-8-sig",
            errors="strict",
            newline="",
        ) as file:
            sample = file.read(8192)

            if not sample.strip():
                raise ValueError(
                    f"CSV file '{path.name}' is empty."
                )

            try:
                dialect = csv.Sniffer().sniff(
                    sample,
                    delimiters=",;\t|",
                )
            except csv.Error:
                dialect = csv.excel

            file.seek(0)
            reader = csv.DictReader(file, dialect=dialect)

            if not reader.fieldnames:
                raise ValueError(
                    f"CSV file '{path.name}' has no header row."
                )

            headers = [
                str(header).strip()
                if header is not None else ""
                for header in reader.fieldnames
            ]

            col_map = _validate_header(path, headers)
            mapped_col_names = set(col_map.values())

            for row in reader:
                row_number = reader.line_num

                if None in row:
                    yield None, {
                        "record_reference": f"CSV Row {row_number}",
                        "message": (
                            "CSV row contains more values than "
                            "the header defines."
                        ),
                        "raw_snippet": str(row)[:300],
                    }
                    continue

                row_dict = {
                    str(key).strip(): str(value or "").strip()
                    for key, value in row.items()
                    if key is not None
                }

                if not any(row_dict.values()):
                    yield None, {
                        "record_reference": f"CSV Row {row_number}",
                        "message": "Blank CSV row skipped.",
                        "raw_snippet": "",
                    }
                    continue

                yield _make_event(
                    row_dict,
                    col_map,
                    mapped_col_names,
                    row_number,
                    path.name,
                ), None

    except (OSError, UnicodeDecodeError, csv.Error) as exc:
        raise ValueError(
            f"Failed to parse CSV file '{path.name}': {exc}"
        ) from exc


def parse_csv_evidence(
    file_path: str | Path,
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Compatibility wrapper that collects the streaming parser output."""

    events: list[dict[str, Any]] = []
    rejected: list[dict[str, str]] = []

    for event, rejection in iter_csv_evidence(file_path):
        if event is not None:
            events.append(event)
        if rejection is not None:
            rejected.append(rejection)

    return events, rejected
