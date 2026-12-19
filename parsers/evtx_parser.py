"""Windows Event Log (.evtx) parser using python-evtx with graceful error handling."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from Evtx.Evtx import Evtx


EVTX_LEVEL_MAP = {
    "0": "INFO",
    "1": "CRITICAL",
    "2": "HIGH",
    "3": "MEDIUM",
    "4": "INFO",
    "5": "LOW",
}

KNOWN_WINDOWS_EVENT_TYPES = {
    "4624": "WINDOWS_LOGON_SUCCESS",
    "4625": "WINDOWS_LOGON_FAILED",
    "4634": "WINDOWS_LOGOFF",
    "4648": "WINDOWS_EXPLICIT_CREDENTIAL_LOGON",
    "4672": "WINDOWS_SPECIAL_PRIVILEGE_ASSIGNED",
    "4688": "WINDOWS_PROCESS_CREATED",
    "4689": "WINDOWS_PROCESS_EXITED",
    "4720": "WINDOWS_USER_CREATED",
    "4726": "WINDOWS_USER_DELETED",
    "4732": "WINDOWS_GROUP_MEMBER_ADDED",
    "7045": "WINDOWS_SERVICE_INSTALLED",
    "1102": "WINDOWS_AUDIT_LOG_CLEARED",
    "104": "WINDOWS_SYSTEM_LOG_CLEARED",
}

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag


def _parse_evtx_xml(xml_str: str) -> dict[str, Any]:
    """Extract normalized fields from a single EVTX XML record."""
    root = ET.fromstring(xml_str)
    system_el = None
    event_data_el = None

    for child in root:
        name = _strip_ns(child.tag)
        if name == "System":
            system_el = child
        elif name in ("EventData", "UserData"):
            event_data_el = child

    event_id = None
    provider = None
    timestamp = None
    computer = None
    level_raw = None
    channel = None
    record_id = None
    process_id = None
    security_sid = None

    if system_el is not None:
        for elem in system_el:
            tag = _strip_ns(elem.tag)
            if tag == "Provider":
                provider = elem.attrib.get("Name") or elem.attrib.get("EventSourceName")
            elif tag == "EventID":
                event_id = (elem.text or "").strip()
            elif tag == "Level":
                level_raw = (elem.text or "").strip()
            elif tag == "TimeCreated":
                timestamp = elem.attrib.get("SystemTime")
            elif tag == "EventRecordID":
                try:
                    record_id = int((elem.text or "").strip())
                except ValueError:
                    record_id = None
            elif tag == "Channel":
                channel = (elem.text or "").strip()
            elif tag == "Computer":
                computer = (elem.text or "").strip()
            elif tag == "Execution":
                process_id = elem.attrib.get("ProcessID")
            elif tag == "Security":
                security_sid = elem.attrib.get("UserID")

    data_fields: dict[str, str] = {}
    unnamed_values: list[str] = []
    if event_data_el is not None:
        for data_el in event_data_el.iter():
            tag = _strip_ns(data_el.tag)
            if tag in ("EventData", "UserData"):
                continue
            val = (data_el.text or "").strip()
            if not val:
                continue
            key = data_el.attrib.get("Name") or tag
            if key == "Data":
                unnamed_values.append(val)
            else:
                data_fields[key] = val

    username = (
        data_fields.get("TargetUserName")
        or data_fields.get("SubjectUserName")
        or data_fields.get("User")
        or data_fields.get("AccountName")
        or security_sid
    )
    if username in ("-", "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE") and data_fields.get("TargetUserName") not in (None, "-"):
        username = data_fields.get("TargetUserName")

    ip_address = (
        data_fields.get("IpAddress")
        or data_fields.get("SourceAddress")
        or data_fields.get("ClientAddress")
    )
    if ip_address in ("-", "::1", "127.0.0.1") and data_fields.get("IpAddress") not in (None, "-"):
        pass
    if not ip_address:
        for val in list(data_fields.values()) + unnamed_values:
            m = IPV4_RE.search(val)
            if m:
                ip_address = m.group(0)
                break

    process_name = (
        data_fields.get("NewProcessName")
        or data_fields.get("ProcessName")
        or data_fields.get("Application")
        or provider
    )
    proc_id = data_fields.get("NewProcessId") or data_fields.get("ProcessId") or process_id

    event_type = KNOWN_WINDOWS_EVENT_TYPES.get(str(event_id), f"WINDOWS_EVENT_{event_id or 'UNKNOWN'}")
    severity = EVTX_LEVEL_MAP.get(str(level_raw), "INFO")
    if str(event_id) in {"4625", "1102", "104"} and severity == "INFO":
        severity = "HIGH"

    summary_parts = [f"Windows Event ID {event_id or 'N/A'}"]
    if provider:
        summary_parts.append(f"Provider={provider}")
    if channel:
        summary_parts.append(f"Channel={channel}")
    if username and username != "-":
        summary_parts.append(f"User={username}")
    if ip_address and ip_address != "-":
        summary_parts.append(f"IP={ip_address}")
    if data_fields:
        preview = ", ".join(f"{k}={v}" for k, v in list(data_fields.items())[:5])
        summary_parts.append(f"Details=[{preview}]")
    elif unnamed_values:
        summary_parts.append(f"Details=[{', '.join(unnamed_values[:4])}]")

    # Windows EVTX SystemTime is stored as UTC FILETIME in binary specification
    inherent_utc = bool(timestamp and not re.search(r"[+-]\d{2}:?\d{2}$", str(timestamp)))

    return {
        "source_type": "windows_evtx",
        "operating_system": "Windows",
        "event_type": event_type,
        "record_number": record_id,
        "timestamp": timestamp,
        "inherent_utc": inherent_utc,
        "inherent_tz_label": "Windows EVTX SystemTime (UTC)" if inherent_utc else None,
        "username": None if username in (None, "-") else username,
        "ip_address": None if ip_address in (None, "-") else ip_address,
        "hostname": computer,
        "process_name": process_name,
        "process_id": proc_id,
        "description": " | ".join(summary_parts),
        "severity": severity,
        "additional_metadata": {
            "windows_event_id": event_id,
            "provider": provider,
            "channel": channel,
            "security_sid": security_sid,
            "event_data": data_fields,
            "unnamed_data": unnamed_values,
        },
        "raw_record": xml_str,
    }


def parse_evtx_evidence(file_path: str | Path) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """
    Parse a Windows .evtx binary log file using python-evtx.

    Returns:
        Tuple of (extracted_event_dicts, rejected_record_dicts).
    """
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"EVTX file not found: {path}")

    events: list[dict[str, Any]] = []
    rejected: list[dict[str, str]] = []

    try:
        with Evtx(str(path)) as evtx_log:
            for idx, record in enumerate(evtx_log.records(), start=1):
                try:
                    xml_str = record.xml()
                    parsed = _parse_evtx_xml(xml_str)
                    if parsed.get("record_number") is None:
                        parsed["record_number"] = idx
                    events.append(parsed)
                except Exception as rec_exc:
                    rejected.append(
                        {
                            "record_reference": f"EVTX Record #{idx}",
                            "message": f"Failed to decode/parse EVTX XML record: {rec_exc}",
                            "raw_snippet": str(getattr(record, "data", lambda: b"")())[:300],
                        }
                    )
    except Exception as file_exc:
        raise ValueError(f"Invalid or corrupted Windows EVTX file '{path.name}': {file_exc}") from file_exc

    return events, rejected
