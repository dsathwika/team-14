"""Incremental Windows EVTX parser using python-evtx binary nodes."""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import Evtx.Nodes as evtx_nodes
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


def _node_value(node: Any, substitutions: list[Any]) -> str:
    if isinstance(node, evtx_nodes.ValueNode):
        children = node.children()
        if children:
            return str(children[0].string())
        return ""

    if isinstance(
        node,
        (
            evtx_nodes.NormalSubstitutionNode,
            evtx_nodes.ConditionalSubstitutionNode,
        ),
    ):
        try:
            return str(substitutions[node.index()].string())
        except (IndexError, AttributeError):
            return ""

    if isinstance(node, evtx_nodes.CDataSectionNode):
        return str(node.cdata())

    if isinstance(node, evtx_nodes.EntityReferenceNode):
        return str(node.entity_reference())

    if isinstance(node, evtx_nodes.ProcessingInstructionDataNode):
        return str(node.string())

    return ""


def _read_element(node: Any, substitutions: list[Any]) -> dict[str, Any]:
    element = {
        "tag": node.tag_name(),
        "attributes": {},
        "text": "",
        "children": [],
    }

    for child in node.children():
        if isinstance(child, evtx_nodes.AttributeNode):
            element["attributes"][child.attribute_name().string()] = _node_value(
                child.attribute_value(),
                substitutions,
            )
        elif isinstance(child, evtx_nodes.OpenStartElementNode):
            element["children"].append(_read_element(child, substitutions))
        elif isinstance(
            child,
            (
                evtx_nodes.NormalSubstitutionNode,
                evtx_nodes.ConditionalSubstitutionNode,
            ),
        ):
            try:
                substitution = substitutions[child.index()]
            except IndexError:
                continue

            if isinstance(substitution, evtx_nodes.BXmlTypeNode):
                sub_root = substitution.root()
                sub_substitutions = sub_root.substitutions()
                for sub_child in sub_root.template().children():
                    if isinstance(
                        sub_child,
                        evtx_nodes.OpenStartElementNode,
                    ):
                        element["children"].append(
                            _read_element(
                                sub_child,
                                sub_substitutions,
                            )
                        )
            else:
                element["text"] += _node_value(
                    child,
                    substitutions,
                )
        elif isinstance(
            child,
            (
                evtx_nodes.ValueNode,
                evtx_nodes.CDataSectionNode,
                evtx_nodes.EntityReferenceNode,
                evtx_nodes.ProcessingInstructionDataNode,
            ),
        ):
            element["text"] += _node_value(child, substitutions)

    return element


def _find_child(element: dict[str, Any], tag: str) -> dict[str, Any] | None:
    for child in element["children"]:
        if child["tag"] == tag:
            return child
    return None


def _find_text(element: dict[str, Any], tag: str) -> str | None:
    child = _find_child(element, tag)
    if child is None:
        return None
    return child["text"].strip() or None


def _parse_evtx_record(record: Any, fallback_record_number: int) -> dict[str, Any]:
    root = record.root()
    substitutions = root.substitutions()
    event_element = None

    for child in root.template().children():
        if isinstance(child, evtx_nodes.OpenStartElementNode):
            event_element = _read_element(child, substitutions)
            break

    if event_element is None:
        raise ValueError("EVTX record did not contain an Event element.")

    system_element = _find_child(event_element, "System")
    event_data_element = _find_child(event_element, "EventData")
    if event_data_element is None:
        event_data_element = _find_child(event_element, "UserData")

    event_id = None
    provider = None
    timestamp = None
    computer = None
    level_raw = None
    channel = None
    record_id = None
    process_id = None
    security_sid = None

    if system_element is not None:
        provider_element = _find_child(system_element, "Provider")
        if provider_element is not None:
            provider = (
                provider_element["attributes"].get("Name")
                or provider_element["attributes"].get("EventSourceName")
            )

        event_id = _find_text(system_element, "EventID")
        level_raw = _find_text(system_element, "Level")

        time_element = _find_child(system_element, "TimeCreated")
        if time_element is not None:
            timestamp = time_element["attributes"].get("SystemTime")

        record_id_text = _find_text(system_element, "EventRecordID")
        try:
            record_id = int(record_id_text) if record_id_text else None
        except ValueError:
            record_id = None

        channel = _find_text(system_element, "Channel")
        computer = _find_text(system_element, "Computer")

        execution_element = _find_child(system_element, "Execution")
        if execution_element is not None:
            process_id = execution_element["attributes"].get("ProcessID")

        security_element = _find_child(system_element, "Security")
        if security_element is not None:
            security_sid = security_element["attributes"].get("UserID")

    data_fields: dict[str, str] = {}
    unnamed_values: list[str] = []

    if event_data_element is not None:
        for data_element in event_data_element["children"]:
            value = data_element["text"].strip()
            if not value:
                continue
            key = data_element["attributes"].get("Name") or data_element["tag"]
            if key == "Data":
                unnamed_values.append(value)
            else:
                data_fields[key] = value

    username = (
        data_fields.get("TargetUserName")
        or data_fields.get("SubjectUserName")
        or data_fields.get("User")
        or data_fields.get("AccountName")
        or security_sid
    )
    if (
        username in ("-", "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE")
        and data_fields.get("TargetUserName") not in (None, "-")
    ):
        username = data_fields.get("TargetUserName")

    ip_address = (
        data_fields.get("IpAddress")
        or data_fields.get("SourceAddress")
        or data_fields.get("ClientAddress")
    )
    if not ip_address:
        for value in list(data_fields.values()) + unnamed_values:
            match = IPV4_RE.search(value)
            if match:
                ip_address = match.group(0)
                break

    process_name = (
        data_fields.get("NewProcessName")
        or data_fields.get("ProcessName")
        or data_fields.get("Application")
        or provider
    )
    proc_id = (
        data_fields.get("NewProcessId")
        or data_fields.get("ProcessId")
        or process_id
    )

    event_type = KNOWN_WINDOWS_EVENT_TYPES.get(
        str(event_id),
        f"WINDOWS_EVENT_{event_id or 'UNKNOWN'}",
    )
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
        preview = ", ".join(
            f"{key}={value}"
            for key, value in list(data_fields.items())[:5]
        )
        summary_parts.append(f"Details=[{preview}]")
    elif unnamed_values:
        summary_parts.append(
            f"Details=[{', '.join(unnamed_values[:4])}]"
        )

    inherent_utc = bool(
        timestamp
        and not re.search(r"[+-]\d{2}:?\d{2}$", str(timestamp))
    )

    raw_record = record.data().hex()
    return {
        "source_type": "windows_evtx",
        "operating_system": "Windows",
        "event_type": event_type,
        "record_number": record_id or fallback_record_number,
        "timestamp": timestamp,
        "inherent_utc": inherent_utc,
        "inherent_tz_label": (
            "Windows EVTX SystemTime (UTC)" if inherent_utc else None
        ),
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
            "raw_record_format": "EVTX_BINARY_HEX",
        },
        "raw_record": raw_record,
    }


def iter_evtx_evidence(
    file_path: str | Path,
) -> Iterator[tuple[dict[str, Any] | None, dict[str, str] | None]]:
    """Yield EVTX events incrementally with per-record rejection details."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"EVTX file not found: {path}")

    try:
        with Evtx(str(path)) as evtx_log:
            for record_number, record in enumerate(evtx_log.records(), start=1):
                try:
                    yield _parse_evtx_record(record, record_number), None
                except Exception as exc:
                    raw_data = record.data()
                    yield None, {
                        "record_reference": f"EVTX Record #{record_number}",
                        "message": (
                            "Failed to decode/parse EVTX record: "
                            f"{exc}"
                        ),
                        "raw_snippet": raw_data[:300].hex(),
                    }
    except Exception as exc:
        raise ValueError(
            f"Invalid or corrupted Windows EVTX file '{path.name}': {exc}"
        ) from exc


def parse_evtx_evidence(
    file_path: str | Path,
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Compatibility API returning all parsed EVTX events and rejected records."""
    events: list[dict[str, Any]] = []
    rejected: list[dict[str, str]] = []

    for event, rejection in iter_evtx_evidence(file_path):
        if event is not None:
            events.append(event)
        if rejection is not None:
            rejected.append(rejection)

    return events, rejected
