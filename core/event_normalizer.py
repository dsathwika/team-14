"""Common event interpretation and normalization."""

from __future__ import annotations

import json
import re
import uuid
from typing import Any

from core.timestamp_engine import TimestampResult, normalize_timestamp
from database.models import Event


SEVERITY_MAP = {
    "CRITICAL": "CRITICAL",
    "CRIT": "CRITICAL",
    "ALERT": "CRITICAL",
    "EMERG": "CRITICAL",
    "EMERGENCY": "CRITICAL",
    "1": "CRITICAL",
    "HIGH": "HIGH",
    "ERROR": "HIGH",
    "ERR": "HIGH",
    "2": "HIGH",
    "MEDIUM": "MEDIUM",
    "WARNING": "MEDIUM",
    "WARN": "MEDIUM",
    "3": "MEDIUM",
    "LOW": "LOW",
    "NOTICE": "LOW",
    "INFO": "INFO",
    "INFORMATION": "INFO",
    "INFORMATIONAL": "INFO",
    "4": "INFO",
    "5": "INFO",
    "0": "INFO",
    "VERBOSE": "LOW",
    "DEBUG": "LOW",
}


CATEGORY_LABELS = {
    "AUTHENTICATION": "Authentication",
    "PROCESS_ACTIVITY": "Process activity",
    "DEVICE_ACTIVITY": "Device activity",
    "SERVICE_ACTIVITY": "Service activity",
    "APPLICATION_ACTIVITY": "Application activity",
    "ORACLE_DATABASE_ACTIVITY": "Oracle database activity",
    "NETWORK_ACTIVITY": "Network activity",
    "FILE_ACTIVITY": "File activity",
    "SYSTEM_CONFIGURATION": "System configuration",
    "SYSTEM_ACTIVITY": "System activity",
    "SECURITY_ACTIVITY": "Security activity",
    "USER_ACTIVITY": "User activity",
    "UNKNOWN": "Unknown / Unclassified",
}


RELEVANCE_LABELS = {
    "AUTHENTICATION": "Authentication",
    "EXECUTION": "Execution",
    "PERSISTENCE": "Persistence",
    "CONFIGURATION": "Configuration",
    "DATABASE_ACTIVITY": "Database activity",
    "NETWORK_ACTIVITY": "Network activity",
    "FILE_ACTIVITY": "File activity",
    "APPLICATION_ACTIVITY": "Application activity",
    "SECURITY_ACTIVITY": "Security activity",
    "USER_ACTIVITY": "User activity",
    "UNKNOWN": "Unclassified",
}


WINDOWS_EVENT_SEMANTICS = {
    "4624": {
        "title": "Successful Windows sign-in",
        "description": "A user successfully signed in to Windows.",
        "category": "AUTHENTICATION",
        "relevance": "AUTHENTICATION",
        "why": (
            "Useful for reconstructing account access, sign-in time and source "
            "context. It does not prove that the activity was authorized."
        ),
    },
    "4625": {
        "title": "Failed Windows sign-in",
        "description": "A Windows sign-in attempt failed.",
        "category": "AUTHENTICATION",
        "relevance": "AUTHENTICATION",
        "why": (
            "Useful for identifying repeated account targeting or possible "
            "password attacks. A single failure is not proof of compromise."
        ),
    },
    "4634": {
        "title": "Windows sign-out",
        "description": "A Windows user session ended.",
        "category": "AUTHENTICATION",
        "relevance": "AUTHENTICATION",
        "why": "Useful for establishing the end of a user session.",
    },
    "4648": {
        "title": "Explicit credential logon",
        "description": "A process attempted to log on with explicit credentials.",
        "category": "AUTHENTICATION",
        "relevance": "AUTHENTICATION",
        "why": (
            "Useful for investigating credential use, lateral movement and "
            "process-to-account relationships."
        ),
    },
    "4672": {
        "title": "Special privileges assigned",
        "description": "A user session was assigned special Windows privileges.",
        "category": "SECURITY_ACTIVITY",
        "relevance": "SECURITY_ACTIVITY",
        "why": (
            "Useful for investigating privileged access and administrative "
            "activity. Review the account and surrounding events."
        ),
    },
    "4688": {
        "title": "Windows process started",
        "description": "A Windows process was started.",
        "category": "PROCESS_ACTIVITY",
        "relevance": "EXECUTION",
        "why": (
            "Useful for reconstructing execution, command activity and possible "
            "persistence. Review the process, command line and parent process."
        ),
    },
    "4689": {
        "title": "Windows process exited",
        "description": "A Windows process exited.",
        "category": "PROCESS_ACTIVITY",
        "relevance": "EXECUTION",
        "why": "Useful for establishing process lifetime and execution sequence.",
    },
    "4720": {
        "title": "Windows user account created",
        "description": "A Windows user account was created.",
        "category": "USER_ACTIVITY",
        "relevance": "USER_ACTIVITY",
        "why": (
            "Useful for investigating account creation, unauthorized access "
            "and persistence. Confirm whether the change was expected."
        ),
    },
    "4726": {
        "title": "Windows user account deleted",
        "description": "A Windows user account was deleted.",
        "category": "USER_ACTIVITY",
        "relevance": "USER_ACTIVITY",
        "why": "Useful for investigating account removal and access changes.",
    },
    "4732": {
        "title": "User added to a security group",
        "description": "A user was added to a Windows security group.",
        "category": "USER_ACTIVITY",
        "relevance": "USER_ACTIVITY",
        "why": (
            "Useful for investigating privilege or group-membership changes. "
            "Review the group and account involved."
        ),
    },
    "7045": {
        "title": "Windows service installed",
        "description": "A Windows service was installed.",
        "category": "SERVICE_ACTIVITY",
        "relevance": "PERSISTENCE",
        "why": (
            "Useful for persistence and service-installation investigations. "
            "Confirm whether the service and executable were expected."
        ),
    },
    "1102": {
        "title": "Windows audit log cleared",
        "description": "The Windows Security audit log was cleared.",
        "category": "SECURITY_ACTIVITY",
        "relevance": "SECURITY_ACTIVITY",
        "why": (
            "Potentially significant because audit-log clearing can remove "
            "evidence. Review who cleared the log and nearby activity."
        ),
    },
    "104": {
        "title": "Windows system log cleared",
        "description": "A Windows system log was cleared.",
        "category": "SECURITY_ACTIVITY",
        "relevance": "SECURITY_ACTIVITY",
        "why": (
            "Potentially significant because log clearing can remove evidence. "
            "Review the source and surrounding events."
        ),
    },
}


def _clean_text(value: Any) -> str:
    if value is None:
        return ""
    return " ".join(str(value).strip().split())


def _truncate(value: str, limit: int = 180) -> str:
    clean = _clean_text(value)
    if len(clean) <= limit:
        return clean
    return clean[: limit - 1].rstrip() + "..."


def _humanize_key(value: str) -> str:
    clean = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", value)
    clean = clean.replace("_", " ").replace("-", " ")
    clean = re.sub(r"\s+", " ", clean).strip()
    return clean.title()


def _event_data(metadata: dict[str, Any]) -> dict[str, str]:
    raw = metadata.get("event_data")
    if not isinstance(raw, dict):
        return {}
    return {
        str(key): _clean_text(value)
        for key, value in raw.items()
        if _clean_text(value)
    }


def _select_meaningful_event_data(
    event_data: dict[str, str],
) -> tuple[str, str]:
    priority = (
        "eventname",
        "action",
        "description",
        "message",
        "detail",
        "servicename",
        "newprocessname",
        "processname",
        "application",
        "device_description",
    )
    normalized = {
        key.casefold(): (key, value)
        for key, value in event_data.items()
    }
    for key in priority:
        if key in normalized:
            return normalized[key]
    return next(iter(event_data.items()))


def _extract_original_message(
    metadata: dict[str, Any],
    raw_record: str | None,
) -> str:
    for key in ("original_message", "message", "raw_message"):
        value = metadata.get(key)
        if value:
            return _clean_text(value)

    unnamed = metadata.get("unnamed_data")
    if isinstance(unnamed, list):
        values = [_clean_text(item) for item in unnamed if _clean_text(item)]
        if values:
            return " | ".join(values)
    elif unnamed:
        return _clean_text(unnamed)

    event_data = _event_data(metadata)
    if event_data:
        return " | ".join(
            f"{key}: {value}"
            for key, value in event_data.items()
        )

    if raw_record and not raw_record.lstrip().startswith("<"):
        return _clean_text(raw_record)
    return ""


def _extract_provenance(
    metadata: dict[str, Any],
    event_type: str,
    description: str,
) -> tuple[str, str, str]:
    provider = _clean_text(metadata.get("provider"))
    channel = _clean_text(metadata.get("channel"))
    event_id = _clean_text(
        metadata.get("windows_event_id")
        or metadata.get("event_id")
        or metadata.get("record_id")
    )

    if not provider:
        match = re.search(r"Provider=([^|]+)", description, re.IGNORECASE)
        provider = _clean_text(match.group(1)) if match else ""
    if not channel:
        match = re.search(r"Channel=([^|]+)", description, re.IGNORECASE)
        channel = _clean_text(match.group(1)) if match else ""
    if not event_id:
        match = re.search(
            r"Windows Event ID\s+(\d+)",
            description,
            re.IGNORECASE,
        )
        event_id = match.group(1) if match else ""
    if not event_id:
        match = re.search(r"(?:WINDOWS_EVENT_|WINDOWS_)(\d+)$", event_type)
        event_id = match.group(1) if match else ""

    return provider, channel, event_id


def _extract_oracle_action(message: str) -> str:
    match = re.search(
        r"ACTION\s*:?\s*\[\d+\]\s*['\"](?P<action>.*?)['\"]",
        message,
        flags=re.IGNORECASE | re.DOTALL,
    )
    if not match:
        return ""
    action = re.sub(r"\s+", " ", match.group("action")).strip()
    return _truncate(action, 140)


def _key_details(
    *,
    source_filename: str,
    username: str | None,
    ip_address: str | None,
    hostname: str | None,
    process_name: str | None,
    process_id: str | None,
    file_path: str | None,
    event_data: dict[str, str],
) -> dict[str, str]:
    details: dict[str, str] = {}

    if source_filename:
        details["source"] = source_filename
    if username:
        details["user"] = username
    if process_name:
        details["process"] = process_name
    if process_id:
        details["process_id"] = process_id
    if ip_address:
        details["ip_address"] = ip_address
    if hostname:
        details["hostname"] = hostname
    if file_path:
        details["file"] = file_path

    for key, value in event_data.items():
        key_lower = key.casefold()
        if key_lower in {"application", "app", "image"} and "application" not in details:
            details["application"] = value
        elif "device_description" in key_lower:
            details["device"] = value
        elif key_lower in {"device", "endpoint", "targetdevice"} and "device" not in details:
            details["device"] = value
        elif "endpoint" in key_lower or "device" in key_lower:
            details.setdefault("device", value)

    return details


def _category_result(
    *,
    title: str,
    description: str,
    category: str,
    relevance: str,
    why: str,
    provider: str,
    channel: str,
    event_id: str,
    original_message: str,
    key_details: dict[str, str],
    status: str = "INTERPRETED",
) -> dict[str, Any]:
    return {
        "title": title,
        "category": category,
        "category_label": CATEGORY_LABELS.get(category, category),
        "description": description,
        "why_it_matters": why,
        "investigation_relevance": relevance,
        "relevance_label": RELEVANCE_LABELS.get(relevance, relevance),
        "provider": provider,
        "channel": channel,
        "event_id": event_id,
        "original_message": original_message,
        "key_details": key_details,
        "interpretation_status": status,
    }


def _rtklogging_interpretation(
    *,
    event_id: str,
    event_data: dict[str, str],
    provider: str,
    channel: str,
    original_message: str,
    key_details: dict[str, str],
) -> dict[str, Any] | None:
    data = {key.casefold(): value for key, value in event_data.items()}

    endpoint_key = next(
        (
            key
            for key in data
            if "default" in key and "endpt" in key
        ),
        None,
    )
    if event_id == "7" and endpoint_key:
        value = data[endpoint_key]
        lower = value.casefold()
        if "recording" in lower:
            title = "Default recording device changed"
            description = "The default audio recording device was changed."
        elif "playback" in lower:
            title = "Default playback device changed"
            description = "The default audio playback device was changed."
        elif "communication" in lower:
            title = "Default communications audio device changed"
            description = "The default communications audio device was changed."
        else:
            title = "Dell audio endpoint changed"
            description = "A Dell audio endpoint configuration changed."
        return _category_result(
            title=title,
            description=description,
            category="DEVICE_ACTIVITY",
            relevance="CONFIGURATION",
            why=(
                "Useful for understanding device configuration changes. Review "
                "surrounding user activity and other audio-device events."
            ),
            provider=provider,
            channel=channel,
            event_id=event_id,
            original_message=original_message,
            key_details=key_details,
        )

    mic_key = next(
        (
            key
            for key in data
            if "mic" in key and ("hotkey" in key or "mute" in key)
        ),
        None,
    )
    if mic_key:
        value = data[mic_key]
        return _category_result(
            title="Microphone mute state changed",
            description=f"Dell Audio changed the microphone mute state: {value}.",
            category="DEVICE_ACTIVITY",
            relevance="CONFIGURATION",
            why=(
                "Useful for understanding device-control activity. Review the "
                "user, time and nearby audio-device events."
            ),
            provider=provider,
            channel=channel,
            event_id=event_id,
            original_message=original_message,
            key_details=key_details,
        )

    if event_data:
        key, value = _select_meaningful_event_data(event_data)
        return _category_result(
            title=f"Dell Audio: {_humanize_key(key)}",
            description=f"Dell Audio reported {_humanize_key(key)}: {value}.",
            category="DEVICE_ACTIVITY",
            relevance="CONFIGURATION",
            why=(
                "Useful for reviewing Dell Audio configuration or device-control "
                "activity. Confirm whether the change was expected."
            ),
            provider=provider,
            channel=channel,
            event_id=event_id,
            original_message=original_message,
            key_details=key_details,
        )

    return None


def _windows_security_interpretation(
    *,
    event_id: str,
    event_data: dict[str, str],
    provider: str,
    channel: str,
    original_message: str,
    key_details: dict[str, str],
) -> dict[str, Any] | None:
    semantics = WINDOWS_EVENT_SEMANTICS.get(event_id)
    if semantics is None:
        return None

    description = semantics["description"]
    if event_id == "4624":
        user = event_data.get("TargetUserName")
        ip = event_data.get("IpAddress")
        if user or ip:
            parts = []
            if user:
                parts.append(f"user {user}")
            if ip:
                parts.append(f"from IP address {ip}")
            description = f"A user successfully signed in ({', '.join(parts)})."
    elif event_id == "4625":
        user = event_data.get("TargetUserName")
        ip = event_data.get("IpAddress")
        if user or ip:
            parts = []
            if user:
                parts.append(f"user {user}")
            if ip:
                parts.append(f"from IP address {ip}")
            description = f"A Windows sign-in attempt failed ({', '.join(parts)})."
    elif event_id == "4688":
        process = (
            event_data.get("NewProcessName")
            or event_data.get("ProcessName")
            or key_details.get("process")
        )
        if process:
            description = f"Windows process started: {process}."
    elif event_id == "7045":
        service = event_data.get("ServiceName")
        image = event_data.get("ImagePath")
        if service:
            description = f"Windows service installed: {service}."
            if image:
                description += f" Executable: {image}."

    return _category_result(
        title=semantics["title"],
        description=description,
        category=semantics["category"],
        relevance=semantics["relevance"],
        why=semantics["why"],
        provider=provider,
        channel=channel,
        event_id=event_id,
        original_message=original_message,
        key_details=key_details,
    )


def _generic_windows_interpretation(
    *,
    event_id: str,
    event_data: dict[str, str],
    provider: str,
    channel: str,
    original_message: str,
    key_details: dict[str, str],
) -> dict[str, Any]:
    provider_name = provider or "Windows"
    channel_lower = channel.casefold()
    provider_lower = provider.casefold()

    if "security" in provider_lower or "audit" in provider_lower:
        category = "SECURITY_ACTIVITY"
        relevance = "SECURITY_ACTIVITY"
    elif "dell" in provider_lower or "audio" in channel_lower:
        category = "DEVICE_ACTIVITY"
        relevance = "CONFIGURATION"
    elif channel_lower == "application":
        category = "APPLICATION_ACTIVITY"
        relevance = "APPLICATION_ACTIVITY"
    elif channel_lower == "system":
        category = "SYSTEM_CONFIGURATION"
        relevance = "CONFIGURATION"
    else:
        category = "UNKNOWN"
        relevance = "UNKNOWN"

    if event_data:
        key, value = _select_meaningful_event_data(event_data)
        title = f"{provider_name} event {event_id}".strip()
        description = (
            f"{provider_name} reported {_humanize_key(key)}: {value}."
        )
        status = "INTERPRETED"
    elif original_message:
        title = f"{provider_name} event {event_id}".strip()
        description = f"{provider_name} recorded event data: {_truncate(original_message)}"
        status = "INTERPRETED"
    else:
        title = f"Windows event {event_id}" if event_id else "Windows event"
        description = "Event recorded; interpretation unavailable."
        status = "FALLBACK"

    why = (
        "Review the provider, channel and original message for the exact "
        "forensic context. This event is not assumed to be suspicious."
    )
    if category == "UNKNOWN":
        why = (
            "Interpretation unavailable from the available provider and event "
            "metadata. Review the original message before drawing conclusions."
        )

    return _category_result(
        title=title,
        description=description,
        category=category,
        relevance=relevance,
        why=why,
        provider=provider,
        channel=channel,
        event_id=event_id,
        original_message=original_message,
        key_details=key_details,
        status=status,
    )


def _linux_interpretation(
    *,
    event_type: str,
    source_type: str,
    description: str,
    original_message: str,
    provider: str,
    channel: str,
    event_id: str,
    key_details: dict[str, str],
) -> dict[str, Any] | None:
    event_type_upper = event_type.upper()
    source_lower = source_type.casefold()

    if "AUTH_FAILURE" in event_type_upper or "FAILED_LOGIN" in event_type_upper:
        return _category_result(
            title="Failed sign-in attempt",
            description=_truncate(description or original_message),
            category="AUTHENTICATION",
            relevance="AUTHENTICATION",
            why=(
                "Useful for identifying repeated account targeting or possible "
                "password attacks. A single failure is not proof of compromise."
            ),
            provider=provider,
            channel=channel,
            event_id=event_id,
            original_message=original_message,
            key_details=key_details,
        )
    if "AUTH_SUCCESS" in event_type_upper or "SUCCESSFUL_LOGIN" in event_type_upper:
        return _category_result(
            title="Successful sign-in",
            description=_truncate(description or original_message),
            category="AUTHENTICATION",
            relevance="AUTHENTICATION",
            why=(
                "Useful for reconstructing account access and sign-in timing. "
                "It does not prove that the activity was authorized."
            ),
            provider=provider,
            channel=channel,
            event_id=event_id,
            original_message=original_message,
            key_details=key_details,
        )
    if "PRIVILEGE" in event_type_upper or "SUDO" in event_type_upper:
        return _category_result(
            title="Administrative privilege activity",
            description=_truncate(description or original_message),
            category="SECURITY_ACTIVITY",
            relevance="SECURITY_ACTIVITY",
            why=(
                "Useful for investigating administrative execution and possible "
                "privilege abuse. Review the command and account."
            ),
            provider=provider,
            channel=channel,
            event_id=event_id,
            original_message=original_message,
            key_details=key_details,
        )
    if "linux" in source_lower:
        return _category_result(
            title="Linux system activity",
            description=_truncate(description or original_message),
            category="SYSTEM_ACTIVITY",
            relevance="APPLICATION_ACTIVITY",
            why=(
                "Useful for reconstructing system activity. Review the service, "
                "host and surrounding events."
            ),
            provider=provider,
            channel=channel,
            event_id=event_id,
            original_message=original_message,
            key_details=key_details,
        )
    return None


def build_event_presentation(
    *,
    event_type: str,
    source_type: str,
    description: str | None,
    additional_metadata: dict[str, Any] | None,
    raw_record: str | None,
    source_filename: str = "",
    username: str | None = None,
    ip_address: str | None = None,
    hostname: str | None = None,
    process_name: str | None = None,
    process_id: str | None = None,
    file_path: str | None = None,
) -> dict[str, Any]:
    """Build a concise, provider-aware presentation without changing raw evidence."""
    metadata = additional_metadata or {}
    clean_description = _clean_text(description)
    provider, channel, event_id = _extract_provenance(
        metadata,
        event_type,
        clean_description,
    )
    original_message = _extract_original_message(metadata, raw_record)
    event_data = _event_data(metadata)
    key_details = _key_details(
        source_filename=source_filename,
        username=username,
        ip_address=ip_address,
        hostname=hostname,
        process_name=process_name,
        process_id=process_id,
        file_path=file_path,
        event_data=event_data,
    )

    provider_lower = provider.casefold()
    source_lower = source_type.casefold()
    event_type_upper = event_type.upper()

    if "oracle" in provider_lower:
        action = _extract_oracle_action(original_message)
        description_value = "Oracle database activity"
        if action:
            description_value = f"{description_value}: {action}"
        return _category_result(
            title="Oracle database activity",
            description=description_value,
            category="ORACLE_DATABASE_ACTIVITY",
            relevance="DATABASE_ACTIVITY",
            why=(
                "Useful for reconstructing database activity. Review the action, "
                "database user, client and surrounding database events."
            ),
            provider=provider,
            channel=channel,
            event_id=event_id,
            original_message=original_message,
            key_details=key_details,
        )

    if provider_lower == "rtklogging" or (
        "rtk" in provider_lower and "dellaudio" in channel.casefold()
    ):
        rtk_result = _rtklogging_interpretation(
            event_id=event_id,
            event_data=event_data,
            provider=provider,
            channel=channel,
            original_message=original_message,
            key_details=key_details,
        )
        if rtk_result:
            return rtk_result

    if source_lower == "windows_evtx" or "windows" in provider_lower:
        security_provider = (
            "security" in provider_lower
            or "audit" in provider_lower
            or event_type_upper.startswith("WINDOWS_SECURITY")
        )
        if security_provider:
            security_result = _windows_security_interpretation(
                event_id=event_id,
                event_data=event_data,
                provider=provider,
                channel=channel,
                original_message=original_message,
                key_details=key_details,
            )
            if security_result:
                return security_result
        return _generic_windows_interpretation(
            event_id=event_id,
            event_data=event_data,
            provider=provider,
            channel=channel,
            original_message=original_message,
            key_details=key_details,
        )

    linux_result = _linux_interpretation(
        event_type=event_type,
        source_type=source_type,
        description=clean_description,
        original_message=original_message,
        provider=provider,
        channel=channel,
        event_id=event_id,
        key_details=key_details,
    )
    if linux_result:
        return linux_result

    if clean_description:
        title = event_type.replace("_", " ").title()
        return _category_result(
            title=title,
            description=_truncate(clean_description),
            category="APPLICATION_ACTIVITY",
            relevance="APPLICATION_ACTIVITY",
            why=(
                "Useful for reconstructing application or source activity. "
                "Review the original message and surrounding events."
            ),
            provider=provider,
            channel=channel,
            event_id=event_id,
            original_message=original_message,
            key_details=key_details,
        )

    return _category_result(
        title="Event recorded",
        description="Event recorded; interpretation unavailable.",
        category="UNKNOWN",
        relevance="UNKNOWN",
        why=(
            "Interpretation unavailable from the available metadata. Review "
            "the original message before drawing conclusions."
        ),
        provider=provider,
        channel=channel,
        event_id=event_id,
        original_message=original_message,
        key_details=key_details,
        status="FALLBACK",
    )


def normalize_severity(raw_severity: str | int | None) -> str:
    """Normalize diverse log/EVTX severity representations to canonical levels."""
    if raw_severity is None:
        return "INFO"
    key = str(raw_severity).strip().upper()
    return SEVERITY_MAP.get(key, "INFO" if not key else "UNKNOWN")


def generate_event_uid() -> str:
    """Generate a unique event identifier."""
    return f"EVT-{uuid.uuid4().hex[:12].upper()}"


def build_unified_event(
    *,
    evidence_id: int,
    source_filename: str,
    raw_event: dict[str, Any],
    is_demo: bool = False,
    default_year: int | None = None,
) -> Event:
    """Convert parser output into a unified Event ORM record."""
    raw_ts = raw_event.get("timestamp")
    inherent_utc = bool(raw_event.get("inherent_utc", False))
    inherent_tz_label = raw_event.get("inherent_tz_label")

    ts_result: TimestampResult = normalize_timestamp(
        raw_ts,
        default_year=default_year,
        inherent_utc=inherent_utc,
        inherent_tz_label=inherent_tz_label,
    )

    additional_meta = raw_event.get("additional_metadata") or {}
    if not isinstance(additional_meta, dict):
        additional_meta = {"raw_extra": str(additional_meta)}

    extraction_status = raw_event.get("extraction_status") or "SUCCESS"
    if ts_result.status == "INVALID":
        extraction_status = "PARTIAL"

    def _clean_opt(val: Any, max_len: int | None = None) -> str | None:
        if val is None:
            return None
        clean = str(val).strip()
        if not clean or clean.lower() in {"nan", "none", "null", "-", "n/a"}:
            return None
        return clean[:max_len] if max_len else clean

    event_type = _clean_opt(raw_event.get("event_type"), 128) or "GENERAL_EVENT"
    source_type = _clean_opt(raw_event.get("source_type"), 64) or "unknown"
    username = _clean_opt(raw_event.get("username"), 128)
    ip_address = _clean_opt(raw_event.get("ip_address"), 64)
    hostname = _clean_opt(raw_event.get("hostname"), 128)
    process_name = _clean_opt(raw_event.get("process_name"), 255)
    process_id = _clean_opt(raw_event.get("process_id"), 64)
    file_path = _clean_opt(raw_event.get("file_path"), 512)
    presentation = build_event_presentation(
        event_type=event_type,
        source_type=source_type,
        description=_clean_opt(raw_event.get("description")),
        additional_metadata=additional_meta,
        raw_record=_clean_opt(raw_event.get("raw_record")),
        source_filename=source_filename,
        username=username,
        ip_address=ip_address,
        hostname=hostname,
        process_name=process_name,
        process_id=process_id,
        file_path=file_path,
    )

    return Event(
        event_uid=raw_event.get("event_uid") or generate_event_uid(),
        evidence_id=evidence_id,
        source_type=source_type,
        operating_system=_clean_opt(raw_event.get("operating_system"), 64) or "Unknown",
        source_filename=source_filename[:255],
        event_type=event_type,
        record_number=raw_event.get("record_number"),
        original_timestamp=ts_result.original_timestamp,
        normalized_timestamp=ts_result.normalized_utc,
        normalized_timestamp_iso=ts_result.normalized_iso,
        original_timezone=ts_result.original_timezone,
        timezone_known=ts_result.timezone_known,
        timestamp_status=ts_result.status,
        timestamp_assumption=ts_result.assumption,
        timestamp_error=ts_result.error,
        username=username,
        ip_address=ip_address,
        hostname=hostname,
        process_name=process_name,
        process_id=process_id,
        file_path=file_path,
        event_description=presentation["description"],
        severity=normalize_severity(raw_event.get("severity")),
        additional_metadata=json.dumps(additional_meta, default=str),
        raw_record=_clean_opt(raw_event.get("raw_record")),
        extraction_status=extraction_status,
        is_demo=is_demo,
    )
