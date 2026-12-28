
"""Streaming parser for Linux syslog, auth.log, and system logs."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Iterator


ISO_SYSLOG_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"
    r"(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}|\s+[A-Z]{2,5})?)\s+"
    r"(?P<host>[A-Za-z0-9._-]+)\s+"
    r"(?P<proc>[A-Za-z0-9_./-]+?)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.+)$"
)

BSD_SYSLOG_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>[A-Za-z0-9._-]+)\s+"
    r"(?P<proc>[A-Za-z0-9_./-]+?)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.+)$"
)

MALFORMED_TS_SYSLOG_RE = re.compile(
    r"^(?P<ts>[A-Za-z0-9_:+./-]{6,40})\s+"
    r"(?P<host>[A-Za-z0-9._-]+)\s+"
    r"(?P<proc>[A-Za-z0-9_./-]+?)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.+)$"
)

IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)

USER_PATTERNS = [
    re.compile(
        r"for\s+(?:invalid\s+user\s+)?"
        r"(?P<u>[A-Za-z0-9_.-]+)\s+from\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\buser[=\s:]+(?P<u>[A-Za-z0-9_.-]+)",
        re.IGNORECASE,
    ),
    re.compile(
        r"session\s+(?:opened|closed)\s+for\s+user\s+"
        r"(?P<u>[A-Za-z0-9_.-]+)",
        re.IGNORECASE,
    ),
    re.compile(
        r"^\s*(?P<u>[A-Za-z0-9_.-]+)\s*:\s+TTY=",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bnew\s+user:\s+name=(?P<u>[A-Za-z0-9_.-]+)",
        re.IGNORECASE,
    ),
]


def _classify_linux_event(proc: str, msg: str) -> tuple[str, str]:
    lower_msg = msg.lower()
    lower_proc = proc.lower()

    if (
        "failed password" in lower_msg
        or "authentication failure" in lower_msg
        or "invalid user" in lower_msg
    ):
        return "LINUX_AUTH_FAILURE", "HIGH"

    if (
        "accepted password" in lower_msg
        or "accepted publickey" in lower_msg
    ):
        return "LINUX_AUTH_SUCCESS", "INFO"

    if "sudo" in lower_proc or "su[" in lower_proc or "command=" in lower_msg:
        if "incorrect password" in lower_msg or "not in sudoers" in lower_msg:
            return "LINUX_PRIVILEGE_FAILURE", "HIGH"
        return "LINUX_PRIVILEGE_ESCALATION", "MEDIUM"

    if "session opened" in lower_msg or "session closed" in lower_msg:
        return "LINUX_SESSION_EVENT", "INFO"

    if (
        "new user" in lower_msg
        or "useradd" in lower_proc
        or "usermod" in lower_proc
    ):
        return "LINUX_ACCOUNT_MODIFICATION", "MEDIUM"

    if any(
        word in lower_msg
        for word in ("critical", "panic", "fatal", "segfault", "oom-killer")
    ):
        return "LINUX_SYSTEM_CRITICAL", "CRITICAL"

    if any(
        word in lower_msg
        for word in ("error", "denied", "refused", "unauthorized", "blocked")
    ):
        return "LINUX_SYSTEM_ERROR", "HIGH"

    if any(word in lower_msg for word in ("warn", "timeout", "retry")):
        return "LINUX_SYSTEM_WARNING", "MEDIUM"

    if "cron" in lower_proc:
        return "LINUX_CRON_JOB", "INFO"

    if "sshd" in lower_proc or "pam" in lower_msg:
        return "LINUX_AUTH_EVENT", "INFO"

    return "LINUX_SYSTEM_LOG", "INFO"


def _extract_username(proc: str, msg: str) -> str | None:
    for pattern in USER_PATTERNS:
        match = pattern.search(msg)
        if match:
            candidate = match.group("u").strip("(),;")
            if candidate.lower() not in {
                "from", "by", "on", "unknown", "root?"
            }:
                return candidate
    return None


def _parse_line(
    line: str,
    line_number: int,
    filename: str,
) -> tuple[dict[str, Any] | None, dict[str, str] | None]:
    line = line.strip()

    if not line or line.startswith("#"):
        return None, None

    match = (
        ISO_SYSLOG_RE.match(line)
        or BSD_SYSLOG_RE.match(line)
        or MALFORMED_TS_SYSLOG_RE.match(line)
    )

    if not match:
        return None, {
            "record_reference": f"Line {line_number}",
            "message": (
                "Line does not match supported Linux "
                "syslog/auth/timestamped log format."
            ),
            "raw_snippet": line[:300],
        }

    timestamp = match.group("ts").strip()
    hostname = match.group("host").strip()
    process = match.group("proc").strip()
    process_id = match.group("pid")
    message = match.group("msg").strip()

    ip_match = IPV4_RE.search(message)
    ip_address = ip_match.group(0) if ip_match else None

    username = _extract_username(process, message)
    event_type, severity = _classify_linux_event(process, message)

    source_type = (
        "linux_auth"
        if (
            "auth" in filename.lower()
            or "sshd" in process.lower()
            or "sudo" in process.lower()
        )
        else "linux_syslog"
    )

    return {
        "source_type": source_type,
        "operating_system": "Linux",
        "event_type": event_type,
        "record_number": line_number,
        "timestamp": timestamp,
        "inherent_utc": False,
        "username": username,
        "ip_address": ip_address,
        "hostname": hostname,
        "process_name": process,
        "process_id": process_id,
        "description": f"[{process}] {message}",
        "severity": severity,
        "additional_metadata": {
            "line_number": line_number,
            "service": process,
        },
        "raw_record": line,
    }, None


def iter_linux_log_evidence(
    file_path: str | Path,
) -> Iterator[tuple[dict[str, Any] | None, dict[str, str] | None]]:
    """Yield Linux log events and rejected records incrementally."""

    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError(f"Linux log file not found: {path}")

    try:
        with path.open(
            "rb"
        ) as binary_file:
            if b"\x00" in binary_file.read(4096):
                raise ValueError(
                    f"File '{path.name}' appears to contain binary data "
                    "rather than a text log."
                )

        with path.open(
            "r",
            encoding="utf-8-sig",
            errors="replace",
            newline=None,
        ) as text_file:
            for line_number, raw_line in enumerate(text_file, start=1):
                event, rejected = _parse_line(
                    raw_line,
                    line_number,
                    path.name,
                )

                if event is not None or rejected is not None:
                    yield event, rejected

    except OSError as exc:
        raise ValueError(
            f"Unable to read log file '{path.name}': {exc}"
        ) from exc


def parse_linux_log_evidence(
    file_path: str | Path,
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Compatibility wrapper that collects the streaming parser output."""

    events: list[dict[str, Any]] = []
    rejected: list[dict[str, str]] = []

    for event, rejection in iter_linux_log_evidence(file_path):
        if event is not None:
            events.append(event)
        if rejection is not None:
            rejected.append(rejection)

    return events, rejected
