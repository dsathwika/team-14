"""Format-aware Linux syslog, auth.log, and system log parser."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any


# ISO / RFC 5424 / extended syslog:
# e.g. 2026-10-15T14:23:11+00:00 web-01 sshd[4412]: Failed password for admin from 10.0.0.5 port 22 ssh2
ISO_SYSLOG_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}|\s+[A-Z]{2,5})?)\s+"
    r"(?P<host>[A-Za-z0-9._-]+)\s+"
    r"(?P<proc>[A-Za-z0-9_./-]+?)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.+)$"
)

# Classic BSD Syslog:
# e.g. Oct 15 14:23:11 web-01 sshd[4412]: Accepted publickey for alice from 192.168.10.22 port 55211
BSD_SYSLOG_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>[A-Za-z0-9._-]+)\s+"
    r"(?P<proc>[A-Za-z0-9_./-]+?)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.+)$"
)

# Malformed timestamp followed by syslog body (captured so timestamp engine & anomaly engine classify it!)
MALFORMED_TS_SYSLOG_RE = re.compile(
    r"^(?P<ts>[A-Za-z0-9_:+./-]{6,40})\s+"
    r"(?P<host>[A-Za-z0-9._-]+)\s+"
    r"(?P<proc>[A-Za-z0-9_./-]+?)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.+)$"
)

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
USER_PATTERNS = [
    re.compile(r"for\s+(?:invalid\s+user\s+)?(?P<u>[A-Za-z0-9_.-]+)\s+from\b", re.IGNORECASE),
    re.compile(r"\buser[=\s:]+(?P<u>[A-Za-z0-9_.-]+)", re.IGNORECASE),
    re.compile(r"session\s+(?:opened|closed)\s+for\s+user\s+(?P<u>[A-Za-z0-9_.-]+)", re.IGNORECASE),
    re.compile(r"^\s*(?P<u>[A-Za-z0-9_.-]+)\s*:\s+TTY=", re.IGNORECASE),  # sudo log style
    re.compile(r"\bnew\s+user:\s+name=(?P<u>[A-Za-z0-9_.-]+)", re.IGNORECASE),
]


def _classify_linux_event(proc: str, msg: str) -> tuple[str, str]:
    lower_msg = msg.lower()
    lower_proc = proc.lower()

    if "failed password" in lower_msg or "authentication failure" in lower_msg or "invalid user" in lower_msg:
        return "LINUX_AUTH_FAILURE", "HIGH"
    if "accepted password" in lower_msg or "accepted publickey" in lower_msg:
        return "LINUX_AUTH_SUCCESS", "INFO"
    if "sudo" in lower_proc or "su[" in lower_proc or "command=" in lower_msg:
        if "incorrect password" in lower_msg or "not in sudoers" in lower_msg:
            return "LINUX_PRIVILEGE_FAILURE", "HIGH"
        return "LINUX_PRIVILEGE_ESCALATION", "MEDIUM"
    if "session opened" in lower_msg or "session closed" in lower_msg:
        return "LINUX_SESSION_EVENT", "INFO"
    if "new user" in lower_msg or "useradd" in lower_proc or "usermod" in lower_proc:
        return "LINUX_ACCOUNT_MODIFICATION", "MEDIUM"
    if any(k in lower_msg for k in ("critical", "panic", "fatal", "segfault", "oom-killer")):
        return "LINUX_SYSTEM_CRITICAL", "CRITICAL"
    if any(k in lower_msg for k in ("error", "denied", "refused", "unauthorized", "blocked")):
        return "LINUX_SYSTEM_ERROR", "HIGH"
    if any(k in lower_msg for k in ("warn", "timeout", "retry")):
        return "LINUX_SYSTEM_WARNING", "MEDIUM"
    if "cron" in lower_proc:
        return "LINUX_CRON_JOB", "INFO"
    if "sshd" in lower_proc or "pam" in lower_msg:
        return "LINUX_AUTH_EVENT", "INFO"
    return "LINUX_SYSTEM_LOG", "INFO"


def _extract_username(proc: str, msg: str) -> str | None:
    for pattern in USER_PATTERNS:
        m = pattern.search(msg)
        if m:
            candidate = m.group("u").strip("(),;")
            if candidate.lower() not in {"from", "by", "on", "unknown", "root?"}:
                return candidate
    return None


def parse_linux_log_evidence(file_path: str | Path) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """
    Parse Linux syslog, auth.log, or general system logs line by line.

    Returns:
        Tuple of (extracted_event_dicts, rejected_record_dicts).
    """
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"Linux log file not found: {path}")

    events: list[dict[str, Any]] = []
    rejected: list[dict[str, str]] = []

    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise ValueError(f"Unable to read log file '{path.name}': {exc}") from exc

    # Reject binary payloads disguised as .log/.txt
    if b"\x00" in raw_bytes[:4096]:
        raise ValueError(f"File '{path.name}' appears to contain binary data rather than a text log.")

    text = raw_bytes.decode("utf-8", errors="replace")
    lines = text.splitlines()

    for line_no, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        match = ISO_SYSLOG_RE.match(line) or BSD_SYSLOG_RE.match(line) or MALFORMED_TS_SYSLOG_RE.match(line)
        if not match:
            rejected.append(
                {
                    "record_reference": f"Line {line_no}",
                    "message": "Line does not match supported Linux syslog/auth/timestamped log format.",
                    "raw_snippet": line[:300],
                }
            )
            continue

        ts_str = match.group("ts").strip()
        hostname = match.group("host").strip()
        proc = match.group("proc").strip()
        pid = match.group("pid")
        msg = match.group("msg").strip()

        ip_match = IPV4_RE.search(msg)
        ip_address = ip_match.group(0) if ip_match else None
        username = _extract_username(proc, msg)
        event_type, severity = _classify_linux_event(proc, msg)

        source_type = "linux_auth" if ("auth" in path.name.lower() or "sshd" in proc.lower() or "sudo" in proc.lower()) else "linux_syslog"

        events.append(
            {
                "source_type": source_type,
                "operating_system": "Linux",
                "event_type": event_type,
                "record_number": line_no,
                "timestamp": ts_str,
                "inherent_utc": False,
                "username": username,
                "ip_address": ip_address,
                "hostname": hostname,
                "process_name": proc,
                "process_id": pid,
                "description": f"[{proc}] {msg}",
                "severity": severity,
                "additional_metadata": {
                    "line_number": line_no,
                    "service": proc,
                },
                "raw_record": line,
            }
        )

    return events, rejected
