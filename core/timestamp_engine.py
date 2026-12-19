"""Dedicated timestamp normalization engine with strict timezone provenance."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone, tzinfo
from email.utils import parsedate_to_datetime
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from dateutil import parser as dateutil_parser


# Explicit timezone abbreviation offsets (only unambiguous or explicitly documented mappings)
TZ_ABBREVIATIONS: dict[str, tuple[int, str]] = {
    "UTC": (0, "UTC"),
    "GMT": (0, "GMT (+00:00)"),
    "Z": (0, "UTC (Z)"),
    "EST": (-5 * 3600, "EST (-05:00)"),
    "EDT": (-4 * 3600, "EDT (-04:00)"),
    "CST": (-6 * 3600, "CST (-06:00)"),
    "CDT": (-5 * 3600, "CDT (-05:00)"),
    "MST": (-7 * 3600, "MST (-07:00)"),
    "MDT": (-6 * 3600, "MDT (-06:00)"),
    "PST": (-8 * 3600, "PST (-08:00)"),
    "PDT": (-7 * 3600, "PDT (-07:00)"),
    "CET": (1 * 3600, "CET (+01:00)"),
    "CEST": (2 * 3600, "CEST (+02:00)"),
    "IST": (5 * 3600 + 1800, "IST (+05:30)"),
    "JST": (9 * 3600, "JST (+09:00)"),
    "AEST": (10 * 3600, "AEST (+10:00)"),
    "AEDT": (11 * 3600, "AEDT (+11:00)"),
}

# Regex patterns for structured format detection
SYSLOG_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})(?:\.(?P<frac>\d+))?$"
)
APACHE_CLF_RE = re.compile(
    r"^(?P<day>\d{2})/(?P<month>[A-Za-z]{3})/(?P<year>\d{4}):(?P<time>\d{2}:\d{2}:\d{2})\s*(?P<tz>[+-]\d{4})?$"
)
UNIX_EPOCH_RE = re.compile(r"^\d{10}(?:\.\d+)?$|^\d{13}$")
TRAILING_TZ_ABBR_RE = re.compile(r"^(?P<body>.+?)\s+(?P<abbr>[A-Za-z]{1,5})$")
EXPLICIT_OFFSET_RE = re.compile(r"(Z|[+-]\d{2}:?\d{2})$", re.IGNORECASE)


@dataclass
class TimestampResult:
    """Result of normalizing an input timestamp string."""

    original_timestamp: str | None
    normalized_utc: datetime | None
    normalized_iso: str | None
    original_timezone: str | None
    timezone_known: bool
    status: str  # NORMALIZED | ASSUMED_UTC_FROM_NAIVE | INVALID | MISSING
    assumption: str | None
    error: str | None


def _format_offset(tz: tzinfo | None, dt: datetime) -> str:
    if tz is None:
        return "Unknown"
    offset = tz.utcoffset(dt)
    if offset is None:
        return str(tz)
    total_seconds = int(offset.total_seconds())
    if total_seconds == 0:
        return "UTC (+00:00)"
    sign = "+" if total_seconds >= 0 else "-"
    total_seconds = abs(total_seconds)
    hours, rem = divmod(total_seconds, 3600)
    minutes = rem // 60
    tz_name = dt.tzname() or ""
    offset_str = f"UTC{sign}{hours:02d}:{minutes:02d}"
    if tz_name and tz_name not in offset_str and not tz_name.startswith(("UTC", "+", "-")):
        return f"{tz_name} ({offset_str})"
    return offset_str


def _build_tzinfos() -> dict[str, timezone]:
    return {
        abbr: timezone(timedelta(seconds=offset_sec), name=abbr)
        for abbr, (offset_sec, _) in TZ_ABBREVIATIONS.items()
    }


_TZINFOS = _build_tzinfos()


def normalize_timestamp(
    raw_value: str | int | float | None,
    *,
    default_year: int | None = None,
    inherent_utc: bool = False,
    inherent_tz_label: str | None = None,
) -> TimestampResult:
    """
    Parse and normalize a timestamp without silently masking missing timezones.

    Args:
        raw_value: Original timestamp string or numeric Unix epoch.
        default_year: Reference year used for yearless syslog timestamps (e.g., "Oct 15 14:23:11").
        inherent_utc: True only when the binary/format specification guarantees UTC (e.g. EVTX SystemTime).
        inherent_tz_label: Optional source timezone label when inherent_utc is True.
    """
    if raw_value is None:
        return TimestampResult(
            original_timestamp=None,
            normalized_utc=None,
            normalized_iso=None,
            original_timezone=None,
            timezone_known=False,
            status="MISSING",
            assumption=None,
            error="Timestamp field is empty or missing.",
        )

    raw_str = str(raw_value).strip()
    if not raw_str or raw_str.lower() in {"null", "none", "n/a", "na", "-", "invalid"}:
        return TimestampResult(
            original_timestamp=raw_str or None,
            normalized_utc=None,
            normalized_iso=None,
            original_timezone=None,
            timezone_known=False,
            status="INVALID" if raw_str else "MISSING",
            assumption=None,
            error=f"Unparseable or sentinel timestamp value: '{raw_str}'." if raw_str else "Timestamp is blank.",
        )

    # 1. Unix epoch timestamps (always defined as seconds/milliseconds since 1970-01-01T00:00:00Z)
    if UNIX_EPOCH_RE.match(raw_str):
        try:
            num = float(raw_str)
            if len(raw_str.split(".")[0]) == 13:
                num = num / 1000.0
            dt_utc = datetime.fromtimestamp(num, tz=timezone.utc)
            naive_utc = dt_utc.replace(tzinfo=None)
            return TimestampResult(
                original_timestamp=raw_str,
                normalized_utc=naive_utc,
                normalized_iso=dt_utc.strftime("%Y-%m-%dT%H:%M:%S.%fZ")[:-3] + "Z"
                if naive_utc.microsecond
                else dt_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
                original_timezone="Unix Epoch (UTC)",
                timezone_known=True,
                status="NORMALIZED",
                assumption=None,
                error=None,
            )
        except (ValueError, OverflowError, OSError) as exc:
            return TimestampResult(
                original_timestamp=raw_str,
                normalized_utc=None,
                normalized_iso=None,
                original_timezone=None,
                timezone_known=False,
                status="INVALID",
                assumption=None,
                error=f"Unix epoch out of valid range: {exc}",
            )

    # 2. Yearless syslog BSD timestamps (e.g., "Oct 15 14:23:11")
    syslog_match = SYSLOG_RE.match(raw_str)
    if syslog_match:
        ref_year = default_year or datetime.now(timezone.utc).year
        try:
            base_str = (
                f"{ref_year} {syslog_match.group('month')} "
                f"{int(syslog_match.group('day')):02d} {syslog_match.group('time')}"
            )
            if syslog_match.group("frac"):
                base_str += f".{syslog_match.group('frac')[:6]}"
                parsed = datetime.strptime(base_str, "%Y %b %d %H:%M:%S.%f")
            else:
                parsed = datetime.strptime(base_str, "%Y %b %d %H:%M:%S")

            assumption = (
                f"Syslog format omits both year (provisional year {ref_year}) and timezone "
                f"(provisionally treated as UTC for chronological sorting). Verify host local timezone."
            )
            return TimestampResult(
                original_timestamp=raw_str,
                normalized_utc=parsed,
                normalized_iso=parsed.strftime("%Y-%m-%dT%H:%M:%S") + " (assumed UTC)",
                original_timezone="Unknown (Syslog omits TZ)",
                timezone_known=False,
                status="ASSUMED_UTC_FROM_NAIVE",
                assumption=assumption,
                error=None,
            )
        except ValueError as exc:
            return TimestampResult(
                original_timestamp=raw_str,
                normalized_utc=None,
                normalized_iso=None,
                original_timezone=None,
                timezone_known=False,
                status="INVALID",
                assumption=None,
                error=f"Malformed syslog timestamp: {exc}",
            )

    # 3. Apache / Common Log Format ("15/Oct/2026:14:23:11 +0000")
    clf_match = APACHE_CLF_RE.match(raw_str)
    if clf_match:
        try:
            tz_part = clf_match.group("tz")
            dt_base = f"{clf_match.group('day')}/{clf_match.group('month')}/{clf_match.group('year')}:{clf_match.group('time')}"
            if tz_part:
                parsed = datetime.strptime(f"{dt_base} {tz_part}", "%d/%b/%Y:%H:%M:%S %z")
                utc_dt = parsed.astimezone(timezone.utc)
                return TimestampResult(
                    original_timestamp=raw_str,
                    normalized_utc=utc_dt.replace(tzinfo=None),
                    normalized_iso=utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    original_timezone=_format_offset(parsed.tzinfo, parsed),
                    timezone_known=True,
                    status="NORMALIZED",
                    assumption=None,
                    error=None,
                )
            parsed = datetime.strptime(dt_base, "%d/%b/%Y:%H:%M:%S")
            return TimestampResult(
                original_timestamp=raw_str,
                normalized_utc=parsed,
                normalized_iso=parsed.strftime("%Y-%m-%dT%H:%M:%S") + " (assumed UTC)",
                original_timezone="Unknown",
                timezone_known=False,
                status="ASSUMED_UTC_FROM_NAIVE",
                assumption="No timezone offset in CLF timestamp; provisionally treated as UTC for timeline ordering.",
                error=None,
            )
        except ValueError as exc:
            return TimestampResult(
                original_timestamp=raw_str,
                normalized_utc=None,
                normalized_iso=None,
                original_timezone=None,
                timezone_known=False,
                status="INVALID",
                assumption=None,
                error=f"Malformed CLF timestamp: {exc}",
            )

    # 4. Handle IANA timezone suffixes like "2026-10-15 14:23:11 America/New_York"
    parsed_dt: datetime | None = None
    explicit_tz_label: str | None = None

    iana_split = raw_str.rsplit(" ", 1)
    if len(iana_split) == 2 and "/" in iana_split[1]:
        try:
            zi = ZoneInfo(iana_split[1])
            base_dt = dateutil_parser.parse(iana_split[0], fuzzy=False)
            if base_dt.tzinfo is None:
                parsed_dt = base_dt.replace(tzinfo=zi)
                explicit_tz_label = iana_split[1]
        except (ZoneInfoNotFoundError, ValueError, TypeError):
            parsed_dt = None

    # 5. Trailing known timezone abbreviation (e.g., "2026-10-15 14:23:11 IST")
    if parsed_dt is None:
        abbr_match = TRAILING_TZ_ABBR_RE.match(raw_str)
        if abbr_match:
            abbr = abbr_match.group("abbr").upper()
            if abbr in TZ_ABBREVIATIONS:
                offset_sec, label = TZ_ABBREVIATIONS[abbr]
                try:
                    base_dt = dateutil_parser.parse(abbr_match.group("body"), fuzzy=False)
                    if base_dt.tzinfo is None:
                        tz = timezone(timedelta(seconds=offset_sec), name=abbr)
                        parsed_dt = base_dt.replace(tzinfo=tz)
                        explicit_tz_label = label
                except (ValueError, TypeError):
                    parsed_dt = None

    # 6. Standard ISO 8601, RFC 2822, or general dateutil parsing
    if parsed_dt is None:
        # Reject strings that have no date separator or look like pure text/gibberish
        if not re.search(r"\d{2,4}[-/:]\d{1,2}", raw_str) and "," not in raw_str:
            return TimestampResult(
                original_timestamp=raw_str,
                normalized_utc=None,
                normalized_iso=None,
                original_timezone=None,
                timezone_known=False,
                status="INVALID",
                assumption=None,
                error=f"String '{raw_str}' does not match any supported date/time format.",
            )
        try:
            # Try strict ISO first
            iso_candidate = raw_str.replace("Z", "+00:00") if raw_str.endswith(("Z", "z")) else raw_str
            parsed_dt = datetime.fromisoformat(iso_candidate)
        except ValueError:
            try:
                parsed_dt = parsedate_to_datetime(raw_str)
            except (TypeError, ValueError):
                try:
                    parsed_dt = dateutil_parser.parse(raw_str, fuzzy=False, tzinfos=_TZINFOS)
                except (ValueError, TypeError, OverflowError) as exc:
                    return TimestampResult(
                        original_timestamp=raw_str,
                        normalized_utc=None,
                        normalized_iso=None,
                        original_timezone=None,
                        timezone_known=False,
                        status="INVALID",
                        assumption=None,
                        error=f"Failed to parse timestamp '{raw_str}': {exc}",
                    )

    # Sanity check year range
    if parsed_dt.year < 1970 or parsed_dt.year > 2100:
        return TimestampResult(
            original_timestamp=raw_str,
            normalized_utc=None,
            normalized_iso=None,
            original_timezone=None,
            timezone_known=False,
            status="INVALID",
            assumption=None,
            error=f"Parsed year {parsed_dt.year} is outside valid forensic bounds (1970-2100).",
        )

    # Check timezone presence
    if parsed_dt.tzinfo is not None and parsed_dt.tzinfo.utcoffset(parsed_dt) is not None:
        utc_dt = parsed_dt.astimezone(timezone.utc)
        naive_utc = utc_dt.replace(tzinfo=None)
        tz_label = explicit_tz_label or _format_offset(parsed_dt.tzinfo, parsed_dt)
        iso_out = (
            utc_dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
            if naive_utc.microsecond
            else utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        )
        return TimestampResult(
            original_timestamp=raw_str,
            normalized_utc=naive_utc,
            normalized_iso=iso_out,
            original_timezone=tz_label,
            timezone_known=True,
            status="NORMALIZED",
            assumption=None,
            error=None,
        )

    # Format inherently specifies UTC (e.g., EVTX SystemTime or OS filesystem mtime/atime/ctime from stat)
    if inherent_utc:
        naive_utc = parsed_dt
        iso_out = (
            naive_utc.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
            if naive_utc.microsecond
            else naive_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        )
        return TimestampResult(
            original_timestamp=raw_str,
            normalized_utc=naive_utc,
            normalized_iso=iso_out,
            original_timezone=inherent_tz_label or "UTC (Format Specification)",
            timezone_known=True,
            status="NORMALIZED",
            assumption=None,
            error=None,
        )

    # Timezone-naive timestamp: NEVER silently pretend timezone was known!
    iso_provisional = (
        parsed_dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]
        if parsed_dt.microsecond
        else parsed_dt.strftime("%Y-%m-%dT%H:%M:%S")
    ) + " (assumed UTC)"
    return TimestampResult(
        original_timestamp=raw_str,
        normalized_utc=parsed_dt,
        normalized_iso=iso_provisional,
        original_timezone="Unknown (Timezone-naive)",
        timezone_known=False,
        status="ASSUMED_UTC_FROM_NAIVE",
        assumption=(
            "Original timestamp lacked timezone offset or zone designator. "
            "Provisionally placed on timeline assuming UTC; verify source system clock/timezone."
        ),
        error=None,
    )
