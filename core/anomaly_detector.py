"""Rule-based, explainable timestamp anomaly detection engine."""

from __future__ import annotations

import uuid
from bisect import bisect_left, bisect_right
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from database.models import Event, TimestampAnomaly


FUTURE_TOLERANCE_SECONDS = 300  # 5 minutes tolerance for minor NTP drift
CHRONO_BACKWARD_THRESHOLD_SECONDS = 60  # Flag stream backward jump > 60s


def _uid() -> str:
    return f"ANM-{uuid.uuid4().hex[:10].upper()}"


def _format_utc(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def run_anomaly_detection(
    session: Session,
    *,
    reference_time_utc: datetime | None = None,
    clock_discrepancy_threshold_seconds: int = 120,
    preserve_verified: bool = True,
) -> list[TimestampAnomaly]:
    """
    Execute deterministic, explainable rule-based timestamp anomaly detection.

    Categories:
      A. INVALID_TIMESTAMP
      B. FUTURE_TIMESTAMP
      C. CHRONOLOGICAL_INCONSISTENCY
      D. POTENTIAL_CLOCK_DISCREPANCY
      E. MISSING_TIMEZONE
    """
    if reference_time_utc is None:
        ref_utc = datetime.now(timezone.utc).replace(tzinfo=None)
    elif reference_time_utc.tzinfo is not None:
        ref_utc = reference_time_utc.astimezone(timezone.utc).replace(tzinfo=None)
    else:
        ref_utc = reference_time_utc

    # Preserve investigator-reviewed statuses keyed by (event_id, anomaly_category)
    saved_reviews: dict[tuple[int | None, str], tuple[str, str | None]] = {}
    if preserve_verified:
        for existing in session.query(TimestampAnomaly).all():
            if existing.verification_status != "UNVERIFIED" or existing.investigator_notes:
                saved_reviews[(existing.event_id, existing.anomaly_category)] = (
                    existing.verification_status,
                    existing.investigator_notes,
                )

    session.query(TimestampAnomaly).delete()
    session.flush()

    events: list[Event] = session.query(Event).order_by(Event.evidence_id, Event.record_number, Event.id).all()
    findings: list[TimestampAnomaly] = []

    def _add_finding(
        *,
        event: Event,
        category: str,
        observed_ts: str | None,
        comparison_ts: str | None,
        diff_sec: float | None,
        severity: str,
        explanation: str,
        rule: str,
        verification: str,
    ) -> None:
        review = saved_reviews.get((event.id, category))
        findings.append(
            TimestampAnomaly(
                anomaly_uid=_uid(),
                event_id=event.id,
                evidence_id=event.evidence_id,
                anomaly_category=category,
                observed_timestamp=observed_ts,
                comparison_timestamp=comparison_ts,
                time_difference_seconds=diff_sec,
                severity=severity,
                explanation=explanation,
                detection_rule=rule,
                recommended_verification=verification,
                verification_status=review[0] if review else "UNVERIFIED",
                investigator_notes=review[1] if review else None,
                is_demo=event.is_demo,
                detected_at=ref_utc,
            )
        )

    # Rules A, B, E (per-event checks)
    for ev in events:
        if ev.timestamp_status in ("INVALID", "MISSING"):
            _add_finding(
                event=ev,
                category="INVALID_TIMESTAMP",
                observed_ts=ev.original_timestamp or "(empty)",
                comparison_ts=None,
                diff_sec=None,
                severity="HIGH" if ev.timestamp_status == "INVALID" else "MEDIUM",
                explanation=(
                    f"Event timestamp '{ev.original_timestamp or 'EMPTY'}' could not be reliably parsed into a valid datetime. "
                    f"Parser detail: {ev.timestamp_error or 'Unrecognized format'}. "
                    "This indicator may reflect log corruption, truncated output, an unsupported custom format, or deliberate record alteration."
                ),
                rule="RULE_A_UNPARSEABLE_OR_MISSING_TIMESTAMP",
                verification=(
                    "Inspect the raw source record and adjacent lines in the original evidence file to confirm whether "
                    "the timestamp format is non-standard or the record was damaged."
                ),
            )
            continue

        if ev.normalized_timestamp is not None:
            # Rule B: Future Timestamp
            delta_future = (ev.normalized_timestamp - ref_utc).total_seconds()
            if delta_future > FUTURE_TOLERANCE_SECONDS:
                sev = "CRITICAL" if delta_future > 86400 else "HIGH"
                _add_finding(
                    event=ev,
                    category="FUTURE_TIMESTAMP",
                    observed_ts=ev.normalized_timestamp_iso or _format_utc(ev.normalized_timestamp),
                    comparison_ts=_format_utc(ref_utc),
                    diff_sec=round(delta_future, 2),
                    severity=sev,
                    explanation=(
                        f"Normalized timestamp ({_format_utc(ev.normalized_timestamp)}) occurs {round(delta_future, 1)} seconds "
                        f"after the investigation reference time ({_format_utc(ref_utc)}). "
                        "Indicator only: this may result from an unsynchronized system clock/CMOS battery issue, wrong BIOS year, "
                        "unmarked local timezone offset appearing ahead of UTC, or manual forward-dating."
                    ),
                    rule="RULE_B_TIMESTAMP_AFTER_REFERENCE_TIME",
                    verification=(
                        "Verify BIOS/OS clock settings, NTP synchronization logs, and timezone configuration on the source host "
                        "before concluding intentional manipulation."
                    ),
                )

        # Rule E: Missing Timezone Information
        if not ev.timezone_known and ev.timestamp_status == "ASSUMED_UTC_FROM_NAIVE":
            _add_finding(
                event=ev,
                category="MISSING_TIMEZONE",
                observed_ts=ev.original_timestamp,
                comparison_ts=ev.normalized_timestamp_iso,
                diff_sec=None,
                severity="MEDIUM",
                explanation=(
                    f"Source timestamp '{ev.original_timestamp}' lacks an explicit timezone offset or zone identifier. "
                    f"Normalization status: {ev.timestamp_assumption or 'Provisionally ordered as UTC.'} "
                    "Cross-source comparisons involving this record may shift by several hours if the host used local time."
                ),
                rule="RULE_E_NAIVE_TIMESTAMP_REQUIRES_TZ_VERIFICATION",
                verification=(
                    "Confirm the source system's configured local timezone (e.g., /etc/timezone or Windows Registry TimeZoneInformation) "
                    "during the incident timeframe."
                ),
            )

    # Rule C: Chronological Inconsistency within comparable sequential streams
    # Group strictly by (evidence_id, source_type) and skip filesystem metadata records
    streams: dict[tuple[int, str], list[Event]] = defaultdict(list)
    for ev in events:
        if ev.source_type == "file_metadata":
            continue
        if ev.normalized_timestamp is not None and ev.record_number is not None:
            streams[(ev.evidence_id, ev.source_type)].append(ev)

    for (_evid, _stype), stream_events in streams.items():
        stream_events.sort(key=lambda e: (e.record_number or 0, e.id))
        prev_ev: Event | None = None
        for cur_ev in stream_events:
            if prev_ev is not None and prev_ev.normalized_timestamp and cur_ev.normalized_timestamp:
                backward_sec = (prev_ev.normalized_timestamp - cur_ev.normalized_timestamp).total_seconds()
                if backward_sec > CHRONO_BACKWARD_THRESHOLD_SECONDS:
                    sev = "HIGH" if backward_sec > 3600 else "MEDIUM"
                    _add_finding(
                        event=cur_ev,
                        category="CHRONOLOGICAL_INCONSISTENCY",
                        observed_ts=cur_ev.normalized_timestamp_iso or _format_utc(cur_ev.normalized_timestamp),
                        comparison_ts=prev_ev.normalized_timestamp_iso or _format_utc(prev_ev.normalized_timestamp),
                        diff_sec=round(-backward_sec, 2),
                        severity=sev,
                        explanation=(
                            f"Sequential record #{cur_ev.record_number} in '{cur_ev.source_filename}' carries timestamp "
                            f"{_format_utc(cur_ev.normalized_timestamp)}, which is {round(backward_sec, 1)}s EARLIER than "
                            f"preceding record #{prev_ev.record_number} ({_format_utc(prev_ev.normalized_timestamp)}) in the same log stream. "
                            "Possible explanations include NTP step-back adjustments, buffered async logging, log merge/append artifacts, "
                            "or retrospective record insertion."
                        ),
                        rule="RULE_C_INTRA_STREAM_BACKWARD_TIMESTAMP_JUMP",
                        verification=(
                            "Compare surrounding sequence numbers, check for NTP/chrony clock-step events, and inspect raw log integrity "
                            "around records #"
                            f"{prev_ev.record_number} and #{cur_ev.record_number}."
                        ),
                    )
            prev_ev = cur_ev

    # Rule D: Potential Clock Discrepancy across different evidence sources
    # Match events from DIFFERENT evidence files sharing strong identifiers (username+ip, hostname+username, or hostname+event_class)
    timed_events = [
        ev for ev in events
        if ev.normalized_timestamp is not None and ev.source_type != "file_metadata"
    ]
    seen_discrepancy_pairs: set[tuple[int, int]] = set()

    def _activity_bucket(ev: Event) -> str:
        et = (ev.event_type or "").upper()
        if any(k in et for k in ("AUTH", "LOGON", "LOGOFF", "SESSION", "SSH", "4624", "4625")):
            return "AUTH"
        if any(k in et for k in ("PRIVILEGE", "SUDO", "4672")):
            return "PRIV"
        if any(k in et for k in ("PROCESS", "4688", "SERVICE", "7045")):
            return "EXEC"
        return "GENERAL"

    activity_by_event_id = {
        ev.id: _activity_bucket(ev)
        for ev in timed_events
    }

    candidate_pairs: set[tuple[int, int]] = set()

    def _add_bucket_pairs(bucket: list[Event]) -> None:
        """Add cross-evidence event pairs whose timestamps are in the rule's range."""
        by_evidence: dict[int, list[Event]] = defaultdict(list)
        for ev in bucket:
            by_evidence[ev.evidence_id].append(ev)

        evidence_groups = list(by_evidence.values())
        for left_index, left_group in enumerate(evidence_groups):
            left_group.sort(key=lambda ev: ev.normalized_timestamp)
            left_times = [ev.normalized_timestamp for ev in left_group]

            for right_group in evidence_groups[left_index + 1:]:
                right_group.sort(key=lambda ev: ev.normalized_timestamp)
                right_times = [ev.normalized_timestamp for ev in right_group]

                if len(left_group) > len(right_group):
                    compare_group, indexed_group = right_group, left_group
                    compare_times, indexed_times = right_times, left_times
                else:
                    compare_group, indexed_group = left_group, right_group
                    compare_times, indexed_times = left_times, right_times

                for compare_ev in compare_group:
                    compare_ts = compare_ev.normalized_timestamp
                    earlier_start = bisect_left(
                        indexed_times,
                        compare_ts - timedelta(seconds=43200),
                    )
                    earlier_end = bisect_right(
                        indexed_times,
                        compare_ts - timedelta(seconds=clock_discrepancy_threshold_seconds),
                    )
                    later_start = bisect_left(
                        indexed_times,
                        compare_ts + timedelta(seconds=clock_discrepancy_threshold_seconds),
                    )
                    later_end = bisect_right(
                        indexed_times,
                        compare_ts + timedelta(seconds=43200),
                    )

                    for index in range(earlier_start, earlier_end):
                        indexed_ev = indexed_group[index]
                        candidate_pairs.add(
                            tuple(sorted((compare_ev.id, indexed_ev.id)))
                        )
                    for index in range(later_start, later_end):
                        indexed_ev = indexed_group[index]
                        candidate_pairs.add(
                            tuple(sorted((compare_ev.id, indexed_ev.id)))
                        )

    composite_buckets: dict[tuple[str, str, str], list[Event]] = defaultdict(list)
    activity_buckets: dict[tuple[str, str, str], list[Event]] = defaultdict(list)

    for ev in timed_events:
        username = (ev.username or "").strip().lower()
        ip_address = (ev.ip_address or "").strip().lower()
        hostname = (ev.hostname or "").strip().lower()
        activity = activity_by_event_id[ev.id]

        if username:
            if activity != "GENERAL":
                activity_buckets[("username", username, activity)].append(ev)
        if ip_address:
            if activity != "GENERAL":
                activity_buckets[("ip_address", ip_address, activity)].append(ev)
        if hostname:
            if activity != "GENERAL":
                activity_buckets[("hostname", hostname, activity)].append(ev)

        if username and ip_address:
            composite_buckets[("username+ip_address", username, ip_address)].append(ev)
        if username and hostname:
            composite_buckets[("username+hostname", username, hostname)].append(ev)
        if ip_address and hostname:
            composite_buckets[("ip_address+hostname", ip_address, hostname)].append(ev)

    for bucket in composite_buckets.values():
        _add_bucket_pairs(bucket)
    for bucket in activity_buckets.values():
        _add_bucket_pairs(bucket)

    event_by_id = {ev.id: ev for ev in timed_events}
    for event_id_a, event_id_b in candidate_pairs:
        ev_a = event_by_id[event_id_a]
        ev_b = event_by_id[event_id_b]
        if ev_a.evidence_id == ev_b.evidence_id:
            continue

        # Must share strong contextual link (not merely timestamp!)
        shared_reasons: list[str] = []
        if ev_a.username and ev_b.username and ev_a.username.lower() == ev_b.username.lower():
            if ev_a.username.lower() not in {"system", "root", "unknown"} or (
                ev_a.ip_address and ev_b.ip_address and ev_a.ip_address == ev_b.ip_address
            ):
                shared_reasons.append(f"username='{ev_a.username}'")
        if ev_a.ip_address and ev_b.ip_address and ev_a.ip_address == ev_b.ip_address:
            if ev_a.ip_address not in {"127.0.0.1", "::1"}:
                shared_reasons.append(f"ip_address='{ev_a.ip_address}'")
        if ev_a.hostname and ev_b.hostname and ev_a.hostname.lower() == ev_b.hostname.lower():
            shared_reasons.append(f"hostname='{ev_a.hostname}'")

        # Require either >=2 shared identifiers or same hostname+activity_bucket, or same user+activity_bucket
        bucket_a = activity_by_event_id[ev_a.id]
        bucket_b = activity_by_event_id[ev_b.id]
        strong_link = (
            len(shared_reasons) >= 2
            or (len(shared_reasons) == 1 and bucket_a == bucket_b and bucket_a != "GENERAL")
        )
        if not strong_link:
            continue

        diff_sec = abs((ev_a.normalized_timestamp - ev_b.normalized_timestamp).total_seconds())
        # Flag discrepancies between threshold (e.g. 120s) and 12 hours (43200s) that may indicate clock skew or TZ offset mismatch
        if clock_discrepancy_threshold_seconds <= diff_sec <= 43200:
            pair_key = (min(ev_a.id, ev_b.id), max(ev_a.id, ev_b.id))
            if pair_key in seen_discrepancy_pairs:
                continue
            seen_discrepancy_pairs.add(pair_key)

            tz_hint = ""
            if not ev_a.timezone_known or not ev_b.timezone_known:
                tz_hint = " Note: At least one record lacks an explicit timezone, so a timezone offset difference could explain this gap."

            sev = "HIGH" if diff_sec >= 1800 else "MEDIUM"
            _add_finding(
                event=ev_a,
                category="POTENTIAL_CLOCK_DISCREPANCY",
                observed_ts=f"{ev_a.source_filename}: {ev_a.normalized_timestamp_iso}",
                comparison_ts=f"{ev_b.source_filename}: {ev_b.normalized_timestamp_iso}",
                diff_sec=round(diff_sec, 2),
                severity=sev,
                explanation=(
                    f"Related {bucket_a} events sharing {', '.join(shared_reasons)} across '{ev_a.source_filename}' "
                    f"and '{ev_b.source_filename}' differ by {round(diff_sec, 1)}s ({round(diff_sec / 60.0, 2)} min). "
                    "This is a potential clock discrepancy indicator, NOT proof of clock tampering; "
                    "possible explanations include host clock skew, timezone misconfiguration, logging latency, or separate sessions."
                    + tz_hint
                ),
                rule="RULE_D_CROSS_SOURCE_CLOCK_OR_TZ_DISCREPANCY",
                verification=(
                    "Check NTP offset records, compare timezone settings on both hosts, and verify whether both records "
                    "correspond to the same underlying event or distinct user actions."
                ),
            )

    session.add_all(findings)
    session.flush()
    return findings
