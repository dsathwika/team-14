"""Rule-based cross-source event correlation engine."""

from __future__ import annotations

import json
import ipaddress
import uuid
from collections import defaultdict
from typing import Any

from sqlalchemy.orm import Session

from database.models import CorrelationGroup, CorrelationRelationship, Event


GENERIC_IGNORED_USERNAMES = {
    "-", "admin", "administrator", "anonymous", "anonymous logon",
    "current user", "guest", "local service", "n/a", "none", "not available",
    "null", "root", "service", "system", "unknown", "user",
}
GENERIC_IGNORED_HOSTS = {
    "-", "computer", "desktop", "device", "host", "linux", "local",
    "localhost", "localhost.localdomain", "machine", "n/a", "none",
    "not available", "null", "server", "system", "unknown", "windows",
}


def _normalize_text(value: str | None) -> str | None:
    if value is None:
        return None
    normalized = " ".join(str(value).strip().split()).casefold()
    return normalized or None


def _normalize_username(value: str | None) -> str | None:
    normalized = _normalize_text(value)
    if normalized in GENERIC_IGNORED_USERNAMES:
        return None
    return normalized


def _normalize_ip(value: str | None) -> str | None:
    normalized = _normalize_text(value)
    if not normalized:
        return None
    try:
        address = ipaddress.ip_address(normalized)
    except ValueError:
        return None
    if (
        address.is_unspecified
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
    ):
        return None
    return address.compressed.casefold()


def _normalize_hostname(value: str | None) -> str | None:
    normalized = _normalize_text(value)
    if normalized:
        normalized = normalized.rstrip(".")
    if normalized in GENERIC_IGNORED_HOSTS:
        return None
    return normalized


def _normalize_process_id(value: str | None) -> str | None:
    normalized = _normalize_text(value)
    if not normalized or not normalized.isdigit():
        return None
    process_id = int(normalized)
    if process_id <= 4:
        return None
    return str(process_id)


def _corr_uid() -> str:
    return f"COR-{uuid.uuid4().hex[:10].upper()}"


def _cluster_by_time_window(
    events: list[Event],
    window_seconds: int,
) -> list[list[Event]]:
    """
    Partition events with normalized timestamps into sliding window clusters,
    returning only clusters with valid normalized timestamps.
    """
    timed = [e for e in events if e.normalized_timestamp is not None]
    timed.sort(key=lambda e: e.normalized_timestamp)
    clusters: list[list[Event]] = []
    current_cluster: list[Event] = []

    for ev in timed:
        if not current_cluster:
            current_cluster = [ev]
            continue
        # Compare against cluster anchor or previous event within configured window
        gap = (ev.normalized_timestamp - current_cluster[0].normalized_timestamp).total_seconds()
        if gap <= window_seconds:
            current_cluster.append(ev)
        else:
            clusters.append(current_cluster)
            current_cluster = [ev]

    if current_cluster:
        clusters.append(current_cluster)

    return clusters


def _reliability_for_events(events: list[Event]) -> tuple[str, str]:
    has_missing = any(e.normalized_timestamp is None for e in events)
    has_naive = any(not e.timezone_known for e in events)

    if has_missing:
        return (
            "UNRELIABLE",
            "One or more records lack a valid parsed timestamp. Grouping is based solely on shared identifier(s); "
            "temporal sequence and causation cannot be established.",
        )
    if has_naive:
        return (
            "PARTIAL_ASSUMPTION",
            "At least one correlated record had no timezone offset and was provisionally sorted as UTC. "
            "Verify source host timezones; shared identifiers do not establish causation.",
        )
    return (
        "RELIABLE",
        "All correlated records contain timezone-verified UTC timestamps within the configured window. "
        "Correlation indicates potential relatedness only and does not prove causation.",
    )


def run_cross_source_correlation(
    session: Session,
    *,
    time_window_minutes: int = 15,
) -> list[CorrelationGroup]:
    """
    Identify potentially related events across different evidence sources using shared identifiers
    and configurable time windows. Never correlates solely on timestamps.
    """
    window_seconds = max(60, int(time_window_minutes) * 60)

    session.query(CorrelationRelationship).delete()
    session.query(CorrelationGroup).delete()
    session.flush()

    events: list[Event] = (
        session.query(Event)
        .filter(
            Event.source_type != "file_metadata",
            Event.normalized_timestamp.isnot(None),
            Event.timestamp_status.notin_(("INVALID", "MISSING")),
        )
        .order_by(Event.normalized_timestamp.asc().nullslast(), Event.id.asc())
        .all()
    )

    if not events:
        return []

    created_groups: list[CorrelationGroup] = []
    seen_event_sets: set[tuple[int, ...]] = set()

    def _register_group(
        *,
        rule: str,
        id_type: str,
        id_value: str,
        matching_ids_dict: dict[str, str],
        group_events: list[Event],
        explanation: str,
    ) -> None:
        distinct_evidences = {e.evidence_id for e in group_events}
        if len(distinct_evidences) < 2:
            return

        event_ids_tuple = tuple(sorted(e.id for e in group_events))
        if event_ids_tuple in seen_event_sets:
            return
        seen_event_sets.add(event_ids_tuple)

        reliability, conf_note = _reliability_for_events(group_events)
        timed = [e for e in group_events if e.normalized_timestamp is not None]
        timed.sort(key=lambda e: e.normalized_timestamp)
        time_span: float | None = None
        if len(timed) >= 2 and reliability != "UNRELIABLE":
            time_span = round((timed[-1].normalized_timestamp - timed[0].normalized_timestamp).total_seconds(), 2)

        source_filenames = sorted({e.source_filename for e in group_events})
        source_ev_ids = sorted(distinct_evidences)

        grp = CorrelationGroup(
            correlation_uid=_corr_uid(),
            applied_rule=rule,
            matching_identifiers_json=json.dumps(matching_ids_dict),
            primary_identifier_type=id_type,
            primary_identifier_value=id_value,
            source_evidence_ids_json=json.dumps(source_ev_ids),
            source_filenames_json=json.dumps(source_filenames),
            event_count=len(group_events),
            time_window_seconds=window_seconds,
            time_span_seconds=time_span,
            timestamp_reliability=reliability,
            explanation=explanation,
            confidence_note=conf_note,
            is_demo=all(e.is_demo for e in group_events),
        )
        session.add(grp)
        session.flush()

        anchor_ts = timed[0].normalized_timestamp if timed else None
        for idx, ev in enumerate(group_events):
            offset = None
            if anchor_ts and ev.normalized_timestamp:
                offset = round((ev.normalized_timestamp - anchor_ts).total_seconds(), 2)
            role = "ANCHOR" if idx == 0 else "SEQUENCE_MEMBER"
            session.add(
                CorrelationRelationship(
                    correlation_group_id=grp.id,
                    event_id=ev.id,
                    evidence_id=ev.evidence_id,
                    matched_identifier_type=id_type,
                    matched_identifier_value=id_value,
                    role_in_group=role,
                    time_offset_from_start_seconds=offset,
                )
            )

        created_groups.append(grp)

    # 1. Stronger multi-identifier rule (username + IP address).
    pair_buckets: dict[tuple[str, str], list[Event]] = defaultdict(list)
    pair_display: dict[tuple[str, str], tuple[str, str]] = {}
    for ev in events:
        username = _normalize_username(ev.username)
        ip_address = _normalize_ip(ev.ip_address)
        if not username or not ip_address:
            continue
        key = (username, ip_address)
        pair_buckets[key].append(ev)
        pair_display.setdefault(key, (ev.username.strip(), ev.ip_address.strip()))

    for (username, ip_address), bucket_events in pair_buckets.items():
        if len({e.evidence_id for e in bucket_events}) < 2:
            continue
        for cluster in _cluster_by_time_window(bucket_events, window_seconds):
            if len({e.evidence_id for e in cluster}) < 2:
                continue
            display_user, display_ip = pair_display[(username, ip_address)]
            _register_group(
                rule="CORR_MULTI_ID_USER_AND_IP_SEQUENCE",
                id_type="username+ip_address",
                id_value=f"{display_user} @ {display_ip}",
                matching_ids_dict={
                    "username": display_user,
                    "ip_address": display_ip,
                },
                group_events=cluster,
                explanation=(
                    f"{len(cluster)} events across "
                    f"{len({e.evidence_id for e in cluster})} evidence files "
                    f"match username='{display_user}' and IP address='{display_ip}' "
                    f"within {time_window_minutes} minutes."
                ),
            )

    # 2. Single-identifier rules across multiple evidence sources.
    # Exact event sets already matched by the stronger pair rule are skipped.
    buckets: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for ev in events:
        username = _normalize_username(ev.username)
        ip_address = _normalize_ip(ev.ip_address)
        hostname = _normalize_hostname(ev.hostname)
        process_id = _normalize_process_id(ev.process_id)
        if username:
            buckets[("username", username)].append(ev)
        if ip_address:
            buckets[("ip_address", ip_address)].append(ev)
        if hostname:
            buckets[("hostname", hostname)].append(ev)
        if hostname and process_id:
            pid_key = f"{hostname}:PID={process_id}"
            buckets[("process_id", pid_key)].append(ev)

    rule_map = {
        "username": "CORR_SHARED_USERNAME",
        "ip_address": "CORR_SHARED_IP_ADDRESS",
        "hostname": "CORR_SHARED_HOSTNAME",
        "process_id": "CORR_SHARED_HOST_PROCESS_ID",
    }

    for (id_type, id_val_key), bucket_events in buckets.items():
        if len({e.evidence_id for e in bucket_events}) < 2:
            continue

        display_val = id_val_key
        if id_type == "username":
            display_val = next((e.username for e in bucket_events if e.username), id_val_key)
        elif id_type == "hostname":
            display_val = next((e.hostname for e in bucket_events if e.hostname), id_val_key)

        clusters = _cluster_by_time_window(bucket_events, window_seconds)
        for cluster in clusters:
            if len({e.evidence_id for e in cluster}) >= 2:
                _register_group(
                    rule=rule_map[id_type],
                    id_type=id_type,
                    id_value=display_val,
                    matching_ids_dict={id_type: display_val},
                    group_events=cluster,
                    explanation=(
                        f"{len(cluster)} events across {len({e.evidence_id for e in cluster})} evidence files "
                        f"share {id_type}='{display_val}' within a {time_window_minutes}-minute correlation window."
                    ),
                )

    session.flush()
    return created_groups


def serialize_correlation_group(session: Session, group: CorrelationGroup) -> dict[str, Any]:
    """Serialize a CorrelationGroup along with its supporting Event records."""
    links = (
        session.query(CorrelationRelationship)
        .filter(CorrelationRelationship.correlation_group_id == group.id)
        .order_by(CorrelationRelationship.time_offset_from_start_seconds.asc().nullslast(), CorrelationRelationship.id.asc())
        .all()
    )
    event_ids = [lnk.event_id for lnk in links]
    events_by_id = {
        ev.id: ev for ev in session.query(Event).filter(Event.id.in_(event_ids)).all()
    } if event_ids else {}

    supporting_events = []
    for lnk in links:
        ev = events_by_id.get(lnk.event_id)
        if not ev:
            continue
        supporting_events.append(
            {
                "id": ev.id,
                "event_uid": ev.event_uid,
                "evidence_id": ev.evidence_id,
                "source_filename": ev.source_filename,
                "source_type": ev.source_type,
                "event_type": ev.event_type,
                "original_timestamp": ev.original_timestamp,
                "normalized_timestamp_iso": ev.normalized_timestamp_iso,
                "timezone_known": ev.timezone_known,
                "timestamp_status": ev.timestamp_status,
                "username": ev.username,
                "ip_address": ev.ip_address,
                "hostname": ev.hostname,
                "process_id": ev.process_id,
                "severity": ev.severity,
                "event_description": ev.event_description,
                "role_in_group": lnk.role_in_group,
                "time_offset_from_start_seconds": lnk.time_offset_from_start_seconds,
            }
        )

    return {
        "id": group.id,
        "correlation_uid": group.correlation_uid,
        "applied_rule": group.applied_rule,
        "matching_identifiers": json.loads(group.matching_identifiers_json),
        "primary_identifier_type": group.primary_identifier_type,
        "primary_identifier_value": group.primary_identifier_value,
        "source_evidence_ids": json.loads(group.source_evidence_ids_json),
        "source_filenames": json.loads(group.source_filenames_json),
        "event_count": group.event_count,
        "time_window_seconds": group.time_window_seconds,
        "time_span_seconds": group.time_span_seconds,
        "timestamp_reliability": group.timestamp_reliability,
        "explanation": group.explanation,
        "confidence_note": group.confidence_note,
        "investigator_status": group.investigator_status,
        "investigator_notes": group.investigator_notes,
        "is_demo": group.is_demo,
        "created_at": group.created_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "supporting_events": supporting_events,
    }
