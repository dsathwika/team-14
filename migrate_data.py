"""Safe, idempotent SQLite-to-PostgreSQL migration."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

from sqlalchemy import DateTime, create_engine, inspect, text
from sqlalchemy.engine import Engine

from config import Config
from database import models  # noqa: F401 - register ORM tables
from database.db import Base


LOGGER = logging.getLogger("migration")

TABLE_ORDER = (
    "evidence",
    "events",
    "correlation_groups",
    "timestamp_anomalies",
    "processing_logs",
    "audit_logs",
    "investigation_reports",
    "correlation_relationships",
)

UID_COLUMNS = {
    "evidence": "evidence_uid",
    "events": "event_uid",
    "timestamp_anomalies": "anomaly_uid",
    "correlation_groups": "correlation_uid",
    "investigation_reports": "report_uid",
}

FK_COLUMNS = {
    "events": {"evidence_id": "evidence"},
    "timestamp_anomalies": {
        "evidence_id": "evidence",
        "event_id": "events",
    },
    "processing_logs": {"evidence_id": "evidence"},
    "correlation_relationships": {
        "correlation_group_id": "correlation_groups",
        "event_id": "events",
        "evidence_id": "evidence",
    },
}


def _sqlite_url(path: Path) -> str:
    return f"sqlite:///{path.resolve().as_posix()}"


def _target_label(url: str) -> str:
    if url.startswith("postgresql"):
        return "postgresql://[credential-hidden]"
    return url.split("@")[-1]


def _normalize_value(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat(sep=" ")
    if isinstance(value, bool):
        return value
    if value is None:
        return None
    if isinstance(value, (int, float, str)):
        return value
    return str(value)


def _normalize_row(row: dict[str, Any]) -> dict[str, Any]:
    return {
        key: _normalize_value(value)
        for key, value in row.items()
    }


def _content_key(row: dict[str, Any]) -> tuple[Any, ...]:
    normalized = _normalize_row(row)
    return tuple(
        normalized[key]
        for key in sorted(normalized)
        if key != "id"
    )


def _source_datetime_values(
    table_name: str,
    row: dict[str, Any],
) -> dict[str, Any]:
    table = Base.metadata.tables[table_name]
    converted = dict(row)
    for column in table.c:
        value = converted.get(column.name)
        if isinstance(column.type, DateTime) and isinstance(value, str):
            converted[column.name] = datetime.fromisoformat(value)
    return converted


def _read_source_rows(engine: Engine) -> dict[str, list[dict[str, Any]]]:
    rows_by_table: dict[str, list[dict[str, Any]]] = {}
    with engine.connect() as connection:
        for table_name in TABLE_ORDER:
            raw_rows = connection.exec_driver_sql(
                f'SELECT * FROM "{table_name}" ORDER BY id'
            ).mappings().all()
            rows_by_table[table_name] = [
                _source_datetime_values(table_name, dict(row))
                for row in raw_rows
            ]
    return rows_by_table


def _read_target_rows(engine: Engine) -> dict[str, list[dict[str, Any]]]:
    rows_by_table: dict[str, list[dict[str, Any]]] = {}
    with engine.connect() as connection:
        for table_name in TABLE_ORDER:
            table = Base.metadata.tables[table_name]
            rows = connection.execute(
                table.select().order_by(table.c.id)
            ).mappings().all()
            rows_by_table[table_name] = [dict(row) for row in rows]
    return rows_by_table


def _validate_schema(source: Engine, target: Engine) -> list[str]:
    errors: list[str] = []
    source_inspector = inspect(source)
    target_inspector = inspect(target)

    source_tables = set(source_inspector.get_table_names())
    target_tables = set(target_inspector.get_table_names(schema="public"))

    missing_source = set(TABLE_ORDER) - source_tables
    missing_target = set(TABLE_ORDER) - target_tables
    if missing_source:
        errors.append(
            f"Missing source tables: {', '.join(sorted(missing_source))}"
        )
    if missing_target:
        errors.append(
            f"Missing target tables: {', '.join(sorted(missing_target))}"
        )
    if errors:
        return errors

    for table_name in TABLE_ORDER:
        model_table = Base.metadata.tables[table_name]
        model_columns = set(model_table.c.keys())
        source_columns = {
            column["name"]
            for column in source_inspector.get_columns(table_name)
        }
        target_columns = {
            column["name"]
            for column in target_inspector.get_columns(
                table_name,
                schema="public",
            )
        }

        if source_columns != model_columns:
            errors.append(
                f"{table_name}: source columns differ from ORM model"
            )
        if target_columns != model_columns:
            errors.append(
                f"{table_name}: target columns differ from ORM model"
            )

        source_pk = source_inspector.get_pk_constraint(table_name)
        target_pk = target_inspector.get_pk_constraint(
            table_name,
            schema="public",
        )
        if source_pk.get("constrained_columns") != ["id"]:
            errors.append(f"{table_name}: source primary key is not id")
        if target_pk.get("constrained_columns") != ["id"]:
            errors.append(f"{table_name}: target primary key is not id")

    for table_name, uid_column in UID_COLUMNS.items():
        target_indexes = target_inspector.get_indexes(
            table_name,
            schema="public",
        )
        target_unique = target_inspector.get_unique_constraints(
            table_name,
            schema="public",
        )
        unique_columns = {
            tuple(index["column_names"])
            for index in target_indexes
            if index.get("unique")
        }
        unique_columns.update(
            tuple(constraint["column_names"])
            for constraint in target_unique
        )
        if (uid_column,) not in unique_columns:
            errors.append(
                f"{table_name}: target {uid_column} is not unique"
            )

    return errors


def _source_fk_violations(source: Engine) -> list[dict[str, Any]]:
    violations: list[dict[str, Any]] = []
    with source.connect() as connection:
        rows = connection.exec_driver_sql(
            "PRAGMA foreign_key_check"
        ).fetchall()
        for row in rows:
            violations.append(
                {
                    "table": row[0],
                    "rowid": row[1],
                    "parent": row[2],
                    "fk_index": row[3],
                }
            )
    return violations


def _target_fk_violations(target: Engine) -> dict[str, int]:
    queries = {
        "events_evidence": (
            "SELECT count(*) FROM events e "
            "LEFT JOIN evidence v ON v.id=e.evidence_id "
            "WHERE v.id IS NULL"
        ),
        "timestamp_anomalies_evidence": (
            "SELECT count(*) FROM timestamp_anomalies a "
            "LEFT JOIN evidence v ON v.id=a.evidence_id "
            "WHERE v.id IS NULL"
        ),
        "timestamp_anomalies_event": (
            "SELECT count(*) FROM timestamp_anomalies a "
            "LEFT JOIN events e ON e.id=a.event_id "
            "WHERE a.event_id IS NOT NULL AND e.id IS NULL"
        ),
        "processing_logs_evidence": (
            "SELECT count(*) FROM processing_logs p "
            "LEFT JOIN evidence v ON v.id=p.evidence_id "
            "WHERE v.id IS NULL"
        ),
        "correlation_relationships_group": (
            "SELECT count(*) FROM correlation_relationships r "
            "LEFT JOIN correlation_groups g "
            "ON g.id=r.correlation_group_id "
            "WHERE g.id IS NULL"
        ),
        "correlation_relationships_event": (
            "SELECT count(*) FROM correlation_relationships r "
            "LEFT JOIN events e ON e.id=r.event_id "
            "WHERE e.id IS NULL"
        ),
        "correlation_relationships_evidence": (
            "SELECT count(*) FROM correlation_relationships r "
            "LEFT JOIN evidence v ON v.id=r.evidence_id "
            "WHERE v.id IS NULL"
        ),
    }
    counts: dict[str, int] = {}
    with target.connect() as connection:
        for name, query in queries.items():
            counts[name] = connection.execute(text(query)).scalar_one()
    return counts


def _target_sequence_status(target: Engine) -> dict[str, Any]:
    statuses: dict[str, Any] = {}
    with target.connect() as connection:
        for table_name in TABLE_ORDER:
            sequence_name = connection.execute(
                text(
                    "SELECT pg_get_serial_sequence(:table_name, 'id')"
                ),
                {"table_name": table_name},
            ).scalar_one()
            max_id = connection.execute(
                text(f'SELECT COALESCE(MAX(id), 0) FROM "{table_name}"')
            ).scalar_one()
            if not sequence_name:
                statuses[table_name] = {
                    "sequence": None,
                    "max_id": max_id,
                    "valid": False,
                }
                continue
            sequence = connection.execute(
                text(
                    "SELECT last_value, is_called "
                    f"FROM {sequence_name}"
                )
            ).one()
            statuses[table_name] = {
                "sequence": sequence_name,
                "max_id": max_id,
                "last_value": sequence.last_value,
                "is_called": sequence.is_called,
                "valid": sequence.last_value >= max_id,
            }
    return statuses


def _mapped_source_row(
    table_name: str,
    row: dict[str, Any],
    id_maps: dict[str, dict[int, int]],
    *,
    allow_orphans: bool = False,
) -> dict[str, Any]:
    mapped = dict(row)
    for column_name, referenced_table in FK_COLUMNS.get(table_name, {}).items():
        source_id = mapped.get(column_name)
        if source_id is not None:
            if source_id not in id_maps[referenced_table]:
                if allow_orphans:
                    continue
                raise RuntimeError(
                    f"{table_name}: missing ID mapping for "
                    f"{referenced_table}.{source_id}"
                )
            mapped[column_name] = id_maps[referenced_table][source_id]
    return mapped


def _compare_rows(
    source_row: dict[str, Any],
    target_row: dict[str, Any],
) -> bool:
    source_normalized = _normalize_row(source_row)
    target_normalized = _normalize_row(target_row)
    source_normalized.pop("id", None)
    target_normalized.pop("id", None)
    return source_normalized == target_normalized


def _build_plan(
    source_rows: dict[str, list[dict[str, Any]]],
    target_rows: dict[str, list[dict[str, Any]]],
    source_fk_violations: list[dict[str, Any]],
    *,
    allow_orphans: bool = False,
) -> dict[str, Any]:
    plan: dict[str, Any] = {
        "mode": "dry-run",
        "safe_to_execute": (
            not source_fk_violations or allow_orphans
        ),
        "source_fk_violations": source_fk_violations,
        "tables": {},
        "actions": [],
        "errors": [],
    }

    id_maps: dict[str, dict[int, int]] = {
        table_name: {}
        for table_name in TABLE_ORDER
    }

    for table_name in TABLE_ORDER:
        source_table_rows = source_rows[table_name]
        target_table_rows = target_rows[table_name]
        table = Base.metadata.tables[table_name]
        uid_column = UID_COLUMNS.get(table_name)
        source_by_id = {
            row["id"]: row
            for row in source_table_rows
        }
        target_by_id = {
            row["id"]: row
            for row in target_table_rows
        }
        source_by_uid = (
            {
                row[uid_column]: row
                for row in source_table_rows
            }
            if uid_column
            else {}
        )
        target_by_uid = (
            {
                row[uid_column]: row
                for row in target_table_rows
            }
            if uid_column
            else {}
        )
        target_content = {
            _content_key(row): row
            for row in target_table_rows
        }

        table_plan = {
            "source_count": len(source_table_rows),
            "destination_count": len(target_table_rows),
            "identical": 0,
            "missing": 0,
            "conflicts": [],
            "additional_destination": 0,
            "already_present_other_id": 0,
            "id_conflicts_resolved_by_new_id": 0,
        }

        for source_row in source_table_rows:
            source_id = source_row["id"]
            if (
                table_name == "processing_logs"
                and not isinstance(source_row.get("evidence_id"), int)
            ):
                plan["actions"].append(
                    {
                        "table": table_name,
                        "source_id": source_id,
                        "target_id": None,
                        "mode": "raw_stage",
                    }
                )
                table_plan["missing"] += 1
                continue

            if uid_column:
                uid = source_row[uid_column]
                target_row = target_by_uid.get(uid)
                if target_row is None:
                    table_plan["missing"] += 1
                    target_id = source_id
                    mode = "insert_explicit"
                    if source_id in target_by_id:
                        mode = "insert_auto"
                        table_plan[
                            "id_conflicts_resolved_by_new_id"
                        ] += 1
                    plan["actions"].append(
                        {
                            "table": table_name,
                            "source_id": source_id,
                            "target_id": (
                                target_id
                                if mode == "insert_explicit"
                                else None
                            ),
                            "mode": mode,
                        }
                    )
                    id_maps[table_name][source_id] = target_id
                    continue

                mapped_source = _mapped_source_row(
                    table_name,
                    source_row,
                    id_maps,
                    allow_orphans=allow_orphans,
                )
                if _compare_rows(mapped_source, target_row):
                    table_plan["identical"] += 1
                    id_maps[table_name][source_id] = target_row["id"]
                    plan["actions"].append(
                        {
                            "table": table_name,
                            "source_id": source_id,
                            "target_id": target_row["id"],
                            "mode": "existing",
                        }
                    )
                else:
                    table_plan["conflicts"].append(
                        {
                            "source_id": source_id,
                            "target_id": target_row["id"],
                            "uid": uid,
                            "reason": "stable UID exists with different values",
                        }
                    )
                    plan["safe_to_execute"] = False
                continue

            target_row = target_by_id.get(source_id)
            if target_row is None:
                table_plan["missing"] += 1
                plan["actions"].append(
                    {
                        "table": table_name,
                        "source_id": source_id,
                        "target_id": source_id,
                        "mode": "insert_explicit",
                    }
                )
                id_maps[table_name][source_id] = source_id
                continue

            mapped_source = _mapped_source_row(
                table_name,
                source_row,
                id_maps,
                allow_orphans=allow_orphans,
            )
            if _compare_rows(mapped_source, target_row):
                table_plan["identical"] += 1
                id_maps[table_name][source_id] = target_row["id"]
                plan["actions"].append(
                    {
                        "table": table_name,
                        "source_id": source_id,
                        "target_id": target_row["id"],
                        "mode": "existing",
                    }
                )
                continue

            content_match = target_content.get(_content_key(mapped_source))
            if content_match is not None:
                table_plan["already_present_other_id"] += 1
                id_maps[table_name][source_id] = content_match["id"]
                plan["actions"].append(
                    {
                        "table": table_name,
                        "source_id": source_id,
                        "target_id": content_match["id"],
                        "mode": "existing",
                    }
                )
                continue

            table_plan["conflicts"].append(
                {
                    "source_id": source_id,
                    "target_id": target_row["id"],
                    "reason": "primary key conflict with different values",
                }
            )
            if table_name == "audit_logs":
                table_plan[
                    "id_conflicts_resolved_by_new_id"
                ] += 1
                plan["actions"].append(
                    {
                        "table": table_name,
                        "source_id": source_id,
                        "target_id": None,
                        "mode": "insert_auto",
                    }
                )
            else:
                plan["safe_to_execute"] = False

        if uid_column:
            table_plan["additional_destination"] = len(
                set(target_by_uid) - set(source_by_uid)
            )
        else:
            table_plan["additional_destination"] = len(
                set(target_by_id) - set(source_by_id)
            )

        plan["tables"][table_name] = table_plan

    plan["source_counts"] = {
        table_name: len(source_rows[table_name])
        for table_name in TABLE_ORDER
    }
    plan["destination_counts"] = {
        table_name: len(target_rows[table_name])
        for table_name in TABLE_ORDER
    }
    plan["id_maps"] = id_maps
    return plan


def _prepare_insert_row(
    table_name: str,
    source_row: dict[str, Any],
    id_maps: dict[str, dict[int, int]],
    *,
    explicit_id: bool,
    allow_orphans: bool,
) -> dict[str, Any]:
    row = _mapped_source_row(
        table_name,
        source_row,
        id_maps,
        allow_orphans=allow_orphans,
    )
    if not explicit_id:
        row.pop("id", None)
    return row


def _execute_plan(
    target: Engine,
    source_rows: dict[str, list[dict[str, Any]]],
    plan: dict[str, Any],
    *,
    allow_orphans: bool,
) -> None:
    source_by_table = {
        table_name: {
            row["id"]: row
            for row in source_rows[table_name]
        }
        for table_name in TABLE_ORDER
    }
    id_maps = {
        table_name: {}
        for table_name in TABLE_ORDER
    }

    with target.begin() as connection:
        connection.execute(
            text(
                """
                CREATE TABLE IF NOT EXISTS migration_raw_rows (
                    table_name TEXT NOT NULL,
                    source_id INTEGER NOT NULL,
                    row_json TEXT NOT NULL,
                    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
                    PRIMARY KEY (table_name, source_id)
                )
                """
            )
        )

        for table_name in TABLE_ORDER:
            for source_id, source_row in source_by_table[table_name].items():
                connection.execute(
                    text(
                        """
                        INSERT INTO migration_raw_rows (
                            table_name, source_id, row_json
                        )
                        VALUES (:table_name, :source_id, :row_json)
                        ON CONFLICT (table_name, source_id)
                        DO UPDATE SET row_json = EXCLUDED.row_json
                        """
                    ),
                    {
                        "table_name": table_name,
                        "source_id": source_id,
                        "row_json": json.dumps(source_row, default=str),
                    },
                )

        if allow_orphans:
            connection.execute(
                text("SET session_replication_role = replica")
            )

        for action in plan["actions"]:
            table_name = action["table"]
            source_id = action["source_id"]
            source_row = source_by_table[table_name][source_id]
            table = Base.metadata.tables[table_name]
            if action["mode"] == "raw_stage":
                continue
            if action["mode"] == "existing":
                id_maps[table_name][source_id] = action["target_id"]
                continue
            explicit_id = action["mode"] == "insert_explicit"
            row = _prepare_insert_row(
                table_name,
                source_row,
                id_maps,
                explicit_id=explicit_id,
                allow_orphans=allow_orphans,
            )

            if explicit_id:
                row["id"] = action["target_id"]
                connection.execute(table.insert(), row)
                target_id = action["target_id"]
            else:
                target_id = connection.execute(
                    table.insert().returning(table.c.id),
                    row,
                ).scalar_one()

            id_maps[table_name][source_id] = target_id

        if allow_orphans:
            connection.execute(
                text("SET session_replication_role = origin")
            )

        for table_name in TABLE_ORDER:
            table = Base.metadata.tables[table_name]
            connection.execute(
                text(
                    f"""
                    SELECT setval(
                        pg_get_serial_sequence(:table_name, 'id'),
                        COALESCE(MAX(id), 1),
                        MAX(id) IS NOT NULL
                    )
                    FROM "{table.name}"
                    """
                ),
                {"table_name": table_name},
            )


def _verify_migration(
    source: Engine,
    target: Engine,
    *,
    allow_orphans: bool = False,
) -> dict[str, Any]:
    source_rows = _read_source_rows(source)
    target_rows = _read_target_rows(target)
    source_fk = _source_fk_violations(source)
    target_fk = _target_fk_violations(target)
    target_sequences = _target_sequence_status(target)

    table_results: dict[str, Any] = {}
    id_maps: dict[str, dict[int, int]] = {
        table_name: {}
        for table_name in TABLE_ORDER
    }

    for table_name in TABLE_ORDER:
        source_table_rows = source_rows[table_name]
        target_table_rows = target_rows[table_name]
        uid_column = UID_COLUMNS.get(table_name)
        source_by_id = {
            row["id"]: row
            for row in source_table_rows
        }
        target_by_id = {
            row["id"]: row
            for row in target_table_rows
        }
        source_by_uid = (
            {
                row[uid_column]: row
                for row in source_table_rows
            }
            if uid_column
            else {}
        )
        target_by_uid = (
            {
                row[uid_column]: row
                for row in target_table_rows
            }
            if uid_column
            else {}
        )
        content_conflicts: list[dict[str, Any]] = []

        if uid_column:
            source_keys = {
                row[uid_column]
                for row in source_table_rows
            }
            target_keys = {
                row[uid_column]
                for row in target_table_rows
            }
            missing = sorted(source_keys - target_keys)
            additional = sorted(target_keys - source_keys)
            for uid in source_keys & target_keys:
                source_row = source_by_uid[uid]
                target_row = target_by_uid[uid]
                mapped_source = _mapped_source_row(
                    table_name,
                    source_row,
                    id_maps,
                    allow_orphans=allow_orphans,
                )
                id_maps[table_name][source_row["id"]] = target_row["id"]
                if not _compare_rows(mapped_source, target_row):
                    content_conflicts.append(
                        {
                            "uid": uid,
                            "source_id": source_row["id"],
                            "target_id": target_row["id"],
                        }
                    )
        elif table_name == "audit_logs":
            source_content = {
                _content_key(row)
                for row in source_table_rows
            }
            target_content = {
                _content_key(row)
                for row in target_table_rows
            }
            missing = [
                row["id"]
                for row in source_table_rows
                if _content_key(row) not in target_content
            ]
            additional = [
                row["id"]
                for row in target_table_rows
                if _content_key(row) not in source_content
            ]
        else:
            source_keys = {
                row["id"]
                for row in source_table_rows
            }
            target_keys = {
                row["id"]
                for row in target_table_rows
            }
            missing = sorted(source_keys - target_keys)
            additional = sorted(target_keys - source_keys)
            for source_id in source_keys & target_keys:
                source_row = source_by_id[source_id]
                target_row = target_by_id[source_id]
                mapped_source = _mapped_source_row(
                    table_name,
                    source_row,
                    id_maps,
                    allow_orphans=allow_orphans,
                )
                id_maps[table_name][source_id] = target_row["id"]
                if not _compare_rows(mapped_source, target_row):
                    content_conflicts.append(
                        {
                            "source_id": source_id,
                            "target_id": target_row["id"],
                        }
                    )

        table_results[table_name] = {
            "source_count": len(source_table_rows),
            "destination_count": len(target_table_rows),
            "missing_source_records": missing,
            "additional_destination_records": additional,
            "content_conflicts": content_conflicts,
        }

    return {
        "source_fk_violations": source_fk,
        "target_fk_violations": target_fk,
        "target_sequence_status": target_sequences,
        "tables": table_results,
        "source_counts": {
            table_name: len(source_rows[table_name])
            for table_name in TABLE_ORDER
        },
        "destination_counts": {
            table_name: len(target_rows[table_name])
            for table_name in TABLE_ORDER
        },
        "raw_stage": _verify_raw_stage(source, target),
    }


def _verify_raw_stage(
    source: Engine,
    target: Engine,
) -> dict[str, Any]:
    source_rows = _read_source_rows(source)
    raw_rows: dict[tuple[str, int], dict[str, Any]] = {}
    with target.connect() as connection:
        rows = connection.execute(
            text(
                "SELECT table_name, source_id, row_json "
                "FROM migration_raw_rows"
            )
        ).mappings().all()
        for row in rows:
            raw_rows[(row["table_name"], row["source_id"])] = (
                json.loads(row["row_json"])
            )

    missing: list[dict[str, Any]] = []
    conflicts: list[dict[str, Any]] = []
    for table_name in TABLE_ORDER:
        for source_row in source_rows[table_name]:
            key = (table_name, source_row["id"])
            raw_row = raw_rows.get(key)
            if raw_row is None:
                missing.append(
                    {
                        "table": table_name,
                        "source_id": source_row["id"],
                    }
                )
                continue
            if _normalize_row(source_row) != _normalize_row(raw_row):
                conflicts.append(
                    {
                        "table": table_name,
                        "source_id": source_row["id"],
                    }
                )

    return {
        "row_count": len(raw_rows),
        "source_row_count": sum(
            len(source_rows[table_name])
            for table_name in TABLE_ORDER
        ),
        "missing": missing,
        "conflicts": conflicts,
    }


def dry_run(
    source_url: str,
    target_url: str,
    *,
    allow_orphans: bool = False,
) -> dict[str, Any]:
    source = create_engine(source_url, future=True)
    target = create_engine(target_url, pool_pre_ping=True, future=True)

    if source.dialect.name != "sqlite":
        raise ValueError("Source database must be SQLite.")
    if target.dialect.name != "postgresql":
        raise ValueError("Target database must be PostgreSQL.")

    with target.connect() as connection:
        if connection.execute(text("SELECT current_schema()")).scalar_one() != "public":
            raise ValueError("Target schema must be public.")

    schema_errors = _validate_schema(source, target)
    source_fk = _source_fk_violations(source)
    target_fk = _target_fk_violations(target)
    source_rows = _read_source_rows(source)
    target_rows = _read_target_rows(target)
    plan = _build_plan(
        source_rows,
        target_rows,
        source_fk,
        allow_orphans=allow_orphans,
    )
    plan["schema_errors"] = schema_errors
    plan["target_fk_violations"] = target_fk
    plan["safe_to_execute"] = (
        plan["safe_to_execute"]
        and not schema_errors
        and (
            allow_orphans
            or not any(target_fk.values())
        )
    )
    plan["target"] = _target_label(target_url)
    plan["source"] = str(Config.DATABASE_PATH)

    source.dispose()
    target.dispose()
    return plan


def execute_migration(
    source_url: str,
    target_url: str,
    *,
    allow_orphans: bool = False,
) -> dict[str, Any]:
    plan = dry_run(
        source_url,
        target_url,
        allow_orphans=allow_orphans,
    )
    if not plan["safe_to_execute"]:
        raise RuntimeError(
            "Migration blocked by schema or source referential integrity errors."
        )

    source = create_engine(source_url, future=True)
    target = create_engine(target_url, pool_pre_ping=True, future=True)
    source_rows = _read_source_rows(source)
    _execute_plan(
        target,
        source_rows,
        plan,
        allow_orphans=allow_orphans,
    )
    verification = _verify_migration(
        source,
        target,
        allow_orphans=allow_orphans,
    )
    source.dispose()
    target.dispose()
    return {
        "plan": plan,
        "verification": verification,
    }


def verify_only(
    source_url: str,
    target_url: str,
    *,
    allow_orphans: bool = False,
) -> dict[str, Any]:
    source = create_engine(source_url, future=True)
    target = create_engine(target_url, pool_pre_ping=True, future=True)
    result = _verify_migration(
        source,
        target,
        allow_orphans=allow_orphans,
    )
    source.dispose()
    target.dispose()
    return result


def _write_report(path: str | None, report: dict[str, Any]) -> None:
    if not path:
        return
    report_path = Path(path)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(
        json.dumps(report, indent=2, default=str),
        encoding="utf-8",
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Safely migrate SQLite evidence data to PostgreSQL."
    )
    parser.add_argument(
        "--source",
        default=_sqlite_url(Config.DATABASE_PATH),
        help="SQLite source URL.",
    )
    parser.add_argument(
        "--target",
        default=Config.SQLALCHEMY_DATABASE_URI,
        help="PostgreSQL target URL.",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--execute",
        action="store_true",
        help="Execute the migration after a safe dry-run.",
    )
    mode.add_argument(
        "--verify-only",
        action="store_true",
        help="Verify existing source/destination records without writes.",
    )
    parser.add_argument(
        "--allow-orphans",
        action="store_true",
        help=(
            "Preserve all source rows in migration_raw_rows and "
            "migrate application rows with PostgreSQL FK triggers disabled."
        ),
    )
    parser.add_argument(
        "--report",
        help="Optional JSON report path.",
    )
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")

    try:
        if args.verify_only:
            report = verify_only(
                args.source,
                args.target,
                allow_orphans=args.allow_orphans,
            )
            print(json.dumps(report, indent=2, default=str))
            _write_report(args.report, report)
            return 0

        if args.execute:
            report = execute_migration(
                args.source,
                args.target,
                allow_orphans=args.allow_orphans,
            )
            print(json.dumps(report, indent=2, default=str))
            _write_report(args.report, report)
            return 0

        report = dry_run(
            args.source,
            args.target,
            allow_orphans=args.allow_orphans,
        )
        print(json.dumps(report, indent=2, default=str))
        _write_report(args.report, report)
        return 0 if report["safe_to_execute"] else 2

    except Exception as exc:
        LOGGER.exception("Migration failed")
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
