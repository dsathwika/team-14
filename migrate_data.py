"""Migrate the existing SQLite evidence database to PostgreSQL."""

from __future__ import annotations

import argparse
from datetime import datetime
from pathlib import Path

from sqlalchemy import DateTime, create_engine, text
from sqlalchemy.engine import Engine

from config import Config
from database.db import Base
from database import models  # noqa: F401 - register ORM tables


def _sqlite_url(path: Path) -> str:
    return f"sqlite:///{path.resolve().as_posix()}"


def _copy_rows(source: Engine, target: Engine) -> dict[str, int]:
    counts = {table.name: 0 for table in Base.metadata.sorted_tables}
    source_rows: dict[str, list[dict]] = {}

    with source.begin() as source_connection:
        for table in Base.metadata.sorted_tables:
            raw_rows = source_connection.exec_driver_sql(
                f'SELECT * FROM "{table.name}"'
            ).mappings().all()
            converted_rows = []
            for raw_row in raw_rows:
                row = dict(raw_row)
                for column in table.c:
                    value = row.get(column.name)
                    if isinstance(column.type, DateTime) and isinstance(value, str):
                        row[column.name] = datetime.fromisoformat(value)
                converted_rows.append(row)
            source_rows[table.name] = converted_rows

    evidence_map: dict[int, int] = {}
    event_map: dict[int, int] = {}
    group_map: dict[int, int] = {}

    with target.begin() as target_connection:
        evidence = Base.metadata.tables["evidence"]
        existing_evidence = {
            row.evidence_uid: row.id
            for row in target_connection.execute(
                evidence.select().with_only_columns(evidence.c.id, evidence.c.evidence_uid)
            )
        }
        for source_row in source_rows["evidence"]:
            source_id = source_row.pop("id")
            existing_id = existing_evidence.get(source_row["evidence_uid"])
            if existing_id is not None:
                evidence_map[source_id] = existing_id
                continue
            new_id = target_connection.execute(
                evidence.insert().returning(evidence.c.id),
                source_row,
            ).scalar_one()
            evidence_map[source_id] = new_id
            counts["evidence"] += 1

        events = Base.metadata.tables["events"]
        existing_events = {
            row.event_uid: row.id
            for row in target_connection.execute(
                events.select().with_only_columns(events.c.id, events.c.event_uid)
            )
        }
        for source_row in source_rows["events"]:
            source_id = source_row.pop("id")
            if source_row["evidence_id"] not in evidence_map:
                continue
            source_row["evidence_id"] = evidence_map[source_row["evidence_id"]]
            existing_id = existing_events.get(source_row["event_uid"])
            if existing_id is not None:
                event_map[source_id] = existing_id
                continue
            new_id = target_connection.execute(
                events.insert().returning(events.c.id),
                source_row,
            ).scalar_one()
            event_map[source_id] = new_id
            counts["events"] += 1

        groups = Base.metadata.tables["correlation_groups"]
        existing_groups = {
            row.correlation_uid: row.id
            for row in target_connection.execute(
                groups.select().with_only_columns(groups.c.id, groups.c.correlation_uid)
            )
        }
        for source_row in source_rows["correlation_groups"]:
            source_id = source_row.pop("id")
            existing_id = existing_groups.get(source_row["correlation_uid"])
            if existing_id is not None:
                group_map[source_id] = existing_id
                continue
            new_id = target_connection.execute(
                groups.insert().returning(groups.c.id),
                source_row,
            ).scalar_one()
            group_map[source_id] = new_id
            counts["correlation_groups"] += 1

        for table_name in (
            "timestamp_anomalies",
            "processing_logs",
            "audit_logs",
            "investigation_reports",
        ):
            table = Base.metadata.tables[table_name]
            uid_column = {
                "timestamp_anomalies": "anomaly_uid",
                "investigation_reports": "report_uid",
            }.get(table_name)
            existing_ids: dict[str, int] = {}
            if uid_column:
                existing_ids = {
                    getattr(row, uid_column): row.id
                    for row in target_connection.execute(
                        table.select().with_only_columns(table.c.id, table.c[uid_column])
                    )
                }

            for source_row in source_rows[table_name]:
                source_row.pop("id", None)
                if table_name == "timestamp_anomalies":
                    if (
                        source_row["evidence_id"] not in evidence_map
                        or (
                            source_row["event_id"] is not None
                            and source_row["event_id"] not in event_map
                        )
                    ):
                        continue
                    source_row["event_id"] = (
                        event_map[source_row["event_id"]]
                        if source_row["event_id"] is not None
                        else None
                    )
                    source_row["evidence_id"] = evidence_map[source_row["evidence_id"]]
                elif table_name == "processing_logs":
                    if source_row["evidence_id"] not in evidence_map:
                        continue
                    source_row["evidence_id"] = evidence_map[source_row["evidence_id"]]

                if uid_column and existing_ids.get(source_row[uid_column]) is not None:
                    continue

                target_connection.execute(table.insert(), source_row)
                counts[table_name] += 1

        relationships = Base.metadata.tables["correlation_relationships"]
        for source_row in source_rows["correlation_relationships"]:
            source_row.pop("id", None)
            if (
                source_row["correlation_group_id"] not in group_map
                or source_row["event_id"] not in event_map
                or source_row["evidence_id"] not in evidence_map
            ):
                continue
            source_row["correlation_group_id"] = group_map[
                source_row["correlation_group_id"]
            ]
            source_row["event_id"] = event_map[source_row["event_id"]]
            source_row["evidence_id"] = evidence_map[source_row["evidence_id"]]
            target_connection.execute(relationships.insert(), source_row)
            counts["correlation_relationships"] += 1

    return counts


def _reset_postgresql_sequences(target: Engine) -> None:
    if target.dialect.name != "postgresql":
        return

    with target.begin() as connection:
        for table in Base.metadata.sorted_tables:
            if "id" not in table.c:
                continue
            table_name = table.name
            connection.execute(
                text(
                    f"""
                    SELECT setval(
                        pg_get_serial_sequence('{table_name}', 'id'),
                        COALESCE(MAX(id), 1),
                        MAX(id) IS NOT NULL
                    )
                    FROM "{table_name}"
                    """
                )
            )


def migrate(source_url: str, target_url: str) -> dict[str, int]:
    """Copy all application tables from SQLite to PostgreSQL."""
    source = create_engine(source_url, future=True)
    target = create_engine(target_url, pool_pre_ping=True, future=True)

    if target.dialect.name != "postgresql":
        raise ValueError("Target database must be PostgreSQL.")

    Base.metadata.create_all(target)
    counts = _copy_rows(source, target)
    _reset_postgresql_sequences(target)

    source.dispose()
    target.dispose()
    return counts


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Migrate SQLite evidence records to PostgreSQL."
    )
    parser.add_argument(
        "--source",
        default=_sqlite_url(Config.DATABASE_PATH),
        help="SQLite source URL (default: configured DATABASE_PATH)",
    )
    parser.add_argument(
        "--target",
        default=Config.SQLALCHEMY_DATABASE_URI,
        help="PostgreSQL target URL (default: DATABASE_URL)",
    )
    args = parser.parse_args()

    counts = migrate(args.source, args.target)
    print("Migration complete.")
    for table_name, count in counts.items():
        print(f"{table_name}: {count} rows")


if __name__ == "__main__":
    main()
