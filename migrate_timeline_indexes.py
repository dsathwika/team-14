"""Create PostgreSQL trigram indexes for Timeline text search."""

from __future__ import annotations

from sqlalchemy import create_engine, text

from config import Config


INDEX_STATEMENTS = (
    """
    CREATE INDEX CONCURRENTLY IF NOT EXISTS
    ix_events_event_uid_trgm
    ON events USING GIN (event_uid gin_trgm_ops)
    """,
    """
    CREATE INDEX CONCURRENTLY IF NOT EXISTS
    ix_events_username_trgm
    ON events USING GIN (username gin_trgm_ops)
    """,
    """
    CREATE INDEX CONCURRENTLY IF NOT EXISTS
    ix_events_ip_address_trgm
    ON events USING GIN (ip_address gin_trgm_ops)
    """,
    """
    CREATE INDEX CONCURRENTLY IF NOT EXISTS
    ix_events_process_id_trgm
    ON events USING GIN (process_id gin_trgm_ops)
    """,
    """
    CREATE INDEX CONCURRENTLY IF NOT EXISTS
    ix_events_process_name_trgm
    ON events USING GIN (process_name gin_trgm_ops)
    """,
    """
    CREATE INDEX CONCURRENTLY IF NOT EXISTS
    ix_events_hostname_trgm
    ON events USING GIN (hostname gin_trgm_ops)
    """,
    """
    CREATE INDEX CONCURRENTLY IF NOT EXISTS
    ix_events_source_filename_trgm
    ON events USING GIN (source_filename gin_trgm_ops)
    """,
    """
    CREATE INDEX CONCURRENTLY IF NOT EXISTS
    ix_events_event_type_trgm
    ON events USING GIN (event_type gin_trgm_ops)
    """,
    """
    CREATE INDEX CONCURRENTLY IF NOT EXISTS
    ix_events_event_description_trgm
    ON events USING GIN (event_description gin_trgm_ops)
    """,
    """
    CREATE INDEX CONCURRENTLY IF NOT EXISTS
    ix_events_additional_metadata_trgm
    ON events USING GIN (additional_metadata gin_trgm_ops)
    """,
    """
    CREATE INDEX CONCURRENTLY IF NOT EXISTS
    ix_events_raw_record_trgm
    ON events USING GIN (raw_record gin_trgm_ops)
    """,
)


def migrate(database_url: str = Config.SQLALCHEMY_DATABASE_URI) -> None:
    """Add safe, idempotent PostgreSQL indexes for Timeline search."""
    engine = create_engine(database_url, pool_pre_ping=True, future=True)
    if engine.dialect.name != "postgresql":
        raise ValueError("Timeline search indexes require PostgreSQL.")

    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as connection:
        connection.execute(text("CREATE EXTENSION IF NOT EXISTS pg_trgm"))
        for statement in INDEX_STATEMENTS:
            connection.execute(text(statement))

    engine.dispose()


if __name__ == "__main__":
    migrate()
    print("Timeline search indexes are ready.")
