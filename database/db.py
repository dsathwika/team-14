"""SQLite + SQLAlchemy session and initialization management."""

from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, scoped_session, sessionmaker


class Base(DeclarativeBase):
    """Base declarative class for all SQLAlchemy ORM models."""


_engine: Engine | None = None
SessionLocal = scoped_session(sessionmaker(autocommit=False, autoflush=False, expire_on_commit=False))


def _configure_sqlite_pragmas(dbapi_connection, _connection_record) -> None:
    """Enable SQLite foreign keys and WAL mode for safer concurrent reads."""
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.close()


def get_engine(database_uri: str | None = None) -> Engine:
    """Create or return the active SQLAlchemy engine."""
    global _engine
    if _engine is None:
        if database_uri is None:
            from config import Config

            database_uri = Config.SQLALCHEMY_DATABASE_URI
        connect_args = (
            {"check_same_thread": False}
            if database_uri.startswith("sqlite:")
            else {}
        )
        _engine = create_engine(
            database_uri,
            connect_args=connect_args,
            pool_pre_ping=True,
            future=True,
        )
        if _engine.dialect.name == "sqlite":
            event.listen(_engine, "connect", _configure_sqlite_pragmas)
        SessionLocal.configure(bind=_engine)
    return _engine


def reset_engine() -> None:
    """Dispose the current engine and clear scoped sessions (useful for testing)."""
    global _engine
    SessionLocal.remove()
    if _engine is not None:
        _engine.dispose()
        _engine = None


def init_db(database_uri: str | None = None) -> Engine:
    """Initialize all database tables if they do not exist."""
    from . import models  # noqa: F401 - ensures ORM models are registered on Base.metadata

    engine = get_engine(database_uri)
    Base.metadata.create_all(bind=engine)
    return engine


@contextmanager
def get_session() -> Iterator[Session]:
    """Provide a transactional SQLAlchemy session scope."""
    session = SessionLocal()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
