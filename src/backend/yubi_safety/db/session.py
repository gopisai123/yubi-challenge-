"""SQLAlchemy engine setup, SQLite WAL configuration, and single-worker serialized write coordinator.

Concurrency Note:
SQLite runs in WAL mode (`journal_mode=WAL`) under a single backend worker process.
`WriteCoordinator` serializes write transactions in-process using a re-entrant lock
so concurrent request threads never collide on SQLite writer locks, while read
transactions proceed concurrently under WAL snapshot isolation. Multi-process
SQLite write safety is intentionally not claimed.
"""

from __future__ import annotations

import threading
from collections.abc import Generator
from contextlib import contextmanager

from sqlalchemy import Engine, create_engine, event, inspect, text
from sqlalchemy.orm import Session, sessionmaker


def _configure_sqlite_connection(dbapi_conn: object, _connection_record: object) -> None:
    cursor = dbapi_conn.cursor()  # type: ignore[attr-defined]
    cursor.execute("PRAGMA journal_mode=WAL;")
    cursor.execute("PRAGMA synchronous=NORMAL;")
    cursor.execute("PRAGMA busy_timeout=5000;")
    cursor.execute("PRAGMA foreign_keys=ON;")
    cursor.execute("PRAGMA cache_size=-64000;")
    cursor.close()


class WriteCoordinator:
    """Serializes SQLite write transactions within the single backend worker."""

    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self._session_factory = session_factory
        self._write_lock = threading.RLock()

    @contextmanager
    def write_session(self) -> Generator[Session, None, None]:
        """Acquire exclusive in-process write lock and yield a transactional session."""
        with self._write_lock:
            session = self._session_factory()
            try:
                yield session
                session.commit()
            except Exception:
                session.rollback()
                raise
            finally:
                session.close()


class DatabaseManager:
    """Manages SQLAlchemy Engine, SessionLocal, and WriteCoordinator for a database URL."""

    def __init__(self, database_url: str) -> None:
        self.database_url = database_url
        is_sqlite = database_url.startswith("sqlite")
        connect_args = {"check_same_thread": False, "timeout": 30} if is_sqlite else {}
        self.engine: Engine = create_engine(
            database_url,
            connect_args=connect_args,
            future=True,
            pool_pre_ping=True,
        )
        if is_sqlite:
            event.listen(self.engine, "connect", _configure_sqlite_connection)

        self.session_factory: sessionmaker[Session] = sessionmaker(
            bind=self.engine,
            autoflush=False,
            autocommit=False,
            expire_on_commit=False,
        )
        self.writer = WriteCoordinator(self.session_factory)

    @contextmanager
    def read_session(self) -> Generator[Session, None, None]:
        """Yield a read-only session (concurrent under SQLite WAL)."""
        session = self.session_factory()
        try:
            yield session
        finally:
            session.close()

    def create_all(self) -> None:
        """Create tables and apply small additive migrations for existing databases."""
        from yubi_safety.db.orm import Base

        Base.metadata.create_all(bind=self.engine)
        columns = {column["name"] for column in inspect(self.engine).get_columns("calls")}
        if "audit_state" not in columns:
            with self.engine.begin() as connection:
                connection.execute(
                    text(
                        "ALTER TABLE calls ADD COLUMN audit_state "
                        "VARCHAR(24) NOT NULL DEFAULT 'SKIPPED'"
                    )
                )
                connection.execute(
                    text(
                        "UPDATE calls SET audit_state = COALESCE("
                        "(SELECT CASE WHEN ar.status = 'FAILED' THEN 'FAILED' ELSE 'COMPLETED' END "
                        "FROM audit_runs ar WHERE ar.call_id = calls.id "
                        "ORDER BY ar.created_at DESC, ar.id DESC LIMIT 1), 'SKIPPED')"
                    )
                )
        audit_columns = {column["name"] for column in inspect(self.engine).get_columns("audit_runs")}
        if "review_evidence_json" not in audit_columns:
            with self.engine.begin() as connection:
                connection.execute(
                    text(
                        "ALTER TABLE audit_runs ADD COLUMN review_evidence_json "
                        "TEXT NOT NULL DEFAULT '[]'"
                    )
                )

    def dispose(self) -> None:
        """Dispose connection pool."""
        self.engine.dispose()
