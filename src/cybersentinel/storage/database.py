"""Database engine and session setup.

SQLite is the default (a single local file, no server). The URL comes from
``CYBERSENTINEL_DATABASE_URL``, so another SQLAlchemy-supported database can
be used without code changes. Tables are created on startup; schema
migrations (Alembic) will be added when the schema first changes after
release.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import ConnectionPoolEntry, StaticPool

from cybersentinel.storage.models import Base


def make_engine(url: str) -> Engine:
    if url.startswith("sqlite"):
        # FastAPI may use a session from a worker thread.
        options: dict[str, Any] = {"connect_args": {"check_same_thread": False}}
        if url in {"sqlite://", "sqlite:///:memory:"}:
            # An in-memory database exists per connection; share one.
            options["poolclass"] = StaticPool
        engine = create_engine(url, **options)
        event.listen(engine, "connect", _sqlite_pragmas)
        return engine
    return create_engine(url, pool_pre_ping=True)


def _sqlite_pragmas(dbapi_connection: DBAPIConnection, _: ConnectionPoolEntry) -> None:
    # SQLite ignores foreign keys unless asked to enforce them.
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


def init_database(engine: Engine) -> sessionmaker[Session]:
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)
