"""SQLAlchemy engine/session factory for SQLite and PostgreSQL."""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from .orm import Base


class Database:
    def __init__(self, target: str | Path):
        value = str(target)
        if value.startswith("postgresql://"):
            value = "postgresql+psycopg://" + value.split("://", 1)[1]
        if value.startswith(("postgresql+", "sqlite://")):
            url = value
            self.path = value
            self.location_kind = "url"
        else:
            self.path = str(Path(value).resolve())
            parent = Path(self.path).parent
            parent.mkdir(parents=True, exist_ok=True)
            url = f"sqlite:///{self.path}"
            self.location_kind = "file"
        self.url = url
        connect_args = (
            {"check_same_thread": False, "timeout": 30}
            if url.startswith("sqlite:")
            else {}
        )
        engine_args = {
            "future": True,
            "connect_args": connect_args,
        }
        if not url.startswith("sqlite:"):
            engine_args.update({"pool_pre_ping": True, "pool_recycle": 1800})
        self.engine = create_engine(url, **engine_args)
        self.backend = self.engine.dialect.name
        if self.backend == "sqlite":
            self._enable_sqlite_pragmas(self.engine)
        self._session_factory = sessionmaker(
            bind=self.engine, expire_on_commit=False, class_=Session
        )

    @staticmethod
    def _enable_sqlite_pragmas(engine: Engine) -> None:
        @event.listens_for(engine, "connect")
        def _set_pragmas(dbapi_connection, _record) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA synchronous=NORMAL")
            cursor.close()

    def create_all(self) -> None:
        Base.metadata.create_all(self.engine)

    def ready(self) -> bool:
        try:
            with self.engine.connect() as connection:
                connection.execute(text("SELECT 1"))
            return True
        except Exception:
            return False

    @contextmanager
    def session(self) -> Iterator[Session]:
        session = self._session_factory()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def dispose(self) -> None:
        self.engine.dispose()
