from __future__ import annotations

import os
from logging.config import fileConfig
from pathlib import Path

from alembic import context
from sqlalchemy import engine_from_config, pool

from traffic_monitor.config import load_config
from traffic_monitor.storage.orm import Base


config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name, disable_existing_loggers=False)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
app_config_path = Path(
    os.getenv("TRAFFIC_MONITOR_CONFIG", PROJECT_ROOT / "config" / "config.json")
)
app_config = load_config(app_config_path)
if app_config.storage.database_url:
    database_url = app_config.storage.database_url
    if database_url.startswith("postgresql://"):
        database_url = "postgresql+psycopg://" + database_url.split(
            "://", 1
        )[1]
else:
    database_path = Path(app_config.storage.database).resolve()
    database_url = f"sqlite:///{database_path.as_posix()}"
config.set_main_option("sqlalchemy.url", database_url)
target_metadata = Base.metadata


def run_migrations_offline() -> None:
    context.configure(
        url=config.get_main_option("sqlalchemy.url"),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
            render_as_batch=True,
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
