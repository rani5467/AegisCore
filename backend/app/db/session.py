import asyncio
from sqlalchemy import create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from app.core import config

import os
from pathlib import Path
from sqlalchemy import event

DATABASE_URL = config.SQLALCHEMY_DATABASE_URL
connect_args = {}

if DATABASE_URL.startswith("sqlite"):
    connect_args["check_same_thread"] = False
    connect_args["timeout"] = 30

engine = create_engine(DATABASE_URL, connect_args=connect_args)

if DATABASE_URL.startswith("sqlite"):
    _raw_path = DATABASE_URL
    for _prefix in ("sqlite:////", "sqlite:///", "sqlite://"):
        if _raw_path.startswith(_prefix):
            _raw_path = ("/" if _prefix == "sqlite:////" else "") + _raw_path[len(_prefix):]
            break

    if _raw_path and not _raw_path.startswith(":memory:"):
        _p = Path(_raw_path).resolve()

        def _enforce_0600():
            if _p.exists():
                try:
                    os.chmod(_p, 0o600)
                except OSError:
                    pass

        _enforce_0600()

        @event.listens_for(engine, "connect")
        def _on_sqlite_connect(dbapi_connection, connection_record):
            _enforce_0600()

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

async def get_async_db():
    """Async wrapper for sync DB — runs DB operations in thread pool to avoid blocking event loop."""
    loop = asyncio.get_running_loop()
    db = await loop.run_in_executor(None, SessionLocal)
    try:
        yield db
    finally:
        await loop.run_in_executor(None, db.close)
