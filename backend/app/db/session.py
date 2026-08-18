import asyncio
from sqlalchemy import create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from app.core import config

DATABASE_URL = config.SQLALCHEMY_DATABASE_URL
connect_args = {}

if DATABASE_URL.startswith("sqlite"):
    connect_args["check_same_thread"] = False

engine = create_engine(DATABASE_URL, connect_args=connect_args)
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
