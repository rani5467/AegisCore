from sqlalchemy import Column, Integer, String, Float, DateTime, JSON, ForeignKey, Boolean
from sqlalchemy.orm import relationship
import datetime
from app.db.session import Base

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True)
    hashed_password = Column(String)
    role = Column(String, default="analyst")
    plan = Column(String, default="pro")
    email = Column(String, unique=True, index=True)
    is_active = Column(Boolean, default=True)

class ScanResult(Base):
    __tablename__ = "scan_results"

    id = Column(String, primary_key=True, index=True)
    type = Column(String)
    target = Column(String)
    scan_type = Column(String)
    command = Column(String)
    output = Column(String)
    ports = Column(JSON)
    vulnerabilities = Column(JSON)
    elapsed = Column(Float)
    timestamp = Column(DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc))

    username = Column(String)

class Alert(Base):
    __tablename__ = "alerts"

    id = Column(String, primary_key=True, index=True)
    severity = Column(String)
    type = Column(String)
    source_ip = Column(String)
    description = Column(String)
    timestamp = Column(DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc))

    status = Column(String, default="new")
    assignee = Column(String, nullable=True)
    updated_at = Column(DateTime, nullable=True)
    auto_action = Column(JSON, nullable=True)


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(String, primary_key=True, index=True)
    title = Column(String)
    description = Column(String)
    status = Column(String, default="open")
    severity = Column(String)
    assignee = Column(String, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc))
    updated_at = Column(DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc))
    closed_at = Column(DateTime, nullable=True)
    timeline = Column(JSON, default=list)
    related_alert_ids = Column(JSON, default=list)
    notes = Column(JSON, default=list)

class AutomationRule(Base):
    __tablename__ = "automation_rules"

    id = Column(String, primary_key=True, index=True)
    condition = Column(String)
    action = Column(String)
    priority = Column(String)
    created_by = Column(String)
    created_at = Column(DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc))
    trigger_count = Column(Integer, default=0)

class Loot(Base):
    __tablename__ = "loot"

    id = Column(Integer, primary_key=True, index=True)
    mission_id = Column(String, index=True)
    target = Column(String)
    flag_type = Column(String)
    flag_hash = Column(String)
    points = Column(Integer, default=0)
    captured_by = Column(String)
    captured_at = Column(DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc))
    proof = Column(String)

class AuditLog(Base):
    __tablename__ = "audit_log"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, index=True)
    action = Column(String)
    target = Column(String, nullable=True)
    command = Column(String, nullable=True)
    status = Column(String)
    timestamp = Column(DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc))

