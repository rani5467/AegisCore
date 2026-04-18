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
    timestamp = Column(DateTime, default=datetime.datetime.utcnow)
    username = Column(String)

class Alert(Base):
    __tablename__ = "alerts"

    id = Column(String, primary_key=True, index=True)
    severity = Column(String)
    type = Column(String)
    source_ip = Column(String)
    description = Column(String)
    timestamp = Column(DateTime, default=datetime.datetime.utcnow)
    status = Column(String, default="new")
    auto_action = Column(JSON, nullable=True)

class AutomationRule(Base):
    __tablename__ = "automation_rules"

    id = Column(String, primary_key=True, index=True)
    condition = Column(String)
    action = Column(String)
    priority = Column(String)
    created_by = Column(String)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    trigger_count = Column(Integer, default=0)
