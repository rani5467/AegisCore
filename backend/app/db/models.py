from sqlalchemy import Column, Integer, String, Float, DateTime, JSON, ForeignKey, Boolean, Text, UniqueConstraint, ForeignKeyConstraint, CheckConstraint
from sqlalchemy.orm import relationship
import datetime
from app.db.session import Base

LEGACY_ORG_ID = "00000000-0000-4000-8000-000000000001"
LEGACY_WS_ID = "00000000-0000-4000-8000-000000000002"


class Organization(Base):
    """Enterprise Tenant Organization scope."""
    __tablename__ = "organizations"

    id = Column(String(36), primary_key=True)
    slug = Column(String(64), unique=True, index=True, nullable=False)
    name = Column(String(128), nullable=False)
    status = Column(String(32), default="active", nullable=False)
    plan = Column(String(32), default="enterprise", nullable=False)
    max_workspaces = Column(Integer, default=10, nullable=False)
    max_users = Column(Integer, default=50, nullable=False)
    features = Column(JSON, default=dict, nullable=False)
    is_archived = Column(Boolean, default=False, nullable=False)
    archived_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc), nullable=False)
    updated_at = Column(DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc), onupdate=lambda: datetime.datetime.now(datetime.timezone.utc), nullable=False)

    workspaces = relationship("Workspace", back_populates="organization", cascade="all, delete-orphan")
    memberships = relationship("OrganizationMembership", back_populates="organization", cascade="all, delete-orphan")


class Workspace(Base):
    """Project / Engagement Workspace boundary within an Organization."""
    __tablename__ = "workspaces"

    id = Column(String(36), primary_key=True)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, index=True)
    slug = Column(String(64), nullable=False, index=True)
    name = Column(String(128), nullable=False)
    description = Column(Text, nullable=True)
    environment = Column(String(32), default="production", nullable=False)
    target_whitelist = Column(JSON, default=list, nullable=False)
    is_archived = Column(Boolean, default=False, nullable=False)
    archived_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc), nullable=False)
    updated_at = Column(DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc), onupdate=lambda: datetime.datetime.now(datetime.timezone.utc), nullable=False)

    organization = relationship("Organization", back_populates="workspaces")
    memberships = relationship("WorkspaceMembership", back_populates="workspace", cascade="all, delete-orphan")

    __table_args__ = (
        UniqueConstraint("organization_id", "slug", name="uq_workspace_org_slug"),
        UniqueConstraint("id", "organization_id", name="uq_workspaces_id_org"),
    )


class OrganizationMembership(Base):
    """User membership and role assignment at the Organization level."""
    __tablename__ = "organization_memberships"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    role = Column(String(32), default="analyst", nullable=False)
    status = Column(String(32), default="active", nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc), nullable=False)
    updated_at = Column(DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc), onupdate=lambda: datetime.datetime.now(datetime.timezone.utc), nullable=False)

    organization = relationship("Organization", back_populates="memberships")
    user = relationship("User", backref="org_memberships")

    __table_args__ = (
        UniqueConstraint("user_id", "organization_id", name="uq_org_member_user_org"),
    )


class WorkspaceMembership(Base):
    """User membership and role assignment at the Workspace level."""
    __tablename__ = "workspace_memberships"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    workspace_id = Column(String(36), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True)
    role = Column(String(32), default="operator", nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc), nullable=False)
    updated_at = Column(DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc), onupdate=lambda: datetime.datetime.now(datetime.timezone.utc), nullable=False)

    workspace = relationship("Workspace", back_populates="memberships")
    user = relationship("User", backref="ws_memberships")

    __table_args__ = (
        UniqueConstraint("user_id", "workspace_id", name="uq_ws_member_user_ws"),
    )


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True)
    hashed_password = Column(String)
    role = Column(String, default="analyst")
    plan = Column(String, default="pro")
    email = Column(String, unique=True, index=True)
    is_active = Column(Boolean, default=True)
    default_org_id = Column(String(36), nullable=True)
    default_ws_id = Column(String(36), nullable=True)


class ScanResult(Base):
    __tablename__ = "scan_results"

    id = Column(String, primary_key=True, index=True)
    workspace_id = Column(String(36), ForeignKey("workspaces.id", ondelete="RESTRICT"), nullable=False, default=LEGACY_WS_ID, index=True)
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
    workspace_id = Column(String(36), ForeignKey("workspaces.id", ondelete="RESTRICT"), nullable=False, default=LEGACY_WS_ID, index=True)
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
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, default=LEGACY_ORG_ID, index=True)
    workspace_id = Column(String(36), ForeignKey("workspaces.id", ondelete="SET NULL"), nullable=True, index=True)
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

    __table_args__ = (
        ForeignKeyConstraint(["workspace_id", "organization_id"], ["workspaces.id", "workspaces.organization_id"], name="fk_incidents_ws_org", ondelete="RESTRICT"),
        CheckConstraint("workspace_id IS NULL OR organization_id IS NOT NULL", name="ck_incidents_workspace_scope_requires_org"),
    )


class AutomationRule(Base):
    __tablename__ = "automation_rules"

    id = Column(String, primary_key=True, index=True)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, default=LEGACY_ORG_ID, index=True)
    condition = Column(String)
    action = Column(String)
    priority = Column(String)
    created_by = Column(String)
    created_at = Column(DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc))
    trigger_count = Column(Integer, default=0)


class Loot(Base):
    __tablename__ = "loot"

    id = Column(Integer, primary_key=True, index=True)
    workspace_id = Column(String(36), ForeignKey("workspaces.id", ondelete="RESTRICT"), nullable=False, default=LEGACY_WS_ID, index=True)
    mission_id = Column(String, index=True)
    target = Column(String)
    flag_type = Column(String)
    flag_hash = Column(String)
    points = Column(Integer, default=0)
    captured_by = Column(String)
    captured_at = Column(DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc))
    proof = Column(String)

    __table_args__ = (
        ForeignKeyConstraint(["mission_id", "workspace_id"], ["missions.id", "missions.workspace_id"], name="fk_loot_mission_ws", ondelete="CASCADE"),
    )


class AuditLog(Base):
    __tablename__ = "audit_log"

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=True, index=True)
    workspace_id = Column(String(36), ForeignKey("workspaces.id", ondelete="SET NULL"), nullable=True, index=True)
    username = Column(String, index=True)
    action = Column(String)
    target = Column(String, nullable=True)
    command = Column(String, nullable=True)
    status = Column(String)
    timestamp = Column(DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc))

    __table_args__ = (
        ForeignKeyConstraint(["workspace_id", "organization_id"], ["workspaces.id", "workspaces.organization_id"], name="fk_audit_ws_org", ondelete="RESTRICT"),
        CheckConstraint("workspace_id IS NULL OR organization_id IS NOT NULL", name="ck_audit_log_workspace_scope_requires_org"),
    )


class Mission(Base):
    """P0-2: durable record of every completed mission run.

    Stores the final (redacted) MissionState dump so missions survive
    process restarts and are auditable/retrievable per user.
    """
    __tablename__ = "missions"

    id = Column(String, primary_key=True, index=True)
    workspace_id = Column(String(36), ForeignKey("workspaces.id", ondelete="RESTRICT"), nullable=False, default=LEGACY_WS_ID, index=True)
    goal = Column(String, nullable=False)
    target = Column(String, nullable=True)
    username = Column(String, index=True, nullable=True)
    status = Column(String, index=True, default="incomplete")
    stopped_reason = Column(String, default="")
    plan_source = Column(String, default="")
    model_used = Column(String, default="")
    iterations = Column(Integer, default=0)
    steps_total = Column(Integer, default=0)
    flags_captured = Column(JSON, default=list)
    findings = Column(JSON, default=list)
    report = Column(Text, nullable=True)
    state_json = Column(JSON)
    started_at = Column(DateTime, nullable=True)
    finished_at = Column(DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc))
    duration_seconds = Column(Float, default=0.0)

    __table_args__ = (
        UniqueConstraint("id", "workspace_id", name="uq_missions_id_ws"),
    )


class TargetProfile(Base):
    """Persistent target memory profile across missions.

    Identifies a target by canonical origin and fingerprint (version, build,
    container hash), tracking historical missions and cumulative coverage.
    """
    __tablename__ = "target_profiles"

    id = Column(String, primary_key=True, index=True)
    workspace_id = Column(String(36), ForeignKey("workspaces.id", ondelete="RESTRICT"), nullable=False, default=LEGACY_WS_ID, index=True)
    target_origin = Column(String, index=True, nullable=False)
    scope_policy_id = Column(String, default="default")
    version_fingerprint = Column(String, default="")
    container_image_digest = Column(String, nullable=True)
    code_revision = Column(String, nullable=True)
    first_assessed_at = Column(DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc))
    last_assessed_at = Column(DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc))
    mission_history = Column(JSON, default=list)
    coverage_summary = Column(JSON, default=dict)
    updated_at = Column(DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc))

    findings = relationship("FindingMemory", back_populates="target_profile", cascade="all, delete-orphan")
    test_ledger = relationship("TestLedger", back_populates="target_profile", cascade="all, delete-orphan")

    __table_args__ = (
        UniqueConstraint("workspace_id", "target_origin", name="uq_target_profile_ws_origin"),
        UniqueConstraint("id", "workspace_id", name="uq_target_profiles_id_ws"),
    )


class FindingMemory(Base):
    """Persistent confirmed finding memory across missions.

    Stores validated findings with cryptographically verifiable validator provenance
    and multi-signal fingerprints to prevent duplicate reporting or duplicate testing.
    """
    __tablename__ = "finding_memories"

    id = Column(String, primary_key=True, index=True)
    workspace_id = Column(String(36), ForeignKey("workspaces.id", ondelete="RESTRICT"), nullable=False, default=LEGACY_WS_ID, index=True)
    target_profile_id = Column(String, index=True, nullable=False)
    target_origin = Column(String, index=True, nullable=False)
    finding_fingerprint = Column(String, index=True, nullable=False)
    title = Column(String, nullable=False)
    category = Column(String, index=True, nullable=False)
    cwe_id = Column(String, nullable=True)
    normalized_endpoint = Column(String, index=True, nullable=False)
    http_method = Column(String, default="GET")
    affected_parameter = Column(String, nullable=True)
    sink = Column(String, nullable=True)
    role_context = Column(String, nullable=True)
    root_cause_signature = Column(String, nullable=True)
    severity = Column(String, default="high")
    impact = Column(Text, nullable=True)
    status = Column(String, default="confirmed", index=True)
    validator_id = Column(String, nullable=False)
    validation_record_id = Column(String, nullable=False)
    evidence_refs = Column(JSON, default=list)
    baseline_evidence_id = Column(String, nullable=True)
    tested_evidence_id = Column(String, nullable=True)
    mission_id = Column(String, index=True, nullable=False)
    run_id = Column(String, default="")
    target_fingerprint = Column(String, default="")
    first_observed_at = Column(DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc))
    last_observed_at = Column(DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc))
    retest_policy = Column(String, default="skip_if_unchanged")

    target_profile = relationship("TargetProfile", back_populates="findings")

    __table_args__ = (
        UniqueConstraint("workspace_id", "finding_fingerprint", name="uq_finding_memory_ws_fingerprint"),
        ForeignKeyConstraint(["target_profile_id", "workspace_id"], ["target_profiles.id", "target_profiles.workspace_id"], name="fk_finding_memories_tp_ws", ondelete="RESTRICT"),
    )


class TestLedger(Base):
    """Persistent test attempt and coverage ledger across missions.

    Tracks every individual test signature and its outcome to prevent
    repeated tests of identical hypotheses against unchanged targets.
    """
    __tablename__ = "test_ledgers"
    __test__ = False

    id = Column(String, primary_key=True, index=True)
    workspace_id = Column(String(36), ForeignKey("workspaces.id", ondelete="RESTRICT"), nullable=False, default=LEGACY_WS_ID, index=True)
    target_profile_id = Column(String, index=True, nullable=False)
    target_origin = Column(String, index=True, nullable=False)
    test_signature = Column(String, index=True, nullable=False)
    normalized_endpoint = Column(String, index=True, nullable=False)
    http_method = Column(String, default="GET")
    vulnerability_family = Column(String, index=True, nullable=False)
    validator_family = Column(String, nullable=False)
    status = Column(String, default="ATTEMPTED", index=True)
    evidence_refs = Column(JSON, default=list)
    mission_id = Column(String, index=True, nullable=False)
    attempt_count = Column(Integer, default=1)
    last_attempt_at = Column(DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc))
    terminal_outcome = Column(String, default="")
    reason = Column(String, default="")
    target_fingerprint = Column(String, default="")

    target_profile = relationship("TargetProfile", back_populates="test_ledger")

    __table_args__ = (
        UniqueConstraint("workspace_id", "test_signature", name="uq_test_ledger_ws_sig"),
        ForeignKeyConstraint(["target_profile_id", "workspace_id"], ["target_profiles.id", "target_profiles.workspace_id"], name="fk_test_ledgers_tp_ws", ondelete="RESTRICT"),
    )


class VaultCredential(Base):
    """P0-Vault: Encrypted credentials at rest (AES-256-GCM) with masked previews."""
    __tablename__ = "vault_credentials"

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, default=LEGACY_ORG_ID, index=True)
    provider = Column(String, index=True, nullable=False)
    ciphertext = Column(Text, nullable=False)
    nonce = Column(String, nullable=False)
    masked_preview = Column(String(64), nullable=False)
    key_version = Column(Integer, default=1)
    created_at = Column(DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc))
    updated_at = Column(DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc))
    created_by = Column(String, nullable=True)

    __table_args__ = (
        UniqueConstraint("organization_id", "provider", name="uq_vault_org_provider"),
    )
