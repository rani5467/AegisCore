"""Add enterprise multitenancy schema: organizations, workspaces, memberships, and tenant adoption.

Revision ID: e1a2b3c4d5e6
Revises: d9e4a2106c33
Create Date: 2026-11-20
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.engine.reflection import Inspector
import logging

logger = logging.getLogger("alembic.runtime.migration")

revision = 'e1a2b3c4d5e6'
down_revision = 'd9e4a2106c33'
branch_labels = None
depends_on = None

LEGACY_ORG_ID = '00000000-0000-4000-8000-000000000001'
LEGACY_WS_ID = '00000000-0000-4000-8000-000000000002'


def upgrade():
    bind = op.get_bind()
    inspector = Inspector.from_engine(bind)
    existing_tables = set(inspector.get_table_names())

    # ──────────────────────────────────────────────────────────────────────────
    # Stage 1: Create New Tenancy Tables
    # ──────────────────────────────────────────────────────────────────────────
    if 'organizations' not in existing_tables:
        op.create_table(
            'organizations',
            sa.Column('id', sa.String(36), primary_key=True),
            sa.Column('slug', sa.String(64), nullable=False, unique=True, index=True),
            sa.Column('name', sa.String(128), nullable=False),
            sa.Column('status', sa.String(32), nullable=False, server_default='active'),
            sa.Column('plan', sa.String(32), nullable=False, server_default='enterprise'),
            sa.Column('max_workspaces', sa.Integer(), nullable=False, server_default='10'),
            sa.Column('max_users', sa.Integer(), nullable=False, server_default='50'),
            sa.Column('features', sa.JSON(), nullable=False, server_default='{}'),
            sa.Column('is_archived', sa.Boolean(), nullable=False, server_default='0'),
            sa.Column('archived_at', sa.DateTime(timezone=True), nullable=True),
            sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        )
        logger.info("Created 'organizations' table.")

    if 'workspaces' not in existing_tables:
        op.create_table(
            'workspaces',
            sa.Column('id', sa.String(36), primary_key=True),
            sa.Column('organization_id', sa.String(36), sa.ForeignKey('organizations.id', ondelete='RESTRICT'), nullable=False, index=True),
            sa.Column('slug', sa.String(64), nullable=False, index=True),
            sa.Column('name', sa.String(128), nullable=False),
            sa.Column('description', sa.Text(), nullable=True),
            sa.Column('environment', sa.String(32), nullable=False, server_default='production'),
            sa.Column('target_whitelist', sa.JSON(), nullable=False, server_default='[]'),
            sa.Column('is_archived', sa.Boolean(), nullable=False, server_default='0'),
            sa.Column('archived_at', sa.DateTime(timezone=True), nullable=True),
            sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.UniqueConstraint('organization_id', 'slug', name='uq_workspace_org_slug'),
            sa.UniqueConstraint('id', 'organization_id', name='uq_workspaces_id_org'),
        )
        logger.info("Created 'workspaces' table.")

    if 'organization_memberships' not in existing_tables:
        op.create_table(
            'organization_memberships',
            sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
            sa.Column('user_id', sa.Integer(), sa.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True),
            sa.Column('organization_id', sa.String(36), sa.ForeignKey('organizations.id', ondelete='CASCADE'), nullable=False, index=True),
            sa.Column('role', sa.String(32), nullable=False, server_default='analyst'),
            sa.Column('status', sa.String(32), nullable=False, server_default='active'),
            sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.UniqueConstraint('user_id', 'organization_id', name='uq_org_member_user_org'),
        )
        logger.info("Created 'organization_memberships' table.")

    if 'workspace_memberships' not in existing_tables:
        op.create_table(
            'workspace_memberships',
            sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
            sa.Column('user_id', sa.Integer(), sa.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True),
            sa.Column('workspace_id', sa.String(36), sa.ForeignKey('workspaces.id', ondelete='CASCADE'), nullable=False, index=True),
            sa.Column('role', sa.String(32), nullable=False, server_default='operator'),
            sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.UniqueConstraint('user_id', 'workspace_id', name='uq_ws_member_user_ws'),
        )
        logger.info("Created 'workspace_memberships' table.")

    # ──────────────────────────────────────────────────────────────────────────
    # Stage 2: Seed Deterministic Legacy Default Organization and Workspace
    # ──────────────────────────────────────────────────────────────────────────
    org_res = bind.execute(sa.text("SELECT id FROM organizations WHERE id = :org_id"), {"org_id": LEGACY_ORG_ID}).first()
    if not org_res:
        bind.execute(
            sa.text(
                "INSERT INTO organizations (id, slug, name, status, plan, max_workspaces, max_users, features) "
                "VALUES (:id, 'default', 'Default Organization', 'active', 'enterprise', 10, 50, '{}')"
            ),
            {"id": LEGACY_ORG_ID}
        )
        logger.info("Seeded deterministic legacy default organization: %s", LEGACY_ORG_ID)

    ws_res = bind.execute(sa.text("SELECT id FROM workspaces WHERE id = :ws_id"), {"ws_id": LEGACY_WS_ID}).first()
    if not ws_res:
        bind.execute(
            sa.text(
                "INSERT INTO workspaces (id, organization_id, slug, name, description, environment, target_whitelist) "
                "VALUES (:id, :org_id, 'default', 'Default Workspace', 'Adopted legacy operational workspace', 'production', '[]')"
            ),
            {"id": LEGACY_WS_ID, "org_id": LEGACY_ORG_ID}
        )
        logger.info("Seeded deterministic legacy default workspace: %s", LEGACY_WS_ID)

    # ──────────────────────────────────────────────────────────────────────────
    # Stage 3: Extend Existing Tables via Batch Alter
    # ──────────────────────────────────────────────────────────────────────────
    def get_cols(table):
        return {c['name'] for c in inspector.get_columns(table)}

    # Users
    if 'users' in existing_tables:
        user_cols = get_cols('users')
        with op.batch_alter_table('users') as batch_op:
            if 'default_org_id' not in user_cols:
                batch_op.add_column(sa.Column('default_org_id', sa.String(36), nullable=True))
            if 'default_ws_id' not in user_cols:
                batch_op.add_column(sa.Column('default_ws_id', sa.String(36), nullable=True))
        bind.execute(
            sa.text("UPDATE users SET default_org_id = :org_id, default_ws_id = :ws_id WHERE default_org_id IS NULL"),
            {"org_id": LEGACY_ORG_ID, "ws_id": LEGACY_WS_ID}
        )
        logger.info("Adopted users table into default tenant.")

    # Vault Credentials (Organization-Owned)
    if 'vault_credentials' in existing_tables:
        vault_cols = get_cols('vault_credentials')
        if 'organization_id' not in vault_cols:
            with op.batch_alter_table('vault_credentials') as batch_op:
                batch_op.add_column(sa.Column('organization_id', sa.String(36), nullable=False, server_default=LEGACY_ORG_ID))
                batch_op.create_foreign_key('fk_vault_org', 'organizations', ['organization_id'], ['id'], ondelete='RESTRICT')
                batch_op.create_index('ix_vault_credentials_organization_id', ['organization_id'])
                batch_op.create_unique_constraint('uq_vault_org_provider', ['organization_id', 'provider'])
            logger.info("Extended 'vault_credentials' with organization_id.")

    # Automation Rules (Organization-Owned)
    if 'automation_rules' in existing_tables:
        rules_cols = get_cols('automation_rules')
        if 'organization_id' not in rules_cols:
            with op.batch_alter_table('automation_rules') as batch_op:
                batch_op.add_column(sa.Column('organization_id', sa.String(36), nullable=False, server_default=LEGACY_ORG_ID))
                batch_op.create_foreign_key('fk_rules_org', 'organizations', ['organization_id'], ['id'], ondelete='RESTRICT')
                batch_op.create_index('ix_automation_rules_organization_id', ['organization_id'])
            logger.info("Extended 'automation_rules' with organization_id.")

    # Incidents (Organization-Owned with optional workspace_id)
    if 'incidents' in existing_tables:
        inc_cols = get_cols('incidents')
        with op.batch_alter_table('incidents') as batch_op:
            if 'organization_id' not in inc_cols:
                batch_op.add_column(sa.Column('organization_id', sa.String(36), nullable=False, server_default=LEGACY_ORG_ID))
                batch_op.create_foreign_key('fk_incidents_org', 'organizations', ['organization_id'], ['id'], ondelete='RESTRICT')
                batch_op.create_index('ix_incidents_organization_id', ['organization_id'])
            if 'workspace_id' not in inc_cols:
                batch_op.add_column(sa.Column('workspace_id', sa.String(36), nullable=True))
                batch_op.create_foreign_key('fk_incidents_ws', 'workspaces', ['workspace_id'], ['id'], ondelete='SET NULL')
                batch_op.create_index('ix_incidents_workspace_id', ['workspace_id'])
        logger.info("Extended 'incidents' with organization_id and workspace_id.")

    # Audit Log (Dual Scope: Platform/Org)
    if 'audit_log' in existing_tables:
        audit_cols = get_cols('audit_log')
        with op.batch_alter_table('audit_log') as batch_op:
            if 'organization_id' not in audit_cols:
                batch_op.add_column(sa.Column('organization_id', sa.String(36), nullable=True))
                batch_op.create_foreign_key('fk_audit_org', 'organizations', ['organization_id'], ['id'], ondelete='SET NULL')
                batch_op.create_index('ix_audit_log_organization_id', ['organization_id'])
            if 'workspace_id' not in audit_cols:
                batch_op.add_column(sa.Column('workspace_id', sa.String(36), nullable=True))
                batch_op.create_foreign_key('fk_audit_ws', 'workspaces', ['workspace_id'], ['id'], ondelete='SET NULL')
                batch_op.create_index('ix_audit_log_workspace_id', ['workspace_id'])
        bind.execute(
            sa.text("UPDATE audit_log SET organization_id = :org_id, workspace_id = :ws_id WHERE organization_id IS NULL"),
            {"org_id": LEGACY_ORG_ID, "ws_id": LEGACY_WS_ID}
        )
        logger.info("Extended 'audit_log' with tenant columns and backfilled legacy logs.")

    # Target Profiles (Workspace-Owned)
    if 'target_profiles' in existing_tables:
        tp_cols = get_cols('target_profiles')
        if 'workspace_id' not in tp_cols:
            with op.batch_alter_table('target_profiles') as batch_op:
                batch_op.add_column(sa.Column('workspace_id', sa.String(36), nullable=False, server_default=LEGACY_WS_ID))
                batch_op.create_foreign_key('fk_target_profiles_ws', 'workspaces', ['workspace_id'], ['id'], ondelete='RESTRICT')
                batch_op.create_index('ix_target_profiles_workspace_id', ['workspace_id'])
                batch_op.create_unique_constraint('uq_target_profile_ws_origin', ['workspace_id', 'target_origin'])
            logger.info("Extended 'target_profiles' with workspace_id.")

    # Finding Memories (Workspace-Owned)
    if 'finding_memories' in existing_tables:
        fm_cols = get_cols('finding_memories')
        if 'workspace_id' not in fm_cols:
            with op.batch_alter_table('finding_memories') as batch_op:
                batch_op.add_column(sa.Column('workspace_id', sa.String(36), nullable=False, server_default=LEGACY_WS_ID))
                batch_op.create_foreign_key('fk_finding_memories_ws', 'workspaces', ['workspace_id'], ['id'], ondelete='RESTRICT')
                batch_op.create_index('ix_finding_memories_workspace_id', ['workspace_id'])
                batch_op.create_unique_constraint('uq_finding_memory_ws_fingerprint', ['workspace_id', 'finding_fingerprint'])
            logger.info("Extended 'finding_memories' with workspace_id.")

    # Test Ledgers (Workspace-Owned)
    if 'test_ledgers' in existing_tables:
        tl_cols = get_cols('test_ledgers')
        if 'workspace_id' not in tl_cols:
            with op.batch_alter_table('test_ledgers') as batch_op:
                batch_op.add_column(sa.Column('workspace_id', sa.String(36), nullable=False, server_default=LEGACY_WS_ID))
                batch_op.create_foreign_key('fk_test_ledgers_ws', 'workspaces', ['workspace_id'], ['id'], ondelete='RESTRICT')
                batch_op.create_index('ix_test_ledgers_workspace_id', ['workspace_id'])
                batch_op.create_unique_constraint('uq_test_ledger_ws_sig', ['workspace_id', 'test_signature'])
            logger.info("Extended 'test_ledgers' with workspace_id.")

    # Missions (Workspace-Owned)
    if 'missions' in existing_tables:
        m_cols = get_cols('missions')
        if 'workspace_id' not in m_cols:
            with op.batch_alter_table('missions') as batch_op:
                batch_op.add_column(sa.Column('workspace_id', sa.String(36), nullable=False, server_default=LEGACY_WS_ID))
                batch_op.create_foreign_key('fk_missions_ws', 'workspaces', ['workspace_id'], ['id'], ondelete='RESTRICT')
                batch_op.create_index('ix_missions_workspace_id', ['workspace_id'])
            logger.info("Extended 'missions' with workspace_id.")

    # Scan Results (Workspace-Owned)
    if 'scan_results' in existing_tables:
        sr_cols = get_cols('scan_results')
        if 'workspace_id' not in sr_cols:
            with op.batch_alter_table('scan_results') as batch_op:
                batch_op.add_column(sa.Column('workspace_id', sa.String(36), nullable=False, server_default=LEGACY_WS_ID))
                batch_op.create_foreign_key('fk_scan_results_ws', 'workspaces', ['workspace_id'], ['id'], ondelete='RESTRICT')
                batch_op.create_index('ix_scan_results_workspace_id', ['workspace_id'])
            logger.info("Extended 'scan_results' with workspace_id.")

    # Alerts (Workspace-Owned)
    if 'alerts' in existing_tables:
        alert_cols = get_cols('alerts')
        if 'workspace_id' not in alert_cols:
            with op.batch_alter_table('alerts') as batch_op:
                batch_op.add_column(sa.Column('workspace_id', sa.String(36), nullable=False, server_default=LEGACY_WS_ID))
                batch_op.create_foreign_key('fk_alerts_ws', 'workspaces', ['workspace_id'], ['id'], ondelete='RESTRICT')
                batch_op.create_index('ix_alerts_workspace_id', ['workspace_id'])
            logger.info("Extended 'alerts' with workspace_id.")

    # Loot (Workspace-Owned)
    if 'loot' in existing_tables:
        loot_cols = get_cols('loot')
        if 'workspace_id' not in loot_cols:
            with op.batch_alter_table('loot') as batch_op:
                batch_op.add_column(sa.Column('workspace_id', sa.String(36), nullable=False, server_default=LEGACY_WS_ID))
                batch_op.create_foreign_key('fk_loot_ws', 'workspaces', ['workspace_id'], ['id'], ondelete='RESTRICT')
                batch_op.create_index('ix_loot_workspace_id', ['workspace_id'])
            logger.info("Extended 'loot' with workspace_id.")

    # ──────────────────────────────────────────────────────────────────────────
    # Stage 4: Seed Memberships for Existing Users
    # ──────────────────────────────────────────────────────────────────────────
    users = bind.execute(sa.text("SELECT id, username, role FROM users")).fetchall()
    for u in users:
        u_id, u_name, u_role = u[0], u[1], u[2]
        org_role = 'owner' if u_role == 'admin' else 'analyst'
        ws_role = 'lead' if u_role == 'admin' else 'operator'

        om = bind.execute(
            sa.text("SELECT id FROM organization_memberships WHERE user_id = :uid AND organization_id = :oid"),
            {"uid": u_id, "oid": LEGACY_ORG_ID}
        ).first()
        if not om:
            bind.execute(
                sa.text("INSERT INTO organization_memberships (user_id, organization_id, role, status) VALUES (:uid, :oid, :role, 'active')"),
                {"uid": u_id, "oid": LEGACY_ORG_ID, "role": org_role}
            )

        wm = bind.execute(
            sa.text("SELECT id FROM workspace_memberships WHERE user_id = :uid AND workspace_id = :wid"),
            {"uid": u_id, "wid": LEGACY_WS_ID}
        ).first()
        if not wm:
            bind.execute(
                sa.text("INSERT INTO workspace_memberships (user_id, workspace_id, role) VALUES (:uid, :wid, :role)"),
                {"uid": u_id, "wid": LEGACY_WS_ID, "role": ws_role}
            )
    logger.info("Seeded memberships for %d existing users.", len(users))

    # ──────────────────────────────────────────────────────────────────────────
    # Stage 5: Zero-Orphan Verification
    # ──────────────────────────────────────────────────────────────────────────
    orphan_checks = [
        ("vault_credentials", "organization_id"),
        ("automation_rules", "organization_id"),
        ("target_profiles", "workspace_id"),
        ("finding_memories", "workspace_id"),
        ("test_ledgers", "workspace_id"),
        ("missions", "workspace_id"),
        ("scan_results", "workspace_id"),
        ("alerts", "workspace_id"),
        ("loot", "workspace_id"),
    ]
    for table_name, col_name in orphan_checks:
        if table_name in existing_tables:
            orphans = bind.execute(sa.text(f"SELECT COUNT(*) FROM {table_name} WHERE {col_name} IS NULL")).scalar()
            if orphans and orphans > 0:
                raise RuntimeError(f"Orphan detection failed: {orphans} orphaned records found in '{table_name}.{col_name}'!")

    logger.info("Zero-orphan verification passed: all records successfully adopted by legacy default tenant.")


def downgrade():
    bind = op.get_bind()
    non_legacy_orgs = bind.execute(
        sa.text("SELECT COUNT(*) FROM organizations WHERE id != :legacy_org"),
        {"legacy_org": LEGACY_ORG_ID}
    ).scalar()

    if non_legacy_orgs and non_legacy_orgs > 0:
        raise RuntimeError(
            f"Downgrade prohibited: {non_legacy_orgs} non-legacy organizations exist. "
            "Rolling back to single-tenant schema would cause irrecoverable data loss and unique constraint collisions. "
            "To restore single-tenant state, restore a physical database backup taken prior to Phase 3B.1."
        )

    # Safe reversal if only legacy organization exists
    with op.batch_alter_table('loot') as batch_op:
        batch_op.drop_index('ix_loot_workspace_id')
        batch_op.drop_column('workspace_id')

    with op.batch_alter_table('alerts') as batch_op:
        batch_op.drop_index('ix_alerts_workspace_id')
        batch_op.drop_column('workspace_id')

    with op.batch_alter_table('scan_results') as batch_op:
        batch_op.drop_index('ix_scan_results_workspace_id')
        batch_op.drop_column('workspace_id')

    with op.batch_alter_table('missions') as batch_op:
        batch_op.drop_index('ix_missions_workspace_id')
        batch_op.drop_column('workspace_id')

    with op.batch_alter_table('test_ledgers') as batch_op:
        batch_op.drop_constraint('uq_test_ledger_ws_sig', type_='unique')
        batch_op.drop_index('ix_test_ledgers_workspace_id')
        batch_op.drop_column('workspace_id')

    with op.batch_alter_table('finding_memories') as batch_op:
        batch_op.drop_constraint('uq_finding_memory_ws_fingerprint', type_='unique')
        batch_op.drop_index('ix_finding_memories_workspace_id')
        batch_op.drop_column('workspace_id')

    with op.batch_alter_table('target_profiles') as batch_op:
        batch_op.drop_constraint('uq_target_profile_ws_origin', type_='unique')
        batch_op.drop_index('ix_target_profiles_workspace_id')
        batch_op.drop_column('workspace_id')

    with op.batch_alter_table('audit_log') as batch_op:
        batch_op.drop_index('ix_audit_log_workspace_id')
        batch_op.drop_index('ix_audit_log_organization_id')
        batch_op.drop_column('workspace_id')
        batch_op.drop_column('organization_id')

    with op.batch_alter_table('incidents') as batch_op:
        batch_op.drop_index('ix_incidents_workspace_id')
        batch_op.drop_index('ix_incidents_organization_id')
        batch_op.drop_column('workspace_id')
        batch_op.drop_column('organization_id')

    with op.batch_alter_table('automation_rules') as batch_op:
        batch_op.drop_index('ix_automation_rules_organization_id')
        batch_op.drop_column('organization_id')

    with op.batch_alter_table('vault_credentials') as batch_op:
        batch_op.drop_constraint('uq_vault_org_provider', type_='unique')
        batch_op.drop_index('ix_vault_credentials_organization_id')
        batch_op.drop_column('organization_id')

    with op.batch_alter_table('users') as batch_op:
        batch_op.drop_column('default_ws_id')
        batch_op.drop_column('default_org_id')

    op.drop_table('workspace_memberships')
    op.drop_table('organization_memberships')
    op.drop_table('workspaces')
    op.drop_table('organizations')
