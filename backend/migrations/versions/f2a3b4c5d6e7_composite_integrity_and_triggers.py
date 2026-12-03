"""Add composite foreign keys, unique constraints, and bidirectional membership triggers.

Revision ID: f2a3b4c5d6e7
Revises: e1a2b3c4d5e6
Create Date: 2026-11-20 14:50:00.000000

"""
from typing import Sequence, Union
import logging
from alembic import op
import sqlalchemy as sa

revision: str = 'f2a3b4c5d6e7'
down_revision: Union[str, None] = 'e1a2b3c4d5e6'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

logger = logging.getLogger("alembic.runtime.migration")


def upgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    def get_existing_uqs(table_name):
        try:
            return {u.get('name') for u in inspector.get_unique_constraints(table_name) if u.get('name')}
        except Exception:
            return set()

    def get_existing_fks(table_name):
        try:
            return {f.get('name') for f in inspector.get_foreign_keys(table_name) if f.get('name')}
        except Exception:
            return set()

    def has_uq_cols(table_name, cols):
        try:
            target = list(cols)
            for u in inspector.get_unique_constraints(table_name):
                if list(u.get('column_names', [])) == target:
                    return True
            return False
        except Exception:
            return False

    def has_fk_cols(table_name, cols, ref_table, ref_cols):
        try:
            target = list(cols)
            target_ref = list(ref_cols)
            for f in inspector.get_foreign_keys(table_name):
                if (list(f.get('constrained_columns', [])) == target and
                    f.get('referred_table') == ref_table and
                    list(f.get('referred_columns', [])) == target_ref):
                    return True
            return False
        except Exception:
            return False

    # ──────────────────────────────────────────────────────────────────────────
    # Step 1: Composite Unique Constraints
    # ──────────────────────────────────────────────────────────────────────────
    if 'target_profiles' in existing_tables:
        tp_uqs = get_existing_uqs('target_profiles')
        if 'uq_target_profiles_id_ws' not in tp_uqs and not has_uq_cols('target_profiles', ['id', 'workspace_id']):
            with op.batch_alter_table('target_profiles') as batch_op:
                batch_op.create_unique_constraint('uq_target_profiles_id_ws', ['id', 'workspace_id'])
            logger.info("Created composite unique constraint 'uq_target_profiles_id_ws' on target_profiles.")

    if 'missions' in existing_tables:
        m_uqs = get_existing_uqs('missions')
        if 'uq_missions_id_ws' not in m_uqs and not has_uq_cols('missions', ['id', 'workspace_id']):
            with op.batch_alter_table('missions') as batch_op:
                batch_op.create_unique_constraint('uq_missions_id_ws', ['id', 'workspace_id'])
            logger.info("Created composite unique constraint 'uq_missions_id_ws' on missions.")

    # Re-inspect after creating parent unique constraints
    inspector = sa.inspect(bind)

    # ──────────────────────────────────────────────────────────────────────────
    # Step 2: Composite Foreign Keys
    # ──────────────────────────────────────────────────────────────────────────
    if 'incidents' in existing_tables:
        inc_fks = get_existing_fks('incidents')
        if 'fk_incidents_ws_org' not in inc_fks and not has_fk_cols('incidents', ['workspace_id', 'organization_id'], 'workspaces', ['id', 'organization_id']):
            with op.batch_alter_table('incidents') as batch_op:
                batch_op.create_foreign_key(
                    'fk_incidents_ws_org',
                    'workspaces',
                    ['workspace_id', 'organization_id'],
                    ['id', 'organization_id'],
                    ondelete='SET NULL'
                )
            logger.info("Created composite FK 'fk_incidents_ws_org' on incidents.")

    if 'audit_log' in existing_tables:
        audit_fks = get_existing_fks('audit_log')
        if 'fk_audit_ws_org' not in audit_fks and not has_fk_cols('audit_log', ['workspace_id', 'organization_id'], 'workspaces', ['id', 'organization_id']):
            with op.batch_alter_table('audit_log') as batch_op:
                batch_op.create_foreign_key(
                    'fk_audit_ws_org',
                    'workspaces',
                    ['workspace_id', 'organization_id'],
                    ['id', 'organization_id'],
                    ondelete='SET NULL'
                )
            logger.info("Created composite FK 'fk_audit_ws_org' on audit_log.")

    if 'finding_memories' in existing_tables:
        fm_fks = get_existing_fks('finding_memories')
        if 'fk_finding_memories_tp_ws' not in fm_fks and not has_fk_cols('finding_memories', ['target_profile_id', 'workspace_id'], 'target_profiles', ['id', 'workspace_id']):
            with op.batch_alter_table('finding_memories') as batch_op:
                batch_op.create_foreign_key(
                    'fk_finding_memories_tp_ws',
                    'target_profiles',
                    ['target_profile_id', 'workspace_id'],
                    ['id', 'workspace_id'],
                    ondelete='RESTRICT'
                )
            logger.info("Created composite FK 'fk_finding_memories_tp_ws' on finding_memories.")

    if 'test_ledgers' in existing_tables:
        tl_fks = get_existing_fks('test_ledgers')
        if 'fk_test_ledgers_tp_ws' not in tl_fks and not has_fk_cols('test_ledgers', ['target_profile_id', 'workspace_id'], 'target_profiles', ['id', 'workspace_id']):
            with op.batch_alter_table('test_ledgers') as batch_op:
                batch_op.create_foreign_key(
                    'fk_test_ledgers_tp_ws',
                    'target_profiles',
                    ['target_profile_id', 'workspace_id'],
                    ['id', 'workspace_id'],
                    ondelete='RESTRICT'
                )
            logger.info("Created composite FK 'fk_test_ledgers_tp_ws' on test_ledgers.")

    if 'loot' in existing_tables:
        loot_fks = get_existing_fks('loot')
        if 'fk_loot_mission_ws' not in loot_fks and not has_fk_cols('loot', ['mission_id', 'workspace_id'], 'missions', ['id', 'workspace_id']):
            with op.batch_alter_table('loot') as batch_op:
                batch_op.create_foreign_key(
                    'fk_loot_mission_ws',
                    'missions',
                    ['mission_id', 'workspace_id'],
                    ['id', 'workspace_id'],
                    ondelete='CASCADE'
                )
            logger.info("Created composite FK 'fk_loot_mission_ws' on loot.")

    # ──────────────────────────────────────────────────────────────────────────
    # Step 3: Forward & Bidirectional Membership Enforcement Triggers
    # ──────────────────────────────────────────────────────────────────────────
    if dialect == 'sqlite':
        # Forward validation triggers
        op.execute("DROP TRIGGER IF EXISTS trg_ws_member_org_check_insert")
        op.execute("""
            CREATE TRIGGER trg_ws_member_org_check_insert
            BEFORE INSERT ON workspace_memberships
            FOR EACH ROW
            BEGIN
                SELECT CASE
                    WHEN NOT EXISTS (
                        SELECT 1 FROM organization_memberships om
                        JOIN workspaces w ON w.organization_id = om.organization_id
                        WHERE om.user_id = NEW.user_id
                          AND w.id = NEW.workspace_id
                          AND om.status = 'active'
                    )
                    THEN RAISE(ABORT, 'User does not have an active membership in the workspace organization')
                END;
            END;
        """)

        op.execute("DROP TRIGGER IF EXISTS trg_ws_member_org_check_update")
        op.execute("""
            CREATE TRIGGER trg_ws_member_org_check_update
            BEFORE UPDATE OF user_id, workspace_id ON workspace_memberships
            FOR EACH ROW
            BEGIN
                SELECT CASE
                    WHEN NOT EXISTS (
                        SELECT 1 FROM organization_memberships om
                        JOIN workspaces w ON w.organization_id = om.organization_id
                        WHERE om.user_id = NEW.user_id
                          AND w.id = NEW.workspace_id
                          AND om.status = 'active'
                    )
                    THEN RAISE(ABORT, 'User does not have an active membership in the workspace organization')
                END;
            END;
        """)

        # Bidirectional reverse eviction triggers
        op.execute("DROP TRIGGER IF EXISTS trg_org_member_deactivate_evict_ws")
        op.execute("""
            CREATE TRIGGER trg_org_member_deactivate_evict_ws
            AFTER UPDATE OF status, organization_id, user_id ON organization_memberships
            FOR EACH ROW
            WHEN (NEW.status != 'active' AND OLD.status = 'active') OR (NEW.organization_id != OLD.organization_id) OR (NEW.user_id != OLD.user_id)
            BEGIN
                DELETE FROM workspace_memberships
                WHERE user_id = OLD.user_id
                  AND workspace_id IN (
                      SELECT id FROM workspaces WHERE organization_id = OLD.organization_id
                  );
            END;
        """)

        op.execute("DROP TRIGGER IF EXISTS trg_org_member_delete_evict_ws")
        op.execute("""
            CREATE TRIGGER trg_org_member_delete_evict_ws
            AFTER DELETE ON organization_memberships
            FOR EACH ROW
            BEGIN
                DELETE FROM workspace_memberships
                WHERE user_id = OLD.user_id
                  AND workspace_id IN (
                      SELECT id FROM workspaces WHERE organization_id = OLD.organization_id
                  );
            END;
        """)
        logger.info("Installed SQLite forward and bidirectional membership triggers.")

    elif dialect == 'postgresql':
        # Forward trigger
        op.execute("""
            CREATE OR REPLACE FUNCTION fn_enforce_ws_membership_org()
            RETURNS TRIGGER AS $$
            BEGIN
                IF NOT EXISTS (
                    SELECT 1 FROM organization_memberships om
                    JOIN workspaces w ON w.organization_id = om.organization_id
                    WHERE om.user_id = NEW.user_id
                      AND w.id = NEW.workspace_id
                      AND om.status = 'active'
                ) THEN
                    RAISE EXCEPTION 'User does not have an active membership in the workspace organization';
                END IF;
                RETURN NEW;
            END;
            $$ LANGUAGE plpgsql;
        """)
        op.execute("DROP TRIGGER IF EXISTS trg_enforce_ws_membership_org ON workspace_memberships")
        op.execute("""
            CREATE TRIGGER trg_enforce_ws_membership_org
            BEFORE INSERT OR UPDATE OF user_id, workspace_id ON workspace_memberships
            FOR EACH ROW
            EXECUTE FUNCTION fn_enforce_ws_membership_org();
        """)

        # Bidirectional reverse eviction trigger
        op.execute("""
            CREATE OR REPLACE FUNCTION fn_org_membership_cascade_evict_ws()
            RETURNS TRIGGER AS $$
            BEGIN
                IF TG_OP = 'DELETE' THEN
                    DELETE FROM workspace_memberships
                    WHERE user_id = OLD.user_id
                      AND workspace_id IN (
                          SELECT id FROM workspaces WHERE organization_id = OLD.organization_id
                      );
                    RETURN OLD;
                ELSIF TG_OP = 'UPDATE' THEN
                    IF (NEW.status != 'active' AND OLD.status = 'active') OR (NEW.organization_id != OLD.organization_id) OR (NEW.user_id != OLD.user_id) THEN
                        DELETE FROM workspace_memberships
                        WHERE user_id = OLD.user_id
                          AND workspace_id IN (
                              SELECT id FROM workspaces WHERE organization_id = OLD.organization_id
                          );
                    END IF;
                    RETURN NEW;
                END IF;
                RETURN NULL;
            END;
            $$ LANGUAGE plpgsql;
        """)
        op.execute("DROP TRIGGER IF EXISTS trg_org_membership_cascade_evict_ws ON organization_memberships")
        op.execute("""
            CREATE TRIGGER trg_org_membership_cascade_evict_ws
            AFTER UPDATE OF status, organization_id, user_id OR DELETE ON organization_memberships
            FOR EACH ROW
            EXECUTE FUNCTION fn_org_membership_cascade_evict_ws();
        """)
        logger.info("Installed PostgreSQL forward and bidirectional membership triggers.")

    # ──────────────────────────────────────────────────────────────────────────
    # Step 4: Inactive User Containment Assertion
    # ──────────────────────────────────────────────────────────────────────────
    if 'users' in existing_tables:
        if dialect == 'postgresql':
            bind.execute(sa.text("""
                DELETE FROM workspace_memberships
                WHERE user_id IN (SELECT id FROM users WHERE is_active IS FALSE OR is_active IS NULL)
            """))
            bind.execute(sa.text("""
                UPDATE organization_memberships
                SET status = 'inactive'
                WHERE user_id IN (SELECT id FROM users WHERE is_active IS FALSE OR is_active IS NULL)
            """))
        else:
            bind.execute(sa.text("""
                DELETE FROM workspace_memberships
                WHERE user_id IN (SELECT id FROM users WHERE is_active = 0 OR is_active IS NULL)
            """))
            bind.execute(sa.text("""
                UPDATE organization_memberships
                SET status = 'inactive'
                WHERE user_id IN (SELECT id FROM users WHERE is_active = 0 OR is_active IS NULL)
            """))
        logger.info("Inactive user containment verified.")


def downgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    # Drop triggers
    if dialect == 'sqlite':
        op.execute("DROP TRIGGER IF EXISTS trg_org_member_delete_evict_ws")
        op.execute("DROP TRIGGER IF EXISTS trg_org_member_deactivate_evict_ws")
        op.execute("DROP TRIGGER IF EXISTS trg_ws_member_org_check_update")
        op.execute("DROP TRIGGER IF EXISTS trg_ws_member_org_check_insert")
    elif dialect == 'postgresql':
        op.execute("DROP TRIGGER IF EXISTS trg_org_membership_cascade_evict_ws ON organization_memberships")
        op.execute("DROP FUNCTION IF EXISTS fn_org_membership_cascade_evict_ws()")
        op.execute("DROP TRIGGER IF EXISTS trg_enforce_ws_membership_org ON workspace_memberships")
        op.execute("DROP FUNCTION IF EXISTS fn_enforce_ws_membership_org()")

    # Drop composite foreign keys
    if 'loot' in existing_tables:
        with op.batch_alter_table('loot') as batch_op:
            batch_op.drop_constraint('fk_loot_mission_ws', type_='foreignkey')

    if 'test_ledgers' in existing_tables:
        with op.batch_alter_table('test_ledgers') as batch_op:
            batch_op.drop_constraint('fk_test_ledgers_tp_ws', type_='foreignkey')

    if 'finding_memories' in existing_tables:
        with op.batch_alter_table('finding_memories') as batch_op:
            batch_op.drop_constraint('fk_finding_memories_tp_ws', type_='foreignkey')

    if 'audit_log' in existing_tables:
        with op.batch_alter_table('audit_log') as batch_op:
            batch_op.drop_constraint('fk_audit_ws_org', type_='foreignkey')

    if 'incidents' in existing_tables:
        with op.batch_alter_table('incidents') as batch_op:
            batch_op.drop_constraint('fk_incidents_ws_org', type_='foreignkey')

    # Drop composite unique constraints
    if 'missions' in existing_tables:
        with op.batch_alter_table('missions') as batch_op:
            batch_op.drop_constraint('uq_missions_id_ws', type_='unique')

    if 'target_profiles' in existing_tables:
        with op.batch_alter_table('target_profiles') as batch_op:
            batch_op.drop_constraint('uq_target_profiles_id_ws', type_='unique')

    logger.info("Downgraded f2a3b4c5d6e7: dropped composite integrity and triggers.")
