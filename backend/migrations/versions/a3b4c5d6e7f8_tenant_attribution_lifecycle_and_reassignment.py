"""Tenant attribution preservation, user account deactivation lifecycle, and workspace reassignment checks.

Revision ID: a3b4c5d6e7f8
Revises: f2a3b4c5d6e7
Create Date: 2026-11-20 15:25:00.000000

"""
from typing import Sequence, Union
import logging
from alembic import op
import sqlalchemy as sa

revision: str = 'a3b4c5d6e7f8'
down_revision: Union[str, None] = 'f2a3b4c5d6e7'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

logger = logging.getLogger("alembic.runtime.migration")


def upgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    # ──────────────────────────────────────────────────────────────────────────
    # Step 1: Check Constraints & Foreign Keys for Tenant Attribution
    # ──────────────────────────────────────────────────────────────────────────
    if 'audit_log' in existing_tables:
        with op.batch_alter_table('audit_log') as batch_op:
            batch_op.drop_constraint('fk_audit_org', type_='foreignkey')
            batch_op.drop_constraint('fk_audit_ws_org', type_='foreignkey')
            batch_op.create_foreign_key(
                'fk_audit_org',
                'organizations',
                ['organization_id'],
                ['id'],
                ondelete='RESTRICT'
            )
            batch_op.create_foreign_key(
                'fk_audit_ws_org',
                'workspaces',
                ['workspace_id', 'organization_id'],
                ['id', 'organization_id'],
                ondelete='RESTRICT'
            )
            batch_op.create_check_constraint(
                'ck_audit_log_workspace_scope_requires_org',
                'workspace_id IS NULL OR organization_id IS NOT NULL'
            )
        logger.info("Hardened audit_log with RESTRICT foreign keys and scope CHECK constraint.")

    if 'incidents' in existing_tables:
        with op.batch_alter_table('incidents') as batch_op:
            batch_op.drop_constraint('fk_incidents_ws_org', type_='foreignkey')
            batch_op.create_foreign_key(
                'fk_incidents_ws_org',
                'workspaces',
                ['workspace_id', 'organization_id'],
                ['id', 'organization_id'],
                ondelete='RESTRICT'
            )
            batch_op.create_check_constraint(
                'ck_incidents_workspace_scope_requires_org',
                'workspace_id IS NULL OR organization_id IS NOT NULL'
            )
        logger.info("Hardened incidents with RESTRICT foreign key and scope CHECK constraint.")

    # ──────────────────────────────────────────────────────────────────────────
    # Step 2: Workspace Attribution Preservation Trigger on Workspace Deletion
    # ──────────────────────────────────────────────────────────────────────────
    if dialect == 'sqlite':
        op.execute("DROP TRIGGER IF EXISTS trg_workspaces_before_delete_preserve_attribution")
        op.execute("""
            CREATE TRIGGER trg_workspaces_before_delete_preserve_attribution
            BEFORE DELETE ON workspaces
            FOR EACH ROW
            BEGIN
                UPDATE incidents
                SET workspace_id = NULL
                WHERE workspace_id = OLD.id AND organization_id = OLD.organization_id;

                UPDATE audit_log
                SET workspace_id = NULL
                WHERE workspace_id = OLD.id AND organization_id = OLD.organization_id;
            END;
        """)

        # User account deactivation triggers
        op.execute("DROP TRIGGER IF EXISTS trg_user_deactivate_evict_memberships")
        op.execute("""
            CREATE TRIGGER trg_user_deactivate_evict_memberships
            AFTER UPDATE OF is_active ON users
            FOR EACH ROW
            WHEN (NEW.is_active = 0) AND (OLD.is_active != 0)
            BEGIN
                UPDATE organization_memberships
                SET status = 'inactive'
                WHERE user_id = NEW.id AND status = 'active';

                DELETE FROM workspace_memberships
                WHERE user_id = NEW.id;
            END;
        """)

        op.execute("DROP TRIGGER IF EXISTS trg_org_member_block_inactive_user_insert")
        op.execute("""
            CREATE TRIGGER trg_org_member_block_inactive_user_insert
            BEFORE INSERT ON organization_memberships
            FOR EACH ROW
            WHEN NEW.status = 'active'
            BEGIN
                SELECT CASE
                    WHEN EXISTS (
                        SELECT 1 FROM users WHERE id = NEW.user_id AND (is_active = 0 OR is_active IS NULL)
                    )
                    THEN RAISE(ABORT, 'Cannot activate organization membership for an inactive user account')
                END;
            END;
        """)

        op.execute("DROP TRIGGER IF EXISTS trg_org_member_block_inactive_user_update")
        op.execute("""
            CREATE TRIGGER trg_org_member_block_inactive_user_update
            BEFORE UPDATE OF status, user_id ON organization_memberships
            FOR EACH ROW
            WHEN NEW.status = 'active'
            BEGIN
                SELECT CASE
                    WHEN EXISTS (
                        SELECT 1 FROM users WHERE id = NEW.user_id AND (is_active = 0 OR is_active IS NULL)
                    )
                    THEN RAISE(ABORT, 'Cannot activate organization membership for an inactive user account')
                END;
            END;
        """)

        # Workspace organization reassignment check trigger
        op.execute("DROP TRIGGER IF EXISTS trg_workspace_reassign_org_check")
        op.execute("""
            CREATE TRIGGER trg_workspace_reassign_org_check
            BEFORE UPDATE OF organization_id ON workspaces
            FOR EACH ROW
            WHEN NEW.organization_id != OLD.organization_id
            BEGIN
                SELECT CASE
                    WHEN EXISTS (
                        SELECT 1 FROM workspace_memberships WHERE workspace_id = OLD.id
                    )
                    THEN RAISE(ABORT, 'Cannot reassign organization of a workspace with existing memberships')
                END;
            END;
        """)
        logger.info("Installed SQLite triggers for attribution preservation, user deactivation, and workspace reassignment.")

    elif dialect == 'postgresql':
        # 1. Attribution preservation on workspace delete
        op.execute("""
            CREATE OR REPLACE FUNCTION fn_workspaces_before_delete_preserve_attribution()
            RETURNS TRIGGER AS $$
            BEGIN
                UPDATE incidents
                SET workspace_id = NULL
                WHERE workspace_id = OLD.id AND organization_id = OLD.organization_id;

                UPDATE audit_log
                SET workspace_id = NULL
                WHERE workspace_id = OLD.id AND organization_id = OLD.organization_id;

                RETURN OLD;
            END;
            $$ LANGUAGE plpgsql;
        """)
        op.execute("DROP TRIGGER IF EXISTS trg_workspaces_before_delete_preserve_attribution ON workspaces")
        op.execute("""
            CREATE TRIGGER trg_workspaces_before_delete_preserve_attribution
            BEFORE DELETE ON workspaces
            FOR EACH ROW
            EXECUTE FUNCTION fn_workspaces_before_delete_preserve_attribution();
        """)

        # 2. User deactivation cascade
        op.execute("""
            CREATE OR REPLACE FUNCTION fn_user_deactivate_evict_memberships()
            RETURNS TRIGGER AS $$
            BEGIN
                IF (NEW.is_active IS NOT TRUE) AND (OLD.is_active IS TRUE) THEN
                    UPDATE organization_memberships
                    SET status = 'inactive'
                    WHERE user_id = NEW.id AND status = 'active';

                    DELETE FROM workspace_memberships
                    WHERE user_id = NEW.id;
                END IF;
                RETURN NEW;
            END;
            $$ LANGUAGE plpgsql;
        """)
        op.execute("DROP TRIGGER IF EXISTS trg_user_deactivate_evict_memberships ON users")
        op.execute("""
            CREATE TRIGGER trg_user_deactivate_evict_memberships
            AFTER UPDATE OF is_active ON users
            FOR EACH ROW
            EXECUTE FUNCTION fn_user_deactivate_evict_memberships();
        """)

        # 3. Block active org membership for inactive users
        op.execute("""
            CREATE OR REPLACE FUNCTION fn_org_member_block_inactive_user()
            RETURNS TRIGGER AS $$
            BEGIN
                IF NEW.status = 'active' THEN
                    IF EXISTS (
                        SELECT 1 FROM users WHERE id = NEW.user_id AND (is_active IS NOT TRUE)
                    ) THEN
                        RAISE EXCEPTION 'Cannot activate organization membership for an inactive user account';
                    END IF;
                END IF;
                RETURN NEW;
            END;
            $$ LANGUAGE plpgsql;
        """)
        op.execute("DROP TRIGGER IF EXISTS trg_org_member_block_inactive_user_insert ON organization_memberships")
        op.execute("""
            CREATE TRIGGER trg_org_member_block_inactive_user_insert
            BEFORE INSERT ON organization_memberships
            FOR EACH ROW
            EXECUTE FUNCTION fn_org_member_block_inactive_user();
        """)

        op.execute("DROP TRIGGER IF EXISTS trg_org_member_block_inactive_user_update ON organization_memberships")
        op.execute("""
            CREATE TRIGGER trg_org_member_block_inactive_user_update
            BEFORE UPDATE OF status, user_id ON organization_memberships
            FOR EACH ROW
            EXECUTE FUNCTION fn_org_member_block_inactive_user();
        """)

        # 4. Workspace reassignment check
        op.execute("""
            CREATE OR REPLACE FUNCTION fn_workspace_reassign_org_check()
            RETURNS TRIGGER AS $$
            BEGIN
                IF NEW.organization_id != OLD.organization_id THEN
                    IF EXISTS (
                        SELECT 1 FROM workspace_memberships WHERE workspace_id = OLD.id
                    ) THEN
                        RAISE EXCEPTION 'Cannot reassign organization of a workspace with existing memberships';
                    END IF;
                END IF;
                RETURN NEW;
            END;
            $$ LANGUAGE plpgsql;
        """)
        op.execute("DROP TRIGGER IF EXISTS trg_workspace_reassign_org_check ON workspaces")
        op.execute("""
            CREATE TRIGGER trg_workspace_reassign_org_check
            BEFORE UPDATE OF organization_id ON workspaces
            FOR EACH ROW
            EXECUTE FUNCTION fn_workspace_reassign_org_check();
        """)
        logger.info("Installed PostgreSQL triggers for attribution preservation, user deactivation, and workspace reassignment.")


def downgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    # Drop triggers
    if dialect == 'sqlite':
        op.execute("DROP TRIGGER IF EXISTS trg_workspace_reassign_org_check")
        op.execute("DROP TRIGGER IF EXISTS trg_org_member_block_inactive_user_update")
        op.execute("DROP TRIGGER IF EXISTS trg_org_member_block_inactive_user_insert")
        op.execute("DROP TRIGGER IF EXISTS trg_user_deactivate_evict_memberships")
        op.execute("DROP TRIGGER IF EXISTS trg_workspaces_before_delete_preserve_attribution")
    elif dialect == 'postgresql':
        op.execute("DROP TRIGGER IF EXISTS trg_workspace_reassign_org_check ON workspaces")
        op.execute("DROP FUNCTION IF EXISTS fn_workspace_reassign_org_check()")
        op.execute("DROP TRIGGER IF EXISTS trg_org_member_block_inactive_user_update ON organization_memberships")
        op.execute("DROP TRIGGER IF EXISTS trg_org_member_block_inactive_user_insert ON organization_memberships")
        op.execute("DROP FUNCTION IF EXISTS fn_org_member_block_inactive_user()")
        op.execute("DROP TRIGGER IF EXISTS trg_user_deactivate_evict_memberships ON users")
        op.execute("DROP FUNCTION IF EXISTS fn_user_deactivate_evict_memberships()")
        op.execute("DROP TRIGGER IF EXISTS trg_workspaces_before_delete_preserve_attribution ON workspaces")
        op.execute("DROP FUNCTION IF EXISTS fn_workspaces_before_delete_preserve_attribution()")

    # Revert check constraints and foreign keys
    if 'incidents' in existing_tables:
        with op.batch_alter_table('incidents') as batch_op:
            batch_op.drop_constraint('ck_incidents_workspace_scope_requires_org', type_='check')
            batch_op.drop_constraint('fk_incidents_ws_org', type_='foreignkey')
            batch_op.create_foreign_key(
                'fk_incidents_ws_org',
                'workspaces',
                ['workspace_id', 'organization_id'],
                ['id', 'organization_id'],
                ondelete='SET NULL'
            )

    if 'audit_log' in existing_tables:
        with op.batch_alter_table('audit_log') as batch_op:
            batch_op.drop_constraint('ck_audit_log_workspace_scope_requires_org', type_='check')
            batch_op.drop_constraint('fk_audit_ws_org', type_='foreignkey')
            batch_op.drop_constraint('fk_audit_org', type_='foreignkey')
            batch_op.create_foreign_key(
                'fk_audit_org',
                'organizations',
                ['organization_id'],
                ['id'],
                ondelete='SET NULL'
            )
            batch_op.create_foreign_key(
                'fk_audit_ws_org',
                'workspaces',
                ['workspace_id', 'organization_id'],
                ['id', 'organization_id'],
                ondelete='SET NULL'
            )

    logger.info("Downgraded a3b4c5d6e7f8: reverted attribution hardening and triggers.")
