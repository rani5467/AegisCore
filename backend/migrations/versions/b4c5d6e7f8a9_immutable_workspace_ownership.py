"""Enforce permanent immutable workspace organization ownership across SQLite and PostgreSQL.

Revision ID: b4c5d6e7f8a9
Revises: a3b4c5d6e7f8
Create Date: 2026-11-20 16:30:00.000000

Phase 3B.1.4:
- Replaces the membership-only reassignment trigger with an unconditional immutable ownership trigger.
- Mandates that once created, a workspace's organization_id cannot be changed.
- Rejects both empty and populated workspace reassignments at the database engine level.
- Permits no-op updates where organization_id remains unchanged.
"""
from typing import Sequence, Union
import logging

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = 'b4c5d6e7f8a9'
down_revision: Union[str, None] = 'a3b4c5d6e7f8'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

logger = logging.getLogger("alembic.runtime.migration")


def upgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name

    if dialect == 'sqlite':
        # 1. Drop previous membership-only reassignment trigger
        op.execute("DROP TRIGGER IF EXISTS trg_workspace_reassign_org_check")
        op.execute("DROP TRIGGER IF EXISTS trg_workspace_immutable_org")

        # 2. Install unconditional immutable ownership trigger
        op.execute("""
            CREATE TRIGGER trg_workspace_immutable_org
            BEFORE UPDATE OF organization_id ON workspaces
            FOR EACH ROW
            WHEN NEW.organization_id IS NOT OLD.organization_id
            BEGIN
                SELECT CASE
                    WHEN 1
                    THEN RAISE(ABORT, 'Cannot modify organization_id: workspace organization ownership is immutable')
                END;
            END;
        """)
        logger.info("Installed SQLite trigger 'trg_workspace_immutable_org' enforcing immutable workspace ownership.")

    elif dialect == 'postgresql':
        # 1. Drop previous trigger and function
        op.execute("DROP TRIGGER IF EXISTS trg_workspace_reassign_org_check ON workspaces")
        op.execute("DROP FUNCTION IF EXISTS fn_workspace_reassign_org_check()")
        op.execute("DROP TRIGGER IF EXISTS trg_workspace_immutable_org ON workspaces")

        # 2. Create PL/pgSQL function and trigger for immutable ownership
        op.execute("""
            CREATE OR REPLACE FUNCTION fn_workspace_immutable_org()
            RETURNS TRIGGER AS $$
            BEGIN
                IF NEW.organization_id IS DISTINCT FROM OLD.organization_id THEN
                    RAISE EXCEPTION 'Cannot modify organization_id: workspace organization ownership is immutable';
                END IF;
                RETURN NEW;
            END;
            $$ LANGUAGE plpgsql;
        """)

        op.execute("""
            CREATE TRIGGER trg_workspace_immutable_org
            BEFORE UPDATE OF organization_id ON workspaces
            FOR EACH ROW
            EXECUTE FUNCTION fn_workspace_immutable_org();
        """)
        logger.info("Installed PostgreSQL trigger 'trg_workspace_immutable_org' enforcing immutable workspace ownership.")


def downgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name

    # Safety check: Refuse downgrade if non-legacy workspaces exist to prevent silent removal of ownership protection
    LEGACY_WS_ID = '00000000-0000-4000-8000-000000000002'
    non_legacy_ws = bind.execute(
        sa.text("SELECT COUNT(*) FROM workspaces WHERE id != :legacy_ws"),
        {"legacy_ws": LEGACY_WS_ID}
    ).scalar()
    if non_legacy_ws and non_legacy_ws > 0:
        raise RuntimeError(
            f"Downgrade refused: {non_legacy_ws} non-legacy workspaces exist. "
            "Reverting immutable workspace ownership protection would expose workspaces to cross-tenant reassignment."
        )

    if dialect == 'sqlite':
        op.execute("DROP TRIGGER IF EXISTS trg_workspace_immutable_org")
        # Restore Phase 3B.1.3 trigger on empty database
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
        logger.info("Restored SQLite trigger 'trg_workspace_reassign_org_check' on empty database.")

    elif dialect == 'postgresql':
        op.execute("DROP TRIGGER IF EXISTS trg_workspace_immutable_org ON workspaces")
        op.execute("DROP FUNCTION IF EXISTS fn_workspace_immutable_org()")
        # Restore Phase 3B.1.3 trigger on empty database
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
        op.execute("""
            CREATE TRIGGER trg_workspace_reassign_org_check
            BEFORE UPDATE OF organization_id ON workspaces
            FOR EACH ROW
            EXECUTE FUNCTION fn_workspace_reassign_org_check();
        """)
        logger.info("Restored PostgreSQL trigger 'trg_workspace_reassign_org_check' on empty database.")
