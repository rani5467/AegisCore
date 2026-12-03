"""Security Rollback Barrier: Permanent irreversible protection of immutable workspace ownership.

Revision ID: c5d6e7f8a9b0
Revises: b4c5d6e7f8a9
Create Date: 2026-11-20 17:00:00.000000

Phase 3B.1.5:
- Establishes a permanent, forward-only security barrier.
- Prevents accidental, automated, or malicious migration downgrade from removing immutable workspace ownership protection.
- Eliminates the vulnerability where databases containing only the legacy workspace could bypass the rollback guard and revert to vulnerable reassignment triggers.
- Unconditionally blocks downgrade on both SQLite and PostgreSQL engines.
"""
from typing import Sequence, Union
import logging

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = 'c5d6e7f8a9b0'
down_revision: Union[str, None] = 'b4c5d6e7f8a9'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

logger = logging.getLogger("alembic.runtime.migration")


def upgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name

    if dialect == 'sqlite':
        # Verify / ensure immutable ownership trigger is active
        # Drop legacy conditional trigger if still present
        op.execute("DROP TRIGGER IF EXISTS trg_workspace_reassign_org_check")
        
        # Idempotently ensure trg_workspace_immutable_org exists
        op.execute("""
            CREATE TRIGGER IF NOT EXISTS trg_workspace_immutable_org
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
        logger.info("Security Rollback Barrier verified on SQLite (trigger 'trg_workspace_immutable_org' active).")

    elif dialect == 'postgresql':
        # Drop legacy conditional trigger and function if present
        op.execute("DROP TRIGGER IF EXISTS trg_workspace_reassign_org_check ON workspaces")
        op.execute("DROP FUNCTION IF EXISTS fn_workspace_reassign_org_check()")

        # Ensure PL/pgSQL function and trigger exist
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

        op.execute("DROP TRIGGER IF EXISTS trg_workspace_immutable_org ON workspaces")
        op.execute("""
            CREATE TRIGGER trg_workspace_immutable_org
            BEFORE UPDATE OF organization_id ON workspaces
            FOR EACH ROW
            EXECUTE FUNCTION fn_workspace_immutable_org();
        """)
        logger.info("Security Rollback Barrier verified on PostgreSQL (trigger 'trg_workspace_immutable_org' active).")


def downgrade() -> None:
    """Explicitly refuse downgrade.
    
    This migration acts as an irreversible security rollback barrier.
    Allowing a downgrade below this revision would risk removing immutable
    workspace ownership protection and exposing databases to cross-tenant data leakage.
    """
    raise RuntimeError(
        "IRREVERSIBLE_SECURITY_MIGRATION: Downgrade is permanently blocked to prevent "
        "removing immutable workspace ownership protection and restoring vulnerable "
        "cross-tenant reassignment behavior. Revision c5d6e7f8a9b0 serves as a forward-only "
        "security barrier."
    )
