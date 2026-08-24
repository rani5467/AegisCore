"""P0-8: fix migration drift — incidents table, alerts.assignee/updated_at

The initial schema revision predates several model changes: the Incident
model and the Alert.assignee/Alert.updated_at columns existed only via
Base.metadata.create_all (SQLite dev path) and never in alembic history,
so Postgres deployments migrated from scratch were missing them.

Revision ID: b7e2d9084f11
Revises: a1f9c3d24b17
Create Date: 2026-08-24

"""
from alembic import op
import sqlalchemy as sa


revision = 'b7e2d9084f11'
down_revision = 'a1f9c3d24b17'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'incidents',
        sa.Column('id', sa.String(), primary_key=True, index=True),
        sa.Column('title', sa.String()),
        sa.Column('description', sa.String()),
        sa.Column('status', sa.String(), default='open'),
        sa.Column('severity', sa.String()),
        sa.Column('assignee', sa.String(), nullable=True),
        sa.Column('created_at', sa.DateTime()),
        sa.Column('updated_at', sa.DateTime()),
        sa.Column('closed_at', sa.DateTime(), nullable=True),
        sa.Column('timeline', sa.JSON(), default=list),
        sa.Column('related_alert_ids', sa.JSON(), default=list),
        sa.Column('notes', sa.JSON(), default=list),
    )
    op.add_column('alerts', sa.Column('assignee', sa.String(), nullable=True))
    op.add_column('alerts', sa.Column('updated_at', sa.DateTime(), nullable=True))


def downgrade():
    op.drop_column('alerts', 'updated_at')
    op.drop_column('alerts', 'assignee')
    op.drop_table('incidents')
