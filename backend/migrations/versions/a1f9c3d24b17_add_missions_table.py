"""P0-2: add missions table — durable final MissionState records

Revision ID: a1f9c3d24b17
Revises: 2b12046a75a4
Create Date: 2026-08-24

"""
from alembic import op
import sqlalchemy as sa


revision = 'a1f9c3d24b17'
down_revision = '2b12046a75a4'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'missions',
        sa.Column('id', sa.String(), primary_key=True, index=True),
        sa.Column('goal', sa.String(), nullable=False),
        sa.Column('target', sa.String(), nullable=True),
        sa.Column('username', sa.String(), index=True, nullable=True),
        sa.Column('status', sa.String(), index=True),
        sa.Column('stopped_reason', sa.String()),
        sa.Column('plan_source', sa.String()),
        sa.Column('model_used', sa.String()),
        sa.Column('iterations', sa.Integer()),
        sa.Column('steps_total', sa.Integer()),
        sa.Column('flags_captured', sa.JSON()),
        sa.Column('findings', sa.JSON()),
        sa.Column('report', sa.Text(), nullable=True),
        sa.Column('state_json', sa.JSON()),
        sa.Column('started_at', sa.DateTime(), nullable=True),
        sa.Column('finished_at', sa.DateTime()),
        sa.Column('duration_seconds', sa.Float()),
    )


def downgrade():
    op.drop_table('missions')
