"""initial schema — auto-generated from app.db.models

Revision ID: 2b12046a75a4
Revises: 
Create Date: 2026-05-15 12:28:33.871801

"""
from alembic import op
import sqlalchemy as sa


revision = '2b12046a75a4'
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'users',
        sa.Column('id', sa.Integer(), primary_key=True, index=True),
        sa.Column('username', sa.String(), unique=True, index=True),
        sa.Column('hashed_password', sa.String(), nullable=False),
        sa.Column('role', sa.String(), default='analyst'),
        sa.Column('plan', sa.String(), default='pro'),
        sa.Column('email', sa.String(), unique=True, index=True),
        sa.Column('is_active', sa.Boolean(), default=True),
    )
    op.create_table(
        'scan_results',
        sa.Column('id', sa.String(), primary_key=True, index=True),
        sa.Column('type', sa.String()),
        sa.Column('target', sa.String()),
        sa.Column('scan_type', sa.String()),
        sa.Column('command', sa.String()),
        sa.Column('output', sa.String()),
        sa.Column('ports', sa.JSON()),
        sa.Column('vulnerabilities', sa.JSON()),
        sa.Column('elapsed', sa.Float()),
        sa.Column('timestamp', sa.DateTime()),
        sa.Column('username', sa.String()),
    )
    op.create_table(
        'alerts',
        sa.Column('id', sa.String(), primary_key=True, index=True),
        sa.Column('severity', sa.String()),
        sa.Column('type', sa.String()),
        sa.Column('source_ip', sa.String()),
        sa.Column('description', sa.String()),
        sa.Column('timestamp', sa.DateTime()),
        sa.Column('status', sa.String(), default='new'),
        sa.Column('auto_action', sa.JSON(), nullable=True),
    )
    op.create_table(
        'automation_rules',
        sa.Column('id', sa.String(), primary_key=True, index=True),
        sa.Column('condition', sa.String()),
        sa.Column('action', sa.String()),
        sa.Column('priority', sa.String()),
        sa.Column('created_by', sa.String()),
        sa.Column('created_at', sa.DateTime()),
        sa.Column('trigger_count', sa.Integer(), default=0),
    )
    op.create_table(
        'loot',
        sa.Column('id', sa.Integer(), primary_key=True, index=True),
        sa.Column('mission_id', sa.String(), index=True),
        sa.Column('target', sa.String()),
        sa.Column('flag_type', sa.String()),
        sa.Column('flag_hash', sa.String()),
        sa.Column('points', sa.Integer(), default=0),
        sa.Column('captured_by', sa.String()),
        sa.Column('captured_at', sa.DateTime()),
        sa.Column('proof', sa.String()),
    )
    op.create_table(
        'audit_log',
        sa.Column('id', sa.Integer(), primary_key=True, index=True),
        sa.Column('username', sa.String(), index=True),
        sa.Column('action', sa.String()),
        sa.Column('target', sa.String(), nullable=True),
        sa.Column('command', sa.String(), nullable=True),
        sa.Column('status', sa.String()),
        sa.Column('timestamp', sa.DateTime()),
    )


def downgrade():
    op.drop_table('audit_log')
    op.drop_table('loot')
    op.drop_table('automation_rules')
    op.drop_table('alerts')
    op.drop_table('scan_results')
    op.drop_table('users')
