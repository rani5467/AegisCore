"""Add persistent security memory tables: target_profiles, finding_memories, test_ledgers

Revision ID: c8e3f1095b22
Revises: b7e2d9084f11
Create Date: 2026-10-12
"""
from alembic import op
import sqlalchemy as sa


revision = 'c8e3f1095b22'
down_revision = 'b7e2d9084f11'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'target_profiles',
        sa.Column('id', sa.String(), primary_key=True, index=True),
        sa.Column('target_origin', sa.String(), index=True, nullable=False),
        sa.Column('scope_policy_id', sa.String(), default='default'),
        sa.Column('version_fingerprint', sa.String(), default=''),
        sa.Column('container_image_digest', sa.String(), nullable=True),
        sa.Column('code_revision', sa.String(), nullable=True),
        sa.Column('first_assessed_at', sa.DateTime()),
        sa.Column('last_assessed_at', sa.DateTime()),
        sa.Column('mission_history', sa.JSON(), default=list),
        sa.Column('coverage_summary', sa.JSON(), default=dict),
        sa.Column('updated_at', sa.DateTime()),
    )

    op.create_table(
        'finding_memories',
        sa.Column('id', sa.String(), primary_key=True, index=True),
        sa.Column('target_profile_id', sa.String(), sa.ForeignKey('target_profiles.id'), index=True, nullable=False),
        sa.Column('target_origin', sa.String(), index=True, nullable=False),
        sa.Column('finding_fingerprint', sa.String(), unique=True, index=True, nullable=False),
        sa.Column('title', sa.String(), nullable=False),
        sa.Column('category', sa.String(), index=True, nullable=False),
        sa.Column('cwe_id', sa.String(), nullable=True),
        sa.Column('normalized_endpoint', sa.String(), index=True, nullable=False),
        sa.Column('http_method', sa.String(), default='GET'),
        sa.Column('affected_parameter', sa.String(), nullable=True),
        sa.Column('sink', sa.String(), nullable=True),
        sa.Column('role_context', sa.String(), nullable=True),
        sa.Column('root_cause_signature', sa.String(), nullable=True),
        sa.Column('severity', sa.String(), default='high'),
        sa.Column('impact', sa.Text(), nullable=True),
        sa.Column('status', sa.String(), default='confirmed', index=True),
        sa.Column('validator_id', sa.String(), nullable=False),
        sa.Column('validation_record_id', sa.String(), nullable=False),
        sa.Column('evidence_refs', sa.JSON(), default=list),
        sa.Column('baseline_evidence_id', sa.String(), nullable=True),
        sa.Column('tested_evidence_id', sa.String(), nullable=True),
        sa.Column('mission_id', sa.String(), index=True, nullable=False),
        sa.Column('run_id', sa.String(), default=''),
        sa.Column('target_fingerprint', sa.String(), default=''),
        sa.Column('first_observed_at', sa.DateTime()),
        sa.Column('last_observed_at', sa.DateTime()),
        sa.Column('retest_policy', sa.String(), default='skip_if_unchanged'),
    )

    op.create_table(
        'test_ledgers',
        sa.Column('id', sa.String(), primary_key=True, index=True),
        sa.Column('target_profile_id', sa.String(), sa.ForeignKey('target_profiles.id'), index=True, nullable=False),
        sa.Column('target_origin', sa.String(), index=True, nullable=False),
        sa.Column('test_signature', sa.String(), index=True, nullable=False),
        sa.Column('normalized_endpoint', sa.String(), index=True, nullable=False),
        sa.Column('http_method', sa.String(), default='GET'),
        sa.Column('vulnerability_family', sa.String(), index=True, nullable=False),
        sa.Column('validator_family', sa.String(), nullable=False),
        sa.Column('status', sa.String(), default='ATTEMPTED', index=True),
        sa.Column('evidence_refs', sa.JSON(), default=list),
        sa.Column('mission_id', sa.String(), index=True, nullable=False),
        sa.Column('attempt_count', sa.Integer(), default=1),
        sa.Column('last_attempt_at', sa.DateTime()),
        sa.Column('terminal_outcome', sa.String(), default=''),
        sa.Column('reason', sa.String(), default=''),
        sa.Column('target_fingerprint', sa.String(), default=''),
    )


def downgrade():
    op.drop_table('test_ledgers')
    op.drop_table('finding_memories')
    op.drop_table('target_profiles')
