"""Add vault_credentials table for encrypted provider API keys at rest.

Revision ID: d9e4a2106c33
Revises: c8e3f1095b22
Create Date: 2026-11-20
"""
from alembic import op
import sqlalchemy as sa
import logging

logger = logging.getLogger("alembic.runtime.migration")

revision = 'd9e4a2106c33'
down_revision = 'c8e3f1095b22'
branch_labels = None
depends_on = None

REQUIRED_COLUMNS = {
    'id', 'provider', 'ciphertext', 'nonce', 'masked_preview',
    'key_version', 'created_at', 'updated_at', 'created_by'
}

ADOPTION_MARKER_TABLE = '_alembic_adopted_vault_credentials'


def _validate_column_type(col_name: str, col_dict: dict, expected_types: list[str]) -> None:
    col_type = str(col_dict.get('type', '')).upper()
    if not any(exp in col_type for exp in expected_types):
        raise RuntimeError(
            f"Incompatible schema in existing 'vault_credentials' table: column '{col_name}' "
            f"has invalid type '{col_type}', expected one of {expected_types}. "
            "Manual schema reconciliation is required."
        )


def _validate_column_not_null(col_name: str, col_dict: dict) -> None:
    if col_dict.get('nullable') is True:
        raise RuntimeError(
            f"Incompatible schema in existing 'vault_credentials' table: column '{col_name}' "
            "is nullable, but schema contract strictly requires NOT NULL. "
            "Manual schema reconciliation is required."
        )


def upgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    if 'vault_credentials' in existing_tables:
        # Pre-existing table: perform rigorous contract validation before adoption
        cols_dict = {col['name']: col for col in inspector.get_columns('vault_credentials')}
        missing_cols = REQUIRED_COLUMNS - set(cols_dict.keys())
        if missing_cols:
            raise RuntimeError(
                f"Incompatible schema in existing 'vault_credentials' table: missing required column(s) {sorted(missing_cols)}. "
                "Alembic cannot safely adopt this table. Manual schema reconciliation is required."
            )

        # 1. Primary Key Definition Validation
        pk_constraint = inspector.get_pk_constraint('vault_credentials')
        pk_cols = pk_constraint.get('constrained_columns', [])
        if pk_cols != ['id']:
            raise RuntimeError(
                f"Incompatible schema in existing 'vault_credentials' table: primary key constraint must be exactly ['id'], "
                f"got {pk_cols}. Manual schema reconciliation is required."
            )

        # 2. Type & Nullability Validation
        _validate_column_type('id', cols_dict['id'], ['INT', 'SERIAL'])
        _validate_column_type('provider', cols_dict['provider'], ['VARCHAR', 'STRING', 'TEXT', 'CHAR'])
        _validate_column_not_null('provider', cols_dict['provider'])

        _validate_column_type('ciphertext', cols_dict['ciphertext'], ['TEXT', 'VARCHAR', 'STRING'])
        _validate_column_not_null('ciphertext', cols_dict['ciphertext'])

        _validate_column_type('nonce', cols_dict['nonce'], ['VARCHAR', 'STRING', 'TEXT', 'CHAR'])
        _validate_column_not_null('nonce', cols_dict['nonce'])

        _validate_column_type('masked_preview', cols_dict['masked_preview'], ['VARCHAR', 'STRING', 'TEXT', 'CHAR'])
        _validate_column_not_null('masked_preview', cols_dict['masked_preview'])

        _validate_column_type('key_version', cols_dict['key_version'], ['INT', 'INTEGER'])

        _validate_column_type('created_at', cols_dict['created_at'], ['DATETIME', 'TIMESTAMP', 'TIME'])

        _validate_column_type('updated_at', cols_dict['updated_at'], ['DATETIME', 'TIMESTAMP', 'TIME'])

        _validate_column_type('created_by', cols_dict['created_by'], ['VARCHAR', 'STRING', 'TEXT', 'CHAR'])

        # 3. Provider Uniqueness & Index Verification
        existing_indexes = inspector.get_indexes('vault_credentials')
        unique_constraints = inspector.get_unique_constraints('vault_credentials')

        has_unique_constraint = any('provider' in (u.get('column_names') or []) for u in unique_constraints)
        has_unique_index = any('provider' in (ix.get('column_names') or []) and ix.get('unique') for ix in existing_indexes)

        non_unique_provider_index = [
            ix for ix in existing_indexes
            if ix.get('column_names') == ['provider'] and not ix.get('unique')
        ]

        if non_unique_provider_index and not has_unique_constraint and not has_unique_index:
            bad_ix_name = non_unique_provider_index[0].get('name')
            raise RuntimeError(
                f"Incompatible schema in existing 'vault_credentials' table: index '{bad_ix_name}' on 'provider' is NOT UNIQUE. "
                "A unique constraint or unique index on 'provider' is strictly required for vault integrity. "
                "Manual schema reconciliation is required."
            )

        if not has_unique_index and not has_unique_constraint:
            # Check for duplicate data before creating unique index
            try:
                dup_count = bind.execute(sa.text(
                    "SELECT count(*) FROM (SELECT provider FROM vault_credentials GROUP BY provider HAVING count(*) > 1) AS dups"
                )).scalar()
            except Exception:
                dup_count = 0
            if dup_count and dup_count > 0:
                raise RuntimeError(
                    f"Incompatible data in existing 'vault_credentials' table: found duplicate provider entries. "
                    "Cannot enforce provider uniqueness. Manual reconciliation is required."
                )
            op.create_index(op.f('ix_vault_credentials_provider'), 'vault_credentials', ['provider'], unique=True)

        # 4. ID Index Verification
        has_id_index = any(ix.get('column_names') == ['id'] for ix in existing_indexes)
        if not has_id_index:
            try:
                op.create_index(op.f('ix_vault_credentials_id'), 'vault_credentials', ['id'], unique=False)
            except Exception as e:
                logger.warning("Could not create index ix_vault_credentials_id (may already exist): %s", e)

        # 5. Record Adoption Marker
        if ADOPTION_MARKER_TABLE not in existing_tables:
            op.create_table(
                ADOPTION_MARKER_TABLE,
                sa.Column('id', sa.Integer(), primary_key=True),
                sa.Column('adopted_at', sa.DateTime(), server_default=sa.func.now(), nullable=False)
            )
        logger.info("Successfully verified schema contract and adopted existing 'vault_credentials' table.")
    else:
        # Clean installation: create table and indexes
        op.create_table(
            'vault_credentials',
            sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True, nullable=False),
            sa.Column('provider', sa.String(length=64), nullable=False),
            sa.Column('ciphertext', sa.Text(), nullable=False),
            sa.Column('nonce', sa.String(length=64), nullable=False),
            sa.Column('masked_preview', sa.String(length=64), nullable=False),
            sa.Column('key_version', sa.Integer(), nullable=False, server_default='1'),
            sa.Column('created_at', sa.DateTime(), nullable=False),
            sa.Column('updated_at', sa.DateTime(), nullable=False),
            sa.Column('created_by', sa.String(length=64), nullable=True, server_default='system'),
        )
        op.create_index(op.f('ix_vault_credentials_id'), 'vault_credentials', ['id'], unique=False)
        op.create_index(op.f('ix_vault_credentials_provider'), 'vault_credentials', ['provider'], unique=True)


def downgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    if ADOPTION_MARKER_TABLE in existing_tables:
        op.drop_table(ADOPTION_MARKER_TABLE)
        logger.info(
            "Downgrade preserved adopted 'vault_credentials' table and all existing credentials. "
            "Removed adoption marker table."
        )
        return

    if 'vault_credentials' in existing_tables:
        try:
            count = bind.execute(sa.text("SELECT COUNT(*) FROM vault_credentials")).scalar()
        except Exception:
            count = 0

        if count and count > 0:
            raise RuntimeError(
                f"Safety check failed: cannot drop 'vault_credentials' during downgrade because it contains {count} "
                "active stored credential(s). Back up or manually delete credentials before downgrading to prevent data loss."
            )

        op.drop_index(op.f('ix_vault_credentials_provider'), table_name='vault_credentials')
        op.drop_index(op.f('ix_vault_credentials_id'), table_name='vault_credentials')
        op.drop_table('vault_credentials')
