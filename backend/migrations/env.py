import os
import sys
from logging.config import fileConfig

from sqlalchemy import engine_from_config
from sqlalchemy import pool

from alembic import context

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

config = context.config

from app.core import config as app_config

# ------------------------------------------------------------------------------
# 1. Database Target Resolution (OPS-DR-02 Fix)
# Prioritize CLI override (-x db_url=...) over default application configuration
# ------------------------------------------------------------------------------
x_args = context.get_x_argument(as_dictionary=True)
db_url_override = x_args.get("db_url")

if db_url_override:
    config.set_main_option("sqlalchemy.url", db_url_override)
else:
    current_url = config.get_main_option("sqlalchemy.url")
    if not current_url or current_url.startswith("driver://"):
        config.set_main_option("sqlalchemy.url", app_config.SQLALCHEMY_DATABASE_URL)

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

from app.db.models import Base
target_metadata = Base.metadata

# ------------------------------------------------------------------------------
# 2. Production Migration Governance Policy (SEC-DR-01 Fix)
# Fail-closed enforcement rejecting stamp and downgrade in production
# ------------------------------------------------------------------------------
ALLOWED_ROLLBACK_ENVS = {"development", "dev", "test", "testing"}


def check_production_migration_policy() -> None:
    """Enforce AegisCore Production Migration Command Policy.

    Invariants:
    1. Production, staging, and unconfigured/ambiguous environments (fail-closed)
       strictly reject all rollback and stamp operations ('downgrade', 'stamp', 'stamp --purge').
    2. Forward-only operations ('upgrade head', 'upgrade <rev>') and inspection commands
       ('current', 'heads', 'history') are always permitted.
    3. Rollback operations are permitted ONLY when AEGISCORE_ENV is explicitly set to
       an authorized development or test environment ('development', 'dev', 'test', 'testing').
    4. Note on Threat Model: This policy enforces guardrails in the application tooling layer.
       It does not claim to prevent direct out-of-band SQL execution by a privileged database
       administrator with raw ALTER/UPDATE access.
    """
    proxy = getattr(context, "_proxy", None)
    context_opts = getattr(proxy, "context_opts", {}) if proxy else {}
    fn = context_opts.get("fn")
    fn_name = getattr(fn, "__name__", "")
    purge = context_opts.get("purge", False)

    cmd_opts = getattr(config, "cmd_opts", None)
    cli_cmd_name = ""
    if cmd_opts:
        cmd_tuple = getattr(cmd_opts, "cmd", None)
        if cmd_tuple and len(cmd_tuple) > 0:
            cli_cmd_name = getattr(cmd_tuple[0], "__name__", "")
        if not purge:
            purge = getattr(cmd_opts, "purge", False)

    argv_has_stamp = any(arg in sys.argv for arg in ("stamp",))
    argv_has_downgrade = any(arg in sys.argv for arg in ("downgrade",))
    argv_has_purge = "--purge" in sys.argv

    is_stamp = fn_name == "do_stamp" or cli_cmd_name == "stamp" or argv_has_stamp
    is_downgrade = fn_name == "downgrade" or cli_cmd_name == "downgrade" or argv_has_downgrade
    is_purge = purge or argv_has_purge

    if not (is_stamp or is_downgrade):
        return

    raw_env = os.environ.get("AEGISCORE_ENV", "").strip().lower()

    if not raw_env:
        reason = "Environment variable AEGISCORE_ENV is not set (fail-closed to production policy)."
    elif raw_env not in ALLOWED_ROLLBACK_ENVS:
        reason = f"AEGISCORE_ENV='{raw_env}' is not an authorized development/test environment."
    else:
        return

    op_name = "stamp --purge" if (is_stamp and is_purge) else ("stamp" if is_stamp else "downgrade")
    raise RuntimeError(
        f"\n{'=' * 80}\n"
        f"PRODUCTION MIGRATION POLICY VIOLATION:\n"
        f"Operation '{op_name}' is strictly prohibited in production and non-development environments.\n"
        f"Reason: {reason}\n"
        f"Policy: AegisCore database migrations are forward-only.\n"
        f"Rollback and stamp operations are only permitted on disposable test databases\n"
        f"with explicit AEGISCORE_ENV set to one of {ALLOWED_ROLLBACK_ENVS}.\n"
        f"{'=' * 80}"
    )


check_production_migration_policy()


def run_migrations_offline():
    url = config.get_main_option("sqlalchemy.url")
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online():
    section = config.get_section(config.config_ini_section)
    section["sqlalchemy.url"] = config.get_main_option("sqlalchemy.url")
    connectable = engine_from_config(
        section,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        context.configure(
            connection=connection, target_metadata=target_metadata
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
