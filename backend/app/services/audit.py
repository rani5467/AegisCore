import json
import logging
from datetime import datetime
from typing import Any, Optional
from sqlalchemy.orm import Session
from app.db import session as _db_session
from app.db import models

_logger = logging.getLogger(__name__)


def _resolve_audit_tenant(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: Optional[Any] = None,
) -> tuple[Optional[str], Optional[str]]:
    """Resolve (organization_id, workspace_id) from active TenantContext without legacy fallback.

    System/boot audit calls without an active TenantContext retain (None, None) so they stay
    quarantined from tenant-scoped queries. Explicit selectors must match an active TenantContext.
    """
    from app.core.tenant_context import current_tenant_ctx, get_current_tenant_context

    raw_ctx = current_tenant_ctx.get(None)
    active_ctx = get_current_tenant_context() if raw_ctx is not None else None

    if ctx is not None:
        if not getattr(ctx, "is_valid", False):
            raise ValueError("TENANT_CONTEXT_EXPIRED: Provided TenantContext is invalid or expired")
        if active_ctx is not None and (
            getattr(ctx, "organization_id", None) != getattr(active_ctx, "organization_id", None)
            or getattr(ctx, "workspace_id", None) != getattr(active_ctx, "workspace_id", None)
            or getattr(ctx, "user_id", None) != getattr(active_ctx, "user_id", None)
        ):
            raise ValueError("CROSS_TENANT_DENIED: Provided TenantContext mismatches active context")
        active_ctx = ctx

    if active_ctx is not None and getattr(active_ctx, "is_valid", False):
        eff_org = str(active_ctx.organization_id).strip() if getattr(active_ctx, "organization_id", None) else None
        eff_ws = str(active_ctx.workspace_id).strip() if getattr(active_ctx, "workspace_id", None) else None
        if organization_id is not None and str(organization_id).strip() != (eff_org or ""):
            raise ValueError("CROSS_TENANT_DENIED: Explicit organization_id mismatches active TenantContext")
        if workspace_id is not None and str(workspace_id).strip() != (eff_ws or ""):
            raise ValueError("CROSS_TENANT_DENIED: Explicit workspace_id mismatches active TenantContext")
        return eff_org, eff_ws

    if organization_id is not None or workspace_id is not None:
        raise ValueError("TENANT_CONTEXT_REQUIRED: Active validated TenantContext required for scoped audit log")

    return None, None


def log_action(
    username: str,
    action: str,
    target: str = None,
    command: str = None,
    status: str = "success",
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: Optional[Any] = None,
    db: Optional[Session] = None,
):
    eff_org_id, eff_ws_id = _resolve_audit_tenant(organization_id, workspace_id, ctx=ctx)
    own_db = db is None
    session_db = db or _db_session.SessionLocal()
    try:
        entry = models.AuditLog(
            organization_id=eff_org_id,
            workspace_id=eff_ws_id,
            username=username,
            action=action,
            target=target,
            command=command,
            status=status,
        )
        session_db.add(entry)
        session_db.commit()
    except Exception as _e:
        if own_db:
            session_db.rollback()
        _logger.error("Audit log failed for user=%s action=%s: %s", username, action, _e)
    finally:
        if own_db:
            session_db.close()


def audit_event(
    username: str,
    action: str,
    details: dict,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: Optional[Any] = None,
    db: Optional[Session] = None,
):
    """Structured security audit event.

    Never pass passwords, API keys, JWTs, or tokens in ``details`` —
    the exec gate scrubs argv before calling this.
    """
    eff_org_id, eff_ws_id = _resolve_audit_tenant(organization_id, workspace_id, ctx=ctx)
    own_db = db is None
    session_db = db or _db_session.SessionLocal()
    try:
        from app.core.secret_redaction import redact_all_credentials

        redacted = dict(details)
        argv = redacted.get("argv")
        if isinstance(argv, (list, tuple)):
            argv = _redact_sshpass_password(list(argv))
            redacted["argv"] = [_redact_arg(redact_all_credentials(str(a))) for a in argv]
        if isinstance(redacted.get("error"), str):
            redacted["error"] = redact_all_credentials(redacted["error"])
        entry = models.AuditLog(
            organization_id=eff_org_id,
            workspace_id=eff_ws_id,
            username=username,
            action=action,
            target=redacted.get("target", ""),
            command=json.dumps(redacted, default=str)[:4000],
            status=redacted.get("decision", "allow"),
        )
        session_db.add(entry)
        session_db.commit()
    except Exception as _e:
        if own_db:
            session_db.rollback()
        _logger.error("Audit event failed for user=%s action=%s: %s", username, action, _e)
    finally:
        if own_db:
            session_db.close()

_SECRET_HINTS = ("password", "passwd", "apikey", "api_key", "token", "secret", "key", "credential", "hash")

def _redact_sshpass_password(argv) -> list:
    """Never persist sshpass -p <password> values in the audit log."""
    if not argv or str(argv[0]).lower() != "sshpass":
        return argv
    out = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("-p", "--password") and i + 1 < len(argv):
            out.append(a)
            out.append("***REDACTED***")
            i += 2
            continue
        if str(a).startswith("-p") and len(str(a)) > 2 and not str(a).startswith("--"):
            out.append("***REDACTED***")
            i += 1
            continue
        out.append(a)
        i += 1
    return out


def _redact_arg(arg: str) -> str:
    lowered = arg.lower()
    if any(hint in lowered for hint in _SECRET_HINTS) and len(arg) > 4:
        return arg[:2] + "***REDACTED***"
    return arg
