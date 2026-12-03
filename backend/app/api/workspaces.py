"""Workspace-scoped administration endpoints (target whitelist CRUD).

Endpoints are strictly bound to the verified active ``TenantContext`` (never
accepting ``organization_id`` or ``workspace_id`` overrides via body or query).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import logging
import re
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.api import auth as _auth_preload  # noqa: F401
from app.core.tenant_context import TenantContext
from app.core.rbac import (
    Permission,
    check_permission,
    require_ws_permission,
    verify_resource_ownership,
)
from app.core.secret_redaction import redact_all_credentials
from app.core.whitelist_policy import (
    WhitelistValidationError,
    diff_whitelist_entries,
    validate_whitelist_entries,
)
from app.db import models, session
from app.services.network_daemon import network_daemon

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/workspaces", tags=["Workspaces"])

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_MAX_AUDIT_COMMAND_BYTES = 4000


class WhitelistUpdateRequest(BaseModel):
    """Strict PUT body for /workspaces/current/whitelist (no tenant overrides)."""

    model_config = ConfigDict(extra="forbid")

    entries: List[Any]
    reason: Optional[str] = Field(default=None, max_length=256)
    expected_updated_at: str = Field(..., min_length=1, max_length=64)


def _normalize_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _format_utc_iso(dt: Optional[datetime]) -> Optional[str]:
    norm = _normalize_utc(dt)
    if norm is None:
        return None
    return norm.isoformat().replace("+00:00", "Z")


def _parse_expected_updated_at(raw_value: str) -> datetime:
    if not isinstance(raw_value, str):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={
                "code": "MISSING_EXPECTED_TIMESTAMP",
                "message": "expected_updated_at is required for optimistic concurrency control",
            },
        )
    text = raw_value.strip()
    if not text:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={
                "code": "MISSING_EXPECTED_TIMESTAMP",
                "message": "expected_updated_at cannot be empty",
            },
        )
    if ":" not in text or ("T" not in text and "t" not in text and " " not in text):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={
                "code": "INVALID_EXPECTED_TIMESTAMP",
                "message": "expected_updated_at must be a valid ISO-8601 UTC timestamp with date and time",
            },
        )
    normalized_text = f"{text[:-1]}+00:00" if text.endswith(("Z", "z")) else text
    try:
        parsed = datetime.fromisoformat(normalized_text)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={
                "code": "INVALID_EXPECTED_TIMESTAMP",
                "message": "expected_updated_at must be a valid ISO-8601 UTC timestamp",
            },
        ) from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    else:
        parsed = parsed.astimezone(timezone.utc)
    return parsed


def _sanitize_reason(raw_reason: Optional[str]) -> Optional[str]:
    if raw_reason is None:
        return None
    cleaned = _CONTROL_CHAR_RE.sub(" ", raw_reason).strip()
    if not cleaned:
        return None
    cleaned = redact_all_credentials(cleaned)
    return cleaned[:256]


def _build_audit_command_json(
    *,
    ctx: TenantContext,
    previous_count: int,
    new_count: int,
    added: List[str],
    removed: List[str],
    reason: Optional[str],
) -> str:
    payload: Dict[str, Any] = {
        "user_id": ctx.user_id,
        "username": ctx.username,
        "workspace_role": ctx.workspace_role,
        "request_id": ctx.request_id,
        "previous_count": previous_count,
        "new_count": new_count,
        "added": list(added),
        "removed": list(removed),
        "reason": reason,
    }
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=True)
    if len(encoded) <= _MAX_AUDIT_COMMAND_BYTES:
        return encoded

    # Preserve valid bounded JSON if 64 long IPv6 entries ever exceed 4000 bytes
    max_preview = 16
    while max_preview >= 0:
        bounded = dict(payload)
        bounded["added"] = added[:max_preview]
        bounded["removed"] = removed[:max_preview]
        bounded["added_total"] = len(added)
        bounded["removed_total"] = len(removed)
        bounded["entries_truncated"] = True
        encoded = json.dumps(bounded, separators=(",", ":"), ensure_ascii=True)
        if len(encoded) <= _MAX_AUDIT_COMMAND_BYTES:
            return encoded
        max_preview //= 2

    minimal = {
        "user_id": ctx.user_id,
        "workspace_role": ctx.workspace_role,
        "previous_count": previous_count,
        "new_count": new_count,
        "added_total": len(added),
        "removed_total": len(removed),
        "entries_truncated": True,
    }
    return json.dumps(minimal, separators=(",", ":"), ensure_ascii=True)[:_MAX_AUDIT_COMMAND_BYTES]


def _load_active_workspace_or_404(db: Session, ctx: TenantContext) -> models.Workspace:
    if not ctx.organization_id or not ctx.workspace_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="TENANT_SCOPE_REQUIRED: Active workspace context required",
        )
    ws = (
        db.query(models.Workspace)
        .filter(
            models.Workspace.id == ctx.workspace_id,
            models.Workspace.organization_id == ctx.organization_id,
            models.Workspace.is_archived == False,
        )
        .first()
    )
    if ws is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "code": "WORKSPACE_NOT_FOUND",
                "message": "Active workspace not found or archived",
            },
        )
    verify_resource_ownership(ws, ctx)
    return ws


@router.get("/current/whitelist")
async def get_current_workspace_whitelist(
    ctx: TenantContext = Depends(require_ws_permission(Permission.WS_WHITELIST_READ.value)),
    db: Session = Depends(session.get_db),
) -> Dict[str, Any]:
    """Return normalized target_whitelist entries and metadata for the active workspace."""
    ws = _load_active_workspace_or_404(db, ctx)
    raw_stored = ws.target_whitelist if ws.target_whitelist is not None else []
    raw_count = len(raw_stored) if isinstance(raw_stored, (list, tuple)) else 1

    policy_valid = True
    validation_error: Optional[Dict[str, Any]] = None
    entries: List[str] = []
    details: List[Dict[str, Any]] = []

    try:
        validated = validate_whitelist_entries(raw_stored, allow_documentation_ranges=False)
        entries = validated.as_list()
        details = [
            {
                "cidr": item.cidr,
                "ip_version": item.ip_version,
                "prefixlen": item.prefixlen,
                "classification": item.classification.value,
                "num_addresses": item.num_addresses,
            }
            for item in validated.details
        ]
    except WhitelistValidationError as exc:
        policy_valid = False
        validation_error = exc.to_dict()

    return {
        "organization_id": ws.organization_id,
        "workspace_id": ws.id,
        "workspace_name": ws.name,
        "environment": ws.environment,
        "entries": entries,
        "details": details,
        "raw_count": raw_count,
        "policy_valid": policy_valid,
        "validation_error": validation_error,
        "can_update": check_permission(ctx, Permission.WS_WHITELIST_UPDATE.value),
        "updated_at": _format_utc_iso(ws.updated_at),
    }


@router.put("/current/whitelist")
async def update_current_workspace_whitelist(
    req: WhitelistUpdateRequest,
    ctx: TenantContext = Depends(require_ws_permission(Permission.WS_WHITELIST_UPDATE.value)),
    db: Session = Depends(session.get_db),
) -> Dict[str, Any]:
    """Atomically replace Workspace.target_whitelist with shared policy validation and audit."""
    try:
        validated = validate_whitelist_entries(req.entries, allow_documentation_ranges=False)
    except WhitelistValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=exc.to_dict(),
        ) from exc

    expected_dt = _parse_expected_updated_at(req.expected_updated_at)
    clean_reason = _sanitize_reason(req.reason)

    ws = _load_active_workspace_or_404(db, ctx)
    ws_id = str(ws.id)
    ws_org_id = str(ws.organization_id)
    ws_name = str(ws.name)
    ws_env = str(ws.environment)
    persisted_db_dt = ws.updated_at
    persisted_utc = _normalize_utc(persisted_db_dt)

    if persisted_utc != expected_dt:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "code": "WHITELIST_CONFLICT",
                "message": "Workspace target_whitelist was modified by another operation; reload and retry",
                "current_updated_at": _format_utc_iso(persisted_utc),
            },
        )

    previous_stored = ws.target_whitelist if isinstance(ws.target_whitelist, list) else []
    diff = diff_whitelist_entries(
        previous_stored,
        validated.as_list(),
        allow_documentation_ranges=False,
    )

    now_utc = datetime.now(timezone.utc)
    if persisted_utc is not None and now_utc <= persisted_utc:
        new_updated_at_utc = persisted_utc + timedelta(microseconds=1)
    else:
        new_updated_at_utc = now_utc

    db_timestamp_value = (
        new_updated_at_utc.replace(tzinfo=None)
        if persisted_db_dt is not None and persisted_db_dt.tzinfo is None
        else new_updated_at_utc
    )

    try:
        updated_rows = (
            db.query(models.Workspace)
            .filter(
                models.Workspace.id == ws_id,
                models.Workspace.organization_id == ws_org_id,
                models.Workspace.is_archived == False,
                models.Workspace.updated_at == persisted_db_dt,
            )
            .update(
                {
                    models.Workspace.target_whitelist: list(validated.entries),
                    models.Workspace.updated_at: db_timestamp_value,
                },
                synchronize_session="fetch",
            )
        )
        if updated_rows != 1:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={
                    "code": "WHITELIST_CONFLICT",
                    "message": "Workspace target_whitelist was concurrently modified; reload and retry",
                },
            )

        audit_entry = models.AuditLog(
            organization_id=ctx.organization_id,
            workspace_id=ctx.workspace_id,
            username=ctx.username,
            action="workspace:whitelist:update",
            target=f"workspace:{ctx.workspace_id}",
            command=_build_audit_command_json(
                ctx=ctx,
                previous_count=len(previous_stored),
                new_count=len(validated.entries),
                added=list(diff.added),
                removed=list(diff.removed),
                reason=clean_reason,
            ),
            status="success",
        )
        db.add(audit_entry)
        db.flush()
        db.commit()
    except HTTPException:
        raise
    except Exception as exc:
        db.rollback()
        logger.error(
            "Atomic whitelist update aborted due to persistence failure (org=%s ws=%s): %s",
            ctx.organization_id,
            ctx.workspace_id,
            exc,
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "code": "AUDIT_LOG_FAILURE",
                "message": "Whitelist update aborted because atomic persistence and audit logging failed",
            },
        ) from exc

    # Post-commit cache invalidation (never executed before commit succeeds)
    cache_invalidated = True
    cache_warning: Optional[str] = None
    try:
        network_daemon.invalidate_tenant_snapshot(ctx.organization_id, ctx.workspace_id)
    except Exception as inv_exc:
        cache_invalidated = False
        cache_warning = (
            "CACHE_INVALIDATION_FAILED: Whitelist committed and audited, "
            "but discovery snapshot cache invalidation failed; runtime reads remain scope-filtered."
        )
        logger.error(
            "Post-commit tenant snapshot invalidation failed (org=%s ws=%s): %s",
            ctx.organization_id,
            ctx.workspace_id,
            inv_exc,
        )

    details = [
        {
            "cidr": item.cidr,
            "ip_version": item.ip_version,
            "prefixlen": item.prefixlen,
            "classification": item.classification.value,
            "num_addresses": item.num_addresses,
        }
        for item in validated.details
    ]

    response: Dict[str, Any] = {
        "organization_id": ws_org_id,
        "workspace_id": ws_id,
        "workspace_name": ws_name,
        "environment": ws_env,
        "entries": validated.as_list(),
        "details": details,
        "raw_count": len(validated.entries),
        "policy_valid": True,
        "validation_error": None,
        "added": list(diff.added),
        "removed": list(diff.removed),
        "unchanged": list(diff.unchanged),
        "can_update": True,
        "updated_at": _format_utc_iso(new_updated_at_utc),
        "audit_logged": True,
        "cache_invalidated": cache_invalidated,
    }
    if cache_warning is not None:
        response["warning"] = cache_warning
    return response
