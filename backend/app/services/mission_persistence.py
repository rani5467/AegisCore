"""P0-2: mission persistence — the final MissionState must never be discarded.

run_mission() returns the final (redacted) state dict; this module turns it
into a durable `missions` row and provides retrieval helpers for the API.

Persistence is strictly best-effort: a storage failure is logged but never
propagates into the mission wrapper (an evidence store outage must not crash
the agent loop after the work already happened).
"""

import logging
import uuid
import datetime

from app.db.session import SessionLocal
from app.db.models import Mission, Workspace
from app.core.rbac import Permission, check_permission
from app.core.tenant_context import current_tenant_ctx, get_current_tenant_context
from app.services.state_serializer import state_to_jsonable

logger = logging.getLogger(__name__)


_MAX_GOAL_LEN = 500
_MAX_TARGET_LEN = 500


def _to_dt(epoch: float):
    if not epoch:
        return None
    try:
        return datetime.datetime.fromtimestamp(float(epoch), datetime.timezone.utc)
    except (TypeError, ValueError, OSError, OverflowError):
        return None


def _resolve_workspace_id(workspace_id: str | None = None) -> str:
    """Resolve and validate active workspace_id for mission persistence mutations.

    Security Invariants:
        - Requires an active, validated TenantContext with a non-empty workspace_id.
        - Rejects missing, expired/invalid, or workspace-less contexts (never falls back
          to LEGACY_WS_ID).
        - If an explicit workspace_id is supplied, it must match ctx.workspace_id exactly.
    """
    raw_ctx = current_tenant_ctx.get(None)
    if raw_ctx is None:
        raise ValueError(
            "TENANT_CONTEXT_REQUIRED: Active validated TenantContext is required for mission persistence"
        )

    ctx = get_current_tenant_context()
    if ctx is None or not getattr(ctx, "is_valid", False):
        raise ValueError(
            "TENANT_CONTEXT_EXPIRED: Active validated TenantContext is required for mission persistence"
        )

    ctx_ws = getattr(ctx, "workspace_id", None)
    if not ctx_ws or not isinstance(ctx_ws, str) or not ctx_ws.strip():
        raise ValueError(
            "TENANT_WORKSPACE_REQUIRED: Active TenantContext must include a valid workspace_id for mission persistence"
        )

    clean_ctx_ws = ctx_ws.strip()
    if workspace_id is not None:
        if not isinstance(workspace_id, str) or not workspace_id.strip():
            raise ValueError(
                "TENANT_WORKSPACE_MISMATCH: Explicit workspace_id cannot be empty when TenantContext is active"
            )
        if workspace_id.strip() != clean_ctx_ws:
            raise ValueError(
                f"CROSS_TENANT_DENIED: Explicit workspace_id ({workspace_id.strip()}) does not match active TenantContext workspace ({clean_ctx_ws})"
            )

    return clean_ctx_ws


def _resolve_read_scope(
    workspace_id: str | None = None,
    organization_id: str | None = None,
) -> tuple[str | None, str]:
    """Resolve and validate authorized read scope from active TenantContext.

    Workspace-scoped contexts always restrict reads to ctx.workspace_id.
    Organization-wide reads are permitted ONLY when the active context is explicitly
    organization-scoped AND holds verified Permission.ORG_READ.
    """
    raw_ctx = current_tenant_ctx.get(None)
    if raw_ctx is None:
        raise ValueError(
            "TENANT_CONTEXT_REQUIRED: Active validated TenantContext is required for mission retrieval"
        )

    ctx = get_current_tenant_context()
    if ctx is None or not getattr(ctx, "is_valid", False):
        raise ValueError(
            "TENANT_CONTEXT_EXPIRED: Active validated TenantContext is required for mission retrieval"
        )

    ctx_org = getattr(ctx, "organization_id", None)
    if not ctx_org or not isinstance(ctx_org, str) or not ctx_org.strip():
        raise ValueError(
            "TENANT_ORGANIZATION_REQUIRED: Active TenantContext must include a valid organization_id"
        )
    clean_ctx_org = ctx_org.strip()

    if organization_id is not None:
        if not isinstance(organization_id, str) or not organization_id.strip():
            raise ValueError("TENANT_ORGANIZATION_MISMATCH: Explicit organization_id cannot be empty")
        if organization_id.strip() != clean_ctx_org:
            raise ValueError(
                f"CROSS_TENANT_DENIED: Explicit organization_id ({organization_id.strip()}) does not match active TenantContext organization ({clean_ctx_org})"
            )

    ctx_ws = getattr(ctx, "workspace_id", None)
    if ctx_ws and isinstance(ctx_ws, str) and ctx_ws.strip():
        clean_ctx_ws = ctx_ws.strip()
        if workspace_id is not None:
            if not isinstance(workspace_id, str) or not workspace_id.strip():
                raise ValueError("TENANT_WORKSPACE_MISMATCH: Explicit workspace_id cannot be empty")
            if workspace_id.strip() != clean_ctx_ws:
                raise ValueError(
                    f"CROSS_TENANT_DENIED: Explicit workspace_id ({workspace_id.strip()}) does not match active TenantContext workspace ({clean_ctx_ws})"
                )
        return clean_ctx_ws, clean_ctx_org

    # Organization-only context: deny explicit arbitrary workspace_id and verify org:read
    if workspace_id is not None:
        raise ValueError(
            "CROSS_TENANT_DENIED: Organization-only TenantContext cannot target an unverified workspace_id"
        )

    if getattr(ctx, "scope", None) != "organization" or not check_permission(ctx, Permission.ORG_READ.value):
        raise ValueError(
            "TENANT_WORKSPACE_REQUIRED: Active workspace context or verified org:read permission required for mission retrieval"
        )

    return None, clean_ctx_org


def mark_running(
    username: str,
    goal: str,
    target: str | None,
    mission_id: str | None = None,
    workspace_id: str | None = None,
) -> str | None:
    """F-9: create the mission row at LAUNCH with status=running.

    Guarantees every mission leaves a trace even if it is cancelled,
    crashes, or the process dies mid-flight (states that never reach
    run_mission's return). Returns the row id for later reconciliation.
    """
    eff_ws_id = _resolve_workspace_id(workspace_id)
    db = SessionLocal()
    try:
        mid = mission_id or uuid.uuid4().hex[:32]
        if mission_id:
            existing = db.query(Mission).filter(Mission.id == mid).first()
            if existing is not None and existing.workspace_id != eff_ws_id:
                raise ValueError(
                    f"CROSS_TENANT_DENIED: Mission '{mid}' belongs to another workspace"
                )
        db.add(Mission(
            id=mid,
            workspace_id=eff_ws_id,
            goal=str(goal or "")[:_MAX_GOAL_LEN],
            target=(str(target)[:_MAX_TARGET_LEN] if target else None),
            username=username,
            status="running",
        ))
        db.commit()
        return mid
    except ValueError:
        db.rollback()
        raise
    except Exception:
        db.rollback()
        logger.error("mission launch-record FAILED", exc_info=True)
        return None
    finally:
        db.close()


def reconcile_interrupted(
    mission_id: str | None,
    status: str = "interrupted",
    reason: str = "",
    workspace_id: str | None = None,
) -> None:
    """F-9: finalize a running row when the mission never returned —
    cancellation, wrapper crash, or process death (row survives as
    'running' until the next boot reconciliation)."""
    eff_ws_id = _resolve_workspace_id(workspace_id)
    if not mission_id:
        return
    db = SessionLocal()
    try:
        row = db.query(Mission).filter(Mission.id == mission_id).first()
        if row is not None:
            if row.workspace_id != eff_ws_id:
                raise ValueError(
                    f"CROSS_TENANT_DENIED: Mission '{mission_id}' belongs to another workspace"
                )
            if row.status == "running":
                row.status = status
                row.stopped_reason = reason[:_MAX_TARGET_LEN]
                row.finished_at = datetime.datetime.now(datetime.timezone.utc)
                db.commit()
    except ValueError:
        db.rollback()
        raise
    except Exception:
        db.rollback()
        logger.error("mission reconcile FAILED for %s", mission_id, exc_info=True)
    finally:
        db.close()


def reconcile_stale_running() -> int:
    """Boot-time sweep: rows still 'running' from a previous process are
    marked interrupted. Returns how many rows were reconciled."""
    db = SessionLocal()
    try:
        rows = db.query(Mission).filter(Mission.status == "running").all()
        n = 0
        for row in rows:
            row.status = "interrupted"
            row.stopped_reason = "process_restart"
            row.finished_at = datetime.datetime.now(datetime.timezone.utc)
            n += 1
        if n:
            db.commit()
        return n
    except Exception:
        db.rollback()
        logger.error("stale-mission sweep FAILED", exc_info=True)
        return 0
    finally:
        db.close()


def persist_final_state(
    username: str,
    final_state: dict,
    mission_id: str | None = None,
    workspace_id: str | None = None,
) -> str | None:
    """Persist a completed mission's final (already-redacted) state dump.

    Returns the mission id on success, None when persistence was skipped or
    failed. Accepts any dict shape — run_mission's early-return paths
    ("rejected", failed plan) carry fewer keys and are still recorded.
    When ``mission_id`` is given (from :func:`mark_running`) the existing
    running row in the same workspace is UPDATED instead of inserting a duplicate.
    """
    eff_ws_id = _resolve_workspace_id(workspace_id)
    if not isinstance(final_state, dict) or not final_state.get("goal"):
        logger.warning("mission persistence skipped: unusable final state")
        return None

    started_at = _to_dt(final_state.get("start_time") or 0)
    finished_at = datetime.datetime.now(datetime.timezone.utc)
    duration = 0.0
    if started_at is not None:
        duration = max(0.0, (finished_at - started_at).total_seconds())

    steps = final_state.get("steps") or []

    fields = dict(
        workspace_id=eff_ws_id,
        goal=str(final_state.get("goal", ""))[:_MAX_GOAL_LEN],
        target=(str(final_state.get("target"))[:_MAX_TARGET_LEN]
                if final_state.get("target") else None),
        username=username,
        status=str(final_state.get("status") or "incomplete"),
        stopped_reason=str(final_state.get("stopped_reason") or ""),
        plan_source=str(final_state.get("plan_source") or ""),
        model_used=str(final_state.get("model_selected")
                       or final_state.get("model_used") or ""),
        iterations=int(final_state.get("iteration") or 0),
        steps_total=len(steps),
        flags_captured=list(final_state.get("flags_captured") or []),
        findings=list(final_state.get("findings") or []),
        report=final_state.get("report") or "",
        state_json=state_to_jsonable(final_state),
        started_at=started_at,

        finished_at=finished_at,
        duration_seconds=duration,
    )

    db = SessionLocal()
    try:
        if mission_id:
            row = db.query(Mission).filter(Mission.id == mission_id).first()
            if row is not None:
                if row.workspace_id != eff_ws_id:
                    raise ValueError(
                        f"CROSS_TENANT_DENIED: Mission '{mission_id}' belongs to another workspace"
                    )
                update_fields = {k: v for k, v in fields.items() if k != "workspace_id"}
                for k, v in update_fields.items():
                    setattr(row, k, v)
                db.commit()
                return mission_id
        mission_id = uuid.uuid4().hex[:32]
        db.add(Mission(id=mission_id, **fields))
        db.commit()
        return mission_id
    except ValueError:
        db.rollback()
        raise
    except Exception:
        db.rollback()
        logger.error("mission persistence FAILED for %s", mission_id, exc_info=True)
        return None
    finally:
        db.close()


def list_missions(
    username: str | None = None,
    limit: int = 50,
    include_all: bool = False,
    workspace_id: str | None = None,
    organization_id: str | None = None,
) -> list[dict]:
    """List missions newest first, strictly scoped to the validated TenantContext."""
    eff_ws_id, eff_org_id = _resolve_read_scope(
        workspace_id=workspace_id,
        organization_id=organization_id,
    )
    limit = max(1, min(int(limit), 200))
    db = SessionLocal()
    try:
        q = db.query(Mission)
        if eff_ws_id is not None:
            q = q.filter(Mission.workspace_id == eff_ws_id)
        else:
            q = (
                q.join(Workspace, Mission.workspace_id == Workspace.id)
                .filter(Workspace.organization_id == eff_org_id)
            )
        if not include_all and username is not None:
            q = q.filter(Mission.username == username)
        rows = q.order_by(Mission.finished_at.desc()).limit(limit).all()
        return [_row_summary(r) for r in rows]
    finally:
        db.close()


def get_mission(
    mission_id: str,
    workspace_id: str | None = None,
    organization_id: str | None = None,
) -> dict | None:
    """Retrieve a single mission strictly scoped to the validated TenantContext."""
    eff_ws_id, eff_org_id = _resolve_read_scope(
        workspace_id=workspace_id,
        organization_id=organization_id,
    )
    db = SessionLocal()
    try:
        q = db.query(Mission).filter(Mission.id == mission_id)
        if eff_ws_id is not None:
            q = q.filter(Mission.workspace_id == eff_ws_id)
        else:
            q = (
                q.join(Workspace, Mission.workspace_id == Workspace.id)
                .filter(Workspace.organization_id == eff_org_id)
            )
        row = q.first()
        if row is None:
            return None
        out = _row_summary(row)
        out["report"] = row.report or ""
        out["state"] = row.state_json
        return out
    finally:
        db.close()


def _row_summary(row: Mission) -> dict:
    return {
        "id": row.id,
        "workspace_id": row.workspace_id,
        "goal": row.goal,
        "target": row.target,
        "username": row.username,
        "status": row.status,
        "stopped_reason": row.stopped_reason,
        "plan_source": row.plan_source,
        "model_used": row.model_used,
        "iterations": row.iterations,
        "steps_total": row.steps_total,
        "flags_captured": row.flags_captured or [],
        "findings": row.findings or [],
        "started_at": row.started_at.isoformat() if row.started_at else None,
        "finished_at": row.finished_at.isoformat() if row.finished_at else None,
        "duration_seconds": row.duration_seconds or 0.0,
    }
