import hashlib
import json
import os
import logging
import re
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

_logger = logging.getLogger(__name__)

# Legacy unscoped file path retained only as a directory anchor; legacy data is
# never auto-loaded, migrated, or exposed to tenant-scoped collaboration calls.
COLLAB_DB = os.path.join(os.path.dirname(__file__), "..", "..", "..", "collaboration.json")


def _resolve_collaboration_scope(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: Optional[Any] = None,
) -> tuple[str, str]:
    """Resolve and validate (organization_id, workspace_id) from active TenantContext.

    Fails closed on missing, expired, invalid, workspace-less, or mismatched context.
    Never trusts caller-supplied tenant identifiers without matching active TenantContext.
    """
    from app.core.tenant_context import current_tenant_ctx, get_current_tenant_context

    raw_ctx = current_tenant_ctx.get(None)
    if raw_ctx is None:
        raise ValueError(
            "TENANT_CONTEXT_REQUIRED: Active validated TenantContext is required for collaboration access"
        )

    active_ctx = get_current_tenant_context()
    if active_ctx is None or not getattr(active_ctx, "is_valid", False):
        raise ValueError(
            "TENANT_CONTEXT_EXPIRED: Active validated TenantContext is required for collaboration access"
        )

    if ctx is not None:
        if not getattr(ctx, "is_valid", False):
            raise ValueError(
                "TENANT_CONTEXT_EXPIRED: Provided TenantContext is invalid or expired"
            )
        if (
            getattr(ctx, "organization_id", None) != getattr(active_ctx, "organization_id", None)
            or getattr(ctx, "workspace_id", None) != getattr(active_ctx, "workspace_id", None)
            or getattr(ctx, "user_id", None) != getattr(active_ctx, "user_id", None)
        ):
            raise ValueError(
                "CROSS_TENANT_DENIED: Provided TenantContext does not match active TenantContext"
            )

    ctx_org = getattr(active_ctx, "organization_id", None)
    if not ctx_org or not isinstance(ctx_org, str) or not ctx_org.strip():
        raise ValueError(
            "TENANT_ORGANIZATION_REQUIRED: Active TenantContext must include a valid organization_id"
        )

    ctx_ws = getattr(active_ctx, "workspace_id", None)
    if not ctx_ws or not isinstance(ctx_ws, str) or not ctx_ws.strip():
        raise ValueError(
            "TENANT_WORKSPACE_REQUIRED: Active TenantContext must include a valid workspace_id"
        )

    clean_org = ctx_org.strip()
    clean_ws = ctx_ws.strip()

    if organization_id is not None:
        if not isinstance(organization_id, str) or not organization_id.strip():
            raise ValueError("TENANT_ORGANIZATION_MISMATCH: Explicit organization_id cannot be empty")
        if organization_id.strip() != clean_org:
            raise ValueError(
                f"CROSS_TENANT_DENIED: Explicit organization_id ({organization_id.strip()}) "
                f"does not match active TenantContext organization ({clean_org})"
            )

    if workspace_id is not None:
        if not isinstance(workspace_id, str) or not workspace_id.strip():
            raise ValueError("TENANT_WORKSPACE_MISMATCH: Explicit workspace_id cannot be empty")
        if workspace_id.strip() != clean_ws:
            raise ValueError(
                f"CROSS_TENANT_DENIED: Explicit workspace_id ({workspace_id.strip()}) "
                f"does not match active TenantContext workspace ({clean_ws})"
            )

    return clean_org, clean_ws


def _get_collab_root_dir(base_dir: Optional[str] = None) -> str:
    if base_dir and isinstance(base_dir, str) and base_dir.strip():
        root = os.path.abspath(base_dir.strip())
    else:
        env_dir = os.environ.get("AEGISCORE_COLLAB_DIR", "").strip()
        if env_dir:
            root = os.path.abspath(env_dir)
        else:
            root = os.path.join(
                os.path.dirname(os.path.abspath(COLLAB_DB)),
                "collaboration_tenants",
            )
    os.makedirs(root, exist_ok=True)
    return root


def _tenant_storage_path(
    org_id: str,
    ws_id: str,
    base_dir: Optional[str] = None,
) -> str:
    root = Path(_get_collab_root_dir(base_dir)).resolve()
    safe_org = re.sub(r"[^a-zA-Z0-9_-]", "_", org_id).strip("_-")[:24] or "org"
    safe_ws = re.sub(r"[^a-zA-Z0-9_-]", "_", ws_id).strip("_-")[:24] or "ws"
    scope_hash = hashlib.sha256(f"{org_id}\0{ws_id}".encode("utf-8")).hexdigest()[:16]
    candidate = (root / f"{safe_org}__{safe_ws}__{scope_hash}.json").resolve()
    if not candidate.is_relative_to(root):
        raise ValueError("INVALID_TENANT_STORAGE_PATH: Resolved path escapes collaboration root")
    return str(candidate)


class SharedFindings:
    """Tenant-partitioned file-backed store for collaboration shared findings."""

    def __init__(self, base_dir: Optional[str] = None):
        self._base_dir = base_dir
        self._lock = threading.RLock()

    def _load_tenant_items(self, org_id: str, ws_id: str) -> list[dict]:
        path = _tenant_storage_path(org_id, ws_id, self._base_dir)
        if not os.path.exists(path):
            return []
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            raw_items = data.get("findings", []) if isinstance(data, dict) else []
            return [
                dict(item)
                for item in raw_items
                if (
                    isinstance(item, dict)
                    and item.get("organization_id") == org_id
                    and item.get("workspace_id") == ws_id
                )
            ]
        except Exception:
            _logger.warning("Failed to load tenant collaboration store", exc_info=True)
            return []

    def _save_tenant_items(self, org_id: str, ws_id: str, items: list[dict]) -> None:
        path = _tenant_storage_path(org_id, ws_id, self._base_dir)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        payload = {
            "organization_id": org_id,
            "workspace_id": ws_id,
            "findings": items,
            "updated": datetime.now(timezone.utc).isoformat(),
        }
        tmp_path = f"{path}.{uuid.uuid4().hex[:8]}.tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        os.replace(tmp_path, path)

    def add_finding(
        self,
        title: str,
        content: str,
        source: str = "manual",
        tags: str = "",
        severity: str = "info",
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
        ctx: Optional[Any] = None,
    ) -> dict:
        org_id, ws_id = _resolve_collaboration_scope(organization_id, workspace_id, ctx=ctx)
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            items = self._load_tenant_items(org_id, ws_id)
            item = {
                "id": f"sf_{len(items) + 1}_{datetime.now(timezone.utc).strftime('%H%M%S')}_{uuid.uuid4().hex[:6]}",
                "organization_id": org_id,
                "workspace_id": ws_id,
                "title": title,
                "content": content,
                "source": source,
                "severity": severity,
                "tags": [t.strip() for t in tags.split(",") if t.strip()] if tags else [],
                "created": now_iso,
                "updated": now_iso,
            }
            items.append(item)
            self._save_tenant_items(org_id, ws_id, items)
            return item

    def get_findings(
        self,
        tag: str = "",
        severity: str = "",
        source: str = "",
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
        ctx: Optional[Any] = None,
    ) -> list[dict]:
        org_id, ws_id = _resolve_collaboration_scope(organization_id, workspace_id, ctx=ctx)
        with self._lock:
            results = self._load_tenant_items(org_id, ws_id)
        if tag:
            results = [f for f in results if tag in f.get("tags", [])]
        if severity:
            results = [f for f in results if f.get("severity") == severity]
        if source:
            results = [f for f in results if f.get("source") == source]
        return results

    def get_finding(
        self,
        finding_id: str,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
        ctx: Optional[Any] = None,
    ) -> dict | None:
        org_id, ws_id = _resolve_collaboration_scope(organization_id, workspace_id, ctx=ctx)
        with self._lock:
            items = self._load_tenant_items(org_id, ws_id)
        for f in items:
            if f.get("id") == finding_id:
                return f
        return None

    def update_finding(
        self,
        finding_id: str,
        title: str = "",
        content: str = "",
        severity: str = "",
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
        ctx: Optional[Any] = None,
    ) -> dict | None:
        org_id, ws_id = _resolve_collaboration_scope(organization_id, workspace_id, ctx=ctx)
        with self._lock:
            items = self._load_tenant_items(org_id, ws_id)
            for f in items:
                if f.get("id") == finding_id:
                    if title:
                        f["title"] = title
                    if content:
                        f["content"] = content
                    if severity:
                        f["severity"] = severity
                    f["updated"] = datetime.now(timezone.utc).isoformat()
                    self._save_tenant_items(org_id, ws_id, items)
                    return f
        return None

    def delete_finding(
        self,
        finding_id: str,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
        ctx: Optional[Any] = None,
    ) -> bool:
        org_id, ws_id = _resolve_collaboration_scope(organization_id, workspace_id, ctx=ctx)
        with self._lock:
            items = self._load_tenant_items(org_id, ws_id)
            remaining = [f for f in items if f.get("id") != finding_id]
            if len(remaining) == len(items):
                return False
            self._save_tenant_items(org_id, ws_id, remaining)
            return True

    def get_statistics(
        self,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
        ctx: Optional[Any] = None,
    ) -> dict:
        org_id, ws_id = _resolve_collaboration_scope(organization_id, workspace_id, ctx=ctx)
        with self._lock:
            items = self._load_tenant_items(org_id, ws_id)
        counts = {"total": len(items), "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        sources: dict[str, int] = {}
        for f in items:
            sev = f.get("severity", "info")
            counts[sev] = counts.get(sev, 0) + 1
            src = f.get("source", "unknown")
            sources[src] = sources.get(src, 0) + 1
        return {"counts": counts, "sources": sources, "findings": items}


_shared = SharedFindings()


def share_finding(
    title: str,
    content: str,
    source: str = "manual",
    tags: str = "",
    severity: str = "info",
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: Optional[Any] = None,
) -> str:
    item = _shared.add_finding(
        title,
        content,
        source,
        tags,
        severity,
        organization_id=organization_id,
        workspace_id=workspace_id,
        ctx=ctx,
    )
    return json.dumps(item, indent=2)


def get_shared_findings(
    tag: str = "",
    severity: str = "",
    source: str = "",
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: Optional[Any] = None,
) -> str:
    results = _shared.get_findings(
        tag,
        severity,
        source,
        organization_id=organization_id,
        workspace_id=workspace_id,
        ctx=ctx,
    )
    return json.dumps({"findings": results, "count": len(results)}, indent=2)


def get_shared_finding(
    finding_id: str,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: Optional[Any] = None,
) -> str:
    f = _shared.get_finding(
        finding_id,
        organization_id=organization_id,
        workspace_id=workspace_id,
        ctx=ctx,
    )
    if not f:
        return json.dumps({"error": f"Finding {finding_id} not found"})
    return json.dumps(f, indent=2)


def update_shared_finding(
    finding_id: str,
    title: str = "",
    content: str = "",
    severity: str = "",
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: Optional[Any] = None,
) -> str:
    f = _shared.update_finding(
        finding_id,
        title,
        content,
        severity,
        organization_id=organization_id,
        workspace_id=workspace_id,
        ctx=ctx,
    )
    if not f:
        return json.dumps({"error": f"Finding {finding_id} not found"})
    return json.dumps(f, indent=2)


def delete_shared_finding(
    finding_id: str,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: Optional[Any] = None,
) -> str:
    deleted = _shared.delete_finding(
        finding_id,
        organization_id=organization_id,
        workspace_id=workspace_id,
        ctx=ctx,
    )
    if not deleted:
        return json.dumps({"success": False, "error": f"Finding {finding_id} not found"})
    return json.dumps({"success": True})


def get_collaboration_stats(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: Optional[Any] = None,
) -> str:
    return json.dumps(
        _shared.get_statistics(
            organization_id=organization_id,
            workspace_id=workspace_id,
            ctx=ctx,
        ),
        indent=2,
    )
