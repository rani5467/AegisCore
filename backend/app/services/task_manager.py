import asyncio
import uuid
from typing import Dict, Any, Optional, List
from datetime import datetime


def _resolve_task_scope(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> tuple[str, str, Optional[str]]:
    """Resolve and validate (organization_id, workspace_id, username) for TaskManager.

    - If an active TenantContext is bound, enforces validity and rejects mismatched selectors.
    - Internal verified callers outside HTTP/MCP requests may pass both explicit selectors.
    - Fails closed otherwise (never falls back to legacy or shared global buckets).
    """
    from app.core.tenant_context import current_tenant_ctx, get_current_tenant_context

    raw_ctx = current_tenant_ctx.get(None)
    if raw_ctx is not None:
        ctx = get_current_tenant_context()
        if ctx is None or not getattr(ctx, "is_valid", False):
            raise ValueError("TENANT_CONTEXT_EXPIRED: Active validated TenantContext required for TaskManager")
        ctx_org = str(getattr(ctx, "organization_id", "") or "").strip()
        ctx_ws = str(getattr(ctx, "workspace_id", "") or "").strip()
        if not ctx_org:
            raise ValueError("TENANT_ORGANIZATION_REQUIRED: Active organization_id required for TaskManager")
        if not ctx_ws:
            raise ValueError("TENANT_WORKSPACE_REQUIRED: Active workspace_id required for TaskManager")
        if organization_id is not None and str(organization_id).strip() != ctx_org:
            raise ValueError("CROSS_TENANT_DENIED: Explicit organization_id mismatches active TenantContext")
        if workspace_id is not None and str(workspace_id).strip() != ctx_ws:
            raise ValueError("CROSS_TENANT_DENIED: Explicit workspace_id mismatches active TenantContext")
        return ctx_org, ctx_ws, getattr(ctx, "username", None)

    if organization_id is not None and workspace_id is not None:
        clean_org = str(organization_id).strip()
        clean_ws = str(workspace_id).strip()
        if clean_org and clean_ws:
            return clean_org, clean_ws, None

    raise ValueError("TENANT_CONTEXT_REQUIRED: Valid TenantContext or explicit (organization_id, workspace_id) required")


class TaskManager:
    def __init__(self):
        self.tasks: Dict[str, Dict[str, Any]] = {}

    async def create_task(
        self,
        name: str,
        command: str,
        coro,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
    ) -> str:
        try:
            org_id, ws_id, owner = _resolve_task_scope(organization_id, workspace_id)
        except Exception:
            if asyncio.iscoroutine(coro):
                coro.close()
            raise

        task_id = str(uuid.uuid4())[:8]
        self.tasks[task_id] = {
            "id": task_id,
            "organization_id": org_id,
            "workspace_id": ws_id,
            "owner": owner,
            "name": name,
            "command": command,
            "status": "running",
            "started_at": datetime.now().isoformat(),
            "completed_at": None,
            "output": "",
            "error": None
        }

        # Run in background (inherits active ContextVars cleanly)
        asyncio.create_task(self._run_and_track(task_id, coro))
        return task_id

    async def _run_and_track(self, task_id: str, coro):
        try:
            output = await coro
            self.tasks[task_id]["status"] = "completed"
            self.tasks[task_id]["output"] = output
        except Exception as e:
            self.tasks[task_id]["status"] = "failed"
            self.tasks[task_id]["error"] = str(e)
        finally:
            self.tasks[task_id]["completed_at"] = datetime.now().isoformat()

    def get_task(
        self,
        task_id: str,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        org_id, ws_id, _ = _resolve_task_scope(organization_id, workspace_id)
        task = self.tasks.get(task_id)
        if not task:
            return None
        if task.get("organization_id") != org_id or task.get("workspace_id") != ws_id:
            return None
        return dict(task)

    def list_tasks(
        self,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        org_id, ws_id, _ = _resolve_task_scope(organization_id, workspace_id)
        return [
            dict(t)
            for t in self.tasks.values()
            if t.get("organization_id") == org_id and t.get("workspace_id") == ws_id
        ]


# Global instance (entries strictly partitioned and verified by tenant ownership)
manager = TaskManager()

create_task = manager.create_task
get_task = manager.get_task
list_tasks = manager.list_tasks
