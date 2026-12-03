import logging
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from typing import Optional
from app.core.deps import require_user
from app.core.tenant_context import TenantContext, require_workspace

from app.services.notes_service import (
    _resolve_notes_scope,
    create_note as svc_create,
    get_note as svc_get,
    list_notes as svc_list,
    update_note as svc_update,
    delete_note as svc_delete,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/notes", tags=["notes"], dependencies=[Depends(require_user)])


def _resolve_api_scope(
    ctx: TenantContext,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> tuple[str, str]:
    ctx.validate()
    try:
        return _resolve_notes_scope(
            organization_id=organization_id,
            workspace_id=workspace_id,
            ctx=ctx,
        )
    except ValueError as e:
        msg = str(e)
        if "EXPIRED" in msg or ("REQUIRED" in msg and "CONTEXT" in msg):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=msg)
        if "WORKSPACE_REQUIRED" in msg or "ORGANIZATION_REQUIRED" in msg:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=msg)
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=msg)


class NoteCreate(BaseModel):
    title: str
    content: str
    category: str = "general"
    tags: list[str] = []
    organization_id: Optional[str] = None
    workspace_id: Optional[str] = None


class NoteUpdate(BaseModel):
    title: Optional[str] = None
    content: Optional[str] = None
    tags: Optional[list[str]] = None
    organization_id: Optional[str] = None
    workspace_id: Optional[str] = None


@router.post("/")
async def api_create_note(
    body: NoteCreate,
    ctx: TenantContext = Depends(require_workspace),
):
    org_id, ws_id = _resolve_api_scope(ctx, body.organization_id, body.workspace_id)
    return svc_create(
        body.title,
        body.content,
        body.category,
        body.tags,
        organization_id=org_id,
        workspace_id=ws_id,
        ctx=ctx,
    )


@router.get("/{note_id}")
async def api_get_note(
    note_id: str,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: TenantContext = Depends(require_workspace),
):
    org_id, ws_id = _resolve_api_scope(ctx, organization_id, workspace_id)
    res = svc_get(note_id, organization_id=org_id, workspace_id=ws_id, ctx=ctx)
    if not res.get("success"):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=res.get("error", "Note not found"))
    return res


@router.get("/")
async def api_list_notes(
    category: Optional[str] = None,
    tags: Optional[str] = None,
    search: Optional[str] = None,
    include_content: bool = False,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: TenantContext = Depends(require_workspace),
):
    org_id, ws_id = _resolve_api_scope(ctx, organization_id, workspace_id)
    tag_list = tags.split(",") if tags else None
    return svc_list(
        category,
        tag_list,
        search,
        include_content,
        organization_id=org_id,
        workspace_id=ws_id,
        ctx=ctx,
    )


@router.patch("/{note_id}")
async def api_update_note(
    note_id: str,
    body: NoteUpdate,
    ctx: TenantContext = Depends(require_workspace),
):
    org_id, ws_id = _resolve_api_scope(ctx, body.organization_id, body.workspace_id)
    res = svc_update(
        note_id,
        body.title,
        body.content,
        body.tags,
        organization_id=org_id,
        workspace_id=ws_id,
        ctx=ctx,
    )
    if not res.get("success") and res.get("error") == "Note not found":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Note not found")
    return res


@router.delete("/{note_id}")
async def api_delete_note(
    note_id: str,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: TenantContext = Depends(require_workspace),
):
    org_id, ws_id = _resolve_api_scope(ctx, organization_id, workspace_id)
    res = svc_delete(note_id, organization_id=org_id, workspace_id=ws_id, ctx=ctx)
    if not res.get("success"):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=res.get("error", "Note not found"))
    return res
