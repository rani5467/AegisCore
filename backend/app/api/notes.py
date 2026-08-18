import logging
from fastapi import APIRouter, Depends
from pydantic import BaseModel
from typing import Optional
from app.core.deps import require_user

from app.services.notes_service import (
    create_note as svc_create,
    get_note as svc_get,
    list_notes as svc_list,
    update_note as svc_update,
    delete_note as svc_delete,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/notes", tags=["notes"], dependencies=[Depends(require_user)])


class NoteCreate(BaseModel):
    title: str
    content: str
    category: str = "general"
    tags: list[str] = []


class NoteUpdate(BaseModel):
    title: Optional[str] = None
    content: Optional[str] = None
    tags: Optional[list[str]] = None


@router.post("/")
async def api_create_note(body: NoteCreate):
    return svc_create(body.title, body.content, body.category, body.tags)


@router.get("/{note_id}")
async def api_get_note(note_id: str):
    return svc_get(note_id)


@router.get("/")
async def api_list_notes(
    category: Optional[str] = None,
    tags: Optional[str] = None,
    search: Optional[str] = None,
    include_content: bool = False,
):
    tag_list = tags.split(",") if tags else None
    return svc_list(category, tag_list, search, include_content)


@router.patch("/{note_id}")
async def api_update_note(note_id: str, body: NoteUpdate):
    return svc_update(note_id, body.title, body.content, body.tags)


@router.delete("/{note_id}")
async def api_delete_note(note_id: str):
    return svc_delete(note_id)
