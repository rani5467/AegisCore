import hashlib
import os
import re
import json
import uuid
import threading
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)

VALID_CATEGORIES = ["general", "findings", "methodology", "questions", "plan", "wiki"]

_notes_lock = threading.RLock()
_NOTES_DIR: str | None = None
_DEFAULT_NOTES_ROOT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "..", "..", "..", "notes_data",
)


def _resolve_notes_scope(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: Optional[Any] = None,
) -> tuple[str, str]:
    """Resolve and validate (organization_id, workspace_id) from active TenantContext.

    Fails closed on missing, expired, invalid, workspace-less, or mismatched context.
    Never falls back to LEGACY_ORG_ID or LEGACY_WS_ID.
    """
    from app.core.tenant_context import current_tenant_ctx, get_current_tenant_context

    raw_ctx = current_tenant_ctx.get(None)
    if raw_ctx is None:
        raise ValueError(
            "TENANT_CONTEXT_REQUIRED: Active validated TenantContext is required for notes access"
        )

    active_ctx = get_current_tenant_context()
    if active_ctx is None or not getattr(active_ctx, "is_valid", False):
        raise ValueError(
            "TENANT_CONTEXT_EXPIRED: Active validated TenantContext is required for notes access"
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


def _get_notes_dir() -> str:
    env_dir = os.environ.get("AEGISCORE_NOTES_DIR", "").strip()
    if env_dir:
        root = os.path.abspath(env_dir)
    elif _NOTES_DIR is not None:
        root = os.path.abspath(_NOTES_DIR)
    else:
        root = os.path.abspath(_DEFAULT_NOTES_ROOT)
    os.makedirs(root, exist_ok=True)
    return root


def _tenant_notes_dir(org_id: str, ws_id: str) -> Path:
    """Return isolated per-tenant directory under <root>/tenants/; legacy root files are never read."""
    root = Path(_get_notes_dir()).resolve()
    tenants_root = (root / "tenants").resolve()
    safe_org = re.sub(r"[^a-zA-Z0-9_-]", "_", org_id).strip("_-")[:24] or "org"
    safe_ws = re.sub(r"[^a-zA-Z0-9_-]", "_", ws_id).strip("_-")[:24] or "ws"
    scope_hash = hashlib.sha256(f"{org_id}\0{ws_id}".encode("utf-8")).hexdigest()[:16]
    tenant_dir = (tenants_root / f"{safe_org}__{safe_ws}__{scope_hash}").resolve()
    if not tenant_dir.is_relative_to(tenants_root):
        raise ValueError("INVALID_TENANT_NOTES_PATH: Resolved path escapes tenant notes root")
    os.makedirs(tenant_dir, exist_ok=True)
    return tenant_dir


def _get_jsonl_path(org_id: str, ws_id: str) -> str:
    return str(_tenant_notes_dir(org_id, ws_id) / "notes.jsonl")


def _get_wiki_dir(org_id: str, ws_id: str) -> str:
    path = _tenant_notes_dir(org_id, ws_id) / "wiki"
    os.makedirs(path, exist_ok=True)
    return str(path)


def _append_event(org_id: str, ws_id: str, op: str, note_id: str, note: dict[str, Any]) -> None:
    try:
        with open(_get_jsonl_path(org_id, ws_id), "a", encoding="utf-8") as f:
            f.write(json.dumps({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "organization_id": org_id,
                "workspace_id": ws_id,
                "op": op,
                "note_id": note_id,
                "note": note,
            }) + "\n")
    except Exception as e:
        logger.warning("Failed to append note event: %s", e)


def _load_tenant_notes(org_id: str, ws_id: str) -> dict[str, dict[str, Any]]:
    path = _get_jsonl_path(org_id, ws_id)
    storage: dict[str, dict[str, Any]] = {}
    if not os.path.exists(path):
        return storage
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                    if not isinstance(event, dict):
                        continue
                    op = event.get("op")
                    nid = event.get("note_id")
                    note = event.get("note", {})
                    if not isinstance(nid, str) or not nid or not isinstance(note, dict):
                        continue
                    # Quarantine untagged or foreign-tenant records
                    if (
                        note.get("organization_id") != org_id
                        or note.get("workspace_id") != ws_id
                    ):
                        continue
                    ev_org = event.get("organization_id")
                    ev_ws = event.get("workspace_id")
                    if (ev_org is not None and ev_org != org_id) or (ev_ws is not None and ev_ws != ws_id):
                        continue
                    if op in ("create", "update"):
                        storage[nid] = dict(note)
                    elif op == "delete":
                        storage.pop(nid, None)
                except json.JSONDecodeError:
                    continue
    except Exception as e:
        logger.warning("Failed to replay tenant notes: %s", e)

    return storage


def _sanitize_title(title: str) -> str:
    slug = title.lower().strip()
    slug = re.sub(r"[^a-z0-9]+", "-", slug)
    return slug.strip("-")[:60]


def _wiki_md_path(org_id: str, ws_id: str, note_id: str, note: dict[str, Any]) -> Path:
    wdir = Path(_get_wiki_dir(org_id, ws_id)).resolve()
    raw_slug = note.get("_wiki_filename") or _sanitize_title(note.get("title", "untitled"))
    slug = _sanitize_title(str(raw_slug)) or "untitled"
    safe_nid = re.sub(r"[^a-zA-Z0-9_-]", "", str(note_id))[:16] or "note"
    fname = f"{safe_nid[:8]}-{slug}.md"
    target = (wdir / fname).resolve()
    if not target.is_relative_to(wdir):
        raise ValueError("INVALID_WIKI_PATH: Wiki markdown path escapes tenant wiki directory")
    return target


def _persist_wiki_md(org_id: str, ws_id: str, note_id: str, note: dict[str, Any]) -> None:
    try:
        path = _wiki_md_path(org_id, ws_id, note_id, note)
        tags = note.get("tags", [])
        tag_line = ", ".join(tags) if tags else ""
        with open(path, "w", encoding="utf-8") as f:
            f.write(f"# {note.get('title', '')}\n\n")
            f.write(f"**ID:** {note_id}  \n")
            f.write(f"**Organization:** {org_id}  \n")
            f.write(f"**Workspace:** {ws_id}  \n")
            f.write(f"**Created:** {note.get('created_at', '')}  \n")
            f.write(f"**Updated:** {note.get('updated_at', '')}  \n")
            if tag_line:
                f.write(f"**Tags:** {tag_line}  \n")
            f.write(f"**Category:** {note.get('category', 'general')}  \n\n")
            f.write("## Content\n\n")
            f.write(note.get("content", ""))
            f.write("\n")
    except Exception as e:
        logger.warning("Failed to persist wiki md: %s", e)


def _remove_wiki_md(org_id: str, ws_id: str, note_id: str, note: dict[str, Any]) -> None:
    try:
        path = _wiki_md_path(org_id, ws_id, note_id, note)
        if path.exists():
            path.unlink()
    except Exception as e:
        logger.warning("Failed to remove wiki md: %s", e)


def _generate_id(existing_storage: dict[str, dict[str, Any]]) -> str:
    for _ in range(20):
        nid = uuid.uuid4().hex[:8]
        if nid not in existing_storage:
            return nid
    return uuid.uuid4().hex[:8]


def create_note(
    title: str,
    content: str,
    category: str = "general",
    tags: list[str] | None = None,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: Optional[Any] = None,
) -> dict[str, Any]:
    org_id, ws_id = _resolve_notes_scope(organization_id, workspace_id, ctx=ctx)
    if not title or not title.strip():
        return {"success": False, "error": "Title is required"}
    if not content or not content.strip():
        return {"success": False, "error": "Content is required"}
    if category not in VALID_CATEGORIES:
        return {"success": False, "error": f"Invalid category: {category}"}

    with _notes_lock:
        storage = _load_tenant_notes(org_id, ws_id)
        note_id = _generate_id(storage)
        now = datetime.now(timezone.utc).isoformat()
        note = {
            "organization_id": org_id,
            "workspace_id": ws_id,
            "title": title.strip(),
            "content": content.strip(),
            "category": category,
            "tags": tags or [],
            "created_at": now,
            "updated_at": now,
        }
        _append_event(org_id, ws_id, "create", note_id, note)
        if category == "wiki":
            _persist_wiki_md(org_id, ws_id, note_id, note)

    return {"success": True, "note_id": note_id}


def get_note(
    note_id: str,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: Optional[Any] = None,
) -> dict[str, Any]:
    org_id, ws_id = _resolve_notes_scope(organization_id, workspace_id, ctx=ctx)
    with _notes_lock:
        storage = _load_tenant_notes(org_id, ws_id)
        note = storage.get(note_id)
        if not note:
            return {"success": False, "error": "Note not found"}
        return {"success": True, "note": dict(note)}


def list_notes(
    category: str | None = None,
    tags: list[str] | None = None,
    search: str | None = None,
    include_content: bool = False,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: Optional[Any] = None,
) -> dict[str, Any]:
    org_id, ws_id = _resolve_notes_scope(organization_id, workspace_id, ctx=ctx)
    with _notes_lock:
        storage = _load_tenant_notes(org_id, ws_id)
        results = []
        for nid, note in storage.items():
            if category and note.get("category") != category:
                continue
            if tags:
                note_tags = set(note.get("tags", []))
                if not note_tags.intersection(tags):
                    continue
            if search:
                s = search.lower()
                if s not in note.get("title", "").lower() and s not in note.get("content", "").lower():
                    continue
            entry = {
                "note_id": nid,
                "organization_id": note.get("organization_id"),
                "workspace_id": note.get("workspace_id"),
                "title": note.get("title", ""),
                "category": note.get("category", "general"),
                "tags": note.get("tags", []),
                "created_at": note.get("created_at", ""),
                "updated_at": note.get("updated_at", ""),
            }
            if include_content:
                entry["content"] = note.get("content", "")
            else:
                content = note.get("content", "")
                entry["content_preview"] = content[:280] + "..." if len(content) > 280 else content
            results.append(entry)

        results.sort(key=lambda x: x.get("updated_at", ""), reverse=True)
        return {"success": True, "notes": results, "total_count": len(results)}


def update_note(
    note_id: str,
    title: str | None = None,
    content: str | None = None,
    tags: list[str] | None = None,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: Optional[Any] = None,
) -> dict[str, Any]:
    org_id, ws_id = _resolve_notes_scope(organization_id, workspace_id, ctx=ctx)
    with _notes_lock:
        storage = _load_tenant_notes(org_id, ws_id)
        note = storage.get(note_id)
        if not note:
            return {"success": False, "error": "Note not found"}

        if title is not None:
            if not title.strip():
                return {"success": False, "error": "Title cannot be empty"}
            note["title"] = title.strip()
        if content is not None:
            if not content.strip():
                return {"success": False, "error": "Content cannot be empty"}
            note["content"] = content.strip()
        if tags is not None:
            note["tags"] = tags

        note["organization_id"] = org_id
        note["workspace_id"] = ws_id
        note["updated_at"] = datetime.now(timezone.utc).isoformat()
        _append_event(org_id, ws_id, "update", note_id, note)
        if note.get("category") == "wiki":
            _persist_wiki_md(org_id, ws_id, note_id, note)

    return {"success": True, "message": "Note updated"}


def delete_note(
    note_id: str,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: Optional[Any] = None,
) -> dict[str, Any]:
    org_id, ws_id = _resolve_notes_scope(organization_id, workspace_id, ctx=ctx)
    with _notes_lock:
        storage = _load_tenant_notes(org_id, ws_id)
        note = storage.pop(note_id, None)
        if not note:
            return {"success": False, "error": "Note not found"}
        _append_event(org_id, ws_id, "delete", note_id, note)
        if note.get("category") == "wiki":
            _remove_wiki_md(org_id, ws_id, note_id, note)
    return {"success": True, "message": "Note deleted"}
