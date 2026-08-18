import os
import re
import json
import uuid
import threading
import logging
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger(__name__)

VALID_CATEGORIES = ["general", "findings", "methodology", "questions", "plan", "wiki"]

_notes_storage: dict[str, dict[str, Any]] = {}
_notes_lock = threading.RLock()
_NOTES_DIR: str | None = None


def _get_notes_dir() -> str:
    global _NOTES_DIR
    if _NOTES_DIR is None:
        _NOTES_DIR = os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            "..", "..", "..", "notes_data",
        )
    os.makedirs(_NOTES_DIR, exist_ok=True)
    return _NOTES_DIR


def _get_jsonl_path() -> str:
    return os.path.join(_get_notes_dir(), "notes.jsonl")


def _get_wiki_dir() -> str:
    path = os.path.join(_get_notes_dir(), "wiki")
    os.makedirs(path, exist_ok=True)
    return path


def _append_event(op: str, note_id: str, note: dict[str, Any]) -> None:
    try:
        with open(_get_jsonl_path(), "a") as f:
            f.write(json.dumps({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "op": op,
                "note_id": note_id,
                "note": note,
            }) + "\n")
    except Exception as e:
        logger.warning("Failed to append note event: %s", e)


def _replay_jsonl() -> None:
    path = _get_jsonl_path()
    if not os.path.exists(path):
        return
    _notes_storage.clear()
    try:
        with open(path, "r") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                    op = event.get("op")
                    nid = event.get("note_id")
                    note = event.get("note", {})
                    if op in ("create", "update"):
                        _notes_storage[nid] = note
                    elif op == "delete":
                        _notes_storage.pop(nid, None)
                except json.JSONDecodeError:
                    continue
    except Exception as e:
        logger.warning("Failed to replay notes: %s", e)

    # Re-persist wiki notes as .md files
    for nid, note in list(_notes_storage.items()):
        if note.get("category") == "wiki":
            _persist_wiki_md(nid, note)


def _ensure_loaded() -> None:
    if not _notes_storage:
        _replay_jsonl()


def _sanitize_title(title: str) -> str:
    slug = title.lower().strip()
    slug = re.sub(r"[^a-z0-9]+", "-", slug)
    return slug.strip("-")[:60]


def _persist_wiki_md(note_id: str, note: dict[str, Any]) -> None:
    try:
        wdir = _get_wiki_dir()
        slug = note.get("_wiki_filename") or _sanitize_title(note.get("title", "untitled"))
        fname = f"{note_id[:8]}-{slug}.md"
        note["_wiki_filename"] = slug
        path = os.path.join(wdir, fname)
        tags = note.get("tags", [])
        tag_line = ", ".join(tags) if tags else ""
        with open(path, "w") as f:
            f.write(f"# {note.get('title', '')}\n\n")
            f.write(f"**ID:** {note_id}  \n")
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


def _remove_wiki_md(note_id: str, note: dict[str, Any]) -> None:
    try:
        wdir = _get_wiki_dir()
        slug = note.get("_wiki_filename") or _sanitize_title(note.get("title", "untitled"))
        fname = f"{note_id[:8]}-{slug}.md"
        path = os.path.join(wdir, fname)
        if os.path.exists(path):
            os.remove(path)
    except Exception as e:
        logger.warning("Failed to remove wiki md: %s", e)


def _generate_id() -> str:
    for _ in range(20):
        nid = uuid.uuid4().hex[:8]
        if nid not in _notes_storage:
            return nid
    return uuid.uuid4().hex[:8]


def create_note(
    title: str,
    content: str,
    category: str = "general",
    tags: list[str] | None = None,
) -> dict[str, Any]:
    if not title or not title.strip():
        return {"success": False, "error": "Title is required"}
    if not content or not content.strip():
        return {"success": False, "error": "Content is required"}
    if category not in VALID_CATEGORIES:
        return {"success": False, "error": f"Invalid category: {category}"}

    with _notes_lock:
        _ensure_loaded()
        note_id = _generate_id()
        now = datetime.now(timezone.utc).isoformat()
        note = {
            "title": title.strip(),
            "content": content.strip(),
            "category": category,
            "tags": tags or [],
            "created_at": now,
            "updated_at": now,
        }
        _notes_storage[note_id] = note
        _append_event("create", note_id, note)
        if category == "wiki":
            _persist_wiki_md(note_id, note)

    return {"success": True, "note_id": note_id}


def get_note(note_id: str) -> dict[str, Any]:
    with _notes_lock:
        _ensure_loaded()
        note = _notes_storage.get(note_id)
        if not note:
            return {"success": False, "error": "Note not found"}
        return {"success": True, "note": dict(note)}


def list_notes(
    category: str | None = None,
    tags: list[str] | None = None,
    search: str | None = None,
    include_content: bool = False,
) -> dict[str, Any]:
    with _notes_lock:
        _ensure_loaded()
        results = []
        for nid, note in _notes_storage.items():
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
) -> dict[str, Any]:
    with _notes_lock:
        _ensure_loaded()
        note = _notes_storage.get(note_id)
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

        note["updated_at"] = datetime.now(timezone.utc).isoformat()
        _append_event("update", note_id, note)
        if note.get("category") == "wiki":
            _persist_wiki_md(note_id, note)

    return {"success": True, "message": "Note updated"}


def delete_note(note_id: str) -> dict[str, Any]:
    with _notes_lock:
        _ensure_loaded()
        note = _notes_storage.pop(note_id, None)
        if not note:
            return {"success": False, "error": "Note not found"}
        _append_event("delete", note_id, note)
        if note.get("category") == "wiki":
            _remove_wiki_md(note_id, note)
    return {"success": True, "message": "Note deleted"}
