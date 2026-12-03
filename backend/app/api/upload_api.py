import os
import re
import hashlib
from pathlib import Path
from typing import Optional
from fastapi import APIRouter, Depends, UploadFile, File, Form, HTTPException, status
from fastapi.responses import FileResponse
from app.core.deps import require_user
from app.core.tenant_context import TenantContext, require_workspace

router = APIRouter(dependencies=[Depends(require_user)])

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
# Legacy shared upload root retained only as root reference; flat legacy files are quarantined.
UPLOADS_DIR = os.path.join(PROJECT_ROOT, "data", "uploads")
os.makedirs(UPLOADS_DIR, exist_ok=True)

MAX_UPLOAD_SIZE = 50 * 1024 * 1024  # 50 MB


def _get_uploads_root_dir() -> Path:
    env_dir = os.environ.get("AEGISCORE_UPLOADS_DIR", "").strip()
    root = Path(os.path.abspath(env_dir) if env_dir else os.path.abspath(UPLOADS_DIR)).resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


def _resolve_upload_scope(
    ctx: TenantContext,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> tuple[str, str]:
    ctx.validate()
    if not ctx.organization_id or not str(ctx.organization_id).strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="TENANT_ORGANIZATION_REQUIRED: Active organization context required",
        )
    if not ctx.workspace_id or not str(ctx.workspace_id).strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="TENANT_WORKSPACE_REQUIRED: Active workspace context required",
        )
    org_id = str(ctx.organization_id).strip()
    ws_id = str(ctx.workspace_id).strip()
    if organization_id is not None and str(organization_id).strip() != org_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CROSS_TENANT_DENIED: Explicit organization_id does not match active TenantContext",
        )
    if workspace_id is not None and str(workspace_id).strip() != ws_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CROSS_TENANT_DENIED: Explicit workspace_id does not match active TenantContext",
        )
    return org_id, ws_id


def get_tenant_uploads_dir(organization_id: str, workspace_id: str) -> Path:
    """Return isolated per-tenant directory under <uploads_root>/tenants/."""
    root = _get_uploads_root_dir()
    tenants_root = (root / "tenants").resolve()
    safe_org = re.sub(r"[^a-zA-Z0-9_-]", "_", organization_id).strip("_-")[:24] or "org"
    safe_ws = re.sub(r"[^a-zA-Z0-9_-]", "_", workspace_id).strip("_-")[:24] or "ws"
    scope_hash = hashlib.sha256(f"{organization_id}\0{workspace_id}".encode("utf-8")).hexdigest()[:16]
    tenant_dir = (tenants_root / f"{safe_org}__{safe_ws}__{scope_hash}").resolve()
    if not tenant_dir.is_relative_to(tenants_root):
        raise ValueError("INVALID_TENANT_UPLOADS_PATH: Resolved path escapes uploads root")
    tenant_dir.mkdir(parents=True, exist_ok=True)
    return tenant_dir


def resolve_tenant_upload_file(filename: str, organization_id: str, workspace_id: str) -> Path:
    """Resolve an uploaded filename strictly inside the active tenant's upload partition."""
    raw = (filename or "").strip()
    if not raw or "/" in raw or "\\" in raw or ".." in raw or raw in (".", ".."):
        raise ValueError("INVALID_UPLOAD_FILENAME: Upload filename must not contain path traversal")
    safe_name = sanitize_filename(raw)
    tenant_dir = get_tenant_uploads_dir(organization_id, workspace_id)
    candidate = Path(os.path.realpath(str(tenant_dir / safe_name)))
    if not candidate.is_relative_to(tenant_dir) or candidate.parent != tenant_dir:
        raise ValueError("CROSS_TENANT_DENIED: Upload path escapes active tenant uploads directory")
    return candidate


def sanitize_filename(filename: str) -> str:
    """Strip directories and keep only alphanumeric and safe punctuation."""
    name = os.path.basename(filename or "uploaded_artifact")
    name = re.sub(r'[^a-zA-Z0-9._-]', '_', name)
    if not name or name in (".", ".."):
        return "uploaded_artifact"
    return name


@router.post("/upload/file")
async def upload_file(
    file: UploadFile = File(...),
    category: Optional[str] = Form("general"),
    organization_id: Optional[str] = Form(None),
    workspace_id: Optional[str] = Form(None),
    ctx: TenantContext = Depends(require_workspace),
):
    """
    Tenant-isolated authenticated file upload endpoint.
    Accepts binaries, PCAPs, logs, firmware, or test artifacts up to 50MB.
    Saves strictly inside the active tenant's upload partition.
    """
    org_id, ws_id = _resolve_upload_scope(ctx, organization_id, workspace_id)
    tenant_dir = get_tenant_uploads_dir(org_id, ws_id)

    clean_name = sanitize_filename(file.filename)
    ts = hashlib.md5(f"{clean_name}_{os.urandom(8)}".encode()).hexdigest()[:8]
    stored_name = f"{ts}_{clean_name}"
    target_path = Path(os.path.realpath(str(tenant_dir / stored_name)))
    if not target_path.is_relative_to(tenant_dir) or target_path.parent != tenant_dir:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="CROSS_TENANT_DENIED: Invalid upload path")

    hasher = hashlib.sha256()
    total_size = 0

    try:
        with open(target_path, "wb") as out_file:
            while chunk := await file.read(1024 * 64):  # 64KB chunks
                total_size += len(chunk)
                if total_size > MAX_UPLOAD_SIZE:
                    raise HTTPException(
                        status_code=413,
                        detail=f"File exceeds maximum allowed size of {MAX_UPLOAD_SIZE // (1024*1024)}MB"
                    )
                hasher.update(chunk)
                out_file.write(chunk)
    except HTTPException:
        if os.path.exists(target_path):
            os.remove(target_path)
        raise
    except Exception as e:
        if os.path.exists(target_path):
            os.remove(target_path)
        raise HTTPException(status_code=500, detail=f"Failed to save uploaded file: {str(e)}")

    sha256_hash = hasher.hexdigest()

    return {
        "status": "success",
        "filename": clean_name,
        "stored_name": stored_name,
        "filepath": str(target_path),
        "size": total_size,
        "sha256": sha256_hash,
        "content_type": file.content_type or "application/octet-stream",
        "category": category,
        "organization_id": org_id,
        "workspace_id": ws_id,
    }


@router.get("/upload/list")
async def list_uploaded_files(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: TenantContext = Depends(require_workspace),
):
    """List artifacts stored strictly inside the active tenant's upload partition."""
    org_id, ws_id = _resolve_upload_scope(ctx, organization_id, workspace_id)
    tenant_dir = get_tenant_uploads_dir(org_id, ws_id)
    files = []
    for entry in tenant_dir.iterdir():
        real_entry = Path(os.path.realpath(str(entry)))
        if not real_entry.is_relative_to(tenant_dir) or real_entry.parent != tenant_dir:
            continue
        if real_entry.is_file():
            st = real_entry.stat()
            files.append({
                "filename": real_entry.name,
                "filepath": str(real_entry),
                "size": st.st_size,
                "modified": st.st_mtime,
            })
    files.sort(key=lambda x: x["modified"], reverse=True)
    return {"files": files}


@router.get("/upload/download/{filename}")
async def download_uploaded_file(
    filename: str,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: TenantContext = Depends(require_workspace),
):
    """Download an uploaded artifact strictly from the active tenant's upload partition."""
    org_id, ws_id = _resolve_upload_scope(ctx, organization_id, workspace_id)
    try:
        file_path = resolve_tenant_upload_file(filename, org_id, ws_id)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(e))

    if not file_path.exists() or not file_path.is_file():
        raise HTTPException(status_code=404, detail="File not found in upload directory")

    return FileResponse(
        path=str(file_path),
        filename=file_path.name,
        media_type="application/octet-stream"
    )
