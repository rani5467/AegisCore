import hashlib
import json
import logging
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from app.core.secret_redaction import (
    deep_redact,
    redact_all_credentials,
    redact_retrieved_credentials,
)

logger = logging.getLogger(__name__)

# Legacy global log path retained only as reference; never auto-loaded, read, or migrated.
LOG_FILE = os.getenv("CYBERAI_EVIDENCE_LOG", os.path.join(os.getcwd(), "evidence_log.md"))
_DEFAULT_EVIDENCE_ROOT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "..", "..", "..", "evidence_logs",
)
_log_lock = threading.RLock()


def _resolve_evidence_scope(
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
            "TENANT_CONTEXT_REQUIRED: Active validated TenantContext is required for evidence log access"
        )

    active_ctx = get_current_tenant_context()
    if active_ctx is None or not getattr(active_ctx, "is_valid", False):
        raise ValueError(
            "TENANT_CONTEXT_EXPIRED: Active validated TenantContext is required for evidence log access"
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


def _get_evidence_root_dir() -> str:
    env_dir = os.environ.get("AEGISCORE_EVIDENCE_LOG_DIR", "").strip()
    root = os.path.abspath(env_dir) if env_dir else os.path.abspath(_DEFAULT_EVIDENCE_ROOT)
    os.makedirs(root, exist_ok=True)
    return root


def get_tenant_evidence_dir(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: Optional[Any] = None,
) -> str:
    """Return isolated per-tenant directory under <root>/tenants/; legacy root logs are never read."""
    org_id, ws_id = _resolve_evidence_scope(organization_id, workspace_id, ctx=ctx)
    root = Path(_get_evidence_root_dir()).resolve()
    tenants_root = (root / "tenants").resolve()
    safe_org = re.sub(r"[^a-zA-Z0-9_-]", "_", org_id).strip("_-")[:24] or "org"
    safe_ws = re.sub(r"[^a-zA-Z0-9_-]", "_", ws_id).strip("_-")[:24] or "ws"
    scope_hash = hashlib.sha256(f"{org_id}\0{ws_id}".encode("utf-8")).hexdigest()[:16]
    tenant_dir = (tenants_root / f"{safe_org}__{safe_ws}__{scope_hash}").resolve()
    if not tenant_dir.is_relative_to(tenants_root):
        raise ValueError("INVALID_TENANT_EVIDENCE_PATH: Resolved path escapes evidence root")
    os.makedirs(tenant_dir, exist_ok=True)
    return str(tenant_dir)


def get_tenant_evidence_log_path(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: Optional[Any] = None,
) -> str:
    return str(Path(get_tenant_evidence_dir(organization_id, workspace_id, ctx=ctx)) / "evidence_log.md")


_API_KEY_OR_BEARER_RE = re.compile(
    r"(AIza[0-9A-Za-z\-_]{20,}|sk-ant-api[0-9A-Za-z\-_]{20,}|sk-[0-9A-Za-z\-_]{20,}|xai-[0-9A-Za-z\-_]{20,}|(?i:Bearer)\s+[A-Za-z0-9\-_\.=]{10,})"
)


def _redact_text(value: Any) -> str:
    if isinstance(value, (dict, list, tuple)):
        redacted_obj = deep_redact(value)
        if isinstance(redacted_obj, dict):
            raw = ", ".join(f"{k}: {v}" for k, v in redacted_obj.items())
        elif isinstance(redacted_obj, (list, tuple)):
            raw = " | ".join(str(x) for x in redacted_obj[:5])
        else:
            raw = str(redacted_obj)
    else:
        raw = str(value)
    scrubbed = redact_retrieved_credentials(redact_all_credentials(raw))
    return _API_KEY_OR_BEARER_RE.sub("[REDACTED_SECRET]", scrubbed)


def init_log(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: Optional[Any] = None,
) -> str:
    """Initialize the active tenant's isolated evidence log if it doesn't exist."""
    org_id, ws_id = _resolve_evidence_scope(organization_id, workspace_id, ctx=ctx)
    log_path = get_tenant_evidence_log_path(organization_id=org_id, workspace_id=ws_id, ctx=ctx)
    with _log_lock:
        if not os.path.exists(log_path):
            with open(log_path, "w", encoding="utf-8") as f:
                f.write("# 📑 CyberAI Evidence Log\n")
                f.write(f"Tenant-isolated evidence log (org={org_id}, ws={ws_id}).\n\n")
                f.write("| Timestamp | Category | Source | Data / Signature |\n")
                f.write("| :--- | :--- | :--- | :--- |\n")
    return log_path


def log_evidence(
    category: str,
    source: str,
    data: Any,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: Optional[Any] = None,
):
    """Log redacted technical evidence strictly to the active tenant's evidence log."""
    org_id, ws_id = _resolve_evidence_scope(organization_id, workspace_id, ctx=ctx)
    log_path = init_log(organization_id=org_id, workspace_id=ws_id, ctx=ctx)
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    clean_cat = _redact_text(category).replace("\n", " ").replace("|", "\\|")
    clean_src = _redact_text(source).replace("\n", " ").replace("|", "\\|")
    data_str = _redact_text(data).replace("\n", " ").replace("|", "\\|")

    if len(data_str) > 300:
        data_str = data_str[:297] + "..."

    entry = f"| {timestamp} | {clean_cat} | {clean_src} | {data_str} |\n"
    with _log_lock:
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(entry)


def log_flag(
    target: str,
    user: str,
    flag: str,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: Optional[Any] = None,
):
    """Log a captured CTF flag strictly to the active tenant's evidence log (with redaction)."""
    org_id, ws_id = _resolve_evidence_scope(organization_id, workspace_id, ctx=ctx)
    log_path = init_log(organization_id=org_id, workspace_id=ws_id, ctx=ctx)
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    clean_target = _redact_text(target)
    clean_user = _redact_text(user)
    clean_flag = _redact_text(flag)

    header = f"### 🚩 FLAG CAPTURED: {clean_user.upper()} @ {clean_target}\n"
    content = f"> **Flag**: `{clean_flag}`\n> **Timestamp**: {timestamp}\n\n"

    with _log_lock:
        with open(log_path, "a", encoding="utf-8") as f:
            f.write("\n" + header + content)

    flag_preview = clean_flag[:6] + "..." if len(clean_flag) > 6 else clean_flag
    log_evidence(
        "PWN",
        clean_target,
        f"Captured {clean_user} flag: {flag_preview}",
        organization_id=org_id,
        workspace_id=ws_id,
        ctx=ctx,
    )


def get_recent_evidence(
    limit: int = 20,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: Optional[Any] = None,
) -> list[str]:
    """Retrieve recent evidence entries strictly for the active tenant workspace."""
    org_id, ws_id = _resolve_evidence_scope(organization_id, workspace_id, ctx=ctx)
    if limit <= 0:
        return []
    log_path = get_tenant_evidence_log_path(organization_id=org_id, workspace_id=ws_id, ctx=ctx)
    with _log_lock:
        if not os.path.exists(log_path):
            return []
        with open(log_path, "r", encoding="utf-8") as f:
            lines = f.readlines()
    return [
        redact_retrieved_credentials(redact_all_credentials(line))
        for line in lines[4:][-limit:]
    ]
