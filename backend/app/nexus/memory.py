import hashlib
import os
import re
import time
import json
import logging
import uuid
import chromadb
from chromadb.config import Settings
from app.core import config
from app.core.secret_redaction import deep_redact
from typing import Optional, List

logger = logging.getLogger(__name__)

# Ensure the memory directory exists
os.makedirs(config.NEXUS_MEMORY_DIR, exist_ok=True)

# Memory-optimized ChromaDB configuration
_client = chromadb.PersistentClient(
    path=config.NEXUS_MEMORY_DIR,
    settings=Settings(
        anonymized_telemetry=False,
        allow_reset=True,
        is_persistent=True,
    )
)

# Collections Cache (strictly workspace-scoped collection names)
_mission_collections = {}


def _scoped_collection_name(prefix: str, org_id: str, ws_id: str, mission_id: str) -> str:
    """Build a deterministic, collision-resistant, workspace-scoped Chroma collection name."""
    clean_mid = (mission_id or "default").strip() or "default"
    safe_ws = re.sub(r"[^a-zA-Z0-9_-]", "_", ws_id).strip("_-")[:20] or "ws"
    safe_mid = re.sub(r"[^a-zA-Z0-9_-]", "_", clean_mid).strip("_-")[:32] or "default"
    scope_hash = hashlib.sha256(f"{org_id}|{ws_id}|{clean_mid}".encode("utf-8")).hexdigest()[:12]
    return f"{prefix}_{safe_ws}_{safe_mid}_{scope_hash}"


def get_mission_collection(
    mission_id: str,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
):
    """Retrieve or create a workspace-scoped ChromaDB collection for a mission's tool outputs."""
    org_id, ws_id = _resolve_tenant_scope(organization_id, workspace_id)
    coll_name = _scoped_collection_name("tool_outputs", org_id, ws_id, mission_id)
    if coll_name not in _mission_collections:
        _mission_collections[coll_name] = _client.get_or_create_collection(
            name=coll_name,
            metadata={"hnsw:space": "cosine", "organization_id": org_id, "workspace_id": ws_id},
        )
    return _mission_collections[coll_name]

# Cross-mission technique memory (persists across restarts)
technique_memory = _client.get_or_create_collection(
    name="techniques",
    metadata={"hnsw:space": "cosine"}
)


def _resolve_tenant_scope(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> tuple[str, str]:
    """Resolve and validate (organization_id, workspace_id) from active TenantContext.

    Fails closed on missing, invalid, expired, workspace-less, or mismatched context.
    Never falls back to LEGACY_ORG_ID or LEGACY_WS_ID.
    """
    from app.core.tenant_context import current_tenant_ctx, get_current_tenant_context

    raw_ctx = current_tenant_ctx.get(None)
    if raw_ctx is None:
        raise ValueError(
            "TENANT_CONTEXT_REQUIRED: Active validated TenantContext is required for vector memory access"
        )

    ctx = get_current_tenant_context()
    if ctx is None or not getattr(ctx, "is_valid", False):
        raise ValueError(
            "TENANT_CONTEXT_EXPIRED: Active validated TenantContext is required for vector memory access"
        )

    ctx_org = getattr(ctx, "organization_id", None)
    if not ctx_org or not isinstance(ctx_org, str) or not ctx_org.strip():
        raise ValueError(
            "TENANT_ORGANIZATION_REQUIRED: Active TenantContext must include a valid organization_id"
        )

    ctx_ws = getattr(ctx, "workspace_id", None)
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


def _tenant_where(org_id: str, ws_id: str) -> dict:
    return {"$and": [{"organization_id": org_id}, {"workspace_id": ws_id}]}


def store_technique(
    challenge_name: str,
    vulnerability_type: str,
    tools_used: list[str],
    exploit_pattern: str,
    commands: list[str],
    success: bool = True,
    target_arch: str = "x86",
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
):
    """
    Store a solved challenge technique for workspace-scoped retrieval.
    Strictly isolated by validated active TenantContext (organization_id, workspace_id).
    """
    org_id, ws_id = _resolve_tenant_scope(organization_id, workspace_id)
    doc = json.dumps({
        "challenge": challenge_name,
        "vuln_type": vulnerability_type,
        "tools": tools_used,
        "pattern": exploit_pattern,
        "commands": deep_redact(commands[:5]),  # Keep top 5 commands (redacted)
        "arch": target_arch,
    })
    tech_id = f"{ws_id}:tech_{vulnerability_type}_{int(time.time() * 1000)}_{uuid.uuid4().hex[:8]}"
    technique_memory.upsert(
        ids=[tech_id],
        documents=[doc],
        metadatas=[{
            "organization_id": org_id,
            "workspace_id": ws_id,
            "vuln_type": vulnerability_type,
            "arch": target_arch,
            "success": str(success),
            "timestamp": str(time.time()),
        }]
    )
    logger.info("Stored technique: %s (%s) [ws=%s]", vulnerability_type, challenge_name, ws_id)


def query_similar_challenges(
    goal: str,
    top_k: int = 3,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> list[dict]:
    """
    Search past solved challenges within the active workspace that match the current goal.
    Returns similar techniques with commands.
    """
    org_id, ws_id = _resolve_tenant_scope(organization_id, workspace_id)
    try:
        results = technique_memory.query(
            query_texts=[goal],
            n_results=top_k,
            where=_tenant_where(org_id, ws_id),
        )
        matches = []
        if results and results.get("documents"):
            for i, doc in enumerate(results["documents"][0]):
                metadata = (
                    results["metadatas"][0][i]
                    if results.get("metadatas") and results["metadatas"][0] and i < len(results["metadatas"][0])
                    else {}
                )
                if not isinstance(metadata, dict):
                    continue
                if metadata.get("organization_id") != org_id or metadata.get("workspace_id") != ws_id:
                    continue
                try:
                    data = json.loads(doc)
                    matches.append({**data, "score": str(results["distances"][0][i]) if results.get("distances") else "0"})
                except json.JSONDecodeError:
                    matches.append({"raw": doc})
        return matches
    except Exception as e:
        logger.error("Memory query failed: %s", e)
        return []


def get_technique_summary(
    goal: str,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> str:
    """Get a formatted summary of similar past techniques for the planner prompt."""
    matches = query_similar_challenges(
        goal,
        top_k=3,
        organization_id=organization_id,
        workspace_id=workspace_id,
    )
    if not matches:
        return ""

    lines = ["\n🧠 PAST SOLUTIONS (similar challenges):"]
    for m in matches:
        vuln = m.get("vuln_type", "unknown")
        challenge = m.get("challenge", "unknown")
        tools = ", ".join(m.get("tools", [])[:3])
        pattern = m.get("pattern", "")[:100]
        lines.append(f"  • [{vuln}] {challenge}")
        lines.append(f"    Tools: {tools}")
        if pattern:
            lines.append(f"    Approach: {pattern}")
    return "\n".join(lines)


_evidence_collections = {}


def get_mission_evidence_collection(
    mission_id: str = "default",
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
):
    """Retrieve or create a workspace-scoped ChromaDB collection for a mission's evidence."""
    org_id, ws_id = _resolve_tenant_scope(organization_id, workspace_id)
    coll_name = _scoped_collection_name("evidence", org_id, ws_id, mission_id or "default")
    if coll_name not in _evidence_collections:
        _evidence_collections[coll_name] = _client.get_or_create_collection(
            name=coll_name,
            metadata={"hnsw:space": "cosine", "organization_id": org_id, "workspace_id": ws_id},
        )
    return _evidence_collections[coll_name]


# Collections
mission_memory = _client.get_or_create_collection(
    name="mission_evidence",
    metadata={"hnsw:space": "cosine"}
)

tool_output_memory = _client.get_or_create_collection(
    name="tool_outputs",
    metadata={"hnsw:space": "cosine"}
)


def store_evidence(
    step_id: int,
    findings: list[str],
    mission_id: str = "default",
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
):
    org_id, ws_id = _resolve_tenant_scope(organization_id, workspace_id)
    if not findings:
        return
    clean_mid = (mission_id or "default").strip() or "default"
    safe_mid = re.sub(r"[^a-zA-Z0-9_-]", "_", clean_mid).strip("_-")[:40] or "default"
    ids = [f"{ws_id}:{safe_mid}_step_{step_id}_{i}" for i in range(len(findings))]
    metadatas = [
        {
            "organization_id": org_id,
            "workspace_id": ws_id,
            "step_id": step_id,
            "mission_id": clean_mid,
        }
        for _ in findings
    ]
    from app.core.secret_redaction import (
        deep_redact,
        redact_retrieved_credentials,
    )
    docs = [redact_retrieved_credentials(d) for d in deep_redact(findings)]
    coll = get_mission_evidence_collection(clean_mid, organization_id=org_id, workspace_id=ws_id)
    coll.upsert(
        ids=ids,
        documents=docs,
        metadatas=metadatas
    )
    try:
        mission_memory.upsert(ids=ids, documents=docs, metadatas=metadatas)
    except Exception:
        pass


def store_tool_output(
    step_id: str,
    tool: str,
    command: str,
    output: str,
    mission_id: str = "default",
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
):
    """
    Sanitize and store tool output in a workspace- and mission-scoped ChromaDB collection.
    Truncates output to 2000 characters to prevent memory overflow.
    """
    org_id, ws_id = _resolve_tenant_scope(organization_id, workspace_id)
    # Sanitizer: Truncate long outputs
    sanitized_output = output
    if len(output) > 2000:
        sanitized_output = output[:1997] + "..."

    from app.core.secret_redaction import (
        deep_redact,
        redact_retrieved_credentials,
    )
    collection = get_mission_collection(mission_id, organization_id=org_id, workspace_id=ws_id)
    doc_id = f"{ws_id}:output_{step_id}_{int(time.time() * 1000)}_{uuid.uuid4().hex[:8]}"
    collection.upsert(
        ids=[doc_id],
        documents=[redact_retrieved_credentials(deep_redact(sanitized_output))],
        metadatas=[{
            "organization_id": org_id,
            "workspace_id": ws_id,
            "step_id": str(step_id),
            "tool": tool,
            "command": deep_redact(command),
            "mission_id": (mission_id or "default").strip() or "default",
        }]
    )


def _filter_tenant_docs(results: Optional[dict], org_id: str, ws_id: str) -> list[str]:
    if not results or not results.get("documents"):
        return []
    docs = results["documents"]
    metas = results.get("metadatas") or []
    filtered: list[str] = []
    for i, doc in enumerate(docs):
        meta = metas[i] if i < len(metas) else None
        if (
            isinstance(meta, dict)
            and meta.get("organization_id") == org_id
            and meta.get("workspace_id") == ws_id
        ):
            filtered.append(doc)
    return filtered


def get_recent_evidence(
    mission_id: str = "default",
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> list[str]:
    """Retrieve all evidence collected for a specific mission in the active workspace."""
    org_id, ws_id = _resolve_tenant_scope(organization_id, workspace_id)
    try:
        coll = get_mission_evidence_collection(mission_id, organization_id=org_id, workspace_id=ws_id)
        results = coll.get(where=_tenant_where(org_id, ws_id))
        return _filter_tenant_docs(results, org_id, ws_id)
    except Exception:
        return []


def get_all_tool_outputs(
    mission_id: str,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> list[str]:
    """Retrieve all tool outputs for a specific mission in the active workspace."""
    org_id, ws_id = _resolve_tenant_scope(organization_id, workspace_id)
    try:
        collection = get_mission_collection(mission_id, organization_id=org_id, workspace_id=ws_id)
        results = collection.get(where=_tenant_where(org_id, ws_id))
        return _filter_tenant_docs(results, org_id, ws_id)
    except Exception:
        return []

# --- Enterprise Assets Memory ---

assets_memory = _client.get_or_create_collection(
    name="enterprise_assets",
    metadata={"hnsw:space": "cosine"}
)

def _asset_doc_id(workspace_id: str, ip: str) -> str:
    return f"{workspace_id}:{str(ip).strip()}"


def store_asset(
    ip: str,
    os_info: str,
    is_authorized: bool = False,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
):
    """Store discovered asset strictly scoped to the active workspace."""
    org_id, ws_id = _resolve_tenant_scope(organization_id, workspace_id)
    clean_ip = str(ip).strip()
    assets_memory.upsert(
        ids=[_asset_doc_id(ws_id, clean_ip)],
        documents=[f"Asset IP: {clean_ip}. OS: {os_info}. Authorized: {is_authorized}"],
        metadatas=[{
            "organization_id": org_id,
            "workspace_id": ws_id,
            "ip": clean_ip,
            "os": os_info,
            "authorized": is_authorized,
        }]
    )


def is_asset_authorized(
    ip: str,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> bool:
    """Check if an IP exists in the authorized asset list for the active workspace."""
    org_id, ws_id = _resolve_tenant_scope(organization_id, workspace_id)
    try:
        results = assets_memory.get(
            ids=[_asset_doc_id(ws_id, ip)],
            where=_tenant_where(org_id, ws_id),
        )
        if results and results.get('metadatas') and len(results['metadatas']) > 0:
            meta = results['metadatas'][0]
            if (
                isinstance(meta, dict)
                and meta.get("organization_id") == org_id
                and meta.get("workspace_id") == ws_id
            ):
                return bool(meta.get("authorized", False))
        return False
    except Exception:
        return False


def get_discovered_assets(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> list[dict]:
    """Retrieve discovered assets strictly scoped to the active workspace."""
    org_id, ws_id = _resolve_tenant_scope(organization_id, workspace_id)
    try:
        results = assets_memory.get(where=_tenant_where(org_id, ws_id))
        if results and results.get('metadatas'):
            return [
                m for m in results['metadatas']
                if isinstance(m, dict)
                and m.get("organization_id") == org_id
                and m.get("workspace_id") == ws_id
            ]
        return []
    except Exception:
        return []
