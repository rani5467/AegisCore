import os
import time
import json
import logging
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

# Collections Cache
_mission_collections = {}

def get_mission_collection(mission_id: str):
    """Retrieve or create a ChromaDB collection for a specific mission."""
    coll_name = f"tool_outputs_{mission_id}"
    if coll_name not in _mission_collections:
        _mission_collections[coll_name] = _client.get_or_create_collection(
            name=coll_name,
            metadata={"hnsw:space": "cosine"}
        )
    return _mission_collections[coll_name]

# Cross-mission technique memory (persists across restarts)
technique_memory = _client.get_or_create_collection(
    name="techniques",
    metadata={"hnsw:space": "cosine"}
)

def store_technique(
    challenge_name: str,
    vulnerability_type: str,
    tools_used: list[str],
    exploit_pattern: str,
    commands: list[str],
    success: bool = True,
    target_arch: str = "x86",
):
    """
    Store a solved challenge technique for cross-mission retrieval.
    The next challenge of a similar type can query past solutions.
    """
    doc = json.dumps({
        "challenge": challenge_name,
        "vuln_type": vulnerability_type,
        "tools": tools_used,
        "pattern": exploit_pattern,
        "commands": deep_redact(commands[:5]),  # Keep top 5 commands (redacted)
        "arch": target_arch,
    })
    tech_id = f"tech_{vulnerability_type}_{int(time.time())}"
    technique_memory.upsert(
        ids=[tech_id],
        documents=[doc],
        metadatas=[{
            "vuln_type": vulnerability_type,
            "arch": target_arch,
            "success": str(success),
            "timestamp": str(time.time()),
        }]
    )
    logger.info("Stored technique: %s (%s)", vulnerability_type, challenge_name)


def query_similar_challenges(goal: str, top_k: int = 3) -> list[dict]:
    """
    Search past solved challenges that match the current goal.
    Returns similar techniques with commands.
    """
    try:
        results = technique_memory.query(
            query_texts=[goal],
            n_results=top_k,
        )
        matches = []
        if results and results.get("documents"):
            for i, doc in enumerate(results["documents"][0]):
                try:
                    data = json.loads(doc)
                    metadata = results["metadatas"][0][i] if results.get("metadatas") else {}
                    matches.append({**data, "score": str(results["distances"][0][i]) if results.get("distances") else "0"})
                except json.JSONDecodeError:
                    matches.append({"raw": doc})
        return matches
    except Exception as e:
        logger.error("Memory query failed: %s", e)
        return []


def get_technique_summary(goal: str) -> str:
    """Get a formatted summary of similar past techniques for the planner prompt."""
    matches = query_similar_challenges(goal, top_k=3)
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


# Collections
mission_memory = _client.get_or_create_collection(
    name="mission_evidence",
    metadata={"hnsw:space": "cosine"}
)

tool_output_memory = _client.get_or_create_collection(
    name="tool_outputs",
    metadata={"hnsw:space": "cosine"}
)

def store_evidence(step_id: int, findings: list[str]):
    if not findings:
        return
    ids = [f"step_{step_id}_{i}" for i in range(len(findings))]
    metadatas = [{"step_id": step_id} for _ in findings]
    from app.core.secret_redaction import (
        deep_redact,
        redact_retrieved_credentials,
    )
    mission_memory.upsert(
        ids=ids,
        documents=[redact_retrieved_credentials(d)
                   for d in deep_redact(findings)],
        metadatas=metadatas
    )

def store_tool_output(step_id: str, tool: str, command: str, output: str, mission_id: str = "default"):
    """
    Sanitize and store tool output in a mission-specific ChromaDB collection.
    Truncates output to 2000 characters to prevent memory overflow.
    """
    # Sanitizer: Truncate long outputs
    sanitized_output = output
    if len(output) > 2000:
        sanitized_output = output[:1997] + "..."
    
    from app.core.secret_redaction import (
        deep_redact,
        redact_retrieved_credentials,
    )
    collection = get_mission_collection(mission_id)
    collection.upsert(
        ids=[f"output_{step_id}_{int(time.time())}"],
        documents=[redact_retrieved_credentials(deep_redact(sanitized_output))],
        metadatas=[{"step_id": str(step_id), "tool": tool, "command": deep_redact(command)}]
    )

def get_recent_evidence() -> list[str]:
    """Retrieve all evidence collected so far."""
    try:
        results = mission_memory.get()
        if results and results.get('documents'):
            return results['documents']
        return []
    except Exception:
        return []

def get_all_tool_outputs(mission_id: str) -> list[str]:
    """Retrieve all tool outputs for a specific mission."""
    try:
        collection = get_mission_collection(mission_id)
        results = collection.get()
        if results and results.get('documents'):
            return results['documents']
        return []
    except Exception:
        return []

# --- Enterprise Assets Memory ---

assets_memory = _client.get_or_create_collection(
    name="enterprise_assets",
    metadata={"hnsw:space": "cosine"}
)

def store_asset(ip: str, os_info: str, is_authorized: bool = False):
    """Store discoverd asset. Used by Asset Visibility Layer."""
    assets_memory.upsert(
        ids=[ip],
        documents=[f"Asset IP: {ip}. OS: {os_info}. Authorized: {is_authorized}"],
        metadatas=[{"ip": ip, "os": os_info, "authorized": is_authorized}]
    )

def is_asset_authorized(ip: str) -> bool:
    """Check if an IP exists in the authorized asset list."""
    try:
        results = assets_memory.get(ids=[ip])
        if results and results.get('metadatas') and len(results['metadatas']) > 0:
            return bool(results['metadatas'][0].get("authorized", False))
        return False
    except Exception:
        return False

def get_discovered_assets() -> list[dict]:
    try:
        results = assets_memory.get()
        if results and results.get('metadatas'):
            return results['metadatas']
        return []
    except Exception:
        return []
