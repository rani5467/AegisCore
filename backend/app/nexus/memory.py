import os
import chromadb
from chromadb.config import Settings
from app.core import config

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
    mission_memory.upsert(
        ids=ids,
        documents=findings,
        metadatas=metadatas
    )

def store_tool_output(step_id: int, tool: str, command: str, output: str):
    tool_output_memory.upsert(
        ids=[f"output_{step_id}"],
        documents=[output],
        metadatas=[{"step_id": step_id, "tool": tool, "command": command}]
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

def get_all_tool_outputs() -> list[str]:
    try:
        results = tool_output_memory.get()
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
