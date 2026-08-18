import os
import logging
from typing import Optional

logger = logging.getLogger(__name__)

SCHEMAS_DIR = os.path.dirname(os.path.abspath(__file__))


def load_tool_schema(tool_name: str) -> Optional[str]:
    """Load a single tool schema by name (without .xml extension)."""
    path = os.path.join(SCHEMAS_DIR, f"{tool_name}.xml")
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r") as f:
            return f.read()
    except Exception as e:
        logger.warning("Failed to load schema %s: %s", tool_name, e)
        return None


def get_all_schemas() -> str:
    """Load ALL tool schema files and concatenate them into a single XML block."""
    parts: list[str] = []
    for fname in sorted(os.listdir(SCHEMAS_DIR)):
        if fname.endswith(".xml") and fname != "__init__.xml":
            path = os.path.join(SCHEMAS_DIR, fname)
            try:
                with open(path, "r") as f:
                    content = f.read()
                if content.strip():
                    parts.append(content)
            except Exception as e:
                logger.warning("Failed to read schema %s: %s", fname, e)
    return "\n".join(parts)


def get_tool_schemas_prompt() -> str:
    """Generate a prompt section describing available tool schemas for LLM consumption."""
    schemas = get_all_schemas()
    if not schemas:
        return ""
    return f"\n\nSTRUCTURED TOOL SCHEMAS:\nThe following XML defines available tools, their parameters, and usage examples. Follow the exact parameter names and types when calling tools.\n\n{schemas}\n"
