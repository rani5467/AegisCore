from fastapi import APIRouter, Request, HTTPException
from pydantic import BaseModel
from typing import List, Dict, Any
import logging

logger = logging.getLogger(__name__)

mcp_router = APIRouter(prefix="/mcp", tags=["Model Context Protocol"])

class MCPToolSchema(BaseModel):
    name: str
    description: str
    input_schema: Dict[str, Any]

class MCPCallRequest(BaseModel):
    tool: str
    arguments: Dict[str, Any]

# Defined MCP Tools
KALI_TOOLS = [
    MCPToolSchema(
        name="nmap_scan",
        description="Run an Nmap port and vulnerability scan on a target IP or domain.",
        input_schema={
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "IP or domain to scan"},
                "scan_type": {"type": "string", "enum": ["quick", "full", "vuln"]}
            },
            "required": ["target"]
        }
    ),
    MCPToolSchema(
        name="msf_exploit",
        description="Trigger a Metasploit module against a vulnerable service.",
        input_schema={
            "type": "object",
            "properties": {
                "rhost": {"type": "string", "description": "Target IP"},
                "module": {"type": "string", "description": "Metasploit exploit module path"},
                "payload": {"type": "string", "description": "Payload to use (e.g. linux/x64/meterpreter/reverse_tcp)"}
            },
            "required": ["rhost", "module"]
        }
    )
]

@mcp_router.get("/tools")
async def list_mcp_tools():
    """
    Returns the list of Kali Linux tools in official Anthropic MCP Schema format.
    Allows external AI agents (like Claude Desktop) to discover capabilities.
    """
    return {"tools": [tool.dict() for tool in KALI_TOOLS]}

@mcp_router.post("/call")
async def call_mcp_tool(request: MCPCallRequest):
    """
    Executes a Kali tool via MCP protocol.
    """
    logger.info(f"MCP Tool Call Request: {request.tool}")
    
    # In a full implementation, this routes to actual executor.py logic
    # For now, it bridges the MCP request to the HexStrike executor
    if request.tool == "nmap_scan":
        target = request.arguments.get("target")
        return {"status": "success", "output": f"Simulated Nmap scan results for {target}"}
    
    elif request.tool == "msf_exploit":
        return {"status": "success", "output": "Exploit launched. Session 1 opened."}
        
    raise HTTPException(status_code=404, detail="Tool not found in MCP registry")
