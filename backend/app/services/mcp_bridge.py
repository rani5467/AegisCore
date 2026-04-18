from fastmcp import FastMCP
from fastapi import FastAPI
import asyncio
import subprocess
import os
from app.api.ws import broadcast

# Create the MCP server for CyberAI
mcp = FastMCP("CyberAI-Kali-Server")

def log_to_evidence(tool: str, data: str):
    """Log tool output to the shared evidence_log.md"""
    evidence_path = os.path.join(os.getcwd(), "evidence_log.md")
    with open(evidence_path, "a") as f:
        f.write(f"\n### MCP Tool: {tool}\n")
        f.write(f"```\n{data}\n```\n")

@mcp.tool
async def run_nmap(target: str, flags: str = "-sV -T4"):
    """Run a stealthy nmap scan for reconnaissance."""
    cmd = ["nmap"] + flags.split() + [target]
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE
    )
    stdout, stderr = await proc.communicate()
    output = stdout.decode() + stderr.decode()
    await broadcast("terminal", {"output": output, "tool": "nmap", "target": target})
    log_to_evidence("nmap", output)
    return output

@mcp.tool
async def run_sqlmap(target_url: str):
    """Run sqlmap to check for SQL injection vulnerabilities."""
    cmd = ["sqlmap", "-u", target_url, "--batch", "--random-agent", "--level=1"]
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE
    )
    stdout, stderr = await proc.communicate()
    output = stdout.decode() + stderr.decode()
    await broadcast("terminal", {"output": output, "tool": "sqlmap", "target": target_url})
    log_to_evidence("sqlmap", output)
    return output

@mcp.tool
async def run_metasploit(rhost: str, exploit_path: str, options: str = ""):
    """Run a metasploit module/exploit."""
    # This is a simplified wrapper for msfconsole -x
    msf_cmd = f"use {exploit_path}; set RHOSTS {rhost}; {options}; run; exit"
    cmd = ["msfconsole", "-q", "-x", msf_cmd]
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE
    )
    stdout, stderr = await proc.communicate()
    output = stdout.decode() + stderr.decode()
    await broadcast("terminal", {"output": output, "tool": "metasploit", "target": rhost})
    log_to_evidence("metasploit", output)
    return output

# Mount the MCP server into existing FastAPI app
def mount_mcp(app: FastAPI):
    # Using the http_app method as per FastMCP documentation for mounting
    mcp_app = mcp.http_app(path='/mcp')
    app.mount("/mcp", mcp_app)
