import shlex
import time
import asyncio
from app.services.kali import run_kali_tool
from app.api.terminal import ALLOWED_COMMANDS
from app.nexus.models import ExecutionResult

async def shell_exec(command_str: str, timeout: int = 120) -> ExecutionResult:
    """Executes a command via the kali runner and enforces the whitelist"""
    if not command_str:
        return ExecutionResult(
            command="", 
            stdout="", 
            stderr="Empty command", 
            return_code=-1, 
            execution_time=0.0
        )

    try:
        parts = shlex.split(command_str)
    except Exception as e:
        return ExecutionResult(
            command=command_str, 
            stdout="", 
            stderr=f"Command parsing error: {e}", 
            return_code=-1, 
            execution_time=0.0
        )
        
    if not parts:
        return ExecutionResult(command=command_str, stdout="", stderr="Empty command after parsing", return_code=-1, execution_time=0.0)

    base_cmd = parts[0].lower()
    
    if base_cmd not in ALLOWED_COMMANDS:
        return ExecutionResult(
            command=command_str,
            stdout="",
            stderr=f"Command '{base_cmd}' is not allowed by basic security policy.",
            return_code=-1,
            execution_time=0.0
        )
        
    # Enterprise Sovereignty Gate (Async HITL)
    from app.nexus.enterprise.gate import ValidationGate
    is_approved, justification = await ValidationGate.evaluate(command_str)
    if not is_approved:
        return ExecutionResult(
            command=command_str,
            stdout="",
            stderr=justification,
            return_code=-2, # Using -2 to designate an authorization block
            execution_time=0.0
        )
        
    start_time = time.time()
    result = await run_kali_tool(parts, timeout=timeout)
    end_time = time.time()
    
    # In run_kali_tool, 'output' contains BOTH stdout and stderr combined or just one of them.
    # We will put it in stdout if returncode is 0, else stderr.
    ret_code = result.get("returncode", -1)
    if result.get("status") == "timeout":
        ret_code = -1
        
    output_text = result.get("output", "")
    
    return ExecutionResult(
        command=command_str,
        stdout=output_text if ret_code == 0 else "",
        stderr=output_text if ret_code != 0 else "",
        return_code=ret_code,
        execution_time=round(end_time - start_time, 2)
    )
