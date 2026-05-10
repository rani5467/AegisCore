import shlex
import time
import asyncio
from app.services.kali import run_kali_tool
from app.api.terminal import ALLOWED_COMMANDS
from app.nexus.models import ExecutionResult

async def shell_exec(command_str: str, timeout: int = 600) -> ExecutionResult:
    """Executes a command via the kali runner and enforces the whitelist"""
    if not command_str:
        return ExecutionResult(command="", stdout="", stderr="Empty command", return_code=-1, execution_time=0.0)

    # Support simple command chaining (&&) by splitting and running sequentially
    if " && " in command_str:
        sub_commands = command_str.split(" && ")
        combined_stdout = []
        combined_stderr = []
        total_time = 0.0
        
        for sub_cmd in sub_commands:
            res = await shell_exec(sub_cmd.strip(), timeout=timeout)
            combined_stdout.append(res.stdout)
            combined_stderr.append(res.stderr)
            total_time += res.execution_time
            if res.return_code != 0:
                return ExecutionResult(
                    command=command_str,
                    stdout="\n".join(filter(None, combined_stdout)),
                    stderr="\n".join(filter(None, combined_stderr)),
                    return_code=res.return_code,
                    execution_time=total_time
                )
        
        return ExecutionResult(
            command=command_str,
            stdout="\n".join(filter(None, combined_stdout)),
            stderr="\n".join(filter(None, combined_stderr)),
            return_code=0,
            execution_time=total_time
        )

    # Support shell features like pipes and redirections
    if any(op in command_str for op in [" | ", " > ", " >> "]):
        # Validate that all primary commands in the shell string are whitelisted
        import re
        # Find potential commands (start of string or after a pipe)
        cmds_to_check = re.findall(r'(?:^|\|)\s*([a-zA-Z0-9_-]+)', command_str)
        for c in cmds_to_check:
            if c.lower() not in ALLOWED_COMMANDS:
                return ExecutionResult(
                    command=command_str,
                    stdout="",
                    stderr=f"Commande '{c}' non autorisée dans le shell.",
                    return_code=-2,
                    execution_time=0.0
                )
        return await _run_shell_string(command_str, timeout)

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
    
    # Intelligently handle sudo: if first word is sudo, check the second word against whitelist
    actual_cmd = base_cmd
    if base_cmd == "sudo" and len(parts) > 1:
        actual_cmd = parts[1].lower()
        if actual_cmd == "-S" and len(parts) > 2:
            actual_cmd = parts[2].lower()
            
    # Whitelist is already lowercase, so we compare lowercase actual_cmd
    if actual_cmd not in ALLOWED_COMMANDS:
        return ExecutionResult(
            command=command_str,
            stdout="",
            stderr=f"Command '{actual_cmd}' is not allowed by basic security policy.",
            return_code=-1,
            execution_time=0.0
        )
        
    # Enterprise Sovereignty Gate (Async HITL)
    from app.nexus.enterprise.gate import ValidationGate, sudo_store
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
    
    # ── EXECUTION PHASE ──
    # If it's a sudo command, we might need to handle the password
    use_stdin = None
    if base_cmd == "sudo":
        # Check if we already have a cached password
        if sudo_store.cached_password:
            use_stdin = sudo_store.cached_password + "\n"
            if "-S" not in parts:
                # Inject -S after 'sudo'
                parts.insert(1, "-S")
        
    result = await run_kali_tool(parts, timeout=timeout, stdin_input=use_stdin)
    
    # Handle "sudo: a password is required" or "terminal required" error
    output_text = result.get("output", "")
    if "sudo: a password is required" in output_text or "terminal is required" in output_text:
        print(f"[*] Sudo password required for: {command_str}. Requesting from UI...")
        password = await sudo_store.request_password(reason=f"Authorize: {command_str}")
        if password:
            # Retry with password
            if "-S" not in parts:
                parts.insert(1, "-S")
            result = await run_kali_tool(parts, timeout=timeout, stdin_input=password + "\n")
            output_text = result.get("output", "")

    end_time = time.time()
    
    ret_code = result.get("returncode", -1)
    if result.get("status") == "timeout":
        ret_code = -1
        
    return ExecutionResult(
        command=command_str,
        stdout=output_text if ret_code == 0 else "",
        stderr=output_text if ret_code != 0 else "",
        return_code=ret_code,
        execution_time=round(end_time - start_time, 2)
    )

async def _run_shell_string(cmd: str, timeout: int) -> ExecutionResult:
    """Helper to run a raw shell string safely"""
    start_time = time.time()
    try:
        process = await asyncio.create_subprocess_shell(
            cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=timeout)
        end_time = time.time()
        ret_code = process.returncode
        return ExecutionResult(
            command=cmd,
            stdout=stdout.decode(errors='ignore'),
            stderr=stderr.decode(errors='ignore'),
            return_code=ret_code if ret_code is not None else -1,
            execution_time=round(end_time - start_time, 2)
        )
    except Exception as e:
        return ExecutionResult(command=cmd, stdout="", stderr=str(e), return_code=-1, execution_time=0.0)
