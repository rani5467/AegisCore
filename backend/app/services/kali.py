import time
import shutil
from datetime import datetime
from typing import List, Dict, Optional, Callable
from app.nexus import memory
from app.services.subprocess_runner import run_subprocess
async def run_kali_tool(command: List[str], timeout: int = 300, stdin_input: Optional[str] = None, callback: Optional[Callable] = None, fd_secret: Optional[str] = None) -> Dict:
    command = list(command)
    if command and command[0] == "httpx":
        if shutil.which("httpx-toolkit"):
            command[0] = "httpx-toolkit"
            if "-u" in command:
                idx = command.index("-u")
                if idx + 1 < len(command):
                    target_url = command[idx + 1]
                    del command[idx:idx+2]
                    stdin_input = f"{target_url}\n" + (stdin_input or "")

    tool_name = command[0]
    start_time = time.time()

    import os
    from pathlib import Path
    env = os.environ.copy()
    backend_path = str(Path(__file__).parent.parent.parent.absolute())
    env["PYTHONPATH"] = f"{backend_path}:{env.get('PYTHONPATH', '')}"

    if fd_secret is not None:
        result = await run_subprocess(command, timeout=timeout, stdin_input=stdin_input, callback=callback, env=env, fd_secret=fd_secret)
    else:
        result = await run_subprocess(command, timeout=timeout, stdin_input=stdin_input, callback=callback, env=env)
    elapsed = round(time.time() - start_time)
    result["elapsed"] = elapsed
    result["timestamp"] = datetime.now().isoformat()

    if result.get("status") not in ("timeout", "error", "not_installed"):
        try:
            from app.core.tenant_context import current_tenant_ctx, get_current_tenant_context
            from app.services.mcp_bridge import resolve_active_mission_id
            from app.core.secret_redaction import redact_sshpass_commands, redact_sudo_commands

            # Rule 6: never store tool outputs into 'default_mission' or memory without a valid TenantContext.
            if current_tenant_ctx.get(None) is not None:
                ctx = get_current_tenant_context()
                if (
                    ctx is not None
                    and getattr(ctx, "is_valid", False)
                    and getattr(ctx, "organization_id", None)
                    and getattr(ctx, "workspace_id", None)
                ):
                    org_id, ws_id, active_mission = resolve_active_mission_id(
                        organization_id=ctx.organization_id,
                        workspace_id=ctx.workspace_id,
                    )
                    memory.store_tool_output(
                        step_id=f"{tool_name}_{int(time.time())}",
                        tool=tool_name,
                        command=redact_sudo_commands(redact_sshpass_commands(" ".join(command))),
                        output=result.get("output", ""),
                        mission_id=active_mission,
                        organization_id=org_id,
                        workspace_id=ws_id,
                    )
        except Exception:
            pass

    return result

def check_tool(tool: str) -> bool:
    return shutil.which(tool) is not None
