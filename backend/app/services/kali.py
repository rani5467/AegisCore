import time
import shutil
from datetime import datetime
from typing import List, Dict, Optional, Callable
from app.nexus import memory
from app.services.subprocess_runner import run_subprocess

async def run_kali_tool(command: List[str], timeout: int = 300, stdin_input: Optional[str] = None, callback: Optional[Callable] = None) -> Dict:
    tool_name = command[0]
    start_time = time.time()

    import os
    from pathlib import Path
    env = os.environ.copy()
    backend_path = str(Path(__file__).parent.parent.parent.absolute())
    env["PYTHONPATH"] = f"{backend_path}:{env.get('PYTHONPATH', '')}"

    result = await run_subprocess(command, timeout=timeout, stdin_input=stdin_input, callback=callback, env=env)
    elapsed = round(time.time() - start_time)
    result["elapsed"] = elapsed
    result["timestamp"] = datetime.now().isoformat()

    if result.get("status") not in ("timeout", "error", "not_installed"):
        try:
            from app.services.mcp_bridge import CURRENT_MISSION_ID
            memory.store_tool_output(CURRENT_MISSION_ID, f"{tool_name}_{int(time.time())}", tool_name, " ".join(command), result.get("output", ""))
        except Exception:
            pass

    return result

def check_tool(tool: str) -> bool:
    return shutil.which(tool) is not None
