import asyncio
import asyncio.subprocess
import time
import shutil
import json
from datetime import datetime
from typing import List, Dict, Optional

async def run_kali_tool(command: List[str], timeout: int = 600, stdin_input: Optional[str] = None) -> Dict:
    """Execute a Kali Linux tool and return structured output"""
    tool_name = command[0]
    start_time = time.time()
    
    import os
    from pathlib import Path
    
    # Ensure internal modules are importable by adding backend to PYTHONPATH
    env = os.environ.copy()
    backend_path = str(Path(__file__).parent.parent.parent.absolute())
    env["PYTHONPATH"] = f"{backend_path}:{env.get('PYTHONPATH', '')}"
    
    try:
        process = await asyncio.create_subprocess_exec(
            *command,
            stdin=asyncio.subprocess.PIPE if stdin_input else None,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env
        )
        
        try:
            stdout, stderr = await asyncio.wait_for(
                process.communicate(input=stdin_input.encode() if stdin_input else None),
                timeout=timeout
            )
        except asyncio.TimeoutError:
            process.kill()
            return {"status": "timeout", "tool": tool_name, "output": f"Timeout après {timeout}s"}
        
        elapsed = round(time.time() - start_time)
        output = stdout.decode('utf-8', errors='replace')
        error = stderr.decode('utf-8', errors='replace')
        
        return {
            "status": "success" if process.returncode == 0 else "partial",
            "tool": tool_name,
            "command": " ".join(command),
            "output": output or error,
            "returncode": process.returncode,
            "elapsed": elapsed,
            "timestamp": datetime.now().isoformat()
        }
    except FileNotFoundError:
        return {
            "status": "not_installed",
            "tool": tool_name,
            "output": f"⚠️ {tool_name} n'est pas installé. Installez avec: sudo apt install {tool_name}",
            "install_cmd": f"sudo apt install -y {tool_name}"
        }
    except Exception as e:
        return {"status": "error", "tool": tool_name, "output": str(e)}

def check_tool(tool: str) -> bool:
    """Check if a tool exists in the path"""
    return shutil.which(tool) is not None
