import os
import tempfile
import asyncio
from typing import Optional
from app.nexus.models import ExecutionResult

async def execute_script(code: str, language: str = "python", timeout: int = 60) -> ExecutionResult:
    """Writes dynamically generated script to a temporary file and executes it safely"""
    
    # 1. Basic security sweep
    forbidden = ["rm -rf", "mkfs", "dd if=", "> /dev/sda"]
    for f in forbidden:
        if f in code:
            return ExecutionResult(command="script", stdout="", stderr="Forbidden destructive command detected in script.", return_code=-1, execution_time=0.0)
            
    # 2. Write to temp file
    ext = ".py" if language == "python" else ".sh"
    try:
        fd, temp_path = tempfile.mkstemp(suffix=ext, prefix="nexus_script_")
        with os.fdopen(fd, 'w') as f:
            if language == "bash" and not code.startswith("#!"):
                f.write("#!/bin/bash\n")
            f.write(code)
            
        if language == "bash":
            os.chmod(temp_path, 0o700)
    except Exception as e:
        return ExecutionResult(command="script", stdout="", stderr=f"Failed to write script: {e}", return_code=-1, execution_time=0.0)

    # 3. Execute
    cmd = ["python3", temp_path] if language == "python" else [temp_path]
    
    import time
    start = time.time()
    try:
        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        try:
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            process.kill()
            return ExecutionResult(command=" ".join(cmd), stdout="", stderr="Script execution timed out", return_code=-1, execution_time=round(time.time()-start, 2))
            
        elapsed = round(time.time() - start, 2)
        return ExecutionResult(
            command=" ".join(cmd),
            stdout=stdout.decode(errors='replace'),
            stderr=stderr.decode(errors='replace'),
            return_code=process.returncode,
            execution_time=elapsed
        )
    finally:
        # 4. Cleanup
        try:
            if os.path.exists(temp_path):
                os.remove(temp_path)
        except Exception:
            pass
