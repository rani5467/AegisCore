"""
HexStrike Command Executor Service
Runs shell commands extracted from AI responses and returns the output.
"""
import asyncio
import shlex
import shutil

async def execute_shell_command(command: str, timeout: int = 300) -> str:
    """Executes a shell command or script and returns the stdout/stderr."""
    if not command:
        return "No command provided."
    
    # Clean command if it's a script block
    command = command.strip()
    if command.startswith("#!"):
        # It's a full script, write to temp file and run
        import tempfile
        import os
        with tempfile.NamedTemporaryFile(mode='w', suffix='.sh', delete=False) as tmp:
            tmp.write(command)
            tmp_path = tmp.name
        
        try:
            os.chmod(tmp_path, 0o755)
            proc = await asyncio.create_subprocess_exec(
                tmp_path,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
            return stdout.decode(errors='replace')
        except asyncio.TimeoutError:
            return f"Error: Command timed out after {timeout}s"
        except Exception as e:
            return f"Error: {str(e)}"
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
    else:
        # Single command
        try:
            proc = await asyncio.create_subprocess_shell(
                command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
            return stdout.decode(errors='replace')
        except asyncio.TimeoutError:
            return f"Error: Command timed out after {timeout}s"
        except Exception as e:
            return f"Error: {str(e)}"
