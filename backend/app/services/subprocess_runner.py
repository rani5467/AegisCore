import asyncio
import os
import shlex
import shutil
from typing import List, Optional, Callable

SUDO_TOOLS = {"nmap", "responder", "arp-scan", "masscan", "netexec", "nxc", "bettercap", "tcpdump", "tshark"}

def build_command(cmd: List[str]) -> List[str]:
    return cmd

def _child_env(env: Optional[dict]) -> Optional[dict]:
    """Sanitize the child environment so spawned tools can never raise GUI
    credential prompts (ssh-askpass dialogs) on the user's desktop.

    Commands run headless (pipes, no tty); if a tool like plain `ssh` needs a
    password it must fail fast instead of popping an interactive dialog.
    """
    if env is None:
        return None
    child = dict(env)
    child["SSH_ASKPASS_REQUIRE"] = "never"
    child.pop("SSH_ASKPASS", None)
    child["GIT_TERMINAL_PROMPT"] = "0"
    return child

async def run_subprocess(
    cmd: List[str],
    timeout: int = 300,
    stdin_input: Optional[str] = None,
    callback: Optional[Callable] = None,
    env: Optional[dict] = None,
) -> dict:
    tool_name = cmd[0]
    final_cmd = build_command(cmd)

    try:
        proc = await asyncio.create_subprocess_exec(
            *final_cmd,
            stdin=asyncio.subprocess.PIPE if stdin_input else None,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=_child_env(env),
        )

        if stdin_input:
            proc.stdin.write(stdin_input.encode())
            await proc.stdin.drain()
            proc.stdin.close()

        stdout_chunks = []
        stderr_chunks = []

        async def _read_stream(stream, chunks):
            while True:
                chunk = await stream.read(4096)
                if not chunk:
                    break
                decoded = chunk.decode(errors="replace")
                chunks.append(decoded)
                if callback:
                    await callback(decoded)

        try:
            await asyncio.wait_for(
                asyncio.gather(
                    _read_stream(proc.stdout, stdout_chunks),
                    _read_stream(proc.stderr, stderr_chunks),
                ),
                timeout=timeout,
            )
            await proc.wait()
        except asyncio.TimeoutError:
            proc.kill()
            partial = "".join(stdout_chunks) or "".join(stderr_chunks)
            # P15: carry an explicit timed_out marker AND a returncode so
            # downstream classification can distinguish "scan killed at the
            # step budget" from a genuine tool crash (previously the missing
            # returncode made every timeout look like TOOL_RUNTIME).
            return {"status": "timeout", "tool": tool_name,
                    "timed_out": True, "returncode": -9,
                    "output": partial or f"Timeout after {timeout}s"}

        output = "".join(stdout_chunks)
        error = "".join(stderr_chunks)

        if proc.returncode != 0 and tool_name in SUDO_TOOLS:
            low_err = (output + error).lower()
            if "permission denied" in low_err or "operation not permitted" in low_err:
                return {
                    "status": "security_violation",
                    "tool": tool_name,
                    "output": f"Security policy violation: '{tool_name}' requires root privileges.",
                    "command": " ".join(final_cmd),
                }

        return {
            "status": "success" if proc.returncode == 0 else "partial",
            "tool": tool_name,
            "command": " ".join(cmd),
            "output": output or error,
            "returncode": proc.returncode,
        }

    except FileNotFoundError:
        return {
            "status": "not_installed",
            "tool": tool_name,
            "output": f"'{tool_name}' not installed. Install with: sudo apt install {tool_name}",
            "install_cmd": f"sudo apt install -y {tool_name}",
        }
    except Exception as e:
        return {"status": "error", "tool": tool_name, "output": str(e)}

async def run_piped_subprocess(cmd: List[str], timeout: int = 300) -> str:
    full_str = " ".join(cmd)
    parts = [p.strip() for p in full_str.split("|")]
    procs = []

    try:
        prev_pipe = None
        for i, part in enumerate(parts):
            part_args = shlex.split(part)
            if not part_args:
                continue
            if part_args[0] in SUDO_TOOLS and shutil.which("sudo") and "sudo" not in part_args:
                part_args = ["sudo"] + part_args
            stdin = prev_pipe.stdout if prev_pipe else None
            stderr_dest = asyncio.subprocess.DEVNULL if i < len(parts) - 1 else asyncio.subprocess.PIPE
            proc = await asyncio.create_subprocess_exec(
                *part_args, stdin=stdin, stdout=asyncio.subprocess.PIPE, stderr=stderr_dest,
                env=_child_env(os.environ.copy()),
            )
            procs.append(proc)
            prev_pipe = proc

        stdout_data, stderr_data = await asyncio.wait_for(procs[-1].communicate(), timeout=timeout)
        output = stdout_data.decode(errors="replace")
        error = stderr_data.decode(errors="replace")

        if procs[-1].returncode != 0 and ("permission denied" in error.lower() or "operation not permitted" in error.lower()):
            return f"Security policy violation: {error.strip() or 'Root privileges required.'}"
        return output or error
    except asyncio.TimeoutError:
        for p in procs:
            p.kill()
        return "TIMEOUT"
    finally:
        for p in procs:
            if p.returncode is None:
                try: p.kill()
                except: pass
