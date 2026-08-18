"""
Remote execution helper — runs commands on remote machines via SSH.
Handles interactive sessions, sudo, and piped commands properly.
"""
import asyncio
import shlex
from typing import Optional, Callable
from app.services.kali import run_kali_tool


async def ssh_exec(
    host: str,
    port: int,
    username: str,
    password: str,
    command: str,
    timeout: int = 30,
    callback: Optional[Callable] = None,
    force_tty: bool = False,
) -> dict:
    """
    Execute a command on a remote host via sshpass.
    Returns the command output.
    """
    ssh_opts = "-o StrictHostKeyChecking=no"
    if force_tty:
        ssh_opts += " -tt"

    cmd_str = (
        f"sshpass -p '{password}' ssh {ssh_opts} -p {port} "
        f"{username}@{host} '{command}'"
    )

    parts = shlex.split(cmd_str)
    result = await run_kali_tool(parts, timeout=timeout, callback=callback)
    return result


async def ssh_exec_script(
    host: str,
    port: int,
    username: str,
    password: str,
    script_content: str,
    timeout: int = 30,
    callback: Optional[Callable] = None,
) -> dict:
    """
    Write a Python script to the remote host and execute it.
    Useful for complex multi-step interactions.
    """
    # Write script to temp file on remote host
    write_cmd = (
        f"sshpass -p '{password}' ssh -o StrictHostKeyChecking=no -p {port} "
        f"{username}@{host} "
        f"'python3 -c {shlex.quote(script_content)}'"
    )
    parts = shlex.split(write_cmd)
    result = await run_kali_tool(parts, timeout=timeout, callback=callback)
    return result


async def ssh_interactive(
    host: str,
    port: int,
    username: str,
    password: str,
    inputs: list,
    timeout: int = 30,
    callback: Optional[Callable] = None,
) -> dict:
    """
    Run an interactive command on a remote host, sending multiple inputs.
    Useful for programs that read stdin sequentially.
    Uses: (printf 'input1\ninput2\n'; cat) | ssh ...
    """
    joined = "\\n".join(inputs)
    cmd_str = (
        f"sshpass -p '{password}' ssh -tt -o StrictHostKeyChecking=no -p {port} "
        f"{username}@{host} "
        f"'(printf \"{joined}\\n\"; cat) | ./ch13'"
    )
    parts = shlex.split(cmd_str)
    result = await run_kali_tool(parts, timeout=timeout, callback=callback)
    return result
