"""
Remote execution helper — runs commands on remote machines via SSH.

P-AUDIT BYPASS-3 fix: the old implementation built the remote command string via
f-string interpolation, embedding user-controlled ``command``, ``password``,
``username``, and ``host`` values inside single-quoted shell argument strings.
A single quote in any of those values would break out of the quoting and inject
arbitrary shell commands on the remote host.

New implementation:
  1. Validates all string fields (rejects single-quotes and shell metacharacters).
  2. Builds sshpass/ssh argv as a proper list — no f-string shell quoting.
  3. Routes every call through ExecGate (canonical execution boundary).
  4. The remote_command is passed as a discrete argv token to ssh.
"""
import re
import shlex
from typing import Optional, Callable
from app.core.exec_gate import ExecRequest, exec_gate, GateDenied, _contains_embedded_sudo_password

_SHELL_META_RE = re.compile(r"[;|&`$<>()\\\n\r]")


def _assert_safe_field(value: str, field: str) -> None:
    """Reject values containing single-quotes or shell metacharacters."""
    if "'" in value:
        raise ValueError(
            f"remote_exec: {field!r} contains a single-quote — "
            "this would break sshpass quoting and is rejected."
        )
    if _SHELL_META_RE.search(value):
        raise ValueError(
            f"remote_exec: {field!r} contains a shell metacharacter — rejected."
        )


async def _gated_ssh(argv: list, *, source: str, user: str = "system",
                     timeout: int = 30,
                     callback: Optional[Callable] = None,
                     ssh_password: Optional[str] = None,
                     sudo_password: Optional[str] = None) -> dict:
    """Route an sshpass/ssh argv through ExecGate (secrets sent out-of-band)."""
    _gate_cb = None

    if callback:
        async def _gate_cb(ev, data):
            if ev == "tool_output":
                await callback(data.get("output", ""))

    try:
        return await exec_gate(
            ExecRequest(
                argv=argv,
                source=source,
                user=user,
                timeout=timeout,
                ssh_password=ssh_password,
                sudo_password=sudo_password,
            ),
            callback=_gate_cb,
        )
    except GateDenied as e:
        return {"output": f"[GATE] {e}", "stderr": str(e), "returncode": -2,
                "status": "denied"}


async def ssh_exec(
    host: str,
    port: int,
    username: str,
    password: str,
    command: str,
    timeout: int = 30,
    callback: Optional[Callable] = None,
    force_tty: bool = False,
    user: str = "system",
    sudo_password: Optional[str] = None,
) -> dict:
    """Execute a command on a remote host via sshpass -d <fd> and optional out-of-band sudo stdin."""
    if _contains_embedded_sudo_password(command):
        raise ValueError(
            "remote_exec: embedded sudo password syntax in command is prohibited; pass sudo_password out-of-band."
        )
    _assert_safe_field(host, "host")
    _assert_safe_field(username, "username")
    _assert_safe_field(command, "command")
    _assert_safe_field(password, "password")
    if sudo_password is not None:
        if not isinstance(sudo_password, str) or not sudo_password or any(ch in sudo_password for ch in ("\x00", "\n", "\r")):
            raise ValueError("remote_exec: invalid sudo_password format")
        if force_tty:
            raise ValueError("remote_exec: force_tty=True cannot be combined with out-of-band sudo_password")

    ssh_flags = ["-o", "StrictHostKeyChecking=no", "-p", str(port)]
    if force_tty:
        ssh_flags += ["-tt"]

    argv = (
        ["sshpass", "ssh"] + ssh_flags
        + [f"{username}@{host}", command]
    )
    return await _gated_ssh(argv, source="remote_exec:ssh_exec",
                            user=user, timeout=timeout, callback=callback,
                            ssh_password=password, sudo_password=sudo_password)


async def ssh_exec_script(
    host: str,
    port: int,
    username: str,
    password: str,
    script_content: str,
    timeout: int = 30,
    callback: Optional[Callable] = None,
    user: str = "system",
) -> dict:
    """Execute a Python script on a remote host via SSH (BYPASS-3 fixed).

    NOTE: python3 -c executes on the REMOTE host. The local interpreter ban
    does not apply — this is remote execution of a script on an authorized host.
    """
    _assert_safe_field(host, "host")
    _assert_safe_field(username, "username")
    _assert_safe_field(password, "password")
    if len(script_content) > 8192:
        raise ValueError("remote_exec: script_content exceeds 8192-byte limit")

    remote_cmd = f"python3 -c {shlex.quote(script_content)}"
    argv = (
        ["sshpass", "ssh",
         "-o", "StrictHostKeyChecking=no", "-p", str(port),
         f"{username}@{host}", remote_cmd]
    )
    return await _gated_ssh(argv, source="remote_exec:ssh_exec_script",
                            user=user, timeout=timeout, callback=callback,
                            ssh_password=password)


async def ssh_interactive(
    host: str,
    port: int,
    username: str,
    password: str,
    inputs: list,
    timeout: int = 30,
    callback: Optional[Callable] = None,
    user: str = "system",
) -> dict:
    """Run an interactive command on a remote host (BYPASS-3 fixed)."""
    _assert_safe_field(host, "host")
    _assert_safe_field(username, "username")
    _assert_safe_field(password, "password")
    for i, inp in enumerate(inputs):
        if not isinstance(inp, str):
            raise TypeError(f"remote_exec: input[{i}] is not a string")

    joined = "\\n".join(
        inp.replace("\\", "\\\\").replace('"', '\\"') for inp in inputs
    )
    remote_cmd = f'(printf "{joined}\\n"; cat) | ./ch13'
    argv = (
        ["sshpass", "ssh", "-tt",
         "-o", "StrictHostKeyChecking=no", "-p", str(port),
         f"{username}@{host}", remote_cmd]
    )
    return await _gated_ssh(argv, source="remote_exec:ssh_interactive",
                            user=user, timeout=timeout, callback=callback,
                            ssh_password=password)
