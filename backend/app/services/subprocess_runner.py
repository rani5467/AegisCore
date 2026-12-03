import asyncio
import os
import shlex
import shutil
import signal
import sys
from typing import List, Optional, Callable

SUDO_TOOLS = {"nmap", "responder", "arp-scan", "masscan", "netexec", "nxc", "bettercap", "tcpdump", "tshark"}
SHELL_BUILTINS = {"for", "while", "if"}

def build_command(cmd: List[str]) -> List[str]:
    if not cmd:
        return cmd
    first = cmd[0]
    # Handle explicit bash control-flow builtins only; never escalate arbitrary
    # tool argv containing operator tokens (';', '&&', '||', '|') into bash -c.
    if first in SHELL_BUILTINS:
        shell_str = " ".join(cmd)
        return ["/bin/bash", "-c", shell_str]

    # SSH hardening: enforce non-interactive batch mode and fast connect timeout
    if first == "ssh" or (first == "sudo" and len(cmd) > 1 and cmd[1] == "ssh"):
        res = list(cmd)
        ssh_idx = 0 if first == "ssh" else 1
        has_batch = any("batchmode" in arg.lower() for arg in res)
        has_timeout = any("connecttimeout" in arg.lower() for arg in res)
        extra_opts = []
        if not has_batch:
            extra_opts.extend(["-o", "BatchMode=yes"])
        if not has_timeout:
            extra_opts.extend(["-o", "ConnectTimeout=5"])
        if extra_opts:
            res[ssh_idx + 1:ssh_idx + 1] = extra_opts
        return res

    # Netcat / ncat hardening: inject -w timeout if not present to avoid blocking
    if first in ("nc", "ncat", "netcat") or (first == "sudo" and len(cmd) > 1 and cmd[1] in ("nc", "ncat", "netcat")):
        res = list(cmd)
        nc_idx = 0 if first in ("nc", "ncat", "netcat") else 1
        has_timeout = any(arg in ("-w", "--wait") for arg in res)
        if not has_timeout:
            res[nc_idx + 1:nc_idx + 1] = ["-w", "3"]
        return res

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


async def _terminate_process_tree(proc: asyncio.subprocess.Process, is_posix: bool) -> None:
    """Terminate the process and any descendant processes, then reap the direct child.

    On POSIX systems where the subprocess was started in a new session (start_new_session=True),
    signaling the process group (os.killpg) guarantees clean termination of the entire
    process tree rather than leaving orphaned grandchildren running on the host.

    Handles race conditions where processes have already terminated.
    """
    if proc.returncode is not None:
        return

    pid = proc.pid
    if is_posix and pid is not None:
        try:
            # Process was created with start_new_session=True, so pid is the PGID leader
            os.killpg(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except Exception:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
    else:
        try:
            proc.kill()
        except (ProcessLookupError, Exception):
            pass

    # Direct child reaping to prevent zombie accumulation
    try:
        await proc.wait()
    except Exception:
        pass


def _prepare_sshpass_fd(final_cmd: List[str], fd_secret: Optional[str]) -> tuple[List[str], Optional[int]]:
    """Create a private OS pipe for `sshpass -d <fd>` without putting secrets in argv or env.

    Returns ``(rewritten_cmd, read_fd)``. The write end is written and closed
    before fork so the child receives immediate EOF after reading the password,
    and ``read_fd`` must be passed in ``pass_fds=(read_fd,)`` and closed by
    the caller in a ``finally`` block.
    """
    if fd_secret is None:
        return final_cmd, None
    if not final_cmd or final_cmd[0] != "sshpass":
        raise ValueError("fd_secret transport is only permitted for sshpass invocations")
    if not isinstance(fd_secret, str) or any(ch in fd_secret for ch in ("\x00", "\n", "\r")):
        raise ValueError("Invalid SSH secret for pipe file-descriptor transport")
    payload = fd_secret.encode("utf-8") + b"\n"
    if len(payload) > 4097:
        raise ValueError("SSH secret exceeds maximum pipe transport length (4096 bytes)")

    r_fd, w_fd = os.pipe()
    try:
        view = memoryview(payload)
        while view:
            try:
                written = os.write(w_fd, view)
            except InterruptedError:
                continue
            if written <= 0:
                raise OSError("Short write to sshpass credential pipe")
            view = view[written:]
    except Exception:
        try:
            os.close(r_fd)
        except OSError:
            pass
        raise
    finally:
        try:
            os.close(w_fd)
        except OSError:
            pass

    # Strip any legacy inline -p/--password tokens so secret never reaches child argv
    cleaned_rest: List[str] = []
    rest = final_cmd[1:]
    idx = 0
    while idx < len(rest):
        tok = rest[idx]
        if tok in ("-p", "--password"):
            idx += 2
            continue
        if tok.startswith("-p") and len(tok) > 2:
            idx += 1
            continue
        if tok.startswith("--password="):
            idx += 1
            continue
        cleaned_rest.append(tok)
        idx += 1

    return ["sshpass", "-d", str(r_fd), *cleaned_rest], r_fd


async def run_subprocess(
    cmd: List[str],
    timeout: int = 300,
    stdin_input: Optional[str] = None,
    callback: Optional[Callable] = None,
    env: Optional[dict] = None,
    fd_secret: Optional[str] = None,
) -> dict:
    tool_name = cmd[0]
    final_cmd = build_command(cmd)
    is_posix = (sys.platform != "win32")
    secret_r_fd: Optional[int] = None

    try:
        if fd_secret is not None:
            if not is_posix:
                raise RuntimeError("sshpass file-descriptor transport requires POSIX")
            final_cmd, secret_r_fd = _prepare_sshpass_fd(final_cmd, fd_secret)

        exec_kwargs: dict = {
            "stdin": asyncio.subprocess.PIPE if stdin_input else asyncio.subprocess.DEVNULL,
            "stdout": asyncio.subprocess.PIPE,
            "stderr": asyncio.subprocess.PIPE,
            "env": _child_env(env),
            "start_new_session": is_posix,
        }
        if secret_r_fd is not None:
            exec_kwargs["pass_fds"] = (secret_r_fd,)

        try:
            proc = await asyncio.create_subprocess_exec(
                *final_cmd,
                **exec_kwargs,
            )
        finally:
            if secret_r_fd is not None:
                try:
                    os.close(secret_r_fd)
                except OSError:
                    pass
                secret_r_fd = None

        if stdin_input:
            stdin_bytes = stdin_input.encode("utf-8")
            stdin_input = None
            try:
                if proc.stdin is not None:
                    proc.stdin.write(stdin_bytes)
                    await proc.stdin.drain()
                    proc.stdin.close()
            except (BrokenPipeError, ConnectionResetError):
                pass
            finally:
                stdin_bytes = b""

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
        except (asyncio.TimeoutError, asyncio.CancelledError) as exc:
            await _terminate_process_tree(proc, is_posix)
            if isinstance(exc, asyncio.CancelledError):
                raise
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

        from app.core.secret_redaction import redact_sshpass_commands, redact_sudo_commands

        if proc.returncode != 0 and tool_name in SUDO_TOOLS:
            low_err = (output + error).lower()
            if "permission denied" in low_err or "operation not permitted" in low_err:
                return {
                    "status": "security_violation",
                    "tool": tool_name,
                    "output": f"Security policy violation: '{tool_name}' requires root privileges.",
                    "command": redact_sudo_commands(redact_sshpass_commands(" ".join(final_cmd))),
                }

        return {
            "status": "success" if proc.returncode == 0 else "partial",
            "tool": tool_name,
            "command": redact_sudo_commands(redact_sshpass_commands(" ".join(cmd))),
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
    finally:
        stdin_input = None
        fd_secret = None
        if secret_r_fd is not None:
            try:
                os.close(secret_r_fd)
            except OSError:
                pass

async def run_piped_subprocess(cmd: List[str], timeout: int = 300) -> str:
    full_str = " ".join(cmd)
    parts = [p.strip() for p in full_str.split("|")]
    procs = []
    is_posix = (sys.platform != "win32")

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
                start_new_session=is_posix,
            )
            procs.append(proc)
            prev_pipe = proc

        stdout_data, stderr_data = await asyncio.wait_for(procs[-1].communicate(), timeout=timeout)
        output = stdout_data.decode(errors="replace")
        error = stderr_data.decode(errors="replace")

        if procs[-1].returncode != 0 and ("permission denied" in error.lower() or "operation not permitted" in error.lower()):
            return f"Security policy violation: {error.strip() or 'Root privileges required.'}"
        return output or error
    except (asyncio.TimeoutError, asyncio.CancelledError) as exc:
        for p in procs:
            await _terminate_process_tree(p, is_posix)
        if isinstance(exc, asyncio.CancelledError):
            raise
        return "TIMEOUT"
    finally:
        for p in procs:
            if p.returncode is None:
                await _terminate_process_tree(p, is_posix)
