import os
import re
import shlex
import shutil
import time
import asyncio
import json
from contextvars import ContextVar
from typing import Optional
from app.services.kali import run_kali_tool
from app.services.subprocess_runner import _child_env
from app.api.terminal import ALLOWED_COMMANDS
from app.nexus.models import ExecutionResult
from app.services.tcp_client import generate_interact_command
from app.nexus.error_handler import handle_command_failure, classify_error
# P-AUDIT: canonical gate — every planner execution must flow through here.
from app.core.exec_gate import (
    ExecRequest, exec_gate, GateDenied, validate_exec_request,
    _contains_embedded_sudo_password, _remote_cmd_invokes_sudo,
)

from typing import Optional, Callable

CONTAINER_ENABLED = os.environ.get(
    "AEGISCORE_CONTAINER_ISOLATION",
    os.environ.get("HEXSTRIKE_CONTAINER_ISOLATION", "")).lower() in ("1", "true", "yes")
# F-11: mission context lives in ContextVars, NOT module globals. The old
# globals were cross-written by concurrent missions (the registry is
# per-user, so parallel missions are routine): a mission could be
# scope-verified against ANOTHER mission's target.
_mission_target_ctx: "ContextVar[Optional[str]]" = ContextVar("aegiscore_mission_target", default=None)
_mission_container_ctx: ContextVar = ContextVar("aegiscore_mission_container", default=None)
_mission_id_ctx: "ContextVar[Optional[str]]" = ContextVar("aegiscore_mission_id", default=None)


def set_mission_target(target: Optional[str]):
    _mission_target_ctx.set(target)


def get_mission_target() -> Optional[str]:
    return _mission_target_ctx.get()


def set_mission_container(container_id: Optional[str]):
    _mission_container_ctx.set(container_id)


def get_mission_container() -> Optional[str]:
    return _mission_container_ctx.get()


def set_mission_id(mission_id: Optional[str]):
    _mission_id_ctx.set(mission_id)


def get_mission_id() -> Optional[str]:
    return _mission_id_ctx.get()

def _split_chain(cmd: str) -> list[tuple[str, str]]:
    """Split on &&, ||, ; respecting shell quoting. Returns [(cmd, op), ...] with op='' for last."""
    operators = {'&&', '||', ';'}
    parts: list[tuple[str, str]] = []
    current: list[str] = []
    i = 0
    in_single = False
    in_double = False
    while i < len(cmd):
        ch = cmd[i]
        if ch == "'" and not in_double:
            in_single = not in_single
            current.append(ch)
        elif ch == '"' and not in_single:
            in_double = not in_double
            current.append(ch)
        elif not in_single and not in_double and ch in ('&', '|', ';'):
            if ch == ';':
                joined = ''.join(current).strip()
                if joined:
                    parts.append((joined, ';'))
                current = []
            elif ch == '&' and i + 1 < len(cmd) and cmd[i + 1] == '&':
                joined = ''.join(current).strip()
                if joined:
                    parts.append((joined, '&&'))
                current = []
                i += 1  # skip second &
            elif ch == '|' and i + 1 < len(cmd) and cmd[i + 1] == '|':
                joined = ''.join(current).strip()
                if joined:
                    parts.append((joined, '||'))
                current = []
                i += 1  # skip second |
            else:
                current.append(ch)
        else:
            current.append(ch)
        i += 1
    joined = ''.join(current).strip()
    if joined:
        parts.append((joined, ''))
    return parts

async def _execute_chain(chain: list[tuple[str, str]], full_cmd: str, timeout: int, callback: Optional[Callable] = None) -> ExecutionResult:
    """Execute a command chain (&&, ||, ;) with prorated timeouts."""
    chain = [(c, op) for c, op in chain if c]
    if not chain:
        return ExecutionResult(command=full_cmd, stdout="", stderr="Empty chain", return_code=-1, execution_time=0.0)
    n = len(chain)
    sub_timeout = max(30, timeout // n) if n > 1 else timeout
    combined_stdout: list[str] = []
    combined_stderr: list[str] = []
    total_time = 0.0
    for cmd, op in chain:
        res = await shell_exec(cmd, timeout=sub_timeout, callback=callback)
        combined_stdout.append(res.stdout)
        combined_stderr.append(res.stderr)
        total_time += res.execution_time
        if op == '&&' and res.return_code != 0:
            return ExecutionResult(command=full_cmd, stdout="\n".join(filter(None, combined_stdout)), stderr="\n".join(filter(None, combined_stderr)), return_code=res.return_code, execution_time=total_time)
        if op == '||' and res.return_code == 0:
            return ExecutionResult(command=full_cmd, stdout="\n".join(filter(None, combined_stdout)), stderr="\n".join(filter(None, combined_stderr)), return_code=0, execution_time=total_time)
    return ExecutionResult(command=full_cmd, stdout="\n".join(filter(None, combined_stdout)), stderr="\n".join(filter(None, combined_stderr)), return_code=0, execution_time=total_time)

async def shell_exec(command_str: str, timeout: int = 600, callback: Optional[Callable] = None,
                     user: str = "system") -> ExecutionResult:
    """Executes a command via the kali runner and enforces the whitelist. Supports optional streaming callback."""
    if not command_str:
        return ExecutionResult(command="", stdout="", stderr="Empty command", return_code=-1, execution_time=0.0)

    # ── COMMAND SUBSTITUTION EXPANSION: BLOCKED (P-AUDIT BYPASS-2) ──
    # $(...) and `...` are shell-language features that can inject arbitrary commands
    # AFTER validation has already passed — a validated string becomes
    # dangerous again after expansion.  The canonical gate requires structured
    # argv, not shell strings.  Any command containing $() or backticks is rejected here,
    # before any further processing.
    if re.search(r'\$\(([^)]+)\)', command_str) or '`' in command_str:
        return ExecutionResult(
            command=command_str, stdout="", return_code=-1, execution_time=0.0,
            stderr="[SECURITY] Command substitution $(...) or backticks `...` is not permitted through "
                   "the canonical execution path. Use individual tool calls instead.",
        )


    # ── MCP FUNCTION CALL CONVERTER ──
    # Convert AI-generated MCP function calls (run_foo('arg', kwarg='val')) to shell commands
    _mcp_call = re.match(r'^run_(\w+)\((.+)\)(\s*(?:[12]?[>&]|\|).*)?$', command_str.strip())
    if _mcp_call:
        _tool = _mcp_call.group(1)
        _args_str = _mcp_call.group(2)
        _suffix = _mcp_call.group(3) or ""  # shell redirect like > file or | cmd
        # Map MCP tool names to shell tool names
        _tool_map = {
            "find": "find", "file": "file", "tshark": "tshark", "ls": "ls", "cat": "cat",
            "head": "head", "grep": "grep", "hashcat": "hashcat", "john": "john",
            "nmap": "nmap", "strings": "strings", "exiftool": "exiftool",
            "curl": "curl", "wget": "wget", "python3": "python3", "python": "python",
            "socat": "socat", "nc": "nc", "ncat": "ncat",
            "nuclei": "nuclei", "whatweb": "whatweb", "wpscan": "wpscan",
            "sqlmap": "sqlmap", "hydra": "hydra", "gobuster": "gobuster", "dirb": "dirb",
            "ffuf": "ffuf", "wfuzz": "wfuzz",
            "whois": "whois", "dig": "dig", "host": "host", "nslookup": "nslookup",
            "ping": "ping", "traceroute": "traceroute", "arp-scan": "arp-scan",
            "openssl": "openssl", "ssh": "ssh", "sshpass": "sshpass",
            "tcpdump": "tcpdump", "binwalk": "binwalk",
            "objdump": "objdump", "readelf": "readelf",
            "base64": "base64", "md5sum": "md5sum", "sha256sum": "sha256sum",
            "awk": "awk", "sed": "sed", "echo": "echo",
            "sort": "sort", "uniq": "uniq", "wc": "wc", "cut": "cut", "tr": "tr",
            "xargs": "xargs", "printf": "printf",
            "unzip": "unzip", "xxd": "xxd", "tar": "tar", "gzip": "gzip",
            "objdump": "objdump", "readelf": "readelf",
            "sha1sum": "sha1sum",
            "iw": "iw", "iwconfig": "iwconfig", "iwlist": "iwlist",
            "airmon_ng": "airmon-ng", "airodump_ng": "airodump-ng",
            "aireplay_ng": "aireplay-ng", "aircrack_ng": "aircrack-ng",
            "hcxpcapngtool": "hcxpcapngtool", "hcxdumptool": "hcxdumptool",
            "tcpdump": "tcpdump", "macchanger": "macchanger",
            "wifite": "wifite", "bettercap": "bettercap",
            "kismet": "kismet", "mdk3": "mdk3", "mdk4": "mdk4",
            "reaver": "reaver", "bully": "bully", "wash": "wash",
        }
        _shell_tool = _tool_map.get(_tool, _tool)
        # Parse positional and keyword arguments (supports single AND double quotes)
        _args = []
        _re_kwarg = re.compile(r"""(\w+)\s*=\s*(?:'([^']*)'|"([^"]*)")""")
        _re_arg = re.compile(r"""(?:'([^']*)'|"([^"]*)")""")
        _kwargs = {}
        # Comma-split respecting both single and double quoted strings
        _parts = re.findall(r"""(?:'[^']*'|"[^"]*"|\S)+""", _args_str)
        for _p in _parts:
            _p = _p.strip().rstrip(",")
            _km = _re_kwarg.match(_p)
            if _km:
                _kwargs[_km.group(1)] = _km.group(2) if _km.group(2) is not None else _km.group(3)
            else:
                _am = _re_arg.match(_p)
                if _am:
                    _args.append(_am.group(1) if _am.group(1) is not None else _am.group(2))
        # Build shell command based on tool (ignore output_file kwarg — it's not a real flag)
        if _tool == "find":
            _cmd_parts = ["find"]
            if _args:
                _cmd_parts.append(_args[0])
            if "pattern" in _kwargs:
                _cmd_parts += ["-name", _kwargs["pattern"]]
            if "type" in _kwargs:
                _cmd_parts += ["-type", _kwargs["type"]]
            command_str = shlex.join(_cmd_parts)
        elif _tool == "tshark":
            _cmd_parts = ["tshark", "-r"]
            if _args:
                _cmd_parts.append(_args[0])
            if "display_filter" in _kwargs:
                _cmd_parts += ["-Y", _kwargs["display_filter"]]
            if "fields" in _kwargs:
                for _f in _kwargs["fields"].split(","):
                    _cmd_parts += ["-T", "fields", "-e", _f.strip()]
            command_str = shlex.join(_cmd_parts)
        elif _tool == "head":
            _n = _kwargs.get("lines", "20")
            command_str = f"head -n {shlex.quote(str(_n))} {shlex.quote(_args[0]) if _args else ''}"
        elif _tool == "grep":
            _pat = _kwargs.get("pattern", _args[0] if _args else "")
            _fp = _kwargs.get("filepath", _args[1] if len(_args) > 1 else "")
            command_str = f"grep -i {shlex.quote(_pat)} {shlex.quote(_fp) if _fp else ''}"
        elif _tool in ("ls",):
            _path = _kwargs.get("path", _args[0] if _args else ".")
            command_str = f"ls -la {shlex.quote(_path)}"
        elif _tool in ("cat", "file"):
            _fp = _args[0] if _args else _kwargs.get("filepath", "")
            command_str = f"{_tool} {shlex.quote(_fp) if _fp else ''}"
        elif _tool in ("hashcat", "john"):
            _flags = _args[0] if _args else ""
            command_str = f"{_shell_tool} {_flags}"
        else:
            # Build shell command: emit keyword args as flags, then positional args
            _flag_parts = []
            # Map well-known keyword names to their shell flag equivalents
            _known_flag_kwargs = {"flags", "options", "scan_type", "severity", "method"}
            for _kw_name, _kw_val in _kwargs.items():
                if _kw_name in ("output_file",):  # skip non-shell kwargs
                    continue
                if _kw_name in _known_flag_kwargs:
                    # Value is already a set of flags like "-sV -T4"; split and add directly
                    _flag_parts.extend(shlex.split(_kw_val))
                elif _kw_name == "target":
                    # Target is a positional arg, append it at the end
                    _args.append(_kw_val)
                else:
                    # Unknown kwarg: emit as --name value
                    _flag_parts.extend([f"--{_kw_name}", _kw_val])
            _all = [_shell_tool] + _flag_parts + [shlex.quote(a) for a in _args]
            command_str = " ".join(_all)
        # Re-append shell suffix (stdout redirect > or pipe |) after the converted command
        # Stderr redirects (2>/dev/null, 2>&1) are not supported by create_subprocess_exec — drop them
        if _suffix:
            _suffix_clean = _suffix.strip()
            if _suffix_clean.startswith(('>', '|')):
                command_str = command_str + " " + _suffix_clean

    # ── AUTO-FIX: SSH StrictHostKeyChecking BEFORE verifier ──
    # Verifier blocks SSH without -o StrictHostKeyChecking=no; fix it first so verifier passes.
    if "sshpass" in command_str and "StrictHostKeyChecking" not in command_str:
        command_str = command_str.replace("ssh ", "ssh -o StrictHostKeyChecking=no ", 1)

    # ── STRIP STDERR REDIRECTS (2>/dev/null, 2>&1) ──
    # These only work in a shell; create_subprocess_exec passes them as literal args.
    # Handle both "2>/dev/null" and "2> /dev/null" forms.
    command_str = re.sub(r'\s+2[>]+\s*\S+', '', command_str)
    command_str = re.sub(r'\s+2>&\d', '', command_str)
    command_str = re.sub(r'\s+[12]?>\s*/dev/null\b', '', command_str)

    # ── SHELL REDIRECT HANDLER (> file, >> file) ──
    # Strip trailing redirect, execute core command, write stdout to file.
    # Only applies to non-SSH commands (SSH commands shouldn't have local redirects).
    if "sshpass" not in command_str and not re.match(r'^ssh[\s]', command_str):
        _rd = re.match(r'^(.*?)\s*(?<![12])(>>?)\s*(\S+)\s*$', command_str)
        if _rd:
            core_cmd = _rd.group(1).strip()
            redirect_op = _rd.group(2)
            redirect_file = _rd.group(3)
            from app.core.paths import check_operation, SafePathError
            try:
                safe_redirect = check_operation(redirect_file, "write")
            except SafePathError as e:
                return ExecutionResult(command=command_str, stdout="", stderr=f"Redirect denied by SafePath: {e}", return_code=-1, execution_time=0.0)
            res = await shell_exec(core_cmd, timeout=timeout, callback=callback)
            if res.return_code == 0 and res.stdout:
                try:
                    with open(safe_redirect, 'a' if redirect_op == '>>' else 'w') as f:
                        f.write(res.stdout)
                except Exception as e:
                    return ExecutionResult(command=command_str, stdout=res.stdout, stderr=f"Redirect write failed: {e}", return_code=-1, execution_time=res.execution_time)
            return res

    # TCP interact prefix: route through canonical ExecGate native handler (no python3 / run_kali_tool bypass)
    if command_str.startswith("tcp_interact "):
        try:
            tcp_parts = shlex.split(command_str)
        except Exception as e:
            return ExecutionResult(command=command_str, stdout="", stderr=f"tcp_interact parse error: {e}", return_code=-1, execution_time=0.0)
        if len(tcp_parts) >= 4:
            host = tcp_parts[1]
            port_s = tcp_parts[2]
            steps_raw = tcp_parts[3]
            t = int(tcp_parts[4]) if len(tcp_parts) > 4 else 10
            tcp_argv = ["tcp_interact", host, port_s, "--steps", steps_raw, "--timeout", str(t)]
            try:
                result = await exec_gate(
                    ExecRequest(
                        argv=tcp_argv,
                        source="planner",
                        user=user,
                        target=get_mission_target() or host,
                        timeout=t * 4,
                    )
                )
            except GateDenied as e:
                return ExecutionResult(command=command_str, stdout="", stderr=f"[GATE] {e}", return_code=-2, execution_time=0.0)
            return ExecutionResult(
                command=command_str,
                stdout=result.get("output", ""),
                stderr=result.get("stderr", ""),
                return_code=result.get("returncode", -1),
                execution_time=result.get("elapsed", 0.0),
            )

    # SSH commands: treat as single remote command, skip local pipe/chain parsing
    is_ssh = "sshpass" in command_str or re.match(r'^ssh[\s]', command_str)

    if not is_ssh:
        _chain = _split_chain(command_str)
        if len(_chain) > 1:
            return await _execute_chain(_chain, command_str, timeout, callback)

        if " | " in command_str:
            parts_list = [p.strip() for p in command_str.split(" | ")]
            # Full ExecGate validation of EVERY segment happens inside
            # _run_pipeline — no pre-filter here that could be weaker.
            return await _run_pipeline(
                parts_list, timeout, callback,
                user=user, target=get_mission_target() or "",
            )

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

    # Alias run_* commands to their real tool equivalents
    _RUN_ALIASES = {
        "run_nmap": "nmap",
        "run_feroxbuster": "feroxbuster",
        "run_httpx": "httpx",
        "run_dirsearch": "dirsearch",
        "run_katana": "katana",
        "run_tshark": "tshark",
        "run_strings": "strings",
        "run_hashcat": "hashcat",
        "run_john": "john",
        "run_file": "file",
        "run_ls": "ls",
        "run_cat": "cat",
        "run_grep": "grep",
        "run_find": "find",
        "run_head": "head",
        "run_exiftool": "exiftool",
        "run_binwalk": "binwalk",
        "run_objdump": "objdump",
        "run_readelf": "readelf",
        "run_base64": "base64",
        "run_sha256sum": "sha256sum",
        "run_md5sum": "md5sum",
        "run_curl": "curl",
        "run_wget": "wget",
        "run_python3": "python3",
        "run_unzip": "unzip",
        "run_xxd": "xxd",
        "run_iw": "iw",
        "run_iwconfig": "iwconfig",
        "run_iwlist": "iwlist",
        "run_airmon_ng": "airmon-ng",
        "run_airodump_ng": "airodump-ng",
        "run_aireplay_ng": "aireplay-ng",
        "run_aircrack_ng": "aircrack-ng",
        "run_hcxpcapngtool": "hcxpcapngtool",
        "run_hcxdumptool": "hcxdumptool",
        "run_tcpdump": "tcpdump",
        "run_macchanger": "macchanger",
        "run_wifite": "wifite",
        "run_bettercap": "bettercap",
        "run_kismet": "kismet",
        "run_mdk3": "mdk3",
        "run_mdk4": "mdk4",
        "run_reaver": "reaver",
        "run_bully": "bully",
        "run_wash": "wash",
    }
    if base_cmd in _RUN_ALIASES:
        parts[0] = _RUN_ALIASES[base_cmd]
        command_str = shlex.join(parts)
        base_cmd = parts[0].lower()
    
    # Interpreters are banned entirely: no `python3 ...` (including skill
    # scripts), no shell interpreters. Anything needing one must route
    # through the typed execution gate instead.
    actual_cmd = base_cmd
    if base_cmd == "sudo" and len(parts) > 1:
        actual_cmd = parts[1].lower()
        if actual_cmd == "-S" and len(parts) > 2:
            actual_cmd = parts[2].lower()

    _INTERPRETERS = {"python3", "python", "bash", "sh", "zsh", "dash", "perl", "node"}
    if actual_cmd in _INTERPRETERS:
        return ExecutionResult(
            command=command_str,
            stdout="",
            stderr=f"Interpreter '{actual_cmd}' is not allowed by security policy.",
            return_code=-1,
            execution_time=0.0
        )

    if actual_cmd not in ALLOWED_COMMANDS:
        return ExecutionResult(
            command=command_str,
            stdout="",
            stderr=f"Command '{actual_cmd}' is not allowed by basic security policy.",
            return_code=-1,
            execution_time=0.0
        )

    # Reject unsafe remote sudo forms before any execution (fail closed; never silently downgrade).
    from app.core.secret_redaction import redact_all_credentials
    _has_inline_p, _remote_idx, _remote_cmd = _extract_remote_cmd_info(parts)
    if _contains_embedded_sudo_password(_remote_cmd):
        if callback:
            await callback("[GATE] Embedded sudo password in remote command string rejected.\n")
        return ExecutionResult(
            command=redact_all_credentials(command_str),
            stdout="",
            stderr="[GATE] Embedded sudo password in remote SSH command is prohibited; supply sudo credentials out-of-band.",
            return_code=-2,
            execution_time=0.0,
        )
    if _has_inline_p and _remote_cmd_invokes_sudo(_remote_cmd):
        if callback:
            await callback("[GATE] Legacy inline sshpass -p cannot be combined with remote sudo.\n")
        return ExecutionResult(
            command=redact_all_credentials(command_str),
            stdout="",
            stderr="[GATE] Legacy inline 'sshpass -p' cannot be combined with remote sudo; use structured SSH and sudo credential transport.",
            return_code=-2,
            execution_time=0.0,
        )

    # Auto-install missing tools
    from app.services.tool_installer import check_and_install
    _tool_to_check = parts[0].lower()
    if _tool_to_check in ("sudo",):
        _tool_to_check = parts[1].lower() if len(parts) > 1 else _tool_to_check
    if not await check_and_install(_tool_to_check):
        if callback:
            await callback(f"[INSTALL] Tool '{_tool_to_check}' not available and could not be installed.\n")

    # Chain-of-Verification: validate command before execution
    from app.nexus.verifier import verify_command
    _valid, _reason = verify_command(command_str, get_mission_target())
    if not _valid:
        if callback:
            await callback(f"[VERIFIER] Command rejected: {_reason}\n")
        return ExecutionResult(
            command=command_str,
            stdout="",
            stderr=f"[VERIFIER] {_reason}",
            return_code=-2,
            execution_time=0.0,
        )

    # ── HITL + EXECUTION via canonical ExecGate (P-AUDIT BYPASS-1 fix) ──
    # ValidationGate.evaluate is REMOVED — ExecGate is now the single
    # authority for risk classification, HITL, audit, and physical execution.
    # sudo_store is retained for credential retrieval only (not for gate decisions).
    from app.nexus.enterprise.gate import sudo_store, ssh_store
    start_time = time.time()

    # ── EXECUTION PHASE ──
    # If container isolation is enabled, run in the mission container.
    # exec_in_container now accepts structured argv (not a raw shell string).
    _is_container_iso = (
        CONTAINER_ENABLED
        or os.environ.get("AEGISCORE_CONTAINER_ISOLATION", "").lower() in ("1", "true", "yes")
        or os.environ.get("HEXSTRIKE_CONTAINER_ISOLATION", "").lower() in ("1", "true", "yes")
    )
    if _is_container_iso:
        container_id = get_mission_container()
        if not container_id:
            raise RuntimeError(
                "CONTAINER_ISOLATION is enabled but no active mission container is bound. "
                "Refusing silent fallback to unisolated host execution."
            )
        if callback:
            await callback(f"[CONTAINER] Executing in isolated container {container_id[:12]}...\n")
        from app.services.container_runner import exec_in_container
        start = time.time()
        container_result = await exec_in_container(
            container_id, parts, timeout=timeout, callback=callback
        )
        elapsed = round(time.time() - start, 2)
        return ExecutionResult(
            command=command_str,
            stdout=container_result.get("stdout", ""),
            stderr=container_result.get("stderr", ""),
            return_code=container_result.get("return_code", -1),
            execution_time=elapsed,
        )

    # SSH commands have a shorter timeout (30s) to prevent hanging
    if "sshpass" in command_str and timeout > 30:
        timeout = 30
        if callback:
            await callback(f"[SSH] Setting timeout to 30s.\n")

    # Handle explicit 'sudo' commands
    # NOTE: This system has the no-new-privs flag — sudo will NEVER work locally.
    from app.core.secret_redaction import redact_all_credentials
    from app.core.tenant_context import get_current_tenant_context
    from app.services.subprocess_runner import SUDO_TOOLS

    _ambient_ctx = get_current_tenant_context()
    _cred_org_id = _ambient_ctx.organization_id if _ambient_ctx and _ambient_ctx.is_valid else None
    _cred_ws_id = _ambient_ctx.workspace_id if _ambient_ctx and _ambient_ctx.is_valid else None
    _cred_mission_id = get_mission_id()

    use_stdin = None
    use_sudo_pw = None
    _pending_remote_sudo_pw = None
    _is_remote_ssh_sudo = _is_ssh_command_parts(parts) and _remote_cmd_invokes_sudo(_remote_cmd) and not _has_inline_p
    exec_parts = parts
    if base_cmd == "sudo":
        _is_remote_sudo = "sshpass" in command_str or "ssh " in command_str
        if not _is_remote_sudo:
            if callback:
                await callback(f"[SUDO] sudo is NOT available on this system (no-new-privs flag). Run commands directly without sudo.\n")
            return ExecutionResult(
                command=redact_all_credentials(command_str),
                stdout="",
                stderr="[SUDO] sudo is not available on this system due to the no-new-privileges security flag. Run the command directly without 'sudo' prefix.",
                return_code=-1,
                execution_time=0.0,
            )
        _sudo_pw = sudo_store.consume_cached_password(
            user=user,
            organization_id=_cred_org_id,
            workspace_id=_cred_ws_id,
            mission_id=_cred_mission_id,
        )
        if _sudo_pw:
            use_stdin = _sudo_pw + "\n"
            _sudo_pw = None
            if "-S" not in parts:
                parts.insert(1, "-S")
    elif _is_remote_ssh_sudo:
        _pre_sudo_pw = sudo_store.consume_cached_password(
            user=user,
            organization_id=_cred_org_id,
            workspace_id=_cred_ws_id,
            mission_id=_cred_mission_id,
        )
        if _pre_sudo_pw:
            try:
                exec_parts = _strip_ssh_tty_and_ensure_sudo_s(parts, wrap_sshpass=False)
                use_sudo_pw = _pre_sudo_pw
            except GateDenied as e:
                sudo_store.clear_scope(
                    user=user,
                    organization_id=_cred_org_id,
                    workspace_id=_cred_ws_id,
                    mission_id=_cred_mission_id,
                )
                return ExecutionResult(
                    command=redact_all_credentials(command_str),
                    stdout="",
                    stderr=f"[GATE] {e}",
                    return_code=-2,
                    execution_time=round(time.time() - start_time, 2),
                )
            finally:
                _pre_sudo_pw = None

    # ── Canonical ExecGate: risk → policy → HITL → audit → execute ──
    # Build a callback adaptor: exec_gate emits (event_type, data); the
    # local streaming callback expects raw text chunks.
    _gate_cb = None
    if callback:
        async def _gate_cb(ev, data):
            if ev == "tool_output":
                await callback(data.get("output", ""))

    _init_exec_kw = {
        "argv": exec_parts,
        "source": "planner",
        "user": user,
        "target": get_mission_target() or "",
        "timeout": timeout,
        "stdin_input": use_stdin,
    }
    if use_sudo_pw is not None:
        _init_exec_kw["sudo_password"] = use_sudo_pw
    if _cred_mission_id is not None:
        _init_exec_kw["mission_id"] = _cred_mission_id

    try:
        result = await exec_gate(
            ExecRequest(**_init_exec_kw),
            callback=_gate_cb,
        )
    except GateDenied as e:
        use_sudo_pw = None
        if base_cmd == "sudo" or _is_remote_ssh_sudo:
            sudo_store.clear_scope(
                user=user,
                organization_id=_cred_org_id,
                workspace_id=_cred_ws_id,
                mission_id=_cred_mission_id,
            )
        return ExecutionResult(
            command=redact_all_credentials(command_str), stdout="",
            stderr=f"[GATE] {e}",
            return_code=-2,
            execution_time=round(time.time() - start_time, 2),
        )
    except BaseException:
        use_sudo_pw = None
        if base_cmd == "sudo" or _is_remote_ssh_sudo:
            sudo_store.clear_scope(
                user=user,
                organization_id=_cred_org_id,
                workspace_id=_cred_ws_id,
                mission_id=_cred_mission_id,
            )
        raise
    finally:
        use_stdin = None
        if base_cmd == "sudo":
            sudo_store.clear_scope(
                user=user,
                organization_id=_cred_org_id,
                workspace_id=_cred_ws_id,
                mission_id=_cred_mission_id,
            )

    _pending_remote_sudo_pw = use_sudo_pw
    use_sudo_pw = None

    output_text = result.get("output", "")
    stderr_text = result.get("stderr", "")
    combined_output = output_text + stderr_text

    # SSH authentication retry + remote sudo stdin retry with isolated channels
    import re as _re
    _ssh_prompt = _re.search(r"([a-zA-Z0-9_.-]+)@([a-zA-Z0-9_.-]+)'s password:", combined_output)
    _active_ssh_pass = None
    _ssh_user = None
    _ssh_host = None
    _ssh_argv = None
    _retry_sudo_pw = None
    _sudo_retry_argv = None
    _needs_sudo = False
    _did_remote_sudo_retry = False

    try:
        if _ssh_prompt and "ssh" in command_str and "sshpass" not in command_str:
            _ssh_user = _ssh_prompt.group(1)
            _ssh_host = _ssh_prompt.group(2)
            if callback:
                await callback(f"[SSH] Password required for {_ssh_user}@{_ssh_host}. Requesting from UI...\n")
            try:
                _active_ssh_pass = await ssh_store.request_credentials(
                    _ssh_host,
                    22,
                    _ssh_user,
                    f"SSH: {_ssh_user}@{_ssh_host}",
                    user=user,
                    organization_id=_cred_org_id,
                    workspace_id=_cred_ws_id,
                    mission_id=_cred_mission_id,
                    one_time=True,
                )
                if _active_ssh_pass and "ssh " in command_str:
                    _ssh_argv = ["sshpass"] + list(exec_parts)
                    if callback:
                        await callback("[SSH] Retrying with password...\n")
                    _ssh_retry_kw = {
                        "argv": _ssh_argv,
                        "source": "planner:ssh-retry",
                        "user": user,
                        "target": get_mission_target() or "",
                        "timeout": timeout,
                        "ssh_password": _active_ssh_pass,
                        "mission_id": _cred_mission_id,
                    }
                    if _pending_remote_sudo_pw is not None:
                        _ssh_retry_kw["sudo_password"] = _pending_remote_sudo_pw
                    # skip_hitl=True: original command was already approved above.
                    try:
                        result = await exec_gate(
                            ExecRequest(**_ssh_retry_kw),
                            callback=_gate_cb, skip_hitl=True,
                        )
                    except GateDenied as _e:
                        result = {"output": f"[GATE] {_e}", "stderr": "", "returncode": -2, "status": "denied"}
                    output_text = result.get("output", "")
                    stderr_text = result.get("stderr", "")
                    combined_output = output_text + stderr_text
                    if result.get("returncode") == 5 or "permission denied" in combined_output.lower():
                        _active_ssh_pass = None
            finally:
                _ssh_argv = None
                _pending_remote_sudo_pw = None
                ssh_store.clear_credentials(
                    host=_ssh_host,
                    port=22,
                    target_username=_ssh_user,
                    user=user,
                    organization_id=_cred_org_id,
                    workspace_id=_cred_ws_id,
                    mission_id=_cred_mission_id,
                )
        else:
            _pending_remote_sudo_pw = None

        # Remote sudo via SSH: transport password out-of-band on SSH stdin (`sudo -S`),
        # completely separate from `sshpass -d <fd>` and never inside remote command strings.
        _needs_sudo = any(
            x in combined_output.lower()
            for x in ["no tty present", "askpass program", "sudo: a password is required", "terminal is required"]
        )
        if _needs_sudo and _is_remote_ssh_sudo:
            if callback:
                await callback("[SSH] Remote sudo password required. Requesting out-of-band credential...\n")
            _retry_sudo_pw = await sudo_store.request_password(
                f"Remote sudo authentication on {get_mission_target() or 'target'}",
                user=user,
                organization_id=_cred_org_id,
                workspace_id=_cred_ws_id,
                mission_id=_cred_mission_id,
                one_time=True,
            )
            if _retry_sudo_pw:
                _did_remote_sudo_retry = True
                if callback:
                    await callback("[SSH] Retrying remote sudo via stdin transport (`sudo -S`)...\n")
                try:
                    _sudo_retry_argv = _strip_ssh_tty_and_ensure_sudo_s(
                        parts,
                        wrap_sshpass=(_active_ssh_pass is not None),
                    )
                    _sudo_retry_kw = {
                        "argv": _sudo_retry_argv,
                        "source": "planner:sudo-retry",
                        "user": user,
                        "target": get_mission_target() or "",
                        "timeout": timeout,
                        "sudo_password": _retry_sudo_pw,
                        "mission_id": _cred_mission_id,
                    }
                    if _active_ssh_pass is not None:
                        _sudo_retry_kw["ssh_password"] = _active_ssh_pass
                    result = await exec_gate(
                        ExecRequest(**_sudo_retry_kw),
                        callback=_gate_cb,
                        skip_hitl=True,
                    )
                except GateDenied as _e:
                    result = {"output": f"[GATE] {_e}", "stderr": "", "returncode": -2, "status": "denied"}
                output_text = result.get("output", "")
                stderr_text = result.get("stderr", "")
                combined_output = output_text + stderr_text
        elif not _did_remote_sudo_retry and (
            "password is required" in combined_output.lower() or "no new privileges" in combined_output.lower()
        ):
            if callback:
                await callback("[SUDO] Local privilege escalation via sudo is disabled by security policy.\n")
    finally:
        _active_ssh_pass = None
        _pending_remote_sudo_pw = None
        use_sudo_pw = None
        _retry_sudo_pw = None
        _sudo_retry_argv = None
        _ssh_argv = None
        if _ssh_host and _ssh_user:
            ssh_store.clear_credentials(
                host=_ssh_host,
                port=22,
                target_username=_ssh_user,
                user=user,
                organization_id=_cred_org_id,
                workspace_id=_cred_ws_id,
                mission_id=_cred_mission_id,
            )
        if base_cmd == "sudo" or _is_remote_ssh_sudo or _needs_sudo:
            sudo_store.clear_scope(
                user=user,
                organization_id=_cred_org_id,
                workspace_id=_cred_ws_id,
                mission_id=_cred_mission_id,
            )


    end_time = time.time()
    
    ret_code = result.get("returncode", -1)
    if result.get("status") == "timeout":
        ret_code = -1

    # Smart Error Recovery — classify failures and provide next-step suggestions
    if ret_code != 0:
        try:
            recovery = handle_command_failure(
                tool=base_cmd,
                error_message=output_text + stderr_text,
                params={"timeout": timeout},
                attempt_count=1,
            )
            recovery_suggestion = recovery.get("message", "")
            if recovery.get("alternative_tool"):
                recovery_suggestion += f"\n[RECOVERY] Alternative tool: {recovery['alternative_tool']}"
            if recovery.get("adjusted_params"):
                recovery_suggestion += f"\n[RECOVERY] Try adjusted params: {recovery['adjusted_params']}"
            if recovery.get("retry_delay"):
                recovery_suggestion += f"\n[RECOVERY] Retry after {recovery['retry_delay']:.0f}s delay"
            if recovery_suggestion and callback:
                await callback(f"[ERROR_RECOVERY] {recovery_suggestion}\n")
            stderr_text = stderr_text + f"\n--- Error Recovery ---\n{recovery_suggestion}"
        except Exception:
            pass
        
    return ExecutionResult(
        command=redact_all_credentials(command_str),
        stdout=output_text if ret_code == 0 else "",
        stderr=output_text if ret_code != 0 else "",
        return_code=ret_code,
        execution_time=round(end_time - start_time, 2)
    )

async def _run_pipeline(commands: list, timeout: int, callback: Optional[Callable] = None,
                        *, user: str = "system", target: str = "") -> ExecutionResult:
    """Execute a pipeline of commands using create_subprocess_exec (no shell).

    INVARIANT 2: every executable in a pipeline passes ExecGate independently.
    All segments are validated BEFORE any process is spawned. If any segment is
    rejected, the entire pipeline is denied without executing anything.
    """
    start_time = time.time()
    cmd_str_all = " | ".join(commands)

    # ── Pre-validate every segment through ExecGate ──
    validated_parts_list: list = []
    for i, cmd_str in enumerate(commands):
        try:
            _seg_parts = shlex.split(cmd_str)
        except Exception as e:
            return ExecutionResult(command=cmd_str_all, stdout="",
                                   stderr=f"[GATE] Pipeline parse error segment {i}: {e}",
                                   return_code=-1, execution_time=0.0)
        if not _seg_parts:
            continue
        try:
            validate_exec_request(ExecRequest(
                argv=_seg_parts, source="planner:pipeline",
                user=user, target=target,
            ))
        except GateDenied as _e:
            return ExecutionResult(
                command=cmd_str_all, stdout="",
                stderr=f"[GATE] Pipeline segment {i} ({_seg_parts[0]!r}): {_e}",
                return_code=-2, execution_time=0.0,
            )
        validated_parts_list.append(_seg_parts)

    if not validated_parts_list:
        return ExecutionResult(command=cmd_str_all, stdout="", stderr="No pipeline segments",
                               return_code=-1, execution_time=0.0)

    processes = []
    pipe_w_fds = []  # keep write fds open until child starts

    for i, parts in enumerate(validated_parts_list):
        is_last = i == len(validated_parts_list) - 1

        stdin_fd = None
        stdout_fd = asyncio.subprocess.PIPE

        if i > 0 and pipe_w_fds:
            stdin_fd = pipe_w_fds[-1]

        if not is_last:
            r_fd, w_fd = os.pipe()
            pipe_w_fds.append(r_fd)
            stdout_fd = w_fd

        stderr_dest = asyncio.subprocess.DEVNULL if not is_last else asyncio.subprocess.PIPE
        proc = await asyncio.create_subprocess_exec(
            *parts, stdin=stdin_fd, stdout=stdout_fd, stderr=stderr_dest,
            env=_child_env(os.environ.copy()),
        )
        processes.append(proc)
        if not is_last:
            os.close(stdout_fd)  # parent closes write end; child holds it

    # Close all read-end fds now that all children have started
    for fd in pipe_w_fds:
        try: os.close(fd)
        except: pass

    if not processes:
        return ExecutionResult(command=cmd_str_all, stdout="", stderr="No commands to execute", return_code=-1, execution_time=0.0)

    stdout_chunks = []
    stderr_chunks = []

    async def read_stream(stream, collection):
        while True:
            chunk = await stream.read(4096)
            if not chunk:
                break
            decoded = chunk.decode(errors="replace")
            collection.append(decoded)
            if callback:
                await callback(decoded)

    last_proc = processes[-1]
    try:
        await asyncio.wait_for(
            asyncio.gather(
                read_stream(last_proc.stdout, stdout_chunks),
                read_stream(last_proc.stderr, stderr_chunks),
            ),
            timeout=timeout,
        )
        for p in processes:
            await p.wait()
    except asyncio.TimeoutError:
        for p in processes:
            p.kill()
        return ExecutionResult(
            command=cmd_str_all, stdout="".join(stdout_chunks),
            stderr="TIMEOUT", return_code=-1, execution_time=round(time.time() - start_time, 2),
        )

    ret_code = last_proc.returncode if last_proc else 0
    return ExecutionResult(
        command=cmd_str_all, stdout="".join(stdout_chunks),
        stderr="".join(stderr_chunks), return_code=ret_code if ret_code is not None else -1,
        execution_time=round(time.time() - start_time, 2),
    )


def _is_ssh_command_parts(parts: list) -> bool:
    return bool(parts) and parts[0].lower() in ("ssh", "sshpass")


def _extract_remote_cmd_info(parts: list) -> tuple:
    """Return ``(has_inline_sshpass_p, remote_start_idx_in_parts, remote_cmd)``."""
    if not _is_ssh_command_parts(parts):
        return False, None, ""
    has_inline_p = False
    i = 1
    if parts[0].lower() == "sshpass":
        while i < len(parts):
            tok = parts[i]
            if tok in ("-p", "--password"):
                has_inline_p = True
                i += 2
                continue
            if (tok.startswith("-p") and len(tok) > 2) or tok.startswith("--password="):
                has_inline_p = True
                i += 1
                continue
            break
        if i >= len(parts) or parts[i] != "ssh":
            return has_inline_p, None, ""
        i += 1  # step past "ssh"
    _ssh_val_flags = {"-p", "-o", "-i", "-L", "-R", "-D", "-W"}
    while i < len(parts):
        tok = parts[i]
        if tok in _ssh_val_flags:
            i += 2
            continue
        if tok.startswith("-") and tok != "-":
            i += 1
            continue
        # First positional is destination host (`user@host`)
        remote_idx = i + 1
        return has_inline_p, remote_idx, " ".join(parts[remote_idx:]) if remote_idx < len(parts) else ""
    return has_inline_p, None, ""


def _strip_ssh_tty_and_ensure_sudo_s(parts: list, *, wrap_sshpass: bool = False) -> list:
    """Build SSH argv for out-of-band `sudo -S` stdin transport without any secret in argv."""
    from app.core.exec_gate import _validate_and_prepare_remote_sudo_command

    out = []
    i = 0
    if parts and parts[0].lower() == "sshpass":
        out.append("sshpass")
        i = 1
        while i < len(parts):
            if parts[i] == "ssh":
                break
            out.append(parts[i])
            i += 1
    elif wrap_sshpass:
        out.append("sshpass")

    if i >= len(parts) or parts[i] != "ssh":
        return list(parts)
    out.append("ssh")
    i += 1

    _ssh_val_flags = {"-p", "-o", "-i", "-L", "-R", "-D", "-W"}
    remote_idx = None
    while i < len(parts):
        tok = parts[i]
        if tok in _ssh_val_flags:
            out.append(tok)
            if i + 1 < len(parts):
                out.append(parts[i + 1])
            i += 2
            continue
        if tok in ("-t", "-tt"):
            i += 1
            continue
        if tok.startswith("-") and tok != "-":
            out.append(tok)
            i += 1
            continue
        out.append(tok)  # destination
        remote_idx = i + 1
        break

    if remote_idx is not None and remote_idx < len(parts):
        remote_cmd = " ".join(parts[remote_idx:])
        out.append(_validate_and_prepare_remote_sudo_command(remote_cmd))
    return out


# Compatibility alias for shell_exec
execute_command = shell_exec


