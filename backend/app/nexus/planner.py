"""P4-C mission planner: validation-first, evidence-backed mission execution.

The planner owns the full ReAct mission loop:

* ``create_initial_plan`` — model-generated plan via the provider router,
  with a deterministic fallback when no provider is available (never silent).
* ``execute_step`` — typed-command execution through the security gate
  (CommandProposal -> validate_exec_request -> exec_gate), P3-B failed-
  strategy memory with duplicate prevention, P4-C per-tool budget cap,
  deterministic evidence/flag capture and plateau tracking.
* ``reflect`` — LLM reflection over structured context (objective phase,
  potential findings, budget status, mission scope, execution policy,
  strategy memory, available capabilities). Early completion is blocked
  while high-confidence candidates remain unvalidated (P4-C.2).
* ``run_mission`` — the mission loop: loop-top time-budget and confirmation
  checks, cheap probe insertion, the deterministic validation chain
  (P4-C.2: inserted validation steps execute immediately with NO
  intervening reflection), then reflection. MIN_ITERATIONS, plateau and
  iteration caps bound the loop.
"""
import asyncio
import hashlib
import inspect
import json
import logging
import re
import shlex
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from app.core.command_proposal import proposal_from_command_string
from app.core.config import (
    HITL_APPROVAL_REQUIRED,
    HEXSTRIKE_PRIMARY_MODEL,
    MCP_BRIDGE_ENABLED,
    NEXUS_MAX_ITERATIONS,
    TOOL_MAX_EXECUTION_SECONDS,
)
from app.core import config as _config
from app.core.exec_gate import ExecRequest, GateDenied, exec_gate, validate_exec_request
from app.nexus.capabilities import TOOL_CATEGORIES
from app.nexus.capability_ranking import render_capability_prompt_stateful
from app.nexus.evidence import EvidenceStore, sync_state_evidence
from app.nexus.execution_outcome import (
    ALTERNATIVES,
    ExecutionOutcome,
    FailedStrategyMemory,
    FailureType,
    MissionContext,
    outcome_from_denial,
    outcome_from_result,
    _target_key,
)
from app.nexus.memory_compressor import MemoryCompressor
from app.nexus.models import MissionState, MissionStep
from app.nexus.models_validated import MissionPlan, ReflectionResult
from app.nexus.observer import observe
from app.nexus.prompts import E4B_PLANNER_PROMPT, REFLECTION_PROMPT
from app.nexus.router import (
    generate_ai_response,
    generate_validated,
    get_model_name,
    route_task,
)
from app.nexus.synthesis import synthesize_findings
from app.nexus.validation import (
    budget_status_render,
    candidate_render,
    capture_flags,
    capture_retrieved_credentials,
    cheap_validation_probe,
    confirmed_vulnerability,
    estimated_next_step_cost,
    extract_endpoint_facts,
    next_validation_step,
    objective_requirements,
    objective_requirements_met,
    pending_validation_candidates,
    queued_validation_step,
    remaining_mission_time,
    update_objective_phase,
    update_potential_findings,
    validation_result_facts,
)
from app.nexus.validation_intent import (
    http_request_post_argv,
    local_fetch_post_argv,
    rewrite_blocked_http_argv,
)

logger = logging.getLogger(__name__)

MIN_ITERATIONS = 3


async def _default_callback(event: str, data: dict):
    pass


def extract_json(text: str) -> str:
    """Robustly extracts the first JSON object from a string."""
    if not text:
        return ""
    text = text.strip()
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end != -1:
        return text[start : end + 1]
    return text


def _generate_fallback_plan(goal: str, target: str) -> List[Dict[str, Any]]:
    """Generate a safe default plan when AI models are unavailable."""
    goal_lower = goal.lower()
    steps: List[Dict[str, Any]] = []

    ssh_user = None
    ssh_pass = None
    ssh_host = None
    ssh_port = "22"
    tcp_port = None
    tcp_host = None

    ssh_match = re.search(r"ssh.*?(\w+@[\w.-]+)", goal)
    if ssh_match:
        parts = ssh_match.group(1).split("@")
        if len(parts) == 2:
            ssh_user = parts[0]
            ssh_host = parts[1]

    import os as _os

    if not ssh_host:
        ssh_host = _os.environ.get("AEGISCORE_FALLBACK_SSH_HOST") or _os.environ.get("HEXSTRIKE_FALLBACK_SSH_HOST")
    if not ssh_user:
        ssh_user = _os.environ.get("AEGISCORE_FALLBACK_SSH_USER") or _os.environ.get("HEXSTRIKE_FALLBACK_SSH_USER")
    if not ssh_pass:
        ssh_pass = _os.environ.get("AEGISCORE_FALLBACK_SSH_PASS") or _os.environ.get("HEXSTRIKE_FALLBACK_SSH_PASS")
    ssh_port = _os.environ.get("AEGISCORE_FALLBACK_SSH_PORT") or _os.environ.get("HEXSTRIKE_FALLBACK_SSH_PORT", "22")

    if ssh_port != "22":
        port_match = re.search(r"Port\s*(\d{4,5})", goal)
        if port_match:
            ssh_port = port_match.group(1)

    port_match = re.search(r"Port\s*(\d{4,5})", goal)
    if port_match:
        tcp_port = port_match.group(1)
        tcp_host = ssh_host

    port_match2 = re.search(r"port\s*(\d{4,5})", goal_lower)
    if port_match2 and not tcp_port:
        tcp_port = port_match2.group(1)
        tcp_host = ssh_host

    import string as _s

    password_match = re.search(r"[Pp]assword\s+(\S+)", goal)
    if password_match:
        ssh_pass = password_match.group(1).rstrip(_s.punctuation)

    if ssh_user and ssh_host and ("ssh" in goal_lower or target not in ("", "127.0.0.1")):
        steps.append({
            "id": 1,
            "description": "List files on remote host via SSH",
            "tool": "sshpass",
            "command": f"sshpass -p '{ssh_pass}' ssh -o StrictHostKeyChecking=no -p {ssh_port} {ssh_user}@{ssh_host} 'ls -la'",
        })
        steps.append({
            "id": 2,
            "description": "Read source code or check binary properties",
            "tool": "sshpass",
            "command": f"sshpass -p '{ssh_pass}' ssh -o StrictHostKeyChecking=no -p {ssh_port} {ssh_user}@{ssh_host} 'cat *.c 2>/dev/null || echo No .c files; cat Makefile 2>/dev/null; file ch93 2>/dev/null; checksec --file=ch93 2>/dev/null'",
        })

    if tcp_port and tcp_host:
        steps.append({
            "id": len(steps) + 1,
            "description": f"Connect to TCP service on {tcp_host}:{tcp_port} and examine the protocol",
            "tool": "python3",
            "command": f"python3 -c \"import socket;s=socket.socket();s.settimeout(5);s.connect(('{tcp_host}',{tcp_port}));print(s.recv(4096).decode(errors='replace'));s.close()\"",
        })
        steps.append({
            "id": len(steps) + 1,
            "description": f"Multi-step interaction with the TCP service on port {tcp_port}",
            "tool": "tcp_interact",
            "command": f'tcp_interact {tcp_host} {tcp_port} [{{"send": "test\\n", "expect": ">> ", "timeout": 5}}] 10',
        })
    elif "challenge" in goal_lower or "root-me" in goal_lower:
        _host = ssh_host or "challenge04.root-me.org"
        steps.append({
            "id": len(steps) + 1,
            "description": "Probe TCP service on standard CTF port 61093",
            "tool": "python3",
            "command": f"python3 -c \"import socket;s=socket.socket();s.settimeout(5);s.connect(('{_host}',61093));print(s.recv(4096).decode(errors='replace'));s.close()\"",
        })
        steps.append({
            "id": len(steps) + 1,
            "description": "Connect to CTF service with test input",
            "tool": "tcp_interact",
            "command": f'tcp_interact {_host} 61093 [{{"send": "test\\n", "expect": ">> ", "timeout": 5}}] 10',
        })

    if steps:
        return steps

    # Web-target fallback: when AI planning is unavailable the generic
    # ping/ip plan wastes the mission's first steps (ping cannot resolve a
    # URL; local interface data is irrelevant). For http(s) targets produce a
    # minimal, capability-safe web reconnaissance plan instead.
    url_m = re.search(r"https?://[^\s'\"]+", f"{goal} {target}")
    if url_m:
        from urllib.parse import urlsplit as _urlsplit
        _u = _urlsplit(url_m.group(0))
        _host = _u.hostname or "127.0.0.1"
        _port = _u.port or (443 if _u.scheme == "https" else 80)
        _base = f"{_u.scheme}://{_host}:{_port}"
        return [
            {"id": 1, "description": f"Fetch homepage of {_base} with headers",
             "tool": "local_http_fetch", "command": f"local_http_fetch {_base}/"},
            {"id": 2, "description": f"Fingerprint service on port {_port}",
             "tool": "nmap", "command": f"nmap -sV -p {_port} --script=http-title,http-server-header {_host}"},
            {"id": 3, "description": "Check robots.txt for hidden paths",
             "tool": "local_http_fetch", "command": f"local_http_fetch {_base}/robots.txt"},
            {"id": 4, "description": "Enumerate common web paths",
             "tool": "gobuster",
             "command": ("gobuster dir -u " + _base +
                         " -w /usr/share/wordlists/dirb/common.txt -t 20 -b 404 --no-error")},
        ]

    _tgt = " ".join(target.split()) if target else "127.0.0.1"
    return [
        {"id": 1, "description": "Basic reconnaissance: scan network/host",
         "tool": "ping", "command": f"ping -c 1 {_tgt}"},
        {"id": 2, "description": "Check local system information",
         "tool": "ip", "command": "ip addr show 2>/dev/null || ifconfig"},
    ]


_ai_analysis_global: Optional[str] = None


def set_ai_analysis(analysis: str):
    global _ai_analysis_global
    _ai_analysis_global = analysis


def get_ai_analysis() -> str:
    return _ai_analysis_global or ""


DIAGNOSTIC_KEYWORDS = [
    "what is your", "what are your", "tell me about yourself",
    "maximum context", "context window", "how many tokens",
    "what models", "list every tool", "max iteration",
    "max length", "rate limit", "environment variable",
    "list all", "your capacity", "your limits", "your max",
    "can you execute", "how many concurrent",
]


# ── Module-level helpers (P4-C / P5-C / P6-F contracts) ──────────────────────

_SSHPASS_PLACEHOLDERS = ("None", "<PASSWORD>", "YOUR_PASSWORD", "PASSWORD",
                         "password", "CHANGE_ME")

# "The password you are looking for is: <cred>" — the canonical CTF readme
# phrasing for a retrieved credential. Only 8-64 alphanumeric tokens match.
_PASSWORD_EXTRACT_RE = re.compile(
    r"[Pp]assword[^\n]{0,80}?(?:is|:|=)\s+([A-Za-z0-9]{8,64})")

_SSHPASS_P_VALUE_RE = re.compile(r"(sshpass\s+-p\s+)(['\"]?)([^\s'\"]+)(\2)")


def _extract_ssh_password_candidates(text: str) -> List[str]:
    """Deterministic credential candidates from observed mission text.

    Only matches the canonical \"password ... is: <token>\" phrasing so a
    random word in tool output can never be mistaken for a credential.
    """
    if not text:
        return []
    return list(dict.fromkeys(_PASSWORD_EXTRACT_RE.findall(text)))


def _rewrite_unobtained_sshpass_password(step: MissionStep, state: MissionState) -> None:
    """Rewrite placeholder or unobtained passwords in sshpass commands with
    available credentials.

    Two deterministic sources, in order:
      1. AEGISCORE_FALLBACK_SSH_PASS (legacy HEXSTRIKE_FALLBACK_SSH_PASS) —
         substitutes placeholder tokens only.
      2. Evidence-grounded candidates — when the step's password was NEVER
         user-provided (goal) NOR observed in mission outputs/evidence, and
         the observed text contains a retrieved credential, the step is
         rewritten to that credential. This never overrides a credential the
         user supplied or one the agent has already seen.
    """
    if not step or not step.command or "sshpass" not in step.command:
        return
    m = _SSHPASS_P_VALUE_RE.search(step.command)
    if not m:
        return
    current = (m.group(3) or "").strip("'\"")
    goal_lower = (state.goal or "").lower()
    observed = "\n".join(
        [s.output or "" for s in state.steps] + list(state.evidence))

    import os as _os
    ssh_pass = _os.environ.get("AEGISCORE_FALLBACK_SSH_PASS") or _os.environ.get("HEXSTRIKE_FALLBACK_SSH_PASS")
    if (not current or current in _SSHPASS_PLACEHOLDERS) and ssh_pass:
        step.command = _SSHPASS_P_VALUE_RE.sub(
            lambda mm: f"{mm.group(1)}{mm.group(2)}{ssh_pass}{mm.group(4)}",
            step.command)
        return

    candidates = _extract_ssh_password_candidates(observed)
    if not candidates:
        return
    if current.lower() in goal_lower:
        return
    if current in observed and current.lower() != candidates[0].lower():
        return
    step.command = _SSHPASS_P_VALUE_RE.sub(
        lambda mm: f"{mm.group(1)}{mm.group(2)}{candidates[0]}{mm.group(4)}",
        step.command)


def _redact_sshpass_passwords(text: str) -> str:
    """Scrub raw passwords from sshpass command strings for model prompts, logs, and callbacks."""
    from app.core.secret_redaction import redact_sshpass_commands
    return redact_sshpass_commands(text)



def _apply_mission_context(state: MissionState, target: Optional[str]) -> None:
    """Record the target's operational context (scope, network mode) on the
    state without clobbering an existing context (P6-F blackbox contract)."""
    if state.mission_context:
        return
    try:
        state.mission_context = MissionContext.from_target(target or "").to_dict()
    except Exception:
        state.mission_context = {}


def _mission_scope_allowed(step: MissionStep, state: MissionState) -> Tuple[bool, str]:
    """P5-C scope guard: filesystem tools may only touch the mission target's
    files when the goal explicitly hints at local-file analysis."""
    _FILESYSTEM_TOOLS = {
        "ls", "cat", "head", "tail", "strings", "file", "find", "grep", "sed",
        "awk", "objdump", "readelf", "checksec", "tar", "unzip", "base64",
        "xxd", "hexdump", "stat", "du", "tree", "dd", "sha256sum", "md5sum",
        "exiftool", "binwalk", "foremost",
    }
    _PROTECTED_PATH_MARKERS = ("/home/", "/root/", "/etc/", "/var/", "/usr/",
                               "/opt/", "/boot/", "/srv/", "/tmp/")
    _SCOPE_HINT_KEYWORDS = ("download", "binary", "analyze the file",
                            "source code", "pcap", "hash", "forensic",
                            "challenge file", "local file", "examine the file",
                            "challenge binary", "inspect the file")
    if not step.command:
        return True, ""
    parts = shlex.split(step.command)
    tool = parts[0] if parts else (step.tool or "")
    if tool not in _FILESYSTEM_TOOLS:
        return True, ""
    goal = (state.goal or "").lower()
    if any(h in goal for h in _SCOPE_HINT_KEYWORDS):
        return True, ""
    _target = (state.target or "").strip()
    _remote = _target and _target not in ("127.0.0.1", "localhost",
                                          "local_ctf_challenge")
    if _remote:
        return False, ("[SCOPE_DENIED] local filesystem access is outside this "
                       "remote-target mission; stay on the mission target.")
    if any(m in (step.command or "") for m in _PROTECTED_PATH_MARKERS):
        return False, ("[SCOPE_DENIED] host filesystem access is outside this "
                       "mission's scope; stay within the mission target.")
    return True, ""


def _pending_validation(state: MissionState) -> Optional[MissionStep]:
    """The next deterministic validation step: an already-queued probe or
    validation step is authoritative; otherwise generate one for the top
    pending candidate (P4-C.2).

    P14 fallthrough: when the top candidate cannot produce a step (e.g. its
    single validation class is exhausted on an already-fetched asset), the
    chain advances to the next actionable candidates instead of stalling —
    this is what previously starved API endpoints behind static-asset
    candidates. Bounded by VALIDATION_FALLTHROUGH_CANDIDATES."""
    queued = queued_validation_step(state)
    if queued is not None:
        return queued
    # ── Phase 7 fix (area 4): JS entry-bundle mining runs BEFORE generic
    # candidate validation. The fetched body flows through the deterministic
    # surface/fact extraction, so REST login routes become auth surfaces and
    # web_authentication candidates without any LLM involvement. Bounded
    # (max 3/mission, >30% budget required) and budget-aware.
    try:
        from app.nexus.validation import js_bundle_mining_step
        mine = js_bundle_mining_step(state)
        if mine is not None:
            return mine
    except Exception:
        pass
    pending = pending_validation_candidates(state)
    if not pending:
        return None
    from app.core import config as _cfg
    for pf in pending[: max(1, int(getattr(_cfg, "VALIDATION_FALLTHROUGH_CANDIDATES", 8)))]:
        step = next_validation_step(state, pf)
        if step is not None:
            return step
    return None


def _mission_hostport(state: MissionState) -> str:
    """Host:port of the mission target (for the surface registry)."""
    t = getattr(state, "target", "") or ""
    if "://" in t:
        from urllib.parse import urlsplit
        return urlsplit(t).netloc
    return t


def _step_target_path(step: MissionStep) -> str:
    """Path the step acted on (for surface activity tracking). Derives from
    the first http(s) URL in the command, else the first path-like token."""
    cmd = step.command or ""
    m = re.search(r"https?://\S+", cmd)
    if m:
        from urllib.parse import urlsplit
        try:
            u = urlsplit(m.group(0).strip("\"'"))
            return (u.path or "/") + (f"?{u.query}" if u.query else "")
        except Exception:
            pass
    m = re.search(r"(?:^|\s)(/[a-zA-Z0-9_][a-zA-Z0-9_./\-]*)?", cmd)
    return m.group(1) if m and m.group(1) else "/"


def _step_target_of(state: MissionState, step: MissionStep) -> str:
    """Full target URL/path of a step (for discovery-depth threading)."""
    cmd = step.command or ""
    m = re.search(r"https?://\S+", cmd)
    if m:
        return m.group(0).strip("\"'")
    m = re.search(r"(?:^|\s)(/[a-zA-Z0-9_][a-zA-Z0-9_./\-]*)?", cmd)
    if m and m.group(1):
        return m.group(1)
    return state.target or ""


# P15: semantic classes whose tools legitimately need long scan windows
# (killing them produced neither evidence nor a verdict).
_SCANNER_STRATEGIES = ("directory_enumeration", "vuln_scanning",
                       "service_discovery")


# ── P17: session token vault ─────────────────────────────────────────────────

_VAULT_TOKEN_RE = re.compile(
    r"(?:\"access_token\"|\"token\")\s*:\s*\"([A-Za-z0-9_\-\.]{16,2000})\"")
_VAULT_COOKIE_RE = re.compile(
    r"set-cookie:\s*([A-Za-z0-9_\-]+=[^;\r\n]{8,200})", re.I)


def _vault_host_of(url_or_target: str) -> str:
    from urllib.parse import urlsplit
    t = url_or_target or ""
    if "://" in t:
        return urlsplit(t).netloc.lower()
    return t.split("/")[0].lower() if t else ""


def vault_capture(state: MissionState, url: str, output: str,
                  status_code: int) -> bool:
    """Capture session material from a successful auth-style response into
    the same-host vault. Deterministic patterns only; values live in an
    exclude=True field and are never serialized. Returns True on capture."""
    if not output or int(status_code or 0) // 100 != 2:
        return False
    host = _vault_host_of(url)
    if not host:
        return False
    m = _VAULT_TOKEN_RE.search(output)
    if m:
        vault = getattr(state, "token_vault", None)
        if vault is None:
            vault = {}
            state.token_vault = vault
        vault.setdefault(host, {})["Authorization"] = f"Bearer {m.group(1)}"
        return True
    c = _VAULT_COOKIE_RE.search(output)
    if c:
        vault = getattr(state, "token_vault", None)
        if vault is None:
            vault = {}
            state.token_vault = vault
        vault.setdefault(host, {})["Cookie"] = c.group(1)
        return True
    return False


def vault_headers_for(state: MissionState, argv: List[str],
                      target: str) -> Optional[Dict[str, str]]:
    """Same-host vaulted headers for a local_http_fetch request (None when
    the vault is empty, the tool differs, or the host differs)."""
    if not argv or argv[0] != "local_http_fetch":
        return None
    vault = getattr(state, "token_vault", None) or {}
    if not vault:
        return None
    url = next((a for a in argv[1:] if a.startswith("http")), "") or target
    host = _vault_host_of(url)
    return vault.get(host)


def _tool_path_key(argv: List[str], hypothesis_class: str = "") -> str:
    """Stage 3: canonical structural cell (probe_identity.py) — METHOD,
    host, path-base, parameter name and hypothesis class are identity;
    values/fragments are not. Replaces the old query-stripped path key
    whose single bucket both allowed cosmetic repeats and killed the first
    meaningful payload variant."""
    try:
        from app.nexus.probe_identity import structural_cell_argv
        return structural_cell_argv(argv, hypothesis_class)
    except Exception:
        try:
            path = _step_target_path(MissionStep(id=0, description="",
                                                 command=" ".join(argv)))
        except Exception:
            path = ""
        return f"{argv[0] if argv else '?'}|{(path or '/').split('?')[0]}"


def _hypothesis_class_of_step(step: MissionStep) -> str:
    """Stage 3: the hypothesis class a validation step belongs to, parsed
    from its deterministic description ("validation: <class> on <target>")."""
    desc = (step.description or "").strip()
    if desc.startswith("validation:") and " on " in desc:
        return desc[len("validation:"):].split(" on ", 1)[0].strip()
    return ""


def _adaptive_suppressed(state: MissionState, argv: List[str],
                         hypothesis_class: str = "") -> bool:
    """P16 (cell-scoped since Stage 3): True when the same probe FAMILY —
    tool + method + endpoint + parameter + class — already produced
    ADAPTIVE_SUPPRESS_THRESHOLD consecutive valueless results. A different
    parameter or class on the same endpoint is a DIFFERENT family and is
    never suppressed by this streak."""
    from app.core import config as _c
    key = _tool_path_key(argv, hypothesis_class)
    entry = (getattr(state, "tool_path_results", None) or {}).get(key)
    if not entry:
        return False
    return int(entry.get("streak", 0)) >= int(_c.ADAPTIVE_SUPPRESS_THRESHOLD)


def _record_tool_path_result(state: MissionState, argv: List[str],
                             valuable: bool,
                             hypothesis_class: str = "") -> None:
    """Update the bounded per-cell streak after execution. A valuable
    result (net-new evidence) resets the streak; cap keeps the map small."""
    from app.core import config as _c
    m = getattr(state, "tool_path_results", None)
    if m is None:
        m = {}
        state.tool_path_results = m
    if len(m) >= 400:
        # evict the coldest half (deterministic)
        for k in sorted(m, key=lambda k: float(m[k].get("last_ts", 0)))[:200]:
            m.pop(k, None)
    key = _tool_path_key(argv, hypothesis_class)
    e = m.setdefault(key, {"streak": 0, "last_ts": 0.0})
    if valuable:
        e["streak"] = 0
    else:
        e["streak"] = int(e.get("streak", 0)) + 1
    e["last_ts"] = time.time()


# P15: tools whose installed CLI requires a MODE SUBCOMMAND but whose
# documented legacy shape omits it. The gate spec accepts both shapes; the
# rewrite keeps older (still-proposed) invocations executable.
_MODE_SUBCOMMAND_DEFAULTS: Dict[str, str] = {"gobuster": "dir"}


def _normalize_mode_subcommand_argv(argv: List[str]) -> List[str]:
    """Deterministic argv normalization: `gobuster -u X -w Y` becomes
    `gobuster dir -u X -w Y`. Only fires when the second token is NOT
    already a mode word — never alters anything else."""
    if not argv or len(argv) < 2:
        return argv
    mode = _MODE_SUBCOMMAND_DEFAULTS.get(argv[0])
    if not mode:
        return argv
    if argv[1].startswith("-"):
        return [argv[0], mode] + list(argv[1:])
    return argv


def _step_budget_seconds(state: MissionState, tool: Optional[str]) -> int:
    """Per-class step budget: wordlist scanners get the scanner budget,
    everything else the default; both clamped to NEXUS_STEP_TIMEOUT and to
    half the mission's remaining time (so a single step can never consume
    the whole budget). Pure arithmetic over config + mission telemetry."""
    from app.core import config as _c
    budget = float(_c.TOOL_TIMEOUT_DEFAULT)
    try:
        from app.nexus.validation_control import strategy_for
        if strategy_for(tool or "") in _SCANNER_STRATEGIES:
            budget = float(_c.TOOL_TIMEOUT_SCANNERS)
    except Exception:
        pass
    budget = min(budget, float(_c.NEXUS_STEP_TIMEOUT))
    remaining = remaining_mission_time(state)
    if remaining > 0:
        budget = min(budget, max(60.0, remaining * 0.5))
    return max(30, int(budget))


def plateau_stop_triggered(state: MissionState,
                           min_iterations: int = MIN_ITERATIONS) -> bool:
    """Stop when the mission is stuck producing no new evidence."""
    return int(getattr(state, "plateau_streak", 0)) >= 3 and int(
        getattr(state, "iteration", 0)) >= min_iterations


async def _evaluate_objective(planner: "Planner", state: MissionState) -> None:
    """Phase 4: deterministic objective evaluation after every executed step.
    Pure state update + bounded redacted WS telemetry; never execution."""
    try:
        from app.nexus.ctf_objective import evaluate_objective
        for ev in evaluate_objective(state):
            await planner._emit("objective", ev)
    except Exception:
        pass


def _candidate_key_of_step(state: MissionState, step: MissionStep) -> Optional[str]:
    """The candidate key ("category|target") a deterministic validation step
    validates, parsed from its description ("validation: <cat> on <target>").
    Returns None for probe steps and unknown descriptions (no control)."""
    desc = (step.description or "")
    if not desc.startswith("validation:"):
        return None
    body = desc[len("validation:"):].strip()
    if " on " not in body:
        return None
    category, _, target = body.partition(" on ")
    category = category.strip()
    target = (target or "").strip()
    from app.nexus.validation_control import candidate_key
    return candidate_key(category, target)


def _apply_chain_control(planner: "Planner", state: MissionState,
                         pf_key: str, step: MissionStep,
                         n_before: int, elapsed: float) -> Optional[Dict]:
    """P8: classify one deterministic validation attempt, apply the result to
    the candidate tracker, record telemetry (state + WS), and return the
    redactable event payload (None when the step did not map to a candidate)."""
    from app.nexus.validation_control import apply_validation_control
    pf = next((c for c in state.potential_findings
               if f"{c.category}|{c.target}" == pf_key), None)
    if pf is None:
        return None
    outcome = getattr(step, "outcome", None) or {}
    success = bool(outcome.get("success"))
    output = getattr(step, "output", None) or ""
    event = apply_validation_control(
        state, pf, getattr(step, "tool", None) or "",
        success, len(state.evidence_items) - n_before, output,
        elapsed=elapsed, outcome=outcome)
    # P15: mission-wide strategy health (cross-candidate doom detection)
    try:
        from app.nexus.validation_control import record_strategy_outcome
        record_strategy_outcome(state, str(event.get("strategy") or ""),
                                str(event.get("result_class") or ""),
                                int(event.get("new_evidence") or 0))
    except Exception as e:
        logger.warning(f"strategy health update failed: {e}")
    # P9 telemetry: candidate score + surface state + selection reason, so
    # the trace shows WHY this candidate was chosen over the alternatives
    # (e.g. "untested high-value surface ... outranks stale candidate").
    from app.nexus.surface_tracker import (
        candidate_surface_bonus,
        selection_reason,
        surface_status_for_target,
        untested_high_value_surfaces,
    )
    event["candidate_score"] = round(
        float(event.get("confidence_before", 0.0))
        + candidate_surface_bonus(state, pf.target), 3)
    _ss = surface_status_for_target(state, pf.target)
    event["surface_priority"] = _ss["surface_priority"]
    event["surface_status"] = ("tested" if _ss["surface_tested"]
                               else "untested")
    event["surface_value_class"] = _ss["surface_value_class"]
    event["surface_failed_tests"] = _ss["surface_failed_tests"]
    event["selection_reason"] = selection_reason(
        state, pf.target, float(event.get("confidence_before", 0.0)))
    if untested_high_value_surfaces(state):
        event["untested_high_value_surfaces"] = len(
            untested_high_value_surfaces(state))
    # ── P16 telemetry linkage: evidence_id → objective_id → chain_id ──
    # Enough context to reconstruct WHY this validation ran and WHAT it fed.
    event["objective_id"] = pf.id
    event["evidence_ids"] = list((pf.evidence_refs or [])[:6])
    event["chain_id"] = ""
    for _c in getattr(state, "attack_chains", None) or []:
        if any(nid == f"candidate:{pf.category}|{pf.target}"
               for nid in _c.node_ids):
            event["chain_id"] = _c.chain_id
            break
    state.validation_events.append(dict(event))
    return event


def note_iteration_cap_stop(state: MissionState) -> None:
    """Stage 0 (reasoning study §12/§19): the loop broke because the hard
    extension bound was hit — record that honestly instead of letting
    finalize_mission_status label it "plan_exhausted" (which previously
    conflated an iteration-cap break with genuine plan starvation)."""
    state.status = "incomplete"
    state.stopped_reason = "iteration_cap_reached"


def _request_binding_from_argv(argv: List[str], tool: str) -> tuple:
    """Stage 1: derive (request_url, http_method) from a step's argv.

    Only local_http_fetch steps carry a direct request identity; other
    tools bind to "" (their observations stay unbound rather than wrongly
    scoped to the mission root)."""
    if tool != "local_http_fetch" or not argv:
        return "", ""
    url = next((a for a in argv if isinstance(a, str)
                and a.startswith("http")), "")
    method = ""
    for i, a in enumerate(argv):
        if a in ("-m", "--method") and i + 1 < len(argv):
            method = str(argv[i + 1]).upper()
            break
    return url, method


def finalize_mission_status(state: MissionState) -> None:
    """Settle the final mission status when the loop ended without an explicit
    verdict: preserved failures/explicit-incompletes, never an unearned
    COMPLETE (P4-B.9 / P5-C DEFECT 3)."""
    if state.status in ("failed", "complete"):
        return
    if state.status == "incomplete" and state.stopped_reason:
        return
    reqs = objective_requirements(state)
    if reqs and not objective_requirements_met(state):
        state.status = "incomplete"
        state.stopped_reason = "plan_exhausted"
        return
    if objective_requirements_met(state) and (
            reqs or state.completed_objectives or state.flags_captured
            or confirmed_vulnerability(state) is not None):
        state.status = "complete"
        state.stopped_reason = "objective_achieved"
        return
    state.status = "incomplete"
    state.stopped_reason = "plan_exhausted"


class Planner:
    """ReAct mission planner with validation-first execution."""

    def __init__(self, callback: Optional[Callable] = None):
        self.callback = callback or _default_callback
        self.memory_compressor = MemoryCompressor()
        self.evidence_store = EvidenceStore()
        self.failed_memory = FailedStrategyMemory()

    @staticmethod
    def _ensure_mission_scope(state: MissionState) -> None:
        """Stage 0: every mission gets a non-empty unique identity used to
        namespace tool-output memory collections (previously ALL missions
        shared the "default" Chroma collection — reasoning study §16)."""
        if not getattr(state, "mission_id", ""):
            import uuid as _uuid
            state.mission_id = f"m{_uuid.uuid4().hex[:10]}"

    # ── callback plumbing (supports sync and async callbacks) ────────────────
    async def _emit(self, event: str, payload: dict):
        try:
            from app.core.secret_redaction import deep_redact
            sanitized_payload = deep_redact(payload)
            res = self.callback(event, sanitized_payload)
            if inspect.isawaitable(res):
                await res
        except Exception:
            logger.warning("planner callback failed for %s", event, exc_info=True)

    async def _emit_status(self, status: str, message: str = ""):
        payload = {"status": status}
        if message:
            payload["message"] = message
        await self._emit("status", payload)

    @staticmethod
    def _redact_mission_text(text: str, state: MissionState) -> str:
        """Redact retrieved CTF credential/answer values from a string before
        it crosses a serialization boundary (WS event, report, audit). The
        in-memory state keeps the raw values for the objective gate and the
        credential handoff."""
        from app.core.secret_redaction import (
            redact_retrieved_credentials,
            redact_known_values,
        )
        values = [r.get("value") for r in
                  getattr(state, "credential_results", None) or []]
        text = redact_retrieved_credentials(text)
        return redact_known_values(text, values)

    @staticmethod
    def _redact_outcome_payload(outcome: Optional[dict],
                                state: MissionState) -> Optional[dict]:
        """Redact retrieved credential material embedded in an execution
        outcome payload (executor stdout/stderr may carry the retrieval
        phrase or the bare token) before it is broadcast."""
        if not outcome:
            return outcome
        from app.core.secret_redaction import (
            redact_mission_payload,
            redact_known_values,
            redact_retrieved_credentials,
        )
        known = [r.get("value") for r in
                 getattr(state, "credential_results", None) or []]
        known += list(getattr(state, "flags_captured", None) or [])

        def _scrub(o):
            if isinstance(o, str):
                return redact_known_values(
                    redact_retrieved_credentials(o), known)
            if isinstance(o, dict):
                return {k: _scrub(v) for k, v in o.items()}
            if isinstance(o, list):
                return [_scrub(v) for v in o]
            if isinstance(o, tuple):
                return tuple(_scrub(v) for v in o)
            return o

        return redact_mission_payload(_scrub(outcome))

    # ── plan generation ───────────────────────────────────────────────────────
    async def create_initial_plan(self, goal: str, target: str) -> MissionState:
        state = MissionState(goal=goal, target=target, status="planning")
        _apply_mission_context(state, target)

        from app.nexus import router as _router
        from app.services.local_gemma_agent import get_candidate_models
        from app.services.provider_router import get_router

        try:
            try:
                candidates = get_candidate_models()
                ordered = await get_router().select_models(candidates)
                model = ordered[0] if ordered else _config.HEXSTRIKE_PRIMARY_MODEL
            except Exception as _router_err:
                model = _config.HEXSTRIKE_PRIMARY_MODEL
            state.model_selected = model

            try:
                recommendations = _router.get_tactical_recommendations(goal)
            except Exception:
                recommendations = {"tools": [], "strategy": ""}
            rec_text = (f"\nTactical Recommendations (Use these if applicable): "
                        f"{', '.join(recommendations['tools'])}\n"
                        f"Strategy: {recommendations['strategy']}")

            goal_lower = goal.lower()
            _scan_mode_section = ""
            if any(kw in goal_lower for kw in
                   ["scan", "recon", "enumeration", "discover", "port", "service", "nmap"]):
                if any(kw in goal_lower for kw in ["deep", "full", "exhaustive", "maximum", "complete"]):
                    _scan_mode = "deep"
                elif any(kw in goal_lower for kw in ["quick", "fast", "rapid", "light", "basic"]):
                    _scan_mode = "quick"
                else:
                    _scan_mode = "standard"
                try:
                    from app.nexus.skills_loader import skills_loader
                    scan_playbook = skills_loader.extract_playbook_section(
                        f"scan-mode-{_scan_mode}", "## Methodology")
                    if scan_playbook:
                        # Methodology-only guidance; strip concrete scanner
                        # command chains that would cause scanner fixation.
                        scan_playbook = skills_loader.strip_command_lines(scan_playbook)
                        _scan_mode_section = (f"\n\n--- SCAN MODE: {_scan_mode.upper()} ---\n"
                                              f"Follow this methodology:\n{scan_playbook}\n")
                except Exception:
                    pass

            _past_techniques = ""
            try:
                from app.nexus.memory import get_technique_summary
                _past_techniques = get_technique_summary(goal)
            except Exception:
                pass

            ai_analysis = get_ai_analysis()
            from app.core.secret_redaction import redact_sshpass_commands
            ai_analysis = redact_sshpass_commands(ai_analysis)
            analysis_section = (f"\n\nPRELIMINARY AI ANALYSIS (use this to understand "
                                f"the vulnerability):\n{ai_analysis[:2000]}\n"
                                if ai_analysis else "")

            _tcp_guidance = (
                "\n\nTCP INTERACTION GUIDANCE:\n"
                "For services that require multi-step protocol interaction "
                "(send-prompt -> wait-for-response -> send-next -> ...):\n"
                "  - Use `tcp_interact <host> <port> '<steps_json>' [timeout]`\n"
                "  - Each step: send data, then wait for 'expect' string before proceeding.\n"
                "  - Wrap JSON in single quotes so it stays as one argument.\n"
                "  - For simple send-receive, use `ncat`, `socat`, or `nc`.\n"
            )

            _tool_discipline = (
                "\n\nTOOL DISCIPLINE:\n"
                "- Propose only tools from the approved capability inventory.\n"
                "- Never propose interpreters, helper routines, or file paths "
                "you have not confirmed to exist.\n"
                "- If a command is denied by policy or fails with an environment "
                "error (connection refused, timeout, unreachable), do NOT retry "
                "it with the same arguments and do NOT cycle through every "
                "similar tool in inventory. Probe reachability once with a "
                "minimal tool, then STOP that line of attack and pivot.\n"
            )

            prompt = (f"Goal: {redact_sshpass_commands(goal)}\n"
                      f"Target: {redact_sshpass_commands(target)}"
                      f"{redact_sshpass_commands(rec_text)}\n\n"
                      f"{_tool_discipline}"
                      f"{analysis_section}"
                      f"{redact_sshpass_commands(_past_techniques)}"
                      f"{_tcp_guidance}{_scan_mode_section}\n\n"
                      "Generate a plan with the tools available. Use the AI analysis "
                      "above to understand the vulnerability before generating steps.")

            plan = await generate_validated(model, prompt, MissionPlan,
                                            system=E4B_PLANNER_PROMPT)
            if plan is None:
                raise ValueError("model returned no plan")
            steps_data = [s.model_dump() for s in plan.steps]

            try:
                from app.nexus.memory import is_asset_authorized
                is_auth = is_asset_authorized(target)
                is_complex_tactical = _router.score_complexity(goal) > 50
                if not is_auth and is_complex_tactical and target != "local_ctf_challenge":
                    steps_data.insert(0, {
                        "description": f"Asset Discovery and Authorization for {target}",
                        "tool": "nmap",
                        "command": f"nmap -sn {shlex.quote(target)}",
                    })
            except Exception:
                pass

            for i, s in enumerate(steps_data):
                s["id"] = i + 1
                state.steps.append(MissionStep(**s))
            state.plan_source = "ai"
            state.model_used = model
        except Exception as e:
            logger.error("AI plan generation failed: %s. Using fallback plan.", e)
            state.plan_source = "fallback"
            state.ai_error = str(e)
            state.model_used = _config.HEXSTRIKE_PRIMARY_MODEL
            for s in _generate_fallback_plan(goal, target):
                state.steps.append(MissionStep(**s))
        return state

    # ── step execution ────────────────────────────────────────────────────────
    async def _fail_step(self, step: MissionStep, state: MissionState,
                         outcome: ExecutionOutcome, prefix: str = "") -> None:
        step.status = "failed"
        step.outcome = outcome.to_dict()
        lines = [prefix] if prefix else []
        if outcome.stderr:
            lines.append(outcome.stderr)
        step.output = " ".join(lines).strip() or "[DENIED]"
        if step.command:
            state.failed_commands.append(step.command)
        state.execution_outcomes.append(outcome.to_dict())
        await self._emit("step_end", {
            "step_id": step.id, "status": step.status, "output": step.output,
            "command": step.command, "outcome": step.outcome,
        })

    def _memory_blocked(self, tool: str, argv: List[str],
                        target: str) -> Optional[ExecutionOutcome]:
        """Reconstruct the blocked outcome from strategy memory when a
        non-retryable strategy for the same tool+target was already tried."""
        probe = ExecutionOutcome(tool=tool, argv=list(argv or []),
                                 target=target or "", success=False,
                                 decision="denied",
                                 failure_type=FailureType.UNKNOWN_FAILURE)
        if not self.failed_memory.repeat_of_any(probe):
            return None
        step_target_key = _target_key(list(argv or []))
        for key, entry in reversed(list(self.failed_memory._entries.items())):
            if entry.get("retryable"):
                continue
            if key[0] == tool and (key[2] == step_target_key
                                   or (not key[2] and not step_target_key)
                                   or not step_target_key):
                ftype = entry.get("failure_type", "UNKNOWN_FAILURE")
                return ExecutionOutcome(
                    tool=tool, argv=list(argv or []),
                    target=entry.get("target") or target or "",
                    success=False, decision="denied",
                    failure_type=FailureType(ftype),
                    policy_rule=entry.get("policy_rule", ""),
                    retryable=False,
                    alternatives=ALTERNATIVES.get(ftype, []),
                )
        return None

    async def execute_step(self, step: MissionStep, state: MissionState):
        state.status = "executing"
        step.status = "running"
        _rewrite_unobtained_sshpass_password(step, state)
        await self._emit("step_start", {
            "step_id": step.id, "command": step.command, "tool": step.tool})

        if not step.command:
            step.status = "failed"
            step.output = "No command provided for step."
            await self._emit("step_end", {
                "step_id": step.id, "status": step.status, "output": step.output,
                "command": step.command})
            return

        # ── 1) typed argv resolution ──
        argv: Optional[List[str]] = None
        for rederiver in (local_fetch_post_argv, http_request_post_argv):
            try:
                argv = rederiver(step.command)
            except Exception:
                argv = None
            if argv:
                break
        if not argv:
            try:
                argv = rewrite_blocked_http_argv(step.command, state.target or "")
            except Exception:
                argv = None
        if not argv:
            try:
                proposal = proposal_from_command_string(
                    step.command, target=state.target,
                    reason=step.description or f"mission step {step.id}",
                    source="planner")
                argv = proposal.argv
            except GateDenied as e:
                await self._fail_step(
                    step, state,
                    outcome_from_denial(e, argv=shlex.split(step.command) or ["unknown"],
                                        target=state.target or "", source="planner"),
                    prefix="[GATE]")
                return

        if not argv:
            step.status = "failed"
            step.output = "[UNPARSEABLE] command produced no argv"
            await self._emit("step_end", {
                "step_id": step.id, "status": step.status, "output": step.output,
                "command": step.command})
            return

        argv = _normalize_mode_subcommand_argv(argv)
        tool = argv[0]
        if tool != step.tool:
            step.tool = tool

        # ── 2) unknown-tool preflight (no validate, no gate) ──
        if tool not in TOOL_CATEGORIES:
            outcome = ExecutionOutcome(
                tool=tool, argv=list(argv), target=state.target or "",
                success=False, decision="denied",
                failure_type=FailureType.POLICY_DENIED,
                policy_rule="UNKNOWN_TOOL", retryable=False,
                alternatives=ALTERNATIVES.get(FailureType.POLICY_DENIED.value, []))
            self.failed_memory.remember(outcome)
            await self._fail_step(step, state, outcome,
                                  prefix=f"[UNKNOWN TOOL] tool '{tool}' is not an approved capability")
            return

        # ── 3) per-tool execution cap (pure arithmetic — NO clock reads) ──
        used = float(state.tool_durations.get(tool, 0.0))
        est = estimated_next_step_cost(state, tool)
        if used + est > TOOL_MAX_EXECUTION_SECONDS:
            outcome = ExecutionOutcome(
                tool=tool, argv=list(argv), target=state.target or "",
                success=False, decision="denied",
                failure_type=FailureType.TIMEOUT,
                policy_rule="TIME_BUDGET", retryable=False,
                alternatives=ALTERNATIVES.get(FailureType.TIMEOUT.value, []))
            self.failed_memory.remember(outcome)
            await self._fail_step(
                step, state, outcome,
                prefix=f"[TIME BUDGET] tool '{tool}' would consume {used + est:.0f}s "
                       f"vs per-tool cap {TOOL_MAX_EXECUTION_SECONDS:.0f}s")
            return

        # ── 3b) P5 browser budget guard (pure arithmetic on mission telemetry) ──
        if tool == "browser_observe":
            from app.nexus.browser_intelligence import browser_budget_exhausted
            if browser_budget_exhausted(state):
                outcome = ExecutionOutcome(
                    tool=tool, argv=list(argv), target=state.target or "",
                    success=False, decision="denied",
                    failure_type=FailureType.POLICY_DENIED,
                    policy_rule="BROWSER_BUDGET", retryable=False,
                    alternatives=ALTERNATIVES.get(FailureType.POLICY_DENIED.value, []))
                self.failed_memory.remember(outcome)
                await self._fail_step(
                    step, state, outcome,
                    prefix="[BROWSER BUDGET] per-mission browser observation "
                           "budget exhausted")
                return

        # ── 4) P3-B strategy-memory preflight (hard block before the gate) ──
        blocked = self._memory_blocked(tool, argv, state.target or "")
        if blocked is not None:
            self.failed_memory.repeat_blocked(blocked)
            await self._fail_step(
                step, state, blocked,
                prefix="[STRATEGY BLOCKED] repeat of a previously failed strategy")
            return

        # ── 4b) P16 adaptive suppression preflight ──
        # The same tool against the same path that keeps producing NO value
        # (NO_SIGNAL / DENIED / ERROR) is refused deterministically — this is
        # what previously allowed e.g. an identical failing GET to be
        # proposed three times in a row.
        if _adaptive_suppressed(state, argv,
                                hypothesis_class=_hypothesis_class_of_step(step)):
            outcome = ExecutionOutcome(
                tool=tool, argv=list(argv), target=state.target or "",
                success=False, decision="denied",
                failure_type=FailureType.POLICY_DENIED,
                policy_rule="ADAPTIVE_SUPPRESSED", retryable=False,
                alternatives=["this surface returned no new information from "
                              "this tool recently — pick a different surface "
                              "or a different tool class"])
            await self._fail_step(step, state, outcome,
                                  prefix="[ADAPTIVE] repeated no-information "
                                         "action on this path")
            return

        exec_request = ExecRequest(
            argv=argv, source="planner", user="planner",
            target=state.target or "",
            reason=step.description or f"mission step {step.id}",
            timeout=_step_budget_seconds(state, tool),
            vault_headers=vault_headers_for(state, argv, state.target or ""),
        )

        # ── 5) typed-argv validation (CommandProposal path) ──
        try:
            validate_exec_request(exec_request)
        except GateDenied as e:
            outcome = outcome_from_denial(e, argv=argv, target=state.target or "",
                                          source="planner")
            if self.failed_memory.repeat_blocked(outcome):
                await self._fail_step(step, state, outcome,
                                      prefix="[STRATEGY BLOCKED] repeat of a denied strategy")
                return
            self.failed_memory.remember(outcome)
            await self._fail_step(step, state, outcome, prefix="[GATE]")
            return

        # ── 6) security gate ──
        result: Dict[str, Any] = {}
        outcome: Optional[ExecutionOutcome] = None
        try:
            async def _tool_stream_cb(event: str, payload: dict) -> None:
                # live output chunks cross a WS boundary BEFORE the capture
                # pass runs for this step — apply the same guards here
                if event == "tool_output":
                    chunk = (payload or {}).get("output", "")
                    from app.nexus.validation import retrieval_step_kind
                    if retrieval_step_kind(state, str(chunk).strip(),
                                           step.description or ""):
                        payload = {"output": "***REDACTED***"}
                    else:
                        payload = {"output": self._redact_mission_text(
                            str(chunk), state)}
                await self._emit(event, payload)
            # ── Phase 2: surface lifecycle (DISCOVERED -> IN_PROGRESS) ──
            # Deterministic, telemetry-only: marks the surface being tested
            # as IN_PROGRESS before execution (no-op for unknown surfaces;
            # never weakens the gate — the step still runs exec_gate below).
            try:
                from app.nexus.surface_tracker import mark_surface_in_progress
                mark_surface_in_progress(state, _step_target_path(step), tool,
                                         host=_mission_hostport(state))
            except Exception:
                pass
            # P17: liveness heartbeat — long silent tools (full-port nmap,
            # java scanners) previously produced WS gaps long enough for any
            # supervisor keepalive to kill the session. A status frame every
            # 60 s keeps the channel provably alive during execution.
            async def _step_heartbeat():
                import asyncio as _aio
                _t0 = time.monotonic()
                while True:
                    await _aio.sleep(60)
                    try:
                        await self._emit("status", {
                            "status": "executing",
                            "message": f"step {step.id} ({tool}) still running "
                                       f"{int(time.monotonic() - _t0)}s"})
                    except Exception:
                        pass

            _hb = asyncio.create_task(_step_heartbeat())
            try:
                result = await exec_gate(exec_request, callback=_tool_stream_cb)
            finally:
                _hb.cancel()
            result = result or {}
            outcome = outcome_from_result(result, argv=argv,
                                          target=state.target or "",
                                          risk_class="unknown", source="planner")
        except GateDenied as e:
            outcome = outcome_from_denial(e, argv=argv, target=state.target or "",
                                          source="planner")
            if self.failed_memory.repeat_blocked(outcome):
                await self._fail_step(step, state, outcome,
                                      prefix="[STRATEGY BLOCKED]")
                return
            self.failed_memory.remember(outcome)
            await self._fail_step(step, state, outcome, prefix="[GATE]")
            return
        except Exception as e:
            outcome = ExecutionOutcome(
                tool=tool, argv=list(argv), target=state.target or "",
                success=False, decision="denied",
                failure_type=FailureType.UNKNOWN_FAILURE,
                policy_rule="EXECUTION_ERROR", retryable=True,
                alternatives=ALTERNATIVES.get(FailureType.UNKNOWN_FAILURE.value, []))
            result = {"returncode": 1, "stdout": "", "stderr": str(e), "error": str(e)}

        if not outcome.success:
            self.failed_memory.remember(outcome)

        output = (result.get("stdout") or result.get("output")
                  or result.get("stderr") or "")
        step.status = "done" if outcome.success else "failed"
        step.output = output or ""
        step.outcome = outcome.to_dict()
        state.execution_outcomes.append(outcome.to_dict())
        if not outcome.success:
            state.failed_commands.append(step.command)

        # probe/validation dedup bookkeeping
        if outcome.success and tool == "local_http_fetch":
            from app.nexus.validation_control import canonical_target as _canon_u
            url = argv[-1] if argv else ""
            if "POST" in argv and ("-m" in argv or "--method" in argv):
                entry = f"POST:{_canon_u(url)}"
            else:
                entry = _canon_u(url)
            if entry not in state.probed_urls:
                state.probed_urls.append(entry)
            # Phase 7 fix: a completed fetch of a .js entry bundle counts as
            # mined (bounded per mission) regardless of outcome — no refetch.
            if url.lower().endswith(".js") and url not in getattr(
                    state, "js_bundles_mined", []):
                state.js_bundles_mined.append(url)

        exec_time = float(result.get("execution_time") or result.get("duration") or 0.0)
        # P17: vault capture from successful auth-style responses (same-host
        # session material; excluded from all serialization).
        try:
            if tool == "local_http_fetch" and outcome.success:
                _cap_url = next((a for a in argv[1:] if a.startswith("http")),
                                state.target or "")
                _cap_status = int(result.get("http_status")
                                  or result.get("status_code") or 0)
                if vault_capture(state, _cap_url, output, _cap_status):
                    await self._emit_status(
                        "objective", "Session token captured into vault "
                        "(same-host authenticated requests enabled)")
        except Exception as e:
            logger.warning(f"vault capture failed: {e}")
        state.tool_attempts[tool] = state.tool_attempts.get(tool, 0) + 1
        state.tool_durations[tool] = state.tool_durations.get(tool, 0.0) + exec_time
        state.phase_times[state.objective_phase] = (
            state.phase_times.get(state.objective_phase, 0.0) + exec_time)

        # capture retrieved credentials BEFORE any event may serialize the
        # output, so every boundary (step_end, findings, outcome) redacts the
        # just-retrieved value
        retrieved = capture_retrieved_credentials(
            state, output, step.id, tool,
            step_description=step.description or "")
        if retrieved:
            await self._emit_status(
                "objective", f"Retrieved {retrieved} credential/answer value(s)")

        await self._emit("step_end", {
            "step_id": step.id, "status": step.status,
            "output": self._redact_mission_text(step.output, state),
            "command": step.command,
            "outcome": self._redact_outcome_payload(step.outcome, state)})

        # ── 7) observe + evidence + findings ──
        state.status = "observing"
        await self._emit_status("observing")
        findings: List[str] = []
        if step.output:
            _obs_kwargs = {}
            if getattr(state, "mission_id", ""):
                _obs_kwargs["mission_id"] = state.mission_id
            try:
                findings = list(await observe(
                    step.id, tool or "unknown", step.command or "",
                    step.output, outcome, **_obs_kwargs) or [])
            except TypeError:
                # Legacy observe() implementations (test doubles) predate the
                # mission_id parameter — retry without it rather than fail.
                findings = list(await observe(
                    step.id, tool or "unknown", step.command or "",
                    step.output, outcome) or [])
            step.findings = findings
            state.evidence.extend(findings)
            await self._emit("findings", {
                "step_id": step.id,
                "findings": [self._redact_mission_text(f, state)
                             for f in findings]})

        observations = list(findings)
        observations.extend(extract_endpoint_facts(output, tool))
        # P15: the deterministic injected-credential login POST is the one
        # probe whose differential response can constitute structural proof
        # (200 + credential material where anonymous access was refused).
        # P18 (C2): recognize ANY injected-credential POST to an auth path —
        # the previous predicate matched only the legacy "1'='1" payload, so
        # correct bypass probes (e.g. "' OR true--") were never verified.
        try:
            from app.nexus.validation import _auth_path as _is_auth_path
            _probe_url = next((a for a in argv if a.startswith("http")), "")
            _auth_probe = bool(
                tool == "local_http_fetch" and argv
                and ("-m" in argv or "--method" in argv) and "--data" in argv
                and _is_auth_path(_probe_url))
        except Exception:
            _auth_probe = bool(
                tool == "local_http_fetch" and argv
                and ("-m" in argv or "--method" in argv) and "--data" in argv
                and any("1'='1" in a for a in argv))
        for rec in validation_result_facts(output, tool,
                                           evidence_ref=str(step.id),
                                           auth_bypass_probe=_auth_probe):
            state.validation_results.append(rec)
            observations.append(rec.get("fact", ""))
        # ── Stage 2: marker-gated payload-probe facts (XSS reflection /
        # SQL error signature / SSRF self-reference). Deterministic; fires
        # only on our own marked probe commands.
        try:
            from app.nexus.validation import detect_payload_probe_facts
            _probe_facts = detect_payload_probe_facts(
                step.command or "", output,
                int((result or {}).get("http_status")
                    or (result or {}).get("status_code") or 0),
                state.target or "")
            observations.extend(_probe_facts)
        except Exception as e:
            logger.warning(f"payload-probe detection failed: {e}")
        # P15: sensitive-artifact milestone (progress only — never proof)
        try:
            from app.nexus.validation import artifact_retrieval_record
            _art = artifact_retrieval_record(
                argv[-1] if argv else "",
                int((result or {}).get("http_status")
                    or (result or {}).get("status_code") or 0),
                output)
            if _art is not None:
                state.validation_results.append(_art)
                observations.append(_art["fact"])
        except Exception as e:
            logger.warning(f"artifact record failed: {e}")
        # Stage 1: bind observations to the REQUEST that produced them
        # (reasoning study §10 LOST#1 — previously every fact inherited the
        # mission-level target, collapsing all assets onto the root).
        _req_url, _req_method = _request_binding_from_argv(argv, tool)
        new_items, new_facts = self.evidence_store.add(
            str(step.id), tool, state.target or "", observations,
            request_url=_req_url, method=_req_method)
        sync_state_evidence(state, self.evidence_store)
        # Stage 4: record explicit contradiction relations between positive
        # observations and authoritative negatives on the SAME cell — both
        # survive; neither erases the other.
        try:
            from app.nexus.evidence import relate_contradictions
            relate_contradictions(self.evidence_store)
            sync_state_evidence(state, self.evidence_store)
        except Exception as e:
            logger.warning(f"contradiction relation failed: {e}")

        # ── P9: surface registry + structured application facts ──
        # Deterministic extraction (no LLM): every link/form/robots path/
        # header hint/scanner result in the tool output registers surfaces,
        # and the structured application facts feed the P6-B/P6-LFI candidate
        # branches (previously never populated — dead code). Surface state is
        # emitted as telemetry on change only (bounded).
        from app.nexus.application_facts import extract_application_facts
        from app.nexus.surface_tracker import (
            extract_surface_hints,
            mark_surface_activity,
            register_surfaces,
            render_surface_inventory,
            surface_key,
        )
        _af = extract_application_facts(output, tool)
        if _af.to_dict():
            # P9: key by the EVIDENCE ITEM id (e.g. "e1"), which is what the
            # candidate-generation consumers look up — keying by the step id
            # made the P6-B/P6-LFI structural branches unreachable.
            for _ni in new_items:
                state.application_facts[_ni.id] = _af.to_dict()
        # ── Phase 7 fix: SOFT_200_DETECTED behavioral signal ──
        # Wordlist-scanner output dominated by one identical
        # (status, size) fingerprint is recorded once on the state; the
        # validation chain then suspends directory enumeration for this host
        # and the reflection prompt steers the LLM to structure-aware
        # discovery (JS bundles, API routes, auth surfaces).
        try:
            from app.nexus.surface_tracker import record_soft200_signal
            if record_soft200_signal(state, output, tool,
                                     host=_mission_hostport(state)):
                await self._emit_status(
                    "objective",
                    "SOFT_200_DETECTED: wordlist scanners suspended for this "
                    "target (uniform responses); switching to structure-aware "
                    "discovery")
        except Exception as e:
            logger.warning(f"soft-200 signal recording failed: {e}")
        # ── Phase 1: incremental evidence-derived target profile ──
        # Deterministic, provenance-bound, mission-isolated (no I/O, no LLM,
        # no execution path). Merges only the newly added evidence items and
        # their structured application facts into the cached profile.
        from app.nexus.target_profile import update_target_profile
        update_target_profile(state, new_items)
        _before = set(state.surfaces.keys())
        _new_surfaces = register_surfaces(
            state, extract_surface_hints(output, tool), tool,
            evidence_ref=str(step.id), host=_mission_hostport(state),
            parent_path=_step_target_of(state, step))
        _rc = ("DENIED" if not outcome.success and (
                   getattr(outcome, "decision", "") in ("denied", "blocked")
                   or getattr(outcome, "policy_rule", "UNKNOWN") != "UNKNOWN"
                   or not getattr(outcome, "retryable", True))
               else "ERROR" if not outcome.success
               else "INFORMATIVE" if new_facts > 0 else "NO_SIGNAL")
        # P16: feed the adaptive per-(tool,path) suppression streak — a
        # valuable (net-new-evidence) result resets it.
        try:
            _record_tool_path_result(
                state, argv, valuable=(_rc == "INFORMATIVE"),
                hypothesis_class=_hypothesis_class_of_step(step))
        except Exception as e:
            logger.warning(f"adaptive streak update failed: {e}")
        mark_surface_activity(state, _step_target_path(step), tool, _rc,
                              host=_mission_hostport(state))
        if _new_surfaces or set(state.surfaces.keys()) != _before:
            await self._emit("surface_updated", {
                "step_id": step.id,
                "new_surfaces": _new_surfaces,
                "surface_count": len(state.surfaces),
                "inventory": self._redact_mission_text(
                    render_surface_inventory(state), state),
            })

        captured = capture_flags(state, output)
        if captured:
            await self._emit_status("objective", f"Captured {captured} flag token(s)")

        if new_facts == 0:
            state.plateau_streak += 1
        else:
            state.plateau_streak = 0

        # ── 8) P5 browser observation ingestion (budget + telemetry) ──
        if tool == "browser_observe":
            try:
                from app.nexus.browser_intelligence import ingest_browser_step
                ingest_browser_step(state, step)
            except Exception:
                pass

        update_potential_findings(state)
        update_objective_phase(state)

        # cross-mission technique memory (module-attribute access for tests)
        try:
            from app.nexus import memory
            memory.store_technique(
                challenge_name=(state.goal or "")[:100],
                vulnerability_type="unknown",
                tools_used=[tool],
                exploit_pattern=f"mission step {step.id}",
                commands=[step.command],
                success=outcome.success,
            )
        except Exception:
            pass

    # ── plan/step insertion ───────────────────────────────────────────────────
    async def _insert_probe(self, state: MissionState, step: MissionStep,
                            reason: str = "validation"):
        """Insert a deterministic probe/validation step at the current
        position so it executes next (P4-C.2), announcing the plan update."""
        idx = min(state.current_step, len(state.steps))
        step.id = idx + 1
        state.steps.insert(idx, step)
        await self._emit("plan_updated", {
            "new_steps": [step.model_dump()], "reason": reason})

    async def _append_step(self, state: MissionState, step: MissionStep,
                           reason: str = "reflection"):
        step.id = len(state.steps) + 1
        state.steps.append(step)
        await self._emit("plan_updated", {
            "new_steps": [step.model_dump()], "reason": reason})

    async def reflect(self, state: MissionState) -> bool:
        state.status = "reflecting"
        await self._emit_status("reflecting")

        if confirmed_vulnerability(state) is not None:
            update_objective_phase(state)
            state.status = "complete"
            state.stopped_reason = "vulnerability_confirmed"
            return True

        if not state.steps or state.current_step >= len(state.steps):
            return True

        last_step = state.steps[state.current_step]
        evidence_list = state.evidence[-10:] if len(state.evidence) > 10 else state.evidence
        evidence_text = "\n".join(evidence_list) if evidence_list else "None"
        # Credential values are not needed in reflection: redact them from the
        # prompt so the model only ever saw them in the raw step output that
        # retrieved them (necessary context), never in synthesized prompts.
        evidence_text = self._redact_mission_text(evidence_text, state)
        if len(evidence_text) > 4000:
            try:
                evidence_text = self.memory_compressor.compress_text(
                    evidence_text, max_tokens=2000)
            except Exception:
                evidence_text = evidence_text[-3000:]

        _max_snippet = 3000 if last_step.command and "cat" in last_step.command else 1000
        output_snippet = ((last_step.output[:_max_snippet] + "...")
                          if last_step.output and len(last_step.output) > _max_snippet
                          else (last_step.output or "None"))

        failed_history = ""
        if state.failed_commands:
            failed_history = ("\nFAILED COMMAND HISTORY:\n"
                              + _redact_sshpass_passwords("\n".join(state.failed_commands[-5:])))

        prompt = REFLECTION_PROMPT.format(
            goal=state.goal,
            evidence=_redact_sshpass_passwords(evidence_text) + failed_history,
            step_id=last_step.id,
            output=_redact_sshpass_passwords(output_snippet),
        )

        prompt += f"\n\nCURRENT OBJECTIVE PHASE: {state.objective_phase}"

        pending_candidates = pending_validation_candidates(state)
        prompt += "\n\nPOTENTIAL FINDINGS:\n" + candidate_render(state)

        # ── P9: surface inventory (generic, deterministic) ──
        from app.nexus.surface_tracker import (
            render_surface_inventory,
            untested_high_value_surfaces,
        )
        _surf_block = render_surface_inventory(state)
        if _surf_block:
            prompt += "\n\n" + _surf_block
            _un = untested_high_value_surfaces(state)
            if _un:
                prompt += (
                    "\nSURFACE-FIRST RULE: while an untested high-value surface "
                    f"exists (top: {_un[0].get('path', '')}), prefer probing it "
                    "with a cheap local_http_fetch over re-validating a "
                    "low-confidence candidate that already has a tested surface.")

        # ── Phase 1: evidence-derived target profile (deterministic) ──
        from app.nexus.target_profile import profile_render
        _profile_block = profile_render(state)
        if _profile_block:
            prompt += "\n\n" + _profile_block

        # ── Phase 3: deterministic strategy directive (authoritative) ──
        from app.nexus.strategy_engine import (
            record_strategy_events,
            strategy_directive_render,
        )
        _directive = strategy_directive_render(state)
        if _directive:
            prompt += "\n\n" + _directive
        # ── Phase 7 fix: SOFT_200_DETECTED behavioral directive ──
        try:
            from app.nexus.surface_tracker import render_soft200_directive
            _s2 = render_soft200_directive(state)
            if _s2:
                prompt += "\n\n" + _s2
        except Exception:
            pass
        try:
            await self._emit("strategy",
                             {"strategies": record_strategy_events(state)})
        except Exception:
            pass

        # ── Phase 6/7: deterministic chain + investigation directives ──
        # The chain ranking explains WHY the top investigations matter to
        # the broader path; CHAIN NEXT ACTIONS makes the graph operational
        # (what each top chain wants next). Neither proposes tools.
        try:
            from app.nexus.attack_chain import (
                chain_directive_render,
                chain_next_action_render,
                update_attack_chains,
            )
            update_attack_chains(state)
            _chain_block = chain_directive_render(state)
            if _chain_block:
                prompt += "\n\n" + _chain_block
            _nab = chain_next_action_render(state)
            if _nab:
                prompt += "\n\n" + _nab
            _evs = [ev for ev in getattr(state, "attack_chain_events", None) or []
                    if ev.get("_emitted") is not True]
            for _ev in _evs:
                _ev["_emitted"] = True
                try:
                    await self._emit("attack_chain",
                                     {k: v for k, v in _ev.items()
                                      if k != "_emitted"})
                except Exception as e:
                    logger.warning(f"Failed to emit attack_chain event: {e}")
        except Exception as e:
            logger.warning(f"Failed to update attack chains in reflect: {e}")

        # ── Phase 7: state-aware investigation frontier ──
        try:
            from app.nexus.investigation import (
                frontier_render,
                investigation_summary,
                record_event,
                update_investigation_state,
            )
            update_investigation_state(state)
            _fr = frontier_render(state)
            if _fr:
                prompt += "\n\n" + _fr
            # Stage 3: deterministic coverage gaps — what meaningful
            # hypothesis has NOT been tested yet (reasoning study §26).
            try:
                from app.nexus.investigation import coverage_gaps_render
                _cg = coverage_gaps_render(state)
                if _cg:
                    prompt += "\n\n" + _cg
            except Exception as e:
                logger.warning(f"coverage render failed: {e}")
            record_event(state, "investigation_cycle_completed",
                         reason="reflection cycle finished",
                         summary=investigation_summary(state))
            try:
                await self._emit(
                    "investigation",
                    {"summary": investigation_summary(state)})
            except Exception as e:
                logger.warning(f"Failed to emit investigation event: {e}")
        except Exception as e:
            logger.warning(f"Investigation state update failed: {e}")

        # ── Phase 4: deterministic objective status (authoritative) ──
        try:
            from app.nexus.ctf_objective import (
                evaluate_objective,
                objective_block_render,
            )
            _obj_block = objective_block_render(state)
            if _obj_block:
                prompt += "\n\n" + _obj_block
            for _ev in evaluate_objective(state):
                await self._emit("objective", _ev)
        except Exception:
            pass

        prompt += "\n\nBUDGET STATUS:\n" + budget_status_render(state)

        prompt += ("\n\nVALIDATION-FIRST RULES:\n"
                   "- Never declare the mission complete while a high-confidence "
                   "potential finding remains unvalidated.\n"
                   "- Run cheap deterministic probes and form validations BEFORE "
                   "long-running scanners.\n"
                   "- A vulnerability is CONFIRMED only with POSITIVE proof: a "
                   "captured flag token or an explicit positive outcome phrase.\n"
                   "- When the same result repeats with no new evidence, switch to "
                   "a DIFFERENT TOOL CLASS.\n"
                   "- Stay within the mission scope; never touch host files outside "
                   "the mission target.")

        if state.plateau_streak >= 2:
            prompt += f"\n\nPlateau streak: {state.plateau_streak}"
            prompt += "\nDIFFERENT TOOL CLASS"

        mc = state.mission_context or {}
        try:
            ctx = MissionContext(**mc).render_for_model()
        except Exception:
            try:
                ctx = MissionContext.from_target(state.target or "127.0.0.1").render_for_model()
            except Exception:
                ctx = "<mission-context> unavailable"
        prompt += "\n\n<mission-context>\n" + ctx

        policy_section = ""
        if last_step.outcome:
            od = last_step.outcome
            try:
                pol = ExecutionOutcome(
                    tool=od.get("tool", "unknown"),
                    argv=od.get("argv", []),
                    target=od.get("target", state.target or ""),
                    success=bool(od.get("success")),
                    stdout=od.get("stdout", ""),
                    stderr=od.get("stderr", ""),
                    failure_type=FailureType(od.get("failure_type", "UNKNOWN_FAILURE")),
                    policy_rule=od.get("policy_rule", ""),
                    retryable=bool(od.get("retryable", True)),
                    alternatives=od.get("alternatives", []),
                    decision=od.get("decision", "denied"),
                )
                policy_section = pol.render_for_model()
            except Exception:
                policy_section = ""
        if policy_section:
            prompt += "\n\n" + policy_section
        else:
            prompt += "\n\n<execution-policy>\ndecision: unknown\n</execution-policy>"

        mem_render = self.failed_memory.render(max_items=8)
        if mem_render:
            prompt += "\n\nSTRATEGY MEMORY:\n" + mem_render

        prompt += ("\n\navailable-capabilities:\n"
                   + render_capability_prompt_stateful(
                       state, scope_localhost=True, max_items=24))

        model_decision = route_task("evaluate mission complete and plan update")
        model_name = get_model_name(model_decision.model)

        # ── P17: single-call reflection ──
        # Previously EVERY reflection made two provider calls (raw JSON +
        # instructor-validated). Under a slow reasoning model that doubled
        # the dominant wall-time cost. Now: validated call first; the raw
        # call runs only as fallback, and its output is wrapped into the
        # same attribute shape the downstream code expects.
        reflection = None
        raw: Dict[str, Any] = {}
        try:
            reflection = await generate_validated(model_name, prompt,
                                                  ReflectionResult, max_retries=1)
        except Exception:
            reflection = None
        if reflection is None:
            try:
                res = await generate_ai_response(model_name, prompt, format_type="json")
                if res:
                    raw = json.loads(extract_json(res))
            except Exception:
                raw = {}
            if raw:
                from types import SimpleNamespace as _NS
                reflection = _NS(
                    mission_complete=bool(raw.get("mission_complete", False)),
                    new_steps=list(raw.get("new_steps", []) or []),
                    next_capability=raw.get("next_capability"),
                    arguments=raw.get("arguments"),
                    decision=str(raw.get("decision", "continue")),
                )

        mission_complete = bool(getattr(reflection, "mission_complete", False))
        new_steps = list(getattr(reflection, "new_steps", []) or [])

        if mission_complete:
            for pf in pending_validation_candidates(state):
                vs = next_validation_step(state, pf)
                if vs is not None:
                    await self._append_step(state, vs, reason="validation-first override")
                    update_objective_phase(state)
                    return False
            if not objective_requirements_met(state):
                state.status = "incomplete"
                state.stopped_reason = "objective_not_met"
                return True
            state.status = "complete"
            state.stopped_reason = "objective_achieved_by_reflection"
            return True

        next_capability = (getattr(reflection, "next_capability", None)
                           or raw.get("next_capability"))
        arguments = (list(getattr(reflection, "arguments", None) or [])
                     or raw.get("arguments") or [])
        decision = getattr(reflection, "decision", None) or raw.get("decision", "continue")
        if next_capability:
            cmd_parts = [str(next_capability)] + [str(a) for a in arguments]
            command = " ".join(cmd_parts).strip()
            if next_capability in TOOL_CATEGORIES:
                await self._append_step(state, MissionStep(
                    id=0,
                    description=f"{decision} with {next_capability}",
                    tool=next_capability,
                    command=command or next_capability,
                    status="pending"))
            else:
                state.failed_commands.append(command)
                state.tool_attempts[next_capability] = (
                    state.tool_attempts.get(next_capability, 0) + 1)

        if new_steps:
            for s in new_steps:
                # Validated-path items are pydantic models; the raw-JSON
                # reflection fallback yields plain dicts. Accept both —
                # a malformed provider response must never kill the mission.
                sd = s.model_dump() if hasattr(s, "model_dump") else (
                    s if isinstance(s, dict) else {})
                await self._append_step(state, MissionStep(
                    id=0,
                    description=str(sd.get("description", "") or ""),
                    tool=sd.get("tool"),
                    command=sd.get("command"),
                    status="pending"))

        return (state.current_step >= len(state.steps)
                or (state.current_step == len(state.steps) - 1
                    and state.steps[state.current_step].status in ("done", "failed")))


async def run_mission(goal: str, target: str = None,
                      callback: Optional[Callable] = None,
                      ai_analysis: str = "",
                      initial_state: MissionState = None,
                      explicit_mission: bool = False,
                      mission_id: str = "") -> dict:
    """Entry point to run a full validation-first ReAct mission loop.

    ``mission_id`` (Stage 0, reasoning study §16): optional externally
    supplied mission identity (e.g. the persistence row id). When empty, a
    unique per-mission scope is generated — tool-output memory collections
    are namespaced by it so concurrent missions can never share a store."""
    if ai_analysis:
        set_ai_analysis(ai_analysis)

    # Diagnostic gate: system queries are handled conversationally.
    if not explicit_mission and any(kw in goal.lower() for kw in DIAGNOSTIC_KEYWORDS):
        set_ai_analysis("")
        return {
            "status": "rejected",
            "error": ("Diagnostic/system queries about agent capabilities are "
                      "handled conversationally, not via autonomous missions."),
            "goal": goal,
        }

    active_target = target or "127.0.0.1"

    # Reset per-mission model blacklist + router health snapshot.
    from app.nexus.router import reset_model_blacklist
    reset_model_blacklist()
    try:
        from app.services.provider_router import reset_router
        reset_router()
    except Exception:
        pass

    try:
        from app.nexus.executor import set_mission_target as _set_target
        _set_target(active_target)
    except Exception:
        pass

    planner = Planner(callback)
    state = initial_state if initial_state is not None else (
        await planner.create_initial_plan(goal, active_target))

    if state.status == "failed":
        return state.model_dump()

    # Stage 0: mission-scoped memory/telemetry identity (never shared).
    if mission_id:
        state.mission_id = mission_id
    planner._ensure_mission_scope(state)

    _apply_mission_context(state, active_target)

    if not state.max_duration or state.max_duration <= 0:
        state.max_duration = 180.0
    # P15-experiment: explicit operator override for unrestricted benchmark
    # runs (AEGISCORE_UNRESTRICTED_MODE companion). 0 = no override.
    if float(getattr(_config, "NEXUS_MISSION_DURATION", 0) or 0) > 0:
        state.max_duration = float(_config.NEXUS_MISSION_DURATION)

    # ── Phase 4: deterministic CTF objective (never an execution path) ──
    try:
        from app.nexus.ctf_objective import ensure_objective, evaluate_objective
        ensure_objective(state)
        for ev in evaluate_objective(state):
            await planner._emit("objective", ev)
    except Exception:
        pass

    # ── HITL: Plan Approval ──
    from app.nexus.enterprise.gate import approval_store
    from app.core.secret_redaction import deep_redact
    plan_summary = deep_redact("\n".join(
        [f"Step {s.id}: {s.description} ({s.command})" for s in state.steps]))

    from app.api import ws as _ws
    await _ws.broadcast("nexus_update", {
        "event": "chat_message",
        "data": {"text": f"Mission plan ({len(state.steps)} steps):\n{plan_summary}",
                 "role": "ai"}})

    if HITL_APPROVAL_REQUIRED:
        await planner._emit_status(
            "awaiting_approval", "Mission plan generated. Awaiting supervisor approval.")
        is_approved = await approval_store.request_approval(
            f"PROPOSED MISSION PLAN:\n{plan_summary}", user="planner")
    else:
        await planner._emit_status(
            "awaiting_approval", "Mission plan generated. Auto-approved (HITL disabled).")
        is_approved = True

    if not is_approved:
        state.status = "failed"
        await planner._emit("error", {"error": "Mission Plan REJECTED by supervisor or timed out."})
        return state.model_dump()

    await planner._emit_status("executing", "Mission plan approved. Starting execution.")

    state.start_time = time.time()

    try:
        while True:
            # loop-top time budget (checked BEFORE iteration increment)
            if remaining_mission_time(state) <= 0:
                state.status = "incomplete"
                state.stopped_reason = "time_budget"
                break
            if confirmed_vulnerability(state) is not None:
                state.status = "complete"
                state.stopped_reason = "vulnerability_confirmed"
                break

            state.iteration += 1
            if state.iteration > NEXUS_MAX_ITERATIONS:
                # P14: while DETERMINISTIC validation work remains actionable
                # the loop may extend past the reflection-cycle cap (bounded
                # by NEXUS_ITERATION_EXTENSION, so termination is guaranteed).
                # This is what previously starved freshly discovered API
                # surfaces: the cap broke the loop with validation steps and
                # LLM-proposed work still queued.
                _ext = max(1, int(getattr(_config, "NEXUS_ITERATION_EXTENSION", 2)))
                if state.iteration > NEXUS_MAX_ITERATIONS * _ext:
                    note_iteration_cap_stop(state)
                    break
                if _pending_validation(state) is None:
                    break

            # P5-C scope preflight for the queued step
            if state.current_step < len(state.steps):
                step = state.steps[state.current_step]
                ok, reason = _mission_scope_allowed(step, state)
                if not ok:
                    step.status = "failed"
                    step.output = reason
                    outcome = ExecutionOutcome(
                        tool=step.tool or "unknown",
                        argv=shlex.split(step.command or ""),
                        target=state.target or "", success=False,
                        decision="denied",
                        failure_type=FailureType.PATH_DENIED,
                        policy_rule="SCOPE_DENIED", retryable=False,
                        alternatives=ALTERNATIVES.get(FailureType.PATH_DENIED.value, []))
                    step.outcome = outcome.to_dict()
                    state.execution_outcomes.append(outcome.to_dict())
                    if step.command:
                        state.failed_commands.append(step.command)
                    await planner._emit("step_end", {
                        "step_id": step.id, "status": "failed",
                        "output": step.output, "command": step.command})
                    state.current_step += 1
                    continue

            # loop-top cheap probe (budget-gated, once per URL)
            probe = cheap_validation_probe(state)
            if probe is None:
                # ── P16 Fix 3: attack-chain-driven planning ──
                # When no pending-candidate probe applies, the top active
                # chain's next unprobed surface gets the cheap deterministic
                # probe instead of generic reconnaissance.
                try:
                    from app.nexus.attack_chain import chain_probe_step
                    probe = chain_probe_step(state)
                except Exception as e:
                    logger.warning(f"chain probe failed: {e}")
            if probe is not None:
                await planner._insert_probe(state, probe)

            # ── P4-C.2: deterministic validation chain (no reflection between) ──
            confirmed_break = False
            chain_steps = 0
            while True:
                pv = _pending_validation(state)
                if pv is None:
                    break
                # P8: hard invariant — the chain may never run more than
                # VALIDATION_CHAIN_MAX_STEPS consecutive steps per loop-top;
                # reflection always regains control afterwards.
                chain_steps += 1
                if chain_steps > _config.VALIDATION_CHAIN_MAX_STEPS:
                    break
                if state.current_step >= len(state.steps) or pv is not state.steps[state.current_step]:
                    await planner._insert_probe(state, pv)
                pf_key = _candidate_key_of_step(state, pv)
                n_before = len(state.evidence_items)
                t_before = time.monotonic()
                await planner.execute_step(pv, state)
                state.current_step += 1
                elapsed = time.monotonic() - t_before
                synthesize_findings(state)
                update_potential_findings(state)
                update_objective_phase(state)
                await _evaluate_objective(planner, state)
                # Phase 6/7: reconcile chains + investigation state with the
                # newly executed step (pure planning state, no execution).
                try:
                    from app.nexus.attack_chain import update_attack_chains
                    from app.nexus.investigation import (
                        record_event,
                        update_investigation_state,
                    )
                    update_attack_chains(state)
                    update_investigation_state(state)
                    record_event(
                        state, "validation_completed",
                        reason="deterministic validation step finished",
                        tool=getattr(pv, "tool", "") or "",
                        candidate_id=(pf_key or "").split("|")[0],
                        target_key=_step_target_path(pv)[:60])
                except Exception as e:
                    logger.warning(f"Failed to update attack chains in validation loop: {e}")
                if pf_key is not None:
                    vc_event = _apply_chain_control(
                        planner, state, pf_key, pv, n_before, elapsed)
                    if vc_event is not None:
                        await planner._emit("validation_decision", vc_event)
                        if vc_event.get("decision") in ("ABANDON", "ESCALATE",
                                                        "REFUTED", "CONFIRMED"):
                            # candidate resolved — reflection decides next
                            if vc_event.get("decision") == "CONFIRMED":
                                state.status = "complete"
                                state.stopped_reason = "vulnerability_confirmed"
                                confirmed_break = True
                            break
                if confirmed_vulnerability(state) is not None:
                    state.status = "complete"
                    state.stopped_reason = "vulnerability_confirmed"
                    confirmed_break = True
                    break
                if remaining_mission_time(state) <= 0:
                    state.status = "incomplete"
                    state.stopped_reason = "time_budget"
                    confirmed_break = True
                    break
            if confirmed_break:
                break

            # regular queued step
            if state.current_step < len(state.steps):
                step = state.steps[state.current_step]
                await planner.execute_step(step, state)
                state.current_step += 1
                synthesize_findings(state)
                update_potential_findings(state)
                update_objective_phase(state)
                await _evaluate_objective(planner, state)

                # P8: EXPLOITATION-phase regular steps count against the
                # escalated candidates' lifetime so escalation terminates.
                try:
                    from app.nexus.validation_control import apply_escalation_step
                    if apply_escalation_step(state):
                        update_objective_phase(state)
                except Exception:
                    pass

                # Phase 6/7: reconcile chains + investigation after this step.
                try:
                    from app.nexus.attack_chain import update_attack_chains
                    from app.nexus.investigation import (
                        record_event,
                        update_investigation_state,
                    )
                    update_attack_chains(state)
                    update_investigation_state(state)
                    record_event(
                        state, "surface_explored",
                        reason="step executed",
                        tool=getattr(step, "tool", "") or "",
                        target_key=_step_target_path(step)[:60])
                except Exception as e:
                    logger.warning(f"Failed to update attack chains in step loop: {e}")

                # V5.1 CTF/flag objective gate: stop as soon as a declared
                # flag/answer/credential objective is evidence-satisfied — no
                # unnecessary steps execute afterward. Vulnerability
                # objectives keep their existing confirmation semantics.
                ctf_reqs = [r for r in objective_requirements(state)
                            if r in ("capture_flag", "retrieve_answer",
                                     "retrieve_credential")]
                if ctf_reqs and objective_requirements_met(state):
                    state.status = "complete"
                    state.stopped_reason = "objective_achieved"
                    break
                if confirmed_vulnerability(state) is not None:
                    state.status = "complete"
                    state.stopped_reason = "vulnerability_confirmed"
                    break

            # reflection
            is_done = await planner.reflect(state)
            if state.status in ("complete", "failed", "incomplete"):
                break
            if is_done and state.iteration >= MIN_ITERATIONS:
                break
            if plateau_stop_triggered(state, min_iterations=MIN_ITERATIONS):
                state.status = "incomplete"
                state.stopped_reason = "plateau"
                break
    except Exception as _mission_crash:
        import traceback
        traceback.print_exc()
        state.status = "failed"
        # every mission leaves a trace: record WHY it crashed, never silently
        state.stopped_reason = "execution_crashed"
        await planner._emit("error", {
            "error": "Mission execution crashed",
            "exception": f"{type(_mission_crash).__name__}: {_mission_crash}"})

    # Phase 6: final chain reconciliation (no chain may remain IN_PROGRESS).
    try:
        from app.nexus.attack_chain import finalize_chains, update_attack_chains
        update_attack_chains(state)
        finalize_chains(state)
    except Exception:
        pass

    # P16: emit the full causal investigation trace before serialization.
    try:
        from app.nexus.investigation import investigation_trace
        await planner._emit("investigation_trace",
                            {"trace": investigation_trace(state)})
    except Exception as e:
        logger.warning(f"investigation trace emit failed: {e}")

    finalize_mission_status(state)

    # Evidence-backed report.
    if not state.report:
        try:
            from app.nexus.report_mission import build_mission_report
            state.report = build_mission_report(state)
        except Exception:
            state.report = ""
    state.report = planner._redact_mission_text(state.report, state)

    # Store technique in cross-mission memory if a flag was captured.
    if state.flags_captured and state.status == "complete":
        try:
            from app.nexus import memory
            from app.core.secret_redaction import deep_redact
            memory.store_technique(
                challenge_name=goal[:100],
                vulnerability_type="unknown",
                tools_used=list(set(s.tool or "" for s in state.steps if s.tool)),
                exploit_pattern=f"Completed mission using {len(state.steps)} steps",
                commands=deep_redact([s.command or "" for s in state.steps if s.command]),
                success=True,
            )
        except Exception:
            pass

    final_state = state.model_dump()
    from app.core.secret_redaction import redact_mission_payload
    final_state = redact_mission_payload(final_state)
    await planner._emit("mission_complete", {"state": final_state})
    try:
        await _ws.broadcast("nexus_update", {
            "event": "chat_message",
            "data": {"text": f"Mission complete ({state.status}): {state.stopped_reason}",
                     "role": "ai"}})
    except Exception:
        pass
    return final_state
