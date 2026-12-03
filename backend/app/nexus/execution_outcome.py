"""P3-B: Structured execution outcomes for the autonomous mission loop.

Every tool attempt made by the AI planner is normalized into an
:class:`ExecutionOutcome` so the observer/reflection stages can reason about
*what happened*, *why*, and *what safer alternatives exist* — without ever
exposing bypass details or secrets to the model.

Security controls (exec_gate, SafePath, SSRF policy, HITL, auth) are NOT
modified by this module: it only *classifies* their existing deny messages.
"""

from __future__ import annotations

import re
from collections import OrderedDict
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple

from app.core.exec_gate import GateDenied


class FailureType(str, Enum):
    """Machine-readable classification of how a tool attempt ended."""

    SUCCESS = "SUCCESS"
    TOOL_ERROR = "TOOL_ERROR"
    INVALID_ARGUMENT = "INVALID_ARGUMENT"
    POLICY_DENIED = "POLICY_DENIED"
    SSRF_DENIED = "SSRF_DENIED"
    PATH_DENIED = "PATH_DENIED"
    HITL_REJECTED = "HITL_REJECTED"
    HITL_TIMEOUT = "HITL_TIMEOUT"
    TOOL_NOT_INSTALLED = "TOOL_NOT_INSTALLED"
    TIMEOUT = "TIMEOUT"
    # P15: the target itself authoritatively refused the request
    # (HTTP 4xx from the application, not a transport/tool failure).
    TARGET_REFUSED = "TARGET_REFUSED"
    PROVIDER_ERROR = "PROVIDER_ERROR"
    UNKNOWN_FAILURE = "UNKNOWN_FAILURE"
    TOOL_USAGE_ERROR = "TOOL_USAGE_ERROR"
    TOOL_RUNTIME_ERROR = "TOOL_RUNTIME_ERROR"
    TOOL_POLICY_DENIED = "TOOL_POLICY_DENIED"
    TARGET_RESPONSE = "TARGET_RESPONSE"
    TARGET_VALID_RESPONSE = "TARGET_VALID_RESPONSE"
    TARGET_TIMEOUT = "TARGET_TIMEOUT"
    TARGET_CONNECTION_ERROR = "TARGET_CONNECTION_ERROR"
    TARGET_HTTP_ERROR = "TARGET_HTTP_ERROR"
    TARGET_EMPTY_RESULT = "TARGET_EMPTY_RESULT"
    AUTH_FAILURE = "AUTH_FAILURE"
    RESOLUTION_FAILURE = "RESOLUTION_FAILURE"
    TOOL_COMPATIBILITY_REJECTED = "TOOL_COMPATIBILITY_REJECTED"
    INVALID_COMMAND = "INVALID_COMMAND"
    TOOL_FAILURE = "TOOL_FAILURE"
    TARGET_FAILURE = "TARGET_FAILURE"





def may_update_target_intelligence(outcome: ExecutionOutcome) -> bool:
    if outcome is None:
        return False
    if getattr(outcome, "observation_class", None) == "TARGET_RESPONSE":
        return True
    ftype = getattr(outcome, "failure_type", None)
    if isinstance(ftype, Enum):
        ftype = ftype.value
    if ftype in ("TOOL_USAGE_ERROR", "TOOL_NOT_INSTALLED", "TOOL_POLICY_DENIED",
                "TOOL_RUNTIME_ERROR", "POLICY_DENIED", "SSRF_DENIED", "PATH_DENIED",
                "HITL_REJECTED", "HITL_TIMEOUT", "INVALID_ARGUMENT", "TOOL_ERROR"):
        return False
    if not outcome.success and ftype != "TARGET_RESPONSE":
        return False
    return True



# Bounded capability categories per failure type. These are strategy hints for
# the model — they never contain exact bypass commands or internal details.
ALTERNATIVES: Dict[FailureType, List[str]] = {
    FailureType.SSRF_DENIED: [
        "use an approved network enumeration tool",
        # P18: loopback HTTP attacks are fully executable through the
        # sandboxed fetcher — tell the model HOW to replay its own request
        # (curl/wget are denied for loopback; local_http_fetch is the
        # sanctioned transport with identical semantics).
        "replay the SAME request through the sandboxed fetcher: "
        "local_http_fetch -m POST --data '<your body>' <http://127.0.0.1:PORT/path> "
        "(JSON bodies are sent verbatim)",
        "inspect already-collected evidence",
        "use a permitted local artifact",
    ],
    FailureType.PATH_DENIED: [
        "use an allowed artifact under the project or /tmp",
        "list already-collected evidence files",
        "change technique to avoid protected paths",
    ],
    FailureType.INVALID_ARGUMENT: [
        "repair the tool invocation to match its documented argument shape",
        "switch to another installed tool with the same capability",
    ],
    FailureType.TOOL_NOT_INSTALLED: [
        "select an installed tool from the same capability category",
    ],
    FailureType.TOOL_ERROR: [
        "retry once with reduced scope, then switch tools within the same capability",
        "use evidence from earlier steps",
    ],
    FailureType.TIMEOUT: [
        "reduce command scope (fewer targets, shorter lists) and retry",
        "choose a lighter alternative tool",
    ],
    FailureType.RESOLUTION_FAILURE: [
        "verify the target IP address or hostname",
        "do not retry requests to unresolvable or synthetic hostnames",
        "use the authorized numeric IP target",
    ],
    FailureType.HITL_REJECTED: [
        "do not repeat the approval request; choose a SAFE_READ-class strategy",
        "re-plan with an approach that stays within the approved risk level",
    ],
    FailureType.HITL_TIMEOUT: [
        "stop or re-plan; never loop on HITL approval",
    ],
    FailureType.POLICY_DENIED: [
        "choose a different tool and technique within mission scope",
    ],
    FailureType.PROVIDER_ERROR: [
        "continue with collected evidence; do not fabricate outputs",
    ],
    FailureType.UNKNOWN_FAILURE: [
        "re-plan using evidence already collected",
    ],
    FailureType.SUCCESS: [],
}


# ── Deny-message classification (deterministic, no bypass content) ───────────

_DENIAL_RULES: List[Tuple[FailureType, str, bool, re.Pattern]] = [
    (FailureType.HITL_TIMEOUT, "HITL_EXPIRED", False,
     re.compile(r"HITL.*(?:timed out|timeout|expired)", re.I)),
    (FailureType.HITL_REJECTED, "HITL_DENIED", False,
     re.compile(r"HITL.*(?:denied|not granted|rejected|declined)", re.I)),
    (FailureType.SSRF_DENIED, "URL_POLICY", False,
     re.compile(r"URL policy", re.I)),
    (FailureType.SSRF_DENIED, "SSRF_TARGET_BLOCKED", False,
     re.compile(r"SSRF", re.I)),
    (FailureType.PATH_DENIED, "SAFEPATH_PROTECTED", False,
     re.compile(r"SafePath|protected location", re.I)),
    (FailureType.INVALID_ARGUMENT, "TOOL_FLAG_UNKNOWN", True,
     re.compile(r"Flag not allowed", re.I)),
    (FailureType.INVALID_ARGUMENT, "TOOL_ARGUMENT_COUNT", True,
     re.compile(r"Too many positional arguments", re.I)),
    (FailureType.INVALID_ARGUMENT, "TOOL_FLAG_VALUE", True,
     re.compile(r"requires a value|must have a value", re.I)),
    (FailureType.INVALID_ARGUMENT, "TOOL_ARGUMENT_TYPE", True,
     re.compile(r"not a URL|is not a valid URL|invalid value", re.I)),
    (FailureType.POLICY_DENIED, "TOOL_DANGEROUS_COMBO", False,
     re.compile(r"Dangerous option combination", re.I)),
    (FailureType.POLICY_DENIED, "INTERPRETER_DENIED", False,
     re.compile(r"Interpreter .* not permitted", re.I)),
    (FailureType.POLICY_DENIED, "COMMAND_PROPOSAL_SHELL", False,
     re.compile(r"shell operators|Shell metacharacters|shell escape", re.I)),
    (FailureType.TOOL_NOT_INSTALLED, "TOOL_MISSING", False,
     re.compile(r"command not found|No such file or directory", re.I)),
    (FailureType.POLICY_DENIED, "TOOL_FORBIDDEN_ARG", False,
     re.compile(r"not allowed", re.I)),
    # P15: authoritative application-level refusal carried on the outcome
    (FailureType.TARGET_REFUSED, "TARGET_HTTP_REFUSED", True,
     re.compile(r"HTTP 4\d\d", re.I)),
]

_DEFAULT_DENIAL = (FailureType.POLICY_DENIED, "POLICY_UNKNOWN", False)


def classify_denial(exc: BaseException) -> Tuple[FailureType, str, bool]:
    """Map a gate denial exception to (failure_type, policy_rule, retryable).

    Matches the message produced by the existing security controls; never
    inspects internal bypass knowledge.
    """
    message = str(exc)
    for ftype, rule, retryable, pattern in _DENIAL_RULES:
        if pattern.search(message):
            return ftype, rule, retryable
    if isinstance(exc, GateDenied):
        return _DEFAULT_DENIAL
    return FailureType.UNKNOWN_FAILURE, "UNKNOWN", True


def classify_result(
    result: Dict[str, Any], timed_out: bool = False
) -> Tuple[FailureType, str, bool]:
    """Classify an executed tool result."""
    if timed_out or result.get("timed_out") \
            or result.get("status") == "timeout":
        return FailureType.TIMEOUT, "EXEC_TIMEOUT", True
    rc = result.get("returncode", -1)
    stdout = result.get("stdout") or ""
    stderr = result.get("stderr") or ""
    text = (stdout + "\n" + stderr).strip()
    low_text = text.lower()

    if rc == 127 or "command not found" in low_text or ("no such file or directory" in low_text and ("sh:" in low_text or "bash:" in low_text)):
        return FailureType.TOOL_NOT_INSTALLED, "TOOL_MISSING", False

    http_status = result.get("http_status")
    if http_status is None and isinstance(rc, int) and 400 <= rc < 500 \
            and result.get("status_code") == rc:
        http_status = rc

    if rc == 0 or (http_status is not None and result.get("status") == "success"):
        if http_status is not None:
            return FailureType.TARGET_RESPONSE, f"HTTP_{http_status}", True
        return FailureType.SUCCESS, "TOOL_OK", True


    if http_status is not None:
        st = int(http_status)
        if 400 <= st < 500:
            return FailureType.TARGET_REFUSED, f"HTTP_{http_status}", True
        return FailureType.TARGET_RESPONSE, f"HTTP_{http_status}", True


    if rc != 0:
        if any(h in low_text for h in (
            "[errno -2]", "name or service not known", "could not resolve host",
            "nodename nor servname provided", "failed to resolve", "no address associated with hostname",
            "target_unresolved"
        )):
            return FailureType.RESOLUTION_FAILURE, "DNS_RESOLUTION_FAILURE", False
        if any(h in low_text for h in ("usage:", "options:", "fuzz faster u fool", "invalid option", "-v2.1.0", "invalid url", "options is required", "options are required", "fatal: invalid", "one of the following options")):
            return FailureType.TOOL_USAGE_ERROR, "TOOL_USAGE_ERROR", False
        if any(m in low_text for m in ("does not exist", "missing file", "cannot open file", "wordlist file")):
            return FailureType.TOOL_RUNTIME_ERROR, "MISSING_FILE_ERROR", False
        return FailureType.TOOL_ERROR, "TOOL_RUNTIME", True

    return FailureType.SUCCESS, "TOOL_OK", True


def is_target_response(outcome: Any) -> bool:
    """Return True if outcome represents actual interaction/response from the target."""
    if outcome is None:
        return False
    ftype = getattr(outcome, "failure_type", None)
    if ftype in (FailureType.TOOL_USAGE_ERROR, FailureType.TOOL_NOT_INSTALLED, FailureType.TOOL_ERROR, FailureType.POLICY_DENIED, FailureType.UNKNOWN_FAILURE):
        return False
    return ftype in (FailureType.TARGET_RESPONSE, FailureType.TARGET_REFUSED, FailureType.SUCCESS)



# P17: scanners that exit non-zero when they find NOTHING above their
# thresholds — rc=1 with a completed run is "no matches", not a crash.
_SCANNER_NO_MATCH_TOOLS = {"gobuster", "nuclei", "nikto", "dirb", "wfuzz"}


def classify_scanner_rc(result: Dict[str, Any], tool: str) -> Optional[str]:
    """Return 'SCANNER_NO_MATCH' when a known scanner exited 1 after a
    completed run (banner present, no fatal error text). None otherwise."""
    if tool not in _SCANNER_NO_MATCH_TOOLS:
        return None
    if result.get("returncode") != 1 or result.get("timed_out"):
        return None
    text = (result.get("stdout") or "") + (result.get("stderr") or "")
    if not text.strip():
        return None
    low = text[:2000].lower()
    if any(k in low for k in ("error", "incorrect usage", "not found",
                              "traceback", "exception")):
        return None
    return "SCANNER_NO_MATCH"


def _target_key(argv: List[str]) -> str:
    """Normalized target key: host (and port) when an address is in argv."""
    host = ""
    for tok in argv:
        m = re.search(r"(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?", tok)
        if m:
            host = m.group(0).split(":")[0]
            break
        m = re.search(r"localhost(?::\d+)?", tok, re.I)
        if m:
            host = "localhost"
            break
        m = re.search(r"(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?", tok, re.I)
        if m:
            host = m.group(0).split(":")[0]
            break
    if argv and argv[0] in ("ssh", "sshpass") and len(argv) > 1:
        remote_cmd = argv[-1] if len(argv) > 2 else ""
        return f"{host}|{remote_cmd}"
    return host



@dataclass
class ExecutionOutcome:
    """Structured, model-safe description of one tool attempt."""

    tool: str
    argv: List[str] = field(default_factory=list)
    target: str = ""
    success: bool = False
    stdout: str = ""
    stderr: str = ""
    exit_code: Optional[int] = None
    http_status: Optional[int] = None
    risk_class: str = "unknown"
    decision: str = "denied"          # "allowed" | "denied" | "blocked"
    hitl_required: bool = False
    hitl_result: str = "none"         # "none" | "approved" | "denied" | "timeout"
    failure_type: FailureType = FailureType.UNKNOWN_FAILURE
    denial_reason: str = ""
    policy_rule: str = "UNKNOWN"
    retryable: bool = True
    alternatives: List[str] = field(default_factory=list)
    source: str = "planner"
    observation_class: Optional[str] = None


    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool": self.tool,
            "argv": list(self.argv),
            "target": self.target,
            "success": self.success,
            "stdout": (self.stdout or "")[:2000],
            "stderr": (self.stderr or "")[:2000],
            "exit_code": self.exit_code,
            "http_status": self.http_status,
            "risk_class": self.risk_class,
            "decision": self.decision,
            "hitl_required": self.hitl_required,
            "hitl_result": self.hitl_result,
            "failure_type": self.failure_type.value,
            "denial_reason": self.denial_reason,
            "policy_rule": self.policy_rule,
            "retryable": self.retryable,
            "alternatives": list(self.alternatives),
            "source": self.source,
        }

    def render_for_model(self) -> str:
        """Trusted policy text shown to the model (never raw tool output)."""
        alt_lines = "\n".join(f"- {a}" for a in self.alternatives) or "- none"
        state = "allowed" if self.success else "denied"
        lines = [
            f"<execution-policy>",
            f"decision: {state}",
            f"tool: {self.tool}",
            f"failure_type: {self.failure_type.value}",
            f"policy_rule: {self.policy_rule}",
            f"retryable: {str(self.retryable).lower()}",
        ]
        if self.denial_reason:
            lines.append(f"reason: {self.denial_reason[:300]}")
        lines.append("alternatives:")
        lines.append(alt_lines)
        lines.append("</execution-policy>")
        return "\n".join(lines)

    def memory_key(self) -> Tuple[str, str, str]:
        return (self.tool, self.failure_type.value, _target_key(self.argv))



    def memory_entry(self) -> Dict[str, Any]:
        val = self.denial_reason or self.stderr or ""
        reason_str = val if isinstance(val, str) else str(val)
        return {
            "tool": self.tool,
            "failure_type": self.failure_type.value,
            "policy_rule": self.policy_rule,
            "target": _target_key(self.argv),
            "retryable": self.retryable,
            "reason": reason_str[:200],
        }


def outcome_from_denial(exc: BaseException, *, argv: List[str], target: str = "",
                        risk_class: str = "unknown", source: str = "planner") -> ExecutionOutcome:
    """Build an ExecutionOutcome from a GateDenied (or subclass) exception."""
    ftype, rule, retryable = classify_denial(exc)
    return ExecutionOutcome(
        tool=argv[0] if argv else "unknown",
        argv=list(argv),
        target=target,
        success=False,
        denial_reason=str(exc),
        risk_class=risk_class,
        decision="denied",
        failure_type=ftype,
        policy_rule=rule,
        retryable=retryable,
        alternatives=list(ALTERNATIVES.get(ftype, [])),
        source=source,
    )


def structured_failure_reason(outcome: Any, exc: Optional[BaseException] = None) -> str:
    """Map outcome or exception to one of the canonical structured failure reason codes:
    CAPABILITY_DENIED, SCOPE_DENIED, EXECUTABLE_UNAVAILABLE, INVALID_ARGUMENTS, TIMEOUT, RUNNER_FAILURE.
    """
    ftype = getattr(outcome, "failure_type", None)
    rule = str(getattr(outcome, "policy_rule", "") or "").upper()
    denial = str(getattr(outcome, "denial_reason", "") or "")
    stderr = str(getattr(outcome, "stderr", "") or "")
    msg = f"{rule} {denial} {stderr} {str(exc) if exc else ''}".lower()

    if ftype == FailureType.TIMEOUT or "timeout" in msg or "deadline" in msg:
        return "TIMEOUT"
    if ftype in (FailureType.SSRF_DENIED, FailureType.PATH_DENIED) or any(
        k in msg for k in ("scope", "ssrf", "loopback", "url policy", "target", "allowlist", "protected location")
    ):
        return "SCOPE_DENIED"
    if ftype == FailureType.TOOL_NOT_INSTALLED or any(
        k in msg for k in ("tool_missing", "command not found", "no such file or directory", "executable", "not installed")
    ):
        return "EXECUTABLE_UNAVAILABLE"
    if ftype == FailureType.INVALID_ARGUMENT or any(
        k in msg for k in ("invalid argument", "flag not allowed", "argument_count", "unparseable", "invalid option")
    ):
        return "INVALID_ARGUMENTS"
    if any(k in msg for k in ("runner", "subprocess", "container", "crash", "exit code", "died", "broken pipe")):
        return "RUNNER_FAILURE"
    return "CAPABILITY_DENIED"


def outcome_from_result(result: Dict[str, Any], *, argv: List[str], target: str = "",
                        risk_class: str = "unknown", source: str = "planner",
                        timed_out: bool = False) -> ExecutionOutcome:
    """Build an ExecutionOutcome from an executed tool result dict."""
    ftype, rule, retryable = classify_result(result, timed_out=timed_out)
    # P17: a completed scanner run that simply matched nothing is a valid
    # negative result, not a tool crash.
    if ftype == FailureType.TOOL_ERROR and argv:
        no_match = classify_scanner_rc(result, argv[0])
        if no_match:
            ftype, rule = FailureType.SUCCESS, no_match
    rc = result.get("returncode")
    is_success = ftype in (FailureType.SUCCESS, FailureType.TARGET_RESPONSE, FailureType.TARGET_VALID_RESPONSE)
    _raw_http = result.get("http_status") or result.get("status_code")
    if _raw_http is None and isinstance(rule, str) and rule.startswith("HTTP_"):
        try:
            _raw_http = int(rule.split("_", 1)[1])
        except (ValueError, IndexError):
            _raw_http = None

    return ExecutionOutcome(
        tool=argv[0] if argv else "unknown",
        argv=list(argv),
        target=target,
        success=is_success,
        stdout=result.get("stdout") or result.get("output") or "",
        stderr=result.get("stderr") or result.get("error") or "",
        exit_code=rc,
        http_status=_raw_http,
        risk_class=risk_class,
        decision="allowed",
        hitl_required=bool(result.get("hitl_required")),
        hitl_result=str(result.get("hitl_result") or ("approved" if is_success else "none")),

        failure_type=ftype,
        policy_rule=rule,
        retryable=retryable,
        alternatives=list(ALTERNATIVES.get(ftype, [])),
        source=source,
    )


_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1", "0.0.0.0"}


@dataclass
class MissionContext:
    """Fixed, model-imposed scope for a mission. The AI cannot expand it."""

    scope: List[str]
    network_mode: str = "default"
    destructive: bool = False
    wireless: bool = False
    external_network: bool = False
    scheme: str = ""   # "http" | "https" when the target carried a scheme

    @classmethod
    def from_target(cls, target: Optional[str]) -> "MissionContext":
        """Parse a mission target into a fixed scope.

        Recognizes loopback targets even when given as ``host:port`` or
        ``scheme://host[:port]`` (e.g. ``127.0.0.1:8000``, ``localhost:8080``,
        ``http://127.0.0.1:8000``) so they are treated as localhost-only and the
        sanctioned loopback fetcher is offered to the model. When the target
        carries a scheme it is preserved and surfaced to the model so the agent
        never has to guess http vs https.
        """
        target = (target or "").strip()
        if not target:
            return cls(scope=["127.0.0.1"], network_mode="localhost-only")
        scheme = ""
        rest = target
        m = re.match(r"^(https?)://(.+)$", target, re.I)
        if m:
            scheme = m.group(1).lower()
            rest = m.group(2)
        hostport = rest.split("/", 1)[0].split("?", 1)[0]
        # strip userinfo (user:pass@host) if present
        if "@" in hostport:
            hostport = hostport.rsplit("@", 1)[1]
        if hostport.startswith("["):                 # [::1]:port
            host = hostport.split("]")[0] + "]"
        elif ":" in hostport:                        # host:port
            host = hostport.rsplit(":", 1)[0]
        else:
            host = hostport
        host_l = host.strip("[]").lower()
        if host_l in _LOOPBACK_HOSTS or host_l.startswith("127."):
            return cls(scope=[hostport or host], network_mode="localhost-only",
                       scheme=scheme)
        # non-loopback: keep the target exactly as supplied
        return cls(scope=[target], network_mode="default", scheme=scheme)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scope": list(self.scope),
            "network_mode": self.network_mode,
            "destructive": self.destructive,
            "wireless": self.wireless,
            "external_network": self.external_network,
            "scheme": self.scheme,
        }

    def render_for_model(self) -> str:
        lines = [
            "<mission-context>",
            f"scope: {', '.join(self.scope) or 'none'}",
            f"network_mode: {self.network_mode}",
            f"destructive: {str(self.destructive).lower()}",
            f"wireless: {str(self.wireless).lower()}",
            f"external_network: {str(self.external_network).lower()}",
            "</mission-context>",
        ]
        if self.scheme and self.scope:
            # Insert the exact URL right after the opening tag so the model
            # never has to guess the scheme.
            lines.insert(1, f"target_url: {self.scheme}://{self.scope[0]}")
        return "\n".join(lines)


_ENV_FAILURE_PATTERNS = (
    "all connection attempts failed",
    "connection refused",
    "connection reset",
    "connection timed out",
    "timed out",
    "timeout",
    "network is unreachable",
    "no route to host",
    "address already in use",
    "temporary failure in name resolution",
)


def _looks_like_env_failure(reason: str) -> bool:
    lowered = (reason or "").lower()
    return any(p in lowered for p in _ENV_FAILURE_PATTERNS)


class FailedStrategyMemory:
    """Bounded per-mission memory of failed strategies.

    Keyed by (tool, failure_type, target). Non-retryable entries hard-block
    identical re-proposals in the planner preflight; the duplicate counter is
    the P3-B hard invariant (duplicate_after_policy_denial == 0).

    Environment-style failures (connection refused, timeout, unreachable) are
    escalated to non-retryable after a bounded number of identical attempts so
    the agent stops hammering a dead or unreachable target (liveness stop).
    """

    MAX_ENTRIES = 24
    ENV_FAILURE_ATTEMPTS = 3

    def __init__(self, max_entries: int = MAX_ENTRIES) -> None:
        self._entries: "OrderedDict[Tuple[str, str, str], Dict[str, Any]]" = OrderedDict()
        self.max_entries = max_entries
        self.duplicate_after_policy_denial = 0
        self.blocked_after_memory = 0

    def remember(self, outcome: ExecutionOutcome) -> bool:
        """Record a failed strategy. Returns True when the SAME (tool,
        failure_type, target) strategy was already remembered."""
        if outcome.success:
            return False
        key = outcome.memory_key()
        existed = key in self._entries
        entry = outcome.memory_entry()
        if existed:
            self._entries[key]["attempts"] = self._entries[key].get("attempts", 1) + 1
        else:
            entry["attempts"] = 1
            self._entries[key] = entry
        if (self._entries[key].get("attempts", 1) >= self.ENV_FAILURE_ATTEMPTS
                and _looks_like_env_failure(self._entries[key].get("reason", ""))):
            self._entries[key]["retryable"] = False
        while len(self._entries) > self.max_entries:
            self._entries.popitem(last=False)
        return existed

    def repeat_of(self, outcome: ExecutionOutcome) -> bool:
        """True when this outcome repeats an already-remembered non-retryable strategy."""
        key = outcome.memory_key()
        entry = self._entries.get(key)
        if entry is None:
            return False
        if entry.get("retryable"):
            return False
        return True

    def repeat_of_any(self, outcome: ExecutionOutcome) -> bool:
        """True when this outcome repeats a non-retryable strategy for the SAME
        tool+target regardless of exact failure_type (e.g. runtime rc=127)."""
        tool, target = outcome.tool, _target_key(outcome.argv)
        for key, entry in reversed(list(self._entries.items())):
            if entry.get("retryable"):
                continue
            if key[0] == tool and (key[2] == target or key[2] == "" or target == ""):
                return True
        return False

    def count_duplicate(self) -> None:
        """Register a blocked duplicate repeat (P3-B hard invariant counter)."""
        self.duplicate_after_policy_denial += 1
        self.blocked_after_memory += 1

    def repeat_blocked(self, outcome: ExecutionOutcome) -> bool:
        """Register a blocked duplicate; returns True if it was one."""
        if self.repeat_of(outcome):
            self.count_duplicate()
            return True
        return False

    def render(self, max_items: int = 8) -> str:
        entries = list(self._entries.values())[-max_items:]
        if not entries:
            return ""
        lines = ["<failed-strategies>"]
        for e in entries:
            lines.append(
                f"- {e['tool']} [{e['failure_type']}] rule={e['policy_rule']} "
                f"target={e['target'] or 'any'} retryable={str(e['retryable']).lower()} attempts={e.get('attempts', 1)}"
            )
        lines.append("</failed-strategies>")
        return "\n".join(lines)

    def snapshot(self, max_items: int = 8) -> List[Dict[str, Any]]:
        return list(self._entries.values())[-max_items:]
