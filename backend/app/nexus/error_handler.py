"""Smart Error Recovery — pattern-based error classification + auto-retry with alternatives + backoff."""

import re
import time
import logging
import traceback
from enum import Enum
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)


class ErrorType(Enum):
    TIMEOUT = "timeout"
    PERMISSION_DENIED = "permission_denied"
    NETWORK_UNREACHABLE = "network_unreachable"
    RATE_LIMITED = "rate_limited"
    TOOL_NOT_FOUND = "tool_not_found"
    INVALID_PARAMETERS = "invalid_parameters"
    RESOURCE_EXHAUSTED = "resource_exhausted"
    AUTHENTICATION_FAILED = "authentication_failed"
    TARGET_UNREACHABLE = "target_unreachable"
    PARSING_ERROR = "parsing_error"
    UNKNOWN = "unknown"


class RecoveryAction(Enum):
    RETRY_WITH_BACKOFF = "retry_with_backoff"
    RETRY_WITH_REDUCED_SCOPE = "retry_with_reduced_scope"
    SWITCH_TO_ALTERNATIVE_TOOL = "switch_to_alternative_tool"
    ADJUST_PARAMETERS = "adjust_parameters"
    ESCALATE_TO_HUMAN = "escalate_to_human"
    GRACEFUL_DEGRADATION = "graceful_degradation"
    ABORT_OPERATION = "abort_operation"


@dataclass
class ErrorContext:
    tool_name: str
    target: str
    parameters: dict[str, Any]
    error_type: ErrorType
    error_message: str
    attempt_count: int
    previous_errors: list[str] = field(default_factory=list)


@dataclass
class RecoveryStrategy:
    action: RecoveryAction
    parameters: dict[str, Any]
    max_attempts: int = 1
    backoff_multiplier: float = 2.0
    success_probability: float = 0.5
    estimated_time: int = 30


_ERROR_PATTERNS: dict[str, ErrorType] = {
    r"timeout|timed out|connection timeout|read timeout|operation timed out": ErrorType.TIMEOUT,
    r"permission denied|access denied|forbidden|not authorized|insufficient privileges": ErrorType.PERMISSION_DENIED,
    r"network unreachable|host unreachable|no route to host|connection refused|connection reset": ErrorType.NETWORK_UNREACHABLE,
    r"rate limit|too many requests|throttled|429|quota exceeded": ErrorType.RATE_LIMITED,
    r"command not found|no such file or directory|not found|executable not found": ErrorType.TOOL_NOT_FOUND,
    r"invalid argument|invalid option|invalid parameter|unknown option|bad parameter|syntax error": ErrorType.INVALID_PARAMETERS,
    r"out of memory|memory error|disk full|no space left|too many open files": ErrorType.RESOURCE_EXHAUSTED,
    r"authentication failed|login failed|invalid credentials|unauthorized|invalid token": ErrorType.AUTHENTICATION_FAILED,
    r"target unreachable|host not found|dns resolution failed": ErrorType.TARGET_UNREACHABLE,
    r"parse error|parsing failed|invalid format|malformed|json decode error": ErrorType.PARSING_ERROR,
}

_TOOL_ALTERNATIVES: dict[str, list[str]] = {
    "nmap": ["masscan", "rustscan"],
    "gobuster": ["ffuf", "feroxbuster", "dirb"],
    "ffuf": ["gobuster", "feroxbuster"],
    "nuclei": ["nikto", "jaeles"],
    "sqlmap": ["sqlninja"],
    "subfinder": ["amass", "assetfinder"],
    "amass": ["subfinder", "assetfinder"],
    "ghidra": ["radare2", "objdump", "gdb"],
    "tcp_interact": ["ncat", "socat", "python3"],
    "sshpass": ["ssh-keygen"],
    "python3": ["bash"],
}

_PARAMETER_ADJUSTMENTS: dict[str, dict[ErrorType, dict[str, Any]]] = {
    "nmap": {
        ErrorType.TIMEOUT: {"timing": "-T2", "reduce_ports": True},
        ErrorType.RATE_LIMITED: {"timing": "-T1", "delay": "1000ms"},
        ErrorType.RESOURCE_EXHAUSTED: {"max_parallelism": "10"},
    },
    "gobuster": {
        ErrorType.TIMEOUT: {"threads": "10", "timeout": "30s"},
        ErrorType.RATE_LIMITED: {"threads": "5", "delay": "1s"},
    },
    "ffuf": {
        ErrorType.TIMEOUT: {"threads": "10", "timeout": "30"},
        ErrorType.RATE_LIMITED: {"threads": "5", "rate": "10"},
    },
    "nuclei": {
        ErrorType.TIMEOUT: {"concurrency": "10", "timeout": "30"},
        ErrorType.RATE_LIMITED: {"rate-limit": "10", "concurrency": "5"},
    },
}

_RECOVERY_STRATEGIES: dict[ErrorType, list[RecoveryStrategy]] = {
    ErrorType.TIMEOUT: [
        RecoveryStrategy(RecoveryAction.RETRY_WITH_BACKOFF, {"initial_delay": 5, "max_delay": 60}, max_attempts=3, backoff_multiplier=2.0, success_probability=0.7, estimated_time=30),
        RecoveryStrategy(RecoveryAction.RETRY_WITH_REDUCED_SCOPE, {"reduce_timeout": True}, max_attempts=2, success_probability=0.8, estimated_time=45),
        RecoveryStrategy(RecoveryAction.SWITCH_TO_ALTERNATIVE_TOOL, {"prefer_faster_tools": True}, success_probability=0.6, estimated_time=60),
    ],
    ErrorType.PERMISSION_DENIED: [
        RecoveryStrategy(RecoveryAction.ADJUST_PARAMETERS, {"try_sudo": True}, success_probability=0.7, estimated_time=10),
        RecoveryStrategy(RecoveryAction.SWITCH_TO_ALTERNATIVE_TOOL, {"no_privileges": True}, success_probability=0.5, estimated_time=30),
        RecoveryStrategy(RecoveryAction.ESCALATE_TO_HUMAN, {"message": "Privilege escalation required", "urgency": "medium"}, success_probability=0.9, estimated_time=300),
    ],
    ErrorType.NETWORK_UNREACHABLE: [
        RecoveryStrategy(RecoveryAction.RETRY_WITH_BACKOFF, {"initial_delay": 10, "max_delay": 120}, max_attempts=3, backoff_multiplier=2.0, success_probability=0.6, estimated_time=60),
        RecoveryStrategy(RecoveryAction.SWITCH_TO_ALTERNATIVE_TOOL, {"prefer_offline": True}, success_probability=0.4, estimated_time=30),
    ],
    ErrorType.RATE_LIMITED: [
        RecoveryStrategy(RecoveryAction.RETRY_WITH_BACKOFF, {"initial_delay": 30, "max_delay": 300}, max_attempts=5, backoff_multiplier=1.5, success_probability=0.9, estimated_time=180),
        RecoveryStrategy(RecoveryAction.ADJUST_PARAMETERS, {"reduce_rate": True}, max_attempts=2, success_probability=0.8, estimated_time=120),
    ],
    ErrorType.TOOL_NOT_FOUND: [
        RecoveryStrategy(RecoveryAction.SWITCH_TO_ALTERNATIVE_TOOL, {"find_equivalent": True}, success_probability=0.7, estimated_time=15),
        RecoveryStrategy(RecoveryAction.ESCALATE_TO_HUMAN, {"message": "Tool installation required", "urgency": "low"}, success_probability=0.9, estimated_time=600),
    ],
    ErrorType.INVALID_PARAMETERS: [
        RecoveryStrategy(RecoveryAction.ADJUST_PARAMETERS, {"use_defaults": True}, max_attempts=3, success_probability=0.8, estimated_time=10),
        RecoveryStrategy(RecoveryAction.SWITCH_TO_ALTERNATIVE_TOOL, {"simpler_interface": True}, success_probability=0.6, estimated_time=30),
    ],
    ErrorType.RESOURCE_EXHAUSTED: [
        RecoveryStrategy(RecoveryAction.RETRY_WITH_REDUCED_SCOPE, {"reduce_memory": True, "reduce_threads": True}, max_attempts=2, success_probability=0.7, estimated_time=60),
        RecoveryStrategy(RecoveryAction.RETRY_WITH_BACKOFF, {"initial_delay": 60, "max_delay": 300}, max_attempts=2, backoff_multiplier=2.0, success_probability=0.5, estimated_time=180),
    ],
    ErrorType.AUTHENTICATION_FAILED: [
        RecoveryStrategy(RecoveryAction.ESCALATE_TO_HUMAN, {"message": "Authentication credentials required", "urgency": "high"}, success_probability=0.9, estimated_time=300),
        RecoveryStrategy(RecoveryAction.SWITCH_TO_ALTERNATIVE_TOOL, {"no_auth": True}, success_probability=0.4, estimated_time=30),
    ],
    ErrorType.TARGET_UNREACHABLE: [
        RecoveryStrategy(RecoveryAction.RETRY_WITH_BACKOFF, {"initial_delay": 15, "max_delay": 180}, max_attempts=3, backoff_multiplier=2.0, success_probability=0.6, estimated_time=90),
        RecoveryStrategy(RecoveryAction.GRACEFUL_DEGRADATION, {"skip_target": True}, success_probability=1.0, estimated_time=5),
    ],
    ErrorType.PARSING_ERROR: [
        RecoveryStrategy(RecoveryAction.ADJUST_PARAMETERS, {"change_output_format": True}, max_attempts=2, success_probability=0.7, estimated_time=20),
        RecoveryStrategy(RecoveryAction.SWITCH_TO_ALTERNATIVE_TOOL, {"better_output": True}, success_probability=0.6, estimated_time=30),
    ],
    ErrorType.UNKNOWN: [
        RecoveryStrategy(RecoveryAction.RETRY_WITH_BACKOFF, {"initial_delay": 5, "max_delay": 30}, max_attempts=2, backoff_multiplier=2.0, success_probability=0.3, estimated_time=45),
        RecoveryStrategy(RecoveryAction.ESCALATE_TO_HUMAN, {"message": "Unknown error encountered", "urgency": "medium"}, success_probability=0.9, estimated_time=300),
    ],
}


def classify_error(error_message: str) -> ErrorType:
    error_text = error_message.lower()
    for pattern, error_type in _ERROR_PATTERNS.items():
        if re.search(pattern, error_text, re.IGNORECASE):
            return error_type
    return ErrorType.UNKNOWN


def get_alternative_tool(failed_tool: str) -> str | None:
    alternatives = _TOOL_ALTERNATIVES.get(failed_tool, [])
    return alternatives[0] if alternatives else None


def auto_adjust_parameters(tool: str, error_type: ErrorType, original_params: dict[str, Any] | None = None) -> dict[str, Any]:
    adjustments = _PARAMETER_ADJUSTMENTS.get(tool, {}).get(error_type, {})
    if not adjustments:
        if error_type == ErrorType.TIMEOUT:
            adjustments = {"timeout": "60", "threads": "5"}
        elif error_type == ErrorType.RATE_LIMITED:
            adjustments = {"delay": "2s", "threads": "3"}
        elif error_type == ErrorType.RESOURCE_EXHAUSTED:
            adjustments = {"threads": "3", "memory_limit": "1G"}
    adjusted = dict(original_params or {})
    adjusted.update(adjustments)
    return adjusted


def select_best_strategy(error_type: ErrorType, attempt_count: int) -> RecoveryStrategy:
    strategies = _RECOVERY_STRATEGIES.get(error_type, _RECOVERY_STRATEGIES[ErrorType.UNKNOWN])
    viable = [s for s in strategies if attempt_count <= s.max_attempts]
    if not viable:
        return RecoveryStrategy(
            RecoveryAction.ABORT_OPERATION, {"message": "All recovery attempts exhausted"},
            success_probability=0.0, estimated_time=0,
        )
    scored = []
    for s in viable:
        adjusted_prob = s.success_probability * (0.9 ** (attempt_count - 1))
        score = adjusted_prob - (s.estimated_time / 1000.0)
        scored.append((score, s))
    scored.sort(key=lambda x: x[0], reverse=True)
    return scored[0][1]


def handle_command_failure(
    tool: str,
    error_message: str,
    params: dict[str, Any] | None = None,
    attempt_count: int = 1,
) -> dict[str, Any]:
    error_type = classify_error(error_message)
    strategy = select_best_strategy(error_type, attempt_count)

    result = {
        "error_type": error_type.value,
        "strategy": strategy.action.value,
        "strategy_params": strategy.parameters,
        "alternative_tool": None,
        "adjusted_params": None,
        "retry_delay": None,
        "message": None,
    }

    if strategy.action == RecoveryAction.RETRY_WITH_BACKOFF:
        initial = strategy.parameters.get("initial_delay", 5)
        max_delay = strategy.parameters.get("max_delay", 60)
        delay = min(initial * (strategy.backoff_multiplier ** (attempt_count - 1)), max_delay)
        result["retry_delay"] = delay
        result["message"] = f"Retrying in {delay:.0f}s (attempt {attempt_count})"

    elif strategy.action == RecoveryAction.SWITCH_TO_ALTERNATIVE_TOOL:
        alt = get_alternative_tool(tool)
        result["alternative_tool"] = alt
        result["message"] = f"Try alternative tool: {alt}" if alt else "No alternative found"

    elif strategy.action == RecoveryAction.ADJUST_PARAMETERS:
        adj = auto_adjust_parameters(tool, error_type, params)
        result["adjusted_params"] = adj
        result["message"] = f"Adjusted parameters: {adj}"

    elif strategy.action == RecoveryAction.ESCALATE_TO_HUMAN:
        result["message"] = strategy.parameters.get("message", "Escalating to human operator")
        result["urgency"] = strategy.parameters.get("urgency", "medium")

    elif strategy.action == RecoveryAction.GRACEFUL_DEGRADATION:
        result["message"] = "Continuing with degraded functionality"

    elif strategy.action == RecoveryAction.ABORT_OPERATION:
        result["message"] = "Aborting operation"

    logger.info("Error recovery [%s] for tool %s: %s", error_type.value, tool, result["message"])
    return result
