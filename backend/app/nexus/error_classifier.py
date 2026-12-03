"""Additive hardening: error interpretation and execution outcome separation.

Separates:
- TARGET_RESPONSE_ERROR
- TOOL_EXECUTION_ERROR
- POLICY_DENIAL
- NETWORK_ERROR
- VALIDATION_FAILURE
- APPLICATION_ERROR_RESPONSE

RULE: Only APPLICATION_ERROR_RESPONSE can directly become application evidence.
Tool/runtime errors (e.g. "Cannot read properties of undefined (reading 'data')",
missing dependencies, policy denials, connection timeouts) must NEVER become
vulnerability evidence.
"""
from __future__ import annotations

import re

TARGET_RESPONSE_ERROR = "TARGET_RESPONSE_ERROR"
TOOL_EXECUTION_ERROR = "TOOL_EXECUTION_ERROR"
POLICY_DENIAL = "POLICY_DENIAL"
NETWORK_ERROR = "NETWORK_ERROR"
VALIDATION_FAILURE = "VALIDATION_FAILURE"
APPLICATION_ERROR_RESPONSE = "APPLICATION_ERROR_RESPONSE"

_TOOL_ERROR_PATTERNS = (
    r"Cannot read properties of undefined",
    r"TypeError: Cannot read",
    r"command not found",
    r"No such file or directory",
    r"ModuleNotFoundError:",
    r"ImportError:",
    r"SyntaxError: invalid syntax",
    r"Traceback \(most recent call last\):",
    r"unrecognized argument",
    r"invalid option --",
    r"error: required argument",
    r"failed to initialize",
    r"GUI-dependent tool",
)

_POLICY_DENIAL_PATTERNS = (
    r"GateDenied",
    r"denied by policy",
    r"policy rule",
    r"Local addresses are not allowed",
    r"UNKNOWN_TOOL",
    r"Execution denied:",
)

_NETWORK_ERROR_PATTERNS = (
    r"Connection refused",
    r"Could not resolve host",
    r"Failed to connect to",
    r"Network is unreachable",
    r"ECONNREFUSED",
    r"timed out after",
    r"Operation timed out",
)


def classify_execution_error(
    returncode: int,
    stdout: str = "",
    stderr: str = "",
    tool: str = "",
) -> str:
    """Classify execution outcome into one of the 6 distinct error categories."""
    combined = f"{stdout}\n{stderr}".strip()

    # 1. Policy denials
    if any(re.search(p, combined, re.I) for p in _POLICY_DENIAL_PATTERNS):
        return POLICY_DENIAL

    # 2. Network errors
    if any(re.search(p, combined, re.I) for p in _NETWORK_ERROR_PATTERNS):
        return NETWORK_ERROR

    # 3. Tool execution / runtime errors
    if returncode == 127 or any(re.search(p, combined) for p in _TOOL_ERROR_PATTERNS):
        return TOOL_EXECUTION_ERROR

    # 4. Target application error responses (e.g. SQL error in application JSON or Express error)
    if any(k in combined.lower() for k in ("sql error", "sqlite_error", "sequelize", "syntax error in query")):
        return APPLICATION_ERROR_RESPONSE

    # 5. Target response error (generic HTTP 5xx or server proxy error)
    if "502 Bad Gateway" in combined or "503 Service Unavailable" in combined or "504 Gateway Time-out" in combined:
        return TARGET_RESPONSE_ERROR

    if returncode != 0:
        return VALIDATION_FAILURE

    return APPLICATION_ERROR_RESPONSE


def is_tool_or_runtime_error(
    output: str,
    returncode: int = 0,
) -> bool:
    """True if output represents a tool execution error, policy denial, or network failure."""
    cls = classify_execution_error(returncode, stdout=output)
    return cls in (TOOL_EXECUTION_ERROR, POLICY_DENIAL, NETWORK_ERROR)
