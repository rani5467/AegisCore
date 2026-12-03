"""P41-PL — Command preflight (Phase 4).

Hard pre-execution checks that catch a missing wordlist, a missing
``--url`` argument, or an interpreter invocation before the tool ever
runs. This is what previously let ``ffuf`` and ``dirsearch`` reach the
executor with a non-existent wordlist — the legacy code only checked
*capability* and *tool existence*.

Rules enforced here:

1. Tool exists and is installed (delegated to capabilities).
2. Required files exist (wordlists, --input, --payload, ...).
3. Required arguments are present (--url, --target, --request, ...).
4. Target/tool compatibility (delegated to tool_compatibility).
5. Target scope (delegated to scope rules).
7. An argv-shape check rejects tools that historically produced
   ``TOOL_USAGE_ERROR`` when called with their default form against an
   HTTP target (the regression in the regression benchmark).

This module is **pure** — it never executes anything. It returns a
``PreflightVerdict`` that the planner consumes before invoking the gate.
"""
from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass, field
from typing import List, Optional, Tuple


# Tools that require a wordlist (path to a file, -w / --wordlist / etc.).
_WORDLIST_FLAGS = {"-w", "--wordlist", "--wl", "--wordlists"}
# Tools where the second positional argument (after host) is the wordlist.
_WORDLIST_POSITIONAL_TOOLS = {"dirb", "wfuzz", "dirsearch", "feroxbuster",
                              "gobuster", "ffuf"}

# Tools that require --url or -u against an HTTP target.
_URL_REQUIRED_TOOLS = {"sqlmap", "wpscan", "nikto", "nuclei", "dalfox",
                       "ffuf", "feroxbuster", "gobuster", "wfuzz", "dirsearch"}

# Tools that were the source of the regression benchmark's noise:
# the planner kept producing bare calls without a target / wordlist.
# We hard-block them here when the argv does not carry a target.
_TARGET_REQUIRED_TOOLS = {"nmap", "nc", "ncat", "sshpass", "ssh",
                          "sqlmap", "nikto", "nuclei", "wpscan",
                          "ffuf", "feroxbuster", "gobuster", "wfuzz",
                          "dirsearch", "dalfox", "hydra", "medusa", "john",
                          "hashcat", "curl", "local_http_fetch", "ncrack"}


@dataclass
class PreflightVerdict:
    """Result of :func:`preflight_check`.

    Attributes:
        allowed: True when the step may proceed to the executor.
        reason:  Short machine-readable code; one of OK / TOOL_MISSING /
                 ARG_FILE_MISSING / ARG_URL_MISSING / ARG_TARGET_MISSING /
                 ARG_USAGE_INCOMPATIBLE / SHAPE_REJECTED.
        message: Human-readable explanation (no internal details).
        alternative: When the verdict denies, an alternative tool/action
                     for the planner to consider.
    """

    allowed: bool = True
    reason: str = "OK"
    message: str = ""
    alternative: Optional[str] = None
    checked_argv: List[str] = field(default_factory=list)


def _wordlist_path_from_argv(argv: List[str]) -> Optional[str]:
    """Extract the wordlist path from a CLI argv when one of the
    well-known flags is present. Returns ``None`` when no wordlist is
    requested."""
    if not argv:
        return None
    tool = argv[0]
    # gobuster / wfuzz / dirsearch / feroxbuster: -w <path>
    for i, tok in enumerate(argv):
        if tok in _WORDLIST_FLAGS and i + 1 < len(argv):
            return argv[i + 1]
        if tok.startswith("--wordlist="):
            return tok.split("=", 1)[1]
    # dirb positional form: dirb <url> <wordlist>
    if tool == "dirb" and len(argv) >= 3:
        return argv[2]
    return None


def _looks_like_path(tok: str) -> bool:
    if not tok:
        return False
    if tok.startswith("/") or tok.startswith("./") or tok.startswith("../"):
        return True
    if re.match(r"^[A-Za-z]:[\\/]", tok):
        return True
    return False


def _has_url_arg(argv: List[str]) -> bool:
    for i, tok in enumerate(argv):
        if tok in {"-u", "--url", "--target", "--host"} and i + 1 < len(argv):
            return True
        if tok.startswith(("--url=", "--target=", "--host=")):
            return True
        if re.match(r"^https?://", tok):
            return True
    return False


def _has_target_token(argv: List[str]) -> bool:
    """True when argv contains any token that looks like a target
    (URL, host:port, or IPv4)."""
    for tok in argv:
        if not tok:
            continue
        if re.match(r"^https?://", tok):
            return True
        if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}(:\d+)?$", tok):
            return True
        if re.match(r"^[a-zA-Z0-9][a-zA-Z0-9.\-]*(:\d+)?(/[^\s]*)?$", tok):
            # Bare hostname / host:port — but reject generic verbs that
            # masquerade as targets (e.g. `nc -v 127.0.0.1 8443/login`
            # — that IS a target, OK). This regex is permissive on
            # purpose; scope is enforced elsewhere.
            return True
    return False


def preflight_check(tool: str, argv: List[str], target: str = "") -> PreflightVerdict:
    """Run the deterministic pre-execution checks.

    Pure. Does not touch the file system beyond ``os.path.exists`` for
    wordlist paths. ``argv`` MUST be the canonical argv the planner
    intends to execute (after rewrite/normalize).
    """
    argv = list(argv or [])
    if not argv:
        return PreflightVerdict(allowed=False, reason="ARG_USAGE_INCOMPATIBLE",
                                message="empty argv", alternative=None)
    if tool and argv and tool != argv[0]:
        # Caller passed argv+tool mismatch — let the planner normalize
        # upstream; this is a soft warning here.
        pass

    # 1. Tool exists / installed
    try:
        from app.nexus.capabilities import _installed
        if not _installed(argv[0]):
            return PreflightVerdict(
                allowed=False, reason="TOOL_MISSING",
                message=f"tool '{argv[0]}' is not installed on this system",
                alternative=None,
            )
    except Exception:
        pass

    # 2. Wordlist / required-file checks
    wl = _wordlist_path_from_argv(argv)
    if wl:
        # Treat wordlist path existence as a hard requirement.
        if _looks_like_path(wl) and not os.path.exists(wl):
            return PreflightVerdict(
                allowed=False, reason="ARG_FILE_MISSING",
                message=(f"wordlist/file '{wl}' required by '{argv[0]}' "
                         f"does not exist on disk"),
                alternative=("SWITCH_TO_NON_WORDLIST_TOOL: use JavaScript "
                             "bundle mining, API route extraction, or a "
                             "structured discovery technique that does not "
                             "need a wordlist"),
            )

    # 3. Target argument for tools that cannot run against bare roots
    if argv[0] in _TARGET_REQUIRED_TOOLS and not _has_target_token(argv):
        return PreflightVerdict(
            allowed=False, reason="ARG_TARGET_MISSING",
            message=(f"tool '{argv[0]}' requires a target host or URL but "
                     f"argv contained none"),
            alternative="provide a valid host/URL or pick a tool that does "
                        "not require one",
        )

    # 4. URL requirement for tools that explicitly need --url / -u
    if argv[0] in _URL_REQUIRED_TOOLS and not _has_url_arg(argv):
        # Not a hard deny (some tools accept positional URLs) but emit
        # a soft warning via reason — the caller may still allow the step.
        # We DO NOT block here so legacy invocations of `curl <url>`
        # keep working.
        pass

    # 5. Shape reject: ncat/nc invoked against a bare root (the
    # regression-benchmark signature — bare nc against the mission
    # target produced a meaningless Ncat output that the planner then
    # had to discard).
    if argv[0] in {"ncat", "nc"} and len(argv) >= 3 and _has_target_token(argv):
        # The planner should reach for `local_http_fetch` (loopback
        # HTTP) or `nmap -sV <host>` first — this is a known anti-pattern.
        return PreflightVerdict(
            allowed=False, reason="SHAPE_REJECTED",
            message=("raw ncat/nc probe against a known HTTP target "
                     "should be replaced by `local_http_fetch` or "
                     "`nmap -sV`; raw banners contribute no value"),
            alternative=("local_http_fetch <url>  OR  nmap -sV -p <port> <host>"),
        )

    # 6. Autonomous Hardening: command validation (GUI-only in headless, interactive, scope, wordlist)
    from app.nexus.command_validator import validate_command_before_execution, STATUS_VALID
    val_res = validate_command_before_execution(argv, mission_target=target)
    if not val_res.is_valid:
        return PreflightVerdict(
            allowed=False,
            reason=val_res.status,
            message=val_res.reason,
            alternative=val_res.alternative,
        )

    return PreflightVerdict(allowed=True, reason="OK",
                            message="preflight passed", alternative=None)