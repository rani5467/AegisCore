"""P40 — Planner L6 root-cause integration.

The planner must consult the root-cause tracker before launching a step
and refuse to launch a second wordlist scanner after the first one
failed with WORDLIST_MISSING.
"""

import asyncio
import pytest

from app.nexus.outcome_model import (
    ExecutionRecord,
    ExecutionStatus,
    FailureCause,
    classify_failure_cause,
)
from app.nexus.root_cause import RootCauseTracker


def test_root_cause_blocks_second_wordlist_tool():
    t = RootCauseTracker()
    # ffuf fails
    r1 = ExecutionRecord(tool="ffuf",
                         execution_status=ExecutionStatus.DEPENDENCY_MISSING,
                         dependency_path="/usr/share/wordlists/missing.txt")
    r1.failure_cause = classify_failure_cause(r1)
    t.record(r1)
    # gobuster fails
    r2 = ExecutionRecord(tool="gobuster",
                         execution_status=ExecutionStatus.DEPENDENCY_MISSING,
                         dependency_path="/usr/share/wordlists/missing.txt")
    r2.failure_cause = classify_failure_cause(r2)
    t.record(r2)
    # feroxbuster should now be blocked
    blocked, cause = t.tool_blocked("feroxbuster")
    assert blocked is True
    assert cause == FailureCause.WORDLIST_MISSING
    # dirsearch should also be blocked
    blocked2, _ = t.tool_blocked("dirsearch")
    assert blocked2 is True
    # a non-wordlist tool is NOT blocked
    blocked3, _ = t.tool_blocked("sqlmap")
    assert blocked3 is False


def test_recovery_action_marks_unresolved_does_not_unblock():
    t = RootCauseTracker()
    r1 = ExecutionRecord(tool="ffuf",
                         execution_status=ExecutionStatus.DEPENDENCY_MISSING,
                         dependency_path="/usr/share/wordlists/missing.txt")
    r1.failure_cause = classify_failure_cause(r1)
    t.record(r1)
    r2 = ExecutionRecord(tool="gobuster",
                         execution_status=ExecutionStatus.DEPENDENCY_MISSING,
                         dependency_path="/usr/share/wordlists/missing.txt")
    r2.failure_cause = classify_failure_cause(r2)
    t.record(r2)
    t.mark_recovery(FailureCause.WORDLIST_MISSING, "unresolved",
                    details={"reason": "no wordlists installed"})
    blocked, _ = t.tool_blocked("feroxbuster")
    assert blocked is True


def test_recovery_action_marks_resolved_unblocks():
    t = RootCauseTracker()
    r1 = ExecutionRecord(tool="ffuf",
                         execution_status=ExecutionStatus.DEPENDENCY_MISSING,
                         dependency_path="/usr/share/wordlists/missing.txt")
    r1.failure_cause = classify_failure_cause(r1)
    t.record(r1)
    r2 = ExecutionRecord(tool="gobuster",
                         execution_status=ExecutionStatus.DEPENDENCY_MISSING,
                         dependency_path="/usr/share/wordlists/missing.txt")
    r2.failure_cause = classify_failure_cause(r2)
    t.record(r2)
    t.mark_recovery(FailureCause.WORDLIST_MISSING, "resolved",
                    details={"wordlist": "/usr/share/seclists/common.txt"})
    blocked, _ = t.tool_blocked("feroxbuster")
    assert blocked is False
