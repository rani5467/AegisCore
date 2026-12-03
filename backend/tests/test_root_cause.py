"""P40 — Root-cause failure tracker (L6) tests."""

import time

import pytest

from app.nexus.outcome_model import (
    ExecutionRecord,
    ExecutionStatus,
    FailureCause,
    classify_failure_cause,
)
from app.nexus.root_cause import RootCauseTracker


def _record(tool: str, cause: FailureCause, dep: str = "",
            stderr: str = "") -> ExecutionRecord:
    if cause == FailureCause.WORDLIST_MISSING:
        es = ExecutionStatus.DEPENDENCY_MISSING
    elif cause == FailureCause.TOOL_MISSING:
        es = ExecutionStatus.TOOL_NOT_FOUND
    else:
        es = ExecutionStatus.RUNTIME_ERROR
    r = ExecutionRecord(tool=tool, execution_status=es,
                         dependency_path=dep, stderr=stderr)
    r.failure_cause = cause
    return r


def test_first_failure_is_not_suppressed():
    t = RootCauseTracker()
    t.record(_record("ffuf", FailureCause.WORDLIST_MISSING, "/w/missing.txt"))
    assert t.is_suppressed(FailureCause.WORDLIST_MISSING) is False


def test_two_distinct_tools_suppress_cause():
    t = RootCauseTracker()
    t.record(_record("ffuf", FailureCause.WORDLIST_MISSING, "/w/missing.txt"))
    t.record(_record("gobuster", FailureCause.WORDLIST_MISSING, "/w/missing.txt"))
    assert t.is_suppressed(FailureCause.WORDLIST_MISSING) is True
    assert t.cause_for_tool("feroxbuster") == FailureCause.WORDLIST_MISSING
    assert t.cause_for_tool("dirsearch") == FailureCause.WORDLIST_MISSING


def test_three_occurrences_suppress_cause():
    t = RootCauseTracker()
    for _ in range(3):
        t.record(_record("ffuf", FailureCause.WORDLIST_MISSING, "/w/missing.txt"))
    assert t.is_suppressed(FailureCause.WORDLIST_MISSING) is True


def test_tool_blocked_returns_cause():
    t = RootCauseTracker()
    t.record(_record("ffuf", FailureCause.WORDLIST_MISSING, "/w/missing.txt"))
    t.record(_record("gobuster", FailureCause.WORDLIST_MISSING, "/w/missing.txt"))
    blocked, cause = t.tool_blocked("feroxbuster")
    assert blocked is True
    assert cause == FailureCause.WORDLIST_MISSING


def test_recovery_suggestions_for_wordlist_missing():
    t = RootCauseTracker()
    actions = t.suggest_recovery(FailureCause.WORDLIST_MISSING)
    assert any(a["action"] == "DISCOVER_WORDLISTS" for a in actions)
    assert any(a["action"] == "SWITCH_TO_NON_WORDLIST_TOOL" for a in actions)


def test_recovery_suggestions_for_tool_missing():
    t = RootCauseTracker()
    actions = t.suggest_recovery(FailureCause.TOOL_MISSING)
    assert any(a["action"] == "SWITCH_TOOL_CLASS" for a in actions)


def test_recovery_suggestions_for_baseline_missing():
    t = RootCauseTracker()
    actions = t.suggest_recovery(FailureCause.BASELINE_MISSING)
    assert any(a["action"] == "RECORD_BASELINE_FIRST" for a in actions)


def test_recovery_suggestions_for_spa_fallback():
    t = RootCauseTracker()
    actions = t.suggest_recovery(FailureCause.SPA_FALLBACK)
    assert any(a["action"] == "USE_STRUCTURED_DISCOVERY" for a in actions)


def test_mark_recovery_resolved_unsuppresses():
    t = RootCauseTracker()
    t.record(_record("ffuf", FailureCause.WORDLIST_MISSING, "/w/missing.txt"))
    t.record(_record("gobuster", FailureCause.WORDLIST_MISSING, "/w/missing.txt"))
    assert t.is_suppressed(FailureCause.WORDLIST_MISSING) is True
    t.mark_recovery(FailureCause.WORDLIST_MISSING, "resolved",
                    details={"wordlist": "/usr/share/seclists/Discovery/Web-Content/common.txt"})
    assert t.is_suppressed(FailureCause.WORDLIST_MISSING) is False


def test_mark_recovery_unresolved_keeps_suppression():
    t = RootCauseTracker()
    t.record(_record("ffuf", FailureCause.WORDLIST_MISSING, "/w/missing.txt"))
    t.record(_record("gobuster", FailureCause.WORDLIST_MISSING, "/w/missing.txt"))
    t.mark_recovery(FailureCause.WORDLIST_MISSING, "unresolved")
    assert t.is_suppressed(FailureCause.WORDLIST_MISSING) is True


def test_snapshot_is_bounded_and_deterministic():
    t = RootCauseTracker()
    for i in range(80):
        t.record(_record(f"tool{i}", FailureCause.RUNTIME_ERROR))
    snap = t.snapshot()
    assert len(snap) <= 64


def test_record_returns_affected_entry():
    t = RootCauseTracker()
    e = t.record(_record("ffuf", FailureCause.WORDLIST_MISSING, "/w/x.txt"))
    assert e is not None
    assert e.cause == FailureCause.WORDLIST_MISSING
    assert "ffuf" in e.tools


def test_no_failure_cause_returns_none():
    t = RootCauseTracker()
    r = ExecutionRecord(tool="curl", execution_status=ExecutionStatus.EXECUTED)
    r.failure_cause = FailureCause.NONE
    assert t.record(r) is None


def test_suppressed_causes_returns_list():
    t = RootCauseTracker()
    t.record(_record("ffuf", FailureCause.WORDLIST_MISSING, "/w/x.txt"))
    t.record(_record("gobuster", FailureCause.WORDLIST_MISSING, "/w/x.txt"))
    t.record(_record("hydra", FailureCause.AUTH_REQUIRED, stderr="auth required"))
    t.record(_record("hydra2", FailureCause.AUTH_REQUIRED, stderr="auth required"))
    sup = t.suppressed_causes()
    assert FailureCause.WORDLIST_MISSING in sup
    assert FailureCause.AUTH_REQUIRED in sup


def test_wordlist_suppression_blocks_other_wordlist_tools():
    t = RootCauseTracker()
    t.record(_record("ffuf", FailureCause.WORDLIST_MISSING, "/w/x.txt"))
    t.record(_record("gobuster", FailureCause.WORDLIST_MISSING, "/w/x.txt"))
    # even if neither of those tools failed, dirsearch is blocked
    assert t.cause_for_tool("dirsearch") == FailureCause.WORDLIST_MISSING
    assert t.cause_for_tool("wfuzz") == FailureCause.WORDLIST_MISSING
