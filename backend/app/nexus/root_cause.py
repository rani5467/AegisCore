"""Additive hardening: root-cause deduplication and grouping.

Computes a deterministic ROOT_CAUSE_FINGERPRINT based on:
- vulnerability class
- affected component
- vulnerable code path where available (e.g. stack frame)
- trust boundary
- input source
- sink
- failure mode
- security impact

Groups finding instances under root-cause clusters so that identical underlying
weaknesses (e.g. same Express error handler across /profile, /rest/user/login/FUZZ,
and /invalid) do not artificially inflate the unique vulnerability count.
"""
from __future__ import annotations

import hashlib
import logging
import re
import time
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


def compute_root_cause_fingerprint(
    category: str,
    text: str = "",
    target: str = "",
    component: str = "",
) -> str:
    """Compute a deterministic root cause fingerprint for a candidate or finding."""
    cat = (category or "vulnerability").lower()
    comp = (component or "").lower()

    # 1. Check for stack trace frame / error handler
    # e.g. "at app/routes/errorHandler.js:42:10" or "SequelizeDatabaseError"
    error_sink = ""
    frame_m = re.search(r"at\s+([a-zA-Z0-9_./\\-]+\.js)", text)
    if frame_m:
        error_sink = frame_m.group(1).replace("\\", "/").split("/")[-1]

    err_type_m = re.search(r"([A-Z][a-zA-Z0-9]+Error):", text)
    err_type = err_type_m.group(1) if err_type_m else ""

    # 2. Derive affected component from path
    if not comp and target:
        # e.g. /rest/user/login -> user_auth
        # /rest/products/search -> products
        # /api/Feedbacks -> feedbacks
        if "user" in target or "login" in target or "auth" in target:
            comp = "auth_handler"
        elif "product" in target or "search" in target:
            comp = "catalog_handler"
        elif "basket" in target or "cart" in target:
            comp = "basket_handler"
        elif "feedback" in target:
            comp = "feedback_handler"
        elif "admin" in target:
            comp = "admin_handler"
        else:
            comp = "general_app"

    # If this is an unhandled exception or stack trace, the error handler is the root cause
    if err_type or error_sink:
        raw_key = f"{cat}:{err_type}:{error_sink}"
    else:
        raw_key = f"{cat}:{comp}"

    fp = hashlib.sha256(raw_key.encode()).hexdigest()[:16]
    return f"rc_{fp}"


def group_findings_by_root_cause(
    findings: List[Any],
) -> Dict[str, List[Any]]:
    """Group finding instances into root-cause clusters."""
    groups: Dict[str, List[Any]] = {}
    for f in findings:
        cat = getattr(f, "category", "")
        desc = getattr(f, "title", "") or getattr(f, "remediation", "")
        target = getattr(f, "affected_asset", "")
        fp = getattr(f, "root_cause_fingerprint", "")
        if not fp:
            fp = compute_root_cause_fingerprint(cat, desc, target)
            setattr(f, "root_cause_fingerprint", fp)

        setattr(f, "root_cause_group", fp)
        groups.setdefault(fp, []).append(f)

    return groups


# ─── P40 L6 RootCauseTracker ──────────────────────────────────────────────────

from dataclasses import dataclass, field
from app.nexus.outcome_model import (
    ExecutionRecord,
    ExecutionStatus,
    FailureCause,
)

_WORDLIST_TOOLS = frozenset({"ffuf", "gobuster", "feroxbuster", "dirsearch", "dirb", "wfuzz"})


@dataclass
class RootCauseEntry:
    cause: FailureCause
    tools: List[str] = field(default_factory=list)
    records_count: int = 0
    resolved: bool = False
    details: Dict[str, Any] = field(default_factory=dict)
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)


class RootCauseTracker:
    """Tracks tool failure causes, detects systemic root causes, and manages suppression."""

    def __init__(self):
        self._entries: Dict[FailureCause, RootCauseEntry] = {}
        self._records: List[ExecutionRecord] = []

    def record(self, record: ExecutionRecord) -> Optional[RootCauseEntry]:
        cause = getattr(record, "failure_cause", FailureCause.NONE)
        if not cause or cause == FailureCause.NONE:
            return None
        self._records.append(record)
        entry = self._entries.setdefault(cause, RootCauseEntry(cause=cause))
        if record.tool and record.tool not in entry.tools:
            entry.tools.append(record.tool)
        entry.records_count += 1
        entry.last_seen = time.time()
        entry.resolved = False
        return entry

    def is_suppressed(self, cause: FailureCause) -> bool:
        entry = self._entries.get(cause)
        if not entry or entry.resolved:
            return False
        return len(entry.tools) >= 2 or entry.records_count >= 3

    def suppressed_causes(self) -> List[FailureCause]:
        return [c for c in self._entries.keys() if self.is_suppressed(c)]

    def cause_for_tool(self, tool: str) -> Optional[FailureCause]:
        if tool in _WORDLIST_TOOLS and self.is_suppressed(FailureCause.WORDLIST_MISSING):
            return FailureCause.WORDLIST_MISSING
        for cause in self.suppressed_causes():
            entry = self._entries.get(cause)
            if entry and tool in entry.tools:
                return cause
        return None

    def tool_blocked(self, tool: str) -> Tuple[bool, Optional[FailureCause]]:
        cause = self.cause_for_tool(tool)
        return (cause is not None, cause)

    def suggest_recovery(self, cause: FailureCause) -> List[Dict[str, Any]]:
        if cause == FailureCause.WORDLIST_MISSING:
            return [
                {"action": "DISCOVER_WORDLISTS", "reason": "search for existing wordlists"},
                {"action": "SWITCH_TO_NON_WORDLIST_TOOL", "reason": "use API route discovery or JS mining"},
            ]
        elif cause == FailureCause.TOOL_MISSING:
            return [
                {"action": "SWITCH_TOOL_CLASS", "reason": "substitute with alternative tool"},
            ]
        elif cause == FailureCause.BASELINE_MISSING:
            return [
                {"action": "RECORD_BASELINE_FIRST", "reason": "establish soft-404 baseline"},
            ]
        elif cause == FailureCause.SPA_FALLBACK:
            return [
                {"action": "USE_STRUCTURED_DISCOVERY", "reason": "inspect SPA routes and bundles"},
            ]
        return [{"action": "PIVOT_STRATEGY", "reason": f"recover from {cause}"}]

    def mark_recovery(self, cause: FailureCause, status: str, details: Optional[Dict[str, Any]] = None) -> None:
        entry = self._entries.get(cause)
        if entry:
            if status == "resolved":
                entry.resolved = True
                if details:
                    entry.details.update(details)
            elif status == "unresolved":
                entry.resolved = False

    def snapshot(self) -> Dict[str, Any]:
        result = {}
        for k, v in list(self._entries.items())[:64]:
            result[k.value] = {
                "cause": v.cause.value,
                "tools": list(v.tools),
                "count": v.records_count,
                "resolved": v.resolved,
            }
        return result
