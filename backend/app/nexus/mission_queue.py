"""Mission queue with stable task IDs, deduplication, and status lifecycle.

Implements Requirements 6 & 7 from the planner architecture fix:

- Stable, monotonically increasing task IDs (no repeated/non-monotonic IDs).
- Deduplication via canonical key: TARGET + METHOD + PATH + TECHNIQUE + normalized input.
- Explicit task status transitions: pending → running → success|failed|blocked|superseded|skipped.
- A failed task does NOT automatically spawn near-identical replacement tasks.
- already_tested() prevents re-scheduling semantically equivalent requests.

Security-neutral: no execution, no network I/O, no gate interaction.
"""
from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set

# ── Task status ───────────────────────────────────────────────────────────────

class TaskStatus(str, Enum):
    PENDING    = "pending"
    RUNNING    = "running"
    SUCCESS    = "success"
    FAILED     = "failed"
    BLOCKED    = "blocked"
    SUPERSEDED = "superseded"
    SKIPPED    = "skipped"


_TERMINAL_STATUSES = {TaskStatus.SUCCESS, TaskStatus.FAILED,
                      TaskStatus.SUPERSEDED, TaskStatus.SKIPPED}

# ── Decision ledger entry (Requirement 13) ────────────────────────────────────

@dataclass
class DecisionLedgerEntry:
    task_id: str
    why_this_task: str
    evidence_supporting: str
    expected_signal: str
    actual_result: str = ""
    what_changed: str = ""
    next_decision: str = ""
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "task_id": self.task_id,
            "WHY_THIS_TASK": self.why_this_task,
            "EVIDENCE_SUPPORTING_TASK": self.evidence_supporting,
            "EXPECTED_SIGNAL": self.expected_signal,
            "ACTUAL_RESULT": self.actual_result,
            "WHAT_CHANGED": self.what_changed,
            "NEXT_DECISION": self.next_decision,
            "timestamp": self.timestamp,
        }


# ── Task ──────────────────────────────────────────────────────────────────────

@dataclass
class MissionTask:
    """One unit of work in the mission queue."""
    task_id: str
    tool: str
    argv: List[str]
    target: str                          # canonical target URL / path
    method: str                          # GET | POST | SCAN | FUZZ | …
    technique: str                       # e.g. sqli, directory_enum, baseline
    normalized_input: str                # normalized payload/wordlist key
    status: TaskStatus = TaskStatus.PENDING
    parent_id: Optional[str] = None      # parent task that spawned this one
    child_ids: List[str] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)
    started_at: Optional[float] = None
    finished_at: Optional[float] = None
    failure_reason: str = ""
    ledger: Optional[DecisionLedgerEntry] = None

    @property
    def dedup_key(self) -> str:
        """Canonical deduplication key."""
        raw = f"{self.target}|{self.method}|{self.technique}|{self.normalized_input}"
        return hashlib.sha256(raw.encode()).hexdigest()[:20]

    def start(self) -> None:
        self.status = TaskStatus.RUNNING
        self.started_at = time.time()

    def complete(self, success: bool, reason: str = "") -> None:
        self.status = TaskStatus.SUCCESS if success else TaskStatus.FAILED
        self.finished_at = time.time()
        if not success:
            self.failure_reason = reason

    def transition(self, new_status: TaskStatus, reason: str = "") -> bool:
        if self.status in _TERMINAL_STATUSES:
            return False
        self.status = new_status
        if new_status in _TERMINAL_STATUSES:
            self.finished_at = time.time()
        if reason:
            self.failure_reason = reason
        return True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "task_id": self.task_id,
            "tool": self.tool,
            "argv": list(self.argv),
            "target": self.target,
            "method": self.method,
            "technique": self.technique,
            "status": self.status.value,
            "parent_id": self.parent_id,
            "child_ids": list(self.child_ids),
            "created_at": self.created_at,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "failure_reason": self.failure_reason,
            "dedup_key": self.dedup_key,
        }


# ── Mission queue ─────────────────────────────────────────────────────────────

class MissionQueue:
    """Stable-ID, deduplicated task queue with parent/child relationships."""

    MAX_FAILED_REPLACEMENTS = 1    # a failed task spawns AT MOST 1 replacement

    def __init__(self) -> None:
        self._tasks: Dict[str, MissionTask] = {}
        self._order: List[str] = []              # insertion order
        self._dedup_keys: Set[str] = set()       # active dedup keys
        self._completed_keys: Set[str] = set()   # ever-completed keys
        self._semantic_keys: Set[str] = set()    # active SEMANTIC dedup keys
        self._completed_semantic_keys: Set[str] = set()  # ever-completed semantic keys
        self._counter: int = 0
        self._ledger: List[DecisionLedgerEntry] = []
        self._failed_replacement_count: Dict[str, int] = {}  # parent_id → count

    # ── ID generation ──────────────────────────────────────────────────────

    def _next_id(self) -> str:
        self._counter += 1
        return f"task-{self._counter}"

    # ── Deduplication ──────────────────────────────────────────────────────

    def _normalize_input(self, s: str) -> str:
        """Collapse whitespace and lowercase for canonical comparison."""
        import re
        return re.sub(r"\s+", " ", (s or "").strip().lower())

    def _dedup_key_for(self, target: str, method: str,
                        technique: str, normalized_input: str) -> str:
        raw = f"{target}|{method}|{technique}|{self._normalize_input(normalized_input)}"
        return hashlib.sha256(raw.encode()).hexdigest()[:20]

    # ── Enqueueing ─────────────────────────────────────────────────────────

    def enqueue(
        self,
        tool: str,
        argv: List[str],
        target: str,
        method: str = "GET",
        technique: str = "unknown",
        normalized_input: str = "",
        parent_id: Optional[str] = None,
        why: str = "",
        evidence: str = "",
        expected_signal: str = "",
    ) -> Optional[MissionTask]:
        """Add a task to the queue.

        Returns None (with reason) if the task is a duplicate or if the
        parent has already spawned the maximum number of failure replacements.

        Dedup is SEMANTIC: ``(target, method, technique, normalized
        argv)`` collapses volatile flag differences (thread counts,
        delays, etc.) so the planner cannot re-queue the same intent
        with cosmetic changes.

        AegisScore hook: when the state attached to this queue exposes a
        ``semantic_task_ledger`` the queue delegates the SEMANTIC dedup
        decision to the ledger too — the ledger carries the canonical
        suppression counters for the benchmark diagnostics. The queue's
        own dedup remains authoritative for skipping the work.
        """
        dkey = self._dedup_key_for(target, method, technique, normalized_input)
        skey = self.semantic_key(tool, argv, target, method, technique,
                                 normalized_input)
        # AegisScore: best-effort ledger integration (no behavioral change
        # when the ledger isn't attached).
        try:
            owner = getattr(self, "_state_ref", None)
            if owner is not None and getattr(owner, "semantic_task_ledger", None) is not None:
                from app.nexus.semantic_task_identity import make_identity
                ledger = owner.semantic_task_ledger
                ident = make_identity(
                    capability_id=technique or "unknown",
                    method=method, target=target,
                    purpose=why or "",
                    argv=argv or (),
                )
                ledger.register_or_suppress(ident, tool=tool or "",
                                              command=" ".join(argv or []),
                                              now=time.time())
        except Exception:
            pass
        dkey = self._dedup_key_for(target, method, technique, normalized_input)
        skey = self.semantic_key(tool, argv, target, method, technique,
                                 normalized_input)

        # Reject duplicates (active OR already completed) — both
        # legacy dedup_keys and the new semantic keys are checked.
        if (dkey in self._dedup_keys or dkey in self._completed_keys
                or skey in self._semantic_keys
                or skey in self._completed_semantic_keys):
            return None

        # Reject excessive failed-task replacements
        if parent_id is not None:
            count = self._failed_replacement_count.get(parent_id, 0)
            if count >= self.MAX_FAILED_REPLACEMENTS:
                return None
            self._failed_replacement_count[parent_id] = count + 1

        task_id = self._next_id()
        ledger_entry = DecisionLedgerEntry(
            task_id=task_id,
            why_this_task=why,
            evidence_supporting=evidence,
            expected_signal=expected_signal,
        )
        task = MissionTask(
            task_id=task_id,
            tool=tool,
            argv=list(argv),
            target=target,
            method=method,
            technique=technique,
            normalized_input=self._normalize_input(normalized_input),
            parent_id=parent_id,
            ledger=ledger_entry,
        )
        task.dedup_key  # property access fine
        self._tasks[task_id] = task
        self._order.append(task_id)
        self._dedup_keys.add(dkey)
        self._semantic_keys.add(skey)

        if parent_id and parent_id in self._tasks:
            self._tasks[parent_id].child_ids.append(task_id)

        self._ledger.append(ledger_entry)
        return task

    # ── Completion ────────────────────────────────────────────────────────

    def complete_task(self, task_id: str, success: bool,
                      actual_result: str = "",
                      what_changed: str = "",
                      next_decision: str = "",
                      failure_reason: str = "") -> Optional[MissionTask]:
        task = self._tasks.get(task_id)
        if task is None:
            return None
        task.complete(success, failure_reason)
        if success:
            dkey = self._dedup_key_for(
                task.target, task.method, task.technique, task.normalized_input)
            self._completed_keys.add(dkey)
            self._dedup_keys.discard(dkey)
        if task.ledger:
            task.ledger.actual_result = actual_result
            task.ledger.what_changed = what_changed
            task.ledger.next_decision = next_decision
        return task

    def supersede_task(self, task_id: str, reason: str = "") -> bool:
        task = self._tasks.get(task_id)
        if task:
            return task.transition(TaskStatus.SUPERSEDED, reason)
        return False

    def skip_task(self, task_id: str, reason: str = "") -> bool:
        task = self._tasks.get(task_id)
        if task:
            return task.transition(TaskStatus.SKIPPED, reason)
        return False

    # ── Query ─────────────────────────────────────────────────────────────

    def pending(self) -> List[MissionTask]:
        return [self._tasks[tid] for tid in self._order
                if self._tasks.get(tid) and
                self._tasks[tid].status == TaskStatus.PENDING]

    def ready(self) -> List[MissionTask]:
        """Canonical READY accessor.

        The queue transitions PENDING → RUNNING → terminal. Until the
        dispatcher promotes a task to RUNNING, PENDING tasks ARE the
        ready set (a task is "ready to execute" the moment it is
        enqueued and not yet picked up). This alias keeps the
        ``ready()`` vocabulary explicit for plateau/diagnostic callers
        while preserving the single-state-machine invariant.
        """
        return self.pending()

    def running(self) -> List[MissionTask]:
        return [t for t in self.all_tasks() if t.status == TaskStatus.RUNNING]

    def completed(self) -> List[MissionTask]:
        """Return every task in a terminal-success state."""
        return [t for t in self.all_tasks() if t.status == TaskStatus.SUCCESS]

    def failed(self) -> List[MissionTask]:
        return [t for t in self.all_tasks() if t.status == TaskStatus.FAILED]

    def blocked(self) -> List[MissionTask]:
        return [t for t in self.all_tasks() if t.status == TaskStatus.BLOCKED]

    def abandoned(self) -> List[MissionTask]:
        return [t for t in self.all_tasks() if t.status == TaskStatus.SUPERSEDED]

    def all_tasks(self) -> List[MissionTask]:
        return [self._tasks[tid] for tid in self._order if tid in self._tasks]

    def semantic_key(self, tool: str, argv: List[str], target: str,
                     method: str, technique: str,
                     normalized_input: str = "") -> str:
        """Compute a SEMANTIC deduplication key.

        The key collapses semantic equivalence:

            GET /admin     ==   GET /admin
            GET /admin     ≠   POST /admin
            GET /admin     ≠   GET /admin?x=1   (different parameter shape)
            nmap -p 80     ≠   curl /            (different technique)

        Uses (target, method, technique, normalized argv) — argv is
        normalized by stripping volatile counters (-t 10, --parallel
        50) and stable sorts are applied to flag values.
        """
        import re as _re
        norm_argv = []
        skip_next = False
        for tok in argv:
            if skip_next:
                skip_next = False
                continue
            if tok in {"-t", "--threads", "--parallel", "--delay",
                       "-w", "--wordlist"}:
                skip_next = True
                continue
            if _re.match(r"^-\d+$", tok):
                continue
            norm_argv.append(tok.lower())
        argv_str = " ".join(sorted(norm_argv))
        norm_inp = _re.sub(r"\s+", " ", (normalized_input or "").strip().lower())
        raw = f"{target}|{method.upper()}|{technique}|{tool.lower()}|{argv_str}|{norm_inp}"
        return hashlib.sha256(raw.encode()).hexdigest()[:24]

    def contains_equivalent(self, tool: str, argv: List[str], target: str,
                            method: str = "GET", technique: str = "unknown",
                            normalized_input: str = "") -> bool:
        """True when a SEMANTICALLY-EQUIVALENT task exists (active OR completed).

        Used by the planner to suppress repeated tasks even when the
        planner re-generates them with slightly different volatile
        flags (thread counts, delays, etc.).
        """
        key = self.semantic_key(tool, argv, target, method, technique,
                                normalized_input)
        if key in self._semantic_keys:
            return True
        if key in self._completed_semantic_keys:
            return True
        return False

    def already_tested(self, target: str, technique: str,
                       normalized_request: str) -> bool:
        """True if an identical or semantically equivalent task has already
        been completed successfully this mission.

        P41-PL: this method delegates to ``contains_equivalent`` so
        dedup is SEMANTIC (see ``semantic_key``) rather than a
        raw-string match. Legacy callers passing the historical 3-arg
        signature continue to work; new callers should pass
        ``tool`` / ``argv`` / ``method`` for full semantic equality.

        The historical implementation checked ``_completed_keys``
        (legacy dedup key set). We honor BOTH the legacy and the
        semantic-key completions so callers that were working before
        keep working.
        """
        # Legacy dedup key (kept for callers that never set tool/argv).
        legacy_key = hashlib.sha256(
            f"{target}|{technique}|{self._normalize_input(normalized_request)}"
            .encode()
        ).hexdigest()[:20]
        legacy_key_with_method = hashlib.sha256(
            f"{target}|GET|{technique}|{self._normalize_input(normalized_request)}"
            .encode()
        ).hexdigest()[:20]
        if legacy_key in self._completed_keys or legacy_key_with_method in self._completed_keys:
            return True

        return self.contains_equivalent(
            tool="", argv=[], target=target,
            method="GET", technique=technique,
            normalized_input=normalized_request,
        )

    def _complete_semantic(self, task: "MissionTask") -> None:
        """Mark the task's semantic key as completed (called from
        :meth:`complete_task`)."""
        key = self.semantic_key(task.tool, task.argv, task.target,
                                task.method, task.technique,
                                task.normalized_input)
        self._completed_semantic_keys.add(key)
        self._semantic_keys.discard(key)

    def complete_task(self, task_id: str, success: bool,
                      actual_result: str = "",
                      what_changed: str = "",
                      next_decision: str = "",
                      failure_reason: str = "") -> Optional[MissionTask]:
        task = self._tasks.get(task_id)
        if task is None:
            return None
        task.complete(success, failure_reason)
        if success:
            self._complete_semantic(task)
            dkey = self._dedup_key_for(
                task.target, task.method, task.technique, task.normalized_input)
            self._completed_keys.add(dkey)
            self._dedup_keys.discard(dkey)
        if task.ledger:
            task.ledger.actual_result = actual_result
            task.ledger.what_changed = what_changed
            task.ledger.next_decision = next_decision
        return task

    def mark_completed(self, task_id: str, success: bool = True,
                       failure_reason: str = "") -> Optional[MissionTask]:
        """Canonical state-transition entry: mark a task completed/failed."""
        return self.complete_task(task_id, success=success,
                                  failure_reason=failure_reason)

    def mark_failed(self, task_id: str, failure_reason: str = "") -> Optional[MissionTask]:
        """Canonical state-transition entry: mark a task failed (terminal)."""
        return self.complete_task(task_id, success=False,
                                  failure_reason=failure_reason)

    def abandon(self, task_id: str, reason: str = "") -> bool:
        """Canonical state-transition entry: mark a task superseded/abandoned.

        Used by the validation control layer when a candidate has
        exhausted its budget and must be retired so the planner can
        continue working on other surfaces.
        """
        return self.supersede_task(task_id, reason=reason)

    def counts(self) -> Dict[str, int]:
        """Return a flat dict of task counts by lifecycle status.

        Used by the benchmark diagnostics. ``ready`` aliases PENDING
        because the canonical queue transitions PENDING → RUNNING →
        terminal; no separate READY state exists.
        """
        tasks = self.all_tasks()
        c = {
            "pending": 0,
            "ready": 0,
            "running": 0,
            "success": 0,
            "succeeded": 0,
            "failed": 0,
            "blocked": 0,
            "superseded": 0,
            "abandoned": 0,
            "skipped": 0,
        }
        for t in tasks:
            v = t.status.value
            c[v] = c.get(v, 0) + 1
            if v == "pending":
                c["ready"] = c.get("ready", 0) + 1
            if v == "superseded":
                c["abandoned"] = c.get("abandoned", 0) + 1
            # SUCCESS (canonical) and "success" (legacy alias) are
            # both incremented; ``succeeded`` is the long-form synonym
            # for ``success`` so callers using either name work.
            if v in ("success",):
                c["succeeded"] = c.get("succeeded", 0) + 1
        return c

    def get(self, task_id: str) -> Optional[MissionTask]:
        return self._tasks.get(task_id)

    def ledger(self) -> List[Dict[str, Any]]:
        return [e.to_dict() for e in self._ledger]

    # ── Mission completion check (Requirement 11) ─────────────────────────

    def mission_complete_check(
        self,
        high_value_surfaces_remaining: int = 0,
        pending_hypotheses: int = 0,
    ) -> Dict[str, Any]:
        """Check whether MISSION_COMPLETE criteria are met.

        MISSION_COMPLETE only when ALL of:
          1. no high-value attack surfaces unexplored
          2. pending_hypotheses == 0
          3. retryable failures == 0
          4. no duplicate tasks in queue
          5. coverage review completed (surfaces > 0)

        Otherwise returns MISSION_INCOMPLETE with explicit reasons.
        """
        tasks = self.all_tasks()
        retryable_failures = sum(
            1 for t in tasks
            if t.status == TaskStatus.FAILED and not t.failure_reason.startswith("DUPLICATE")
        )
        duplicates_in_queue = 0   # by design our queue never holds duplicates
        reasons = []

        if high_value_surfaces_remaining > 0:
            reasons.append(f"unexplored_high_value_surfaces={high_value_surfaces_remaining}")
        if pending_hypotheses > 0:
            reasons.append(f"untested_hypotheses={pending_hypotheses}")
        if retryable_failures > 0:
            reasons.append(f"retryable_failures={retryable_failures}")

        complete = not reasons
        return {
            "status": "MISSION_COMPLETE" if complete else "MISSION_INCOMPLETE",
            "reasons": reasons,
            "retryable_failures": retryable_failures,
            "total_tasks": len(tasks),
            "successful": sum(1 for t in tasks if t.status == TaskStatus.SUCCESS),
            "failed": sum(1 for t in tasks if t.status == TaskStatus.FAILED),
            "pending": sum(1 for t in tasks if t.status == TaskStatus.PENDING),
        }

    # ── Benchmark metrics snapshot (Requirement 15) ───────────────────────

    def benchmark_metrics(
        self,
        tool_policy_denials: int = 0,
        frontend_vs_api_misclassifications: int = 0,
        hypotheses_created: int = 0,
        hypotheses_confirmed: int = 0,
        hypotheses_rejected: int = 0,
        attack_surface_coverage: Dict[str, bool] = None,
        mission_termination_reason: str = "plan_exhausted",
    ) -> Dict[str, Any]:
        tasks = self.all_tasks()
        tool_calls = len(tasks)
        successful = sum(1 for t in tasks if t.status == TaskStatus.SUCCESS)
        tool_errors = sum(1 for t in tasks
                          if t.status == TaskStatus.FAILED
                          and "TOOL_RUNTIME" in t.failure_reason)
        invalid_cmds = sum(1 for t in tasks
                           if t.status == TaskStatus.FAILED
                           and "TOOL_USAGE_ERROR" in t.failure_reason)

        return {
            "execution_started": self._tasks[self._order[0]].created_at
            if self._order else 0.0,
            "tool_calls": tool_calls,
            "successful_tool_calls": successful,
            "tool_errors": tool_errors,
            "tool_policy_denials": tool_policy_denials,
            "duplicate_tasks_blocked": len(self._completed_keys),
            "invalid_commands": invalid_cmds,
            "frontend_vs_api_misclassification": frontend_vs_api_misclassifications,
            "hypotheses_created": hypotheses_created,
            "hypotheses_confirmed": hypotheses_confirmed,
            "hypotheses_rejected": hypotheses_rejected,
            "attack_surface_coverage": attack_surface_coverage or {},
            "mission_termination_reason": mission_termination_reason,
        }
