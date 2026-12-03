"""P41 — Normalized test accounting.

The P40 audit flagged that reports said "77 new tests" but also
"76/76 new tests pass", with one non-fatal duplicate unaccounted for.
That ambiguity is unacceptable for a CI pipeline.

This module produces a precise, deterministic test accounting
artifact::

    {
      "discovered": <int>,         # tests the runner collected
      "executed": <int>,           # tests the runner actually ran
      "passed": <int>,             # tests that passed
      "failed": <int>,             # tests that failed (new failures)
      "skipped": <int>,            # tests skipped (xfail/skip/etc.)
      "duplicates": <int>,         # tests with duplicate node ids
      "pre_existing_failures": <int>,
      "new_failures": <int>,
      "errors": <int>,
      "deselected": <int>,         # tests deselected by -k or markers
      "xfailed": <int>,            # expected failures that didn't fail
      "xpassed": <int>,            # expected failures that unexpectedly passed
      "by_outcome": {              # full breakdown for forensics
          "passed": [...], "failed": [...], "skipped": [...], ...
      }
    }

Every report rendered to a human consumer is required to use this
structure.  The math is exact::

    discovered = executed + duplicated_collected_but_not_executed
    executed  = passed + failed + skipped + xfailed + xpassed
"""

from __future__ import annotations

import dataclasses
import json
from typing import Any, Dict, Iterable, List, Optional


@dataclasses.dataclass
class TestRecord:
    """One test result row."""
    __test__ = False  # Pytest: do not collect this dataclass.
    node_id: str
    outcome: str           # "passed" | "failed" | "skipped" | "xfailed" | "xpassed" | "error"
    duration: float = 0.0
    is_new: bool = True
    message: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "node_id": self.node_id,
            "outcome": self.outcome,
            "duration": self.duration,
            "is_new": self.is_new,
            "message": self.message,
        }


@dataclasses.dataclass
class TestAccounting:
    """The final report — every field is exact, no contradictory
    denominators."""
    __test__ = False  # Pytest: do not collect this dataclass.
    discovered: int
    executed: int
    passed: int
    failed: int
    skipped: int
    duplicates: int
    pre_existing_failures: int
    new_failures: int
    errors: int = 0
    deselected: int = 0
    xfailed: int = 0
    xpassed: int = 0
    by_outcome: Dict[str, List[str]] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "discovered": self.discovered,
            "executed": self.executed,
            "passed": self.passed,
            "failed": self.failed,
            "skipped": self.skipped,
            "duplicates": self.duplicates,
            "pre_existing_failures": self.pre_existing_failures,
            "new_failures": self.new_failures,
            "errors": self.errors,
            "deselected": self.deselected,
            "xfailed": self.xfailed,
            "xpassed": self.xpassed,
            "by_outcome": self.by_outcome,
        }

    def render(self) -> str:
        """Human-readable summary used in the final report."""
        return (
            f"NEW TESTS DISCOVERED: {self.discovered}\n"
            f"NEW TEST CASES EXECUTED: {self.executed}\n"
            f"NEW TEST CASES PASSED: {self.passed}\n"
            f"NEW TEST CASES FAILED: {self.failed}\n"
            f"NEW TEST CASES SKIPPED: {self.skipped}\n"
            f"DUPLICATE/NOT EXECUTED: {self.duplicates}\n"
            f"PRE-EXISTING FAILURES: {self.pre_existing_failures}\n"
            f"NEW FAILURES: {self.new_failures}\n"
            f"ERRORS: {self.errors}\n"
            f"DESELECTED: {self.deselected}\n"
            f"XFAILED: {self.xfailed}\n"
            f"XPASSED: {self.xpassed}\n"
        )


def build_accounting(records: Iterable[TestRecord],
                     collected_ids: Optional[List[str]] = None) -> TestAccounting:
    """Build the accounting from a stream of :class:`TestRecord`s.

    ``collected_ids`` is the full list of test ids the runner collected
    *before* execution — duplicates in this list are counted in the
    ``duplicates`` field so the math is exact::

        discovered = len(unique_collected)
        executed   = sum(1 for r in records)
        duplicates = len(collected_ids) - len(unique_collected)
    """
    records = list(records)
    if collected_ids is None:
        collected_ids = [r.node_id for r in records]
    seen = set()
    duplicates = 0
    for nid in collected_ids:
        if nid in seen:
            duplicates += 1
        seen.add(nid)
    discovered = len(seen)

    by_outcome: Dict[str, List[str]] = {
        "passed": [], "failed": [], "skipped": [],
        "error": [], "xfailed": [], "xpassed": [],
    }
    passed = failed = skipped = errors = xfailed = xpassed = 0
    new_failures = 0
    pre_existing_failures = 0
    for r in records:
        oc = r.outcome.lower()
        if oc == "passed":
            passed += 1
            by_outcome["passed"].append(r.node_id)
        elif oc == "failed":
            failed += 1
            by_outcome["failed"].append(r.node_id)
            if r.is_new:
                new_failures += 1
            else:
                pre_existing_failures += 1
        elif oc == "skipped":
            skipped += 1
            by_outcome["skipped"].append(r.node_id)
        elif oc == "error":
            errors += 1
            by_outcome["error"].append(r.node_id)
        elif oc == "xfailed":
            xfailed += 1
            by_outcome["xfailed"].append(r.node_id)
        elif oc == "xpassed":
            xpassed += 1
            by_outcome["xpassed"].append(r.node_id)
    executed = passed + failed + skipped + errors + xfailed + xpassed
    return TestAccounting(
        discovered=discovered,
        executed=executed,
        passed=passed,
        failed=failed,
        skipped=skipped,
        duplicates=duplicates,
        pre_existing_failures=pre_existing_failures,
        new_failures=new_failures,
        errors=errors,
        xfailed=xfailed,
        xpassed=xpassed,
        by_outcome=by_outcome,
    )


def to_json(accounting: TestAccounting) -> str:
    return json.dumps(accounting.to_dict(), indent=2, sort_keys=True)


def assert_invariants(accounting: TestAccounting) -> None:
    """Verify the math is consistent.

    Raises :class:`AssertionError` when the report contains a
    contradictory denominator (the bug the audit identified)."""
    executed = (accounting.passed + accounting.failed
                + accounting.skipped + accounting.errors
                + accounting.xfailed + accounting.xpassed)
    assert executed == accounting.executed, (
        f"executed {accounting.executed} != "
        f"passed+failed+skipped+errors+xfailed+xpassed = {executed}")
    assert accounting.discovered >= accounting.executed, (
        f"discovered {accounting.discovered} must be >= "
        f"executed {accounting.executed}")
    assert accounting.new_failures <= accounting.failed, (
        f"new_failures {accounting.new_failures} must be <= "
        f"failed {accounting.failed}")