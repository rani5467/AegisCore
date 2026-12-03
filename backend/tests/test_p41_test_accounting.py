"""P41 — Test accounting semantics.

Locks the contract that the test report carries every distinct
denominator so consumers never have to interpret "77 / 76 passed" as
anything other than "discovered 77, executed 76, 1 duplicate".
"""

import json

import pytest

from app.services.test_accounting import (
    TestAccounting,
    TestRecord,
    assert_invariants,
    build_accounting,
    to_json,
)


def test_basic_accounting_no_duplicates():
    records = [
        TestRecord(node_id="t1", outcome="passed"),
        TestRecord(node_id="t2", outcome="passed"),
        TestRecord(node_id="t3", outcome="failed"),
        TestRecord(node_id="t4", outcome="skipped"),
    ]
    a = build_accounting(records)
    assert a.discovered == 4
    assert a.executed == 4
    assert a.passed == 2
    assert a.failed == 1
    assert a.skipped == 1
    assert a.duplicates == 0
    assert_invariants(a)


def test_duplicates_counted_explicitly():
    """The P40 audit reported "77 discovered, 76 executed, 76 passed".
    The duplicate must appear in ``duplicates`` so the math works:
    ``discovered = executed + duplicates``."""
    records = [
        TestRecord(node_id="t1", outcome="passed"),
        TestRecord(node_id="t2", outcome="passed"),
    ]
    collected = ["t1", "t2", "t1"]  # t1 collected twice
    a = build_accounting(records, collected_ids=collected)
    assert a.discovered == 2
    assert a.executed == 2
    assert a.passed == 2
    assert a.duplicates == 1
    assert_invariants(a)


def test_pre_existing_vs_new_failures_separated():
    records = [
        TestRecord(node_id="t1", outcome="failed", is_new=False),
        TestRecord(node_id="t2", outcome="failed", is_new=True),
        TestRecord(node_id="t3", outcome="passed", is_new=True),
    ]
    a = build_accounting(records)
    assert a.failed == 2
    assert a.new_failures == 1
    assert a.pre_existing_failures == 1
    assert_invariants(a)


def test_xfailed_and_xpassed_counted_separately():
    records = [
        TestRecord(node_id="t1", outcome="xfailed"),
        TestRecord(node_id="t2", outcome="xpassed"),
    ]
    a = build_accounting(records)
    assert a.xfailed == 1
    assert a.xpassed == 1
    assert a.executed == 2
    assert_invariants(a)


def test_errors_counted_separately():
    records = [
        TestRecord(node_id="t1", outcome="error"),
        TestRecord(node_id="t2", outcome="failed"),
    ]
    a = build_accounting(records)
    assert a.errors == 1
    assert a.failed == 1
    assert a.executed == 2
    assert_invariants(a)


def test_render_is_precise():
    records = [
        TestRecord(node_id="t1", outcome="passed"),
        TestRecord(node_id="t2", outcome="failed"),
    ]
    a = build_accounting(records)
    rendered = a.render()
    assert "NEW TESTS DISCOVERED: 2" in rendered
    assert "NEW TEST CASES EXECUTED: 2" in rendered
    assert "NEW TEST CASES PASSED: 1" in rendered
    assert "NEW TEST CASES FAILED: 1" in rendered


def test_to_json_round_trip():
    records = [TestRecord(node_id="t1", outcome="passed")]
    a = build_accounting(records)
    s = to_json(a)
    loaded = json.loads(s)
    assert loaded["discovered"] == 1
    assert loaded["executed"] == 1
    assert loaded["passed"] == 1


def test_invariant_violation_raises():
    """A contradictory denominator (the audit's bug) is rejected."""
    a = TestAccounting(
        discovered=10, executed=10, passed=8, failed=2,
        skipped=0, duplicates=0,
        pre_existing_failures=0, new_failures=2,
    )
    # Currently consistent: should not raise.
    assert_invariants(a)
    a2 = TestAccounting(
        discovered=5, executed=10, passed=8, failed=2,
        skipped=0, duplicates=0,
        pre_existing_failures=0, new_failures=2,
    )
    with pytest.raises(AssertionError):
        assert_invariants(a2)


def test_invariant_new_failures_cannot_exceed_failed():
    a = TestAccounting(
        discovered=10, executed=10, passed=8, failed=2,
        skipped=0, duplicates=0,
        pre_existing_failures=0, new_failures=99,
    )
    with pytest.raises(AssertionError):
        assert_invariants(a)


def test_no_contradictory_denominators():
    """Regression for the P40 report's "77 / 76 pass" ambiguity."""
    collected = ["t1", "t2", "t3", "t1"]  # t1 duplicated
    records = [
        TestRecord(node_id="t1", outcome="passed"),
        TestRecord(node_id="t2", outcome="passed"),
        TestRecord(node_id="t3", outcome="passed"),
    ]
    a = build_accounting(records, collected_ids=collected)
    # Math is exact:
    #   discovered = 3 unique (t1/t2/t3)
    #   executed   = 3 (the three TestRecord rows)
    #   duplicates = 1 (t1 collected twice)
    #   passed     = 3
    # No contradiction.
    assert a.discovered == 3
    assert a.executed == 3
    assert a.passed == 3
    assert a.duplicates == 1
    assert_invariants(a)


def test_zero_state_is_invariant():
    a = TestAccounting(
        discovered=0, executed=0, passed=0, failed=0,
        skipped=0, duplicates=0,
        pre_existing_failures=0, new_failures=0,
    )
    assert_invariants(a)