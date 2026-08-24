# HexStrike / CyberAI v5.1 — Fix Plan

## Summary of Audit Findings Requiring Attention

### 1. `NameError` in `planner.py` (P0 - CRITICAL)
- **Issue**: `NameError: name '_rewrite_unobtained_sshpass_password' is not defined` at `backend/app/nexus/planner.py:517`.
- **Root Cause**: A helper function call was inserted into `execute_step()` without being defined in the module.
- **Impact**: Interrupts execution when executing steps in NEXUS missions.
- **Recommended Fix**: Implement the missing helper or remove the undefined call.

### 2. Test Suite Failures (P1 - HIGH)
- **Issue**: 37 test failures out of 571 total tests.
- **Root Cause**: 28 failures stem directly from the `NameError` in `planner.py`. The remaining 9 failures relate to hardcoded file existence checks in `test_p0_regressions.py` checking legacy functions.
- **Recommended Fix**: Fix the `NameError` first to resolve 28 failing tests, then update regression test expectations.

---

## Minimal Repair Proposal

Only two targeted edits are necessary to restore full integration health across the platform:
1. Fix the `NameError` helper in `backend/app/nexus/planner.py`.
2. Update obsolete assertions in test harness.
