"""Phase 2: SurfaceTracker lifecycle states, queries, telemetry, isolation.

Guarantees (mocks only — no network, no tool execution):

  1. every surface starts DISCOVERED; activity promotes to TESTED;
  2. lifecycle transitions are enforced deterministically (terminal states
     never revert; invalid transitions are no-ops);
  3. CONFIRMED / REFUTED / ABANDONED are terminal and exclude surfaces from
     the untested/priority query sets;
  4. surface_tested()/surface_status() remain stable for legacy records
     without the status key;
  5. evidence item refs bind to surfaces (deduped, bounded);
  6. queries: get_untested_surfaces, get_high_priority_surfaces,
     get_surfaces_by_type, get_surfaces_for_target,
     get_surfaces_with_evidence, get_exhausted_surfaces — all
     deterministic, priority-sorted;
  7. exhaustion thresholds (3 failed tests / 2 negative verdicts / terminal)
     drive surface_is_exhausted and get_exhausted_surfaces;
  8. telemetry: surface_events bounded, records status_changed transitions
     with from/to, never raw output;
  9. mission isolation: two mission states never share surface state.
"""
import time

import pytest

from app.nexus.models import MissionState
from app.nexus.surface_tracker import (
    SURFACE_STATUS_ABANDONED,
    SURFACE_STATUS_CONFIRMED,
    SURFACE_STATUS_DISCOVERED,
    SURFACE_STATUS_IN_PROGRESS,
    SURFACE_STATUS_REFUTED,
    SURFACE_STATUS_TESTED,
    abandon_surface,
    confirm_surface,
    get_exhausted_surfaces,
    get_high_priority_surfaces,
    get_surfaces_by_type,
    get_surfaces_for_target,
    get_surfaces_with_evidence,
    get_untested_surfaces,
    mark_surface_activity,
    mark_surface_in_progress,
    mark_surface_status,
    refute_surface,
    register_surfaces,
    registry,
    set_surface_evidence,
    surface_is_exhausted,
    surface_key,
    surface_status,
    surface_tested,
)


def _mission(target="127.0.0.1:3000", **kw):
    kw.setdefault("start_time", time.time())
    kw.setdefault("max_duration", 300.0)
    return MissionState(goal="g", target=target, **kw)


def _register(st, path, **kw):
    return register_surfaces(st, [(path, 200)], "local_http_fetch", "step-1",
                             host=st.target or "")


# 1. DISCOVERED -> TESTED via activity
def test_discovered_then_tested_lifecycle():
    st = _mission()
    _register(st, "/ftp")
    assert surface_status(st, "/ftp", host=st.target or "") == SURFACE_STATUS_DISCOVERED
    assert surface_tested(st, "/ftp", host=st.target or "") is False
    mark_surface_activity(st, "/ftp", "local_http_fetch", "NO_SIGNAL",
                          host=st.target or "")
    assert surface_status(st, "/ftp", host=st.target or "") == SURFACE_STATUS_TESTED
    assert surface_tested(st, "/ftp", host=st.target or "") is True
    assert st.surfaces[surface_key("/ftp", st.target or "")]["status_reason"]


# 2. in_progress transition
def test_in_progress_transition():
    st = _mission()
    _register(st, "/api")
    assert mark_surface_in_progress(st, "/api", tool="ffuf",
                                    host=st.target or "") is True
    assert surface_status(st, "/api", host=st.target or "") == SURFACE_STATUS_IN_PROGRESS
    # repeat is a no-op
    assert mark_surface_in_progress(st, "/api", host=st.target or "") is False


# 3. terminal states never revert
def test_terminal_states_never_revert():
    st = _mission()
    _register(st, "/rest")
    assert confirm_surface(st, "/rest", tool="curl", host=st.target or "",
                           reason="flag token") is True
    assert surface_status(st, "/rest", host=st.target or "") == SURFACE_STATUS_CONFIRMED
    assert mark_surface_status(st, "/rest", SURFACE_STATUS_TESTED,
                               host=st.target or "") is False
    assert surface_status(st, "/rest", host=st.target or "") == SURFACE_STATUS_CONFIRMED
    assert mark_surface_activity(st, "/rest", "curl", "INFORMATIVE",
                                 host=st.target or "") is None
    assert surface_status(st, "/rest", host=st.target or "") == SURFACE_STATUS_CONFIRMED


# 4. invalid transitions are rejected
def test_invalid_transitions_rejected():
    st = _mission()
    _register(st, "/login")
    assert surface_status(st, "/login", host=st.target or "") == SURFACE_STATUS_DISCOVERED
    # DISCOVERED -> CONFIRMED is allowed; TESTED -> DISCOVERED is not
    assert mark_surface_status(st, "/login", SURFACE_STATUS_TESTED,
                               host=st.target or "") is True
    assert mark_surface_status(st, "/login", SURFACE_STATUS_DISCOVERED,
                               host=st.target or "") is False
    # unknown surface / unknown status
    assert mark_surface_status(st, "/nope", SURFACE_STATUS_TESTED,
                               host=st.target or "") is False
    assert mark_surface_status(st, "/login", "BOGUS",
                               host=st.target or "") is False


# 5. legacy records without status key behave as DISCOVERED
def test_legacy_records_default_to_discovered():
    st = _mission()
    _register(st, "/old")
    rec = st.surfaces[surface_key("/old", st.target or "")]
    del rec["status"]
    assert surface_status(st, "/old", host=st.target or "") == SURFACE_STATUS_DISCOVERED
    assert surface_tested(st, "/old", host=st.target or "") is False
    mark_surface_activity(st, "/old", "curl", "NO_SIGNAL", host=st.target or "")
    assert surface_status(st, "/old", host=st.target or "") == SURFACE_STATUS_TESTED


# 6. evidence item refs bind (deduped)
def test_evidence_item_refs():
    st = _mission()
    _register(st, "/api")
    assert set_surface_evidence(st, "/api", "e1", host=st.target or "") is True
    assert set_surface_evidence(st, "/api", "e1", host=st.target or "") is False
    assert set_surface_evidence(st, "/api", "e2", host=st.target or "") is True
    refs = st.surfaces[surface_key("/api", st.target or "")]["evidence_item_refs"]
    assert refs == ["e1", "e2"]
    assert get_surfaces_with_evidence(st, "e1")[0]["path"] == "/api"
    assert get_surfaces_with_evidence(st, "nope") == []


# 7. queries: untested / high priority / by type / for target
def test_untested_and_priority_queries():
    st = _mission()
    _register(st, "/api")
    _register(st, "/ftp")
    _register(st, "/login")
    mark_surface_activity(st, "/ftp", "curl", "NO_SIGNAL", host=st.target or "")
    untested = get_untested_surfaces(st)
    assert {u["path"] for u in untested} == {"/api", "/login"}
    top = get_high_priority_surfaces(st, n=2)
    assert len(top) == 2
    assert top[0]["priority"] >= top[1]["priority"]
    apis = get_surfaces_by_type(st, "api")
    assert {a["path"] for a in apis} == {"/api"}
    assert get_surfaces_by_type(st, "regular") == []
    mine = get_surfaces_for_target(st, st.target or "")
    assert {m["path"] for m in mine} == {"/api", "/ftp", "/login"}
    assert get_surfaces_for_target(st, "other:9") == []


# 8. exhaustion: thresholds + terminal
def test_exhaustion():
    st = _mission()
    _register(st, "/a")
    _register(st, "/b")
    _register(st, "/c")
    _register(st, "/d")
    for i in range(3):
        mark_surface_activity(st, "/a", "curl", "ERROR", host=st.target or "")
    mark_surface_activity(st, "/b", "curl", "NO_SIGNAL", host=st.target or "")
    mark_surface_activity(st, "/b", "curl", "REFUTED", host=st.target or "")
    mark_surface_activity(st, "/b", "curl", "REFUTED", host=st.target or "")
    refute_surface(st, "/c", tool="curl", host=st.target or "")
    abandon_surface(st, "/d", tool="planner", host=st.target or "")
    assert surface_is_exhausted(st, "/a", host=st.target or "") is True   # 3 failed tests
    assert surface_is_exhausted(st, "/b", host=st.target or "") is True   # 2 negative verdicts
    assert surface_is_exhausted(st, "/c", host=st.target or "") is True   # REFUTED
    assert surface_is_exhausted(st, "/d", host=st.target or "") is True   # ABANDONED
    exhausted = {e["path"] for e in get_exhausted_surfaces(st)}
    assert exhausted == {"/a", "/b", "/c", "/d"}
    # terminal surfaces disappear from the untested set
    untested = get_untested_surfaces(st)
    assert {u["path"] for u in untested} == set()


# 9. telemetry bounded + transition records
def test_telemetry_bounded_and_transitional():
    st = _mission()
    for i in range(120):
        register_surfaces(st, [(f"/p{i}", 200)], "ffuf", "step-1",
                          host=st.target or "")
    assert len(st.surface_events) <= 100, "surface_events must be bounded"
    _register(st, "/z")
    mark_surface_in_progress(st, "/z", tool="ffuf", host=st.target or "")
    mark_surface_activity(st, "/z", "curl", "NO_SIGNAL", host=st.target or "")
    events = [e for e in st.surface_events
              if e.get("path") == "/z" and e.get("event") == "status_changed"]
    assert len(events) == 1
    assert events[0]["from_status"] == SURFACE_STATUS_DISCOVERED
    assert events[0]["to_status"] == SURFACE_STATUS_IN_PROGRESS
    tested_events = [e for e in st.surface_events
                     if e.get("path") == "/z" and e.get("event") == "tested"]
    assert len(tested_events) == 1
    assert tested_events[0]["tool"] == "curl"
    assert tested_events[0]["status"] == SURFACE_STATUS_TESTED
    assert "output" not in tested_events[0]


# 10. mission isolation
def test_mission_isolation():
    st_a = _mission(target="127.0.0.1:3000")
    st_b = _mission(target="127.0.0.1:4000")
    _register(st_a, "/ftp")
    _register(st_b, "/login")
    assert set(registry(st_a)) != set(registry(st_b))
    assert st_a.surfaces is not st_b.surfaces
    assert get_surfaces_for_target(st_a, "127.0.0.1:4000") == []
    assert get_surfaces_for_target(st_b, "127.0.0.1:3000") == []


# 11. confirmed/refuted/abandoned events recorded
def test_terminal_events_recorded():
    st = _mission()
    _register(st, "/x")
    mark_surface_activity(st, "/x", "curl", "INFORMATIVE", host=st.target or "")
    confirm_surface(st, "/x", tool="curl", host=st.target or "",
                    reason="flag")
    rec = st.surfaces[surface_key("/x", st.target or "")]
    assert rec["status_reason"] == "flag"
    events = [e for e in st.surface_events if e.get("path") == "/x"]
    kinds = [e["event"] for e in events]
    assert "tested" in kinds and "status_changed" in kinds
