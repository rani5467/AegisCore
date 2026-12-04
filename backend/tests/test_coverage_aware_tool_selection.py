"""Tests for AegisCore coverage-aware tool selection, surface coverage, and continuation."""
import pytest
import time

from app.nexus.models import MissionState, Finding, EvidenceItem
from app.nexus.planner import (
    is_full_pentest_mission,
    should_continue_assessment,
    reassess_after_discovery,
)
from app.nexus.surface_tracker import (
    register_surfaces,
    mark_surface_activity,
    surface_coverage,
    surface_priority,
    untested_capabilities,
    has_meaningful_untested_surface,
    has_untested_complementary_capabilities,
)
from app.nexus.capability_ranker import (
    are_tools_complementary,
    are_tools_redundant,
    rank_capability,
    CapabilityContext,
)
from app.nexus.capability_admission import (
    CapabilityCandidate,
    _scanner_overlap_penalised,
)
from app.nexus.capability_ranking import (
    build_rank_context,
    score_capability,
    render_capability_prompt_stateful,
)
from app.nexus.capabilities import build_capabilities
from app.nexus.tool_telemetry import compute_tool_telemetry, update_tool_telemetry


def _make_confirmed_auth_bypass() -> Finding:
    return Finding(
        id="f_auth_1",
        title="Authentication Bypass via SQL Injection",
        category="vulnerability",
        affected_asset="http://127.0.0.1:3000/rest/user/login",
        severity="critical",
        confidence=0.99,
        evidence_refs=["ev_1"],
        validation_status="confirmed",
        validator_id="auth_bypass_probe",
        validation_evidence_refs=["ev_1"],
    )


# ─── Test A — First finding does not stop full pentest ───────────────────────

def test_a_first_finding_does_not_stop_full_pentest():
    state = MissionState(
        goal="Perform a full penetration test on http://127.0.0.1:3000",
        target="http://127.0.0.1:3000",
        max_duration=1800.0,
        start_time=time.time(),
    )
    assert is_full_pentest_mission(state)

    # 1. Confirmed finding
    finding = _make_confirmed_auth_bypass()
    state.findings.append(finding)
    state.hypotheses_confirmed_count = 1

    # 2. Register several untested high-value surfaces
    hints = [
        ("/rest/user/login", 200),
        ("/api/Feedbacks", 200),
        ("/rest/products/search", 200),
        ("/ftp", 200),
    ]
    register_surfaces(state, hints, source_tool="curl", host="127.0.0.1:3000")

    # Mark only the login endpoint as tested/confirmed
    mark_surface_activity(state, "/rest/user/login", "local_http_fetch", "INFORMATIVE", host="127.0.0.1:3000")
    reg = state.surfaces
    reg["127.0.0.1:3000|/rest/user/login"]["validation_state"] = "CONFIRMED"

    # Untested high-value surfaces remain (/api/Feedbacks, /rest/products/search, /ftp)
    assert has_meaningful_untested_surface(state)
    # Crucial assertion: confirmed finding must NOT stop full pentest
    assert should_continue_assessment(state) is True


# ─── Test B — Single-goal mission still stops correctly ──────────────────────

def test_b_single_goal_mission_stops_correctly():
    state = MissionState(
        goal="Find and validate the vulnerability on 127.0.0.1:3000",
        target="127.0.0.1:3000",
        max_duration=1800.0,
        start_time=time.time(),
    )
    # Not a full pentest (single target vulnerability requested)
    assert not is_full_pentest_mission(state)

    # Register initial surface to assess
    register_surfaces(state, [("/", 200)], host="127.0.0.1:3000")

    # Before finding: assessment continues
    assert should_continue_assessment(state) is True

    # After finding confirmed: single-goal mission completes!
    state.findings.append(_make_confirmed_auth_bypass())
    state.hypotheses_confirmed_count = 1
    assert should_continue_assessment(state) is False


# ─── Test C — Scanner overlap is surface-specific ────────────────────────────

def test_c_scanner_overlap_is_surface_specific():
    state = MissionState(
        goal="Full pentest",
        target="http://127.0.0.1:3000",
    )
    # Simulate: ffuf already scanned /api/ and produced uninformative result
    state.execution_outcomes.append({
        "tool": "ffuf",
        "argv": ["ffuf", "-w", "/wordlist.txt", "-u", "http://127.0.0.1:3000/api/FUZZ"],
        "target": "http://127.0.0.1:3000/api/",
        "success": False,
        "decision": "allow",
    })

    # 1. Candidate trying to scan the SAME path (/api/) with another scanner: overlap applies!
    cand_same = CapabilityCandidate(
        tool="dirsearch",
        argv=["dirsearch", "-u", "http://127.0.0.1:3000/api/"],
        target="http://127.0.0.1:3000/api/",
    )
    assert _scanner_overlap_penalised(state, cand_same) is not None

    # 2. Candidate trying to scan a DIFFERENT path (/assets/): overlap does NOT apply!
    cand_diff = CapabilityCandidate(
        tool="dirsearch",
        argv=["dirsearch", "-u", "http://127.0.0.1:3000/assets/"],
        target="http://127.0.0.1:3000/assets/",
    )
    assert _scanner_overlap_penalised(state, cand_diff) is None

    # Check redundancy helper
    assert are_tools_redundant("ffuf", "dirsearch", "/api/", "/api/") is True
    assert are_tools_redundant("ffuf", "dirsearch", "/assets/", "/api/") is False


# ─── Test D — Complementary tools remain selectable ──────────────────────────

def test_d_complementary_tools_remain_selectable():
    # Complementary pairings
    assert are_tools_complementary("ffuf", "browser_observe") is True
    assert are_tools_complementary("browser_observe", "local_http_fetch") is True
    assert are_tools_complementary("nuclei", "local_http_fetch") is True
    assert are_tools_complementary("dalfox", "local_http_fetch") is True

    # Same tool or same functional family on same surface is not complementary
    assert are_tools_complementary("ffuf", "ffuf") is False
    assert are_tools_complementary("dirb", "ffuf") is False


# ─── Test E — New discovery refreshes capability ranking ─────────────────────

def test_e_new_discovery_refreshes_capability_ranking():
    state = MissionState(
        goal="Assess web application on http://127.0.0.1:3000",
        target="http://127.0.0.1:3000",
    )
    all_caps = build_capabilities()

    # Initial context without parameterized URLs
    ctx_initial = build_rank_context(state)
    score_initial, _ = score_capability(all_caps["sqlmap"], ctx_initial)

    # Discover parameterized URL
    hints = [("/rest/products/search?q=apple", 200)]
    register_surfaces(state, hints, source_tool="curl", host="127.0.0.1:3000")
    reg = state.surfaces
    reg["127.0.0.1:3000|/rest/products/search?q=apple"]["parameters"] = ["q"]

    # Updated context
    ctx_discovered = build_rank_context(state)
    assert ctx_discovered.has_parameterized_urls is True
    score_discovered, _ = score_capability(all_caps["sqlmap"], ctx_discovered)

    # Priority for parameter-testing capability increased
    assert score_discovered > score_initial


# ─── Test F — Coverage score affects priority ────────────────────────────────

def test_f_coverage_score_affects_priority():
    state = MissionState(
        goal="Full pentest",
        target="http://127.0.0.1:3000",
    )
    # Register two identical value-class surfaces
    hints = [
        ("/api/items", 200),
        ("/api/orders", 200),
    ]
    register_surfaces(state, hints, host="127.0.0.1:3000")

    # Surface 1 (/api/items): barely tested (no methods or capabilities tested)
    s1 = state.surfaces["127.0.0.1:3000|/api/items"]
    cov1 = surface_coverage(s1)

    # Surface 2 (/api/orders): heavily tested & saturated
    s2 = state.surfaces["127.0.0.1:3000|/api/orders"]
    s2["probed"] = True
    s2["tested_methods"] = ["GET", "POST"]
    s2["tested_capabilities"] = ["local_http_fetch", "browser_observe", "curl"]
    s2["validation_state"] = "CONFIRMED"
    cov2 = surface_coverage(s2)

    assert cov1 < cov2
    # Saturated surface must have lower priority than the barely tested surface
    p1 = surface_priority(state, "/api/items", "127.0.0.1:3000")
    p2 = surface_priority(state, "/api/orders", "127.0.0.1:3000")
    assert p1 > p2


# ─── Test G — Planner telemetry records reasons ──────────────────────────────

def test_g_planner_telemetry_records_reasons(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name, *a, **kw: f"/usr/bin/{name}")
    state = MissionState(
        goal="Assess http://127.0.0.1:3000",
        target="http://127.0.0.1:3000",
    )
    register_surfaces(state, [("/api/test", 200)], host="127.0.0.1:3000")

    telem = update_tool_telemetry(state)
    assert isinstance(telem, dict)
    assert "capabilities_available" in telem
    assert "capabilities_presented" in telem
    assert "capabilities_executed" in telem
    assert "rejection_reasons" in telem
    assert "defer_reasons" in telem

    # Check that reasons are informative strings
    assert telem["surfaces_discovered"] >= 1
    assert "wpscan" in telem["rejection_reasons"]
    assert telem["rejection_reasons"]["wpscan"] == "unsuitable target"
    assert telem["coverage_score"] >= 0.0
