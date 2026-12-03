"""P42 F-17 / F-18 — JS bundle / API discovery priority.

The P42 audit found that the planner never fetched any JS bundle in
the audited run:
* ``_JS_BUNDLE_MAX_PER_MISSION`` was capped at 3 (Juice Shop's REST
  surface is split across multiple bundles).
* The budget threshold was 30% remaining — on a 600 s mission the
  miner blocked itself until 420 s had elapsed.
* The initial plan never proposed a JS-bundle probe as a discovery
  step (the planner proposed scanners before JS mining).

The fix:
* The per-mission cap is raised to 6.
* The budget threshold is lowered to 10% remaining.
* When no auth / api surface is registered yet, JS mining fires even
  at low remaining budget — the only way to discover those surfaces is
  via the JS bundle.
"""

from __future__ import annotations

import pytest

from app.nexus.models import MissionState, MissionStep
from app.nexus.surface_tracker import register_surfaces
from app.nexus.validation import (
    _JS_BUNDLE_MAX_PER_MISSION,
    js_bundle_mining_step,
)


def _state_with_js_bundle(remaining: float = 600.0,
                          max_duration: float = 600.0) -> MissionState:
    state = MissionState(goal="probe", target="http://127.0.0.1:3000")
    state.max_duration = max_duration
    # Pretend the mission has been running for (max_duration - remaining).
    state.start_time = 0.0  # use a fixed start so remaining = max_duration
    # Inject a JS bundle surface.
    register_surfaces(state, [("/main.js", None)],
                      source_tool="scanner",
                      evidence_ref="step-1",
                      host="127.0.0.1:3000")
    return state


def test_js_bundle_max_per_mission_raised():
    """P42 F-17: the cap is raised to 6 so the planner can mine enough
    bundles to recover the auth / API surfaces for a typical SPA."""
    assert _JS_BUNDLE_MAX_PER_MISSION >= 6


def test_js_bundle_mining_fires_at_lower_budget_threshold():
    """P42 F-17: at 15% remaining budget, the miner still proposes a
    probe (the old threshold was 30%)."""
    state = _state_with_js_bundle()
    # Force remaining to 15% by setting start_time into the past.
    import time
    state.start_time = time.time() - (state.max_duration * 0.85)
    step = js_bundle_mining_step(state)
    assert step is not None
    assert "main.js" in step.command


def test_js_bundle_mining_fires_early_on_fresh_mission():
    """P42 F-17: on a mission with NO auth / api surfaces yet, the
    miner fires even at low remaining budget — the only way to
    discover auth / api surfaces is via the JS bundle."""
    state = _state_with_js_bundle()
    import time
    state.start_time = time.time() - (state.max_duration * 0.95)
    step = js_bundle_mining_step(state)
    assert step is not None


def test_js_bundle_mining_respects_per_mission_cap():
    """After mining ``_JS_BUNDLE_MAX_PER_MISSION`` bundles, the miner
    returns None."""
    state = _state_with_js_bundle()
    state.js_bundles_mined = [f"/bundle{i}.js" for i in range(
        _JS_BUNDLE_MAX_PER_MISSION
    )]
    # No remaining budget for mining.
    state.start_time = 0
    step = js_bundle_mining_step(state)
    assert step is None


def test_js_bundle_mining_returns_none_without_js_surface():
    """Without any registered JS surface, the miner returns None —
    there is nothing to fetch."""
    state = MissionState(goal="probe", target="http://127.0.0.1:3000")
    state.max_duration = 600.0
    state.start_time = 0
    step = js_bundle_mining_step(state)
    assert step is None


def test_extract_surface_hints_extracts_root_scripts_and_template_literals():
    """Verify that root script tags without leading slash or dot are not dropped,
    and ES6 template literals with base expressions yield their API endpoints."""
    from app.nexus.surface_tracker import extract_surface_hints
    html = '<script src="polyfills.js" type="module"></script><script src="main.js" type="module"></script>'
    hints = extract_surface_hints(html, "local_http_fetch")
    paths = [p for p, _ in hints]
    assert "/main.js" in paths
    assert "/polyfills.js" in paths

    js_snippet = (
        'this.http.get(`${this.hostServer}/rest/products/search?q=${e}`); '
        'this.http.post(this.hostServer+`/rest/user/login`, e); '
        'this.http.get(`/api/Challenges`);'
    )
    js_hints = extract_surface_hints(js_snippet, "local_http_fetch")
    js_paths = [p for p, _ in js_hints]
    assert "/rest/user/login" in js_paths
    assert "/api/Challenges" in js_paths
    assert any("/rest/products/search" in p for p in js_paths)