"""P6-F black-box benchmark — target/scope/scheme grounding regression tests.

Root cause fixed (trace + code verified): MissionContext.from_target() did not
recognize loopback targets given as ``host:port`` (e.g. ``127.0.0.1:8443``),
so they were classified ``network_mode: default`` instead of
``localhost-only``. Consequences observed in the live benchmark trace:

- the sanctioned loopback fetcher (local_http_fetch) was rendered
  UNAVAILABLE (scope: localhost only) in the model-facing capability menu,
- the scheme was dropped from the context entirely, so the model guessed
  https for port 8443 and burned ~24s on repeated https:// root fetches,
- the P6-F ranker's loopback boosts never fired.

These tests pin the corrected behavior. All generic — no endpoint names, no
benchmark strings.
"""
import inspect

from app.core.exec_gate import TOOL_SPECS
from app.nexus.capabilities import build_capabilities
from app.nexus.execution_outcome import MissionContext


# ── loopback host:port is recognized as localhost-only ───────────────────────

def test_loopback_hostport_is_localhost_only():
    c = MissionContext.from_target("127.0.0.1:8443")
    assert c.network_mode == "localhost-only"
    assert c.scope == ["127.0.0.1:8443"]


def test_loopback_variants_recognized():
    for t in ("localhost:8080", "127.0.0.1:5000", "[::1]:443",
              "127.0.0.9:9999", "127.0.0.1"):
        assert MissionContext.from_target(t).network_mode == "localhost-only", t


def test_scheme_preserved_and_surfaced():
    c = MissionContext.from_target("http://127.0.0.1:8443")
    assert c.scheme == "http"
    assert "target_url: http://127.0.0.1:8443" in c.render_for_model()


def test_https_scheme_preserved():
    c = MissionContext.from_target("https://localhost:8080/app")
    assert c.scheme == "https"
    assert "target_url: https://localhost:8080" in c.render_for_model()


def test_scope_rendered_even_without_scheme():
    c = MissionContext.from_target("127.0.0.1:8443")
    assert "127.0.0.1:8443" in c.render_for_model()  # model never needs to ask
    assert "target_url:" not in c.render_for_model()


# ── non-loopback targets stay default (scope restriction preserved) ──────────

def test_non_loopback_stays_default():
    for t in ("eviltarget.example.com", "10.0.0.5:80", "http://example.com:8080"):
        c = MissionContext.from_target(t)
        assert c.network_mode == "default", t
        assert c.scope == [t]


def test_to_dict_roundtrip():
    c = MissionContext.from_target("127.0.0.1:8443")
    d = c.to_dict()
    assert d["network_mode"] == "localhost-only"
    assert "scheme" in d
    # planner reconstructs from the dict identically
    c2 = MissionContext(**d)
    assert c2.network_mode == "localhost-only"
    assert c2.scope == ["127.0.0.1:8443"]


# ── the sanctioned fetcher becomes available for host:port loopback ──────────

def test_local_http_fetch_available_for_hostport_loopback():
    # the planner derives scope_localhost from mission_context.network_mode
    d = MissionContext.from_target("127.0.0.1:8443").to_dict()
    scope_localhost = d.get("network_mode") == "localhost-only"
    assert scope_localhost is True
    cap = build_capabilities(scope_localhost=scope_localhost)["local_http_fetch"]
    assert cap.policy_allowed is True
    assert cap.tool in TOOL_SPECS


def test_non_loopback_keeps_fetcher_out_of_view():
    d = MissionContext.from_target("http://example.com:8080").to_dict()
    scope_localhost = d.get("network_mode") == "localhost-only"
    assert scope_localhost is False
    cap = build_capabilities(scope_localhost=scope_localhost)["local_http_fetch"]
    assert cap.policy_allowed is False


# ── generic: no benchmark-specific strings in the fix ────────────────────────

def test_no_benchmark_strings_in_context_fix():
    src = inspect.getsource(MissionContext)
    for forbidden in ("8443", "role=admin", "/login", "TGT-", "benchmark"):
        assert forbidden not in src, f"context fix must not contain {forbidden!r}"


# ── UI/API path: initial_state must still get mission scope (preflight bug) ──

def test_initial_state_path_gets_mission_context():
    """Reproduces the P6-F after-run failure: the UI path supplies
    initial_state, which previously skipped the mission_context assignment, so
    preflight (scope_localhost=False) rejected local_http_fetch as SCOPE_DENIED
    even though the planner had just shown it as available. The command then
    poisoned failed_commands and every retry was HARD-BLOCKed (plan_exhausted,
    0 evidence). The fix derives scope from the target unconditionally."""
    from app.nexus.models import MissionState
    from app.nexus.planner import _apply_mission_context
    from app.nexus.capabilities import preflight_steps

    # exactly what create_initial_plan() produces: no mission_context yet
    st = MissionState(goal="black-box assessment", target="127.0.0.1:8443",
                      status="planning")
    assert st.mission_context == {}
    _apply_mission_context(st, "127.0.0.1:8443")
    assert st.mission_context["network_mode"] == "localhost-only"

    # the preflight that previously rejected the sanctioned fetcher now passes
    scope_localhost = st.mission_context["network_mode"] == "localhost-only"
    viol = preflight_steps(
        [{"id": 1, "tool": "local_http_fetch",
          "command": "local_http_fetch http://127.0.0.1:8443/"}],
        scope_localhost=scope_localhost)
    assert viol == []
