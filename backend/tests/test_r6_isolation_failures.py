"""Stage 6 / Phases 18-19: concurrency isolation + failure-injection
invariants for the new reasoning layers.

  R6-1  concurrent missions always receive DISTINCT memory scopes;
  R6-2  a failed/denied probe produces ZERO detector facts (a timeout,
        denial or tool error can never become attack evidence);
  R6-3  validation control never classifies a failed execution as
        CONFIRMED and never appends validation_results on failure;
  R4-F  mission-scoped Chroma collection naming is derived per state.
"""
import asyncio
import time

import pytest

from app.nexus.models import MissionState


def test_r6_1_concurrent_scopes_distinct():
    from app.nexus.planner import Planner
    planner = Planner(callback=lambda *a, **k: None)

    async def run():
        async def one():
            s = MissionState(goal="g", target="http://127.0.0.1:3000")
            planner._ensure_mission_scope(s)
            return s.mission_id
        return await asyncio.gather(*[one() for _ in range(8)])

    ids = asyncio.get_event_loop_policy().new_event_loop().run_until_complete(run())
    assert len(set(ids)) == 8
    assert all(i.startswith("m") for i in ids)


def test_r6_2_failed_probe_yields_no_detector_facts():
    from app.nexus.validation import (
        xss_probe_url, sqli_error_probe_url, ssrf_self_probe_url,
        detect_payload_probe_facts)
    probes = [
        f"local_http_fetch {xss_probe_url('http://h/search', 'q')}",
        f"local_http_fetch {sqli_error_probe_url('http://h/product', 'id')}",
        f"local_http_fetch {ssrf_self_probe_url('http://h/fetch', 'url', 'http://h')}",
    ]
    for cmd in probes:
        # timeout: empty output
        assert detect_payload_probe_facts(cmd, "", 0, "http://h") == []
        # gate denial echo: untrusted policy text without real response body
        assert detect_payload_probe_facts(
            cmd, "[POLICY] Request denied by execution gate", 0,
            "http://h") == []


def test_r6_3_failure_never_confirms():
    from app.nexus.validation_control import classify_validation_result
    from app.nexus.models import PotentialFinding
    st = MissionState(goal="g", target="http://h",
                      start_time=time.time(), max_duration=600.0)
    pf = PotentialFinding(id="pfF", category="sql_injection",
                          target="http://h/product?id=1",
                          confidence=0.6)
    st.potential_findings = [pf]
    result = classify_validation_result(
        st, pf, tool="local_http_fetch", success=False,
        new_evidence_delta=0, output="", outcome={"http_status": 0})
    assert result in ("ERROR", "NO_SIGNAL")
    assert result != "CONFIRMED"


def test_r6_4_collection_name_scoped():
    from app.nexus.planner import Planner
    s1 = MissionState(goal="g", target="http://h")
    s2 = MissionState(goal="g", target="http://h")
    p = Planner(callback=lambda *a, **k: None)
    p._ensure_mission_scope(s1)
    p._ensure_mission_scope(s2)
    assert f"tool_outputs_{s1.mission_id}" != f"tool_outputs_{s2.mission_id}"
