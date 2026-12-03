"""Unit tests for AegisCore Token Accounting & Calculation Engine and Full Session Reports."""

import pytest
from app.nexus.token_tracker import (
    token_tracker,
    calculate_million_tokens,
    format_million_tokens,
    calculate_cost_usd,
)
from app.nexus.models import MissionState, MissionStep, Finding, EvidenceItem
from app.nexus.report_mission import build_mission_report


def test_million_token_calculations():
    # 50,000 tokens = 0.05 M tokens
    assert calculate_million_tokens(50_000) == 0.05
    # 1,250,000 tokens = 1.25 M tokens
    assert calculate_million_tokens(1_250_000) == 1.25
    # Zero or negative handled safely
    assert calculate_million_tokens(0) == 0.0
    assert calculate_million_tokens(-100) == 0.0

    fmt = format_million_tokens(50_000)
    assert "0.050000 M tokens" in fmt
    assert "50,000 tokens" in fmt


def test_model_cost_calculation():
    # Gemini 2.0 Flash: prompt $0.10/M, comp $0.40/M
    cost = calculate_cost_usd("gemini-2.0-flash", prompt_tokens=1_000_000, completion_tokens=1_000_000)
    assert round(cost, 2) == 0.50

    # DeepSeek chat: prompt $0.14/M, comp $0.28/M
    cost_ds = calculate_cost_usd("deepseek-chat", prompt_tokens=1_000_000, completion_tokens=1_000_000)
    assert round(cost_ds, 2) == 0.42


def test_token_tracker_aggregation():
    token_tracker.reset_all()

    token_tracker.record_call(
        model="gemini-2.0-flash",
        prompt_tokens=1500,
        completion_tokens=500,
        reasoning_tokens=0,
        operation="planning",
        latency_ms=350.0,
        mission_id="m_test_1",
    )
    token_tracker.record_call(
        model="gemini-2.0-flash",
        prompt_tokens=2000,
        completion_tokens=1000,
        reasoning_tokens=200,
        operation="reflection",
        latency_ms=420.0,
        mission_id="m_test_1",
    )

    summary = token_tracker.get_mission_summary("m_test_1")
    assert summary["total_calls"] == 2
    assert summary["prompt_tokens"] == 3500
    assert summary["completion_tokens"] == 1500
    assert summary["total_tokens"] == 5000
    assert summary["million_tokens"] == 0.005
    assert "0.005000 M tokens" in summary["million_tokens_formatted"]
    assert "gemini-2.0-flash" in summary["by_model"]
    assert "planning" in summary["by_operation"]
    assert "reflection" in summary["by_operation"]


def test_full_session_report_generation():
    token_tracker.reset_all()
    token_tracker.record_call(
        model="gemini-2.0-flash",
        prompt_tokens=10_000,
        completion_tokens=2_000,
        operation="planning",
        mission_id="m_rep_1",
    )

    state = MissionState(
        goal="Assess OWASP Juice Shop for authentication bypass",
        target="127.0.0.1:3000",
        mission_id="m_rep_1",
        status="complete",
        stopped_reason="all_objectives_completed",
        plan_source="ai",
        model_used="gemini-2.0-flash",
        flags_captured=["FLAG{auth_bypass_admin}"],
        token_usage=token_tracker.get_mission_summary("m_rep_1"),
        initial_plan=[
            {"id": 1, "tool": "local_http_fetch", "command": "local_http_fetch http://127.0.0.1:3000/", "description": "Banner grab"},
            {"id": 2, "tool": "local_http_fetch", "command": "local_http_fetch http://127.0.0.1:3000/rest/user/login", "description": "Login probe"},
        ],
        plan_adaptations=[
            {
                "step_id": 3,
                "action": "inserted_probe",
                "tool": "local_http_fetch",
                "command": "local_http_fetch http://127.0.0.1:3000/rest/user/whoami",
                "reason": "validation_probe",
            }
        ],
        steps=[
            MissionStep(id=1, description="banner probe", tool="local_http_fetch", command="local_http_fetch http://127.0.0.1:3000/", status="done", output="HTTP 200 OK"),
            MissionStep(id=2, description="login probe", tool="local_http_fetch", command="local_http_fetch http://127.0.0.1:3000/rest/user/login", status="done", output="HTTP 200 Admin JWT"),
            MissionStep(id=3, description="whoami probe", tool="local_http_fetch", command="local_http_fetch http://127.0.0.1:3000/rest/user/whoami", status="done", output="admin@juice-sh.op"),
        ],
        evidence_items=[
            EvidenceItem(id="ev_1", normalized_fact="Admin session acquired without credentials", source_tool="local_http_fetch", target="127.0.0.1:3000", confidence=1.0, references=["step-2"]),
        ],
        findings=[
            Finding(
                id="f_1",
                title="Authentication Bypass via SQL Injection",
                severity="critical",
                confidence=1.0,
                affected_asset="127.0.0.1:3000",
                validator_id="auth_bypass_probe",
                validation_status="confirmed",
                evidence_refs=["ev_1"],
                impact="Full administrative takeover",
                remediation="Use parameterized queries for user authentication",
            )
        ],
    )

    report = build_mission_report(state)

    # Asserts canonical anchors
    assert "# Security Assessment" in report
    assert "## Executive Summary" in report
    assert "## Scope" in report
    assert "## Methodology" in report
    assert "## Findings" in report
    assert "### Validator-Backed Findings" in report

    # Asserts token accounting
    assert "## Token Consumption & Infrastructure Accounting" in report
    assert "0.012000 M tokens" in report
    assert "Total Tokens Consumed:** 12,000" in report

    # Asserts plan evolution
    assert "## Plan Evolution & Progress Adaptations" in report
    assert "Initial Strategy Plan" in report
    assert "Dynamic Plan Adaptations in Progress" in report
    assert "validation_probe" in report

    # Asserts tools & execution
    assert "Tools used: local_http_fetch" in report
    assert "Problems, Errors & Obstacles Encountered" in report
    assert "Clean execution" in report
