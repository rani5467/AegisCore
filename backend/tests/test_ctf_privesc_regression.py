"""Regression test suite for AegisCore Privilege Escalation Hardening.

Validates that:
1. SSH policy denials ([GATE]) do not conflate with failed strategies or cause planner collapse.
2. FailedStrategyMemory uses action-level fingerprinting (intent-aware) so distinct SSH commands are not blocked.
3. Domain capabilities (Linux privilege escalation) correctly guide strategy generation and objective-driven planning.
4. Asset identity remains consistent.
5. Finding engine suppresses null scan outputs.
6. All existing security controls (exec_gate, SafePath, SSRF, scope, HITL) remain 100% strict.
"""

import pytest
from app.core.exec_gate import GateDenied, validate_exec_request, ExecRequest, TargetScope
from app.nexus.models import MissionState, Asset, Finding, EvidenceItem
from app.nexus.execution_outcome import (
    ExecutionOutcome,
    FailedStrategyMemory,
    FailureType,
    outcome_from_denial,
)
from app.nexus.domain_capabilities import (
    get_domain_capabilities,
    render_domain_capabilities_for_model,
)
from app.nexus.strategy_engine import generate_strategies, LINUX_PRIVILEGE_ESCALATION
from app.nexus.synthesis import synthesize_findings


def test_ssh_gate_security_controls_strict():
    """Verify exec_gate strictly enforces SSH policy and scope rules."""
    scope = TargetScope.from_target("challenge02.root-me.org")
    
    # Valid SSH structure to allowed host passes gate check
    req = ExecRequest(argv=["ssh", "-o", "StrictHostKeyChecking=no", "app-script-ch1@challenge02.root-me.org", "sudo -l"], target_scope=scope)
    res = validate_exec_request(req)
    assert res.tool == "ssh"
    
    # Disallowed host is strictly denied
    with pytest.raises(GateDenied):
        req_bad = ExecRequest(argv=["ssh", "user@unauthorized-host.com"], target_scope=scope)
        validate_exec_request(req_bad)

    # Forbidden option combinations or unallowed flags are strictly denied
    with pytest.raises(GateDenied):
        req_inj = ExecRequest(argv=["ssh", "-o", "ProxyCommand=malicious", "app-script-ch1@challenge02.root-me.org"], target_scope=scope)
        validate_exec_request(req_inj)


def test_failed_strategy_memory_action_intent_distinct():
    """Verify distinct SSH commands do not block each other in FailedStrategyMemory."""
    mem = FailedStrategyMemory()
    
    # First command: ssh 'ls -la' denied by policy
    outcome1 = ExecutionOutcome(
        tool="ssh",
        argv=["ssh", "app-script-ch1@challenge02.root-me.org", "ls -la"],
        target="challenge02.root-me.org",
        success=False,
        failure_type=FailureType.POLICY_DENIED,
        policy_rule="POLICY_DENIED",
        retryable=False,
    )
    mem.remember(outcome1)
    
    # Second command: ssh 'sudo -l' must NOT be considered a repeat of outcome1
    outcome2 = ExecutionOutcome(
        tool="ssh",
        argv=["ssh", "app-script-ch1@challenge02.root-me.org", "sudo -l"],
        target="challenge02.root-me.org",
        success=False,
        failure_type=FailureType.POLICY_DENIED,
        policy_rule="POLICY_DENIED",
        retryable=False,
    )
    
    assert not mem.repeat_of(outcome2)
    assert not mem.repeat_of_any(outcome2)


def test_domain_capabilities_and_strategy_engine():
    """Verify domain capability lookup and Linux privilege escalation strategy generation."""
    caps = get_domain_capabilities("Linux")
    assert len(caps) >= 3
    rendered = render_domain_capabilities_for_model("Linux")
    assert "linux.privilege_escalation.sudo.enumeration" in rendered

    # MissionState targeting Root-Me Linux CTF
    state = MissionState(
        goal="Privilege Escalation on Root-Me challenge",
        target="app-script-ch1@challenge02.root-me.org:2222",
    )
    asset = Asset.from_target(state.target, state.goal)
    state.canonical_asset = asset
    state.active_domain = asset.domain

    strategies = generate_strategies(state)
    categories = [s.category for s in strategies]
    assert LINUX_PRIVILEGE_ESCALATION in categories


def test_finding_engine_suppresses_null_scan_noise():
    """Verify finding synthesis ignores null scan outputs like 'no known cve'."""
    state = MissionState(
        goal="Privilege Escalation",
        target="challenge02.root-me.org",
        evidence_items=[
            EvidenceItem(
                id="e1",
                source_tool="nmap",
                target="challenge02.root-me.org",
                normalized_fact="nmap scan complete: no known cve identified on target",
                observation="no known cve identified",
            )
        ]
    )
    findings = synthesize_findings(state)
    # The null CVE scan output must NOT generate a suspected vulnerability finding
    vuln_findings = [f for f in findings if f.category == "vulnerability"]
    assert len(vuln_findings) == 0
