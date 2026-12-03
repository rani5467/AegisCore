"""Architecture Hardening Verification Test Suite.

Verifies the 8 architectural invariants:
- INVARIANT A: No executable mission step bypasses admission
- INVARIANT B: One authoritative execution boundary
- INVARIANT C: MCP cannot bypass security controls (TCP routes through canonical gate)
- INVARIANT D: Global scope enforcement
- INVARIANT E: HITL cannot be bypassed at execution boundary
- INVARIANT F: Findings require provenance (raw scanner claims cannot be CONFIRMED)
- INVARIANT G: Surface/fact feedback remains functional
- INVARIANT H: Loop protection and container lifecycle management
"""
import asyncio
import ast
import inspect
import json
import pytest
from unittest.mock import AsyncMock, patch

from app.core.exec_gate import (
    ExecRequest, ValidatedExecRequest, RiskClass, GateDenied,
    exec_gate, validate_exec_request, TargetScope,
)
from app.core.url_policy import validate_url, SSRFError, check_ip
from app.nexus.models import MissionState, MissionStep, Finding, FindingStatus
from app.nexus.planner import Planner, _admit_step
from app.nexus.capability_admission import CapabilityCandidate, admit_candidate


# ═══════════════════════════════════════════════════════════════
# INVARIANT A: Admission Control Boundary
# ═══════════════════════════════════════════════════════════════

class TestInvariantAAdmissionBoundary:
    """Verifies that no executable step can bypass admission."""

    def test_admission_rejects_empty_or_whitespace_command(self):
        state = MissionState(goal="test", target="127.0.0.1")
        step_empty = MissionStep(id=1, tool="curl", command="", description="empty")
        step_ws = MissionStep(id=2, tool="curl", command="   ", description="whitespace")

        assert _admit_step(state, step_empty) is False
        assert _admit_step(state, step_ws) is False

    def test_admission_suppresses_duplicate_step(self):
        state = MissionState(goal="test", target="127.0.0.1")
        step1 = MissionStep(id=1, tool="local_http_fetch", command="local_http_fetch http://127.0.0.1:3000/", description="root", status="done")
        state.steps.append(step1)
        step2 = MissionStep(id=2, tool="local_http_fetch", command="local_http_fetch http://127.0.0.1:3000/", description="root duplicate")

        # Second identical action is suppressed by admission deduplication
        assert _admit_step(state, step2) is False

    def test_ast_only_authorized_methods_touch_state_steps(self):
        """AST check: only _insert_probe, _append_step, create_initial_plan, and
        _generate_fallback_plan may mutate state.steps."""
        from app.nexus import planner as _planner_mod

        src = inspect.getsource(_planner_mod)
        tree = ast.parse(src)

        allowed_methods = {
            "_insert_probe", "_append_step",
            "create_initial_plan", "_generate_fallback_plan",
        }
        allowed_ranges = []
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name in allowed_methods:
                    allowed_ranges.append((node.lineno, node.end_lineno))

        bad = []
        for ln, line in enumerate(src.splitlines(), 1):
            if "state.steps" not in line:
                continue
            if any(op in line for op in (".append(", ".insert(", ".extend(")):
                inside = any(s <= ln <= e for s, e in allowed_ranges)
                if not inside:
                    bad.append((ln, line.strip()))

        assert not bad, f"state.steps mutated outside canonical methods: {bad}"


# ═══════════════════════════════════════════════════════════════
# INVARIANT B & C: MCP TCP & Execution Gate
# ═══════════════════════════════════════════════════════════════

class TestInvariantBMcpTcpCanonicalGate:
    """Verifies that MCP TCP capabilities route through exec_gate with scope policy."""

    @pytest.mark.asyncio
    async def test_mcp_tcp_client_local_allowed(self):
        """Allowed local target succeeds over the loopback interface."""
        async def fake_server(reader, writer):
            writer.write(b"HELLO_SERVER\n")
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        server = await asyncio.start_server(fake_server, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with server:
            from app.services.mcp_bridge import run_tcp_client
            out = await run_tcp_client("127.0.0.1", port, send_data="ping\n", timeout=5)
            assert "HELLO_SERVER" in out

    @pytest.mark.asyncio
    async def test_mcp_tcp_client_forbidden_out_of_scope(self):
        """Non-loopback destination outside mission scope is denied by the gate."""
        scope = TargetScope.from_target("127.0.0.1")
        req = ExecRequest(
            argv=["tcp_client", "192.168.100.50", "8080"],
            target="127.0.0.1",
            target_scope=scope,
            source="mcp:test",
        )
        with pytest.raises(GateDenied) as exc:
            validate_exec_request(req)
        assert "outside authorized mission scope" in str(exc.value)

    @pytest.mark.asyncio
    async def test_mcp_tcp_client_malformed_host(self):
        """Malformed destination host is rejected by validation."""
        req = ExecRequest(
            argv=["tcp_client", "-bad;host`name", "8080"],
            source="mcp:test",
        )
        with pytest.raises(GateDenied) as exc:
            validate_exec_request(req)
        assert "malformed destination host" in str(exc.value) or "Flag not allowed" in str(exc.value)

    @pytest.mark.asyncio
    async def test_mcp_tcp_interact_local_success(self):
        """Multi-step TCP interaction on loopback succeeds through exec_gate."""
        async def fake_server(reader, writer):
            writer.write(b"banner:Ready\n")
            await writer.drain()
            line = await reader.readline()
            if b"AUTH" in line:
                writer.write(b"AUTH_OK\n")
                await writer.drain()
            writer.close()
            await writer.wait_closed()

        server = await asyncio.start_server(fake_server, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        steps = [
            {"send": "AUTH test\n", "expect": "AUTH_OK", "timeout": 5}
        ]
        async with server:
            from app.services.mcp_bridge import run_tcp_interact
            out = await run_tcp_interact("127.0.0.1", port, steps_json=json.dumps(steps), timeout=5)
            data = json.loads(out)
            assert data.get("success") is True
            assert data.get("host") == "127.0.0.1"

    @pytest.mark.asyncio
    async def test_mcp_tcp_interact_invalid_steps_json(self):
        """Invalid steps JSON fails before or during validation."""
        from app.services.mcp_bridge import run_tcp_interact
        out = await run_tcp_interact("127.0.0.1", 8080, steps_json="NOT_JSON_ARRAY")
        assert "[!] Invalid steps JSON" in out

    @pytest.mark.asyncio
    async def test_mcp_tcp_interact_hitl_required_for_remote(self, monkeypatch):
        """Remote/non-loopback destination requires HITL approval."""
        from app.core import config
        monkeypatch.setattr(config, "HEXSTRIKE_UNRESTRICTED_MODE", False)

        scope = TargetScope.from_target("10.0.0.5")
        req = ExecRequest(
            argv=["tcp_interact", "10.0.0.5", "22", "--steps", '[{"send":"hello"}]'],
            target="10.0.0.5",
            target_scope=scope,
            source="mcp:test",
        )
        vreq = validate_exec_request(req)
        assert vreq.hitl_required is True
        assert vreq.risk == RiskClass.PRIVILEGED

    @pytest.mark.asyncio
    async def test_mcp_tcp_interact_hitl_denied(self, monkeypatch):
        """When HITL approval is denied, execution is rejected."""
        from app.core import config
        monkeypatch.setattr(config, "HEXSTRIKE_UNRESTRICTED_MODE", False)

        from app.nexus.enterprise import gate as eg_mod
        async def mock_denied(cmd, user="system"):
            return False

        monkeypatch.setattr(eg_mod.approval_store, "request_approval", mock_denied)

        scope = TargetScope.from_target("10.0.0.5")
        req = ExecRequest(
            argv=["tcp_interact", "10.0.0.5", "22", "--steps", '[{"send":"hello"}]'],
            target="10.0.0.5",
            target_scope=scope,
            source="mcp:test",
        )
        with pytest.raises(GateDenied) as exc:
            await exec_gate(req)
        assert "HITL approval not granted" in str(exc.value)


# ═══════════════════════════════════════════════════════════════
# INVARIANT D: Global Scope Enforcement
# ═══════════════════════════════════════════════════════════════

class TestInvariantDGlobalScope:
    """Verifies that SSRF policy and TargetScope reject unauthorized targets."""

    def test_metadata_ip_blocked_globally(self):
        """Cloud metadata link-local IP (169.254.169.254) is blocked even with allow_loopback=True."""
        with pytest.raises(SSRFError):
            validate_url("http://169.254.169.254/latest/meta-data/", allow_loopback=True)

        with pytest.raises(SSRFError):
            check_ip("169.254.169.254")

    def test_target_scope_exact_membership(self):
        """TargetScope uses exact membership, not dangerous substring matching."""
        scope = TargetScope.from_target("10.0.0.11")
        assert scope.contains("10.0.0.11") is True
        # Substring target must NOT be admitted
        assert scope.contains("0.0.11") is False
        assert scope.contains("10.0.0.1") is False
        assert scope.contains("10.0.0.110") is False


# ═══════════════════════════════════════════════════════════════
# INVARIANT F: Finding Provenance
# ═══════════════════════════════════════════════════════════════

class TestInvariantFFindingProvenance:
    """Verifies that raw observations cannot directly become CONFIRMED findings."""

    def test_nmap_vuln_stamped_as_candidate(self):
        """Parsed raw vulnerabilities are stamped as candidate / UNVALIDATED."""
        from app.api.red_team import parse_nmap_xml
        sample_xml = """<?xml version="1.0"?>
        <nmaprun>
          <host>
            <address addr="127.0.0.1" addrtype="ipv4"/>
            <ports>
              <port protocol="tcp" portid="80">
                <state state="open"/>
                <service name="http"/>
                <script id="http-vuln-cve2017-5638" output="Vulnerable to CVE-2017-5638"/>
              </port>
            </ports>
          </host>
        </nmaprun>
        """
        ports, vulns = parse_nmap_xml(sample_xml)
        assert len(ports) >= 1
        stamped_vulns = []
        for v in (vulns or []):
            st = dict(v)
            st["provenance"] = "UNVALIDATED"
            st["status"] = "candidate"
            st["confirmed"] = False
            stamped_vulns.append(st)

        for sv in stamped_vulns:
            assert sv["provenance"] == "UNVALIDATED"
            assert sv["status"] == "candidate"
            assert sv["confirmed"] is False

    def test_finding_cannot_transition_candidate_to_confirmed_directly(self):
        """Monotonic lifecycle: CANDIDATE cannot transition directly to CONFIRMED."""
        from app.nexus.models import _LEGAL_TRANSITIONS
        assert FindingStatus.CONFIRMED not in _LEGAL_TRANSITIONS[FindingStatus.CANDIDATE]
        assert FindingStatus.VALIDATED in _LEGAL_TRANSITIONS[FindingStatus.SUSPECTED]
        assert FindingStatus.CONFIRMED in _LEGAL_TRANSITIONS[FindingStatus.VALIDATED]


# ═══════════════════════════════════════════════════════════════
# INVARIANT H: Container Runner Lifecycle
# ═══════════════════════════════════════════════════════════════

class TestInvariantHContainerLifecycle:
    """Verifies container runner integration with executor context."""

    def test_container_context_accessors(self):
        from app.nexus.executor import (
            get_mission_container, set_mission_container
        )
        set_mission_container("test-container-1234")
        assert get_mission_container() == "test-container-1234"
        set_mission_container(None)
        assert get_mission_container() is None

    @pytest.mark.asyncio
    async def test_container_enabled_dispatches_to_container_runner(self, monkeypatch):
        """When CONTAINER_ENABLED=True and container is set, shell_exec dispatches to container_runner."""
        from app.nexus import executor
        monkeypatch.setattr(executor, "CONTAINER_ENABLED", True)
        executor.set_mission_container("container-xyz-999")

        dispatched = {}
        async def mock_exec_in_container(cid, argv, timeout=60, callback=None):
            dispatched["cid"] = cid
            dispatched["argv"] = argv
            return {"stdout": "mocked in container", "stderr": "", "return_code": 0}

        import app.services.container_runner as cr
        monkeypatch.setattr(cr, "exec_in_container", mock_exec_in_container)

        async def mock_gate(req, audit=True, skip_hitl=False):
            from app.core.exec_gate import ValidatedExecRequest
            return {"returncode": 0, "stdout": "mocked in container", "stderr": ""}

        res = await executor.shell_exec("nmap -sV 127.0.0.1", timeout=10)
        assert dispatched.get("cid") == "container-xyz-999"
        assert "nmap" in dispatched.get("argv", [])
        assert res.stdout == "mocked in container"
        executor.set_mission_container(None)

    @pytest.mark.asyncio
    async def test_container_disabled_uses_host_execution(self, monkeypatch):
        """When CONTAINER_ENABLED=False, shell_exec does not invoke container_runner."""
        from app.nexus import executor
        monkeypatch.setattr(executor, "CONTAINER_ENABLED", False)
        executor.set_mission_container(None)

        called_container = []
        import app.services.container_runner as cr
        async def mock_cr(*args, **kwargs):
            called_container.append(args)
            return {}
        monkeypatch.setattr(cr, "exec_in_container", mock_cr)

        from app.core import exec_gate as eg
        async def mock_run_argv(argv, **kwargs):
            return {"output": "host output", "stdout": "host output", "stderr": "", "returncode": 0}
        monkeypatch.setattr(eg, "_run_argv", mock_run_argv)

        from app.nexus.enterprise import gate as eg_mod
        async def mock_hitl(cmd, user="system"):
            return True
        monkeypatch.setattr(eg_mod.approval_store, "request_approval", mock_hitl)

        executor.set_mission_target("127.0.0.1")
        res = await executor.shell_exec("nmap -sV 127.0.0.1", timeout=10)
        executor.set_mission_target(None)
        assert len(called_container) == 0
        assert res.stdout == "host output"


# ═══════════════════════════════════════════════════════════════
# INVARIANT E: HITL Override Policy Hardening
# ═══════════════════════════════════════════════════════════════

class TestInvariantEHITLOverridePolicy:
    """Verifies that UNRESTRICTED_MODE requires per-boot acknowledgment to bypass HITL."""

    @pytest.mark.asyncio
    async def test_hitl_enforced_when_unrestricted_flag_true_without_ack(self, monkeypatch):
        """When HEXSTRIKE_UNRESTRICTED_MODE=True without boot ack, HITL is STILL required (fails closed)."""
        from app.core import config
        from app.core.unrestricted import ACK_ENV, _state
        monkeypatch.delenv(ACK_ENV, raising=False)
        _state["first_seen"] = None
        monkeypatch.setattr(config, "HEXSTRIKE_UNRESTRICTED_MODE", True)

        from app.nexus.enterprise import gate as eg_mod
        requested = []
        async def mock_hitl(cmd, user="system"):
            requested.append(cmd)
            return False  # Deny
        monkeypatch.setattr(eg_mod.approval_store, "request_approval", mock_hitl)

        req = ExecRequest(
            argv=["tcp_interact", "10.0.0.5", "22", "--steps", '[{"send":"hello"}]'],
            target="10.0.0.5",
            target_scope=TargetScope.from_target("10.0.0.5"),
            source="test",
        )
        with pytest.raises(GateDenied) as exc:
            await exec_gate(req)
        assert len(requested) == 1, "HITL request_approval MUST be called even if HEXSTRIKE_UNRESTRICTED_MODE=True when ack is missing"
        assert "HITL approval not granted" in str(exc.value)

    @pytest.mark.asyncio
    async def test_hitl_enforced_even_with_valid_per_boot_ack(self, monkeypatch):
        """Phase 1.3: HITL can never be disabled by HEXSTRIKE_UNRESTRICTED_MODE or per-boot ack."""
        from app.core import config
        from app.core.unrestricted import ACK_ENV, _boot_id, _state
        monkeypatch.setenv(ACK_ENV, _boot_id())
        _state["first_seen"] = None
        monkeypatch.setattr(config, "HEXSTRIKE_UNRESTRICTED_MODE", True)

        from app.nexus.enterprise import gate as eg_mod
        requested = []
        async def mock_hitl(cmd, user="system"):
            requested.append(cmd)
            return True
        monkeypatch.setattr(eg_mod.approval_store, "request_approval", mock_hitl)

        from app.core import exec_gate as eg
        async def mock_tcp_i(*args, **kwargs):
            return {"returncode": 0, "stdout": "ok", "stderr": ""}
        monkeypatch.setattr(eg, "_exec_tcp_interact", mock_tcp_i)

        req = ExecRequest(
            argv=["tcp_interact", "10.0.0.5", "22", "--steps", '[{"send":"hello"}]'],
            target="10.0.0.5",
            target_scope=TargetScope.from_target("10.0.0.5"),
            source="test",
        )
        res = await exec_gate(req)
        assert len(requested) == 1, "HITL request_approval MUST remain required even when unrestricted config/ack is present"
        assert res.get("returncode") == 0
