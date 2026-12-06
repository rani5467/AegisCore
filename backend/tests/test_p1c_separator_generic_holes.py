"""P1-C regressions: `--` separator and unknown-flag value holes.

Old behavior (vulnerable):
- tokens after ``--`` were counted against max_positional but their values
  were NEVER checked: ``tee -- /etc/passwd`` bypassed the SafePath write rule.
- allow_unknown_args specs (sshpass/env/generic) consumed unknown flag+value
  pairs blindly: a path or URL in the value position escaped all policy.

Contract:
- post-`--` positionals go through exactly the same positional rules as
  pre-separator ones
- URL-shaped unknown-flag values pass validate_url; path-shaped ones pass
  SafePath read (SAFE_READ tools) / write (everything else)
"""
import pytest

from app.core.exec_gate import (
    ExecRequest, validate_exec_request, GateDenied, RiskClass,
)


def _v(cmd: str, target: str = "", **kw):
    return validate_exec_request(ExecRequest.from_string(
        cmd, source="test", target=target, **kw))


# ── `--` separator: rules keep applying ───────────────────────────────────────

def test_tee_dd_protected_path_denied():
    """The audit PoC: tee's write-rule bypass via `--`."""
    with pytest.raises(GateDenied):
        _v("echo x | true") if False else _v("tee -- /etc/passwd", target="")


def test_tee_dd_traversal_denied():
    with pytest.raises(GateDenied):
        _v("tee -- ../../etc/cron.d/pwn")


@pytest.mark.parametrize("cmd", [
    "cp -- /etc/shadow /tmp/x",     # first positional is a protected READ too
    "rm -f -- /etc/passwd",         # delete rule applies post-`--`
])
def test_dd_file_op_rules_apply(cmd):
    with pytest.raises(GateDenied):
        _v(cmd)


def test_dd_benign_still_allowed():
    v = _v("grep -- root /etc/hostname")
    assert not v.require_hitl


def test_dd_positional_count_still_enforced():
    with pytest.raises(GateDenied):
        _v("head -- one two")   # head max_positional=1


# ── unknown flag+value pairs get generic heuristics ──────────────────────────

def test_unknown_url_value_validated():
    """An http URL value on an unknown flag of a registered allow_unknown_args tool
    must pass through validate_url — SSRF-blocked hosts are denied."""
    with pytest.raises(GateDenied):
        _v("ncrack --weird-flag http://169.254.169.254/latest/meta-data/")


def test_unknown_url_value_validated_via_env():
    """env used to forward unknown flags into the wrapped-command recursion,
    where the flag masqueraded as the tool name and escaped all policy."""
    with pytest.raises(GateDenied):
        _v("env --weird-flag http://169.254.169.254/latest/meta-data/")


def test_unknown_path_value_read_checked_on_safe_read_tool():
    with pytest.raises(GateDenied):
        _v("env --input /etc/shadow ls")


def test_unknown_path_value_write_checked_on_other_tools():
    from app.core.exec_gate import TOOL_SPECS
    assert "sshpass" in TOOL_SPECS  # guard: spec must exist for the case below
    with pytest.raises(GateDenied):
        _v("ncrack --output /etc/cron.d/pwn")


def test_unknown_tool_rejected():
    """Phase 1.3: unknown or unregistered tools must be rejected outright."""
    with pytest.raises(GateDenied):
        _v("frobnicate --mode fast")

def test_registered_unknown_arg_benign_value_passes(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name, *a, **kw: f"/usr/bin/{name}")
    v = _v("ncrack --mode fast")
    assert v.risk == RiskClass.NETWORK


def test_env_option_parsing_contract():
    """Real env options parse; unknown ones fail closed."""
    v = _v("env -u COLOR FOO=bar ls -la")
    assert v.risk == RiskClass.SAFE_READ
    with pytest.raises(GateDenied):
        _v("env --color always ls")


def test_known_flag_rules_unchanged():
    """sshpass -p <password> must NOT trip path heuristics (known flag,
    deliberately untyped value for credentials)."""
    v = _v("sshpass -p 'a/b/c..d' ssh user@10.0.0.11 id",
           target="http://10.0.0.11:3000")
    assert v.risk == RiskClass.CODE_EXECUTION
