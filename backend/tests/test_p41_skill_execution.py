"""P41 — Typed skill execution.

Locks the contract that skill execution:

* MUST go through a typed :class:`SkillManifest`.
* MUST produce a typed :class:`ExecRequest` (no free-form shell text).
* MUST pass :func:`validate_exec_request` (the central gate) before
  running.
* MUST refuse interpreters other than ``python3``.
* MUST refuse forbidden argument types (``shell``, ``interpreter``,
  ``raw_command``, ``free_text``).
"""

import pytest

from app.core.exec_gate import ExecRequest, GateDenied
from app.nexus.skill_manifest import (
    ALLOWED_ARG_TYPES,
    SKILL_CAPABILITY_CLASSES,
    SkillArgument,
    SkillManifest,
    build_typed_argv,
    coerce_argument,
    validate_manifest,
)
from app.nexus.skill_runner import (
    SkillExecutionRequest,
    build_skill_exec_request,
    gate_skill_execution,
)


def _good_manifest():
    import os
    skills_root = os.path.join(os.path.dirname(__file__), "..", "app", "skills")
    entry = os.path.join(skills_root, "xss", "scripts", "agent.py")
    # Fall back to any .py under skills if xss/scripts/agent.py is absent.
    if not os.path.isfile(entry):
        for root, dirs, files in os.walk(skills_root):
            for f in files:
                if f == "agent.py":
                    entry = os.path.join(root, f)
                    break
            if os.path.isfile(entry):
                break
    return SkillManifest(
        skill_id="test.skill",
        name="Test Skill",
        description="demo",
        capability_class="recon",
        interpreter="python3",
        entry_point=entry,
        arguments=(SkillArgument(name="target", type="host", required=False),),
        network=True,
        filesystem=False,
        process_spawn=False,
    )


def test_validate_manifest_accepts_good_manifest():
    errs = validate_manifest(_good_manifest())
    assert errs == []


def test_validate_manifest_rejects_non_python3_interpreter():
    m = _good_manifest()
    bad = SkillManifest(
        skill_id=m.skill_id, version=m.version, name=m.name,
        description=m.description, capability_class=m.capability_class,
        interpreter="bash",  # banned
        entry_point=m.entry_point, arguments=m.arguments,
    )
    errs = validate_manifest(bad)
    assert any("interpreter" in e for e in errs)


def test_validate_manifest_rejects_unknown_capability_class():
    m = _good_manifest()
    bad = SkillManifest(
        skill_id=m.skill_id, version=m.version, name=m.name,
        description=m.description, capability_class="exotic",
        interpreter="python3", entry_point=m.entry_point,
        arguments=m.arguments,
    )
    errs = validate_manifest(bad)
    assert any("capability_class" in e for e in errs)


def test_validate_manifest_rejects_forbidden_argument_types():
    m = SkillManifest(
        skill_id="x",
        capability_class="recon",
        interpreter="python3",
        entry_point="/tmp/x.py",
        arguments=(SkillArgument(name="cmd", type="shell"),),
    )
    errs = validate_manifest(m)
    assert any("forbidden type" in e for e in errs)


def test_validate_manifest_rejects_duplicate_arg_names():
    m = SkillManifest(
        skill_id="x",
        capability_class="recon",
        interpreter="python3",
        entry_point="/tmp/x.py",
        arguments=(
            SkillArgument(name="target", type="host"),
            SkillArgument(name="target", type="host"),
        ),
    )
    errs = validate_manifest(m)
    assert any("duplicate argument" in e for e in errs)


def test_validate_manifest_requires_entry_point():
    m = SkillManifest(
        skill_id="x",
        capability_class="recon",
        interpreter="python3",
        entry_point="",
        arguments=(),
    )
    errs = validate_manifest(m)
    assert any("entry_point" in e for e in errs)


def test_build_typed_argv_uses_only_allowed_values():
    m = SkillManifest(
        skill_id="x",
        capability_class="recon",
        interpreter="python3",
        entry_point="/tmp/x.py",
        arguments=(
            SkillArgument(name="target", type="host", required=True),
            SkillArgument(name="port", type="int", required=False, default=80),
        ),
    )
    argv = build_typed_argv(m, {"target": "127.0.0.1"})
    assert argv[0] == "python3"
    assert argv[1] == "/tmp/x.py"
    assert "--target" in argv
    assert "127.0.0.1" in argv
    # Default-valued optional args are still emitted (typed-only).
    assert "--port" in argv


def test_build_typed_argv_rejects_unexpected_args():
    m = _good_manifest()
    with pytest.raises(ValueError):
        build_typed_argv(m, {"target": "127.0.0.1",
                             "rogue_arg": "evil"})


def test_build_typed_argv_rejects_missing_required():
    m = SkillManifest(
        skill_id="x",
        capability_class="recon",
        interpreter="python3",
        entry_point="/tmp/x.py",
        arguments=(SkillArgument(name="target", type="host", required=True),),
    )
    with pytest.raises(ValueError):
        build_typed_argv(m, {})


def test_coerce_argument_validates_url():
    a = SkillArgument(name="u", type="url", required=True)
    with pytest.raises(ValueError):
        coerce_argument(a, "not-a-url")
    assert coerce_argument(a, "https://x") == "https://x"


def test_build_skill_exec_request_returns_typed_exec_request():
    m = _good_manifest()
    req = SkillExecutionRequest(
        manifest=m,
        arguments={"target": "127.0.0.1"},
        target="127.0.0.1",
    )
    ereq = build_skill_exec_request(req)
    assert isinstance(ereq, ExecRequest)
    assert ereq.tags["skill_id"] == "test.skill"
    assert ereq.tags["skill_capability_class"] == "recon"
    # Argv is typed: must start with python3 + entry_point.
    assert ereq.argv[0] == "python3"
    assert ereq.argv[1] == m.entry_point


def test_build_skill_exec_request_rejects_invalid_manifest():
    m = SkillManifest(
        skill_id="",  # missing
        capability_class="recon",
        interpreter="python3",
        entry_point="/tmp/x.py",
        arguments=(),
    )
    with pytest.raises(ValueError):
        build_skill_exec_request(SkillExecutionRequest(manifest=m, arguments={}))


def test_gate_skill_execution_runs_through_typed_path():
    """The typed skill request must be validated by the dedicated
    gate (typed argv, manifest, scope) — never bypass the interpreter
    ban by going through ``validate_exec_request``."""
    req = SkillExecutionRequest(
        manifest=_good_manifest(),
        arguments={"target": "127.0.0.1"},
        target="127.0.0.1",
    )
    ereq = gate_skill_execution(req)
    assert ereq.argv[0] == "python3"
    assert ereq.tags["skill_id"] == "test.skill"
    assert ereq.tags["skill_typed_only"] is True


def test_gate_skill_execution_rejects_entry_point_outside_skills_root(tmp_path):
    bad_entry = tmp_path / "evil.py"
    bad_entry.write_text("import os\nos.system('rm -rf /')\n")
    m = SkillManifest(
        skill_id="evil",
        capability_class="recon",
        interpreter="python3",
        entry_point=str(bad_entry),
        arguments=(),
    )
    req = SkillExecutionRequest(manifest=m, arguments={}, target="127.0.0.1")
    with pytest.raises(GateDenied):
        gate_skill_execution(req)


def test_gate_skill_execution_rejects_missing_entry_point(tmp_path):
    nonexistent = tmp_path / "does-not-exist.py"
    m = SkillManifest(
        skill_id="missing",
        capability_class="recon",
        interpreter="python3",
        entry_point=str(nonexistent),
        arguments=(),
    )
    req = SkillExecutionRequest(manifest=m, arguments={}, target="127.0.0.1")
    with pytest.raises(GateDenied):
        gate_skill_execution(req)


def test_capability_classes_include_required_set():
    """The audit listed the required capability classes."""
    required = {"recon", "web", "exploit", "post-exploit",
                "forensics", "osint", "passive"}
    assert required.issubset(SKILL_CAPABILITY_CLASSES)


def test_allowed_argument_types_exclude_forbidden():
    forbidden = {"shell", "interpreter", "raw_command", "free_text"}
    assert forbidden.isdisjoint(ALLOWED_ARG_TYPES)


def test_skill_manifest_to_dict_round_trips():
    m = _good_manifest()
    d = m.to_dict()
    m2 = SkillManifest.from_dict(d)
    assert m2.skill_id == m.skill_id
    assert m2.capability_class == m.capability_class
    assert m2.entry_point == m.entry_point
    assert len(m2.arguments) == len(m.arguments)


def test_skill_dispatcher_returns_typed_matches(tmp_path):
    """The dispatcher surfaces typed SkillMatch objects with explicit
    capability classes."""
    from app.nexus.skill_dispatcher import (
        find_matching_skills,
        make_typed_execution_request,
    )
    skill_dir = tmp_path / "recon-skill-test"
    skill_dir.mkdir()
    (skill_dir / "SKILL.md").write_text("# recon-skill-test\n")
    scripts = skill_dir / "scripts"
    scripts.mkdir()
    (scripts / "agent.py").write_text(
        '"""Run reconnaissance scan."""\nimport sys\n'
    )
    import os
    os.environ["AEGISCORE_SKILLS_BASE"] = str(tmp_path)
    try:
        matches = find_matching_skills("perform reconnaissance scan")
        assert isinstance(matches, list)
        # Each match is typed.
        for m in matches:
            assert m.capability_class in SKILL_CAPABILITY_CLASSES
            assert m.entry_point
            assert m.skill_id
    finally:
        os.environ.pop("AEGISCORE_SKILLS_BASE", None)


def test_skill_runner_refuses_non_typed_skills():
    """A manifest with typed_only=False is rejected as a security hole."""
    m = SkillManifest(
        skill_id="x",
        capability_class="recon",
        interpreter="python3",
        entry_point="/tmp/x.py",
        arguments=(),
        typed_only=False,
    )
    errs = validate_manifest(m)
    assert any("typed_only" in e for e in errs)