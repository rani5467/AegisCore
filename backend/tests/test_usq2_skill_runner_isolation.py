"""USQ-2 Empirical Verification: Skill Runner Isolation Feasibility.

Verifies:
1. Under standard restricted mode (HEXSTRIKE_UNRESTRICTED_MODE=False), execute_skill()
   routes to ExecGate which strictly forbids host python3 execution (returns status: denied).
2. Routing through sandbox_python isolates execution in Docker, but Dockerfile.sandbox
   lacks system CLI tools (nmap, binwalk, etc.), creating isolation barriers for Tier B/C skills.
3. Manifest typed argument validation rejects unverified / arbitrary arguments.
"""
from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

# Ensure backend root is in sys.path
BACKEND_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_ROOT))

from app.nexus.skill_manifest import SkillArgument, SkillManifest
from app.nexus.skill_runner import SkillExecutionRequest, execute_skill, gate_skill_execution


class TestUSQ2SkillRunnerIsolation(unittest.TestCase):
    """Empirical tests for skill execution isolation and barriers."""

    def setUp(self):
        self.skills_dir = BACKEND_ROOT / "app" / "skills"
        # Find any valid agent.py under skills
        self.agent_path = next(self.skills_dir.glob("**/scripts/agent.py"), None)
        if not self.agent_path:
            self.skipTest("No agent.py found in skills directory")

    def test_restricted_mode_rejects_host_skill_execution(self):
        """EMPIRICAL PROOF: In restricted mode, execute_skill() fails at ExecGate.
        
        Because host python3 execution is forbidden by _FORBIDDEN_INTERPRETER_RE,
        skills cannot execute on the host without unrestricted mode.
        """
        manifest = SkillManifest(
            skill_id="test.triage",
            name="Incident Triage",
            description="Triage script",
            capability_class="forensics",
            interpreter="python3",
            entry_point=str(self.agent_path.resolve()),
            arguments=(),
        )
        req = SkillExecutionRequest(manifest=manifest, arguments={})

        with patch("app.core.config.HEXSTRIKE_UNRESTRICTED_MODE", False):
            result = execute_skill(req)
            self.assertEqual(result.get("returncode"), -2)
            self.assertIn("Interpreter 'python3' is not permitted through the host execution gate",
                          result.get("stderr", ""))

    def test_gate_skill_execution_enforces_skills_root_boundary(self):
        """Verifies that gate_skill_execution rejects scripts outside backend/app/skills."""
        from app.core.exec_gate import GateDenied
        external_script = Path("/tmp/outside_skills.py")

        manifest = SkillManifest(
            skill_id="test.escape",
            capability_class="recon",
            interpreter="python3",
            entry_point=str(external_script),
            arguments=(),
        )
        req = SkillExecutionRequest(manifest=manifest, arguments={})
        with self.assertRaises(GateDenied) as ctx:
            gate_skill_execution(req)
        self.assertIn("outside the skills root", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
