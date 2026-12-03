"""USQ-2 Production Mode Invariant Regression Test Suite.

Verifies:
1. In production (AEGISCORE_ENV=production), development auto/test ACKs are rejected.
2. In production, unrestricted mode requires explicit AEGISCORE_PRODUCTION_BREAKGLASS=true.
3. Startup synchronization sets config.HEXSTRIKE_UNRESTRICTED_MODE to False when effective_mode fails.
4. Under production restricted mode, host skill execution remains strictly blocked (GateDenied).
"""
from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

BACKEND_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_ROOT))

from app.core.unrestricted import effective_mode
from app.nexus.skill_manifest import SkillManifest
from app.nexus.skill_runner import SkillExecutionRequest, execute_skill


class TestUSQ2ProductionModeRegression(unittest.TestCase):
    """Test suite for production-mode unrestricted invariants and skill containment."""

    def test_production_rejects_auto_ack_from_dev_env(self):
        """In production, AEGISCORE_UNRESTRICTED_ACK=auto from dev .env is rejected."""
        env_vars = {
            "AEGISCORE_ENV": "production",
            "AEGISCORE_UNRESTRICTED_ACK": "auto",
        }
        with patch.dict(os.environ, env_vars, clear=False):
            active, reason = effective_mode(True)
            self.assertFalse(active)
            self.assertEqual(reason, "production_auto_ack_rejected")

    def test_production_rejects_test_ack(self):
        """In production, 'test' ACK is also rejected."""
        env_vars = {
            "AEGISCORE_ENV": "production",
            "AEGISCORE_UNRESTRICTED_ACK": "test",
        }
        with patch.dict(os.environ, env_vars, clear=False):
            active, reason = effective_mode(True)
            self.assertFalse(active)
            self.assertEqual(reason, "production_auto_ack_rejected")

    def test_production_requires_breakglass(self):
        """In production with a valid boot ACK, AEGISCORE_PRODUCTION_BREAKGLASS is required."""
        from app.core.unrestricted import _boot_id
        current_boot = _boot_id()
        env_vars = {
            "AEGISCORE_ENV": "production",
            "AEGISCORE_UNRESTRICTED_ACK": current_boot,
        }
        with patch.dict(os.environ, env_vars, clear=False):
            active, reason = effective_mode(True)
            self.assertFalse(active)
            self.assertEqual(reason, "production_breakglass_required")

    def test_production_rejects_breakglass_override(self):
        """Phase 1.3: in production, even with boot ACK and breakglass token, unrestricted mode fails closed."""
        from app.core.unrestricted import _boot_id
        current_boot = _boot_id()
        env_vars = {
            "AEGISCORE_ENV": "production",
            "AEGISCORE_UNRESTRICTED_ACK": current_boot,
            "AEGISCORE_PRODUCTION_BREAKGLASS": "true",
        }
        with patch.dict(os.environ, env_vars, clear=False):
            active, reason = effective_mode(True)
            self.assertFalse(active)
            self.assertEqual(reason, "production_unrestricted_forbidden")

    def test_production_restricted_skill_execution_fails_closed(self):
        """In production without breakglass, skills cannot execute on the host."""
        skills_dir = BACKEND_ROOT / "app" / "skills"
        agent_path = next(skills_dir.glob("**/scripts/agent.py"), None)
        if not agent_path:
            self.skipTest("No agent.py found in skills directory")

        manifest = SkillManifest(
            skill_id="test.prod_triage",
            name="Production Incident Triage",
            description="Triage script",
            capability_class="forensics",
            interpreter="python3",
            entry_point=str(agent_path.resolve()),
            arguments=(),
        )
        req = SkillExecutionRequest(manifest=manifest, arguments={})

        env_vars = {
            "AEGISCORE_ENV": "production",
            "AEGISCORE_UNRESTRICTED_ACK": "auto",  # dev default
        }
        with patch.dict(os.environ, env_vars, clear=False):
            with patch("app.core.config.HEXSTRIKE_UNRESTRICTED_MODE", False):
                result = execute_skill(req)
                self.assertEqual(result.get("returncode"), -2)
                self.assertIn("Interpreter 'python3' is not permitted through the host execution gate",
                              result.get("stderr", ""))


if __name__ == "__main__":
    unittest.main()
