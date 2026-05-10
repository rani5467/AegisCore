import asyncio
import sys
import os

# Add project root to path
sys.path.append("/home/kam/Desktop/files (6)/backend")

from app.core import config
# Mock shell_exec and observe to avoid network/AI calls
async def mock_shell_exec(cmd):
    class Result:
        def __init__(self):
            self.stdout = "mock output"
            self.stderr = ""
            self.return_code = 0
            self.execution_time = 0.1
    return Result()

async def mock_observe(*args, **kwargs):
    return ["Mock finding"]

# Monkey patch BEFORE importing Planner
import app.nexus.planner as planner_mod
planner_mod.shell_exec = mock_shell_exec
planner_mod.observe = mock_observe

from app.nexus.planner import Planner
from app.nexus.models import MissionState, MissionStep

async def test_loop_prevention():
    print("[*] Testing Loop Prevention...")
    config.MISSION_HISTORY = []
    
    state = MissionState(goal="Test goal", target="127.0.0.1")
    planner = Planner()
    
    # Simulate first execution
    step1 = MissionStep(id=1, description="Discovery", tool="ip", command="ip route")
    await planner.execute_step(step1, state)
    
    print(f"[*] History after Step 1: {config.MISSION_HISTORY}")
    
    # Check if the command is in history
    if "ip route" in config.MISSION_HISTORY:
        print("[*] Command successfully tracked in global history.")
    else:
        print("[X] Command NOT tracked in global history.")

async def test_placeholder_warning():
    print("[*] Verifying prompt strings...")
    from app.nexus.prompts import E4B_PLANNER_PROMPT, REFLECTION_PROMPT
    
    if "NO PLACEHOLDERS" in E4B_PLANNER_PROMPT:
        print("[*] Planner prompt contains 'NO PLACEHOLDERS'.")
    else:
        print("[X] Planner prompt missing 'NO PLACEHOLDERS'.")
        
    if "PREVENT REPETITION" in REFLECTION_PROMPT:
        print("[*] Reflection prompt contains 'PREVENT REPETITION'.")
    else:
        print("[X] Reflection prompt missing 'PREVENT REPETITION'.")

if __name__ == "__main__":
    asyncio.run(test_loop_prevention())
    asyncio.run(test_placeholder_warning())
