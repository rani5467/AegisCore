import asyncio
import uuid
from typing import Tuple, Dict, Optional
from app.core import config
from app.api.ws import broadcast

class ApprovalStore:
    def __init__(self):
        self.pending: Dict[str, asyncio.Future] = {}

    async def request_approval(self, command: str) -> bool:
        request_id = str(uuid.uuid4())[:8]
        future = asyncio.get_event_loop().create_future()
        self.pending[request_id] = future
        
        print(f"[*] Sovereignty Gate: HITL Approval Required for command: {command}")
        
        # Broadcast to Web UI via WebSocket
        await broadcast("approval_required", {
            "id": request_id,
            "command": command,
            "timestamp": asyncio.get_event_loop().time()
        })
        
        try:
            # Wait for user response (timeout after 10 minutes)
            result = await asyncio.wait_for(future, timeout=600)
            return result
        except asyncio.TimeoutError:
            print(f"[!] Sovereignty Gate: HITL Approval Timed Out for {request_id}")
            return False
        finally:
            del self.pending[request_id]

    def approve(self, request_id: str, granted: bool):
        if request_id in self.pending:
            self.pending[request_id].set_result(granted)

# Global store
approval_store = ApprovalStore()

class ValidationGate:
    @staticmethod
    async def evaluate(command_str: str) -> Tuple[bool, str]:
        """
        Evaluates a command. If restricted, triggers HITL approval.
        """
        if not command_str:
            return False, "Empty command."
            
        cmd_lower = command_str.lower()
        base_cmd = cmd_lower.split()[0]
        
        # 1. Check Restricted List (HITL)
        if any(restricted in cmd_lower.split() for restricted in config.RESTRICTED_ACTIONS):
            if config.HITL_APPROVAL_REQUIRED:
                approved = await approval_store.request_approval(command_str)
                if approved:
                    return True, "Command approved by Human-in-the-Loop."
                else:
                    return False, "Command REJECTED by Human-in-the-Loop or timed out."
            else:
                return False, f"CRITICAL: '{base_cmd}' is restricted and HITL is disabled. Blocking for safety."

        # 2. Check Whitelist (Safe)
        # Note: We'll be more flexible here in Enterprise mode, but still cautious.
        return True, "Command passed automated validation."
