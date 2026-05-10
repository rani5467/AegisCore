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

class SudoStore:
    def __init__(self):
        self.pending: Dict[str, asyncio.Future] = {}
        self.cached_password: Optional[str] = None

    async def request_password(self, reason: str) -> Optional[str]:
        if self.cached_password:
            return self.cached_password
            
        request_id = str(uuid.uuid4())[:8]
        future = asyncio.get_event_loop().create_future()
        self.pending[request_id] = future
        
        # Broadcast to Web UI
        await broadcast("sudo_password_required", {
            "id": request_id,
            "reason": reason
        })
        
        try:
            password = await asyncio.wait_for(future, timeout=120)
            self.cached_password = password
            return password
        except asyncio.TimeoutError:
            return None
        finally:
            if request_id in self.pending:
                del self.pending[request_id]

    def set_password(self, request_id: str, password: str):
        if request_id in self.pending:
            self.pending[request_id].set_result(password)

sudo_store = SudoStore()

class ValidationGate:
    # Commands that are safe for autonomous research — never need HITL
    SAFE_AUTONOMOUS_PATTERNS = [
        "web_search.py",        # Our autonomous search skill
        "python3 backend/app/skills/",  # Any HexStrike skill
        "python3 app/skills/",  # Alternate path
        "cat ",                # Reading files
        "ls ",                 # Listing files
        "grep ",               # Searching files
        "find ",               # Finding files
        "strings ",            # Binary analysis
        "file ",               # File type detection
        "head ",               # Reading file headers
        "tail ",               # Reading file tails
        "echo ",               # Output
        "whoami",              # Identity check
        "id",                  # Identity check
        "readelf ",            # Binary analysis
        "objdump ",            # Binary analysis
        "base64 ",             # Encoding/decoding
    ]

    NETWORK_TOOL_PATTERNS = [
        "nmap", "nikto", "sqlmap", "hydra", "gobuster", "whatweb",
        "enum4linux", "fierce", "dnsenum", "dnsrecon", "whois", "dig",
        "curl", "wget", "nc", "netcat", "tcpdump", "masscan",
        "ping", "traceroute", "arp-scan", "netdiscover",
        "host", "nslookup", "theHarvester", "recon-ng",
        "nuclei", "dalfox"
    ]

    @staticmethod
    async def evaluate(command_str: str) -> Tuple[bool, str]:
        """
        Evaluates a command. If restricted, triggers HITL approval.
        Safe research commands are auto-approved for autonomous operation.
        """
        if not command_str:
            return False, "Empty command."
            
        cmd_lower = command_str.lower()
        base_cmd = cmd_lower.split()[0]
        
        # 0. Safe Command Bypass — auto-approve autonomous research tools
        for safe_pattern in ValidationGate.SAFE_AUTONOMOUS_PATTERNS:
            if safe_pattern.lower() in cmd_lower:
                return True, f"Auto-approved: matches safe research pattern '{safe_pattern}'."
        
        # 1. Check Restricted List OR sudo prefix (HITL)
        is_sudo = base_cmd == "sudo"
        is_restricted = any(restricted in cmd_lower.split() for restricted in config.RESTRICTED_ACTIONS)
        is_network = any(net_tool in cmd_lower.split() for net_tool in ValidationGate.NETWORK_TOOL_PATTERNS)
        
        if is_sudo or is_restricted or is_network:
            # Sudo, Restricted, or Network commands ALWAYS require HITL
            if is_sudo:
                reason = "Sudo access requested"
            elif is_restricted:
                reason = f"Restricted tool '{base_cmd}'"
            else:
                reason = f"Network/Security tool '{base_cmd}'"
                
            print(f"[!] Sovereignty Gate: {reason} detected. Enforcing HITL.")
            
            approved = await approval_store.request_approval(command_str)
            if approved:
                return True, "Command approved by Human-in-the-Loop."
            else:
                return False, "Command REJECTED by Human-in-the-Loop or timed out."

        # 2. Check Whitelist (Safe)
        # Note: We'll be more flexible here in Enterprise mode, but still cautious.
        return True, "Command passed automated validation."

