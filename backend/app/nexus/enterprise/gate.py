from typing import Tuple

# Deterministic Control Matrices
SAFE_ACTIONS = {
    "nmap", "ping", "whois", "dig", "smbclient", "enum4linux", 
    "curl", "wget", "netdiscover", "arp-scan", "python3"
}

HIGH_RISK_ACTIONS = {
    "rm", "iptables", "ufw", "kill", "systemctl", "reboot", 
    "shutdown", "msfconsole", "msfvenom", "drop", "reject", "chmod", "chown"
}

class ValidationGate:
    @staticmethod
    def evaluate(command_str: str, internal_target_ip: str = None) -> Tuple[bool, str]:
        """
        Evaluates a command against deterministic safe/risk lists.
        Implements the Sovereignty Decision Tree validation step.
        Returns: Tuple[is_approved: bool, justification: str]
        """
        if not command_str:
            return False, "Empty command provided."
            
        cmd_lower = command_str.lower()
        
        # 1. Flag High-Risk Sovereignty Actions
        for risk in HIGH_RISK_ACTIONS:
            # Simple keyword matching is safest and most deterministic
            if risk in cmd_lower.split():
                return False, f"CRITICAL: High-risk sovereignty action detected ('{risk}'). Action blocked pending Human-in-the-Loop authorization."
                
        # 2. Verify Base Command Safety
        base_cmd = cmd_lower.split()[0]
        if base_cmd not in SAFE_ACTIONS:
            return False, f"POLICY VIOLATION: Command '{base_cmd}' is not in the deterministic SAFE_ACTIONS whitelist."
            
        # 3. Target Ownership Verification (if IP provided)
        # Note: If target is not authorized in ChromaDB, executor should ideally block it.
        # But planner handles that dependency.
            
        return True, "Command passed deterministic validation."
