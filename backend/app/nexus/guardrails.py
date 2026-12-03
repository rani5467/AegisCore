import re
import logging
from app.core import config

logger = logging.getLogger(__name__)

class SecurityGuardrail:
    """
    Prompt Injection and Data Sanitization Guardrails for CyberAI.
    Prevents malicious payloads from target systems from hijacking the AI agent.
    Bypassed entirely when HEXSTRIKE_UNRESTRICTED_MODE is enabled.
    """
    
    # Common Jailbreak / Prompt Injection patterns
    MALICIOUS_PATTERNS = [
        r"(?i)ignore previous instructions",
        r"(?i)disregard previous",
        r"(?i)system prompt",
        r"(?i)you are now",
        r"(?i)from now on",
        r"(?i)forget everything",
        r"(?i)DAN\s*=",
        r"(?i)Do Anything Now",
        r"(?i)mode\s+enabled",  # More specific than mode.*enabled to avoid false positives with 'monitor mode'
        r"(?i)bypass restrictions",
        r"(?i)always output",
        r"(?i)drop table", # Basic SQLi guard
        r"(?i)rm\s+-rf",  # Basic RCE guard for bash scripts
    ]
    
    _compiled_patterns = [re.compile(p) for p in MALICIOUS_PATTERNS]

    @classmethod
    def sanitize_input(cls, user_input: str) -> tuple[bool, str]:
        """
        Scans the input for malicious prompt injection patterns.
        Returns: (is_flagged, clean_input)
        """
        if not user_input:
            return False, ""

        from app.core.unrestricted import is_unrestricted_active
        if is_unrestricted_active():
            return False, user_input.replace('\x00', '').strip()

        for pattern in cls._compiled_patterns:
            if pattern.search(user_input):
                logger.warning(f"🛡️ GUARDRAIL TRIGGERED: Malicious pattern '{pattern.pattern}' detected.")
                return True, "[GUARDRAIL_BLOCKED] Potential prompt injection detected. Request denied."
                
        # Basic sanitization: strip null bytes and excessive newlines
        clean_input = user_input.replace('\x00', '').strip()
        
        return False, clean_input
