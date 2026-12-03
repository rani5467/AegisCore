"""Domain capability contract registry for AegisCore.

Provides structured, domain-aware capability contracts (e.g. Linux privilege escalation,
Web application, Network enumeration) for planner guidance. All proposed commands must still
pass exec_gate, SafePath, SSRF, scope, and HITL policies.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple


@dataclass
class CapabilityContract:
    capability_id: str
    domain: str
    category: str
    description: str
    supported_tools: List[str]
    sample_templates: List[str]
    prerequisites: List[str] = field(default_factory=list)
    risk_class: str = "SAFE_READ"


DOMAIN_CAPABILITY_REGISTRY: Dict[str, CapabilityContract] = {
    # ── Linux Privilege Escalation Domain Capabilities ──
    "linux.privilege_escalation.sudo.enumeration": CapabilityContract(
        capability_id="linux.privilege_escalation.sudo.enumeration",
        domain="Linux",
        category="privilege_escalation",
        description="Enumerate allowed sudo commands and privileges for the current user.",
        supported_tools=["ssh", "sshpass"],
        sample_templates=[
            "ssh -o StrictHostKeyChecking=no {user}@{host} 'sudo -l'",
            "sshpass -p {password} ssh -o StrictHostKeyChecking=no {user}@{host} 'sudo -l'",
        ],
        prerequisites=["ssh_access"],
        risk_class="SAFE_READ",
    ),
    "linux.privilege_escalation.suid.discovery": CapabilityContract(
        capability_id="linux.privilege_escalation.suid.discovery",
        domain="Linux",
        category="privilege_escalation",
        description="Search for SUID/SGID binaries on the target Linux system.",
        supported_tools=["ssh", "sshpass"],
        sample_templates=[
            "ssh -o StrictHostKeyChecking=no {user}@{host} 'find / -perm -4000 2>/dev/null'",
            "sshpass -p {password} ssh -o StrictHostKeyChecking=no {user}@{host} 'find / -perm -4000 2>/dev/null'",
        ],
        prerequisites=["ssh_access"],
        risk_class="SAFE_READ",
    ),
    "linux.privilege_escalation.file_search": CapabilityContract(
        capability_id="linux.privilege_escalation.file_search",
        domain="Linux",
        category="privilege_escalation",
        description="Inspect configuration files, script contents, or home directory files.",
        supported_tools=["ssh", "sshpass"],
        sample_templates=[
            "ssh -o StrictHostKeyChecking=no {user}@{host} 'ls -la /home/{user}'",
            "sshpass -p {password} ssh -o StrictHostKeyChecking=no {user}@{host} 'cat /etc/sudoers'",
        ],
        prerequisites=["ssh_access"],
        risk_class="SAFE_READ",
    ),
    "linux.privilege_escalation.sudo.exploit": CapabilityContract(
        capability_id="linux.privilege_escalation.sudo.exploit",
        domain="Linux",
        category="privilege_escalation",
        description="Execute a specific authorized sudo escalation vector (e.g. wildcard path or shell escape).",
        supported_tools=["ssh", "sshpass"],
        sample_templates=[
            "sshpass -p {password} ssh -o StrictHostKeyChecking=no {user}@{host} 'sudo {command}'",
        ],
        prerequisites=["ssh_access", "sudo_privilege_identified"],
        risk_class="CODE_EXECUTION",
    ),
}


def get_domain_capabilities(domain: str) -> List[CapabilityContract]:
    """Return capability contracts matching the given domain (e.g. 'Linux', 'Web')."""
    domain_l = (domain or "").lower()
    return [
        c for c in DOMAIN_CAPABILITY_REGISTRY.values()
        if c.domain.lower() == domain_l or domain_l in ("all", "general")
    ]


def render_domain_capabilities_for_model(domain: str = "Linux") -> str:
    caps = get_domain_capabilities(domain)
    if not caps:
        return ""
    lines = [f"<domain-capabilities domain='{domain}'>"]
    for c in caps:
        lines.append(f"- {c.capability_id}: {c.description}")
        lines.append(f"  Tools: {', '.join(c.supported_tools)}")
        lines.append(f"  Examples: {c.sample_templates[0]}")
    lines.append("</domain-capabilities>")
    return "\n".join(lines)
