"""
MITRE ATT&CK mapping for security findings.
Maps ports, services, and vulnerability types to ATT&CK techniques.
"""
from typing import List, Dict, Optional

ATTACK_TECHNIQUES = {
    # Reconnaissance
    "nmap": {"id": "T1046", "name": "Network Service Discovery", "tactic": "Discovery", "phase": "recon"},
    "masscan": {"id": "T1046", "name": "Network Service Discovery", "tactic": "Discovery", "phase": "recon"},
    "dnsrecon": {"id": "T1590", "name": "Gather Victim Network Information", "tactic": "Reconnaissance", "phase": "recon"},
    "whois": {"id": "T1591", "name": "Gather Victim Identity Information", "tactic": "Reconnaissance", "phase": "recon"},
    "gobuster": {"id": "T1046", "name": "Network Service Discovery", "tactic": "Discovery", "phase": "recon"},
    "ffuf": {"id": "T1046", "name": "Network Service Discovery", "tactic": "Discovery", "phase": "recon"},
    "nikto": {"id": "T1046", "name": "Network Service Discovery", "tactic": "Discovery", "phase": "recon"},
    # Initial Access
    "sqlmap": {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access", "phase": "exploit"},
    "hydra": {"id": "T1110", "name": "Brute Force", "tactic": "Credential Access", "phase": "exploit"},
    "medusa": {"id": "T1110", "name": "Brute Force", "tactic": "Credential Access", "phase": "exploit"},
    "msfvenom": {"id": "T1204", "name": "User Execution", "tactic": "Execution", "phase": "exploit"},
    # Persistence
    "ssh": {"id": "T1098", "name": "Account Manipulation", "tactic": "Persistence", "phase": "post-exploit"},
    # Credential Access
    "hashcat": {"id": "T1110.002", "name": "Password Cracking", "tactic": "Credential Access", "phase": "exploit"},
    "john": {"id": "T1110.002", "name": "Password Cracking", "tactic": "Credential Access", "phase": "exploit"},
    # Lateral Movement
    "enum4linux": {"id": "T1087.002", "name": "Account Discovery: Domain Account", "tactic": "Discovery", "phase": "recon"},
    # Exfiltration
    "tcpdump": {"id": "T1041", "name": "Exfiltration Over C2 Channel", "tactic": "Exfiltration", "phase": "post-exploit"},
    "tshark": {"id": "T1041", "name": "Exfiltration Over C2 Channel", "tactic": "Exfiltration", "phase": "post-exploit"},
}

TECHNIQUE_DISPLAY = {
    "T1046": {"color": "#3b82f6", "icon": "🔍"},
    "T1190": {"color": "#ef4444", "icon": "💥"},
    "T1110": {"color": "#f59e0b", "icon": "🔑"},
    "T1110.002": {"color": "#f59e0b", "icon": "🔓"},
    "T1590": {"color": "#6366f1", "icon": "🌐"},
    "T1591": {"color": "#6366f1", "icon": "🆔"},
    "T1098": {"color": "#8b5cf6", "icon": "👤"},
    "T1087.002": {"color": "#8b5cf6", "icon": "📋"},
    "T1204": {"color": "#ef4444", "icon": "⚡"},
    "T1041": {"color": "#ec4899", "icon": "📤"},
}


def map_tool_to_technique(tool_name: str) -> Optional[Dict]:
    """Map a tool name to its MITRE ATT&CK technique."""
    return ATTACK_TECHNIQUES.get(tool_name.lower())


def map_port_to_technique(port: int, service: str = "") -> List[Dict]:
    """Map an open port to potential ATT&CK techniques."""
    techniques = []
    port_service_map = {
        (21,): [{"id": "T1046", "name": "Network Service Discovery", "tactic": "Discovery", "phase": "recon"}],
        (22,): [{"id": "T1046", "name": "Network Service Discovery", "tactic": "Discovery", "phase": "recon"},
                {"id": "T1110", "name": "Brute Force", "tactic": "Credential Access", "phase": "exploit"}],
        (80, 443, 8080, 8443): [{"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access", "phase": "exploit"}],
        (445,): [{"id": "T1087.002", "name": "Account Discovery: Domain Account", "tactic": "Discovery", "phase": "recon"}],
        (3306, 5432): [{"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access", "phase": "exploit"}],
    }
    for ports, techs in port_service_map.items():
        if port in ports:
            techniques.extend(techs)
    return techniques


def build_attack_graph(findings: List[Dict]) -> Dict:
    """Build an attack graph from scan findings."""
    nodes = []
    edges = []
    node_ids = set()
    prev_node_id = None

    phases = ["recon", "exploit", "post-exploit"]
    phase_colors = {"recon": "#3b82f6", "exploit": "#ef4444", "post-exploit": "#8b5cf6"}

    for finding in findings:
        tool = finding.get("tool", "").lower()
        port = finding.get("port")
        service = finding.get("service", "")

        techniques = []
        if tool:
            t = map_tool_to_technique(tool)
            if t:
                techniques.append(t)
        if port:
            techniques.extend(map_port_to_technique(port, service))

        for tech in techniques:
            tid = tech["id"]
            if tid not in node_ids:
                node_ids.add(tid)
                display = TECHNIQUE_DISPLAY.get(tid, {"color": "#94a3b8", "icon": "❓"})
                nodes.append({
                    "id": tid,
                    "type": "technique",
                    "position": {"x": 0, "y": 0},
                    "data": {
                        "label": tech["name"],
                        "id": tid,
                        "tactic": tech["tactic"],
                        "phase": tech["phase"],
                        "color": display["color"],
                        "icon": display["icon"],
                        "tool": tool,
                        "port": port,
                        "service": service,
                    },
                })
                if prev_node_id:
                    edges.append({"id": f"{prev_node_id}->{tid}", "source": prev_node_id, "target": tid})
                prev_node_id = tid

    return {"nodes": nodes, "edges": edges}


def cvss_score(severity: str) -> float:
    """Convert severity string to CVSS v3.1 score."""
    mapping = {"critical": 9.5, "high": 7.5, "medium": 5.5, "low": 2.5, "info": 0.5}
    return mapping.get(severity.lower(), 5.5)
