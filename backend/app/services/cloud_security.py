import os
import json
import shutil
import logging
from typing import Optional

_logger = logging.getLogger(__name__)

CLOUD_TOOLS = {
    "prowler": {
        "description": "AWS security auditing tool — CIS benchmarks, GDPR, HIPAA checks",
        "install": "pip install prowler",
        "cmd": ["prowler", "--json"],
    },
    "scoutsuite": {
        "description": "Multi-cloud security auditing (AWS, Azure, GCP)",
        "install": "pip install scoutsuite",
        "cmd": ["scout", "--json"],
    },
    "pacu": {
        "description": "AWS exploitation framework — post-exploitation, privilege escalation",
        "install": "pip install pacu",
        "cmd": ["pacu"],
    },
    "checkov": {
        "description": "IaC security scanner — Terraform, CloudFormation, Kubernetes, ARM",
        "install": "pip install checkov",
        "cmd": ["checkov", "-d"],
    },
    "trivy": {
        "description": "Container and filesystem vulnerability scanner",
        "install": "apt install trivy || pip install trivy",
        "cmd": ["trivy"],
    },
    "kube-hunter": {
        "description": "Kubernetes penetration testing tool",
        "install": "pip install kube-hunter",
        "cmd": ["kube-hunter"],
    },
    "cloudmapper": {
        "description": "AWS environment analysis and visualization",
        "install": "pip install cloudmapper",
        "cmd": ["cloudmapper"],
    },
}


class CloudSecurityManager:
    def __init__(self):
        self.available_tools = {name: shutil.which(name.split()[0]) is not None for name in CLOUD_TOOLS}

    def check_tool(self, tool_name: str) -> dict:
        info = CLOUD_TOOLS.get(tool_name)
        if not info:
            return {"error": f"Unknown tool: {tool_name}. Available: {', '.join(CLOUD_TOOLS.keys())}"}
        installed = shutil.which(tool_name) is not None
        return {
            "tool": tool_name,
            "description": info["description"],
            "installed": installed,
            "install_command": info["install"] if not installed else None,
        }

    def get_available(self) -> dict:
        return {name: self.check_tool(name) for name in CLOUD_TOOLS}

    def generate_commands(self, tool_name: str, target: str = "", flags: str = "") -> list[str]:
        info = CLOUD_TOOLS.get(tool_name)
        if not info:
            return [f"echo 'Unknown tool: {tool_name}'"]
        if not shutil.which(tool_name):
            return [f"echo 'Tool {tool_name} not installed. Install: {info['install']}'"]
        cmd_base = info["cmd"]
        if tool_name == "checkov":
            return [f"checkov -d {target} --compact {' '.join(flags.split())}" if target else "checkov --list"]
        elif tool_name == "trivy":
            return [f"trivy filesystem --severity CRITICAL,HIGH {target} {' '.join(flags.split())}" if target else "trivy --help"]
        elif tool_name == "kube-hunter":
            return [f"kube-hunter --remote {target}" if target else "kube-hunter --help"]
        elif tool_name == "prowler":
            return [f"prowler {' '.join(flags.split())}" if flags else "prowler --help"]
        elif tool_name == "scoutsuite":
            return [f"scout {' '.join(flags.split())}"]
        elif tool_name == "pacu":
            return [f"echo 'Pacu is interactive. Use: pacu, then: set_keys, run <module>'"]
        elif tool_name == "cloudmapper":
            return [f"echo 'CloudMapper requires an AWS config. Usage: cloudmapper collect --account <name>'"]
        return [f"echo 'No auto-command for {tool_name}'"]


def detect_cloud_provider(target: str) -> str:
    tl = target.lower()
    if any(d in tl for d in [".amazonaws.com", "aws", "ec2", "s3.", "lambda"]):
        return "aws"
    if any(d in tl for d in [".azure.com", ".azure.net", "azure", "azurewebsites", "windows.net"]):
        return "azure"
    if any(d in tl for d in [".googleapis.com", "gcp", "google cloud", "appspot.com", "cloudfunctions"]):
        return "gcp"
    if any(d in tl for d in [".digitalocean.com", "digital ocean"]):
        return "digitalocean"
    if any(d in tl for d in ["kubernetes", "k8s", "eks", "aks", "gke"]):
        return "kubernetes"
    return "unknown"


async def run_cloud_audit(tool: str, target: str = "", flags: str = "") -> str:
    from app.services.gated_exec import deprecated_action
    from app.core.exec_gate import TOOL_SPECS
    mgr = CloudSecurityManager()
    available = mgr.get_available()
    if tool not in available:
        avail = ", ".join(available.keys())
        return f"Unknown tool '{tool}'. Available: {avail}"
    commands = mgr.generate_commands(tool, target, flags)
    outputs = []
    for cmd in commands:
        first_tool = cmd.split()[0] if cmd.split() else ""
        if first_tool not in TOOL_SPECS:
            dep = deprecated_action(f"no typed ToolSpec for '{first_tool}': {cmd}")
        else:
            dep = deprecated_action(f"not expressible as typed argv through the gate: {cmd}")
        outputs.append(f"$ {cmd}\n{dep.stderr[:2000]}")
    return "\n---\n".join(outputs)
