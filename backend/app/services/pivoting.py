import json
import shlex
import shutil
import logging
from typing import Optional

_logger = logging.getLogger(__name__)

PIVOT_TOOLS = {
    "ssh": {
        "description": "SSH local/remote/dynamic port forwarding",
        "check": "ssh",
    },
    "chisel": {
        "description": "Fast TCP/UDP tunnel over HTTP (single binary, great for restricted networks)",
        "check": "chisel",
    },
    "socat": {
        "description": "Bidirectional data relay between two endpoints",
        "check": "socat",
    },
    "proxychains": {
        "description": "Force any tool's TCP traffic through a proxy chain (SOCKS4/5, HTTP)",
        "check": "proxychains",
    },
    "sshuttle": {
        "description": "Transparent VPN-like proxy over SSH (no per-tool config)",
        "check": "sshuttle",
    },
    "ngrok": {
        "description": "Public HTTPS/TCP tunnel to localhost via ngrok.com",
        "check": "ngrok",
    },
    "ncat": {
        "description": "Netcat with SSL support and connection brokering",
        "check": "ncat",
    },
    "rpivot": {
        "description": "Socks4 reverse proxy for restrictive networks",
        "check": "rpivot",
    },
    "metasploit_pivot": {
        "description": "Metasploit route add for post-exploitation pivoting",
        "check": "msfconsole",
    },
}


class PivotManager:
    def __init__(self):
        self.available = {name: shutil.which(info["check"]) is not None for name, info in PIVOT_TOOLS.items()}

    def check_tool(self, name: str) -> dict:
        info = PIVOT_TOOLS.get(name)
        if not info:
            return {"error": f"Unknown pivot tool: {name}. Available: {', '.join(PIVOT_TOOLS.keys())}"}
        return {
            "tool": name,
            "description": info["description"],
            "available": shutil.which(info["check"]) is not None,
        }

    def generate_commands(self, tool: str, jump_host: str, target_net: str = "", local_port: int = 1080, username: str = "root") -> list[str]:
        if tool == "ssh":
            return [
                f"ssh -L {local_port}:{target_net}:80 {username}@{jump_host} -N -f",
                f"ssh -R {local_port}:localhost:80 {username}@{jump_host} -N -f",
                f"ssh -D {local_port} {username}@{jump_host} -N -f",
            ]
        elif tool == "chisel":
            return [
                f"# On jump host: chisel server -p 8000 --reverse",
                f"chisel client {jump_host}:8000 R:{local_port}:127.0.0.1:80",
                f"chisel client {jump_host}:8000 R:socks > /dev/null 2>&1 &",
            ]
        elif tool == "socat":
            return [
                f"socat TCP-LISTEN:{local_port},reuseaddr,fork TCP:{target_net}:80",
                f"socat TCP-LISTEN:{local_port},reuseaddr,fork SOCKS4A:{jump_host}:{target_net}:80,socksport=1080",
            ]
        elif tool == "proxychains":
            return [
                f"cat /etc/proxychains.conf | grep -v '^#' | grep -v '^$' | head -10",
                f"echo 'socks4 {jump_host} 1080' >> /etc/proxychains.conf",
                f"proxychains nmap -sT -Pn -T4 {target_net}",
            ]
        elif tool == "sshuttle":
            return [
                f"sshuttle -r {username}@{jump_host} {target_net}/24 --dns -vv",
            ]
        elif tool == "ngrok":
            return [
                f"ngrok tcp {local_port}",
                f"ngrok http 8005",
            ]
        elif tool == "metasploit_pivot":
            return [
                f"msfconsole -q -x 'route add {target_net}/24 {jump_host} 1; route print; exit'",
            ]
        return [f"echo 'No command template for {tool}'"]

    def get_pivot_strategy(self, scenario: str) -> dict:
        strategies = {
            "direct": {
                "description": "Direct connection to target on same network",
                "tools": ["ssh -D", "proxychains"],
            },
            "double_hop": {
                "description": "Compromised host as jump box to reach isolated network",
                "tools": ["chisel", "sshuttle", "ssh -D"],
            },
            "restricted_egress": {
                "description": "Target can make outbound HTTP/HTTPS but limited ports",
                "tools": ["chisel", "ngrok", "rpivot"],
            },
            "no_ssh": {
                "description": "SSH disabled, need alternative tunneling",
                "tools": ["socat", "ncat", "chisel"],
            },
            "windows_jump": {
                "description": "Jump host is Windows — use plink or netsh",
                "tools": ["plink", "netsh portproxy"],
            },
        }
        return strategies.get(scenario, {"description": "Unknown scenario", "tools": ["ssh -D", "chisel"]})


async def run_pivot_setup(tool: str, jump_host: str, target_net: str = "", local_port: int = 1080, username: str = "root") -> str:
    from app.services.gated_exec import deprecated_action
    mgr = PivotManager()
    info = mgr.check_tool(tool)
    if "error" in info:
        return json.dumps(info)
    commands = mgr.generate_commands(tool, jump_host, target_net, local_port, username)
    outputs = []
    for cmd in commands:
        if cmd.startswith("#"):
            outputs.append(cmd)
            continue
        if tool == "ssh":
            dep = deprecated_action(f"SSH port-forwarding is forbidden by gate policy: {cmd}")
        else:
            dep = deprecated_action(f"not expressible as typed argv through the gate: {cmd}")
        outputs.append(f"$ {cmd}\n{dep.stderr[:500]}")
    return "\n---\n".join(outputs)


async def run_pivot_strategy(scenario: str) -> str:
    mgr = PivotManager()
    strategy = mgr.get_pivot_strategy(scenario)
    return json.dumps(strategy, indent=2)


def list_pivot_tools() -> str:
    mgr = PivotManager()
    avail = mgr.available
    return json.dumps({name: mgr.check_tool(name) for name in PIVOT_TOOLS}, indent=2)
