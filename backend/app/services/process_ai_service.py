"""
Process AI Service — Dual-Layer AI Process Guardian & Threat Sentinel.

Layer 1: Security Expert Heuristics Engine (0ms, offline, zero-fail)
Layer 2: LLM Synthesis Engine (optional enrichment via ProviderRouter / Local Gemma)
"""

import os
import re
import time
import json
import logging
from typing import Any, Dict, List, Optional
from datetime import datetime, timezone

_logger = logging.getLogger(__name__)

# ── Known System & Security Process Signatures ──────────────────────────────

CORE_SYSTEM_DAEMONS = {
    "systemd", "init", "kthreadd", "kworker", "systemd-journald", "systemd-udevd",
    "systemd-resolved", "systemd-logind", "systemd-timesyncd", "dbus-daemon",
    "cron", "crond", "rsyslogd", "sshd", "login", "agetty", "polkitd",
    "networkmanager", "wpa_supplicant", "pipewire", "wireplumber", "pulseaudio",
    "dockerd", "containerd", "auditd", "acpid", "irqbalance",
}

SECURITY_OFFENSIVE_TOOLS = {
    "nmap": "Network mapper and port scanner",
    "masscan": "High-speed TCP port scanner",
    "sqlmap": "Automated SQL injection auditing engine",
    "hydra": "Network logon brute-forcing tool",
    "ffuf": "Fast web fuzzer and endpoint discovery tool",
    "gobuster": "Directory and DNS brute-forcing tool",
    "nuclei": "Fast and customizable vulnerability scanner",
    "metasploit": "Exploitation and payload framework",
    "msfconsole": "Metasploit console interactive shell",
    "msfvenom": "Payload and shellcode generator",
    "wireshark": "Network packet analyzer",
    "tshark": "CLI network packet analyzer",
    "tcpdump": "Command-line packet capture utility",
    "ghidra": "Software reverse engineering suite",
    "searchsploit": "Exploit-DB archive search utility",
    "nikto": "Web server vulnerability scanner",
    "wpscan": "WordPress security vulnerability scanner",
    "aircrack-ng": "802.11 wireless security auditor",
    "john": "John the Ripper password cracker",
    "hashcat": "Advanced password recovery utility",
}

SERVER_RUNTIMES = {
    "python", "python3", "node", "nodejs", "nginx", "apache2", "httpd",
    "mysqld", "mariadbd", "postgres", "redis-server", "mongod", "docker",
    "java", "ruby", "go", "php", "gunicorn", "uvicorn", "caddy",
}

SUSPICIOUS_PATHS = [
    "/tmp", "/dev/shm", "/var/tmp", "/run/user",
]

SUSPICIOUS_COMMAND_PATTERNS = [
    (r"curl\s+.*\|\s*(?:bash|sh)", "Remote script piping into shell (curl | bash)"),
    (r"wget\s+.*\|\s*(?:bash|sh)", "Remote script piping into shell (wget | sh)"),
    (r"nc\s+.*-e\s+(?:/bin/sh|/bin/bash)", "Netcat reverse shell execution flag (-e)"),
    (r"/bin/(?:ba)?sh\s+-i\s+>&", "Standard bash interactive reverse shell socket"),
    (r"base64\s+-d\s*\|\s*(?:bash|sh|python)", "Base64 encoded payload execution"),
    (r"python3?\s+-c\s+['\"].*socket.*subprocess", "Python inline reverse shell socket payload"),
    (r"mkfifo\s+/tmp/", "Named pipe creation commonly used for shell relays"),
]


def classify_process(pid: int, name: str, cmdline: str) -> Dict[str, Any]:
    """Classifies a process using heuristic patterns into categories, determining safety and risk."""
    cmd_lower = (cmdline or name or "").lower()
    base_name = os.path.basename(name or (cmdline.split()[0] if cmdline else "")).lower()

    # 1. Suspicious command pattern check
    for pattern, rationale in SUSPICIOUS_COMMAND_PATTERNS:
        if re.search(pattern, cmdline or "", re.IGNORECASE):
            return {
                "category": "Suspicious / Threat",
                "tag": "suspicious",
                "risk_level": "CRITICAL",
                "safe_to_kill": True,
                "is_system_core": False,
                "summary": f"Potentially malicious execution pattern detected: {rationale}.",
                "recommendation": "Investigate parent process immediately and consider termination.",
            }

    # 2. Suspicious path execution check
    for spath in SUSPICIOUS_PATHS:
        if spath in cmd_lower:
            return {
                "category": "Untrusted Path Execution",
                "tag": "untrusted_path",
                "risk_level": "HIGH",
                "safe_to_kill": True,
                "is_system_core": False,
                "summary": f"Process executing from temporary directory ({spath}), common for staging scripts or dropped payloads.",
                "recommendation": "Inspect binary provenance and terminate if unauthorized.",
            }

    # 3. Core System Daemon check
    if base_name in CORE_SYSTEM_DAEMONS or pid in (1, 2):
        return {
            "category": "Core Operating System Service",
            "tag": "system_core",
            "risk_level": "LOW",
            "safe_to_kill": False,
            "is_system_core": True,
            "summary": f"Essential Linux operating system component ({base_name}). Terminating will cause system instability or immediate session drop.",
            "recommendation": "Do not terminate. Essential for OS functioning.",
        }

    # 4. Security / Offensive Tool check
    for tool_name, tool_desc in SECURITY_OFFENSIVE_TOOLS.items():
        if base_name == tool_name or tool_name in cmd_lower.split():
            return {
                "category": "Security / Offensive Tool",
                "tag": "security_tool",
                "risk_level": "MEDIUM",
                "safe_to_kill": True,
                "is_system_core": False,
                "summary": f"Active security testing binary ({tool_name}: {tool_desc}).",
                "recommendation": "Safe to pause or terminate if the scan is complete or consuming excessive bandwidth.",
            }

    # 5. Server Application / Runtime check
    for runtime in SERVER_RUNTIMES:
        if runtime in base_name or f"{runtime} " in cmd_lower:
            return {
                "category": "Server Application / Runtime",
                "tag": "runtime",
                "risk_level": "LOW",
                "safe_to_kill": True,
                "is_system_core": False,
                "summary": f"Application server or runtime environment ({runtime}).",
                "recommendation": "Safe to terminate, but will stop the associated application or service.",
            }

    # 6. Default User-Space Process
    return {
        "category": "Standard User Process",
        "tag": "user_process",
        "risk_level": "LOW",
        "safe_to_kill": True,
        "is_system_core": False,
        "summary": "Standard background process or user shell command.",
        "recommendation": "Safe to terminate if no longer needed.",
    }


def triage_process(
    pid: int,
    name: str = "",
    cmdline: str = "",
    cpu_percent: float = 0.0,
    memory_percent: float = 0.0,
    user: str = "",
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Generates an operational AI triage dossier for a specific process."""
    # Never inspect arbitrary host PIDs via psutil. Only enrich sparse metadata
    # from a registered process explicitly owned by the active tenant.
    if (not name or not cmdline) and pid > 0:
        from app.core.tenant_context import current_tenant_ctx
        has_scope = (
            current_tenant_ctx.get(None) is not None
            or (organization_id is not None and workspace_id is not None)
        )
        if has_scope:
            try:
                from app.services.process_manager_service import get_process_status
                owned_proc = get_process_status(
                    pid, organization_id=organization_id, workspace_id=workspace_id
                )
                if owned_proc:
                    owned_cmd = str(owned_proc.get("command") or "").strip()
                    name = name or str(
                        owned_proc.get("name") or (owned_cmd.split()[0] if owned_cmd else "")
                    )
                    cmdline = cmdline or owned_cmd
            except Exception:
                pass

    classification = classify_process(pid, name, cmdline)

    # Resource assessment
    resource_notes = []
    if cpu_percent >= 70.0:
        resource_notes.append(f"High CPU utilization ({cpu_percent}%)")
        if classification["risk_level"] == "LOW":
            classification["risk_level"] = "MEDIUM"
    if memory_percent >= 20.0:
        resource_notes.append(f"Elevated memory consumption ({memory_percent}%)")

    # Safe kill explanation
    if classification["is_system_core"]:
        safe_kill_verdict = "DANGER: CRITICAL OS COMPONENT"
        safe_kill_color = "red"
        safe_kill_details = "Terminating this process will crash core Linux subsystems, disconnect your active session, or trigger a kernel panic."
    elif classification["tag"] == "suspicious":
        safe_kill_verdict = "SAFE & RECOMMENDED TO TERMINATE"
        safe_kill_color = "emerald"
        safe_kill_details = "This process matches suspicious activity patterns and is safe to terminate without affecting system stability."
    else:
        safe_kill_verdict = "SAFE TO TERMINATE"
        safe_kill_color = "cyan"
        safe_kill_details = "Stopping this user-space process will cleanly abort the task without endangering host operating stability."

    return {
        "pid": pid,
        "name": name or "unknown",
        "command": cmdline or name or "unknown",
        "user": user or "unknown",
        "cpu_percent": round(cpu_percent, 1),
        "memory_percent": round(memory_percent, 1),
        "category": classification["category"],
        "tag": classification["tag"],
        "risk_level": classification["risk_level"],
        "safe_to_kill": classification["safe_to_kill"],
        "safe_kill_verdict": safe_kill_verdict,
        "safe_kill_color": safe_kill_color,
        "safe_kill_details": safe_kill_details,
        "summary": classification["summary"],
        "recommendation": classification["recommendation"],
        "resource_assessment": ", ".join(resource_notes) if resource_notes else "Resource usage is within normal bounds.",
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }


def scan_process_fleet(
    processes: List[Dict[str, Any]] = None,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Scans active processes strictly for the active tenant, identifying anomalies and resource hogs."""
    if processes is None:
        from app.services.process_manager_service import list_active_processes
        processes = list_active_processes(organization_id=organization_id, workspace_id=workspace_id)

    total_count = len(processes)
    anomalies: List[Dict[str, Any]] = []
    category_counts: Dict[str, int] = {}
    high_cpu_count = 0
    high_mem_count = 0

    for proc in processes:
        pid = proc.get("pid", 0)
        cmd = proc.get("command", "")
        # Parse last_output for CPU/Mem if available
        cpu = 0.0
        mem = 0.0
        last_out = proc.get("last_output", "")
        if "CPU:" in last_out:
            try:
                m_cpu = re.search(r"CPU:\s*([\d\.]+)%", last_out)
                if m_cpu:
                    cpu = float(m_cpu.group(1))
                m_mem = re.search(r"Memory:\s*([\d\.]+)%", last_out)
                if m_mem:
                    mem = float(m_mem.group(1))
            except Exception:
                pass

        classification = classify_process(pid, proc.get("name", ""), cmd)
        category_counts[classification["category"]] = category_counts.get(classification["category"], 0) + 1

        # Check for anomalies
        is_anomaly = False
        anomaly_reasons = []

        if classification["tag"] == "suspicious":
            is_anomaly = True
            anomaly_reasons.append(classification["summary"])

        if classification["tag"] == "untrusted_path":
            is_anomaly = True
            anomaly_reasons.append("Binary executed from temporary/untrusted directory")

        if cpu >= 70.0:
            is_anomaly = True
            high_cpu_count += 1
            anomaly_reasons.append(f"Runaway CPU usage ({cpu}%)")

        if mem >= 25.0:
            is_anomaly = True
            high_mem_count += 1
            anomaly_reasons.append(f"Excessive memory consumption ({mem}%)")

        if proc.get("status") in ("failed", "zombie"):
            is_anomaly = True
            anomaly_reasons.append("Defunct or zombie state")

        if is_anomaly:
            anomalies.append({
                "pid": pid,
                "command": cmd,
                "category": classification["category"],
                "risk_level": classification["risk_level"],
                "reasons": anomaly_reasons,
                "safe_to_kill": classification["safe_to_kill"],
                "cpu_percent": cpu,
                "memory_percent": mem,
            })

    # Calculate overall Fleet Health Score (100 is pristine)
    penalty = (len(anomalies) * 12) + (high_cpu_count * 5) + (high_mem_count * 5)
    health_score = max(20, min(100, 100 - penalty))

    health_status = "EXCELLENT" if health_score >= 85 else "GOOD" if health_score >= 70 else "ATTENTION NEEDED" if health_score >= 50 else "CRITICAL RISK"

    return {
        "fleet_health_score": health_score,
        "health_status": health_status,
        "total_processes_evaluated": total_count,
        "anomalies_count": len(anomalies),
        "high_cpu_count": high_cpu_count,
        "high_mem_count": high_mem_count,
        "anomalies": anomalies,
        "category_distribution": category_counts,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def query_processes_natural_language(
    query: str,
    processes: List[Dict[str, Any]] = None,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Answers natural language operator questions about active tenant processes."""
    if processes is None:
        from app.services.process_manager_service import list_active_processes
        processes = list_active_processes(organization_id=organization_id, workspace_id=workspace_id)

    q_lower = query.lower().strip()
    matched_procs: List[Dict[str, Any]] = []
    answer = ""

    # 1. High CPU / Resource intent
    if any(k in q_lower for k in ("high cpu", "most cpu", "cpu usage", "resource", "load", "eating cpu")):
        for p in processes:
            out = p.get("last_output", "")
            if "CPU:" in out:
                m = re.search(r"CPU:\s*([\d\.]+)%", out)
                if m and float(m.group(1)) > 10.0:
                    matched_procs.append(p)
        answer = f"Found {len(matched_procs)} process(es) exhibiting noticeable CPU activity."

    # 2. Python / Web Servers intent
    elif any(k in q_lower for k in ("python", "web", "server", "api", "node", "django", "flask", "fastapi")):
        for p in processes:
            cmd = p.get("command", "").lower()
            if any(term in cmd for term in ("python", "uvicorn", "gunicorn", "node", "server", "http", "flask")):
                matched_procs.append(p)
        answer = f"Found {len(matched_procs)} web runtime or Python process(es) currently running."

    # 3. Security / Offensive Tools intent
    elif any(k in q_lower for k in ("security", "tool", "scanner", "nmap", "scan", "exploit", "hydra", "pentest")):
        for p in processes:
            cmd = p.get("command", "").lower()
            if any(tool in cmd for tool in SECURITY_OFFENSIVE_TOOLS):
                matched_procs.append(p)
        answer = f"Identified {len(matched_procs)} active security or reconnaissance tool(s)."

    # 4. Suspicious / /tmp intent
    elif any(k in q_lower for k in ("suspicious", "threat", "tmp", "malicious", "untrusted", "rogue")):
        for p in processes:
            cmd = p.get("command", "")
            classification = classify_process(p.get("pid", 0), "", cmd)
            if classification["tag"] in ("suspicious", "untrusted_path"):
                matched_procs.append(p)
        answer = f"Found {len(matched_procs)} process(es) operating from untrusted directories or matching suspicious patterns."

    # 5. Core System Services intent
    elif any(k in q_lower for k in ("system", "daemon", "service", "os", "kernel")):
        for p in processes:
            cmd = p.get("command", "")
            classification = classify_process(p.get("pid", 0), "", cmd)
            if classification["is_system_core"]:
                matched_procs.append(p)
        answer = f"Found {len(matched_procs)} core system service(s) essential to host operations."

    # 6. Fallback generic substring match
    else:
        for p in processes:
            cmd = p.get("command", "").lower()
            if q_lower in cmd:
                matched_procs.append(p)
        answer = f"Found {len(matched_procs)} process(es) matching keyword '{query}'."

    return {
        "query": query,
        "answer": answer,
        "match_count": len(matched_procs),
        "matching_processes": matched_procs,
    }


def generate_process_audit_report(
    format: str = "markdown",
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> Any:
    """Generates a tenant-scoped system process and threat audit report."""
    from app.services.process_manager_service import list_active_processes, get_dashboard
    procs = list_active_processes(organization_id=organization_id, workspace_id=workspace_id)
    scan = scan_process_fleet(procs, organization_id=organization_id, workspace_id=workspace_id)
    dash = get_dashboard(organization_id=organization_id, workspace_id=workspace_id)

    if format == "json":
        return {
            "fleet_scan": scan,
            "dashboard_metrics": dash,
            "processes_count": len(procs),
            "generated_at": datetime.now(timezone.utc).isoformat(),
        }

    lines = [
        "# System Process Security & Fleet Health Audit Report",
        "",
        f"**Generated**: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        f"**Fleet Health Score**: `{scan['fleet_health_score']}/100` ({scan['health_status']})",
        f"**Total Monitored Processes**: `{scan['total_processes_evaluated']}`",
        f"**Anomalies Detected**: `{scan['anomalies_count']}`",
        "",
        "---",
        "",
        "## 📊 System Resource Telemetry",
        f"- **CPU Utilization**: `{dash.get('system_cpu_percent', 0)}%`",
        f"- **System Memory Usage**: `{dash.get('system_memory_percent', 0)}%`",
        f"- **Active Managed Processes**: `{dash.get('active_processes_count', 0)}`",
        f"- **High CPU Anomalies**: `{scan['high_cpu_count']}`",
        f"- **High Memory Anomalies**: `{scan['high_mem_count']}`",
        "",
        "## 🛡️ Architecture & Category Distribution",
        "| Category | Process Count |",
        "| :--- | :---: |",
    ]
    for cat, count in scan["category_distribution"].items():
        lines.append(f"| **{cat}** | {count} |")

    lines.extend([
        "",
        "## ⚠️ Flagged Anomalies & Security Warnings",
    ])
    if scan["anomalies"]:
        lines.extend([
            "| PID | Command | Category | Risk Level | Rationale | Safe to Kill? |",
            "| :---: | :--- | :--- | :---: | :--- | :---: |",
        ])
        for a in scan["anomalies"]:
            safe = "✅ Yes" if a["safe_to_kill"] else "❌ No (Core OS)"
            reasons = "; ".join(a["reasons"])
            cmd = a["command"][:50] + ("..." if len(a["command"]) > 50 else "")
            lines.append(f"| `{a['pid']}` | `{cmd}` | {a['category']} | **{a['risk_level']}** | {reasons} | {safe} |")
    else:
        lines.append("*No critical security anomalies or runaway resource processes detected. Host is operating nominally.*")

    lines.extend([
        "",
        "---",
        "*Report generated by CyberAI Process Guardian Sentinel. For authorized administration only.*",
    ])

    return "\n".join(lines)
