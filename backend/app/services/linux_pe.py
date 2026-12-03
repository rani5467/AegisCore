import json
import shlex
import os
import logging
from typing import Optional

_logger = logging.getLogger(__name__)

SUID_BINDS = [
    "nmap", "vim", "less", "more", "nano", "cp", "mv", "find",
    "bash", "sh", "zsh", "dash", "python", "python3", "perl",
    "ruby", "lua", "gdb", "awk", "sed", "env", "top", "htop",
    "tcpdump", "wget", "curl", "docker", "sqlite3",
]

CAPS_INTERESTING = [
    "cap_sys_admin", "cap_sys_ptrace", "cap_dac_override",
    "cap_dac_read_search", "cap_setuid", "cap_sys_module",
    "cap_net_raw", "cap_net_admin", "cap_sys_admin",
]

KERNEL_ESCALATION_CHECKS = [
    "uname -r",
    "cat /proc/version 2>/dev/null",
    "cat /etc/os-release 2>/dev/null | head -5",
    "ls -la /proc/$$/exe 2>/dev/null",
]


class LinuxPEScanner:
    def __init__(self, target_ip: str = "127.0.0.1"):
        self.target = target_ip

    def generate_suid_commands(self) -> list[str]:
        return [
            "find / -perm -4000 -type f 2>/dev/null",
            "find / -perm -2000 -type f 2>/dev/null",
        ]

    def generate_kernel_commands(self) -> list[str]:
        return KERNEL_ESCALATION_CHECKS

    def generate_cron_commands(self) -> list[str]:
        return [
            "ls -la /etc/crontab 2>/dev/null",
            "ls -la /etc/cron* 2>/dev/null",
            "cat /etc/crontab 2>/dev/null",
            "ls -la /var/spool/cron/ 2>/dev/null",
            "cat /etc/anacrontab 2>/dev/null",
        ]

    def generate_writable_etc_commands(self) -> list[str]:
        return [
            "ls -la /etc/passwd 2>/dev/null",
            "ls -la /etc/shadow 2>/dev/null",
            "ls -la /etc/sudoers 2>/dev/null",
            "cat /etc/passwd 2>/dev/null | grep -v '^#' | head -20",
            "find /etc -writable -type f 2>/dev/null | head -20",
        ]

    def generate_capabilities_commands(self) -> list[str]:
        return [
            "getcap -r / 2>/dev/null | grep -i cap_sys_admin\\|cap_setuid\\|cap_dac_override | head -20",
        ]

    def generate_sudo_commands(self) -> list[str]:
        return [
            "sudo -l -n 2>&1 | head -30",
            "sudo -l 2>&1 | head -30",
        ]

    def generate_linpeas_cmd(self) -> str:
        return "curl -s -L https://github.com/peass-ng/PEASS-ng/releases/latest/download/linpeas.sh 2>/dev/null | sh 2>/dev/null | head -200 || echo 'linpeas.sh unavailable (no network or blocked)'"


async def run_linux_pe_suid() -> str:
    import stat
    results = {
        "suid_binaries": [],
        "sgid_binaries": [],
        "suid_scan": "SafePath policy: restricted to system binary search dirs (/bin, /sbin, /usr/bin, /usr/sbin)",
        "exploitable_suid": []
    }
    scan_dirs = ["/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin"]
    seen = set()
    for d in scan_dirs:
        if not os.path.exists(d):
            continue
        try:
            for entry in os.scandir(d):
                if entry.is_file(follow_symlinks=False):
                    try:
                        st = entry.stat(follow_symlinks=False)
                        path = entry.path
                        if path in seen:
                            continue
                        if st.st_mode & stat.S_ISUID:
                            seen.add(path)
                            results["suid_binaries"].append(path)
                            bname = os.path.basename(path)
                            if bname in SUID_BINDS:
                                results["exploitable_suid"].append({
                                    "binary": path,
                                    "gtfobins_url": f"https://gtfobins.github.io/gtfobins/{bname}/#suid",
                                    "risk": "High"
                                })
                        elif st.st_mode & stat.S_ISGID:
                            seen.add(path)
                            results["sgid_binaries"].append(path)
                    except (PermissionError, OSError):
                        pass
        except (PermissionError, OSError):
            pass
    results["gtfobins_note"] = "Check https://gtfobins.github.io for privilege escalation techniques on each binary"
    return json.dumps(results, indent=2)


async def run_linux_pe_kernel() -> str:
    from app.services.gated_exec import gated_exec, deprecated_action
    results = {}
    scanner = LinuxPEScanner()
    for cmd in scanner.generate_kernel_commands():
        if cmd == "uname -r":
            dep = deprecated_action("uname -r: no typed ToolSpec for 'uname'")
            results[cmd] = dep.stderr
            continue
        if "cat /proc/version" in cmd:
            res = await gated_exec(["cat", "/proc/version"], source="linux-pe", timeout=15)
            results[cmd] = {"output": (res.stdout or res.stderr).strip()[:300], "code": res.return_code}
            continue
        if "cat /etc/os-release" in cmd:
            res = await gated_exec(["cat", "/etc/os-release"], source="linux-pe", timeout=15)
            results[cmd] = {"output": (res.stdout or res.stderr).strip()[:300], "code": res.return_code}
            continue
        dep = deprecated_action(f"{cmd}: not expressible as typed argv through the gate")
        results[cmd] = {"output": dep.stderr[:300], "code": dep.return_code}
    return json.dumps(results, indent=2)


async def run_linux_pe_cron() -> str:
    results = {"cron_entries": []}
    cron_targets = ["/etc/crontab", "/etc/anacrontab"]
    for cp in cron_targets:
        if os.path.exists(cp):
            try:
                with open(cp, "r", errors="replace") as f:
                    content = "".join([l for l in f.readlines() if not l.strip().startswith("#") and l.strip()])
                    results["cron_entries"].append({"file": cp, "content": content[:1000]})
            except Exception as e:
                results["cron_entries"].append({"file": cp, "error": str(e)})
    if os.path.exists("/etc/cron.d"):
        try:
            for f in os.listdir("/etc/cron.d"):
                fp = os.path.join("/etc/cron.d", f)
                try:
                    with open(fp, "r", errors="replace") as cf:
                        results["cron_entries"].append({"file": fp, "content": cf.read()[:500]})
                except Exception:
                    pass
        except Exception:
            pass
    return json.dumps(results, indent=2)


async def run_linux_pe_full(target_ip: str = "127.0.0.1") -> str:
    suid = json.loads(await run_linux_pe_suid())
    kernel = json.loads(await run_linux_pe_kernel())
    cron = json.loads(await run_linux_pe_cron())
    return json.dumps({"suid_findings": suid, "kernel_info": kernel, "cron_tasks": cron}, indent=2)
