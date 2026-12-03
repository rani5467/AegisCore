"""
Cross-architecture detection for binary exploitation.
Detects if a binary is ARM64 vs x86 and suggests appropriate execution method.
"""
import platform
import re
import shutil
from typing import Optional, Tuple



async def detect_architecture(filepath: str) -> Tuple[str, str]:
    """
    Detect architecture of a binary file.
    Returns (arch_label, recommendation).
    arch_label: 'x86', 'x86_64', 'aarch64', 'arm', 'unknown'
    """
    from app.services.gated_exec import gated_exec
    try:
        res = await gated_exec(["file", filepath], source="arch-detect", timeout=5)
        output = (res.stdout or res.stderr or "").lower()

        if "aarch64" in output or "arm64" in output:
            arch = "aarch64"
        elif "arm " in output or "arm," in output or "arm:" in output or "eabi" in output:
            arch = "arm"
        elif "x86-64" in output or "x86_64" in output:
            arch = "x86_64"
        elif "i386" in output or "i686" in output or "80386" in output:
            arch = "x86"
        elif "mips" in output:
            arch = "mips"
        else:
            arch = "unknown"

        return arch, output.strip()
    except Exception as e:
        return "unknown", str(e)


async def can_run_locally(filepath: str) -> Tuple[bool, str]:
    """
    Check if a binary can run on the current system.
    Returns (can_run, reason).
    """
    arch, file_info = await detect_architecture(filepath)
    host_arch = platform.machine().lower()

    if arch == "unknown":
        return False, f"Cannot determine architecture: {file_info}"

    # Same architecture — should run
    if (arch == "x86_64" and "x86_64" in host_arch) or \
       (arch == "x86" and "86" in host_arch) or \
       (arch == "aarch64" and "aarch64" in host_arch) or \
       (arch == "arm" and "arm" in host_arch):
        return True, f"Native architecture ({arch} on {host_arch})"

    # Cross-architecture
    arch_map = {
        "aarch64": "qemu-aarch64-static",
        "arm": "qemu-arm-static",
        "mips": "qemu-mips-static",
    }

    if arch in arch_map:
        qemu = arch_map[arch]
        # P-AUDIT BYPASS-9 fix: use shutil.which() (pure Python PATH lookup).
        # No child process is spawned for a read-only availability check.
        if shutil.which(qemu):
            return True, f"Cross-arch via {qemu}"
        else:
            return False, (

                f"Binary is {arch} but host is {host_arch}. "
                f"Install {qemu} to run locally, or execute on the remote target."
            )


    return False, f"Architecture {arch} not supported on {host_arch}"


async def get_execution_advice(filepath: str) -> str:
    """
    Get human-readable advice on how to run a binary.
    """
    arch, file_info = await detect_architecture(filepath)
    can_run, reason = await can_run_locally(filepath)

    lines = [f"File: {filepath}", f"Identity: {file_info[:120]}", f"Architecture: {arch}"]

    if can_run:
        lines.append(f"✓ Can run locally: {reason}")
        lines.append(f"  Command: ./{filepath.split('/')[-1]}")
    else:
        lines.append(f"✗ Cannot run locally: {reason}")
        if "qemu" in reason:
            lines.append(f"  Fix: sudo apt install qemu-user-static")
        lines.append(f"  Alternative: Run on the remote target via SSH")

    return "\n".join(lines)
