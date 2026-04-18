import shutil
import subprocess
import json

TOOLS = {
    "nmap": ["nmap", "--version"],
    "msfconsole": ["msfconsole", "-v"],
    "nikto": ["nikto", "-h"],
    "sqlmap": ["sqlmap", "--version"],
    "hydra": ["hydra", "-h"],
    "gobuster": ["gobuster", "version"],
    "hashcat": ["hashcat", "--version"],
    "john": ["john"]
}

def check_tool(name, cmd):
    if not shutil.which(cmd[0]):
        return "❌ NOT FOUND"
    try:
        # Run help/version check
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        return "✅ WORKING" if res.returncode in [0, 1] else "⚠️ ERROR"
    except Exception as e:
        return f"❌ FAILED ({str(e)})"

print("\n🔍 CYBERAI PRO — KALI TOOLCHAIN DIAGNOSTIC\n" + "="*45)
results = {}
for name, cmd in TOOLS.items():
    status = check_tool(name, cmd)
    results[name] = status
    print(f"{name:<15} : {status}")

print("="*45 + "\n")
