import json
import logging
from typing import Any, Optional

_logger = logging.getLogger(__name__)

CTF_CATEGORIES = {
    "web": {
        "name": "Web Exploitation",
        "description": "SQL injection, XSS, SSRF, LFI, RCE, authentication bypass, deserialization",
        "common_tools": ["curl", "nmap", "sqlmap", "gobuster", "python3"],
        "checklist": [
            "Check robots.txt and sitemap.xml for hidden paths",
            "Inspect HTTP headers for misconfigurations",
            "Test login forms for SQL injection and default creds",
            "Check for LFI/RFI in file parameters",
            "Fuzz directories for hidden endpoints",
            "Test file upload functionality for unrestricted uploads",
        ],
        "methodology": "Identify entry point → Enumerate endpoints → Test authentication → Inject parameters → Extract flag",
    },
    "pwn": {
        "name": "Binary Exploitation (PWN)",
        "description": "Buffer overflow, format string, ROP chain, shellcode injection, use-after-free",
        "common_tools": ["python3", "ghidra", "objdump", "gdb", "checksec"],
        "checklist": [
            "Check binary protections with checksec",
            "Decompile with Ghidra to understand logic",
            "Identify vulnerability type (overflow, format string, etc.)",
            "Calculate offset to return address",
            "Leak addresses (if PIE/ASLR)",
            "Craft exploit payload",
        ],
        "methodology": "Analyze binary → Identify vuln → Leak addresses → Build exploit → Get shell → Read flag",
    },
    "rev": {
        "name": "Reverse Engineering",
        "description": "Static analysis, dynamic analysis, deobfuscation, algorithm reconstruction",
        "common_tools": ["ghidra", "strings", "objdump", "python3"],
        "checklist": [
            "Run strings for embedded clues and constants",
            "Analyze with Ghidra to understand main logic",
            "Identify encoding/encryption algorithms",
            "Look for anti-debug and obfuscation techniques",
            "Reimplement key algorithm in Python",
        ],
        "methodology": "Identify file type → Extract strings → Decompile → Analyze algorithm → Reverse → Get flag",
    },
    "crypto": {
        "name": "Cryptography",
        "description": "Classical ciphers, RSA, AES, hash cracking, XOR, padding oracle, CBC bit-flip",
        "common_tools": ["python3", "hashcat", "john", "openssl"],
        "checklist": [
            "Identify cipher type from output format and context",
            "Check for weak key generation or reuse",
            "Test common cipher modes (ECB, CBC)",
            "Check for padding oracle vulnerability",
            "Use hashcat/john for hash cracking",
        ],
        "methodology": "Identify cipher → Analyze implementation → Find weakness → Exploit flaw → Decrypt flag",
    },
    "forensics": {
        "name": "Forensics",
        "description": "PCAP analysis, memory dump, disk imaging, file carving, steganography, timestamp analysis",
        "common_tools": ["tshark", "binwalk", "strings", "file", "python3"],
        "checklist": [
            "Check file type with file command",
            "Extract embedded files with binwalk",
            "Search for flag patterns with grep",
            "Analyze network captures for leaked data",
            "Check file metadata and timestamps",
        ],
        "methodology": "Identify file type → Extract embedded data → Search for flag → Analyze metadata → Reconstruct evidence",
    },
    "misc": {
        "name": "Miscellaneous",
        "description": "OSINT, programming challenges, esoteric languages, unconventional formats",
        "common_tools": ["python3", "curl", "strings", "file"],
        "checklist": [
            "Read the challenge description carefully for clues",
            "Check file type and format",
            "Test base64/hex/binary encodings",
            "Research any unusual file extensions",
            "Try steganography tools if image/audio files",
        ],
        "methodology": "Read description → Analyze files → Decode data → Research format → Solve puzzle → Get flag",
    },
    "osint": {
        "name": "OSINT Challenge",
        "description": "Social media investigation, geolocation, reverse image search, data aggregation",
        "common_tools": ["curl", "python3"],
        "checklist": [
            "Search for provided names/handles on social media",
            "Check image metadata for GPS coordinates",
            "Use Google dorking for targeted information",
            "Check public databases and data leaks",
            "Correlate multiple data points",
        ],
        "methodology": "Gather clues → Search sources → Cross-reference → Connect dots → Submit answer",
    },
}


class CTFWorkflowManager:
    def __init__(self):
        self.categories = CTF_CATEGORIES

    def get_category_info(self, category: str) -> Optional[dict]:
        return self.categories.get(category.lower())

    def get_workflow(self, category: str) -> dict:
        info = self.get_category_info(category)
        if not info:
            return {"error": f"Unknown CTF category: {category}. Choose: {', '.join(self.categories.keys())}"}
        return info

    def list_categories(self) -> dict:
        return {k: v["name"] for k, v in self.categories.items()}

    def get_hint(self, category: str, step: int = 0) -> str:
        info = self.get_category_info(category)
        if not info:
            return f"Unknown category. Valid: {', '.join(self.categories.keys())}"
        checklist = info.get("checklist", [])
        if step < 0 or step >= len(checklist):
            return f"Step {step} out of range. Valid: 0-{len(checklist)-1}"
        return f"[{info['name']}] Step {step+1}/{len(checklist)}: {checklist[step]}"

    def get_tools_for_category(self, category: str) -> list[str]:
        info = self.get_category_info(category)
        return info.get("common_tools", []) if info else []


def detect_ctf_category(goal: str, target: str = "") -> str:
    combined = (goal + " " + target).lower()
    scores: dict[str, int] = {}
    patterns = {
        "web": ["web", "http", "sql", "xss", "ssrf", "lfi", "rfi", "upload", "login", "cookie", "jwt", "api", "burp", "html"],
        "pwn": ["pwn", "overflow", "rop", "shellcode", "binary", "elf", "format string", "heap", "stack", "ret2libc", "bof", "canary"],
        "rev": ["rev", "reverse", "decompile", "obfuscated", "crackme", "keygen", "license", "disassemble", "ida", "ghidra", "radare"],
        "crypto": ["crypto", "encrypt", "decrypt", "hash", "cipher", "rsa", "aes", "xor", "signature", "sha", "md5", "des", "ecc"],
        "forensics": ["forensic", "pcap", "memory", "disk", "carve", "stego", "image", "dump", "capture", "wireshark", "volatility"],
        "osint": ["osint", "social", "geo", "location", "track", "find", "search", "people", "recon", "domain", "whois"],
        "misc": ["misc", "esoteric", "brainfuck", "base", "encoding", "puzzle", "qr", "barcode", "jail", "sandbox"],
    }
    for cat, keywords in patterns.items():
        score = sum(1 for kw in keywords if kw in combined)
        if score > 0:
            scores[cat] = score
    return max(scores, key=scores.get) if scores else "misc"


def detect_ctf_category_detailed(goal: str, target: str = "") -> dict:
    best_cat = detect_ctf_category(goal, target)
    mgr = CTFWorkflowManager()
    info = mgr.get_workflow(best_cat)
    return {
        "category": best_cat,
        "name": info.get("name", best_cat.upper()),
        "description": info.get("description", ""),
        "tools": info.get("common_tools", []),
        "methodology": info.get("methodology", "")
    }


async def run_ctf_workflow(goal: str, target: str = "", category: str = "") -> dict:
    from app.services.gated_exec import gated_exec
    from app.nexus.router import get_tactical_recommendations

    if not category:
        category = detect_ctf_category(goal, target)
    mgr = CTFWorkflowManager()
    info = mgr.get_workflow(category)

    results = {
        "category": category,
        "goal": goal,
        "target": target,
        "info": info,
        "recon_steps": [],
        "flag": None
    }
    tactical = get_tactical_recommendations(goal)

    if target:
        is_remote = target.startswith("http://") or target.startswith("https://") or (target.count(".") == 3 and "/" not in target and not target.endswith(".elf") and not target.endswith(".bin"))
        if is_remote:
            url = target if target.startswith("http") else f"http://{target}"
            probes = [["curl", "-s", "-I", url]]
            for argv in probes:
                res = await gated_exec(argv, source="ctf-workflow", timeout=30)
                results["recon_steps"].append({
                    "command": " ".join(argv),
                    "output": res.stdout[:1000] if res.return_code == 0 else (res.stderr[:500] or "(Remote host did not return HTTP headers)"),
                    "return_code": res.return_code
                })
        else:
            for argv in (["file", target], ["strings", target]):
                res = await gated_exec(argv, source="ctf-workflow", timeout=30)
                results["recon_steps"].append({
                    "command": " ".join(argv),
                    "output": res.stdout[:1000] if res.return_code == 0 else (res.stderr[:500] or "(Unable to inspect local file)"),
                    "return_code": res.return_code
                })

    results["tactical_recommendations"] = tactical
    return results
