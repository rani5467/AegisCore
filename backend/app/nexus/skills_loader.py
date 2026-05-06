"""
HexStrike Skills Loader
Reads Strix-ported skill markdown files and injects relevant knowledge
into the AI prompt based on keywords found in the user's message.
"""
import os
from pathlib import Path
from typing import Optional

SKILLS_DIR = Path(__file__).parent / "skills"

# Keyword → skill file mapping
SKILL_MAP: dict[str, list[str]] = {
    # Tooling
    "nmap":         ["tooling/nmap.md"],
    "nuclei":       ["tooling/nuclei.md"],
    "sqlmap":       ["tooling/sqlmap.md"],
    "ffuf":         ["tooling/ffuf.md"],
    "httpx":        ["tooling/httpx.md"],
    "katana":       ["tooling/katana.md"],
    "subfinder":    ["tooling/subfinder.md"],
    "naabu":        ["tooling/naabu.md"],
    "semgrep":      ["tooling/semgrep.md"],

    # Vulnerabilities
    "xss":              ["vulnerabilities/xss.md"],
    "sql injection":    ["vulnerabilities/sql_injection.md"],
    "sqli":             ["vulnerabilities/sql_injection.md"],
    "ssrf":             ["vulnerabilities/ssrf.md"],
    "rce":              ["vulnerabilities/rce.md"],
    "idor":             ["vulnerabilities/idor.md"],
    "csrf":             ["vulnerabilities/csrf.md"],
    "lfi":              ["vulnerabilities/path_traversal_lfi_rfi.md"],
    "path traversal":   ["vulnerabilities/path_traversal_lfi_rfi.md"],
    "xxe":              ["vulnerabilities/xxe.md"],
    "jwt":              ["vulnerabilities/authentication_jwt.md"],
    "authentication":   ["vulnerabilities/authentication_jwt.md"],
    "upload":           ["vulnerabilities/insecure_file_uploads.md"],
    "file upload":      ["vulnerabilities/insecure_file_uploads.md"],
    "mass assignment":  ["vulnerabilities/mass_assignment.md"],
    "race condition":   ["vulnerabilities/race_conditions.md"],
    "redirect":         ["vulnerabilities/open_redirect.md"],
    "subdomain":        ["vulnerabilities/subdomain_takeover.md"],
    "business logic":   ["vulnerabilities/business_logic.md"],
    "information disclosure": ["vulnerabilities/information_disclosure.md"],
    "authorization":    ["vulnerabilities/broken_function_level_authorization.md"],

    # Scan modes
    "quick scan":   ["scan_modes/quick.md"],
    "deep scan":    ["scan_modes/deep.md"],
    "standard scan":["scan_modes/standard.md"],

    # Frameworks
    "fastapi":  ["frameworks/fastapi.md"],
    "nestjs":   ["frameworks/nestjs.md"],
    "nextjs":   ["frameworks/nextjs.md"],
    "graphql":  ["protocols/graphql.md"],

    # Technologies
    "firebase":     ["technologies/firebase_firestore.md"],
    "supabase":     ["technologies/supabase.md"],
}


def load_skill_content(skill_file: str) -> str:
    """Load a single skill file's content."""
    path = SKILLS_DIR / skill_file
    if path.exists():
        return path.read_text(encoding="utf-8")
    return ""


def get_relevant_skills(message: str, max_skills: int = 3) -> Optional[str]:
    """
    Scan the user's message for known keywords and return
    a combined block of relevant skill documentation.
    Up to max_skills files are loaded to avoid prompt bloat.
    """
    msg_lower = message.lower()
    matched_files: list[str] = []

    for keyword, files in SKILL_MAP.items():
        if keyword in msg_lower:
            for f in files:
                if f not in matched_files:
                    matched_files.append(f)
        if len(matched_files) >= max_skills:
            break

    if not matched_files:
        return None

    sections = []
    for skill_file in matched_files:
        content = load_skill_content(skill_file)
        if content:
            sections.append(f"### Skill Reference: {skill_file}\n{content}")

    if not sections:
        return None

    return (
        "\n\n---\n## 📚 Integrated Skill Knowledge Base\n"
        + "\n\n".join(sections)
        + "\n---\n"
    )
