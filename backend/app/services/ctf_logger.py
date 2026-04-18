import os
from datetime import datetime
from typing import Any, Dict

# Path to the persistent evidence log
LOG_FILE = os.getenv("CYBERAI_EVIDENCE_LOG", os.path.join(os.getcwd(), "evidence_log.md"))

def init_log():
    """Initializes the evidence log file if it doesn't exist."""
    if not os.path.exists(LOG_FILE):
        with open(LOG_FILE, "w") as f:
            f.write("# 📑 CyberAI Evidence Log\n")
            f.write("Project-wide persistent reconnaissance documentation.\n\n")
            f.write("| Timestamp | Category | Source | Data / Signature |\n")
            f.write("| :--- | :--- | :--- | :--- |\n")

def log_evidence(category: str, source: str, data: Any):
    """
    Logs technical evidence to the persistent markdown file.
    """
    init_log()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    # Sanitize data for markdown table
    if isinstance(data, dict):
        data_str = ", ".join([f"{k}: {v}" for k, v in data.items()])
    elif isinstance(data, list):
        data_str = " | ".join([str(x) for x in data[:5]]) # Cap list items
    else:
        data_str = str(data).replace("\n", " ").replace("|", "\\|")
    
    # Keep it readable but detailed
    if len(data_str) > 300:
        data_str = data_str[:297] + "..."

    entry = f"| {timestamp} | {category} | {source} | {data_str} |\n"
    
    with open(LOG_FILE, "a") as f:
        f.write(entry)

def log_flag(target: str, user: str, flag: str):
    """
    Specifically logs a captured CTF flag (User/Root).
    """
    init_log()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    header = f"### 🚩 FLAG CAPTURED: {user.upper()} @ {target}\n"
    content = f"> **Flag**: `{flag}`\n> **Timestamp**: {timestamp}\n\n"
    
    with open(LOG_FILE, "a") as f:
        f.write("\n" + header + content)
    
    # Also log as evidence for the table
    log_evidence("PWN", target, f"Captured {user} flag: {flag[:6]}...")

def get_recent_evidence(limit: int = 20):
    """Retrieves recent evidence entries."""
    if not os.path.exists(LOG_FILE):
        return []
    with open(LOG_FILE, "r") as f:
        lines = f.readlines()
    return lines[4:][-limit:]
