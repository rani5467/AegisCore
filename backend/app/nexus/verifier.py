"""
Chain-of-Verification: validates commands before execution.
Checks tool availability, argument sanity, and target relevance.
"""
import os
import shutil
import shlex
import re
from typing import Optional, Tuple
from app.api.terminal import ALLOWED_COMMANDS
from app.core import config


def verify_command(command_str: str, mission_target: Optional[str] = None) -> Tuple[bool, str]:
    """
    Verify a command before execution. Returns (is_valid, reason).
    If invalid, the reason explains why.
    Bypassed entirely when HEXSTRIKE_UNRESTRICTED_MODE is enabled.
    """
    if config.HEXSTRIKE_UNRESTRICTED_MODE:
        return True, ""
        return False, "Empty command."

    parts = shlex.split(command_str)
    if not parts:
        return False, "Could not parse command."

    base_cmd = parts[0].lower()

    # 1. Check whitelist
    if base_cmd not in ALLOWED_COMMANDS and base_cmd != "sudo":
        return False, f"Command '{base_cmd}' is not in the allowed list."

    # 2. Check tool is installed (for local commands, not SSH)
    if "ssh" not in command_str and "sshpass" not in command_str:
        if not shutil.which(base_cmd):
            return False, f"Tool '{base_cmd}' is not installed on this system."

    # 3. SSH-specific checks
    if "sshpass" in command_str or "ssh " in command_str:
        if "sshpass" in command_str and not shutil.which("sshpass"):
            return False, "sshpass is not installed. Install with: sudo apt install sshpass"
        # Check for host key checking
        if "StrictHostKeyChecking" not in command_str:
            return False, "SSH command missing -o StrictHostKeyChecking=no (will hang on first connection)."
        # Check there's actually a command to run
        if command_str.count("'") < 2 and command_str.count('"') < 2:
            return False, "SSH command has no remote command specified (will open interactive shell and hang)."
        # Check the remote command isn't empty
        remote_cmd = _extract_ssh_command(command_str)
        if remote_cmd and remote_cmd.strip() in ("", " ", ";"):
            return False, "Remote command is empty or just a semicolon."

    # 4. Placeholder detection — reject [...] and <...> when content looks like an AI placeholder
    # Match patterns AI commonly generates instead of real values
    _ph_patterns = [
        r'\[path[-_]?to[-_][^\]]*\]',
        r'\[binary[-_][^\]]*\]',
        r'\[source[-_][^\]]*\]',
        r'\[your[-_][^\]]*\]',
        r'\[target[-_][^\]]*\]',
        r'\[exploit[-_][^\]]*\]',
        r'\[payload[-_][^\]]*\]',
        r'\[remote[-_][^\]]*\]',
        r'\[local[-_][^\]]*\]',
        r'\[filename\]',
        r'\[hostname\]',
        r'\[ipaddress\]',
        r'\[file_name\]',
        r'\[port_number\]',
        r'\[shellcode\]',
        r'<filename>',
        r'<your_ip>',
        r'<target_ip>',
        r'<remote_ip>',
        r'<local_ip>',
        r'<binary_path>',
        r'<source_file>',
        # ALL_CAPS placeholder words that look like templates, not real values
        r'\bUSER\b.*\bDOMAIN\b',
        r'\bSERVER_CHALLENGE\b',
        r'\bHMAC.MD5\b',
        r'\bNT_PROOF_STR\b',
        r'\bREST_OF_BLOB\b',
        r'\bFORMATTED_HASH\b',
        # Lowercase placeholder hash body words (NOT tshark field names)
        # "ntproofstr" and "restofblob" are never valid real data
        r'\bntproofstr\b',
        r'\brestofblob\b',
        r'\bformatted.hash\b',
        r'\bhash_data\b',
        # Colon-surrounded "challenge" works in hash context but NOT in field names
        r':challenge:',
        # "::domain" indicates hash-format (not tshark field "ntlmssp.auth.domain")
        r'::domain',
        # Placeholder MAC addresses — well-known test/invented MACs never used in real attacks
        r'00:11:22:33:44:55',
        r'ff:ff:ff:ff:ff:ff',
        r'00:00:00:00:00:00',
        # Invented monitor-mode interface — wlan0mon must be created by airmon-ng first
        r'\bwlan[0-9]mon\b',
    ]
    for _ph in _ph_patterns:
        if re.search(_ph, command_str, re.IGNORECASE):
            return False, f"Command contains placeholder. Replace with actual values (matched: '{_ph}')."

    # 5. Nmap-specific sanity
    if base_cmd == "nmap":
        if "--script=" in command_str:
            script_arg = _extract_arg(command_str, "--script=")
            if script_arg and not script_arg.startswith("/") and script_arg not in ("default", "safe", "vuln", "all"):
                return False, f"nmap --script='{script_arg}' may not be a valid script. Use --script=vuln or a known script path."
        if "TARGET" in command_str.upper() and mission_target:
            return False, "Command contains placeholder 'TARGET'. Use the actual target IP."

    # 6. Path sanity — skip existence check for creator commands (mkdir, cp, mv, touch)
    _CREATOR_CMDS = {"mkdir", "cp", "mv", "touch", "ln", "install", "dd", "tee"}
    for part in parts:
        if part.startswith("/"):
            if base_cmd in _CREATOR_CMDS:
                continue
            if not os.path.exists(part) and not part.startswith(("/challenge", "/tmp", "/var/tmp", "/home/kam")):
                return False, f"Path '{part}' does not exist on this system."

    # 6. Skill script path sanity
    if "skills/" in command_str or "/skills/" in command_str:
        script_path = None
        for p in parts:
            if "skills/" in p or "/skills/" in p:
                script_path = p
                break
        if script_path and not os.path.exists(script_path):
            return False, f"Skill script '{script_path}' not found."

    # 7. Remote vs local confusion check
    if mission_target and "challenge02.root-me.org" in str(mission_target):
        if not ("ssh" in command_str or "sshpass" in command_str):
            return False, f"Target is remote ({mission_target}) but command does not use SSH. Use sshpass to send commands to the remote host."

    return True, ""


def _extract_ssh_command(cmd: str) -> Optional[str]:
    """Extract the remote command from an SSH command string."""
    # Match content between the last pair of quotes
    for quote in ("'", '"'):
        if cmd.count(quote) >= 2:
            last_open = cmd.rfind(quote)
            if last_open > 0:
                before = cmd[last_open + 1:]
                return before
    return None


def _extract_arg(cmd: str, prefix: str) -> Optional[str]:
    """Extract a command-line argument value after a prefix like '--script='."""
    idx = cmd.find(prefix)
    if idx == -1:
        return None
    start = idx + len(prefix)
    end = cmd.find(" ", start)
    if end == -1:
        end = len(cmd)
    return cmd[start:end]
