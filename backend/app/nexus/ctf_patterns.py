"""
Prompt library for common CTF challenge patterns.
Injected into the planner when the goal matches a known vulnerability type.
"""

PATTERNS = {
    "buffer_overflow": {
        "detect": ["overflow", "buffer", "fgets", "strcpy", "gets", "stack"],
        "prompt": (
            "This is a buffer overflow challenge. Common approach:\n"
            "1. Identify the buffer size and what can be overwritten (return address, adjacent variables)\n"
            "2. If the binary has source available, read it to find the exact overflow offset\n"
            "3. For simple variable overwrite: fill buffer with padding + target value in little-endian\n"
            "4. If spawning a shell via system()/execve: pipe both overflow AND command together\n"
            "5. `python3 -c 'import sys; sys.stdout.buffer.write(b\"A\"*OFFSET + b\"\\xef\\xbe\\xad\\xde\" + b\"\\ncat .passwd\\n\")'`\n"
        ),
    },
    "heap_overflow": {
        "detect": ["heap", "malloc", "free", "use after free", "uaf"],
        "prompt": (
            "This appears to be a heap exploitation challenge. Common approach:\n"
            "1. Read the source code to understand heap allocation patterns\n"
            "2. Identify if malloc/free sizes are user-controlled\n"
            "3. Check if there's a use-after-free or double-free vulnerability\n"
            "4. For basic heap overflow: overflow past the allocated chunk into adjacent structures\n"
            "5. The checkArg() filter may block shell metacharacters — use heap overflow to bypass\n"
        ),
    },
    "format_string": {
        "detect": ["format", "printf", "sprintf", "%s", "%x", "%n"],
        "prompt": (
            "This is a format string vulnerability. Common approach:\n"
            "1. Pass %x or %p to leak stack values\n"
            "2. Use %n to write to arbitrary memory addresses\n"
            "3. Chain leaks to find the offset where your input appears on the stack\n"
            "4. Use this to overwrite GOT entries or return addresses\n"
        ),
    },
    "race_condition": {
        "detect": ["race", "thread", "mutex", "lock", "concurrent", "signal", "time-of-check"],
        "prompt": (
            "This is a race condition challenge. Common approach:\n"
            "1. Identify the shared resource and the time-of-check vs time-of-use window\n"
            "2. Send multiple concurrent requests to trigger the race\n"
            "3. Use a loop: `for i in range(100): send_request()` to win the race\n"
            "4. The TOCTOU vulnerability is between the check and the use of the resource\n"
        ),
    },
    "sudo_misconfiguration": {
        "detect": ["sudo", "privilege escalation", "sudoers", "sudo -l"],
        "prompt": (
            "This is a sudo privilege escalation challenge. Common approach:\n"
            "1. Run `sudo -l` to list allowed commands — check for wildcards (*) or specific binaries\n"
            "2. If `sudo -l` prompts for a password, use `sudo -S -l` (never embed passwords in commands — AegisCore provides sudo credentials out-of-band)\n"
            "3. Check GTFOBins (gtfobins.github.io) for the allowed command's escape sequence\n"
            "4. For wildcard paths like `/bin/cat /path/*`: try path traversal (`../`) to read files outside the dir — sudo's * glob often matches `/`\n"
            "5. For Python scripts executed via sudo: `sudo python3 -c 'import os; os.system(\"/bin/sh\")'`\n"
            "6. For specific binaries: check if they have shell escape options (e.g., `--interactive`, `!`)\n"
            "7. General sudo flag: `sudo -u TARGET_USER COMMAND` to run as another user\n"
            "8. If the SSH connection lacks a TTY, run `sudo -S COMMAND` so credentials travel out-of-band over SSH stdin\n"
        ),
    },
    "ret2libc": {
        "detect": ["ret2libc", "return-to-libc", "nx enabled", "aslr"],
        "prompt": (
            "This is a return-to-libc challenge (NX/ASLR enabled). Common approach:\n"
            "1. Leak a libc address using a format string or info leak\n"
            "2. Calculate the base address of libc using the leak\n"
            "3. Find system(), exit(), and '/bin/sh' offsets in the remote libc\n"
            "4. Craft ROP chain: padding + system_plt + exit_got + addr_of_binsh\n"
        ),
    },
    "integer_overflow": {
        "detect": ["integer overflow", "int overflow", "unsigned"],
        "prompt": (
            "This is an integer overflow challenge. Common approach:\n"
            "1. Look for arithmetic operations on user-controlled values\n"
            "2. Identify if the result is used for memory allocation (malloc with 0 or small size)\n"
            "3. Trigger the overflow by providing boundary values\n"
            "4. The wrapped value should be small enough to bypass checks but cause large allocation\n"
        ),
    },
    "ntlm_authentication": {
        "detect": ["ntlm", "ntlmv2", "netntlm", "smb", "hash", "authentification", "pcap", ".pcap", ".pcapng", "john.doe", "catcorp"],
        "prompt": (
            "This is an NTLM authentication hash extraction challenge. Approach:\n"
            "1. Locate the pcap file using run_find in common directories (Downloads, /tmp, /home)\n"
            "2. Use run_file to verify it's a pcap file\n"
            "3. Use run_tshark with display_filter='ntlmssp' to find NTLM authentication packets\n"
            "4. Extract the server challenge from NTLMSSP_CHALLENGE (field: NTLM Server Challenge)\n"
            "5. Extract the full NTLMv2 response from NTLMSSP_AUTH (field: ntlmssp.ntlmv2_response)\n"
            "6. Format the hash for hashcat mode 5600: username::domain:server_challenge:NTProofStr:rest_of_ntlmv2_response\n"
            "7. Crack with: hashcat -m 5600 hash.txt /usr/share/wordlists/rockyou.txt --force\n"
            "8. The flag format is RM{userPrincipalName:password} where userPrincipalName is user@domain or domain\\user\n"
        ),
    },
    "pcap_forensics": {
        "detect": ["pcap", "pcapng", "packet capture", "wireshark", "tshark", ".pcap"],
        "prompt": (
            "This is a packet capture analysis challenge. Approach:\n"
            "1. Find the pcap file with run_find\n"
            "2. List protocols in the pcap with run_tshark (no filter to see all packets)\n"
            "3. Look for interesting protocols: HTTP, NTLMSSP, FTP, SMB, etc.\n"
            "4. Extract credentials or interesting data\n"
        ),
    },
    "hash_cracking": {
        "detect": ["hash", "crack", "password", "hashcat", "john", "md5", "sha", "bcrypt", "ntlm", "netntlm"],
        "prompt": (
            "This is a hash cracking challenge. Approach:\n"
            "1. Identify the hash type (MD5, SHA1, SHA256, bcrypt, NTLM, NTLMv2)\n"
            "2. Use run_hashcat with the correct mode:\n"
            "   - NTLMv2: -m 5600\n"
            "   - NTLM: -m 1000\n"
            "   - MD5: -m 0\n"
            "   - SHA1: -m 100\n"
            "   - SHA256: -m 1400\n"
            "   - bcrypt: -m 3200\n"
            "3. Use a wordlist: /usr/share/wordlists/rockyou.txt\n"
            "4. Check results with: hashcat -m <mode> hash.txt --show\n"
            "5. Format the answer as required by the challenge\n"
        ),
    },
    "file_based_ctf": {
        "detect": ["root-me", "rootme", "hackthebox", "htb", "tryhackme", "thm", "ctf", "challenge", "fichier", "file.*exist", "download", "nxs", "nxshield"],
        "prompt": (
            "This is a file-based CTF challenge. The challenge file is on the LOCAL filesystem, not a remote host.\n"
            "DO NOT scan localhost with nmap. Instead:\n"
            "1. FIRST: List Downloads: `ls -la /home/kam/Downloads/` — files may already be extracted there\n"
            "2. Find challenge files: `find /home/kam/Downloads -iname \"*ch33*\" -o -iname \"*.zip\" -o -iname \"*.pcap*\"`\n"
            "3. Use `strings` on binaries to find hardcoded strings, NOT Ghidra (analyze_binary_headless is NOT a valid command)\n"
            "4. For pcap analysis use `tshark` directly (not `run_tshark`, but BOTH work)\n"
            "5. Extract images from pcap: `tshark -r file.pcapng -Y \"frame contains JFIF\" -T fields -e data.data | xxd -r -p > image.jpg`\n"
            "6. Use `objdump`, `readelf`, `strings` for binary reverse engineering instead of Ghidra\n"
            "7. To extract zip files: `unzip file.zip -d /tmp/output_dir` (unzip IS now allowed)\n"
        ),
    },
}


def detect_pattern(goal: str) -> str:
    """Detect the vulnerability type from the goal text."""
    goal_lower = goal.lower()
    for pattern_name, pattern_data in PATTERNS.items():
        if any(kw in goal_lower for kw in pattern_data["detect"]):
            return pattern_name
    return ""


def get_pattern_prompt(goal: str) -> str:
    """Return a prompt for the detected vulnerability type."""
    pattern = detect_pattern(goal)
    if pattern and pattern in PATTERNS:
        return PATTERNS[pattern]["prompt"]
    return ""
