"""Multi-domain verification script for AegisCore non-web capabilities.

Executes live validation across 6 core non-web domains:
1. Binary Vulnerability Triage & Reverse Engineering (Ghidra, rizin, checksec)
2. Host Privilege Escalation (Linux PE, SUID, Capabilities, Kernel vectors)
3. Network Reconnaissance & Raw Socket Interaction (Nmap 7 profiles, TCP banner)
4. Active Directory & Enterprise Infrastructure (ASREPRoast, Kerberoast, DCSync)
5. Cloud & Container Security (Provider detection, Docker escape vectors, Trivy)
6. Blue Team & SOC Automation (Log analysis, Suricata NIDS rules, quarantine)
"""

import sys
import os
import json
import asyncio
import subprocess
from pathlib import Path

# Ensure backend is on sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.services.linux_pe import LinuxPEScanner, run_linux_pe_suid
from app.services.ghidra_headless_service import GhidraHeadlessService
from app.services.ad_security import ADSecurityManager, AD_ATTACK_VECTORS
from app.services.cloud_security import CloudSecurityManager, detect_cloud_provider
from app.services.container_security import ContainerSecurityManager, DOCKER_ESCAPE_TECHNIQUES
from app.services.tcp_interact_service import tcp_request, tcp_hex, hexdump
from app.core.exec_gate import validate_exec_request, ExecRequest
from app.api.red_team import NMAP_PROFILES, parse_nmap_ports
from app.api.blue_team import ALERT_RULES


def test_domain_1_binary_audit_and_re():
    print("\n" + "=" * 60)
    print("[+] DOMAIN 1: Binary Vulnerability Triage & Reverse Engineering")
    print("=" * 60)
    
    # 1. Check Ghidra / binutils service status
    service = GhidraHeadlessService("/usr/share/ghidra")
    status = service.get_status()
    print(f"[*] RE Engine Status: {status.get('status')}, Engine: {status.get('engine')}")
    print(f"[*] Binutils Available: {status.get('binutils_available')}, Tools: {status.get('tools')}")
    assert status.get("binutils_available") is True, "Binutils tools missing"

    # 2. Compile test binary with known symbols and flag
    sample_c = "/tmp/test_domain1_sample.c"
    sample_elf = "/tmp/test_domain1_sample.elf"
    with open(sample_c, "w") as f:
        f.write("""
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

const char *flag = "FLAG{binary_domain_verified}";

int verify_pin(const char *pin) {
    if (strcmp(pin, "8492") == 0) return 1;
    return 0;
}

void trigger_overflow(char *input) {
    char buf[32];
    strcpy(buf, input);
    printf("Buffer: %s\\n", buf);
}

int main(int argc, char **argv) {
    if (argc > 1 && verify_pin(argv[1])) {
        printf("Success: %s\\n", flag);
        trigger_overflow(argv[1]);
        return 0;
    }
    return 1;
}
""")
    subprocess.run(["gcc", "-O0", "-fno-stack-protector", "-no-pie", sample_c, "-o", sample_elf], check=True)
    
    # 3. Analyze binary with Ghidra service
    funcs_json = service.list_functions(sample_elf)
    funcs = json.loads(funcs_json) if isinstance(funcs_json, str) else funcs_json
    func_names = [f["name"] for f in funcs]
    print(f"[*] Detected Functions ({len(funcs)}): {func_names}")
    assert "verify_pin" in func_names, "verify_pin not found"
    assert "trigger_overflow" in func_names, "trigger_overflow not found"
    assert "main" in func_names, "main not found"

    # 4. Disassemble function
    disasm = service.disassemble_function(sample_elf, "verify_pin")
    print(f"[*] Disassembled verify_pin: {len(disasm)} instructions")
    assert len(disasm) > 0, "No instructions disassembled"

    # 5. Extract strings
    strings = service.list_strings(sample_elf)
    if isinstance(strings, str):
        strings = json.loads(strings)
    str_vals = [s["value"] for s in strings]
    print(f"[*] Extracted Strings ({len(strings)}): Found flag? {'FLAG{binary_domain_verified}' in str_vals}")
    assert any("FLAG{binary_domain_verified}" in s for s in str_vals), "Flag string missing"

    # 6. Run automated vulnerability triage script
    triage_script = Path(__file__).resolve().parents[2] / "scripts" / "re_vulnerability_triage.py"
    if not triage_script.exists():
        triage_script = Path(__file__).resolve().parents[1] / "scripts" / "re_vulnerability_triage.py"
    triage_proc = subprocess.run(
        ["python3", str(triage_script), sample_elf, "--json"],
        capture_output=True, text=True, check=True
    )
    triage_data = json.loads(triage_proc.stdout)
    print(f"[*] Binary Mitigations: Canary={triage_data['mitigations']['canary']}, NX={triage_data['mitigations']['nx']}, PIE={triage_data['mitigations']['pie']}")
    print(f"[*] Dangerous Sinks Detected: {list(triage_data.get('sinks', {}).keys())}")
    assert "CWE-120/CWE-676: Classic Buffer Overflow (Unbounded Copy/Input)" in triage_data.get("sinks", {})

    print("[✓] DOMAIN 1 VERIFICATION PASSED: Full Binary Analysis & RE Engine Active.")


def test_domain_2_linux_privilege_escalation():
    print("\n" + "=" * 60)
    print("[+] DOMAIN 2: Host Privilege Escalation (Linux PE)")
    print("=" * 60)

    # 1. Run live SUID audit
    suid_res = asyncio.run(run_linux_pe_suid())
    data = json.loads(suid_res)
    suid_bins = data.get("suid_binaries", [])
    sgid_bins = data.get("sgid_binaries", [])
    print(f"[*] Audited System SUID Binaries: {len(suid_bins)} discovered")
    print(f"[*] Audited System SGID Binaries: {len(sgid_bins)} discovered")
    print(f"[*] Sample SUIDs: {suid_bins[:5]}")
    assert len(suid_bins) > 0, "SUID scan returned 0 binaries"

    # 2. Validate PE Scanner command vectors
    scanner = LinuxPEScanner("127.0.0.1")
    kernel_cmds = scanner.generate_kernel_commands()
    caps_cmds = scanner.generate_capabilities_commands()
    etc_cmds = scanner.generate_writable_etc_commands()
    cron_cmds = scanner.generate_cron_commands()
    sudo_cmds = scanner.generate_sudo_commands()

    print(f"[*] Linux PE Vectors Configured:")
    print(f"    - Kernel Version Checks: {len(kernel_cmds)} vectors")
    print(f"    - Capabilities Checks:   {len(caps_cmds)} vectors")
    print(f"    - Writable Config Checks:{len(etc_cmds)} vectors")
    print(f"    - Crontab Checks:        {len(cron_cmds)} vectors")
    print(f"    - Sudo Privileges Checks:{len(sudo_cmds)} vectors")

    assert any("uname -r" in c for c in kernel_cmds)
    assert any("cap_sys_admin" in c for c in caps_cmds)
    assert any("/etc/passwd" in c for c in etc_cmds)

    print("[✓] DOMAIN 2 VERIFICATION PASSED: Linux PE Auditing Engine Active.")


def test_domain_3_network_recon_and_sockets():
    print("\n" + "=" * 60)
    print("[+] DOMAIN 3: Network Reconnaissance & Raw Sockets")
    print("=" * 60)

    # 1. Validate all 7 Nmap profiles pass execution gate
    print(f"[*] Validating {len(NMAP_PROFILES)} Nmap scan profiles against Execution Gate:")
    for name, cmd in NMAP_PROFILES.items():
        req = ExecRequest(
            argv=cmd + ["127.0.0.1", "-oX", "-"],
            user="test_admin",
            source="recon",
            target="127.0.0.1"
        )
        validated = validate_exec_request(req)
        print(f"    [OK] Profile '{name}': {validated.argv[:4]}...")
        assert validated.tool == "nmap"

    # 2. Test port list parsers (both XML and raw plaintext)
    from app.api.red_team import parse_nmap_xml
    xml_sample = """<nmaprun><host><ports>
        <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" version="OpenSSH 8.9"/></port>
        <port protocol="tcp" portid="80"><state state="open"/><service name="http" version="nginx 1.18"/></port>
        <port protocol="tcp" portid="3000"><state state="open"/><service name="http" version="Node.js"/></port>
    </ports></host></nmaprun>"""
    ports_from_xml, vulns = parse_nmap_xml(xml_sample)
    xml_port_ids = [p["port"] for p in ports_from_xml]
    print(f"[*] Parsed Ports from XML: {xml_port_ids}")
    assert 22 in xml_port_ids and 80 in xml_port_ids and 3000 in xml_port_ids

    text_sample = "22/tcp   open  ssh      OpenSSH 8.9\n80/tcp   open  http     nginx 1.18\n3000/tcp open  ppp      Node.js"
    ports_from_text = parse_nmap_ports(text_sample)
    text_port_ids = [p["port"] for p in ports_from_text]
    print(f"[*] Parsed Ports from Text: {text_port_ids}")
    assert 22 in text_port_ids and 80 in text_port_ids and 3000 in text_port_ids

    # 3. Test Native Async TCP loopback interaction
    print("[*] Testing live socket TCP banner grab on port 8005 (uvicorn) & 3000 (juice-shop)...")
    loopback_res = asyncio.run(tcp_request("127.0.0.1", 3000, "HEAD / HTTP/1.0\r\n\r\n", timeout=3.0))
    print(f"[*] Socket Response received: {loopback_res.get('bytes')} bytes")
    print(f"[*] Banner snippet: {loopback_res.get('output', '').splitlines()[0]}")
    assert loopback_res.get("bytes", 0) > 0, "Failed to connect to loopback socket"

    # 4. Test hexdump format
    dump = hexdump(b"Antigravity Security Framework Hex Dump Test \x00\x01\x02\x03\xff")
    print(f"[*] Hexdump generation check:\n{dump}")
    assert "|Antigravity Secu|" in dump

    print("[✓] DOMAIN 3 VERIFICATION PASSED: Network Recon & Sockets Engine Active.")


def test_domain_4_active_directory_red_teaming():
    print("\n" + "=" * 60)
    print("[+] DOMAIN 4: Active Directory & Enterprise Red Teaming")
    print("=" * 60)

    mgr = ADSecurityManager(domain="corp.production.local", dc_ip="10.10.10.200", username="svc_backup")
    print(f"[*] Supported AD Attack Vectors ({len(AD_ATTACK_VECTORS)}):")
    for vec, data in AD_ATTACK_VECTORS.items():
        print(f"    - {vec:<18}: {data['name']} ({data['description'][:50]}...)")

    # 1. AS-REP Roasting vector
    asrep_cmds = mgr.generate_attack_commands("asrep_roast")
    print(f"[*] Compiled AS-REP Roasting command: {asrep_cmds}")
    assert any("impacket-GetNPUsers" in c and "10.10.10.200" in c for c in asrep_cmds)

    # 2. Kerberoasting vector
    kerb_cmds = mgr.generate_attack_commands("kerberoast")
    print(f"[*] Compiled Kerberoasting command: {kerb_cmds}")
    assert any("impacket-GetUserSPNs" in c and "10.10.10.200" in c for c in kerb_cmds)

    # 3. DCSync replication vector
    dcsync_cmds = mgr.generate_attack_commands("dcsync")
    print(f"[*] Compiled DCSync command: {dcsync_cmds}")
    assert any("impacket-secretsdump" in c and "corp.production.local/svc_backup@10.10.10.200" in c for c in dcsync_cmds)

    # 4. Golden Ticket attack vector
    golden_cmds = mgr.generate_attack_commands("golden_ticket")
    print(f"[*] Compiled Golden Ticket command: {golden_cmds[0]}")
    assert any("impacket-ticketer" in c for c in golden_cmds)

    # 5. BloodHound & LDAP Enumeration
    enum_cmds = mgr.generate_enum_commands()
    print(f"[*] Compiled AD Enum commands: {enum_cmds}")
    assert any("ldapsearch" in c for c in enum_cmds)

    print("[✓] DOMAIN 4 VERIFICATION PASSED: Active Directory Engine Active.")


def test_domain_5_cloud_and_container_security():
    print("\n" + "=" * 60)
    print("[+] DOMAIN 5: Cloud & Container Security")
    print("=" * 60)

    # 1. Cloud Provider Detection
    aws_det = detect_cloud_provider("mybucket.s3.amazonaws.com")
    azure_det = detect_cloud_provider("app.azurewebsites.net")
    gcp_det = detect_cloud_provider("storage.googleapis.com")
    do_det = detect_cloud_provider("fra1.digitaloceanspaces.com")
    print(f"[*] Cloud Provider Fingerprinting: AWS={aws_det}, Azure={azure_det}, GCP={gcp_det}, DO={do_det}")
    assert aws_det == "aws" and azure_det == "azure" and gcp_det == "gcp" and do_det == "digitalocean"

    # 2. Cloud Security Manager Tooling Check
    cloud_mgr = CloudSecurityManager()
    avail = cloud_mgr.get_available()
    print(f"[*] Cloud Tools Monitored ({len(avail)}): {list(avail.keys())}")
    trivy_status = cloud_mgr.check_tool("trivy")
    print(f"[*] Trivy Availability: {trivy_status.get('installed')}")
    assert trivy_status.get("installed") is True, "Trivy should be installed"

    # 3. Container Security Manager
    cont_mgr = ContainerSecurityManager()
    print(f"[*] Container Tools Monitored: {cont_mgr.available}")
    assert cont_mgr.available.get("docker") is True, "Docker CLI should be available"

    # 4. Docker Escape Techniques Audit
    print(f"[*] Monitored Docker Escape Techniques ({len(DOCKER_ESCAPE_TECHNIQUES)}):")
    for esc in DOCKER_ESCAPE_TECHNIQUES:
        print(f"    - {esc['name']:<22}: {esc['description']}")
    escape_checks = cont_mgr.generate_docker_escape_check()
    print(f"[*] Compiled Container Escape Audit Commands ({len(escape_checks)}): {escape_checks[:2]}")
    assert any("docker.sock" in c for c in escape_checks)
    assert any("capsh" in c for c in escape_checks)

    print("[✓] DOMAIN 5 VERIFICATION PASSED: Cloud & Container Engine Active.")


def test_domain_6_blue_team_and_soc_automation():
    print("\n" + "=" * 60)
    print("[+] DOMAIN 6: Blue Team & SOC Automation")
    print("=" * 60)

    # 1. Log Analysis Engine against simulated attacks
    import re
    log_samples = [
        ("Failed password for root from 192.168.1.50 port 44821 ssh2", "brute_force", "high"),
        ("GET /api/users?id=1%20UNION%20SELECT%20username,password%20FROM%20users HTTP/1.1", "sqli", "critical"),
        ("POST /upload HTTP/1.1 ../../etc/shadow", "path_traversal", "critical"),
        ("GET /search?q=test;%20/bin/sh%20-i HTTP/1.1", "command_injection", "critical"),
    ]

    print("[*] Evaluating Blue Team Log Analysis Engine:")
    for log, expected_type, expected_sev in log_samples:
        matched = [r for r in ALERT_RULES if re.search(r["pattern"], log, re.IGNORECASE)]
        assert len(matched) > 0, f"No rule matched for log: {log}"
        match_type = matched[0]["type"]
        match_sev = matched[0]["severity"]
        auto_action = matched[0]["auto_action"]
        print(f"    [MATCH] Type='{match_type}' Sev='{match_sev}' Action='{auto_action}' | Log: {log[:60]}...")
        assert match_type == expected_type, f"Expected {expected_type}, got {match_type}"
        assert match_sev == expected_sev, f"Expected {expected_sev}, got {match_sev}"

    # 2. Automated Suricata NIDS Rule Compilation
    from app.api.blue_team import generate_suricata_rule
    class MockUser:
        username = "soc_analyst"
    rule_sqli = asyncio.run(generate_suricata_rule({"type": "sqli", "target": "10.0.0.5"}, user=MockUser()))
    rule_scan = asyncio.run(generate_suricata_rule({"type": "scan", "target": "10.0.0.5"}, user=MockUser()))
    print(f"[*] Generated Suricata SQLi Rule: {rule_sqli['rule']}")
    print(f"[*] Generated Suricata Scan Rule: {rule_scan['rule']}")
    assert "UNION SELECT" in rule_sqli["rule"]
    assert "Port Scan Detected" in rule_scan["rule"]

    print("[✓] DOMAIN 6 VERIFICATION PASSED: Blue Team & SOC Automation Engine Active.")


def main():
    print("=" * 70)
    print("AEGISCORE MULTI-DOMAIN CYBERSECURITY CAPABILITY VERIFICATION")
    print("=" * 70)
    
    test_domain_1_binary_audit_and_re()
    test_domain_2_linux_privilege_escalation()
    test_domain_3_network_recon_and_sockets()
    test_domain_4_active_directory_red_teaming()
    test_domain_5_cloud_and_container_security()
    test_domain_6_blue_team_and_soc_automation()

    print("\n" + "=" * 70)
    print("ALL 6 NON-WEB CYBERSECURITY DOMAINS SYSTEMATICALLY VERIFIED (100% PASS)")
    print("=" * 70)


if __name__ == "__main__":
    main()
