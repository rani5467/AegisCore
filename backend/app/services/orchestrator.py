import json
import logging
from typing import Optional

_logger = logging.getLogger(__name__)

PHASES_MAP = {
    "phase4": {
        "name": "Ghidra RE Depth",
        "services": ["ghidra_headless_service"],
        "tools": ["run_ghidra_decompile", "run_ghidra_xrefs", "run_ghidra_rename_function", "run_ghidra_set_comment",
                  "run_ghidra_rename_variable", "run_ghidra_set_variable_type", "run_ghidra_set_prototype",
                  "run_ghidra_search_functions", "run_ghidra_list_functions", "run_ghidra_list_strings",
                  "run_ghidra_list_segments", "run_ghidra_list_imports", "run_ghidra_list_exports"],
    },
    "phase5": {
        "name": "Workflow Engines",
        "services": ["decision_engine", "bug_bounty", "ctf_workflow"],
        "tools": ["run_bug_bounty_scan", "run_bug_bounty_phase", "get_bug_bounty_phases", "get_bug_bounty_summary",
                  "run_ctf_workflow", "get_ctf_category", "get_ctf_hint", "list_ctf_categories"],
    },
    "phase6": {
        "name": "Specialized Security Suites",
        "services": ["cloud_security", "api_security", "osint_suite", "file_upload_test"],
        "tools": ["run_cloud_audit", "check_cloud_tool", "detect_cloud_provider", "list_cloud_tools",
                  "run_api_discovery", "run_api_auth_test", "run_api_fuzz", "run_graphql_scan",
                  "run_osint_lookup", "run_osint_full", "check_osint_source", "list_osint_sources", "run_crtsh_subdomains",
                  "run_file_upload_test", "prepare_upload_payloads", "list_upload_bypasses"],
    },
    "phase7": {
        "name": "Post-Exploitation & Payloads",
        "services": ["linux_pe", "windows_pe", "payload_gen", "pivoting"],
        "tools": ["run_linux_pe_suid", "run_linux_pe_kernel", "run_linux_pe_cron", "run_linux_pe_full",
                  "run_windows_pe_services", "run_windows_pe_registry", "run_windows_pe_tokens", "run_windows_privesc_checklist",
                  "generate_payload", "generate_reverse_shell_code", "generate_web_shell", "list_payload_types", "list_encoders",
                  "run_pivot_setup", "run_pivot_strategy", "list_pivot_tools"],
    },
    "phase8": {
        "name": "Automation, Reporting & Collaboration",
        "services": ["vuln_aggregator", "report_generator", "automation_engine", "collaboration"],
        "tools": ["aggregate_findings", "normalize_tool_output", "get_finding_summary",
                  "generate_report", "generate_evidence_report", "list_reports",
                  "run_workflow", "list_workflows", "create_workflow", "schedule_task", "list_scheduled_tasks", "remove_scheduled_task",
                  "share_finding", "get_shared_findings", "get_shared_finding", "update_shared_finding", "delete_shared_finding",
                  "get_collaboration_stats"],
    },
    "phase9": {
        "name": "AD, Container, Wireless & Integration",
        "services": ["ad_security", "container_security", "wireless_iot", "orchestrator"],
        "tools": ["run_ad_enum", "run_ad_attack", "list_ad_vectors", "run_bloodhound_enum",
                  "run_container_enum", "run_docker_escape_check", "run_k8s_audit", "list_container_escape_techniques", "list_container_tools",
                  "run_wifi_scan", "run_bt_scan", "run_firmware_analysis", "list_wireless_tools", "list_firmware_tools",
                  "run_full_assessment"],
    },
}

PARTICIPANT_ROLES = {
    "recon": {"description": "Discovers targets, subdomains, open ports, services", "tools": ["run_nmap", "run_subfinder", "run_httpx", "run_gobuster", "run_amass"]},
    "vuln_scan": {"description": "Scans for web and network vulnerabilities", "tools": ["run_nuclei", "run_nikto", "run_sqlmap", "run_wpscan", "run_whatweb"]},
    "exploit": {"description": "Searches for and runs exploits", "tools": ["run_searchsploit", "run_metasploit", "generate_exploit"]},
    "post_exploit": {"description": "Privilege escalation and lateral movement", "tools": ["run_linux_pe_suid", "run_linux_pe_kernel", "run_windows_pe_services", "run_linux_pe_full"]},
    "cloud": {"description": "Cloud infrastructure security assessment", "tools": ["run_cloud_audit", "detect_cloud_provider", "run_crtsh_subdomains"]},
    "osint": {"description": "Open-source intelligence gathering", "tools": ["run_osint_lookup", "run_osint_full", "run_crtsh_subdomains"]},
}


class AssessmentOrchestrator:
    def __init__(self):
        self.phases = PHASES_MAP
        self.roles = PARTICIPANT_ROLES

    def get_phase_summary(self, phase_id: str) -> dict | None:
        return self.phases.get(phase_id)

    def list_all_phases(self) -> dict:
        return {k: {"name": v["name"], "tool_count": len(v["tools"]), "service_count": len(v["services"])} for k, v in self.phases.items()}

    def build_assessment_plan(self, target: str, focus: str = "web") -> dict:
        plan = {
            "target": target,
            "focus": focus,
            "phases": [],
            "estimated_duration": "30-60 minutes",
        }
        if focus == "web":
            plan["phases"] = [
                {"phase": "phase5", "workflow": "web_vuln_scan", "tools": PARTICIPANT_ROLES["recon"]["tools"] + PARTICIPANT_ROLES["vuln_scan"]["tools"]},
                {"phase": "phase6", "services": ["api_security", "file_upload_test"]},
                {"phase": "phase8", "step": "generate_report"},
            ]
        elif focus == "network":
            plan["phases"] = [
                {"phase": "phase5", "workflow": "full_recon"},
                {"phase": "phase6", "services": ["cloud_security"]},
                {"phase": "phase7", "services": ["pivoting"]},
                {"phase": "phase8", "step": "generate_report"},
            ]
        elif focus == "full":
            plan["phases"] = [
                {"phase": "phase5", "workflow": "full_recon"},
                {"phase": "phase5", "workflow": "web_vuln_scan"},
                {"phase": "phase6", "services": ["cloud_security", "api_security", "osint_suite", "file_upload_test"]},
                {"phase": "phase7", "services": ["linux_pe", "payload_gen", "pivoting"]},
                {"phase": "phase9", "services": ["ad_security", "container_security"]},
                {"phase": "phase8", "step": "generate_report", "collaboration": True},
            ]
        elif focus == "ad":
            plan["phases"] = [
                {"phase": "phase9", "services": ["ad_security"]},
                {"phase": "phase7", "services": ["linux_pe", "pivoting"]},
                {"phase": "phase5", "workflow": "full_pentest"},
                {"phase": "phase8", "step": "generate_report"},
            ]
        elif focus == "ctf":
            plan["phases"] = [
                {"phase": "phase4", "services": ["ghidra_headless_service"]},
                {"phase": "phase5", "workflow": "ctf_workflow"},
                {"phase": "phase5", "workflow": "linux_pe"},
                {"phase": "phase7", "services": ["payload_gen"]},
            ]
        return plan


_orchestrator = AssessmentOrchestrator()


async def run_full_assessment(target: str, focus: str = "web") -> str:
    plan = _orchestrator.build_assessment_plan(target, focus)
    return json.dumps({
        "orchestrator": "HexStrike CyberAI v4.1",
        "plan": plan,
        "note": "This is a plan. Run individual MCP tools to execute each phase. Use run_workflow for automated workflow steps.",
        "quick_start_commands": [
            f"run_nmap(target='{target}')",
            f"run_httpx(target='{target}')",
            f"run_nuclei(target='{target}')",
            f"run_bug_bounty_scan(target='{target}')",
        ],
    }, indent=2)


def list_all_phases() -> str:
    return json.dumps(_orchestrator.list_all_phases(), indent=2)


def get_phase_detail(phase_id: str) -> str:
    phase = _orchestrator.get_phase_summary(phase_id)
    if not phase:
        return json.dumps({"error": f"Unknown phase: {phase_id}", "available": list(PHASES_MAP.keys())})
    return json.dumps(phase, indent=2)


def get_assessment_plan(target: str, focus: str = "web") -> str:
    plan = _orchestrator.build_assessment_plan(target, focus)
    return json.dumps(plan, indent=2)


def list_participant_roles() -> str:
    return json.dumps(PARTICIPANT_ROLES, indent=2)
