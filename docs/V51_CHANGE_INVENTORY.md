# HexStrike / CyberAI v5.1 — Change Inventory

## Overview
This document catalogs every addition, modification, rename, and deletion in the repository between **v5.0** baseline (`ac8ea29`) and **v5.1** (`32409c3` & current working tree).

---

## Classified Changes

| Module / Component | Classification | Path / Description | Status |
| :--- | :--- | :--- | :--- |
| **Ghidra Router** | CAPABILITY | `backend/app/api/ghidra.py` | Mounted & Connected |
| **CTF Workflow Router** | CAPABILITY | `backend/app/api/ctf_workflow_api.py` | Mounted & Connected |
| **AD Security Router** | CAPABILITY | `backend/app/api/ad_security_api.py` | Mounted & Connected |
| **Process API** | CAPABILITY | `backend/app/api/process_api.py` | Mounted & Connected |
| **Strix API** | CAPABILITY | `backend/app/api/strix_api.py` | Mounted & Connected |
| **Decision API** | CAPABILITY | `backend/app/api/decision_api.py` | Mounted & Connected |
| **Cloud Security Router** | CAPABILITY | `backend/app/api/cloud_security_api.py` | Mounted & Connected |
| **Container Security Router** | CAPABILITY | `backend/app/api/container_security_api.py` | Mounted & Connected |
| **API Security Router** | CAPABILITY | `backend/app/api/api_security_api.py` | Mounted & Connected |
| **OSINT Suite Router** | CAPABILITY | `backend/app/api/osint_api.py` | Mounted & Connected |
| **File Upload Testing Router** | CAPABILITY | `backend/app/api/file_upload_api.py` | Mounted & Connected |
| **Linux PE Router** | CAPABILITY | `backend/app/api/linux_pe_api.py` | Mounted & Connected |
| **Windows PE Router** | CAPABILITY | `backend/app/api/windows_pe_api.py` | Mounted & Connected |
| **Pivoting Router** | CAPABILITY | `backend/app/api/pivoting_api.py` | Mounted & Connected |
| **Payload Extras Router** | CAPABILITY | `backend/app/api/payload_extras_api.py` | Mounted & Connected |
| **Vuln Aggregator Router** | CAPABILITY | `backend/app/api/vuln_aggregator_api.py` | Mounted & Connected |
| **Report Gen Router** | CAPABILITY | `backend/app/api/report_gen_api.py` | Mounted & Connected |
| **Automation API** | CAPABILITY | `backend/app/api/automation_api.py` | Mounted & Connected |
| **Collaboration API** | CAPABILITY | `backend/app/api/collaboration_api.py` | Mounted & Connected |
| **Wireless & IoT Router** | CAPABILITY | `backend/app/api/wireless_iot_api.py` | Mounted & Connected |
| **Orchestrator Router** | CAPABILITY | `backend/app/api/orchestrator_api.py` | Mounted & Connected |
| **Notes Router** | CAPABILITY | `backend/app/api/notes.py` | Mounted & Connected |
| **Bug Bounty Router** | CAPABILITY | `backend/app/api/bug_bounty_api.py` | Mounted & Connected |
| **SOC Enterprise Router** | CAPABILITY | `backend/app/api/soc_enterprise.py` | Mounted & Connected |
| **Vulnerability Intel Router**| CAPABILITY | `backend/app/api/vuln_intel.py` | Mounted & Connected |
| **Attack Graph Router** | CAPABILITY | `backend/app/api/attack_graph.py` | Mounted & Connected |
| **GhidraView Component** | UI | `cyberai-frontend/src/components/GhidraView.tsx` | Rendered & Connected |
| **ADSecurity Component** | UI | `cyberai-frontend/src/components/ADSecurity.tsx` | Rendered & Connected |
| **CTFWorkflow Component** | UI | `cyberai-frontend/src/components/CTFWorkflow.tsx` | Rendered & Connected |
| **DecisionEngine Component** | UI | `cyberai-frontend/src/components/DecisionEngine.tsx` | Rendered & Connected |
| **ProcessManager Component** | UI | `cyberai-frontend/src/components/ProcessManager.tsx` | Rendered & Connected |
| **StrixTools Component** | UI | `cyberai-frontend/src/components/StrixTools.tsx` | Rendered & Connected |
| **AutomationEngine Component**| UI | `cyberai-frontend/src/components/AutomationEngine.tsx` | Rendered & Connected |
| **Collaboration Component** | UI | `cyberai-frontend/src/components/Collaboration.tsx` | Rendered & Connected |
| **IncidentManager Component** | UI | `cyberai-frontend/src/components/IncidentManager.tsx` | Rendered & Connected |
| **PayloadGen Component** | UI | `cyberai-frontend/src/components/PayloadGen.tsx` | Rendered & Connected |
| **Pivoting Component** | UI | `cyberai-frontend/src/components/Pivoting.tsx` | Rendered & Connected |
| **Recon Component** | UI | `cyberai-frontend/src/components/Recon.tsx` | Rendered & Connected |
| **ToolLibrary Component** | UI | `cyberai-frontend/src/components/ToolLibrary.tsx` | Rendered & Connected |
| **Terminal Component** | UI | `cyberai-frontend/src/components/Terminal.tsx` | Rendered & Connected |
| **Skill Scripts (1,039)** | CAPABILITY | `backend/app/skills/*` | Indexed by `skills_loader.py` |
| **FastMCP Bridge** | INTEGRATION | `backend/app/services/mcp_bridge.py` | Mounted at `/mcp` |
| **OpenCode Proxy** | INTEGRATION | `backend/app/services/opencode_agent.py` | Internal HTTP proxy on 4096 |
| **LiteLLM Provider Router**| INTEGRATION | `backend/app/services/provider_router.py` | Fallback queue management |
| **ChromaDB Vector Store** | CORE | `backend/app/nexus/memory.py` | Vector retrieval & technique memory |
