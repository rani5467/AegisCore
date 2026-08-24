# HexStrike / CyberAI v5.1 — API Router Audit

## Mounted Routers in `backend/app/main.py`

| Router File | Endpoint Prefix | Mounted in `main.py` | Auth Enforced | Status |
| :--- | :--- | :--- | :--- | :--- |
| `auth.py` | `/api/v1/auth` | Yes | Public / Rate Limited | WORKING |
| `red_team.py` | `/api/v1/red` | Yes | JWT Bearer | WORKING |
| `blue_team.py` | `/api/v1/blue` | Yes | JWT Bearer | WORKING |
| `ai.py` | `/api/v1/ai` | Yes | JWT Bearer | WORKING |
| `soc.py` | `/api/v1/soc` | Yes | JWT Bearer | WORKING |
| `threat.py` | `/api/v1/threat` | Yes | JWT Bearer | WORKING |
| `terminal.py` | `/api/v1/terminal` | Yes | JWT Bearer | WORKING |
| `dashboard.py` | `/api/v1/dashboard` | Yes | JWT Bearer | WORKING |
| `config_router.py` | `/api/v1/config` | Yes | JWT Bearer | WORKING |
| `enterprise.py` | `/api/v1/enterprise` | Yes | JWT Bearer | WORKING |
| `attack_graph.py` | `/api/v1/graph` | Yes | JWT Bearer | WORKING |
| `soc_enterprise.py` | `/api/v1/soc-enterprise` | Yes | JWT Bearer | WORKING |
| `vuln_intel.py` | `/api/v1/vuln-intel` | Yes | JWT Bearer | WORKING |
| `notes.py` | `/api/v1/notes` | Yes | JWT Bearer | WORKING |
| `bug_bounty_api.py` | `/api/v1/bug-bounty` | Yes | JWT Bearer | WORKING |
| `ghidra.py` | `/api/v1/ghidra` | Yes | JWT Bearer | WORKING |
| `ctf_workflow_api.py` | `/api/v1/ctf` | Yes | JWT Bearer | WORKING |
| `decision_api.py` | `/api/v1/decision` | Yes | JWT Bearer | WORKING |
| `cloud_security_api.py` | `/api/v1/cloud-security` | Yes | JWT Bearer | WORKING |
| `api_security_api.py` | `/api/v1/api-security` | Yes | JWT Bearer | WORKING |
| `osint_api.py` | `/api/v1/osint` | Yes | JWT Bearer | WORKING |
| `file_upload_api.py` | `/api/v1/file-upload` | Yes | JWT Bearer | WORKING |
| `linux_pe_api.py` | `/api/v1/linux-pe` | Yes | JWT Bearer | WORKING |
| `windows_pe_api.py` | `/api/v1/windows-pe` | Yes | JWT Bearer | WORKING |
| `pivoting_api.py` | `/api/v1/pivoting` | Yes | JWT Bearer | WORKING |
| `payload_extras_api.py` | `/api/v1/payload-extras` | Yes | JWT Bearer | WORKING |
| `vuln_aggregator_api.py` | `/api/v1/vuln-aggregator` | Yes | JWT Bearer | WORKING |
| `report_gen_api.py` | `/api/v1/report-gen` | Yes | JWT Bearer | WORKING |
| `automation_api.py` | `/api/v1/automation` | Yes | JWT Bearer | WORKING |
| `collaboration_api.py` | `/api/v1/collaboration` | Yes | JWT Bearer | WORKING |
| `ad_security_api.py` | `/api/v1/ad-security` | Yes | JWT Bearer | WORKING |
| `container_security_api.py` | `/api/v1/container-security` | Yes | JWT Bearer | WORKING |
| `wireless_iot_api.py` | `/api/v1/wireless-iot` | Yes | JWT Bearer | WORKING |
| `orchestrator_api.py` | `/api/v1/orchestrator` | Yes | JWT Bearer | WORKING |
| `process_api.py` | `/api/v1/process` | Yes | JWT Bearer | WORKING |
| `strix_api.py` | `/api/v1/strix` | Yes | JWT Bearer | WORKING |

---

## Verdict
All **36 API routers** are properly defined, imported, and mounted in `backend/app/main.py`.
