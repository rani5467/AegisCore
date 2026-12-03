# AegisCore Phase 5 Test-to-Control Verification Matrix

> **Authoritative Verification & Traceability Matrix**  
> *Last Verified*: 2026-10-20  
> *Scope*: Synthesis, Reporting, Persistence, Execution Isolation, and Operational Readiness  
> *Evidence Standards*: **Source Verified**, **Test Verified**, **Partially Verified**, **Documentation Only**, **Unresolved**

---

## 1. Traceability Matrix

| Control ID | Control Requirement | Source Implementation | Relevant Test Suite | Verification Performed | Verification Result | Evidence Classification |
| :---: | :--- | :--- | :--- | :--- | :---: | :---: |
| **SYN-01** | Observations never transition directly to CONFIRMED | [`synthesis.py#L47-L64`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/synthesis.py#L47-L64) | `test_p4c_validation_priority.py` | Verified service/exposure findings stay SUSPECTED regardless of tool count | **PASS** | **Test Verified** |
| **SYN-02** | Negative evidence exclusion from finding creation | [`synthesis.py#L238-L268`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/synthesis.py#L238-L268) | `test_p5c_evidence_truth.py` | Polarity check drops negative assertions and soft 404s | **PASS** | **Test Verified** |
| **SYN-03** | Cryptographic HMAC signature required for confirmation | [`synthesis.py#L683-L700`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/synthesis.py#L683-L700) | `test_validator_record_forgery_audit.py` | Forged and unsigned validator records rejected | **PASS** | **Test Verified** |
| **SYN-04** | Monotonic finding lifecycle & F-05 demotion guard | [`synthesis.py#L598-L682`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/synthesis.py#L598-L682) | `test_report_validity.py` | Demotes confirmed findings with empty `validator_id` to suspected | **PASS** | **Test Verified** |
| **SYN-05** | Contradictory core protocol rejection | [`synthesis.py#L580-L596`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/synthesis.py#L580-L596) | `test_p5c_evidence_truth.py` | Rejects conflicting protocol banners on same asset | **PASS** | **Test Verified** |
| **REP-01** | Truthful report separation of validated vs synthesised findings | [`report_mission.py#L35-L75`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/report_mission.py#L35-L75) | `test_report_validity.py` | Demotes findings lacking signed validator records in state | **PASS** (with signed VR) | **Source & Test Verified** |
| **REP-02** | Granular token and cost accounting in reports | [`report_mission.py#L156-L196`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/report_mission.py#L156-L196) | `test_token_accounting.py` | Verifies M tokens metric, cost formatting, and model table | **PASS** | **Test Verified** |
| **REP-03** | Multi-layer secret redaction across reports & exports | [`report_mission.py#L77-L84`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/report_mission.py#L77-L84) | `test_mission_report_redaction_and_timing_budget.py` | Masks secrets > 8 chars and deep-redacts sensitive tokens | **PASS** | **Test Verified** |
| **REP-04** | SARIF v2.1.0 output compatibility | [`sarif.py#L9-L65`](file:///home/kam/Desktop/files%20(6)/backend/app/services/sarif.py#L9-L65) | API route `/graph/sarif` inspection | Verifies SARIF 2.1.0 schema, rule mappings, and level translations | **PASS** | **Source Verified** |
| **REP-05** | Report download format & path traversal security | [`report_gen_api.py#L42-L58`](file:///home/kam/Desktop/files%20(6)/backend/app/api/report_gen_api.py#L42-L58) | API unit tests | Enforces safe extensions and `os.path.basename` containment | **PASS** | **Source Verified** |
| **MEM-01** | Work item suppression for memory-skipped candidates | [`work_item.py#L214-L225`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/work_item.py#L214-L225) | `test_p4_1_memory_suppression_regression.py` | Prevents redundant pending work items for confirmed flaws | **PASS** | **Test Verified** |
| **MEM-02** | Work item suppression for abandoned candidates | [`work_item.py#L214-L225`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/work_item.py#L214-L225) | `test_p8_validation_control.py` | Prevents probe dispatch on abandoned validation candidates | **PASS** | **Test Verified** |
| **MEM-03** | Probe step-level memory suppression | [`validation.py#L4720-L4735`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation.py#L4720-L4735) | `test_persistent_security_memory.py` | Skips probe generation if matching test signature confirmed | **PASS** | **Test Verified** |
| **OPS-01** | Production mode unrestricted override lockdown | [`unrestricted.py#L22`](file:///home/kam/Desktop/files%20(6)/backend/app/core/unrestricted.py#L22) | `test_usq2_production_mode_regression.py` | Rejects dev auto-ACKs and enforces RESTRICTED mode | **PASS** | **Test Verified** |
| **OPS-02** | Subprocess tree session cleanup on timeout/kill | [`subprocess_runner.py#L58-L82`](file:///home/kam/Desktop/files%20(6)/backend/app/services/subprocess_runner.py#L58-L82) | `test_usq1_remediation_regression.py` | `start_new_session=True` and `os.killpg` terminates child trees | **PASS** | **Test Verified** |
| **OPS-03** | Chromium root context sandbox refusal | [`browser_agent.py#L210`](file:///home/kam/Desktop/files%20(6)/backend/app/services/browser_agent.py#L210) | `test_usq4_containment_regression.py` | Throws `BrowserSecurityError` if `--no-sandbox` run as UID 0 | **PASS** | **Test Verified** |
| **OPS-04** | Boot-time sweep reconciles stale running missions | [`mission_persistence.py#L76`](file:///home/kam/Desktop/files%20(6)/backend/app/services/mission_persistence.py#L76) | `test_p2_mission_persistence.py` | Marks unclosed runs as interrupted at FastAPI boot | **PASS** | **Test Verified** |
| **OPS-05** | Production schema management via Alembic | [`main.py#L45-L48`](file:///home/kam/Desktop/files%20(6)/backend/app/main.py#L45-L48) | Migration files inspection | Skips `create_all` in production and enforces Alembic | **PASS** | **Source Verified** |
| **OPS-06** | Automated database backup cron | N/A (External) | N/A | No native backup scheduler in application source | **GAP** | **Unresolved** |
| **OPS-07** | Clustered vector database support | N/A (Single node) | N/A | Embedded ChromaDB tied to local filesystem | **GAP** | **Partially Verified** |

---

## 2. Summary Statistics

- **Total Controls Evaluated**: 20
- **Test Verified Controls**: 14 (70%)
- **Source Verified Controls**: 4 (20%)
- **Partially Verified Controls**: 1 (5%)
- **Unresolved / Gaps Identified**: 1 (5%)
- **Overall Verification Health**: **90% Fully Verified**
