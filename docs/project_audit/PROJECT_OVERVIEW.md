# AegisCore — Comprehensive Project Overview

> **Authoritative Technical Audit Document**  
> **Evaluation Date**: November 19, 2026  
> **Repository Commit**: `de9a6de5b4a1fba1af4440d20e127f3c56a4fa89` (Branch: `main`)  
> **Evaluator**: Combined Architecture, Security, Engineering & QA Audit Team  

---

## 1. What AegisCore Is

**AegisCore** (originally conceptualized and developed under the project codename *HexStrike* / *CyberAI*) is an **autonomous cybersecurity operations platform and AI penetration testing agent**. It combines:

1. **An Autonomous Goal-Directed Security Agent (NEXUS Engine v4.1)**: An LLM-orchestrated reasoning and execution system capable of ingesting high-level pentesting missions (e.g., *"Perform a black-box security assessment of http://target:port"*), dynamically mapping attack surfaces, synthesizing security hypotheses, selecting appropriate tools, executing validation probes, and generating authoritative vulnerability reports.
2. **A Deterministic Safety & Execution Gate (ExecGate)**: A centralized security kernel (2,348 lines in [`backend/app/core/exec_gate.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py)) that intercepts, risk-classifies, validates, and audits every tool invocation. It enforces strict target scoping, SafePath containment, SSRF prevention, flagtext injection rules, and Human-In-The-Loop (HITL) authorization.
3. **An Integrated Dual-Faceted SOC & Security Operations Suite**: A FastAPI backend providing 45 specialized API routers (274 endpoints) for Security Operations Center (SOC) incident response, threat intelligence, MITRE ATT&CK graph modeling, OSINT investigation, Ghidra reverse engineering, container/cloud auditing, and Active Directory security.
4. **A Real-Time Interactive SOC HUD (CyberAI Frontend)**: A modern Single-Page Application (React 19, TypeScript, Vite 8, TailwindCSS 4) featuring 66 dedicated operational components, live WebSocket event streaming, network radar device visualization, and mission telemetry HUDs.
5. **A Cyber Weaponry and Playbook Library**: 776 curated security playbooks and skill scripts (`backend/app/skills/`) covering offensive maneuvers, defensive triage, compliance verification, and forensic investigation.

---

## 2. Core Operational Philosophy: What It Does

Unlike conventional vulnerability scanners (e.g., Nessus, Nikto) that blindly blast static lists of URLs with thousands of generic signatures, and unlike naive LLM wrappers that hallucinate commands in an unconstrained shell, AegisCore operates under a **Validation-First, Evidence-Driven Protocol**:

```mermaid
flowchart LR
    A["User Goal / Mission Target"] --> B["Planner: Recon & Intake"]
    B --> C["Surface Discovery & Fingerprinting"]
    C --> D["Structured Hypotheses Generation"]
    D --> E{"Actionable Candidate Ready?"}
    E -- "Yes (Preemption)" --> F["Deterministic Validator"]
    E -- "No" --> G["LLM ReAct / Replanning Loop"]
    F --> H["Authoritative Execution (ExecGate)"]
    G --> H
    H --> I["Evidence Extraction & State Sync"]
    I --> J{"Proof Achieved?"}
    J -- "Confirmed" --> K["Persistent Memory & Reporting"]
    J -- "Refuted / Decoy" --> L["Candidate Deprioritization"]
    L --> E
```

### The Seven Operational Principles of AegisCore
1. **Never Trust Unverified LLM Statements**: An LLM stating *"The target is vulnerable to SQL injection"* is recorded merely as an unconfirmed hypothesis. A vulnerability is promoted to `CONFIRMED` only when authoritative proof (e.g. database error oracle, canary reflection, token signature exposure, or successful payload differential) is recorded from actual HTTP or tool responses.
2. **Mandatory Validation Preemption**: If a discovered attack surface (e.g. `/rest/products/search?q=`) reveals an actionable flaw, the agent preempts further generic scanning and immediately focuses execution on targeted validation probes.
3. **Budget and Anti-Fixation Protection**: Time and iteration watchdogs strictly prevent the agent from getting trapped in infinite scanner loops (e.g. repeated directory brute-forcing). If a tool yields no net-new evidence, adaptive suppression decreases its priority.
4. **Scope Immutability**: All operations are bounded by the mission's authorized `TargetScope`. The agent cannot deviate to attack external third-party infrastructure or unrelated local ports.
5. **Dual-Role Generalization**: The agent can autonomously register ephemeral accounts (`user_a` and `user_b`) on the target application to test for Insecure Direct Object References (IDOR) and Broken Object Level Authorization (BOLA) dynamically.
6. **AST-Based Defensive Remediation**: Beyond finding bugs, AegisCore inspects target source code with Python AST visitors and JavaScript semantic scanners, localizing exact vulnerable lines and evaluating defensive remediation patches (e.g. prepared queries over naive string replacement).
7. **Complete State Persistence**: Mission steps, evidence items, discovered surfaces, and final penetration test reports are stored in relational databases (PostgreSQL/SQLite) and embedded vector memory (ChromaDB) for auditability.

---

## 3. High-Level Subsystem Breakdown

AegisCore is structured into six foundational subsystems:

| Subsystem | Primary Location | Key Technologies | Core Responsibility |
| :--- | :--- | :--- | :--- |
| **NEXUS Agent Engine** | [`backend/app/nexus/`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus) | Python 3.11+, Pydantic v2, ChromaDB, Asyncio | Autonomous planning, ReAct loop, hypothesis tracking, validation preemption, and reporting. |
| **Execution Kernel (ExecGate)** | [`backend/app/core/exec_gate.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py) | Python AST, Subprocess runner, Docker API | 169-tool security gate, argument sanitization, SSRF protection, SafePath, and HITL authorization. |
| **API & Service Platform** | [`backend/app/api/`](file:///home/kam/Desktop/files%20(6)/backend/app/api), [`backend/app/services/`](file:///home/kam/Desktop/files%20(6)/backend/app/services) | FastAPI, Starlette, Uvicorn, WebSockets | 45 API routers handling auth, terminal, SOC events, network daemon, and external tool bridges. |
| **Data & Persistence Layer** | [`backend/app/db/`](file:///home/kam/Desktop/files%20(6)/backend/app/db), [`backend/migrations/`](file:///home/kam/Desktop/files%20(6)/backend/migrations) | SQLAlchemy 2.0, Alembic, SQLite/PostgreSQL | Relational models for users, missions, audit logs, target profiles, finding memories, and test ledgers. |
| **Frontend HUD** | [`cyberai-frontend/src/`](file:///home/kam/Desktop/files%20(6)/cyberai-frontend/src) | React 19, TypeScript, Vite 8, TailwindCSS 4 | Interactive dashboards, live agent telemetry HUD, approval modals, and real-time terminal views. |
| **Network Radar Daemon** | [`backend/app/services/network_daemon.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/network_daemon.py) | Raw sockets, SSDP/UPnP, ARP cache, Asyncio | Background 60-second network discovery, stealth port scanning, device classification, and vendor OUI mapping. |

---

## 4. Operational Modes

AegisCore can be operated in two distinct deployment configurations:

1. **Restricted Mode (Default / Production Profile)**:
   - Every command proposed by an AI model or operator passes through `validate_exec_request()`.
   - Tool arguments must strictly match whitelisted flag schemas.
   - Positional parameters must resolve within the approved target scope or SafePath boundaries.
   - High-risk operations (e.g. destructive system actions, raw shells) trigger HITL approval modals.
2. **Deterministic Benchmark Mode**:
   - Used for standardized automated testing against targets such as OWASP Juice Shop or CTF environments.
   - Employs calibrated wall-clock time budgets (`AEGISCORE_BENCHMARK_DURATION`), automated scoring, and target challenge telemetry tracking without human intervention.
