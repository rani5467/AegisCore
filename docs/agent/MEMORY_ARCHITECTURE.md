# AegisCore Memory Architecture & Subsystem Topology

> **Authoritative Architecture Specification**  
> *Last Verified*: 2026-10-20  
> *Target Modules*: [`backend/app/services/security_memory.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/security_memory.py), [`backend/app/nexus/memory.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/memory.py), [`backend/app/nexus/models.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/models.py), [`backend/app/db/models.py`](file:///home/kam/Desktop/files%20(6)/backend/app/db/models.py), [`backend/app/nexus/asset_graph.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/asset_graph.py), [`backend/app/nexus/attack_chain.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/attack_chain.py)  
> *Primary Consumers*: NEXUS Planner, StrategyEngine, Validation Engine, Report Generator

---

## 1. Executive Summary & Architectural Reality

AegisCore employs a multi-tiered, polyglot memory architecture designed to support autonomous penetration testing, CTF mission execution, vulnerability deduplication, and cross-mission knowledge transfer. 

The architecture strictly distinguishes between:
1. **Durable Relational Storage (SQL / SQLAlchemy)**: Canonical target profiles, cryptographically verified finding memories, test execution ledgers, mission run records, and audit logs.
2. **Durable Vector Storage (ChromaDB)**: Dense vector embeddings for cross-mission technique similarity search, mission raw evidence logs, tool outputs, and enterprise assets.
3. **Transient In-Memory Mission State (`MissionState`)**: Pydantic dataclass carried through the NEXUS ReAct lifecycle, containing execution steps, pending candidates, evidence items, attack chains, and budget counters.
4. **In-Memory Graph Abstractions (`AssetGraph` & `AttackChain`)**: Heuristic, memory-bounded directed graphs for surface hierarchy modeling and attack chain reasoning.

> [!IMPORTANT]
> **Source Grounding — Graph Memory Status**:
> Inspection of [`backend/app/nexus/attack_graph.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/attack_graph.py), [`backend/app/nexus/asset_graph.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/asset_graph.py), [`backend/app/nexus/attack_chain.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/attack_chain.py), and [`backend/app/api/attack_graph.py`](file:///home/kam/Desktop/files%20(6)/backend/app/api/attack_graph.py) confirms that **AegisCore does NOT connect to or operate any external graph database** (such as Neo4j, Memgraph, or Amazon Neptune). All graph representations are pure in-memory data structures (NetworkX, custom dataclass DAGs, and dictionary nodes/edges formatted for React Flow UI visualization) that are instantiated during execution and pruned or discarded upon mission completion.

---

## 2. Multi-Tiered Memory Topology

```mermaid
flowchart TD
    subgraph UI_API["API & UI Control Plane"]
        Client["Web Frontend / REST API"]
        GraphAPI["/graph Router (React Flow DTOs)"]
    end

    subgraph NEXUS_CORE["NEXUS Execution Engine (Transient In-Memory)"]
        State["MissionState (Pydantic)"]
        Planner["NEXUS Planner & ReAct Loop"]
        ValEngine["Validation Engine (HMAC Signatures)"]
        AssetG["AssetGraph (Bounded In-Memory DAG)"]
        ChainG["AttackChain Engine (Bounded DAG)"]
        Comp["MemoryCompressor (Context Window Summaries)"]
    end

    subgraph VECTOR_TIER["Vector Storage Tier (ChromaDB)"]
        ChromaClient["ChromaDB PersistentClient (backend/nexus_memory)"]
        ColTechniques["Collection: techniques"]
        ColEvidence["Collection: mission_evidence / evidence_{mid}"]
        ColOutputs["Collection: tool_outputs / tool_outputs_{mid}"]
        ColAssets["Collection: enterprise_assets"]
    end

    subgraph SQL_TIER["Relational Storage Tier (SQLAlchemy / SQLite / PostgreSQL)"]
        DBSession["SQLAlchemy SessionLocal"]
        TabTarget["Table: target_profiles"]
        TabFindings["Table: finding_memories"]
        TabLedger["Table: test_ledgers"]
        TabMissions["Table: missions (state_json)"]
        TabScans["Table: scan_results / loot / users"]
    end

    Client -->|Launch Mission| Planner
    Planner -->|Initialize / Mutate| State
    State <--> AssetG
    State <--> ChainG
    State --> Comp

    %% Pre-mission read
    Planner -->|load_target_memory| TabTarget
    TabTarget -->|Profile & Skipped Signatures| State
    Planner -->|get_technique_summary| ColTechniques
    ColTechniques -->|Semantic Technique Hints| State

    %% Intra-mission observation
    Planner -->|store_tool_output| ColOutputs
    Planner -->|store_evidence| ColEvidence

    %% Finding verification & finalization
    ValEngine -->|sign_validator_record| State
    Planner -->|sync_mission_to_persistent_memory| DBSession
    DBSession --> TabTarget
    DBSession --> TabFindings
    DBSession --> TabLedger
    Planner -->|persist_final_state| TabMissions
    Planner -->|store_technique on complete| ColTechniques

    GraphAPI -->|Read Attack Chains| ChainG
    GraphAPI -->|Read Scan Results| TabScans
```

---

## 3. Storage Layer Breakdown & Roles

### 3.1 Relational Storage Layer (SQL)
- **Primary Module**: [`backend/app/services/security_memory.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/security_memory.py), [`backend/app/db/models.py`](file:///home/kam/Desktop/files%20(6)/backend/app/db/models.py), [`backend/app/services/mission_persistence.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/mission_persistence.py)
- **Database Engine**: SQLite by default (`backend/aegiscore.db` or `backend/cyberai.db`) or PostgreSQL via `DATABASE_URL`.
- **Purpose**: Strict ACID persistence for high-confidence operational facts, target metadata, audit logs, and mission run records.
- **Key Tables**:
  - `target_profiles`: Unique target hosts/origins, version fingerprints, container image digests, and confidence scores.
  - `finding_memories`: Confirmed, cryptographically verified vulnerabilities linked to target profiles with structured fingerprints (`origin|category|method|endpoint|param|root_cause`).
  - `test_ledgers`: Detailed test attempt records (`method|endpoint|vuln_family|validator|payload_hash|param|role`) preventing redundant testing.
  - `missions`: High-level run state, final redacted state JSON dumps, timing metrics, and termination reasons.

### 3.2 Dense Vector Storage Layer (ChromaDB)
- **Primary Module**: [`backend/app/nexus/memory.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/memory.py)
- **Storage Location**: `backend/nexus_memory/` (PersistentClient on disk).
- **Distance Metric**: Cosine similarity (`{"hnsw:space": "cosine"}`).
- **Purpose**: Semantic nearest-neighbor search for past exploit strategies, raw tool outputs, and unstructured evidence.
- **Key Collections**:
  - `techniques`: Global cross-mission store of successful exploit sequences, tool sets, and patterns indexed against challenge/mission descriptions.
  - `mission_evidence`: Observations and normalized facts stored per step or per mission.
  - `tool_outputs`: Redacted CLI and HTTP responses (truncated to 2,000 characters) for contextual retrieval.
  - `enterprise_assets`: Infrastructure inventory for enterprise discovery.
  - Per-mission dynamic collections: `tool_outputs_{mission_id}` and `evidence_{safe_mid}` for isolated mission forensics.

### 3.3 Transient Execution State (`MissionState`)
- **Primary Module**: [`backend/app/nexus/models.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/models.py#L592)
- **Lifetime**: Created at mission launch, updated throughout the ReAct loop, serialized and persisted at mission end.
- **Purpose**: Serves as the single source of truth for the active planner. Holds:
  - `steps`: Full execution trace with command proposals, execution outcomes, and tool outputs.
  - `potential_findings` & `findings`: Candidate hypotheses vs verified findings.
  - `evidence_items`: Raw observations, normalized facts, and HMAC signatures.
  - `security_memory`: Target profile, skipped signatures, and fingerprint change status loaded at startup.
  - `surfaces` & `discovered_ports`: Network and web surface inventory.
  - `attack_chains`: Active heuristic exploitation paths.

### 3.4 In-Memory Graph Modeling (`AssetGraph` & `AttackChain`)
- **Primary Modules**: [`backend/app/nexus/asset_graph.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/asset_graph.py), [`backend/app/nexus/attack_chain.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/attack_chain.py)
- **Lifetime**: In-memory during mission execution.
- **Design Constraints**:
  - `AssetGraph`: Bounded typed graph (`max_nodes=512`, `max_edges=2048`) with deterministic node eviction for regular/unconfirmed nodes. Models hierarchy: `HOST -> SERVICE -> WEB_APPLICATION -> FRONTEND_ROUTE / API_ENDPOINT / API_SPEC -> STATIC_FILE / AUTH_SURFACE`.
  - `AttackChain`: Bounded deterministic DAG linking surfaces, candidates, findings, and the mission objective. Enforces strict loop-freedom, confidence damping, and bounded length (`config.CHAIN_MAX_LENGTH`). Read-only snapshots are exposed via `/graph/chains` for React Flow visualization.

---

## 4. Architectural Boundaries and Component Interactions

| Subsystem Component | Read Source | Write Destination | Trust Boundary Enforced |
| :--- | :--- | :--- | :--- |
| **Pre-Mission Initialization** | `target_profiles`, `finding_memories`, `test_ledgers`, ChromaDB `techniques` | `MissionState.security_memory` | Target canonicalization (`canonical_origin`), version fingerprint matching |
| **Observation & Evidence Intake** | Tool stdout/stderr, HTTP responses | `MissionState.evidence_items`, ChromaDB `tool_outputs` | Secret redaction (`deep_redact`), length truncation (2,000 chars) |
| **Hypothesis & Strategy Ranking** | `MissionState`, `AssetGraph`, `AttackChain` | `MissionState.potential_findings` | Candidate deduplication, cost/budget evaluation, skipped signature check |
| **Deterministic Validation** | `VALIDATOR_REGISTRY` execution probes | `MissionState.findings`, signed records | Cryptographic HMAC signing (`sign_validator_record`, `verify_record_signature`) |
| **Post-Mission Synchronization** | Verified `MissionState.findings`, executed steps | `TargetProfile`, `FindingMemory`, `TestLedger`, ChromaDB `techniques` | Transactional commit with rollback; fail-closed demotion to `suspected` on error |
| **Watchdog & Stale State Recovery** | `missions` table | `missions` table | Sweeps stale `running` missions to `interrupted` at service boot |

---

## 5. Architectural Invariants

1. **Strict Separation of Trust**: Raw scanner outputs, LLM hallucinations, and unverified candidate observations NEVER write to `finding_memories` directly. A finding must have a valid HMAC record signed by a registered validator.
2. **Deterministic Deduplication**: Findings are deduplicated across missions via a multi-signal fingerprint (`canonical_origin|category|method|endpoint|param|root_cause`). Identical tests on an unchanged target fingerprint are skipped deterministically.
3. **Fail-Closed Persistence**: If database synchronization fails during `sync_mission_to_persistent_memory`, the SQL transaction rolls back and in-memory findings are downgraded from `"confirmed"` to `"suspected"` with `persistence_error` metadata.
4. **Transient Graph Lifecycle**: Graph abstractions are operational working memory; they do not require an external graph service and do not introduce database connection failure modes.
