# AegisCore Memory Data Model & Schemas

> **Authoritative Schema Specification**  
> *Last Verified*: 2026-10-20  
> *Target Models*: [`backend/app/db/models.py`](file:///home/kam/Desktop/files%20(6)/backend/app/db/models.py), [`backend/migrations/versions/c8e3f1095b22_add_persistent_security_memory_tables.py`](file:///home/kam/Desktop/files%20(6)/backend/migrations/versions/c8e3f1095b22_add_persistent_security_memory_tables.py), [`backend/app/nexus/models.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/models.py), [`backend/app/nexus/asset_graph.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/asset_graph.py)

---

## 1. Relational Database Schema (SQLAlchemy)

The persistent security memory subsystem utilizes three core relational tables created in migration [`c8e3f1095b22_add_persistent_security_memory_tables.py`](file:///home/kam/Desktop/files%20(6)/backend/migrations/versions/c8e3f1095b22_add_persistent_security_memory_tables.py), alongside operational tables in [`backend/app/db/models.py`](file:///home/kam/Desktop/files%20(6)/backend/app/db/models.py).

```mermaid
erDiagram
    TARGET_PROFILES ||--o{ FINDING_MEMORIES : "owns (cascade delete)"
    TARGET_PROFILES ||--o{ TEST_LEDGERS : "records (cascade delete)"
    USERS ||--o{ MISSIONS : "launches"
    USERS ||--o{ SCAN_RESULTS : "executes"
    USERS ||--o{ LOOT : "collects"

    TARGET_PROFILES {
        string id PK "tp-<origin_hash>"
        string target_origin UK "canonical http(s) origin"
        string container_image_digest "image digest"
        string code_revision "git commit or revision"
        string app_version "detected app version"
        string version_fingerprint "sha256 digest of target characteristics"
        float confidence_score "0.0 - 1.0"
        datetime first_seen "initial discovery timestamp"
        datetime last_seen "most recent assessment"
        string notes "json/text metadata"
    }

    FINDING_MEMORIES {
        string id PK "fm-<finding_fingerprint_prefix>"
        string target_profile_id FK "foreign key -> target_profiles.id"
        string category "vulnerability category"
        string method "HTTP method (GET, POST, etc.)"
        string endpoint_path "normalized path (e.g. /rest/user/login)"
        string parameter "vulnerable parameter"
        string finding_fingerprint "sha256 composite fingerprint"
        float confidence "validator confidence (0.0 - 1.0)"
        string severity "critical, high, medium, low, info"
        string title "concise finding title"
        string description "detailed finding description"
        string evidence_summary "redacted observation summary"
        string validator_type "registered validator identifier"
        datetime first_discovered_at "timestamp"
        datetime last_verified_at "timestamp"
        string verification_status "confirmed, suspected, mitigated"
    }

    TEST_LEDGERS {
        string id PK "tl-<test_sig_prefix>"
        string target_profile_id FK "foreign key -> target_profiles.id"
        string method "HTTP method"
        string endpoint_path "normalized path"
        string vulnerability_family "category / family"
        string validator_type "validator or tool"
        string payload_hash "sha256 of test payload"
        string target_parameter "parameter tested"
        string auth_role "role under which test ran"
        string outcome "CONFIRMED, REFUTED, ERROR, INCONCLUSIVE"
        datetime timestamp "test execution timestamp"
        string session_id "mission_id"
        float execution_time_ms "execution latency"
    }

    MISSIONS {
        string id PK "mission UUID or manual ID"
        string goal "natural language objective"
        string status "running, complete, incomplete, interrupted"
        json steps "serialized MissionStep list"
        json findings "serialized Finding list"
        datetime created_at "launch timestamp"
        datetime completed_at "completion timestamp"
        float duration "total runtime seconds"
        string target "target host or URL"
        string username FK "owner username"
        string stopped_reason "NORMAL, BUDGET_EXHAUSTED, TIMEOUT, etc."
        json state_json "redacted, durable MissionState dump"
    }
```

### 1.1 Detailed Table Definitions

#### `target_profiles` Table
Defined in [`backend/app/db/models.py#L123-L141`](file:///home/kam/Desktop/files%20(6)/backend/app/db/models.py):
- **`id`** (`String`, Primary Key): Stable identifier formatted as `tp-<origin_hash_12>`.
- **`target_origin`** (`String`, Unique, Indexed): Canonical target origin string computed via [`canonical_origin()`](file:///home/kam/Desktop/files%20(6)/backend/app/services/security_memory.py#L42) (e.g., `http://127.0.0.1:3000`).
- **`container_image_digest`** (`String`, Nullable): SHA256 digest of container image when running in containerized environments.
- **`code_revision`** (`String`, Nullable): Git commit hash or build identifier.
- **`app_version`** (`String`, Nullable): Extracted software version string (from headers or meta tags).
- **`version_fingerprint`** (`String`, Indexed): SHA256 hash computed across digest, revision, version, and server header. A mismatch signals version drift.
- **`confidence_score`** (`Float`, Default 1.0): Assessment validity metric.
- **`first_seen`** (`DateTime`): Timestamp when profile was first created.
- **`last_seen`** (`DateTime`): Timestamp of the most recent mission targeting this origin.
- **`notes`** (`Text`, Nullable): Operational annotations or metadata.

#### `finding_memories` Table
Defined in [`backend/app/db/models.py#L143-L168`](file:///home/kam/Desktop/files%20(6)/backend/app/db/models.py):
- **`id`** (`String`, Primary Key): Formatted as `fm-<finding_fingerprint_12>`.
- **`target_profile_id`** (`String`, ForeignKey to `target_profiles.id`, Indexed, Cascade Delete): Parent target profile.
- **`category`** (`String`, Indexed): Vulnerability classification (e.g., `sql_injection`, `web_authentication`, `ssrf`).
- **`method`** (`String`, Default `"GET"`): Upper-case HTTP method (`GET`, `POST`, `PUT`, `DELETE`).
- **`endpoint_path`** (`String`, Indexed): Canonical URL path normalized via [`normalize_endpoint_path()`](file:///home/kam/Desktop/files%20(6)/backend/app/services/security_memory.py#L70).
- **`parameter`** (`String`, Default `""`): Target parameter name or empty string.
- **`finding_fingerprint`** (`String`, Unique, Indexed): Multi-signal deterministic hash generated by [`compute_finding_fingerprint()`](file:///home/kam/Desktop/files%20(6)/backend/app/services/security_memory.py#L133) (`origin|category|method|endpoint|param|root_cause`).
- **`confidence`** (`Float`): Confidence score from validator execution (0.0 to 1.0).
- **`severity`** (`String`): CVSS severity level (`critical`, `high`, `medium`, `low`, `info`).
- **`title`** (`String`): Title of the confirmed finding.
- **`description`** (`Text`): Full finding text.
- **`evidence_summary`** (`Text`): Redacted proof summary.
- **`validator_type`** (`String`): Identifying validator key from `VALIDATOR_REGISTRY`.
- **`first_discovered_at`** (`DateTime`): Timestamp when first confirmed.
- **`last_verified_at`** (`DateTime`): Timestamp of latest successful re-verification.
- **`verification_status`** (`String`, Default `"confirmed"`): Status enum (`confirmed`, `suspected`, `mitigated`).

#### `test_ledgers` Table
Defined in [`backend/app/db/models.py#L170-L192`](file:///home/kam/Desktop/files%20(6)/backend/app/db/models.py):
- **`id`** (`String`, Primary Key): Formatted as `tl-<test_sig_12>`.
- **`target_profile_id`** (`String`, ForeignKey to `target_profiles.id`, Indexed, Cascade Delete): Parent target profile.
- **`method`** (`String`): HTTP method or protocol verb.
- **`endpoint_path`** (`String`, Indexed): Target URL path.
- **`vulnerability_family`** (`String`, Indexed): Vulnerability type tested.
- **`validator_type`** (`String`): Specific tool or probe executed.
- **`payload_hash`** (`String`): SHA256 of payload string (or `"none"`).
- **`target_parameter`** (`String`, Default `""`): Parameter tested.
- **`auth_role`** (`String`, Default `"anonymous"`): Authorization context during test.
- **`outcome`** (`String`): Test result (`CONFIRMED`, `REFUTED`, `ERROR`, `INCONCLUSIVE`).
- **`timestamp`** (`DateTime`): Execution time.
- **`session_id`** (`String`, Default `""`): ID of the mission that executed the test.
- **`execution_time_ms`** (`Float`, Default 0.0): Latency in milliseconds.

#### `missions` Table
Defined in [`backend/app/db/models.py#L48-L67`](file:///home/kam/Desktop/files%20(6)/backend/app/db/models.py):
- **`id`** (`String`, Primary Key): Unique mission identifier.
- **`goal`** (`String`): Mission directive.
- **`status`** (`String`): Lifecycle state (`running`, `complete`, `incomplete`, `interrupted`).
- **`steps`** (`JSON`): List of executed `MissionStep` dictionaries.
- **`findings`** (`JSON`): List of confirmed `Finding` dictionaries.
- **`created_at`** (`DateTime`): Creation timestamp.
- **`completed_at`** (`DateTime`, Nullable): Finish timestamp.
- **`duration`** (`Float`, Nullable): Runtime duration in seconds.
- **`target`** (`String`, Nullable): Mission target address.
- **`username`** (`String`, ForeignKey to `users.username`, Nullable): Owner username.
- **`stopped_reason`** (`String`, Nullable): Reason recorded by `stop_reason.py`.
- **`state_json`** (`JSON`, Nullable): Full serialized snapshot produced by [`state_serializer.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/state_serializer.py).

---

## 2. Vector Database Schema (ChromaDB)

Dense vector persistence is handled by [`backend/app/nexus/memory.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/memory.py) via a disk-backed `chromadb.PersistentClient` initialized at `backend/nexus_memory`.

All collections utilize default ChromaDB dense embeddings with cosine space indexing:
```python
client.get_or_create_collection(
    name="<collection_name>",
    metadata={"hnsw:space": "cosine"}
)
```

### 2.1 Collection Roster

| Collection Name | Lifecycle | Document Content | Metadata Schema | Truncation Limit |
| :--- | :--- | :--- | :--- | :--- |
| **`techniques`** | Global (Persistent) | Natural language description of exploit pattern | `challenge_name` (str)<br>`vulnerability_type` (str)<br>`tools_used` (str, comma-joined)<br>`success` (bool)<br>`timestamp` (float)<br>`commands` (str, comma-joined) | None (concise text) |
| **`mission_evidence`** | Global / Legacy | Normalized findings and facts | `step_id` (int)<br>`findings` (str)<br>`mission_id` (str) | None |
| **`tool_outputs`** | Global / Default | CLI stdout/stderr or HTTP response body | `step_id` (str)<br>`tool` (str)<br>`command` (str)<br>`timestamp` (float)<br>`mission_id` (str) | Truncated to 2,000 characters |
| **`enterprise_assets`** | Global | Target infrastructure text | `ip` (str)<br>`hostname` (str)<br>`ports` (str)<br>`services` (str)<br>`os` (str)<br>`risk_score` (float) | None |
| **`evidence_{safe_mid}`** | Per-Mission Isolated | Raw observations & normalized facts for a specific mission | `step_id` (int)<br>`findings` (str)<br>`mission_id` (str) | None |
| **`tool_outputs_{safe_mid}`**| Per-Mission Isolated | Redacted tool stdout for a specific mission | `step_id` (str)<br>`tool` (str)<br>`command` (str)<br>`timestamp` (float)<br>`mission_id` (str) | Truncated to 2,000 characters |

> [!NOTE]
> Safe collection names sanitize mission IDs using regex: `re.sub(r"[^a-zA-Z0-9._-]", "_", mission_id)`.

---

## 3. In-Memory Working State Schemas

### 3.1 `MissionState` (Pydantic Model)
Defined in [`backend/app/nexus/models.py#L592-L650`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/models.py):
The active working state carries 50+ fields during the ReAct loop:
- `mission_id`: Unique identifier (string).
- `target`: Target URL or host string.
- `goal`: Operator directive.
- `steps`: List of [`MissionStep`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/models.py#L130) tracking tools, commands, stdout, status, and execution timings.
- `potential_findings`: List of [`PotentialFinding`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/models.py#L210) (unvalidated hypotheses).
- `findings`: List of [`Finding`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/models.py#L250) (cryptographically confirmed flaws).
- `evidence_items`: List of [`EvidenceItem`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/models.py#L336) (normalized atomic facts).
- `security_memory`: Dictionary loaded from SQL (`target_origin`, `target_fingerprint`, `is_fingerprint_changed`, `skipped_test_signatures`, `startup_summary`).
- `surfaces`: Dictionary of discovered web/service surfaces tracked by [`surface_tracker.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/surface_tracker.py).
- `attack_chains`: List of active [`AttackChain`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/models.py) objects.
- `probed_urls`: Set of already-requested endpoints preventing redundant HTTP transactions.

### 3.2 `AssetGraph` (In-Memory DAG)
Defined in [`backend/app/nexus/asset_graph.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/asset_graph.py):
- **`AssetNode`**:
  - `asset_id`: Stable hash string `a-<sha256(kind|scheme|host|port|path)[:16]>`.
  - `kind`: [`AssetKind`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/asset_graph.py#L52) (`HOST`, `SERVICE`, `WEB_APPLICATION`, `FRONTEND_ROUTE`, `API_ENDPOINT`, `API_SPEC`, `STATIC_FILE`, `DIRECTORY`, `WEBSOCKET`, `DOCUMENTATION`, `AUTHENTICATION_SURFACE`, `UNKNOWN`).
  - `canonical_name`: e.g. `web_app:127.0.0.1`.
  - `target_class`: Classification (`spa`, `api`, `legacy`, `unknown`).
  - `value_class`: Exploitability classification (`regular`, `decoy`, `soft200`, `unknown`).
  - `evidence_refs`: Associated evidence IDs.
- **`AssetEdge`**:
  - `edge_id`: Stable hash string `e-<sha256(kind|source_id|target_id)[:16]>`.
  - `source_id`, `target_id`: Node IDs.
  - `kind`: [`EdgeKind`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/asset_graph.py#L67).
- **Eviction Invariant**: Node count capped at `512` and edge count capped at `2,048`. When limit is reached, unconfirmed regular nodes are pruned while core host/service/app nodes are preserved.

### 3.3 `MemoryCompressor` (Context Window Sliding Summary)
Defined in [`backend/app/nexus/memory_compressor.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/memory_compressor.py):
- Monitors conversation message token counts using LiteLLM `token_counter`.
- When token limit exceeds threshold (default 8,000 tokens), compresses older dialogue turns into a structured markdown block (`<context_summary>`), preserving the last $N$ turns intact.
