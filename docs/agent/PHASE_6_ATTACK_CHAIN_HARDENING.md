# AegisCore Phase 6: Attack-Chain and Asset-Graph Hardening

> **Authoritative Technical Specification & Hardening Analysis**  
> *Last Verified*: 2026-10-21  
> *Scope*: `AttackChain`, `AssetGraph`, In-Memory Graph Properties, Cycle Freedom, Confidence Bounds, and Non-Execution Invariants  
> *Implementation Source*: [`backend/app/nexus/attack_chain.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/attack_chain.py), [`backend/app/nexus/asset_graph.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/asset_graph.py)  

---

## 1. Architectural Mission

The `AttackChain` engine solves a fundamental limitation in automated security assessment: evaluating discovered surfaces, candidates, and findings in isolation often leads to repetitive single-hop probes without strategic progression. 

The attack chain engine deterministically answers:
> *"How can one observed, evidence-backed condition lead to another useful state toward the mission objective?"*

It makes relationships between observed surfaces, validation candidates, confirmed findings, and objectives explicit, evidence-backed, and mathematically scored.

```mermaid
flowchart LR
    S1["Surface<br/>/rest/user/login"] -->|LEADS_TO| C1["Candidate<br/>auth_bypass"]
    C1 -->|VERIFIES| F1["Finding<br/>Auth Bypass Confirmed"]
    F1 -->|ENABLES| S2["Surface<br/>/rest/admin/metrics"]
    S2 -->|SUPPORTS| OBJ["Objective<br/>Flag / Complete"]
```

---

## 2. Hard Invariants Enforced by Source Code

The attack chain system enforces five non-negotiable architectural invariants:

### 1. Non-Execution Purity
- **Invariant**: The `attack_chain.py` module has **zero** execution capabilities.
- **Source Verification**: Inspection confirms no imports of `subprocess`, `os.system`, `exec_gate`, `requests`, `httpx`, `aiohttp`, `websockets`, `browser_agent`, or `litellm`.
- **Guarantee**: The module only generates planning representations (`AttackChain` records) stored in `MissionState.attack_chains`. The planner uses these chains exclusively to prioritize strategies; execution always passes through `exec_gate` and HITL controls. Verified in [`backend/tests/test_p13_attack_chain.py#L673-L685`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p13_attack_chain.py#L673-L685).

### 2. Evidence Backing
- **Invariant**: Every graph node and edge must carry concrete `evidence_refs` linked to `EvidenceItem` records in `MissionState.evidence_items`.
- **Enforcement**: Speculative LLM assertions or ungrounded hypotheses are blocked from creating high-confidence causal edges. Edges carry provenance attributes (`surface_tracker`, `validation`, `evidence_store`, `objective`).

### 3. Loop-Free DAG Guarantee
- **Invariant**: Attack chains are strictly simple paths (no node appears more than once).
- **Algorithm**: During chain extraction (`_chains_from` in [`backend/app/nexus/attack_chain.py#L454-L512`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/attack_chain.py#L454-L512)), the recursive traversal maintains an active path stack:
  ```python
  for nxt in adj.get(cur, []):
      if nxt in path:  # Cycle prevention: skip visited nodes
          continue
      _walk(path + [nxt], depth + 1)
  ```
- **Guarantee**: Prevents infinite loops, cyclic exploitation hypotheses, and duplicate transition generation.

### 4. Bounded Growth & Memory Caps
- **Invariant**: The graph cannot consume unbounded memory or stall the planning cycle.
- **Enforced Limits**:
  - `config.CHAIN_MAX_NODES`: Maximum 50 nodes per graph.
  - `config.CHAIN_MAX_EDGES`: Maximum 100 edges per graph.
  - `config.CHAIN_MAX_LENGTH`: Maximum 4 hops per attack chain.
  - `config.CHAIN_MAX_CHAINS`: Maximum 10 active attack chains per mission.

### 5. Conservative Confidence Damping
- **Invariant**: Multi-hop chains can never have higher confidence than their individual components. Adding hops strictly reduces or preserves confidence.
- **Mathematical Model**:
  $$\text{Confidence} = \min\left(0.95, \max\left(0.05, \prod_{e \in \text{Edges}} c(e) \times (0.85)^{N_{\text{spec}}} \times (1.0 + 0.1 \times \text{Corroboration})\right)\right)$$
  - Speculative edges ($\text{confidence} < 0.40$) incur additional exponential damping ($\times 0.85$).
  - Refuted or abandoned nodes cap chain confidence at 0.20.

---

## 3. Node & Edge Type Taxonomy

### Graph Nodes (`ChainNode`)
Defined in [`backend/app/nexus/models.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/models.py):

| Node Type | Value | Lifecycle States | Sourced From |
|---|---|---|---|
| `SURFACE` | `SURFACE` | `PROPOSED`, `PARTIALLY_SUPPORTED`, `SUCCEEDED`, `REFUTED`, `ABANDONED` | `state.surfaces` (Surface Tracker) |
| `CANDIDATE` | `CANDIDATE` | `PROPOSED`, `READY`, `PARTIALLY_SUPPORTED`, `REFUTED`, `ABANDONED` | `state.potential_findings` |
| `FINDING` | `FINDING` | `PROPOSED`, `SUCCEEDED` | `state.findings` |
| `OBJECTIVE` | `OBJECTIVE` | `PROPOSED`, `SUCCEEDED` | `state.ctf_objective` |

### Graph Edges (`ChainEdge`)
Defined in [`backend/app/nexus/models.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/models.py):

| Edge Type | Value | Semantic Meaning | Causal Rule |
|---|---|---|---|
| `DISCOVERED_FROM` | `DISCOVERED_FROM` | Surface observed from parent route | E.g. Crawler found link on `/` |
| `LEADS_TO` | `LEADS_TO` | Surface leads to candidate finding | Surface parameters match vulnerability pattern |
| `VERIFIES` | `VERIFIES` | Candidate validated into confirmed finding | Deterministic validator confirmed exploitability |
| `SUPPORTS` | `SUPPORTS` | Candidate/finding supports objective | Evidence adds corroborating proof |
| `ENABLES` | `ENABLES` | Confirmed finding enables pivot to new surface | Same-host pivot (e.g. Auth bypass enables admin panel) |
| `REQUIRES` | `REQUIRES` | Step depends on prerequisite condition | Missing token or dependency blocks execution |
| `BLOCKS` | `BLOCKS` | Negative evidence blocks transition | Target is dead-end, soft-404, or unauthenticated |
| `CONTRADICTS` | `CONTRADICTS` | Finding refutes prior hypothesis | Incompatible technology stack or response |

---

## 4. Asset Graph Architecture (`asset_graph.py`)

Alongside `attack_chain.py`, the system implements a typed `AssetGraph` in [`backend/app/nexus/asset_graph.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/asset_graph.py):
- **Graph Type**: Strongly typed in-memory DAG.
- **No External Graph Database**: Dispels the myth of external graph databases (Neo4j). Both `AssetGraph` and `AttackChain` are native Python in-memory data structures, serialized into SQL `missions.state_json`.
- **Typed Adjacency Rules**:
  - `HOST` $\rightarrow$ `SERVICE`
  - `SERVICE` $\rightarrow$ `WEB_APPLICATION`
  - `WEB_APPLICATION` $\rightarrow$ `FRONTEND_ROUTE`, `API_ENDPOINT`, `API_SPEC`, `AUTHENTICATION_SURFACE`
  - `API_SPEC` $\rightarrow$ `API_ENDPOINT`
  - `FRONTEND_ROUTE` $\rightarrow$ `STATIC_FILE`
  - `API_ENDPOINT` $\rightarrow$ `AUTHENTICATION_SURFACE`

---

## 5. Scope & Policy Containment Integration

Attack chains interact with runtime safety controls through three defense-in-depth boundaries:

1. **Host-Bound Causal Pivot Isolation**:
   In `attack_chain.py#L337-L340`, an `ENABLES` edge is strictly forbidden from bridging different hosts:
   ```python
   _f_host = _host_of_target(asset)
   _s_host = s.get("host") or ""
   if _f_host and _s_host and _f_host != _s_host:
       continue  # Host mismatch: cross-host pivoting blocked in chain generation
   ```
2. **Deterministic Chain Probe Step (`chain_probe_step`)**:
   When the planner selects the top active chain's unprobed surface via `chain_probe_step(state)`, it constructs an un-executed `MissionStep`.
3. **Execution Gate Interception**:
   Before the probe step can execute, `_mission_scope_allowed(step, state)` and `exec_gate.py` evaluate the URL. If the target surface is out of scope or violates policy, it is denied before network invocation.

---

## 6. Test Verification Matrix

All 32 attack chain invariants are verified under `backend/tests/test_p13_attack_chain.py`:

| Test Name | Verified Invariant | Status |
|---|---|---|
| `test_simple_chain_creation` | Graph instantiation from state | **PASS** |
| `test_chain_node_typing_and_stability` | Key-stable node IDs across runs | **PASS** |
| `test_edges_typed_and_evidence_backed` | Edge evidence refs and provenance | **PASS** |
| `test_unsatisfied_prerequisites_block_chain` | `BLOCKED` status on missing prerequisites | **PASS** |
| `test_satisfied_prerequisites_ready_chain` | `READY` status when prerequisites met | **PASS** |
| `test_verification_succeeds_chain` | Promotion to `SUCCEEDED` on validation | **PASS** |
| `test_negative_evidence_refutes_chain` | `REFUTED` state on negative proof | **PASS** |
| `test_confidence_damping_speculative_edges` | Multiplication damping on weak edges | **PASS** |
| `test_chain_cycles_prevented` | Simple path / cycle freedom | **PASS** |
| `test_chain_length_bounded` | Maximum depth truncation (`CHAIN_MAX_LENGTH`) | **PASS** |
| `test_security_no_execution_capabilities` | Static audit for forbidden execution primitives | **PASS** |
| `test_security_planner_never_executes_from_chains` | Execution gate boundary enforcement | **PASS** |

```
======================== 32 passed, 5 warnings in 2.11s ========================
```
