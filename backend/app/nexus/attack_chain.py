"""Phase 6: deterministic Attack-Chain Engine.

Answers "how can one observed condition lead to another useful state?" by
making the RELATIONSHIPS between surfaces, candidates, findings and the
mission objective explicit and evidence-backed — instead of evaluating
findings independently.

HARD INVARIANTS (enforced by design, verified by tests):
  * PURE: this module never calls subprocess, os.system, shell, exec_gate,
    the browser, HTTP clients, tool wrappers, or the LLM. It only produces
    planning state (AttackChain records) from MissionState.
  * EVIDENCE-BACKED: every edge carries evidence IDs + the deterministic
    subsystem that produced it. No speculative LLM claims enter the graph.
  * BOUNDED: node/edge/chain counts and chain length are capped (config).
  * LOOP-FREE: chains are simple paths (no repeated node), regeneration is
    key-stable (chains are updated, not recreated), and refuted/abandoned
    chains stay suppressed unless materially new evidence arrives.
  * TERMINATING: chains never remain IN_PROGRESS forever — finalize_chains()
    is called by the planner at mission end.

The planner may only rank candidates/strategies using this module; nothing
here ever executes anything.
"""

from __future__ import annotations

import time
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from app.core import config
from app.nexus.models import AttackChain, ChainEdge, ChainNode, MissionState

# ── vocabulary ───────────────────────────────────────────────────────────────

NODE_SURFACE = "SURFACE"
NODE_CANDIDATE = "CANDIDATE"
NODE_FINDING = "FINDING"
NODE_OBJECTIVE = "OBJECTIVE"

EDGE_DISCOVERED_FROM = "DISCOVERED_FROM"
EDGE_SUPPORTS = "SUPPORTS"
EDGE_ENABLES = "ENABLES"
EDGE_REQUIRES = "REQUIRES"
EDGE_LEADS_TO = "LEADS_TO"
EDGE_CONTRADICTS = "CONTRADICTS"
EDGE_BLOCKS = "BLOCKS"
EDGE_VERIFIES = "VERIFIES"

CHAIN_PROPOSED = "PROPOSED"
CHAIN_PARTIALLY_SUPPORTED = "PARTIALLY_SUPPORTED"
CHAIN_READY = "READY"
CHAIN_IN_PROGRESS = "IN_PROGRESS"
CHAIN_BLOCKED = "BLOCKED"
CHAIN_SUCCEEDED = "SUCCEEDED"
CHAIN_REFUTED = "REFUTED"
CHAIN_ABANDONED = "ABANDONED"

# Speculative-edge damping: chains with low-confidence edges lose confidence
# faster than the product alone (conservative model — more nodes can never
# raise confidence).
_SPECULATIVE_EDGE_CONFIDENCE = 0.40
_SPECULATIVE_DAMPING = 0.85
_NEGATIVE_EVIDENCE_CONF_CAP = 0.20
_MAX_CHAIN_CONFIDENCE = 0.95
_FLOOR_CONFIDENCE = 0.05

# Deterministic per-value-class exploitation signal (mirrors the strategy
# engine's table; kept local so the chain engine has no hidden coupling).
_EXPLOIT_BY_CLASS = {
    "api": 0.30, "file": 0.25, "auth": 0.25, "data": 0.20,
    "config": 0.15, "regular": 0.05,
}

# Chain scoring weights (bounded, aligned with the StrategyEngine scale).
_W_OBJECTIVE = 1.0      # objective relevance (from CTFObjective)
_W_EVIDENCE = 0.8       # corroborated evidence strength
_W_PLAUSIBILITY = 1.0   # average edge confidence
_W_PROGRESS = 0.9       # expected objective progress
_W_NOVELTY = 0.5        # untested surfaces in the chain
_W_EXPLOIT = 0.4        # exploitability signal
_W_SPECULATION = 1.2    # penalty for speculative edges
_W_COST = 0.7           # estimated cost
_W_REPETITION = 0.8     # executed repetition penalty
_W_PREREQ = 0.8         # missing prerequisite penalty
_W_TIME = 0.9           # time-awareness penalty
_W_DEAD_END = 0.5       # dead-end penalty (objective context)


# ── helpers ──────────────────────────────────────────────────────────────────

def _now() -> float:
    return time.time()


def _remaining_time(state: MissionState) -> float:
    end = float(getattr(state, "start_time", 0.0)) + float(
        getattr(state, "max_duration", 600.0))
    return max(0.0, end - _now())


def _time_ratio(state: MissionState) -> float:
    md = float(getattr(state, "max_duration", 600.0))
    if md <= 0:
        return 1.0
    return min(1.0, max(0.0, _remaining_time(state) / md))


def _registry(state: MissionState) -> Dict[str, Dict[str, Any]]:
    from app.nexus.surface_tracker import registry
    return registry(state) or {}


def _path_of_target(target: str) -> str:
    t = (target or "").split("?", 1)[0]
    if "://" in t:
        rest = t.split("://", 1)[1]
        return "/" + rest.split("/", 1)[1] if "/" in rest else "/"
    return t or "/"


def _evidence_newer_than(state: MissionState, refs: Iterable[str],
                         timestamp: float) -> bool:
    """Materially-new-evidence test for suppression rules (same semantics as
    the surface tracker's)."""
    items = getattr(state, "evidence_items", None) or []
    for item in items:
        if item.id in set(refs) and float(getattr(item, "timestamp", 0.0) or 0.0) > timestamp:
            return True
    return False


def _evidence_strength(state: MissionState, refs: Iterable[str]) -> float:
    """Corroborated-evidence strength: fraction of referenced facts with >= 2
    distinct sources, normalized (0..1)."""
    items = {i.id: i for i in (getattr(state, "evidence_items", None) or [])}
    refs = [r for r in set(refs) if r in items]
    if not refs:
        return 0.0
    strong = sum(1 for r in refs if len(items[r].sources or []) >= 2)
    return min(1.0, strong / max(1, len(refs)))


# ── node / edge construction (deterministic, evidence-backed) ───────────────

def _surface_node(state: MissionState, key: str, s: Dict[str, Any]) -> ChainNode:
    status = "PROPOSED"
    s_status = (s.get("status") or "").upper()
    if s_status in ("CONFIRMED",):
        status = "SUCCEEDED"
    elif s_status in ("REFUTED", "ABANDONED"):
        status = "REFUTED" if s_status == "REFUTED" else "ABANDONED"
    elif s.get("probed"):
        status = "PARTIALLY_SUPPORTED"
    refs = list((s.get("evidence_item_refs") or []) + (s.get("evidence_refs") or []))
    return ChainNode(
        node_id=f"surface:{key}",
        node_type=NODE_SURFACE,
        label=(s.get("path") or key),
        status=status,
        confidence=min(0.9, 0.4 + 0.3 * float(s.get("value_score") or 0.0)),
        evidence_refs=refs,
        value_class=(s.get("value_class") or "regular"),
        first_seen=float(s.get("first_seen") or 0.0),
        last_updated=float(s.get("status_changed") or float(s.get("first_seen") or 0.0)),
    )


def _candidate_node(state: MissionState, pf: Any) -> ChainNode:
    from app.nexus.validation_control import candidate_key_of, tracker_for
    t = tracker_for(state, candidate_key_of(pf))
    status = "PROPOSED"
    if t.get("abandoned"):
        status = "ABANDONED" if t.get("last_result_class") != "REFUTED" else "REFUTED"
    elif t.get("escalated"):
        status = "READY"
    elif float(pf.confidence) >= config.VALIDATION_EXPLOIT_CONFIDENCE:
        status = "PARTIALLY_SUPPORTED"
    elif float(pf.confidence) >= 0.5 and (pf.evidence_refs or []):
        status = "PARTIALLY_SUPPORTED"
    return ChainNode(
        node_id=f"candidate:{candidate_key_of(pf)}",
        node_type=NODE_CANDIDATE,
        label=pf.category,
        status=status,
        confidence=round(float(pf.confidence), 3),
        evidence_refs=list(pf.evidence_refs or []),
        category=pf.category,
        first_seen=0.0,
        last_updated=float(t.get("time_spent") or 0.0),
    )


def _finding_node(f: Any) -> ChainNode:
    status = "SUCCEEDED" if _finding_status(f) == "confirmed" else "PROPOSED"
    return ChainNode(
        node_id=f"finding:{_finding_id(f)}",
        node_type=NODE_FINDING,
        label=f.title,
        status=status,
        confidence=round(float(f.confidence), 3),
        evidence_refs=list(f.evidence_refs or []),
        value_class="regular",
        category=f.category,
    )


def _finding_id(f: Any) -> str:
    if isinstance(f, dict):
        return f.get("id") or ""
    return getattr(f, "id", None) or ""


def _finding_status(f: Any) -> str:
    if isinstance(f, dict):
        return f.get("validation_status") or ""
    return getattr(f, "validation_status", None) or ""


def _finding_asset(f: Any) -> str:
    if isinstance(f, dict):
        return f.get("affected_asset") or ""
    return getattr(f, "affected_asset", None) or ""


def build_chain_graph(state: MissionState) -> Tuple[Dict[str, ChainNode], Dict[str, ChainEdge]]:
    """Deterministic graph from mission state: surfaces, candidates, findings
    and (when present) the CTFObjective. Every edge is evidence-backed and
    provenance-labeled. Bounded by CHAIN_MAX_NODES/CHAIN_MAX_EDGES."""
    nodes: Dict[str, ChainNode] = {}
    edges: Dict[str, ChainEdge] = {}
    reg = _registry(state)
    now = _now()

    def _add_node(n: ChainNode) -> None:
        if len(nodes) >= config.CHAIN_MAX_NODES:
            return
        nodes[n.node_id] = n

    def _add_edge(e: ChainEdge) -> None:
        if len(edges) >= config.CHAIN_MAX_EDGES:
            return
        if e.source not in nodes or e.target not in nodes:
            return
        edges[e.edge_id] = e

    # objective node
    obj = getattr(state, "ctf_objective", None)
    if obj is not None:
        _add_node(ChainNode(
            node_id=f"objective:{obj.objective_id}",
            node_type=NODE_OBJECTIVE,
            label=obj.objective_type,
            status="PROPOSED",
            confidence=min(0.9, 0.5 + 0.4 * float(obj.objective_relevance or 0.0)),
            evidence_refs=[],
        ))

    # surface nodes
    for key, s in reg.items():
        _add_node(_surface_node(state, key, s))

    # candidate nodes + surface -> candidate LEADS_TO edges
    for pf in getattr(state, "potential_findings", None) or []:
        pf_key = f"{pf.category}|{pf.target or ''}"
        _add_node(_candidate_node(state, pf))
        path = _path_of_target(pf.target)
        host = _host_of_target(pf.target)
        skey = _find_surface_key(nodes, path, host)
        if skey is not None:
            refs = list(pf.evidence_refs or [])
            conf = min(0.9, 0.4 + 0.4 * float(pf.confidence))
            _add_edge(ChainEdge(
                edge_id=f"surface:{skey}->candidate:{pf_key}",
                source=f"surface:{skey}",
                target=f"candidate:{pf_key}",
                edge_type=EDGE_LEADS_TO,
                confidence=round(conf, 3),
                evidence_refs=refs,
                provenance="surface_tracker",
                timestamp=now,
                cost=_cost_of_class((nodes.get(f"surface:{skey}") or
                                     ChainNode()).value_class),
            ))

    # finding nodes + candidate -> VERIFIES/SUPPORTS -> finding
    for f in getattr(state, "findings", None) or []:
        if _finding_status(f) == "rejected":
            continue
        _add_node(_finding_node(f))
        fid = _finding_id(f)
        asset = _finding_asset(f)
        # match candidate by target
        for pf in getattr(state, "potential_findings", None) or []:
            pf_key = f"{pf.category}|{pf.target or ''}"
            if f"candidate:{pf_key}" not in nodes:
                continue
            # Stage 5: host guard — raw substring containment could pair a
            # finding with a candidate on a different host via partial-
            # hostname overlap ("http://h" inside "http://h2/...").
            _a_host = _host_of_target(asset)
            _p_host = _host_of_target(pf.target or "")
            _host_ok = (not _a_host or not _p_host or _a_host == _p_host)
            if _host_ok and (
                    _path_of_target(pf.target) == _path_of_target(asset)
                    or asset in (pf.target or "")):
                etype = EDGE_VERIFIES if _finding_status(f) == "confirmed" else EDGE_SUPPORTS
                _add_edge(ChainEdge(
                    edge_id=f"candidate:{pf_key}->finding:{fid}",
                    source=f"candidate:{pf_key}",
                    target=f"finding:{fid}",
                    edge_type=etype,
                    confidence=round(float(f.confidence), 3),
                    evidence_refs=list(f.evidence_refs or []),
                    provenance="validation",
                    timestamp=now,
                ))

    # confirmed finding -> ENABLES -> untested/high-value surface (same host,
    # different path) — the multi-step intuition: verified access on one
    # surface opens the way to a related surface.
    confirmed = [f for f in getattr(state, "findings", None) or []
                 if _finding_status(f) == "confirmed"]
    if confirmed:
        for key, s in reg.items():
            if s.get("probed"):
                continue
            if s.get("status") in ("CONFIRMED", "REFUTED", "ABANDONED"):
                continue
            for f in confirmed:
                asset = _finding_asset(f)
                if _path_of_target(asset) == (s.get("path") or "/"):
                    continue
                # Stage 0 (reasoning study §15): an ENABLES edge is a causal
                # claim — verified access on ONE host must never "enable" a
                # surface on a different host. Registry hosts may be empty
                # (mission-target-carried); enforce only when both known.
                _f_host = _host_of_target(asset)
                _s_host = s.get("host") or ""
                if _f_host and _s_host and _f_host != _s_host:
                    continue
                _add_edge(ChainEdge(
                    edge_id=f"finding:{_finding_id(f)}->surface:{key}",
                    source=f"finding:{_finding_id(f)}",
                    target=f"surface:{key}",
                    edge_type=EDGE_ENABLES,
                    confidence=round(min(0.8, 0.45 + 0.2 * float(f.confidence)), 3),
                    evidence_refs=list(f.evidence_refs or []),
                    provenance="evidence_store",
                    timestamp=now,
                    cost=_cost_of_class(s.get("value_class") or "regular"),
                ))

    # objective edges (bounded objective-gain from the existing engine)
    if obj is not None:
        try:
            from app.nexus.ctf_objective import (
                objective_bonus_active,
                objective_gain_for_surface,
            )
        except Exception:
            objective_bonus_active = lambda s: True      # type: ignore
            objective_gain_for_surface = lambda s, x: 0.0  # type: ignore
        active = bool(objective_bonus_active(state))
        for nid, n in nodes.items():
            if n.node_type == NODE_OBJECTIVE:
                continue
            if n.node_type == NODE_SURFACE:
                key = nid.split(":", 1)[1] if ":" in nid else ""
                s = reg.get(key)
                gain = objective_gain_for_surface(state, s) if active else 0.0
                if gain <= 0 and not active:
                    continue
                conf = min(0.9, max(0.1, 0.35 + 0.3 * max(0.0, gain)))
                _add_edge(ChainEdge(
                    edge_id=f"{nid}->objective:{obj.objective_id}",
                    source=nid,
                    target=f"objective:{obj.objective_id}",
                    edge_type=EDGE_SUPPORTS,
                    confidence=round(conf, 3),
                    evidence_refs=list(n.evidence_refs or []),
                    provenance="objective",
                    timestamp=now,
                ))
            elif n.node_type == NODE_FINDING and n.status == "SUCCEEDED":
                _add_edge(ChainEdge(
                    edge_id=f"{nid}->objective:{obj.objective_id}",
                    source=nid,
                    target=f"objective:{obj.objective_id}",
                    edge_type=EDGE_ENABLES,
                    confidence=round(min(0.9, 0.4 + 0.4 * n.confidence), 3),
                    evidence_refs=list(n.evidence_refs or []),
                    provenance="validation",
                    timestamp=now,
                ))
            elif (n.node_type == NODE_CANDIDATE and n.status != "ABANDONED"
                  and n.evidence_refs):
                # an evidence-backed candidate advances the objective when
                # validated: surface -> candidate -> objective is the minimal
                # actionable chain shape
                _add_edge(ChainEdge(
                    edge_id=f"{nid}->objective:{obj.objective_id}",
                    source=nid,
                    target=f"objective:{obj.objective_id}",
                    edge_type=EDGE_SUPPORTS,
                    confidence=round(min(0.9, 0.35 + 0.4 * n.confidence), 3),
                    evidence_refs=list(n.evidence_refs or []),
                    provenance="validation",
                    timestamp=now,
                ))
    return nodes, edges


def _host_of_target(target: str) -> str:
    t = (target or "").split("?", 1)[0]
    if "://" in t:
        return t.split("://", 1)[1].split("/", 1)[0]
    return ""


def _find_surface_key(nodes: Dict[str, ChainNode], path: str,
                      host: str) -> Optional[str]:
    """Locate a surface node for a candidate target: exact key first, then
    path-only fallback (registry hosts may be empty when the mission target
    carries the host)."""
    from app.nexus.surface_tracker import normalize_path
    path = normalize_path(path)
    exact = f"surface:{host}|{path}" if host else f"surface:|{path}"
    if exact in nodes:
        return exact.split(":", 1)[1]
    for nid, n in nodes.items():
        if n.node_type != NODE_SURFACE:
            continue
        key = nid.split(":", 1)[1] if ":" in nid else ""
        if "|" not in key:
            continue
        khost, kpath = key.split("|", 1)
        if normalize_path(kpath) == path and (not host or not khost or khost == host):
            return key
    return None


def _cost_of_class(value_class: str) -> float:
    from app.nexus.strategy_engine import _STRATEGY_COST
    base = {
        "api": "API_ENUMERATION", "file": "FILE_EXPOSURE", "auth": "AUTHENTICATION_ANALYSIS",
        "data": "ENDPOINT_ANALYSIS", "config": "CONFIGURATION_ANALYSIS",
        "regular": "ENDPOINT_ANALYSIS",
    }.get(value_class, "ENDPOINT_ANALYSIS")
    return _STRATEGY_COST.get(base, 0.4)


# ── chain generation (bounded simple paths, cycle-free) ─────────────────────

def _chains_from(state: MissionState, nodes: Dict[str, ChainNode],
                 edges: Dict[str, ChainEdge]) -> List[AttackChain]:
    """Enumerate bounded simple paths toward the objective (or the highest
    value terminal when no objective node exists). Cycle-free by
    construction: a node may appear at most once per path."""
    adj: Dict[str, List[str]] = {}
    for e in edges.values():
        adj.setdefault(e.source, []).append(e.target)
    obj_id = next((n for n in nodes if nodes[n].node_type == NODE_OBJECTIVE), None)
    roots = [n for n in nodes
             if nodes[n].node_type in (NODE_SURFACE, NODE_FINDING)]
    # deterministic ordering
    roots.sort(key=lambda n: (nodes[n].node_type != NODE_SURFACE,
                              -nodes[n].confidence))

    chains: List[AttackChain] = []
    seen_keys: Set[Tuple[str, ...]] = set()
    max_len = config.CHAIN_MAX_LENGTH

    def _walk(path: List[str], depth: int) -> None:
        if len(chains) >= config.CHAIN_MAX_CHAINS * 4:
            return
        cur = path[-1]
        if depth >= max_len:
            return
        for nxt in adj.get(cur, []):
            if nxt in path:                      # cycle prevention
                continue
            if nodes[nxt].node_type == NODE_OBJECTIVE:
                chain = _mk_chain(state, nodes, edges, path + [nxt])
                if chain is not None:
                    chains.append(chain)
                continue
            if nodes[nxt].node_type == NODE_SURFACE and nodes[nxt].status == "ABANDONED":
                continue
            _walk(path + [nxt], depth + 1)

    for root in roots:
        if obj_id is None:
            # generic missions: terminal = confirmed finding or the highest
            # value open surface; one hop is enough for generic reasoning
            for nxt in adj.get(root, []):
                chain = _mk_chain(state, nodes, edges, [root, nxt])
                if chain is not None:
                    chains.append(chain)
            continue
        _walk([root], 1)

    # dedupe by node-key sequence
    deduped: List[AttackChain] = []
    for c in chains:
        key = tuple(c.node_ids)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        deduped.append(c)
    deduped.sort(key=lambda c: -c.score)
    return deduped[: config.CHAIN_MAX_CHAINS]


def _mk_chain(state: MissionState, nodes: Dict[str, ChainNode],
              edges: Dict[str, ChainEdge],
              node_ids: List[str]) -> Optional[AttackChain]:
    if not node_ids:
        return None
    chain_edges = [edges[f"{node_ids[i]}->{node_ids[i + 1]}"]
                   for i in range(len(node_ids) - 1)
                   if f"{node_ids[i]}->{node_ids[i + 1]}" in edges]
    if not chain_edges:
        return None
    confidence = _chain_confidence(state, nodes, node_ids, chain_edges)
    if confidence < config.CHAIN_MIN_CONFIDENCE:
        return None
    return AttackChain(
        chain_id="",  # assigned by update_attack_chains (stable per node seq)
        mission_id=getattr(state, "goal", "")[:0] or "",
        node_ids=node_ids,
        edges=chain_edges,
        confidence=round(confidence, 3),
        created_at=_now(),
        updated_at=_now(),
    )


def _chain_confidence(state: MissionState, nodes: Dict[str, ChainNode],
                      node_ids: List[str],
                      chain_edges: List[ChainEdge]) -> float:
    """Conservative confidence propagation:
      base = product of edge confidences (damped),
      boost = corroboration (>= 2 sources) bounded,
      spec  = each speculative edge damps further,
      neg   = refuted/abandoned node caps the chain,
      cap at 0.95, floor at 0.05. Node count can never raise confidence."""
    if not chain_edges:
        return _FLOOR_CONFIDENCE
    prod = 1.0
    spec_edges = 0
    for e in chain_edges:
        prod *= max(_FLOOR_CONFIDENCE, min(1.0, e.confidence))
        if e.confidence < _SPECULATIVE_EDGE_CONFIDENCE:
            spec_edges += 1
    boost = 0.6 + 0.4 * min(1.0, _evidence_strength(state, [
        r for e in chain_edges for r in (e.evidence_refs or [])]))
    conf = (prod ** 0.5) * boost
    for _ in range(spec_edges):
        conf *= _SPECULATIVE_DAMPING
    for nid in node_ids:
        n = nodes.get(nid)
        if n is not None and n.status in ("REFUTED", "ABANDONED"):
            conf = min(conf, _NEGATIVE_EVIDENCE_CONF_CAP)
    return round(min(_MAX_CHAIN_CONFIDENCE, max(_FLOOR_CONFIDENCE, conf)), 3)


# ── ranking ──────────────────────────────────────────────────────────────────

def _objective_relevance(state: MissionState, chain: AttackChain) -> float:
    obj = getattr(state, "ctf_objective", None)
    if obj is None:
        return 0.5
    if "objective:" in chain.node_ids[-1]:
        return min(1.0, 0.5 + 0.5 * float(obj.objective_relevance or 0.0))
    return 0.3


def _expected_progress(state: MissionState, nodes: Dict[str, ChainNode],
                       chain: AttackChain) -> float:
    reg = _registry(state)
    gain = 0.0
    for nid in chain.node_ids:
        n = nodes.get(nid)
        if n is None:
            continue
        if n.node_type == NODE_SURFACE:
            key = nid.split(":", 1)[1] if ":" in nid else ""
            s = reg.get(key)
            if s is None:
                continue
            try:
                from app.nexus.ctf_objective import objective_gain_for_surface
                gain += max(0.0, objective_gain_for_surface(state, s))
            except Exception:
                gain += 0.1 if not s.get("probed") else 0.0
        elif n.node_type == NODE_CANDIDATE:
            gain += 0.15
        elif n.node_type == NODE_FINDING and n.status == "SUCCEEDED":
            gain += 0.4
        elif n.node_type == NODE_OBJECTIVE:
            gain += 0.3
    return min(1.0, gain)


def _chain_novelty(state: MissionState, nodes: Dict[str, ChainNode]) -> float:
    reg = _registry(state)
    untested = 0
    total = 0
    for nid, n in nodes.items():
        if n.node_type != NODE_SURFACE:
            continue
        key = nid.split(":", 1)[1] if ":" in nid else ""
        s = reg.get(key)
        total += 1
        if s is not None and not s.get("probed"):
            untested += 1
    if total == 0:
        return 0.0
    return untested / total


def _chain_exploitability(nodes: Dict[str, ChainNode]) -> float:
    best = 0.0
    for n in nodes.values():
        if n.node_type == NODE_SURFACE:
            best = max(best, _EXPLOIT_BY_CLASS.get(n.value_class, 0.05))
        elif n.node_type == NODE_CANDIDATE and n.status != "ABANDONED":
            best = max(best, 0.2)
    return best


def _chain_repetition(state: MissionState, chain: AttackChain) -> float:
    """Executed-repetition penalty from surfaces' test history + candidate
    validation attempts (never from ranking telemetry)."""
    reg = _registry(state)
    rep = 0.0
    from app.nexus.validation_control import candidate_key, tracker_for
    for nid in chain.node_ids:
        if nid.startswith("surface:"):
            s = reg.get(nid.split(":", 1)[1])
            if s is not None:
                rep += min(1.0, len(s.get("test_history") or []) * 0.10)
                rep += min(1.0, int(s.get("failed_tests") or 0) * 0.15)
        elif nid.startswith("candidate:"):
            key = nid.split(":", 1)[1]
            t = tracker_for(state, key)
            rep += min(1.0, int(t.get("attempts") or 0) * 0.10)
    return min(1.0, rep)


def _chain_cost(chain: AttackChain) -> float:
    return min(1.0, sum(max(0.0, e.cost) for e in chain.edges))


def _missing_prereqs(state: MissionState, nodes: Dict[str, ChainNode],
                     chain: AttackChain) -> List[str]:
    """Deterministic prerequisites check: a chain whose CANDIDATE node is not
    yet READY/validated, or whose surface requires a tool the mission has not
    used yet, is not actionable until those conditions hold."""
    prereqs: List[str] = []
    for nid in chain.node_ids:
        n = nodes.get(nid)
        if n is None:
            continue
        if n.node_type == NODE_CANDIDATE and n.status in ("PROPOSED",):
            prereqs.append(f"candidate {n.category} has no supporting evidence yet")
        if n.node_type == NODE_SURFACE and n.status == "PROPOSED" and not n.evidence_refs:
            prereqs.append("surface has no evidence")
    return prereqs[:2]


def _dead_end(state: MissionState, chain: AttackChain) -> float:
    try:
        from app.nexus.ctf_objective import blocked_path_penalty, dead_end_penalty
    except Exception:
        return 0.0
    # blocked objective paths
    penalty = 0.0
    obj = getattr(state, "ctf_objective", None)
    if obj is not None and obj.blocked_paths:
        for nid in chain.node_ids:
            if not nid.startswith("surface:"):
                continue
            path = nid.split(":", 1)[1].split("|", 1)[1] if "|" in nid else nid
            for b in obj.blocked_paths:
                if b.get("surface") and (b["surface"] in path or path in b["surface"]):
                    penalty += 0.25
    return min(1.0, penalty)


def rank_chains(state: MissionState, chains: List[AttackChain],
                nodes: Dict[str, ChainNode]) -> List[AttackChain]:
    """Deterministic ranking. Score = objective relevance + evidence strength
    + plausibility + expected progress + novelty + exploitability −
    speculation − cost − repetition − missing-prerequisite − time − dead-end.
    Weights mirror the StrategyEngine scale (bounded, no single term
    dominates)."""
    now = _now()
    ratio = _time_ratio(state)
    for c in chains:
        evidence_refs = [r for e in c.edges for r in (e.evidence_refs or [])]
        ev_strength = _evidence_strength(state, evidence_refs)
        spec = sum(1 for e in c.edges if e.confidence < _SPECULATIVE_EDGE_CONFIDENCE)
        spec_pen = min(1.0, spec * 0.35)
        prereqs = _missing_prereqs(state, nodes, c)
        prereq_pen = min(1.0, len(prereqs) * 0.4)
        cost = _chain_cost(c)
        rep = _chain_repetition(state, c)
        time_pen = 0.0
        if ratio < 0.33:                                   # late mission
            time_pen = 0.45 * min(1.0, (len(c.node_ids) - 2) * 0.5 + cost)
        elif ratio < 0.66:
            time_pen = 0.15 * cost
        score = (_W_OBJECTIVE * _objective_relevance(state, c)
                 + _W_EVIDENCE * ev_strength
                 + _W_PLAUSIBILITY * c.confidence
                 + _W_PROGRESS * _expected_progress(state, nodes, c)
                 + _W_NOVELTY * _chain_novelty(state, nodes)
                 + _W_EXPLOIT * _chain_exploitability(nodes)
                 - _W_SPECULATION * spec_pen
                 - _W_COST * cost
                 - _W_REPETITION * rep
                 - _W_PREREQ * prereq_pen
                 - _W_TIME * time_pen
                 - _W_DEAD_END * _dead_end(state, c))
        c.score = round(max(0.0, score), 3)
        c.prerequisites = prereqs
        c.expected_value = round(_expected_progress(state, nodes, c), 3)
        c.estimated_cost = round(cost, 3)
        c.updated_at = now
    chains.sort(key=lambda c: (-c.score, c.chain_id))
    return chains


# ── lifecycle (state machine, key-stable) ───────────────────────────────────

def _chain_key(node_ids: List[str]) -> str:
    return ">".join(node_ids)


def _suppressed(state: MissionState, key: str) -> bool:
    """A previously refuted/abandoned chain key stays suppressed unless the
    nodes gained materially new evidence (loop prevention, §20/§21)."""
    for ev in getattr(state, "attack_chain_events", None) or []:
        if ev.get("chain_key") != key:
            continue
        if ev.get("event") not in ("attack_chain_refuted", "attack_chain_abandoned"):
            continue
        refs = ev.get("evidence_ids") or []
        if _evidence_newer_than(state, refs, float(ev.get("ts") or 0.0)):
            return False
        return True
    for c in getattr(state, "attack_chains", None) or []:
        if _chain_key(c.node_ids) != key:
            continue
        if c.status not in ("REFUTED", "ABANDONED", "BLOCKED"):
            continue
        refs = [r for e in c.edges for r in (e.evidence_refs or [])]
        if _evidence_newer_than(state, refs, float(c.updated_at or 0.0)):
            return False
        return True
    return False


def _apply_transitions(state: MissionState, chains: List[AttackChain],
                       nodes: Dict[str, ChainNode]) -> None:
    """Deterministic state machine (§9):
      PROPOSED -> PARTIALLY_SUPPORTED (evidence exists)
      PARTIALLY_SUPPORTED -> READY (prereqs satisfied)
      READY -> IN_PROGRESS (planner selected / a step acted on a chain node)
      IN_PROGRESS -> SUCCEEDED (deterministic verification)
      IN_PROGRESS -> REFUTED (authoritative negative evidence)
      any -> BLOCKED (prerequisite cannot currently be satisfied)
    Abandoned/refuted candidates propagate to dependent chains."""
    obj = getattr(state, "ctf_objective", None)
    for c in chains:
        if c.status in ("SUCCEEDED", "REFUTED", "ABANDONED"):
            continue
        node_statuses = [nodes[nid].status for nid in c.node_ids
                         if nid in nodes]
        # negative evidence propagation
        if any(s in ("REFUTED", "ABANDONED") for s in node_statuses):
            if c.status != "BLOCKED":
                _set_status(state, c, "REFUTED", "authoritative negative evidence on a chain node")
            continue
        # blockers from missing prerequisites
        if c.prerequisites:
            if c.status in ("PROPOSED", "PARTIALLY_SUPPORTED", "READY", "IN_PROGRESS"):
                _set_status(state, c, "BLOCKED",
                            "required prerequisite cannot currently be satisfied: "
                            + "; ".join(c.prerequisites))
            continue
        if c.status == "BLOCKED":
            # Stage 0 fix (reasoning study §15.1): BLOCKED was a one-way
            # door — blockers were cleared but the status never re-entered
            # the live state machine, so a chain whose prerequisite later
            # materialized stayed dead for the rest of the mission.
            c.blockers = []
            _set_status(state, c, "PARTIALLY_SUPPORTED",
                        "prerequisites satisfied after unblock")
        # progress transitions
        if c.status == "PROPOSED":
            supported = any(n.status != "PROPOSED" or (n.evidence_refs and n.node_type != NODE_OBJECTIVE)
                            for n in (nodes[nid] for nid in c.node_ids if nid in nodes))
            if supported:
                _set_status(state, c, "PARTIALLY_SUPPORTED", "evidence exists on chain nodes")
        if c.status == "PARTIALLY_SUPPORTED":
            ready = all(n.status in ("PARTIALLY_SUPPORTED", "READY", "SUCCEEDED", "IN_PROGRESS")
                        or n.node_type == NODE_OBJECTIVE
                        or (n.node_type == NODE_SURFACE and n.status in ("PROPOSED", "PARTIALLY_SUPPORTED"))
                        for n in (nodes[nid] for nid in c.node_ids if nid in nodes))
            if ready:
                _set_status(state, c, "READY", "prerequisites satisfied")
        # IN_PROGRESS -> SUCCEEDED (deterministic verification)
        if c.status == "IN_PROGRESS":
            verified = _chain_verified(state, c, nodes)
            if verified:
                _set_status(state, c, "SUCCEEDED", "deterministic verification succeeded")
        # objective completion snapshot comparison
        if obj is not None and obj.completed and c.status in ("READY", "IN_PROGRESS", "PARTIALLY_SUPPORTED"):
            _set_status(state, c, "SUCCEEDED", "objective completed")


def _chain_node_paths(state: MissionState, chain: AttackChain,
                      nodes: Optional[Dict[str, ChainNode]]) -> set:
    """Paths bound to a chain's nodes: surface registry paths, candidate
    target paths, and confirmed-finding asset paths."""
    reg = _registry(state)
    paths: set = set()
    findings_by_id = {
        _finding_id(f): f
        for f in getattr(state, "findings", None) or []}
    for nid in chain.node_ids:
        if nid.startswith("surface:"):
            s = reg.get(nid.split(":", 1)[1])
            if s is not None and s.get("path"):
                paths.add(s.get("path"))
        elif nid.startswith("candidate:") and "|" in nid:
            tgt = nid.split("|", 1)[1]
            if tgt:
                paths.add(_path_of_target(tgt))
        elif nid.startswith("finding:"):
            f = findings_by_id.get(nid.split(":", 1)[1])
            if f is not None:
                paths.add(_path_of_target(_finding_asset(f)))
    return {p for p in paths if p}


def _chain_verified(state: MissionState, chain: AttackChain,
                    nodes: Optional[Dict[str, ChainNode]] = None) -> bool:
    """Deterministic success: a chain node is backed by a confirmed finding,
    a captured flag, or a validation CONFIRMED result.

    Stage 0 fix (reasoning study §15.2): CONFIRMED validation results are
    TARGET-AWARE — a result on /admin7441 verifies only chains that contain
    a node bound to /admin7441. Flag capture remains mission-global by CTF
    semantics (a flag proves the engagement's objective, not one surface);
    this is documented and covered by test_p13. When ``nodes`` is not
    supplied (legacy two-arg callers), the result branch keeps its previous
    behavior rather than silently verifying nothing."""
    node_ids = set(chain.node_ids)
    for f in getattr(state, "findings", None) or []:
        if _finding_status(f) == "confirmed" and f"finding:{_finding_id(f)}" in node_ids:
            return True
    if getattr(state, "flags_captured", None) or []:
        return True
    chain_paths = (_chain_node_paths(state, chain, nodes)
                   if nodes is not None else None)
    for r in getattr(state, "validation_results", None) or []:
        if r.get("result_class") == "CONFIRMED" or r.get("type") == "flag_captured":
            if chain_paths is None:
                return True
            if _path_of_target(str(r.get("target") or "")) in chain_paths:
                return True
    return False


def _chain_in_progress(state: MissionState, chain: AttackChain) -> bool:
    """Deterministic selection detection: the most recently executed step
    acted on one of the chain's surfaces/candidates."""
    if not state.steps:
        return False
    last = state.steps[-1]
    tool = last.tool or ""
    command = last.command or ""
    reg = _registry(state)
    targets = []
    for nid in chain.node_ids:
        if nid.startswith("surface:"):
            key = nid.split(":", 1)[1]
            s = reg.get(key)
            if s is not None:
                targets.append((s.get("path") or "", s.get("host") or ""))
        elif nid.startswith("candidate:"):
            key = nid.split(":", 1)[1]
            if "|" in key:
                cat, tgt = key.split("|", 1)
                targets.append((_path_of_target(tgt), _host_of_target(tgt)))
    for path, host in targets:
        if path and path in command:
            return True
    return False


def _set_status(state: MissionState, chain: AttackChain, status: str,
                reason: str) -> None:
    if chain.status == status:
        return
    chain.status = status
    _record(state, f"attack_chain_{status.lower().replace('_', '_')}", chain,
            reason=reason)
    # P14: every FORWARD transition is also a progression signal for the
    # investigation telemetry (bounded by CHAIN_EVENTS_CAP).
    if status in ("PARTIALLY_SUPPORTED", "READY", "IN_PROGRESS", "SUCCEEDED"):
        _record(state, "attack_chain_progressed", chain, reason=reason)


# ── main entry ───────────────────────────────────────────────────────────────

def update_attack_chains(state: MissionState) -> List[AttackChain]:
    """Regenerate + reconcile the mission's attack chains from current state.
    Key-stable: an existing chain with the same node sequence is updated in
    place (score/confidence/status), never recreated — the same path cannot
    produce unbounded telemetry. Suppressed (refuted/abandoned) chains stay
    suppressed unless new evidence arrived. Pure: no I/O, no execution."""
    from app.nexus.models import AttackChain as _AC

    nodes, edges = build_chain_graph(state)
    fresh = _chains_from(state, nodes, edges)
    rank_chains(state, fresh, nodes)

    existing: Dict[str, AttackChain] = {}
    for c in getattr(state, "attack_chains", None) or []:
        existing[_chain_key(c.node_ids)] = c

    merged: List[AttackChain] = []
    used_ids = {c.chain_id for c in getattr(state, "attack_chains", None) or []}
    for f in fresh:
        key = _chain_key(f.node_ids)
        if _suppressed(state, key):
            old = existing.get(key)
            if old is not None:
                merged.append(old)
            continue
        if key in existing:
            old = existing[key]
            old.score = f.score
            old.confidence = f.confidence
            old.expected_value = f.expected_value
            old.estimated_cost = f.estimated_cost
            old.edges = f.edges
            old.prerequisites = f.prerequisites
            old.updated_at = f.updated_at
            merged.append(old)
        else:
            n = 1
            while f"ch{n}" in used_ids:
                n += 1
            f.chain_id = f"ch{n}"
            used_ids.add(f.chain_id)
            f.mission_id = _mission_id(state)
            obj = getattr(state, "ctf_objective", None)
            f.objective_id = obj.objective_id if obj is not None else ""
            if obj is not None:
                f.objective_progress_at_creation = round(float(obj.progress or 0.0), 3)
            _record(state, "attack_chain_created", f, reason="chain generated from state")
            merged.append(f)

    # IN_PROGRESS selection detection (only for live chains)
    for c in merged:
        if c.status in ("PROPOSED", "PARTIALLY_SUPPORTED", "READY"):
            if _chain_in_progress(state, c):
                _set_status(state, c, "IN_PROGRESS", "planner selected a step on this chain")
                c.selected_count += 1
                _record(state, "attack_chain_selected", c, reason="step executed on chain path")

    _apply_transitions(state, merged, nodes)

    # prune (bounds + suppression by policy)
    kept: List[AttackChain] = []
    for c in merged:
        if c.status in ("SUCCEEDED", "REFUTED"):
            kept.append(c)
            continue
        if len(c.node_ids) > config.CHAIN_MAX_LENGTH:
            _set_status(state, c, "ABANDONED", "chain exceeds maximum length")
            continue
        if c.confidence < config.CHAIN_MIN_CONFIDENCE:
            _set_status(state, c, "ABANDONED", "confidence below floor")
            continue
        if c.score <= 0 and c.status in ("PROPOSED", "PARTIALLY_SUPPORTED", "READY"):
            _set_status(state, c, "ABANDONED", "expected value non-positive")
            continue
        if _time_ratio(state) < 0.15 and c.status not in ("IN_PROGRESS", "READY"):
            _set_status(state, c, "ABANDONED", "insufficient mission time")
            continue
        kept.append(c)

    state.attack_chains = kept[: config.CHAIN_MAX_CHAINS]
    try:
        _snapshot_mission(state)
    except Exception:
        pass
    return state.attack_chains


def _mission_id(state: MissionState) -> str:
    return str(hash((state.goal or "") + "|" + (state.target or "")) & 0xFFFF)


def _next_chain_id(state: MissionState, chain: AttackChain) -> str:
    used = {c.chain_id for c in getattr(state, "attack_chains", None) or []}
    n = 1
    while f"ch{n}" in used:
        n += 1
    return f"ch{n}"


# ── planner-facing helpers (bounded bonuses, never overriding) ───────────────

def chain_bonus_for_strategy(state: MissionState, strategy: Any) -> float:
    """Bounded ranking bonus a strategy receives when its target surfaces
    advance a live (READY/IN_PROGRESS) chain. 0 when no chains exist."""
    chains = getattr(state, "attack_chains", None) or []
    if not chains:
        return 0.0
    reg = _registry(state)
    surf_keys = set(getattr(strategy, "target_surface_ids", ()) or ())
    best = 0.0
    for c in chains:
        status = c.status if hasattr(c, "status") else c.get("status")
        if status not in ("READY", "IN_PROGRESS", "PARTIALLY_SUPPORTED"):
            continue
        node_ids = c.node_ids if hasattr(c, "node_ids") else c.get("node_ids", [])
        for nid in node_ids:
            if not nid.startswith("surface:"):
                continue
            key = nid.split(":", 1)[1]
            s = reg.get(key)
            if s is None or key not in surf_keys:
                continue
            score = c.score if hasattr(c, "score") else c.get("score", 0.0)
            best = max(best, min(config.CHAIN_BONUS_MAX,
                                 score * 0.08))
    return round(best, 3)


# ── operational reasoning: next transitions per active chain ────────────────

def next_transitions(state: MissionState) -> List[Dict[str, Any]]:
    """For every ACTIVE chain, compute the deterministic next transition:
    completed nodes, blocked nodes, missing prerequisites, the first
    actionable edge (its target node = the next investigative step), and
    the evidence needed. This is what makes the graph OPERATIONAL planning
    state rather than a reporting artifact. Pure — never executes."""
    chains = list(getattr(state, "attack_chains", None) or [])
    if not chains:
        return []
    reg = _registry(state)
    out: List[Dict[str, Any]] = []
    for c in sorted(chains, key=lambda c: -c.score):
        if c.status in ("SUCCEEDED", "REFUTED", "ABANDONED", "BLOCKED"):
            continue
        completed: List[str] = []
        blocked: List[str] = []
        next_node: Optional[str] = None
        evidence_needed: List[str] = []
        for nid in c.node_ids:
            n = nodes_status_of(state, reg, nid)
            status = n["status"]
            if status in ("SUCCEEDED",):
                completed.append(nid)
            elif status in ("REFUTED", "ABANDONED"):
                blocked.append(nid)
            elif next_node is None:
                next_node = nid
                if not n.get("evidence_refs"):
                    evidence_needed.append(nid)
        if next_node is None:
            # all concrete nodes done; the transition left is to objective
            next_node = "objective" if any(
                nid.startswith("objective:") for nid in c.node_ids) else None
        out.append({
            "chain_id": c.chain_id,
            "score": round(c.score, 3),
            "confidence": round(c.confidence, 3),
            "status": c.status,
            "completed_nodes": len(completed),
            "blocked_nodes": len(blocked),
            "missing_prerequisites": list(c.prerequisites),
            "next_node": next_node,
            "next_node_label": _node_short(next_node),
            "next_action": _next_action_for(state, reg, next_node),
            "evidence_required": evidence_needed,
            "expected_value": round(c.expected_value, 3),
        })
        if len(out) >= 6:
            break
    return out


def nodes_status_of(state: MissionState, reg: Dict[str, Dict[str, Any]],
                    nid: str) -> Dict[str, Any]:
    """Live status of a chain node id (deterministic projection)."""
    ntype, _, key = nid.partition(":")
    if ntype == "surface":
        s = reg.get(key)
        if s is None:
            return {"status": "PROPOSED", "evidence_refs": []}
        st = (s.get("status") or "").upper()
        live = ("SUCCEEDED" if st == "CONFIRMED"
                else "REFUTED" if st == "REFUTED"
                else "ABANDONED" if st == "ABANDONED"
                else "PARTIALLY_SUPPORTED" if s.get("probed") else "PROPOSED")
        return {"status": live,
                "evidence_refs": list(s.get("evidence_refs") or [])}
    if ntype == "candidate":
        from app.nexus.validation_control import tracker_for
        t = tracker_for(state, key)
        if t.get("abandoned"):
            return {"status": "REFUTED" if t.get("last_result_class") == "REFUTED"
                    else "ABANDONED", "evidence_refs": []}
        attempts = int(t.get("attempts", 0) or 0)
        if t.get("escalated"):
            return {"status": "READY", "evidence_refs": []}
        return {"status": "PARTIALLY_SUPPORTED" if attempts else "PROPOSED",
                "evidence_refs": []}
    if ntype == "finding":
        for f in getattr(state, "findings", None) or []:
            fid = f.get("id") if isinstance(f, dict) else getattr(f, "id", "")
            status = (f.get("validation_status") if isinstance(f, dict)
                      else getattr(f, "validation_status", ""))
            if fid == key:
                return {"status": "SUCCEEDED" if status == "confirmed" else "PROPOSED",
                        "evidence_refs": []}
        return {"status": "PROPOSED", "evidence_refs": []}
    return {"status": "PROPOSED", "evidence_refs": []}


def _node_short(nid: Optional[str]) -> str:
    if not nid:
        return ""
    ntype, _, key = nid.partition(":")
    if ntype == "surface" and "|" in key:
        key = key.split("|", 1)[1]
    return f"{ntype.lower()}:{key[:48]}"


def _next_action_for(state: MissionState,
                     reg: Dict[str, Dict[str, Any]],
                     next_node: Optional[str]) -> str:
    """Deterministic human/planner-readable action for a chain's next node."""
    if not next_node:
        return ""
    ntype, _, key = next_node.partition(":")
    if ntype == "surface":
        s = reg.get(key)
        path = (s.get("path") if s else key.split("|")[-1]) or "/"
        probed = bool(s.get("probed")) if s else False
        if not probed:
            return f"probe {path} with local_http_fetch (unexplored surface)"
        return f"re-examine {path} responses for untested behavior"
    if ntype == "candidate":
        cat = key.split("|")[0] if "|" in key else key
        return f"validate {cat} candidate ({key.split('|')[-1][:48]})"
    if ntype == "finding":
        return "confirm finding with positive proof-grade evidence"
    if next_node == "objective":
        return "chain reaches objective on current evidence"
    return ""


def chain_probe_step(state: MissionState) -> Optional[Any]:
    """P16 Fix 3: the cheapest useful action for the top active chain.

    Deterministic: walk ranked live chains, take the first whose next
    transition targets an UNPROBED surface, and return a single gated
    local_http_fetch MissionStep for it (deduped via probed_urls, budget-
    gated by the caller exactly like cheap_validation_probe). The planner
    inserts it ahead of generic work; executing it moves the chain forward
    (update_attack_chains marks IN_PROGRESS on the next reconcile).
    Returns None when no actionable unprobed chain surface exists.
    Pure builder — never executes anything itself."""
    try:
        transitions = next_transitions(state)
    except Exception:
        return None
    probed = {p.rstrip("/") for p in getattr(state, "probed_urls", None) or []}
    hostport = ""
    reg = _registry(state)
    for s in reg.values():
        if s.get("host"):
            hostport = s["host"]
            break
    if not hostport:
        from urllib.parse import urlsplit
        _t = state.target or ""
        hostport = urlsplit(_t).netloc if "://" in _t else _t
    for t in transitions:
        nid = t.get("next_node") or ""
        if not nid.startswith("surface:"):
            continue
        key = nid.split(":", 1)[1]
        s = reg.get(key)
        if s is None or s.get("probed"):
            continue
        path = (s.get("path") or "/").split("?")[0]
        url = f"http://{hostport}{path}"
        if url.rstrip("/") in probed:
            continue
        from app.nexus.models import MissionStep
        return MissionStep(
            id=0,
            description=f"chain {t.get('chain_id')}: probe {path}",
            tool="local_http_fetch",
            command=f"local_http_fetch {url}",
            status="pending")
    return None


def chain_next_action_render(state: MissionState, n: int = 3) -> str:
    """Prompt block: what each top chain wants NEXT (operational directive)."""
    transitions = next_transitions(state)
    if not transitions:
        return ""
    lines = ["CHAIN NEXT ACTIONS (deterministic — advancing a high-value "
             "incomplete chain outranks isolated work):"]
    for t in transitions[:n]:
        lines.append(
            f"- chain {t['chain_id']} (score {t['score']}, conf {t['confidence']}, "
            f"{t['completed_nodes']} done, {t['blocked_nodes']} blocked): "
            f"{t['next_action'] or 'no actionable transition'}")
        if t["missing_prerequisites"]:
            lines.append(f"  missing: {'; '.join(t['missing_prerequisites'])}")
    return "\n".join(lines)


def chain_bonus_for_candidate(state: MissionState, pf: Any) -> float:
    """Bounded bonus for candidates that advance a live chain (read-only;
    the planner applies it to ordering, never to confidence). A candidate
    earns the bonus when it is a chain node OR when its surface is on a
    live chain — the chain says the surface matters next, so validating
    its candidate advances the path."""
    chains = getattr(state, "attack_chains", None) or []
    if not chains:
        return 0.0
    pf_key = f"{pf.category}|{pf.target or ''}"
    path = _path_of_target(pf.target or "")
    host = _host_of_target(pf.target or "")
    skey = None
    reg = _registry(state)
    exact = f"{host}|{path}" if host else f"|{path}"
    if exact in reg:
        skey = exact
    else:
        for k, s in reg.items():
            if "|" not in k:
                continue
            khost, kpath = k.split("|", 1)
            if kpath == path and (not host or not khost or khost == host):
                skey = k
                break
    best = 0.0
    for c in chains:
        status = c.status if hasattr(c, "status") else c.get("status")
        if status not in ("READY", "IN_PROGRESS", "PARTIALLY_SUPPORTED"):
            continue
        node_ids = c.node_ids if hasattr(c, "node_ids") else c.get("node_ids", [])
        score = c.score if hasattr(c, "score") else c.get("score", 0.0)
        if any(nid == f"candidate:{pf_key}" for nid in node_ids):
            best = max(best, min(config.CHAIN_BONUS_MAX, score * 0.10))
        elif skey is not None and any(nid == f"surface:{skey}" for nid in node_ids):
            best = max(best, min(config.CHAIN_BONUS_MAX, score * 0.06))
    return round(best, 3)


def chain_directive_render(state: MissionState, n: int = 3) -> str:
    """Prompt block: the deterministic chain ranking (authoritative, like the
    strategy directive). Explains WHY the top investigations matter."""
    chains = getattr(state, "attack_chains", None) or []
    if not chains:
        return ""
    lines = ["ATTACK CHAINS (deterministic reasoning — which paths matter):"]
    _sorted_chains = sorted(
        chains,
        key=lambda c: -(c.score if hasattr(c, "score") else c.get("score", 0.0))
    )[:n]
    for i, c in enumerate(_sorted_chains, start=1):
        labels = []
        reg = _registry(state)
        node_ids = c.node_ids if hasattr(c, "node_ids") else c.get("node_ids", [])
        for nid in node_ids:
            ntype, key = nid.split(":", 1)
            if ntype == "surface":
                s = reg.get(key)
                labels.append(s.get("path", "") if s else key.split("|")[-1])
            elif ntype == "candidate":
                labels.append(key.split("|")[0])
            elif ntype == "finding":
                labels.append("finding")
            else:
                labels.append("objective")
        score = c.score if hasattr(c, "score") else c.get("score", 0.0)
        confidence = c.confidence if hasattr(c, "confidence") else c.get("confidence", 0.0)
        status = c.status if hasattr(c, "status") else c.get("status", "")
        cost = c.estimated_cost if hasattr(c, "estimated_cost") else c.get("estimated_cost", 0.0)
        blockers = c.blockers if hasattr(c, "blockers") else c.get("blockers", [])
        lines.append(
            f"{i}. {' -> '.join(labels)} "
            f"(score {score:.2f}, conf {confidence:.2f}, "
            f"state {status}, cost {cost:.2f})")
        if blockers:
            lines.append(f"   blockers: {'; '.join(blockers[:2])}")
    lines.append("RULE: prefer steps that advance a live chain over isolated "
                 "candidates; never repeat a refuted chain path.")
    return "\n".join(lines)


# ── telemetry (bounded, redacted — no credentials/tokens/payloads) ──────────

def _record(state: MissionState, event: str, chain: AttackChain,
            reason: str = "") -> None:
    events = getattr(state, "attack_chain_events", None)
    if events is None:
        events = []
        state.attack_chain_events = events
    rec = {
        "event": event,
        "mission_id": chain.mission_id,
        "chain_id": chain.chain_id,
        "chain_key": _chain_key(chain.node_ids),
        "objective_id": chain.objective_id,
        "node_ids": chain.node_ids[: config.CHAIN_MAX_LENGTH],
        "edge_ids": [e.edge_id for e in chain.edges],
        "confidence": round(chain.confidence, 3),
        "score": round(chain.score, 3),
        "reason": reason or "",
        "evidence_ids": [r for e in chain.edges for r in (e.evidence_refs or [])][:8],
        "time_remaining": round(_remaining_time(state), 1),
        "ts": _now(),
    }
    events.append(rec)
    if len(events) > config.CHAIN_EVENTS_CAP:
        del events[: len(events) - config.CHAIN_EVENTS_CAP]


def telemetry(state: MissionState) -> List[Dict[str, Any]]:
    """Redactable chain telemetry snapshot (node paths are mission-scope
    data already present in reports; no values ever appear)."""
    return list(getattr(state, "attack_chain_events", None) or [])


def finalize_chains(state: MissionState) -> None:
    """Mission-end reconciliation: no chain may remain IN_PROGRESS."""
    for c in list(getattr(state, "attack_chains", None) or []):
        if c.status == "IN_PROGRESS":
            if _chain_verified(state, c):
                _set_status(state, c, "SUCCEEDED", "deterministic verification succeeded")
            else:
                _set_status(state, c, "ABANDONED", "mission ended without verification")
    try:
        _snapshot_mission(state)
    except Exception:
        pass


def chain_summary(state: MissionState) -> Dict[str, Any]:
    """Compact mission-level chain statistics (redacted, report-safe)."""
    chains = getattr(state, "attack_chains", None) or []
    def _st(c): return c.status if hasattr(c, "status") else c.get("status")
    def _sc(c): return c.score if hasattr(c, "score") else c.get("score", 0.0)
    def _sel(c): return c.selected_count if hasattr(c, "selected_count") else c.get("selected_count", 0)
    return {
        "chains_created": sum(1 for ev in (getattr(state, "attack_chain_events", None) or [])
                              if ev.get("event") == "attack_chain_created"),
        "chains_active": sum(1 for c in chains if _st(c) in
                             ("PROPOSED", "PARTIALLY_SUPPORTED", "READY", "IN_PROGRESS")),
        "chains_selected": sum(1 for c in chains if _sel(c) > 0),
        "chains_blocked": sum(1 for c in chains if _st(c) == "BLOCKED"),
        "chains_succeeded": sum(1 for c in chains if _st(c) == "SUCCEEDED"),
        "chains_refuted": sum(1 for c in chains if _st(c) == "REFUTED"),
        "chains_abandoned": sum(1 for c in chains if _st(c) == "ABANDONED"),
        "top_chain_score": round(max([_sc(c) for c in chains] or [0.0]), 3),
    }


# ── AttackGraph API integration (bounded in-memory mission snapshot) ────────
# The legacy /graph/attack endpoint renders static MITRE technique maps from
# ScanResult rows. The Phase 6 chains are mission-bound (in-memory): the
# engine keeps ONE bounded, redacted snapshot of the latest mission's chain
# graph so the existing AttackGraph router can serve it without a second
# graph implementation or persistence layer. Node labels are mission-scope
# paths (already present in reports); no values ever appear.

_EMPTY_CHAIN_SNAPSHOT: Dict[str, Any] = {
    "mission_id": "", "target": "", "ts": 0.0,
    "chains": [], "summary": {}, "nodes": [], "edges": [],
}
LAST_MISSION_CHAINS: Dict[str, Any] = dict(_EMPTY_CHAIN_SNAPSHOT)
_MISSION_CHAINS_BY_TENANT: Dict[Tuple[str, str], Dict[str, Any]] = {}


def _resolve_chain_tenant_scope(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> Optional[Tuple[str, str]]:
    from app.core.tenant_context import current_tenant_ctx, get_current_tenant_context

    raw_ctx = current_tenant_ctx.get(None)
    if raw_ctx is not None:
        ctx = get_current_tenant_context()
        if ctx is None or not getattr(ctx, "is_valid", False):
            return None
        ctx_org = str(getattr(ctx, "organization_id", "") or "").strip()
        ctx_ws = str(getattr(ctx, "workspace_id", "") or "").strip()
        if not ctx_org or not ctx_ws:
            return None
        if organization_id is not None and str(organization_id).strip() != ctx_org:
            raise ValueError("CROSS_TENANT_DENIED: Explicit organization_id mismatches active TenantContext")
        if workspace_id is not None and str(workspace_id).strip() != ctx_ws:
            raise ValueError("CROSS_TENANT_DENIED: Explicit workspace_id mismatches active TenantContext")
        return ctx_org, ctx_ws

    if organization_id is not None and workspace_id is not None:
        clean_org = str(organization_id).strip()
        clean_ws = str(workspace_id).strip()
        if clean_org and clean_ws:
            return clean_org, clean_ws

    return None


def _snapshot_mission(
    state: MissionState,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> None:
    scope = _resolve_chain_tenant_scope(organization_id, workspace_id)
    if scope is None:
        return
    nodes, edges = build_chain_graph(state)
    chains = list(getattr(state, "attack_chains", None) or [])
    _MISSION_CHAINS_BY_TENANT[scope] = {
        "mission_id": _mission_id(state),
        "target": (state.target or "")[:80],
        "ts": _now(),
        "chains": [
            {
                "chain_id": c.chain_id,
                "objective_id": c.objective_id,
                "node_ids": c.node_ids[: config.CHAIN_MAX_LENGTH],
                "edge_ids": [e.edge_id for e in c.edges],
                "confidence": round(c.confidence, 3),
                "score": round(c.score, 3),
                "expected_value": round(c.expected_value, 3),
                "estimated_cost": round(c.estimated_cost, 3),
                "status": c.status,
                "blockers": list(c.blockers[:3]),
                "evidence_ids": [r for e in c.edges
                                 for r in (e.evidence_refs or [])][:10],
                "provenance": c.provenance,
                "created_at": round(c.created_at, 1),
                "updated_at": round(c.updated_at, 1),
                "selected_count": c.selected_count,
            }
            for c in sorted(chains, key=lambda c: -c.score)
        ][: config.CHAIN_MAX_CHAINS],
        "summary": chain_summary(state),
        "nodes": [
            {
                "id": n.node_id,
                "type": n.node_type,
                "label": n.label[:60],
                "status": n.status,
                "confidence": round(n.confidence, 3),
                "value_class": n.value_class,
                "category": n.category,
                "evidence_ids": list(n.evidence_refs[:8]),
            }
            for n in nodes.values()
        ][: config.CHAIN_MAX_NODES],
        "edges": [
            {
                "id": e.edge_id,
                "source": e.source,
                "target": e.target,
                "type": e.edge_type,
                "confidence": round(e.confidence, 3),
                "provenance": e.provenance,
                "evidence_ids": list(e.evidence_refs[:8]),
            }
            for e in edges.values()
        ][: config.CHAIN_MAX_EDGES],
    }


def mission_chain_snapshot(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Read-only tenant-scoped snapshot for the AttackGraph router (safe empty on missing context)."""
    scope = _resolve_chain_tenant_scope(organization_id, workspace_id)
    if scope is None:
        return dict(_EMPTY_CHAIN_SNAPSHOT)
    return dict(_MISSION_CHAINS_BY_TENANT.get(scope, _EMPTY_CHAIN_SNAPSHOT))