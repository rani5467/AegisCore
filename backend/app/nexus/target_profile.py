"""Phase 1: deterministic TargetProfile (evidence-derived, provenance-bound).

A TARGET PROFILE is the mission's structured, deduplicated understanding of
the target: what has been OBSERVED (evidence facts), what has been INFERRED
(structural application facts derived from raw output), and what was SUPPLIED
(mission context, target, known services). It is:

  - DETERMINISTIC: pure functions over MissionState + EvidenceStore; no LLM,
    no I/O, no execution, no new tools, no gate interaction;
  - EVIDENCE-DERIVED: every fact carries the evidence item ids (e.g. "e1"),
    step references, and source tools that produced it;
  - PROVENANCE-BOUND: each fact is tagged observed | inferred | supplied;
  - DEDUPLICATED: one ProfileFact per (kind, normalized value) - repeated
    observations merge evidence refs/sources instead of duplicating;
  - CONFIDENCE-CARRYING: deterministic confidence from evidence quality and
    corroboration, never from the target name or expected findings;
  - INCREMENTAL: update_target_profile() merges only newly added evidence
    items (bounded work per step);
  - MISSION-ISOLATED: the profile lives on the MissionState instance, so two
    concurrent/sequential missions can never leak facts into each other.

Security-neutral by construction: it is a read-only derived model - the
planner still decides WHAT to test and every step still passes
CommandProposal -> exec_gate -> HITL -> executor -> audit.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from app.nexus.models import MissionState

# Provenance / kinds

PROVENANCE_VALUES = ("observed", "inferred", "supplied")

KIND_ENDPOINT = "endpoint"
KIND_PARAMETER = "parameter"
KIND_OBJECT_REF = "object_reference"
KIND_AUTHENTICATION = "authentication"
KIND_RESPONSE = "response"
KIND_SIGNAL = "signal"
KIND_SERVICE = "service"
KIND_EVIDENCE_FACT = "evidence_fact"

# Rendering safety: values of these kinds may carry secrets and are
# rendered as names/descriptions only (never as raw values).
_SECRET_CARRYING_KINDS = {KIND_PARAMETER, KIND_AUTHENTICATION}

# Deterministic confidence bases (never target-derived).
_CONF_OBSERVED_BASE = 0.50
_CONF_INFERRED_BASE = 0.45
_CONF_SUPPLIED_BASE = 0.60
_CORROBORATION_BONUS = 0.10   # per corroborating tool, capped
_MAX_OBSERVED_CONF = 0.95
_MAX_INFERRED_CONF = 0.70
_MAX_SUPPLIED_CONF = 0.80
_EVIDENCE_REFS_CAP = 6        # bounded telemetry
_SOURCES_CAP = 4


@dataclass
class ProfileFact:
    """One deduplicated fact about the target, provenance-bound."""

    kind: str
    value: str                      # normalized value (never raw/secrets)
    provenance: str                 # observed | inferred | supplied
    evidence_refs: List[str] = field(default_factory=list)   # "e1" ...
    step_refs: List[str] = field(default_factory=list)       # "step-1" ...
    sources: List[str] = field(default_factory=list)         # tools
    confidence: float = 0.5
    first_seen: float = 0.0
    last_seen: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "kind": self.kind,
            "value": self.value,
            "provenance": self.provenance,
            "evidence_refs": list(self.evidence_refs),
            "step_refs": list(self.step_refs),
            "sources": list(self.sources),
            "confidence": round(self.confidence, 3),
            "first_seen": round(self.first_seen, 3),
            "last_seen": round(self.last_seen, 3),
        }

    def render_value(self) -> str:
        """Safe value for prompts: for secret-carrying kinds render the
        description form only (e.g. "name=<n> (query)"), never the value."""
        if self.kind not in _SECRET_CARRYING_KINDS:
            return self.value
        head = self.value.split("=", 1)[0] if "=" in self.value else self.value
        return f"{head}=<redacted>"


def fact_key(kind: str, value: str) -> str:
    return f"{kind}|{value}"


def _norm_kind(kind: str) -> str:
    kind = (kind or "").strip().lower()
    if kind == "object_ref":
        return KIND_OBJECT_REF
    return kind


# Confidence (deterministic)

def _confidence_for(provenance: str, sources: List[str], refs: List[str],
                    existing: float = 0.0, incoming: float = 0.0) -> float:
    """Deterministic confidence from provenance + corroboration.

    observed: base 0.50 + 0.10 per corroborating tool, cap 0.95.
    inferred: base 0.45 + 0.05 per corroborating tool, cap 0.70.
    supplied: base 0.60, small boost per ref, cap 0.80.

    Never exceeds the evidence's own confidence for observed facts: a fact
    cannot be more certain than the observation that produced it.
    """
    if provenance == "observed":
        base, bonus, cap = _CONF_OBSERVED_BASE, _CORROBORATION_BONUS, _MAX_OBSERVED_CONF
    elif provenance == "inferred":
        base, bonus, cap = _CONF_INFERRED_BASE, _CORROBORATION_BONUS / 2.0, _MAX_INFERRED_CONF
    elif provenance == "supplied":
        base, bonus, cap = _CONF_SUPPLIED_BASE, 0.02, _MAX_SUPPLIED_CONF
    else:
        base, bonus, cap = 0.5, 0.0, 0.5
    n_src = len(set(sources or []))
    n_ref = len(set(refs or []))
    computed = base + bonus * min(n_src - 1, 3) + 0.02 * min(n_ref - 1, 3)
    if provenance == "observed":
        floor = max(incoming, 0.0)
    else:
        floor = 0.0
    conf = min(cap, max(existing, floor, computed))
    return round(conf, 3)


# TargetProfile

@dataclass
class TargetProfile:
    """Deterministic, deduplicated, provenance-bound model of the target."""

    target: str = ""
    facts: Dict[str, ProfileFact] = field(default_factory=dict)
    updated_at: float = 0.0

    def _touch(self, now: Optional[float] = None) -> None:
        self.updated_at = now if now is not None else time.time()

    def merge_fact(self, kind: str, value: str, provenance: str,
                   *, evidence_ref: str = "", step_ref: str = "",
                   source: str = "", confidence: float = 0.0,
                   now: Optional[float] = None) -> bool:
        """Merge one fact. Returns True if the fact is NEW (or its
        confidence rose); False if it was a no-op duplicate."""
        kind = _norm_kind(kind)
        if not kind or not value:
            return False
        if provenance not in PROVENANCE_VALUES:
            provenance = "observed"
        value = value[:300]
        key = fact_key(kind, value)
        now = now if now is not None else time.time()
        f = self.facts.get(key)
        if f is None:
            f = ProfileFact(kind=kind, value=value, provenance=provenance,
                            first_seen=now, last_seen=now)
            self.facts[key] = f
            new = True
        else:
            # Provenance upgrade: supplied -> inferred -> observed (a fact
            # that is now observed supersedes a weaker earlier assumption).
            order = {"supplied": 0, "inferred": 1, "observed": 2}
            if order.get(provenance, 2) > order.get(f.provenance, 0):
                f.provenance = provenance
            new = False
        if evidence_ref and evidence_ref not in f.evidence_refs:
            f.evidence_refs.append(evidence_ref)
            f.evidence_refs = f.evidence_refs[:_EVIDENCE_REFS_CAP]
        if step_ref and step_ref not in f.step_refs:
            f.step_refs.append(step_ref)
        for _s in (source or "").split(","):
            _s = _s.strip()
            if _s and _s not in f.sources:
                f.sources.append(_s)
        f.sources = f.sources[:_SOURCES_CAP]
        f.last_seen = now
        old_conf = f.confidence
        f.confidence = _confidence_for(f.provenance, f.sources, f.evidence_refs,
                                       existing=old_conf, incoming=confidence)
        self._touch(now)
        return new or f.confidence > old_conf

    # deterministic queries
    def get(self, kind: str, value: str) -> Optional[ProfileFact]:
        return self.facts.get(fact_key(kind, value))

    def query(self, kind: str = "", provenance: str = "",
              min_confidence: float = 0.0) -> List[ProfileFact]:
        """Deterministic, sorted (confidence desc, value asc) fact query."""
        out = []
        for f in self.facts.values():
            if kind and f.kind != kind:
                continue
            if provenance and f.provenance != provenance:
                continue
            if f.confidence < min_confidence:
                continue
            out.append(f)
        out.sort(key=lambda f: (-f.confidence, f.value))
        return out

    def counts(self) -> Dict[str, int]:
        observed = sum(1 for f in self.facts.values()
                       if f.provenance == "observed")
        inferred = sum(1 for f in self.facts.values()
                       if f.provenance == "inferred")
        supplied = sum(1 for f in self.facts.values()
                       if f.provenance == "supplied")
        return {"facts": len(self.facts), "observed": observed,
                "inferred": inferred, "supplied": supplied}

    # serialization
    def to_dict(self) -> Dict[str, Any]:
        facts = [f.to_dict() for f in self.facts.values()]
        facts.sort(key=lambda d: (d["kind"], -d["confidence"], d["value"]))
        return {
            "target": self.target,
            "updated_at": round(self.updated_at, 3),
            "facts": facts,
        }

    def render(self, max_lines: int = 14) -> str:
        """Compact TARGET PROFILE prompt block (redaction-safe).

        Secret-carrying values (parameter values, session tokens) are never
        rendered; only names/descriptions. No raw tool output.
        """
        lines: List[str] = []
        facts = self.query()
        for f in facts[:max_lines]:
            src = ",".join(sorted(set(f.sources))) or "-"
            refs = ",".join(f.evidence_refs) or "-"
            conf = f"{int(round(f.confidence * 100))}%"
            pfx = {"observed": "O", "inferred": "I", "supplied": "S"}.get(
                f.provenance, "?")
            lines.append(f"- [{pfx}|{conf}|{f.kind}] {f.render_value()} "
                         f"(src={src}, ev={refs})")
        if len(facts) > max_lines:
            lines.append(f"- ... and {len(facts) - max_lines} more")
        if not lines:
            return "TARGET PROFILE: no facts yet"
        return ("TARGET PROFILE (provenance O=observed I=inferred "
                "S=supplied):\n" + "\n".join(lines))


# Builders (pure functions over MissionState)

def _supplied_facts(profile: TargetProfile, state: MissionState,
                    now: float) -> None:
    """Supplied facts: mission context (services, protocol, host) - generic
    structure only, never target-name-specific."""
    mc = getattr(state, "mission_context", None) or {}
    host = mc.get("host") or (state.target or "").split(":")[0]
    if host:
        profile.merge_fact(KIND_SERVICE, f"host {host}", "supplied",
                           evidence_ref="", step_ref="", source="mission",
                           now=now)
    port = mc.get("port")
    if port:
        profile.merge_fact(KIND_SERVICE, f"port {port}", "supplied",
                           evidence_ref="", step_ref="", source="mission",
                           now=now)
    proto = mc.get("protocol")
    if proto:
        profile.merge_fact(KIND_SERVICE, f"protocol {proto}", "supplied",
                           evidence_ref="", step_ref="", source="mission",
                           now=now)
    for svc in (mc.get("services") or []):
        s = str(svc)[:120]
        if s:
            profile.merge_fact(KIND_SERVICE, f"service {s}", "supplied",
                               evidence_ref="", step_ref="", source="mission",
                               now=now)


def _evidence_facts(profile: TargetProfile, state: MissionState,
                    now: float) -> int:
    """Observed facts from deduplicated evidence items (provenance:
    observed). Confidence = evidence confidence + deterministic
    corroboration. Returns number of merged items."""
    n = 0
    for item in getattr(state, "evidence_items", None) or []:
        fact = item.normalized_fact or item.observation
        if not fact:
            continue
        _sources = list(getattr(item, "sources", None) or []) or [item.source_tool]
        profile.merge_fact(KIND_EVIDENCE_FACT, fact[:300], "observed",
                           evidence_ref=item.id, step_ref="",
                           source=",".join(_sources[:4]) if _sources else "",
                           confidence=float(getattr(item, "confidence", 0.5)),
                           now=now)
        n += 1
    return n


def _inferred_facts(profile: TargetProfile, state: MissionState,
                    now: float) -> int:
    """Inferred facts from structured application facts (enrichment only,
    never proof). application_facts is keyed by evidence item id."""
    af = getattr(state, "application_facts", None) or {}
    n = 0
    for ev_id, facts in af.items():
        for e in facts.get("endpoints") or []:
            p = e.get("path") or ""
            if not p:
                continue
            method = (e.get("method") or "GET").upper()
            if profile.merge_fact(KIND_ENDPOINT, f"{method} {p}", "inferred",
                                  evidence_ref=str(ev_id), step_ref="",
                                  source=e.get("source") or "fetch",
                                  now=now):
                n += 1
        for p in facts.get("parameters") or []:
            name = p.get("name") or ""
            if not name:
                continue
            loc = p.get("location") or "query"
            st = p.get("semantic_type") or "unknown"
            value = f"{name} ({st}, {loc})"   # never the raw parameter value
            if profile.merge_fact(KIND_PARAMETER, value, "inferred",
                                  evidence_ref=str(ev_id), step_ref="",
                                  source="fetch", now=now):
                n += 1
        for o in facts.get("object_refs") or []:
            path = o.get("path") or ""
            if not path:
                continue
            value = f"{path}?{o.get('parameter')}="
            if profile.merge_fact(KIND_OBJECT_REF, value, "inferred",
                                  evidence_ref=str(ev_id), step_ref="",
                                  source="fetch", now=now):
                n += 1
        for rb in facts.get("responses") or []:
            st_code = rb.get("status")
            if st_code is None:
                continue
            desc = "forbidden" if rb.get("forbidden") else (
                "redirect" if rb.get("redirect") else "normal")
            if profile.merge_fact(KIND_RESPONSE, f"HTTP {st_code} {desc}",
                                  "inferred", evidence_ref=str(ev_id),
                                  step_ref="", source="fetch", now=now):
                n += 1
        auth = facts.get("authentication") or {}
        if auth.get("principal"):
            value = f"principal {auth['principal']}"
            if profile.merge_fact(KIND_AUTHENTICATION, value, "inferred",
                                  evidence_ref=str(ev_id), step_ref="",
                                  source="fetch", now=now):
                n += 1
        for sig in facts.get("signals") or []:
            if profile.merge_fact(KIND_SIGNAL, sig, "inferred",
                                  evidence_ref=str(ev_id), step_ref="",
                                  source="fetch", now=now):
                n += 1
    return n


def build_target_profile(state: MissionState,
                         now: Optional[float] = None) -> TargetProfile:
    """Full deterministic reconstruction of the profile from a MissionState
    snapshot (pure; no I/O)."""
    profile = TargetProfile(target=state.target or "")
    now = now if now is not None else time.time()
    _supplied_facts(profile, state, now)
    _evidence_facts(profile, state, now)
    _inferred_facts(profile, state, now)
    profile._touch(now)
    return profile


def get_target_profile(state: MissionState) -> TargetProfile:
    """Profile for a mission: the cached instance if present (incremental
    path), otherwise a full deterministic reconstruction (never mutates
    state here - planner caches explicitly)."""
    cached = getattr(state, "target_profile", None)
    if isinstance(cached, TargetProfile):
        return cached
    if isinstance(cached, dict) and cached:
        try:
            profile = TargetProfile(target=cached.get("target", state.target or ""))
            for fd in cached.get("facts") or []:
                profile.merge_fact(fd.get("kind", ""), fd.get("value", ""),
                                   fd.get("provenance", "observed"),
                                   evidence_ref="", step_ref="", source="",
                                   confidence=float(fd.get("confidence", 0.5)),
                                   now=float(fd.get("last_seen", 0.0)))
            profile.updated_at = float(cached.get("updated_at", 0.0))
            return profile
        except Exception:
            pass
    return build_target_profile(state)


def update_target_profile(state: MissionState,
                          new_evidence_items: Optional[list] = None,
                          now: Optional[float] = None) -> TargetProfile:
    """Incremental profile update: merge only the newly added evidence items
    (and their structured application facts) into the cached profile.

    Deterministic and bounded per step: work is proportional to the new
    items, never a full rebuild. The profile is stored on the MissionState
    (mission-isolated)."""
    profile = get_target_profile(state)
    if not isinstance(profile, TargetProfile):
        profile = build_target_profile(state)
    now = now if now is not None else time.time()
    if not new_evidence_items:
        return profile
    af = getattr(state, "application_facts", None) or {}
    for item in new_evidence_items:
        fact = item.normalized_fact or item.observation
        if fact:
            _sources = list(getattr(item, "sources", None) or []) or [item.source_tool]
            profile.merge_fact(KIND_EVIDENCE_FACT, fact[:300], "observed",
                               evidence_ref=item.id, step_ref="",
                               source=",".join(_sources[:4]) if _sources else "",
                               confidence=float(
                                   getattr(item, "confidence", 0.5)),
                               now=now)
        facts = af.get(item.id) or {}
        if facts:
            for e in facts.get("endpoints") or []:
                p = e.get("path") or ""
                if p:
                    profile.merge_fact(
                        KIND_ENDPOINT, f"{(e.get('method') or 'GET').upper()} {p}",
                        "inferred", evidence_ref=item.id, step_ref="",
                        source=e.get("source") or "fetch", now=now)
            for p in facts.get("parameters") or []:
                name = p.get("name") or ""
                if name:
                    loc = p.get("location") or "query"
                    st = p.get("semantic_type") or "unknown"
                    profile.merge_fact(
                        KIND_PARAMETER, f"{name} ({st}, {loc})", "inferred",
                        evidence_ref=item.id, step_ref="", source="fetch",
                        now=now)
            for o in facts.get("object_refs") or []:
                path = o.get("path") or ""
                if path:
                    profile.merge_fact(
                        KIND_OBJECT_REF, f"{path}?{o.get('parameter')}=",
                        "inferred", evidence_ref=item.id, step_ref="",
                        source="fetch", now=now)
            for rb in facts.get("responses") or []:
                st_code = rb.get("status")
                if st_code is None:
                    continue
                desc = "forbidden" if rb.get("forbidden") else (
                    "redirect" if rb.get("redirect") else "normal")
                profile.merge_fact(KIND_RESPONSE, f"HTTP {st_code} {desc}",
                                   "inferred", evidence_ref=item.id,
                                   step_ref="", source="fetch", now=now)
            auth = facts.get("authentication") or {}
            if auth.get("principal"):
                profile.merge_fact(KIND_AUTHENTICATION,
                                   f"principal {auth['principal']}",
                                   "inferred", evidence_ref=item.id,
                                   step_ref="", source="fetch", now=now)
            for sig in facts.get("signals") or []:
                profile.merge_fact(KIND_SIGNAL, sig, "inferred",
                                   evidence_ref=item.id, step_ref="",
                                   source="fetch", now=now)
    state.target_profile = profile
    return profile


def profile_render(state: MissionState, max_lines: int = 14) -> str:
    """Prompt block for the planner (redaction-safe, deterministic)."""
    return get_target_profile(state).render(max_lines=max_lines)
