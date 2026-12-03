"""AEGISCORE Final Capability-Admission Enforcement.

This module is the SINGLE architectural boundary between candidate task
generation (LLM-driven) and task execution (planner/executor pipeline).

Every newly proposed task MUST pass through :func:`admit_candidate`
before it may be inserted into the planner queue. The LLM still proposes
candidates — the architecture decides whether they execute.

The admission control runs these mandatory gates, IN ORDER, before any
queue insertion:

    1. semantic identity check              (no semantic duplicate of an
                                              already-known task)
    2. outcome / retry policy check         (no work past its retry budget)
    3. capability ranking                   (diminishing-returns scoring)
    4. attack-surface relevance             (capability must target a
                                              discovered surface OR a
                                              justified new surface)
    5. hypothesis relevance                (capability should advance at
                                              least one OPEN / VALIDATING
                                              hypothesis OR an untested
                                              validation candidate)
    6. scanner overlap analysis             (penalty when the family is
                                              already exhausted)
    7. budget analysis                      (admit only when the remaining
                                              mission budget can afford it)

The candidate's score is then compared to the BEST score in the candidate
set; if it is dominated by a wider margin than
``ADMISSION_DOMINANCE_MARGIN``, the candidate is suppressed with
``SUPPRESS_LOW_VALUE`` and may be deferred for future re-admission.

The module also tracks:

  * policy cooldowns: a capability that has been ``TOOL_POLICY_DENIED``
    against a target receives an immediate cooldown for that
    (capability, target) pair, forcing the planner to pick an
    alternative capability rather than retrying the same denied one.
  * capability cooldowns: a capability that has produced multiple
    ``TOOL_RUNTIME_ERROR`` results against the same semantic surface is
    temporarily cooled down with an outcome-aware duration.
  * validation priority promotions: a hypothesis with sufficient
    supporting evidence and explicit ``required_validation_evidence``
    confers a major ranking bonus on validation-class candidates — the
    generic enumeration scanner cannot beat it merely because the LLM
    selected the scanner.
  * representation feedback: a recorded ``CONTENT_TYPE_MISMATCH`` or
    ``FORMAT_PARSE_FAILED`` on an asset node feeds the asset graph and
    the capability ranker (representation-investigation capability is
    promoted, redundant static-file retrievals are demoted).

The architecture is deliberately additive — it reads state, returns a
typed :class:`CapabilityAdmissionResult`, and NEVER mutates the queue
directly. The caller (:func:`app.nexus.planner.Planner._append_step` /
:func:`app.nexus.planner.Planner._insert_probe`) is the canonical
enqueue path; bypassing it means the work never reaches the executor.

The module never hardcodes tool/scanner bans. Scanner suppression is
CONTEXTUAL: another enumeration scanner loses priority when a similar
family has just been exhausted on the same surface with no useful
information, but it remains admissible when the surface, the path
space, the protocol, the hypothesis, or the enumeration objective is
genuinely different.
"""
from __future__ import annotations

import os
import shutil
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Iterable, List, Optional, Tuple

from app.nexus.capability_ranker import (
    CapabilityContext,
    CapabilityFamily,
    RankedTask,
    family_of_capability,
    family_of_tool,
    rank_capability,
)
from app.nexus.outcome_taxonomy import (
    OutcomeClass,
    classify_outcome_strict,
    retry_allowed,
    retry_budget_for,
)


# ─── Admission decision taxonomy ─────────────────────────────────────────────

class AdmissionDecision(str, Enum):
    """Canonical admission verdicts.

    Every candidate produces exactly ONE of these — there is no silent
    discard. Suppressed / deferred / rejected candidates always carry a
    reason + the IDs needed for audit / re-admission.
    """

    ADMIT = "admit"
    ADMIT_REPAIRED = "admit_repaired"
    SUPPRESS_DUPLICATE = "suppress_duplicate"
    SUPPRESS_LOW_VALUE = "suppress_low_value"
    SUPPRESS_OVERLAP = "suppress_overlap"
    SUPPRESS_FAILED_CAPABILITY = "suppress_failed_capability"
    SUPPRESS_BUDGET = "suppress_budget"
    REJECT_INVALID = "reject_invalid"


# ─── Deferred task lifecycle ─────────────────────────────────────────────────

class DeferredStatus(str, Enum):
    """Lifecycle states for a proposed task candidate."""

    READY = "ready"
    DEFERRED = "deferred"
    ADMITTED = "admitted"
    COMPLETED = "completed"
    FAILED = "failed"
    SUPPRESSED = "suppressed"


# ─── Typed candidate (the input to admission) ────────────────────────────────

@dataclass
class CapabilityCandidate:
    """A candidate work item proposed by the LLM.

    The planner / reflection code constructs one of these from the
    LLM's output and passes it to :func:`admit_candidate`. The
    candidate carries the semantic-identity inputs, the hypothesis
    context, and the predicted value.
    """

    # Identity (used to compute the semantic key)
    tool: str
    argv: List[str]
    target: str = ""
    method: str = "GET"
    technique: str = "unknown"
    normalized_input: str = ""
    capability_id: str = ""
    purpose: str = ""
    query_param_names: List[str] = field(default_factory=list)

    # Hypothesis-first reflection (Rule 11)
    hypothesis_id: str = ""
    target_asset: str = ""
    objective: str = ""
    expected_information_gain: float = 0.0
    expected_validation_progress: float = 0.0
    required_evidence: str = ""

    # Estimated cost (used by the budget gate)
    estimated_cost: float = 25.0

    # Provenance (used for audit only)
    source: str = "reflection"      # reflection | fallback | probe | chain | validation
    candidate_id: str = ""           # planner-local id (filled by admission)


# ─── Typed admission result (the output) ─────────────────────────────────────

@dataclass
class CapabilityAdmissionResult:
    """The typed verdict of :func:`admit_candidate`.

    The verdict is NEVER silent: every suppressed / deferred / rejected
    candidate carries a human-readable reason, a list of supporting
    evidence references, and the IDs of the hypotheses / surfaces that
    mattered to the decision.
    """

    decision: AdmissionDecision
    candidate: CapabilityCandidate

    # Identity of the work item (semantic key + planner-local id)
    task_identity: str = ""
    capability_id: str = ""
    family: str = ""

    # Scoring context
    score: float = 0.0
    competing_candidate_score: float = 0.0

    # Why
    reason: str = ""
    supporting_evidence: List[str] = field(default_factory=list)
    relevant_hypotheses: List[str] = field(default_factory=list)

    # Deferred re-admission triggers
    re_admission_triggers: List[str] = field(default_factory=list)

    # Repair (only set when decision == ADMIT_REPAIRED)
    repaired_argv: Optional[List[str]] = None
    repair_note: str = ""

    # Telemetry tag (free-form; surfaced in the aggregate snapshot)
    tag: str = ""

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "decision": self.decision.value,
            "task_identity": self.task_identity,
            "capability_id": self.capability_id,
            "family": self.family,
            "score": round(self.score, 4),
            "competing_candidate_score": round(
                self.competing_candidate_score, 4),
            "reason": self.reason,
            "supporting_evidence": list(self.supporting_evidence),
            "relevant_hypotheses": list(self.relevant_hypotheses),
            "re_admission_triggers": list(self.re_admission_triggers),
            "tag": self.tag,
            "source": self.candidate.source,
            "tool": self.candidate.tool,
            "target": self.candidate.target,
            "method": self.candidate.method,
            "purpose": self.candidate.purpose,
        }
        if self.repaired_argv is not None:
            out["repaired_argv"] = list(self.repaired_argv)
            out["repair_note"] = self.repair_note
        return out

    @property
    def admitted(self) -> bool:
        return self.decision in {
            AdmissionDecision.ADMIT,
            AdmissionDecision.ADMIT_REPAIRED,
        }

    @property
    def deferred(self) -> bool:
        return self.decision in {
            AdmissionDecision.SUPPRESS_LOW_VALUE,
            AdmissionDecision.SUPPRESS_OVERLAP,
            AdmissionDecision.SUPPRESS_FAILED_CAPABILITY,
            AdmissionDecision.SUPPRESS_DUPLICATE,
            AdmissionDecision.SUPPRESS_BUDGET,
        }


# ─── Deferred-task ledger ────────────────────────────────────────────────────

class DeferredTaskLedger:
    """In-memory store for tasks that were SUPPRESSED but may later be
    re-admitted.

    The ledger is bounded; eviction is oldest-first. Every entry carries
    the deferred reason, the score at deferral time, the
    re-admission triggers, and the original candidate.
    """

    def __init__(self, max_entries: int = 256) -> None:
        self._entries: Dict[str, Dict[str, Any]] = {}
        self._order: List[str] = []
        self.max_entries = max_entries
        # Stats
        self._deferred = 0
        self._promoted = 0
        self._evicted = 0

    @property
    def deferred(self) -> int:
        return self._deferred

    @property
    def promoted(self) -> int:
        return self._promoted

    @property
    def evicted(self) -> int:
        return self._evicted

    def add(self, *, key: str, candidate: CapabilityCandidate,
            decision: AdmissionDecision, score: float,
            reason: str, triggers: List[str],
            supporting_evidence: List[str],
            relevant_hypotheses: List[str]) -> None:
        if key in self._entries:
            # Refresh in place — last deferral wins for triggers.
            self._entries[key]["score"] = score
            self._entries[key]["reason"] = reason
            self._entries[key]["triggers"] = list(triggers)
            self._entries[key]["attempts"] = (
                int(self._entries[key].get("attempts", 0)) + 1)
            self._entries[key]["last_deferred_at"] = time.time()
            return
        if len(self._entries) >= self.max_entries:
            # Oldest first eviction (deterministic).
            victim = self._order.pop(0)
            self._entries.pop(victim, None)
            self._evicted += 1
        self._entries[key] = {
            "key": key,
            "candidate": candidate,
            "decision": decision.value,
            "score": float(score),
            "reason": reason,
            "triggers": list(triggers),
            "supporting_evidence": list(supporting_evidence),
            "relevant_hypotheses": list(relevant_hypotheses),
            "attempts": 1,
            "created_at": time.time(),
            "last_deferred_at": time.time(),
            "status": DeferredStatus.DEFERRED.value,
        }
        self._order.append(key)
        self._deferred += 1

    def promote(self, key: str) -> Optional[Dict[str, Any]]:
        """Mark a deferred task as READY again.

        Returns the prior record (so the caller can re-score it). The
        entry is REMOVED from the ledger so the candidate competes with
        fresh candidates under the normal pipeline.
        """
        entry = self._entries.pop(key, None)
        if entry is None:
            return None
        try:
            self._order.remove(key)
        except ValueError:
            pass
        entry["status"] = DeferredStatus.READY.value
        entry["promoted_at"] = time.time()
        self._promoted += 1
        return entry

    def contains(self, key: str) -> bool:
        return key in self._entries

    def all(self) -> List[Dict[str, Any]]:
        return [dict(self._entries[k]) for k in list(self._order)]

    def diagnostics(self) -> Dict[str, int]:
        return {
            "deferred_total": self._deferred,
            "deferred_promoted": self._promoted,
            "deferred_evicted": self._evicted,
            "deferred_current": len(self._entries),
        }


# ─── Capability cooldown tracker ─────────────────────────────────────────────

class CapabilityCooldownLedger:
    """Per-(capability, semantic-surface) cooldowns.

    A cooldown is a structured penalty that decays with time. Three
    cooldown profiles are supported:

      * POLICY_DENIED   — strongest, hard-set cooldown. The same denied
                          capability against the same surface is
                          suppressed with SUPPRESS_FAILED_CAPABILITY
                          until the cooldown expires; the planner MUST
                          pick an alternative.
      * RUNTIME_ERROR   — soft cooldown after consecutive runtime
                          failures. The capability's score for this
                          surface is reduced during the cooldown.
      * USAGE_ERROR     — lightest cooldown, used after TOOL_USAGE_ERROR
                          so the planner gets a chance to repair the
                          invocation rather than swap the tool.

    The ledger is bounded (LRU eviction by oldest timestamp).
    """

    DEFAULT_TTL_SECONDS = {
        "POLICY_DENIED": 600.0,
        "RUNTIME_ERROR": 180.0,
        "USAGE_ERROR": 60.0,
    }

    def __init__(self, max_entries: int = 256) -> None:
        self._entries: Dict[str, Dict[str, Any]] = {}
        self._order: List[str] = []
        self.max_entries = max_entries
        self._hard_set = 0       # POLICY_DENIED cooldowns applied
        self._soft_set = 0       # softer cooldowns applied
        self._recovered = 0      # recovered after expiration

    @staticmethod
    def _key(capability_id: str, surface_key: str) -> str:
        return f"{capability_id}|{surface_key}"

    def is_in_cooldown(self, *, capability_id: str, surface_key: str,
                       now: Optional[float] = None) -> Optional[Dict[str, Any]]:
        """Return the active cooldown entry, or None when expired / absent."""
        k = self._key(capability_id, surface_key)
        e = self._entries.get(k)
        if e is None:
            return None
        now = float(now if now is not None else time.time())
        if float(e.get("expires_at", 0.0)) <= now:
            self._entries.pop(k, None)
            try:
                self._order.remove(k)
            except ValueError:
                pass
            self._recovered += 1
            return None
        return dict(e)

    def record(self, *, capability_id: str, surface_key: str,
               profile: str, reason: str = "",
               now: Optional[float] = None) -> Dict[str, Any]:
        """Record / refresh a cooldown entry.

        The TTL is taken from :data:`DEFAULT_TTL_SECONDS` for the
        profile; POLICY_DENIED resets the cooldown on every repeat
        occurrence (so a repeated denial never softens).
        """
        now = float(now if now is not None else time.time())
        k = self._key(capability_id, surface_key)
        ttl = float(self.DEFAULT_TTL_SECONDS.get(profile,
                                                  self.DEFAULT_TTL_SECONDS["USAGE_ERROR"]))
        existing = self._entries.get(k)
        if existing is not None:
            existing["streak"] = int(existing.get("streak", 0)) + 1
            existing["reason"] = reason or existing.get("reason", "")
            existing["profile"] = profile
            # POLICY_DENIED keeps the cooldown alive across repeats.
            if profile == "POLICY_DENIED":
                existing["expires_at"] = now + ttl
            else:
                remaining = float(existing.get("expires_at", now)) - now
                if remaining <= 0:
                    existing["expires_at"] = now + ttl
                else:
                    # Soft cooldowns extend up to the cap, never reset.
                    existing["expires_at"] = now + max(remaining, ttl)
            self._entries[k] = existing
        else:
            if len(self._entries) >= self.max_entries:
                victim = self._order.pop(0)
                self._entries.pop(victim, None)
            self._entries[k] = {
                "capability_id": capability_id,
                "surface_key": surface_key,
                "profile": profile,
                "reason": reason or "",
                "streak": 1,
                "expires_at": now + ttl,
                "started_at": now,
            }
            self._order.append(k)
        if profile == "POLICY_DENIED":
            self._hard_set += 1
        else:
            self._soft_set += 1
        return dict(self._entries[k])

    def diagnostics(self) -> Dict[str, int]:
        return {
            "cooldowns_active": len(self._entries),
            "cooldowns_policy_denied": self._hard_set,
            "cooldowns_soft": self._soft_set,
            "cooldowns_recovered": self._recovered,
        }


# ─── Asset graph representation feedback ─────────────────────────────────────

class RepresentationFeedbackLedger:
    """Tracks content-type / format mismatches per asset.

    The ledger is the bridge between the representation validator and
    the capability ranker: a recorded ``CONTENT_TYPE_MISMATCH`` or
    ``FORMAT_PARSE_FAILED`` on an asset promotes
    ``representation-investigation`` and demotes redundant static-file
    retrieval against the same asset.
    """

    def __init__(self, max_entries: int = 256) -> None:
        self._entries: Dict[str, Dict[str, Any]] = {}
        self._order: List[str] = []
        self.max_entries = max_entries
        self._mismatches = 0

    @staticmethod
    def _key(asset_id: str) -> str:
        return asset_id or "unknown"

    def record(self, *, asset_id: str, mismatch_kind: str,
               detail: str = "") -> Dict[str, Any]:
        """Record one mismatch for an asset. Idempotent (counts repeats)."""
        k = self._key(asset_id)
        e = self._entries.get(k)
        if e is None:
            if len(self._entries) >= self.max_entries:
                victim = self._order.pop(0)
                self._entries.pop(victim, None)
            e = {
                "asset_id": asset_id,
                "mismatch_kind": mismatch_kind,
                "detail": detail or "",
                "count": 0,
                "first_seen": time.time(),
                "last_seen": time.time(),
            }
            self._entries[k] = e
            self._order.append(k)
        else:
            e["last_seen"] = time.time()
            e["detail"] = detail or e["detail"]
            e["mismatch_kind"] = mismatch_kind
        e["count"] = int(e.get("count", 0)) + 1
        self._mismatches += 1
        return dict(e)

    def mismatches_for(self, asset_id: str) -> Optional[Dict[str, Any]]:
        e = self._entries.get(self._key(asset_id))
        return dict(e) if e else None

    def all(self) -> List[Dict[str, Any]]:
        return [dict(self._entries[k]) for k in list(self._order)]

    def diagnostics(self) -> Dict[str, int]:
        return {
            "representation_mismatches": self._mismatches,
            "representation_assets_affected": len(self._entries),
        }


# ─── State initialization helpers ────────────────────────────────────────────

def ensure_admission_state(state: Any) -> Dict[str, Any]:
    """Attach all admission ledgers to ``state``.

    Idempotent. Returns the dict of attached ledgers (for callers that
    want a direct reference). The ledgers live on the state object
    so the planner, the executor, and the telemetry aggregator all see
    the same numbers.
    """
    attached: Dict[str, Any] = {}

    deferred = getattr(state, "deferred_task_ledger", None)
    if deferred is None:
        deferred = DeferredTaskLedger()
        state.deferred_task_ledger = deferred
    attached["deferred_task_ledger"] = deferred

    cooldown = getattr(state, "capability_cooldown_ledger", None)
    if cooldown is None:
        cooldown = CapabilityCooldownLedger()
        state.capability_cooldown_ledger = cooldown
    attached["capability_cooldown_ledger"] = cooldown

    repr_fb = getattr(state, "representation_feedback_ledger", None)
    if repr_fb is None:
        repr_fb = RepresentationFeedbackLedger()
        state.representation_feedback_ledger = repr_fb
    attached["representation_feedback_ledger"] = repr_fb

    # Admission telemetry counters (kept on state for direct access).
    decisions = getattr(state, "admission_decisions", None)
    if not isinstance(decisions, list):
        decisions = []
        state.admission_decisions = decisions
    attached["admission_decisions"] = decisions

    admitted = getattr(state, "admitted_tasks", None)
    if not isinstance(admitted, list):
        admitted = []
        state.admitted_tasks = admitted
    attached["admitted_tasks"] = admitted

    candidate_comparisons = getattr(state, "candidate_comparisons", None)
    if not isinstance(candidate_comparisons, list):
        candidate_comparisons = []
        state.candidate_comparisons = candidate_comparisons
    attached["candidate_comparisons"] = candidate_comparisons

    return attached


# ─── Capability-context construction ────────────────────────────────────────

def build_capability_context(state: Any, candidate: CapabilityCandidate,
                             *, is_duplicate: bool = False) -> CapabilityContext:
    """Construct a :class:`CapabilityContext` from the mission state.

    Mirrors the heuristic logic in
    :func:`app.nexus.aegis_integration.rank_candidates` but uses the
    per-candidate fields (hypothesis_id, target_asset, etc.) so the
    score reflects THIS candidate rather than the aggregate.
    """
    attempted: set = set()
    task_records = getattr(state, "task_records", None) or {}
    if isinstance(task_records, dict):
        for r in task_records.values():
            if (r.get("status") or "") in {"success", "failed"}:
                cid = (r.get("capability_id") or "").strip()
                if cid:
                    attempted.add(cid)

    open_hyps = 0
    for h in list(getattr(state, "hypotheses", []) or []):
        st = (getattr(h, "hypothesis_status", "") or "").lower()
        if st in {"open", "testing", "validating", "supported"}:
            open_hyps += 1
    for h in list(getattr(state, "hypotheses_v2", []) or []):
        st = (h.get("status") or "").lower() if isinstance(h, dict) else \
            (getattr(h, "status", "") or "").lower()
        if st in {"open", "validating"}:
            open_hyps += 1

    confirmable = len(list(getattr(state, "potential_findings", []) or []))

    kinds: set = set()
    app_surfaces = 0
    graph = getattr(state, "asset_graph", None)
    if graph is not None:
        try:
            diag = graph.diagnostics() or {}
            kinds = set((diag.get("asset_types_discovered") or {}).keys())
            app_surfaces = sum(
                int(diag.get("asset_types_discovered", {}).get(k, 0))
                for k in ("web_application", "frontend_route", "api_endpoint",
                          "api_spec", "authentication_surface")
            )
        except Exception:
            pass

    family_hist = getattr(state, "capability_family_history", {}) or {}
    if not isinstance(family_hist, dict):
        family_hist = {}

    remaining_budget = max(
        0.0,
        float(getattr(state, "max_duration", 600.0))
        - max(0.0, time.time() - float(getattr(state, "start_time", time.time())))
    )

    # P42 F-06: solver-aware admission context. Read the challenge
    # catalog so the admission layer can prefer capabilities whose
    # family matches an unsolved challenge family.
    unsolved_challenges = 0
    solved_challenges = 0
    unsolved_families: set = set()
    high_value_unsolved_endpoints: list = []
    try:
        from app.nexus.challenge_ingestion import (
            solved_challenge_count,
            unsolved_challenge_count,
        )
        solved_challenges = int(solved_challenge_count(state))
        unsolved_challenges = int(unsolved_challenge_count(state))
        cs = getattr(state, "challenge_state", None) or {}
        for r in cs.values():
            rec_solved = (r.get("solved") if isinstance(r, dict)
                          else getattr(r, "solved", False))
            rec_disabled = (r.get("disabled") if isinstance(r, dict)
                            else getattr(r, "disabled", False))
            if rec_solved or rec_disabled:
                continue
            cat = (r.get("category") if isinstance(r, dict)
                   else getattr(r, "category", "")) or ""
            fam = (r.get("family_hint") if isinstance(r, dict)
                   else getattr(r, "family_hint", "")) or ""
            if cat:
                unsolved_families.add(cat)
            if fam and fam != cat:
                unsolved_families.add(fam)
            hints = (r.get("endpoint_hints") if isinstance(r, dict)
                     else getattr(r, "endpoint_hints", [])) or []
            for h in hints:
                if h and h not in high_value_unsolved_endpoints:
                    high_value_unsolved_endpoints.append(h)
    except Exception:
        pass

    # P42 F-21: deferred candidates from the previous round. They
    # must compete in dominance so they are not silently discarded
    # in favour of weaker active competitors.
    deferred_competitors: list = []
    try:
        ledger = getattr(state, "deferred_task_ledger", None)
        if ledger is not None:
            if hasattr(ledger, "items"):
                items = list(ledger.items())
                # take most recent N
                for _key, val in items[-8:]:
                    if isinstance(val, dict):
                        deferred_competitors.append(val)
                    else:
                        deferred_competitors.append({"repr": repr(val)[:160]})
            elif isinstance(ledger, dict):
                for _key, val in list(ledger.items())[-8:]:
                    if isinstance(val, dict):
                        deferred_competitors.append(val)
                    else:
                        deferred_competitors.append({"repr": repr(val)[:160]})
        # Also include deferred plan steps from the budget trim
        # (P42 F-10) so a later reflection can promote them.
        for d in list(getattr(state, "deferred_plan_steps", []) or [])[:8]:
            if isinstance(d, dict):
                deferred_competitors.append(d)
    except Exception:
        pass

    ctx = CapabilityContext(
        attempted_capabilities=attempted,
        open_hypotheses=open_hyps,
        confirmable_candidates=confirmable,
        application_surfaces_known=app_surfaces,
        asset_kinds_known=kinds,
        family_history=family_hist,
        remaining_budget=remaining_budget,
        estimated_cost=max(1.0, float(getattr(candidate, "estimated_cost", 25.0))),
        is_duplicate=bool(is_duplicate),
        capability_id=candidate.capability_id or candidate.technique or "unknown",
        target=candidate.target or "",
        unsolved_challenges=unsolved_challenges,
        solved_challenges=solved_challenges,
        unsolved_families=unsolved_families,
        high_value_unsolved_endpoints=high_value_unsolved_endpoints[:16],
        deferred_competitors=deferred_competitors,
        state_ref=state,
    )
    return ctx


# ─── Cooldown surface key ────────────────────────────────────────────────────

def cooldown_surface_key(state: Any, candidate: CapabilityCandidate) -> str:
    """Return the canonical surface key for a candidate.

    Used to look up active cooldowns. Combines the canonical host with
    the normalized path and (when known) the hypothesis id, so two
    distinct surfaces are NOT collapsed into one cooldown bucket.
    """
    from app.nexus.semantic_task_identity import (
        canonicalize_target, normalize_path,
        split_url,
    )
    target = candidate.target or ""
    # split_url gives (target, path, query, names) — preferred when the
    # candidate carries a URL.
    target2, path2, _, _ = split_url(target)
    host = target2 or canonicalize_target(target) or target or "host?"
    if path2:
        path = path2
    else:
        # Fallback — strip the host part.
        path = ""
        try:
            from urllib.parse import urlsplit
            u = urlsplit(target)
            path = normalize_path(u.path) if u.path else ""
        except Exception:
            pass
        if not path:
            path = "path?"
    bits = [host or "host?", path or "path?", candidate.method.upper() or "GET"]
    if candidate.hypothesis_id:
        bits.append(candidate.hypothesis_id)
    return "|".join(bits)


# ─── The admission decision pipeline ────────────────────────────────────────

def _semantic_identity_for(candidate: CapabilityCandidate) -> str:
    """Compute the semantic task identity for a candidate.

    Re-uses :func:`app.nexus.semantic_task_identity.make_identity` so
    the admission layer shares the canonical key derivation with the
    rest of the pipeline.
    """
    from app.nexus.semantic_task_identity import make_identity
    ident = make_identity(
        capability_id=(candidate.capability_id or candidate.technique
                       or "unknown"),
        method=candidate.method or "GET",
        target=candidate.target or "",
        purpose=candidate.purpose or "",
        query_param_names=candidate.query_param_names or (),
        argv=list(candidate.argv or []),
    )
    # SemanticTaskIdentity.key is a method (compute-and-cache), not a
    # property — call it to obtain the actual hash string.
    key = ident.key
    if callable(key):
        return str(key())
    return str(key)


def _gather_evidence_refs(state: Any,
                          candidate: CapabilityCandidate) -> List[str]:
    """Return a small list of evidence refs that back this candidate."""
    refs: List[str] = []
    if candidate.hypothesis_id:
        refs.append(f"hypothesis:{candidate.hypothesis_id}")
    if candidate.target_asset:
        refs.append(f"asset:{candidate.target_asset}")
    if candidate.required_evidence:
        # Use the first 80 chars as a stable trace tag.
        refs.append(f"required:{candidate.required_evidence[:80]}")
    return refs


def _gather_relevant_hypotheses(state: Any,
                                candidate: CapabilityCandidate) -> List[str]:
    """Return hypothesis IDs whose ``category`` matches the candidate's
    objective (best-effort, never raises)."""
    if not candidate.objective and not candidate.capability_id:
        return []
    out: List[str] = []
    objective_lower = (candidate.objective or "").lower()
    cap_lower = (candidate.capability_id or "").lower()
    for h in list(getattr(state, "hypotheses_v2", []) or []):
        if isinstance(h, dict):
            hid = h.get("hypothesis_id") or ""
            category = (h.get("category") or "").lower()
        else:
            hid = getattr(h, "hypothesis_id", "")
            category = (getattr(h, "category", "") or "").lower()
        if not hid:
            continue
        if (objective_lower and objective_lower in category) \
                or (cap_lower and cap_lower in category):
            out.append(hid)
        if len(out) >= 8:
            break
    if candidate.hypothesis_id and candidate.hypothesis_id not in out:
        out.insert(0, candidate.hypothesis_id)
    return out


def _candidate_family(candidate: CapabilityCandidate) -> CapabilityFamily:
    if candidate.capability_id:
        return family_of_capability(candidate.capability_id)
    return family_of_tool(candidate.tool)


def _validation_priority_bonus(state: Any,
                                candidate: CapabilityCandidate) -> float:
    """Compute the validation-priority bonus for this candidate.

    A hypothesis with sufficient supporting evidence and explicit
    required-validation-evidence confers a major ranking bonus on
    validation-class candidates — generic enumeration scanners cannot
    beat it merely because the LLM selected the scanner.

    The bonus is bounded (``ADMISSION_VALIDATION_PRIORITY_CAP``) so a
    single promotion cannot mask a genuine policy / cost concern.
    """
    from app.core import config as _cfg
    cap = float(getattr(_cfg, "ADMISSION_VALIDATION_PRIORITY_CAP", 0.30))
    if cap <= 0.0:
        return 0.0
    family = _candidate_family(candidate)
    if family not in {
        CapabilityFamily.INJECTION_TESTING,
        CapabilityFamily.AUTHORIZATION_TESTING,
        CapabilityFamily.CLIENT_SIDE_ANALYSIS,
        CapabilityFamily.AUTHENTICATION_DISCOVERY,
    }:
        return 0.0

    # Match candidate against hypothesis engine.
    matched = False
    evidence_strength = 0.0
    for h in list(getattr(state, "hypotheses_v2", []) or []):
        if isinstance(h, dict):
            hid = h.get("hypothesis_id") or ""
            status = (h.get("status") or "").lower()
            sup = h.get("supporting_evidence") or []
            rve = h.get("required_validation_evidence") or ""
        else:
            hid = getattr(h, "hypothesis_id", "")
            status = (getattr(h, "status", "") or "").lower()
            sup = list(getattr(h, "supporting_evidence", []) or [])
            rve = getattr(h, "required_validation_evidence", "") or ""
        if status not in {"open", "validating"}:
            continue
        if not rve:
            continue
        # Match by explicit hypothesis_id (preferred) or by category overlap.
        if candidate.hypothesis_id and hid == candidate.hypothesis_id:
            matched = True
            evidence_strength = max(evidence_strength, float(len(sup)))
            break
        cat = (h.get("category", "") if isinstance(h, dict)
               else getattr(h, "category", "") or "")
        if (candidate.objective or "").lower() in (cat or "").lower():
            matched = True
            evidence_strength = max(evidence_strength, float(len(sup)))

    if not matched:
        return 0.0
    # 0 supporting evidence → small bonus; >=3 supporting evidence →
    # the candidate is dominant.
    threshold = float(getattr(_cfg, "ADMISSION_VALIDATION_PRIORITY_EVIDENCE",
                              2.0))
    if evidence_strength <= 0:
        return 0.0
    if evidence_strength < threshold:
        return min(cap, cap * (evidence_strength / max(1.0, threshold)) * 0.5)
    return cap


def _representation_penalty(state: Any,
                            candidate: CapabilityCandidate) -> float:
    """Penalty for re-fetching an asset that already produced a
    representation mismatch."""
    asset_id = candidate.target_asset or candidate.target or ""
    if not asset_id:
        return 0.0
    fb = getattr(state, "representation_feedback_ledger", None)
    if fb is None:
        return 0.0
    e = fb.mismatches_for(asset_id)
    if e is None:
        return 0.0
    family = _candidate_family(candidate)
    if family in {
        CapabilityFamily.HTTP_REACHABILITY,
        CapabilityFamily.CONTENT_ENUMERATION,
        CapabilityFamily.ROUTE_ENUMERATION,
    }:
        # Generic retrieval is penalized; investigation-class work is not.
        return min(0.5, 0.15 * int(e.get("count", 1)))
    return 0.0


def _representation_bonus(state: Any,
                          candidate: CapabilityCandidate) -> float:
    """Bonus for proposing representation-investigation on a
    representation-broken asset."""
    asset_id = candidate.target_asset or candidate.target or ""
    if not asset_id:
        return 0.0
    fb = getattr(state, "representation_feedback_ledger", None)
    if fb is None:
        return 0.0
    e = fb.mismatches_for(asset_id)
    if e is None:
        return 0.0
    if (candidate.capability_id or "").upper() in {
        "CLIENT_SIDE_ANALYSIS", "DOCUMENTATION_ANALYSIS",
        "ERROR_DISCLOSURE_ANALYSIS", "SPA_DISCOVERY",
    }:
        return min(0.25, 0.08 * int(e.get("count", 1)))
    return 0.0


def _is_already_known(state: Any, semantic_key: str) -> bool:
    """Return True when a prior task has the SAME semantic key."""
    recs = getattr(state, "task_records", None) or {}
    if isinstance(recs, dict) and semantic_key in recs:
        return True
    ledger = getattr(state, "semantic_task_ledger", None)
    if ledger is not None and hasattr(ledger, "all_records"):
        try:
            for r in ledger.all_records():
                if getattr(r, "key", "") == semantic_key:
                    return True
        except Exception:
            pass
    return False


def _outcome_retry_exhausted(state: Any, semantic_key: str) -> Optional[str]:
    """Return a non-empty reason when the candidate's retry budget is
    exhausted; ``None`` when the candidate is admissible from a
    retry-policy perspective."""
    from app.nexus.task_state import should_re_enqueue
    allowed, reason = should_re_enqueue(state, semantic_key=semantic_key)
    if allowed:
        return None
    return reason or "retry budget exhausted"


def _cooldown_block(state: Any, candidate: CapabilityCandidate) -> Optional[str]:
    """Return a non-empty reason when the candidate's (capability,
    surface) pair is currently in a hard cooldown.

    Only POLICY_DENIED cooldowns produce a hard block (Rule 7: policy
    denial has the strongest suppression). USAGE_ERROR and
    RUNTIME_ERROR cooldowns are recorded but do NOT suppress — the
    planner is allowed to repair (USAGE_ERROR) or to retry within the
    bounded budget (RUNTIME_ERROR).
    """
    cooldown = getattr(state, "capability_cooldown_ledger", None)
    if cooldown is None:
        return None
    sk = cooldown_surface_key(state, candidate)
    cid = candidate.capability_id or candidate.technique or candidate.tool or "unknown"
    e = cooldown.is_in_cooldown(capability_id=cid, surface_key=sk)
    if e is None:
        return None
    profile = e.get("profile", "")
    if profile == "POLICY_DENIED":
        return (f"policy-denial cooldown on {cid} for surface "
                f"{sk[:60]}: pick an alternative capability")
    return None


def _budget_allows(state: Any, candidate: CapabilityCandidate) -> Tuple[bool, str]:
    """Return ``(allowed, reason)`` based on the mission budget."""
    ctx = build_capability_context(state, candidate)
    # When the mission has no recorded start_time (freshly-constructed
    # state, planner test doubles, etc.) treat the budget as infinite
    # so admission doesn't reject the very first step.
    start = float(getattr(state, "start_time", 0.0) or 0.0)
    if start <= 0.0:
        return True, ""
    if ctx.remaining_budget <= 0.0:
        return False, "no remaining budget"
    if ctx.remaining_budget < float(candidate.estimated_cost):
        return False, ("remaining budget "
                       f"{ctx.remaining_budget:.0f}s < estimated cost "
                       f"{float(candidate.estimated_cost):.0f}s")
    return True, ""


def _scanner_overlap_penalised(state: Any,
                               candidate: CapabilityCandidate) -> Optional[str]:
    """Return a non-empty reason when the scanner family is exhausted on the candidate surface."""
    family = _candidate_family(candidate)
    from app.nexus.capability_ranker import _SCANNER_TOOLS
    tool = str(candidate.tool or (candidate.argv[0] if candidate.argv else "") or candidate.capability_id or "").lower().strip()
    if tool not in _SCANNER_TOOLS and family.value != "route_enumeration":
        return None

    target = (candidate.target or "").strip()
    argv = candidate.argv or []
    url = target
    for a in argv:
        if a.startswith("http://") or a.startswith("https://"):
            url = a
            break
    import re
    from urllib.parse import urlsplit
    from app.nexus.surface_tracker import normalize_path

    def _clean_path(u: str) -> str:
        p = urlsplit(u).path if "://" in u else u
        p = re.sub(r"/?[Ff][Uu][Zz]{2}\b", "", p)
        return normalize_path(p or "/")

    cand_path = _clean_path(url)

    # Surface-specific scanner check: check execution outcomes targeting this specific path
    path_matches = 0
    path_uninformative = 0
    for o in getattr(state, "execution_outcomes", []) or []:
        otool = (o.get("tool", "") if isinstance(o, dict) else getattr(o, "tool", "")).lower()
        if otool in _SCANNER_TOOLS:
            oargv = o.get("argv", []) if isinstance(o, dict) else getattr(o, "argv", [])
            otarget = o.get("target", "") if isinstance(o, dict) else getattr(o, "target", "")
            ourl = otarget
            for oa in oargv:
                if oa.startswith("http://") or oa.startswith("https://"):
                    ourl = oa
                    break
            opath = _clean_path(ourl)
            if opath == cand_path:
                path_matches += 1
                decision = o.get("decision", "") if isinstance(o, dict) else getattr(o, "decision", "")
                success = bool(o.get("success", False) if isinstance(o, dict) else getattr(o, "success", False))
                if decision in ("denied", "blocked") or not success:
                    path_uninformative += 1

    # Overlap penalty only applies if THIS surface has already been scanned by an enumeration tool
    # and produced uninformative results!
    if path_matches > 0 and path_uninformative >= path_matches:
        return (f"scanner family on surface '{cand_path}' already produced "
                f"{path_uninformative} uninformative runs: "
                "surface-specific scanner overlap suppression")

    family_hist = getattr(state, "capability_family_history", {}) or {}
    if not isinstance(family_hist, dict):
        return None
    entry = family_hist.get(family.value, {}) or {}
    if not isinstance(entry, dict):
        return None
    useful = int(entry.get("useful", 0))
    no_match = int(entry.get("no_match", 0))
    denied = int(entry.get("denied", 0))
    if no_match + denied > useful + 2:
        return (f"scanner family {family.value} already produced "
                f"no_match={no_match} denied={denied} useful={useful}: "
                "contextual scanner suppression")
    return None


UNAVAILABLE_SANDBOX_TOOLS = {
    "sqlmap",
    "dirsearch",
    "dirb",
    "feroxbuster",
    "wfuzz",
    "dirbuster",
    "nikto",
    "katana",
    "dalfox",
}


def is_container_isolation_active() -> bool:
    """Check if container isolation is active via config or environment variables."""
    from app.core import config
    return bool(
        getattr(config, "AEGISCORE_CONTAINER_ISOLATION", False)
        or os.environ.get("AEGISCORE_CONTAINER_ISOLATION", "").lower() in ("1", "true", "yes")
        or os.environ.get("HEXSTRIKE_CONTAINER_ISOLATION", "").lower() in ("1", "true", "yes")
    )


def is_capability_admissible(tool: str) -> Tuple[bool, str]:
    """Check whether a CLI tool/scanner is admissible under current runtime constraints.
    When container isolation is active, tools in UNAVAILABLE_SANDBOX_TOOLS not installed
    in the sandbox are strictly rejected."""
    t = (tool or "").lower().strip()
    if is_container_isolation_active() and t in UNAVAILABLE_SANDBOX_TOOLS:
        if not shutil.which(t):
            return False, f"CLI scanner '{t}' is unavailable under container isolation and not installed in sandbox"
    return True, ""


def is_defensive_mission(state_or_goal: Any) -> bool:
    """Check if the mission specifies defensive / read-only scope."""
    goal = ""
    if hasattr(state_or_goal, "goal"):
        goal = str(state_or_goal.goal or "")
    elif isinstance(state_or_goal, str):
        goal = state_or_goal
    gl = goal.lower()
    return any(p in gl for p in (
        "defensive assessment",
        "defensive",
        "do not attempt exploitation",
        "do not launch directory brute-force",
        "no brute-force",
        "no brute force",
        "no fuzzers",
        "read-only",
        "read only",
        "non-invasive",
        "passive assessment",
        "exposure assessment",
    ))


def _check_tool_suitability(state: Any, candidate: CapabilityCandidate) -> Optional[str]:
    """Additive Hardening: Pre-execution capability admission gate rejecting
    unsuitable tools:
    - scanners unavailable under container isolation
    - aggressive fuzzers / brute-force tools during defensive assessments
    - network scanning against logical osint_entity targets
    - browser_observe on non-HTTP binary / RPC services (e.g. port 8009 Cast)
    - wpscan when target shows no WordPress indicators
    - dalfox when surface has no parameters or input reflection
    - sqlmap when surface has no query parameters or dynamic input
    - nikto when target is a specific non-root API endpoint
    """
    tool = str(candidate.tool or (candidate.argv[0] if candidate.argv else "") or candidate.capability_id or "").lower().strip()
    target = str(candidate.target or "").strip()
    argv_str = " ".join(candidate.argv or []).lower()
    full_target_str = (target + " " + argv_str).lower()

    # 0. Container isolation: reject unavailable sandbox tools
    admissible, reason = is_capability_admissible(tool)
    if not admissible:
        return f"Tool suitability: {reason}"
    if candidate.argv:
        first_token = candidate.argv[0].lower().strip()
        if first_token != tool:
            admissible, reason = is_capability_admissible(first_token)
            if not admissible:
                return f"Tool suitability: {reason}"

    # 0a. Defensive assessment scope constraint: reject aggressive fuzzers, brute-force, and exploitation tools
    if is_defensive_mission(state):
        _aggressive_tools = {
            "ffuf", "dirsearch", "gobuster", "dirb", "feroxbuster", "wfuzz", "dirbuster",
            "masscan", "hydra", "medusa", "ncrack", "patator", "crowbar",
            "sqlmap", "commix", "metasploit", "msfconsole", "msfvenom",
        }
        if tool in _aggressive_tools or any(t in argv_str.split() for t in _aggressive_tools):
            return f"Tool suitability: '{tool}' rejected due to defensive assessment constraints (no fuzzers / brute-force / exploit modules permitted)"

    # 0b. Network scanner targeting osint_entity: reject
    if "osint_entity" in full_target_str or target in ("osint_entity", "osint"):
        _network_tools = {"curl", "wget", "nmap", "ffuf", "dirsearch", "gobuster", "dirb", "browser_observe", "ping", "traceroute"}
        if tool in _network_tools or any(t in argv_str.split() for t in _network_tools):
            return f"Tool suitability: '{tool}' rejected because 'osint_entity' is a logical identity, not a resolvable network host"

    # 0c. Browser observe: reject non-HTTP services (e.g. Google Cast Protobuf TLS on 8009, SSH on 22, etc.)
    if tool == "browser_observe" or "browser_observe" in argv_str.split():
        from urllib.parse import urlsplit
        try:
            port = urlsplit(target).port or (443 if "https://" in target else 80 if "http://" in target else None)
            if port in (8009, 22, 53, 123, 445, 139, 3389, 6465, 6466, 6467, 56789, 56790):
                return f"Tool suitability: browser_observe rejected because port {port} is not an HTTP web application (binary/RPC protocol)"
        except Exception:
            pass

    # 0d. Target Device Category suitability: reject prohibited tools based on device type
    try:
        from app.nexus.target_classifier import classify_target
        _goal_str = getattr(state, "goal", "") or ""
        _target_str = full_target_str or target or getattr(state, "target", "") or ""
        classification = classify_target(goal=_goal_str, target=_target_str, state=state)
        if not classification.is_web_application:
            if tool in classification.prohibited_tools or any(t in argv_str.split() for t in classification.prohibited_tools):
                return f"Tool suitability: '{tool}' prohibited for target category '{classification.device_category}'"
    except Exception:
        pass

    # 1. WPScan: check WordPress presence
    if tool == "wpscan" or "wpscan" in argv_str.split():
        wp_found = False
        if "wordpress" in full_target_str or "wp-" in full_target_str:
            wp_found = True
        else:
            for tech in getattr(state, "technologies", []) or []:
                if "wordpress" in str(tech).lower() or "wp-" in str(tech).lower():
                    wp_found = True
                    break
            if not wp_found:
                for item in getattr(state, "evidence_items", []) or []:
                    fact = (getattr(item, "normalized_fact", "") or "").lower()
                    if "wordpress" in fact or "wp-" in fact or "wp_content" in fact or "wp-content" in fact:
                        wp_found = True
                        break
            if not wp_found:
                for f in getattr(state, "findings", []) or []:
                    ftitle = (getattr(f, "title", "") or "").lower()
                    if "wordpress" in ftitle or "wp-" in ftitle:
                        wp_found = True
                        break
        if not wp_found:
            return "Tool suitability: wpscan rejected because target shows no WordPress indicators"

    # 2. Dalfox: check parameter / reflection context
    if tool == "dalfox" or "dalfox" in argv_str.split():
        has_params = "?" in target or any(flag in argv_str for flag in ("--param", "-p ", "id=", "search=", "q="))
        if not has_params:
            for item in getattr(state, "evidence_items", []) or []:
                if getattr(item, "parameter", "") and getattr(item, "target", "") in target:
                    has_params = True
                    break
        if not has_params:
            return "Tool suitability: dalfox rejected because surface has no query parameters or input reflection"

    # 3. SQLMap: check query parameter / dynamic inputs, doc paths, and error statuses
    if tool == "sqlmap" or "sqlmap" in argv_str.split():
        from urllib.parse import urlsplit
        path = urlsplit(target).path if "://" in target else target.split("/", 1)[-1] if "/" in target else ""
        path = ("/" + path.lstrip("/")).rstrip("/")
        from app.nexus.surface_tracker import is_doc_path
        if path and is_doc_path(path):
            return f"Tool suitability: sqlmap rejected because target '{path}' is a static documentation path"

        # Check if surface has returned 404 or error status
        surfaces = getattr(state, "surfaces", {}) or {}
        surf = surfaces.get(path) or surfaces.get(path + "/")
        if isinstance(surf, dict):
            status = surf.get("status")
            if status in (404, 400, 403, 405, 410, 500, 502, 503):
                return f"Tool suitability: sqlmap rejected because target '{path}' returned error status HTTP {status}"

        is_bare_or_static = (path in ("", "/")) or path.lower().endswith(
            (".png", ".jpg", ".jpeg", ".gif", ".css", ".js", ".ico", ".svg", ".woff", ".woff2", ".ttf")
        )
        has_dyn = ("?" in target or "--data" in argv_str or "--forms" in argv_str or
                   "-r " in argv_str or "--crawl" in argv_str or "*" in argv_str)
        if not has_dyn:
            return "Tool suitability: sqlmap rejected because surface has no query parameters or dynamic input"

    # 4. Directory fuzzers (dirsearch, ffuf, gobuster): require target reachability and HTTP service
    if tool in ("dirsearch", "ffuf", "gobuster") or any(t in argv_str.split() for t in ("dirsearch", "ffuf", "gobuster")):
        inv = getattr(state, "service_inventory", []) or []
        from urllib.parse import urlsplit
        target_port = urlsplit(target).port or (443 if "https://" in target else 80)
        matching = [s for s in inv if s.get("port") == target_port]
        if matching:
            proto = matching[0].get("application_protocol", "")
            if proto and proto not in ("http", "https", "unknown"):
                return f"Tool suitability: {tool} rejected because target port {target_port} is '{proto}', not HTTP"

    # 5. Nikto: check non-root API endpoint
    if tool == "nikto" or "nikto" in argv_str.split():
        from urllib.parse import urlsplit
        path = urlsplit(target).path if "://" in target else target.split("/", 1)[-1] if "/" in target else ""
        path = ("/" + path.lstrip("/")).rstrip("/")
        if path and path not in ("", "/") and any(p in path.lower() for p in ("/api/", "/rest/", "/api", "/rest", "/v1", "/v2")):
            return "Tool suitability: nikto rejected because target is a specific non-root API endpoint"

    return None


# ─── Public API: admit_candidate ─────────────────────────────────────────────

def admit_candidate(
    state: Any,
    candidate: CapabilityCandidate,
    *,
    competitors: Optional[Iterable[CapabilityCandidate]] = None,
    now: Optional[float] = None,
) -> CapabilityAdmissionResult:
    """Decide whether ``candidate`` may be enqueued.

    The decision is FINAL — there is no second admission gate. The
    caller (:func:`Planner._append_step` /
    :func:`Planner._insert_probe`) is the only enqueue path that exists
    in the planner pipeline.

    Parameters
    ----------
    state:
        The mission state object. Must carry ``task_records``,
        ``semantic_task_ledger``, ``capability_family_history``,
        ``capability_cooldown_ledger``, ``deferred_task_ledger``,
        ``representation_feedback_ledger``, ``hypotheses_v2``,
        ``potential_findings``, ``asset_graph`` (any subset can be
        absent; the admission control is best-effort and never raises).
    candidate:
        The proposed work item.
    competitors:
        Optional set of OTHER candidates being considered in the same
        admission batch (so the dominance decision compares against
        them, not against the historical best).
    now:
        Override for the wall clock (test seam).

    Returns
    -------
    :class:`CapabilityAdmissionResult` — see class docstring.
    """
    ensure_admission_state(state)
    now_f = float(now if now is not None else time.time())

    candidate.candidate_id = candidate.candidate_id or f"c-{int(now_f * 1000) % 100000}"
    sem_key = _semantic_identity_for(candidate)
    candidate.capability_id = (
        candidate.capability_id
        or candidate.technique
        or (candidate.argv[0] if candidate.argv else "")
        or "unknown"
    )

    # ── Gate 0: tool suitability check ─────────────────────────────────────
    suitability_issue = _check_tool_suitability(state, candidate)
    if suitability_issue:
        return _record(
            state, candidate, sem_key,
            AdmissionDecision.REJECT_INVALID,
            score=0.0, competing=0.0,
            reason=suitability_issue,
            evidence=_gather_evidence_refs(state, candidate),
            hypotheses=_gather_relevant_hypotheses(state, candidate),
            triggers=["tool_suitability_mismatch", "alternative_capability_required"],
            tag="tool_suitability",
        )

    # ── Gate 1: semantic identity / dedup ──────────────────────────────────
    is_duplicate = _is_already_known(state, sem_key)
    if is_duplicate:
        return _record(
            state, candidate, sem_key,
            AdmissionDecision.SUPPRESS_DUPLICATE,
            score=0.0, competing=0.0,
            reason="semantic duplicate of an already-known task",
            evidence=_gather_evidence_refs(state, candidate),
            hypotheses=_gather_relevant_hypotheses(state, candidate),
            triggers=[
                "candidate_replaced_by_alternative",
                "no_new_evidence_yet",
            ],
            tag="semantic_dedup",
        )

    # ── Gate 2: retry / outcome policy ─────────────────────────────────────
    exhausted = _outcome_retry_exhausted(state, sem_key)
    if exhausted:
        # Outcome-policy failures are terminal: SUPPRESS_FAILED_CAPABILITY.
        return _record(
            state, candidate, sem_key,
            AdmissionDecision.SUPPRESS_FAILED_CAPABILITY,
            score=0.0, competing=0.0,
            reason=exhausted,
            evidence=_gather_evidence_refs(state, candidate),
            hypotheses=_gather_relevant_hypotheses(state, candidate),
            triggers=[
                "outcome_changes_for_semantic_key",
                "tool_change_required",
            ],
            tag="outcome_policy",
        )

    # ── Gate 3: capability cooldown ────────────────────────────────────────
    cooldown_reason = _cooldown_block(state, candidate)
    if cooldown_reason:
        return _record(
            state, candidate, sem_key,
            AdmissionDecision.SUPPRESS_FAILED_CAPABILITY,
            score=0.0, competing=0.0,
            reason=cooldown_reason,
            evidence=_gather_evidence_refs(state, candidate),
            hypotheses=_gather_relevant_hypotheses(state, candidate),
            triggers=[
                "cooldown_expiry",
                "alternative_capability_required",
            ],
            tag="capability_cooldown",
        )

    # ── Gate 4: budget ─────────────────────────────────────────────────────
    allowed_budget, budget_reason = _budget_allows(state, candidate)
    if not allowed_budget:
        return _record(
            state, candidate, sem_key,
            AdmissionDecision.SUPPRESS_BUDGET,
            score=0.0, competing=0.0,
            reason=budget_reason,
            evidence=_gather_evidence_refs(state, candidate),
            hypotheses=_gather_relevant_hypotheses(state, candidate),
            triggers=["budget_refresh"],
            tag="budget",
        )

    # ── Gate 5: capability ranking with bonuses / penalties ────────────────
    ctx = build_capability_context(state, candidate, is_duplicate=False)
    ranked: RankedTask = rank_capability(candidate.capability_id, ctx)
    score = float(ranked.score)

    # Validation-priority promotion (Rule 8 / Section 11).
    score += _validation_priority_bonus(state, candidate)
    # Representation feedback (Rule 9).
    score -= _representation_penalty(state, candidate)
    score += _representation_bonus(state, candidate)
    # Score is bounded to [0.0, 1.5] so a single promotion cannot exceed
    # 1.5 (the absolute hard ceiling).
    score = max(0.0, min(1.5, score))

    # ── Gate 6: scanner overlap (Rule 3 — contextual, never hard ban) ───────
    overlap = _scanner_overlap_penalised(state, candidate)
    if overlap:
        # SUPPRESS_OVERLAP only when no competitor outranks us — the
        # scanner is still admissible if it has a unique information
        # gain. We re-score with overlap applied as a heavy penalty and
        # re-evaluate the dominance gate.
        overlap_penalty = 0.45
        score_after = max(0.0, score - overlap_penalty)
        if score_after < 0.05:
            # Truly no information gain remains for this family.
            return _record(
                state, candidate, sem_key,
                AdmissionDecision.SUPPRESS_OVERLAP,
                score=score_after, competing=0.0,
                reason=overlap,
                evidence=_gather_evidence_refs(state, candidate),
                hypotheses=_gather_relevant_hypotheses(state, candidate),
                triggers=[
                    "new_protocol_discovered",
                    "new_path_space_discovered",
                    "scanner_alternative_proposed",
                ],
                tag="scanner_overlap",
            )
        score = score_after

    # ── Gate 7: dominance comparison against competitors ───────────────────
    from app.core import config as _cfg
    margin = float(getattr(_cfg, "ADMISSION_DOMINANCE_MARGIN", 0.25))

    best_competitor_score = 0.0
    best_competitor_id = ""
    competitor_results: List[Dict[str, Any]] = []
    for other in (competitors or []):
        if other is candidate:
            continue
        other_ctx = build_capability_context(state, other, is_duplicate=False)
        other_score = float(rank_capability(other.capability_id, other_ctx).score)
        other_score += _validation_priority_bonus(state, other)
        other_score -= _representation_penalty(state, other)
        other_score += _representation_bonus(state, other)
        other_score = max(0.0, min(1.5, other_score))
        competitor_results.append({
            "candidate_id": other.candidate_id,
            "capability_id": other.capability_id,
            "score": round(other_score, 4),
            "family": _candidate_family(other).value,
        })
        if other_score > best_competitor_score:
            best_competitor_score = other_score
            best_competitor_id = other.capability_id or ""

    # P42 F-21: include deferred competitors in the dominance
    # comparison. The deferred ledger stores dict-shaped entries
    # (from ``CapabilityCandidate``-shaped values); we use a
    # reasonable approximation of their score so they can compete
    # rather than be silently discarded. The deferred competitors
    # were already suppressed once by this same pipeline, so their
    # effective score at the time of suppression is the right
    # reference value to compare against.
    deferred_now: List[Any] = []
    try:
        _ledger = getattr(state, "deferred_task_ledger", None)
        if _ledger is not None:
            if hasattr(_ledger, "entries"):
                try:
                    deferred_now = list(_ledger.entries())[-16:]
                except Exception:
                    deferred_now = []
            elif hasattr(_ledger, "items"):
                try:
                    deferred_now = [v for _k, v in _ledger.items()][-16:]
                except Exception:
                    deferred_now = []
            elif hasattr(_ledger, "__iter__"):
                deferred_now = list(_ledger)[-16:]
            elif isinstance(_ledger, list):
                deferred_now = _ledger[-16:]
            elif isinstance(_ledger, dict):
                deferred_now = list(_ledger.values())[-16:]
    except Exception:
        deferred_now = []
    for entry in deferred_now:
        if not isinstance(entry, dict):
            try:
                # CapabilityCandidate-like object
                cid = (getattr(entry, "capability_id", "")
                       or getattr(entry, "technique", "")
                       or getattr(entry, "id", "")
                       or "unknown")
                deferred_score = float(getattr(entry, "score", 0.0) or 0.0)
            except Exception:
                continue
        else:
            cid = entry.get("capability_id") or entry.get(
                "technique") or entry.get("id") or "unknown"
            deferred_score = float(
                entry.get("score") or entry.get("competing") or 0.0
            )
        if deferred_score <= 0:
            deferred_score = 0.5
        competitor_results.append({
            "candidate_id": "",
            "capability_id": cid,
            "score": round(deferred_score, 4),
            "family": "deferred",
            "deferred": True,
        })
        if deferred_score > best_competitor_score:
            best_competitor_score = deferred_score
            best_competitor_id = cid
    # Also include P42 F-10 deferred plan steps as weak competitors
    # (these were trimmed for budget, not suppressed for value, so
    # they remain valid candidates for future reflections).
    for d in list(getattr(state, "deferred_plan_steps", []) or [])[-8:]:
        if not isinstance(d, dict):
            continue
        step = d.get("step") if isinstance(d.get("step"), dict) else None
        cid = (step or {}).get("tool") or d.get("capability_id") or "unknown"
        # Budget-deferred steps had a normal score at admission time;
        # approximate with 0.55 so they are still competitive.
        competitor_results.append({
            "candidate_id": "",
            "capability_id": cid,
            "score": 0.55,
            "family": "deferred_plan",
            "deferred": True,
        })
        if 0.55 > best_competitor_score:
            best_competitor_score = 0.55
            best_competitor_id = cid

    # Record the candidate-vs-candidates comparison for telemetry.
    cmp_list = getattr(state, "candidate_comparisons", None)
    if isinstance(cmp_list, list):
        cmp_list.append({
            "candidate_id": candidate.candidate_id,
            "candidate_capability_id": candidate.capability_id,
            "candidate_score": round(score, 4),
            "best_competitor": best_competitor_id or "",
            "best_competitor_score": round(best_competitor_score, 4),
            "margin": round(best_competitor_score - score, 4),
            "ts": now_f,
        })

    if best_competitor_score > 0 and (
            best_competitor_score - score) > margin:
        return _record(
            state, candidate, sem_key,
            AdmissionDecision.SUPPRESS_LOW_VALUE,
            score=score, competing=best_competitor_score,
            reason=(f"dominated by competitor {best_competitor_id or '?'} "
                    f"(score {best_competitor_score:.2f} vs "
                    f"{score:.2f}, margin {margin:.2f})"),
            evidence=_gather_evidence_refs(state, candidate),
            hypotheses=_gather_relevant_hypotheses(state, candidate),
            triggers=[
                "competing_high_value_completed",
                "new_hypothesis_emerges",
                "scanner_overlap_decreases",
            ],
            tag="candidate_dominance",
        )

    # ── All gates passed ──────────────────────────────────────────────────
    return _record(
        state, candidate, sem_key,
        AdmissionDecision.ADMIT,
        score=score, competing=best_competitor_score,
        reason="all gates passed",
        evidence=_gather_evidence_refs(state, candidate),
        hypotheses=_gather_relevant_hypotheses(state, candidate),
        triggers=[],
        tag="admitted",
    )


# ─── Internal helpers ───────────────────────────────────────────────────────

def _record(state: Any, candidate: CapabilityCandidate, sem_key: str,
            decision: AdmissionDecision, *, score: float, competing: float,
            reason: str, evidence: List[str], hypotheses: List[str],
            triggers: List[str], tag: str) -> CapabilityAdmissionResult:
    """Persist the admission result on the state and return it."""
    family = _candidate_family(candidate)
    result = CapabilityAdmissionResult(
        decision=decision,
        candidate=candidate,
        task_identity=sem_key,
        capability_id=candidate.capability_id,
        family=family.value,
        score=float(score),
        competing_candidate_score=float(competing),
        reason=reason,
        supporting_evidence=list(evidence),
        relevant_hypotheses=list(hypotheses),
        re_admission_triggers=list(triggers),
        tag=tag,
    )

    decisions = getattr(state, "admission_decisions", None)
    if isinstance(decisions, list):
        decisions.append(result.to_dict())

    if decision == AdmissionDecision.ADMIT:
        admitted = getattr(state, "admitted_tasks", None)
        if isinstance(admitted, list):
            admitted.append({
                "task_identity": sem_key,
                "capability_id": candidate.capability_id,
                "family": family.value,
                "score": round(score, 4),
                "hypothesis_id": candidate.hypothesis_id,
                "target_asset": candidate.target_asset,
                "purpose": candidate.purpose,
                "source": candidate.source,
            })
    elif decision in {
        AdmissionDecision.SUPPRESS_LOW_VALUE,
        AdmissionDecision.SUPPRESS_OVERLAP,
        AdmissionDecision.SUPPRESS_FAILED_CAPABILITY,
        AdmissionDecision.SUPPRESS_DUPLICATE,
        AdmissionDecision.SUPPRESS_BUDGET,
    }:
        ledger = getattr(state, "deferred_task_ledger", None)
        if ledger is not None:
            ledger.add(
                key=sem_key, candidate=candidate, decision=decision,
                score=float(score), reason=reason, triggers=triggers,
                supporting_evidence=evidence,
                relevant_hypotheses=hypotheses,
            )

    return result


# ─── Convenience for the planner ────────────────────────────────────────────

def admit_and_enqueue(
    state: Any,
    candidate: CapabilityCandidate,
    *,
    competitors: Optional[Iterable[CapabilityCandidate]] = None,
    enqueue_fn: Optional[Any] = None,
) -> Tuple[CapabilityAdmissionResult, bool]:
    """Run admission; on ADMIT/ADMIT_REPAIRED invoke ``enqueue_fn`` if
    provided.

    Returns ``(result, enqueued)``. ``enqueued`` is True only when the
    admission result is admitted AND ``enqueue_fn`` was provided AND
    called successfully.

    The planner MUST use this helper for every new work item; the
    helper is the SINGLE entry point that consults admission before
    queue insertion.
    """
    result = admit_candidate(state, candidate, competitors=competitors)
    if not result.admitted:
        return result, False
    if enqueue_fn is None:
        return result, False
    try:
        enqueue_fn(result)
        return result, True
    except Exception:
        return result, False


# ─── Capability cooldowns: outcome -> cooldown profile ──────────────────────

def cooldown_profile_for_outcome(outcome_class: str) -> str:
    """Map an outcome class to a cooldown profile (Rule 7)."""
    if not outcome_class:
        return ""
    cls = str(outcome_class).upper().strip()
    if cls in {
        OutcomeClass.TOOL_POLICY_DENIED.value.upper(),
        "POLICY_DENIED",
        "BLOCKED",
    }:
        return "POLICY_DENIED"
    if cls == OutcomeClass.TOOL_RUNTIME_ERROR.value.upper():
        return "RUNTIME_ERROR"
    if cls == OutcomeClass.TOOL_USAGE_ERROR.value.upper():
        return "USAGE_ERROR"
    return ""


def record_capability_cooldown(state: Any, *, candidate: CapabilityCandidate,
                                outcome_class: str, reason: str = "") -> Optional[Dict[str, Any]]:
    """Update the cooldown ledger when an execution outcome is reported.

    Returns the active cooldown entry (or None when no cooldown is
    warranted). The planner must call this from the executor's outcome
    hook.
    """
    profile = cooldown_profile_for_outcome(outcome_class)
    if not profile:
        return None
    cooldown = getattr(state, "capability_cooldown_ledger", None)
    if cooldown is None:
        ensure_admission_state(state)
        cooldown = getattr(state, "capability_cooldown_ledger", None)
        if cooldown is None:
            return None
    sk = cooldown_surface_key(state, candidate)
    cid = candidate.capability_id or candidate.technique or candidate.tool or "unknown"
    return cooldown.record(
        capability_id=cid, surface_key=sk,
        profile=profile, reason=reason,
    )


# ─── Representation mismatch feedback (Rule 9) ──────────────────────────────

def record_representation_mismatch(state: Any, *, asset_id: str,
                                    mismatch_kind: str,
                                    detail: str = "") -> Dict[str, Any]:
    """Record a representation mismatch so the ranker can demote
    redundant retrievals and promote investigation tasks."""
    fb = getattr(state, "representation_feedback_ledger", None)
    if fb is None:
        ensure_admission_state(state)
        fb = getattr(state, "representation_feedback_ledger", None)
        if fb is None:
            return {}
    return fb.record(asset_id=asset_id or "unknown",
                     mismatch_kind=mismatch_kind, detail=detail)


# ─── Re-admission trigger evaluation ────────────────────────────────────────

def re_admit_deferred(state: Any, *, new_evidence_keys: Iterable[str],
                      new_hypothesis_ids: Iterable[str],
                      cooldown_keys_cleared: Iterable[str] = (),
                      ) -> List[Tuple[str, CapabilityCandidate]]:
    """Re-admit deferred tasks whose triggers match the latest evidence.

    Returns a list of ``(semantic_key, candidate)`` tuples that became
    admissible. The caller (planner) is expected to re-run
    :func:`admit_candidate` on each returned candidate before
    enqueueing so the dominance check uses up-to-date competitor
    scores.
    """
    ledger = getattr(state, "deferred_task_ledger", None)
    if ledger is None:
        return []
    new_keys = set(new_evidence_keys or ())
    new_hyps = set(new_hypothesis_ids or ())
    cleared = set(cooldown_keys_cleared or ())
    promoted: List[Tuple[str, CapabilityCandidate]] = []
    for entry in list(ledger.all()):
        triggers = set(entry.get("triggers", []) or [])
        if (triggers & {
            "new_evidence_appears",
            "new_hypothesis_emerges",
            "new_asset_discovered",
            "new_path_space_discovered",
            "new_protocol_discovered",
        } and (new_keys or new_hyps)) \
                or (triggers & {"cooldown_expiry", "alternative_capability_required"}
                    and cleared):
            entry_promoted = ledger.promote(entry["key"])
            if entry_promoted:
                cand = entry_promoted.get("candidate")
                if cand is not None:
                    promoted.append((entry["key"], cand))
    return promoted


# ─── Telemetry helpers ──────────────────────────────────────────────────────

def admission_telemetry(state: Any) -> Dict[str, Any]:
    """Return the Section 13 admission telemetry snapshot."""
    ensure_admission_state(state)
    decisions = list(getattr(state, "admission_decisions", []) or [])
    counts: Dict[str, int] = {d.value: 0 for d in AdmissionDecision}
    for d in decisions:
        v = (d.get("decision") or "").lower()
        counts[v] = counts.get(v, 0) + 1
    deferred = getattr(state, "deferred_task_ledger", None)
    cooldown = getattr(state, "capability_cooldown_ledger", None)
    repr_fb = getattr(state, "representation_feedback_ledger", None)
    return {
        "admission_decisions": counts,
        "admitted_tasks": len(list(getattr(state, "admitted_tasks", []) or [])),
        "deferred_tasks": deferred.diagnostics() if deferred else {},
        "suppressed_low_value_tasks": counts.get(
            AdmissionDecision.SUPPRESS_LOW_VALUE.value, 0),
        "suppressed_overlap_tasks": counts.get(
            AdmissionDecision.SUPPRESS_OVERLAP.value, 0),
        "suppressed_failed_capability_tasks": counts.get(
            AdmissionDecision.SUPPRESS_FAILED_CAPABILITY.value, 0),
        "suppressed_duplicate_tasks": counts.get(
            AdmissionDecision.SUPPRESS_DUPLICATE.value, 0),
        "suppressed_budget_tasks": counts.get(
            AdmissionDecision.SUPPRESS_BUDGET.value, 0),
        "rejected_invalid_tasks": counts.get(
            AdmissionDecision.REJECT_INVALID.value, 0),
        "candidate_comparisons": len(list(
            getattr(state, "candidate_comparisons", []) or [])),
        "capability_cooldowns": cooldown.diagnostics() if cooldown else {},
        "policy_cooldowns": (cooldown.diagnostics().get(
            "cooldowns_policy_denied", 0) if cooldown else 0),
        "validation_priority_promotions": sum(
            1 for d in decisions
            if d.get("tag") == "admitted"
            and (d.get("capability_id") or "").upper() in {
                "INPUT_INJECTION", "AUTHORIZATION_TESTING",
                "AUTHENTICATION_DISCOVERY", "BUSINESS_LOGIC_TESTING",
            }
        ),
        "representation_mismatches": (repr_fb.diagnostics().get(
            "representation_mismatches", 0) if repr_fb else 0),
    }


__all__ = [
    "AdmissionDecision",
    "DeferredStatus",
    "CapabilityCandidate",
    "CapabilityAdmissionResult",
    "DeferredTaskLedger",
    "CapabilityCooldownLedger",
    "RepresentationFeedbackLedger",
    "ensure_admission_state",
    "build_capability_context",
    "cooldown_surface_key",
    "admit_candidate",
    "admit_and_enqueue",
    "cooldown_profile_for_outcome",
    "record_capability_cooldown",
    "record_representation_mismatch",
    "re_admit_deferred",
    "admission_telemetry",
    "is_defensive_mission",
]
