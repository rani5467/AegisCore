"""Sections 7-8 — Hypothesis-driven Reflection & Next Required Evidence.

The legacy reflection was driven by "new endpoint -> fetch it"; it
needed the planner to reach validation candidates but never constructed
effective evidence-driven validation chains. This module replaces it.

A :class:`HypothesisV2` carries:

    hypothesis_id
    subject_asset          (asset-graph node id)
    security_property      (string describing the property under test)
    category               (validation class label)
    target_url             (the URL under test)
    supporting_evidence
    contradicting_evidence
    confidence             (0..1)
    required_validation_evidence     ("WHAT EVIDENCE WOULD CONFIRM IT")
    rejection_evidence               ("WHAT EVIDENCE WOULD REJECT IT")
    candidate_capabilities           (capability ids the planner can choose)
    status: OPEN / VALIDATING / CONFIRMED / REJECTED / BLOCKED

The :func:`next_required_evidence` helper maps a hypothesis to the
MISSING EVIDENCE it requires plus the CAPABILITY that can produce it,
turning task selection into a deterministic "evidence gap" problem.
"""
from __future__ import annotations

import hashlib
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple


class HypothesisStatusV2(str, Enum):
    OPEN = "open"
    VALIDATING = "validating"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"
    BLOCKED = "blocked"


# Allowed transitions — strict monotonic state machine. The legacy
# ``HypothesisStatus`` is in models.py and uses different terminology
# (OPEN/TESTING/SUPPORTED/DISPROVEN/INCONCLUSIVE/VALIDATED/CLOSED).
_LEGAL_HYP_V2: Dict[HypothesisStatusV2, Set[HypothesisStatusV2]] = {
    HypothesisStatusV2.OPEN:       {HypothesisStatusV2.VALIDATING,
                                    HypothesisStatusV2.REJECTED,
                                    HypothesisStatusV2.BLOCKED},
    HypothesisStatusV2.VALIDATING: {HypothesisStatusV2.CONFIRMED,
                                    HypothesisStatusV2.REJECTED,
                                    HypothesisStatusV2.BLOCKED,
                                    HypothesisStatusV2.OPEN},
    HypothesisStatusV2.CONFIRMED:  set(),
    HypothesisStatusV2.REJECTED:   set(),
    HypothesisStatusV2.BLOCKED:    {HypothesisStatusV2.OPEN,
                                    HypothesisStatusV2.REJECTED},
}


def is_legal_hyp_v2_transition(src: HypothesisStatusV2,
                                dst: HypothesisStatusV2) -> bool:
    if src == dst:
        return True
    return dst in _LEGAL_HYP_V2.get(src, set())


@dataclass
class HypothesisV2:
    """Typed reasoning hypothesis (RULE 5 / Section 7)."""

    hypothesis_id: str
    category: str
    subject_asset: str = ""
    target_url: str = ""
    security_property: str = ""
    rationale: str = ""
    supporting_evidence: List[str] = field(default_factory=list)
    contradicting_evidence: List[str] = field(default_factory=list)
    required_validation_evidence: str = ""
    rejection_evidence: str = ""
    candidate_capabilities: List[str] = field(default_factory=list)
    confidence: float = 0.5
    status: HypothesisStatusV2 = HypothesisStatusV2.OPEN
    attempts: int = 0
    created_at: float = 0.0
    last_updated_at: float = 0.0
    validator_id: str = ""
    validator_result: str = ""

    def add_supporting(self, evidence_ref: str) -> None:
        if evidence_ref and evidence_ref not in self.supporting_evidence:
            self.supporting_evidence.append(evidence_ref)

    def add_contradicting(self, evidence_ref: str) -> None:
        if evidence_ref and evidence_ref not in self.contradicting_evidence:
            self.contradicting_evidence.append(evidence_ref)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "hypothesis_id": self.hypothesis_id,
            "category": self.category,
            "subject_asset": self.subject_asset,
            "target_url": self.target_url,
            "security_property": self.security_property,
            "rationale": self.rationale,
            "supporting_evidence": list(self.supporting_evidence),
            "contradicting_evidence": list(self.contradicting_evidence),
            "required_validation_evidence": self.required_validation_evidence,
            "rejection_evidence": self.rejection_evidence,
            "candidate_capabilities": list(self.candidate_capabilities),
            "confidence": round(self.confidence, 3),
            "status": self.status.value,
            "attempts": self.attempts,
            "created_at": self.created_at,
            "last_updated_at": self.last_updated_at,
            "validator_id": self.validator_id,
            "validator_result": self.validator_result,
        }


# ─── Hypothesis lifecycle manager ─────────────────────────────────────────────

class HypothesisEngine:
    """Bounded in-memory store for typed hypotheses.

    The engine is the SINGLE place that mutates hypothesis state; the
    planner must call :meth:`transition` for every legal change so the
    telemetry stays accurate.
    """

    def __init__(self, max_entries: int = 256) -> None:
        self._by_id: Dict[str, HypothesisV2] = {}
        self._by_target: Dict[str, List[str]] = {}
        self._order: List[str] = []
        self.max_entries = max_entries
        self._created = 0
        self._validated = 0
        self._rejected = 0
        self._confirmed = 0

    @property
    def created(self) -> int:
        return self._created

    @property
    def validated(self) -> int:
        return self._validated

    @property
    def rejected(self) -> int:
        return self._rejected

    @property
    def confirmed(self) -> int:
        return self._confirmed

    # ── CRUD ───────────────────────────────────────────────────────────────

    @staticmethod
    def make_id(*parts: Any) -> str:
        raw = "|".join(str(p) for p in parts)
        return "h-" + hashlib.sha256(raw.encode()).hexdigest()[:16]

    def create(self, *, category: str, subject_asset: str = "",
               target_url: str = "", security_property: str = "",
               rationale: str = "",
               required_validation_evidence: str = "",
               rejection_evidence: str = "",
               candidate_capabilities: Optional[Iterable[str]] = None,
               supporting_evidence: Optional[Iterable[str]] = None,
               confidence: float = 0.5,
               now: float = 0.0) -> HypothesisV2:
        hid = self.make_id(category, subject_asset, target_url,
                            security_property)
        if hid in self._by_id:
            return self._by_id[hid]
        hyp = HypothesisV2(
            hypothesis_id=hid, category=category, subject_asset=subject_asset,
            target_url=target_url, security_property=security_property,
            rationale=rationale or "",
            required_validation_evidence=required_validation_evidence or "",
            rejection_evidence=rejection_evidence or "",
            candidate_capabilities=list(candidate_capabilities or []),
            supporting_evidence=list(supporting_evidence or []),
            confidence=float(confidence),
            created_at=now or 0.0,
            last_updated_at=now or 0.0,
        )
        self._by_id[hid] = hyp
        self._order.append(hid)
        self._by_target.setdefault(target_url, []).append(hid)
        self._created += 1
        self._evict()
        return hyp

    def get(self, hypothesis_id: str) -> Optional[HypothesisV2]:
        return self._by_id.get(hypothesis_id)

    def all(self) -> List[HypothesisV2]:
        return [self._by_id[h] for h in self._order if h in self._by_id]

    def open(self) -> List[HypothesisV2]:
        return [h for h in self.all()
                if h.status == HypothesisStatusV2.OPEN]

    def validating(self) -> List[HypothesisV2]:
        return [h for h in self.all()
                if h.status == HypothesisStatusV2.VALIDATING]

    def confirmed(self) -> List[HypothesisV2]:
        return [h for h in self.all()
                if h.status == HypothesisStatusV2.CONFIRMED]

    def rejected(self) -> List[HypothesisV2]:
        return [h for h in self.all()
                if h.status == HypothesisStatusV2.REJECTED]

    # ── Transitions ────────────────────────────────────────────────────────

    def transition(self, hypothesis_id: str, dst: HypothesisStatusV2, *,
                   evidence_ref: str = "", validator_id: str = "",
                   validator_result: str = "",
                   confidence: Optional[float] = None,
                   now: float = 0.0) -> bool:
        """Transition a hypothesis if (and only if) the transition is legal.

        Returns True when applied. Updates telemetry counters.
        """
        hyp = self._by_id.get(hypothesis_id)
        if hyp is None:
            return False
        if not is_legal_hyp_v2_transition(hyp.status, dst):
            return False
        hyp.status = dst
        hyp.last_updated_at = now or hyp.last_updated_at
        if evidence_ref:
            if dst == HypothesisStatusV2.CONFIRMED:
                hyp.add_supporting(evidence_ref)
            elif dst == HypothesisStatusV2.REJECTED:
                hyp.add_contradicting(evidence_ref)
        if validator_id:
            hyp.validator_id = validator_id
        if validator_result:
            hyp.validator_result = validator_result
        if confidence is not None:
            hyp.confidence = float(confidence)
        if dst == HypothesisStatusV2.VALIDATING:
            hyp.attempts += 1
        if dst == HypothesisStatusV2.CONFIRMED:
            self._confirmed += 1
            self._validated += 1
        elif dst == HypothesisStatusV2.REJECTED:
            self._rejected += 1
        elif dst == HypothesisStatusV2.VALIDATING:
            self._validated += 1
        return True

    def add_supporting(self, hypothesis_id: str, evidence_ref: str) -> None:
        hyp = self._by_id.get(hypothesis_id)
        if hyp is not None:
            hyp.add_supporting(evidence_ref)
            hyp.last_updated_at = time.time()

    def add_contradicting(self, hypothesis_id: str, evidence_ref: str) -> None:
        hyp = self._by_id.get(hypothesis_id)
        if hyp is not None:
            hyp.add_contradicting(evidence_ref)
            hyp.last_updated_at = time.time()

    # ── Diagnostics ────────────────────────────────────────────────────────

    def diagnostics(self) -> Dict[str, Any]:
        return {
            "hypotheses_created": self.created,
            "hypotheses_validated": self.validated,
            "hypotheses_rejected": self.rejected,
            "hypotheses_confirmed": self.confirmed,
            "hypothesis_open_count": len(self.open()),
            "hypothesis_validating_count": len(self.validating()),
            "hypothesis_confirmed_count": len(self.confirmed()),
            "hypothesis_rejected_count": len(self.rejected()),
        }

    # ── internals ──────────────────────────────────────────────────────────

    def _evict(self) -> None:
        while len(self._by_id) > self.max_entries:
            for hid in self._order:
                h = self._by_id.get(hid)
                if h and h.status in {HypothesisStatusV2.REJECTED,
                                      HypothesisStatusV2.CONFIRMED}:
                    self._by_id.pop(hid, None)
                    self._order.remove(hid)
                    break
            else:
                hid = self._order.pop(0)
                self._by_id.pop(hid, None)


# ─── Next Required Evidence ──────────────────────────────────────────────────

@dataclass
class NextEvidencePlan:
    """A single "evidence gap" plan.

    The planner consumes ``NextEvidencePlan.candidate_capabilities`` to
    select the next action; ``evidence_required`` is the natural-language
    description the model should be told.
    """

    hypothesis_id: str
    evidence_required: str
    rejection_evidence: str
    candidate_capabilities: List[str]
    status: str
    confidence: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "hypothesis_id": self.hypothesis_id,
            "evidence_required": self.evidence_required,
            "rejection_evidence": self.rejection_evidence,
            "candidate_capabilities": list(self.candidate_capabilities),
            "status": self.status,
            "confidence": round(self.confidence, 3),
        }


def next_required_evidence(engine: HypothesisEngine, *,
                            target_url: str = "") -> List[NextEvidencePlan]:
    """Return the open / validating hypotheses ordered by potential gain.

    Each plan surfaces the MISSING EVIDENCE plus the candidate
    CAPABILITIES that can produce it. The planner must select from
    the candidate list — generic, no tool names.
    """
    plans: List[NextEvidencePlan] = []
    candidates: List[HypothesisV2] = []
    if target_url:
        candidates = [
            engine.get(hid) for hid in engine._by_target.get(target_url, [])
        ]
        candidates = [h for h in candidates if h is not None]
    else:
        candidates = engine.open() + engine.validating()
    for h in candidates:
        if h is None:
            continue
        if h.status in {HypothesisStatusV2.CONFIRMED,
                        HypothesisStatusV2.REJECTED,
                        HypothesisStatusV2.BLOCKED}:
            continue
        plans.append(NextEvidencePlan(
            hypothesis_id=h.hypothesis_id,
            evidence_required=h.required_validation_evidence or "",
            rejection_evidence=h.rejection_evidence or "",
            candidate_capabilities=list(h.candidate_capabilities),
            status=h.status.value,
            confidence=h.confidence,
        ))
    plans.sort(key=lambda p: p.confidence, reverse=True)
    return plans


# ─── Category -> capability / required evidence templates ────────────────────

# The templates are GENERIC, target-independent. They never name endpoints,
# parameters, or vulnerabilities.
_HYPOTHESIS_TEMPLATES: Dict[str, Dict[str, Any]] = {
    "sql_injection": {
        "security_property": "parameterized query enforcement",
        "required_validation_evidence": (
            "differential response (error signature, time, content) when a "
            "single-quote or boolean payload is submitted vs a benign control; "
            "an SQL error from the application stack; or a successful "
            "UNION SELECT that returns the expected number of rows"
        ),
        "rejection_evidence": (
            "identical responses for benign and malformed payloads; "
            "no SQL error signature; safe parameter encoding"
        ),
        "candidate_capabilities": ["INPUT_INJECTION", "BUSINESS_LOGIC_TESTING"],
    },
    "xss": {
        "security_property": "output encoding of user-controlled input",
        "required_validation_evidence": (
            "the application's response contains the submitted marker "
            "verbatim in a JavaScript-executable context"
        ),
        "rejection_evidence": (
            "the marker is HTML-encoded, escaped, or absent; the response "
            "context is not JavaScript-executable"
        ),
        "candidate_capabilities": ["INPUT_INJECTION", "CLIENT_SIDE_ANALYSIS"],
    },
    "ssrf": {
        "security_property": "server-side URL fetching boundary",
        "required_validation_evidence": (
            "the server performs an outbound request to a controlled URL "
            "and includes its content in the response; OR an error "
            "signature unique to URL-fetch failures"
        ),
        "rejection_evidence": (
            "the parameter is rejected, validated, or never echoed; "
            "no outbound request is initiated"
        ),
        "candidate_capabilities": ["INPUT_INJECTION"],
    },
    "web_authentication": {
        "security_property": "credential validation boundary",
        "required_validation_evidence": (
            "a token, cookie, or session identifier is returned for valid "
            "credentials; the same request with invalid credentials is refused"
        ),
        "rejection_evidence": (
            "the application rejects the test credential pair; no session "
            "material is returned"
        ),
        "candidate_capabilities": ["AUTHENTICATION_DISCOVERY",
                                   "AUTHORIZATION_TESTING"],
    },
    "web_authorization": {
        "security_property": "object-access enforcement",
        "required_validation_evidence": (
            "the authenticated response with one identity refuses a "
            "different identity's object and the same response with the "
            "matching identity accepts it"
        ),
        "rejection_evidence": (
            "the application returns the same response for either identity, "
            "or a generic 4xx without identity-specific behavior"
        ),
        "candidate_capabilities": ["AUTHORIZATION_TESTING",
                                   "BUSINESS_LOGIC_TESTING"],
    },
    "web_file_access": {
        "security_property": "path/file resolution boundary",
        "required_validation_evidence": (
            "the application's response includes content outside the "
            "intended directory"
        ),
        "rejection_evidence": (
            "the response is identical to the intended-content request, "
            "or returns a generic error"
        ),
        "candidate_capabilities": ["FILE_ACCESS_TESTING",
                                   "INPUT_INJECTION"],
    },
    "web_configuration": {
        "security_property": "security-relevant configuration boundary",
        "required_validation_evidence": (
            "a configuration disclosure demonstrates real security "
            "impact: an exposed admin path, missing security header, "
            "or otherwise abusable configuration"
        ),
        "rejection_evidence": (
            "the configuration is generic, non-sensitive, or absent"
        ),
        "candidate_capabilities": ["ERROR_DISCLOSURE_ANALYSIS",
                                   "VULNERABILITY_SCANNING"],
    },
    "service_exposure": {
        "security_property": "service authentication boundary",
        "required_validation_evidence": (
            "the exposed service performs a security-relevant action "
            "without authentication"
        ),
        "rejection_evidence": (
            "the service requires authentication; the unauthenticated "
            "response is a generic error"
        ),
        "candidate_capabilities": ["WEB_RECON",
                                   "AUTHENTICATION_DISCOVERY"],
    },
    "version_validation": {
        "security_property": "known-vulnerable version indicator",
        "required_validation_evidence": (
            "the disclosed version matches a known-vulnerable version "
            "with a documented exploitation path"
        ),
        "rejection_evidence": (
            "the disclosed version is patched, unsupported, or no public "
            "vulnerability maps to it"
        ),
        "candidate_capabilities": ["ERROR_DISCLOSURE_ANALYSIS",
                                   "WEB_RECON"],
    },
}


def template_for_category(category: str) -> Dict[str, Any]:
    """Return the GENERIC template for a validation category.

    The template describes WHAT evidence would confirm/reject a
    hypothesis in that category without naming endpoints, parameters,
    or payloads.
    """
    return dict(_HYPOTHESIS_TEMPLATES.get(category or "",
                                        _HYPOTHESIS_TEMPLATES["web_configuration"]))


def create_hypothesis_from_template(engine: HypothesisEngine, *,
                                    category: str, subject_asset: str = "",
                                    target_url: str = "",
                                    rationale: str = "",
                                    confidence: float = 0.5,
                                    supporting_evidence: Optional[Iterable[str]] = None,
                                    now: float = 0.0) -> HypothesisV2:
    """Create a hypothesis for a category using the GENERIC template."""
    tpl = template_for_category(category)
    return engine.create(
        category=category,
        subject_asset=subject_asset,
        target_url=target_url,
        security_property=tpl.get("security_property", ""),
        rationale=rationale or "",
        required_validation_evidence=tpl.get("required_validation_evidence", ""),
        rejection_evidence=tpl.get("rejection_evidence", ""),
        candidate_capabilities=tpl.get("candidate_capabilities", []),
        supporting_evidence=supporting_evidence,
        confidence=confidence,
        now=now,
    )