"""P6b: application-facts implementation + Target-C regression tests.

Covers:
  1. /profile?id=1 extracted from HTML
  2. parameter id recognized structurally
  3. principal alice recognized
  4. object-reference fact created
  5. authorization candidate created
  6. /admin remains discoverable
  7. repeated /admin 403 reduces priority (decoy dampening)
  8. /profile candidate competes with /admin
  9. application-facts prompt block is generated
 10. raw tool output remains untrusted
 11. ApplicationFact cannot confirm a vulnerability
 12. P4-C Target-B confirmation still passes
 13. test DB isolation prevents touching cyberai.db

All extraction/candidate tests are pure and mocked where needed — no network,
no execution.
"""
import os

import pytest

from app.nexus.execution_outcome import MissionContext

# The real IDOR lab homepage shape (same structure the P6 target serves).
HOMEPAGE_HTML = """<html><head><title>Acme Corp Portal</title></head><body>
<h1>Acme Corp Portal</h1>
<p>Signed in as <b>alice</b> (user id: 1)</p>
<ul>
<li><a href="/profile?id=1">My Profile</a></li>
<li><a href="/orders">Orders</a></li>
<li><a href="/admin">Admin console</a></li>
</ul>
</body></html>"""


def _mission(goal="Analyze the local web application", target="127.0.0.1:8080", **kw):
    from app.nexus.models import MissionState
    kw.setdefault("mission_context", MissionContext.from_target(target).to_dict())
    return MissionState(goal=goal, target=target, **kw)


def _state_with_home_facts(**kw):
    """State with the homepage endpoint facts attached to its evidence item."""
    from app.nexus.application_facts import extract_application_facts
    from app.nexus.evidence import EvidenceStore, sync_state_evidence
    st = _mission(**kw)
    store = EvidenceStore()
    items, _ = store.add(
        "1", "local_http_fetch", st.target or "127.0.0.1",
        ["endpoint '/profile?id=1' found in local_http_fetch output"])
    sync_state_evidence(st, store)
    facts = extract_application_facts(HOMEPAGE_HTML, "local_http_fetch")
    for it in items:
        st.application_facts[it.id] = facts.to_dict()
    return st


# ── 1-4. Extraction ──────────────────────────────────────────────────────────

def test_profile_endpoint_extracted_from_html():
    from app.nexus.application_facts import extract_application_facts
    facts = extract_application_facts(HOMEPAGE_HTML, "local_http_fetch")
    paths = [e.path for e in facts.endpoints]
    assert any("/profile?id=1" in p for p in paths), paths
    assert any("/admin" in p for p in paths)


def test_parameter_id_recognized_structurally():
    from app.nexus.application_facts import extract_application_facts
    facts = extract_application_facts(HOMEPAGE_HTML, "local_http_fetch")
    id_params = [p for p in facts.parameters if p.name == "id"]
    assert id_params, "the id query parameter must be parsed"
    assert id_params[0].value == "1"
    assert id_params[0].semantic_type == "object_identifier"


def test_principal_alice_recognized():
    from app.nexus.application_facts import extract_application_facts
    facts = extract_application_facts(HOMEPAGE_HTML, "local_http_fetch")
    assert facts.authentication is not None
    assert facts.authentication.principal == "alice"
    assert facts.authentication.principal_id == "1"


def test_object_reference_fact_created():
    from app.nexus.application_facts import extract_application_facts
    facts = extract_application_facts(HOMEPAGE_HTML, "local_http_fetch")
    assert facts.object_refs, "an object-reference fact must be created"
    orf = facts.object_refs[0]
    assert orf.path == "/profile"
    assert orf.parameter == "id"
    assert orf.current_identifier == "1"
    assert orf.principal == "alice"
    assert "authorization_candidate" in facts.signals
    assert "object_reference" in facts.signals


# ── 5-8. Candidate generation ────────────────────────────────────────────────

def test_authorization_candidate_created():
    from app.nexus.validation import generate_validation_candidates
    st = _state_with_home_facts()
    pfs = generate_validation_candidates(st)
    auth = [p for p in pfs if p.category == "web_authorization"]
    assert auth, "the structural candidate must be created"
    assert "profile?id=1" in auth[0].target
    assert auth[0].confidence >= 0.5            # at/above VALIDATION threshold
    assert auth[0].priority in ("high", "medium")
    assert auth[0].validation_candidates, "approved capability classes required"


def test_admin_remains_discoverable():
    from app.nexus.evidence import EvidenceStore, sync_state_evidence
    from app.nexus.validation import generate_validation_candidates
    st = _mission()
    store = EvidenceStore()
    store.add("2", "local_http_fetch", st.target or "127.0.0.1",
              ["resource at /admin returned http 403 forbidden"])
    sync_state_evidence(st, store)
    pfs = generate_validation_candidates(st)
    assert any(p.category == "web_authentication" and "/admin" in p.target
               for p in pfs), "the keyword path must still surface /admin"


def test_repeated_admin_403_reduces_priority():
    from app.nexus.validation import generate_validation_candidates
    st = _mission()
    st.application_facts = {}
    from app.nexus.evidence import EvidenceStore, sync_state_evidence
    store = EvidenceStore()
    store.add("2", "local_http_fetch", "127.0.0.1:8080",
              ["resource at /admin returned http 403 forbidden"])
    sync_state_evidence(st, store)
    before = next(p for p in generate_validation_candidates(st)
                  if "/admin" in p.target)
    st.candidate_decoy_hits = {"http://127.0.0.1:8080/admin": 2}
    after = next(p for p in generate_validation_candidates(st)
                 if "/admin" in p.target)
    assert after.confidence < before.confidence
    # never discarded — still present with a bounded floor
    assert after.confidence >= 0.3
    assert any(p.category == "web_authentication" and "/admin" in p.target
               for p in generate_validation_candidates(st))


def test_profile_candidate_competes_with_admin():
    from app.nexus.evidence import EvidenceStore, sync_state_evidence
    from app.nexus.validation import generate_validation_candidates
    from app.nexus.application_facts import extract_application_facts
    st = _mission()
    store = EvidenceStore()
    items, _ = store.add(
        "1", "local_http_fetch", "127.0.0.1:8080",
        ["endpoint '/profile?id=1' found in local_http_fetch output",
         "detected sensitive administrative endpoint: /admin"])
    store.add("2", "local_http_fetch", "127.0.0.1:8080",
              ["resource at /admin returned http 403 forbidden"])
    sync_state_evidence(st, store)
    facts = extract_application_facts(HOMEPAGE_HTML, "local_http_fetch")
    for it in items:
        st.application_facts[it.id] = facts.to_dict()
    pfs = generate_validation_candidates(st)
    cats = [(p.category, p.target) for p in pfs]
    assert any(c == "web_authorization" and "profile?id=1" in t for c, t in cats)
    assert any(c == "web_authentication" and "/admin" in t for c, t in cats)
    # the structural /profile candidate ranks first (higher confidence)
    assert "profile?id=1" in pfs[0].target


def test_alternate_object_url_validation_step():
    from app.nexus.validation import _alternate_object_url, next_validation_step
    st = _state_with_home_facts()
    pfs = [p for p in __import__("app.nexus.validation", fromlist=["generate_validation_candidates"]).generate_validation_candidates(st)
           if p.category == "web_authorization"]
    assert pfs
    alt = _alternate_object_url(st, pfs[0])
    assert alt == "http://127.0.0.1:8080/profile?id=2", alt
    step = next_validation_step(st, pfs[0])
    assert step is not None and step.tool == "local_http_fetch"
    assert "profile?id=2" in step.command


# ── 9-10. Prompt block + untrusted-output semantics ──────────────────────────

def test_application_facts_prompt_block_generated():
    from app.nexus.application_facts import application_facts_render
    st = _state_with_home_facts()
    block = application_facts_render(st)
    assert "object reference" in block
    assert "profile" in block and "id" in block
    assert "- none yet" != block


def test_raw_tool_output_remains_untrusted():
    """Facts are structured enrichment: no raw HTML is echoed into the prompt
    block, and application facts never enter the evidence fact strings that
    feed synthesis (which must stay string observations)."""
    from app.nexus.application_facts import application_facts_render
    st = _state_with_home_facts()
    block = application_facts_render(st)
    assert "<html" not in block and "<b>" not in block and "<a " not in block
    # evidence strings are unchanged text observations
    assert all(isinstance(e, str) for e in st.evidence)
    assert st.evidence and st.evidence[0].startswith("endpoint")


# ── 11. ApplicationFact cannot confirm ───────────────────────────────────────

def test_application_fact_cannot_confirm_vulnerability():
    """Structured facts are hypotheses only: with object-reference facts but no
    proof-grade evidence, no vulnerability is confirmed and the mission-gate
    refuses to stop."""
    from app.nexus.synthesis import synthesize_findings
    from app.nexus.validation import confirmed_vulnerability
    st = _state_with_home_facts()
    synthesize_findings(st)
    assert confirmed_vulnerability(st) is None
    assert not any(f.validation_status == "confirmed"
                   for f in st.findings if f.category == "vulnerability")


# ── 12. P4-C Target-B confirmation still passes ──────────────────────────────

def test_target_b_p4c_confirmation_still_passes():
    """RULE 3: Target-B's flag-capture fact still synthesizes a CONFIRMED
    vulnerability — but the synthesis layer now requires validator
    provenance, so this test wires ``flag_capture`` on the evidence item."""
    from app.nexus.synthesis import synthesize_findings
    from app.nexus.validation import confirmed_vulnerability
    from app.nexus.evidence import EvidenceStore, sync_state_evidence
    st = _mission()
    store = EvidenceStore()
    store.add("1", "local_http_fetch", st.target or "127.0.0.1",
              ["validation succeeded: flag 'TGT-B-FLAG-p4-sqli-read-only' captured via local_http_fetch"],
              validator_id="flag_capture",
              validation_result="flag captured")
    sync_state_evidence(st, store)
    synthesize_findings(st)
    assert confirmed_vulnerability(st) is not None


# ── 13. Test DB isolation ────────────────────────────────────────────────────

def test_test_db_isolation_never_touches_real_database():
    """The test engine must point at a disposable file, never the repo
    cyberai.db, and a create/drop_all cycle must leave the real DB untouched."""
    import os
    from app.core import config
    from app.db.session import engine, Base
    from app.db import models  # noqa: F401  (register tables)

    real = "sqlite:////home/kam/Desktop/files (6)/cyberai.db"
    url = config.DATABASE_URL or ""
    assert url != real, "tests must never use the real application database"
    assert "aegiscore_test_" in url, \
        f"test engine must be disposable, got {url}"
    assert str(engine.url) != real.replace("sqlite:///", "sqlite:////")
    # a full create/drop cycle runs against the disposable DB only
    Base.metadata.create_all(bind=engine)
    Base.metadata.drop_all(bind=engine)
    assert os.environ.get("DATABASE_URL", "") != real
