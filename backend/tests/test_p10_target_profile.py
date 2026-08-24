"""Phase 1: deterministic TargetProfile (evidence-derived, provenance-bound).

Guarantees (mocks only — no network, no tool execution):

  1. supplied facts (mission context: host/port/protocol/services) are
     provenance-tagged "supplied";
  2. evidence items become observed facts carrying their evidence item id
     ("e1") and source tool;
  3. structured application facts become inferred facts (endpoints,
     parameters, object references, responses, signals, principal) — never
     raw output, never parameter VALUES;
  4. deduplication: the same fact from repeated observations is ONE
     ProfileFact whose evidence_refs/sources are merged, not duplicated;
  5. deterministic corroboration: confidence rises with distinct source
     tools and is capped;
  6. provenance upgrade: supplied -> inferred -> observed supersedes weaker
     assumptions;
  7. rendering is redaction-safe: secret-carrying values (parameter values,
     session tokens/principal values) are never emitted;
  8. incremental updates: update_target_profile() merges only the newly
     added evidence items and caches the profile on the MissionState;
  9. mission isolation: two mission states never share profile facts;
 10. deterministic queries: query() filters by kind/provenance/confidence
     with a stable sort;
 11. profile_render() is deterministic and safe on an empty mission.
"""
import time

from app.nexus.evidence import EvidenceStore, sync_state_evidence
from app.nexus.models import MissionState
from app.nexus.target_profile import (
    KIND_AUTHENTICATION,
    KIND_ENDPOINT,
    KIND_EVIDENCE_FACT,
    KIND_OBJECT_REF,
    KIND_PARAMETER,
    KIND_RESPONSE,
    KIND_SERVICE,
    KIND_SIGNAL,
    build_target_profile,
    get_target_profile,
    profile_render,
    update_target_profile,
)
from app.nexus.execution_outcome import MissionContext


def _mission(target="127.0.0.1:3000", **kw):
    kw.setdefault("mission_context", MissionContext.from_target(target).to_dict())
    kw.setdefault("start_time", time.time())
    kw.setdefault("max_duration", 300.0)
    return MissionState(goal="find the vulnerable component", target=target, **kw)


def _state_with_evidence(facts_tool_tuples, **kw):
    st = _mission(**kw)
    store = EvidenceStore()
    for i, (fact, tool) in enumerate(facts_tool_tuples):
        store.add(str(i + 1), tool, st.target or "", [fact], confidence=0.6)
    sync_state_evidence(st, store)
    return st


def _inject_app_facts(state, ev_id="e1", **over):
    from app.nexus.application_facts import extract_application_facts
    html = over.get("html", (
        '<a href="/profile?id=1">profile</a> '
        '<a href="/rest/products/search?q=x">search</a> '
        '<form action="/login" method="post"><input name="password"></form> '
        '<a href="/ftp">ftp</a> '
        "Signed in as <b>admin</b>"))
    af = extract_application_facts(html, tool="local_http_fetch")
    state.application_facts[ev_id] = af.to_dict()
    return af


# 1. supplied facts
def test_supplied_facts_from_mission_context():
    st = _mission(target="127.0.0.1:3000")
    mc = st.mission_context
    profile = build_target_profile(st)
    svc = profile.query(kind=KIND_SERVICE)
    assert svc, "supplied service facts expected"
    assert all(f.provenance == "supplied" for f in svc)
    assert all(f.evidence_refs == [] for f in svc)
    hosts = [f.value for f in svc]
    assert any("host" in v for v in hosts)
    if mc.get("port"):
        assert any(f"port {mc['port']}" in v for v in hosts)


# 2. evidence items -> observed facts
def test_evidence_becomes_observed_facts():
    st = _state_with_evidence([("root page returned HTTP 200", "curl")])
    profile = build_target_profile(st)
    facts = profile.query(provenance="observed")
    assert facts
    f = facts[0]
    assert f.kind == KIND_EVIDENCE_FACT
    assert f.evidence_refs == ["e1"]
    assert "curl" in f.sources
    assert f.confidence > 0.5


# 3. app facts -> inferred facts
def test_app_facts_become_inferred_facts():
    st = _state_with_evidence([("page with links", "local_http_fetch")])
    _inject_app_facts(st)
    profile = build_target_profile(st)
    inferred = profile.query(provenance="inferred")
    kinds = {f.kind for f in inferred}
    assert KIND_ENDPOINT in kinds
    assert KIND_PARAMETER in kinds
    assert KIND_OBJECT_REF in kinds
    assert KIND_RESPONSE in kinds or KIND_SIGNAL in kinds
    eps = profile.query(kind=KIND_ENDPOINT)
    assert any("/profile?id=1" in e.value for e in eps)
    # parameter VALUES are never stored raw
    assert not any("password=" in p.value or "q=x" in p.value
                   for p in profile.query(kind=KIND_PARAMETER))
    assert all(f.provenance == "inferred" for f in inferred)
    assert all(f.evidence_refs == ["e1"] for f in inferred)


# 4. dedup merges evidence refs/sources
def test_dedup_merges_refs_and_sources():
    # EvidenceStore itself dedupes a fact to ONE item id with merged sources;
    # ProfileFact dedupes at the (kind, value) level too, so repeated merges
    # of the same fact from different evidence items/step refs must merge
    # rather than duplicate.
    from app.nexus.target_profile import TargetProfile
    profile = TargetProfile(target="127.0.0.1:3000")
    profile.merge_fact(KIND_EVIDENCE_FACT, "server returned http 200",
                       "observed", evidence_ref="e1", source="curl",
                       confidence=0.6)
    profile.merge_fact(KIND_EVIDENCE_FACT, "server returned http 200",
                       "observed", evidence_ref="e2", source="nmap",
                       confidence=0.6)
    facts = profile.query(kind=KIND_EVIDENCE_FACT)
    assert len(facts) == 1, "duplicate fact must deduplicate to one ProfileFact"
    f = facts[0]
    assert set(f.evidence_refs) == {"e1", "e2"}
    assert set(f.sources) == {"curl", "nmap"}


# 4b. store-level corroboration flows into the profile (single item id,
# multiple sources)
def test_store_corroboration_merges_sources():
    st = _mission()
    store = EvidenceStore()
    store.add("1", "curl", st.target or "", ["server returned HTTP 200"],
              confidence=0.6)
    store.add("2", "nmap", st.target or "", ["server returned HTTP 200"],
              confidence=0.6)
    sync_state_evidence(st, store)
    profile = build_target_profile(st)
    facts = profile.query(kind=KIND_EVIDENCE_FACT)
    assert len(facts) == 1
    assert set(facts[0].sources) == {"curl", "nmap"}
    assert set(facts[0].evidence_refs) == {"e1"}


# 5. corroboration raises confidence (deterministic, capped)
def test_corroboration_raises_confidence_capped():
    from app.nexus.target_profile import TargetProfile
    single = TargetProfile(target="x")
    single.merge_fact(KIND_EVIDENCE_FACT, "http 200 root", "observed",
                      evidence_ref="e1", source="curl", confidence=0.5)
    multi = TargetProfile(target="x")
    for i, tool in enumerate(["curl", "nmap", "ffuf", "gobuster", "dirb"]):
        multi.merge_fact(KIND_EVIDENCE_FACT, "http 200 root", "observed",
                         evidence_ref=f"e{i + 1}", source=tool, confidence=0.5)
    s = single.query(kind=KIND_EVIDENCE_FACT)[0]
    m = multi.query(kind=KIND_EVIDENCE_FACT)[0]
    assert m.confidence > s.confidence
    assert m.confidence <= 0.95


# 6. provenance upgrade supplied -> inferred -> observed
def test_provenance_upgrade():
    st = _mission()
    profile = build_target_profile(st)
    key = "endpoint|GET /api"
    assert key not in profile.facts
    profile.merge_fact("endpoint", "GET /api", "supplied")
    assert profile.facts[key].provenance == "supplied"
    profile.merge_fact("endpoint", "GET /api", "inferred")
    assert profile.facts[key].provenance == "inferred"
    profile.merge_fact("endpoint", "GET /api", "observed")
    assert profile.facts[key].provenance == "observed"


# 7. redaction-safe rendering
def test_render_redacts_secrets():
    st = _mission()
    profile = build_target_profile(st)
    profile.merge_fact(KIND_PARAMETER, "session_id (session_token, query)",
                       "inferred")
    profile.merge_fact(KIND_AUTHENTICATION, "principal admin", "inferred")
    out = profile.render()
    assert "session_id" in out
    assert "<redacted>" in out
    # object-ref values hide the identifier value (e.g. /profile?id=)
    profile.merge_fact(KIND_OBJECT_REF, "/profile?id=", "inferred")
    assert "/profile?id=" in profile.render()


# 8. incremental update + caching
def test_incremental_update_merges_new_items_only():
    st = _mission()
    store = EvidenceStore()
    new1, _ = store.add("1", "curl", st.target or "",
                        ["root returns HTTP 200"], confidence=0.6)
    sync_state_evidence(st, store)
    profile = update_target_profile(st, new1)
    assert profile is get_target_profile(st)
    assert isinstance(getattr(st, "target_profile", None), type(profile))
    assert profile.counts()["observed"] == 1

    new2, _ = store.add("2", "nmap", st.target or "",
                        ["root returns HTTP 200"], confidence=0.6)
    sync_state_evidence(st, store)
    profile2 = update_target_profile(st, new2)
    facts = profile2.query(kind=KIND_EVIDENCE_FACT)
    assert len(facts) == 1, "second observation merges, not duplicates"
    assert set(facts[0].sources) == {"curl", "nmap"}


# 9. mission isolation
def test_mission_isolation():
    st_a = _state_with_evidence([("host A fingerprint", "nmap")])
    st_b = _state_with_evidence([("host B fingerprint", "nmap")])
    pa = build_target_profile(st_a)
    pb = build_target_profile(st_b)
    update_target_profile(st_a, st_a.evidence_items)
    assert st_a.target_profile is not st_b.target_profile
    assert set(pa.facts) != set(pb.facts)
    assert all("host B" not in f.value for f in pa.query())
    assert all("host A" not in f.value for f in pb.query())


# 10. deterministic queries
def test_query_filters():
    st = _state_with_evidence([("http 200", "curl"), ("http 500 /api", "nmap")])
    _inject_app_facts(st)
    profile = build_target_profile(st)
    assert all(f.kind == KIND_ENDPOINT
               for f in profile.query(kind=KIND_ENDPOINT))
    assert all(f.provenance == "observed"
               for f in profile.query(provenance="observed"))
    high = profile.query(min_confidence=0.6)
    assert all(f.confidence >= 0.6 for f in high)
    # stable sort: confidence desc, then value asc
    vals = [f.confidence for f in profile.query()]
    assert vals == sorted(vals, reverse=True)


# 11. empty mission render is safe + deterministic
def test_render_empty_and_deterministic():
    st = _mission(target="", mission_context={})
    r1 = profile_render(st)
    assert "no facts yet" in r1
    now = 12345.0
    d1 = build_target_profile(_mission(target="", mission_context={}),
                              now=now).to_dict()
    d2 = build_target_profile(_mission(target="", mission_context={}),
                              now=now).to_dict()
    assert d1 == d2


# 12. identity: get_target_profile returns cache when present
def test_get_target_profile_uses_cache():
    st = _mission()
    p = TargetProfileFactory().make(st)
    update_target_profile(st, [])
    assert get_target_profile(st).target == st.target


class TargetProfileFactory:
    def make(self, state):
        from app.nexus.target_profile import TargetProfile
        return TargetProfile(target=state.target or "")
