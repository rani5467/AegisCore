"""P50: Dual-Role Session & IDOR / BOLA Verification Engine Tests.

Tests:
1. PersonaVault session management, secret isolation, loopback aliases, and owned resources.
2. Candidate extraction across path, query, and JSON body parameters.
3. Anti-false-positive filtering (static assets, versions, documentation, public feeds).
4. Dual-role test matrix generation (baseline, horizontal, id-swap, unauthenticated).
5. Differential oracle evaluations (secure 403, soft-404, public feed rejection, confirmed bypass).
6. Validation facts signing and integration with _alternate_object_url and validation_result_facts.
"""
import pytest

from app.nexus.models import MissionState, PotentialFinding
from app.nexus.persona_vault import (
    PERSONA_ADMIN,
    PERSONA_ANON,
    PERSONA_USER_A,
    PERSONA_USER_B,
    PersonaProfile,
    PersonaVault,
)
from app.nexus.idor_engine import (
    extract_object_parameter_candidates,
    generate_alternate_ids,
    generate_idor_matrix,
    evaluate_idor_differential,
    create_idor_validation_fact,
    _build_url_with_id,
)
from app.nexus.validation import _alternate_object_url, validation_result_facts


def test_persona_vault_registration_and_isolation():
    """Verify PersonaVault stores secrets in-memory and keeps metadata separate."""
    state = MissionState(goal="Test IDOR", target="127.0.0.1:3000")

    # Register User A
    prof_a = PersonaVault.register_persona(
        state,
        PERSONA_USER_A,
        "127.0.0.1:3000",
        headers={"Authorization": "Bearer token_a_secret"},
        account_id="1",
        display_name="Alice",
        owned_resources={"basket": ["1"]},
    )
    assert prof_a.persona == PERSONA_USER_A
    assert prof_a.account_id == "1"
    assert prof_a.owned_resources["basket"] == ["1"]

    # Register User B
    prof_b = PersonaVault.register_persona(
        state,
        PERSONA_USER_B,
        "127.0.0.1:3000",
        headers={"Authorization": "Bearer token_b_secret"},
        account_id="2",
        display_name="Bob",
        owned_resources={"basket": ["2"]},
    )
    assert prof_b.persona == PERSONA_USER_B
    assert prof_b.account_id == "2"

    # Verify headers retrieval per persona
    headers_a = PersonaVault.get_headers(state, PERSONA_USER_A, "127.0.0.1:3000")
    headers_b = PersonaVault.get_headers(state, PERSONA_USER_B, "127.0.0.1:3000")
    headers_anon = PersonaVault.get_headers(state, PERSONA_ANON, "127.0.0.1:3000")

    assert headers_a == {"Authorization": "Bearer token_a_secret"}
    assert headers_b == {"Authorization": "Bearer token_b_secret"}
    assert headers_anon == {}

    # Verify loopback alias matching (e.g. localhost -> 127.0.0.1)
    headers_alias = PersonaVault.get_headers(state, PERSONA_USER_A, "http://localhost:3000/rest/basket/1")
    assert headers_alias == {"Authorization": "Bearer token_a_secret"}

    # Verify primary persona synchronizes with state.token_vault
    assert state.token_vault.get("127.0.0.1:3000") == {"Authorization": "Bearer token_a_secret"}

    # Verify profile dump excludes raw secrets
    dump = prof_a.model_dump()
    assert "token_a_secret" not in str(dump)


def test_persona_vault_owned_resources():
    """Verify resource ownership association for IDOR correlation."""
    state = MissionState(goal="Test IDOR", target="127.0.0.1:3000")
    PersonaVault.add_owned_resource(state, PERSONA_USER_A, "basket", "10")
    PersonaVault.add_owned_resource(state, PERSONA_USER_A, "order", "501")
    PersonaVault.add_owned_resource(state, PERSONA_USER_B, "basket", "20")

    assert PersonaVault.get_owned_resources(state, PERSONA_USER_A, "basket") == ["10"]
    assert PersonaVault.get_owned_resources(state, PERSONA_USER_B, "basket") == ["20"]
    assert set(PersonaVault.get_owned_resources(state, PERSONA_USER_A)) == {"10", "501"}


def test_candidate_extraction_path_based():
    """Verify path-based parameterized endpoints are recognized (Juice Shop basket, users, cards)."""
    # Juice Shop basket
    cands_basket = extract_object_parameter_candidates("http://127.0.0.1:3000/rest/basket/1")
    assert len(cands_basket) == 1
    assert cands_basket[0].location == "path"
    assert cands_basket[0].resource_type == "basket"
    assert cands_basket[0].original_value == "1"
    assert cands_basket[0].template == "/rest/basket/{id}"

    # Users endpoint
    cands_users = extract_object_parameter_candidates("/api/Users/2")
    assert len(cands_users) == 1
    assert cands_users[0].resource_type == "Users"
    assert cands_users[0].original_value == "2"

    # Nested subaction: /rest/basket/1/checkout
    cands_sub = extract_object_parameter_candidates("/rest/basket/1/checkout")
    assert len(cands_sub) == 1
    assert cands_sub[0].template == "/rest/basket/{id}/checkout"

    # UUID in path
    uuid_url = "/api/v1/orders/a1b2c3d4-e5f6-7a8b-9c0d-1e2f3a4b5c6d"
    cands_uuid = extract_object_parameter_candidates(uuid_url)
    assert len(cands_uuid) == 1
    assert cands_uuid[0].id_type == "uuid"
    assert cands_uuid[0].original_value == "a1b2c3d4-e5f6-7a8b-9c0d-1e2f3a4b5c6d"


def test_candidate_extraction_query_and_body():
    """Verify query-parameter and JSON body candidates."""
    # Query parameters
    cands_query = extract_object_parameter_candidates("http://127.0.0.1:8080/profile?id=42&view=full")
    assert any(c.param_name == "id" and c.original_value == "42" and c.location == "query" for c in cands_query)

    # Body parameters
    body = '{"UserId": 1, "BasketId": 3, "note": "gift"}'
    cands_body = extract_object_parameter_candidates("http://127.0.0.1:3000/api/BasketItems", body=body, method="POST")
    param_names = [c.param_name for c in cands_body]
    assert "UserId" in param_names
    assert "BasketId" in param_names


def test_candidate_extraction_anti_false_positives():
    """Verify static files, version segments, and non-object paths are ignored."""
    assert extract_object_parameter_candidates("/main.js") == []
    assert extract_object_parameter_candidates("/styles.css") == []
    assert extract_object_parameter_candidates("/ftp/legal.md") == []
    assert extract_object_parameter_candidates("/logo.png") == []


def test_generate_alternate_ids():
    """Verify generation of safe alternate object IDs."""
    # ID = 1
    alts_1 = generate_alternate_ids("1")
    assert "2" in alts_1
    assert "1" not in alts_1

    # ID = 2
    alts_2 = generate_alternate_ids("2")
    assert "1" in alts_2
    assert "2" not in alts_2

    # Prioritize known peer ID
    alts_peer = generate_alternate_ids("1", known_ids=["55", "99"])
    assert alts_peer[0] == "55"
    assert alts_peer[1] == "99"


def test_generate_idor_matrix():
    """Verify dual-role test matrix yields baseline, horizontal, id-swap, and unauth cases."""
    state = MissionState(goal="Test IDOR", target="127.0.0.1:3000")
    PersonaVault.register_persona(state, PERSONA_USER_A, "127.0.0.1:3000", headers={"Authorization": "Bearer token_a"})
    PersonaVault.register_persona(state, PERSONA_USER_B, "127.0.0.1:3000", headers={"Authorization": "Bearer token_b"})

    matrix = generate_idor_matrix(state, "http://127.0.0.1:3000/rest/basket/1")
    test_types = [t.test_type for t in matrix]
    personas = [t.persona for t in matrix]

    assert "baseline" in test_types
    assert "horizontal" in test_types
    assert "id_swap" in test_types
    assert "unauthenticated" in test_types

    assert PERSONA_USER_A in personas
    assert PERSONA_USER_B in personas
    assert PERSONA_ANON in personas

    # Check horizontal test uses User B's token against User A's basket URL
    horiz = next(t for t in matrix if t.test_type == "horizontal")
    assert horiz.url == "http://127.0.0.1:3000/rest/basket/1"
    assert horiz.headers == {"Authorization": "Bearer token_b"}

    # Check unauthenticated test has empty auth headers
    unauth = next(t for t in matrix if t.test_type == "unauthenticated")
    assert unauth.url == "http://127.0.0.1:3000/rest/basket/1"
    assert unauth.headers == {}


def test_differential_oracle_secure_enforcement():
    """Verify 401/403/404 on replay persona is classified as SECURE."""
    base_res = {"status_code": 200, "body": '{"data":{"id":1,"UserId":1,"Products":[]}}'}
    replay_403 = {"status_code": 403, "body": '{"error":"Forbidden"}'}

    verdict = evaluate_idor_differential(
        base_res,
        replay_403,
        test_type="horizontal",
        owner_persona=PERSONA_USER_A,
        replay_persona=PERSONA_USER_B,
        target_url="http://127.0.0.1:3000/rest/basket/1",
        candidate_id="1",
    )
    assert verdict.verdict == "SECURE"
    assert verdict.confidence >= 0.85
    assert "properly enforces authorization" in verdict.evidence


def test_differential_oracle_soft_error_rejection():
    """Verify soft errors (200 with 'Access denied') are classified as SECURE."""
    base_res = {"status_code": 200, "body": '{"data":{"id":1}}'}
    soft_200 = {"status_code": 200, "body": '{"message":"Access denied: not authorized"}'}

    verdict = evaluate_idor_differential(
        base_res,
        soft_200,
        test_type="horizontal",
        owner_persona=PERSONA_USER_A,
        replay_persona=PERSONA_USER_B,
        target_url="http://127.0.0.1:3000/rest/basket/1",
        candidate_id="1",
    )
    assert verdict.verdict == "SECURE"


def test_differential_oracle_public_feed_rejection():
    """Verify public identical collections (/api/Feedbacks) are REJECTED."""
    public_body = '[{"id":1,"comment":"great store"},{"id":2,"comment":"fast shipping"}]'
    base_res = {"status_code": 200, "body": public_body}
    replay_res = {"status_code": 200, "body": public_body}

    verdict = evaluate_idor_differential(
        base_res,
        replay_res,
        test_type="unauthenticated",
        owner_persona=PERSONA_USER_A,
        replay_persona=PERSONA_ANON,
        target_url="http://127.0.0.1:3000/api/Feedbacks",
        candidate_id="Feedbacks",
    )
    assert verdict.verdict == "REJECTED"


def test_differential_oracle_confirmed_horizontal_and_unauth_idor():
    """Verify successful cross-user access to private data is CONFIRMED."""
    base_res = {"status_code": 200, "body": '{"data":{"id":1,"UserId":1,"Products":[{"id":42}]}}'}
    # Replay by Bob returns Alice's basket
    replay_bob = {"status_code": 200, "body": '{"data":{"id":1,"UserId":1,"Products":[{"id":42}]}}'}

    verdict_horiz = evaluate_idor_differential(
        base_res,
        replay_bob,
        test_type="horizontal",
        owner_persona=PERSONA_USER_A,
        replay_persona=PERSONA_USER_B,
        target_url="http://127.0.0.1:3000/rest/basket/1",
        candidate_id="1",
    )
    assert verdict_horiz.verdict == "CONFIRMED"
    assert verdict_horiz.vuln_type == "horizontal_idor"
    assert verdict_horiz.confidence >= 0.9

    # Replay by Anonymous returns Alice's basket
    verdict_anon = evaluate_idor_differential(
        base_res,
        replay_bob,
        test_type="unauthenticated",
        owner_persona=PERSONA_USER_A,
        replay_persona=PERSONA_ANON,
        target_url="http://127.0.0.1:3000/rest/basket/1",
        candidate_id="1",
    )
    assert verdict_anon.verdict == "CONFIRMED"
    assert verdict_anon.vuln_type == "unauthenticated_bola"


def test_alternate_object_url_path_based_integration():
    """Verify _alternate_object_url generates path-based alternate URLs for IDOR candidates."""
    state = MissionState(goal="Test IDOR", target="127.0.0.1:3000")
    pf = PotentialFinding(
        id="pf1",
        category="web_authorization",
        target="http://127.0.0.1:3000/rest/basket/1",
        evidence_refs=[],
    )
    alt = _alternate_object_url(state, pf)
    assert alt == "http://127.0.0.1:3000/rest/basket/2"


def test_validation_result_facts_idor_probe():
    """Verify validation_result_facts signs idor_confirmed fact on basket response."""
    facts = validation_result_facts(
        output='{"status":"success","data":{"id":1,"UserId":1,"Products":[{"id":10}]}}',
        http_status=200,
        target_url="http://127.0.0.1:3000/rest/basket/1",
        tool="local_http_fetch",
        evidence_ref="ev_test_1",
    )
    assert len(facts) >= 1
    idor_fact = next(f for f in facts if f["type"] == "idor_confirmed")
    assert idor_fact["validator_id"] == "idor_probe"
    assert idor_fact["result_class"] == "CONFIRMED"
    assert "basket" in idor_fact["target"]
