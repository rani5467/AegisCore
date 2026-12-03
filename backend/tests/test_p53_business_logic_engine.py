"""P53: Business Logic & eCommerce Tampering Engine Tests.

Verifies:
1. Probe generators produce correct endpoints, methods, and payloads.
2. Evaluator correctly confirms / rejects each category of vulnerability.
3. All known coupon codes are included in coupon probes.
4. Zero-star and forged-feedback confirmation logic is strict.
5. Combined generator returns a non-empty probe list.
6. NoSQL and discontinued-product probes are well-formed.
7. Pydantic model fields are present on all generated probes.
"""
import json
import pytest

from app.nexus.business_logic_engine import (
    BusinessLogicProbe,
    BusinessLogicResult,
    KNOWN_COUPON_CODES,
    NOSQL_OPERATORS,
    generate_all_business_logic_probes,
    generate_coupon_probes,
    generate_discontinued_product_probes,
    generate_forged_feedback_probes,
    generate_negative_quantity_probes,
    generate_nosql_review_probes,
    generate_zero_star_probes,
    evaluate_business_logic_result,
)


# ── Test 1: Negative quantity probes ─────────────────────────────────────────

def test_generate_negative_quantity_probes():
    """Verify correct endpoint, method PUT, and negative quantity in payload."""
    probes = generate_negative_quantity_probes(basket_item_id=5, quantity=-100)
    assert probes, "Expected at least one negative quantity probe"

    neg_probes = [p for p in probes if p.payload and p.payload.get("quantity", 0) < 0]
    assert neg_probes, "Expected at least one probe with negative quantity"

    for probe in neg_probes:
        assert probe.method == "PUT", f"Expected PUT, got {probe.method}"
        assert "/api/BasketItems/5" in probe.endpoint, (
            f"Expected /api/BasketItems/5 in endpoint, got {probe.endpoint}"
        )
        assert probe.payload["quantity"] == -100

    # Probe IDs should be non-empty
    for probe in probes:
        assert probe.probe_id, "probe_id must not be empty"


def test_generate_negative_quantity_default():
    """Default quantity is -100."""
    probes = generate_negative_quantity_probes(basket_item_id=1)
    neg = [p for p in probes if p.payload and p.payload.get("quantity", 0) < 0]
    assert neg[0].payload["quantity"] == -100


# ── Test 2: Coupon probes ─────────────────────────────────────────────────────

def test_generate_coupon_probes():
    """Verify all known coupon codes are included in generated probes."""
    probes = generate_coupon_probes(basket_id=1)
    assert probes, "Expected coupon probes"

    # Collect all coupon codes referenced in endpoints and payloads
    referenced_codes = set()
    for probe in probes:
        # Check endpoint (GET /rest/basket/coupon/{code})
        for code in KNOWN_COUPON_CODES:
            if code in probe.endpoint:
                referenced_codes.add(code)
        # Check payload
        if probe.payload:
            for v in probe.payload.values():
                if isinstance(v, str) and v in KNOWN_COUPON_CODES:
                    referenced_codes.add(v)

    for code in KNOWN_COUPON_CODES:
        assert code in referenced_codes, f"Coupon code '{code}' not found in any probe"


def test_generate_coupon_probes_includes_stacking():
    """Coupon stacking: same code applied at least twice."""
    probes = generate_coupon_probes(basket_id=1)
    stack_code = KNOWN_COUPON_CODES[0]
    stack_probes = [
        p for p in probes
        if "stack" in p.probe_id and stack_code in (p.payload or {}).values()
    ]
    assert len(stack_probes) >= 2, "Expected at least 2 stacking probes for the same coupon"


# ── Test 3: Forged feedback probes ────────────────────────────────────────────

def test_generate_forged_feedback_probes():
    """Verify endpoint is /api/Feedbacks with different UserId in payload."""
    probes = generate_forged_feedback_probes(target_user_id=2, actor_user_id=1)
    assert probes, "Expected at least one forged feedback probe"

    # Find the main forged feedback probe targeting /api/Feedbacks
    feedback_probes = [p for p in probes if p.endpoint == "/api/Feedbacks"]
    assert feedback_probes, "Expected a probe targeting /api/Feedbacks"

    for probe in feedback_probes:
        assert probe.method == "POST", f"Expected POST, got {probe.method}"
        assert probe.payload is not None
        assert "UserId" in probe.payload, "Payload must contain UserId"
        # UserId in payload must be the TARGET user, not the actor
        assert probe.payload["UserId"] == 2, (
            f"Expected target UserId=2, got {probe.payload['UserId']}"
        )


def test_generate_forged_feedback_includes_review_edit():
    """Forged feedback probes include a PATCH review edit probe."""
    probes = generate_forged_feedback_probes(target_user_id=3, actor_user_id=1)
    patch_probes = [p for p in probes if p.method == "PATCH"]
    assert patch_probes, "Expected at least one PATCH probe for forged review"


# ── Test 4: Zero-star probes ──────────────────────────────────────────────────

def test_generate_zero_star_probes():
    """Verify zero-star probe has rating=0 in payload and targets /api/Feedbacks."""
    probes = generate_zero_star_probes()
    assert probes, "Expected at least one zero-star probe"

    for probe in probes:
        assert probe.method == "POST", f"Expected POST, got {probe.method}"
        assert probe.endpoint == "/api/Feedbacks"
        assert probe.payload is not None
        assert probe.payload.get("rating") == 0, (
            f"Expected rating=0, got {probe.payload.get('rating')}"
        )


# ── Test 5: Evaluate negative quantity confirmed ───────────────────────────────

def test_evaluate_negative_quantity_confirmed():
    """200 OK + body has quantity:-100 → CONFIRMED."""
    probe = generate_negative_quantity_probes(basket_item_id=1, quantity=-100)[0]
    response_body = json.dumps({"data": {"id": 1, "quantity": -100, "total": -49.99}})
    result = evaluate_business_logic_result(probe, response_body, 200, {})
    assert result.confirmed is True, f"Expected confirmed=True, got evidence: {result.evidence}"
    assert result.probe_id == probe.probe_id


# ── Test 6: Evaluate negative quantity rejected ───────────────────────────────

def test_evaluate_negative_quantity_rejected():
    """400 error response → not confirmed."""
    probe = generate_negative_quantity_probes(basket_item_id=1, quantity=-100)[0]
    response_body = json.dumps({"error": "Quantity must be greater than 0"})
    result = evaluate_business_logic_result(probe, response_body, 400, {})
    assert result.confirmed is False, f"Expected confirmed=False"


def test_evaluate_negative_quantity_rejected_on_403():
    """403 Forbidden → not confirmed."""
    probe = generate_negative_quantity_probes(basket_item_id=1)[0]
    result = evaluate_business_logic_result(probe, '{"error":"forbidden"}', 403, {})
    assert result.confirmed is False


# ── Test 7: Evaluate zero-star confirmed ──────────────────────────────────────

def test_evaluate_zero_star_confirmed():
    """201 Created with rating:0 in body → CONFIRMED."""
    probe = generate_zero_star_probes()[0]
    response_body = json.dumps({"data": {"id": 10, "rating": 0, "comment": "audit-zero-star"}})
    result = evaluate_business_logic_result(probe, response_body, 201, {})
    assert result.confirmed is True, f"Expected confirmed=True, evidence: {result.evidence}"


def test_evaluate_zero_star_rejected():
    """400 response → not confirmed."""
    probe = generate_zero_star_probes()[0]
    result = evaluate_business_logic_result(probe, '{"error":"rating must be >= 1"}', 400, {})
    assert result.confirmed is False


# ── Test 8: Evaluate forged feedback confirmed ────────────────────────────────

def test_evaluate_forged_feedback_confirmed():
    """200 OK + UserId matches target in response body → CONFIRMED."""
    probe = generate_forged_feedback_probes(target_user_id=2, actor_user_id=1)[0]
    # Response echoes back the forged UserId
    response_body = json.dumps({
        "data": {
            "id": 5,
            "comment": "audit-forged-feedback",
            "rating": 1,
            "UserId": 2,
        }
    })
    result = evaluate_business_logic_result(probe, response_body, 200, {})
    assert result.confirmed is True, f"Expected confirmed=True, evidence: {result.evidence}"


def test_evaluate_forged_feedback_rejected():
    """401 response → not confirmed."""
    probe = generate_forged_feedback_probes(target_user_id=2, actor_user_id=1)[0]
    result = evaluate_business_logic_result(probe, '{"error":"Unauthorized"}', 401, {})
    assert result.confirmed is False


# ── Test 9: Evaluate coupon confirmed ─────────────────────────────────────────

def test_evaluate_coupon_confirmed():
    """200 OK with discount indicator in body → CONFIRMED."""
    probes = generate_coupon_probes(basket_id=1)
    # Pick a coupon apply probe
    apply_probes = [p for p in probes if p.method == "PUT" and "coupon" in p.endpoint.lower()]
    assert apply_probes
    probe = apply_probes[0]

    response_body = json.dumps({
        "data": {
            "id": 1,
            "couponData": "WMNSDY2019",
            "discount": 15,
            "total": 42.50,
        }
    })
    result = evaluate_business_logic_result(probe, response_body, 200, {})
    assert result.confirmed is True, f"Expected confirmed=True, evidence: {result.evidence}"


def test_evaluate_coupon_rejected():
    """404 → not confirmed."""
    probes = generate_coupon_probes(basket_id=1)
    probe = probes[0]
    result = evaluate_business_logic_result(probe, '{"error":"Coupon not found"}', 404, {})
    assert result.confirmed is False


# ── Test 10: Combined generator non-empty ─────────────────────────────────────

def test_generate_all_probes_non_empty():
    """Combined generator returns probes across all categories."""
    probes = generate_all_business_logic_probes(
        basket_id=1,
        basket_item_id=1,
        target_user_id=2,
        actor_user_id=1,
    )
    assert len(probes) > 0, "Expected non-empty probe list"

    categories = {p.category for p in probes}
    expected_categories = {
        "negative_quantity", "coupon_exploit", "forged_feedback", "ecommerce_tampering",
        "business_logic",
    }
    for cat in expected_categories:
        assert cat in categories, f"Category '{cat}' not found in combined probes"


# ── Test 11: NoSQL review probes ──────────────────────────────────────────────

def test_nosql_review_probes():
    """NoSQL review probes include MongoDB operators in payloads or probe_ids."""
    probes = generate_nosql_review_probes(product_id=1)
    assert probes, "Expected NoSQL review probes"

    # At least one probe should reference a MongoDB operator
    op_found = False
    for probe in probes:
        if probe.payload:
            payload_str = json.dumps(probe.payload)
            if any(op in payload_str for op in NOSQL_OPERATORS):
                op_found = True
                break
        # Also check probe_id
        if any(op.lstrip("$") in probe.probe_id for op in NOSQL_OPERATORS):
            op_found = True
            break
    assert op_found, "Expected at least one probe with a MongoDB operator"

    # All probes should target the reviews endpoint for the given product
    for probe in probes:
        assert "reviews" in probe.endpoint or "products" in probe.endpoint, (
            f"Unexpected endpoint: {probe.endpoint}"
        )


# ── Test 12: Discontinued product probes ─────────────────────────────────────

def test_discontinued_product_probes():
    """Discontinued product probes span IDs 1–100 and target /api/BasketItems."""
    probes = generate_discontinued_product_probes()
    assert len(probes) == 100, f"Expected 100 probes, got {len(probes)}"

    product_ids = {p.payload["ProductId"] for p in probes if p.payload}
    assert 1 in product_ids
    assert 100 in product_ids
    assert 10 in product_ids

    for probe in probes:
        assert probe.method == "POST", f"Expected POST, got {probe.method}"
        assert probe.endpoint == "/api/BasketItems"
        assert probe.payload is not None
        assert "ProductId" in probe.payload
        assert "BasketId" in probe.payload
        assert probe.payload["quantity"] == 1


# ── Test 13: Pydantic model fields ────────────────────────────────────────────

def test_business_logic_probe_model_fields():
    """Verify BusinessLogicProbe and BusinessLogicResult have all required fields."""
    probe = BusinessLogicProbe(
        probe_id="test_probe_001",
        challenge_name="zeroStarChallenge",
        category="forged_feedback",
        method="POST",
        endpoint="/api/Feedbacks",
        payload={"rating": 0, "comment": "test"},
        expected_evidence="rating=0 in response",
        validator_id="business_logic_probe",
    )
    assert probe.probe_id == "test_probe_001"
    assert probe.challenge_name == "zeroStarChallenge"
    assert probe.category == "forged_feedback"
    assert probe.method == "POST"
    assert probe.endpoint == "/api/Feedbacks"
    assert probe.payload == {"rating": 0, "comment": "test"}
    assert probe.expected_evidence == "rating=0 in response"
    assert probe.validator_id == "business_logic_probe"

    result = BusinessLogicResult(
        probe_id="test_probe_001",
        challenge_name="zeroStarChallenge",
        confirmed=True,
        evidence="rating=0 confirmed",
        differential_proof={"status": 201},
    )
    assert result.probe_id == "test_probe_001"
    assert result.challenge_name == "zeroStarChallenge"
    assert result.confirmed is True
    assert result.evidence == "rating=0 confirmed"
    assert result.differential_proof == {"status": 201}


def test_business_logic_result_defaults():
    """BusinessLogicResult defaults: confirmed=False, empty evidence, empty diff."""
    result = BusinessLogicResult(probe_id="x", challenge_name="y")
    assert result.confirmed is False
    assert result.evidence == ""
    assert result.differential_proof == {}


# ── Test 14: Recon scheduler includes Priority 5 steps ───────────────────────

def test_recon_scheduler_priority5_negative_order():
    """Scheduler emits a negative-quantity step after Priority 4 steps are complete."""
    from app.nexus.models import MissionState, MissionStep
    from app.nexus.recon_scheduler import BugBountyScheduler

    state = MissionState(goal="Full pentest", target="127.0.0.1:3000", full_pentest_mode=True)

    test_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyIiwiZGF0YSI6eyJpZCI6MX19.sig"
    state.token_vault = {"127.0.0.1:3000": {"Authorization": f"Bearer {test_jwt}"}}

    p5_keywords = [
        "/api/BasketItems", "/api/Feedbacks", "/rest/basket/coupon",
        "/support/logs", "christmas", "ProductId",
    ]

    # Iteratively schedule and consume steps until we hit a P5 step or run out
    max_steps = 50
    found_p5 = False
    for _ in range(max_steps):
        step = BugBountyScheduler.schedule_next_step(state)
        if step is None:
            break
        if any(kw in step.command for kw in p5_keywords):
            found_p5 = True
            break
        # Mark this step as executed so the scheduler advances
        state.steps.append(step)

    assert found_p5, "Expected scheduler to eventually emit a P5 business-logic step"
