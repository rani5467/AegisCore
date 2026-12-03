"""P62: Dynamic Multi-User Session Manager Tests.

Verifies:
1. Ephemeral credential generation uniqueness between User A and User B.
2. Target-agnostic endpoint resolution from discovered surfaces vs defaults.
3. Adaptive registration and login payload construction.
4. Automatic extraction of account IDs and owned resources from response and JWTs.
5. Multi-persona registration and vault synchronization.
6. Provisioning step scheduling without duplication.
"""
import json
import pytest

from app.nexus.models import MissionState
from app.nexus.persona_vault import (
    PERSONA_USER_A,
    PERSONA_USER_B,
    PersonaVault,
)
from app.nexus.dynamic_session_manager import (
    DynamicSessionManager,
    ProvisionedCredentials,
)


def test_credential_generation_uniqueness():
    """Verify generated credentials are cryptographically unique per persona."""
    creds_a = DynamicSessionManager.generate_credentials(PERSONA_USER_A)
    creds_b = DynamicSessionManager.generate_credentials(PERSONA_USER_B)

    assert creds_a.persona == PERSONA_USER_A
    assert creds_b.persona == PERSONA_USER_B
    assert creds_a.email != creds_b.email
    assert creds_a.password != creds_b.password
    assert "@aegis.local" in creds_a.email
    assert len(creds_a.password) >= 16


def test_endpoint_resolution_from_surfaces():
    """Verify endpoints resolve dynamically when surfaces are discovered."""
    state = MissionState(goal="Test Session Manager", target="127.0.0.1:8080")

    # Default fallback
    assert DynamicSessionManager.resolve_registration_endpoint(state) == "/api/Users"
    assert DynamicSessionManager.resolve_login_endpoint(state) == "/rest/user/login"

    # With discovered custom endpoints
    state.surfaces["127.0.0.1:8080|/auth/v2/register"] = {"path": "/auth/v2/register"}
    state.surfaces["127.0.0.1:8080|/auth/v2/login"] = {"path": "/auth/v2/login"}

    assert DynamicSessionManager.resolve_registration_endpoint(state) == "/auth/v2/register"
    assert DynamicSessionManager.resolve_login_endpoint(state) == "/auth/v2/login"


def test_adaptive_registration_payload_building():
    """Verify registration payload matches expected schema fields."""
    creds = DynamicSessionManager.generate_credentials(PERSONA_USER_A)

    # Standard adaptive payload
    payload = DynamicSessionManager.build_registration_payload(creds)
    assert payload["email"] == creds.email
    assert payload["password"] == creds.password
    assert payload["passwordRepeat"] == creds.password
    assert "securityQuestion" in payload
    assert payload["securityAnswer"] == "AegisAutoAnswer"

    # Constrained payload when field names are provided
    custom_payload = DynamicSessionManager.build_registration_payload(
        creds, expected_fields=["email", "password", "username"]
    )
    assert "email" in custom_payload
    assert "password" in custom_payload
    assert "username" in custom_payload


def test_session_resource_extraction():
    """Verify extraction of account_id and resource IDs (basket, order) from JSON & JWT."""
    sample_response = json.dumps({
        "status": "success",
        "data": {
            "id": 42,
            "bid": 105,
            "email": "user_a@test.local",
        }
    })

    account_id, resources = DynamicSessionManager.extract_session_identifiers(sample_response)
    assert account_id == "42"
    assert "basket" in resources
    assert "105" in resources["basket"]

    # Extraction from JWT token claims
    sample_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI5OSIsImRhdGEiOnsiaWQiOjk5LCJiaWQiOjIwMn19.sig"
    jwt_account_id, jwt_resources = DynamicSessionManager.extract_session_identifiers("", token=sample_jwt)
    assert jwt_account_id == "99"
    assert "202" in jwt_resources.get("basket", [])


def test_register_persona_session_vaulting():
    """Verify session registration writes to PersonaVault and synchronizes token_vault."""
    state = MissionState(goal="Test Session Vault", target="127.0.0.1:3000")
    profile = DynamicSessionManager.register_persona_session(
        state,
        persona=PERSONA_USER_A,
        base_url="http://127.0.0.1:3000",
        token="token_user_a_xyz",
        account_id="101",
        owned_resources={"basket": ["501"]},
    )

    assert profile.persona == PERSONA_USER_A
    assert profile.account_id == "101"
    assert profile.owned_resources == {"basket": ["501"]}

    # Check PersonaVault
    headers_a = PersonaVault.get_headers(state, PERSONA_USER_A, "http://127.0.0.1:3000")
    assert headers_a == {"Authorization": "Bearer token_user_a_xyz"}

    # Check state.token_vault sync
    assert "127.0.0.1:3000" in state.token_vault
    assert state.token_vault["127.0.0.1:3000"]["Authorization"] == "Bearer token_user_a_xyz"


def test_schedule_provisioning_steps():
    """Verify provisioning steps are scheduled for unprovisioned personas."""
    state = MissionState(goal="Test Provisioning", target="127.0.0.1:3000")
    steps = DynamicSessionManager.schedule_provisioning_steps(state, "http://127.0.0.1:3000")

    # Should schedule 2 steps per persona (register + login) = 4 steps total
    assert len(steps) == 4
    descriptions = [s.description for s in steps]
    assert any("Provision test account for user_a" in d for d in descriptions)
    assert any("Authenticate session for user_a" in d for d in descriptions)
    assert any("Provision test account for user_b" in d for d in descriptions)
    assert any("Authenticate session for user_b" in d for d in descriptions)
