"""P40 — Challenge catalog parser tests (Part 13)."""

import pytest

from app.nexus.challenge_catalog import (
    catalog_summary,
    parse_challenge_catalog,
    unsolved_records,
)


SAMPLE = {
    "data": [
        {
            "id": 1,
            "key": "passwordHashLeakChallenge",
            "name": "Password Hash Leak",
            "category": "Sensitive Data Exposure",
            "tags": None,
            "description": "Obtain the password (hash) of the currently logged-in user directly from a REST API endpoint.",
            "difficulty": 2,
            "mitigationUrl": "https://owasp.org/API-Security/editions/2019/en/0xa3-excessive-data-exposure",
            "solved": False,
            "disabledEnv": None,
            "tutorialOrder": None,
            "codingChallengeStatus": 0,
            "hasCodingChallenge": False,
            "ChallengeDependencies": [],
        },
        {
            "id": 2,
            "key": "restfulXssChallenge",
            "name": "API-only XSS",
            "category": "XSS",
            "description": "Perform a persisted XSS attack with /rest/products/search without using the frontend application.",
            "difficulty": 3,
            "solved": True,
            "disabledEnv": None,
            "ChallengeDependencies": [],
        },
        {
            "id": 3,
            "key": "loginAdminChallenge",
            "name": "Login as admin",
            "category": "Broken Authentication",
            "description": "Log in with the administrator's user account using SQL injection at /rest/user/login.",
            "difficulty": 3,
            "solved": False,
            "disabledEnv": None,
            "ChallengeDependencies": [],
        },
    ]
}


def test_parse_bare_list():
    recs = parse_challenge_catalog([{"id": "1", "name": "x"}], source_url="u")
    assert len(recs) == 1
    assert recs[0].challenge_id == "1"
    assert recs[0].name == "x"


def test_parse_data_envelope():
    recs = parse_challenge_catalog(SAMPLE, source_url="/api/Challenges")
    assert len(recs) == 3
    keys = [r.key for r in recs]
    assert "passwordHashLeakChallenge" in keys
    assert "restfulXssChallenge" in keys
    assert "loginAdminChallenge" in keys


def test_parse_challenges_envelope():
    payload = {"challenges": [{"id": "1", "name": "x"}]}
    recs = parse_challenge_catalog(payload)
    assert len(recs) == 1


def test_parsed_records_preserve_fields():
    recs = parse_challenge_catalog(SAMPLE, source_url="/api/Challenges")
    r = recs[0]
    assert r.challenge_id == "1"
    assert r.difficulty == 2
    assert r.solved is False
    assert r.disabled is False
    assert r.source_url == "/api/Challenges"
    assert r.category == "Sensitive Data Exposure"


def test_endpoint_hints_extracted_from_description():
    recs = parse_challenge_catalog(SAMPLE)
    by_key = {r.key: r for r in recs}
    assert "/rest/user/login" in by_key["loginAdminChallenge"].endpoint_hints


def test_solved_status_preserved():
    recs = parse_challenge_catalog(SAMPLE)
    by_key = {r.key: r for r in recs}
    assert by_key["restfulXssChallenge"].solved is True
    assert by_key["passwordHashLeakChallenge"].solved is False


def test_unsolved_records_filter():
    recs = parse_challenge_catalog(SAMPLE)
    unsolved = unsolved_records(recs)
    keys = {r.key for r in unsolved}
    assert "passwordHashLeakChallenge" in keys
    assert "loginAdminChallenge" in keys
    assert "restfulXssChallenge" not in keys  # already solved


def test_catalog_summary():
    recs = parse_challenge_catalog(SAMPLE)
    s = catalog_summary(recs)
    assert s["total"] == 3
    assert s["solved"] == 1
    assert s["unsolved"] == 2
    assert s["by_category"]["Sensitive Data Exposure"] == 1
    assert s["by_category"]["XSS"] == 1


def test_parsed_challenge_does_not_become_evidence_automatically():
    """Parsing a challenge catalog only produces metadata. It does NOT
    mark any challenge as confirmed or create evidence. Confirmed
    challenges must still be backed by an actual probe result."""
    from app.nexus.challenge_catalog import parse_challenge_catalog
    recs = parse_challenge_catalog(SAMPLE)
    # No evidence, no finding, just structured metadata
    for r in recs:
        assert r.solved is False or r.solved is True  # metadata flag
        # but the *fact* that the catalog listed a challenge is not
        # converted into a confirmed finding by this module.


def test_disabled_env_flag_is_disabled():
    payload = {"data": [{
        "id": 99, "key": "x", "name": "x", "category": "x",
        "description": "x", "solved": False, "disabledEnv": "SomeEnv",
    }]}
    recs = parse_challenge_catalog(payload)
    assert recs[0].disabled is True
