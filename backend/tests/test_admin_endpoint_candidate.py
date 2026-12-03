"""P42 F-16 — authorization candidates for non-numeric admin endpoints.

The P42 audit found that the ``web_authorization`` candidate was only
generated when ``application_facts`` carried an ``object_refs`` entry
with a NUMERIC identifier. ``/rest/admin/application-configuration``
or ``/rest/admin/application-version`` never became an authorization
candidate because their body is a configuration blob, not a numeric
``id``.

The fix:
* ``ObjectReferenceFact`` carries an explicit ``access_class`` field
  (``read`` / ``write`` / ``admin`` / ``role_restricted`` /
  ``authenticated`` / ``public`` / ``unknown``).
* ``application_facts`` mints an object_ref for admin / role-restricted
  endpoints even when the parameter is not numeric — this guarantees
  the ``web_authorization`` candidate is created with a real target.
* ``_candidate_from_item`` prefers the highest-class object_ref when
  several are available, and bumps confidence for admin class so
  these surface candidates dominate the validation chain.
"""

from __future__ import annotations

import pytest

from app.nexus.application_facts import (
    ObjectReferenceFact,
    _classify_access_class,
    extract_application_facts,
)
from app.nexus.models import EvidenceItem, MissionState


def test_classify_access_class_admin_tokens():
    assert _classify_access_class("/rest/admin/application-configuration",
                                  None) == "admin"
    assert _classify_access_class("/rest/admin/users", None) == "admin"
    assert _classify_access_class("/internal/secrets", None) == "admin"
    assert _classify_access_class("/debug/vars", None) == "admin"


def test_classify_access_class_authenticated():
    from app.nexus.application_facts import AuthenticationFact
    auth = AuthenticationFact(principal="admin@juice-sh.op")
    assert _classify_access_class("/rest/user/whoami", auth) == "authenticated"
    assert _classify_access_class("/profile", auth) == "authenticated"


def test_classify_access_class_public():
    assert _classify_access_class("/rest/user/login", None) == "public"
    assert _classify_access_class("/register", None) == "public"


def test_classify_access_class_unknown():
    assert _classify_access_class("/products", None) == "unknown"
    assert _classify_access_class("", None) == "unknown"


def test_object_ref_carries_access_class():
    """The Pydantic surface of an ObjectReferenceFact carries the
    access_class so consumers can read it without re-deriving."""
    orf = ObjectReferenceFact(
        path="/rest/admin/application-configuration",
        parameter="id",
        current_identifier="1",
        access_class="admin",
    )
    assert orf.access_class == "admin"


def test_application_facts_mints_admin_object_ref_without_numeric_id():
    """P42 F-16: admin / role-restricted endpoints become object_refs
    even when the parameter is not numeric (e.g. configuration blobs)."""
    facts = extract_application_facts(
        """
        <html>
        <a href="/rest/admin/application-configuration">config</a>
        <a href="/rest/admin/application-version">version</a>
        </html>
        """,
        "local_http_fetch",
    )
    d = facts.to_dict()
    paths = [o["path"] for o in d.get("object_refs") or []]
    # At least one admin path made it into object_refs.
    assert any("/rest/admin/" in p for p in paths), (
        f"admin endpoint never became an object_ref; got {paths}"
    )
    # The admin orf carries access_class=admin.
    admin_orfs = [o for o in d.get("object_refs") or []
                  if (o.get("access_class") or "") == "admin"]
    assert admin_orfs, "no admin access_class set on object_refs"


def test_candidate_uses_highest_access_class_object_ref():
    """When multiple object_refs are available, _candidate_from_item
    picks the highest-class one (admin / role_restricted > others)."""
    from app.nexus.validation import _candidate_from_item
    state = MissionState(goal="x", target="http://127.0.0.1:3000")
    counter = [0]
    item = EvidenceItem(
        id="e-1", source_tool="local_http_fetch",
        target="http://127.0.0.1:3000",
        observation="endpoint /rest/admin/application-configuration",
        normalized_fact="endpoint /rest/admin/application-configuration",
        timestamp=1.0, confidence=0.5, references=["step-1"],
        sources=["local_http_fetch"],
    )
    app_facts = {
        "e-1": {
            "endpoints": [{"method": "GET",
                           "path": "/rest/admin/application-configuration",
                           "source": "html", "status": 200}],
            "object_refs": [
                {"path": "/rest/admin/application-configuration",
                 "parameter": "id", "current_identifier": "1",
                 "access_class": "admin"},
                {"path": "/products", "parameter": "id",
                 "current_identifier": "1", "access_class": "unknown"},
            ],
            "parameters": [],
            "signals": ["authorization_candidate"],
        }
    }
    cand = _candidate_from_item(item, "http://127.0.0.1:3000", counter,
                                app_facts=app_facts, state=state)
    assert cand is not None
    assert cand.category == "web_authorization"
    assert "/rest/admin/application-configuration" in cand.target
    # Admin access class bumps the confidence above the
    # unknown-class baseline (0.55 + admin bonus).
    assert cand.confidence >= 0.65


def test_candidate_for_admin_endpoint_with_no_numeric_id():
    """A purely admin endpoint with NO ``?id=`` query string still
    becomes a candidate because the access_class branch adds it."""
    from app.nexus.validation import _candidate_from_item
    state = MissionState(goal="x", target="http://127.0.0.1:3000")
    counter = [0]
    item = EvidenceItem(
        id="e-2", source_tool="local_http_fetch",
        target="http://127.0.0.1:3000",
        observation="admin endpoint discovered at /rest/admin/application-version",
        normalized_fact="admin endpoint discovered at /rest/admin/application-version",
        timestamp=1.0, confidence=0.5, references=["step-1"],
        sources=["local_http_fetch"],
    )
    app_facts = {
        "e-2": {
            "endpoints": [{"method": "GET",
                           "path": "/rest/admin/application-version",
                           "source": "html", "status": 200}],
            "object_refs": [
                {"path": "/rest/admin/application-version",
                 "parameter": "id", "current_identifier": "1",
                 "access_class": "admin"},
            ],
            "parameters": [],
            "signals": ["authorization_candidate"],
        }
    }
    cand = _candidate_from_item(item, "http://127.0.0.1:3000", counter,
                                app_facts=app_facts, state=state)
    assert cand is not None
    assert cand.category == "web_authorization"
    assert "/rest/admin/application-version" in cand.target