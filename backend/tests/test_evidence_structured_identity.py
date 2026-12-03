"""P42 F-03 / F-13 / F-14 — structured evidence identity.

The P42 audit found that evidence was deduplicated purely by the
normalized-fact text. Two slight rewordings of the same fact on the
same surface produced two ``EvidenceItem`` records, and conversely
two observations of the SAME fact on different endpoints merged
incorrectly.

The fix:
* Every ``EvidenceItem`` now carries ``surface_key``
  (method, endpoint, parameter) and ``object_identifier`` (the
  parameter value, e.g. "1" for /profile?id=1).
* ``EvidenceStore.add`` uses ``surface_key`` as a SECONDARY dedup
  index. Two observations of the same fact on the same surface
  merge even if the wording differs slightly.
* ``surface_key`` is the SURFACE identity — distinct parameter
  values (e.g. /profile?id=1 vs /profile?id=2) stay distinct when
  the value is the security-relevant piece of information.
* ``_PATH_QUERY_RE`` matches Angular route-param syntax, dollar-brace
  template paths, and Unicode segments in addition to ASCII.
"""

from __future__ import annotations

import pytest

from app.nexus.evidence import (
    EvidenceStore,
    parse_request_binding,
    parse_request_value,
    surface_key,
)


def test_parse_request_binding_basic():
    assert parse_request_binding("http://x/products?id=1") == ("/products", "id")


def test_parse_request_binding_no_query():
    assert parse_request_binding("http://x/api/users") == ("/api/users", "")


def test_parse_request_binding_empty():
    assert parse_request_binding("") == ("", "")


def test_parse_request_value_preserves_security_relevant_value():
    """P42 F-14: /profile?id=1 and /profile?id=2 are the same SURFACE
    but distinct security-relevant values. The store must preserve
    the value on the evidence item."""
    assert parse_request_value("http://x/profile?id=1") == "1"
    assert parse_request_value("http://x/profile?id=2") == "2"
    assert parse_request_value("http://x/profile?id=") == ""
    assert parse_request_value("http://x/api") == ""


def test_surface_key_is_method_endpoint_parameter():
    assert surface_key("GET", "/products", "id") == "GET /products?id"
    assert surface_key("POST", "/login", "") == "POST /login"
    assert surface_key("", "/x", "y") == "GET /x?y"
    # Trailing slash stripped.
    assert surface_key("GET", "/products/", "id") == "GET /products?id"


def test_evidence_store_secondary_dedup_merges_same_surface():
    """Two observations of the same surface, with slightly different
    wording, must merge into ONE evidence item."""
    store = EvidenceStore()
    a, _ = store.add("s1", "local_http_fetch", "http://x/profile?id=1",
                     ["the profile page id=1 endpoint returns the "
                      "same sensitive authentication data for the "
                      "requested user which confirms the leak"],
                     request_url="http://x/profile?id=1",
                     method="GET")
    b, _ = store.add("s2", "curl", "http://x/profile?id=1",
                     ["the profile page id=1 endpoint returns the "
                      "same sensitive authentication data for the "
                      "requested user which validates the leak"],
                     request_url="http://x/profile?id=1",
                     method="GET")
    # Only one evidence item — the SECOND observation merged into
    # the FIRST via the surface_key secondary index.
    assert len(store.items()) == 1, (
        "two observations of the same surface must merge via "
        "surface_key even when wording differs"
    )
    item = store.items()[0]
    # Both tools are listed as corroborating sources.
    assert "local_http_fetch" in item.sources
    assert "curl" in item.sources


def test_evidence_store_preserves_distinct_security_values():
    """P42 F-14: /profile?id=1 and /profile?id=2 are the same SURFACE
    but distinct security-relevant values. The store must keep them
    as separate items so the validator can re-test each value."""
    store = EvidenceStore()
    store.add("s1", "local_http_fetch", "http://x/profile?id=1",
              ["profile id=1 leaks data"],
              request_url="http://x/profile?id=1", method="GET")
    store.add("s2", "local_http_fetch", "http://x/profile?id=2",
              ["profile id=2 leaks data"],
              request_url="http://x/profile?id=2", method="GET")
    assert len(store.items()) == 2, (
        "different security-relevant values must remain separate"
    )
    values = sorted(it.object_identifier for it in store.items())
    assert values == ["1", "2"]


def test_evidence_store_text_only_dedup_still_works():
    """Legacy path: two identical normalised facts still merge via
    the text key when no surface_key is provided."""
    store = EvidenceStore()
    store.add("s1", "local_http_fetch", "http://x/",
              ["endpoint discovered at /products"])
    store.add("s2", "local_http_fetch", "http://x/",
              ["endpoint discovered at /products"])
    # Same fact text + no distinct surface_key -> merge.
    assert len(store.items()) == 1


def test_evidence_store_secondary_key_does_not_overmerge_distinct_surfaces():
    """Two observations of the same fact on DIFFERENT surfaces must
    remain as separate evidence items (no surface_key match)."""
    store = EvidenceStore()
    store.add("s1", "local_http_fetch", "http://x/profile?id=1",
              ["profile data returned via profile endpoint"],
              request_url="http://x/profile?id=1", method="GET")
    store.add("s2", "local_http_fetch", "http://x/admin?id=1",
              ["admin data returned via admin endpoint"],
              request_url="http://x/admin?id=1", method="GET")
    # Different endpoints => different surface_keys => separate items.
    assert len(store.items()) == 2
    endpoints = sorted(set(it.endpoint for it in store.items()))
    assert endpoints == ["/admin", "/profile"]


def test_evidence_item_carries_surface_key_and_object_id():
    store = EvidenceStore()
    store.add("s1", "local_http_fetch", "http://x/profile?id=42",
              ["x"], request_url="http://x/profile?id=42", method="GET")
    it = store.items()[0]
    assert it.surface_key == "GET /profile?id"
    assert it.object_identifier == "42"
    assert it.endpoint == "/profile"
    assert it.parameter == "id"
    assert it.method == "GET"


# ── _PATH_QUERY_RE matches Juice Shop-style path syntax ──────────────────

def test_path_query_re_matches_angular_route_syntax():
    """P42 F-13: Angular route-param syntax ``/rest/products/(?<id>)``
    must be detected as a path candidate."""
    import re
    from app.nexus.validation import _PATH_QUERY_RE
    text = "JS bundle references /rest/products/(?<id>) for fetching"
    assert _PATH_QUERY_RE.search(text), (
        "Angular route-param syntax was dropped by _PATH_QUERY_RE"
    )


def test_path_query_re_matches_dollar_brace_template():
    import re
    from app.nexus.validation import _PATH_QUERY_RE
    text = "fetch /rest/orders/${id} for user"
    assert _PATH_QUERY_RE.search(text), (
        "dollar-brace template syntax was dropped by _PATH_QUERY_RE"
    )


def test_path_query_re_matches_ascii_with_query():
    import re
    from app.nexus.validation import _PATH_QUERY_RE
    text = "GET /rest/products/search?q=foo"
    assert _PATH_QUERY_RE.search(text)