"""P40 — Intake pipeline tests (Part 14).

Browser observation -> surface registration; application intelligence feed.
"""

import pytest

from app.nexus.intake_pipeline import (
    classify_observed_response,
    is_frontend_route,
    register_browser_surfaces,
    _normalize_link_path,
)


class _StubState:
    def __init__(self):
        self.surfaces = {}
        self.browser_telemetry = {}


class _StubBrowserObs:
    def __init__(self, page_url, links, forms, api_requests, technologies=None):
        self.observation_id = "obs-1"
        self.page_url = page_url
        self.links = links
        self.forms = forms
        self.api_requests = api_requests
        self.technologies = technologies or []
        self.http_status = 200


def test_frontend_route_classifier_html_only():
    body = '<!doctype html><html lang="en" data-beasties-container>' \
           '<head><title>OWASP Juice Shop</title></head>' \
           '<body><app-root></app-root></body></html>'
    assert is_frontend_route(body, "text/html; charset=UTF-8", 200) is True
    assert is_frontend_route('{"x":1}', "application/json", 200) is False


def test_normalize_link_path_absolute():
    assert _normalize_link_path("/api/Challenges") == "/api/Challenges"
    assert _normalize_link_path("/rest/user/login") == "/rest/user/login"


def test_normalize_link_path_query_stripped():
    assert _normalize_link_path("/api/Challenges?sort=id") == "/api/Challenges"


def test_normalize_link_path_fragment_to_path():
    """SPA fragment routes map to their path."""
    assert _normalize_link_path("#/login") == "/login"
    assert _normalize_link_path("#/admin/users") == "/admin/users"


def test_normalize_link_path_full_url():
    assert _normalize_link_path("http://127.0.0.1:3000/api/Challenges") == \
        "/api/Challenges"


def test_normalize_link_path_javascript_skipped():
    assert _normalize_link_path("javascript:void(0)") == ""


def test_register_browser_surfaces_adds_new_paths():
    state = _StubState()
    obs = _StubBrowserObs(
        page_url="http://127.0.0.1:3000/",
        links=["/login", "/contact", "/score-board"],
        forms=["POST /rest/user/login", "POST /api/Users/"],
        api_requests=[
            type("API", (), {"method": "GET", "url": "http://127.0.0.1:3000/api/Challenges", "status": 200, "content_type": "application/json"})(),
        ],
    )
    new = register_browser_surfaces(state, obs)
    assert "/login" in new
    assert "/contact" in new
    assert "/score-board" in new
    # Form paths
    assert "/rest/user/login" in new
    assert "/api/Users/" in new
    # API request paths
    assert "/api/Challenges" in new


def test_register_browser_surfaces_idempotent():
    state = _StubState()
    obs = _StubBrowserObs(
        page_url="http://127.0.0.1:3000/",
        links=["/login", "/about"],
        forms=[],
        api_requests=[],
    )
    new1 = register_browser_surfaces(state, obs)
    new2 = register_browser_surfaces(state, obs)
    assert len(new1) > 0
    assert len(new2) == 0  # second call is a no-op


def test_classify_observed_response_spa_vs_api():
    spa_body = '<!doctype html><html data-beasties-container><head>' \
        '<title>OWASP Juice Shop</title></head><body><app-root></app-root>' \
        '</body></html>'
    assert classify_observed_response("/login", spa_body,
                                      "text/html; charset=UTF-8", 200) == "FRONTEND_ROUTE"
    assert classify_observed_response("/api/Challenges", '{"data":[]}',
                                      "application/json", 200) == "API_ENDPOINT"
    assert classify_observed_response("/api/Challenges", '{"data":[]}',
                                      "application/json", 500) == "API_ENDPOINT"
