"""P14: JavaScript & SPA artifact surface discovery unit tests.

Verifies that API endpoints, REST paths, and Angular/React client routes embedded
inside JavaScript files, bundle assets, and inline script blocks are:
  1. Extracted as surface hints by surface_tracker.extract_surface_hints;
  2. Registered in application_facts.extract_application_facts;
  3. Extracted as endpoint facts by validation.extract_endpoint_facts;
  4. Surface-classified into appropriate value classes (api, auth, data, config);
  5. Converted to high-priority candidates to drive deep investigation.
"""

import pytest
from app.nexus.surface_tracker import (
    extract_surface_hints,
    classify_surface,
    normalize_path,
)
from app.nexus.application_facts import extract_application_facts
from app.nexus.validation import extract_endpoint_facts, generate_validation_candidates
from app.nexus.models import MissionState
from app.nexus.execution_outcome import MissionContext

# Sample JS bundle snippet representative of Juice Shop / Angular apps
SAMPLE_JS_BUNDLE = """
(function() {
    var loginUrl = '/rest/user/login';
    var searchUrl = '/rest/products/search?q=';
    var adminUrl = '/rest/admin/application-configuration';
    var userApi = '/api/Users';
    var b2bUrl = '/b2b/v2/orders';
    
    var routes = [
        { path: 'score-board', component: ScoreBoardComponent },
        { path: 'administration', component: AdminComponent },
        { path: 'privacy-policy', component: PrivacyComponent }
    ];
    
    function fetchBasket() {
        return http.get('/rest/basket/1');
    }
})();
"""


def test_js_endpoints_extracted_in_surface_tracker():
    hints = dict(extract_surface_hints(SAMPLE_JS_BUNDLE, "local_http_fetch"))
    paths = set(hints.keys())
    assert "/rest/user/login" in paths
    assert "/rest/products/search?q=" in paths
    assert "/rest/admin/application-configuration" in paths
    assert "/api/Users" in paths
    assert "/b2b/v2/orders" in paths
    assert "/score-board" in paths
    assert "/administration" in paths
    assert "/privacy-policy" in paths


def test_js_endpoints_classified_correctly():
    assert classify_surface("/rest/products/search?q=")[0] in ("api", "data")
    assert classify_surface("/rest/user/login")[0] == "auth"
    assert classify_surface("/rest/admin/application-configuration")[0] in ("auth", "api", "config")
    assert classify_surface("/api/Users")[0] in ("api", "auth")
    assert classify_surface("/b2b/v2/orders")[0] == "api"


def test_js_endpoints_extracted_in_application_facts():
    facts = extract_application_facts(SAMPLE_JS_BUNDLE, "local_http_fetch")
    endpoint_paths = [e.path for e in facts.endpoints]
    assert any("/rest/products/search" in p for p in endpoint_paths)
    assert any("/rest/user/login" in p for p in endpoint_paths)
    assert any("/api/Users" in p for p in endpoint_paths)
    assert any("/score-board" in p for p in endpoint_paths)


def test_js_endpoints_extracted_in_validation_facts():
    facts = extract_endpoint_facts(SAMPLE_JS_BUNDLE, "local_http_fetch")
    assert any("endpoint '/rest/user/login' found" in f for f in facts)
    assert any("endpoint '/rest/products/search?q=' found" in f for f in facts)
    assert any("endpoint '/api/Users' found" in f for f in facts)
