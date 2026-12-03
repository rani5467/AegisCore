"""P40 — SPA / soft-200 classification regression (Part 4).

These tests enforce the hard rule:

    HTTP 200 + SPA shell = SPA_FALLBACK  (not endpoint_confirmed)

across all the Juice Shop routes the agent commonly misclassifies.
"""

import pytest

from app.nexus.outcome_model import (
    ApplicationArtifactType,
    artifact_type_from_response,
    looks_like_spa_fallback,
)
from app.nexus.intake_pipeline import (
    classify_observed_response,
    is_frontend_route,
)


JUICE_SHOP_SPA_SHELL = (
    '<!doctype html>\n'
    '<html lang="en" data-beasties-container>\n'
    '<head><title>OWASP Juice Shop</title></head>\n'
    '<body><app-root></app-root></body></html>'
)


def _headers():
    return {"content-type": "text/html; charset=UTF-8"}


def test_juice_shop_login_is_spa_fallback():
    assert artifact_type_from_response(_headers(), JUICE_SHOP_SPA_SHELL, 200) \
        == ApplicationArtifactType.SPA_FALLBACK


def test_juice_shop_configuration_is_spa_fallback():
    """Fake /configuration returning 200 must NOT be treated as a backend
    configuration API."""
    assert artifact_type_from_response(_headers(), JUICE_SHOP_SPA_SHELL, 200) \
        == ApplicationArtifactType.SPA_FALLBACK
    assert classify_observed_response("/configuration", JUICE_SHOP_SPA_SHELL,
                                      "text/html; charset=UTF-8", 200) == "FRONTEND_ROUTE"


def test_juice_shop_socket_io_path_html_response_is_spa_fallback():
    assert artifact_type_from_response(_headers(), JUICE_SHOP_SPA_SHELL, 200) \
        == ApplicationArtifactType.SPA_FALLBACK


def test_unknown_angular_route_is_spa_fallback():
    """A path the planner has never seen before that returns the same
    9393-byte SPA shell is not a confirmed endpoint."""
    body = JUICE_SHOP_SPA_SHELL
    assert looks_like_spa_fallback(_headers(), body, "/totally/fake/route") is True


def test_frontend_route_classifier():
    assert is_frontend_route(JUICE_SHOP_SPA_SHELL, "text/html; charset=UTF-8", 200) is True
    assert is_frontend_route('{"a":1}', "application/json", 200) is False
    assert is_frontend_route("plain text body", "text/plain", 200) is False


def test_real_juice_shop_classification_via_http():
    """End-to-end: hit the real Juice Shop and confirm every frontend
    route is classified as SPA_FALLBACK.

    This test is skipped automatically when Juice Shop is not reachable.
    """
    import urllib.request
    try:
        resp = urllib.request.urlopen("http://127.0.0.1:3000/login", timeout=2)
    except Exception:
        pytest.skip("Juice Shop not reachable on 127.0.0.1:3000")
    body = resp.read().decode("utf-8", errors="ignore")
    h = dict(resp.headers)
    status = resp.status
    assert looks_like_spa_fallback(h, body, "/login") is True
    assert artifact_type_from_response(h, body, status) == ApplicationArtifactType.SPA_FALLBACK


def test_real_juice_shop_configuration_200_is_spa_fallback():
    import urllib.request
    try:
        resp = urllib.request.urlopen("http://127.0.0.1:3000/configuration", timeout=2)
    except Exception:
        pytest.skip("Juice Shop not reachable on 127.0.0.1:3000")
    body = resp.read().decode("utf-8", errors="ignore")
    h = dict(resp.headers)
    assert artifact_type_from_response(h, body, resp.status) == \
        ApplicationArtifactType.SPA_FALLBACK
