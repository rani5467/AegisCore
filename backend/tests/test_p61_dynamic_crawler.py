"""Unit tests for AegisCore Dynamic Web Crawler & Attack Surface Miner (P61)."""

import json
import pytest

from app.nexus.dynamic_crawler import (
    CAT_ADMIN,
    CAT_AUTH_LOGIN,
    CAT_AUTH_REGISTER,
    CAT_OBJECT_RESOURCE,
    CAT_SEARCH,
    DynamicCrawler,
    categorize_surface,
    extract_forms,
    extract_script_srcs,
    parse_openapi_spec,
)
from app.nexus.models import MissionState


def test_html_form_extraction():
    """Verify HTML forms, input types, and action URLs are accurately extracted."""
    sample_html = """
    <html>
      <body>
        <form action="/api/v1/auth/login" method="POST">
          <input type="email" name="username" required />
          <input type="password" name="password" required />
          <input type="hidden" name="csrf_token" value="abc123xyz" />
          <button type="submit">Sign In</button>
        </form>
        <form action="/search" method="GET">
          <input type="text" name="q" placeholder="Search..." />
        </form>
      </body>
    </html>
    """
    forms = extract_forms(sample_html, base_url="http://127.0.0.1:8000")
    assert len(forms) == 2

    # Form 1: Login
    f1 = forms[0]
    assert f1.action_url == "http://127.0.0.1:8000/api/v1/auth/login"
    assert f1.method == "POST"
    assert "username" in f1.field_names
    assert "password" in f1.field_names
    assert "csrf_token" in f1.field_names

    # Form 2: Search
    f2 = forms[1]
    assert f2.action_url == "http://127.0.0.1:8000/search"
    assert f2.method == "GET"
    assert f2.field_names == ["q"]


def test_script_src_extraction():
    """Verify script tags are extracted for bundle mining."""
    sample_html = """
    <!DOCTYPE html>
    <html>
      <head>
        <script src="/static/js/runtime.bundle.js"></script>
        <script src="https://cdn.example.com/vendor.js"></script>
      </head>
      <body>
        <script src="main.bundle.js"></script>
      </body>
    </html>
    """
    scripts = extract_script_srcs(sample_html, base_url="http://target.local/app/")
    assert len(scripts) == 3
    assert "http://target.local/static/js/runtime.bundle.js" in scripts
    assert "https://cdn.example.com/vendor.js" in scripts
    assert "http://target.local/app/main.bundle.js" in scripts


def test_openapi_spec_ingestion():
    """Verify OpenAPI 3.0 / Swagger schema paths and parameters are parsed."""
    openapi_doc = {
        "openapi": "3.0.0",
        "info": {"title": "Sample API", "version": "1.0"},
        "paths": {
            "/api/users/{id}": {
                "get": {
                    "summary": "Get User",
                    "parameters": [{"name": "id", "in": "path", "required": True}],
                },
                "put": {
                    "summary": "Update User",
                    "parameters": [{"name": "id", "in": "path", "required": True}],
                },
            },
            "/api/auth/register": {
                "post": {
                    "summary": "Register new account",
                    "parameters": [],
                }
            },
            "/api/products/search": {
                "get": {
                    "summary": "Search catalog",
                    "parameters": [{"name": "q", "in": "query"}],
                }
            },
        },
    }
    surfaces = parse_openapi_spec(openapi_doc)
    assert len(surfaces) == 4

    paths = {s.path for s in surfaces}
    assert "/api/users/{param}" in paths
    assert "/api/auth/register" in paths
    assert "/api/products/search" in paths

    categories = {s.category for s in surfaces}
    assert CAT_OBJECT_RESOURCE in categories
    assert CAT_AUTH_REGISTER in categories
    assert CAT_SEARCH in categories


def test_surface_categorization_heuristics():
    """Verify generic heuristic classification across various path structures."""
    assert categorize_surface("/api/v1/auth/login", method="POST") == CAT_AUTH_LOGIN
    assert categorize_surface("/users/sign_up", method="POST") == CAT_AUTH_REGISTER
    assert categorize_surface("/rest/basket/5") == CAT_OBJECT_RESOURCE
    assert categorize_surface("/api/v2/invoices/{param}") == CAT_OBJECT_RESOURCE
    assert categorize_surface("/search", params=["q"]) == CAT_SEARCH
    assert categorize_surface("/admin/system-telemetry") == CAT_ADMIN
    assert categorize_surface("/#/score-board") == "spa_route"


def test_dynamic_crawler_response_processing():
    """Verify DynamicCrawler processes HTML responses and registers discovered surfaces into MissionState."""
    state = MissionState(goal="Generic black-box assessment", target="127.0.0.1:5000")
    html_response = """
    <html>
      <body>
        <a href="/about-us">About</a>
        <a href="/api/v1/catalog">Catalog</a>
        <form action="/rest/user/login" method="POST">
          <input name="email" />
          <input name="password" type="password" />
        </form>
      </body>
    </html>
    """
    headers = {"content-type": "text/html; charset=utf-8"}
    discovered = DynamicCrawler.process_http_response(
        state,
        url="http://127.0.0.1:5000/",
        status_code=200,
        headers=headers,
        body=html_response,
    )
    assert len(discovered) >= 2
    assert any(k.endswith("/rest/user/login") for k in getattr(state, "surfaces", {}))

    auth_logins = DynamicCrawler.get_auth_login_endpoints(state)
    assert any(k.endswith("/rest/user/login") for k in auth_logins)
