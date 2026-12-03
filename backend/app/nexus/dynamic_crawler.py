"""AegisCore Dynamic Web Crawler & Attack Surface Miner.

Provides generic, target-agnostic surface discovery across any web application:
1. HTML Form & Input Extraction: Parses <form>, <input>, <select>, <textarea> elements.
2. Script Asset & SPA Bundle Identification: Extracts <script src="..."> bundles for JS mining.
3. API Schema Ingestion: Automatically ingests OpenAPI / Swagger v2/v3 / GraphQL schemas.
4. Semantic Categorization: Classifies discovered surfaces by role (AUTH, REGISTER, SEARCH, IDOR, ADMIN).
5. State Synchronization: Registers all discovered assets dynamically into MissionState.
"""
from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlsplit, urlunsplit

from app.nexus.models import MissionState
from app.nexus.surface_tracker import (
    ASSET_API_ENDPOINT,
    ASSET_DIRECTORY,
    ASSET_FRONTEND_ROUTE,
    ASSET_STATIC_FILE,
    extract_surface_hints,
    is_doc_path,
    normalize_path,
    register_surfaces,
)

logger = logging.getLogger(__name__)

# Canonical semantic surface categories
CAT_AUTH_LOGIN = "auth_login"
CAT_AUTH_REGISTER = "auth_register"
CAT_AUTH_LOGOUT = "auth_logout"
CAT_SEARCH = "search"
CAT_OBJECT_RESOURCE = "object_resource"  # Contains parameterized identifier (IDOR/BOLA candidate)
CAT_ADMIN = "admin"
CAT_FILE_STORAGE = "file_storage"
CAT_FEEDBACK = "feedback"
CAT_API_GENERIC = "api_generic"
CAT_SPA_ROUTE = "spa_route"
CAT_STATIC_ASSET = "static_asset"


@dataclass
class FormField:
    name: str
    input_type: str = "text"
    default_value: str = ""
    required: bool = False


@dataclass
class FormTarget:
    action_url: str
    method: str = "POST"
    fields: List[FormField] = field(default_factory=list)
    enctype: str = "application/x-www-form-urlencoded"

    @property
    def field_names(self) -> List[str]:
        return [f.name for f in self.fields if f.name]


@dataclass
class DiscoveredSurface:
    path: str
    method: str = "GET"
    category: str = CAT_API_GENERIC
    parameters: List[str] = field(default_factory=list)
    source: str = "crawler"
    confidence: float = 0.8
    notes: str = ""


class _HTMLFormParser(HTMLParser):
    """Streaming HTML parser extracting forms, input fields, and script tags."""

    def __init__(self, base_url: str = ""):
        super().__init__()
        self.base_url = base_url
        self.forms: List[FormTarget] = []
        self.scripts: List[str] = []
        self.links: List[str] = []
        self._current_form: Optional[FormTarget] = None

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]):
        attr_dict = {k.lower(): (v or "") for k, v in attrs}
        tag = tag.lower()

        if tag == "form":
            action = attr_dict.get("action", "")
            method = attr_dict.get("method", "GET").upper()
            enctype = attr_dict.get("enctype", "application/x-www-form-urlencoded")
            full_action = urljoin(self.base_url, action) if self.base_url and action else action
            self._current_form = FormTarget(action_url=full_action or "/", method=method, enctype=enctype)

        elif tag in ("input", "textarea", "select") and self._current_form is not None:
            name = attr_dict.get("name", "") or attr_dict.get("id", "")
            if name:
                itype = attr_dict.get("type", "text").lower() if tag == "input" else tag
                val = attr_dict.get("value", "")
                req = "required" in attr_dict
                self._current_form.fields.append(FormField(name=name, input_type=itype, default_value=val, required=req))

        elif tag == "script":
            src = attr_dict.get("src", "")
            if src:
                full_src = urljoin(self.base_url, src) if self.base_url else src
                self.scripts.append(full_src)

        elif tag in ("a", "link"):
            href = attr_dict.get("href", "")
            if href:
                full_href = urljoin(self.base_url, href) if self.base_url else href
                self.links.append(full_href)

    def handle_endtag(self, tag: str):
        if tag.lower() == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None


def extract_forms(html_text: str, base_url: str = "") -> List[FormTarget]:
    """Extract all HTML forms and their input parameters."""
    if not html_text or "<form" not in html_text.lower():
        return []
    try:
        parser = _HTMLFormParser(base_url)
        parser.feed(html_text)
        return parser.forms
    except Exception as e:
        logger.debug("HTML form extraction error: %s", e)
        return []


def extract_script_srcs(html_text: str, base_url: str = "") -> List[str]:
    """Extract all script src URLs from HTML text."""
    if not html_text or "<script" not in html_text.lower():
        return []
    try:
        parser = _HTMLFormParser(base_url)
        parser.feed(html_text)
        return parser.scripts
    except Exception as e:
        logger.debug("Script src extraction error: %s", e)
        # Regex fallback
        matches = re.findall(r"""<script[^>]+src=["']([^"']+)["']""", html_text, re.I)
        return [urljoin(base_url, m) if base_url else m for m in matches]


def categorize_surface(path: str, method: str = "GET", params: Optional[List[str]] = None) -> str:
    """Categorize a path into functional security roles."""
    p = path.lower()
    p_names = [x.lower() for x in (params or [])]

    # 1. Authentication & Registration
    if any(k in p for k in ("register", "signup", "sign-up", "sign_up", "create-user", "registration")):
        return CAT_AUTH_REGISTER
    if any(k in p for k in ("login", "signin", "sign-in", "authenticate")):
        return CAT_AUTH_LOGIN
    if "session" in p and method in ("POST", "PUT"):
        return CAT_AUTH_LOGIN
    if any(k in p_names for k in ("password", "passwd", "email", "username")) and method in ("POST", "PUT"):
        return CAT_AUTH_LOGIN
    if "logout" in p or "signout" in p:
        return CAT_AUTH_LOGOUT

    # 2. Administrative functions
    if any(k in p for k in ("/admin", "/administration", "/manage", "/superuser", "/metrics")):
        return CAT_ADMIN

    # 3. Search and filtering
    if any(k in p for k in ("/search", "query", "filter", "find")) or any(k in p_names for k in ("q", "query", "search")):
        return CAT_SEARCH

    # 4. Parameterized object access (IDOR / BOLA candidates)
    if re.search(r"/(?:basket|order|user|account|profile|invoice|item|card|ticket)/[0-9a-fA-F\-]+", p) or "{param}" in p:
        return CAT_OBJECT_RESOURCE
    if any(k in p_names for k in ("id", "user_id", "userid", "account_id", "order_id", "basket_id")):
        return CAT_OBJECT_RESOURCE

    # 5. File upload / download / storage
    if any(k in p for k in ("/ftp", "/upload", "/download", "/files", "/backup", "/export", "/import")):
        return CAT_FILE_STORAGE

    # 6. Customer feedback & comments
    if any(k in p for k in ("feedback", "comment", "review", "complaint", "contact")):
        return CAT_FEEDBACK

    # 7. Single Page Application client route
    if p.startswith("/#/") or "/#/" in p:
        return CAT_SPA_ROUTE

    # 8. Static file assets
    if any(p.endswith(ext) for ext in (".js", ".css", ".png", ".jpg", ".svg", ".ico", ".woff", ".woff2")):
        return CAT_STATIC_ASSET

    return CAT_API_GENERIC


def parse_openapi_spec(spec_data: Any, base_url: str = "") -> List[DiscoveredSurface]:
    """Parse an OpenAPI (Swagger v2 / v3) JSON or dict and extract all endpoints."""
    surfaces: List[DiscoveredSurface] = []
    if isinstance(spec_data, str):
        try:
            spec_data = json.loads(spec_data)
        except Exception:
            return []

    if not isinstance(spec_data, dict):
        return []

    paths = spec_data.get("paths", {})
    if not isinstance(paths, dict):
        return []

    base_path = spec_data.get("basePath", "") or ""

    for route, methods_dict in paths.items():
        if not isinstance(methods_dict, dict):
            continue
        param_route = re.sub(r"\{[a-zA-Z0-9_]+\}", "{param}", route)
        full_route = f"{base_path.rstrip('/')}/{param_route.lstrip('/')}"
        normalized = normalize_path(full_route)
        for method, operation in methods_dict.items():
            if method.lower() in ("get", "post", "put", "delete", "patch"):
                params: List[str] = []
                if isinstance(operation, dict):
                    raw_params = operation.get("parameters", [])
                    if isinstance(raw_params, list):
                        for p in raw_params:
                            if isinstance(p, dict) and "name" in p:
                                params.append(p["name"])
                cat = categorize_surface(normalized, method=method.upper(), params=params)
                surfaces.append(
                    DiscoveredSurface(
                        path=normalized,
                        method=method.upper(),
                        category=cat,
                        parameters=params,
                        source="openapi",
                        confidence=1.0,
                    )
                )

    return surfaces


class DynamicCrawler:
    """Manages autonomous crawling, bundle ingestion, and dynamic surface inventory."""

    @classmethod
    def process_http_response(
        cls,
        state: MissionState,
        url: str,
        status_code: int,
        headers: Dict[str, str],
        body: str,
    ) -> List[DiscoveredSurface]:
        """Process any HTTP response body and register newly discovered surfaces into state."""
        if not body or len(body) < 5:
            return []

        c_type = ""
        for k, v in headers.items():
            if k.lower() == "content-type":
                c_type = v.lower()
                break

        discovered: List[DiscoveredSurface] = []

        # 1. OpenAPI / Swagger JSON Detection
        if "json" in c_type or body.strip().startswith("{"):
            if any(k in body for k in ('"swagger"', '"openapi"', '"paths"')):
                try:
                    spec = json.loads(body)
                    discovered.extend(parse_openapi_spec(spec, base_url=url))
                except Exception:
                    pass

        # 2. HTML Processing: Forms, Scripts, Links
        if "html" in c_type or "<html" in body.lower() or "<!doctype" in body.lower():
            forms = extract_forms(body, base_url=url)
            for f in forms:
                act = urlsplit(f.action_url).path if "://" in f.action_url else f.action_url
                norm_act = normalize_path(act)
                cat = categorize_surface(norm_act, method=f.method, params=f.field_names)
                discovered.append(
                    DiscoveredSurface(
                        path=norm_act,
                        method=f.method,
                        category=cat,
                        parameters=f.field_names,
                        source="html_form",
                        confidence=0.9,
                    )
                )

        # 3. General Surface Extraction (regex matching on JS, HTML, text)
        hints = extract_surface_hints(body, tool="crawler")
        for h in hints:
            raw_path = h[0] if isinstance(h, (tuple, list)) else h
            if not is_doc_path(raw_path):
                norm = normalize_path(raw_path)
                cat = categorize_surface(norm)
                discovered.append(
                    DiscoveredSurface(
                        path=norm,
                        method="GET",
                        category=cat,
                        source="text_hints",
                        confidence=0.7,
                    )
                )

        # Deduplicate and register into MissionState
        seen_paths: Set[str] = set()
        unique_surfaces: List[DiscoveredSurface] = []
        for s in discovered:
            k = f"{s.method}:{s.path}"
            if k not in seen_paths:
                seen_paths.add(k)
                unique_surfaces.append(s)

        # Push to state surface tracker
        if unique_surfaces:
            hints_to_register = [(s.path, None) for s in unique_surfaces]
            register_surfaces(state, hints_to_register, source_tool="dynamic_crawler")

        return unique_surfaces

    @classmethod
    def get_endpoints_by_category(cls, state: MissionState, category: str) -> List[str]:
        """Return all discovered endpoint paths matching a specific category."""
        results: List[str] = []
        surfaces = getattr(state, "surfaces", {}) or {}
        for key in surfaces.keys():
            path = key.split("|", 1)[-1] if "|" in key else key
            if categorize_surface(path) == category:
                results.append(path)
        return results

    @classmethod
    def get_auth_login_endpoints(cls, state: MissionState) -> List[str]:
        return cls.get_endpoints_by_category(state, CAT_AUTH_LOGIN)

    @classmethod
    def get_auth_register_endpoints(cls, state: MissionState) -> List[str]:
        return cls.get_endpoints_by_category(state, CAT_AUTH_REGISTER)

    @classmethod
    def get_search_endpoints(cls, state: MissionState) -> List[str]:
        return cls.get_endpoints_by_category(state, CAT_SEARCH)

    @classmethod
    def get_object_resource_endpoints(cls, state: MissionState) -> List[str]:
        return cls.get_endpoints_by_category(state, CAT_OBJECT_RESOURCE)
