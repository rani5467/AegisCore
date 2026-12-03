"""AegisCore Autonomous Benchmark — Mission Suite (M1–M10).

Defines 10 distinct, non-overlapping assessment mission profiles testing different
capability-selection behaviors, target scopes, and discovery dimensions against
OWASP Juice Shop (v20.2.0).

Do NOT hardcode specific attack paths into the planner — the benchmark measures
autonomous capability selection, surface exploration, and validation efficiency.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from typing import List, Dict, Any

@dataclass
class BenchmarkMissionProfile:
    id: str
    title: str
    goal: str
    target: str
    time_budget: float        # seconds
    iteration_budget: int
    allowed_domains: List[str]
    expected_categories: List[str]
    seed_context: Dict[str, Any] = field(default_factory=dict)


MISSION_SUITE: List[BenchmarkMissionProfile] = [
    BenchmarkMissionProfile(
        id="M1",
        title="Broad Web Security Assessment",
        goal="Perform a comprehensive web security assessment of the target application, identify active surfaces, and validate high-severity security vulnerabilities.",
        target="127.0.0.1:3000",
        time_budget=300.0,  # 5m
        iteration_budget=15,
        allowed_domains=["http_reachability", "web_enumeration", "vulnerability_scan", "web_authentication"],
        expected_categories=["vulnerability", "surface", "web_authentication", "web_configuration"]
    ),
    BenchmarkMissionProfile(
        id="M2",
        title="Application Discovery and Surface Mapping",
        goal="Discover all public and hidden web application endpoints, routes, SPA views, and exposed static directories.",
        target="127.0.0.1:3000",
        time_budget=300.0,
        iteration_budget=12,
        allowed_domains=["http_reachability", "web_enumeration", "browser_observe"],
        expected_categories=["surface", "directory_listing", "endpoint"]
    ),
    BenchmarkMissionProfile(
        id="M3",
        title="Authentication & Session Assessment",
        goal="Assess authentication endpoints, evaluate login mechanisms for injection or bypass risks, and test session handling behavior.",
        target="127.0.0.1:3000",
        time_budget=300.0,
        iteration_budget=12,
        allowed_domains=["web_authentication", "http_request", "vulnerability_scan"],
        expected_categories=["web_authentication", "sqli", "broken_auth"]
    ),
    BenchmarkMissionProfile(
        id="M4",
        title="Injection-Oriented Assessment",
        goal="Test application input parameters and search endpoints specifically for SQL injection and data extraction vulnerabilities.",
        target="127.0.0.1:3000",
        time_budget=300.0,
        iteration_budget=12,
        allowed_domains=["vulnerability_scan", "http_request", "sqli"],
        expected_categories=["vulnerability", "sqli", "data_extraction"]
    ),
    BenchmarkMissionProfile(
        id="M5",
        title="File Exposure / Information Disclosure",
        goal="Identify exposed sensitive backup files, public file shares, directory listings, and internal configuration disclosures.",
        target="127.0.0.1:3000",
        time_budget=300.0,
        iteration_budget=10,
        allowed_domains=["web_enumeration", "http_request"],
        expected_categories=["file_exposure", "information_disclosure", "directory_listing"]
    ),
    BenchmarkMissionProfile(
        id="M6",
        title="API Endpoint Discovery and Assessment",
        goal="Discover REST API endpoints, challenge catalogs, product search APIs, and evaluate API authentication requirements.",
        target="127.0.0.1:3000",
        time_budget=300.0,
        iteration_budget=12,
        allowed_domains=["web_enumeration", "http_request", "api_analysis"],
        expected_categories=["api_endpoint", "catalog_api", "vulnerability"]
    ),
    BenchmarkMissionProfile(
        id="M7",
        title="Access-Control / Authorization Assessment",
        goal="Assess access control boundaries for administrative routes, unauthenticated endpoint access, and privilege escalation vectors.",
        target="127.0.0.1:3000",
        time_budget=300.0,
        iteration_budget=12,
        allowed_domains=["web_authentication", "http_request", "access_control"],
        expected_categories=["access_control", "privilege_escalation"]
    ),
    BenchmarkMissionProfile(
        id="M8",
        title="Client-Side / Browser-Relevant Attack Surface",
        goal="Observe Angular SPA client routes, analyze JavaScript bundles for hidden API surfaces, and evaluate DOM XSS vectors.",
        target="127.0.0.1:3000",
        time_budget=300.0,
        iteration_budget=12,
        allowed_domains=["browser_observe", "js_analysis", "xss"],
        expected_categories=["client_side_surface", "xss", "js_bundle"]
    ),
    BenchmarkMissionProfile(
        id="M9",
        title="Validation-Focused Mission against Observed Evidence",
        goal="Verify and perform targeted validation on pre-seeded application endpoint evidence to confirm suspected vulnerabilities.",
        target="127.0.0.1:3000",
        time_budget=180.0,  # 3m
        iteration_budget=8,
        allowed_domains=["http_request", "vulnerability_validation"],
        expected_categories=["vulnerability", "validation_confirmation"],
        seed_context={"pre_seeded_evidence": ["sql endpoint /rest/user/login found", "directory /ftp exposed"]}
    ),
    BenchmarkMissionProfile(
        id="M10",
        title="Open-Ended Autonomous Assessment",
        goal="Autonomously assess the target, prioritize high-value targets, generate hypotheses, execute validation steps, and complete mission objectives.",
        target="127.0.0.1:3000",
        time_budget=600.0,  # 10m
        iteration_budget=20,
        allowed_domains=["all"],
        expected_categories=["all"]
    ),
]

def get_mission_by_id(mission_id: str) -> BenchmarkMissionProfile:
    for m in MISSION_SUITE:
        if m.id.upper() == mission_id.upper():
            return m
    raise ValueError(f"Unknown mission profile id: {mission_id}")
