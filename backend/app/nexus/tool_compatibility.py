"""Tool / target compatibility validation layer.

Implements Requirements 5, 10, and 14 from the planner architecture fix:

- Before a tool is executed the pre-execution quality gate checks that
  the proposed tool is compatible with the identified target asset type.
- Missing tools are remembered per-mission so they are NEVER re-scheduled.
- Low-compatibility proposals are rejected and replaced with a compatible
  alternative from the same capability category.

Security-neutral: pure analysis, no I/O, no execution, no gate interaction.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

# ── Known tool capabilities & target requirements ─────────────────────────────

# Each entry:
#   "tool": {
#       "requires_target_types": set of asset types that MUST be present
#           (empty = any target is fine)
#       "requires_evidence": list of text patterns that MUST appear in
#           observed evidence to justify this tool (empty = no requirement)
#       "forbidden_target_types": tool must NOT be used against these asset types
#       "category": capability category (for picking an alternative)
#   }

TOOL_PROFILES: Dict[str, Dict[str, Any]] = {
    # ── Directory / path fuzzing ──────────────────────────────────────────
    "ffuf": {
        "requires_target_types": set(),
        "forbidden_target_types": {"STATIC_FILE"},  # fuzz directories, not docs
        "requires_evidence": [],
        "category": "directory_enumeration",
        "description": "HTTP path/parameter fuzzer",
    },
    "gobuster": {
        "requires_target_types": set(),
        "forbidden_target_types": {"STATIC_FILE"},
        "requires_evidence": [],
        "category": "directory_enumeration",
        "description": "HTTP directory/DNS fuzzer",
    },
    "dirb": {
        "requires_target_types": set(),
        "forbidden_target_types": {"STATIC_FILE"},
        "requires_evidence": [],
        "category": "directory_enumeration",
        "description": "Web content scanner",
    },
    "dirsearch": {
        "requires_target_types": set(),
        "forbidden_target_types": {"STATIC_FILE"},
        "requires_evidence": [],
        "category": "directory_enumeration",
        "description": "Web path scanner",
    },
    "feroxbuster": {
        "requires_target_types": set(),
        "forbidden_target_types": {"STATIC_FILE"},
        "requires_evidence": [],
        "category": "directory_enumeration",
        "description": "Fast web content scanner",
    },
    "wfuzz": {
        "requires_target_types": set(),
        "forbidden_target_types": {"STATIC_FILE"},
        "requires_evidence": [],
        "category": "directory_enumeration",
        "description": "Web fuzzer",
    },
    # ── CMS-specific ─────────────────────────────────────────────────────
    "wpscan": {
        "requires_target_types": set(),
        "forbidden_target_types": set(),
        "requires_evidence": ["wp-content", "wp-includes", "wordpress", "wp-login"],
        "category": "cms_scan",
        "description": "WordPress vulnerability scanner — requires WordPress evidence",
    },
    "joomscan": {
        "requires_target_types": set(),
        "forbidden_target_types": set(),
        "requires_evidence": ["joomla", "com_content", "option=com_"],
        "category": "cms_scan",
        "description": "Joomla scanner",
    },
    "droopescan": {
        "requires_target_types": set(),
        "forbidden_target_types": set(),
        "requires_evidence": ["drupal", "sites/default", "misc/drupal"],
        "category": "cms_scan",
        "description": "Drupal scanner",
    },
    # ── SQL injection ─────────────────────────────────────────────────────
    "sqlmap": {
        "requires_target_types": set(),
        "forbidden_target_types": {"FRONTEND_ROUTE", "STATIC_FILE"},
        "requires_evidence": [],                   # checked separately via _has_injectable_param
        "category": "sql_injection",
        "description": "SQL injection tool — requires injectable parameter candidate",
    },
    # ── XSS ──────────────────────────────────────────────────────────────
    "dalfox": {
        "requires_target_types": {"API_ENDPOINT", "UNKNOWN"},
        "forbidden_target_types": {"FRONTEND_ROUTE", "STATIC_FILE"},
        "requires_evidence": [],
        "category": "xss_scan",
        "description": "XSS scanner",
    },
    # ── Crawlers / link followers ─────────────────────────────────────────
    "katana": {
        "requires_target_types": set(),
        "forbidden_target_types": set(),
        "requires_evidence": [],
        "category": "web_crawl",
        "description": "Fast web crawler",
    },
    "hakrawler": {
        "requires_target_types": set(),
        "forbidden_target_types": set(),
        "requires_evidence": [],
        "category": "web_crawl",
        "description": "Web crawler",
    },
    # ── General scanners ─────────────────────────────────────────────────
    "nuclei": {
        "requires_target_types": set(),
        "forbidden_target_types": set(),
        "requires_evidence": [],
        "category": "vuln_scan",
        "description": "Template-based vulnerability scanner",
    },
    "nikto": {
        "requires_target_types": set(),
        "forbidden_target_types": set(),
        "requires_evidence": [],
        "category": "vuln_scan",
        "description": "Web server scanner",
    },
    # ── Password brute-force ──────────────────────────────────────────────
    "hydra": {
        "requires_target_types": {"API_ENDPOINT", "UNKNOWN"},
        "forbidden_target_types": {"FRONTEND_ROUTE", "STATIC_FILE", "DIRECTORY"},
        "requires_evidence": [],
        "category": "brute_force",
        "description": "Login brute-forcer — requires backend auth endpoint",
    },
    # ── Port scanning ─────────────────────────────────────────────────────
    "nmap": {
        "requires_target_types": set(),
        "forbidden_target_types": set(),
        "requires_evidence": [],
        "category": "port_scan",
        "description": "Network port/service scanner",
    },
    # ── HTTP fetching ─────────────────────────────────────────────────────
    "local_http_fetch": {
        "requires_target_types": set(),
        "forbidden_target_types": set(),
        "requires_evidence": [],
        "category": "http_fetch",
        "description": "Sandboxed HTTP fetcher (POST/GET to loopback)",
    },
    "curl": {
        "requires_target_types": set(),
        "forbidden_target_types": set(),
        "requires_evidence": [],
        "category": "http_fetch",
        "description": "HTTP client",
    },
    # ── Browser ───────────────────────────────────────────────────────────
    "browser_observe": {
        "requires_target_types": set(),
        "forbidden_target_types": set(),
        "requires_evidence": [],
        "category": "browser_observe",
        "description": "Headless browser observation",
    },
    # ── Dirbuster (often blocked by gate) ────────────────────────────────
    "dirbuster": {
        "requires_target_types": set(),
        "forbidden_target_types": {"STATIC_FILE"},
        "requires_evidence": [],
        "category": "directory_enumeration",
        "description": "GUI directory brute-forcer (usually gate-blocked)",
    },
}

# ── Alternatives by capability category ──────────────────────────────────────

CATEGORY_ALTERNATIVES: Dict[str, List[str]] = {
    "directory_enumeration": ["ffuf", "feroxbuster", "dirsearch", "gobuster", "dirb"],
    "cms_scan": [],                              # no generic fallback
    "sql_injection": ["sqlmap"],
    "xss_scan": ["local_http_fetch"],            # manual controlled test
    "web_crawl": ["browser_observe", "local_http_fetch"],
    "vuln_scan": ["nuclei", "nikto"],
    "brute_force": ["hydra"],
    "port_scan": ["nmap"],
    "http_fetch": ["local_http_fetch", "curl"],
    "browser_observe": ["browser_observe"],
}

_MISSING_TOOLS: set = set()          # module-level; per-process memory


def record_missing_tool(tool: str) -> None:
    """Permanently record that a tool is unavailable this session."""
    _MISSING_TOOLS.add(tool.lower())


def is_tool_missing(tool: str) -> bool:
    return tool.lower() in _MISSING_TOOLS


def _has_injectable_param(target_url: str, evidence_text: str = "") -> bool:
    """True when a URL contains a query parameter or there is evidence of
    parameter-based injection (POST body hints, JSON fields)."""
    if "?" in target_url and "=" in target_url.split("?", 1)[1]:
        return True
    low = evidence_text.lower()
    return any(k in low for k in ("param", "query", "field", "input", "inject"))


def _evidence_matches(tool: str, evidence_text: str) -> bool:
    """True when required evidence patterns are satisfied for the tool."""
    profile = TOOL_PROFILES.get(tool.lower(), {})
    required = profile.get("requires_evidence", [])
    if not required:
        return True
    low = evidence_text.lower()
    return any(pat.lower() in low for pat in required)



def compatibility_score(
    tool: str,
    target_asset_type: str,
    target_url: str = "",
    evidence_text: str = "",
) -> float:
    """Return [0.0, 1.0] compatibility score.

    0.0  = incompatible (hard block)
    0.3  = evidence requirements unmet (soft warn)
    0.7  = compatible, minor concerns
    1.0  = fully compatible
    """
    tool_low = tool.lower()
    if is_tool_missing(tool_low):
        return 0.0

    profile = TOOL_PROFILES.get(tool_low)
    if profile is None:
        return 0.7    # unknown tool — let the gate decide

    # Hard block: forbidden target type
    forbidden = profile.get("forbidden_target_types", set())
    if target_asset_type in forbidden:
        return 0.0

    # Specific tool profile checks:
    # 1. Nikto against static file / json artifact path
    if tool_low == "nikto":
        low_url = target_url.lower()
        if any(low_url.endswith(ext) for ext in (".json", ".js", ".css", ".png", ".jpg", ".map", ".txt")):
            return 0.0

    # 2. WPScan requires WordPress evidence
    if tool_low == "wpscan":
        if not _evidence_matches(tool_low, evidence_text):
            return 0.0

    # sqlmap requires API_ENDPOINT or injectable parameter — but the
    # FIRST probe on a target where we have no evidence yet is a
    # legitimate exploration step. Only block when we have explicit
    # evidence that the asset is a FRONTEND_ROUTE / STATIC_FILE.
    if tool_low == "sqlmap":
        if target_asset_type in ("FRONTEND_ROUTE", "STATIC_FILE"):
            return 0.0
        # If we have NO evidence yet and the asset type isn't already
        # known to be incompatible, let the gate run so a runtime
        # error (e.g. sqlmap not installed) reaches the canonical
        # classifier instead of being shadowed by a compatibility
        # false-positive.
        if not evidence_text and target_asset_type in (
                "UNKNOWN", "", "API_ENDPOINT", "DIRECTORY"):
            return 0.7
        if not _has_injectable_param(target_url, evidence_text):
            return 0.0

    # 4. Dalfox requires XSS parameter/input evidence
    if tool_low == "dalfox":
        if target_asset_type in ("FRONTEND_ROUTE", "STATIC_FILE"):
            return 0.0
        if not _has_injectable_param(target_url, evidence_text):
            return 0.0

    # 5. Hydra requires auth endpoint
    if tool_low == "hydra":
        if target_asset_type in ("FRONTEND_ROUTE", "STATIC_FILE", "DIRECTORY"):
            return 0.0

    # Required target types (if specified)
    required_types = profile.get("requires_target_types", set())
    if required_types and target_asset_type not in required_types \
            and target_asset_type != "UNKNOWN":
        return 0.3

    # Evidence requirements
    if not _evidence_matches(tool_low, evidence_text):
        return 0.3

    return 1.0


def suggest_alternative(
    tool: str,
    target_asset_type: str,
    target_url: str = "",
    evidence_text: str = "",
    installed_tools: Optional[List[str]] = None,
) -> Optional[str]:
    """Return the best available alternative tool when ``tool`` is blocked."""
    profile = TOOL_PROFILES.get(tool.lower(), {})
    category = profile.get("category", "")
    if not category:
        return None
    candidates = CATEGORY_ALTERNATIVES.get(category, [])
    for alt in candidates:
        if alt == tool.lower():
            continue
        if is_tool_missing(alt):
            continue
        if installed_tools is not None and alt not in installed_tools:
            continue
        if compatibility_score(alt, target_asset_type, target_url, evidence_text) >= 0.5:
            return alt
    return None


def validate_pre_execution(
    tool: str,
    argv: List[str],
    target_url: str = "",
    target_asset_type: str = "UNKNOWN",
    evidence_text: str = "",
    already_tested_key: Optional[str] = None,
    tested_keys: Optional[set] = None,
    target: Optional[str] = None,
) -> Dict[str, Any]:
    if target and not target_url:
        target_url = target

    """Pre-execution quality gate. Returns::

        {
            "allowed": bool,
            "reason": str,
            "compatibility_score": float,
            "alternative": str | None,
            "duplicate": bool,
        }

    This does NOT call exec_gate; it is a pure planning-layer check that
    runs before the gate. The gate is the final arbiter.
    """
    # 1. Duplicate check
    is_dup = bool(already_tested_key and tested_keys
                  and already_tested_key in tested_keys)
    if is_dup:
        return {
            "allowed": False, "reason": "DUPLICATE_TASK",
            "compatibility_score": 0.0, "alternative": None, "duplicate": True,
        }

    # 2. Tool availability
    if is_tool_missing(tool):
        alt = suggest_alternative(tool, target_asset_type, target_url, evidence_text)
        return {
            "allowed": False, "reason": "TOOL_NOT_INSTALLED",
            "compatibility_score": 0.0, "alternative": alt, "duplicate": False,
        }

    # 3. Compatibility score
    score = compatibility_score(tool, target_asset_type, target_url, evidence_text)
    if score < 0.50:
        alt = suggest_alternative(tool, target_asset_type, target_url, evidence_text)
        return {
            "allowed": False,
            "reason": f"TOOL_TARGET_INCOMPATIBLE (score={score:.2f})",
            "compatibility_score": score, "alternative": alt, "duplicate": False,
        }

    return {
        "allowed": True, "reason": "OK",
        "compatibility_score": score, "alternative": None, "duplicate": False,
    }
