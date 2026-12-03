"""Dual-Role Session & IDOR / BOLA Verification Engine.

Provides automated candidate extraction, multi-persona replay matrix generation,
and deterministic differential response evaluation for Broken Object-Level
Authorization (IDOR/BOLA) and Privilege Escalation testing.

Follows strict defensive / non-destructive testing principles:
- Compares baseline owner responses against cross-user and unauthenticated replays.
- Does not confirm public collections or static feeds as vulnerabilities.
- Maintains zero secret exposure in logs or serializable structures.
"""
from __future__ import annotations

import json
import logging
import re
from typing import Any, Dict, List, Optional, Tuple, Union
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

from pydantic import BaseModel, Field

from app.nexus.persona_vault import (
    ALL_PERSONAS,
    PERSONA_ADMIN,
    PERSONA_ANON,
    PERSONA_USER_A,
    PERSONA_USER_B,
    PersonaVault,
)

logger = logging.getLogger(__name__)

# Known parameter names that frequently identify direct objects
OBJECT_PARAM_NAMES = {
    "id", "uid", "user", "user_id", "userid", "account", "account_id", "accountid",
    "acct", "basket", "basket_id", "basketid", "cart", "cart_id", "cartid",
    "order", "order_id", "orderid", "profile", "profile_id", "profileid",
    "doc", "doc_id", "document", "document_id", "file_id", "item", "item_id",
    "customer", "customer_id", "customerid", "uuid", "card", "card_id", "cardid",
    "address", "address_id", "addressid", "message_id", "invoice_id", "bill_id",
}

# Path segments indicating parameterized object resources
OBJECT_PATH_RE = re.compile(
    r"""/(?:rest/|api/|v\d+/)?([a-zA-Z0-9_\-]+)/(\d{1,10})(?:/([a-zA-Z0-9_\-]+))?""",
    re.I,
)

UUID_PATH_RE = re.compile(
    r"""/(?:rest/|api/|v\d+/)?([a-zA-Z0-9_\-]+)/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})(?:/([a-zA-Z0-9_\-]+))?""",
    re.I,
)

STATIC_EXTENSIONS = (
    ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".map", ".md", ".bak", ".txt",
    ".html", ".htm", ".json.bak",
)

IGNORED_PATH_PREFIXES = (
    "v1", "v2", "v3", "v4", "version", "page", "step", "tab", "static", "assets",
)


class ObjectCandidate(BaseModel):
    """Represents a potential object parameter candidate detected in traffic or discovery."""
    resource_type: str = ""
    param_name: str = ""
    location: str = "path"  # "path" | "query" | "body"
    original_value: str = ""
    id_type: str = "integer"  # "integer" | "uuid" | "slug"
    template: str = ""  # e.g. "/rest/basket/{id}" or "/profile?id={id}"
    method: str = "GET"


class IdorTestCase(BaseModel):
    """Specification of a test request in the dual-role differential matrix."""
    test_id: str
    test_type: str  # "baseline" | "horizontal" | "unauthenticated" | "vertical" | "id_swap"
    persona: str  # "user_a" | "user_b" | "anonymous" | "admin"
    method: str = "GET"
    url: str
    body: Optional[str] = None
    headers: Dict[str, str] = Field(default_factory=dict)
    baseline_id: str = ""
    candidate_id: str = ""
    expected_secure_statuses: List[int] = Field(default_factory=lambda: [401, 403, 404])


class IdorVerdict(BaseModel):
    """Differential evaluation verdict for an IDOR / BOLA test."""
    verdict: str  # "CONFIRMED" | "SECURE" | "INCONCLUSIVE" | "REJECTED"
    vuln_type: str = "none"  # "horizontal_idor" | "unauthenticated_bola" | "vertical_privilege_escalation" | "none"
    confidence: float = 0.0
    evidence: str = ""
    baseline_status: int = 0
    replay_status: int = 0
    endpoint: str = ""
    differential_summary: Dict[str, Any] = Field(default_factory=dict)


def extract_object_parameter_candidates(
    url_or_path: str,
    body: Optional[str] = None,
    method: str = "GET",
) -> List[ObjectCandidate]:
    """Deterministically extract object identifier candidates from URL path, query, and body."""
    candidates: List[ObjectCandidate] = []
    if not url_or_path:
        return candidates

    p = (url_or_path or "").strip()
    split = urlsplit(p)
    path = split.path or "/"

    # Ignore static assets
    if any(path.lower().endswith(ext) for ext in STATIC_EXTENSIONS):
        return candidates

    # 1. Path-based candidates (e.g. /rest/basket/1, /api/Users/2, /rest/basket/1/checkout)
    m_int = OBJECT_PATH_RE.search(path)
    if m_int:
        resource = m_int.group(1)
        val = m_int.group(2)
        suffix = m_int.group(3)
        if resource.lower() not in IGNORED_PATH_PREFIXES:
            sub = f"/{suffix}" if suffix else ""
            template = path[:m_int.start(2)] + "{id}" + sub
            candidates.append(ObjectCandidate(
                resource_type=resource,
                param_name="{path_id}",
                location="path",
                original_value=val,
                id_type="integer",
                template=template,
                method=method.upper(),
            ))

    m_uuid = UUID_PATH_RE.search(path)
    if m_uuid:
        resource = m_uuid.group(1)
        val = m_uuid.group(2)
        suffix = m_uuid.group(3)
        if resource.lower() not in IGNORED_PATH_PREFIXES:
            sub = f"/{suffix}" if suffix else ""
            template = path[:m_uuid.start(2)] + "{id}" + sub
            candidates.append(ObjectCandidate(
                resource_type=resource,
                param_name="{path_id}",
                location="path",
                original_value=val,
                id_type="uuid",
                template=template,
                method=method.upper(),
            ))

    # 2. Query-parameter candidates (e.g. /profile?id=1, /api/order?orderId=101)
    if split.query:
        query_params = parse_qs(split.query, keep_blank_values=True)
        for q_name, q_vals in query_params.items():
            low_name = q_name.lower()
            if low_name in OBJECT_PARAM_NAMES or low_name.endswith("id") or low_name.endswith("_id"):
                for q_val in q_vals:
                    val_str = str(q_val).strip()
                    id_type = "integer" if val_str.isdigit() else (
                        "uuid" if re.match(r"^[0-9a-fA-F\-]{36}$", val_str) else "slug"
                    )
                    # Reconstruct query template
                    new_qs = {k: ("{id}" if k == q_name else v[0]) for k, v in query_params.items()}
                    tpl_query = urlencode(new_qs).replace("%7Bid%7D", "{id}")
                    template = f"{path}?{tpl_query}"
                    candidates.append(ObjectCandidate(
                        resource_type=q_name,
                        param_name=q_name,
                        location="query",
                        original_value=val_str,
                        id_type=id_type,
                        template=template,
                        method=method.upper(),
                    ))

    # 3. JSON body parameter candidates (e.g. {"UserId": 2, "BasketId": 1})
    if body and method.upper() in ("POST", "PUT", "PATCH"):
        try:
            b_json = json.loads(body)
            if isinstance(b_json, dict):
                for k, v in b_json.items():
                    low_k = k.lower()
                    if low_k in OBJECT_PARAM_NAMES or low_k.endswith("id") or low_k.endswith("_id"):
                        val_str = str(v).strip()
                        id_type = "integer" if val_str.isdigit() else "string"
                        candidates.append(ObjectCandidate(
                            resource_type=k,
                            param_name=k,
                            location="body",
                            original_value=val_str,
                            id_type=id_type,
                            template=f"body:{k}={{id}}",
                            method=method.upper(),
                        ))
        except (json.JSONDecodeError, ValueError):
            pass

    return candidates


def generate_alternate_ids(current_id: str, known_ids: Optional[List[str]] = None) -> List[str]:
    """Generate safe, deterministic alternate object identifiers for differential testing."""
    alts: List[str] = []
    c_str = str(current_id).strip()

    # Prioritize known peer identifiers (e.g. from PersonaProfile owned resources)
    for kid in (known_ids or []):
        s_kid = str(kid).strip()
        if s_kid and s_kid != c_str and s_kid not in alts:
            alts.append(s_kid)

    # Numeric offset generation
    if c_str.isdigit():
        num = int(c_str)
        # Standard offsets: 1, 2, n+1, n-1
        candidates = [1, 2]
        if num > 2:
            candidates.extend([num - 1, num + 1])
        elif num == 2:
            candidates.extend([1, 3])
        elif num == 1:
            candidates.extend([2, 3])

        for c in candidates:
            sc = str(c)
            if sc != c_str and sc not in alts:
                alts.append(sc)

    return alts


def _build_url_with_id(candidate: ObjectCandidate, original_url: str, new_id: str) -> str:
    """Reconstruct an absolute or relative URL replacing the candidate identifier with new_id."""
    split = urlsplit(original_url)
    scheme = split.scheme or "http"
    netloc = split.netloc or ""
    path = split.path

    if candidate.location == "path":
        # Replace template {id}
        new_path = candidate.template.replace("{id}", new_id)
        return urlunsplit((scheme, netloc, new_path, split.query, ""))
    elif candidate.location == "query":
        query_params = parse_qs(split.query, keep_blank_values=True)
        query_params[candidate.param_name] = [new_id]
        new_query = urlencode({k: v[0] for k, v in query_params.items()})
        return urlunsplit((scheme, netloc, path, new_query, ""))

    return original_url


def _build_body_with_id(candidate: ObjectCandidate, original_body: Optional[str], new_id: str) -> Optional[str]:
    """Replace candidate body parameter with new_id."""
    if not original_body or candidate.location != "body":
        return original_body
    try:
        data = json.loads(original_body)
        if isinstance(data, dict) and candidate.param_name in data:
            val = int(new_id) if new_id.isdigit() else new_id
            data[candidate.param_name] = val
            return json.dumps(data)
    except Exception:
        pass
    return original_body


def generate_idor_matrix(
    state: Any,
    target_url: str,
    method: str = "GET",
    body: Optional[str] = None,
    owner_persona: str = PERSONA_USER_A,
) -> List[IdorTestCase]:
    """Generate the full dual-role / multi-persona test matrix for discovered object candidates."""
    candidates = extract_object_parameter_candidates(target_url, body=body, method=method)
    if not candidates:
        return []

    test_cases: List[IdorTestCase] = []
    target_host_url = target_url or getattr(state, "target", "")

    owner_headers = PersonaVault.get_headers(state, owner_persona, target_host_url) or {}
    user_b_headers = PersonaVault.get_headers(state, PERSONA_USER_B, target_host_url)
    anon_headers = PersonaVault.get_headers(state, PERSONA_ANON, target_host_url) or {}

    user_b_owned = PersonaVault.get_owned_resources(state, PERSONA_USER_B)

    for cand in candidates:
        orig_id = cand.original_value

        # 1. Baseline Request: Owner accessing their own object
        test_cases.append(IdorTestCase(
            test_id=f"baseline_{cand.resource_type}_{orig_id}",
            test_type="baseline",
            persona=owner_persona,
            method=cand.method,
            url=target_url,
            body=body,
            headers=owner_headers,
            baseline_id=orig_id,
            candidate_id=orig_id,
        ))

        # 2. Horizontal Access: User B accessing Owner's object
        if user_b_headers is not None:
            test_cases.append(IdorTestCase(
                test_id=f"horizontal_user_b_{cand.resource_type}_{orig_id}",
                test_type="horizontal",
                persona=PERSONA_USER_B,
                method=cand.method,
                url=target_url,
                body=body,
                headers=user_b_headers,
                baseline_id=orig_id,
                candidate_id=orig_id,
            ))

        # 3. ID-Swap Access: Owner requesting alternate object identifiers (Peer testing)
        alternate_ids = generate_alternate_ids(orig_id, known_ids=user_b_owned)
        for alt_id in alternate_ids[:2]:
            alt_url = _build_url_with_id(cand, target_url, alt_id)
            alt_body = _build_body_with_id(cand, body, alt_id)
            test_cases.append(IdorTestCase(
                test_id=f"id_swap_{cand.resource_type}_{alt_id}",
                test_type="id_swap",
                persona=owner_persona,
                method=cand.method,
                url=alt_url,
                body=alt_body,
                headers=owner_headers,
                baseline_id=orig_id,
                candidate_id=alt_id,
            ))

        # 4. Unauthenticated Access (BOLA / Missing Auth on object resource)
        test_cases.append(IdorTestCase(
            test_id=f"unauth_anon_{cand.resource_type}_{orig_id}",
            test_type="unauthenticated",
            persona=PERSONA_ANON,
            method=cand.method,
            url=target_url,
            body=body,
            headers=anon_headers,
            baseline_id=orig_id,
            candidate_id=orig_id,
        ))

    return test_cases


def evaluate_idor_differential(
    baseline_res: Dict[str, Any],
    replay_res: Dict[str, Any],
    *,
    test_type: str = "horizontal",
    owner_persona: str = PERSONA_USER_A,
    replay_persona: str = PERSONA_USER_B,
    target_url: str = "",
    candidate_id: str = "",
) -> IdorVerdict:
    """Evaluate differential responses between baseline owner and replay persona."""
    base_status = int(baseline_res.get("status_code", 0) or 0)
    base_body = str(baseline_res.get("body", "") or "")
    replay_status = int(replay_res.get("status_code", 0) or 0)
    replay_body = str(replay_res.get("body", "") or "")

    summary = {
        "test_type": test_type,
        "owner_persona": owner_persona,
        "replay_persona": replay_persona,
        "baseline_status": base_status,
        "replay_status": replay_status,
        "baseline_len": len(base_body),
        "replay_len": len(replay_body),
        "target_url": target_url,
        "candidate_id": candidate_id,
    }

    # If baseline request failed, differential cannot be established
    if not (200 <= base_status < 300):
        return IdorVerdict(
            verdict="INCONCLUSIVE",
            vuln_type="none",
            confidence=0.0,
            evidence=f"Baseline request for {target_url} returned HTTP {base_status} (expected 2xx).",
            baseline_status=base_status,
            replay_status=replay_status,
            endpoint=target_url,
            differential_summary=summary,
        )

    # Expected secure authorization response
    if replay_status in (401, 403, 404):
        return IdorVerdict(
            verdict="SECURE",
            vuln_type="none",
            confidence=0.9,
            evidence=(
                f"Endpoint properly enforces authorization: {replay_persona} received HTTP {replay_status} "
                f"when accessing object {candidate_id} owned by {owner_persona}."
            ),
            baseline_status=base_status,
            replay_status=replay_status,
            endpoint=target_url,
            differential_summary=summary,
        )

    # If replay also returned 2xx, perform anti-false-positive content analysis
    if 200 <= replay_status < 300:
        # Check for soft errors disguised as 200 OK
        replay_low = replay_body.lower()
        soft_error_signals = (
            "access denied", "not authorized", "unauthorized", "login required",
            "invalid token", "forbidden", "authentication required",
        )
        if any(sig in replay_low for sig in soft_error_signals) and len(replay_body) < 300:
            return IdorVerdict(
                verdict="SECURE",
                vuln_type="none",
                confidence=0.8,
                evidence=f"Soft authorization failure detected in 200 response body for {replay_persona}.",
                baseline_status=base_status,
                replay_status=replay_status,
                endpoint=target_url,
                differential_summary=summary,
            )

        # Anti-false-positive rule: public collections returning identical feed
        # A collection like /api/Feedbacks or /api/Products returns public data
        # without object differentiation.
        is_identical = (replay_body.strip() == base_body.strip())
        is_public_collection = any(p in target_url.lower() for p in ("/api/feedbacks", "/api/products", "/rest/captcha"))
        if is_identical and is_public_collection:
            return IdorVerdict(
                verdict="REJECTED",
                vuln_type="none",
                confidence=0.1,
                evidence="Identical public feed returned; not an object-level authorization bypass.",
                baseline_status=base_status,
                replay_status=replay_status,
                endpoint=target_url,
                differential_summary=summary,
            )

        # Structured object data verification
        # 1) Juice Shop basket specific: returns {"data": {"id": ..., "UserId": ..., "Products": [...]}}
        has_basket_data = ("/rest/basket/" in target_url) and ("Products" in replay_body or "BasketItem" in replay_body)
        # 2) User details: returns {"data": {"id": ..., "email": ...}}
        has_user_data = ("/api/Users/" in target_url or "/rest/user/" in target_url) and ("email" in replay_body or "role" in replay_body)
        # 3) Generic object response with valid JSON payload
        has_json_object = False
        try:
            parsed = json.loads(replay_body)
            if isinstance(parsed, dict) and ("data" in parsed or "id" in parsed or "items" in parsed or "user" in parsed):
                has_json_object = True
        except Exception:
            pass

        if has_basket_data or has_user_data or has_json_object or (len(replay_body) > 20 and not is_identical):
            vuln_type = (
                "unauthenticated_bola" if replay_persona == PERSONA_ANON else
                ("vertical_privilege_escalation" if test_type == "vertical" else "horizontal_idor")
            )
            evidence = (
                f"Broken Object Level Authorization verified on {target_url}: "
                f"Persona '{replay_persona}' successfully accessed object identifier {candidate_id} "
                f"(owned by '{owner_persona}') with HTTP {replay_status} ({len(replay_body)} bytes)."
            )
            return IdorVerdict(
                verdict="CONFIRMED",
                vuln_type=vuln_type,
                confidence=0.95,
                evidence=evidence,
                baseline_status=base_status,
                replay_status=replay_status,
                endpoint=target_url,
                differential_summary=summary,
            )

    return IdorVerdict(
        verdict="INCONCLUSIVE",
        vuln_type="none",
        confidence=0.3,
        evidence=f"Replay returned status {replay_status}; insufficient proof for object-level bypass.",
        baseline_status=base_status,
        replay_status=replay_status,
        endpoint=target_url,
        differential_summary=summary,
    )


def create_idor_validation_fact(
    verdict: IdorVerdict,
    tool: str = "local_http_fetch",
    evidence_ref: str = "",
) -> Dict[str, Any]:
    """Create a canonical validation fact record ready for validation.py and synthesis.py."""
    return {
        "type": "idor_confirmed",
        "target": verdict.endpoint,
        "fact": f"idor confirmed on {verdict.endpoint}: {verdict.evidence}",
        "source_tool": tool,
        "evidence_ref": evidence_ref,
        "validator_id": "idor_probe",
        "vulnerability_class": "web_authorization",
        "result_class": "CONFIRMED",
        "confidence": verdict.confidence,
        "vuln_type": verdict.vuln_type,
        "differential_proof": verdict.differential_summary,
    }
