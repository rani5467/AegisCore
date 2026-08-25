"""P4-B.8: Finding synthesis + verification.

Findings are NEVER invented by an LLM from memory: they are synthesized
deterministically from :class:`EvidenceItem` records and every Finding must
reference evidence IDs.

Verification model:
    SUSPECTED  — a single unverified observation (e.g. one banner from one tool)
    CONFIRMED  — ≥2 distinct evidence sources (tools) corroborating the same
                 fact, or a single observation with strong verification markers
                 (a captured flag, "confirmed", "validated", "exploited")
    REJECTED   — contradictory service identities on the same asset (e.g. one
                 tool says ssh, another says mysql on the same port)

This would have caught the P4 fake-``SSH-2.0-OpenSSH_8.9p1`` banner: nmap-only
evidence keeps the finding at SUSPECTED and the report lists it under
"Unverified Items", never as a confirmed vulnerability.
"""
from __future__ import annotations

import re
from typing import Dict, List, Set, Tuple

from app.nexus.models import EvidenceItem, Finding
from app.nexus.validation import fact_contains_flag, fact_is_proof_grade

_SEV_KEYWORDS: List[Tuple[int, Tuple[str, ...]]] = [
    (5, ("rce", "remote code", "code execution", "root shell", "sqlmap os")),
    (4, ("sql injection", "sqli", "auth bypass", "bypass", "leak", "credential dump")),
    (3, ("eol", "end of life", "outdated", "deprecated", "default credential", "exposed admin", "unauthenticated")),
    (2, ("information disclosure", "disclosure", "misconfiguration", "weak", "no rate limit", "version disclosure")),
]

_FACT_CATEGORY = {
    "service": "service_exposure",
    "vuln": "vulnerability",
    "tech": "technology_identification",
}

# Words that never form part of a service identity (P4-B.8: junk-filtering of
# names extracted from unstructured tool output).
_JUNK_TOKENS: Set[str] = {
    "open", "is", "are", "was", "were", "identified", "identifies", "as",
    "detected", "running", "on", "found", "with", "via", "through", "port",
    "ports", "and", "the", "a", "an", "server", "service", "it", "says",
    "tcp", "udp", "yes", "no",
}

# Core protocols: two DIFFERENT core identities on the same asset = conflict.
_KNOWN_SERVICES: Set[str] = {
    "ssh", "mysql", "mariadb", "postgres", "postgresql", "redis", "nginx",
    "apache", "httpd", "iis", "smtp", "ftp", "samba", "smb", "dns", "telnet",
    "mssql", "mongodb", "elasticsearch", "rabbitmq", "memcached", "ldap",
    "kerberos", "vnc", "rdp", "docker",
}

# Web stacks/frameworks a service-identity finding may be named after. A
# service finding requires at least one REAL tech token — bare words that
# merely co-occur with "service" ("name or service not known") must never
# become findings.
_TECH_TOKENS: Set[str] = _KNOWN_SERVICES | {
    "basehttpserver", "simplehttp", "werkzeug", "gunicorn", "flask",
    "cherrypy", "tornado", "uvicorn", "hypercorn", "express", "node",
    "nodejs", "tomcat", "jetty", "swagger", "angular", "react", "vue",
    "http", "https",
}

# Strong verification markers: single-source evidence containing these is
# treated as validated (exploit success, flag capture, explicit confirmation).
_VERIFICATION_MARKERS: Tuple[str, ...] = (
    "flag", "confirmed", "validated", "exploited", "authentication bypassed",
    "bypass successful", "sql injection", "root shell", "shell obtained",
    "credentials captured",
)

# Any negation makes marker-derived verification invalid ("no known cve was
# confirmed by nmap" must never count as verified). P4-C anti-false-positive.
_NEGATION_RE = re.compile(
    r"\b(?:not|no|could not|cannot|can't|couldn't|failed|failure|unable|"
    r"denied|never|without|did not|does not|was not demonstrated|"
    r"no evidence of)\b",
    re.IGNORECASE,
)

# Authoritative negative tool verdicts (P5c Defect 2). When a tool's OWN output
# states the tested parameter/path is NOT vulnerable, that vetoes a positive
# procedural/marker phrase from the same tool+run. These patterns describe
# negative RESULTS, not mere negated prose — the negation guard above already
# handles the latter.
_NEGATIVE_VERDICT_RE = re.compile(
    r"\b(?:not injectable|no injection|not vulnerable|no vulnerability|"
    r"not exploitable|no exploitation|no issues? (?:found|detected)|"
    r"no vulnerabilities? (?:found|detected)|no parameters? (?:found|present|"
    r"injectable)|do not appear|does not appear|not detected|no evidence of|"
    r"no results|not vulnerable|absent|all tested parameters)\b",
    re.IGNORECASE,
)


def _negative_verdict(text: str) -> bool:
    """True when a tool output is an authoritative negative result ("all
    tested parameters do not appear to be injectable")."""
    return bool(text) and bool(_NEGATIVE_VERDICT_RE.search(text))


def _marker_verified(text: str) -> bool:
    """P5c: marker-derived verification now delegates to the authoritative
    proof model (flag token, or an explicit positive outcome phrase with no
    negation). Bare markers like "sql injection" or "tests performed" are no
    longer sufficient — procedural wording can never confirm a vulnerability."""
    return fact_is_proof_grade(text)


def severity_for(text: str) -> str:
    for sev, kws in _SEV_KEYWORDS:
        if any(k in text for k in kws):
            return ["low", "medium", "high", "critical"][sev - 2]
    return "info"


def _asset_of(item: EvidenceItem) -> str:
    if item.target:
        return item.target
    m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3}:\d{2,5}|localhost:\d{2,5})", item.normalized_fact)
    return m.group(1) if m else "unknown"


def _service_name(item: EvidenceItem) -> str:
    """Extract a clean service identity from an observation.

    Deterministic: a service identity must contain a KNOWN technology token
    (nginx, ssh, basehttpserver, express, …); optionally followed by a
    version number, which is kept. Prose that merely contains the word
    "service"/"server"/"running" yields "" (no finding). Facts without any
    tech token but with an explicit numbered port fall back to "port N".
    """
    fact = item.normalized_fact or ""
    # Speculative phrasing ("likely node", "such as react") is not detection.
    if re.search(
            r"\b(likely|probably|possibly|suggest\w*|such as|may be|might be)\b",
            fact):
        return ""
    for tok in sorted(_TECH_TOKENS, key=len, reverse=True):
        for m in re.finditer(rf"\b{re.escape(tok)}\b", fact):
            # "dns error" / "http failed" describes a failure, not a service
            tail = fact[m.end():m.end() + 12].lstrip()
            if re.match(r"(?:error|failed|failure)\b", tail):
                continue
            # failure context right before the token ("error: 'http://…'")
            head = fact[max(0, m.start() - 24):m.start()]
            if re.search(r"\b(?:failed|failure|refused|unable|denied|"
                         r"not known)\b[^.]*$", head):
                continue
            vm = re.search(
                rf"\b{re.escape(tok)}\s*/?\s*v?(?:version\s)?(\d+(?:\.\d+)*)",
                fact)
            return f"{tok} {vm.group(1)}" if vm else tok
    pm = re.search(r"\bport\s+(\d{2,5})\b", fact)
    return f"port {pm.group(1)}" if pm else ""


def _core_service(name: str) -> str:
    """Canonical protocol name if ``name`` mentions a known core service."""
    for tok in re.split(r"[^a-z0-9]+", name.lower()):
        if tok in _KNOWN_SERVICES:
            return tok
    return ""


_SERVICE_PAT = re.compile(r"(port \d+|running|server|service|open)\b")


def _item_sources(item: EvidenceItem) -> Set[str]:
    srcs = getattr(item, "sources", None) or []
    if srcs:
        return set(srcs)
    return {item.source_tool}


def synthesize_findings(state, force: bool = False) -> List[Finding]:
    """Rebuild findings from evidence (deterministic, evidence-backed)."""
    items: List[EvidenceItem] = list(getattr(state, "evidence_items", []) or [])
    findings: Dict[str, Finding] = {}
    by_id = {i.id: i for i in items}

    def upsert(key: str, f: Finding) -> None:
        findings[key] = f

    def sources_for(refs: List[str]) -> Set[str]:
        out: Set[str] = set()
        for rid in refs:
            it = by_id.get(rid)
            if it is not None:
                out |= _item_sources(it)
        return out

    # ── Vulnerability-flavored facts (from observer/validated observations) ──
    # A NEGATIVE scan statement ("sql injection scan result: negative",
    # "non-injectable", "no vulnerabilities found") contains vuln keywords but
    # asserts their ABSENCE — it must never become a (high-severity) finding.
    _neg = re.compile(
        r"(scan result:\s*negative|negative\s*[—-]|non-?injectab|not vulnerable|"
        r"not injectable|no vulnerabilit|were?( found| detected)?\s*:?\s*none\b)",
        re.I,
    )
    vuln_groups: Dict[str, List[EvidenceItem]] = {}
    for item in items:
        text = item.normalized_fact
        if _neg.search(text):
            continue
        # The deterministic validation-result fact (a captured flag token)
        # is itself vulnerability-flavored proof evidence — it must feed the
        # finding pipeline regardless of the LLM observer's wording.
        is_vuln = (any(k in text for k in
                       ("sql", "inject", "vulnerab", "exploit", "cve", "eol",
                        "bypass", "leak", "weak", "exposed", "default", "outdated",
                        "unauth", "misconfig", "disclosure"))
                   or text.startswith("validation succeeded: flag"))
        if not is_vuln:
            continue
        asset = _asset_of(item)
        key = f"vuln:{asset}:{text[:60]}"
        vuln_groups.setdefault(key, []).append(item)

    for key, group in vuln_groups.items():
        text = group[0].normalized_fact
        asset = _asset_of(group[0])
        refs = [i.id for i in group]
        n_sources = len(sources_for(refs))
        # P4-C anti-false-positive: multi-source corroboration raises
        # CONFIDENCE but can never manufacture CONFIRMATION. A vulnerability
        # is CONFIRMED only when its own evidence is proof-grade — a flag
        # token or an explicit positive outcome phrase with NO negation.
        # P5c: procedural/observer wording ("sql injection tests performed",
        # "scan completed") is NOT proof-grade, and an authoritative negative
        # verdict from the same tool on the same asset vetoes confirmation
        # (contradiction -> SUSPECTED). Flags are definitive and immune.
        verified = any(fact_is_proof_grade(i.normalized_fact) for i in group)
        if verified and not any(fact_contains_flag(i.normalized_fact) for i in group):
            _group_tools = {i.source_tool for i in group}
            for _other in items:
                if (_asset_of(_other) == asset
                        and _other.source_tool in _group_tools
                        and _negative_verdict(_other.normalized_fact)):
                    verified = False
                    break
        status = "confirmed" if verified else "suspected"
        sev = severity_for(text)
        upsert(key, Finding(
            id=f"f{len(findings) + 1}",
            title=f"Potential issue detected on {asset}: {text[:90]}",
            category="vulnerability",
            affected_asset=asset,
            severity=sev,
            confidence=min(0.95, 0.5 + 0.2 * (n_sources - 1) + (0.25 if verified else 0.0)),
            evidence_refs=refs,
            validation_status=status,
            impact=("Potential vulnerability; see evidence."
                    if status == "suspected" else "Verified by evidence corroboration."),
        ))

    # ── Service/tech identification per asset ──
    svc_by_asset: Dict[str, List[EvidenceItem]] = {}
    for item in items:
        if not _SERVICE_PAT.search(item.normalized_fact):
            continue
        svc_by_asset.setdefault(_asset_of(item), []).append(item)

    for asset, svc_items in svc_by_asset.items():
        seen: Dict[str, Set[str]] = {}
        for item in svc_items:
            name = _service_name(item)
            if not name:
                continue
            seen.setdefault(name, set()).update(_item_sources(item))
        for name, tools in seen.items():
            key = f"svc:{asset}:{name}"
            if key in findings:
                continue
            refs = [i.id for i in svc_items if _service_name(i) == name]
            n_tools = len(tools)
            status = "confirmed" if n_tools >= 2 else "suspected"
            confidence = min(0.9, 0.5 + 0.2 * (n_tools - 1))
            upsert(key, Finding(
                id=f"f{len(findings) + 1}",
                title=f"Service identified: {name} on {asset}",
                category="service_exposure",
                affected_asset=asset,
                severity="info",
                confidence=confidence,
                evidence_refs=refs,
                validation_status=status,
                impact="Service exposure broadens the attack surface.",
                remediation="",
            ))

    # ── Reject contradictory core service identities per asset ──
    # Only genuinely contradictory protocol claims (ssh vs mysql on the same
    # asset) are rejected; layered identities (httpd vs a framework name) stay.
    core_by_asset: Dict[str, Set[str]] = {}
    for f in findings.values():
        if f.category != "service_exposure":
            continue
        core = _core_service(f.title.split(": ", 1)[-1])
        if core:
            core_by_asset.setdefault(f.affected_asset, set()).add(core)
    for asset, cores in core_by_asset.items():
        if len(cores) > 1:
            for f in findings.values():
                if f.affected_asset == asset and f.category == "service_exposure":
                    f.validation_status = "rejected"

    out = list(findings.values())
    # Stable ordering: confirmed first, then severity.
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    out.sort(key=lambda f: (f.validation_status != "confirmed", sev_rank.get(f.severity, 5)))
    state.findings = out
    return out