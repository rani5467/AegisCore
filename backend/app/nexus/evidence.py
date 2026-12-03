"""P4-B.7: Evidence normalization + deduplication.

RULE 2 (architectural rules): every evidence item carries an explicit
``polarity`` (POSITIVE / NEGATIVE / NEUTRAL) and a typed
``observation_kind`` so downstream code cannot accidentally turn a
negative or recon-class observation into a vulnerability finding.

Polarity is computed at evidence-creation time using the same canonical
``_negative_verdict`` / negative-keyword patterns the synthesis layer
uses — keeping the two layers in lock-step.
"""
from __future__ import annotations

import re
import time
from typing import List, Tuple, Optional, Any, Dict, Union

from app.nexus.models import EvidenceItem, EvidencePolarity, HttpRequestIdentity


# Canonical negative-evidence patterns (mirrors synthesis._NEGATIVE_VERDICT_RE).
_NEG_KEYWORDS_RE = re.compile(
    r"\b(?:not|no|could not|cannot|can't|couldn't|failed|failure|unable|"
    r"denied|never|without|did not|does not|was not demonstrated|"
    r"no evidence of|"
    r"not injectable|no injection|not vulnerable|no vulnerability|"
    r"not exploitable|no exploitation|no issues? (?:found|detected|identified)|"
    r"no vulnerabilities? (?:found|detected|identified)|"
    r"no parameters? (?:found|present|injectable)|"
    r"do not appear|does not appear|not detected|"
    r"no results|absent|all tested parameters|"
    r"no\s+[\w\s,;-]{0,60}?\b(?:found|detected|identified|present|none))\b",
    re.IGNORECASE,
)

# Tool/sentence prefixes that are always negative. These match the
# phrasing produced by the deterministic probe outcomes (e.g.
# "no cves or security vulnerabilities detectable" emitted by the
# evidence-bundling output).
_NEG_PHRASE_RE = re.compile(
    r"(no cves?\b|"
    r"no vulnerabilities (?:found|detected|identified)?\b|"
    r"no security vulnerabilities\b|"
    r"no issues? (?:found|detected|identified)\b|"
    r"nothing (?:vulnerable|exploitable)\b|"
    r"scan result:\s*negative|"
    r"not (?:vulnerable|exploitable|injectable|exposed)\b|"
    r"negative\s*[—-])",
    re.IGNORECASE,
)

# Tool sentence patterns that constitute positive exploitation evidence
# (proof-grade, captured-flag-style). Anything matching these on a fact
# whose own tool can produce them gets POSITIVE polarity. Most facts
# stay NEUTRAL.
_POS_PHRASE_RE = re.compile(
    r"(flag (?:captured|found|retrieved)|"
    r"exploit (?:succeeded|confirmed)|"
    r"shell obtained|rce achieved|root shell|"
    r"credentials captured|"
    r"bypass (?:succeeded|confirmed|was successful)|"
    r"sql injection confirmed|"
    r"authentication bypass confirmed|"
    r"validated (?:successfully|by deterministic)|"
    r"xss reflection detected|"
    r"(?:xss )?(?:canary|payload|value) (?:echoed|reflected|observed|was reflected)|"
    r"(?:echoed|reflected|observed) (?:the )?(?:canary|payload|value)|"
    r"canary (?:echoed|reflected|observed)|"
    r"sql error signature observed|"
    r"server-side fetch indicated)",
    re.IGNORECASE,
)


# Observation-kind classifiers (RULE 4). Each returns True when the
# fact text matches the kind's signature. The synthesis code consults
# ``observation_kind`` to decide whether a multi-tool agreement is
# allowed to bump confidence at all.
def _classify_observation(fact: str) -> str:
    if not fact:
        return "generic"
    low = fact.lower()
    if re.search(r"\bport\s+\d{2,5}\b", low) and ("open" in low or "closed" in low):
        return "service_port"
    if re.search(r"\b(?:ssh|http|https|ftp|smtp|rdp|ldap|mysql|postgres|redis)\b.*\b(?:banner|server|service)\b", low):
        return "service_banner"
    if re.search(r"\b(?:nginx|apache|iis|express|node|nginx|flask|werkzeug|tomcat|jetty|uvicorn|gunicorn)\b.*\b(?:version|v?[\d.]+)\b", low):
        return "technology_fingerprint"
    if re.search(r"\b(?:x-powered-by|server:|x-frame-options|content-security-policy)\b", low):
        return "technology_fingerprint"
    if re.search(r"\bhttp\s+\d{3}\b|\bstatus[: ]+\d{3}\b", low):
        return "http_response"
    if re.search(r"\b(?:dir|directory|folder|path|file|found|200)\b", low) and re.search(r"\b(?:listing|enum|enumera)\b", low):
        return "directory_listing"
    if re.search(r"\b(?:login|signin|sign-in|auth|authentication|token|jwt|session|cookie)\b", low):
        return "authentication_signal"
    if re.search(r"\b(?:inject|sql injection|sql error|sqli)\b", low):
        return "injection_indicator"
    if re.search(r"\bxss\b|\breflect\w*\b|\bonload\b", low):
        return "xss_reflection"
    if re.search(r"\bssrf\b|server[- ]side request", low):
        return "ssrf_indicator"
    if re.search(r"\bexception\b|\btraceback\b|\berror\b", low) and re.search(r"\b(?:path|file|stack)\b", low):
        return "exception"
    if re.search(r"\.(?:sql|bak|zip|dump|tar|gz|7z|kdbx|pgc|backup)\b", low):
        return "file_exposure"
    return "generic"


def classify_polarity(fact: str) -> str:
    """Return the canonical EvidencePolarity string for a fact.

    Computed from a single regex pass over the fact text. Negative
    phrasing wins — a fact that BOTH says "vulnerable" AND "no
    vulnerabilities found" is a NEGATIVE observation (the negation
    guard in ``_POS_PHRASE_RE`` is intentionally absent because the
    common engine output writes "no cves or security vulnerabilities
    detectable" verbatim).

    P42 F-12 — clause isolation:
    * A SCOPED negation (``no exploitation``, ``no path``,
      ``html-encoded``) does NOT cancel a positive phrase in another
      clause. A fact like "XSS canary echoed at /x but html-encoded
      (no direct injection)" carries real canary observation
      evidence; it must NOT be classified NEGATIVE just because the
      fact mentions html-encoding.
    * A GLOBAL negation ("no vulnerabilities found",
      "scan result: negative") still wins.
    The classifier splits the fact into clauses (split on ``.``,
    ``;``, ``, and``, ``but``) and requires every clause that
    contains a negation keyword to be either the FIRST clause or a
    clause that contains ONLY scoped negation.
    """
    if not fact:
        return EvidencePolarity.NEUTRAL.value
    # Global-negative patterns: a single match anywhere in the
    # fact is decisive.
    if _NEG_PHRASE_RE.search(fact):
        return EvidencePolarity.NEGATIVE.value
    # P42 F-12: split into clauses. Each clause is evaluated for
    # global vs. scoped negation independently. Positive phrases in
    # any clause that does NOT carry a global negation win.
    clauses = _split_into_clauses(fact)
    if not clauses:
        if _NEG_KEYWORDS_RE.search(fact):
            return EvidencePolarity.NEGATIVE.value
        if _POS_PHRASE_RE.search(fact):
            return EvidencePolarity.POSITIVE.value
        return EvidencePolarity.NEUTRAL.value
    has_positive = False
    has_global_negation = False
    for clause in clauses:
        if _POS_PHRASE_RE.search(clause):
            has_positive = True
        # Global negation inside a clause — strong negative signal.
        if _is_global_negation(clause):
            has_global_negation = True
    if has_global_negation and not has_positive:
        return EvidencePolarity.NEGATIVE.value
    # If a positive clause exists and no clause carries a global
    # negation, the fact is positive — the negative keywords in
    # other clauses are SCOPED (e.g. "but html-encoded") and do
    # not cancel the positive observation.
    if has_positive and not has_global_negation:
        return EvidencePolarity.POSITIVE.value
    if has_positive and has_global_negation:
        # Mixed positive + global negation in different clauses.
        # Original behaviour: negative wins (defensive default).
        return EvidencePolarity.NEGATIVE.value
    # Pure negative fact (no positive phrasing anywhere).
    if _NEG_KEYWORDS_RE.search(fact):
        return EvidencePolarity.NEGATIVE.value
    if _POS_PHRASE_RE.search(fact):
        return EvidencePolarity.POSITIVE.value
    return EvidencePolarity.NEUTRAL.value


# ── P42 F-12 helpers ─────────────────────────────────────────────────────────

_SCOPED_NEGATION_PHRASES = (
    r"no exploitation\b",
    r"no (?:direct )?(?:path|injection)\b",
    r"no path to\b",
    r"html[- ]encoded\b",
    r"sanitized\b",
    r"escaped\b",
    r"benign\b",
    r"not (?:directly )?exploitable\b",
    r"cannot (?:be )?(?:directly )?exploit\w*\b",
)


def _split_into_clauses(text: str) -> List[str]:
    """Split a fact into clauses for per-clause polarity analysis."""
    import re as _re
    if not text:
        return []
    # Split on sentence boundaries and conjunctions. Keep each
    # part non-empty.
    parts = _re.split(r"[\.;]|\b(?:and|but|however|although|though)\b",
                       text, flags=_re.I)
    return [p.strip() for p in parts if p and p.strip()]


def _is_global_negation(clause: str) -> bool:
    """A clause carries GLOBAL negation when its negation phrase
    covers the whole clause — i.e. the clause does NOT also carry
    a scoped negation that limits the meaning."""
    import re as _re
    low = (clause or "").lower()
    if not low:
        return False
    if _NEG_PHRASE_RE.search(low):
        return True
    if not _NEG_KEYWORDS_RE.search(low):
        return False
    # If the clause ONLY contains scoped negation phrases, the
    # negation is scoped, not global. Strip the scoped phrases
    # and re-check.
    scoped_present = any(
        _re.search(p, low) for p in _SCOPED_NEGATION_PHRASES
    )
    if scoped_present:
        stripped = low
        for p in _SCOPED_NEGATION_PHRASES:
            stripped = _re.sub(p, " ", stripped)
        # After stripping, check whether ANY non-scoped negation
        # remains. Bare "no" without a noun-phrase context is
        # treated as scoped (it follows the scoped phrase).
        if not _NEG_PHRASE_RE.search(stripped):
            # Look for bare "no" as a remaining word.
            bare_no = _re.search(r"\bno\b", stripped)
            if bare_no:
                # If the bare "no" is followed by a noun in a
                # generic sense (like "vulnerabilities", "exploits",
                # "issues"), it's a global negation. If it's
                # followed by a scoped phrase like "direct path",
                # "exploitation" — that's already in scoped list.
                follow = stripped[bare_no.end():bare_no.end() + 40]
                if _re.search(r"^\s+(?:vulnerab|exploit|inject|issue|"
                               r"cve|param|evidence|results)", follow):
                    return True
                # Otherwise scoped.
                return False
            return False
    return True


def normalize_fact(text: str) -> str:
    """Canonical fact key: lowercased, whitespace-collapsed, punctuation-stripped."""
    if not text:
        return ""
    t = re.sub(r"\s+", " ", text).strip()
    t = t.lower().rstrip(".!?")
    t = t.replace(" 127.0.0.1 ", " <host> ").replace(" 127.0.0.1:", " <host>:")
    t = re.sub(r"^the ", "", t)
    return t


def parse_request_binding(request_url: str) -> Tuple[str, str]:
    """Stage 1: split an observed request URL into its structural cell.

    Returns (endpoint_path, parameter_name). The endpoint is the PATH ONLY
    ("/products"); the parameter the first query-parameter NAME ("id").
    Values are deliberately NOT part of the binding — /product?id=a and
    /product?id=b share one endpoint/parameter identity while their URLs
    stay recorded per item."""
    if not request_url:
        return "", ""
    from urllib.parse import urlsplit, parse_qs
    import re
    url_str = str(request_url).strip()
    if "://" not in url_str:
        url_str = f"http://{url_str}"
    try:
        s = urlsplit(url_str)
    except Exception:
        return "", ""
    path = s.path or "/"
    # Bare IP or host:port must never be treated as endpoint path
    if re.match(r"^/?(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?/?$", path):
        path = "/"
    names = list(parse_qs(s.query, keep_blank_values=True).keys()) \
        if s.query else []
    return path, (names[0] if names else "")


def parse_request_value(request_url: str) -> str:
    """Return the FIRST query parameter VALUE for the request URL.

    P42 F-14: when /profile?id=1 and /profile?id=2 are two observations
    of the same surface, the SECURITY-RELEVANT distinction is the value
    ``1`` vs ``2``. Preserve it on the evidence item so a validator
    can re-test with the same value, and so the synthesis layer can
    distinguish request instances.
    """
    if not request_url:
        return ""
    from urllib.parse import urlsplit, parse_qs
    url_str = str(request_url).strip()
    if "://" not in url_str:
        url_str = f"http://{url_str}"
    try:
        s = urlsplit(url_str)
    except Exception:
        return ""
    if not s.query:
        return ""
    pairs = parse_qs(s.query, keep_blank_values=True)
    if not pairs:
        return ""
    for _k, vs in pairs.items():
        if vs and vs[0]:
            return str(vs[0])
    return ""


def analyze_response_content(
    body: str,
    status_code: Optional[int] = None,
    content_type: str = "",
    request_url: str = "",
    state: Optional[Any] = None,
) -> Dict[str, Any]:
    """Bounded content-analysis stage that identifies encodings, computes hashes,
    and deduplicates repeated response patterns across distinct paths.
    """
    import base64
    import hashlib
    import re
    import time

    raw_body = (body or "").strip()
    full_hash = hashlib.sha256(raw_body.encode("utf-8", errors="replace")).hexdigest()
    res: Dict[str, Any] = {
        "full_hash": full_hash,
        "length": len(body or ""),
        "status_code": status_code,
        "content_type": content_type,
        "is_encoded": False,
        "encoding": None,
        "decoded_content": "",
        "is_duplicate_response": False,
        "shared_pattern_summary": "",
        "is_default_server_page": False,
        "is_baseline_match": False,
    }

    if not raw_body:
        return res

    # 1. Bounded Base64 detection & decoding
    lines = [line.strip() for line in raw_body.splitlines() if line.strip()]
    for line in lines:
        if 16 <= len(line) <= 4096 and re.match(r"^[A-Za-z0-9+/=]+$", line):
            if len(line) % 4 == 0:
                try:
                    dec = base64.b64decode(line.encode("ascii")).decode("utf-8", errors="replace")
                    printable_ratio = sum(1 for c in dec if 32 <= ord(c) <= 126 or c in "\n\r\t") / max(1, len(dec))
                    if printable_ratio >= 0.85:
                        res["is_encoded"] = True
                        res["encoding"] = "base64"
                        res["decoded_content"] = dec
                        break
                except Exception:
                    pass

    # 2. Default server page detection
    _DEFAULT_PAGE_PATTERNS = [
        re.compile(r"Apache2\s+Ubuntu\s+Default\s+Page", re.I),
        re.compile(r"Welcome\s+to\s+nginx", re.I),
        re.compile(r"IIS\s+Windows\s+Server", re.I),
        re.compile(r"<title>\s*Test\s+Page\s+for.*Apache", re.I),
        re.compile(r"Default\s+Web\s+Site\s+Page", re.I),
        re.compile(r"<h1>It\s+works!</h1>", re.I),
    ]
    is_default_page = any(p.search(raw_body) for p in _DEFAULT_PAGE_PATTERNS)
    res["is_default_server_page"] = is_default_page

    # 3. Repeated response pattern fingerprinting across paths
    if state is not None:
        rep_map = getattr(state, "repeated_response_fingerprints", None)
        if rep_map is None:
            rep_map = {}
            state.repeated_response_fingerprints = rep_map

        if full_hash in rep_map:
            res["is_duplicate_response"] = True
            rec = rep_map[full_hash]
            rec["count"] = rec.get("count", 1) + 1
            if request_url and request_url not in rec.get("paths", []):
                rec.setdefault("paths", []).append(request_url)
            res["shared_pattern_summary"] = (
                f"Shared response signature ({full_hash[:12]}) observed across {rec['count']} paths"
            )
        else:
            rep_map[full_hash] = {
                "hash": full_hash,
                "length": len(body or ""),
                "status_code": status_code,
                "count": 1,
                "paths": [request_url] if request_url else [],
                "first_seen": time.time(),
                "is_encoded": res["is_encoded"],
                "decoded_preview": (res["decoded_content"][:100] if res["decoded_content"] else ""),
                "is_default_server_page": is_default_page,
            }

        # 4. Service baseline comparison
        if request_url:
            from urllib.parse import urlsplit
            try:
                s_url = urlsplit(request_url if "://" in request_url else f"http://{request_url}")
                host_port = s_url.netloc or "default"
                req_path = s_url.path or "/"
            except Exception:
                host_port = "default"
                req_path = "/"

            baselines = getattr(state, "service_baselines", None)
            if baselines is None:
                baselines = {}
                state.service_baselines = baselines

            base_rec = baselines.get(host_port)
            if base_rec:
                # If baseline exists and this is a different path matching baseline hash
                if req_path != base_rec.get("path") and base_rec.get("full_hash") == full_hash:
                    res["is_baseline_match"] = True
                    res["is_duplicate_response"] = True
                    if base_rec.get("is_default_server_page"):
                        res["is_default_server_page"] = True
            elif req_path in ("/", "/index.html", "") or is_default_page:
                # Establish baseline from root or default server page
                baselines[host_port] = {
                    "full_hash": full_hash,
                    "length": len(body or ""),
                    "status_code": status_code,
                    "is_default_server_page": is_default_page,
                    "path": req_path,
                }

    return res


def surface_key(method: str, endpoint: str, parameter: str = "") -> str:
    """The canonical SURFACE identity for an evidence item.

    Two observations of the same fact on the same surface collapse to
    the same surface_key — but the request_value (the parameter value)
    is preserved separately so the security-relevant distinction
    survives.
    """
    m = (method or "GET").upper()
    e = (endpoint or "").rstrip("/") or ""
    p = (parameter or "").strip()
    return f"{m} {e}{('?' + p) if p else ''}".strip()


def compute_evidence_fingerprint(
    method: str,
    url: str,
    status_code: Optional[int] = None,
    body_snippet: str = "",
    content_type: str = "",
    response_hash: str = "",
) -> str:
    """Additive Hardening: Deterministic observation fingerprint across
    method, URL, status code, actual content type, response hash, and normalized body snippet.
    """
    import hashlib
    m = (method or "GET").upper().strip()
    u = (url or "").strip().lower()
    s = str(status_code) if status_code is not None else ""
    ct = (content_type or "").split(";")[0].strip().lower()
    rh = (response_hash or "").strip()
    b = " ".join((body_snippet or "").split())[:200]
    raw = f"{m}|{u}|{s}|{ct}|{rh}|{b}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


class EvidenceStore:
    """Bounded deduplicating evidence store for one mission."""

    def __init__(self, max_items: int = 200) -> None:
        self._items: List[EvidenceItem] = []
        self._index: dict = {}
        self._counter = 0
        self.max_items = max_items

    def _next_id(self) -> str:
        self._counter += 1
        return f"e{self._counter}"

    def add(self, step_id: str, tool: str, target: str,
            observations: List[str], *, confidence: float = 0.5,
            request_url: str = "", method: str = "",
            validator_id: str = "",
            validation_result: str = "",
            state: Optional[Any] = None,
            request_identity: Optional[Union[HttpRequestIdentity, Dict[str, Any]]] = None,
            content_type: str = "",
            response_hash: str = "",
            status_code: Optional[int] = None) -> Tuple[List[EvidenceItem], int]:
        """Add observations (deduplicated). Returns (new_or_updated_items,
        count_of_new_facts).
        """
        if request_identity is not None:
            if hasattr(request_identity, "method"):
                method = method or request_identity.method
                request_url = request_url or request_identity.normalized_url
                content_type = content_type or request_identity.content_type
                response_hash = response_hash or request_identity.response_hash
                if status_code is None and request_identity.response_status:
                    status_code = request_identity.response_status
            elif isinstance(request_identity, dict):
                method = method or request_identity.get("method", "")
                request_url = request_url or request_identity.get("normalized_url", "")
                content_type = content_type or request_identity.get("content_type", "")
                response_hash = response_hash or request_identity.get("response_hash", "")
                if status_code is None and request_identity.get("response_status"):
                    status_code = request_identity.get("response_status")

        _endpoint, _parameter = parse_request_binding(request_url)
        _cell = f"{(method or 'GET').upper()} {_endpoint}" \
            f"{'?' + _parameter if _parameter else ''}" if _endpoint else ""
        _sk = surface_key(method, _endpoint, _parameter)
        _req_value = parse_request_value(request_url)
        from app.nexus.benchmark import is_benchmark_mode, is_benchmark_metadata_endpoint
        _is_bench_meta = is_benchmark_mode(state) and (
            is_benchmark_metadata_endpoint(target)
            or is_benchmark_metadata_endpoint(request_url)
            or is_benchmark_metadata_endpoint(_endpoint)
        )
        new_items: List[EvidenceItem] = []
        new_facts = 0
        for obs in observations:
            obs = (obs or "").strip()
            if not obs:
                continue
            if _is_bench_meta:
                fact = "BENCHMARK_METADATA_ENCOUNTERED"
                key = "BENCHMARK_METADATA_ENCOUNTERED"
            else:
                fact = normalize_fact(obs)
                if not fact:
                    continue
                key = fact
            _fp = compute_evidence_fingerprint(
                method, request_url or target, status_code, obs,
                content_type=content_type, response_hash=response_hash
            )
            # P42 F-03: when a structured binding is available AND
            # an item with the same (method, endpoint, parameter)
            # already exists, merge into that one even if the
            # normalized text differs slightly. The text-only key
            # remains as a fallback so legacy callers keep working.
            merged_with_secondary = False
            if _sk:
                # Prefer a structured merge when both bindings exist.
                # DO NOT merge items with different polarities or with
                # the SAME fact text but contradicting polarity — the
                # contradiction-aware path (Stage 4) needs BOTH items
                # to survive.
                _new_polarity = EvidencePolarity.NEUTRAL.value if _is_bench_meta else classify_polarity(fact)
                for n, it in enumerate(self._items):
                    if it.surface_key != _sk:
                        continue
                    if it.object_identifier and _req_value \
                            and it.object_identifier != _req_value:
                        continue
                    # Different polarity => do not merge.
                    if it.polarity != _new_polarity:
                        continue
                    # Merge when either the normalised text matches
                    # exactly OR ≥80% of the shorter text is the same
                    # (catches minor rewording). This is the F-03
                    # secondary merge path. The threshold is
                    # deliberately high (0.8) to keep security-relevant
                    # distinctions (e.g. "nginx" vs "redis" on the
                    # same port) separate so the synthesis layer can
                    # reject the conflicting service identity.
                    _same_text = normalize_fact(it.observation) == fact
                    _same_prefix = False
                    if not _same_text and len(fact) > 30 and len(
                            normalize_fact(it.observation)) > 30:
                        _norm_new = fact
                        _norm_old = normalize_fact(it.observation)
                        # Find the common prefix length.
                        _common = 0
                        for a, b in zip(_norm_new, _norm_old):
                            if a != b:
                                break
                            _common += 1
                        _min_len = min(len(_norm_new), len(_norm_old))
                        if _min_len > 30 and _common >= _min_len * 0.8:
                            _same_prefix = True
                    if not (_same_text or _same_prefix):
                        continue
                    ref = f"step-{step_id}"
                    if ref not in it.references:
                        it.references.append(ref)
                    if tool not in it.sources:
                        it.sources.append(tool)
                    if request_url and request_url not in it.request_urls \
                            and len(it.request_urls) < 8:
                        it.request_urls.append(request_url)
                    if _cell and _cell not in it.cells and len(it.cells) < 8:
                        it.cells.append(_cell)
                    it.observation_count = int(getattr(it, "observation_count", 1) or 1) + 1
                    it.timestamp = time.time()
                    if not getattr(it, "evidence_fingerprint", ""):
                        it.evidence_fingerprint = _fp
                    if _is_bench_meta:
                        it.observation_kind = "BENCHMARK_METADATA"
                        it.reconciled_state = "BENCHMARK_METADATA"
                        it.polarity = EvidencePolarity.NEUTRAL.value
                        it.confidence = 0.0
                    new_items.append(it)
                    merged_with_secondary = True
                    break
            if merged_with_secondary:
                continue
            if key in self._index:
                idx = self._index[key]
                ref = f"step-{step_id}"
                if ref not in self._items[idx].references:
                    self._items[idx].references.append(ref)
                # corroboration: record every distinct tool that observed this
                # fact (P4-B.8 — confirmation requires ≥2 source tools)
                if tool not in self._items[idx].sources:
                    self._items[idx].sources.append(tool)
                it = self._items[idx]
                if request_url and request_url not in it.request_urls \
                        and len(it.request_urls) < 8:
                    it.request_urls.append(request_url)
                if _cell and _cell not in it.cells and len(it.cells) < 8:
                    it.cells.append(_cell)
                it.observation_count = int(getattr(it, "observation_count", 1) or 1) + 1
                it.timestamp = time.time()
                if not getattr(it, "evidence_fingerprint", ""):
                    it.evidence_fingerprint = _fp
                if _is_bench_meta:
                    it.observation_kind = "BENCHMARK_METADATA"
                    it.reconciled_state = "BENCHMARK_METADATA"
                    it.polarity = EvidencePolarity.NEUTRAL.value
                    it.confidence = 0.0
                # First-wins polarity: a fact is NEGATIVE if the FIRST
                # tool that observed it produced a negative verdict; later
                # positive observations can be added as related items
                # through the contradiction path, but the fact's own
                # polarity stays consistent (RULE 2 invariant).
                new_items.append(self._items[idx])
                continue

            # Check fingerprint match across items
            matched_by_fp = False
            for it in self._items:
                if getattr(it, "evidence_fingerprint", "") and it.evidence_fingerprint == _fp:
                    ref = f"step-{step_id}"
                    if ref not in it.references:
                        it.references.append(ref)
                    if tool not in it.sources:
                        it.sources.append(tool)
                    it.observation_count = int(getattr(it, "observation_count", 1) or 1) + 1
                    it.timestamp = time.time()
                    if not getattr(it, "request_identity", None) and request_identity is not None:
                        it.request_identity = (
                            request_identity.model_dump() if hasattr(request_identity, "model_dump")
                            else dict(request_identity) if isinstance(request_identity, dict)
                            else None
                        )
                    if _is_bench_meta:
                        it.observation_kind = "BENCHMARK_METADATA"
                        it.reconciled_state = "BENCHMARK_METADATA"
                        it.polarity = EvidencePolarity.NEUTRAL.value
                        it.confidence = 0.0
                    new_items.append(it)
                    matched_by_fp = True
                    break
            if matched_by_fp:
                continue

            item = EvidenceItem(
                id=self._next_id(),
                source_tool=tool,
                target=target or "",
                observation=obs[:500],
                normalized_fact=fact[:300],
                timestamp=time.time(),
                confidence=0.0 if _is_bench_meta else confidence,
                references=[f"step-{step_id}"],
                sources=[tool],
                endpoint=_endpoint,
                method=method or "",
                parameter=_parameter,
                request_url=request_url or "",
                request_urls=[request_url] if request_url else [],
                cells=[_cell] if _cell else [],
                surface_key=_sk,
                object_identifier=_req_value,
                representation=str(target or ""),
                polarity=EvidencePolarity.NEUTRAL.value if _is_bench_meta else classify_polarity(fact),
                observation_kind="BENCHMARK_METADATA" if _is_bench_meta else _classify_observation(fact),
                validator_id="" if _is_bench_meta else validator_id,
                validation_result="" if _is_bench_meta else validation_result,
                validation_timestamp=0.0 if _is_bench_meta else (time.time() if validator_id else 0.0),
                observation_count=1,
                evidence_fingerprint=_fp,
                request_identity=(
                    request_identity.model_dump() if hasattr(request_identity, "model_dump")
                    else dict(request_identity) if isinstance(request_identity, dict)
                    else None
                ),
                reconciled_state="BENCHMARK_METADATA" if _is_bench_meta else "CONFIRMED",
            )
            if len(self._items) >= self.max_items:
                # evict oldest and rebuild positional index (stale positions
                # after shift would corrupt corroboration)
                self._items.pop(0)
                self._index = {i.normalized_fact: n
                               for n, i in enumerate(self._items)}
            self._items.append(item)
            self._index[key] = len(self._items) - 1
            new_items.append(item)
            new_facts += 1
        return new_items, new_facts

    def items(self) -> List[EvidenceItem]:
        return list(self._items)

    def facts(self) -> List[str]:
        return [i.normalized_fact for i in self._items]

    def find(self, pattern: str) -> List[EvidenceItem]:
        return [i for i in self._items if re.search(pattern, i.normalized_fact, re.I)]


def sync_state_evidence(state, store: EvidenceStore) -> int:
    """Sync ``state.evidence`` (flat deduplicated fact strings) from the store.
    Returns the number of unique facts."""
    state.evidence = store.facts()
    state.evidence_items = store.items()
    return len(state.evidence_items)

# ── Stage 4: contradiction-aware evidence (reasoning study §9) ────────────────

_RELATIONS_CAP = 20

_POSITIVE_HINT_RE = re.compile(
    r"(error signature|reflection detected|injectable|vulnerab|exposed|"
    r"bypass confirmed|ssrf indication)", re.I)


def _cell_keys(item: EvidenceItem) -> set:
    keys = set()
    if item.endpoint:
        base = f"{(item.method or 'GET').upper()} {item.endpoint}"
        if item.parameter:
            base += f"?{item.parameter}"
        keys.add(base)
    for c in item.cells or []:
        keys.add(c)
    return keys


def relate_contradictions(store: "EvidenceStore") -> int:
    """Pair positive vuln-flavored facts with authoritative negative
    verdicts on the SAME structural cell. Records a reciprocal bounded
    `contradicts:<id>` relation on both items. Idempotent. Returns the
    number of NEW relations created."""
    try:
        from app.nexus.synthesis import _negative_verdict
    except Exception:
        return 0
    items = store.items()
    negatives = [i for i in items if _negative_verdict(i.normalized_fact)]
    if not negatives:
        return 0
    neg_cells = [(i, _cell_keys(i)) for i in negatives]
    added = 0

    def _relate(a: EvidenceItem, b: EvidenceItem) -> None:
        nonlocal added
        ref = f"contradicts:{b.id}"
        back = f"contradicts:{a.id}"
        if ref not in a.relations and len(a.relations) < _RELATIONS_CAP:
            a.relations.append(ref)
            added += 1
        if back not in b.relations and len(b.relations) < _RELATIONS_CAP:
            b.relations.append(back)

    for pos in items:
        if _negative_verdict(pos.normalized_fact):
            continue
        if not _POSITIVE_HINT_RE.search(pos.normalized_fact):
            continue
        pcells = _cell_keys(pos)
        if not pcells:
            continue
        for neg, ncells in neg_cells:
            if pos.id == neg.id:
                continue
            if f"contradicts:{neg.id}" in pos.relations:
                continue
            if pcells & ncells:
                _relate(pos, neg)
                pos.reconciled_state = "CONFLICTING"
                neg.reconciled_state = "CONFLICTING"
    return added


def reconcile_evidence_items(items: List[EvidenceItem], stale_threshold: float = 60.0) -> None:
    """Additive Hardening: Reconcile evidence items into:
    CONFIRMED, CONFLICTING, CONTEXT_DEPENDENT, STALE.
    """
    try:
        from app.nexus.synthesis import _negative_verdict
    except Exception:
        return
    by_cell: Dict[str, List[EvidenceItem]] = {}
    for item in items:
        for c in _cell_keys(item):
            by_cell.setdefault(c, []).append(item)

    for cell, cell_items in by_cell.items():
        positives = [i for i in cell_items if not _negative_verdict(i.normalized_fact) and _POSITIVE_HINT_RE.search(i.normalized_fact)]
        negatives = [i for i in cell_items if _negative_verdict(i.normalized_fact)]
        if positives and negatives:
            for p in positives:
                for n in negatives:
                    if getattr(p, "parameter", "") and getattr(n, "parameter", "") and p.parameter != n.parameter:
                        p.reconciled_state = "CONTEXT_DEPENDENT"
                    elif getattr(n, "timestamp", 0) - getattr(p, "timestamp", 0) >= stale_threshold:
                        p.reconciled_state = "STALE"
                    else:
                        p.reconciled_state = "CONFLICTING"
                    n.reconciled_state = "CONFLICTING"
        elif positives and not negatives:
            for p in positives:
                if getattr(p, "reconciled_state", "CONFIRMED") not in ("CONFLICTING", "STALE", "CONTEXT_DEPENDENT"):
                    p.reconciled_state = "CONFIRMED"
