"""Section 1 — Semantic Task Identity & Deduplication.

The legacy ``task_records`` only prevented EXACT task re-enqueueing.
Two distinct task descriptions that resolved to the same operation
("inspect robots", "retrieve robots.txt", "audit robots",
"check robots.txt") were treated as DIFFERENT tasks and burned
the mission budget on duplicate work.

This module produces a deterministic, *semantic* task identity from:

  * capability_id           (the WEB_RECON, APPLICATION_IDENTIFICATION, ...)
  * normalized HTTP method  (GET / POST / PUT / ...)
  * canonicalized target   (host + scheme, NOT path)
  * normalized path         (case-folded, query-order sorted, fragment removed,
                            trailing-slash canonicalized, percent-decoded,
                            numeric path segments preserved)
  * relevant query parameters (set of parameter NAMES, NOT values)
  * authentication context  (none | header | cookie | session | form | token)
  * objective / task purpose (the canonical capability purpose)
  * important input bindings (sorted list of "name=value" for inputs that
                             affect semantics, e.g. body hashes; volatile
                             counters like thread count are excluded)

Two tasks are SEMANTICALLY IDENTICAL iff every component matches. This
is intentionally a SUPERSET of the legacy equality check — callers that
already de-duplicate exactly still find it.

History preservation: every task seen this mission is recorded in
``SemanticTaskLedger``. Duplicate tasks are SUPPRESSED (not deleted) and
get a ``DUPLICATE_SUPPRESSED`` marker plus a suppression counter, so the
diagnostics remain auditable.

Retry policy: deduplication happens BEFORE queue insertion. A retry is
ONLY permitted when the recorded prior failure class is in the bounded
retry list (TOOL_RUNTIME_ERROR, TARGET_TIMEOUT, and similar) AND the
retry budget is still available.

The module is pure / deterministic — no network, no clock. A separate
``SemanticTaskLedger`` (in-memory, bounded) tracks per-mission state.
"""
from __future__ import annotations

import hashlib
import re
import urllib.parse
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple


# ─── HTTP method normalization ────────────────────────────────────────────────

_VALID_HTTP_METHODS = {
    "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS",
    "TRACE", "CONNECT",
}


def normalize_http_method(method: str) -> str:
    """Normalize an HTTP method token. Falls back to GET on empty/garbage."""
    if not method:
        return "GET"
    m = str(method).strip().upper()
    return m if m in _VALID_HTTP_METHODS else "GET"


# ─── URL / path normalization ─────────────────────────────────────────────────

_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1", "0.0.0.0"}
_DEFAULT_PORTS = {"http": "80", "https": "443"}


def _strip_default_port(scheme: str, hostport: str) -> str:
    if "@" in hostport:
        _, hostport = hostport.rsplit("@", 1)
    if hostport.startswith("["):                       # [::1]:port
        host = hostport.split("]")[0] + "]"
        rest = hostport.split("]", 1)[1]
    elif ":" in hostport:                              # host:port
        host = hostport.rsplit(":", 1)[0]
        rest = ":" + hostport.rsplit(":", 1)[1]
    else:
        host, rest = hostport, ""
    dp = _DEFAULT_PORTS.get(scheme.lower(), "")
    if rest == f":{dp}":
        return host.lower()
    return (host + rest).lower()


def canonicalize_target(target: str) -> str:
    """Canonicalize a target URL/host (NO path).

    Returns ``scheme://host[:port]`` lowercased; strips default ports and
    userinfo. Empty input → empty string.
    """
    if not target:
        return ""
    t = str(target).strip()
    scheme = ""
    if "://" in t:
        scheme, rest = t.split("://", 1)
        scheme = scheme.lower()
    else:
        rest = t
    hostport = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if not hostport:
        return ""
    canon = _strip_default_port(scheme, hostport)
    if scheme:
        return f"{scheme}://{canon}"
    return canon


def _normalize_query_params(qs: str) -> Tuple[str, ...]:
    """Return parameter NAMES sorted/unique (NOT values).

    ``?a=1&b=2`` and ``?b=2&a=1`` and ``?a=10&a=1`` all reduce to
    ``("a", "b")``. This collapses orders, duplicates, and values while
    keeping the structural identity of which parameters the endpoint
    actually accepts.
    """
    if not qs:
        return ()
    pairs = urllib.parse.parse_qsl(qs, keep_blank_values=True, strict_parsing=False)
    names: List[str] = []
    seen: Set[str] = set()
    for k, _ in pairs:
        if k not in seen:
            names.append(k)
            seen.add(k)
    names.sort()
    return tuple(names)


def normalize_path(path: str) -> str:
    """Canonicalize a URL path.

    * case-folded
    * percent-decoded (idempotent)
    * collapsed ``//`` → ``/``
    * trailing slash normalized (except root)
    * fragment removed
    """
    if not path:
        return "/"
    p = str(path).strip()
    if not p:
        return "/"
    # Strip fragment.
    p = p.split("#", 1)[0]
    # Percent-decode idempotently.
    try:
        prev = None
        while prev != p:
            prev = p
            p = urllib.parse.unquote(p)
    except Exception:
        pass
    # Collapse repeated slashes (but keep the leading one).
    p = re.sub(r"/{2,}", "/", p)
    # Strip trailing slash except for root.
    if len(p) > 1 and p.endswith("/"):
        p = p.rstrip("/")
    if not p.startswith("/"):
        p = "/" + p
    return p.lower()


def split_url(url: str) -> Tuple[str, str, str, Tuple[str, ...]]:
    """Split a URL into (canonical_target, normalized_path, query_string, sorted_param_names).

    Returns ("", "", "", ()) if the URL is empty / unparseable.
    """
    if not url:
        return ("", "", "", ())
    try:
        s = urllib.parse.urlsplit(str(url).strip())
    except Exception:
        return ("", "", "", ())
    target = canonicalize_target(
        f"{s.scheme}://{s.netloc}" if s.scheme else s.netloc
    )
    path = normalize_path(s.path)
    qs = s.query or ""
    names = _normalize_query_params(qs)
    return (target, path, qs, names)


# ─── Authentication context normalization ─────────────────────────────────────

_AUTH_NONE = "none"
_AUTH_HEADER = "header"            # Authorization: ...
_AUTH_COOKIE = "cookie"            # session cookies
_AUTH_SESSION = "session"          # browser_observe-derived vault
_AUTH_FORM = "form"                # form-based login POST
_AUTH_TOKEN = "token"              # bearer / api-key in header
_AUTH_OAUTH = "oauth"
_VALID_AUTH_CONTEXTS = {
    _AUTH_NONE, _AUTH_HEADER, _AUTH_COOKIE, _AUTH_SESSION,
    _AUTH_FORM, _AUTH_TOKEN, _AUTH_OAUTH,
}


def normalize_auth_context(auth: Any) -> str:
    """Normalize an authentication-context descriptor.

    Accepts a string ("none", "header", ...), a dict ({"kind": "bearer"}),
    or an arbitrary token. Unknown values are mapped to ``none`` — the
    semantic identity must NEVER depend on credentials.
    """
    if auth is None or auth == "":
        return _AUTH_NONE
    if isinstance(auth, dict):
        kind = (auth.get("kind") or auth.get("type") or "").lower()
        if kind in {"bearer", "token", "api-key", "api_key", "apikey"}:
            return _AUTH_TOKEN
        if kind in {"basic", "header", "authorization"}:
            return _AUTH_HEADER
        if kind in {"cookie", "session_cookie"}:
            return _AUTH_COOKIE
        if kind in {"form", "form_post", "login_form"}:
            return _AUTH_FORM
        if kind in {"oauth", "oauth2"}:
            return _AUTH_OAUTH
        if kind in {"session", "browser_session", "vault"}:
            return _AUTH_SESSION
        return _AUTH_NONE
    s = str(auth).strip().lower()
    if s in _VALID_AUTH_CONTEXTS:
        return s
    if s in {"bearer", "token", "api-key", "api_key", "apikey"}:
        return _AUTH_TOKEN
    if s in {"basic", "authorization"}:
        return _AUTH_HEADER
    if s in {"cookie", "session_cookie"}:
        return _AUTH_COOKIE
    if s in {"form", "form_post", "login_form"}:
        return _AUTH_FORM
    if s in {"oauth", "oauth2"}:
        return _AUTH_OAUTH
    if s in {"session", "browser_session", "vault"}:
        return _AUTH_SESSION
    return _AUTH_NONE


# ─── Input binding normalization ──────────────────────────────────────────────

# Tokens whose VALUES change semantics and should remain in the binding
# (e.g. body hashes, search payloads). Counter-style tokens are filtered.
_VOLATILE_TOKEN_RE = re.compile(
    r"^-(?:t|threads|parallel|delay|w|wordlist|c|concurrency|"
    r"timeout|retries|connect-timeout|rate|time-limit|threads|"
    r"max-time|wait|sleep|jitter)$",
    re.I,
)
_NUMERIC_FLAG_RE = re.compile(r"^-\d+$")


def normalize_input_bindings(argv: Iterable[str],
                             *,
                             drop_volatile: bool = True) -> Tuple[str, ...]:
    """Return a sorted tuple of "name=value" bindings for inputs that
    affect semantics. Volatile counters (-t 10, --parallel 50) are dropped
    so re-runs with different parallelism don't change the identity.
    """
    out: List[str] = []
    argv = list(argv or ())
    skip_next = False
    for tok in argv:
        if skip_next:
            skip_next = False
            continue
        if drop_volatile and _VOLATILE_TOKEN_RE.match(tok):
            skip_next = True
            continue
        if drop_volatile and _NUMERIC_FLAG_RE.match(tok):
            continue
        if tok.startswith("--") and "=" in tok:
            name, val = tok[2:].split("=", 1)
            out.append(f"{name.lower()}={val}")
            continue
        out.append(str(tok))
    # Drop pure numeric positions from "curl /path 80" style bodies.
    out = [t for t in out if t]
    out.sort()
    return tuple(out)


# ─── Task purpose normalization ───────────────────────────────────────────────

_PURPOSE_WHITESPACE = re.compile(r"\s+")


def normalize_purpose(purpose: str) -> str:
    """Canonicalize a free-text task purpose.

    Lowercased, whitespace collapsed, punctuation stripped, stopwords
    ("inspect", "retrieve", "check", "audit", "verify", "fetch", "look",
    "test", "of", "for", "the", "a", "an", "to", "is") collapsed to a
    stable token ordering so semantically equivalent phrasings collapse.
    """
    if not purpose:
        return ""
    s = str(purpose).strip().lower()
    s = _PURPOSE_WHITESPACE.sub(" ", s)
    # Strip leading "the/a/an/to" articles.
    s = re.sub(r"^(?:the|a|an|to)\s+", "", s)
    # Drop punctuation.
    s = re.sub(r"[^\w\s/.\-]", " ", s)
    s = _PURPOSE_WHITESPACE.sub(" ", s).strip()
    # Drop generic verbs that don't change meaning.
    verbs = {"inspect", "retrieve", "check", "audit", "verify", "fetch",
             "look", "test", "examine", "review", "analyze", "probe"}
    tokens = [t for t in s.split() if t not in verbs]
    return " ".join(tokens)


# ─── SemanticIdentity + key derivation ────────────────────────────────────────

@dataclass(frozen=True)
class SemanticTaskIdentity:
    """The canonical semantic identity of a task.

    Two identities are EQUAL iff every field is equal. The serialization
    produced by :meth:`key` is what callers should use for hashing /
    set membership so the identity stays a single primitive.
    """

    capability_id: str = ""
    method: str = "GET"
    target: str = ""
    path: str = ""
    query_param_names: Tuple[str, ...] = ()
    auth_context: str = "none"
    purpose: str = ""
    input_bindings: Tuple[str, ...] = ()

    def key(self) -> str:
        """Stable string key for hashing / set membership."""
        payload = "|".join([
            (self.capability_id or "").lower(),
            self.method.upper(),
            self.target,
            self.path,
            ",".join(self.query_param_names),
            self.auth_context,
            self.purpose,
            ",".join(self.input_bindings),
        ])
        return hashlib.sha256(payload.encode()).hexdigest()[:32]

    def components(self) -> Dict[str, Any]:
        """Dict of components (for diagnostics / persistence)."""
        return {
            "capability_id": self.capability_id,
            "method": self.method,
            "target": self.target,
            "path": self.path,
            "query_param_names": list(self.query_param_names),
            "auth_context": self.auth_context,
            "purpose": self.purpose,
            "input_bindings": list(self.input_bindings),
        }


def make_identity(*, capability_id: str, method: str = "GET",
                  target: str = "", path: str = "",
                  query_param_names: Iterable[str] = (),
                  auth_context: Any = "none", purpose: str = "",
                  argv: Optional[Iterable[str]] = None) -> SemanticTaskIdentity:
    """Build a canonical identity from raw inputs.

    ``argv`` is normalized via :func:`normalize_input_bindings` only
    when provided; pass an empty list to skip binding entirely.
    """
    bindings: Tuple[str, ...] = ()
    if argv is not None:
        bindings = normalize_input_bindings(argv)
    return SemanticTaskIdentity(
        capability_id=(capability_id or "").strip(),
        method=normalize_http_method(method),
        target=canonicalize_target(target),
        path=normalize_path(path),
        query_param_names=tuple(sorted({str(n) for n in (query_param_names or ())})),
        auth_context=normalize_auth_context(auth_context),
        purpose=normalize_purpose(purpose),
        input_bindings=bindings,
    )


def identity_from_url(url: str, *, capability_id: str,
                      method: str = "GET",
                      auth_context: Any = "none",
                      purpose: str = "",
                      argv: Optional[Iterable[str]] = None) -> SemanticTaskIdentity:
    """Build an identity directly from a URL."""
    target, path, _qs, names = split_url(url)
    return make_identity(
        capability_id=capability_id,
        method=method,
        target=target,
        path=path,
        query_param_names=names,
        auth_context=auth_context,
        purpose=purpose,
        argv=argv,
    )


# ─── Per-mission ledger ────────────────────────────────────────────────────────

class DuplicateSuppressionReason(str, Enum):
    EXACT = "exact"                       # same key as an active task
    DESCRIPTION_ONLY = "description_only"  # purpose differs but every other component matches
    PATH_NORMALIZED = "path_normalized"  # path differs only in normalization
    QUERY_ORDER = "query_order"          # query params differ only in ordering
    EQUIVALENT_CAPABILITY = "equivalent_capability"  # same operation under different capability
    LEGITIMATE_DISTINCT = "legitimate_distinct"


@dataclass
class TaskRecord:
    """An audited record of one semantic task seen this mission."""

    key: str
    identity: SemanticTaskIdentity
    first_seen_tool: str = ""
    first_seen_command: str = ""
    first_seen_at: float = 0.0
    attempts: int = 0
    last_outcome_class: str = "unknown"
    last_outcome_reason: str = ""
    last_attempt_at: float = 0.0
    history: List[Dict[str, Any]] = field(default_factory=list)
    suppressed_count: int = 0
    suppression_reasons: List[str] = field(default_factory=list)
    status: str = "pending"     # pending | success | negative | failed | duplicate_suppressed


class SemanticTaskLedger:
    """Bounded per-mission ledger of semantic tasks.

    The ledger:
      * holds the canonical identity of every task seen this mission;
      * suppresses duplicates BEFORE queue insertion
        (the planner calls ``register_or_suppress``);
      * preserves HISTORY (every attempt is appended, never deleted);
      * maintains suppression counters for diagnostics;
      * tracks per-key retry budgets based on the typed outcome class.
    """

    # Reuse the existing taxonomy names where they apply; the rest is
    # namespaced under this module to keep the policy table readable.
    _RETRYABLE_FAILURE_CLASSES = {
        "tool_runtime_error",
        "target_timeout",
        "tool_timeout",
        "negative",
        "scanner_no_match",     # scanners that exit non-zero without findings
    }
    # Default per-failure-class retry budget (mirrors task_state.DEFAULT_RETRY_POLICY).
    _RETRY_BUDGETS: Dict[str, int] = {
        "target_response": 0,
        "target_refused": 1,
        "tool_timeout": 2,
        "tool_usage_error": 2,
        "tool_not_installed": 1,
        "tool_runtime_error": 2,
        "blocked": 0,
        "policy_denied": 0,
        "policy_blocked": 0,
        "content_type_mismatch": 1,
        "target_not_found": 1,
        "success": 0,
        "negative": 1,
        "scanner_no_match": 1,
        "abandoned": 0,
        "unknown": 1,
    }

    def __init__(self, max_entries: int = 512) -> None:
        self._records: Dict[str, TaskRecord] = {}
        self._order: List[str] = []
        self.max_entries = max_entries
        # Aggregate counters (read by benchmark_diagnostics).
        self.semantic_tasks_generated = 0
        self.semantic_duplicates_suppressed = 0
        self.exact_duplicates_suppressed = 0
        self.description_only_duplicates = 0
        self.path_normalized_duplicates = 0
        self.query_order_duplicates = 0
        self.equivalent_capability_duplicates = 0
        self.legitimate_distinct = 0
        self.retry_attempts = 0
        self.retries_by_outcome: Dict[str, int] = {}

    # ── Lookup helpers ──────────────────────────────────────────────────────

    def _match_in_records(self, ident: SemanticTaskIdentity,
                          key: str) -> Optional[Tuple[TaskRecord, str]]:
        """Return (record, reason) for an existing record that the given
        identity should be deduplicated against, or None if no match.

        Matches in order:
          1. Exact key (active or completed) — EXACT.
          2. Same (target, path, method, auth, bindings) but purpose differs —
             DESCRIPTION_ONLY.
          3. Same (target, method, auth, capability, bindings) and paths
             differ only in case/trailing-slash — PATH_NORMALIZED.
          4. Same (target, path, method, auth, capability, bindings) and
             query_param_names differ only in ordering — QUERY_ORDER.
          5. Same (target, path, method, auth, bindings) but capability_id
             differs and both are capabilities whose registered
             ``tools`` overlap on at least one shared tool — EQUIVALENT_CAPABILITY.
        """
        rec = self._records.get(key)
        if rec is not None:
            return rec, DuplicateSuppressionReason.EXACT.value

        # Walk the records once; an O(n) sweep is fine for a bounded
        # 512-entry ledger and avoids dragging additional indexes in.
        for existing_key in self._order:
            other = self._records.get(existing_key)
            if other is None:
                continue
            if not _identity_shares_operation(ident, other.identity):
                continue
            reason = _classify_duplicate(ident, other.identity)
            if reason:
                return other, reason
        return None

    def get(self, key: str) -> Optional[TaskRecord]:
        return self._records.get(key)

    def all_records(self) -> List[TaskRecord]:
        return [self._records[k] for k in self._order if k in self._records]

    # ── Public API ──────────────────────────────────────────────────────────

    def register_or_suppress(
        self, ident: SemanticTaskIdentity, *,
        tool: str = "", command: str = "",
        now: float = 0.0,
    ) -> Tuple[TaskRecord, bool, str]:
        """Register a task or, if a semantic duplicate exists, suppress it
        by recording the suppression (history preserved).

        Returns ``(record, is_new, suppression_reason)``. ``is_new`` is
        True only when this is a fresh registration; ``suppression_reason``
        is one of the ``DuplicateSuppressionReason`` values, or the empty
        string when ``is_new`` is True.

        The returned record is ALWAYS the existing record when the
        identity is a duplicate; ``record.first_seen_*`` preserves the
        original creation. ``record.attempts`` is incremented on each
        suppressed duplicate so the benchmark sees the pressure.
        """
        key = ident.key()
        self.semantic_tasks_generated += 1
        match = self._match_in_records(ident, key)
        if match is None:
            # Fresh registration.
            rec = TaskRecord(
                key=key,
                identity=ident,
                first_seen_tool=tool or "",
                first_seen_command=command or "",
                first_seen_at=now or 0.0,
                attempts=0,
                status="pending",
            )
            self._records[key] = rec
            self._order.append(key)
            self.legitimate_distinct += 1
            self._evict_if_needed()
            return rec, True, ""

        rec, reason = match
        rec.suppressed_count += 1
        if reason not in rec.suppression_reasons:
            rec.suppression_reasons.append(reason)
        # Counters
        self.semantic_duplicates_suppressed += 1
        if reason == DuplicateSuppressionReason.EXACT.value:
            self.exact_duplicates_suppressed += 1
        elif reason == DuplicateSuppressionReason.DESCRIPTION_ONLY.value:
            self.description_only_duplicates += 1
        elif reason == DuplicateSuppressionReason.PATH_NORMALIZED.value:
            self.path_normalized_duplicates += 1
        elif reason == DuplicateSuppressionReason.QUERY_ORDER.value:
            self.query_order_duplicates += 1
        elif reason == DuplicateSuppressionReason.EQUIVALENT_CAPABILITY.value:
            self.equivalent_capability_duplicates += 1
        # Mark the record's status as duplicate-suppressed (history-preserving).
        if rec.status not in {"success"}:
            rec.status = "duplicate_suppressed"
        return rec, False, reason

    def record_outcome(self, key: str, *, outcome_class: str,
                      reason: str = "", now: float = 0.0) -> None:
        """Record an attempt outcome for the given task key."""
        rec = self._records.get(key)
        if rec is None:
            return
        rec.attempts += 1
        rec.last_outcome_class = outcome_class or "unknown"
        rec.last_outcome_reason = (reason or "")[:200]
        rec.last_attempt_at = now or 0.0
        rec.history.append({
            "ts": now or 0.0,
            "class": outcome_class or "unknown",
            "reason": (reason or "")[:200],
        })
        # Bound the history per record.
        if len(rec.history) > 8:
            rec.history = rec.history[-8:]
        # Update status by outcome class.
        if outcome_class in {"success", "tool_success", "target_response"}:
            rec.status = "success"
        elif outcome_class in {"blocked", "policy_denied", "policy_blocked",
                               "tool_policy_denied"}:
            rec.status = "failed"
        elif outcome_class == "negative":
            rec.status = "negative"
        elif outcome_class == "duplicate_suppressed":
            rec.status = "duplicate_suppressed"
        elif outcome_class:
            rec.status = "failed"

    def retry_allowed(self, key: str, *, outcome_class: str = "") -> bool:
        """True when the recorded prior outcome permits a retry AND the
        retry budget is not exhausted.

        A retry is only permitted when the failure class is in the
        retryable set; otherwise the planner must adapt (not blindly
        re-execute).
        """
        rec = self._records.get(key)
        if rec is None:
            return True
        budget = self._RETRY_BUDGETS.get(outcome_class or rec.last_outcome_class, 1)
        if rec.attempts >= max(1, int(budget)):
            return False
        # Success / abandoned / policy-blocked are NEVER retryable.
        if rec.last_outcome_class in {
            "success", "tool_success", "target_response", "abandoned",
            "blocked", "policy_denied", "policy_blocked", "tool_policy_denied",
        }:
            return False
        return outcome_class in self._RETRYABLE_FAILURE_CLASSES or budget > 0

    def note_retry(self, outcome_class: str) -> None:
        """Bump the retry telemetry counters."""
        self.retry_attempts += 1
        self.retries_by_outcome[outcome_class or "unknown"] = (
            self.retries_by_outcome.get(outcome_class or "unknown", 0) + 1
        )

    def diagnostics(self) -> Dict[str, Any]:
        """Return the suppression / retry telemetry for the benchmark."""
        return {
            "semantic_tasks_generated": self.semantic_tasks_generated,
            "semantic_duplicates_suppressed": self.semantic_duplicates_suppressed,
            "exact_duplicates_suppressed": self.exact_duplicates_suppressed,
            "description_only_duplicates": self.description_only_duplicates,
            "path_normalized_duplicates": self.path_normalized_duplicates,
            "query_order_duplicates": self.query_order_duplicates,
            "equivalent_capability_duplicates": self.equivalent_capability_duplicates,
            "legitimate_distinct": self.legitimate_distinct,
            "retry_attempts": self.retry_attempts,
            "retries_by_outcome": dict(self.retries_by_outcome),
            "active_records": sum(
                1 for r in self._records.values()
                if r.status not in {"success"}
            ),
            "total_records": len(self._records),
        }

    # ── internals ───────────────────────────────────────────────────────────

    def _evict_if_needed(self) -> None:
        while len(self._records) > self.max_entries:
            # Evict oldest NOT-in-progress record (history stays in audit).
            for k in self._order:
                rec = self._records.get(k)
                if rec and rec.status in {"pending", "negative", "duplicate_suppressed"}:
                    self._records.pop(k, None)
                    self._order.remove(k)
                    break
            else:
                # Hard eviction of the oldest if everything is locked.
                k = self._order.pop(0)
                self._records.pop(k, None)


# ─── Duplicate classification (pure) ──────────────────────────────────────────

def _identity_shares_operation(a: SemanticTaskIdentity,
                                b: SemanticTaskIdentity) -> bool:
    """True when two identities clearly address the same logical operation.

    This is a coarser match than equality; it ignores fields that do NOT
    change what the target receives (purpose, capability_id, exact
    binding ordering).
    """
    if a.method != b.method:
        return False
    if a.target != b.target:
        return False
    if a.path != b.path:
        return False
    if a.query_param_names != b.query_param_names:
        return False
    if a.auth_context != b.auth_context:
        return False
    if a.input_bindings != b.input_bindings:
        return False
    return True


def _classify_duplicate(a: SemanticTaskIdentity,
                        b: SemanticTaskIdentity) -> str:
    """Classify why ``a`` should be deduplicated against existing ``b``.
    Returns one of the ``DuplicateSuppressionReason`` values, or ``""``
    if the identities are not duplicates.
    """
    # Identical on every component → EXACT (handled separately, but kept
    # here for completeness).
    if (a.method == b.method and a.target == b.target and a.path == b.path
            and a.query_param_names == b.query_param_names
            and a.auth_context == b.auth_context
            and a.input_bindings == b.input_bindings
            and a.capability_id == b.capability_id
            and a.purpose == b.purpose):
        return DuplicateSuppressionReason.EXACT.value

    if not _identity_shares_operation(a, b):
        return ""

    # PURPOSE differs but operation is the same → DESCRIPTION_ONLY.
    if a.purpose != b.purpose and a.capability_id == b.capability_id:
        return DuplicateSuppressionReason.DESCRIPTION_ONLY.value

    # PATH differs only in normalization (case, trailing slash, //) → already
    # caught above because normalize_path is idempotent; this branch is
    # reserved for callers that pass raw paths.
    if a.capability_id != b.capability_id and _paths_only_differ_in_normalization(
            a.path, b.path):
        return DuplicateSuppressionReason.PATH_NORMALIZED.value

    # QUERY_PARAM_NAMES differ only in order → already caught by tuple
    # equality because we always sort in ``make_identity``; this branch
    # is reserved for callers that bypass normalization.
    if (sorted(a.query_param_names) == sorted(b.query_param_names)
            and a.query_param_names != b.query_param_names
            and a.capability_id == b.capability_id):
        return DuplicateSuppressionReason.QUERY_ORDER.value

    # Same operation, DIFFERENT capability → EQUIVALENT_CAPABILITY only when
    # the capability ids are listed as capability-equivalent.
    if a.capability_id != b.capability_id and _capabilities_equivalent(
            a.capability_id, b.capability_id):
        return DuplicateSuppressionReason.EQUIVALENT_CAPABILITY.value

    return ""


def _paths_only_differ_in_normalization(a: str, b: str) -> bool:
    return normalize_path(a) == normalize_path(b) and a != b


# Mapping of capability pairs whose tasks collapse to the same operation.
# Built conservatively; the planner will only deduplicate capabilities
# that clearly do the same thing on the same surface. Pairs are stored
# as sorted tuples so the lookup is order-independent.
_EQUIVALENT_CAPABILITY_PAIRS: Set[Tuple[str, str]] = {
    tuple(sorted(["WEB_RECON", "APPLICATION_IDENTIFICATION"])),
    tuple(sorted(["SPA_DISCOVERY", "API_DISCOVERY"])),
    tuple(sorted(["ROUTE_ENUMERATION", "CONTENT_ENUMERATION"])),
}


def _capabilities_equivalent(a: str, b: str) -> bool:
    if not a or not b or a == b:
        return False
    pair = tuple(sorted([a.upper(), b.upper()]))
    return pair in _EQUIVALENT_CAPABILITY_PAIRS


# ─── Free helper: legacy compatibility shim ──────────────────────────────────

def make_legacy_key_compatible(ident: SemanticTaskIdentity) -> str:
    """Return a 24-char key compatible with the legacy
    :meth:`MissionQueue.semantic_key` hash shape, so callers can bridge
    to the new ledger without breaking downstream dedup.

    The returned key is NOT identical to the legacy key for every input
    (the new identity has richer fields) but it is stable for the same
    identity, which is what callers actually need.
    """
    return ident.key()[:24]