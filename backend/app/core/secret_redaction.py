"""Generic deep redaction of SSH credential material.

Canonical helper for scrubbing sshpass credentials from arbitrary nested
payloads (mission state serializations, WebSocket payloads, model prompts,
persistence records). The exec gate's argv-level scrubbing in
``app/services/audit.py`` remains the primary boundary; this module is the
defense-in-depth layer for every downstream sink that carries strings which
may embed an sshpass command (V51 POST-P0 hardening).

V5.1: also redacts retrieved CTF credentials/answers. Tool output carrying
the canonical retrieval phrasing ("The password you are looking for is: X")
is redacted at every serialization boundary (WebSocket, persistence,
reports, mission payloads) while the in-memory mission state keeps the raw
value so the planner's credential handoff and the objective gate can verify
it deterministically.
"""
import re
from typing import Any, Iterable, List, Optional

REDACTED = "***REDACTED***"

# sshpass -p 'X' | -p "X" | -p X | -p=X | -pX | --password 'X' | --password=X
_SSHPASS_SHORT = re.compile(r"(sshpass\s+-p)(?:=|\s*)?(['\"]?)([^\s'\"]+)\2")
_SSHPASS_LONG = re.compile(r"(sshpass\s+--password)(?:=|\s+)(['\"]?)([^\s'\"]+)\2")

# Canonical CTF retrieval phrasing in tool output:
#   "The password you are looking for is: X"
#   "the answer is: X"  |  "the secret you are looking for is: X"  ...
# The "the ... (is|:)" construction is deliberately required so arbitrary
# password-looking strings ("password: abc12345") are never mistaken for a
# retrieved credential.
_RETRIEVAL_PHRASE_RE = re.compile(
    r"the\s+(password|credential|answer|secret|token|key)\s+"
    r"(?:you\s+are\s+looking\s+for\s+)?(?:is\s*[:=]?\s*|[:=]\s*)"
    r"([A-Za-z0-9_\-]{8,64})",
    re.IGNORECASE,
)


def redact_sshpass_argv(argv: list) -> list:
    """Redact credentials in sshpass-style argv token lists.

    Handles ``-p <value>``, ``--password <value>`` and attached ``-p<value>``
    forms. Only applied when the list starts with ``sshpass`` (mirrors the
    exec-gate audit scrubbing; kept here so nested mission payloads carrying
    argv token lists are covered by :func:`deep_redact`).
    """
    if not argv or argv[0] != "sshpass":
        return argv
    out = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("-p", "--password") and i + 1 < len(argv):
            out.append(a)
            out.append(REDACTED)
            i += 2
            continue
        if str(a).startswith("-p") and len(str(a)) > 2 and not str(a).startswith("--"):
            out.append(REDACTED)
            i += 1
            continue
        out.append(a)
        i += 1
    return out


def redact_sshpass_commands(text: str) -> str:
    """Redact sshpass credential material inside a single string.

    Handles single/double quoted, unquoted, attached (``-pSECRET``) and
    ``--password`` forms. Strings without ``sshpass`` are returned unchanged.
    """
    if not isinstance(text, str) or "sshpass" not in text:
        return text
    text = _SSHPASS_SHORT.sub(r"\1 '" + REDACTED + "'", text)
    return _SSHPASS_LONG.sub(r"\1 '" + REDACTED + "'", text)


def deep_redact(obj: Any) -> Any:
    """Recursively redact sshpass credential material in nested payloads.

    Walks dicts, lists, tuples and sets (order/structure preserved) and
    redacts every string. All other primitives pass through untouched.
    """
    if isinstance(obj, str):
        return redact_sshpass_commands(obj)
    if isinstance(obj, dict):
        return {k: deep_redact(v) for k, v in obj.items()}
    if isinstance(obj, list):
        if obj and obj[0] == "sshpass":
            return redact_sshpass_argv(obj)
        return [deep_redact(v) for v in obj]
    if isinstance(obj, tuple):
        return tuple(deep_redact(v) for v in obj)
    if isinstance(obj, set):
        return {deep_redact(v) for v in obj}
    return obj


def _credential_values_from(obj: Any) -> List[str]:
    """Collect known retrieved credential values from a nested payload.

    Reads ``credential_results[].value`` and ``validation_results[].value``
    entries plus any flag tokens already captured, so the redactor can scrub
    bare tokens that appear without their retrieval phrasing (e.g. inside
    argv lists or LLM-written evidence facts).
    """
    values: List[str] = []
    if isinstance(obj, dict):
        if obj.get("type") in ("credential_retrieved", "answer_retrieved") \
                and isinstance(obj.get("value"), str):
            values.append(obj["value"])
        if obj.get("type") == "validation_result" and isinstance(obj.get("value"), str):
            values.append(obj["value"])
        if isinstance(obj.get("flags_captured"), list):
            values.extend(v for v in obj["flags_captured"] if isinstance(v, str))
        for v in obj.values():
            values.extend(_credential_values_from(v))
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            values.extend(_credential_values_from(v))
    return values


def redact_known_values(text: str, values: Iterable[str]) -> str:
    """Replace exact occurrences of known credential values in a string.

    Matching is case-insensitive: observers/models may normalize secrets
    (e.g. lowercase) while the authoritative captured value keeps its exact
    case, so the raw value would otherwise survive redaction."""
    if not isinstance(text, str) or not values:
        return text
    lowered = text.lower()
    for v in values:
        if not v:
            continue
        needle = v.lower()
        idx = lowered.find(needle)
        if idx < 0:
            continue
        text = text[:idx] + REDACTED + text[idx + len(v):]
        lowered = text.lower()
    return text


def redact_retrieved_credentials(text: str) -> str:
    """Redact CTF credential/answer values that follow the canonical
    retrieval phrasing inside a string. The phrase itself is kept."""
    if not isinstance(text, str) or not _RETRIEVAL_PHRASE_RE.search(text):
        return text
    return _RETRIEVAL_PHRASE_RE.sub(r"the \1 you are looking for is: " + REDACTED, text)


def redact_mission_payload(obj: Any) -> Any:
    """Deep-redact a serialized mission payload: sshpass commands AND
    retrieved CTF credentials (phrase-based + known-value based)."""
    known = _credential_values_from(obj)
    return _redact_payload(obj, known)


def _redact_payload(obj: Any, known: Iterable[str]) -> Any:
    if isinstance(obj, str):
        text = redact_sshpass_commands(obj)
        text = redact_retrieved_credentials(text)
        return redact_known_values(text, known)
    if isinstance(obj, dict):
        return {k: _redact_payload(v, known) for k, v in obj.items()}
    if isinstance(obj, list):
        if obj and obj[0] == "sshpass":
            return redact_sshpass_argv(obj)
        return [_redact_payload(v, known) for v in obj]
    if isinstance(obj, tuple):
        return tuple(_redact_payload(v, known) for v in obj)
    if isinstance(obj, set):
        return {_redact_payload(v, known) for v in obj}
    return obj