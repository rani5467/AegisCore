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

# Embedded remote sudo password patterns:
#   echo 'X' | sudo -S ... | printf "X\n" | sudo -S ... | sudo -S ... <<< 'X'
_SUDO_PIPE_SINGLE = re.compile(
    r"(\b(?:echo|printf)(?:\s+-[neE]+)*\s+)'([^'\n]+)'(\s*\|\s*(?:/(?:usr/)?bin/)?sudo\b)"
)
_SUDO_PIPE_DOUBLE = re.compile(
    r'(\b(?:echo|printf)(?:\s+-[neE]+)*\s+)"([^"\n]+)"(\s*\|\s*(?:/(?:usr/)?bin/)?sudo\b)'
)
_SUDO_PIPE_UNQUOTED = re.compile(
    r"(\b(?:echo|printf)(?:\s+-[neE]+)*\s+)([^\s'\"|;&\n]+)(\s*\|\s*(?:/(?:usr/)?bin/)?sudo\b)"
)
_SUDO_HERESTRING_SINGLE = re.compile(
    r"(\b(?:/(?:usr/)?bin/)?sudo\b[^\n|;&]*?<<<\s*)'([^'\n]+)'"
)
_SUDO_HERESTRING_DOUBLE = re.compile(
    r'(\b(?:/(?:usr/)?bin/)?sudo\b[^\n|;&]*?<<<\s*)"([^"\n]+)"'
)
_SUDO_HERESTRING_UNQUOTED = re.compile(
    r"(\b(?:/(?:usr/)?bin/)?sudo\b[^\n|;&]*?<<<\s*)([^\s'\"|;&\n]+)"
)

# Environment variable assignments containing credentials
_ENV_CRED_RE = re.compile(
    r"([A-Za-z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|AUTH_KEY|PRIVATE_KEY)[A-Za-z0-9_]*\s*=\s*)(['\"]?)([^\'\"\s\n;&|]+)\2",
    re.IGNORECASE,
)

# Command-line flags carrying credentials (e.g. --password 'x', --token 'y')
_CMD_FLAG_CRED_RE = re.compile(
    r"(--(?:password|passwd|secret|token|api-key|auth-token|private-key))(?:\s+|=)(['\"]?)([^\'\"\s;&|]+)\2",
    re.IGNORECASE,
)

# Standard JWT tokens (header.payload.signature) and PEM private key blocks
_JWT_TOKEN_RE = re.compile(
    r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
)
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----"
)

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


# Password hashes (MD5, SHA1, SHA256, etc.) labeled or recovered
_PASSWORD_HASH_RE = re.compile(
    r"(\b(?:password\s+hash|hash|md5|sha256|sha1|sha512)\b[^\n:=]{0,60}?(?:[:=]|\s)\s*)([a-f0-9]{32,128})",
    re.IGNORECASE,
)

# JSON / Key-value names for credentials
_CRED_KEY_NAMES = (
    r"password|passwd|password_hash|hashed_password|admin_password|user_password|"
    r"secret|client_secret|admin_secret|token|access_token|refresh_token|"
    r"session_token|sessiontoken|bearer_token|bearertoken|id_token|idtoken|"
    r"continue_code|continuecode|totp_secret|totpsecret|"
    r"api_key|api-key|auth_token|auth-token|private_key"
)

# A sensitive key pattern, e.g. data.password, user.password, authentication.token, or bare password
# Negative lookahead/behind ensures identifier boundaries (so password_policy is not matched)
_SENSITIVE_KEY_RE_STR = (
    r"(?<![A-Za-z0-9_])"
    r"(?:[A-Za-z0-9_.-]+\.)?"
    r"(?:" + _CRED_KEY_NAMES + r")"
    r"(?![A-Za-z0-9_])"
)

# JSON fields carrying credentials/passwords with quoted values, e.g.:
# {"password": "xyz"}  {"data.password": "0192023a..."}  {\"password\": \"xyz\"}
_JSON_QUOTED_VAL_RE = re.compile(
    r'((?:\\?[\'"])?' + _SENSITIVE_KEY_RE_STR + r'(?:\\?[\'"])?\s*[:=]\s*)'
    r'(\\?[\'"])(?:(?!\2)[^\\]|\\.)*\2',
    re.IGNORECASE,
)

# Key-value pairs with unquoted values, e.g. data.password: 0192023a... or password: secret
_KV_UNQUOTED_VAL_RE = re.compile(
    r'((?:\\?[\'"])?' + _SENSITIVE_KEY_RE_STR + r'(?:\\?[\'"])?\s*[:=]\s*)'
    r'(?![\\\'"])([^\s\n,;}{]{3,128})',
    re.IGNORECASE,
)

# Markdown table cells: | data.password | 0192023a... |  | password | secret |
_TABLE_KEY_PATTERN = (
    r"(?:[A-Za-z0-9_.-]+[\s._/-])?"
    r"(?:password(?:\s+hash)?|passwd|password_hash|hashed_password|admin_password|user_password|"
    r"secret|client_secret|admin_secret|token|access_token|refresh_token|"
    r"session_token|sessiontoken|bearer_token|bearertoken|id_token|idtoken|"
    r"continue_code|continuecode|totp_secret|totpsecret|"
    r"api_key|api-key|auth_token|auth-token|private_key)"
)
_TABLE_CRED_RE = re.compile(
    r'(\|\s*' + _TABLE_KEY_PATTERN + r'\s*\|\s*)'
    r'([^|\r\n]+?)'
    r'(\s*\|)',
    re.IGNORECASE,
)

# Narrative password disclosures: "admin password recovered from ...: xyz", "admin password: xyz", "the password is xyz", "Retrieved password xyz"
_NARRATIVE_PASSWORD_RE = re.compile(
    r"((?:admin|administrator|user|account|extracted|recovered|retrieved|found)?\s*"
    r"(?:password(?:\s+hash)?|passwd|credential|secret)\s*"
    r"(?:(?:recovered|extracted|found|obtained|retrieved)(?:\s+(?:from|for|in)\s+[^\n:]{1,50})?\s*)?"
    r"(?:is|was|[:=]|\s)\s*)"
    r"((?!(?:policy|reset|strength|rules|complexity|field|input|form|check|validation|generator|manager|length|change|hashes|hash|protection|requirements|is|was)\b)[^\s\n,;\"'<>]{3,128})",
    re.IGNORECASE,
)
_ADMIN_PASSWORD_RE = re.compile(
    r"((?:admin|root|administrator)\s+password\s*[:=]\s*)([^\s\n,;\"'<>]{3,128})",
    re.IGNORECASE,
)


def is_sensitive_key(key: Any) -> bool:
    """Check if a dictionary/object key represents a credential or secret."""
    if not isinstance(key, str):
        return False
    k = key.lower().strip()
    # Check for safe substrings that indicate non-credential configuration or metadata
    if any(safe in k for safe in ("policy", "reset", "url", "endpoint", "field", "rule", "label", "algorithm", "type", "name")):
        return False
    # Check compound keys like data.password, user.password, authentication.token
    parts = re.split(r"[._/]", k)
    last_part = parts[-1] if parts else k

    sensitive_exact = {
        "password", "passwd", "password_hash", "hashed_password",
        "admin_password", "user_password", "secret", "admin_secret",
        "client_secret", "token", "access_token", "refresh_token",
        "session_token", "sessiontoken", "bearer_token", "bearertoken",
        "id_token", "idtoken", "continue_code", "continuecode",
        "totp_secret", "totpsecret",
        "api_key", "api-key", "auth_token", "auth-token", "private_key",
        "privatekey", "secret_key", "secretkey"
    }
    if last_part in sensitive_exact or k in sensitive_exact:
        return True
    if any(k.endswith(suffix) for suffix in ("_password", "_passwd", "_secret", "_private_key", "_api_key", "_token", "_code")):
        if not any(k.endswith(nonsens) for nonsens in ("_status_code", "_http_code", "_return_code", "_exit_code", "_error_code")):
            return True
    return False


def redact_environment_credentials(text: str) -> str:
    """Scrub environment variable assignments carrying secrets."""
    if not isinstance(text, str):
        return text
    return _ENV_CRED_RE.sub(r"\1'" + REDACTED + "'", text)


def redact_command_credentials(text: str) -> str:
    """Scrub CLI command flags carrying secrets."""
    if not isinstance(text, str):
        return text
    return _CMD_FLAG_CRED_RE.sub(r"\1 '" + REDACTED + "'", text)


def redact_jwt_and_keys(text: str) -> str:
    """Scrub raw JWT tokens and PEM private keys."""
    if not isinstance(text, str):
        return text
    text = _JWT_TOKEN_RE.sub(REDACTED, text)
    return _PRIVATE_KEY_RE.sub(REDACTED, text)


def redact_json_credentials(text: str) -> str:
    """Scrub JSON key-value pairs carrying credential material."""
    if not isinstance(text, str):
        return text
    text = _JSON_QUOTED_VAL_RE.sub(r"\1\2" + REDACTED + r"\2", text)
    text = _KV_UNQUOTED_VAL_RE.sub(r"\1" + REDACTED, text)
    return text


def redact_table_credentials(text: str) -> str:
    """Scrub Markdown table cells carrying credential material."""
    if not isinstance(text, str) or "|" not in text:
        return text
    return _TABLE_CRED_RE.sub(r"\1" + REDACTED + r"\3", text)


def redact_narrative_credentials(text: str) -> str:
    """Scrub narrative text carrying explicit password or hash disclosures."""
    if not isinstance(text, str):
        return text
    text = _PASSWORD_HASH_RE.sub(r"\1" + REDACTED, text)
    text = _NARRATIVE_PASSWORD_RE.sub(r"\1" + REDACTED, text)
    text = _ADMIN_PASSWORD_RE.sub(r"\1" + REDACTED, text)
    return text


def redact_password_hashes(text: str) -> str:
    """Scrub explicit password hashes labeled in evidence facts or tool output."""
    if not isinstance(text, str):
        return text
    return _PASSWORD_HASH_RE.sub(r"\1" + REDACTED, text)


def redact_all_credentials(text: str) -> str:
    """Apply exhaustive credential scrubbing across all known secret shapes."""
    if not isinstance(text, str):
        return text
    text = redact_sshpass_commands(text)
    text = redact_sudo_commands(text)
    text = redact_environment_credentials(text)
    text = redact_command_credentials(text)
    text = redact_jwt_and_keys(text)
    text = redact_json_credentials(text)
    text = redact_table_credentials(text)
    text = redact_narrative_credentials(text)
    text = redact_password_hashes(text)
    text = redact_retrieved_credentials(text)
    return text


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


def redact_sudo_commands(text: str) -> str:
    """Redact inline sudo password pipes/here-strings inside a command string."""
    if not isinstance(text, str) or "sudo" not in text:
        return text
    text = _SUDO_PIPE_SINGLE.sub(r"\1'" + REDACTED + r"'\3", text)
    text = _SUDO_PIPE_DOUBLE.sub(r"\1'" + REDACTED + r"'\3", text)
    text = _SUDO_PIPE_UNQUOTED.sub(r"\1'" + REDACTED + r"'\3", text)
    text = _SUDO_HERESTRING_SINGLE.sub(r"\1'" + REDACTED + "'", text)
    text = _SUDO_HERESTRING_DOUBLE.sub(r"\1'" + REDACTED + "'", text)
    return _SUDO_HERESTRING_UNQUOTED.sub(r"\1'" + REDACTED + "'", text)


def deep_redact(obj: Any) -> Any:
    """Recursively redact credential material in nested payloads.

    Walks dicts, lists, tuples and sets (order/structure preserved) and
    redacts every string and sensitive dictionary value.
    All other primitives pass through untouched.
    """
    if isinstance(obj, str):
        return redact_all_credentials(obj)
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if is_sensitive_key(k):
                if isinstance(v, (str, int, float, bool, bytes)):
                    out[k] = REDACTED
                elif v is None:
                    out[k] = None
                else:
                    out[k] = deep_redact(v)
            else:
                out[k] = deep_redact(v)
        return out
    if isinstance(obj, list):
        if obj and obj[0] == "sshpass":
            return redact_sshpass_argv(obj)
        return [deep_redact(v) for v in obj]
    if isinstance(obj, tuple):
        return tuple(deep_redact(v) for v in obj)
    if isinstance(obj, set):
        return {deep_redact(v) for v in obj}
    # Non-JSON-serialisable in-memory objects (e.g. admission ledgers).
    # Convert via to_dict() / __dict__ when available so the WS frame
    # survives. If neither exists, drop the field with an empty
    # placeholder.
    to_dict = getattr(obj, "to_dict", None)
    if callable(to_dict):
        try:
            return deep_redact(to_dict())
        except Exception:
            pass
    dunder_dict = getattr(obj, "__dict__", None)
    if isinstance(dunder_dict, dict):
        try:
            return deep_redact({k: v for k, v in dunder_dict.items()
                                 if not k.startswith("_")})
        except Exception:
            pass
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
        text = redact_all_credentials(obj)
        return redact_known_values(text, known)
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if is_sensitive_key(k):
                if isinstance(v, (str, int, float, bool, bytes)):
                    out[k] = REDACTED
                elif v is None:
                    out[k] = None
                else:
                    out[k] = _redact_payload(v, known)
            else:
                out[k] = _redact_payload(v, known)
        return out
    if isinstance(obj, list):
        if obj and obj[0] == "sshpass":
            return redact_sshpass_argv(obj)
        return [_redact_payload(v, known) for v in obj]
    if isinstance(obj, tuple):
        return tuple(_redact_payload(v, known) for v in obj)
    if isinstance(obj, set):
        return {_redact_payload(v, known) for v in obj}
    return obj