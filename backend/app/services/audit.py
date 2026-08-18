import json
import logging
from datetime import datetime
from app.db.session import SessionLocal
from app.db import models

_logger = logging.getLogger(__name__)

def log_action(username: str, action: str, target: str = None, command: str = None, status: str = "success"):
    try:
        db = SessionLocal()
        entry = models.AuditLog(
            username=username,
            action=action,
            target=target,
            command=command,
            status=status,
        )
        db.add(entry)
        db.commit()
        db.close()
    except Exception as _e:
        _logger.error("Audit log failed for user=%s action=%s: %s", username, action, _e)

def audit_event(username: str, action: str, details: dict):
    """Structured security audit event.

    Never pass passwords, API keys, JWTs, or tokens in ``details`` —
    the exec gate scrubs argv before calling this.
    """
    try:
        redacted = dict(details)
        argv = redacted.get("argv")
        if isinstance(argv, (list, tuple)):
            argv = _redact_sshpass_password(argv)
            redacted["argv"] = [_redact_arg(a) for a in argv]
        db = SessionLocal()
        entry = models.AuditLog(
            username=username,
            action=action,
            target=redacted.get("target", ""),
            command=json.dumps(redacted, default=str)[:4000],
            status=redacted.get("decision", "allow"),
        )
        db.add(entry)
        db.commit()
        db.close()
    except Exception as _e:
        _logger.error("Audit event failed for user=%s action=%s: %s", username, action, _e)

_SECRET_HINTS = ("password", "passwd", "apikey", "api_key", "token", "secret", "key", "credential", "hash")

def _redact_sshpass_password(argv) -> list:
    """Never persist sshpass -p <password> values in the audit log."""
    if not argv or str(argv[0]).lower() != "sshpass":
        return argv
    out = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("-p", "--password") and i + 1 < len(argv):
            out.append(a)
            out.append("***REDACTED***")
            i += 2
            continue
        if str(a).startswith("-p") and len(str(a)) > 2 and not str(a).startswith("--"):
            out.append("***REDACTED***")
            i += 1
            continue
        out.append(a)
        i += 1
    return out


def _redact_arg(arg: str) -> str:
    lowered = arg.lower()
    if any(hint in lowered for hint in _SECRET_HINTS) and len(arg) > 4:
        return arg[:2] + "***REDACTED***"
    return arg
