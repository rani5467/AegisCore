"""P41 — Typed skill manifests.

A skill manifest declares:

* its identity (id, version),
* the capability class (so the gate knows what category it falls under),
* its typed argument schema (each argument is name + type + required
  flag + description; arguments may NOT be free-form shell text),
* the declared network/file/process surface,
* the interpreter it runs under (locked, single allowed entry point).

The manifest is JSON and lives next to the skill.  The runner refuses
to execute any skill whose manifest is missing, malformed, or whose
declared capability class is not approved for the active target scope.

``SKILL.md`` / ``scripts/agent.py`` style skills are auto-wrapped by
the loader — no hand-authored YAML is required to upgrade existing
content.  The wrap is heuristic but conservative: a skill is only
promoted to "executable" when its declared capability class matches a
known category and no ``interpreter`` / ``shell`` arguments are
declared.
"""

from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

SKILLS_BASE = os.path.join(os.path.dirname(__file__), "..", "skills")

# Capability classes allowed for skill execution.  Each class maps to
# the existing ``TOOL_CATEGORIES`` so the security gate can apply the
# same policies it uses for ordinary tools.
SKILL_CAPABILITY_CLASSES = frozenset({
    "recon",
    "web",
    "exploit",
    "post-exploit",
    "forensics",
    "osint",
    "passive",
})

# Categories of arguments the runner will refuse outright.
_FORBIDDEN_ARG_TYPES = frozenset({
    "shell", "interpreter", "raw_command", "free_text",
})


@dataclass(frozen=True)
class SkillArgument:
    name: str
    type: str                  # "string" | "int" | "url" | "host" | "path"
    required: bool = False
    description: str = ""
    default: Any = None


@dataclass(frozen=True)
class SkillManifest:
    skill_id: str
    version: str = "1.0"
    name: str = ""
    description: str = ""
    capability_class: str = "recon"
    interpreter: str = "python3"
    entry_point: str = ""
    arguments: tuple = ()
    network: bool = False
    filesystem: bool = False
    process_spawn: bool = False
    # Provenance metadata recorded on every execution.
    provenance: str = "skill_manifest_v1"
    # When True, the skill may only run as a typed argv ExecRequest;
    # never as arbitrary shell text.
    typed_only: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "skill_id": self.skill_id,
            "version": self.version,
            "name": self.name,
            "description": self.description,
            "capability_class": self.capability_class,
            "interpreter": self.interpreter,
            "entry_point": self.entry_point,
            "arguments": [
                {"name": a.name, "type": a.type, "required": a.required,
                 "description": a.description, "default": a.default}
                for a in self.arguments
            ],
            "network": self.network,
            "filesystem": self.filesystem,
            "process_spawn": self.process_spawn,
            "provenance": self.provenance,
            "typed_only": self.typed_only,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SkillManifest":
        args = tuple(SkillArgument(
            name=a["name"], type=a.get("type", "string"),
            required=bool(a.get("required", False)),
            description=a.get("description", ""),
            default=a.get("default"),
        ) for a in data.get("arguments", []) if "name" in a)
        return cls(
            skill_id=data["skill_id"],
            version=str(data.get("version", "1.0")),
            name=data.get("name", ""),
            description=data.get("description", ""),
            capability_class=str(data.get("capability_class", "recon")),
            interpreter=str(data.get("interpreter", "python3")),
            entry_point=data.get("entry_point", ""),
            arguments=args,
            network=bool(data.get("network", False)),
            filesystem=bool(data.get("filesystem", False)),
            process_spawn=bool(data.get("process_spawn", False)),
            typed_only=bool(data.get("typed_only", True)),
        )


# Argument-type allowlist for typed-only skills.
ALLOWED_ARG_TYPES = frozenset({
    "string", "int", "url", "host", "path", "flag",
})


def validate_manifest(manifest: SkillManifest) -> List[str]:
    """Return a list of validation errors (empty list == valid)."""
    errs: List[str] = []
    if not manifest.skill_id:
        errs.append("skill_id is required")
    if manifest.capability_class not in SKILL_CAPABILITY_CLASSES:
        errs.append(
            f"capability_class {manifest.capability_class!r} not in "
            f"approved set {sorted(SKILL_CAPABILITY_CLASSES)}")
    if manifest.interpreter != "python3":
        errs.append(
            f"interpreter {manifest.interpreter!r} not approved; "
            "must be 'python3'")
    if not manifest.entry_point:
        errs.append("entry_point is required")
    if manifest.typed_only is False:
        errs.append("typed_only must be True — skills may never run as "
                    "free-form shell text")
    seen = set()
    for arg in manifest.arguments:
        if arg.name in seen:
            errs.append(f"duplicate argument name: {arg.name!r}")
        seen.add(arg.name)
        if arg.type in _FORBIDDEN_ARG_TYPES:
            errs.append(
                f"argument {arg.name!r} uses forbidden type {arg.type!r}")
        elif arg.type not in ALLOWED_ARG_TYPES:
            errs.append(
                f"argument {arg.name!r} has unknown type {arg.type!r}")
    return errs


def coerce_argument(arg: SkillArgument, raw: Any) -> Any:
    """Coerce a user-supplied value into the declared type.  Raises
    ``ValueError`` on type-mismatch."""
    if raw is None:
        if arg.required:
            raise ValueError(f"required argument {arg.name!r} missing")
        return arg.default
    if arg.type == "int":
        return int(raw)
    if arg.type in ("url", "host", "path", "string", "flag"):
        s = str(raw)
        if not s and arg.required:
            raise ValueError(f"required argument {arg.name!r} cannot be empty")
        # Type-specific sanity:
        if arg.type == "url" and not re.match(r"^https?://", s):
            raise ValueError(f"argument {arg.name!r} must be a URL")
        return s
    raise ValueError(f"unsupported argument type: {arg.type}")


def build_typed_argv(manifest: SkillManifest, args: Dict[str, Any]) -> List[str]:
    """Build a typed argv list for the skill.  Raises ``ValueError``
    on missing required arguments or type errors.  The returned argv
    ALWAYS starts with the approved interpreter (``python3``) followed
    by the manifest's ``entry_point`` — never free-form shell text."""
    errs = validate_manifest(manifest)
    if errs:
        raise ValueError(f"manifest invalid: {errs}")
    argv = [manifest.interpreter, manifest.entry_point]
    seen = set()
    for arg in manifest.arguments:
        seen.add(arg.name)
        value = coerce_argument(arg, args.get(arg.name, arg.default))
        if value is None:
            continue
        argv.extend([f"--{arg.name}", str(value)])
    # Reject unexpected extras.
    for extra in args:
        if extra not in seen:
            raise ValueError(f"unexpected argument: {extra!r}")
    return argv