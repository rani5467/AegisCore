import os
import re
import sys
import logging
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Any

logger = logging.getLogger("nexus.skill_dispatcher")


def _get_skills_base() -> str:
    return (
        os.environ.get("AEGISCORE_SKILLS_BASE")
        or os.environ.get("HEXSTRIKE_SKILLS_BASE")
        or os.path.join(os.path.dirname(__file__), "..", "skills")
    )


@dataclass
class SkillMatch:
    skill_id: str
    name: str
    entry_point: str
    capability_class: str = "recon"
    description: str = ""
    target_style: str = "positional"
    keywords: List[str] = field(default_factory=list)
    manifest: Optional[Any] = None


def _discover_scripts():
    skills_base = _get_skills_base()
    skills_dir = os.path.abspath(skills_base)
    cache = {}
    if not os.path.isdir(skills_dir):
        return cache

    # Top-level scripts
    for f in os.listdir(skills_dir):
        if f.endswith(".py") and f != "__init__.py":
            path = os.path.join(skills_dir, f)
            name = f.replace(".py", "").replace("_", " ").title()
            cache[f"top:{f}"] = {
                "name": name,
                "path": path,
                "type": "top",
                "description": _extract_docstring(path, name),
                "target_style": _detect_target_style(path),
                "keywords": name.lower().split(),
                "capability_class": _infer_capability_class(name, path),
            }

    # Directory-based scripts/agent.py and scripts/process.py
    for root, dirs, files in os.walk(skills_dir):
        if "SKILL.md" in files:
            skill_name = os.path.basename(root).replace("-", " ").title()
            for script_file in ("scripts/agent.py", "scripts/process.py"):
                script_path = os.path.join(root, script_file)
                if os.path.isfile(script_path):
                    key = f"dir:{skill_name}:{script_file}"
                    cache[key] = {
                        "name": skill_name,
                        "path": script_path,
                        "type": "dir",
                        "description": _extract_docstring(script_path, skill_name),
                        "target_style": _detect_target_style(script_path),
                        "keywords": skill_name.lower().split(),
                        "capability_class": _infer_capability_class(skill_name, script_path),
                    }

    logger.info(f"Discovered {len(cache)} skill scripts")
    return cache


def _infer_capability_class(name: str, path: str) -> str:
    n_low = (name + " " + path).lower()
    if "web" in n_low or "xss" in n_low or "sqli" in n_low or "http" in n_low:
        return "web"
    if "exploit" in n_low:
        return "exploit"
    if "post" in n_low or "priv" in n_low:
        return "post-exploit"
    if "forensic" in n_low:
        return "forensics"
    if "osint" in n_low:
        return "osint"
    if "passive" in n_low:
        return "passive"
    return "recon"


def _extract_docstring(path: str, fallback: str) -> str:
    try:
        with open(path, "r", encoding="utf-8") as f:
            content = f.read()
        match = re.search(r'"""(.*?)"""', content, re.DOTALL)
        if match:
            return match.group(1).strip().split("\n")[0][:200]
    except Exception:
        pass
    return fallback


def _detect_target_style(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8") as f:
            content = f.read()
        if "--target" in content or "target" in content.lower()[:2000]:
            return "argparse"
        if len(sys.argv) > 1 or "sys.argv" in content:
            return "positional"
    except Exception:
        pass
    return "positional"


def find_matching_scripts(goal: str, target: str = None, max_results: int = 5) -> List[dict]:
    scripts = _discover_scripts()
    goal_lower = goal.lower()
    scored = []

    for key, s in scripts.items():
        score = 0
        for kw in s["keywords"]:
            if kw in goal_lower:
                score += 10
        if target and target in goal_lower:
            score += 5
        if s["type"] == "dir":
            score += 2
        if score > 0:
            scored.append((score, s))

    scored.sort(key=lambda x: x[0], reverse=True)
    return [s for _, s in scored[:max_results]]


def find_matching_skills(goal: str, target: str = None, max_results: int = 5) -> List[SkillMatch]:
    scripts = _discover_scripts()
    goal_lower = goal.lower()
    scored = []

    for key, s in scripts.items():
        score = 0
        for kw in s["keywords"]:
            if kw in goal_lower:
                score += 10
        if target and target in goal_lower:
            score += 5
        if s["type"] == "dir":
            score += 2
        if "recon" in goal_lower and s["capability_class"] == "recon":
            score += 5
        if score > 0 or not goal_lower:
            scored.append((score, s))

    scored.sort(key=lambda x: x[0], reverse=True)
    results = []
    for _, s in scored[:max_results]:
        results.append(
            SkillMatch(
                skill_id=f"skill.{s['name'].lower().replace(' ', '_')}",
                name=s["name"],
                entry_point=s["path"],
                capability_class=s.get("capability_class", "recon"),
                description=s["description"],
                target_style=s["target_style"],
                keywords=s["keywords"],
            )
        )
    return results


def make_typed_execution_request(match: SkillMatch, target: str = "", arguments: Optional[dict] = None) -> Any:
    from app.nexus.skill_manifest import SkillManifest, SkillArgument
    from app.nexus.skill_runner import SkillExecutionRequest

    manifest = match.manifest
    if manifest is None:
        args = []
        if target:
            args.append(SkillArgument(name="target", type="host", required=False))
        manifest = SkillManifest(
            skill_id=match.skill_id,
            name=match.name,
            description=match.description,
            capability_class=match.capability_class,
            interpreter="python3",
            entry_point=match.entry_point,
            arguments=tuple(args),
        )
    return SkillExecutionRequest(manifest=manifest, arguments=arguments or {}, target=target)


def build_command(script: dict, target: str = None) -> str:
    path = script["path"]
    if " " in path:
        path = f'"{path}"'
    if script.get("target_style") == "argparse":
        cmd = f"python3 {path}"
        if target:
            cmd += f" --target {target}"
    else:
        cmd = f"python3 {path}"
        if target:
            cmd += f" {target}"
    return cmd


def get_script_suggestions(goal: str, target: str = None) -> str:
    matches = find_matching_scripts(goal, target)
    if not matches:
        return ""

    lines = ["\n## Available Skill Scripts (prefer these over raw commands):"]
    for s in matches:
        cmd = build_command(s, target or "<target>")
        lines.append(f"- [{s['name']}] {s['description'][:120]}")
        lines.append(f"  Command: `{cmd}`")
    return "\n".join(lines)
