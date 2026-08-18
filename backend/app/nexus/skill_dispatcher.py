import os
import re
import sys
import logging
from typing import Dict, List, Optional

logger = logging.getLogger("nexus.skill_dispatcher")

SKILLS_BASE = os.path.join(os.path.dirname(__file__), "..", "skills")

SCRIPT_CACHE: Dict[str, dict] = None

def _discover_scripts():
    global SCRIPT_CACHE
    if SCRIPT_CACHE is not None:
        return SCRIPT_CACHE

    SCRIPT_CACHE = {}
    skills_dir = os.path.abspath(SKILLS_BASE)
    if not os.path.isdir(skills_dir):
        return SCRIPT_CACHE

    # Top-level scripts
    for f in os.listdir(skills_dir):
        if f.endswith(".py") and f != "__init__.py":
            path = os.path.join(skills_dir, f)
            name = f.replace(".py", "").replace("_", " ").title()
            SCRIPT_CACHE[f"top:{f}"] = {
                "name": name,
                "path": path,
                "type": "top",
                "description": _extract_docstring(path, name),
                "target_style": _detect_target_style(path),
                "keywords": name.lower().split(),
            }

    # Directory-based scripts/agent.py and scripts/process.py
    for root, dirs, files in os.walk(skills_dir):
        if "SKILL.md" in files:
            skill_name = os.path.basename(root).replace("-", " ").title()
            for script_file in ("scripts/agent.py", "scripts/process.py"):
                script_path = os.path.join(root, script_file)
                if os.path.isfile(script_path):
                    key = f"dir:{skill_name}:{script_file}"
                    SCRIPT_CACHE[key] = {
                        "name": skill_name,
                        "path": script_path,
                        "type": "dir",
                        "description": _extract_docstring(script_path, skill_name),
                        "target_style": _detect_target_style(script_path),
                        "keywords": skill_name.lower().split(),
                    }

    logger.info(f"Discovered {len(SCRIPT_CACHE)} skill scripts")
    return SCRIPT_CACHE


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


def build_command(script: dict, target: str = None) -> str:
    path = script["path"]
    # Quote path if it contains spaces
    if " " in path:
        path = f'"{path}"'
    if script["target_style"] == "argparse":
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
