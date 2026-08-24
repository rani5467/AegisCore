import os
import yaml
import re
import shutil
import logging
from typing import List, Dict, Optional
from app.core import config

logger = logging.getLogger("nexus.skills")

class SkillMetadata:
    def __init__(self, name: str, description: str, domain: str, subdomain: str, tags: List[str], path: str):
        self.name = name
        self.description = description
        self.domain = domain
        self.subdomain = subdomain
        self.tags = tags
        self.path = path

class SkillsLoader:
    def __init__(self, skills_dir: str = os.path.join(os.path.dirname(__file__), "../skills")):
        self.skills_dir = skills_dir
        self.skills: Dict[str, SkillMetadata] = {}
        self.verify_environment_dependencies()
        self.load_skills()

    def verify_environment_dependencies(self):
        """Pre-flight check for required system binaries."""
        if not shutil.which("searchsploit"):
            logger.warning(
                "[WARN] 'searchsploit' binary not detected in system PATH. "
                "The exploit_matcher module will operate in degraded fallback mode."
            )
        else:
            logger.info("[INFO] Operational dependency check passed: 'searchsploit' detected.")

    def load_skills(self):
        """Scans the skills directory and parses SKILL.md files."""
        if not os.path.exists(self.skills_dir):
            os.makedirs(self.skills_dir, exist_ok=True)
            return

        for root, dirs, files in os.walk(self.skills_dir):
            if "SKILL.md" in files:
                skill_path = os.path.join(root, "SKILL.md")
                metadata = self._parse_skill_file(skill_path)
                if metadata:
                    self.skills[metadata.name] = metadata

    def _parse_skill_file(self, file_path: str) -> Optional[SkillMetadata]:
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                content = f.read()
                
            # Extract YAML frontmatter
            match = re.match(r'^---\s*\n(.*?)\n---\s*\n', content, re.DOTALL)
            if not match:
                return None
            
            data = yaml.safe_load(match.group(1))
            return SkillMetadata(
                name=data.get('name', os.path.basename(os.path.dirname(file_path))),
                description=data.get('description', ''),
                domain=data.get('domain', 'unknown'),
                subdomain=data.get('subdomain', 'unknown'),
                tags=data.get('tags', []),
                path=os.path.dirname(file_path)
            )
        except Exception as e:
            logger.error(f"Error parsing skill {file_path}: {e}")
            return None

    def extract_playbook_section(self, skill_name: str, section_title: str) -> str:
        """
        Dynamically extracts a specific markdown section from a playbook SKILL.md.
        Example section_title: "## Workflow" or "## Verification"
        """
        skill = self.skills.get(skill_name)
        if not skill:
            return f"Error: Playbook for {skill_name} not found."
        
        skill_path = os.path.join(skill.path, "SKILL.md")
        if not os.path.exists(skill_path):
            return f"Error: SKILL.md for {skill_name} missing at {skill_path}."

        content = []
        capture = False
        
        # Normalize section title for comparison (ensure it starts with ## if not provided)
        search_title = section_title if section_title.startswith("#") else f"## {section_title}"

        with open(skill_path, "r", encoding="utf-8") as f:
            for line in f:
                stripped_line = line.strip().lower()
                
                # If we find a new section heading while capturing, we stop
                if line.startswith("## ") and capture:
                    if stripped_line != search_title.lower():
                        break
                
                # Start capturing when we match our target section header
                if stripped_line == search_title.lower():
                    capture = True
                    continue
                
                if capture:
                    content.append(line)

        return "".join(content).strip() if content else f"Section {section_title} empty or missing."

    def search_skills(self, query: str) -> List[SkillMetadata]:
        """Search skills by name, description, or tags."""
        results = []
        query = query.lower()
        for skill in self.skills.values():
            if (query in skill.name.lower() or 
                query in skill.description.lower() or 
                any(query in str(tag).lower() for tag in skill.tags)):
                results.append(skill)
        return results

    def get_skill_summaries(self, query: str) -> str:
        """Returns a string summary of relevant skills for the prompt."""
        relevant = self.search_skills(query)
        if not relevant:
            return "No specific skills found for this query."
        
        summary = "Available Specialized Skills:\n"
        for s in relevant[:10]: # Limit to top 10
            summary += f"- [{s.name}] ({s.domain}/{s.subdomain}): {s.description[:200]}...\n"
        return summary

    def strip_command_lines(self, text: str) -> str:
        """Remove concrete command invocations from a methodology snippet so the
        planner receives methodology prose only (no scanner command chains that
        cause scanner fixation)."""
        if not text:
            return text
        lines = []
        for line in text.splitlines():
            stripped = line.strip()
            # Skip fenced code blocks entirely
            if stripped.startswith("```"):
                continue
            # Drop any line that embeds a tool command inside backticks
            # (e.g. "1. **Full TCP** — `nmap -sT -p- ...`"), table rows, or
            # lines that start with a tool invocation.
            if _TOOL_CMD_ANYWHERE_RE.search(line):
                continue
            if _TOOL_CMD_RE.match(stripped):
                continue
            lines.append(line)
        cleaned = "\n".join(lines).strip()
        if not cleaned:
            return ("Adaptive reconnaissance: use broad discovery only when it "
                    "provides useful information; prefer targeted testing over "
                    "repeated scanning.")
        return cleaned


_TOOL_CMD_RE = re.compile(
    r"^\s*(nmap|ffuf|gobuster|dirb|dirsearch|feroxbuster|wfuzz|dirbuster|katana|"
    r"nuclei|nikto|whatweb|dalfox|wpscan|testssl|searchsploit|sqlmap|hydra|"
    r"hashcat|john|hcxpcapngtool|run_tshark)\b", re.I)

_TOOL_CMD_ANYWHERE_RE = re.compile(
    r"`(nmap|ffuf|gobuster|dirb|dirsearch|feroxbuster|wfuzz|dirbuster|katana|"
    r"nuclei|nikto|whatweb|dalfox|wpscan|testssl|searchsploit|sqlmap|hydra|"
    r"hashcat|john|hcxpcapngtool)\b", re.I)


# Singleton instance
skills_loader = SkillsLoader()
