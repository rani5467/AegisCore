# Skills Inventory

The `backend/app/skills/` directory contains 1,039+ directories and files.

## Real Executable Scripts (~100)

These are standalone Python CLI programs in `scripts/agent.py` or `scripts/process.py`:

| Type | Count | Example |
|------|-------|---------|
| `scripts/agent.py` | ~100 | `exploiting-ms17-010-eternalblue-vulnerability/scripts/agent.py` |
| `scripts/process.py` | ~30 | `analyzing-browser-forensics-with-hindsight/scripts/process.py` |
| Top-level `.py` | 5 | `web_search.py`, `pwntools_exploit.py`, `ghidra_analysis.py`, `radius_exploit.py`, `__init__.py` |

## Documentation Playbooks (~940)

Each skill directory has a `SKILL.md` with YAML frontmatter and markdown sections:
- Overview, prerequisites, workflow, commands, expected output
- **Not executable code** — used by `skills_loader.py` as LLM context

## How They're Used

The `skill_dispatcher.py` indexes all scripts and matches them to mission goals:
1. Goal → keyword matching → finds relevant scripts
2. Script commands injected into LLM prompts
3. Auto-fallback: failed commands trigger matching scripts

To list all indexed scripts:
```bash
python3 -c "from app.nexus.skill_dispatcher import _discover_scripts; s=_discover_scripts(); [print(k) for k in s]"
```
