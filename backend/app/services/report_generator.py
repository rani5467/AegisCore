import json
import os
from datetime import datetime, timezone
from typing import Optional

from app.core.paths import safe_read_text, safe_write_text

REPORTS_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "..", "reports")


def _ensure_dir():
    os.makedirs(REPORTS_DIR, exist_ok=True)


class ReportGenerator:
    def __init__(self, title: str = "Security Assessment Report", author: str = "HexStrike CyberAI"):
        self.title = title
        self.author = author
        self.timestamp = datetime.now(timezone.utc).isoformat()
        self.sections: list[dict] = []
        self.findings: list[dict] = []
        self.summary: dict = {}

    def add_section(self, name: str, content: str):
        self.sections.append({"name": name, "content": content})

    def add_finding(self, finding: dict):
        self.findings.append(finding)

    def set_summary(self, total: int, critical: int, high: int, medium: int, low: int, info: int = 0):
        self.summary = {"total": total, "critical": critical, "high": high, "medium": medium, "low": low, "info": info}

    def generate_markdown(self) -> str:
        lines = []
        lines.append(f"# {self.title}")
        lines.append(f"**Author:** {self.author}  ")
        lines.append(f"**Date:** {self.timestamp}  ")
        lines.append("")
        if self.summary:
            lines.append("## Executive Summary")
            lines.append("")
            lines.append(f"| Severity | Count |")
            lines.append(f"|----------|-------|")
            for sev in ["critical", "high", "medium", "low", "info"]:
                lines.append(f"| {sev.capitalize()} | {self.summary.get(sev, 0)} |")
            lines.append(f"| **Total** | **{self.summary.get('total', 0)}** |")
            lines.append("")
        for section in self.sections:
            lines.append(f"## {section['name']}")
            lines.append("")
            lines.append(section["content"])
            lines.append("")
        if self.findings:
            lines.append("## Findings")
            lines.append("")
            for f in self.findings:
                sev = f.get("severity", "info").upper()
                lines.append(f"### [{sev}] {f.get('title', 'Finding')}")
                lines.append("")
                if f.get("target"):
                    lines.append(f"- **Target:** {f['target']}")
                if f.get("source"):
                    lines.append(f"- **Source:** {f['source']}")
                if f.get("cvss_score"):
                    lines.append(f"- **CVSS:** {f['cvss_score']}")
                if f.get("description"):
                    lines.append(f"- **Description:** {f['description']}")
                if f.get("remediation"):
                    lines.append(f"- **Remediation:** {f['remediation']}")
                if f.get("evidence"):
                    lines.append(f"- **Evidence:**")
                    lines.append("```")
                    lines.append(f['evidence'][:500])
                    lines.append("```")
                lines.append("")
        return "\n".join(lines)

    def generate_html(self) -> str:
        md = self.generate_markdown()
        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>{self.title}</title>
<style>
body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 900px; margin: 2em auto; padding: 0 1em; line-height: 1.6; color: #333; }}
h1 {{ color: #1a1a2e; border-bottom: 2px solid #e94560; padding-bottom: 0.3em; }}
h2 {{ color: #16213e; margin-top: 2em; border-bottom: 1px solid #ccc; }}
h3 {{ color: #0f3460; }}
pre {{ background: #f4f4f4; padding: 1em; border-radius: 4px; overflow-x: auto; }}
code {{ background: #f4f4f4; padding: 0.2em 0.4em; border-radius: 3px; }}
table {{ border-collapse: collapse; width: 100%; margin: 1em 0; }}
th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
th {{ background: #1a1a2e; color: white; }}
.severity-CRITICAL {{ color: #d32f2f; font-weight: bold; }}
.severity-HIGH {{ color: #f57c00; font-weight: bold; }}
.severity-MEDIUM {{ color: #fbc02d; }}
.severity-LOW {{ color: #388e3c; }}
</style>
</head>
<body>
{md.replace('\n', '<br>\n')}
</body>
</html>"""
        return html

    def save(self, fmt: str = "md") -> str:
        _ensure_dir()
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        ext = "md" if fmt == "md" else "html"
        path = os.path.join(REPORTS_DIR, f"report_{ts}.{ext}")
        content = self.generate_markdown() if fmt == "md" else self.generate_html()
        safe_write_text(path, content)  # SafePath write enforcement (P1-D)
        return path


async def generate_report(findings_json: str = "[]", title: str = "Security Assessment Report", fmt: str = "md") -> str:
    try:
        findings = json.loads(findings_json) if isinstance(findings_json, str) else findings_json
    except json.JSONDecodeError:
        return json.dumps({"error": "Invalid findings JSON"})
    gen = ReportGenerator(title=title)
    counts = {"total": len(findings), "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev = f.get("severity", "info").lower()
        counts[sev] = counts.get(sev, 0) + 1
        gen.add_finding(f)
    gen.set_summary(**counts)
    gen.add_section("Methodology", "Automated security assessment performed by HexStrike CyberAI using multi-phase scanning, exploitation, and analysis pipelines.")
    path = gen.save(fmt)
    content = gen.generate_markdown() if fmt == "md" else gen.generate_html()
    return json.dumps({
        "path": path,
        "title": title,
        "format": fmt,
        "finding_count": len(findings),
        "content": content[:3000],
    }, indent=2)


async def generate_evidence_report(evidence_log_path: str = "") -> str:
    if not evidence_log_path:
        evidence_log_path = os.path.join(os.path.dirname(__file__), "..", "..", "..", "evidence_log.md")
    try:
        content = safe_read_text(evidence_log_path)  # SafePath read enforcement (P1-D)
    except Exception as e:
        return json.dumps({"error": f"Evidence log unreadable: {e}"})
    gen = ReportGenerator(title="Evidence Log Report")
    gen.add_section("Raw Evidence Log", content[:5000] if len(content) > 5000 else content)
    path = gen.save("md")
    return json.dumps({"path": path, "size": len(content)}, indent=2)


def list_reports() -> str:
    _ensure_dir()
    files = [f for f in os.listdir(REPORTS_DIR) if f.endswith((".md", ".html"))]
    files.sort(reverse=True)
    return json.dumps({"reports_dir": REPORTS_DIR, "reports": files[:50]}, indent=2)
