"""
SARIF (Static Analysis Results Interchange Format) output generator.
Produces GitHub-compatible SARIF v2.1.0 from scan findings.
"""
import json
from datetime import datetime, timezone
from typing import List, Dict

def build_sarif(findings: List[Dict], tool_name: str = "AegisCore") -> Dict:
    """Convert scan findings to SARIF v2.1.0 format."""
    now = datetime.now(timezone.utc).isoformat() + "Z"
    runs = []

    run = {
        "tool": {
            "driver": {
                "name": tool_name,
                "version": "5.0",
                "informationUri": "https://github.com/cyberai",
                "rules": [],
            }
        },
        "results": [],
        "invocations": [{"executionSuccessful": True, "startTimeUtc": now, "endTimeUtc": now}],
    }

    rule_ids = set()
    for f in findings:
        rule_id = f.get("cve") or f.get("type", "INFO").upper()
        if rule_id not in rule_ids:
            rule_ids.add(rule_id)
            run["tool"]["driver"]["rules"].append({
                "id": rule_id,
                "name": f.get("name", rule_id),
                "shortDescription": {"text": f.get("description", rule_id)},
                "defaultConfiguration": {"level": _sarif_level(f.get("severity", "medium"))},
                "properties": {"tags": ["security", f.get("type", "unknown")]},
            })

        result = {
            "ruleId": rule_id,
            "ruleIndex": list(rule_ids).index(rule_id),
            "level": _sarif_level(f.get("severity", "medium")),
            "message": {"text": f.get("output", "")[:200] or f.get("description", "")},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.get("target", "unknown")},
                        "region": {"startLine": 1},
                    }
                }
            ],
        }
        if f.get("command"):
            result["properties"] = {"command": f["command"]}
        run["results"].append(result)

    runs.append(run)
    return {"$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json", "version": "2.1.0", "runs": runs}


def _sarif_level(severity: str) -> str:
    mapping = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    return mapping.get(severity.lower(), "warning")


def findings_from_scans(scans: List) -> List[Dict]:
    """Extract SARIF findings from ScanResult objects."""
    findings = []
    for s in scans:
        vulns = s.vulnerabilities or []
        if isinstance(vulns, list):
            for v in vulns:
                findings.append({
                    "cve": v.get("cve", "UNKNOWN"),
                    "severity": v.get("severity", "medium"),
                    "description": v.get("description", ""),
                    "target": s.target,
                    "type": "vulnerability",
                })
    return findings
