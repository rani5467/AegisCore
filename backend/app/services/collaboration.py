import json
import os
import logging
from datetime import datetime, timezone
from typing import Optional

_logger = logging.getLogger(__name__)

COLLAB_DB = os.path.join(os.path.dirname(__file__), "..", "..", "..", "collaboration.json")


class SharedFindings:
    def __init__(self):
        self.items: list[dict] = []
        self._load()

    def _load(self):
        if os.path.exists(COLLAB_DB):
            try:
                with open(COLLAB_DB) as f:
                    data = json.load(f)
                    self.items = data.get("findings", [])
            except Exception:
                self.items = []

    def _save(self):
        os.makedirs(os.path.dirname(COLLAB_DB), exist_ok=True)
        with open(COLLAB_DB, "w") as f:
            json.dump({"findings": self.items, "updated": datetime.now(timezone.utc).isoformat()}, f, indent=2)

    def add_finding(self, title: str, content: str, source: str = "manual", tags: str = "", severity: str = "info") -> dict:
        item = {
            "id": f"sf_{len(self.items) + 1}_{datetime.now().strftime('%H%M%S')}",
            "title": title,
            "content": content,
            "source": source,
            "severity": severity,
            "tags": [t.strip() for t in tags.split(",") if t.strip()] if tags else [],
            "created": datetime.now(timezone.utc).isoformat(),
            "updated": datetime.now(timezone.utc).isoformat(),
        }
        self.items.append(item)
        self._save()
        return item

    def get_findings(self, tag: str = "", severity: str = "", source: str = "") -> list[dict]:
        results = list(self.items)
        if tag:
            results = [f for f in results if tag in f.get("tags", [])]
        if severity:
            results = [f for f in results if f.get("severity") == severity]
        if source:
            results = [f for f in results if f.get("source") == source]
        return results

    def get_finding(self, finding_id: str) -> dict | None:
        for f in self.items:
            if f["id"] == finding_id:
                return f
        return None

    def update_finding(self, finding_id: str, title: str = "", content: str = "", severity: str = "") -> dict | None:
        for f in self.items:
            if f["id"] == finding_id:
                if title:
                    f["title"] = title
                if content:
                    f["content"] = content
                if severity:
                    f["severity"] = severity
                f["updated"] = datetime.now(timezone.utc).isoformat()
                self._save()
                return f
        return None

    def delete_finding(self, finding_id: str) -> bool:
        self.items = [f for f in self.items if f["id"] != finding_id]
        self._save()
        return True

    def get_statistics(self) -> dict:
        counts = {"total": len(self.items), "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        sources = {}
        for f in self.items:
            sev = f.get("severity", "info")
            counts[sev] = counts.get(sev, 0) + 1
            src = f.get("source", "unknown")
            sources[src] = sources.get(src, 0) + 1
        return {"counts": counts, "sources": sources, "findings": self.items}


_shared = SharedFindings()


def share_finding(title: str, content: str, source: str = "manual", tags: str = "", severity: str = "info") -> str:
    item = _shared.add_finding(title, content, source, tags, severity)
    return json.dumps(item, indent=2)


def get_shared_findings(tag: str = "", severity: str = "", source: str = "") -> str:
    results = _shared.get_findings(tag, severity, source)
    return json.dumps({"findings": results, "count": len(results)}, indent=2)


def get_shared_finding(finding_id: str) -> str:
    f = _shared.get_finding(finding_id)
    if not f:
        return json.dumps({"error": f"Finding {finding_id} not found"})
    return json.dumps(f, indent=2)


def update_shared_finding(finding_id: str, title: str = "", content: str = "", severity: str = "") -> str:
    f = _shared.update_finding(finding_id, title, content, severity)
    if not f:
        return json.dumps({"error": f"Finding {finding_id} not found"})
    return json.dumps(f, indent=2)


def delete_shared_finding(finding_id: str) -> str:
    _shared.delete_finding(finding_id)
    return json.dumps({"success": True})


def get_collaboration_stats() -> str:
    return json.dumps(_shared.get_statistics(), indent=2)
