"""Section 13 — Tool output normalization.

The legacy observer pulled security facts directly from raw LLM
interpretations of tool output. This module normalizes every execution
result into a structured envelope:

    execution_outcome           — typed taxonomy class (Section 2)
    target_observations         — facts about the TARGET
    artifacts                   — files / paths referenced by the output
    discovered_assets           — typed asset-graph entries
    discovered_protocols        — protocol / scheme hints
    discovered_endpoints        — endpoint / path hints
    security_observations       — security-relevant facts ABOUT the target
    negative_observations       — authoritative negative verdicts
    errors                      — execution errors (NOT security findings)

The :class:`NormalizedObservation` is what the rest of the pipeline
should consume. The split between "tool says X" and "target demonstrated
X" prevents malformed model-generated evidence (e.g. "scan results
logged to CSV") from becoming a suspected security finding.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class NormalizedObservation:
    """The structured envelope for one tool execution result."""

    tool: str = ""
    target: str = ""
    execution_outcome: str = "unknown"
    target_observations: List[str] = field(default_factory=list)
    artifacts: List[str] = field(default_factory=list)
    discovered_assets: List[Dict[str, Any]] = field(default_factory=list)
    discovered_protocols: List[str] = field(default_factory=list)
    discovered_endpoints: List[str] = field(default_factory=list)
    security_observations: List[str] = field(default_factory=list)
    negative_observations: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    tool_says: List[str] = field(default_factory=list)
    target_demonstrated: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool": self.tool,
            "target": self.target,
            "execution_outcome": self.execution_outcome,
            "target_observations": list(self.target_observations),
            "artifacts": list(self.artifacts),
            "discovered_assets": list(self.discovered_assets),
            "discovered_protocols": list(self.discovered_protocols),
            "discovered_endpoints": list(self.discovered_endpoints),
            "security_observations": list(self.security_observations),
            "negative_observations": list(self.negative_observations),
            "errors": list(self.errors),
            "tool_says": list(self.tool_says),
            "target_demonstrated": list(self.target_demonstrated),
            "notes": list(self.notes),
        }


# ─── Heuristics ──────────────────────────────────────────────────────────────

_URL_RE = re.compile(r"https?://[^\s\"']+", re.I)
_PATH_RE = re.compile(r"(?<![\w/])(/[a-zA-Z0-9_./\-]{2,})(?![\w/])")
_PROTOCOL_RE = re.compile(r"\b(ssh|http|https|ftp|smtp|rdp|ldap|mysql|postgres|redis|tcp|udp)\b", re.I)
_ARTIFACT_RE = re.compile(r"(?:saved|written|stored|output).*?(?:to|in)\s+([/\w\-_.]+\.[\w]+)", re.I)


# Phrasing that says "the tool's own logs/CSV are now stored somewhere".
# These observations are NEVER security findings.
_LOGGING_PHRASES = (
    "scan results logged to csv",
    "report saved to",
    "output written to",
    "log saved",
    "logged to",
    "history written",
)


def normalize_execution(*, tool: str, target: str, raw_output: str,
                        outcome_class: str = "unknown",
                        stderr: str = "",
                        error_message: str = "") -> NormalizedObservation:
    """Build a :class:`NormalizedObservation` from raw execution data.

    The function is deterministic — the LLM is NEVER consulted. LLM-
    produced facts can be added by callers into ``security_observations``
    after applying the polarity classifier (see :mod:`evidence`).
    """
    obs = NormalizedObservation(tool=tool or "", target=target or "",
                                 execution_outcome=outcome_class or "unknown")
    text = (raw_output or "") + "\n" + (stderr or "")
    if not text.strip():
        obs.notes.append("empty tool output")
        return obs

    # ── Errors ──
    if error_message:
        obs.errors.append(error_message[:200])

    # ── Discovered endpoints / protocols / artifacts ──
    seen_endpoints = set()
    for url in _URL_RE.findall(text):
        seen_endpoints.add(url)
    for path in _PATH_RE.findall(text):
        if not path.startswith("/"):
            continue
        # Filter obviously noisy matches.
        if len(path) < 3:
            continue
        seen_endpoints.add(path)
    obs.discovered_endpoints = sorted(seen_endpoints)[:32]
    obs.discovered_protocols = sorted(set(p.lower()
                                          for p in _PROTOCOL_RE.findall(text)
                                          if p))[:16]
    obs.artifacts = sorted(set(m.strip() for m in _ARTIFACT_RE.findall(text)
                               if m and not m.endswith(".")))[:16]

    # ── Tool-says vs target-demonstrated split ──
    tool_says: List[str] = []
    target_demonstrated: List[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        low = line.lower()
        if any(phrase in low for phrase in _LOGGING_PHRASES):
            tool_says.append(line[:200])
            continue
        # Lines that look like raw protocol/server responses are
        # target-demonstrated; lines that look like progress messages
        # are tool-says.
        if low.startswith(("[*]", "[+]", "[-]", "[!]", "[#]", "[debug]")) \
                or "starting" in low or "completed" in low \
                or "finished" in low:
            tool_says.append(line[:200])
            continue
        if low.startswith("http/") or "http/" in low[:8] \
                or low.startswith(("server:", "content-type:", "location:",
                                    "set-cookie:", "x-")) \
                or "<html" in low or "<!doctype" in low \
                or low.startswith(("{", "[", "<", "<?")) \
                or "http " in low[:8]:
            target_demonstrated.append(line[:200])
        else:
            tool_says.append(line[:200])
    obs.tool_says = tool_says[:16]
    obs.target_demonstrated = target_demonstrated[:16]

    # ── Security observations (deterministic, narrow) ──
    security_bits: List[str] = []
    if "200 ok" in text.lower() or "200 ok" in text.lower():
        security_bits.append("target returned HTTP 200")
    for url in obs.discovered_endpoints[:8]:
        security_bits.append(f"endpoint discovered: {url}")
    obs.security_observations = security_bits

    # ── Negative observations ──
    neg_bits: List[str] = []
    low = text.lower()
    if "no results" in low or "no matches" in low or "nothing found" in low:
        neg_bits.append("enumeration produced no matches")
    if "0 vulnerabilities" in low or "0 cves" in low or "no cves" in low:
        neg_bits.append("scanner reported 0 vulnerabilities")
    if "denied" in low and "403" in low:
        neg_bits.append("target refused with HTTP 403")
    if "timeout" in low:
        neg_bits.append("connection / read timeout")
    obs.negative_observations = neg_bits

    # ── Target observations — light dedup of demonstrably target-driven lines ──
    obs.target_observations = [
        f"target response: {l}" for l in target_demonstrated[:8]
    ]

    return obs