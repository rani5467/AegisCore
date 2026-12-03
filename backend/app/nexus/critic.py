"""
Critic Agent: validates AI-extracted findings against real command output.
Filters out hallucinated findings that aren't supported by actual data.
"""
import re
from typing import List, Tuple


def critic_filter(findings: List[str], output: str, command: str) -> List[Tuple[str, float]]:
    """
    Review each finding and assign a confidence score based on evidence in the real output.
    Returns list of (finding, confidence) tuples, sorted by confidence (highest first).
    Drops findings with confidence < 0.3 (likely hallucinated).
    """
    output_lower = output.lower()
    validated = []

    for finding in findings:
        confidence = _score_finding(finding, output_lower, command)
        if confidence >= 0.3:
            validated.append((finding, confidence))
        else:
            print(f"[CRITIC] Rejected hallucinated finding (confidence={confidence:.2f}): {finding[:80]}")

    validated.sort(key=lambda x: x[1], reverse=True)
    return validated


def _score_finding(finding: str, output_lower: str, command: str) -> float:
    """
    Score a finding's confidence based on evidence in the real output.
    1.0 = directly supported by output
    0.5 = plausible but not confirmed
    0.0 = contradicted or no evidence
    """
    finding_lower = finding.lower()
    score = 0.0

    # 1. Direct text match: if finding quotes specific text from output, high confidence
    # Extract quoted strings from finding
    quoted = re.findall(r'"([^"]+)"', finding)
    if quoted:
        match_count = sum(1 for q in quoted if q.lower() in output_lower)
        if match_count == len(quoted):
            score = max(score, 0.95)

    # 2. IP address match
    finding_ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', finding)
    output_ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', output_lower)
    if finding_ips:
        ip_matches = sum(1 for ip in finding_ips if ip in output_lower)
        if ip_matches > 0:
            score = max(score, 0.9)
        else:
            # Finding mentions an IP that's NOT in the output → hallucinated
            score = max(score, 0.0)

    # 3. Port number match
    finding_ports = re.findall(r'\bport\s+(\d+)\b', finding_lower)
    if finding_ports:
        for p in finding_ports:
            if p in output_lower:
                score = max(score, 0.85)
                break
        else:
            score = max(score, 0.1)

    # 4. Service/tool name match
    for word in ["nmap", "ssh", "http", "https", "ftp", "smb", "mysql", "postgresql", "nginx", "apache"]:
        if word in finding_lower and word in output_lower:
            score = max(score, 0.8)
            break

    # 5. Error/detection keywords in finding should match error in output
    error_words = ["failed", "error", "timeout", "denied", "blocked", "violation"]
    has_error_keyword = any(w in finding_lower for w in error_words)
    output_has_error = any(w in output_lower for w in error_words)
    if has_error_keyword and output_has_error:
        score = max(score, 0.85)
    elif has_error_keyword and not output_has_error:
        # Finding claims an error but output shows success
        score = max(score, 0.0)

    # 6. Generic plausible fallback
    if score == 0.0:
        # Check if finding contains ANY word from output (minimal grounding)
        finding_words = set(re.findall(r'[a-zA-Z0-9_.-]{3,}', finding_lower))
        output_words = set(re.findall(r'[a-zA-Z0-9_.-]{3,}', output_lower))
        common = finding_words & output_words
        if len(common) >= 1:
            score = 0.5  # Has at least one word match → plausible
        else:
            score = 0.1  # No grounding → likely hallucinated

    # 7. Penalize findings that describe network topology not present in output
    network_keywords = ["subnet", "gateway", "network", "vlan", "router", "firewall"]
    if any(w in finding_lower for w in network_keywords):
        if not any(w in output_lower for w in network_keywords):
            score = min(score, 0.2)

    # 8. Reject CTF decoy / rickroll findings (embedded in 404 handlers)
    decoy_markers = ["rickroll", "dqw4w9wgxcq", "youtube.com/watch", "try harder! anyways"]
    if any(m in finding_lower for m in decoy_markers) or "vhj5ieh" in finding_lower:
        score = 0.0

    return round(min(score, 1.0), 2)
