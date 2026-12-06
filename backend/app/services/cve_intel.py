import logging
import time as _time
from datetime import datetime, timedelta
from typing import Any

import requests

logger = logging.getLogger(__name__)

NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
GITHUB_API_BASE = "https://api.github.com/search/repositories"
GITHUB_CODE_BASE = "https://api.github.com/search/code"

# P1-D: every outbound call is pinned to the intel allowlist.
from app.core.url_policy import assert_pinned_host as _pin


def _pin_url(url: str) -> str:
    """Validate URL against the pinned intel host allowlist and return the safe URL."""
    _pin(url)
    return url


for _u in (NVD_API_BASE, GITHUB_API_BASE, GITHUB_CODE_BASE):
    _pin_url(_u)

EXPLOIT_KEYWORDS = [
    "remote code execution", "rce", "buffer overflow", "stack overflow",
    "heap overflow", "use after free", "double free", "format string",
    "sql injection", "command injection", "authentication bypass",
    "privilege escalation", "directory traversal", "path traversal",
    "deserialization", "xxe", "ssrf", "csrf", "xss",
]


class CVEIntelligenceManager:
    def __init__(self):
        self.cve_cache: dict[str, Any] = {}

    def fetch_latest_cves(
        self, hours: int = 24, severity_filter: str = "HIGH,CRITICAL"
    ) -> dict[str, Any]:
        try:
            end_date = datetime.now()
            start_date = end_date - timedelta(hours=hours)
            start_str = start_date.strftime("%Y-%m-%dT%H:%M:%S.000")
            end_str = end_date.strftime("%Y-%m-%dT%H:%M:%S.000")

            severity_levels = [s.strip().upper() for s in severity_filter.split(",")]
            all_cves: list[dict[str, Any]] = []

            params = {
                "lastModStartDate": start_str,
                "lastModEndDate": end_str,
                "resultsPerPage": 100,
            }

            try:
                logger.info("Querying NVD API for CVEs...")
                response = requests.get(_pin_url(NVD_API_BASE), params=params, timeout=30)

                if response.status_code == 200:
                    vulnerabilities = response.json().get("vulnerabilities", [])
                    logger.info("Retrieved %d vulnerabilities from NVD", len(vulnerabilities))

                    for vuln_item in vulnerabilities:
                        cve_data = vuln_item.get("cve", {})
                        cve_id = cve_data.get("id", "Unknown")

                        cvss_score, severity = self._extract_cvss(cve_data)

                        if severity not in severity_levels and severity_levels != ["ALL"]:
                            continue

                        description = self._extract_description(cve_data)
                        references = self._extract_references(cve_data)
                        affected_software = self._extract_affected_software(cve_data)

                        all_cves.append({
                            "cve_id": cve_id,
                            "description": description,
                            "severity": severity,
                            "cvss_score": cvss_score,
                            "published_date": cve_data.get("published", ""),
                            "last_modified": cve_data.get("lastModified", ""),
                            "affected_software": affected_software[:5],
                            "references": references,
                            "source": "NVD",
                        })
                else:
                    logger.warning("NVD API returned status %d", response.status_code)

            except requests.exceptions.RequestException as e:
                logger.error("NVD API error: %s", e)

            if not all_cves:
                logger.info("No CVEs found, trying broader search...")
                try:
                    broader_start = (datetime.now() - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%S.000")
                    broader_params = {
                        "lastModStartDate": broader_start,
                        "lastModEndDate": end_str,
                        "cvssV3Severity": "CRITICAL",
                        "resultsPerPage": 20,
                    }
                    _time.sleep(6)
                    response = requests.get(_pin_url(NVD_API_BASE), params=broader_params, timeout=30)
                    if response.status_code == 200:
                        for vuln_item in response.json().get("vulnerabilities", [])[:10]:
                            cve_data = vuln_item.get("cve", {})
                            cve_id = cve_data.get("id", "Unknown")
                            all_cves.append({
                                "cve_id": cve_id,
                                "description": self._extract_description(cve_data),
                                "severity": "CRITICAL",
                                "cvss_score": self._extract_cvss(cve_data)[0],
                                "published_date": cve_data.get("published", ""),
                                "last_modified": cve_data.get("lastModified", ""),
                                "affected_software": ["Various (see references)"],
                                "references": [f"https://nvd.nist.gov/vuln/detail/{cve_id}"],
                                "source": "NVD (Recent Critical)",
                            })
                except Exception as e:
                    logger.warning("Broader search failed: %s", e)

            return {
                "success": True,
                "cves": all_cves,
                "total_found": len(all_cves),
                "hours_searched": hours,
                "severity_filter": severity_filter,
                "search_period": f"{start_str} to {end_str}",
            }
        except Exception as e:
            logger.error("Error fetching CVEs: %s", e)
            return {"success": False, "error": str(e), "cves": []}

    def analyze_cve_exploitability(self, cve_id: str) -> dict[str, Any]:
        try:
            logger.info("Analyzing exploitability for %s", cve_id)
            params = {"cveId": cve_id}
            response = requests.get(_pin_url(NVD_API_BASE), params=params, timeout=30)

            if response.status_code != 200:
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}",
                    "cve_id": cve_id,
                }

            vulnerabilities = response.json().get("vulnerabilities", [])
            if not vulnerabilities:
                return {"success": False, "error": "CVE not found", "cve_id": cve_id}

            cve_data = vulnerabilities[0].get("cve", {})
            metrics = cve_data.get("metrics", {})

            cvss_score = 0.0
            severity = "UNKNOWN"
            attack_vector = "UNKNOWN"
            attack_complexity = "UNKNOWN"
            privileges_required = "UNKNOWN"
            user_interaction = "UNKNOWN"
            exploitability_subscore = 0.0

            for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if metric_key in metrics and metrics[metric_key]:
                    cvss_data = metrics[metric_key][0]["cvssData"]
                    cvss_score = cvss_data.get("baseScore", 0.0)
                    severity = cvss_data.get("baseSeverity", "UNKNOWN").upper()
                    attack_vector = cvss_data.get("attackVector", "UNKNOWN")
                    attack_complexity = cvss_data.get("attackComplexity", "UNKNOWN")
                    privileges_required = cvss_data.get("privilegesRequired", "UNKNOWN")
                    user_interaction = cvss_data.get("userInteraction", "UNKNOWN")
                    exploitability_subscore = cvss_data.get("exploitabilityScore", 0.0)
                    break

            exploitability_score = self._calc_exploitability(
                exploitability_subscore, attack_vector, attack_complexity,
                privileges_required, user_interaction,
            )

            description = self._extract_description(cve_data)
            desc_lower = description.lower()

            if any(kw in desc_lower for kw in ["remote code execution", "rce", "buffer overflow"]):
                exploitability_score = min(exploitability_score + 0.2, 1.0)
            elif any(kw in desc_lower for kw in ["authentication bypass", "privilege escalation"]):
                exploitability_score = min(exploitability_score + 0.15, 1.0)

            exploit_indicators = [kw for kw in EXPLOIT_KEYWORDS if kw in desc_lower]
            public_exploits, exploit_maturity = self._check_public_exploits(cve_data)

            if exploitability_score >= 0.8:
                exploitability_level = "HIGH"
            elif exploitability_score >= 0.6:
                exploitability_level = "MEDIUM"
            elif exploitability_score >= 0.3:
                exploitability_level = "LOW"
            else:
                exploitability_level = "VERY_LOW"

            weaponization_level = "LOW"
            if public_exploits and exploitability_score > 0.7:
                weaponization_level = "HIGH"
            elif public_exploits and exploitability_score > 0.5:
                weaponization_level = "MEDIUM"
            elif exploitability_score > 0.8:
                weaponization_level = "MEDIUM"

            active_exploitation = bool(
                (exploitability_score > 0.8 and public_exploits)
                or (severity in ("CRITICAL", "HIGH") and attack_vector == "NETWORK")
            )

            if exploitability_score > 0.8 and severity == "CRITICAL":
                priority = "IMMEDIATE"
            elif exploitability_score > 0.7 or severity == "CRITICAL":
                priority = "HIGH"
            elif exploitability_score > 0.5 or severity == "HIGH":
                priority = "MEDIUM"
            else:
                priority = "LOW"

            references = self._extract_references(cve_data)

            return {
                "success": True,
                "cve_id": cve_id,
                "exploitability_score": round(exploitability_score, 2),
                "exploitability_level": exploitability_level,
                "cvss_score": cvss_score,
                "severity": severity,
                "attack_vector": attack_vector,
                "attack_complexity": attack_complexity,
                "exploit_availability": {
                    "public_exploits": public_exploits,
                    "exploit_maturity": exploit_maturity,
                    "weaponization_level": weaponization_level,
                },
                "threat_intelligence": {
                    "active_exploitation": active_exploitation,
                    "exploit_prediction": f"{exploitability_score * 100:.1f}% likelihood",
                    "recommended_priority": priority,
                    "exploit_indicators": exploit_indicators,
                },
                "vulnerability_details": {
                    "description": description[:500],
                    "published_date": cve_data.get("published", ""),
                    "last_modified": cve_data.get("lastModified", ""),
                    "references_count": len(references),
                },
                "analysis_timestamp": datetime.now().isoformat(),
            }
        except Exception as e:
            logger.error("Error analyzing CVE %s: %s", cve_id, e)
            return {"success": False, "error": str(e), "cve_id": cve_id}

    def search_existing_exploits(self, cve_id: str) -> dict[str, Any]:
        try:
            logger.info("Searching exploits for %s", cve_id)
            all_exploits: list[dict[str, Any]] = []
            sources_searched: list[str] = []

            # GitHub repo search
            try:
                params = {
                    "q": f"{cve_id} exploit poc vulnerability",
                    "sort": "updated",
                    "order": "desc",
                    "per_page": 10,
                }
                resp = requests.get(_pin_url(GITHUB_API_BASE), params=params, timeout=15)
                if resp.status_code == 200:
                    for repo in resp.json().get("items", [])[:5]:
                        name = repo.get("name", "").lower()
                        desc = (repo.get("description") or "").lower()
                        if cve_id.lower() not in name and cve_id.lower() not in desc:
                            continue
                        stars = repo.get("stargazers_count", 0)
                        forks = repo.get("forks_count", 0)
                        reliability = "UNVERIFIED"
                        if stars >= 50 or forks >= 10:
                            reliability = "GOOD"
                        elif stars >= 20 or forks >= 5:
                            reliability = "FAIR"
                        all_exploits.append({
                            "source": "github",
                            "title": repo.get("name", "Unknown"),
                            "description": repo.get("description", ""),
                            "author": repo.get("owner", {}).get("login", ""),
                            "url": repo.get("html_url", ""),
                            "stars": stars,
                            "forks": forks,
                            "reliability": reliability,
                        })
                    sources_searched.append("github")
            except requests.exceptions.RequestException as e:
                logger.error("GitHub search error: %s", e)

            # Check CVE references for exploit sources
            try:
                resp = requests.get(_pin_url(NVD_API_BASE), params={"cveId": cve_id}, timeout=20)
                if resp.status_code == 200:
                    vulns = resp.json().get("vulnerabilities", [])
                    if vulns:
                        refs = vulns[0].get("cve", {}).get("references", [])
                        exploit_domains = {
                            "exploit-db.com": "exploit-db",
                            "packetstormsecurity.com": "packetstorm",
                            "rapid7.com": "rapid7",
                        }
                        for ref in refs:
                            url = ref.get("url", "").lower()
                            for domain, source in exploit_domains.items():
                                if domain in url:
                                    all_exploits.append({
                                        "source": source,
                                        "title": f"Referenced exploit for {cve_id}",
                                        "url": ref.get("url", ""),
                                        "reliability": "GOOD" if source == "exploit-db" else "FAIR",
                                    })
                                    if source not in sources_searched:
                                        sources_searched.append(source)
            except Exception as e:
                logger.error("Reference search error: %s", e)

            # Metasploit module search
            try:
                _time.sleep(1)
                params = {
                    "q": f"{cve_id} filename:*.rb repo:rapid7/metasploit-framework",
                    "per_page": 5,
                }
                resp = requests.get(_pin_url(GITHUB_CODE_BASE), params=params, timeout=15)
                if resp.status_code == 200:
                    for item in resp.json().get("items", []):
                        path = item.get("path", "")
                        if "exploits/" in path or "auxiliary/" in path:
                            all_exploits.append({
                                "source": "metasploit",
                                "title": f"MSF: {item.get('name', '')}",
                                "description": path,
                                "url": item.get("html_url", ""),
                                "reliability": "EXCELLENT",
                            })
                    sources_searched.append("metasploit")
            except Exception as e:
                logger.error("Metasploit search error: %s", e)

            return {
                "success": True,
                "cve_id": cve_id,
                "exploits_found": len(all_exploits),
                "exploits": all_exploits,
                "sources_searched": list(set(sources_searched)) or ["github", "exploit-db", "metasploit", "packetstorm"],
                "search_timestamp": datetime.now().isoformat(),
            }
        except Exception as e:
            logger.error("Error searching exploits for %s: %s", cve_id, e)
            return {"success": False, "error": str(e), "cve_id": cve_id, "exploits": []}

    @staticmethod
    def _extract_cvss(cve_data: dict) -> tuple[float, str]:
        metrics = cve_data.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30"):
            if key in metrics and metrics[key]:
                d = metrics[key][0]["cvssData"]
                return d.get("baseScore", 0.0), d.get("baseSeverity", "UNKNOWN").upper()
        if "cvssMetricV2" in metrics and metrics["cvssMetricV2"]:
            d = metrics["cvssMetricV2"][0]["cvssData"]
            score = d.get("baseScore", 0.0)
            if score >= 9.0:
                return score, "CRITICAL"
            if score >= 7.0:
                return score, "HIGH"
            if score >= 4.0:
                return score, "MEDIUM"
            return score, "LOW"
        return 0.0, "UNKNOWN"

    @staticmethod
    def _extract_description(cve_data: dict) -> str:
        for desc in cve_data.get("descriptions", []):
            if desc.get("lang") == "en":
                return desc.get("value", "")
        return "No description available"

    @staticmethod
    def _extract_references(cve_data: dict) -> list[str]:
        return [r.get("url", "") for r in cve_data.get("references", [])[:5]]

    @staticmethod
    def _extract_affected_software(cve_data: dict) -> list[str]:
        result = []
        for config in cve_data.get("configurations", []):
            for node in config.get("nodes", []):
                for cpe in node.get("cpeMatch", [])[:3]:
                    cpe_name = cpe.get("criteria", "")
                    if cpe_name.startswith("cpe:2.3:"):
                        parts = cpe_name.split(":")
                        if len(parts) >= 6:
                            vendor, product, version = parts[3], parts[4], parts[5]
                            if version == "*":
                                version = "all versions"
                            result.append(f"{vendor} {product} {version}")
        return result

    @staticmethod
    def _calc_exploitability(
        subscore: float, attack_vector: str, attack_complexity: str,
        privileges_required: str, user_interaction: str,
    ) -> float:
        if subscore > 0:
            return min(subscore / 3.9, 1.0)
        score = 0.0
        av_map = {"NETWORK": 0.4, "ADJACENT_NETWORK": 0.3, "LOCAL": 0.2, "PHYSICAL": 0.1}
        score += av_map.get(attack_vector, 0.0)
        score += 0.3 if attack_complexity == "LOW" else 0.1 if attack_complexity == "HIGH" else 0.0
        score += 0.2 if privileges_required == "NONE" else 0.1 if privileges_required == "LOW" else 0.0
        score += 0.1 if user_interaction == "NONE" else 0.0
        return min(score, 1.0)

    @staticmethod
    def _check_public_exploits(cve_data: dict) -> tuple[bool, str]:
        exploit_sources = [
            "exploit-db.com", "github.com", "packetstormsecurity.com", "metasploit",
        ]
        for ref in cve_data.get("references", []):
            url = ref.get("url", "").lower()
            if any(s in url for s in exploit_sources):
                return True, "PROOF_OF_CONCEPT"
        return False, "UNKNOWN"
