import aiohttp
import logging
import re
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session
from app.core import config
from app.core.tenant_context import (
    ContextLifecycle,
    current_tenant_ctx,
    resolve_optional_tenant_context,
)
from app.core.url_policy import assert_pinned_host as _pin


def _pin_url(url: str) -> str:
    """Validate URL against the pinned intel host allowlist and return the safe URL."""
    _pin(url)
    return url
from app.api.auth import get_current_user
from app.db.session import get_db

_logger = logging.getLogger(__name__)


def _pin_path(segment: str) -> str:
    """P1-D: interpolated path segments must carry no URL structure."""
    if not re.match(r"^[A-Za-z0-9_.@:-]+$", segment) or ".." in segment:
        raise ValueError(f"unsafe indicator path segment")
    return segment

router = APIRouter(prefix="/threat", tags=["threat"])

@router.get("/cve-feed")
async def get_cve_feed(limit: int = 20):
    """Get latest CVEs from NVD API with fallback to mock data if unavailable"""
    try:
        end_date = datetime.now(timezone.utc)
        start_date = end_date - timedelta(days=60) # Reduced window to speed up
        params = {
            "resultsPerPage": limit,
            "startIndex": 0,
            "pubStartDate": start_date.strftime("%Y-%m-%dT00:00:00.000"),
            "pubEndDate": end_date.strftime("%Y-%m-%dT23:59:59.999"),
        }
        async with aiohttp.ClientSession() as session:
            async with session.get(_pin_url("https://services.nvd.nist.gov/rest/json/cves/2.0"), params=params, timeout=aiohttp.ClientTimeout(total=5)) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    cves = []
                    for item in data.get("vulnerabilities", []):
                        cve = item.get("cve", {})
                        metrics = cve.get("metrics", {})
                        cvss_v3 = metrics.get("cvssMetricV31", [{}])[0].get("cvssData", {}) if metrics.get("cvssMetricV31") else {}
                        score = cvss_v3.get("baseScore", 0)
                        cves.append({
                            "id": cve.get("id"), "description": cve.get("descriptions", [{}])[0].get("value", "")[:200],
                            "cvss": score, "severity": "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low",
                            "published": cve.get("published", "")[:10]
                        })
                    cves.sort(key=lambda c: c.get("cvss", 0), reverse=True)
                    if cves:
                        return {"cves": cves, "source": "NVD NIST Live", "total": len(cves)}
    except Exception as _e:
        _logger.warning("NVD CVE feed unavailable: %s", _e)
    
    # Fallback removed - no fake data on UI
    return {"cves": [], "source": "API Unavailable", "total": 0}

@router.get("/ioc-check/{indicator}")
async def check_ioc(
    indicator: str,
    request: Request,
    user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Smart IOC routing: Uses Free Authless APIs (CIRCL, EmailRep) or VT for IPs"""
    indicator = indicator.strip()

    _tc_lifecycle = ContextLifecycle(context_type="request")
    _tenant_ctx = resolve_optional_tenant_context(
        db=db,
        current_user=user,
        org_selector=request.headers.get("X-Organization-ID"),
        ws_selector=request.headers.get("X-Workspace-ID"),
        request_id=request.headers.get("X-Request-ID") or request.headers.get("X-Correlation-ID"),
        lifecycle=_tc_lifecycle,
    )
    
    # 1. CVE Check (CIRCL CVE Search)
    if re.match(r"^CVE-\d{4}-\d{4,}$", indicator, re.IGNORECASE):
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(f"https://cve.circl.lu/api/cve/{_pin_path(indicator)}", timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        if data:
                            return {
                                "indicator": indicator, "source": "CIRCL CVE Search", "type": "cve",
                                "details": {
                                    "cvss": data.get("cvss"),
                                    "summary": data.get("summary"),
                                    "published": data.get("Published")
                                }
                            }
                        return {"error": f"CVE {indicator} non trouvé dans la base CIRCL."}
        except Exception as _e:
            _logger.warning("CIRCL CVE search failed for %s: %s", indicator, _e)
            return {"error": "CIRCL CVE API inaccessible."}

    # 2. Hash Check (CIRCL Hashlookup)
    if re.match(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$", indicator):
        hash_type = "md5" if len(indicator) == 32 else "sha1" if len(indicator) == 40 else "sha256"
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(f"https://hashlookup.circl.lu/lookup/{hash_type}/{_pin_path(indicator)}", timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        return {
                            "indicator": indicator, "source": "CIRCL Hashlookup", "type": "hash",
                            "details": {
                                "file_name": data.get("FileName"),
                                "file_size": data.get("FileSize"),
                                "known_malware": "Non (Fichier Connu/Légitime)" if data.get("KnownMalicious") is None else "Potentiel",
                                "source_db": data.get("source")
                            }
                        }
                    elif resp.status == 404:
                        return {"error": "Hash inconnu. Non présent dans la base NSRL/CIRCL."}
        except Exception as _e:
            _logger.warning("CIRCL hash lookup failed for %s: %s", indicator, _e)
            return {"error": "CIRCL Hash API inaccessible."}

    # 3. Email Check (EmailRep.io)
    if re.match(r"^[\w\.-]+@[\w\.-]+\.\w+$", indicator):
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(f"https://emailrep.io/{_pin_path(indicator)}", timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        return {
                            "indicator": indicator, "source": "EmailRep.io", "type": "email",
                            "details": {
                                "reputation": data.get("reputation"),
                                "suspicious": data.get("suspicious"),
                                "references": data.get("references"),
                                "blacklisted": data.get("details", {}).get("blacklisted")
                            }
                        }
        except Exception as _e:
            _logger.warning("EmailRep check failed for %s: %s", indicator, _e)
            return {"error": "EmailRep API inaccessible."}

    # 4. IP / Domain Fallback (VirusTotal - Requires API Key)
    from app.core import vault
    vt_key = None
    try:
        if _tenant_ctx is not None and _tenant_ctx.organization_id:
            _ctx_token = current_tenant_ctx.set(_tenant_ctx)
            try:
                _caller_user = f"user:{_tenant_ctx.user_id}" if _tenant_ctx.user_id is not None else "system"
                vt_key = vault.get_runtime_credential(
                    "virustotal",
                    db=db,
                    organization_id=_tenant_ctx.organization_id,
                    user=_caller_user,
                )
            finally:
                current_tenant_ctx.reset(_ctx_token)
    finally:
        _tc_lifecycle.close(reason="request_completed")
    vt_key = vt_key or config.VIRUSTOTAL_API_KEY
    if vt_key:
        is_ip = re.match(r"^\d{1,3}(\.\d{1,3}){3}$", indicator)
        endpoint = f"https://www.virustotal.com/api/v3/ip_addresses/{indicator}" if is_ip else f"https://www.virustotal.com/api/v3/domains/{indicator}"
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(endpoint, headers={"x-apikey": vt_key}, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                        return {
                            "indicator": indicator, "source": "VirusTotal", "type": "network",
                            "details": {
                                "malicious": stats.get("malicious", 0),
                                "suspicious": stats.get("suspicious", 0),
                                "harmless": stats.get("harmless", 0)
                            }
                        }
        except Exception as _e:
            _logger.warning("VirusTotal lookup failed for %s: %s", indicator, vault.redact_secrets(str(_e)))
        finally:
            del vt_key
    
    return {"error": "Les IPs et Domaines requièrent une clé VirusTotal. Les APIs gratuites supportent: Hashes (MD5/SHA1/SHA256), CVEs (CVE-XXXX-XXXX), et Emails."}
