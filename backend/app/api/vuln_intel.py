import logging
from fastapi import APIRouter, Depends
from app.services.cve_intel import CVEIntelligenceManager
from app.core.deps import require_user

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/vuln-intel", tags=["vuln-intel"], dependencies=[Depends(require_user)])

_cve_mgr = CVEIntelligenceManager()


@router.get("/cves")
async def get_cves(hours: int = 24, severity: str = "HIGH,CRITICAL"):
    """Fetch latest CVEs from NVD with severity filter."""
    return _cve_mgr.fetch_latest_cves(hours=hours, severity_filter=severity)


@router.get("/cves/{cve_id}/analyze")
async def analyze_cve(cve_id: str):
    """Analyze a specific CVE for exploitability scoring."""
    return _cve_mgr.analyze_cve_exploitability(cve_id)


@router.get("/cves/{cve_id}/exploits")
async def search_exploits(cve_id: str):
    """Search for existing exploits (GitHub PoCs, Metasploit modules)."""
    return _cve_mgr.search_existing_exploits(cve_id)


@router.get("/cves/{cve_id}/full")
async def full_cve_intel(cve_id: str):
    """Full CVE intelligence: analyze + exploit search combined."""
    analysis = _cve_mgr.analyze_cve_exploitability(cve_id)
    exploits = _cve_mgr.search_existing_exploits(cve_id)
    return {
        "analysis": analysis,
        "exploits": exploits,
    }
