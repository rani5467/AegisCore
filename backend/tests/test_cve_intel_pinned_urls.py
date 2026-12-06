"""Regression tests ensuring threat intel & CVE intel pass full https:// URLs after pinning."""
from unittest.mock import AsyncMock, MagicMock, patch
import pytest

from app.api import threat
from app.services.cve_intel import CVEIntelligenceManager, NVD_API_BASE, GITHUB_API_BASE, GITHUB_CODE_BASE


def test_cve_intel_requests_receive_full_https_urls():
    captured_urls = []

    class FakeResp:
        status_code = 200

        def json(self):
            return {"vulnerabilities": [], "items": []}

    def fake_get(url, **kwargs):
        captured_urls.append(url)
        return FakeResp()

    mgr = CVEIntelligenceManager()
    with patch("app.services.cve_intel.requests.get", side_effect=fake_get), \
         patch("app.services.cve_intel._time.sleep"):
        mgr.fetch_latest_cves(hours=1, severity_filter="CRITICAL")
        mgr.search_existing_exploits("CVE-2024-0001")

    assert captured_urls, "Expected requests.get to be called"
    for url in captured_urls:
        assert url.startswith("https://"), f"Expected https:// URL, got {url!r}"
        assert url in {NVD_API_BASE, GITHUB_API_BASE, GITHUB_CODE_BASE}


@pytest.mark.asyncio
async def test_threat_cve_feed_uses_full_https_url():
    captured_urls = []

    class FakeResponseCtx:
        status = 200

        async def json(self):
            return {"vulnerabilities": []}

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    class FakeSession:
        def get(self, url, **kwargs):
            captured_urls.append(url)
            return FakeResponseCtx()

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    with patch("app.api.threat.aiohttp.ClientSession", return_value=FakeSession()):
        res = await threat.get_cve_feed(limit=5)

    assert captured_urls == ["https://services.nvd.nist.gov/rest/json/cves/2.0"]
    assert res["source"] == "API Unavailable"
