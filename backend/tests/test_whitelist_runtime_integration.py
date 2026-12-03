"""Phase 2.4.6 Batch 7A-2 — Runtime Whitelist Policy Integration & Safe Cache Invalidation.

All tests mock discovery I/O and execute zero real network scans or probes.
"""

import asyncio
import ipaddress
import os
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core import rbac, security
from app.core.tenant_context import (
    ContextLifecycle,
    current_tenant_ctx,
    resolve_tenant_context,
)
from app.core.whitelist_policy import WhitelistErrorCode, WhitelistValidationError
from app.db import models
from app.db.session import Base, get_db
from app.main import app
from app.services.network_daemon import (
    NetworkDiscoveryDaemon,
    _validate_requested_networks,
    parse_authorized_networks,
)


def _mock_daemon_probes(daemon: NetworkDiscoveryDaemon, monkeypatch, ips_by_subnet=None, delay_event=None):
    """Stub all OS/socket discovery methods cleanly without performing real I/O."""
    ips_by_subnet = ips_by_subnet or {}

    monkeypatch.setattr(daemon, "_discover_routes_and_interfaces", lambda: ([], [], []))
    monkeypatch.setattr(daemon, "_read_arp_and_neigh_cache", lambda: {})
    monkeypatch.setattr(daemon, "_discover_ssdp_devices", lambda: {})
    monkeypatch.setattr(
        daemon,
        "_deep_profile_device",
        AsyncMock(return_value={"open_ports": [443], "services": [], "protocols": []}),
    )

    async def _fake_scan_subnet(subnet_str: str, max_hosts: int = 60):
        if delay_event is not None:
            await delay_event.wait()
        found_ips = ips_by_subnet.get(subnet_str, [])
        return [(ip, "online", [443], 2.5) for ip in found_ips]

    monkeypatch.setattr(daemon, "_scan_subnet_range", _fake_scan_subnet)


# ──────────────────────────────────────────────────────────────────────────────
# 1. Shared Policy Integration in parse_authorized_networks & _validate_requested_networks
# ──────────────────────────────────────────────────────────────────────────────

def test_parse_authorized_networks_valid_cidrs_and_bare_ip_normalization():
    nets = parse_authorized_networks(["10.10.0.5", "10.20.0.0/24", "2606:4700::1", "fd12:3456:789a::/48"])
    assert [str(n) for n in nets] == [
        "10.10.0.5/32",
        "10.20.0.0/24",
        "2606:4700::1/128",
        "fd12:3456:789a::/48",
    ]


@pytest.mark.parametrize(
    "bad_entries,expected_code",
    [
        (["10.10.0.5/24"], WhitelistErrorCode.INVALID_WHITELIST_TARGET),          # host bits set
        (["0.0.0.0/0"], WhitelistErrorCode.NETWORK_TARGET_TOO_BROAD),             # default route
        (["10.0.0.0/8"], WhitelistErrorCode.NETWORK_TARGET_TOO_BROAD),            # too broad v4
        (["2606:4700::/32"], WhitelistErrorCode.NETWORK_TARGET_TOO_BROAD),        # too broad v6
        (["127.0.0.1"], WhitelistErrorCode.RESERVED_NETWORK_DENIED),              # loopback v4
        (["::1"], WhitelistErrorCode.RESERVED_NETWORK_DENIED),                    # loopback v6
        (["169.254.169.254"], WhitelistErrorCode.RESERVED_NETWORK_DENIED),        # Cloud IMDS
        (["fe80::1"], WhitelistErrorCode.RESERVED_NETWORK_DENIED),                # link-local v6
        (["224.0.0.1"], WhitelistErrorCode.RESERVED_NETWORK_DENIED),              # multicast
        (["255.255.255.255"], WhitelistErrorCode.RESERVED_NETWORK_DENIED),        # broadcast
        (["192.0.2.0/24"], WhitelistErrorCode.RESERVED_NETWORK_DENIED),           # documentation default off
        (["evil.example.com"], WhitelistErrorCode.INVALID_WHITELIST_TARGET),      # hostname
        (["not-a-cidr/99"], WhitelistErrorCode.INVALID_WHITELIST_TARGET),         # malformed
        (["http://10.10.0.1"], WhitelistErrorCode.INVALID_WHITELIST_TARGET),      # URL
    ],
)
def test_parse_authorized_networks_rejects_prohibited_and_malformed_entries(bad_entries, expected_code):
    with pytest.raises(WhitelistValidationError) as exc_info:
        parse_authorized_networks(bad_entries)
    assert isinstance(exc_info.value, ValueError)
    assert exc_info.value.code == expected_code


def test_legacy_mixed_invalid_list_fails_closed_entirely_and_empty_stays_locked():
    # Empty list stays valid locked state
    assert parse_authorized_networks([]) == []
    assert parse_authorized_networks(None) == []
    with pytest.raises(PermissionError, match="NETWORK_TARGET_SCOPE_REQUIRED"):
        _validate_requested_networks(None, parse_authorized_networks([]))

    # One invalid entry among valid entries rejects ENTIRE list (never scans partial subset)
    with pytest.raises(WhitelistValidationError) as exc_info:
        parse_authorized_networks(["10.10.0.0/24", "legacy-bad-hostname.local", "10.20.0.0/24"])
    assert exc_info.value.code == WhitelistErrorCode.INVALID_WHITELIST_TARGET

    # Host-bit request target rejected cleanly by _validate_requested_networks (no strict=False expansion)
    allowed = parse_authorized_networks(["10.10.0.0/24"])
    assert [str(n) for n in _validate_requested_networks(["10.10.0.5"], allowed)] == ["10.10.0.5/32"]
    with pytest.raises(PermissionError, match="CROSS_TARGET_DENIED"):
        _validate_requested_networks(["10.10.0.5/24"], allowed)


# ──────────────────────────────────────────────────────────────────────────────
# 2. Tenant Isolation & Race-Safe Discovery Cache Invalidation
# ──────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_invalidate_tenant_snapshot_isolated_across_workspaces_and_orgs(monkeypatch):
    daemon = NetworkDiscoveryDaemon(interval_seconds=60)
    _mock_daemon_probes(
        daemon,
        monkeypatch,
        ips_by_subnet={"10.10.0.0/24": ["10.10.0.10"], "10.20.0.0/24": ["10.20.0.10"]},
    )

    net_a = [ipaddress.ip_network("10.10.0.0/24")]
    net_b = [ipaddress.ip_network("10.20.0.0/24")]

    # Populate snapshots for (org-1, ws-1), (org-1, ws-2), and (org-2, ws-1) (same ws ID, diff org!)
    await daemon.run_discovery_cycle(organization_id="org-1", workspace_id="ws-1", allowed_targets=net_a)
    await daemon.run_discovery_cycle(organization_id="org-1", workspace_id="ws-2", allowed_targets=net_b)
    await daemon.run_discovery_cycle(organization_id="org-2", workspace_id="ws-1", allowed_targets=net_b)

    assert len(daemon.get_devices("org-1", "ws-1")) == 1
    assert len(daemon.get_devices("org-1", "ws-2")) == 1
    assert len(daemon.get_devices("org-2", "ws-1")) == 1

    # Invalidating (org-1, ws-1) clears ONLY (org-1, ws-1); ws-2 & (org-2, ws-1) remain untouched
    gen = daemon.invalidate_tenant_snapshot("org-1", "ws-1")
    assert gen == 1
    assert daemon.get_devices("org-1", "ws-1") == []
    assert daemon.get_status("org-1", "ws-1")["total_devices_cached"] == 0
    assert len(daemon.get_devices("org-1", "ws-2")) == 1
    assert daemon.get_snapshot_generation("org-1", "ws-2") == 0
    assert len(daemon.get_devices("org-2", "ws-1")) == 1
    assert daemon.get_snapshot_generation("org-2", "ws-1") == 0

    # Missing org/ws fails closed
    with pytest.raises(ValueError, match="TENANT_WORKSPACE_REQUIRED"):
        daemon.invalidate_tenant_snapshot("", "ws-1")


@pytest.mark.asyncio
async def test_inflight_discovery_cannot_republish_stale_snapshot_after_invalidation(monkeypatch):
    daemon = NetworkDiscoveryDaemon(interval_seconds=60)
    gate = asyncio.Event()
    _mock_daemon_probes(
        daemon,
        monkeypatch,
        ips_by_subnet={"10.10.0.0/24": ["10.10.0.99"], "10.30.0.0/24": ["10.30.0.55"]},
        delay_event=gate,
    )

    old_net = [ipaddress.ip_network("10.10.0.0/24")]
    new_net = [ipaddress.ip_network("10.30.0.0/24")]

    # Start in-flight discovery on old CIDR; it pauses mid-scan inside _scan_subnet_range
    inflight_task = asyncio.create_task(
        daemon.run_discovery_cycle(organization_id="org-race", workspace_id="ws-race", allowed_targets=old_net)
    )
    await asyncio.sleep(0)  # allow task to start and capture gen=0 before reaching delay_event

    # Whitelist updates -> invalidate_tenant_snapshot advances generation 0 -> 1
    assert daemon.invalidate_tenant_snapshot("org-race", "ws-race") == 1

    # Unblock in-flight discovery so it completes after invalidation
    gate.set()
    inflight_summary = await inflight_task

    # Stale snapshot MUST NOT be published or returned as current
    assert inflight_summary["devices"] == []
    assert inflight_summary["scan_count"] == 0
    assert daemon.get_devices("org-race", "ws-race") == []
    assert daemon.get_status("org-race", "ws-race")["total_devices_cached"] == 0

    # New discovery started AFTER invalidation captures gen=1 and publishes current targets cleanly
    fresh_summary = await daemon.run_discovery_cycle(
        organization_id="org-race", workspace_id="ws-race", allowed_targets=new_net
    )
    assert [d["ip"] for d in fresh_summary["devices"]] == ["10.30.0.55"]
    assert [d["ip"] for d in daemon.get_devices("org-race", "ws-race", allowed_targets=new_net)] == ["10.30.0.55"]


@pytest.mark.asyncio
async def test_get_devices_summary_status_enforce_allowed_targets_filter_against_stale_cache(monkeypatch):
    daemon = NetworkDiscoveryDaemon(interval_seconds=60)
    _mock_daemon_probes(
        daemon,
        monkeypatch,
        ips_by_subnet={"10.10.0.0/24": ["10.10.0.10"]},
    )
    old_net = [ipaddress.ip_network("10.10.0.0/24")]
    await daemon.run_discovery_cycle(organization_id="org-f", workspace_id="ws-f", allowed_targets=old_net)

    # Even before explicit invalidation, reading with narrowed/replaced scope excludes 10.10.0.10
    new_net = [ipaddress.ip_network("10.99.0.0/24")]
    assert daemon.get_devices("org-f", "ws-f", allowed_targets=new_net) == []
    assert daemon.get_summary(0.0, "org-f", "ws-f", allowed_targets=new_net)["devices"] == []
    assert daemon.get_status("org-f", "ws-f", allowed_targets=new_net)["total_devices_cached"] == 0
    assert daemon.get_devices("org-f", "ws-f", allowed_targets=[]) == []


# ──────────────────────────────────────────────────────────────────────────────
# 3. Runtime Consumers (network_api.py & blue_team.py)
# ──────────────────────────────────────────────────────────────────────────────

@pytest.fixture
def isolated_runtime_env(tmp_path):
    db_path = str(tmp_path / "rt_wl.db")
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    db = SessionLocal()
    try:
        org = models.Organization(id="org-rt", slug="org-rt", name="Runtime Org", status="active")
        user = models.User(id=9101, username="rt_admin", hashed_password=security.hash_password("Pass123!"), role="admin", is_active=True)
        ws_valid = models.Workspace(id="ws-valid", organization_id="org-rt", slug="ws-valid", name="Valid", target_whitelist=["10.40.0.0/24"])
        ws_legacy_bad = models.Workspace(id="ws-legacy-bad", organization_id="org-rt", slug="ws-legacy-bad", name="Bad", target_whitelist=["10.40.0.0/24", "bad-host.local"])
        ws_loopback = models.Workspace(id="ws-loopback", organization_id="org-rt", slug="ws-loopback", name="Loopback", target_whitelist=["127.0.0.1/32"])
        ws_imds = models.Workspace(id="ws-imds", organization_id="org-rt", slug="ws-imds", name="IMDS", target_whitelist=["169.254.169.254"])
        ws_empty = models.Workspace(id="ws-empty", organization_id="org-rt", slug="ws-empty", name="Empty", target_whitelist=[])
        db.add_all([org, user, ws_valid, ws_legacy_bad, ws_loopback, ws_imds, ws_empty])
        db.flush()
        db.add(models.OrganizationMembership(user_id=9101, organization_id="org-rt", role="owner", status="active"))
        for wsid in ("ws-valid", "ws-legacy-bad", "ws-loopback", "ws-imds", "ws-empty"):
            db.add(models.WorkspaceMembership(user_id=9101, workspace_id=wsid, role="lead"))
        db.commit()
    finally:
        db.close()

    def override_db():
        s = SessionLocal()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = override_db
    token = security.create_access_token({"sub": "rt_admin", "role": "admin"})
    client = TestClient(app)
    yield client, token, SessionLocal
    app.dependency_overrides.clear()
    engine.dispose()


def test_network_and_blueteam_consumers_enforce_shared_policy_and_prevent_stale_leak(isolated_runtime_env, monkeypatch):
    client, token, SessionLocal = isolated_runtime_env
    daemon = NetworkDiscoveryDaemon(interval_seconds=60)
    _mock_daemon_probes(
        daemon,
        monkeypatch,
        ips_by_subnet={"10.40.0.0/24": ["10.40.0.22"], "10.50.0.0/24": ["10.50.0.33"]},
    )

    def hdr(wsid):
        return {"Authorization": f"Bearer {token}", "X-Organization-ID": "org-rt", "X-Workspace-ID": wsid}

    with patch("app.api.network_api.network_daemon", daemon), \
         patch("app.services.network_daemon.network_daemon", daemon):
        # 1. Mixed legacy invalid / loopback / IMDS / empty rejected fail-closed (403)
        for bad_ws in ("ws-legacy-bad", "ws-loopback", "ws-imds", "ws-empty"):
            assert client.get("/api/v1/network/devices", headers=hdr(bad_ws)).status_code == 403
            assert client.post("/api/v1/blue/discover", headers=hdr(bad_ws)).status_code == 403

        # 2. Valid workspace succeeds & populates cache with 10.40.0.22
        r_ok = client.get("/api/v1/network/devices", headers=hdr("ws-valid"))
        assert r_ok.status_code == 200
        assert [d["ip"] for d in r_ok.json()["devices"]] == ["10.40.0.22"]

        # Host-bit request target rejected cleanly (403)
        assert client.post("/api/v1/network/scan-now", headers=hdr("ws-valid"), json={"targets": ["10.40.0.22/24"]}).status_code == 403

        # 3. Whitelist updated to 10.50.0.0/24 -> cached 10.40.0.22 MUST NOT leak via /network/devices or /blue/assets!
        db = SessionLocal()
        try:
            ws = db.query(models.Workspace).filter(models.Workspace.id == "ws-valid").first()
            ws.target_whitelist = ["10.50.0.0/24"]
            db.commit()
        finally:
            db.close()

        # Even BEFORE explicit invalidation, /blue/assets must NOT expose out-of-scope cached 10.40.0.22
        pre_inv_assets = client.get("/api/v1/blue/assets", headers=hdr("ws-valid"))
        assert pre_inv_assets.status_code == 200
        assert "10.40.0.22" not in [a["ip"] for a in pre_inv_assets.json()["assets"]]

        # Explicit invalidation clears snapshot & advances generation; subsequent /network/devices scans 10.50.0.0/24
        daemon.invalidate_tenant_snapshot("org-rt", "ws-valid")
        r_after = client.get("/api/v1/network/devices", headers=hdr("ws-valid"))
        assert r_after.status_code == 200
        assert [d["ip"] for d in r_after.json()["devices"]] == ["10.50.0.33"]
        r_assets = client.get("/api/v1/blue/assets", headers=hdr("ws-valid"))
        assert r_assets.status_code == 200
        assert [a["ip"] for a in r_assets.json()["assets"]] == ["10.50.0.33"]
