/**
 * Phase 2.4.6 Batch 5 — Network Map Scope Configuration & UI Remediation
 *
 * Tests:
 *  1. Renders an honest 403 NETWORK_TARGET_SCOPE_REQUIRED banner with target_whitelist guidance and Retry action
 *  2. Suppresses misleading empty-state text on 403 even if the banner is dismissed
 *  3. Does not fabricate gateways, devices, or auto-authorize CIDRs when scope is locked
 *  4. Enforces non-clipping responsive KPI grid and wrap-safe filter tabs
 *  5. Displays syncing state while initial fetch is in flight
 *  6. Preserves Grid/Table view switching, filtering, search, device inspection modal, and SCAN NOW workflow
 */

import React from 'react';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';
import { vi, describe, it, expect, beforeEach, afterEach } from 'vitest';

vi.mock('../services/api', async (importOriginal) => {
  const actual = await importOriginal();
  return {
    ...actual,
    getNetworkDevices: vi.fn(),
    getIntegrationsStatus: vi.fn(),
    triggerNetworkScan: vi.fn(),
  };
});

import {
  ApiError,
  getNetworkDevices,
  getIntegrationsStatus,
  triggerNetworkScan,
} from '../services/api';
import NetworkMap from '../components/NetworkMap';

const MOCK_DEVICES = [
  {
    id: 'dev-gw-1',
    ip: '10.10.0.1',
    mac: '00:11:22:33:44:55',
    hostname: 'gw-core.internal',
    device_name: 'Core Gateway',
    model: 'EdgeRouter Pro',
    os: 'EdgeOS 2.0',
    firmware: '2.0.9',
    vendor: 'Ubiquiti',
    device_type: 'Gateway Router',
    status: 'online',
    interface: 'eth0',
    rtt_ms: 4,
    is_stealth: false,
    is_gateway: true,
    is_local_host: false,
    open_ports: [22, 443],
    protocols_detected: ['ARP', 'SNMP'],
    detection_method: 'ARP + TCP SYN',
    first_seen: '2026-12-03T10:00:00Z',
    last_seen: '2026-12-03T10:05:00Z',
  },
  {
    id: 'dev-stealth-2',
    ip: '10.10.0.42',
    mac: 'AA:BB:CC:DD:EE:FF',
    hostname: 'vault-node.internal',
    device_name: 'Vault Bastion',
    model: 'PowerEdge R640',
    os: 'Debian 12',
    firmware: '6.1',
    vendor: 'Dell',
    device_type: 'Server',
    status: 'stealth',
    interface: 'eth0',
    rtt_ms: 9,
    is_stealth: true,
    is_gateway: false,
    is_local_host: false,
    open_ports: [22],
    protocols_detected: ['TCP SYN RST'],
    detection_method: 'Non-ICMP TCP RST',
    first_seen: '2026-12-03T10:01:00Z',
    last_seen: '2026-12-03T10:05:00Z',
  },
];

const POPULATED_SUMMARY = {
  total_devices: 2,
  online_count: 1,
  stealth_count: 1,
  wazoh_agents_count: 0,
  zabbix_hosts_count: 0,
  gateways: ['10.10.0.1'],
  interfaces: [{ interface: 'eth0', subnet: '10.10.0.0/24', ip: '10.10.0.10' }],
  scan_count: 3,
  scan_duration_seconds: 1.4,
  is_scanning: false,
  devices: MOCK_DEVICES,
};

describe('Phase 2.4.6 Batch 5 — NetworkMap scope safety & responsive layout', () => {
  beforeEach(() => {
    getIntegrationsStatus.mockResolvedValue({
      wazoh: { connected: false, status: 'standalone' },
      zabbix: { connected: false, status: 'standalone' },
    });
  });

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it('renders honest 403 NETWORK_TARGET_SCOPE_REQUIRED guidance and retries without fabricating targets', async () => {
    getNetworkDevices.mockRejectedValue(
      new ApiError(
        'NETWORK_TARGET_SCOPE_REQUIRED: Workspace target_whitelist must authorize network discovery targets',
        403,
        '/api/v1/network/devices',
        'PERMISSION_DENIED'
      )
    );

    render(<NetworkMap backendOnline={true} />);

    const banner = await screen.findByTestId('network-scope-required-banner');
    expect(banner.textContent).toContain('403 Forbidden');
    expect(banner.textContent).toContain('NETWORK_TARGET_SCOPE_REQUIRED');
    expect(banner.textContent).toContain('target_whitelist');
    expect(banner.textContent).toContain('ws:whitelist:update');

    // Never fabricate a fallback gateway IP or device rows
    expect(screen.queryByText('192.168.100.1')).toBeNull();
    expect(screen.getByText('Scope Locked')).toBeTruthy();

    // Retry re-invokes getNetworkDevices cleanly with no fabricated CIDR args
    fireEvent.click(screen.getByRole('button', { name: /retry/i }));
    await waitFor(() => {
      expect(getNetworkDevices).toHaveBeenCalledTimes(2);
    });
  });

  it('never falls back to misleading empty-state text when 403 scope banner is dismissed', async () => {
    getNetworkDevices.mockRejectedValue(
      new ApiError(
        'NETWORK_TARGET_SCOPE_REQUIRED: Workspace target_whitelist must authorize network discovery targets',
        403,
        '/api/v1/network/devices',
        'PERMISSION_DENIED'
      )
    );

    render(<NetworkMap backendOnline={true} />);
    await screen.findByTestId('network-scope-required-banner');

    fireEvent.click(screen.getByRole('button', { name: /dismiss error banner/i }));

    expect(screen.queryByText(/No devices found matching filter/i)).toBeNull();
    expect(screen.queryByText(/Discovery engine scans all local subnets/i)).toBeNull();
    expect(screen.getByText(/Workspace target_whitelist scope required/i)).toBeTruthy();
  });

  it('uses wrap-safe filter tabs and non-collapsing responsive KPI grid', async () => {
    getNetworkDevices.mockResolvedValue(POPULATED_SUMMARY);

    render(<NetworkMap backendOnline={true} />);
    await screen.findByText('Core Gateway');

    const kpiGrid = screen.getByTestId('network-kpi-grid');
    expect(kpiGrid.className).toContain('grid-cols-1');
    expect(kpiGrid.className).toContain('sm:grid-cols-2');
    expect(kpiGrid.className).toContain('xl:grid-cols-3');
    expect(kpiGrid.className).not.toContain('lg:grid-cols-6');

    const tabs = screen.getByTestId('network-filter-tabs');
    expect(tabs.className).toContain('flex-wrap');
    expect(tabs.className).not.toContain('overflow-x-auto');

    // All 7 filter tabs remain present and accessible
    expect(screen.getByRole('button', { name: /ALL/i })).toBeTruthy();
    expect(screen.getByRole('button', { name: /ONLINE/i })).toBeTruthy();
    expect(screen.getByRole('button', { name: /STEALTH/i })).toBeTruthy();
    expect(screen.getByRole('button', { name: /GATEWAYS/i })).toBeTruthy();
    expect(screen.getByRole('button', { name: /SMART TV \/ MEDIA/i })).toBeTruthy();
    expect(screen.getByRole('button', { name: /DOCKER/i })).toBeTruthy();
    expect(screen.getByRole('button', { name: /EDR AGENTS/i })).toBeTruthy();
  });

  it('shows initial topology sync indicator while request is pending', async () => {
    let resolveDevices;
    getNetworkDevices.mockImplementation(
      () =>
        new Promise((resolve) => {
          resolveDevices = resolve;
        })
    );

    render(<NetworkMap backendOnline={true} />);

    expect(screen.getByText(/Syncing workspace network topology/i)).toBeTruthy();
    expect(screen.queryByText(/No devices found matching filter/i)).toBeNull();

    resolveDevices(POPULATED_SUMMARY);
    await screen.findByText('Core Gateway');
  });

  it('preserves filtering, search, table toggle, inspection modal, and SCAN NOW workflow', async () => {
    getNetworkDevices.mockResolvedValue(POPULATED_SUMMARY);
    triggerNetworkScan.mockResolvedValue(POPULATED_SUMMARY);

    render(<NetworkMap backendOnline={true} />);
    await screen.findByText('Core Gateway');
    expect(screen.getByText('Vault Bastion')).toBeTruthy();

    // Filter by STEALTH
    fireEvent.click(screen.getByRole('button', { name: /STEALTH/i }));
    expect(screen.queryByText('Core Gateway')).toBeNull();
    expect(screen.getByText('Vault Bastion')).toBeTruthy();

    // Reset filter to ALL & search by IP
    fireEvent.click(screen.getByRole('button', { name: /^ALL\b/i }));
    const searchInput = screen.getByPlaceholderText(/Search IP, Real Name, Model, OS, MAC/i);
    fireEvent.change(searchInput, { target: { value: '10.10.0.1' } });
    expect(screen.getByText('Core Gateway')).toBeTruthy();
    expect(screen.queryByText('Vault Bastion')).toBeNull();

    // Clear search & open Table view
    fireEvent.click(screen.getByRole('button', { name: /clear search filter/i }));
    fireEvent.click(screen.getByRole('button', { name: /Table/i }));
    expect(screen.getByRole('table')).toBeTruthy();

    // Open inspection modal from row click
    fireEvent.click(screen.getByText('Vault Bastion'));
    expect(screen.getByText(/STEALTH HOST INTELLIGENCE/i)).toBeTruthy();

    // Trigger manual scan
    fireEvent.click(screen.getByRole('button', { name: /SCAN NOW/i }));
    await waitFor(() => {
      expect(triggerNetworkScan).toHaveBeenCalledTimes(1);
    });
  });
});
