import React from 'react';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, screen, fireEvent, waitFor, act, renderHook } from '@testing-library/react';
import NetworkMap from '../components/NetworkMap';
import ExploitDB from '../components/ExploitDB';
import { TenantProvider } from '../context/TenantContext';
import {
  clearActiveTenantSelectors,
  setActiveTenantSelectors,
  setToken,
  clearToken,
} from '../services/api';
import {
  TENANT_STORAGE_PREFIX,
  clearTenantScopedStorage,
  getTenantStorageKey,
  readTenantStorageItem,
  readTenantStorageJson,
  writeTenantStorageItem,
  writeTenantStorageJson,
} from '../utils/tenantStorage';

describe('Phase 2.4.2 — Architecture Cleanup Regressions', () => {
  const originalFetch = globalThis.fetch;
  const originalWebSocket = globalThis.WebSocket;

  beforeEach(() => {
    localStorage.clear();
    clearToken();
    clearActiveTenantSelectors();
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    globalThis.WebSocket = originalWebSocket;
    vi.restoreAllMocks();
    localStorage.clear();
    clearToken();
    clearActiveTenantSelectors();
  });

  it('1. NetworkMap uses authenticated API layer with org/ws headers even when call prop is omitted', async () => {
    setToken('jwt-netmap-123');
    setActiveTenantSelectors({ orgId: 'org-alpha', wsId: 'ws-a1' });

    const seenRequests = [];
    globalThis.fetch = vi.fn(async (url, opts = {}) => {
      seenRequests.push({
        url,
        method: opts.method || 'GET',
        headers: opts.headers || {},
      });
      if (url.endsWith('/api/v1/network/devices') || url.endsWith('/api/v1/network/scan-now')) {
        return new Response(
          JSON.stringify({
            total_devices: 1,
            online_count: 1,
            stealth_count: 0,
            wazoh_agents_count: 0,
            zabbix_hosts_count: 0,
            gateways: ['10.10.1.1'],
            interfaces: [{ interface: 'eth0', subnet: '10.10.1.0/24', ip: '10.10.1.2' }],
            last_scan_time: '2026-11-27T12:00:00Z',
            next_scan_time: '2026-11-27T12:01:00Z',
            scan_count: 1,
            scan_duration_seconds: 0.4,
            is_scanning: false,
            devices: [
              {
                id: 'dev-1',
                ip: '10.10.1.5',
                mac: '00:11:22:33:44:55',
                hostname: 'gateway-a1',
                device_name: 'gateway-a1',
                model: 'Linux',
                os: 'Linux',
                firmware: '1.0',
                vendor: 'Intel',
                device_type: 'gateway',
                status: 'online',
                interface: 'eth0',
                rtt_ms: 2.1,
                is_stealth: false,
                is_gateway: true,
                is_local_host: false,
                open_ports: [22],
                detection_method: 'arp',
                first_seen: '2026-11-27T12:00:00Z',
                last_seen: '2026-11-27T12:00:00Z',
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(JSON.stringify({ integrations: {} }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    render(<NetworkMap backendOnline />);

    await waitFor(() => {
      expect(screen.getAllByText('10.10.1.5').length).toBeGreaterThan(0);
    });

    const scanBtn = screen.getByRole('button', { name: /SCAN NOW/i });
    await act(async () => {
      fireEvent.click(scanBtn);
    });

    await waitFor(() => {
      expect(seenRequests.some((r) => r.url.endsWith('/api/v1/network/scan-now'))).toBe(true);
    });

    const devicesReq = seenRequests.find((r) => r.url.endsWith('/api/v1/network/devices'));
    const scanReq = seenRequests.find((r) => r.url.endsWith('/api/v1/network/scan-now'));
    for (const req of [devicesReq, scanReq]) {
      expect(req).toBeTruthy();
      expect(req.headers['Authorization']).toBe('Bearer jwt-netmap-123');
      expect(req.headers['X-Organization-ID']).toBe('org-alpha');
      expect(req.headers['X-Workspace-ID']).toBe('ws-a1');
    }
    expect(scanReq.method).toBe('POST');
  });

  it('2. tenantStorage namespaces data by (orgId, wsId) and preserves workspace histories across switches', () => {
    const wsA1 = { orgId: 'org-a', wsId: 'ws-1' };
    const wsA2 = { orgId: 'org-a', wsId: 'ws-2' };
    const wsB1 = { orgId: 'org-b', wsId: 'ws-1' };

    writeTenantStorageJson('cyberai_scan_history', [{ target: '10.10.1.10' }], wsA1);
    writeTenantStorageJson('cyberai_scan_history', [{ target: '10.20.2.20' }], wsA2);
    writeTenantStorageItem('cyberai_active_target', '172.16.5.5', wsB1);

    // Distinct keys and no cross-tenant read bleed
    expect(getTenantStorageKey('cyberai_scan_history', wsA1)).not.toBe(
      getTenantStorageKey('cyberai_scan_history', wsA2),
    );
    expect(readTenantStorageJson('cyberai_scan_history', [], wsA1)).toEqual([{ target: '10.10.1.10' }]);
    expect(readTenantStorageJson('cyberai_scan_history', [], wsA2)).toEqual([{ target: '10.20.2.20' }]);
    expect(readTenantStorageItem('cyberai_active_target', wsA1)).toBeNull();
    expect(readTenantStorageItem('cyberai_active_target', wsB1)).toBe('172.16.5.5');

    // Without active org (unauthenticated / demo mode), keys resolve null and never leak
    expect(getTenantStorageKey('cyberai_scan_history', { orgId: null, wsId: null })).toBeNull();
    writeTenantStorageJson('cyberai_scan_history', [{ target: 'demo-only' }], { orgId: null, wsId: null });
    expect(readTenantStorageJson('cyberai_scan_history', [], { orgId: null, wsId: null })).toEqual([]);

    // Non-destructive switch cleanup removes only legacy unscoped keys
    localStorage.setItem('cyberai_scan_history', 'legacy');
    clearTenantScopedStorage();
    expect(localStorage.getItem('cyberai_scan_history')).toBeNull();
    expect(readTenantStorageJson('cyberai_scan_history', [], wsA1)).toEqual([{ target: '10.10.1.10' }]);
    expect(readTenantStorageJson('cyberai_scan_history', [], wsA2)).toEqual([{ target: '10.20.2.20' }]);

    // Logout cleanup clears all namespaced tenant keys too
    clearTenantScopedStorage({ includeNamespaced: true });
    expect(readTenantStorageJson('cyberai_scan_history', [], wsA1)).toEqual([]);
    expect(readTenantStorageItem('cyberai_active_target', wsB1)).toBeNull();
  });

  it('3. useApi workspace switches preserve per-workspace namespaced storage and clear all on logout', async () => {
    setToken('jwt-switch-test');
    writeTenantStorageJson('cyberai_scan_history', [{ target: '10.0.1.50' }], { orgId: 'org-a', wsId: 'ws-a1' });
    writeTenantStorageJson('cyberai_scan_history', [{ target: '10.0.2.60' }], { orgId: 'org-a', wsId: 'ws-a2' });

    globalThis.WebSocket = vi.fn(function MockWS() {
      this.close = vi.fn();
    });

    const baseOrgs = [{ id: 'org-a', slug: 'org-a', name: 'Org Alpha', plan: 'enterprise', status: 'active', role: 'owner' }];
    const baseWss = [
      { id: 'ws-a1', organization_id: 'org-a', slug: 'ws-a1', name: 'WS A1', environment: 'prod', role: 'lead' },
      { id: 'ws-a2', organization_id: 'org-a', slug: 'ws-a2', name: 'WS A2', environment: 'prod', role: 'lead' },
    ];

    globalThis.fetch = vi.fn(async (url, opts = {}) => {
      if (url.endsWith('/api/v1/health')) return new Response(JSON.stringify({ status: 'ok' }), { status: 200 });
      if (url.endsWith('/api/v1/config/current')) return new Response(JSON.stringify({ status: 'success' }), { status: 200 });
      if (url.endsWith('/api/v1/auth/context')) {
        const wsId = opts?.headers?.['X-Workspace-ID'] || 'ws-a1';
        return new Response(
          JSON.stringify({
            user: { id: 1, username: 'alice', role: 'admin', plan: 'enterprise', default_org_id: 'org-a', default_ws_id: 'ws-a1' },
            organizations: baseOrgs,
            workspaces: baseWss,
            active_context: {
              organization_id: 'org-a',
              workspace_id: wsId,
              organization_role: 'owner',
              workspace_role: 'lead',
              scope: 'workspace',
              org_permissions: ['org:read'],
              ws_permissions: ['ws:read'],
              effective_permissions: ['org:read', 'ws:read'],
            },
            tenant_selection_required: false,
          }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({}), { status: 200 });
    });

    const { useApi } = await import('../hooks/useApi.js');
    const { result } = renderHook(() => useApi());

    await waitFor(() => {
      expect(result.current.activeContext?.workspace_id).toBe('ws-a1');
    });

    await act(async () => {
      await result.current.selectWorkspace('ws-a2');
    });
    expect(result.current.activeContext?.workspace_id).toBe('ws-a2');

    // Switching workspaces MUST preserve both workspaces' namespaced histories
    expect(readTenantStorageJson('cyberai_scan_history', [], { orgId: 'org-a', wsId: 'ws-a1' })).toEqual([
      { target: '10.0.1.50' },
    ]);
    expect(readTenantStorageJson('cyberai_scan_history', [], { orgId: 'org-a', wsId: 'ws-a2' })).toEqual([
      { target: '10.0.2.60' },
    ]);

    // Logging out wipes all namespaced tenant keys from localStorage
    act(() => {
      result.current.logout();
    });
    const remainingTenantKeys = Object.keys(localStorage).filter((k) => k.startsWith(TENANT_STORAGE_PREFIX));
    expect(remainingTenantKeys).toEqual([]);
  });

  it('4. ExploitDB bookmarks stay isolated per workspace when TenantProvider context switches', async () => {
    writeTenantStorageJson('cyberai_exploit_bookmarks', ['edb-111'], { orgId: 'org-a', wsId: 'ws-a1' });
    writeTenantStorageJson('cyberai_exploit_bookmarks', ['edb-222'], { orgId: 'org-a', wsId: 'ws-a2' });

    const makeCtx = (wsId) => ({
      user: { id: 1, username: 'alice', role: 'admin', plan: 'enterprise' },
      organizations: [],
      workspaces: [],
      activeContext: {
        organization_id: 'org-a',
        workspace_id: wsId,
        organization_role: 'owner',
        workspace_role: 'lead',
        scope: 'workspace',
        org_permissions: [],
        ws_permissions: [],
        effective_permissions: [],
      },
      effectivePermissions: [],
      tenantSelectionRequired: false,
      tenantLoading: false,
      tenantError: null,
      tenantEpoch: 1,
      isDemoMode: false,
      selectOrganization: async () => true,
      selectWorkspace: async () => true,
    });

    const mockCall = vi.fn(async () => ({ installed: true, status: 'ready', exploits: [] }));
    const { rerender } = render(
      <TenantProvider value={makeCtx('ws-a1')}>
        <ExploitDB call={mockCall} />
      </TenantProvider>,
    );

    await waitFor(() => {
      expect(readTenantStorageJson('cyberai_exploit_bookmarks', [], { orgId: 'org-a', wsId: 'ws-a1' })).toEqual(['edb-111']);
    });

    // Switch workspace in-place: ws-a2 must NOT overwrite ws-a2 with ws-a1's ['edb-111']
    rerender(
      <TenantProvider value={makeCtx('ws-a2')}>
        <ExploitDB call={mockCall} />
      </TenantProvider>,
    );

    await waitFor(() => {
      expect(readTenantStorageJson('cyberai_exploit_bookmarks', [], { orgId: 'org-a', wsId: 'ws-a2' })).toEqual(['edb-222']);
      expect(readTenantStorageJson('cyberai_exploit_bookmarks', [], { orgId: 'org-a', wsId: 'ws-a1' })).toEqual(['edb-111']);
    });
  });

  it('5. Consolidated test setup preserves active jsdom polyfills', async () => {
    await import('./setup.js');
    expect(typeof window.HTMLElement.prototype.scrollIntoView).toBe('function');
    expect(typeof window.matchMedia).toBe('function');
  });
});
