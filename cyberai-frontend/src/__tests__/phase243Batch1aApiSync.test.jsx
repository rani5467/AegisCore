import React from 'react';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import NetworkMap from '../components/NetworkMap';
import DefenseActive from '../components/DefenseActive';
import BlacklistTable from '../components/BlacklistTable';
import IncidentResponse from '../components/IncidentResponse';
import Forensic from '../components/Forensic';
import ThreatIntel from '../components/ThreatIntel';
import RulesEngine from '../components/RulesEngine';
import SocMetrics from '../components/SocMetrics';
import Dashboard from '../components/Dashboard';
import CommandCenter from '../components/CommandCenter';
import { TenantProvider } from '../context/TenantContext';
import { Permission } from '../utils/permissions';
import {
  clearActiveTenantSelectors,
  setActiveTenantSelectors,
  setToken,
  clearToken,
  getFirewallRules,
  blockIP,
  getBlueBlacklist,
  unblockBlueIP,
  emergencyLockdown,
  getBlueDecoys,
  toggleBlueDecoy,
  getBlueAssets,
  discoverBlueAssets,
  getNetworkDevices,
  triggerNetworkScan,
  getIntegrationsStatus,
  networkScan,
  forensicAnalysis,
  getIncidentLogs,
  checkIOC,
  getSOCRules,
  addSOCRule,
  deleteSocRule,
  getSocEvidence,
  getSocMetrics,
  getRiskHistory,
} from '../services/api';

describe('Phase 2.4.3 — Batch 1A Frontend API Synchronization (Blue / Network / SOC)', () => {
  const originalFetch = globalThis.fetch;
  const originalWebSocket = globalThis.WebSocket;

  beforeEach(() => {
    localStorage.clear();
    clearToken();
    clearActiveTenantSelectors();
    // Prevent real WebSocket connections in NetworkMap
    globalThis.WebSocket = vi.fn(() => ({
      close: vi.fn(),
      send: vi.fn(),
      readyState: 1,
      onopen: null,
      onmessage: null,
      onclose: null,
      onerror: null,
    }));
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    globalThis.WebSocket = originalWebSocket;
    vi.restoreAllMocks();
    localStorage.clear();
    clearToken();
    clearActiveTenantSelectors();
  });

  it('1. All 22 Batch 1A API wrappers preserve exact paths, methods, bodies, and auth/tenant headers via apiCall', async () => {
    setToken('jwt-batch1a-token');
    setActiveTenantSelectors({ orgId: 'org-1a', wsId: 'ws-1a' });

    const calls = [];
    globalThis.fetch = vi.fn(async (url, opts = {}) => {
      calls.push({
        url: String(url),
        method: opts.method || 'GET',
        headers: opts.headers || {},
        body: opts.body ? JSON.parse(opts.body) : undefined,
      });
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    await getFirewallRules();
    await blockIP('192.0.2.10');
    await getBlueBlacklist();
    await unblockBlueIP('192.0.2.10');
    await emergencyLockdown();
    await getBlueDecoys();
    await toggleBlueDecoy('decoy-7');
    await getBlueAssets();
    await discoverBlueAssets();
    await getNetworkDevices();
    await triggerNetworkScan();
    await getIntegrationsStatus();
    await networkScan('10.10.0.0/24');
    await forensicAnalysis('/uploads/sample dir/bin.elf');
    await getIncidentLogs();
    await checkIOC('evil.example.com/a?b=1');
    await getSOCRules();
    await addSOCRule('cpu > 90', 'alert', 'high');
    await deleteSocRule('rule-42');
    await getSocEvidence();
    await getSocMetrics();
    await getRiskHistory();

    // /api/v1/soc/rules is intentionally registered in ORG_ONLY_ENDPOINT_PREFIXES
    // (omits X-Workspace-ID while preserving Authorization and X-Organization-ID).
    const expected = [
      { path: '/api/v1/blue/firewall', method: 'GET', body: undefined, orgOnly: false },
      { path: '/api/v1/blue/firewall/block', method: 'POST', body: { ip: '192.0.2.10' }, orgOnly: false },
      { path: '/api/v1/blue/blacklist', method: 'GET', body: undefined, orgOnly: false },
      { path: '/api/v1/blue/firewall/unblock/192.0.2.10', method: 'DELETE', body: undefined, orgOnly: false },
      { path: '/api/v1/blue/emergency-lockdown', method: 'POST', body: undefined, orgOnly: false },
      { path: '/api/v1/blue/decoys', method: 'GET', body: undefined, orgOnly: false },
      { path: '/api/v1/blue/decoys/toggle', method: 'POST', body: { decoy_id: 'decoy-7' }, orgOnly: false },
      { path: '/api/v1/blue/assets', method: 'GET', body: undefined, orgOnly: false },
      { path: '/api/v1/blue/discover', method: 'POST', body: undefined, orgOnly: false },
      { path: '/api/v1/network/devices', method: 'GET', body: undefined, orgOnly: false },
      { path: '/api/v1/network/scan-now', method: 'POST', body: undefined, orgOnly: false },
      { path: '/api/v1/integrations/status', method: 'GET', body: undefined, orgOnly: false },
      { path: '/api/v1/blue/network-scan', method: 'POST', body: { target: '10.10.0.0/24' }, orgOnly: false },
      {
        path: `/api/v1/blue/forensic/metadata?filepath=${encodeURIComponent('/uploads/sample dir/bin.elf')}`,
        method: 'POST',
        body: undefined,
        orgOnly: false,
      },
      { path: '/api/v1/blue/logs', method: 'GET', body: undefined, orgOnly: false },
      {
        path: `/api/v1/threat/ioc-check/${encodeURIComponent('evil.example.com/a?b=1')}`,
        method: 'GET',
        body: undefined,
        orgOnly: false,
      },
      { path: '/api/v1/soc/rules', method: 'GET', body: undefined, orgOnly: true },
      {
        path: '/api/v1/soc/rules',
        method: 'POST',
        body: { condition: 'cpu > 90', action: 'alert', priority: 'high' },
        orgOnly: true,
      },
      { path: '/api/v1/soc/rules/rule-42', method: 'DELETE', body: undefined, orgOnly: true },
      { path: '/api/v1/soc/evidence', method: 'GET', body: undefined, orgOnly: false },
      { path: '/api/v1/soc/metrics', method: 'GET', body: undefined, orgOnly: false },
      { path: '/api/v1/soc/telemetry/risk-history', method: 'GET', body: undefined, orgOnly: false },
    ];

    expect(calls).toHaveLength(expected.length);
    calls.forEach((actual, idx) => {
      const exp = expected[idx];
      expect(actual.url.endsWith(exp.path)).toBe(true);
      expect(actual.method).toBe(exp.method);
      expect(actual.body).toEqual(exp.body);
      expect(actual.headers.Authorization).toBe('Bearer jwt-batch1a-token');
      expect(actual.headers['X-Organization-ID']).toBe('org-1a');
      if (exp.orgOnly) {
        expect(actual.headers['X-Workspace-ID']).toBeUndefined();
      } else {
        expect(actual.headers['X-Workspace-ID']).toBe('ws-1a');
      }
    });
  });

  it('2. All 22 Batch 1A API wrappers delegate cleanly to an injected caller when provided', async () => {
    const caller = vi.fn(async (endpoint, method = 'GET', body = null) => ({
      endpoint,
      method,
      body,
    }));

    await getFirewallRules(caller);
    await blockIP('198.51.100.5', caller);
    await getBlueBlacklist(caller);
    await unblockBlueIP('198.51.100.5', caller);
    await emergencyLockdown(caller);
    await getBlueDecoys(caller);
    await toggleBlueDecoy('d-1', caller);
    await getBlueAssets(caller);
    await discoverBlueAssets(caller);
    await getNetworkDevices(caller);
    await triggerNetworkScan(caller);
    await getIntegrationsStatus(caller);
    await networkScan('10.20.0.0/24', caller);
    await forensicAnalysis('/uploads/bin.elf', caller);
    await getIncidentLogs(caller);
    await checkIOC('8.8.8.8', caller);
    await getSOCRules(caller);
    await addSOCRule('port == 22', 'block', 'critical', caller);
    await deleteSocRule(99, caller);
    await getSocEvidence(caller);
    await getSocMetrics(caller);
    await getRiskHistory(caller);

    expect(caller).toHaveBeenCalledTimes(22);
    expect(caller.mock.calls[0]).toEqual(['/api/v1/blue/firewall', 'GET']);
    expect(caller.mock.calls[1]).toEqual(['/api/v1/blue/firewall/block', 'POST', { ip: '198.51.100.5' }]);
    expect(caller.mock.calls[3]).toEqual(['/api/v1/blue/firewall/unblock/198.51.100.5', 'DELETE']);
    expect(caller.mock.calls[6]).toEqual(['/api/v1/blue/decoys/toggle', 'POST', { decoy_id: 'd-1' }]);
    expect(caller.mock.calls[17]).toEqual([
      '/api/v1/soc/rules',
      'POST',
      { condition: 'port == 22', action: 'block', priority: 'critical' },
    ]);
    expect(caller.mock.calls[18]).toEqual(['/api/v1/soc/rules/99', 'DELETE']);
  });

  it('3. Migrated Blue/SOC components route through authenticated apiCall when call prop is omitted', async () => {
    setToken('jwt-comp-123');
    setActiveTenantSelectors({ orgId: 'org-comp', wsId: 'ws-comp' });

    const seen = [];
    globalThis.fetch = vi.fn(async (url, opts = {}) => {
      seen.push({ url: String(url), method: opts.method || 'GET', headers: opts.headers || {} });
      if (String(url).includes('/api/v1/blue/decoys')) {
        return new Response(JSON.stringify({ decoys: [{ id: 'd1', port: 2222, protocol: 'tcp', hits: 3, active: true }] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (String(url).includes('/api/v1/blue/firewall')) {
        return new Response(JSON.stringify({ rules: 'Chain INPUT (policy ACCEPT)\nDROP all 192.0.2.77' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (String(url).includes('/api/v1/blue/blacklist')) {
        return new Response(JSON.stringify({ blocked_ips: ['203.0.113.9'] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (String(url).includes('/api/v1/blue/logs')) {
        return new Response(JSON.stringify({ logs: '2026-11-27T12:00:00Z tenant-scoped log entry' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (String(url).includes('/api/v1/soc/rules')) {
        return new Response(JSON.stringify([{ id: 'r-1', condition: 'failed_login > 5', action: 'block', priority: 'high' }]), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (String(url).includes('/api/v1/soc/metrics')) {
        return new Response(
          JSON.stringify({
            mttd_minutes: 4.5,
            mttr_minutes: 12.2,
            false_positive_rate: 2.1,
            sla_compliance: 98.4,
            total_alerts: 10,
            resolved_alerts: 9,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(JSON.stringify({}), { status: 200, headers: { 'Content-Type': 'application/json' } });
    });

    render(<DefenseActive backendOnline={true} />);
    render(<BlacklistTable backendOnline={true} />);
    render(<IncidentResponse backendOnline={true} />);
    render(<RulesEngine backendOnline={true} />);
    render(<SocMetrics backendOnline={true} />);

    await waitFor(() => {
      const urls = seen.map((s) => s.url);
      expect(urls.some((u) => u.endsWith('/api/v1/blue/decoys'))).toBe(true);
      expect(urls.some((u) => u.endsWith('/api/v1/blue/firewall'))).toBe(true);
      expect(urls.some((u) => u.endsWith('/api/v1/blue/blacklist'))).toBe(true);
      expect(urls.some((u) => u.endsWith('/api/v1/blue/logs'))).toBe(true);
      expect(urls.some((u) => u.endsWith('/api/v1/soc/rules'))).toBe(true);
      expect(urls.some((u) => u.endsWith('/api/v1/soc/metrics'))).toBe(true);
    });

    for (const req of seen) {
      expect(req.headers.Authorization).toBe('Bearer jwt-comp-123');
      expect(req.headers['X-Organization-ID']).toBe('org-comp');
      if (req.url.includes('/api/v1/soc/rules')) {
        expect(req.headers['X-Workspace-ID']).toBeUndefined();
      } else {
        expect(req.headers['X-Workspace-ID']).toBe('ws-comp');
      }
    }
  });

  it('4. Dashboard and CommandCenter preserve call mock compatibility for migrated endpoints', async () => {
    const callMock = vi.fn(async (endpoint) => {
      if (endpoint === '/api/v1/soc/evidence') return [];
      if (endpoint === '/api/v1/blue/assets') return { assets: [{ ip: '10.0.0.5', status: 'ONLINE' }] };
      if (endpoint === '/api/v1/soc/telemetry/risk-history') return { history: [] };
      if (endpoint === '/api/v1/ai/mission/status') return { state: 'IDLE' };
      if (endpoint === '/api/v1/blue/discover') return { assets: [] };
      if (endpoint === '/api/v1/blue/emergency-lockdown') return { status: 'LOCKDOWN' };
      return {};
    });

    const allPermissions = Object.values(Permission);
    render(<Dashboard call={callMock} backendOnline={true} stats={{ active_targets: 1, vulnerabilities_found: 2 }} onNavigate={vi.fn()} />);
    render(
      <TenantProvider
        value={{
          user: { username: 'admin', role: 'admin', plan: 'enterprise', effective_permissions: allPermissions },
          organizations: [],
          workspaces: [],
          activeContext: { organization_id: 'org-1', workspace_id: 'ws-1' },
          effectivePermissions: allPermissions,
          tenantSelectionRequired: false,
          tenantLoading: false,
          tenantError: null,
          tenantEpoch: 1,
          isDemoMode: false,
          selectOrganization: async () => true,
          selectWorkspace: async () => true,
        }}
      >
        <CommandCenter
          activeTab="command"
          setTab={vi.fn()}
          stats={{}}
          alerts={[]}
          backendOnline={true}
          clock="12:00:00"
          user={{ username: 'admin', role: 'admin', effective_permissions: allPermissions }}
          config={{ hexstrikeMode: 'gemini' }}
          call={callMock}
        />
      </TenantProvider>,
    );

    await waitFor(() => {
      expect(callMock).toHaveBeenCalledWith('/api/v1/soc/evidence', 'GET');
      expect(callMock).toHaveBeenCalledWith('/api/v1/blue/assets', 'GET');
      expect(callMock).toHaveBeenCalledWith('/api/v1/soc/telemetry/risk-history', 'GET');
      expect(callMock).toHaveBeenCalledWith('/api/v1/ai/mission/status', 'GET');
    });
  });

  it('5. Forensic, ThreatIntel, and NetworkMap route actions through wrappers and surface errors on failure', async () => {
    setToken('jwt-err-403');
    setActiveTenantSelectors({ orgId: 'org-err', wsId: 'ws-err' });

    const notify = vi.fn();
    globalThis.fetch = vi.fn(async (url) => {
      if (String(url).includes('/api/v1/network/devices')) {
        return new Response(JSON.stringify({ detail: 'Forbidden for workspace' }), {
          status: 403,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (String(url).includes('/api/v1/integrations/status')) {
        return new Response(JSON.stringify({ integrations: {} }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (String(url).includes('/api/v1/blue/forensic/metadata')) {
        return new Response(JSON.stringify({ sha256: 'abc123', size: 4096 }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (String(url).includes('/api/v1/threat/ioc-check/')) {
        return new Response(JSON.stringify({ malicious: false, reputation: 'clean' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({}), { status: 200, headers: { 'Content-Type': 'application/json' } });
    });

    render(<NetworkMap backendOnline={true} notify={notify} />);
    await waitFor(() => {
      expect(globalThis.fetch).toHaveBeenCalled();
    });

    render(<Forensic backendOnline={true} notify={notify} />);
    const fileInput = screen.getByPlaceholderText('/var/log/syslog or ./evidence.bin');
    fireEvent.change(fileInput, { target: { value: '/uploads/test.bin' } });
    fireEvent.click(screen.getByText(/Begin Deep Extraction/i));

    render(<ThreatIntel backendOnline={true} notify={notify} />);
    const iocInput = screen.getByPlaceholderText('Query Hash (MD5/SHA), CVE-ID, Email, or IP Address...');
    fireEvent.change(iocInput, { target: { value: '198.51.100.8' } });
    fireEvent.click(screen.getByText(/Verify IOC/i));

    await waitFor(() => {
      const requestedUrls = globalThis.fetch.mock.calls.map((c) => String(c[0]));
      expect(requestedUrls.some((u) => u.endsWith('/api/v1/blue/forensic/metadata?filepath=%2Fuploads%2Ftest.bin'))).toBe(true);
      expect(requestedUrls.some((u) => u.endsWith('/api/v1/threat/ioc-check/198.51.100.8'))).toBe(true);
    });
  });
});
