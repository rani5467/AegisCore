import React from 'react';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import AlertsView from '../components/AlertsView';
import IncidentManager from '../components/IncidentManager';
import Siem from '../components/Siem';
import SocDashboard from '../components/SocDashboard';
import { TenantProvider } from '../context/TenantContext';
import { Permission } from '../utils/permissions';
import {
  clearActiveTenantSelectors,
  setActiveTenantSelectors,
  setToken,
  clearToken,
  getDashboardStats,
  getAlerts,
  getSocAlerts,
  updateAlertStatus,
  assignAlert,
  bulkUpdateAlerts,
  getUsers,
  getAuthUsers,
  getSocIncidents,
  getSocIncident,
  createSocIncident,
  updateSocIncidentStatus,
  assignSocIncident,
  addSocIncidentNote,
  linkSocIncidentAlerts,
  getSocAudit,
  getSocDashboard,
} from '../services/api';

describe('Phase 2.4.3 — Batch 1A-2 Remaining SOC API Synchronization', () => {
  const originalFetch = globalThis.fetch;
  const originalWebSocket = globalThis.WebSocket;

  beforeEach(() => {
    localStorage.clear();
    clearToken();
    clearActiveTenantSelectors();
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

  it('1. All Batch 1A-2 SOC wrappers preserve exact paths, methods, bodies, and auth/tenant headers via apiCall', async () => {
    setToken('jwt-soc-1a2-token');
    setActiveTenantSelectors({ orgId: 'org-soc-1', wsId: 'ws-soc-1' });

    const calls = [];
    globalThis.fetch = vi.fn(async (url, opts = {}) => {
      calls.push({
        url: String(url),
        method: opts.method || 'GET',
        headers: opts.headers || {},
        body: opts.body ? JSON.parse(opts.body) : undefined,
      });
      return new Response(JSON.stringify({ ok: true, alerts: [], incidents: [], users: [], audit: [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    await getDashboardStats();
    await getAlerts();
    await getSocAlerts('?sort=newest');
    await getSocAlerts({ status: 'new', severity: 'critical' });
    await updateAlertStatus('al-101', 'investigating');
    await assignAlert('al-101', 'analyst_bob');
    await bulkUpdateAlerts(['al-1', 'al-2'], 'resolved');
    await getUsers();
    await getAuthUsers();
    await getSocIncidents();
    await getSocIncident('inc-505');
    await createSocIncident({ title: 'Ransomware Outbreak', severity: 'critical', workspace_id: 'ws-soc-1' });
    await updateSocIncidentStatus('inc-505', 'contained');
    await assignSocIncident('inc-505', 'incident_commander');
    await addSocIncidentNote('inc-505', { author: 'lead', text: 'Isolated infected subnet' });
    await linkSocIncidentAlerts('inc-505', ['al-1', 'al-2']);
    await getSocAudit('?limit=100');
    await getSocAudit({ limit: 15 });
    await getSocDashboard();

    const expected = [
      { path: '/api/v1/dashboard/stats', method: 'GET', body: undefined, orgOnly: false },
      { path: '/api/v1/soc/alerts', method: 'GET', body: undefined, orgOnly: false },
      { path: '/api/v1/soc/alerts?sort=newest', method: 'GET', body: undefined, orgOnly: false },
      { path: '/api/v1/soc/alerts?status=new&severity=critical', method: 'GET', body: undefined, orgOnly: false },
      { path: '/api/v1/soc/alerts/al-101/status', method: 'PUT', body: { status: 'investigating' }, orgOnly: false },
      { path: '/api/v1/soc/alerts/al-101/assign', method: 'PUT', body: { assignee: 'analyst_bob' }, orgOnly: false },
      { path: '/api/v1/soc/alerts/bulk', method: 'POST', body: { ids: ['al-1', 'al-2'], status: 'resolved' }, orgOnly: false },
      { path: '/api/v1/auth/users', method: 'GET', body: undefined, orgOnly: false },
      { path: '/api/v1/auth/users', method: 'GET', body: undefined, orgOnly: false },
      { path: '/api/v1/soc/incidents', method: 'GET', body: undefined, orgOnly: false },
      { path: '/api/v1/soc/incidents/inc-505', method: 'GET', body: undefined, orgOnly: false },
      {
        path: '/api/v1/soc/incidents',
        method: 'POST',
        body: { title: 'Ransomware Outbreak', severity: 'critical', workspace_id: 'ws-soc-1' },
        orgOnly: false,
      },
      { path: '/api/v1/soc/incidents/inc-505/status', method: 'PUT', body: { status: 'contained' }, orgOnly: false },
      { path: '/api/v1/soc/incidents/inc-505/assign', method: 'PUT', body: { assignee: 'incident_commander' }, orgOnly: false },
      {
        path: '/api/v1/soc/incidents/inc-505/notes',
        method: 'POST',
        body: { author: 'lead', text: 'Isolated infected subnet' },
        orgOnly: false,
      },
      { path: '/api/v1/soc/incidents/inc-505/link-alerts', method: 'POST', body: { alert_ids: ['al-1', 'al-2'] }, orgOnly: false },
      { path: '/api/v1/soc/audit?limit=100', method: 'GET', body: undefined, orgOnly: true },
      { path: '/api/v1/soc/audit?limit=15', method: 'GET', body: undefined, orgOnly: true },
      { path: '/api/v1/soc/dashboard', method: 'GET', body: undefined, orgOnly: false },
    ];

    expect(calls).toHaveLength(expected.length);
    calls.forEach((actual, idx) => {
      const exp = expected[idx];
      expect(actual.url.endsWith(exp.path)).toBe(true);
      expect(actual.method).toBe(exp.method);
      expect(actual.body).toEqual(exp.body);
      expect(actual.headers.Authorization).toBe('Bearer jwt-soc-1a2-token');
      expect(actual.headers['X-Organization-ID']).toBe('org-soc-1');
      if (exp.orgOnly) {
        expect(actual.headers['X-Workspace-ID']).toBeUndefined();
      } else {
        expect(actual.headers['X-Workspace-ID']).toBe('ws-soc-1');
      }
    });
  });

  it('2. All Batch 1A-2 SOC wrappers delegate cleanly to injected caller when provided', async () => {
    const caller = vi.fn(async (endpoint, method = 'GET', body = null) => ({
      endpoint,
      method,
      body,
    }));

    await getDashboardStats(caller);
    await getAlerts(caller);
    await getSocAlerts('?sort=newest', caller);
    await getSocAlerts({ sort: 'oldest' }, caller);
    await updateAlertStatus(42, 'dismissed', caller);
    await assignAlert(42, 'sam', caller);
    await bulkUpdateAlerts([1, 2, 3], 'acknowledged', caller);
    await getUsers(caller);
    await getAuthUsers(caller);
    await getSocIncidents(caller);
    await getSocIncident(88, caller);
    await createSocIncident({ title: 'DDoS' }, caller);
    await updateSocIncidentStatus(88, 'closed', caller);
    await assignSocIncident(88, 'unassigned', caller);
    await addSocIncidentNote(88, { author: 'admin', text: 'Resolved' }, caller);
    await linkSocIncidentAlerts(88, [99], caller);
    await getSocAudit('?limit=50', caller);
    await getSocAudit({ limit: 20 }, caller);
    await getSocDashboard(caller);

    expect(caller).toHaveBeenCalledTimes(19);
    expect(caller.mock.calls[0]).toEqual(['/api/v1/dashboard/stats', 'GET']);
    expect(caller.mock.calls[1]).toEqual(['/api/v1/soc/alerts', 'GET']);
    expect(caller.mock.calls[2]).toEqual(['/api/v1/soc/alerts?sort=newest', 'GET']);
    expect(caller.mock.calls[3]).toEqual(['/api/v1/soc/alerts?sort=oldest', 'GET']);
    expect(caller.mock.calls[4]).toEqual(['/api/v1/soc/alerts/42/status', 'PUT', { status: 'dismissed' }]);
    expect(caller.mock.calls[5]).toEqual(['/api/v1/soc/alerts/42/assign', 'PUT', { assignee: 'sam' }]);
    expect(caller.mock.calls[6]).toEqual(['/api/v1/soc/alerts/bulk', 'POST', { ids: [1, 2, 3], status: 'acknowledged' }]);
    expect(caller.mock.calls[7]).toEqual(['/api/v1/auth/users', 'GET']);
    expect(caller.mock.calls[8]).toEqual(['/api/v1/auth/users', 'GET']);
    expect(caller.mock.calls[9]).toEqual(['/api/v1/soc/incidents', 'GET']);
    expect(caller.mock.calls[10]).toEqual(['/api/v1/soc/incidents/88', 'GET']);
    expect(caller.mock.calls[11]).toEqual(['/api/v1/soc/incidents', 'POST', { title: 'DDoS' }]);
    expect(caller.mock.calls[12]).toEqual(['/api/v1/soc/incidents/88/status', 'PUT', { status: 'closed' }]);
    expect(caller.mock.calls[13]).toEqual(['/api/v1/soc/incidents/88/assign', 'PUT', { assignee: 'unassigned' }]);
    expect(caller.mock.calls[14]).toEqual(['/api/v1/soc/incidents/88/notes', 'POST', { author: 'admin', text: 'Resolved' }]);
    expect(caller.mock.calls[15]).toEqual(['/api/v1/soc/incidents/88/link-alerts', 'POST', { alert_ids: [99] }]);
    expect(caller.mock.calls[16]).toEqual(['/api/v1/soc/audit?limit=50', 'GET']);
    expect(caller.mock.calls[17]).toEqual(['/api/v1/soc/audit?limit=20', 'GET']);
    expect(caller.mock.calls[18]).toEqual(['/api/v1/soc/dashboard', 'GET']);
  });

  it('3. AlertsView and IncidentManager route through default apiCall with headers when call prop is omitted', async () => {
    setToken('jwt-omitted-call');
    setActiveTenantSelectors({ orgId: 'org-test-3', wsId: 'ws-test-3' });

    const seenUrls = [];
    globalThis.fetch = vi.fn(async (url, opts = {}) => {
      seenUrls.push({ url: String(url), method: opts.method || 'GET', headers: opts.headers || {} });
      if (String(url).includes('/api/v1/soc/alerts')) {
        return new Response(JSON.stringify({ alerts: [{ id: 'al-omitted', severity: 'low', status: 'new' }] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (String(url).includes('/api/v1/auth/users')) {
        return new Response(JSON.stringify({ users: [{ username: 'admin' }] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (String(url).includes('/api/v1/soc/incidents')) {
        return new Response(JSON.stringify({ incidents: [{ id: 'inc-omitted', title: 'Test Inc', status: 'open' }] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({}), { status: 200, headers: { 'Content-Type': 'application/json' } });
    });

    const tenantVal = {
      user: { username: 'admin', role: 'admin', plan: 'enterprise', effective_permissions: Object.values(Permission) },
      organizations: [],
      workspaces: [],
      activeContext: { organization_id: 'org-test-3', workspace_id: 'ws-test-3' },
      effectivePermissions: Object.values(Permission),
      tenantSelectionRequired: false,
      tenantLoading: false,
      tenantError: null,
      tenantEpoch: 1,
      isDemoMode: false,
      selectOrganization: async () => true,
      selectWorkspace: async () => true,
    };

    render(
      <TenantProvider value={tenantVal}>
        <AlertsView backendOnline={true} />
        <IncidentManager backendOnline={true} />
      </TenantProvider>,
    );

    await waitFor(() => {
      const urls = seenUrls.map((s) => s.url);
      expect(urls.some((u) => u.includes('/api/v1/soc/alerts'))).toBe(true);
      expect(urls.some((u) => u.includes('/api/v1/auth/users'))).toBe(true);
      expect(urls.some((u) => u.includes('/api/v1/soc/incidents'))).toBe(true);
    });

    for (const req of seenUrls) {
      expect(req.headers.Authorization).toBe('Bearer jwt-omitted-call');
      expect(req.headers['X-Organization-ID']).toBe('org-test-3');
      expect(req.headers['X-Workspace-ID']).toBe('ws-test-3');
    }
  });

  it('4. Siem and SocDashboard route through default apiCall with proper headers when call prop is omitted', async () => {
    setToken('jwt-siem-soc');
    setActiveTenantSelectors({ orgId: 'org-test-4', wsId: 'ws-test-4' });

    const seenUrls = [];
    globalThis.fetch = vi.fn(async (url, opts = {}) => {
      seenUrls.push({ url: String(url), method: opts.method || 'GET', headers: opts.headers || {} });
      if (String(url).includes('/api/v1/soc/dashboard')) {
        return new Response(
          JSON.stringify({
            total_alerts: 5,
            open_alerts: 2,
            investigating_alerts: 1,
            total_incidents: 1,
            incident_status: { open: 1 },
            severity_distribution: { high: 2 },
            alert_volume_24h: [],
            top_alert_types: [],
            top_source_ips: [],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (String(url).includes('/api/v1/soc/metrics')) {
        return new Response(JSON.stringify({ sla_breach_count: 0 }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (String(url).includes('/api/v1/soc/incidents')) {
        return new Response(JSON.stringify({ incidents: [] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (String(url).includes('/api/v1/soc/alerts')) {
        return new Response(JSON.stringify({ alerts: [] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (String(url).includes('/api/v1/soc/evidence')) {
        return new Response(JSON.stringify([]), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (String(url).includes('/api/v1/soc/telemetry/risk-history')) {
        return new Response(JSON.stringify({ risk_history: [], current_risk: 10 }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (String(url).includes('/api/v1/soc/audit')) {
        return new Response(JSON.stringify({ audit: [] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (String(url).includes('/api/v1/dashboard/stats')) {
        return new Response(JSON.stringify({ critical_alerts: 0, high_alerts: 0, active_targets: 1 }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({}), { status: 200, headers: { 'Content-Type': 'application/json' } });
    });

    const tenantVal = {
      user: { username: 'admin', role: 'admin', plan: 'enterprise', effective_permissions: Object.values(Permission) },
      organizations: [],
      workspaces: [],
      activeContext: { organization_id: 'org-test-4', workspace_id: 'ws-test-4' },
      effectivePermissions: Object.values(Permission),
      tenantSelectionRequired: false,
      tenantLoading: false,
      tenantError: null,
      tenantEpoch: 1,
      isDemoMode: false,
      selectOrganization: async () => true,
      selectWorkspace: async () => true,
    };

    render(
      <TenantProvider value={tenantVal}>
        <Siem backendOnline={true} />
        <SocDashboard backendOnline={true} />
      </TenantProvider>,
    );

    await waitFor(() => {
      const urls = seenUrls.map((s) => s.url);
      expect(urls.some((u) => u.includes('/api/v1/soc/dashboard'))).toBe(true);
      expect(urls.some((u) => u.includes('/api/v1/soc/metrics'))).toBe(true);
      expect(urls.some((u) => u.includes('/api/v1/soc/evidence'))).toBe(true);
      expect(urls.some((u) => u.includes('/api/v1/soc/telemetry/risk-history'))).toBe(true);
      expect(urls.some((u) => u.includes('/api/v1/soc/audit'))).toBe(true);
      expect(urls.some((u) => u.includes('/api/v1/dashboard/stats'))).toBe(true);
    });

    for (const req of seenUrls) {
      expect(req.headers.Authorization).toBe('Bearer jwt-siem-soc');
      expect(req.headers['X-Organization-ID']).toBe('org-test-4');
      if (req.url.includes('/api/v1/soc/audit')) {
        expect(req.headers['X-Workspace-ID']).toBeUndefined();
      } else {
        expect(req.headers['X-Workspace-ID']).toBe('ws-test-4');
      }
    }
  });

  it('5. Error responses (403/500) surface cleanly to users without silent conversion to empty success', async () => {
    setToken('jwt-err-test');
    setActiveTenantSelectors({ orgId: 'org-err', wsId: 'ws-err' });

    globalThis.fetch = vi.fn(async (url) => {
      if (String(url).includes('/api/v1/soc/alerts')) {
        return new Response(JSON.stringify({ detail: 'Forbidden alert access' }), {
          status: 403,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (String(url).includes('/api/v1/soc/incidents')) {
        return new Response(JSON.stringify({ detail: 'Incident queue database error' }), {
          status: 500,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({}), { status: 200, headers: { 'Content-Type': 'application/json' } });
    });

    const tenantVal = {
      user: { username: 'analyst', role: 'operator', plan: 'pro', effective_permissions: [Permission.INCIDENT_READ] },
      organizations: [],
      workspaces: [],
      activeContext: { organization_id: 'org-err', workspace_id: 'ws-err' },
      effectivePermissions: [Permission.INCIDENT_READ],
      tenantSelectionRequired: false,
      tenantLoading: false,
      tenantError: null,
      tenantEpoch: 1,
      isDemoMode: false,
      selectOrganization: async () => true,
      selectWorkspace: async () => true,
    };

    render(
      <TenantProvider value={tenantVal}>
        <AlertsView backendOnline={true} />
        <IncidentManager backendOnline={true} />
      </TenantProvider>,
    );

    await waitFor(() => {
      expect(screen.getByText(/Forbidden alert access/i)).toBeTruthy();
      expect(screen.getByText(/Incident queue database error/i)).toBeTruthy();
    });
  });
});
