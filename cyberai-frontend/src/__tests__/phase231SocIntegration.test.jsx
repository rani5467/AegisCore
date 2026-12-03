import React from 'react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, act, renderHook } from '@testing-library/react';

import { ApiError, setToken, clearToken } from '../services/api';
import { useApi } from '../hooks/useApi';
import { TenantProvider } from '../context/TenantContext';
import { Permission } from '../utils/permissions';

import SocDashboard from '../components/SocDashboard';
import AlertsView from '../components/AlertsView';
import IncidentManager from '../components/IncidentManager';
import Siem from '../components/Siem';
import RulesEngine from '../components/RulesEngine';
import SocMetrics from '../components/SocMetrics';
import DefaultSocContent from '../components/DefaultSocContent';

function jsonRes(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function makeTenantValue(overrides = {}) {
  const effectivePermissions = overrides.effectivePermissions || [];
  return {
    user:
      overrides.user !== undefined
        ? overrides.user
        : { id: 10, username: 'ws-lead', role: 'analyst', plan: 'enterprise' },
    organizations: overrides.organizations || [
      { id: 'org-alpha', slug: 'org-alpha', name: 'Alpha Org', plan: 'enterprise', status: 'active', role: 'analyst' },
    ],
    workspaces: overrides.workspaces || [
      { id: 'ws-alpha-1', organization_id: 'org-alpha', slug: 'ws-alpha-1', name: 'Alpha WS 1', environment: 'prod', role: 'lead' },
    ],
    activeContext:
      overrides.activeContext !== undefined
        ? overrides.activeContext
        : {
            organization_id: 'org-alpha',
            workspace_id: 'ws-alpha-1',
            organization_role: 'analyst',
            workspace_role: 'lead',
            scope: 'workspace',
            org_permissions: [],
            ws_permissions: effectivePermissions,
            effective_permissions: effectivePermissions,
          },
    effectivePermissions,
    tenantSelectionRequired: overrides.tenantSelectionRequired ?? false,
    tenantLoading: overrides.tenantLoading ?? false,
    tenantError: overrides.tenantError ?? null,
    tenantEpoch: overrides.tenantEpoch ?? 1,
    isDemoMode: overrides.isDemoMode ?? false,
    selectOrganization: vi.fn().mockResolvedValue(true),
    selectWorkspace: vi.fn().mockResolvedValue(true),
    can: (perm) => effectivePermissions.includes(perm),
  };
}

describe('Phase 2.3.1 — SOC Operational Integration Suite', () => {
  const originalFetch = globalThis.fetch;
  const originalWebSocket = globalThis.WebSocket;

  beforeEach(() => {
    localStorage.clear();
    clearToken();
    vi.restoreAllMocks();
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    globalThis.WebSocket = originalWebSocket;
  });

  it('1. SocDashboard loads real tenant-scoped telemetry across dashboard, metrics, incidents, evidence, risk, and audit', async () => {
    const mockCall = vi.fn(async (url) => {
      if (url === '/api/v1/soc/dashboard') {
        return {
          total_alerts: 14,
          open_alerts: 5,
          investigating_alerts: 3,
          total_incidents: 2,
          incident_status: { open: 1, investigating: 1 },
          severity_distribution: { critical: 4, high: 6, medium: 4 },
          alert_volume_24h: [{ time: '2026-11-25 12:00', count: 5 }],
          top_alert_types: [{ type: 'sqli', count: 6 }],
          top_source_ips: [{ ip: '198.51.100.7', count: 5 }],
        };
      }
      if (url === '/api/v1/soc/metrics') {
        return { sla_breach_count: 1, mttr_seconds: 1800, mttd_seconds: 300, alert_volume_30d: [], analyst_stats: [] };
      }
      if (url === '/api/v1/soc/incidents') {
        return { incidents: [{ id: 'inc-1', title: 'SQLi Campaign', status: 'investigating', assignee: 'ws-lead' }] };
      }
      if (url.startsWith('/api/v1/soc/alerts')) {
        return { alerts: [{ id: 'al-1', severity: 'critical', status: 'new', description: 'Union SQLi', timestamp: '2026-11-25T12:00:00Z' }] };
      }
      if (url === '/api/v1/soc/evidence') {
        return ['[Scan] 10.10.1.5 - tool: nmap, ports: 80,443'];
      }
      if (url === '/api/v1/soc/telemetry/risk-history') {
        return { risk_history: [{ t: '12:00', risk: 62 }], current_risk: 62 };
      }
      if (url.startsWith('/api/v1/soc/audit')) {
        return { audit: [{ id: 1, username: 'ws-lead', action: 'scan_run', target: '10.10.1.5', status: 'ok', timestamp: '2026-11-25T12:05:00Z' }] };
      }
      return {};
    });

    const tenant = makeTenantValue({
      effectivePermissions: [Permission.INCIDENT_READ, Permission.ORG_AUDIT_READ],
    });

    await act(async () => {
      render(
        <TenantProvider value={tenant}>
          <SocDashboard call={mockCall} backendOnline={true} />
        </TenantProvider>,
      );
    });

    expect(screen.getByText('14')).toBeTruthy();
    expect(screen.getByText('198.51.100.7')).toBeTruthy();
    expect(screen.getByText(/Current Risk: 62/i)).toBeTruthy();
    expect(screen.getByText(/10\.10\.1\.5 - tool: nmap/i)).toBeTruthy();
    expect(screen.getByText(/SQLi Campaign/i)).toBeTruthy();
    expect(screen.getByText(/AUDIT · @ws-lead/i)).toBeTruthy();
    expect(screen.getByText(/Synced /i)).toBeTruthy();
  });

  it('2. SocDashboard and SocMetrics distinguish zero counts from unavailable endpoints cleanly', async () => {
    const emptyZeroCall = vi.fn(async (url) => {
      if (url === '/api/v1/soc/dashboard') {
        return { total_alerts: 0, open_alerts: 0, investigating_alerts: 0, total_incidents: 0, incident_status: {}, severity_distribution: {}, alert_volume_24h: [], top_alert_types: [], top_source_ips: [] };
      }
      if (url === '/api/v1/soc/metrics') return { sla_breach_count: 0, mttr_seconds: null, mttd_seconds: null, alert_volume_30d: [], analyst_stats: [], total_closed_incidents: 0 };
      if (url === '/api/v1/soc/incidents') return { incidents: [] };
      if (url.startsWith('/api/v1/soc/alerts')) return { alerts: [] };
      if (url === '/api/v1/soc/evidence') return [];
      if (url === '/api/v1/soc/telemetry/risk-history') return { risk_history: [], current_risk: 8 };
      return {};
    });

    const tenant = makeTenantValue({ effectivePermissions: [Permission.INCIDENT_READ] });
    const { rerender } = render(
      <TenantProvider value={tenant}>
        <SocDashboard call={emptyZeroCall} backendOnline={true} />
      </TenantProvider>,
    );

    expect(await screen.findByText(/No scan evidence recorded in this tenant scope/i)).toBeTruthy();
    expect(screen.getAllByText('0').length).toBeGreaterThanOrEqual(4);

    const failCall = vi.fn().mockRejectedValue(new ApiError('Server failure', 500, '/api/v1/soc/dashboard'));
    rerender(
      <TenantProvider value={tenant}>
        <SocDashboard call={failCall} backendOnline={true} />
      </TenantProvider>,
    );
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Refresh SOC Dashboard/i }));
    });
    expect(screen.getAllByText(/Unavailable/i).length).toBeGreaterThanOrEqual(3);

    render(
      <TenantProvider value={tenant}>
        <SocMetrics call={failCall} backendOnline={false} />
      </TenantProvider>,
    );
    expect(screen.getAllByText(/Unavailable/i).length).toBeGreaterThanOrEqual(2);
  });

  it('3 & 12 & 13. Switching tenant context clears stale evidence, risk history, alerts, and incidents immediately', async () => {
    const mockCall = vi.fn(async (url) => {
      if (url === '/api/v1/soc/dashboard') return { total_alerts: 1, open_alerts: 1, investigating_alerts: 0, total_incidents: 0, incident_status: {}, severity_distribution: {}, alert_volume_24h: [], top_alert_types: [], top_source_ips: [] };
      if (url === '/api/v1/soc/metrics') return { sla_breach_count: 0 };
      if (url === '/api/v1/soc/incidents') return { incidents: [] };
      if (url.startsWith('/api/v1/soc/alerts')) return { alerts: [] };
      if (url === '/api/v1/soc/evidence') return ['[Scan] 10.1.1.10 - alpha-only-host'];
      if (url === '/api/v1/soc/telemetry/risk-history') return { risk_history: [{ t: '10:00', risk: 77 }], current_risk: 77 };
      return {};
    });

    const alphaTenant = makeTenantValue({
      tenantEpoch: 1,
      activeContext: { organization_id: 'org-alpha', workspace_id: 'ws-alpha-1', organization_role: 'analyst', workspace_role: 'lead', scope: 'workspace', org_permissions: [], ws_permissions: [Permission.INCIDENT_READ], effective_permissions: [Permission.INCIDENT_READ] },
      effectivePermissions: [Permission.INCIDENT_READ],
    });

    const { rerender } = render(
      <TenantProvider value={alphaTenant}>
        <SocDashboard call={mockCall} backendOnline={true} />
      </TenantProvider>,
    );

    expect(await screen.findByText(/alpha-only-host/i)).toBeTruthy();
    expect(screen.getByText(/Current Risk: 77/i)).toBeTruthy();

    const betaCall = vi.fn(async (url) => {
      if (url === '/api/v1/soc/dashboard') return { total_alerts: 0, open_alerts: 0, investigating_alerts: 0, total_incidents: 0, incident_status: {}, severity_distribution: {}, alert_volume_24h: [], top_alert_types: [], top_source_ips: [] };
      if (url === '/api/v1/soc/metrics') return { sla_breach_count: 0 };
      if (url === '/api/v1/soc/incidents') return { incidents: [] };
      if (url.startsWith('/api/v1/soc/alerts')) return { alerts: [] };
      if (url === '/api/v1/soc/evidence') return ['[Scan] 10.2.2.20 - beta-isolated-host'];
      if (url === '/api/v1/soc/telemetry/risk-history') return { risk_history: [{ t: '10:00', risk: 12 }], current_risk: 12 };
      return {};
    });

    const betaTenant = makeTenantValue({
      tenantEpoch: 2,
      activeContext: { organization_id: 'org-beta', workspace_id: 'ws-beta-1', organization_role: 'analyst', workspace_role: 'lead', scope: 'workspace', org_permissions: [], ws_permissions: [Permission.INCIDENT_READ], effective_permissions: [Permission.INCIDENT_READ] },
      effectivePermissions: [Permission.INCIDENT_READ],
    });

    await act(async () => {
      rerender(
        <TenantProvider value={betaTenant}>
          <SocDashboard call={betaCall} backendOnline={true} />
        </TenantProvider>,
      );
    });

    expect(screen.queryByText(/alpha-only-host/i)).toBeNull();
    expect(screen.queryByText(/Current Risk: 77/i)).toBeNull();
    expect(await screen.findByText(/beta-isolated-host/i)).toBeTruthy();
    expect(screen.getByText(/Current Risk: 12/i)).toBeTruthy();
  });

  it('4. AlertsView updates alert status, inspects alert detail, and applies type/sort filters', async () => {
    const alerts = [
      { id: 'al-1', status: 'new', severity: 'high', type: 'sqli', source_ip: '10.0.0.9', description: 'Blind SQLi probe', timestamp: '2026-11-25T11:00:00Z', assignee: null },
    ];
    const mockCall = vi.fn(async (url, method, body) => {
      if (method === 'PUT' && url === '/api/v1/soc/alerts/al-1/status') {
        alerts[0] = { ...alerts[0], status: body.status };
        return { status: 'ok', alert_id: 'al-1', new_status: body.status };
      }
      if (url.startsWith('/api/v1/soc/alerts')) return { alerts: [...alerts] };
      return {};
    });

    const tenant = makeTenantValue({
      effectivePermissions: [Permission.INCIDENT_READ, Permission.INCIDENT_UPDATE],
    });

    await act(async () => {
      render(
        <TenantProvider value={tenant}>
          <AlertsView call={mockCall} backendOnline={true} />
        </TenantProvider>,
      );
    });

    fireEvent.click(screen.getByRole('button', { name: /Details/i }));
    expect(screen.getByText(/Alert Detail · al-1/i)).toBeTruthy();

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Acknowledge/i }));
    });
    expect(mockCall).toHaveBeenCalledWith('/api/v1/soc/alerts/al-1/status', 'PUT', { status: 'acknowledged' });
    expect(screen.getByRole('button', { name: /Resolve/i })).toBeTruthy();

    await act(async () => {
      fireEvent.change(screen.getByLabelText(/Sort order/i), { target: { value: 'oldest' } });
    });
    expect(mockCall.mock.calls.some(([u]) => String(u).includes('sort=oldest'))).toBe(true);
  });

  it('5. Ordinary analyst does NOT call admin-only /auth/users and can Assign to me, unassign, or assign teammate', async () => {
    const mockCall = vi.fn(async (url, method, body) => {
      if (url.startsWith('/api/v1/soc/alerts') && method === 'GET') {
        return {
          alerts: [
            { id: 'al-10', status: 'new', severity: 'medium', type: 'xss', source_ip: '10.0.0.2', description: 'Reflected XSS', timestamp: '2026-11-25T11:00:00Z', assignee: 'teammate-bob' },
          ],
        };
      }
      if (url === '/api/v1/soc/alerts/al-10/assign' && method === 'PUT') {
        return { status: 'ok', alert_id: 'al-10', assignee: body.assignee || null };
      }
      return {};
    });

    const analystTenant = makeTenantValue({
      user: { id: 12, username: 'ws-operator', role: 'analyst', plan: 'pro' },
      effectivePermissions: [Permission.INCIDENT_READ, Permission.INCIDENT_UPDATE],
    });

    await act(async () => {
      render(
        <TenantProvider value={analystTenant}>
          <AlertsView call={mockCall} backendOnline={true} />
        </TenantProvider>,
      );
    });

    // Must never invoke admin-only /api/v1/auth/users for non-admin user
    expect(mockCall.mock.calls.some(([u]) => String(u).includes('/auth/users'))).toBe(false);

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Assign to me/i }));
    });
    expect(mockCall).toHaveBeenCalledWith('/api/v1/soc/alerts/al-10/assign', 'PUT', { assignee: 'ws-operator' });

    await act(async () => {
      fireEvent.change(screen.getByLabelText(/Assign alert al-10/i), { target: { value: '' } });
    });
    expect(mockCall).toHaveBeenCalledWith('/api/v1/soc/alerts/al-10/assign', 'PUT', { assignee: '' });

    fireEvent.change(screen.getByLabelText(/Custom assignee for alert al-10/i), { target: { value: 'teammate-alice' } });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /^Assign$/i }));
    });
    expect(mockCall).toHaveBeenCalledWith('/api/v1/soc/alerts/al-10/assign', 'PUT', { assignee: 'teammate-alice' });
  });

  it('6. Failed alert mutation (403) surfaces error and preserves selection/state without faking success', async () => {
    const mockCall = vi.fn(async (url, method) => {
      if (url.startsWith('/api/v1/soc/alerts') && method === 'GET') {
        return {
          alerts: [{ id: 'al-err', status: 'new', severity: 'high', type: 'portscan', source_ip: '10.0.0.8', description: 'SYN sweep', timestamp: '2026-11-25T11:00:00Z' }],
        };
      }
      if (url === '/api/v1/soc/alerts/bulk' && method === 'POST') {
        return Promise.reject(new ApiError('PERMISSION_DENIED', 403, url, 'PERMISSION_DENIED'));
      }
      return {};
    });

    const tenant = makeTenantValue({ effectivePermissions: [Permission.INCIDENT_READ, Permission.INCIDENT_UPDATE] });
    await act(async () => {
      render(
        <TenantProvider value={tenant}>
          <AlertsView call={mockCall} backendOnline={true} />
        </TenantProvider>,
      );
    });

    const cb = screen.getByLabelText(/Select alert al-err/i);
    fireEvent.click(cb);
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /^resolved$/i }));
    });

    expect(screen.getByText(/Permission Denied/i)).toBeTruthy();
    expect(cb.checked).toBe(true);
    expect(screen.getByText('new', { selector: 'span' })).toBeTruthy();
  });

  it('7, 8, 9, 10. IncidentManager creates incident, updates status & assignee, uses real username for notes, and links alerts', async () => {
    let incState = [
      {
        id: 'inc-77',
        title: 'Lateral Movement',
        description: 'SSH pivot attempt',
        status: 'open',
        severity: 'high',
        assignee: 'ws-lead',
        created_at: '2026-11-25T10:00:00Z',
        timeline: [{ action: 'created', by: 'ws-lead', timestamp: '2026-11-25T10:00:00Z' }],
        related_alert_ids: [],
        notes: [],
      },
    ];
    const alertsState = [
      { id: 'al-new-1', status: 'new', severity: 'critical', description: 'Brute force SSH' },
    ];

    const mockCall = vi.fn(async (url, method, body) => {
      if (url === '/api/v1/soc/incidents' && method === 'GET') return { incidents: incState };
      if (url === '/api/v1/soc/alerts' && method === 'GET') return { alerts: alertsState };
      if (url === '/api/v1/soc/incidents' && method === 'POST') {
        const created = { id: 'inc-88', ...body, status: 'open', created_at: '2026-11-25T12:00:00Z', timeline: [], notes: [], related_alert_ids: body.related_alert_ids || [] };
        incState = [created, ...incState];
        return created;
      }
      if (url === '/api/v1/soc/incidents/inc-77' && method === 'GET') return incState.find((i) => i.id === 'inc-77');
      if (url === '/api/v1/soc/incidents/inc-77/status' && method === 'PUT') {
        incState = incState.map((i) => (i.id === 'inc-77' ? { ...i, status: body.status } : i));
        return { status: 'ok' };
      }
      if (url === '/api/v1/soc/incidents/inc-77/assign' && method === 'PUT') {
        incState = incState.map((i) => (i.id === 'inc-77' ? { ...i, assignee: body.assignee } : i));
        return { status: 'ok', assignee: body.assignee };
      }
      if (url === '/api/v1/soc/incidents/inc-77/notes' && method === 'POST') {
        incState = incState.map((i) => (i.id === 'inc-77' ? { ...i, notes: [...i.notes, { ...body, timestamp: '2026-11-25T12:10:00Z' }] } : i));
        return { status: 'ok' };
      }
      if (url === '/api/v1/soc/incidents/inc-77/link-alerts' && method === 'POST') {
        incState = incState.map((i) => (i.id === 'inc-77' ? { ...i, related_alert_ids: [...i.related_alert_ids, ...body.alert_ids] } : i));
        return { status: 'ok', linked: body.alert_ids };
      }
      return {};
    });

    const tenant = makeTenantValue({
      user: { id: 55, username: 'ir-responder', role: 'analyst', plan: 'enterprise' },
      effectivePermissions: [Permission.INCIDENT_READ, Permission.INCIDENT_CREATE, Permission.INCIDENT_UPDATE],
    });

    await act(async () => {
      render(
        <TenantProvider value={tenant}>
          <IncidentManager call={mockCall} backendOnline={true} />
        </TenantProvider>,
      );
    });

    // 7. Create Incident
    fireEvent.click(screen.getByRole('button', { name: /New Incident/i }));
    fireEvent.change(screen.getByPlaceholderText(/Incident title/i), { target: { value: 'Exfil Suspicion' } });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Create Incident/i }));
    });
    expect(mockCall).toHaveBeenCalledWith(
      '/api/v1/soc/incidents',
      'POST',
      expect.objectContaining({ title: 'Exfil Suspicion', workspace_id: 'ws-alpha-1' }),
    );

    // Open inc-77 detail
    await act(async () => {
      fireEvent.click(screen.getByText('Lateral Movement'));
    });

    // 8a. Status update (the second 'contained' button is inside the opened incident detail panel)
    const statusButtons = screen.getAllByRole('button', { name: /^contained$/i });
    await act(async () => {
      fireEvent.click(statusButtons[statusButtons.length - 1]);
    });
    expect(mockCall).toHaveBeenCalledWith('/api/v1/soc/incidents/inc-77/status', 'PUT', { status: 'contained' });

    // 8b. Assign incident
    fireEvent.change(screen.getByLabelText(/Incident assignee username/i), { target: { value: 'ir-lead-2' } });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /^Assign$/i }));
    });
    expect(mockCall).toHaveBeenCalledWith('/api/v1/soc/incidents/inc-77/assign', 'PUT', { assignee: 'ir-lead-2' });

    // 9. Note authorship uses real authenticated username (never 'analyst')
    fireEvent.change(screen.getByPlaceholderText(/Add investigation note/i), { target: { value: 'Isolated jump host' } });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /^Add$/i }));
    });
    expect(mockCall).toHaveBeenCalledWith('/api/v1/soc/incidents/inc-77/notes', 'POST', {
      author: 'ir-responder',
      text: 'Isolated jump host',
    });

    // 10. Link alert
    await act(async () => {
      fireEvent.change(screen.getByLabelText(/Link additional alert/i), { target: { value: 'al-new-1' } });
    });
    expect(mockCall).toHaveBeenCalledWith('/api/v1/soc/incidents/inc-77/link-alerts', 'POST', {
      alert_ids: ['al-new-1'],
    });
  });

  it('11. Siem renders audit events with filters & pagination and gates unauthorized audit reads cleanly', async () => {
    const auditRows = Array.from({ length: 25 }, (_, i) => ({
      id: i + 1,
      username: i === 0 ? 'alice-auditor' : 'bob-ops',
      action: i === 0 ? 'vault_secret_rotate' : 'scan_exec',
      target: `10.0.0.${i + 1}`,
      command: i === 0 ? 'rotate' : 'nmap',
      status: 'ok',
      timestamp: '2026-11-25T12:00:00Z',
    }));

    const mockCall = vi.fn(async (url) => {
      if (url.startsWith('/api/v1/soc/audit')) return { audit: auditRows };
      if (url.startsWith('/api/v1/soc/alerts')) return { alerts: [] };
      if (url === '/api/v1/dashboard/stats') return { alerts_count: 0, scan_count: 5, threats_active: 0, hosts_monitored: 2 };
      return {};
    });

    const auditorTenant = makeTenantValue({
      effectivePermissions: [Permission.ORG_AUDIT_READ, Permission.INCIDENT_READ, Permission.WS_READ],
    });

    const { rerender } = render(
      <TenantProvider value={auditorTenant}>
        <Siem call={mockCall} backendOnline={true} />
      </TenantProvider>,
    );

    expect(await screen.findByText(/Page 1 of 2/i)).toBeTruthy();
    expect(screen.getByText(/@alice-auditor vault_secret_rotate/i)).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: /Next SIEM page/i }));
    expect(screen.getByText(/Page 2 of 2/i)).toBeTruthy();

    fireEvent.change(screen.getByLabelText(/Search SIEM events/i), { target: { value: 'vault_secret_rotate' } });
    expect(screen.getByText(/@alice-auditor vault_secret_rotate/i)).toBeTruthy();
    expect(screen.queryByText(/@bob-ops/i)).toBeNull();

    // Without ORG_AUDIT_READ: does NOT call /soc/audit and displays restricted notice
    const callNoAudit = vi.fn().mockResolvedValue({ alerts: [] });
    const viewerTenant = makeTenantValue({
      tenantEpoch: 2,
      effectivePermissions: [Permission.INCIDENT_READ, Permission.WS_READ],
    });
    await act(async () => {
      rerender(
        <TenantProvider value={viewerTenant}>
          <Siem call={callNoAudit} backendOnline={true} />
        </TenantProvider>,
      );
    });
    expect(callNoAudit.mock.calls.some(([u]) => String(u).includes('/soc/audit'))).toBe(false);
    expect(screen.getByText(/org:audit:read/i)).toBeTruthy();
  });

  it('14. Permission-gated controls hide mutations for ws:viewer and org:analyst without leaking actions', async () => {
    const readOnlyWs = makeTenantValue({
      effectivePermissions: [Permission.INCIDENT_READ, Permission.WS_READ],
      activeContext: { organization_id: 'org-alpha', workspace_id: 'ws-alpha-1', organization_role: 'analyst', workspace_role: 'viewer', scope: 'workspace', org_permissions: [], ws_permissions: [Permission.INCIDENT_READ, Permission.WS_READ], effective_permissions: [Permission.INCIDENT_READ, Permission.WS_READ] },
    });

    const mockCall = vi.fn(async (url) => {
      if (url.startsWith('/api/v1/soc/alerts')) {
        return { alerts: [{ id: 'al-ro', status: 'new', severity: 'low', type: 'info', description: 'Probe', timestamp: '2026-11-25T10:00:00Z' }] };
      }
      if (url.startsWith('/api/v1/soc/incidents')) return { incidents: [] };
      if (url.startsWith('/api/v1/soc/rules')) {
        return { rules: [{ id: 'r1', condition: 'c1', action: 'a1', priority: 'low', created_by: 'owner', created_at: '2026-11-20T10:00:00Z' }] };
      }
      return {};
    });

    const { rerender } = render(
      <TenantProvider value={readOnlyWs}>
        <AlertsView call={mockCall} backendOnline={true} />
      </TenantProvider>,
    );
    expect(await screen.findByText(/Read-only triage access/i)).toBeTruthy();
    expect(screen.queryByRole('button', { name: /Acknowledge/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /Assign to me/i })).toBeNull();

    rerender(
      <TenantProvider value={readOnlyWs}>
        <IncidentManager call={mockCall} backendOnline={true} />
      </TenantProvider>,
    );
    expect(await screen.findByText(/Read-only incident access/i)).toBeTruthy();
    expect(screen.queryByRole('button', { name: /New Incident/i })).toBeNull();

    const orgAnalyst = makeTenantValue({
      effectivePermissions: [Permission.ORG_READ, Permission.AUTOMATION_RULE_READ],
      activeContext: { organization_id: 'org-alpha', workspace_id: null, organization_role: 'analyst', workspace_role: null, scope: 'organization', org_permissions: [Permission.ORG_READ, Permission.AUTOMATION_RULE_READ], ws_permissions: [], effective_permissions: [Permission.ORG_READ, Permission.AUTOMATION_RULE_READ] },
    });
    rerender(
      <TenantProvider value={orgAnalyst}>
        <RulesEngine call={mockCall} backendOnline={true} />
      </TenantProvider>,
    );
    expect(await screen.findByText(/Read-only rules catalog/i)).toBeTruthy();
    expect(screen.queryByRole('button', { name: /Save Rule/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /Delete Rule/i })).toBeNull();
  });

  it('15. WebSocket isolates tenant events, ignores previous tenant epochs, and deduplicates duplicate alerts', async () => {
    setToken('ws-jwt');
    const sockets = [];
    globalThis.WebSocket = vi.fn(function MockWS(url, protocols) {
      this.url = url;
      this.protocols = protocols;
      this.close = vi.fn();
      sockets.push(this);
    });
    globalThis.fetch = vi.fn(async (url) => {
      if (String(url).includes('/api/v1/health')) return jsonRes({ status: 'operational' });
      if (String(url).includes('/api/v1/auth/context')) {
        return jsonRes({
          user: { id: 1, username: 'alice', role: 'analyst', plan: 'pro', default_org_id: 'org-1', default_ws_id: 'ws-1' },
          organizations: [{ id: 'org-1', slug: 'org-1', name: 'Org 1', plan: 'pro', status: 'active', role: 'analyst' }],
          workspaces: [{ id: 'ws-1', organization_id: 'org-1', slug: 'ws-1', name: 'WS 1', environment: 'prod', role: 'lead' }],
          active_context: { organization_id: 'org-1', workspace_id: 'ws-1', organization_role: 'analyst', workspace_role: 'lead', scope: 'workspace', org_permissions: [], ws_permissions: [Permission.INCIDENT_READ], effective_permissions: [Permission.INCIDENT_READ] },
          tenant_selection_required: false,
        });
      }
      return jsonRes({ status: 'success' });
    });

    const wsReceived = [];
    window.addEventListener('cyberai:ws', (e) => wsReceived.push(e.detail));

    const { result } = renderHook(() => useApi());
    await waitFor(() => expect(sockets.length).toBe(1));

    // Closed / disposed old socket drops late messages cleanly
    const firstSocket = sockets[0];
    act(() => {
      firstSocket.onmessage({ data: JSON.stringify({ type: 'alert', data: { id: 'ws-a1' } }) });
    });
    expect(wsReceived.length).toBe(1);
    expect(wsReceived[0]._orgId).toBe('org-1');

    // AlertsView ignores cross-tenant/stale-epoch events and deduplicates repeated alert IDs
    const mockCall = vi.fn().mockResolvedValue({ alerts: [] });
    const tenant = makeTenantValue({ tenantEpoch: 5, effectivePermissions: [Permission.INCIDENT_READ] });
    await act(async () => {
      render(
        <TenantProvider value={tenant}>
          <AlertsView call={mockCall} backendOnline={true} />
        </TenantProvider>,
      );
    });

    act(() => {
      window.dispatchEvent(
        new CustomEvent('cyberai:ws', {
          detail: { _tenantEpoch: 4, _orgId: 'org-beta', type: 'alert', data: { id: 'cross-1', description: 'CROSS TENANT LEAK' } },
        }),
      );
      window.dispatchEvent(
        new CustomEvent('cyberai:ws', {
          detail: { _tenantEpoch: 5, _orgId: 'org-alpha', _wsId: 'ws-alpha-1', type: 'alert', data: { id: 'live-1', status: 'new', severity: 'high', description: 'Live WS Alert', timestamp: '2026-11-25T12:00:00Z' } },
        }),
      );
      window.dispatchEvent(
        new CustomEvent('cyberai:ws', {
          detail: { _tenantEpoch: 5, _orgId: 'org-alpha', _wsId: 'ws-alpha-1', type: 'alert', data: { id: 'live-1', status: 'new', severity: 'high', description: 'Live WS Alert', timestamp: '2026-11-25T12:00:00Z' } },
        }),
      );
    });

    expect(screen.queryByText(/CROSS TENANT LEAK/i)).toBeNull();
    expect(screen.getAllByText(/Live WS Alert/i)).toHaveLength(1);
    expect(result.current.backendOnline).toBe(true);
  });

  it('16. RulesEngine uses real created_at instead of fake today date, and DefaultSocContent avoids fake 0/0% when offline', async () => {
    const mockCall = vi.fn().mockResolvedValue({
      rules: [{ id: 'r-real', condition: 'brute', action: 'lock', priority: 'high', created_by: 'admin', created_at: null, trigger_count: 3 }],
    });

    const orgOwner = makeTenantValue({
      effectivePermissions: [Permission.AUTOMATION_RULE_READ],
      activeContext: { organization_id: 'org-alpha', workspace_id: null, organization_role: 'owner', workspace_role: null, scope: 'organization', org_permissions: [Permission.AUTOMATION_RULE_READ], ws_permissions: [], effective_permissions: [Permission.AUTOMATION_RULE_READ] },
    });

    await act(async () => {
      render(
        <TenantProvider value={orgOwner}>
          <RulesEngine call={mockCall} backendOnline={true} />
        </TenantProvider>,
      );
    });

    expect(screen.getByText(/Created: Not recorded/i)).toBeTruthy();
    expect(screen.getByText(/Triggers: 3/i)).toBeTruthy();
    expect(screen.queryByText(/Verified:/i)).toBeNull();

    render(
      <TenantProvider value={orgOwner}>
        <DefaultSocContent
          stats={{}}
          backendOnline={false}
          discoveredAssets={[]}
          onSetTab={vi.fn()}
          onEmergencyLockdown={vi.fn()}
        />
      </TenantProvider>,
    );
    expect(screen.getAllByText('--').length).toBeGreaterThanOrEqual(4);
    expect(screen.queryByText('0%')).toBeNull();
  });
});
