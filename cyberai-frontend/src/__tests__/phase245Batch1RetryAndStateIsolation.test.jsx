import React from 'react';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup, act } from '@testing-library/react';
import AlertsView from '../components/AlertsView';
import IncidentManager from '../components/IncidentManager';
import RulesEngine from '../components/RulesEngine';
import { TenantProvider } from '../context/TenantContext';
import { Permission } from '../utils/permissions';
import { ApiError } from '../services/api';

function makeTenantValue(overrides = {}) {
  const effectivePermissions = overrides.effectivePermissions || [
    Permission.ORG_READ,
    Permission.WS_READ,
    Permission.INCIDENT_READ,
    Permission.INCIDENT_UPDATE,
    Permission.INCIDENT_CREATE,
    Permission.AUTOMATION_RULE_READ,
    Permission.AUTOMATION_RULE_CREATE,
    Permission.AUTOMATION_RULE_DELETE,
  ];
  return {
    user: overrides.user !== undefined ? overrides.user : { id: 10, username: 'ws-lead', role: 'analyst', plan: 'enterprise' },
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

describe('Phase 2.4.5 — Batch 1: SOC Triage Retry & Failure State Isolation', () => {
  let notifyEvents = [];
  const notifyListener = (e) => {
    notifyEvents.push(e.detail);
  };

  beforeEach(() => {
    notifyEvents = [];
    window.addEventListener('cyberai:notify', notifyListener);
  });

  afterEach(() => {
    cleanup();
    window.removeEventListener('cyberai:notify', notifyListener);
    vi.restoreAllMocks();
  });

  describe('1–3. AlertsView Retry & Error Isolation', () => {
    const sampleAlert = {
      id: 'al-101',
      status: 'new',
      severity: 'high',
      type: 'intrusion',
      source_ip: '10.1.2.3',
      description: 'Suspicious lateral SMB scan',
      timestamp: '2026-11-30T10:00:00Z',
    };

    it('1a. Failed status update displays error feedback without triggering query refresh or Retry button, and persists across subsequent query success', async () => {
      let getCount = 0;
      const mockCall = vi.fn(async (url, method) => {
        if (url.startsWith('/api/v1/soc/alerts') && method === 'GET') {
          getCount += 1;
          return { alerts: [sampleAlert] };
        }
        if (url === '/api/v1/soc/alerts/al-101/status' && method === 'PUT') {
          throw new ApiError('Upstream timeout during update', 500, url, 'SERVER_ERROR');
        }
        return {};
      });

      await act(async () => {
        render(
          <TenantProvider value={makeTenantValue()}>
            <AlertsView call={mockCall} backendOnline={true} />
          </TenantProvider>,
        );
      });

      expect(getCount).toBe(1);

      await act(async () => {
        fireEvent.click(screen.getByRole('button', { name: /Acknowledge/i }));
      });

      // Mutation failure must NOT call fetchAlerts again
      expect(getCount).toBe(1);
      // Centralized notification dispatched
      expect(notifyEvents.some((ev) => ev.type === 'error' && ev.title === 'Alert Update Failed')).toBe(true);
      // Inline mutation error shown, WITHOUT Retry button
      expect(screen.getByText(/Upstream timeout during update/i)).toBeTruthy();
      expect(screen.queryByRole('button', { name: /^Retry$/i })).toBeNull();

      // Subsequent manual refresh succeeds, but does NOT wipe out the unrelated mutation error
      await act(async () => {
        fireEvent.click(screen.getByRole('button', { name: /Refresh alerts/i }));
      });
      expect(getCount).toBe(2);
      expect(screen.getByText(/Upstream timeout during update/i)).toBeTruthy();
    });

    it('1b. Failed assignment and failed bulk update dispatch error feedback without triggering fetchAlerts or rendering Retry', async () => {
      let getCount = 0;
      const mockCall = vi.fn(async (url, method) => {
        if (url.startsWith('/api/v1/soc/alerts') && method === 'GET') {
          getCount += 1;
          return { alerts: [sampleAlert] };
        }
        if (url === '/api/v1/soc/alerts/al-101/assign' && method === 'PUT') {
          throw new ApiError('Assign service failed', 500, url, 'SERVER_ERROR');
        }
        if (url === '/api/v1/soc/alerts/bulk' && method === 'POST') {
          throw new ApiError('Bulk service failed', 500, url, 'SERVER_ERROR');
        }
        return {};
      });

      await act(async () => {
        render(
          <TenantProvider value={makeTenantValue()}>
            <AlertsView call={mockCall} backendOnline={true} />
          </TenantProvider>,
        );
      });

      expect(getCount).toBe(1);

      // Failed assignAlert
      await act(async () => {
        fireEvent.click(screen.getByRole('button', { name: /Assign to me/i }));
      });
      expect(getCount).toBe(1);
      expect(notifyEvents.some((ev) => ev.type === 'error' && ev.title === 'Alert Assignment Failed')).toBe(true);
      expect(screen.queryByRole('button', { name: /^Retry$/i })).toBeNull();

      // Failed bulkUpdate
      fireEvent.click(screen.getByLabelText(/Select alert al-101/i));
      await act(async () => {
        fireEvent.click(screen.getByRole('button', { name: /^resolved$/i }));
      });
      expect(getCount).toBe(1);
      expect(notifyEvents.some((ev) => ev.type === 'error' && ev.title === 'Bulk Update Failed')).toBe(true);
      expect(screen.getByText(/Bulk service failed/i)).toBeTruthy();
      expect(screen.queryByRole('button', { name: /^Retry$/i })).toBeNull();
    });

    it('2. Failed query fetch displays query error banner with Retry, and clicking Retry re-runs fetchAlerts()', async () => {
      let attempts = 0;
      const mockCall = vi.fn(async (url, method) => {
        if (url.startsWith('/api/v1/soc/alerts') && method === 'GET') {
          attempts += 1;
          if (attempts === 1) {
            throw new ApiError('Database unreachable', 500, url, 'SERVER_ERROR');
          }
          return { alerts: [sampleAlert] };
        }
        return {};
      });

      await act(async () => {
        render(
          <TenantProvider value={makeTenantValue()}>
            <AlertsView call={mockCall} backendOnline={true} />
          </TenantProvider>,
        );
      });

      expect(attempts).toBe(1);
      expect(screen.getByText(/Database unreachable/i)).toBeTruthy();
      const retryBtn = screen.getByRole('button', { name: /^Retry$/i });
      expect(retryBtn).toBeTruthy();

      await act(async () => {
        fireEvent.click(retryBtn);
      });

      expect(attempts).toBe(2);
      expect(screen.queryByText(/Database unreachable/i)).toBeNull();
      expect(screen.getByText(/Suspicious lateral SMB scan/i)).toBeTruthy();
    });

    it('3. Permission denial on query (403 or missing read perm) never displays a Retry button', async () => {
      const forbiddenCall = vi.fn().mockRejectedValue(
        new ApiError('PERMISSION_DENIED', 403, '/api/v1/soc/alerts', 'PERMISSION_DENIED'),
      );

      await act(async () => {
        render(
          <TenantProvider value={makeTenantValue()}>
            <AlertsView call={forbiddenCall} backendOnline={true} />
          </TenantProvider>,
        );
      });

      expect(screen.getByText(/Permission Denied/i)).toBeTruthy();
      expect(screen.queryByRole('button', { name: /^Retry$/i })).toBeNull();

      cleanup();

      // Also test client-side missing read permission
      const readDeniedTenant = makeTenantValue({
        effectivePermissions: [],
      });
      await act(async () => {
        render(
          <TenantProvider value={readDeniedTenant}>
            <AlertsView call={vi.fn()} backendOnline={true} />
          </TenantProvider>,
        );
      });

      expect(screen.getByText(/Permission Denied: Requires incident:read/i)).toBeTruthy();
      expect(screen.queryByRole('button', { name: /^Retry$/i })).toBeNull();
    });
  });

  describe('4–5. IncidentManager Empty State vs Error State', () => {
    it('4. API fetch failure displays error banner and suppresses "No incidents found" empty state', async () => {
      const failingCall = vi.fn().mockRejectedValue(
        new ApiError('Incident store offline', 500, '/api/v1/soc/incidents', 'SERVER_ERROR'),
      );

      await act(async () => {
        render(
          <TenantProvider value={makeTenantValue()}>
            <IncidentManager call={failingCall} backendOnline={true} />
          </TenantProvider>,
        );
      });

      expect(screen.getByText(/Incident store offline/i)).toBeTruthy();
      expect(screen.queryByText(/No incidents found/i)).toBeNull();
    });

    it('5. Successful fetch returning zero incidents displays "No incidents found"', async () => {
      const emptyCall = vi.fn(async (url) => {
        if (url.includes('incidents')) return { incidents: [] };
        if (url.includes('alerts')) return { alerts: [] };
        return {};
      });

      await act(async () => {
        render(
          <TenantProvider value={makeTenantValue()}>
            <IncidentManager call={emptyCall} backendOnline={true} />
          </TenantProvider>,
        );
      });

      expect(screen.getByText(/No incidents found/i)).toBeTruthy();
    });
  });

  describe('6. RulesEngine Retry & Mutation Error Isolation', () => {
    it('6a. Failed addRule and deleteRule dispatch notifyFeedback error without offering Retry or re-fetching rules', async () => {
      let getCount = 0;
      const mockCall = vi.fn(async (url, method) => {
        if (url === '/api/v1/soc/rules' && method === 'GET') {
          getCount += 1;
          return {
            rules: [
              { id: 'r-1', condition: 'brute_force', action: 'lock_account', priority: 'high', created_by: 'admin' },
            ],
          };
        }
        if (url === '/api/v1/soc/rules' && method === 'POST') {
          throw new ApiError('Rule validation failed', 500, url, 'SERVER_ERROR');
        }
        if (url === '/api/v1/soc/rules/r-1' && method === 'DELETE') {
          throw new ApiError('Cannot delete active rule', 500, url, 'SERVER_ERROR');
        }
        return {};
      });

      await act(async () => {
        render(
          <TenantProvider value={makeTenantValue()}>
            <RulesEngine call={mockCall} backendOnline={true} />
          </TenantProvider>,
        );
      });

      expect(getCount).toBe(1);

      // Fail addRule
      fireEvent.change(screen.getByPlaceholderText(/e\.g\. SQLi detected/i), { target: { value: 'port_scan' } });
      fireEvent.change(screen.getByPlaceholderText(/e\.g\. alert_soc_lead/i), { target: { value: 'drop_ip' } });
      await act(async () => {
        fireEvent.click(screen.getByRole('button', { name: /Save Rule/i }));
      });

      expect(getCount).toBe(1);
      expect(notifyEvents.some((ev) => ev.type === 'error' && ev.title === 'Rule Creation Failed')).toBe(true);
      expect(screen.getByText(/Rule validation failed/i)).toBeTruthy();
      expect(screen.queryByRole('button', { name: /^Retry$/i })).toBeNull();

      // Fail deleteRule
      await act(async () => {
        fireEvent.click(screen.getByRole('button', { name: /Delete Rule/i }));
      });

      expect(getCount).toBe(1);
      expect(notifyEvents.some((ev) => ev.type === 'error' && ev.title === 'Rule Deletion Failed')).toBe(true);
      expect(screen.getByText(/Cannot delete active rule/i)).toBeTruthy();
      expect(screen.queryByRole('button', { name: /^Retry$/i })).toBeNull();
    });

    it('6b. Failed fetchRules (non-403) offers Retry which re-runs fetchRules, while 403 hides Retry', async () => {
      let attempts = 0;
      const mockCall = vi.fn(async (url, method) => {
        if (url === '/api/v1/soc/rules' && method === 'GET') {
          attempts += 1;
          if (attempts === 1) {
            throw new ApiError('Rules backend timeout', 500, url, 'SERVER_ERROR');
          }
          return { rules: [] };
        }
        return {};
      });

      await act(async () => {
        render(
          <TenantProvider value={makeTenantValue()}>
            <RulesEngine call={mockCall} backendOnline={true} />
          </TenantProvider>,
        );
      });

      expect(attempts).toBe(1);
      expect(screen.getByText(/Rules backend timeout/i)).toBeTruthy();
      const retryBtn = screen.getByRole('button', { name: /^Retry$/i });
      await act(async () => {
        fireEvent.click(retryBtn);
      });
      expect(attempts).toBe(2);
      expect(screen.queryByText(/Rules backend timeout/i)).toBeNull();

      cleanup();

      // 403 read error must NOT display Retry
      const forbiddenCall = vi.fn().mockRejectedValue(
        new ApiError('PERMISSION_DENIED', 403, '/api/v1/soc/rules', 'PERMISSION_DENIED'),
      );
      await act(async () => {
        render(
          <TenantProvider value={makeTenantValue()}>
            <RulesEngine call={forbiddenCall} backendOnline={true} />
          </TenantProvider>,
        );
      });
      expect(screen.getByText(/Permission Denied/i)).toBeTruthy();
      expect(screen.queryByRole('button', { name: /^Retry$/i })).toBeNull();
    });
  });
});
