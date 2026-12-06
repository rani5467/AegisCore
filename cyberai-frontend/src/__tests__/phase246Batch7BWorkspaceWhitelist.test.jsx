/**
 * Phase 2.4.6 Batch 7B — Workspace Target Whitelist Frontend Integration Tests
 *
 * Covers:
 *  1. Initial GET loads and renders normalized entries, classification metadata, and workspace identity
 *  2. Empty whitelist renders explicit scope-locked state without auto-populating defaults
 *  3. Workspace Lead edits & saves whitelist, sending expected_updated_at and advancing timestamp
 *  4. Read-only operator/viewer (no ws:whitelist:update or can_update=false) hides editor controls
 *  5. Missing active workspace context fails closed and skips API calls
 *  6. HTTP 403 / 422 / 500 error handling preserves structured issues and clear messages
 *  7. PUT request strictly includes expected_updated_at and never sends tenant IDs in body
 *  8. Sequential PUTs advance stored updated_at from T0 -> T1 -> T2
 *  9. HTTP 409 conflict preserves unsaved draft entries & reason verbatim with zero auto-retry
 * 10. Explicit Reload Latest fetches fresh state and clears conflict banner
 * 11. Duplicate-submit prevention while PUT is in flight
 * 12. ConfigModal strict isolation: Workspace Leads see only Workspace Scope without Org/System/Vault or /config/current calls
 * 13. NetworkMap & TopHudBar integration: 403 banner + TopHudBar Settings / TARGET SCOPE CTA -> whitelist save -> refreshes devices
 */

import React from 'react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';

import {
  ApiError,
  getWorkspaceWhitelist,
  updateWorkspaceWhitelist,
  setToken,
  clearToken,
  setActiveTenantSelectors,
  clearActiveTenantSelectors,
} from '../services/api';
import { TenantProvider } from '../context/TenantContext';
import { Permission } from '../utils/permissions';
import WorkspaceWhitelistPanel from '../components/WorkspaceWhitelistPanel';
import ConfigModal from '../components/ConfigModal';
import NetworkMap from '../components/NetworkMap';
import TopHudBar from '../components/TopHudBar';

function jsonRes(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function makeTenantValue(overrides = {}) {
  const perms = overrides.effectivePermissions || [];
  return {
    user: { id: 1, username: 'ws-lead', role: 'analyst', plan: 'enterprise', ...(overrides.user || {}) },
    organizations: overrides.organizations || [
      { id: 'org-1', slug: 'org-1', name: 'Org One', plan: 'enterprise', status: 'active', role: 'member' },
    ],
    workspaces: overrides.workspaces || [
      { id: 'ws-1', organization_id: 'org-1', slug: 'ws-1', name: 'Prod Network WS', environment: 'prod', role: 'lead' },
    ],
    activeContext:
      overrides.activeContext !== undefined
        ? overrides.activeContext
        : {
            organization_id: 'org-1',
            workspace_id: 'ws-1',
            organization_role: 'member',
            workspace_role: 'lead',
            scope: 'workspace',
            org_permissions: perms,
            ws_permissions: perms,
            effective_permissions: perms,
          },
    effectivePermissions: perms,
    tenantSelectionRequired: overrides.tenantSelectionRequired ?? false,
    tenantLoading: overrides.tenantLoading ?? false,
    tenantError: overrides.tenantError ?? null,
    tenantEpoch: overrides.tenantEpoch ?? 1,
    isDemoMode: overrides.isDemoMode ?? false,
    selectOrganization: vi.fn().mockResolvedValue(true),
    selectWorkspace: vi.fn().mockResolvedValue(true),
    can: (perm) => perms.includes(perm),
  };
}

function makeWhitelistPayload(overrides = {}) {
  return {
    organization_id: 'org-1',
    workspace_id: 'ws-1',
    workspace_name: 'Prod Network WS',
    environment: 'prod',
    entries: ['10.20.0.0/24'],
    details: [
      {
        cidr: '10.20.0.0/24',
        ip_version: 4,
        prefixlen: 24,
        num_addresses: 256,
        is_single_host: false,
        classification: 'rfc1918_private',
      },
    ],
    policy_valid: true,
    validation_error: null,
    updated_at: '2026-12-03T12:00:00Z',
    can_update: true,
    ...overrides,
  };
}

describe('Phase 2.4.6 Batch 7B — Workspace Target Whitelist Frontend Integration', () => {
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    localStorage.clear();
    clearToken();
    clearActiveTenantSelectors();
    setToken('test-jwt-token');
    setActiveTenantSelectors({ orgId: 'org-1', wsId: 'ws-1' });
    vi.restoreAllMocks();
  });

  afterEach(() => {
    cleanup();
    globalThis.fetch = originalFetch;
    clearToken();
    clearActiveTenantSelectors();
    localStorage.clear();
  });

  it('1. loads initial whitelist via GET and renders normalized CIDRs, metadata, and updated_at', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      jsonRes(
        makeWhitelistPayload({
          entries: ['10.20.0.0/24', '2001:db8:1::/64'],
          details: [
            {
              cidr: '10.20.0.0/24',
              ip_version: 4,
              prefixlen: 24,
              num_addresses: 256,
              is_single_host: false,
              classification: 'rfc1918_private',
            },
            {
              cidr: '2001:db8:1::/64',
              ip_version: 6,
              prefixlen: 64,
              num_addresses: 18446744073709551616,
              is_single_host: false,
              classification: 'documentation',
            },
          ],
        }),
      ),
    );
    globalThis.fetch = fetchMock;

    render(
      <TenantProvider
        value={makeTenantValue({
          effectivePermissions: [Permission.WS_WHITELIST_READ, Permission.WS_WHITELIST_UPDATE],
        })}
      >
        <WorkspaceWhitelistPanel />
      </TenantProvider>,
    );

    await waitFor(() => {
      expect(screen.getByText('10.20.0.0/24')).toBeTruthy();
    });

    expect(screen.getByText('2001:db8:1::/64')).toBeTruthy();
    expect(screen.getByText('RFC1918 Private')).toBeTruthy();
    expect(screen.getByText('Documentation')).toBeTruthy();
    expect(screen.getByText('Prod Network WS')).toBeTruthy();
    expect(screen.getByText('2026-12-03T12:00:00Z')).toBeTruthy();

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(String(fetchMock.mock.calls[0][0])).toContain('/api/v1/workspaces/current/whitelist');
    const sentHeaders = new Headers(fetchMock.mock.calls[0][1].headers);
    expect(sentHeaders.get('X-Organization-Id')).toBe('org-1');
    expect(sentHeaders.get('X-Workspace-Id')).toBe('ws-1');
  });

  it('2. renders explicit scope-locked state when target_whitelist is empty without auto-populating CIDRs', async () => {
    globalThis.fetch = vi.fn().mockResolvedValue(
      jsonRes(
        makeWhitelistPayload({
          entries: [],
          details: [],
        }),
      ),
    );

    render(
      <TenantProvider
        value={makeTenantValue({
          effectivePermissions: [Permission.WS_WHITELIST_READ, Permission.WS_WHITELIST_UPDATE],
        })}
      >
        <WorkspaceWhitelistPanel />
      </TenantProvider>,
    );

    await waitFor(() => {
      expect(screen.getByTestId('whitelist-empty-locked')).toBeTruthy();
    });

    expect(screen.getByText(/Scope Locked — 0 Authorized Targets/i)).toBeTruthy();
    expect(screen.queryByText(/127\.0\.0\.1/)).toBeNull();
    expect(screen.queryByText(/0\.0\.0\.0\/0/)).toBeNull();
  });

  it('3 & 7 & 8. Workspace Lead adds CIDR, sends mandatory expected_updated_at in PUT (no tenant IDs), and updates T0 -> T1 -> T2', async () => {
    const putBodies = [];
    const fetchMock = vi.fn(async (_url, init = {}) => {
      const method = (init.method || 'GET').toUpperCase();
      if (method === 'GET') {
        return jsonRes(makeWhitelistPayload({ updated_at: '2026-12-03T12:00:00Z' }));
      }
      const parsed = JSON.parse(init.body);
      putBodies.push(parsed);
      if (putBodies.length === 1) {
        return jsonRes({
          ...makeWhitelistPayload({
            entries: ['10.20.0.0/24', '192.168.50.0/24'],
            details: [
              { cidr: '10.20.0.0/24', ip_version: 4, prefixlen: 24, num_addresses: 256, is_single_host: false, classification: 'rfc1918_private' },
              { cidr: '192.168.50.0/24', ip_version: 4, prefixlen: 24, num_addresses: 256, is_single_host: false, classification: 'rfc1918_private' },
            ],
            updated_at: '2026-12-03T12:05:00Z',
          }),
          added: ['192.168.50.0/24'],
          removed: [],
          unchanged_count: 1,
        });
      }
      return jsonRes({
        ...makeWhitelistPayload({
          entries: ['192.168.50.0/24'],
          details: [
            { cidr: '192.168.50.0/24', ip_version: 4, prefixlen: 24, num_addresses: 256, is_single_host: false, classification: 'rfc1918_private' },
          ],
          updated_at: '2026-12-03T12:10:00Z',
        }),
        added: [],
        removed: ['10.20.0.0/24'],
        unchanged_count: 1,
      });
    });
    globalThis.fetch = fetchMock;

    render(
      <TenantProvider
        value={makeTenantValue({
          effectivePermissions: [Permission.WS_WHITELIST_READ, Permission.WS_WHITELIST_UPDATE],
        })}
      >
        <WorkspaceWhitelistPanel />
      </TenantProvider>,
    );

    await waitFor(() => {
      expect(screen.getByText('10.20.0.0/24')).toBeTruthy();
    });

    fireEvent.change(screen.getByLabelText('Add target IP or CIDR'), {
      target: { value: '192.168.50.0/24' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Add Target/i }));
    fireEvent.change(screen.getByLabelText(/Audit Reason/i), {
      target: { value: 'Authorize staging VLAN' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Save Whitelist/i }));

    await waitFor(() => {
      expect(screen.getByTestId('whitelist-success-banner')).toBeTruthy();
    });
    expect(screen.queryByTestId('whitelist-legacy-invalid-banner')).toBeNull();

    expect(putBodies).toHaveLength(1);
    expect(putBodies[0]).toEqual({
      entries: ['10.20.0.0/24', '192.168.50.0/24'],
      expected_updated_at: '2026-12-03T12:00:00Z',
      reason: 'Authorize staging VLAN',
    });
    expect(putBodies[0]).not.toHaveProperty('organization_id');
    expect(putBodies[0]).not.toHaveProperty('workspace_id');
    expect(screen.getByText('2026-12-03T12:05:00Z')).toBeTruthy();

    // Second edit must use the updated T1 timestamp, not stale T0
    fireEvent.click(screen.getByLabelText('Remove 10.20.0.0/24'));
    fireEvent.click(screen.getByRole('button', { name: /Save Whitelist/i }));

    await waitFor(() => {
      expect(screen.getByText('2026-12-03T12:10:00Z')).toBeTruthy();
    });

    expect(putBodies).toHaveLength(2);
    expect(putBodies[1]).toEqual({
      entries: ['192.168.50.0/24'],
      expected_updated_at: '2026-12-03T12:05:00Z',
    });
  });

  it('4. Read-only operator/viewer (missing ws:whitelist:update or can_update=false) hides all editor controls', async () => {
    globalThis.fetch = vi.fn().mockResolvedValue(
      jsonRes(makeWhitelistPayload({ can_update: false })),
    );

    render(
      <TenantProvider
        value={makeTenantValue({
          effectivePermissions: [Permission.WS_WHITELIST_READ],
        })}
      >
        <WorkspaceWhitelistPanel />
      </TenantProvider>,
    );

    await waitFor(() => {
      expect(screen.getByText('10.20.0.0/24')).toBeTruthy();
    });

    expect(screen.getByText(/Read-Only \(ws:whitelist:read\)/i)).toBeTruthy();
    expect(screen.queryByTestId('whitelist-editor-controls')).toBeNull();
    expect(screen.queryByRole('button', { name: /Save Whitelist/i })).toBeNull();
    expect(screen.queryByLabelText(/Remove target/i)).toBeNull();
  });

  it('5. Missing active workspace context fails closed and never calls GET /whitelist', async () => {
    const fetchMock = vi.fn();
    globalThis.fetch = fetchMock;

    render(
      <TenantProvider
        value={makeTenantValue({
          activeContext: {
            organization_id: 'org-1',
            workspace_id: null,
            organization_role: 'admin',
            workspace_role: null,
            scope: 'organization',
            org_permissions: [Permission.WS_WHITELIST_READ, Permission.WS_WHITELIST_UPDATE],
            ws_permissions: [],
            effective_permissions: [Permission.WS_WHITELIST_READ, Permission.WS_WHITELIST_UPDATE],
          },
          effectivePermissions: [Permission.WS_WHITELIST_READ, Permission.WS_WHITELIST_UPDATE],
        })}
      >
        <WorkspaceWhitelistPanel />
      </TenantProvider>,
    );

    expect(screen.getByText(/Active Workspace Required/i)).toBeTruthy();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('6. Renders structured 422 validation issues and clean 403 / 500 error banners', async () => {
    const fetchMock = vi.fn(async (_url, init = {}) => {
      const method = (init.method || 'GET').toUpperCase();
      if (method === 'GET') {
        return jsonRes(makeWhitelistPayload());
      }
      return jsonRes(
        {
          detail: {
            code: 'WHITELIST_LOOPBACK_FORBIDDEN',
            message: 'Target whitelist validation failed.',
            issues: [
              {
                index: 1,
                raw_value: '127.0.0.1/32',
                code: 'WHITELIST_LOOPBACK_FORBIDDEN',
                message: 'Loopback address/network is not permitted.',
              },
            ],
          },
        },
        422,
      );
    });
    globalThis.fetch = fetchMock;

    const { rerender } = render(
      <TenantProvider
        value={makeTenantValue({
          effectivePermissions: [Permission.WS_WHITELIST_READ, Permission.WS_WHITELIST_UPDATE],
        })}
      >
        <WorkspaceWhitelistPanel />
      </TenantProvider>,
    );

    await waitFor(() => {
      expect(screen.getByText('10.20.0.0/24')).toBeTruthy();
    });

    fireEvent.change(screen.getByLabelText('Add target IP or CIDR'), {
      target: { value: '127.0.0.1/32' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Add Target/i }));
    fireEvent.click(screen.getByRole('button', { name: /Save Whitelist/i }));

    await waitFor(() => {
      expect(screen.getByTestId('whitelist-error-banner')).toBeTruthy();
    });
    expect(screen.getByText(/Loopback address\/network is not permitted/i)).toBeTruthy();
    expect(screen.getAllByText(/WHITELIST_LOOPBACK_FORBIDDEN/).length).toBeGreaterThan(0);

    // Also verify 403 error on GET when permission rejected by server
    globalThis.fetch = vi.fn().mockResolvedValue(
      jsonRes({ detail: { code: 'RBAC_FORBIDDEN', message: 'Missing ws:whitelist:read' } }, 403),
    );
    rerender(
      <TenantProvider
        value={makeTenantValue({
          tenantEpoch: 2,
          effectivePermissions: [Permission.WS_WHITELIST_READ],
        })}
      >
        <WorkspaceWhitelistPanel />
      </TenantProvider>,
    );

    await waitFor(() => {
      expect(screen.getByText(/Permission Denied/i)).toBeTruthy();
    });
    expect(screen.queryByTestId('whitelist-empty-locked')).toBeNull();

    // And 500 Internal Server Error
    globalThis.fetch = vi.fn().mockResolvedValue(jsonRes({ detail: 'Internal database fault' }, 500));
    rerender(
      <TenantProvider
        value={makeTenantValue({
          tenantEpoch: 3,
          effectivePermissions: [Permission.WS_WHITELIST_READ],
        })}
      >
        <WorkspaceWhitelistPanel />
      </TenantProvider>,
    );

    await waitFor(() => {
      expect(screen.getByText(/Server Error/i)).toBeTruthy();
    });
  });

  it('9 & 10. HTTP 409 conflict preserves unsaved draft & reason with zero auto-retry, and Reload Latest fetches fresh version', async () => {
    let getCalls = 0;
    let putCalls = 0;
    const fetchMock = vi.fn(async (_url, init = {}) => {
      const method = (init.method || 'GET').toUpperCase();
      if (method === 'GET') {
        getCalls += 1;
        if (getCalls === 1) {
          return jsonRes(makeWhitelistPayload({ updated_at: '2026-12-03T12:00:00Z' }));
        }
        return jsonRes(
          makeWhitelistPayload({
            entries: ['10.20.0.0/24', '10.99.0.0/24'],
            details: [
              { cidr: '10.20.0.0/24', ip_version: 4, prefixlen: 24, num_addresses: 256, is_single_host: false, classification: 'rfc1918_private' },
              { cidr: '10.99.0.0/24', ip_version: 4, prefixlen: 24, num_addresses: 256, is_single_host: false, classification: 'rfc1918_private' },
            ],
            updated_at: '2026-12-03T12:03:00Z',
          }),
        );
      }
      putCalls += 1;
      return jsonRes(
        {
          detail: {
            code: 'WHITELIST_CONFLICT',
            message: 'Workspace target_whitelist was modified by another request.',
            expected_updated_at: '2026-12-03T12:00:00Z',
            current_updated_at: '2026-12-03T12:03:00Z',
          },
        },
        409,
      );
    });
    globalThis.fetch = fetchMock;

    render(
      <TenantProvider
        value={makeTenantValue({
          effectivePermissions: [Permission.WS_WHITELIST_READ, Permission.WS_WHITELIST_UPDATE],
        })}
      >
        <WorkspaceWhitelistPanel />
      </TenantProvider>,
    );

    await waitFor(() => {
      expect(screen.getByText('10.20.0.0/24')).toBeTruthy();
    });

    fireEvent.change(screen.getByLabelText('Add target IP or CIDR'), {
      target: { value: '172.16.10.0/24' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Add Target/i }));
    fireEvent.change(screen.getByLabelText(/Audit Reason/i), {
      target: { value: 'Keep my draft safe' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Save Whitelist/i }));

    await waitFor(() => {
      expect(screen.getByTestId('whitelist-conflict-banner')).toBeTruthy();
    });

    // No auto-retry: strictly 1 PUT call, unsaved draft entry and audit reason preserved verbatim
    expect(putCalls).toBe(1);
    expect(screen.getByText('172.16.10.0/24')).toBeTruthy();
    expect(screen.getByText('Unsaved Draft')).toBeTruthy();
    expect(screen.getByLabelText(/Audit Reason/i).value).toBe('Keep my draft safe');
    expect(screen.getByText('2026-12-03T12:03:00Z')).toBeTruthy();

    // Explicit Reload Latest fetches fresh state and clears conflict banner
    fireEvent.click(screen.getByRole('button', { name: /Reload Latest/i }));

    await waitFor(() => {
      expect(screen.queryByTestId('whitelist-conflict-banner')).toBeNull();
      expect(getCalls).toBe(2);
      expect(screen.getByText('10.99.0.0/24')).toBeTruthy();
      expect(screen.getByText('2026-12-03T12:03:00Z')).toBeTruthy();
    });
  });

  it('11. prevents duplicate PUT submissions when clicking Save Whitelist rapidly while request is in flight', async () => {
    let resolvePut;
    let putCount = 0;
    globalThis.fetch = vi.fn((_url, init = {}) => {
      const method = (init.method || 'GET').toUpperCase();
      if (method === 'GET') {
        return Promise.resolve(jsonRes(makeWhitelistPayload()));
      }
      putCount += 1;
      return new Promise((resolve) => {
        resolvePut = resolve;
      });
    });

    render(
      <TenantProvider
        value={makeTenantValue({
          effectivePermissions: [Permission.WS_WHITELIST_READ, Permission.WS_WHITELIST_UPDATE],
        })}
      >
        <WorkspaceWhitelistPanel />
      </TenantProvider>,
    );

    await waitFor(() => {
      expect(screen.getByText('10.20.0.0/24')).toBeTruthy();
    });

    fireEvent.change(screen.getByLabelText('Add target IP or CIDR'), {
      target: { value: '192.168.100.0/24' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Add Target/i }));

    const saveBtn = screen.getByRole('button', { name: /Save Whitelist/i });
    fireEvent.click(saveBtn);
    fireEvent.click(saveBtn);
    fireEvent.click(saveBtn);

    expect(putCount).toBe(1);

    resolvePut(
      jsonRes({
        ...makeWhitelistPayload({
          entries: ['10.20.0.0/24', '192.168.100.0/24'],
          updated_at: '2026-12-03T12:08:00Z',
        }),
        added: ['192.168.100.0/24'],
        removed: [],
        unchanged_count: 1,
      }),
    );

    await waitFor(() => {
      expect(screen.getByTestId('whitelist-success-banner')).toBeTruthy();
    });
    expect(screen.queryByTestId('whitelist-legacy-invalid-banner')).toBeNull();
    expect(putCount).toBe(1);
  });

  it('12. ConfigModal hides Org/System/Vault sections & skips /config/current and /config/models for Workspace Leads', async () => {
    const requestedUrls = [];
    globalThis.fetch = vi.fn(async (url) => {
      requestedUrls.push(String(url));
      if (String(url).includes('/api/v1/workspaces/current/whitelist')) {
        return jsonRes(makeWhitelistPayload());
      }
      return jsonRes({ status: 'success' });
    });

    const { rerender } = render(
      <TenantProvider
        value={makeTenantValue({
          effectivePermissions: [Permission.WS_WHITELIST_READ, Permission.WS_WHITELIST_UPDATE],
        })}
      >
        <ConfigModal
          open={true}
          onClose={vi.fn()}
          config={{}}
          setConfig={vi.fn()}
          tryConnect={vi.fn().mockResolvedValue(true)}
          backendOnline={true}
        />
      </TenantProvider>,
    );

    await waitFor(() => {
      expect(screen.getByTestId('workspace-whitelist-panel')).toBeTruthy();
    });

    expect(screen.queryByTestId('config-tab-system')).toBeNull();
    expect(screen.queryByText(/Strategic Bridge/i)).toBeNull();
    expect(screen.queryByText(/Tactical Sync Services/i)).toBeNull();
    expect(screen.queryByText(/ExecGate Security Posture/i)).toBeNull();
    expect(screen.queryByText(/OpenRouter Key/i)).toBeNull();
    expect(screen.queryByRole('button', { name: /Sync Config/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /Test Link/i })).toBeNull();

    expect(requestedUrls.some((u) => u.includes('/config/current'))).toBe(false);
    expect(requestedUrls.some((u) => u.includes('/config/models'))).toBe(false);
    expect(requestedUrls.some((u) => u.includes('/vault/'))).toBe(false);
    expect(requestedUrls.some((u) => u.includes('/api/v1/workspaces/current/whitelist'))).toBe(true);

    // Org Admin + Workspace permissions sees BOTH tabs and hides Sync Config when switched to Workspace Scope
    rerender(
      <TenantProvider
        value={makeTenantValue({
          tenantEpoch: 2,
          effectivePermissions: [
            Permission.ORG_UPDATE,
            Permission.VAULT_METADATA_READ,
            Permission.WS_WHITELIST_READ,
            Permission.WS_WHITELIST_UPDATE,
          ],
        })}
      >
        <ConfigModal
          open={true}
          onClose={vi.fn()}
          config={{}}
          setConfig={vi.fn()}
          tryConnect={vi.fn().mockResolvedValue(true)}
          backendOnline={true}
        />
      </TenantProvider>,
    );

    expect(screen.getByTestId('config-tab-system')).toBeTruthy();
    expect(screen.getByTestId('config-tab-whitelist')).toBeTruthy();
    expect(screen.getByRole('button', { name: /Sync Config/i })).toBeTruthy();

    fireEvent.click(screen.getByTestId('config-tab-whitelist'));
    await waitFor(() => {
      expect(screen.getByTestId('workspace-whitelist-panel')).toBeTruthy();
    });
    expect(screen.queryByRole('button', { name: /Sync Config/i })).toBeNull();
  });

  it('13. NetworkMap 403 scope banner + TopHudBar Settings open whitelist workflow and refresh topology on save', async () => {
    let whitelistAuthorized = false;
    globalThis.fetch = vi.fn(async (url, init = {}) => {
      const urlStr = String(url);
      const method = (init.method || 'GET').toUpperCase();
      if (urlStr.includes('/api/v1/workspaces/current/whitelist')) {
        if (method === 'GET') {
          return jsonRes(
            makeWhitelistPayload({
              entries: [],
              details: [],
            }),
          );
        }
        whitelistAuthorized = true;
        return jsonRes({
          ...makeWhitelistPayload({
            entries: ['10.20.0.0/24'],
            updated_at: '2026-12-03T12:15:00Z',
          }),
          added: ['10.20.0.0/24'],
          removed: [],
          unchanged_count: 0,
        });
      }
      if (urlStr.includes('/api/v1/network/devices')) {
        if (!whitelistAuthorized) {
          return jsonRes(
            {
              detail:
                'NETWORK_TARGET_SCOPE_REQUIRED: Active workspace has no authorized targets in target_whitelist.',
            },
            403,
          );
        }
        return jsonRes({
          total_devices: 1,
          online_count: 1,
          stealth_count: 0,
          wazoh_agents_count: 0,
          zabbix_hosts_count: 0,
          gateways: ['10.20.0.1'],
          interfaces: [{ interface: 'eth0', subnet: '10.20.0.0/24', ip: '10.20.0.2' }],
          scan_count: 1,
          scan_duration_seconds: 0.4,
          is_scanning: false,
          devices: [
            {
              id: 'dev-1',
              ip: '10.20.0.1',
              mac: '00:11:22:33:44:55',
              hostname: 'gw.prod.local',
              device_name: 'Authorized Gateway',
              model: 'EdgeRouter',
              os: 'Linux',
              firmware: '1.0',
              vendor: 'Ubiquiti',
              device_type: 'Gateway',
              status: 'online',
              interface: 'eth0',
              rtt_ms: 2,
              is_stealth: false,
              is_gateway: true,
              is_local_host: false,
              open_ports: [443],
              detection_method: 'ARP',
              first_seen: '2026-12-03T12:15:00Z',
              last_seen: '2026-12-03T12:15:00Z',
            },
          ],
        });
      }
      if (urlStr.includes('/api/v1/integrations/status')) {
        return jsonRes({ wazuh: { connected: false }, zabbix: { connected: false } });
      }
      return jsonRes({});
    });

    const onOpenModal = vi.fn();
    render(
      <TenantProvider
        value={makeTenantValue({
          effectivePermissions: [Permission.WS_WHITELIST_READ, Permission.WS_WHITELIST_UPDATE],
        })}
      >
        <TopHudBar
          config={{}}
          backendOnline={true}
          clock="12:00:00"
          user={{ id: 1, username: 'ws-lead', role: 'analyst', plan: 'enterprise' }}
          approvalRequest={null}
          sudoRequest={null}
          onOpenModal={onOpenModal}
          onSwitchModel={vi.fn()}
        />
        <NetworkMap backendOnline={true} />
      </TenantProvider>,
    );

    // TopHudBar exposes Settings button for Workspace Lead in active workspace
    const settingsBtn = screen.getByRole('button', { name: 'Settings' });
    fireEvent.click(settingsBtn);
    expect(onOpenModal).toHaveBeenCalledTimes(1);

    // NetworkMap shows 403 scope-locked banner with Configure Target Whitelist CTA
    await waitFor(() => {
      expect(screen.getByTestId('network-scope-required-banner')).toBeTruthy();
    });

    fireEvent.click(screen.getByTestId('scope-banner-manage-whitelist-btn'));

    await waitFor(() => {
      expect(screen.getByTestId('network-whitelist-drawer')).toBeTruthy();
      expect(screen.getByTestId('whitelist-empty-locked')).toBeTruthy();
    });

    fireEvent.change(screen.getByLabelText('Add target IP or CIDR'), {
      target: { value: '10.20.0.0/24' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Add Target/i }));
    fireEvent.click(screen.getByRole('button', { name: /Save Whitelist/i }));

    await waitFor(() => {
      expect(screen.getByText('Authorized Gateway')).toBeTruthy();
    });
    expect(screen.queryByTestId('network-scope-required-banner')).toBeNull();
  });

  it('14. api helpers enforce client-side ApiError if expected_updated_at is missing', async () => {
    const fetchMock = vi.fn();
    globalThis.fetch = fetchMock;

    await expect(
      updateWorkspaceWhitelist({ entries: ['10.0.0.0/24'], expected_updated_at: '' }),
    ).rejects.toBeInstanceOf(ApiError);
    expect(fetchMock).not.toHaveBeenCalled();

    fetchMock.mockResolvedValue(jsonRes(makeWhitelistPayload()));
    const res = await getWorkspaceWhitelist();
    expect(res.workspace_id).toBe('ws-1');
  });

  it('15. renders Stored Policy Invalid only when policy_valid === false and ignores omitted policy_valid on PUT', async () => {
    const fetchMock = vi.fn(async (_url, init = {}) => {
      const method = (init.method || 'GET').toUpperCase();
      if (method === 'GET') {
        return jsonRes(makeWhitelistPayload({ entries: ['10.20.0.0/24'], updated_at: '2026-12-03T12:00:00Z' }));
      }
      // Deliberately omit policy_valid / validation_error to verify defensive guard on empty & non-empty saves
      const body = JSON.parse(init.body);
      return jsonRes({
        organization_id: 'org-1',
        workspace_id: 'ws-1',
        workspace_name: 'Prod Network WS',
        environment: 'prod',
        entries: body.entries,
        details: [],
        raw_count: body.entries.length,
        added: [],
        removed: ['10.20.0.0/24'],
        unchanged: [],
        can_update: true,
        updated_at: '2026-12-03T12:05:00Z',
        audit_logged: true,
        cache_invalidated: true,
      });
    });
    globalThis.fetch = fetchMock;

    const { rerender } = render(
      <TenantProvider
        value={makeTenantValue({
          effectivePermissions: [Permission.WS_WHITELIST_READ, Permission.WS_WHITELIST_UPDATE],
        })}
      >
        <WorkspaceWhitelistPanel />
      </TenantProvider>,
    );

    await waitFor(() => {
      expect(screen.getByText('10.20.0.0/24')).toBeTruthy();
    });

    fireEvent.click(screen.getByRole('button', { name: /Clear All/i }));
    fireEvent.click(screen.getByRole('button', { name: /Save Whitelist/i }));

    await waitFor(() => {
      expect(screen.getByTestId('whitelist-success-banner')).toBeTruthy();
    });
    expect(screen.queryByTestId('whitelist-legacy-invalid-banner')).toBeNull();
    expect(screen.queryByText('Unsaved Draft')).toBeNull();

    // Explicit policy_valid: false must STILL display Stored Policy Invalid banner and issues
    globalThis.fetch = vi.fn().mockResolvedValue(
      jsonRes(
        makeWhitelistPayload({
          entries: [],
          details: [],
          policy_valid: false,
          validation_error: {
            code: 'RESERVED_NETWORK_DENIED',
            message: 'Legacy stored whitelist contains disallowed loopback entry.',
            issues: [
              {
                index: 0,
                raw_value: '127.0.0.1/32',
                code: 'RESERVED_NETWORK_DENIED',
                message: 'Loopback range forbidden.',
              },
            ],
          },
        }),
      ),
    );

    rerender(
      <TenantProvider
        value={makeTenantValue({
          tenantEpoch: 2,
          effectivePermissions: [Permission.WS_WHITELIST_READ, Permission.WS_WHITELIST_UPDATE],
        })}
      >
        <WorkspaceWhitelistPanel />
      </TenantProvider>,
    );

    await waitFor(() => {
      expect(screen.getByTestId('whitelist-legacy-invalid-banner')).toBeTruthy();
    });
    expect(screen.getByText(/Stored Policy Invalid \(RESERVED_NETWORK_DENIED\)/i)).toBeTruthy();
    expect(screen.getByText(/Loopback range forbidden/i)).toBeTruthy();
  });
});
