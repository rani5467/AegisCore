/**
 * Phase 2.4.6 Batch 2 — TopHudBar Responsive Layout & Functional Regression Tests
 *
 * Verifies that TopHudBar:
 *  1. Uses flexible min-height + flex-wrap + min-w-0 containers instead of rigid h-14 single-line overflow.
 *  2. Preserves all essential controls (provider pills, status, Org/WS selectors, Settings, clock, user/roles, Sign Out).
 *  3. Fires all interactive handlers cleanly and maintains RBAC/demo-mode restrictions.
 *  4. CommandCenter center flex-1 wrapper includes min-w-0 to allow proper shrinking across viewports.
 */

import React from 'react';
import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup } from '@testing-library/react';
import TopHudBar from '../components/TopHudBar';
import CommandCenter from '../components/CommandCenter';
import { TenantProvider } from '../context/TenantContext';
import { Permission } from '../utils/permissions';

function makeTenantCtx(overrides = {}) {
  return {
    user: { id: 1, username: 'admin', role: 'admin', plan: 'enterprise' },
    organizations: [
      { id: 'org-1', slug: 'default-org', name: 'Default Organization', plan: 'enterprise', status: 'active', role: 'owner' },
      { id: 'org-2', slug: 'sec-ops', name: 'SecOps Org', plan: 'enterprise', status: 'active', role: 'admin' },
    ],
    workspaces: [
      { id: 'ws-1', organization_id: 'org-1', slug: 'default-ws', name: 'Default Workspace', environment: 'prod', role: 'lead' },
      { id: 'ws-2', organization_id: 'org-1', slug: 'lab-ws', name: 'Staging Lab', environment: 'staging', role: 'operator' },
    ],
    activeContext: {
      organization_id: 'org-1',
      workspace_id: 'ws-1',
      organization_role: 'owner',
      workspace_role: 'lead',
      scope: 'workspace',
      org_permissions: [Permission.ORG_READ, Permission.ORG_UPDATE],
      ws_permissions: [Permission.WS_READ, Permission.NEXUS_MISSION_PLAN, Permission.VAULT_METADATA_READ],
      effective_permissions: [
        Permission.ORG_READ,
        Permission.ORG_UPDATE,
        Permission.WS_READ,
        Permission.NEXUS_MISSION_PLAN,
        Permission.VAULT_METADATA_READ,
      ],
    },
    effectivePermissions: [
      Permission.ORG_READ,
      Permission.ORG_UPDATE,
      Permission.WS_READ,
      Permission.NEXUS_MISSION_PLAN,
      Permission.VAULT_METADATA_READ,
    ],
    tenantSelectionRequired: false,
    tenantLoading: false,
    tenantError: null,
    tenantEpoch: 1,
    isDemoMode: false,
    selectOrganization: vi.fn(),
    selectWorkspace: vi.fn(),
    ...overrides,
  };
}

describe('Phase 2.4.6 Batch 2 — TopHudBar Responsive Layout & Controls', () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('uses wrapping, non-fixed-height header layout with all controls accessible', () => {
    const ctx = makeTenantCtx();
    const { container } = render(
      <TenantProvider value={ctx}>
        <TopHudBar
          config={{ hexstrikeMode: 'gemini' }}
          backendOnline={true}
          clock="11:20:00"
          user={ctx.user}
          approvalRequest={null}
          sudoRequest={null}
          onOpenModal={vi.fn()}
          onSwitchModel={vi.fn()}
          onLogout={vi.fn()}
        />
      </TenantProvider>
    );

    const header = container.querySelector('header');
    expect(header).not.toBeNull();
    expect(header.className).toContain('min-h-14');
    expect(header.className).toContain('min-w-0');
    expect(header.className.split(/\s+/)).not.toContain('h-14');

    // Both inner layout strips allow wrapping cleanly
    const wrapRows = header.querySelectorAll('.flex-wrap');
    expect(wrapRows.length).toBeGreaterThanOrEqual(2);

    // Provider pills
    for (const pill of ['GEM', 'DSK', 'CLA', 'GRK', 'OR', 'LOC']) {
      expect(screen.getByRole('button', { name: pill })).toBeTruthy();
    }

    // Status, selectors, utility controls, identity
    expect(screen.getByText('SYSTEM ONLINE')).toBeTruthy();
    expect(screen.getByLabelText('Organization')).toBeTruthy();
    expect(screen.getByLabelText('Workspace')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Settings' })).toBeTruthy();
    expect(screen.getByText('11:20:00')).toBeTruthy();
    expect(screen.getByText('admin')).toBeTruthy();
    expect(screen.getByText('Platform: admin')).toBeTruthy();
    expect(screen.getByText('Org: owner')).toBeTruthy();
    expect(screen.getByText('WS: lead')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Sign Out' })).toBeTruthy();
  });

  it('triggers model switch, Org/Workspace change, Settings, and Sign Out callbacks', () => {
    const ctx = makeTenantCtx();
    const onOpenModal = vi.fn();
    const onSwitchModel = vi.fn();
    const onLogout = vi.fn();

    render(
      <TenantProvider value={ctx}>
        <TopHudBar
          config={{ hexstrikeMode: 'gemini' }}
          backendOnline={true}
          clock="11:20:00"
          user={ctx.user}
          approvalRequest={{ id: 'hitl-1' }}
          sudoRequest={{ id: 'sudo-1' }}
          onOpenModal={onOpenModal}
          onSwitchModel={onSwitchModel}
          onLogout={onLogout}
        />
      </TenantProvider>
    );

    expect(screen.getByText('HITL PENDING')).toBeTruthy();
    expect(screen.getByText('ROOT AUTH')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'DSK' }));
    expect(onSwitchModel).toHaveBeenCalledWith('deepseek');

    fireEvent.change(screen.getByLabelText('Organization'), { target: { value: 'org-2' } });
    expect(ctx.selectOrganization).toHaveBeenCalledWith('org-2');

    fireEvent.change(screen.getByLabelText('Workspace'), { target: { value: 'ws-2' } });
    expect(ctx.selectWorkspace).toHaveBeenCalledWith('ws-2');

    fireEvent.click(screen.getByRole('button', { name: 'Settings' }));
    expect(onOpenModal).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole('button', { name: 'Sign Out' }));
    expect(onLogout).toHaveBeenCalledTimes(1);
  });

  it('hides tenant selectors in Isolated Demo Mode and shows demo role badge', () => {
    const demoCtx = makeTenantCtx({
      isDemoMode: true,
      user: { id: 0, username: 'demo', role: 'demo', isDemo: true },
      effectivePermissions: [],
    });

    render(
      <TenantProvider value={demoCtx}>
        <TopHudBar
          config={{}}
          backendOnline={false}
          clock="11:20:00"
          user={demoCtx.user}
          approvalRequest={null}
          sudoRequest={null}
          onOpenModal={vi.fn()}
          onSwitchModel={vi.fn()}
          onLogout={vi.fn()}
        />
      </TenantProvider>
    );

    expect(screen.getByText('ISOLATED DEMO')).toBeTruthy();
    expect(screen.getByText('Demo (Offline)')).toBeTruthy();
    expect(screen.queryByLabelText('Organization')).toBeNull();
    expect(screen.queryByLabelText('Workspace')).toBeNull();
    expect(screen.getByRole('button', { name: 'Exit Demo Mode' })).toBeTruthy();
  });

  it('CommandCenter center column container applies min-w-0 alongside flex-1', () => {
    const ctx = makeTenantCtx();
    const { container } = render(
      <TenantProvider value={ctx}>
        <CommandCenter
          config={{ hexstrikeMode: 'gemini' }}
          backendOnline={true}
          clock="11:20:00"
          stats={{ risk_score: 0, monitored_hosts: 1, active_threats: 0, blocked_ips: 0, scans_run: 0 }}
          activeTab="soc"
          setTab={vi.fn()}
          user={ctx.user}
          approvalRequest={null}
          sudoRequest={null}
          openModal={vi.fn()}
          handleSwitchModel={vi.fn()}
          onLogout={vi.fn()}
          onReport={vi.fn()}
          discoveredAssets={[]}
          handleEmergencyLockdown={vi.fn()}
          handleDiscoverNetwork={vi.fn()}
          isDiscovering={false}
          riskHistory={[]}
          messages={[]}
          input=""
          setInput={vi.fn()}
          sendMessage={vi.fn()}
          isTyping={false}
          call={vi.fn()}
        >
          <div>Center View</div>
        </CommandCenter>
      </TenantProvider>
    );

    const header = container.querySelector('header');
    expect(header).not.toBeNull();
    expect(header.parentElement.className).toContain('flex-1');
    expect(header.parentElement.className).toContain('min-w-0');
  });
});
