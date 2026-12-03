/**
 * Phase 2.4.5 Batch 3 — Navigation Restoration & AttackGraph Stability
 *
 * Tests:
 *  1. `soc` displays `Enterprise Overview` in LeftSidebar & DefaultSocContent
 *  2. `soc` remains available without tenant context
 *  3. `Web Attacks` appears only when the user has RED_EXPLOIT_EXECUTE
 *  4. Clicking `Web Attacks` calls `onNavigate('web')`
 *  5. `Attack Chain Graph` appears only when INCIDENT_READ or SCAN_READ is satisfied
 *  6. Clicking `Attack Chain Graph` calls `onNavigate('attackgraph')`, not `onNavigate('attack-graph')`
 *  7. AttackGraph initial fetch does not repeat merely because `stats` updates
 *  8. Selecting `Techniques` does not cause AttackGraph to reset to `chains`
 *  9. Existing `ATT&CK Navigator` navigation remains unchanged (`onNavigate('attack-graph')`)
 */

import React from 'react';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';
import LeftSidebar from '../components/LeftSidebar';
import DefaultSocContent from '../components/DefaultSocContent';
import AttackGraph from '../components/AttackGraph';
import { TenantProvider } from '../context/TenantContext';
import { Permission } from '../utils/permissions';

function makeTenantCtx(effectivePermissions = [], overrides = {}) {
  return {
    user: { id: 1, username: 'operator', role: 'analyst', plan: 'enterprise' },
    organizations: [{ id: 'org-1', slug: 'org1', name: 'Acme', plan: 'enterprise', status: 'active', role: 'analyst' }],
    workspaces: [{ id: 'ws-1', organization_id: 'org-1', slug: 'ws1', name: 'Prod', environment: 'prod', role: 'analyst' }],
    activeContext: {
      organization_id: 'org-1',
      workspace_id: 'ws-1',
      organization_role: 'analyst',
      workspace_role: 'analyst',
      scope: 'workspace',
      effective_permissions: effectivePermissions,
    },
    effectivePermissions,
    tenantSelectionRequired: false,
    tenantLoading: false,
    tenantError: null,
    tenantEpoch: 1,
    isDemoMode: false,
    selectOrganization: vi.fn(async () => true),
    selectWorkspace: vi.fn(async () => true),
    ...overrides,
  };
}

describe('Phase 2.4.5 — Batch 3: Navigation Restoration & AttackGraph Stability', () => {
  const originalResizeObserver = globalThis.ResizeObserver;

  beforeEach(() => {
    globalThis.ResizeObserver = class ResizeObserver {
      observe() {}
      unobserve() {}
      disconnect() {}
    };
  });

  afterEach(() => {
    cleanup();
    globalThis.ResizeObserver = originalResizeObserver;
    vi.restoreAllMocks();
  });

  it('1 & 2. `soc` displays `Enterprise Overview` in sidebar and page heading and remains available without tenant context', () => {
    const noTenantCtx = makeTenantCtx([], {
      organizations: [],
      workspaces: [],
      activeContext: null,
      tenantSelectionRequired: true,
    });
    const onNavigate = vi.fn();

    render(
      <TenantProvider value={noTenantCtx}>
        <LeftSidebar
          config={{}}
          activeTab="soc"
          stats={{}}
          onNavigate={onNavigate}
          onReport={vi.fn()}
          riskChartData={[]}
        />
        <DefaultSocContent
          stats={{}}
          backendOnline={true}
          discoveredAssets={[]}
          onSetTab={vi.fn()}
          onEmergencyLockdown={vi.fn()}
        />
      </TenantProvider>,
    );

    const overviewBtn = screen.getByRole('button', { name: /Enterprise Overview/i });
    expect(overviewBtn).toBeTruthy();
    expect(screen.getByRole('heading', { name: /Enterprise Overview/i })).toBeTruthy();
    expect(screen.queryByText(/Enterprise SOC/i)).toBeNull();

    fireEvent.click(overviewBtn);
    expect(onNavigate).toHaveBeenCalledWith('soc');
  });

  it('3 & 4. `Web Attacks` appears only with RED_EXPLOIT_EXECUTE and navigates to `web`', () => {
    const onNavigate = vi.fn();
    const ctxWithoutPerm = makeTenantCtx([Permission.ORG_READ, Permission.WS_READ]);

    const { rerender } = render(
      <TenantProvider value={ctxWithoutPerm}>
        <LeftSidebar
          config={{}}
          activeTab="soc"
          stats={{}}
          onNavigate={onNavigate}
          onReport={vi.fn()}
          riskChartData={[]}
        />
      </TenantProvider>,
    );

    expect(screen.queryByRole('button', { name: /Web Attacks/i })).toBeNull();

    const ctxWithPerm = makeTenantCtx([Permission.RED_EXPLOIT_EXECUTE]);
    rerender(
      <TenantProvider value={ctxWithPerm}>
        <LeftSidebar
          config={{}}
          activeTab="soc"
          stats={{}}
          onNavigate={onNavigate}
          onReport={vi.fn()}
          riskChartData={[]}
        />
      </TenantProvider>,
    );

    const webBtn = screen.getByRole('button', { name: /Web Attacks/i });
    expect(webBtn).toBeTruthy();
    fireEvent.click(webBtn);
    expect(onNavigate).toHaveBeenCalledWith('web');
  });

  it('5, 6 & 9. `Attack Chain Graph` gates on INCIDENT_READ/SCAN_READ, navigates to `attackgraph`, and preserves `ATT&CK Navigator` (`attack-graph`)', () => {
    const onNavigate = vi.fn();

    // Without INCIDENT_READ or SCAN_READ (only RED_EXPLOIT_EXECUTE)
    const { rerender } = render(
      <TenantProvider value={makeTenantCtx([Permission.RED_EXPLOIT_EXECUTE])}>
        <LeftSidebar
          config={{}}
          activeTab="soc"
          stats={{}}
          onNavigate={onNavigate}
          onReport={vi.fn()}
          riskChartData={[]}
        />
      </TenantProvider>,
    );

    expect(screen.queryByRole('button', { name: /Attack Chain Graph/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /ATT&CK Navigator/i })).toBeNull();

    // With SCAN_READ
    rerender(
      <TenantProvider value={makeTenantCtx([Permission.SCAN_READ])}>
        <LeftSidebar
          config={{}}
          activeTab="soc"
          stats={{}}
          onNavigate={onNavigate}
          onReport={vi.fn()}
          riskChartData={[]}
        />
      </TenantProvider>,
    );

    const chainGraphBtn = screen.getByRole('button', { name: /Attack Chain Graph/i });
    const mitreBtn = screen.getByRole('button', { name: /ATT&CK Navigator/i });
    expect(chainGraphBtn).toBeTruthy();
    expect(mitreBtn).toBeTruthy();

    fireEvent.click(chainGraphBtn);
    expect(onNavigate).toHaveBeenLastCalledWith('attackgraph');
    expect(onNavigate).not.toHaveBeenCalledWith('attack-graph');

    fireEvent.click(mitreBtn);
    expect(onNavigate).toHaveBeenLastCalledWith('attack-graph');

    // With INCIDENT_READ only
    rerender(
      <TenantProvider value={makeTenantCtx([Permission.INCIDENT_READ])}>
        <LeftSidebar
          config={{}}
          activeTab="soc"
          stats={{}}
          onNavigate={onNavigate}
          onReport={vi.fn()}
          riskChartData={[]}
        />
      </TenantProvider>,
    );

    expect(screen.getByRole('button', { name: /Attack Chain Graph/i })).toBeTruthy();
    expect(screen.getByRole('button', { name: /ATT&CK Navigator/i })).toBeTruthy();
  });

  it('7 & 8. AttackGraph does not re-fetch when `stats` updates, stays on `Techniques` once selected, and keeps non-zero canvas sizing', async () => {
    const chainsPayload = {
      graph: {
        nodes: [{ id: 'cn-1', type: 'SURFACE', label: 'Port 443 HTTPS', confidence: 0.9, status: 'READY' }],
        edges: [],
      },
      chains: [{ chain_id: 'ch-1', status: 'READY', score: 90, confidence: 0.9, estimated_cost: 'low' }],
      summary: {
        chains_created: 1,
        chains_active: 1,
        chains_blocked: 0,
        chains_succeeded: 0,
        chains_refuted: 0,
        top_chain_score: 90,
      },
    };

    const attackPayload = {
      graph: {
        nodes: [{ id: 'T1190', data: { id: 'T1190', label: 'Exploit Public-Facing Application', tactic: 'Initial Access' } }],
        edges: [],
      },
      total_nodes: 1,
      total_edges: 0,
      findings_count: 1,
      cvss_scores: [{ cvss: 9.8 }],
    };

    const mockCall = vi.fn(async (url) => {
      if (url === '/api/v1/graph/chains') return chainsPayload;
      if (url === '/api/v1/graph/attack') return attackPayload;
      return {};
    });

    const { container } = render(<AttackGraph call={mockCall} />);

    // Wait for initial mount fetches & stats update to settle
    await waitFor(() => {
      expect(screen.getByText('1 chains')).toBeTruthy();
    });

    // Give React one extra tick to verify `setStats` did not re-trigger the mount effect
    await new Promise((r) => setTimeout(r, 30));

    const initialChainCalls = mockCall.mock.calls.filter(([u]) => u === '/api/v1/graph/chains').length;
    const initialAttackCalls = mockCall.mock.calls.filter(([u]) => u === '/api/v1/graph/attack').length;
    expect(initialChainCalls).toBe(1);
    expect(initialAttackCalls).toBe(1);

    // Verify reliable non-zero minimum height classes for CommandCenter layout
    expect(container.querySelector('.min-h-\\[600px\\]')).not.toBeNull();
    expect(container.querySelector('.min-h-\\[420px\\]')).not.toBeNull();

    // Switch to Techniques view
    const techniquesBtn = screen.getByRole('button', { name: /Techniques/i });
    fireEvent.click(techniquesBtn);

    await waitFor(() => {
      expect(screen.getByText('1 techniques')).toBeTruthy();
    });

    // Give React a moment to confirm `useEffect` did NOT snap back to `chains`
    await new Promise((r) => setTimeout(r, 30));

    // Must remain on `techniques` (stats bar shows `1 techniques`, NOT `1 chains`, and button stays active)
    expect(screen.getByText('1 techniques')).toBeTruthy();
    expect(screen.queryByText('1 chains')).toBeNull();
    expect(techniquesBtn.className).toContain('text-nexus-blue');

    // `getGraphChains` must NOT have been re-triggered by selecting `Techniques`
    const chainCallsAfterTechniques = mockCall.mock.calls.filter(([u]) => u === '/api/v1/graph/chains').length;
    expect(chainCallsAfterTechniques).toBe(1);

    // Switching back to Mission Chains works cleanly
    const chainsBtn = screen.getByRole('button', { name: /Mission Chains/i });
    fireEvent.click(chainsBtn);

    await waitFor(() => {
      expect(screen.getByText('1 chains')).toBeTruthy();
    });
  });
});
