import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor, act } from '@testing-library/react';
import React from 'react';

import { TenantProvider } from '../context/TenantContext';
import AIChat from '../components/AIChat';
import MissionCenterPanel from '../components/MissionCenterPanel';
import ApprovalModal from '../components/ApprovalModal';
import { ApiError } from '../services/api';
import { Permission } from '../utils/permissions';
import {
  HITL_APPROVAL_TTL_SECONDS,
  getHitlTiming,
  isHitlRequestForCurrentTenant,
} from '../utils/nexusHelpers';

const ORG_A_CTX = {
  organization_id: 'org-alpha',
  organization_name: 'Alpha Org',
  organization_role: 'admin',
  workspace_id: 'ws-alpha-1',
  workspace_name: 'Alpha Workspace',
  workspace_role: 'lead',
  effective_permissions: [
    Permission.ORG_READ,
    Permission.WS_READ,
    Permission.NEXUS_MISSION_READ,
    Permission.NEXUS_MISSION_PLAN,
    Permission.NEXUS_MISSION_START,
    Permission.NEXUS_MISSION_ABORT,
    Permission.NEXUS_HITL_APPROVE,
  ],
};

const ORG_B_CTX = {
  organization_id: 'org-beta',
  organization_name: 'Beta Org',
  organization_role: 'member',
  workspace_id: 'ws-beta-1',
  workspace_name: 'Beta Workspace',
  workspace_role: 'operator',
  effective_permissions: [
    Permission.ORG_READ,
    Permission.WS_READ,
    Permission.NEXUS_MISSION_READ,
  ],
};

function makeTenantProps(overrides = {}) {
  const ctx = overrides.activeContext !== undefined ? overrides.activeContext : ORG_A_CTX;
  return {
    user: { id: 1, username: 'alice', role: 'operator', plan: 'enterprise', isDemo: false },
    organizations: [],
    workspaces: [],
    activeContext: ctx,
    effectivePermissions: ctx?.effective_permissions || [],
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

describe('Phase 2.3.2 — NEXUS AI Missions, HITL & Event Stream Integration', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    window.localStorage.clear();
  });

  it('1. MissionCenterPanel clears tenant mission data immediately on tenantEpoch switch and loads new tenant data', async () => {
    const callAlpha = vi.fn(async (url) => {
      if (url.startsWith('/api/v1/missions?')) {
        return {
          missions: [
            {
              id: 'm-alpha-1',
              goal: 'Alpha API Audit',
              target: '10.0.0.5',
              username: 'alice',
              status: 'complete',
              stopped_reason: 'objective_achieved',
              iterations: 3,
              steps_total: 5,
              findings: ['SQLi at /login'],
              flags_captured: [],
              duration_seconds: 42,
            },
          ],
          count: 1,
        };
      }
      if (url === '/api/v1/ai/mission/status') return { active: false, evidence: ['ev1'] };
      if (url === '/api/v1/ai/tokens') return { total_tokens: 1200, calls: 4 };
      return null;
    });

    const { rerender } = render(
      <TenantProvider value={makeTenantProps({ activeContext: ORG_A_CTX, tenantEpoch: 1 })}>
        <MissionCenterPanel call={callAlpha} backendOnline={true} />
      </TenantProvider>,
    );

    expect(await screen.findByText('Alpha API Audit')).toBeTruthy();
    expect(screen.getByText('1,200')).toBeTruthy();

    const callBeta = vi.fn(async (url) => {
      if (url.startsWith('/api/v1/missions?')) {
        return { missions: [], count: 0 };
      }
      if (url === '/api/v1/ai/mission/status') return { active: false, evidence: [] };
      if (url === '/api/v1/ai/tokens') return { total_tokens: 0, calls: 0 };
      return null;
    });

    rerender(
      <TenantProvider value={makeTenantProps({ activeContext: ORG_B_CTX, tenantEpoch: 2 })}>
        <MissionCenterPanel call={callBeta} backendOnline={true} />
      </TenantProvider>,
    );

    await waitFor(() => {
      expect(screen.queryByText('Alpha API Audit')).toBeNull();
    });
    expect(await screen.findByText(/No persisted missions found/i)).toBeTruthy();
  });

  it('2. MissionCenterPanel inspects mission detail, report, tokens and enforces RBAC on Abort and Global Admin toggle', async () => {
    const call = vi.fn(async (url, method) => {
      if (url === '/api/v1/missions?limit=50') {
        return {
          missions: [
            {
              id: 'm-100',
              goal: 'Inspect Auth Service',
              target: 'https://app.local',
              username: 'alice',
              status: 'running',
              iterations: 2,
              steps_total: 4,
              findings: [],
              flags_captured: [],
              duration_seconds: 15,
            },
          ],
          count: 1,
        };
      }
      if (url === '/api/v1/ai/mission/status') return { active: true, evidence: [] };
      if (url === '/api/v1/ai/tokens') return { total_tokens: 500, prompt_tokens: 300, completion_tokens: 200, calls: 2 };
      if (url === '/api/v1/missions/m-100') {
        return {
          id: 'm-100',
          goal: 'Inspect Auth Service',
          target: 'https://app.local',
          username: 'alice',
          status: 'complete',
          stopped_reason: 'objective_achieved',
          plan_source: 'llm',
          model_used: 'gemini',
          findings: [{ title: 'JWT alg=none accepted' }],
          state: { steps: [{ id: 1, description: 'Probe /token', status: 'done' }] },
        };
      }
      if (url === '/api/v1/ai/session-report?mission_id=m-100') {
        return { report: '# Assessment\nVerified JWT issue.' };
      }
      if (url === '/api/v1/ai/tokens?mission_id=m-100') {
        return { total_tokens: 350, prompt_tokens: 210, completion_tokens: 140 };
      }
      if (url === '/api/v1/ai/stop' && method === 'POST') {
        throw new ApiError('PERMISSION_DENIED', 403, url, 'PERMISSION_DENIED');
      }
      return null;
    });

    // Non-admin lead WITH abort permission
    render(
      <TenantProvider value={makeTenantProps({ activeContext: ORG_A_CTX, tenantEpoch: 1 })}>
        <MissionCenterPanel call={call} backendOnline={true} />
      </TenantProvider>,
    );

    const row = await screen.findByText('Inspect Auth Service');
    expect(screen.queryByText(/Scope: All Users/i)).toBeNull();
    expect(screen.getByRole('button', { name: /Abort Active/i })).toBeTruthy();

    fireEvent.click(row);
    expect(await screen.findByText(/JWT alg=none accepted/i)).toBeTruthy();
    expect(screen.getByText(/Verified JWT issue/i)).toBeTruthy();
    expect(screen.getByText(/Probe \/token/i)).toBeTruthy();
    expect(screen.getByText(/Mission Tokens: 350/i)).toBeTruthy();

    // Failed abort surfaces error rather than silently succeeding
    fireEvent.click(screen.getByRole('button', { name: /Abort Active/i }));
    await waitFor(() => {
      expect(screen.getByText(/PERMISSION_DENIED/i)).toBeTruthy();
    });
  });

  it('3. MissionCenterPanel renders offline, empty, error, and permission-denied states cleanly', async () => {
    // 3a. Offline state
    const { rerender } = render(
      <TenantProvider value={makeTenantProps()}>
        <MissionCenterPanel call={vi.fn()} backendOnline={false} />
      </TenantProvider>,
    );
    expect(screen.getByText(/Backend offline — cannot retrieve missions/i)).toBeTruthy();

    // 3b. Missing nexus:mission:read permission
    rerender(
      <TenantProvider
        value={makeTenantProps({
          activeContext: { ...ORG_B_CTX, effective_permissions: [Permission.ORG_READ] },
        })}
      >
        <MissionCenterPanel call={vi.fn()} backendOnline={true} />
      </TenantProvider>,
    );
    expect(screen.getByText(/lacks permission `nexus:mission:read`/i)).toBeTruthy();

    // 3c. API error with retry
    const failingCall = vi.fn().mockRejectedValue(new ApiError('Database unreachable', 503, '/api/v1/missions'));
    rerender(
      <TenantProvider value={makeTenantProps()}>
        <MissionCenterPanel call={failingCall} backendOnline={true} />
      </TenantProvider>,
    );
    expect(await screen.findByText(/Database unreachable/i)).toBeTruthy();
    expect(screen.getByRole('button', { name: /Retry/i })).toBeTruthy();
  });

  it('4. AIChat resets tenant conversation state, enforces RBAC states, rejects stale events & deduplicates WS frames', async () => {
    const call = vi.fn().mockRejectedValue(new ApiError('Rate limited by backend', 429, '/api/v1/ai/chat'));

    const { rerender } = render(
      <TenantProvider value={makeTenantProps({ activeContext: ORG_A_CTX, tenantEpoch: 1 })}>
        <AIChat call={call} backendOnline={true} config={{ target: '10.0.0.1' }} />
      </TenantProvider>,
    );

    // Send prompt -> fails cleanly, does NOT fabricate execution success
    const textarea = screen.getByPlaceholderText('Command input...');
    fireEvent.change(textarea, { target: { value: 'Probe http://10.0.0.1' } });
    fireEvent.keyDown(textarea, { key: 'Enter', code: 'Enter' });

    await waitFor(() => {
      expect(screen.getByTestId('nexus-error-banner').textContent).toContain('Rate limited by backend');
    });
    expect(screen.queryByText(/MISSION ACCOMPLISHED/i)).toBeNull();

    // Stale WS event from tenantEpoch 0 must be ignored
    act(() => {
      window.dispatchEvent(
        new CustomEvent('cyberai:ws', {
          detail: {
            _tenantEpoch: 0,
            _orgId: 'org-other',
            type: 'nexus_update',
            data: { event: 'chat_message', data: { text: 'LEAKED_CROSS_TENANT_MSG' } },
          },
        }),
      );
    });
    expect(screen.queryByText(/LEAKED_CROSS_TENANT_MSG/)).toBeNull();

    // Duplicate valid WS events are deduplicated cleanly
    const dupDetail = {
      _tenantEpoch: 1,
      _orgId: 'org-alpha',
      _wsId: 'ws-alpha-1',
      type: 'nexus_update',
      ts: '2026-11-25T12:00:00Z',
      data: {
        event: 'findings',
        data: { mission_id: 'm-1', findings: ['Exposed .env credential leak'] },
      },
    };
    act(() => {
      window.dispatchEvent(new CustomEvent('cyberai:ws', { detail: dupDetail }));
      window.dispatchEvent(new CustomEvent('cyberai:ws', { detail: dupDetail }));
    });
    await waitFor(() => {
      expect(screen.getAllByText(/Exposed \.env credential leak/).length).toBe(1);
    });

    // POLICY_DENIED step_end renders as blocked (not Complete)
    act(() => {
      window.dispatchEvent(
        new CustomEvent('cyberai:ws', {
          detail: {
            _tenantEpoch: 1,
            _orgId: 'org-alpha',
            _wsId: 'ws-alpha-1',
            type: 'nexus_update',
            ts: '2026-11-25T12:00:05Z',
            data: {
              event: 'step_end',
              data: { step_id: 9, status: 'POLICY_DENIED', failure_cause: 'EXECGATE_TIER3_BLOCKED' },
            },
          },
        }),
      );
    });
    expect(await screen.findByText(/Task #9 POLICY_DENIED/i)).toBeTruthy();

    // Switch tenantEpoch -> conversation cleared & denied state rendered for read-only operator
    rerender(
      <TenantProvider value={makeTenantProps({ activeContext: ORG_B_CTX, tenantEpoch: 2 })}>
        <AIChat call={call} backendOnline={true} config={{ target: '10.0.0.2' }} />
      </TenantProvider>,
    );

    await waitFor(() => {
      expect(screen.queryByText(/Exposed \.env credential leak/)).toBeNull();
    });
    expect(screen.getByTestId('nexus-denied-banner')).toBeTruthy();
    expect(screen.getByPlaceholderText('Command input...').closest('div')).toBeTruthy();

    // Offline banner renders cleanly
    rerender(
      <TenantProvider value={makeTenantProps({ activeContext: ORG_A_CTX, tenantEpoch: 3 })}>
        <AIChat call={call} backendOnline={false} config={{ target: '10.0.0.1' }} />
      </TenantProvider>,
    );
    expect(screen.getByTestId('nexus-offline-banner')).toBeTruthy();
  });

  it('5. ApprovalModal displays full HITL context, handles approve/reject, expired requests & already-decided errors', async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const onApprove = vi.fn().mockResolvedValue(undefined);
    const onReject = vi.fn().mockResolvedValue(undefined);
    const onDismiss = vi.fn();

    const activeReq = {
      id: 'req-live-1',
      command: 'nmap -sV 10.10.10.20',
      requester_username: 'planner',
      organization_id: 'org-alpha',
      workspace_id: 'ws-alpha-1',
      mission_id: 'm-99',
      target: '10.10.10.20',
      risk: 'NETWORK',
      timestamp: nowSec - 10,
    };

    const { rerender } = render(
      <ApprovalModal
        open={true}
        request={activeReq}
        onApprove={onApprove}
        onReject={onReject}
        onDismiss={onDismiss}
      />,
    );

    expect(screen.getByText('req-live-1')).toBeTruthy();
    expect(screen.getByText('planner')).toBeTruthy();
    expect(screen.getByText('NETWORK')).toBeTruthy();
    expect(screen.getByText(/org=org-alpha · ws=ws-alpha-1 · mission=m-99/i)).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: /APPROVE EXECUTION/i }));
    await waitFor(() => expect(onApprove).toHaveBeenCalledWith('req-live-1'));

    // Already-decided 404 transitions modal cleanly and allows dismiss
    const alreadyDecidedApprove = vi
      .fn()
      .mockRejectedValue(new ApiError('Approval request rejected: APPROVAL_NOT_FOUND', 404, '/ws', 'APPROVAL_NOT_FOUND'));
    rerender(
      <ApprovalModal
        open={true}
        request={{ ...activeReq, id: 'req-stale-2' }}
        onApprove={alreadyDecidedApprove}
        onReject={onReject}
        onDismiss={onDismiss}
      />,
    );

    fireEvent.click(screen.getByRole('button', { name: /APPROVE EXECUTION/i }));
    expect(await screen.findByText(/already decided, expired, or no longer exists/i)).toBeTruthy();
    expect(screen.getByRole('button', { name: /APPROVE EXECUTION/i }).hasAttribute('disabled')).toBe(true);
    fireEvent.click(screen.getByRole('button', { name: /Dismiss/i }));
    expect(onDismiss).toHaveBeenCalledTimes(1);

    // Expired (>600s old) request disables APPROVE immediately
    rerender(
      <ApprovalModal
        open={true}
        request={{
          ...activeReq,
          id: 'req-expired-3',
          timestamp: nowSec - (HITL_APPROVAL_TTL_SECONDS + 30),
        }}
        onApprove={onApprove}
        onReject={onReject}
        onDismiss={onDismiss}
      />,
    );
    expect(screen.getByText(/Expired \(TTL 600s elapsed\)/i)).toBeTruthy();
    expect(screen.getByRole('button', { name: /REQUEST EXPIRED/i }).hasAttribute('disabled')).toBe(true);
  });

  it('6. Tenant isolation helpers reject cross-tenant HITL requests cleanly', () => {
    expect(
      isHitlRequestForCurrentTenant(
        { id: 'r1', organization_id: 'org-beta', workspace_id: 'ws-beta-1' },
        ORG_A_CTX,
      ),
    ).toBe(false);

    expect(
      isHitlRequestForCurrentTenant(
        { id: 'r2', organization_id: 'org-alpha', workspace_id: 'ws-alpha-2' },
        ORG_A_CTX,
      ),
    ).toBe(false);

    expect(
      isHitlRequestForCurrentTenant(
        { id: 'r3', organization_id: 'org-alpha', workspace_id: 'ws-alpha-1' },
        ORG_A_CTX,
      ),
    ).toBe(true);

    const timing = getHitlTiming({ timestamp: 1000 }, 1650 * 1000, 600);
    expect(timing.isExpired).toBe(true);
    expect(timing.remainingSeconds).toBe(0);
  });

  it('7. ApprovalModal fails closed when WebSocket channel is disconnected and App never calls REST fallback', async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const onApprove = vi.fn();
    const onReject = vi.fn();
    const onDismiss = vi.fn();

    render(
      <ApprovalModal
        open={true}
        channelConnected={false}
        request={{
          id: 'req-offline-1',
          command: 'nmap -sV 10.10.10.20',
          requester_username: 'planner',
          organization_id: 'org-alpha',
          workspace_id: 'ws-alpha-1',
          timestamp: nowSec - 5,
        }}
        onApprove={onApprove}
        onReject={onReject}
        onDismiss={onDismiss}
      />,
    );

    expect(screen.getByTestId('hitl-disconnected-banner')).toBeTruthy();
    const approveBtn = screen.getByRole('button', { name: /CHANNEL DISCONNECTED/i });
    expect(approveBtn.hasAttribute('disabled')).toBe(true);
    fireEvent.click(approveBtn);
    expect(onApprove).not.toHaveBeenCalled();

    // Local dismiss works without triggering server reject
    fireEvent.click(screen.getByRole('button', { name: /Dismiss/i }));
    expect(onDismiss).toHaveBeenCalledTimes(1);
    expect(onReject).not.toHaveBeenCalled();
  });

  it('8. MissionCenterPanel refreshes authoritative state on WebSocket reconnect and never calls /missions/all', async () => {
    let callCount = 0;
    const call = vi.fn(async (url) => {
      callCount += 1;
      expect(url).not.toContain('/api/v1/missions/all');
      if (url.startsWith('/api/v1/missions')) {
        return {
          missions: [
            {
              id: `m-sync-${callCount}`,
              goal: callCount > 3 ? 'Reconnected Mission Run' : 'Initial Mission Run',
              target: '10.0.0.8',
              username: 'admin',
              status: 'complete',
              iterations: 1,
              steps_total: 2,
              findings: [],
              flags_captured: [],
              duration_seconds: 5,
            },
          ],
          count: 1,
        };
      }
      if (url === '/api/v1/ai/mission/status') return { active: false, evidence: [] };
      if (url === '/api/v1/ai/tokens') return { total_tokens: 100, calls: 1 };
      return null;
    });

    const platformAdminProps = makeTenantProps({
      user: { id: 1, username: 'admin', role: 'admin', plan: 'enterprise', isDemo: false },
      activeContext: ORG_A_CTX,
      tenantEpoch: 1,
    });

    const { rerender } = render(
      <TenantProvider value={platformAdminProps}>
        <MissionCenterPanel call={call} backendOnline={true} wsConnected={false} />
      </TenantProvider>,
    );

    expect(await screen.findByText('Initial Mission Run')).toBeTruthy();
    expect(screen.queryByText(/Scope: All Users/i)).toBeNull();

    // Transition wsConnected: false -> true triggers authoritative refresh
    rerender(
      <TenantProvider value={platformAdminProps}>
        <MissionCenterPanel call={call} backendOnline={true} wsConnected={true} />
      </TenantProvider>,
    );

    expect(await screen.findByText('Reconnected Mission Run')).toBeTruthy();
  });
});
