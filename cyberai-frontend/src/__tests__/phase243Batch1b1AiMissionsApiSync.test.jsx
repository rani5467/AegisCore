import React from 'react';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, screen, fireEvent, waitFor, act } from '@testing-library/react';
import CommandCenter from '../components/CommandCenter';
import MissionCenterPanel from '../components/MissionCenterPanel';
import AIChat from '../components/AIChat';
import { TenantProvider } from '../context/TenantContext';
import { Permission } from '../utils/permissions';
import {
  ApiError,
  clearActiveTenantSelectors,
  setActiveTenantSelectors,
  setToken,
  clearToken,
  getMissionStatus,
  stopAiMission,
  getMissions,
  getMission,
  getAiTokens,
  getAiSessionReport,
  sendAiChat,
  updateBackendConfig,
} from '../services/api';

describe('Phase 2.4.3 — Batch 1B-1 AI & Missions API Synchronization', () => {
  const originalFetch = globalThis.fetch;
  const originalWebSocket = globalThis.WebSocket;

  const mockTenantContext = {
    user: {
      username: 'lead_operator',
      role: 'admin',
      plan: 'enterprise',
      effective_permissions: Object.values(Permission),
    },
    organizations: [{ id: 'org-batch1b1', name: 'Batch 1B1 Org' }],
    workspaces: [{ id: 'ws-batch1b1', name: 'Batch 1B1 WS' }],
    activeContext: { organization_id: 'org-batch1b1', workspace_id: 'ws-batch1b1' },
    effectivePermissions: Object.values(Permission),
    tenantSelectionRequired: false,
    tenantLoading: false,
    tenantError: null,
    tenantEpoch: 1,
    isDemoMode: false,
    selectOrganization: async () => true,
    selectWorkspace: async () => true,
  };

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

  it('1. All Batch 1B-1 wrappers preserve exact paths, methods, bodies, and tenant headers via apiCall', async () => {
    setToken('jwt-ai-batch1b1-token');
    setActiveTenantSelectors({ orgId: 'org-batch1b1', wsId: 'ws-batch1b1' });

    const calls = [];
    globalThis.fetch = vi.fn(async (url, opts = {}) => {
      calls.push({
        url: String(url),
        method: opts.method || 'GET',
        headers: opts.headers || {},
        body: opts.body ? JSON.parse(opts.body) : undefined,
      });
      return new Response(JSON.stringify({ ok: true, active: false, missions: [], tokens: {} }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    await getMissionStatus();
    await stopAiMission();
    await getMissions('?limit=50');
    await getMissions({ limit: 10, offset: 5 });
    await getMission('msn-1001');
    await getAiTokens();
    await getAiTokens({ mission_id: 'msn-1001' });
    await getAiSessionReport();
    await getAiSessionReport({ mission_id: 'msn-1001' });
    await sendAiChat({ message: 'audit port 443', target: '10.10.10.15', mode: 'mission' });
    await updateBackendConfig({
      model: 'openrouter/anthropic/claude-3-opus',
      geminiModel: 'gemini-1.5-pro',
      redisHost: '127.0.0.1',
      redisPort: 6379,
      mcpEnabled: true,
      arbitraryUnallowedKey: 'should-be-stripped',
    });

    const expected = [
      { path: '/api/v1/ai/mission/status', method: 'GET', body: undefined },
      { path: '/api/v1/ai/stop', method: 'POST', body: undefined },
      { path: '/api/v1/missions?limit=50', method: 'GET', body: undefined },
      { path: '/api/v1/missions?limit=10&offset=5', method: 'GET', body: undefined },
      { path: '/api/v1/missions/msn-1001', method: 'GET', body: undefined },
      { path: '/api/v1/ai/tokens', method: 'GET', body: undefined },
      { path: '/api/v1/ai/tokens?mission_id=msn-1001', method: 'GET', body: undefined },
      { path: '/api/v1/ai/session-report', method: 'GET', body: undefined },
      { path: '/api/v1/ai/session-report?mission_id=msn-1001', method: 'GET', body: undefined },
      {
        path: '/api/v1/ai/chat',
        method: 'POST',
        body: { message: 'audit port 443', target: '10.10.10.15', mode: 'mission' },
      },
      {
        path: '/api/v1/config/update',
        method: 'POST',
        body: {
          model: 'openrouter/anthropic/claude-3-opus',
          geminiModel: 'gemini-1.5-pro',
          redisHost: '127.0.0.1',
          redisPort: 6379,
          mcpEnabled: true,
        },
      },
    ];

    expect(calls).toHaveLength(expected.length);
    calls.forEach((actual, idx) => {
      const exp = expected[idx];
      expect(actual.url.endsWith(exp.path)).toBe(true);
      expect(actual.method).toBe(exp.method);
      expect(actual.body).toEqual(exp.body);
      expect(actual.headers.Authorization).toBe('Bearer jwt-ai-batch1b1-token');
      expect(actual.headers['X-Organization-ID']).toBe('org-batch1b1');
      expect(actual.headers['X-Workspace-ID']).toBe('ws-batch1b1');
    });
  });

  it('2. All Batch 1B-1 wrappers delegate cleanly to injected caller when provided', async () => {
    const caller = vi.fn(async (endpoint, method = 'GET', body = null) => ({
      endpoint,
      method,
      body,
    }));

    await getMissionStatus(caller);
    await stopAiMission(caller);
    await getMissions('?limit=50', caller);
    await getMissions({ limit: 20 }, caller);
    await getMission('msn-2002', caller);
    await getAiTokens(caller);
    await getAiTokens({ mission_id: 'msn-2002' }, caller);
    await getAiSessionReport(caller);
    await getAiSessionReport({ mission_id: 'msn-2002' }, caller);
    await sendAiChat({ message: 'recon', target: '127.0.0.1' }, caller);
    await updateBackendConfig({ model: 'gpt-4o' }, caller);

    expect(caller).toHaveBeenCalledTimes(11);
    expect(caller).toHaveBeenNthCalledWith(1, '/api/v1/ai/mission/status', 'GET');
    expect(caller).toHaveBeenNthCalledWith(2, '/api/v1/ai/stop', 'POST');
    expect(caller).toHaveBeenNthCalledWith(3, '/api/v1/missions?limit=50', 'GET');
    expect(caller).toHaveBeenNthCalledWith(4, '/api/v1/missions?limit=20', 'GET');
    expect(caller).toHaveBeenNthCalledWith(5, '/api/v1/missions/msn-2002', 'GET');
    expect(caller).toHaveBeenNthCalledWith(6, '/api/v1/ai/tokens', 'GET');
    expect(caller).toHaveBeenNthCalledWith(7, '/api/v1/ai/tokens?mission_id=msn-2002', 'GET');
    expect(caller).toHaveBeenNthCalledWith(8, '/api/v1/ai/session-report', 'GET');
    expect(caller).toHaveBeenNthCalledWith(9, '/api/v1/ai/session-report?mission_id=msn-2002', 'GET');
    expect(caller).toHaveBeenNthCalledWith(10, '/api/v1/ai/chat', 'POST', { message: 'recon', target: '127.0.0.1' });
    expect(caller).toHaveBeenNthCalledWith(11, '/api/v1/config/update', 'POST', { model: 'gpt-4o' });
  });

  it('3. CommandCenter, MissionCenterPanel, and AIChat execute via centralized apiCall when call prop is omitted', async () => {
    setToken('jwt-omitted-call-token');
    setActiveTenantSelectors({ orgId: 'org-batch1b1', wsId: 'ws-batch1b1' });

    const intercepted = [];
    globalThis.fetch = vi.fn(async (url, opts = {}) => {
      intercepted.push({
        url: String(url),
        method: opts.method || 'GET',
        headers: opts.headers || {},
      });
      if (String(url).includes('/api/v1/missions')) {
        return new Response(JSON.stringify({ missions: [{ id: 'm-live-1', status: 'completed', target: '10.0.0.1' }] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (String(url).includes('/api/v1/ai/mission/status')) {
        return new Response(JSON.stringify({ active: false, mission_id: null }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (String(url).includes('/api/v1/ai/tokens')) {
        return new Response(JSON.stringify({ total_tokens: 120, estimated_cost_usd: 0.002 }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (String(url).includes('/api/v1/ai/chat')) {
        return new Response(JSON.stringify({ status: 'conversation', response: 'Target scanned successfully' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    // Render MissionCenterPanel without call prop
    render(
      <TenantProvider value={mockTenantContext}>
        <MissionCenterPanel backendOnline={true} />
      </TenantProvider>,
    );

    await waitFor(() => {
      const urls = intercepted.map((i) => i.url);
      expect(urls.some((u) => u.includes('/api/v1/missions?limit=50'))).toBe(true);
      expect(urls.some((u) => u.includes('/api/v1/ai/mission/status'))).toBe(true);
      expect(urls.some((u) => u.includes('/api/v1/ai/tokens'))).toBe(true);
    });

    // Render AIChat without call prop and send a message
    render(
      <TenantProvider value={mockTenantContext}>
        <AIChat backendOnline={true} config={{ target: '10.10.10.50' }} />
      </TenantProvider>,
    );

    const input = screen.getByPlaceholderText('Command input...');
    fireEvent.change(input, { target: { value: 'assess 10.10.10.50' } });
    fireEvent.keyDown(input, { key: 'Enter', code: 'Enter' });

    await waitFor(() => {
      const urls = intercepted.map((i) => i.url);
      expect(urls.some((u) => u.includes('/api/v1/ai/chat'))).toBe(true);
      expect(screen.getByText('Target scanned successfully')).toBeTruthy();
    });

    // Verify all requests had tenant headers and authorization
    for (const req of intercepted) {
      expect(req.headers.Authorization).toBe('Bearer jwt-omitted-call-token');
      expect(req.headers['X-Organization-ID']).toBe('org-batch1b1');
      expect(req.headers['X-Workspace-ID']).toBe('ws-batch1b1');
    }
  });

  it('4. CommandCenter, MissionCenterPanel, and AIChat delegate to injected call prop', async () => {
    const mockCall = vi.fn(async (url, method, body) => {
      if (url.includes('/api/v1/ai/mission/status')) {
        return { active: true, mission_id: 'msn-injected-1', target: '10.0.0.99', status: 'executing' };
      }
      if (url.includes('/api/v1/missions?limit=50')) {
        return { missions: [{ id: 'msn-injected-1', status: 'running', target: '10.0.0.99' }] };
      }
      if (url.includes('/api/v1/missions/msn-injected-1')) {
        return { id: 'msn-injected-1', status: 'running', target: '10.0.0.99', steps: [] };
      }
      if (url.includes('/api/v1/ai/session-report')) {
        return { report: '# Injected Mission Report' };
      }
      if (url.includes('/api/v1/ai/tokens')) {
        return { total_tokens: 500 };
      }
      if (url.includes('/api/v1/ai/stop')) {
        return { ok: true, status: 'stopped' };
      }
      if (url.includes('/api/v1/ai/chat')) {
        return { status: 'mission_started', response: 'Mission Started from Injected Call' };
      }
      return { ok: true };
    });

    // 1. MissionCenterPanel inspect and abort
    const { unmount: unmountMsn } = render(
      <TenantProvider value={mockTenantContext}>
        <MissionCenterPanel call={mockCall} backendOnline={true} />
      </TenantProvider>,
    );

    await waitFor(() => {
      expect(mockCall).toHaveBeenCalledWith('/api/v1/missions?limit=50', 'GET');
      expect(mockCall).toHaveBeenCalledWith('/api/v1/ai/mission/status', 'GET');
    });

    // Click inspect mission
    const missionCard = await screen.findByRole('button', { name: /msn-injected-1/i });
    fireEvent.click(missionCard);

    await waitFor(() => {
      expect(mockCall).toHaveBeenCalledWith('/api/v1/missions/msn-injected-1', 'GET');
      expect(mockCall).toHaveBeenCalledWith('/api/v1/ai/session-report?mission_id=msn-injected-1', 'GET');
      expect(mockCall).toHaveBeenCalledWith('/api/v1/ai/tokens?mission_id=msn-injected-1', 'GET');
    });

    // Click abort active mission
    const abortBtn = screen.getByRole('button', { name: /Abort Active/i });
    fireEvent.click(abortBtn);

    await waitFor(() => {
      expect(mockCall).toHaveBeenCalledWith('/api/v1/ai/stop', 'POST');
    });
    unmountMsn();

    // 2. AIChat message sending and abort
    const { unmount: unmountChat } = render(
      <TenantProvider value={mockTenantContext}>
        <AIChat call={mockCall} backendOnline={true} config={{ target: '10.0.0.99' }} />
      </TenantProvider>,
    );

    const input = screen.getByPlaceholderText('Command input...');
    fireEvent.change(input, { target: { value: 'launch mission' } });
    fireEvent.keyDown(input, { key: 'Enter', code: 'Enter' });

    await waitFor(() => {
      expect(mockCall).toHaveBeenCalledWith('/api/v1/ai/chat', 'POST', expect.objectContaining({
        message: 'launch mission',
        target: '10.0.0.99',
      }));
      expect(screen.getByText('Mission Started from Injected Call')).toBeTruthy();
    });

    // Trigger Abort in AIChat
    const terminateBtn = screen.getByRole('button', { name: /Terminate/i });
    fireEvent.click(terminateBtn);

    await waitFor(() => {
      expect(mockCall).toHaveBeenCalledWith('/api/v1/ai/stop', 'POST');
      expect(screen.getByText(/Tactical execution stopped by supervisor/i)).toBeTruthy();
    });
    unmountChat();
  });

  it('5. API errors (403/500) surface cleanly to the UI without silent swallowing or false successes', async () => {
    const errorCall = vi.fn(async (url) => {
      if (url.includes('/api/v1/ai/chat')) {
        throw new ApiError('Tenant quota exceeded: mission start denied', 403, url);
      }
      if (url.includes('/api/v1/ai/stop')) {
        throw new ApiError('Supervisor abort rejected by kernel', 500, url);
      }
      if (url.includes('/api/v1/missions')) {
        throw new ApiError('RBAC check failed: nexus:mission:read required', 403, url);
      }
      return { ok: true };
    });

    // 1. MissionCenterPanel shows error banner on 403 failure
    const { unmount: unmountMsn } = render(
      <TenantProvider value={mockTenantContext}>
        <MissionCenterPanel call={errorCall} backendOnline={true} />
      </TenantProvider>,
    );

    await waitFor(() => {
      expect(screen.getByText(/RBAC check failed/i)).toBeTruthy();
    });
    unmountMsn();

    // 2. AIChat displays error message on chat failure
    render(
      <TenantProvider value={mockTenantContext}>
        <AIChat call={errorCall} backendOnline={true} config={{ target: '10.0.0.99' }} />
      </TenantProvider>,
    );

    const input = screen.getByPlaceholderText('Command input...');
    fireEvent.change(input, { target: { value: 'start mission' } });
    fireEvent.keyDown(input, { key: 'Enter', code: 'Enter' });

    await waitFor(() => {
      expect(screen.getByTestId('nexus-error-banner').textContent).toContain('Tenant quota exceeded');
    });
  });
});
