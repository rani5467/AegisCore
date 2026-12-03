import React from 'react';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import Terminal from '../components/Terminal';
import { TenantProvider } from '../context/TenantContext';
import { Permission } from '../utils/permissions';
import {
  clearActiveTenantSelectors,
  setActiveTenantSelectors,
  setToken,
  clearToken,
  getTerminalCommands,
  getTerminalHistory,
  getTerminalSuggestions,
  execTerminal,
  captureRedFlag,
} from '../services/api';

describe('Phase 2.4.3 — Batch 1C-4 Terminal API Synchronization', () => {
  const originalFetch = globalThis.fetch;
  const originalWebSocket = globalThis.WebSocket;

  const mockTenantContext = {
    user: {
      username: 'terminal_operator',
      role: 'admin',
      plan: 'enterprise',
      effective_permissions: Object.values(Permission),
    },
    organizations: [{ id: 'org-term-1', name: 'Term Org' }],
    workspaces: [{ id: 'ws-term-1', name: 'Term WS' }],
    activeContext: { organization_id: 'org-term-1', workspace_id: 'ws-term-1' },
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

  it('1. Terminal wrappers preserve exact paths, methods, payloads, query parameters, and tenant headers', async () => {
    setToken('jwt-terminal-token');
    setActiveTenantSelectors({ orgId: 'org-term-1', wsId: 'ws-term-1' });

    const calls = [];
    globalThis.fetch = vi.fn(async (url, opts = {}) => {
      calls.push({
        url: String(url),
        method: opts.method || 'GET',
        headers: opts.headers || {},
        body: opts.body ? JSON.parse(opts.body) : undefined,
      });
      return new Response(JSON.stringify({ ok: true, status: 'success' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    await getTerminalCommands();
    await getTerminalHistory('?limit=25');
    await getTerminalHistory({ limit: 10 });
    await getTerminalSuggestions();
    await execTerminal('whoami');
    await execTerminal({ command: 'id' });
    await captureRedFlag({ target: '10.0.0.1', flag: 'FLAG{TEST}', flag_type: 'root' });

    const expected = [
      { path: '/api/v1/terminal/commands', method: 'GET', body: undefined },
      { path: '/api/v1/terminal/history?limit=25', method: 'GET', body: undefined },
      { path: '/api/v1/terminal/history?limit=10', method: 'GET', body: undefined },
      { path: '/api/v1/terminal/suggestions', method: 'GET', body: undefined },
      { path: '/api/v1/terminal/exec', method: 'POST', body: { command: 'whoami' } },
      { path: '/api/v1/terminal/exec', method: 'POST', body: { command: 'id' } },
      { path: '/api/v1/red/capture', method: 'POST', body: { target: '10.0.0.1', flag: 'FLAG{TEST}', flag_type: 'root' } },
    ];

    expect(calls).toHaveLength(expected.length);
    calls.forEach((actual, idx) => {
      const exp = expected[idx];
      expect(actual.url.endsWith(exp.path)).toBe(true);
      expect(actual.method).toBe(exp.method);
      expect(actual.body).toEqual(exp.body);
      expect(actual.headers.Authorization).toBe('Bearer jwt-terminal-token');
      expect(actual.headers['X-Organization-ID']).toBe('org-term-1');
      expect(actual.headers['X-Workspace-ID']).toBe('ws-term-1');
    });
  });

  it('2. Terminal wrappers delegate cleanly to injected caller when provided', async () => {
    const caller = vi.fn(async (endpoint, method = 'GET', body = null) => ({
      endpoint,
      method,
      body,
    }));

    await getTerminalCommands(caller);
    await getTerminalHistory('?limit=25', caller);
    await getTerminalHistory({ limit: 50 }, caller);
    await getTerminalSuggestions(caller);
    await execTerminal('uname -a', caller);
    await execTerminal({ command: 'pwd' }, caller);
    await captureRedFlag({ target: '10.0.0.5', flag: 'CTF{INJECTED}', flag_type: 'user' }, caller);

    expect(caller).toHaveBeenCalledTimes(7);
    expect(caller).toHaveBeenNthCalledWith(1, '/api/v1/terminal/commands', 'GET');
    expect(caller).toHaveBeenNthCalledWith(2, '/api/v1/terminal/history?limit=25', 'GET');
    expect(caller).toHaveBeenNthCalledWith(3, '/api/v1/terminal/history?limit=50', 'GET');
    expect(caller).toHaveBeenNthCalledWith(4, '/api/v1/terminal/suggestions', 'GET');
    expect(caller).toHaveBeenNthCalledWith(5, '/api/v1/terminal/exec', 'POST', { command: 'uname -a' });
    expect(caller).toHaveBeenNthCalledWith(6, '/api/v1/terminal/exec', 'POST', { command: 'pwd' });
    expect(caller).toHaveBeenNthCalledWith(7, '/api/v1/red/capture', 'POST', { target: '10.0.0.5', flag: 'CTF{INJECTED}', flag_type: 'user' });
  });

  it('3. Terminal component routes requests through centralized API with tenant headers when call prop is omitted', async () => {
    setToken('jwt-omitted-terminal-token');
    setActiveTenantSelectors({ orgId: 'org-term-1', wsId: 'ws-term-1' });

    const seenCalls = [];
    globalThis.fetch = vi.fn(async (url, opts = {}) => {
      seenCalls.push({
        url: String(url),
        method: opts.method || 'GET',
        headers: opts.headers || {},
        body: opts.body ? JSON.parse(opts.body) : undefined,
      });

      if (String(url).includes('/api/v1/terminal/commands')) {
        return new Response(JSON.stringify({
          commands: ['nmap', 'whoami', 'cat', 'id'],
          categories: {},
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (String(url).includes('/api/v1/terminal/history')) {
        return new Response(JSON.stringify({
          history: [{ command: 'whoami', returncode: 0, status: 'success' }],
          total: 1,
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (String(url).includes('/api/v1/terminal/suggestions')) {
        return new Response(JSON.stringify({
          suggestions: [{ name: 'port_scan', desc: 'Scan target ports' }],
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (String(url).includes('/api/v1/terminal/exec')) {
        return new Response(JSON.stringify({
          status: 'success',
          stdout: 'root\nCTF{AUTONOMOUS_TERMINAL_FLAG}\n',
          returncode: 0,
          elapsed: 0.12,
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (String(url).includes('/api/v1/red/capture')) {
        return new Response(JSON.stringify({
          status: 'success',
          proof: 'HMAC-PROOF-TERMINAL-999999999999',
          points_awarded: 100,
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    });

    render(
      <TenantProvider value={mockTenantContext}>
        <Terminal backendOnline={true} />
      </TenantProvider>,
    );

    // Initial catalog and history load
    await waitFor(() => {
      expect(seenCalls.some((c) => c.url.includes('/api/v1/terminal/commands'))).toBe(true);
      expect(seenCalls.some((c) => c.url.includes('/api/v1/terminal/history?limit=25'))).toBe(true);
      expect(seenCalls.some((c) => c.url.includes('/api/v1/terminal/suggestions'))).toBe(true);
    });

    // Execute command via input
    const terminalInput = screen.getByPlaceholderText(/Enter Kali command/i);
    fireEvent.change(terminalInput, { target: { value: 'whoami' } });
    fireEvent.keyDown(terminalInput, { key: 'Enter', code: 'Enter' });

    // Verify command output and flag button rendered
    await waitFor(() => {
      expect(seenCalls.some((c) => c.url.includes('/api/v1/terminal/exec'))).toBe(true);
      expect(screen.getByText(/FLAG IDENTIFIED:/i)).toBeTruthy();
      expect(screen.getAllByText(/CTF\{AUTONOMOUS_TERMINAL_FLAG\}/i).length).toBeGreaterThan(0);
      expect(screen.getByText(/\[✓\] EXECUTION COMPLETE/i)).toBeTruthy();
    });

    // Click submit flag
    const submitBtn = screen.getByRole('button', { name: /Submit Loot \(\+100\)/i });
    fireEvent.click(submitBtn);

    await waitFor(() => {
      expect(seenCalls.some((c) => c.url.includes('/api/v1/red/capture'))).toBe(true);
      expect(screen.getByText(/LOOT RECORDED: \+100 PTS!/i)).toBeTruthy();
    });

    // Verify all outbound requests included JWT and tenant context headers
    for (const req of seenCalls) {
      expect(req.headers.Authorization).toBe('Bearer jwt-omitted-terminal-token');
      expect(req.headers['X-Organization-ID']).toBe('org-term-1');
      expect(req.headers['X-Workspace-ID']).toBe('ws-term-1');
    }
  });

  it('4. Terminal component preserves full compatibility with injected call prop', async () => {
    const mockCall = vi.fn(async (url, method, body) => {
      if (url === '/api/v1/terminal/commands') {
        return { commands: ['nmap', 'nikto', 'ls'], categories: {} };
      }
      if (String(url).startsWith('/api/v1/terminal/history')) {
        return { history: [], total: 0 };
      }
      if (url === '/api/v1/terminal/suggestions') {
        return { suggestions: [] };
      }
      if (url === '/api/v1/terminal/exec') {
        return {
          status: 'success',
          stdout: 'uid=0(root) gid=0(root) groups=0(root)\n',
          returncode: 0,
          elapsed: 0.05,
        };
      }
      if (url === '/api/v1/red/capture') {
        return {
          status: 'success',
          proof: 'HMAC-PROOF-MOCK-1111111111111',
          points_awarded: 100,
        };
      }
      return {};
    });

    render(
      <TenantProvider value={mockTenantContext}>
        <Terminal call={mockCall} backendOnline={true} />
      </TenantProvider>,
    );

    await waitFor(() => {
      expect(mockCall).toHaveBeenCalledWith('/api/v1/terminal/commands', 'GET');
      expect(mockCall).toHaveBeenCalledWith('/api/v1/terminal/history?limit=25', 'GET');
      expect(mockCall).toHaveBeenCalledWith('/api/v1/terminal/suggestions', 'GET');
    });

    const terminalInput = screen.getByPlaceholderText(/Enter Kali command/i);
    fireEvent.change(terminalInput, { target: { value: 'id' } });
    fireEvent.keyDown(terminalInput, { key: 'Enter', code: 'Enter' });

    await waitFor(() => {
      expect(mockCall).toHaveBeenCalledWith('/api/v1/terminal/exec', 'POST', { command: 'id' });
      expect(screen.getByText(/uid=0\(root\) gid=0\(root\) groups=0\(root\)/i)).toBeTruthy();
      expect(screen.getByText(/\[✓\] EXECUTION COMPLETE/i)).toBeTruthy();
    });
  });

  it('5. Terminal handles command blockage, offline state, and gateway errors cleanly without crashing', async () => {
    // 5a. Command blocked by security policy
    const blockedCall = vi.fn(async (url) => {
      if (url === '/api/v1/terminal/commands') return { commands: [] };
      if (String(url).startsWith('/api/v1/terminal/history')) return { history: [] };
      if (url === '/api/v1/terminal/suggestions') return { suggestions: [] };
      if (url === '/api/v1/terminal/exec') {
        return {
          status: 'blocked',
          output: 'Command rejected: forbidden token detected',
          returncode: 1,
        };
      }
      return {};
    });

    const { unmount: unmountBlocked } = render(
      <TenantProvider value={mockTenantContext}>
        <Terminal call={blockedCall} backendOnline={true} />
      </TenantProvider>,
    );

    const inputBlocked = screen.getByPlaceholderText(/Enter Kali command/i);
    fireEvent.change(inputBlocked, { target: { value: 'rm -rf /' } });
    fireEvent.keyDown(inputBlocked, { key: 'Enter', code: 'Enter' });

    await waitFor(() => {
      expect(screen.getByText(/\[✗\] COMMAND BLOCKED: Command rejected: forbidden token detected/i)).toBeTruthy();
    });
    unmountBlocked();

    // 5b. Backend offline handling
    const { unmount: unmountOffline } = render(
      <TenantProvider value={mockTenantContext}>
        <Terminal backendOnline={false} />
      </TenantProvider>,
    );

    const inputOffline = screen.getByPlaceholderText(/Enter Kali command/i);
    fireEvent.change(inputOffline, { target: { value: 'ls' } });
    fireEvent.keyDown(inputOffline, { key: 'Enter', code: 'Enter' });

    await waitFor(() => {
      expect(screen.getByText(/\[!\] OFFLINE MODE: AegisCore backend is unreachable on port 8005\./i)).toBeTruthy();
    });
    unmountOffline();

    // 5c. Backend network exception handling
    const failingCall = vi.fn(async (url) => {
      if (url === '/api/v1/terminal/commands') return { commands: [] };
      if (String(url).startsWith('/api/v1/terminal/history')) return { history: [] };
      if (url === '/api/v1/terminal/suggestions') return { suggestions: [] };
      if (url === '/api/v1/terminal/exec') {
        throw new Error('Connection reset by peer');
      }
      return {};
    });

    render(
      <TenantProvider value={mockTenantContext}>
        <Terminal call={failingCall} backendOnline={true} />
      </TenantProvider>,
    );

    const inputFail = screen.getByPlaceholderText(/Enter Kali command/i);
    fireEvent.change(inputFail, { target: { value: 'nmap 127.0.0.1' } });
    fireEvent.keyDown(inputFail, { key: 'Enter', code: 'Enter' });

    await waitFor(() => {
      expect(screen.getByText(/\[!\] BACKEND ERROR: Connection reset by peer/i)).toBeTruthy();
    });
  });
});
