import React from 'react';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import Recon from '../components/Recon';
import { TenantProvider } from '../context/TenantContext';
import { Permission } from '../utils/permissions';
import {
  clearActiveTenantSelectors,
  setActiveTenantSelectors,
  setToken,
  clearToken,
  getRedLoot,
  getRedStatus,
  captureRedFlag,
  submitCaptureFlag,
  runRedNmap,
  startNmapScan,
  triggerAiRecon,
} from '../services/api';

describe('Phase 2.4.3 — Batch 1C-1 Recon API Synchronization', () => {
  const originalFetch = globalThis.fetch;
  const originalWebSocket = globalThis.WebSocket;

  const mockTenantContext = {
    user: {
      username: 'recon_specialist',
      role: 'admin',
      plan: 'enterprise',
      effective_permissions: Object.values(Permission),
    },
    organizations: [{ id: 'org-recon-1', name: 'Recon Org' }],
    workspaces: [{ id: 'ws-recon-1', name: 'Recon WS' }],
    activeContext: { organization_id: 'org-recon-1', workspace_id: 'ws-recon-1' },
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

  it('1. Recon wrappers preserve exact paths, methods, payloads, query parameters, and tenant headers', async () => {
    setToken('jwt-recon-1c1-token');
    setActiveTenantSelectors({ orgId: 'org-recon-1', wsId: 'ws-recon-1' });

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

    await getRedLoot();
    await getRedStatus('?target=192.168.1.50');
    await getRedStatus({ target: '10.0.0.1' });
    await captureRedFlag({ target: '10.0.0.1', user: 'root', flag: 'FLAG{ROOT_CTF}' });
    await submitCaptureFlag({ target: '10.0.0.2', user: 'user', flag: 'FLAG{USER_CTF}' });
    await runRedNmap({ target: '10.0.0.1', scan_type: 'stealth' });
    await startNmapScan('10.0.0.5', 'full', '-Pn');
    await triggerAiRecon({ target: '10.0.0.1' });

    const expected = [
      { path: '/api/v1/red/loot', method: 'GET', body: undefined },
      { path: '/api/v1/red/status?target=192.168.1.50', method: 'GET', body: undefined },
      { path: '/api/v1/red/status?target=10.0.0.1', method: 'GET', body: undefined },
      { path: '/api/v1/red/capture', method: 'POST', body: { target: '10.0.0.1', user: 'root', flag: 'FLAG{ROOT_CTF}' } },
      { path: '/api/v1/red/capture', method: 'POST', body: { target: '10.0.0.2', user: 'user', flag: 'FLAG{USER_CTF}' } },
      { path: '/api/v1/red/nmap', method: 'POST', body: { target: '10.0.0.1', scan_type: 'stealth' } },
      { path: '/api/v1/red/nmap', method: 'POST', body: { target: '10.0.0.5', scan_type: 'full', options: '-Pn' } },
      { path: '/api/v1/red/airecon', method: 'POST', body: { target: '10.0.0.1' } },
    ];

    expect(calls).toHaveLength(expected.length);
    calls.forEach((actual, idx) => {
      const exp = expected[idx];
      expect(actual.url.endsWith(exp.path)).toBe(true);
      expect(actual.method).toBe(exp.method);
      expect(actual.body).toEqual(exp.body);
      expect(actual.headers.Authorization).toBe('Bearer jwt-recon-1c1-token');
      expect(actual.headers['X-Organization-ID']).toBe('org-recon-1');
      expect(actual.headers['X-Workspace-ID']).toBe('ws-recon-1');
    });
  });

  it('2. Recon wrappers delegate cleanly to injected caller when provided', async () => {
    const caller = vi.fn(async (endpoint, method = 'GET', body = null) => ({
      endpoint,
      method,
      body,
    }));

    await getRedLoot(caller);
    await getRedStatus('?target=127.0.0.1', caller);
    await getRedStatus({ target: '127.0.0.1' }, caller);
    await captureRedFlag({ target: '127.0.0.1', user: 'admin', flag: 'FLAG{TEST}' }, caller);
    await submitCaptureFlag({ target: '127.0.0.1', user: 'guest', flag: 'FLAG{GUEST}' }, caller);
    await runRedNmap({ target: '127.0.0.1', scan_type: 'quick' }, caller);
    await startNmapScan('127.0.0.1', 'quick', '', caller);
    await triggerAiRecon({ target: '127.0.0.1' }, caller);

    expect(caller).toHaveBeenCalledTimes(8);
    expect(caller).toHaveBeenNthCalledWith(1, '/api/v1/red/loot', 'GET');
    expect(caller).toHaveBeenNthCalledWith(2, '/api/v1/red/status?target=127.0.0.1', 'GET');
    expect(caller).toHaveBeenNthCalledWith(3, '/api/v1/red/status?target=127.0.0.1', 'GET');
    expect(caller).toHaveBeenNthCalledWith(4, '/api/v1/red/capture', 'POST', { target: '127.0.0.1', user: 'admin', flag: 'FLAG{TEST}' });
    expect(caller).toHaveBeenNthCalledWith(5, '/api/v1/red/capture', 'POST', { target: '127.0.0.1', user: 'guest', flag: 'FLAG{GUEST}' });
    expect(caller).toHaveBeenNthCalledWith(6, '/api/v1/red/nmap', 'POST', { target: '127.0.0.1', scan_type: 'quick' });
    expect(caller).toHaveBeenNthCalledWith(7, '/api/v1/red/nmap', 'POST', { target: '127.0.0.1', scan_type: 'quick', options: '' });
    expect(caller).toHaveBeenNthCalledWith(8, '/api/v1/red/airecon', 'POST', { target: '127.0.0.1' });
  });

  it('3. Recon component routes requests through centralized API with tenant headers when call prop is omitted', async () => {
    setToken('jwt-omitted-recon-token');
    setActiveTenantSelectors({ orgId: 'org-recon-1', wsId: 'ws-recon-1' });

    const seenCalls = [];
    globalThis.fetch = vi.fn(async (url, opts = {}) => {
      seenCalls.push({
        url: String(url),
        method: opts.method || 'GET',
        headers: opts.headers || {},
        body: opts.body ? JSON.parse(opts.body) : undefined,
      });

      if (String(url).includes('/api/v1/red/loot')) {
        return new Response(JSON.stringify([
          { id: 1, target: '10.0.0.1', flag_type: 'user', points: 25, captured_at: new Date().toISOString() },
        ]), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (String(url).includes('/api/v1/red/nmap')) {
        return new Response(JSON.stringify({
          status: 'success',
          ports: [{ port: 80, protocol: 'tcp', state: 'open', service: 'http', version: 'Apache 2.4' }],
          elapsed: 2.1,
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (String(url).includes('/api/v1/red/airecon')) {
        return new Response(JSON.stringify({ status: 'initiated' }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (String(url).includes('/api/v1/red/capture')) {
        return new Response(JSON.stringify({
          status: 'success',
          proof: 'PROOF-HASH-7777777777',
          points: 100,
          message: 'Flag verified',
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    });

    render(
      <TenantProvider value={mockTenantContext}>
        <Recon backendOnline={true} />
      </TenantProvider>,
    );

    // Initial loot fetch
    await waitFor(() => {
      expect(seenCalls.some((c) => c.url.includes('/api/v1/red/loot'))).toBe(true);
      expect(screen.getByText('1 Flags')).toBeTruthy();
    });

    // Run Nmap Scan without call prop
    const targetInput = screen.getByPlaceholderText(/e\.g\. 192\.168\.1\.1/i);
    fireEvent.change(targetInput, { target: { value: '10.0.0.1' } });

    const executeBtn = screen.getByRole('button', { name: /Execute/i });
    fireEvent.click(executeBtn);

    await waitFor(() => {
      expect(seenCalls.some((c) => c.url.includes('/api/v1/red/nmap'))).toBe(true);
      expect(screen.getByText('80/tcp')).toBeTruthy();
      expect(screen.getByText('Apache 2.4')).toBeTruthy();
    });

    // Run AI Recon without call prop
    const neuralBtn = screen.getByRole('button', { name: /Neural/i });
    fireEvent.click(neuralBtn);

    await waitFor(() => {
      expect(seenCalls.some((c) => c.url.includes('/api/v1/red/airecon'))).toBe(true);
    });

    // Capture Flag without call prop
    const flagInput = screen.getByPlaceholderText(/flag\{\.\.\.\} or proof hash/i);
    fireEvent.change(flagInput, { target: { value: 'flag{TEST_SUBMIT}' } });

    const registerBtn = screen.getByRole('button', { name: /Register Capture/i });
    fireEvent.click(registerBtn);

    await waitFor(() => {
      expect(seenCalls.some((c) => c.url.includes('/api/v1/red/capture'))).toBe(true);
    });

    // Verify all outbound requests included auth and tenant headers
    for (const req of seenCalls) {
      expect(req.headers.Authorization).toBe('Bearer jwt-omitted-recon-token');
      expect(req.headers['X-Organization-ID']).toBe('org-recon-1');
      expect(req.headers['X-Workspace-ID']).toBe('ws-recon-1');
    }
  });

  it('4. Recon component preserves full compatibility with injected call prop', async () => {
    const mockCall = vi.fn(async (url, method, body) => {
      if (url === '/api/v1/red/loot') {
        return [
          { id: 10, target: '172.16.0.5', flag_type: 'root', points: 100, captured_at: new Date().toISOString() },
        ];
      }
      if (url === '/api/v1/red/nmap') {
        return {
          status: 'success',
          ports: [{ port: 22, protocol: 'tcp', state: 'open', service: 'ssh', version: 'OpenSSH 8.9' }],
          elapsed: 1.5,
        };
      }
      if (url === '/api/v1/red/airecon') {
        return { status: 'ok' };
      }
      if (url === '/api/v1/red/capture') {
        return {
          status: 'success',
          proof: 'PROOF-HASH-88888888',
          points: 100,
          message: 'Root compromised',
        };
      }
      return {};
    });

    render(
      <TenantProvider value={mockTenantContext}>
        <Recon call={mockCall} backendOnline={true} />
      </TenantProvider>,
    );

    // Initial loot
    await waitFor(() => {
      expect(mockCall).toHaveBeenCalledWith('/api/v1/red/loot', 'GET');
      expect(screen.getByText('1 Flags')).toBeTruthy();
    });

    // Run Nmap Scan
    const targetInput = screen.getByPlaceholderText(/e\.g\. 192\.168\.1\.1/i);
    fireEvent.change(targetInput, { target: { value: '172.16.0.5' } });

    const executeBtn = screen.getByRole('button', { name: /Execute/i });
    fireEvent.click(executeBtn);

    await waitFor(() => {
      expect(mockCall).toHaveBeenCalledWith('/api/v1/red/nmap', 'POST', {
        target: '172.16.0.5',
        scan_type: 'quick',
      });
      expect(screen.getByText('22/tcp')).toBeTruthy();
      expect(screen.getByText('OpenSSH 8.9')).toBeTruthy();
    });

    // Run AI Recon
    const neuralBtn = screen.getByRole('button', { name: /Neural/i });
    fireEvent.click(neuralBtn);

    await waitFor(() => {
      expect(mockCall).toHaveBeenCalledWith('/api/v1/red/airecon', 'POST', {
        target: '172.16.0.5',
      });
    });

    // Submit Flag
    const flagInput = screen.getByPlaceholderText(/flag\{\.\.\.\} or proof hash/i);
    fireEvent.change(flagInput, { target: { value: 'flag{ROOT_KEY}' } });

    const registerBtn = screen.getByRole('button', { name: /Register Capture/i });
    fireEvent.click(registerBtn);

    await waitFor(() => {
      expect(mockCall).toHaveBeenCalledWith('/api/v1/red/capture', 'POST', {
        target: '172.16.0.5',
        user: 'user',
        flag: 'flag{ROOT_KEY}',
      });
    });
  });

  it('5. Recon component handles scan warnings and offline state gracefully without crashing', async () => {
    // 5a. Scan security violation handling
    const mockSecurityCall = vi.fn(async (url) => {
      if (url === '/api/v1/red/loot') return [];
      if (url === '/api/v1/red/nmap') {
        return {
          status: 'security_violation',
          output: 'Target out of bounds for current tenant scope',
        };
      }
      return {};
    });

    const { unmount } = render(
      <TenantProvider value={mockTenantContext}>
        <Recon call={mockSecurityCall} backendOnline={true} />
      </TenantProvider>,
    );

    const targetInput = screen.getByPlaceholderText(/e\.g\. 192\.168\.1\.1/i);
    fireEvent.change(targetInput, { target: { value: '8.8.8.8' } });

    const executeBtn = screen.getByRole('button', { name: /Execute/i });
    fireEvent.click(executeBtn);

    await waitFor(() => {
      expect(screen.getByText(/\[!\] SCAN WARNING: Target out of bounds for current tenant scope/i)).toBeTruthy();
    });
    unmount();

    // 5b. Backend offline handling
    render(
      <TenantProvider value={mockTenantContext}>
        <Recon backendOnline={false} />
      </TenantProvider>,
    );

    const targetInputOffline = screen.getByPlaceholderText(/e\.g\. 192\.168\.1\.1/i);
    fireEvent.change(targetInputOffline, { target: { value: '10.0.0.1' } });

    const executeBtnOffline = screen.getByRole('button', { name: /Execute/i });
    fireEvent.click(executeBtnOffline);

    await waitFor(() => {
      expect(screen.getByText(/LINK OFFLINE: Backend server not reachable/i)).toBeTruthy();
    });
  });
});
