import React from 'react';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import ExploitDB from '../components/ExploitDB';
import PayloadGen from '../components/PayloadGen';
import ToolLibrary from '../components/ToolLibrary';
import { TenantProvider } from '../context/TenantContext';
import { Permission } from '../utils/permissions';
import {
  clearActiveTenantSelectors,
  setActiveTenantSelectors,
  setToken,
  clearToken,
  getExploitStatus,
  searchExploits,
  getPayloadStatus,
  runMsfvenom,
  getToolsStatus,
} from '../services/api';

describe('Phase 2.4.3 — Batch 1C-3 Red Team Utilities API Synchronization', () => {
  const originalFetch = globalThis.fetch;

  const mockTenantContext = {
    user: {
      username: 'red_operator',
      role: 'admin',
      plan: 'enterprise',
      effective_permissions: Object.values(Permission),
    },
    organizations: [{ id: 'org-red-1', name: 'Red Org' }],
    workspaces: [{ id: 'ws-red-1', name: 'Red WS' }],
    activeContext: { organization_id: 'org-red-1', workspace_id: 'ws-red-1' },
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
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    vi.restoreAllMocks();
    localStorage.clear();
    clearToken();
    clearActiveTenantSelectors();
  });

  it('1. Red Team utility wrappers preserve exact paths, methods, payloads, query parameters, and tenant headers', async () => {
    setToken('jwt-redutils-token');
    setActiveTenantSelectors({ orgId: 'org-red-1', wsId: 'ws-red-1' });

    const calls = [];
    globalThis.fetch = vi.fn(async (url, opts = {}) => {
      calls.push({
        url: String(url),
        method: opts.method || 'GET',
        headers: opts.headers || {},
        body: opts.body ? JSON.parse(opts.body) : undefined,
      });
      return new Response(JSON.stringify({ ok: true, status: 'ready' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    await getExploitStatus();
    await searchExploits('vsftpd 2.3.4');
    await searchExploits({ query: 'Apache 2.4' });
    await getPayloadStatus();
    await runMsfvenom({ payload_type: 'linux/x64/shell_reverse_tcp', lhost: '10.0.0.5', lport: '4444', format: 'elf' });
    await runMsfvenom('windows/meterpreter/reverse_tcp', '10.0.0.1', '5555', 'exe');
    await getToolsStatus();

    const expected = [
      { path: '/api/v1/red/exploit/status', method: 'GET', body: undefined },
      { path: '/api/v1/red/searchsploit?query=vsftpd%202.3.4', method: 'POST', body: undefined },
      { path: '/api/v1/red/searchsploit?query=Apache%202.4', method: 'POST', body: undefined },
      { path: '/api/v1/red/payload/status', method: 'GET', body: undefined },
      { path: '/api/v1/red/msfvenom', method: 'POST', body: { payload_type: 'linux/x64/shell_reverse_tcp', lhost: '10.0.0.5', lport: '4444', format: 'elf' } },
      { path: '/api/v1/red/msfvenom', method: 'POST', body: { payload_type: 'windows/meterpreter/reverse_tcp', lhost: '10.0.0.1', lport: '5555', format: 'exe' } },
      { path: '/api/v1/red/tools/status', method: 'GET', body: undefined },
    ];

    expect(calls).toHaveLength(expected.length);
    calls.forEach((actual, idx) => {
      const exp = expected[idx];
      expect(actual.url.endsWith(exp.path)).toBe(true);
      expect(actual.method).toBe(exp.method);
      expect(actual.body).toEqual(exp.body);
      expect(actual.headers.Authorization).toBe('Bearer jwt-redutils-token');
      expect(actual.headers['X-Organization-ID']).toBe('org-red-1');
      expect(actual.headers['X-Workspace-ID']).toBe('ws-red-1');
    });
  });

  it('2. Red Team utility wrappers delegate cleanly to injected caller when provided', async () => {
    const caller = vi.fn(async (endpoint, method = 'GET', body = null) => ({
      endpoint,
      method,
      body,
    }));

    await getExploitStatus(caller);
    await searchExploits('samba', caller);
    await searchExploits({ query: 'nginx' }, caller);
    await getPayloadStatus(caller);
    await runMsfvenom({ payload_type: 'php/reverse_php', lhost: '192.168.1.1', lport: '8080', format: 'raw' }, caller);
    await runMsfvenom('linux/x86/shell_reverse_tcp', '192.168.1.2', '4444', 'elf', caller);
    await getToolsStatus(caller);

    expect(caller).toHaveBeenCalledTimes(7);
    expect(caller).toHaveBeenNthCalledWith(1, '/api/v1/red/exploit/status', 'GET');
    expect(caller).toHaveBeenNthCalledWith(2, '/api/v1/red/searchsploit?query=samba', 'POST');
    expect(caller).toHaveBeenNthCalledWith(3, '/api/v1/red/searchsploit?query=nginx', 'POST');
    expect(caller).toHaveBeenNthCalledWith(4, '/api/v1/red/payload/status', 'GET');
    expect(caller).toHaveBeenNthCalledWith(5, '/api/v1/red/msfvenom', 'POST', {
      payload_type: 'php/reverse_php',
      lhost: '192.168.1.1',
      lport: '8080',
      format: 'raw',
    });
    expect(caller).toHaveBeenNthCalledWith(6, '/api/v1/red/msfvenom', 'POST', {
      payload_type: 'linux/x86/shell_reverse_tcp',
      lhost: '192.168.1.2',
      lport: '4444',
      format: 'elf',
    });
    expect(caller).toHaveBeenNthCalledWith(7, '/api/v1/red/tools/status', 'GET');
  });

  it('3. ExploitDB, PayloadGen, and ToolLibrary route requests through centralized API with tenant headers when call prop is omitted', async () => {
    setToken('jwt-omitted-redutils-token');
    setActiveTenantSelectors({ orgId: 'org-red-1', wsId: 'ws-red-1' });

    const seenCalls = [];
    globalThis.fetch = vi.fn(async (url, opts = {}) => {
      seenCalls.push({
        url: String(url),
        method: opts.method || 'GET',
        headers: opts.headers || {},
        body: opts.body ? JSON.parse(opts.body) : undefined,
      });

      if (String(url).includes('/api/v1/red/exploit/status')) {
        return new Response(JSON.stringify({
          status: 'ready',
          installed: true,
          searchsploit_path: '/usr/bin/searchsploit',
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (String(url).includes('/api/v1/red/searchsploit')) {
        return new Response(JSON.stringify({
          status: 'success',
          output: JSON.stringify({
            RESULTS_EXPLOIT: [
              { 'EDB-ID': '17491', Title: 'vsftpd 2.3.4 - Backdoor Command Execution', Codes: 'CVE-2011-2523', Platform: 'unix', Type: 'remote' },
            ],
          }),
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (String(url).includes('/api/v1/red/payload/status')) {
        return new Response(JSON.stringify({
          status: 'ready',
          installed: true,
          msfvenom_path: '/usr/bin/msfvenom',
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (String(url).includes('/api/v1/red/msfvenom')) {
        return new Response(JSON.stringify({
          status: 'success',
          command: 'msfvenom -p linux/x64/shell_reverse_tcp LHOST=192.168.1.5 LPORT=4444 -f elf',
          output: 'Saved as artifact successfully',
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (String(url).includes('/api/v1/red/tools/status')) {
        return new Response(JSON.stringify({
          status: 'success',
          total: 20,
          available_count: 18,
          tools: { nmap: { available: true }, ffuf: { available: true } },
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    });

    // 3a. ExploitDB standalone
    const { unmount: unmountExploit } = render(
      <TenantProvider value={mockTenantContext}>
        <ExploitDB />
      </TenantProvider>,
    );

    await waitFor(() => {
      expect(seenCalls.some((c) => c.url.includes('/api/v1/red/exploit/status'))).toBe(true);
    });

    const searchInput = screen.getByPlaceholderText(/Search CVE, Application, or Version/i);
    fireEvent.change(searchInput, { target: { value: 'vsftpd' } });

    const searchBtn = screen.getByRole('button', { name: /Query Database/i });
    fireEvent.click(searchBtn);

    await waitFor(() => {
      expect(seenCalls.some((c) => c.url.includes('/api/v1/red/searchsploit?query=vsftpd'))).toBe(true);
      expect(screen.getByText(/vsftpd 2\.3\.4 - Backdoor Command Execution/i)).toBeTruthy();
    });
    unmountExploit();

    // 3b. PayloadGen standalone
    const { unmount: unmountPayload } = render(
      <TenantProvider value={mockTenantContext}>
        <PayloadGen backendOnline={true} />
      </TenantProvider>,
    );

    await waitFor(() => {
      expect(seenCalls.some((c) => c.url.includes('/api/v1/red/payload/status'))).toBe(true);
    });

    const forgeBtn = screen.getByRole('button', { name: /Forge Payload/i });
    fireEvent.click(forgeBtn);

    await waitFor(() => {
      expect(seenCalls.some((c) => c.url.includes('/api/v1/red/msfvenom'))).toBe(true);
      expect(screen.getByText(/Saved as artifact successfully/i)).toBeTruthy();
    });
    unmountPayload();

    // 3c. ToolLibrary standalone
    const { unmount: unmountTools } = render(
      <TenantProvider value={mockTenantContext}>
        <ToolLibrary backendOnline={true} />
      </TenantProvider>,
    );

    await waitFor(() => {
      expect(seenCalls.some((c) => c.url.includes('/api/v1/red/tools/status'))).toBe(true);
      expect(screen.getByText('18')).toBeTruthy();
      expect(screen.getByText(/\/ 20 Installed/i)).toBeTruthy();
    });
    unmountTools();

    // Verify all outbound requests included JWT and tenant context headers
    for (const req of seenCalls) {
      expect(req.headers.Authorization).toBe('Bearer jwt-omitted-redutils-token');
      expect(req.headers['X-Organization-ID']).toBe('org-red-1');
      expect(req.headers['X-Workspace-ID']).toBe('ws-red-1');
    }
  });

  it('4. ExploitDB, PayloadGen, and ToolLibrary preserve full compatibility with injected call prop', async () => {
    const mockCall = vi.fn(async (url, method, body) => {
      if (url === '/api/v1/red/exploit/status') {
        return { status: 'ready', installed: true, searchsploit_path: '/usr/bin/searchsploit' };
      }
      if (String(url).startsWith('/api/v1/red/searchsploit')) {
        return {
          status: 'success',
          output: JSON.stringify({
            RESULTS_EXPLOIT: [
              { 'EDB-ID': '42315', Title: 'Samba 3.5.0 - Remote Code Execution', Codes: 'CVE-2017-7494', Platform: 'linux', Type: 'remote' },
            ],
          }),
        };
      }
      if (url === '/api/v1/red/payload/status') {
        return { status: 'ready', installed: true, msfvenom_path: '/usr/bin/msfvenom' };
      }
      if (url === '/api/v1/red/msfvenom') {
        return {
          status: 'success',
          command: 'msfvenom -p linux/x64/shell_reverse_tcp LHOST=192.168.1.5 LPORT=4444 -f elf',
          output: '[+] Injected mock payload compiled',
        };
      }
      if (url === '/api/v1/red/tools/status') {
        return { status: 'success', total: 30, available_count: 28, tools: {} };
      }
      return {};
    });

    // 4a. ExploitDB with injected call
    const { unmount: unmountExploit } = render(
      <TenantProvider value={mockTenantContext}>
        <ExploitDB call={mockCall} />
      </TenantProvider>,
    );

    await waitFor(() => {
      expect(mockCall).toHaveBeenCalledWith('/api/v1/red/exploit/status', 'GET');
    });

    const searchInput = screen.getByPlaceholderText(/Search CVE, Application, or Version/i);
    fireEvent.change(searchInput, { target: { value: 'samba' } });

    const searchBtn = screen.getByRole('button', { name: /Query Database/i });
    fireEvent.click(searchBtn);

    await waitFor(() => {
      expect(mockCall).toHaveBeenCalledWith('/api/v1/red/searchsploit?query=samba', 'POST');
      expect(screen.getByText(/Samba 3\.5\.0 - Remote Code Execution/i)).toBeTruthy();
    });
    unmountExploit();

    // 4b. PayloadGen with injected call
    const { unmount: unmountPayload } = render(
      <TenantProvider value={mockTenantContext}>
        <PayloadGen call={mockCall} backendOnline={true} />
      </TenantProvider>,
    );

    await waitFor(() => {
      expect(mockCall).toHaveBeenCalledWith('/api/v1/red/payload/status', 'GET');
    });

    const forgeBtn = screen.getByRole('button', { name: /Forge Payload/i });
    fireEvent.click(forgeBtn);

    await waitFor(() => {
      expect(mockCall).toHaveBeenCalledWith('/api/v1/red/msfvenom', 'POST', expect.objectContaining({
        payload_type: 'linux/x64/shell_reverse_tcp',
        lhost: '192.168.1.5',
        lport: '4444',
      }));
      expect(screen.getByText(/\[\+\] Injected mock payload compiled/i)).toBeTruthy();
    });
    unmountPayload();

    // 4c. ToolLibrary with injected call
    const { unmount: unmountTools } = render(
      <TenantProvider value={mockTenantContext}>
        <ToolLibrary call={mockCall} backendOnline={true} />
      </TenantProvider>,
    );

    await waitFor(() => {
      expect(mockCall).toHaveBeenCalledWith('/api/v1/red/tools/status', 'GET');
      expect(screen.getByText('28')).toBeTruthy();
      expect(screen.getByText(/\/ 30 Installed/i)).toBeTruthy();
    });
    unmountTools();
  });

  it('5. Red Team utility components handle network failures and missing tools gracefully', async () => {
    const errorCall = vi.fn(async () => {
      throw new Error('Network transport dropped');
    });

    let errorNotified = false;
    const notifyHandler = (e) => {
      if (
        e.detail?.message?.includes('Network transport dropped') ||
        e.detail?.message?.includes('Failed to execute Searchsploit query')
      ) {
        errorNotified = true;
      }
    };
    window.addEventListener('cyberai:notify', notifyHandler);

    // ExploitDB handles error without crashing
    const { unmount: unmountExploit } = render(
      <TenantProvider value={mockTenantContext}>
        <ExploitDB call={errorCall} />
      </TenantProvider>,
    );

    const searchInput = screen.getByPlaceholderText(/Search CVE, Application, or Version/i);
    fireEvent.change(searchInput, { target: { value: 'test' } });
    const searchBtn = screen.getByRole('button', { name: /Query Database/i });
    fireEvent.click(searchBtn);

    await waitFor(() => {
      expect(errorNotified || screen.queryByText(/Failed to execute Searchsploit query/i)).toBeTruthy();
    });
    window.removeEventListener('cyberai:notify', notifyHandler);
    unmountExploit();

    // PayloadGen handles syntax error without crashing
    const failMsfCall = vi.fn(async (url) => {
      if (url === '/api/v1/red/payload/status') return { status: 'missing', installed: false };
      throw new Error('Subprocess killed by sandbox');
    });

    render(
      <TenantProvider value={mockTenantContext}>
        <PayloadGen call={failMsfCall} backendOnline={true} />
      </TenantProvider>,
    );

    const forgeBtn = screen.getByRole('button', { name: /Forge Payload/i });
    fireEvent.click(forgeBtn);

    await waitFor(() => {
      expect(screen.getByText(/Local msfvenom execution bridge returned an error/i)).toBeTruthy();
    });
  });
});
