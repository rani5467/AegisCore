import React from 'react';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import WebAttacks from '../components/WebAttacks';
import { TenantProvider } from '../context/TenantContext';
import { Permission } from '../utils/permissions';
import {
  clearActiveTenantSelectors,
  setActiveTenantSelectors,
  setToken,
  clearToken,
  runFfuf,
  runNikto,
  runSqlmap,
} from '../services/api';

describe('Phase 2.4.3 — Batch 1C-2 WebAttacks API Synchronization', () => {
  const originalFetch = globalThis.fetch;

  const mockTenantContext = {
    user: {
      username: 'web_pentester',
      role: 'admin',
      plan: 'enterprise',
      effective_permissions: Object.values(Permission),
    },
    organizations: [{ id: 'org-web-1', name: 'Web Org' }],
    workspaces: [{ id: 'ws-web-1', name: 'Web WS' }],
    activeContext: { organization_id: 'org-web-1', workspace_id: 'ws-web-1' },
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

  it('1. WebAttacks wrappers preserve exact paths, methods, payloads, and tenant headers', async () => {
    setToken('jwt-webattacks-token');
    setActiveTenantSelectors({ orgId: 'org-web-1', wsId: 'ws-web-1' });

    const calls = [];
    globalThis.fetch = vi.fn(async (url, opts = {}) => {
      calls.push({
        url: String(url),
        method: opts.method || 'GET',
        headers: opts.headers || {},
        body: opts.body ? JSON.parse(opts.body) : undefined,
      });
      return new Response(JSON.stringify({ ok: true, output: 'Tool output scan nominal' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    await runFfuf({ target: '10.0.0.1', wordlist: '/usr/share/wordlists/custom.txt' });
    await runFfuf('http://target.local', 'seclists', '-mc 200,302');
    await runNikto({ target: '10.0.0.2' });
    await runNikto('http://target.local');
    await runSqlmap({ target: '10.0.0.3', options: '--dbs --batch' });
    await runSqlmap('http://target.local', '--tables');

    const expected = [
      { path: '/api/v1/red/ffuf', method: 'POST', body: { target: '10.0.0.1', wordlist: '/usr/share/wordlists/custom.txt' } },
      { path: '/api/v1/red/ffuf', method: 'POST', body: { target: 'http://target.local', wordlist: 'seclists', options: '-mc 200,302' } },
      { path: '/api/v1/red/nikto', method: 'POST', body: { target: '10.0.0.2' } },
      { path: '/api/v1/red/nikto', method: 'POST', body: { target: 'http://target.local', scan_type: 'nikto' } },
      { path: '/api/v1/red/sqlmap', method: 'POST', body: { target: '10.0.0.3', options: '--dbs --batch' } },
      { path: '/api/v1/red/sqlmap', method: 'POST', body: { target: 'http://target.local', scan_type: 'sqlmap', options: '--tables' } },
    ];

    expect(calls).toHaveLength(expected.length);
    calls.forEach((actual, idx) => {
      const exp = expected[idx];
      expect(actual.url.endsWith(exp.path)).toBe(true);
      expect(actual.method).toBe(exp.method);
      expect(actual.body).toEqual(exp.body);
      expect(actual.headers.Authorization).toBe('Bearer jwt-webattacks-token');
      expect(actual.headers['X-Organization-ID']).toBe('org-web-1');
      expect(actual.headers['X-Workspace-ID']).toBe('ws-web-1');
    });
  });

  it('2. WebAttacks wrappers delegate cleanly to injected caller when provided', async () => {
    const caller = vi.fn(async (endpoint, method = 'GET', body = null) => ({
      endpoint,
      method,
      body,
    }));

    await runFfuf({ target: '192.168.1.10', wordlist: '/wordlist.txt' }, caller);
    await runFfuf('192.168.1.10', caller);
    await runNikto({ target: '192.168.1.10' }, caller);
    await runNikto('192.168.1.10', caller);
    await runSqlmap({ target: '192.168.1.10', options: '--dbs' }, caller);
    await runSqlmap('192.168.1.10', '--dbs', caller);

    expect(caller).toHaveBeenCalledTimes(6);
    expect(caller).toHaveBeenNthCalledWith(1, '/api/v1/red/ffuf', 'POST', { target: '192.168.1.10', wordlist: '/wordlist.txt' });
    expect(caller).toHaveBeenNthCalledWith(2, '/api/v1/red/ffuf', 'POST', { target: '192.168.1.10', wordlist: 'common', options: '' });
    expect(caller).toHaveBeenNthCalledWith(3, '/api/v1/red/nikto', 'POST', { target: '192.168.1.10' });
    expect(caller).toHaveBeenNthCalledWith(4, '/api/v1/red/nikto', 'POST', { target: '192.168.1.10', scan_type: 'nikto' });
    expect(caller).toHaveBeenNthCalledWith(5, '/api/v1/red/sqlmap', 'POST', { target: '192.168.1.10', options: '--dbs' });
    expect(caller).toHaveBeenNthCalledWith(6, '/api/v1/red/sqlmap', 'POST', { target: '192.168.1.10', scan_type: 'sqlmap', options: '--dbs' });
  });

  it('3. WebAttacks component routes requests through centralized API with tenant headers when call prop is omitted', async () => {
    setToken('jwt-omitted-webattacks-token');
    setActiveTenantSelectors({ orgId: 'org-web-1', wsId: 'ws-web-1' });

    const seenCalls = [];
    globalThis.fetch = vi.fn(async (url, opts = {}) => {
      seenCalls.push({
        url: String(url),
        method: opts.method || 'GET',
        headers: opts.headers || {},
        body: opts.body ? JSON.parse(opts.body) : undefined,
      });

      if (String(url).includes('/api/v1/red/ffuf')) {
        return new Response(JSON.stringify({
          status: 'success',
          output: '200 OK  FOUND: /admin\n301 Redirect: /login\nFFUF fuzzing complete',
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (String(url).includes('/api/v1/red/nikto')) {
        return new Response(JSON.stringify({
          status: 'success',
          output: '+ Target IP: 10.0.0.1\n+ OSVDB-3092: /test/: Directory indexing found\nNikto scan complete',
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (String(url).includes('/api/v1/red/sqlmap')) {
        return new Response(JSON.stringify({
          status: 'success',
          output: '[INFO] GET parameter id is vulnerable to blind SQL injection\navailable databases [2]:\n[*] information_schema\n[*] production_db',
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    });

    render(
      <TenantProvider value={mockTenantContext}>
        <WebAttacks backendOnline={true} />
      </TenantProvider>,
    );

    // Target input
    const targetInput = screen.getByPlaceholderText(/Target URL: https:\/\/target\.com/i);
    fireEvent.change(targetInput, { target: { value: 'http://test.target.local' } });

    // 1. Run FFUF in fuzz mode
    const ffufBtn = screen.getByRole('button', { name: /Start FFUF Fuzzing/i });
    fireEvent.click(ffufBtn);

    await waitFor(() => {
      expect(seenCalls.some((c) => c.url.includes('/api/v1/red/ffuf'))).toBe(true);
      expect(screen.getByText(/\[ ✓ \] FFUF SEQUENCE COMPLETE\./i)).toBeTruthy();
      expect(screen.getByText(/200 OK FOUND: \/admin/i)).toBeTruthy();
    });

    // 2. Switch to Vulnerability mode
    const vulnTabBtn = screen.getByRole('button', { name: /Vulnerability/i });
    fireEvent.click(vulnTabBtn);

    // Run Nikto
    const niktoBtn = screen.getByRole('button', { name: /Execute Nikto/i });
    fireEvent.click(niktoBtn);

    await waitFor(() => {
      expect(seenCalls.some((c) => c.url.includes('/api/v1/red/nikto'))).toBe(true);
      expect(screen.getByText(/\[ ✓ \] NIKTO SEQUENCE COMPLETE\./i)).toBeTruthy();
      expect(screen.getByText(/\+ OSVDB-3092: \/test\/: Directory indexing found/i)).toBeTruthy();
    });

    // Run SQLmap
    const sqlmapBtn = screen.getByRole('button', { name: /Automate SQLmap/i });
    fireEvent.click(sqlmapBtn);

    await waitFor(() => {
      expect(seenCalls.some((c) => c.url.includes('/api/v1/red/sqlmap'))).toBe(true);
      expect(screen.getByText(/\[ ✓ \] SQLMAP SEQUENCE COMPLETE\./i)).toBeTruthy();
      expect(screen.getByText(/available databases \[2\]:/i)).toBeTruthy();
    });

    // Verify all requests had tenant headers and JWT
    expect(seenCalls.length).toBe(3);
    for (const req of seenCalls) {
      expect(req.headers.Authorization).toBe('Bearer jwt-omitted-webattacks-token');
      expect(req.headers['X-Organization-ID']).toBe('org-web-1');
      expect(req.headers['X-Workspace-ID']).toBe('ws-web-1');
    }
  });

  it('4. WebAttacks component preserves full compatibility with injected call prop', async () => {
    const mockCall = vi.fn(async (url, method, body) => {
      if (url === '/api/v1/red/ffuf') {
        return {
          status: 'success',
          output: '200 OK FOUND: /api/v1/secret',
        };
      }
      if (url === '/api/v1/red/nikto') {
        return {
          status: 'success',
          output: '+ Retest complete: Web server header Apache found',
        };
      }
      if (url === '/api/v1/red/sqlmap') {
        return {
          status: 'success',
          output: '[+] database test_db extracted',
        };
      }
      return {};
    });

    render(
      <TenantProvider value={mockTenantContext}>
        <WebAttacks call={mockCall} backendOnline={true} />
      </TenantProvider>,
    );

    const targetInput = screen.getByPlaceholderText(/Target URL: https:\/\/target\.com/i);
    fireEvent.change(targetInput, { target: { value: 'https://staging.internal' } });

    // FFUF with injected call
    const ffufBtn = screen.getByRole('button', { name: /Start FFUF Fuzzing/i });
    fireEvent.click(ffufBtn);

    await waitFor(() => {
      expect(mockCall).toHaveBeenCalledWith('/api/v1/red/ffuf', 'POST', {
        target: 'https://staging.internal',
        wordlist: '/usr/share/seclists/Discovery/Web-Content/common.txt',
      });
      expect(screen.getByText(/200 OK FOUND: \/api\/v1\/secret/i)).toBeTruthy();
    });

    // Switch to Vulnerability mode
    const vulnTabBtn = screen.getByRole('button', { name: /Vulnerability/i });
    fireEvent.click(vulnTabBtn);

    // Nikto with injected call
    const niktoBtn = screen.getByRole('button', { name: /Execute Nikto/i });
    fireEvent.click(niktoBtn);

    await waitFor(() => {
      expect(mockCall).toHaveBeenCalledWith('/api/v1/red/nikto', 'POST', {
        target: 'https://staging.internal',
      });
      expect(screen.getByText(/\+ Retest complete: Web server header Apache found/i)).toBeTruthy();
    });

    // SQLmap with injected call
    const sqlmapBtn = screen.getByRole('button', { name: /Automate SQLmap/i });
    fireEvent.click(sqlmapBtn);

    await waitFor(() => {
      expect(mockCall).toHaveBeenCalledWith('/api/v1/red/sqlmap', 'POST', {
        target: 'https://staging.internal',
        options: '--dbs --batch',
      });
      expect(screen.getByText(/\[\+\] database test_db extracted/i)).toBeTruthy();
    });
  });

  it('5. WebAttacks handles tool exceptions gracefully and disables controls when offline', async () => {
    const failingCall = vi.fn(async () => {
      throw new Error('Connection refused by remote host');
    });

    const { unmount } = render(
      <TenantProvider value={mockTenantContext}>
        <WebAttacks call={failingCall} backendOnline={true} />
      </TenantProvider>,
    );

    const ffufBtn = screen.getByRole('button', { name: /Start FFUF Fuzzing/i });
    fireEvent.click(ffufBtn);

    await waitFor(() => {
      expect(screen.getByText(/request failed: connection refused by remote host/i)).toBeTruthy();
    });
    unmount();

    // Offline check: buttons disabled
    render(
      <TenantProvider value={mockTenantContext}>
        <WebAttacks backendOnline={false} />
      </TenantProvider>,
    );

    expect(screen.getByText(/API Offline/i)).toBeTruthy();
    const offlineFfufBtn = screen.getByRole('button', { name: /Start FFUF Fuzzing/i });
    expect(offlineFfufBtn.disabled).toBe(true);
  });
});
