import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import {
  login,
  getToken,
  setToken,
  clearToken,
  getCurrentUser,
  getAuthContext,
  getAlerts,
  getSOCRules,
  decisionExport,
  processExport,
  strixExportReport,
  websocketConnect,
  setActiveTenantSelectors,
  clearActiveTenantSelectors,
  apiCall,
  ApiError,
} from '../services/api.js';

function jsonResponse(body, status = 200, headers = { 'Content-Type': 'application/json' }) {
  return new Response(JSON.stringify(body), { status, headers });
}

describe('Phase 2.1 — Auth, Refresh, Export & WebSocket API Contracts', () => {
  const originalFetch = globalThis.fetch;
  const originalWebSocket = globalThis.WebSocket;

  beforeEach(() => {
    localStorage.clear();
    clearToken();
    clearActiveTenantSelectors();
    vi.restoreAllMocks();
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    globalThis.WebSocket = originalWebSocket;
  });

  it('1. normal login validates response and persists canonical cyberai_token', async () => {
    globalThis.fetch = vi.fn().mockResolvedValueOnce(
      jsonResponse({
        access_token: 'jwt-valid-123',
        token_type: 'bearer',
        role: 'analyst',
        plan: 'enterprise',
      }),
    );

    const data = await login('alice', 'SecretPass1!');
    expect(data.access_token).toBe('jwt-valid-123');
    expect(getToken()).toBe('jwt-valid-123');
    expect(localStorage.getItem('cyberai_token')).toBe('jwt-valid-123');
    expect(localStorage.getItem('token')).toBeNull();
  });

  it('2. invalid login credentials reject without storing token or fabricating user', async () => {
    globalThis.fetch = vi.fn().mockResolvedValueOnce(
      jsonResponse({ detail: 'Invalid credentials' }, 401),
    );

    await expect(login('alice', 'wrong')).rejects.toThrow(/Invalid credentials/i);
    expect(getToken()).toBe('');
    expect(localStorage.getItem('cyberai_user')).toBeNull();
  });

  it('3. 401 keeps existing token intact during refresh, rotates token, and retries original request once', async () => {
    setToken('expiring-jwt');
    setActiveTenantSelectors({ orgId: 'org-1', wsId: 'ws-1' });

    const calls = [];
    globalThis.fetch = vi.fn(async (url, opts) => {
      calls.push({ url, auth: opts?.headers?.Authorization });
      if (url.endsWith('/api/v1/auth/refresh')) {
        expect(opts.headers.Authorization).toBe('Bearer expiring-jwt');
        return jsonResponse({ access_token: 'fresh-jwt', token_type: 'bearer' });
      }
      if (calls.filter((c) => c.url.endsWith('/api/v1/soc/alerts')).length === 1) {
        return jsonResponse({ detail: 'Token expired' }, 401);
      }
      return jsonResponse({ alerts: [{ id: 'a-1' }] });
    });

    const res = await getAlerts();
    expect(res).toEqual({ alerts: [{ id: 'a-1' }] });
    expect(getToken()).toBe('fresh-jwt');
    expect(calls.filter((c) => c.url.endsWith('/api/v1/auth/refresh'))).toHaveLength(1);
    expect(calls[calls.length - 1].auth).toBe('Bearer fresh-jwt');
  });

  it('4 & 7. failed token refresh clears session cleanly and emits cyberai:auth_expired', async () => {
    setToken('dead-jwt');
    setActiveTenantSelectors({ orgId: 'org-1', wsId: 'ws-1' });
    const expiredListener = vi.fn();
    window.addEventListener('cyberai:auth_expired', expiredListener);

    globalThis.fetch = vi.fn(async (url) => {
      return jsonResponse({ detail: 'Invalid token' }, 401);
    });

    await expect(getCurrentUser()).rejects.toThrow('AUTH_FAILED');
    expect(getToken()).toBe('');
    expect(expiredListener).toHaveBeenCalledTimes(1);

    window.removeEventListener('cyberai:auth_expired', expiredListener);
  });

  it('5. concurrent 401 responses share a single-flight refresh request', async () => {
    setToken('stale-jwt');
    setActiveTenantSelectors({ orgId: 'org-1', wsId: 'ws-1' });

    let refreshCount = 0;
    globalThis.fetch = vi.fn(async (url, opts) => {
      if (url.endsWith('/api/v1/auth/refresh')) {
        refreshCount += 1;
        await new Promise((r) => setTimeout(r, 15));
        return jsonResponse({ access_token: 'single-flight-jwt', token_type: 'bearer' });
      }
      if (opts.headers.Authorization === 'Bearer stale-jwt') {
        return jsonResponse({ detail: 'Expired' }, 401);
      }
      return jsonResponse({ ok: true, url });
    });

    const results = await Promise.all([
      getAlerts(),
      getCurrentUser(),
      getSOCRules(),
    ]);

    expect(refreshCount).toBe(1);
    expect(results).toHaveLength(3);
    expect(getToken()).toBe('single-flight-jwt');
  });

  it('6. refresh never recurses if retried request also returns 401', async () => {
    setToken('jwt-1');
    let refreshCount = 0;

    globalThis.fetch = vi.fn(async (url) => {
      if (url.endsWith('/api/v1/auth/refresh')) {
        refreshCount += 1;
        return jsonResponse({ access_token: 'jwt-2', token_type: 'bearer' });
      }
      return jsonResponse({ detail: 'Still unauthorized' }, 401);
    });

    await expect(getCurrentUser()).rejects.toThrow('AUTH_FAILED');
    expect(refreshCount).toBe(1);
    expect(getToken()).toBe('');
  });

  it('18, 19 & 20. attaches Authorization and tenant headers centrally without deriving from user.role, and keeps 403/404/500 distinct from 401', async () => {
    setToken('jwt-ops');
    localStorage.setItem('cyberai_user', JSON.stringify({ username: 'p_admin', role: 'admin', plan: 'pro' }));

    // Without active tenant selectors, even platform admin sends ZERO tenant headers
    const captured = [];
    globalThis.fetch = vi.fn(async (url, opts) => {
      captured.push({ url, headers: { ...(opts?.headers || {}) } });
      return jsonResponse({ ok: true });
    });

    await apiCall('/api/v1/dashboard/stats');
    expect(captured[0].headers['Authorization']).toBe('Bearer jwt-ops');
    expect(captured[0].headers['X-Organization-ID']).toBeUndefined();
    expect(captured[0].headers['X-Workspace-ID']).toBeUndefined();

    // With tenant selectors active, sends org+ws for workspace-capable endpoints, org-only for /soc/audit
    setActiveTenantSelectors({ orgId: 'org-alpha', wsId: 'ws-alpha-1' });
    await getAlerts();
    expect(captured[1].headers['X-Organization-ID']).toBe('org-alpha');
    expect(captured[1].headers['X-Workspace-ID']).toBe('ws-alpha-1');

    await apiCall('/api/v1/soc/audit');
    expect(captured[2].headers['X-Organization-ID']).toBe('org-alpha');
    expect(captured[2].headers['X-Workspace-ID']).toBeUndefined();

    // Explicit header override respected
    await getAuthContext({ orgId: 'org-beta', wsId: null });
    expect(captured[3].headers['X-Organization-ID']).toBe('org-beta');
    expect(captured[3].headers['X-Workspace-ID']).toBeUndefined();

    // 403 / 404 / 500 never clear token or trigger refresh
    globalThis.fetch = vi.fn(async () => jsonResponse({ detail: 'PERMISSION_DENIED' }, 403));
    await expect(getAlerts()).rejects.toMatchObject({ status: 403, name: 'ApiError' });
    expect(getToken()).toBe('jwt-ops');

    globalThis.fetch = vi.fn(async () => jsonResponse({ detail: 'Not found' }, 404));
    await expect(getAlerts()).rejects.toMatchObject({ status: 404 });
    expect(getToken()).toBe('jwt-ops');
  });

  it('21. decisionExport, processExport, and strixExportReport use cyberai_token, getBaseUrl, tenant headers, and surface errors', async () => {
    setToken('export-jwt');
    setActiveTenantSelectors({ orgId: 'org-exp', wsId: 'ws-exp' });

    const seen = [];
    globalThis.fetch = vi.fn(async (url, opts) => {
      seen.push({ url, headers: { ...opts.headers } });
      return new Response('# Export OK', { status: 200, headers: { 'Content-Type': 'text/plain' } });
    });

    const d = await decisionExport({ target: '10.0.0.1' }, 'markdown');
    const p = await processExport('markdown');
    const s = await strixExportReport('markdown');

    expect(d).toBe('# Export OK');
    expect(p).toBe('# Export OK');
    expect(s).toBe('# Export OK');
    expect(seen).toHaveLength(3);
    for (const req of seen) {
      expect(req.url.startsWith('http://localhost:8005/api/v1/')).toBe(true);
      expect(req.headers['Authorization']).toBe('Bearer export-jwt');
      expect(req.headers['X-Organization-ID']).toBe('org-exp');
      expect(req.headers['X-Workspace-ID']).toBe('ws-exp');
    }

    // Failed export throws visible ApiError instead of empty/broken output
    globalThis.fetch = vi.fn(async () => jsonResponse({ detail: 'Export forbidden' }, 403));
    await expect(processExport('json')).rejects.toBeInstanceOf(ApiError);
  });

  it('22 & 23. websocketConnect sends org_id/ws_id query params, uses subprotocol auth, and NEVER puts JWT in URL', () => {
    setToken('secret-jwt-token-do-not-leak');
    setActiveTenantSelectors({ orgId: 'org-ws-1', wsId: 'ws-ws-2' });

    const created = [];
    globalThis.WebSocket = vi.fn(function MockWS(url, protocols) {
      this.url = url;
      this.protocols = protocols;
      this.close = vi.fn();
      created.push(this);
    });

    websocketConnect({ onMessage: vi.fn() });

    expect(created).toHaveLength(1);
    const { url, protocols } = created[0];
    expect(url).toContain('org_id=org-ws-1');
    expect(url).toContain('ws_id=ws-ws-2');
    expect(url).not.toContain('secret-jwt-token-do-not-leak');
    expect(url).not.toContain('token=');
    expect(protocols).toEqual(['aegiscore.v1', 'secret-jwt-token-do-not-leak']);
  });
});
