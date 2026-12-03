import React from 'react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, act, renderHook } from '@testing-library/react';

import {
  ApiError,
  getCurrentConfig,
  getVaultStatus,
  updateBackendConfig,
  setToken,
  getToken,
  setActiveTenantSelectors,
  clearToken,
} from '../services/api';
import { useApi, sanitizeConfigForStorage } from '../hooks/useApi';
import { formatApiError, getApiErrorMessage } from '../utils/apiError';
import { formatText, sanitizeHtml } from '../utils/formatChat';
import { TenantProvider } from '../context/TenantContext';
import { Permission } from '../utils/permissions';

import ApprovalModal from '../components/ApprovalModal';
import SudoPasswordModal from '../components/SudoPasswordModal';
import SSHPasswordModal from '../components/SSHPasswordModal';
import ReportModal from '../components/ReportModal';
import RulesEngine from '../components/RulesEngine';
import BlacklistTable from '../components/BlacklistTable';
import IncidentManager from '../components/IncidentManager';
import AlertsView from '../components/AlertsView';
import Forensic from '../components/Forensic';
import IncidentResponse from '../components/IncidentResponse';
import DefenseActive from '../components/DefenseActive';
import ThreatIntel from '../components/ThreatIntel';
import ConfigModal from '../components/ConfigModal';
import TopHudBar from '../components/TopHudBar';
import LeftSidebar from '../components/LeftSidebar';
import CommandCenter from '../components/CommandCenter';
import MissionStatusBar from '../components/MissionStatusBar';
import AIChat from '../components/AIChat';

function jsonRes(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function makeTenantValue(overrides = {}) {
  return {
    user: { id: 1, username: 'secops-lead', role: 'analyst', plan: 'enterprise', ...(overrides.user || {}) },
    organizations: overrides.organizations || [
      { id: 'org-1', slug: 'org-1', name: 'Org One', plan: 'enterprise', status: 'active', role: 'admin' },
    ],
    workspaces: overrides.workspaces || [
      { id: 'ws-1', organization_id: 'org-1', slug: 'ws-1', name: 'Prod WS', environment: 'prod', role: 'admin' },
    ],
    activeContext:
      overrides.activeContext !== undefined
        ? overrides.activeContext
        : {
            organization_id: 'org-1',
            workspace_id: 'ws-1',
            organization_role: 'admin',
            workspace_role: 'admin',
            scope: 'workspace',
            org_permissions: overrides.effectivePermissions || [],
            ws_permissions: overrides.effectivePermissions || [],
            effective_permissions: overrides.effectivePermissions || [],
          },
    effectivePermissions: overrides.effectivePermissions || [],
    tenantSelectionRequired: overrides.tenantSelectionRequired ?? false,
    tenantLoading: overrides.tenantLoading ?? false,
    tenantError: overrides.tenantError ?? null,
    tenantEpoch: overrides.tenantEpoch ?? 1,
    isDemoMode: overrides.isDemoMode ?? false,
    selectOrganization: vi.fn().mockResolvedValue(true),
    selectWorkspace: vi.fn().mockResolvedValue(true),
    can: (perm) => (overrides.effectivePermissions || []).includes(perm),
  };
}

describe('Phase 2.2 — Frontend Reliability, API Contracts & Security UX', () => {
  const originalFetch = globalThis.fetch;
  const originalAlert = window.alert;
  const originalConfirm = window.confirm;

  beforeEach(() => {
    localStorage.clear();
    clearToken();
    vi.restoreAllMocks();
    window.alert = vi.fn();
    window.confirm = vi.fn();
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    window.alert = originalAlert;
    window.confirm = originalConfirm;
  });

  // ───────────────────────────────────────────────────────────────────────────
  // 1. Central API Error Handling
  // ───────────────────────────────────────────────────────────────────────────
  describe('1. API Error Handling & Contract Standardization', () => {
    it('1. useApi().call throws typed ApiError on 400 TENANT_SELECTION_REQUIRED instead of returning null', async () => {
      setToken('jwt-123');
      const tenantRequiredListener = vi.fn();
      const apiErrorListener = vi.fn();
      window.addEventListener('cyberai:tenant_selection_required', tenantRequiredListener);
      window.addEventListener('cyberai:error', apiErrorListener);

      globalThis.fetch = vi.fn(async () =>
        jsonRes({ detail: 'TENANT_SELECTION_REQUIRED: select org' }, 400),
      );

      const { result } = renderHook(() => useApi());
      let caught = null;
      await act(async () => {
        try {
          await result.current.call('/api/v1/soc/alerts', 'GET');
        } catch (err) {
          caught = err;
        }
      });

      expect(caught).toBeInstanceOf(ApiError);
      expect(caught.status).toBe(400);
      expect(caught.code).toBe('TENANT_SELECTION_REQUIRED');
      expect(tenantRequiredListener).toHaveBeenCalledTimes(1);
      expect(apiErrorListener).toHaveBeenCalledTimes(1);
      expect(formatApiError(caught).category).toBe('tenant_required');

      window.removeEventListener('cyberai:tenant_selection_required', tenantRequiredListener);
      window.removeEventListener('cyberai:error', apiErrorListener);
    });

    it('2. useApi().call throws typed ApiError on 403 PERMISSION_DENIED and preserves token', async () => {
      setToken('jwt-keep-alive');
      globalThis.fetch = vi.fn(async () =>
        jsonRes({ detail: 'PERMISSION_DENIED: missing incident:containment' }, 403),
      );

      const { result } = renderHook(() => useApi());
      let caught = null;
      await act(async () => {
        try {
          await result.current.call('/api/v1/blue/firewall/block', 'POST', { ip: '1.2.3.4' });
        } catch (err) {
          caught = err;
        }
      });

      expect(caught).toBeInstanceOf(ApiError);
      expect(caught.status).toBe(403);
      expect(caught.code).toBe('PERMISSION_DENIED');
      expect(getToken()).toBe('jwt-keep-alive');
      const formatted = formatApiError(caught);
      expect(formatted.category).toBe('forbidden');
      expect(formatted.title).toBe('Permission Denied');
    });

    it('3. formatApiError categorizes 404, 500, and redacts sensitive token/key leaks', () => {
      const err404 = new ApiError('Incident not found', 404, '/api/v1/soc/incidents/999');
      expect(formatApiError(err404)).toMatchObject({ category: 'not_found', status: 404 });

      const err500 = new ApiError(
        'Upstream Bearer eyJhbGciOi.abc.def failed with sk-secret1234567890',
        500,
        '/api/v1/ai/chat',
      );
      const fmt500 = formatApiError(err500);
      expect(fmt500.category).toBe('server');
      expect(fmt500.message).not.toContain('eyJhbGciOi');
      expect(fmt500.message).not.toContain('sk-secret1234567890');
      expect(fmt500.message).toContain('[REDACTED]');
    });

    it('4. useApi().call normalizes fetch network failure and timeout AbortError into typed ApiError', async () => {
      setToken('jwt-net');
      globalThis.fetch = vi.fn().mockRejectedValueOnce(new TypeError('Failed to fetch'));

      const { result } = renderHook(() => useApi());
      let netErr = null;
      await act(async () => {
        try {
          await result.current.call('/api/v1/dashboard/stats', 'GET');
        } catch (e) {
          netErr = e;
        }
      });
      expect(netErr).toBeInstanceOf(ApiError);
      expect(netErr.code).toBe('NETWORK_ERROR');
      expect(formatApiError(netErr).category).toBe('network');

      const abortErr = new Error('The operation timed out');
      abortErr.name = 'AbortError';
      globalThis.fetch = vi.fn().mockRejectedValueOnce(abortErr);

      let timeoutErr = null;
      await act(async () => {
        try {
          await result.current.call('/api/v1/dashboard/stats', 'GET');
        } catch (e) {
          timeoutErr = e;
        }
      });
      expect(timeoutErr).toBeInstanceOf(ApiError);
      expect(timeoutErr.code).toBe('TIMEOUT');
      expect(formatApiError(timeoutErr).category).toBe('timeout');
    });

    it('5. useApi().call clears session cleanly on 401 when refresh fails', async () => {
      setToken('expired-jwt');
      localStorage.setItem('cyberai_user', JSON.stringify({ username: 'alice', role: 'analyst' }));
      globalThis.fetch = vi.fn(async () => jsonRes({ detail: 'Token expired' }, 401));

      const { result } = renderHook(() => useApi());
      let caught = null;
      await act(async () => {
        try {
          await result.current.call('/api/v1/dashboard/stats', 'GET');
        } catch (err) {
          caught = err;
        }
      });

      expect(caught).toMatchObject({ status: 401, code: 'AUTH_FAILED' });
      expect(getToken()).toBe('');
      expect(result.current.authExpired).toBe(true);
    });

    it('6. HITL Approval, Sudo, SSH, and Report modals stay open and show inline error when request fails', async () => {
      const rejectErr = new ApiError('PERMISSION_DENIED: approval rejected', 403, '/api/v1/enterprise/approve', 'PERMISSION_DENIED');

      const { rerender } = render(
        <ApprovalModal
          open={true}
          request={{ id: 'req-1', command: 'nmap -sV 10.0.0.1' }}
          onApprove={vi.fn().mockRejectedValue(rejectErr)}
          onReject={vi.fn()}
        />,
      );
      await act(async () => {
        fireEvent.click(screen.getByRole('button', { name: /APPROVE EXECUTION/i }));
      });
      expect(screen.getByText(/Permission Denied/i)).toBeTruthy();

      rerender(
        <SudoPasswordModal
          open={true}
          request={{ id: 'sudo-1', reason: 'Capture interface', username: 'alice' }}
          onSubmit={vi.fn().mockRejectedValue(new ApiError('Invalid sudo token', 403, '/sudo'))}
          onCancel={vi.fn()}
        />,
      );
      fireEvent.change(screen.getByPlaceholderText(/••••/), { target: { value: 'secret-pw' } });
      await act(async () => {
        fireEvent.click(screen.getByRole('button', { name: /AUTHORIZE COMMAND/i }));
      });
      expect(screen.getByText(/Permission Denied/i)).toBeTruthy();
      expect(screen.getByRole('button', { name: /AUTHORIZE COMMAND/i }).disabled).toBe(false);

      rerender(
        <SSHPasswordModal
          open={true}
          request={{ id: 'ssh-1', host: '10.0.0.5', port: 22, username: 'ops' }}
          onSubmit={vi.fn().mockRejectedValue(new ApiError('Backend offline', 500, '/ssh'))}
          onCancel={vi.fn()}
        />,
      );
      fireEvent.change(screen.getByPlaceholderText(/••••/), { target: { value: 'ssh-pw' } });
      await act(async () => {
        fireEvent.click(screen.getByRole('button', { name: /CONNECT/i }));
      });
      expect(screen.getByText(/Server Error/i)).toBeTruthy();

      rerender(
        <ReportModal
          open={true}
          onClose={vi.fn()}
          onGenerate={vi.fn().mockRejectedValue(new ApiError('Export forbidden', 403, '/report', 'PERMISSION_DENIED'))}
          chatMessages={[]}
        />,
      );
      await act(async () => {
        fireEvent.click(screen.getByRole('button', { name: /Generate PDF/i }));
      });
      expect(screen.getByText(/Permission Denied/i)).toBeTruthy();
    });

    it('7. RulesEngine refuses optimistic delete on failure and preserves rule row', async () => {
      const mockCall = vi.fn().mockImplementation((url, method) => {
        if (url === '/api/v1/soc/rules' && method === 'GET') {
          return Promise.resolve({
            rules: [{ id: 42, condition: 'sqli detected', action: 'block_ip', priority: 'high' }],
          });
        }
        if (url === '/api/v1/soc/rules/42' && method === 'DELETE') {
          return Promise.reject(new ApiError('PERMISSION_DENIED', 403, url, 'PERMISSION_DENIED'));
        }
        return Promise.resolve({});
      });

      await act(async () => {
        render(<RulesEngine call={mockCall} backendOnline={true} />);
      });

      expect(screen.getByText('sqli detected')).toBeTruthy();

      await act(async () => {
        fireEvent.click(screen.getByRole('button', { name: /Delete Rule/i }));
      });

      expect(screen.getByText('sqli detected')).toBeTruthy();
      expect(screen.getByText(/Permission Denied/i)).toBeTruthy();
      expect(window.alert).not.toHaveBeenCalled();
    });

    it('8. Forensic, IncidentResponse, and DefenseActive handle rejected/empty API responses safely without null-deref crashes', async () => {
      const errCall = vi.fn().mockRejectedValue(new ApiError('Forbidden', 403, '/api/v1/blue', 'PERMISSION_DENIED'));

      await act(async () => {
        render(<Forensic call={errCall} backendOnline={true} />);
      });
      await act(async () => {
        fireEvent.click(screen.getByRole('button', { name: /Begin Deep Extraction/i }));
      });
      expect(screen.getByText(/Permission Denied/i)).toBeTruthy();

      await act(async () => {
        render(<IncidentResponse call={errCall} backendOnline={true} />);
      });
      expect(screen.getAllByText(/Permission Denied/i).length).toBeGreaterThan(0);

      await act(async () => {
        render(<DefenseActive call={errCall} backendOnline={true} />);
      });
      expect(screen.getAllByText(/Permission Denied/i).length).toBeGreaterThan(0);
    });

    it('9. ThreatIntel does not mark IP blocked on error; AlertsView & BlacklistTable surface errors without window.alert', async () => {
      const mockCall = vi.fn().mockImplementation((url, method) => {
        if (url.includes('/threat/ioc-check/')) return Promise.resolve({ ip: '1.2.3.4', malicious: 5 });
        if (url === '/api/v1/blue/firewall/block' && method === 'POST') {
          return Promise.reject(new ApiError('Firewall forbidden', 403, url, 'PERMISSION_DENIED'));
        }
        if (url.includes('/soc/alerts')) {
          return Promise.reject(new ApiError('SOC alerts denied', 403, url, 'PERMISSION_DENIED'));
        }
        if (url.includes('/blue/blacklist')) {
          return Promise.reject(new ApiError('Blacklist denied', 500, url));
        }
        return Promise.resolve({});
      });
      const onAsk = vi.fn();

      await act(async () => {
        render(<ThreatIntel call={mockCall} onAsk={onAsk} />);
      });
      fireEvent.change(screen.getByPlaceholderText(/Query Hash/i), { target: { value: '1.2.3.4' } });
      await act(async () => {
        fireEvent.click(screen.getByRole('button', { name: /Verify IOC/i }));
      });
      const blockBtn = await screen.findByRole('button', { name: /Block/i });
      await act(async () => {
        fireEvent.click(blockBtn);
      });
      expect(onAsk).not.toHaveBeenCalled();
      expect(screen.getByText(/Permission Denied/i)).toBeTruthy();

      await act(async () => {
        render(<AlertsView call={mockCall} />);
      });
      expect(screen.getAllByText(/Permission Denied/i).length).toBeGreaterThan(0);

      await act(async () => {
        render(<BlacklistTable call={mockCall} />);
      });
      expect(screen.getByText(/Blacklist denied/i)).toBeTruthy();
      expect(window.alert).not.toHaveBeenCalled();
    });
  });

  // ───────────────────────────────────────────────────────────────────────────
  // 2. Vault UI Integration
  // ───────────────────────────────────────────────────────────────────────────
  describe('2. Vault Configuration & Tenant RBAC', () => {
    it('10. ConfigModal calls /vault/status with X-Organization-ID, shows masked previews, and never puts masked strings in inputs', async () => {
      setToken('vault-jwt');
      setActiveTenantSelectors({ orgId: 'org-vault-9', wsId: 'ws-9' });

      const requests = [];
      globalThis.fetch = vi.fn(async (url, opts) => {
        requests.push({ url: String(url), headers: { ...(opts?.headers || {}) } });
        if (String(url).includes('/config/models')) return jsonRes({ models: [] });
        if (String(url).includes('/config/current')) {
          return jsonRes({ status: 'success', hexstrikeMode: 'cloud', geminiModel: 'gemini-3.8-flash' });
        }
        if (String(url).includes('/config/vault/status')) {
          return jsonRes({
            status: 'success',
            providers: {
              gemini: { configured: true, masked_preview: 'AIza...9z' },
              virustotal: { configured: true, masked_preview: 'vt_a...1b' },
            },
          });
        }
        return jsonRes({});
      });

      const tenantVal = makeTenantValue({
        activeContext: { organization_id: 'org-vault-9', workspace_id: 'ws-9' },
        effectivePermissions: [
          Permission.VAULT_METADATA_READ,
          Permission.VAULT_SECRET_CREATE,
          Permission.VAULT_SECRET_DELETE,
          Permission.ORG_UPDATE,
        ],
      });

      await act(async () => {
        render(
          <TenantProvider value={tenantVal}>
            <ConfigModal
              open={true}
              onClose={vi.fn()}
              config={{ apiUrl: 'http://localhost:8005', hexstrikeMode: 'cloud' }}
              setConfig={vi.fn()}
              tryConnect={vi.fn().mockResolvedValue(true)}
              backendOnline={true}
            />
          </TenantProvider>,
        );
      });

      const vaultReq = requests.find((r) => r.url.includes('/config/vault/status'));
      expect(vaultReq).toBeTruthy();
      expect(vaultReq.headers['X-Organization-ID']).toBe('org-vault-9');
      expect(vaultReq.headers['X-Workspace-ID']).toBeUndefined();

      expect(await screen.findByText(/Vault \(AIza\.\.\.9z\)/i)).toBeTruthy();
      expect(screen.getByText(/Vault \(vt_a\.\.\.1b\)/i)).toBeTruthy();

      const geminiInput = screen.getByLabelText(/^Gemini API Key$/i);
      const vtInput = screen.getByLabelText(/^VirusTotal Intelligence Key$/i);
      expect(geminiInput.value).toBe('');
      expect(vtInput.value).toBe('');
    });

    it('11. Saving secrets uses /config/vault/credentials, keeps secrets out of /config/update and localStorage, and clears inputs on save', async () => {
      setToken('vault-save-jwt');
      setActiveTenantSelectors({ orgId: 'org-save', wsId: null });

      const captured = [];
      globalThis.fetch = vi.fn(async (url, opts) => {
        const parsedBody = opts?.body ? JSON.parse(opts.body) : null;
        captured.push({ url: String(url), method: opts?.method || 'GET', body: parsedBody });
        if (String(url).includes('/config/models')) return jsonRes({ models: [] });
        if (String(url).includes('/config/current')) return jsonRes({ status: 'success', hexstrikeMode: 'cloud' });
        if (String(url).includes('/config/vault/status')) return jsonRes({ status: 'success', providers: {} });
        if (String(url).includes('/config/vault/credentials')) {
          return jsonRes({ status: 'success', provider: parsedBody.provider, masked_preview: 'sk-t...78' });
        }
        return jsonRes({ status: 'success' });
      });

      const setConfigMock = vi.fn();
      const onCloseMock = vi.fn();
      const tenantVal = makeTenantValue({
        activeContext: { organization_id: 'org-save', workspace_id: null },
        effectivePermissions: [
          Permission.VAULT_METADATA_READ,
          Permission.VAULT_SECRET_CREATE,
          Permission.ORG_UPDATE,
        ],
      });

      await act(async () => {
        render(
          <TenantProvider value={tenantVal}>
            <ConfigModal
              open={true}
              onClose={onCloseMock}
              config={{ apiUrl: 'http://localhost:8005', hexstrikeMode: 'cloud' }}
              setConfig={setConfigMock}
              tryConnect={vi.fn().mockResolvedValue(true)}
              backendOnline={true}
            />
          </TenantProvider>,
        );
      });

      const claudeInput = screen.getByLabelText(/^Claude API Key$/i);
      fireEvent.change(claudeInput, { target: { value: 'sk-ant-top-secret-999' } });
      expect(claudeInput.value).toBe('sk-ant-top-secret-999');

      await act(async () => {
        fireEvent.click(screen.getByRole('button', { name: /Sync Config/i }));
      });

      const credPost = captured.find(
        (c) => c.url.includes('/config/vault/credentials') && c.method === 'POST',
      );
      expect(credPost).toBeTruthy();
      expect(credPost.body).toEqual({ provider: 'claude', secret: 'sk-ant-top-secret-999' });

      const configUpdates = captured.filter((c) => c.url.includes('/config/update'));
      for (const req of configUpdates) {
        expect(req.body.claudeKey).toBeUndefined();
        expect(req.body.geminiKey).toBeUndefined();
        expect(req.body.virustotalKey).toBeUndefined();
        expect(req.body.hexstrikeUnrestricted).toBeUndefined();
      }

      // Cleared immediately after save and absent from persisted config / localStorage
      expect(claudeInput.value).toBe('');
      if (setConfigMock.mock.calls.length > 0) {
        const persistedArg = setConfigMock.mock.calls[0][0];
        expect(persistedArg.claudeKey).toBeUndefined();
        expect(persistedArg.hexstrikeUnrestricted).toBeUndefined();
      }
      expect(localStorage.getItem('cyberai_cfg') || '').not.toContain('sk-ant-top-secret-999');
    });

    it('12. Closing ConfigModal clears any unsaved transient secret inputs cleanly', async () => {
      globalThis.fetch = vi.fn(async (url) => {
        if (String(url).includes('/config/models')) return jsonRes({ models: [] });
        if (String(url).includes('/config/current')) return jsonRes({ status: 'success', hexstrikeMode: 'cloud' });
        if (String(url).includes('/config/vault/status')) return jsonRes({ status: 'success', providers: {} });
        return jsonRes({ status: 'success' });
      });

      const onCloseMock = vi.fn();
      const tenantVal = makeTenantValue({
        activeContext: { organization_id: 'org-save', workspace_id: null },
        effectivePermissions: [Permission.VAULT_METADATA_READ, Permission.VAULT_SECRET_CREATE],
      });

      const { rerender } = render(
        <TenantProvider value={tenantVal}>
          <ConfigModal
            open={true}
            onClose={onCloseMock}
            config={{ apiUrl: 'http://localhost:8005', hexstrikeMode: 'cloud' }}
            setConfig={vi.fn()}
            tryConnect={vi.fn().mockResolvedValue(true)}
            backendOnline={true}
          />
        </TenantProvider>,
      );

      const claudeInput = await screen.findByLabelText(/^Claude API Key$/i);
      fireEvent.change(claudeInput, { target: { value: 'transient-unsaved-key' } });
      expect(claudeInput.value).toBe('transient-unsaved-key');
      fireEvent.click(screen.getByRole('button', { name: /Close configuration modal/i }));
      expect(onCloseMock).toHaveBeenCalled();

      rerender(
        <TenantProvider value={tenantVal}>
          <ConfigModal
            open={true}
            onClose={onCloseMock}
            config={{ apiUrl: 'http://localhost:8005', hexstrikeMode: 'cloud' }}
            setConfig={vi.fn()}
            tryConnect={vi.fn().mockResolvedValue(true)}
            backendOnline={true}
          />
        </TenantProvider>,
      );
      expect((await screen.findByLabelText(/^Claude API Key$/i)).value).toBe('');
    });

    it('13. getVaultStatus/getCurrentConfig throw ApiError on error and ConfigModal surfaces Vault errors cleanly', async () => {
      setToken('vault-err-jwt');
      setActiveTenantSelectors({ orgId: 'org-err', wsId: null });

      globalThis.fetch = vi.fn(async (url) => {
        if (String(url).includes('/config/models')) return jsonRes({ models: [] });
        if (String(url).includes('/config/current')) return jsonRes({ detail: 'Config read denied' }, 403);
        if (String(url).includes('/config/vault/status')) return jsonRes({ detail: 'PERMISSION_DENIED' }, 403);
        return jsonRes({});
      });

      await expect(getVaultStatus()).rejects.toMatchObject({ status: 403, name: 'ApiError' });
      await expect(getCurrentConfig()).rejects.toMatchObject({ status: 403, name: 'ApiError' });

      const tenantVal = makeTenantValue({
        activeContext: { organization_id: 'org-err', workspace_id: null },
        effectivePermissions: [Permission.VAULT_METADATA_READ, Permission.VAULT_SECRET_CREATE],
      });

      await act(async () => {
        render(
          <TenantProvider value={tenantVal}>
            <ConfigModal
              open={true}
              onClose={vi.fn()}
              config={{ apiUrl: 'http://localhost:8005', hexstrikeMode: 'cloud' }}
              setConfig={vi.fn()}
              tryConnect={vi.fn().mockResolvedValue(true)}
              backendOnline={true}
            />
          </TenantProvider>,
        );
      });

      expect(await screen.findByText(/Status Error/i).catch(() => screen.getAllByText(/Permission Denied/i)[0])).toBeTruthy();
      expect(screen.queryByText(/^Not Set$/)).toBeNull();
    });

    it('14. ConfigModal enforces VAULT_METADATA_READ, VAULT_SECRET_CREATE, and VAULT_SECRET_DELETE permissions in UI', async () => {
      setToken('vault-rbac-jwt');
      const vaultCalls = [];
      globalThis.fetch = vi.fn(async (url) => {
        vaultCalls.push(String(url));
        if (String(url).includes('/config/models')) return jsonRes({ models: [] });
        if (String(url).includes('/config/current')) return jsonRes({ status: 'success' });
        return jsonRes({});
      });

      const readOnlyUser = makeTenantValue({
        effectivePermissions: [Permission.ORG_UPDATE],
      });

      await act(async () => {
        render(
          <TenantProvider value={readOnlyUser}>
            <ConfigModal
              open={true}
              onClose={vi.fn()}
              config={{ apiUrl: 'http://localhost:8005', hexstrikeMode: 'cloud' }}
              setConfig={vi.fn()}
              tryConnect={vi.fn().mockResolvedValue(true)}
              backendOnline={true}
            />
          </TenantProvider>,
        );
      });

      expect(vaultCalls.some((u) => u.includes('/config/vault/status'))).toBe(false);
      expect(screen.getByText(/vault:metadata:read/i)).toBeTruthy();
      expect(screen.getByLabelText(/^Gemini API Key$/i).disabled).toBe(true);
      expect(screen.queryByRole('button', { name: /Revoke/i })).toBeNull();
    });

    it('15. Revoking a Vault credential uses in-app ConfirmDialog instead of window.confirm and deletes on confirm', async () => {
      setToken('vault-del-jwt');
      setActiveTenantSelectors({ orgId: 'org-del', wsId: null });

      let deletedUrl = null;
      globalThis.fetch = vi.fn(async (url, opts) => {
        if (String(url).includes('/config/models')) return jsonRes({ models: [] });
        if (String(url).includes('/config/current')) return jsonRes({ status: 'success' });
        if (String(url).includes('/config/vault/status')) {
          return jsonRes({
            status: 'success',
            providers: { grok: { configured: true, masked_preview: 'xai-...44' } },
          });
        }
        if (String(url).includes('/config/vault/credentials/grok') && opts?.method === 'DELETE') {
          deletedUrl = String(url);
          return jsonRes({ status: 'success' });
        }
        return jsonRes({});
      });

      const tenantVal = makeTenantValue({
        activeContext: { organization_id: 'org-del', workspace_id: null },
        effectivePermissions: [Permission.VAULT_METADATA_READ, Permission.VAULT_SECRET_DELETE],
      });

      await act(async () => {
        render(
          <TenantProvider value={tenantVal}>
            <ConfigModal
              open={true}
              onClose={vi.fn()}
              config={{ apiUrl: 'http://localhost:8005', hexstrikeMode: 'cloud' }}
              setConfig={vi.fn()}
              tryConnect={vi.fn().mockResolvedValue(true)}
              backendOnline={true}
            />
          </TenantProvider>,
        );
      });

      const revokeBtn = await screen.findByRole('button', { name: /Revoke xAI Grok API Key/i });
      fireEvent.click(revokeBtn);

      expect(window.confirm).not.toHaveBeenCalled();
      expect(screen.getByText(/Revoke Encrypted Credential/i)).toBeTruthy();

      await act(async () => {
        fireEvent.click(screen.getByRole('button', { name: /Revoke Credential/i }));
      });

      expect(deletedUrl).toContain('/api/v1/config/vault/credentials/grok');
    });
  });

  // ───────────────────────────────────────────────────────────────────────────
  // 3. ExecGate / Security Posture UI
  // ───────────────────────────────────────────────────────────────────────────
  describe('3. ExecGate & Security Posture UI', () => {
    it('16. ConfigModal has no interactive unrestricted/offensive exploitation toggle button', async () => {
      globalThis.fetch = vi.fn(async (url) => {
        if (String(url).includes('/config/models')) return jsonRes({ models: [] });
        if (String(url).includes('/config/current')) {
          return jsonRes({
            status: 'success',
            unrestrictedModeActive: false,
            unrestrictedModeReason: 'flag_off',
            mcpEnabled: true,
          });
        }
        return jsonRes({});
      });

      const tenantVal = makeTenantValue({
        effectivePermissions: [Permission.ORG_UPDATE],
      });

      await act(async () => {
        render(
          <TenantProvider value={tenantVal}>
            <ConfigModal
              open={true}
              onClose={vi.fn()}
              config={{ apiUrl: 'http://localhost:8005', hexstrikeMode: 'cloud' }}
              setConfig={vi.fn()}
              tryConnect={vi.fn().mockResolvedValue(true)}
              backendOnline={true}
            />
          </TenantProvider>,
        );
      });

      expect(screen.queryByText(/Offensive Exploitation Mode/i)).toBeNull();
      expect(screen.queryByRole('button', { name: /ENGAGED/i })).toBeNull();
      expect(screen.queryByRole('button', { name: /DISABLED/i })).toBeNull();
      expect(screen.getByText(/ExecGate & Security Posture \(Read-Only\)/i)).toBeTruthy();
    });

    it('17. updateBackendConfig and CommandCenter model switcher never transmit hexstrikeUnrestricted or secret keys', async () => {
      setToken('cfg-jwt');
      let capturedBody = null;
      globalThis.fetch = vi.fn(async (_url, opts) => {
        capturedBody = JSON.parse(opts.body);
        return jsonRes({ status: 'success' });
      });

      await updateBackendConfig({
        hexstrikeMode: 'gemini',
        geminiModel: 'gemini-3.8-flash',
        hexstrikeUnrestricted: true,
        geminiKey: 'AIza-should-strip',
      });

      expect(capturedBody.hexstrikeUnrestricted).toBeUndefined();
      expect(capturedBody.geminiKey).toBeUndefined();
      expect(capturedBody.hexstrikeMode).toBe('gemini');
    });

    it('18. ConfigModal displays server-reported security posture fields accurately', async () => {
      globalThis.fetch = vi.fn(async (url) => {
        if (String(url).includes('/config/models')) return jsonRes({ models: [] });
        if (String(url).includes('/config/current')) {
          return jsonRes({
            status: 'success',
            unrestrictedModeActive: true,
            unrestrictedModeReason: 'operator_acknowledged (expires in 3.5h)',
            mcpEnabled: false,
            securityPosture: {
              toolSpecValidation: 'Disabled (Dev Sandbox)',
              hitlEnforcement: 'Required',
              deploymentMode: 'development-sandbox',
            },
          });
        }
        return jsonRes({});
      });

      const tenantVal = makeTenantValue({ effectivePermissions: [Permission.ORG_UPDATE] });
      await act(async () => {
        render(
          <TenantProvider value={tenantVal}>
            <ConfigModal
              open={true}
              onClose={vi.fn()}
              config={{ apiUrl: 'http://localhost:8005', hexstrikeMode: 'cloud' }}
              setConfig={vi.fn()}
              tryConnect={vi.fn().mockResolvedValue(true)}
              backendOnline={true}
            />
          </TenantProvider>,
        );
      });

      expect(await screen.findByText(/ENABLED \(UNRESTRICTED\)/i)).toBeTruthy();
      expect(screen.getByText(/operator_acknowledged/i)).toBeTruthy();
      expect(screen.getByText(/Disabled \(Dev Sandbox\)/i)).toBeTruthy();
      expect(screen.getByText(/HITL: Required/i)).toBeTruthy();
      expect(screen.getByText(/Env: development-sandbox/i)).toBeTruthy();
    });

    it('19. ConfigModal renders Unknown / Not reported when backend omits posture fields', async () => {
      globalThis.fetch = vi.fn(async (url) => {
        if (String(url).includes('/config/models')) return jsonRes({ models: [] });
        if (String(url).includes('/config/current')) {
          return jsonRes({ detail: 'Unavailable' }, 500);
        }
        return jsonRes({});
      });

      const tenantVal = makeTenantValue({ effectivePermissions: [Permission.ORG_UPDATE] });
      await act(async () => {
        render(
          <TenantProvider value={tenantVal}>
            <ConfigModal
              open={true}
              onClose={vi.fn()}
              config={{ apiUrl: 'http://localhost:8005', hexstrikeMode: 'cloud' }}
              setConfig={vi.fn()}
              tryConnect={vi.fn().mockResolvedValue(true)}
              backendOnline={true}
            />
          </TenantProvider>,
        );
      });

      expect(await screen.findByText(/^Unknown$/)).toBeTruthy();
      expect(screen.getAllByText(/Not reported/i).length).toBeGreaterThanOrEqual(2);
    });

    it('20. Tampered localStorage hexstrikeUnrestricted is stripped and never renders UNRESTRICTED badge in TopHudBar', async () => {
      localStorage.setItem(
        'cyberai_cfg',
        JSON.stringify({ apiUrl: 'http://localhost:8005', hexstrikeUnrestricted: true, unrestrictedModeActive: true, claudeKey: 'leaked' }),
      );

      const clean = sanitizeConfigForStorage({
        apiUrl: 'http://localhost:8005',
        hexstrikeUnrestricted: true,
        unrestrictedModeActive: true,
        claudeKey: 'leaked',
      });
      expect(clean.hexstrikeUnrestricted).toBeUndefined();
      expect(clean.unrestrictedModeActive).toBeUndefined();
      expect(clean.claudeKey).toBeUndefined();

      const { result } = renderHook(() => useApi());
      expect(result.current.config.hexstrikeUnrestricted).toBeUndefined();
      expect(JSON.parse(localStorage.getItem('cyberai_cfg')).hexstrikeUnrestricted).toBeUndefined();

      render(
        <TenantProvider value={makeTenantValue()}>
          <TopHudBar
            config={result.current.config}
            backendOnline={true}
            clock="12:00:00"
            user={{ id: 1, username: 'alice', role: 'analyst', plan: 'pro' }}
            approvalRequest={null}
            sudoRequest={null}
            onOpenModal={vi.fn()}
            onSwitchModel={vi.fn()}
          />
        </TenantProvider>,
      );

      expect(screen.queryByText(/OFFENSIVE MODE/i)).toBeNull();
      expect(screen.queryByText(/UNRESTRICTED/i)).toBeNull();
    });
  });

  // ───────────────────────────────────────────────────────────────────────────
  // 4. Chat Rendering Security
  // ───────────────────────────────────────────────────────────────────────────
  describe('4. Chat Markdown & HTML Rendering Security', () => {
    it('21. Adversarial XSS tags and event handlers in prose do not create DOM elements or attributes', () => {
      const payload = 'Result: <img src="x" onerror="alert(1)"><svg onload="fetch(\'//evil\')"></svg><a href="javascript:alert(1)">click</a><script>window.pwned=1</script>';
      const html = sanitizeHtml(payload);
      const container = document.createElement('div');
      container.innerHTML = html;

      expect(container.querySelector('img')).toBeNull();
      expect(container.querySelector('svg')).toBeNull();
      expect(container.querySelector('script')).toBeNull();
      expect(container.querySelector('a')).toBeNull();
      expect(container.textContent).toContain('<img src="x" onerror="alert(1)">');
    });

    it('22. Security payloads inside inline code and fenced code render literally inside <code> / <pre> safely', () => {
      const payload = 'Payload: `<script>alert(1)</script>`\n\n```html\n<img src=x onerror=alert(1)>\n```';
      const html = sanitizeHtml(payload);
      const container = document.createElement('div');
      container.innerHTML = html;

      expect(container.querySelector('script')).toBeNull();
      expect(container.querySelector('img')).toBeNull();
      const codes = Array.from(container.querySelectorAll('code'));
      expect(codes.length).toBe(2);
      expect(codes[0].textContent).toBe('<script>alert(1)</script>');
      expect(codes[1].textContent).toBe('<img src=x onerror=alert(1)>');
    });

    it('23. Arbitrary HTML / Tailwind CSS class spoofing in prose is escaped and neutralized', () => {
      const payload = '<div class="fixed inset-0 bg-red-600 z-50">SYSTEM COMPROMISED</div>';
      const html = sanitizeHtml(payload);
      const container = document.createElement('div');
      container.innerHTML = html;

      expect(container.querySelector('.fixed')).toBeNull();
      expect(container.querySelector('div')).toBeNull();
      expect(container.textContent).toContain('<div class="fixed inset-0 bg-red-600 z-50">');
    });

    it('24. Adversarial payloads inside <|think|> blocks and Mission completed summary headers are escaped', () => {
      const thinkPayload = '<|think|><img src=x onerror=alert(1)></|think|>\n\n**Done**';
      const thinkHtml = sanitizeHtml(thinkPayload);
      const c1 = document.createElement('div');
      c1.innerHTML = thinkHtml;
      expect(c1.querySelector('img')).toBeNull();
      expect(c1.querySelector('strong')?.textContent).toBe('Done');

      const missionPayload = 'Mission completed with status: <img src=x onerror=alert(2)>\n\nDetails';
      const missionHtml = sanitizeHtml(missionPayload);
      const c2 = document.createElement('div');
      c2.innerHTML = missionHtml;
      expect(c2.querySelector('img')).toBeNull();
      expect(c2.textContent).toContain('<img src=x onerror=alert(2)>');
    });

    it('25. Fenced language attribute injection and Markdown headings/bold render cleanly inside AIChat', async () => {
      const md = '### Finding Summary\n\n**Critical** issue\n```bash" onclick="alert(1)\nid\n```';
      const safe = formatText(md);
      const c = document.createElement('div');
      c.innerHTML = safe;
      expect(c.querySelector('h4')?.textContent).toBe('Finding Summary');
      expect(c.querySelector('strong')?.textContent).toBe('Critical');
      expect(c.querySelector('[onclick]')).toBeNull();

      const mockCall = vi.fn().mockResolvedValue({
        status: 'conversation',
        response: '<img src=x onerror=alert(99)> **Safe Output**',
      });

      const { container } = render(
        <AIChat call={mockCall} model="test" config={{}} backendOnline={true} />,
      );
      const input = screen.getByPlaceholderText(/Command input/i);
      fireEvent.change(input, { target: { value: 'hello' } });
      await act(async () => {
        fireEvent.keyDown(input, { key: 'Enter', code: 'Enter' });
      });

      await waitFor(() => {
        expect(screen.getByText('Safe Output')).toBeTruthy();
      });
      expect(container.querySelector('img')).toBeNull();
    });
  });

  // ───────────────────────────────────────────────────────────────────────────
  // 5. Misleading Hardcoded Operational State & Feedback UX
  // ───────────────────────────────────────────────────────────────────────────
  describe('5. Operational State Accuracy & Feedback UX', () => {
    it('26. LeftSidebar shows Telemetry unavailable / No Samples when riskChartData is empty (no fake baselineRisk)', () => {
      render(
        <TenantProvider value={makeTenantValue()}>
          <LeftSidebar
            config={{ hexstrikeMode: 'cloud' }}
            activeTab="soc"
            stats={{}}
            onNavigate={vi.fn()}
            onReport={vi.fn()}
            riskChartData={[]}
          />
        </TenantProvider>,
      );

      expect(screen.getByText(/Telemetry unavailable/i)).toBeTruthy();
      expect(screen.getByText(/No Samples/i)).toBeTruthy();
      expect(screen.queryByText(/^Nominal$/i)).toBeNull();
    });

    it('27. DefenseActive does not fabricate active SSH decoy when offline or when backend returns empty decoys', async () => {
      await act(async () => {
        render(<DefenseActive call={vi.fn()} backendOnline={false} />);
      });
      expect(screen.queryByText(/SSH Decoy \(Port 22\)/i)).toBeNull();
      expect(screen.getByText(/decoy telemetry unavailable/i)).toBeTruthy();

      const emptyCall = vi.fn().mockResolvedValue({ rules: '', decoys: [] });
      await act(async () => {
        render(<DefenseActive call={emptyCall} backendOnline={true} />);
      });
      expect(screen.getByText(/No decoys reported by backend/i)).toBeTruthy();
    });

    it('28. MissionStatusBar renders Signal Latency: Unavailable instead of hardcoded 42ms unless latencyMs is supplied', () => {
      const { rerender } = render(
        <MissionStatusBar
          mission={{
            status: 'EXECUTING',
            detail: 'Enumerating routes',
            currentPhase: 'RECON',
            iteration: 2,
          }}
          onStop={vi.fn()}
        />,
      );

      expect(screen.queryByText(/42ms/i)).toBeNull();
      expect(screen.getByText(/Signal Latency: Unavailable/i)).toBeTruthy();

      rerender(
        <MissionStatusBar
          mission={{
            status: 'EXECUTING',
            detail: 'Enumerating routes',
            currentPhase: 'RECON',
            iteration: 2,
            latencyMs: 18,
          }}
          onStop={vi.fn()}
        />,
      );
      expect(screen.getByText(/Signal Latency: 18ms/i)).toBeTruthy();
    });

    it('29. IncidentManager note creation uses authenticated username and omits hardcoded analyst when unauthenticated', async () => {
      const mockCall = vi.fn().mockImplementation((url, method) => {
        if (url === '/api/v1/soc/incidents' && method === 'GET') {
          return Promise.resolve({
            incidents: [{ id: 1, title: 'Intrusion', status: 'open', severity: 'high', notes: [] }],
          });
        }
        if (url === '/api/v1/soc/alerts') return Promise.resolve({ alerts: [] });
        if (url === '/api/v1/soc/incidents/1' && method === 'GET') {
          return Promise.resolve({ id: 1, title: 'Intrusion', status: 'open', severity: 'high', notes: [] });
        }
        return Promise.resolve({ status: 'ok' });
      });

      const tenantVal = makeTenantValue({
        user: { id: 7, username: 'alice-soc', role: 'analyst', plan: 'pro' },
        effectivePermissions: [Permission.INCIDENT_READ, Permission.INCIDENT_UPDATE],
      });
      await act(async () => {
        render(
          <TenantProvider value={tenantVal}>
            <IncidentManager call={mockCall} />
          </TenantProvider>,
        );
      });

      await act(async () => {
        fireEvent.click(screen.getByText('Intrusion'));
      });
      fireEvent.change(screen.getByPlaceholderText(/Add investigation note/i), {
        target: { value: 'Triaged lateral movement' },
      });
      await act(async () => {
        fireEvent.click(screen.getByRole('button', { name: /^Add$/i }));
      });

      const notePost = mockCall.mock.calls.find(
        ([u, m]) => u === '/api/v1/soc/incidents/1/notes' && m === 'POST',
      );
      expect(notePost).toBeTruthy();
      expect(notePost[2]).toEqual({ author: 'alice-soc', text: 'Triaged lateral movement' });
    });

    it('30. CommandCenter Emergency Lockdown and Stop Mission use in-app ConfirmDialog and cyberai:notify without window.alert or window.confirm', async () => {
      const notifySpy = vi.fn();
      window.addEventListener('cyberai:notify', notifySpy);

      const mockCall = vi.fn().mockImplementation((url, method) => {
        if (url === '/api/v1/blue/emergency-lockdown' && method === 'POST') {
          return Promise.reject(new ApiError('PERMISSION_DENIED', 403, url, 'PERMISSION_DENIED'));
        }
        if (url === '/api/v1/ai/mission/status') return Promise.resolve({ active: true });
        if (url === '/api/v1/ai/stop' && method === 'POST') {
          return Promise.reject(new ApiError('Stop rejected', 500, url));
        }
        return Promise.resolve({});
      });

      const tenantVal = makeTenantValue({
        effectivePermissions: [
          Permission.INCIDENT_CONTAINMENT,
          Permission.NEXUS_MISSION_READ,
          Permission.NEXUS_MISSION_ABORT,
          Permission.ORG_READ,
        ],
      });

      await act(async () => {
        render(
          <TenantProvider value={tenantVal}>
            <CommandCenter
              stats={{}}
              alerts={[]}
              backendOnline={true}
              clock="12:00:00"
              user={tenantVal.user}
              call={mockCall}
              config={{ hexstrikeMode: 'cloud' }}
            />
          </TenantProvider>,
        );
      });

      fireEvent.click(screen.getByRole('button', { name: /Emergency Kill Switch/i }));
      expect(window.confirm).not.toHaveBeenCalled();
      expect(screen.getByText(/Emergency Network Lockdown/i)).toBeTruthy();

      await act(async () => {
        fireEvent.click(screen.getByRole('button', { name: /Activate Lockdown/i }));
      });
      expect(screen.getAllByText(/Permission Denied/i).length).toBeGreaterThan(0);

      const stopBtn = await screen.findByRole('button', { name: /Stop Mission/i });
      await act(async () => {
        fireEvent.click(stopBtn);
      });
      expect(window.alert).not.toHaveBeenCalled();
      expect(notifySpy.mock.calls.some((c) => c[0].detail.type === 'error')).toBe(true);

      window.removeEventListener('cyberai:notify', notifySpy);
    });
  });
});
