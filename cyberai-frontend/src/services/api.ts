import type { AuthContextResponse, TenantSelectors } from '../types/tenant';

/**
 * NOTE ON TOKEN STORAGE & XSS:
 * Access tokens are currently persisted in `localStorage` (`cyberai_token`) to match
 * the backend Bearer JWT contract. Because `localStorage` is readable by any script
 * running in the origin, strict XSS hygiene (no unescaped HTML sinks) is mandatory.
 * Future hardening should migrate tokens to `HttpOnly; Secure; SameSite=Lax` cookies
 * paired with backend CSRF protection once server-side cookie auth is implemented.
 */
const TOKEN_KEY = 'cyberai_token';
const USER_KEY = 'cyberai_user';
const API_PREFIX = '/api/v1';

export class ApiError extends Error {
  status: number;
  detail: string;
  code?: string;
  endpoint: string;
  details?: Record<string, any>;

  constructor(
    message: string,
    status: number,
    endpoint: string,
    code?: string,
    details?: Record<string, any>,
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.detail = message;
    this.code = code;
    this.endpoint = endpoint;
    this.details = details;
  }
}

let _activeTenantSelectors: TenantSelectors = { orgId: null, wsId: null };

export function setActiveTenantSelectors(next: TenantSelectors): void {
  _activeTenantSelectors = {
    orgId: next.orgId && next.orgId.trim() ? next.orgId.trim() : null,
    wsId: next.wsId && next.wsId.trim() ? next.wsId.trim() : null,
  };
}

export function getActiveTenantSelectors(): TenantSelectors {
  return { ..._activeTenantSelectors };
}

export function clearActiveTenantSelectors(): void {
  _activeTenantSelectors = { orgId: null, wsId: null };
}

interface LoginResponse {
  access_token: string;
  token_type: string;
  role: string;
  plan: string;
}

interface StoredUserInfo {
  username?: string;
  role: string;
  plan: string;
  email?: string;
}

interface ConfigPayload {
  geminiModel?: string;
  redisHost?: string;
  redisPort?: number;
  model?: string;
  hexstrikeMode?: string;
  ollamaModel?: string;
  grokModel?: string;
  mcpEnabled?: boolean;
  hexstrikePrimaryModel?: string;
}

export interface OpenRouterModel {
  id: string;
  name: string;
  free: boolean;
  pricing: Record<string, number>;
  context_length: number;
}

export async function fetchModels(): Promise<OpenRouterModel[]> {
  try {
    const data = await authFetch(`${API_PREFIX}/config/models`);
    return data.models || [];
  } catch {
    return [];
  }
}

type WSCallback = (data: any) => void;
type WSErrorCallback = (error: Event) => void;

export function getBaseUrl(): string {
  try {
    const saved = localStorage.getItem('cyberai_cfg');
    if (saved) {
      const cfg = JSON.parse(saved);
      if (cfg.apiUrl) return cfg.apiUrl;
    }
  } catch { /* ignore */ }
  if (typeof window !== 'undefined' && window.location && window.location.origin) {
    if (window.location.port === '5173') {
      return ''; // Vite proxy forwards /api to backend
    }
    if (window.location.port === '3000') {
      return 'http://localhost:8005';
    }
    return window.location.origin;
  }
  return 'http://localhost:8005';
}

export function getToken(): string {
  return localStorage.getItem(TOKEN_KEY) || '';
}

export function setToken(token: string): void {
  localStorage.setItem(TOKEN_KEY, token);
}

export function clearToken(): void {
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(USER_KEY);
  clearActiveTenantSelectors();
}

export function getStoredUser(): StoredUserInfo | null {
  try {
    const raw = localStorage.getItem(USER_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch { return null; }
}

const NO_TENANT_HEADER_PREFIXES = [
  `${API_PREFIX}/auth/login`,
  `${API_PREFIX}/auth/register`,
  `${API_PREFIX}/auth/refresh`,
  `${API_PREFIX}/health`,
];

// Organization-only endpoints where backend rejects or disallows workspace-scoped contexts
const ORG_ONLY_ENDPOINT_PREFIXES = [
  `${API_PREFIX}/soc/audit`,
  `${API_PREFIX}/soc/rules`,
  `${API_PREFIX}/config/vault`,
];

function stripQuery(endpoint: string): string {
  const idx = endpoint.indexOf('?');
  return idx >= 0 ? endpoint.slice(0, idx) : endpoint;
}

function matchesPrefix(endpoint: string, prefixes: string[]): boolean {
  const path = stripQuery(endpoint);
  return prefixes.some((p) => path === p || path.startsWith(`${p}/`));
}

function findHeaderKey(headers: Record<string, string>, target: string): string | undefined {
  const lower = target.toLowerCase();
  return Object.keys(headers).find((k) => k.toLowerCase() === lower);
}

let _refreshPromise: Promise<string | null> | null = null;

/**
 * Single-flight JWT refresh.
 * Keeps the existing access token intact while calling `/api/v1/auth/refresh`
 * because the backend refresh endpoint authenticates via the current Bearer token.
 * Concurrent 401 responses share the same in-flight refresh promise.
 */
async function refreshAccessTokenSingleFlight(): Promise<string | null> {
  if (_refreshPromise) return _refreshPromise;

  _refreshPromise = (async () => {
    const currentToken = getToken();
    if (!currentToken) return null;

    try {
      const url = getBaseUrl();
      const res = await fetch(`${url}${API_PREFIX}/auth/refresh`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${currentToken}`,
          'Content-Type': 'application/json',
        },
      });
      if (!res.ok) return null;
      const data = await res.json().catch(() => null);
      if (!data || typeof data.access_token !== 'string' || !data.access_token.trim()) {
        return null;
      }
      setToken(data.access_token);
      return data.access_token;
    } catch {
      return null;
    }
  })();

  try {
    return await _refreshPromise;
  } finally {
    _refreshPromise = null;
  }
}

interface FetchOpts extends RequestInit {
  headers?: Record<string, string>;
  responseType?: 'json' | 'blob' | 'text';
  skipRefresh?: boolean;
  timeoutMs?: number;
}

async function authFetch(endpoint: string, opts: FetchOpts = {}, _retried = false): Promise<any> {
  const url = getBaseUrl();
  const token = getToken();
  const { responseType, skipRefresh, timeoutMs, ...fetchInit } = opts;
  const headers: Record<string, string> = { ...(fetchInit.headers as Record<string, string> || {}) };

  const existingAuthKey = findHeaderKey(headers, 'Authorization');
  if (!existingAuthKey && token) {
    headers['Authorization'] = `Bearer ${token}`;
  }
  const existingCtKey = findHeaderKey(headers, 'Content-Type');
  if (!existingCtKey && !(fetchInit.body instanceof FormData)) {
    headers['Content-Type'] = 'application/json';
  }

  // Tenant selector header propagation (never overwrites explicit caller headers)
  const skipTenantHeaders = matchesPrefix(endpoint, NO_TENANT_HEADER_PREFIXES);
  const orgOnlyEndpoint = matchesPrefix(endpoint, ORG_ONLY_ENDPOINT_PREFIXES);

  const explicitOrgKey = findHeaderKey(headers, 'X-Organization-ID');
  if (explicitOrgKey) {
    if (!headers[explicitOrgKey]) delete headers[explicitOrgKey];
  } else if (!skipTenantHeaders && _activeTenantSelectors.orgId) {
    headers['X-Organization-ID'] = _activeTenantSelectors.orgId;
  }

  const explicitWsKey = findHeaderKey(headers, 'X-Workspace-ID');
  if (explicitWsKey) {
    if (!headers[explicitWsKey]) delete headers[explicitWsKey];
  } else if (!skipTenantHeaders && !orgOnlyEndpoint && _activeTenantSelectors.wsId) {
    headers['X-Workspace-ID'] = _activeTenantSelectors.wsId;
  }

  const signal =
    fetchInit.signal ??
    (timeoutMs && typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
      ? AbortSignal.timeout(timeoutMs)
      : undefined);

  let res: Response;
  try {
    res = await fetch(`${url}${endpoint}`, { ...fetchInit, headers, ...(signal ? { signal } : {}) });
  } catch (err: any) {
    const errName = err?.name || '';
    const errMsg = String(err?.message || '');
    if (errName === 'AbortError' || errName === 'TimeoutError' || errMsg.toLowerCase().includes('timed out')) {
      throw new ApiError('Request timed out waiting for server response', 408, endpoint, 'TIMEOUT');
    }
    throw new ApiError(errMsg || 'Network connection failed', 0, endpoint, 'NETWORK_ERROR');
  }

  const isAuthEndpoint =
    matchesPrefix(endpoint, [`${API_PREFIX}/auth/login`, `${API_PREFIX}/auth/refresh`]);

  if (res.status === 401) {
    if (_retried || skipRefresh || isAuthEndpoint || !token) {
      clearToken();
      if (typeof window !== 'undefined') {
        window.dispatchEvent(new CustomEvent('cyberai:auth_expired', { detail: { endpoint } }));
      }
      throw new ApiError('AUTH_FAILED', 401, endpoint, 'AUTH_FAILED');
    }

    const newToken = await refreshAccessTokenSingleFlight();
    if (newToken) {
      return authFetch(endpoint, opts, true);
    }

    clearToken();
    if (typeof window !== 'undefined') {
      window.dispatchEvent(new CustomEvent('cyberai:auth_expired', { detail: { endpoint } }));
    }
    throw new ApiError('AUTH_FAILED', 401, endpoint, 'AUTH_FAILED');
  }

  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    const rawDetail = err?.detail ?? err?.error;
    const isDetailObj =
      rawDetail !== null && typeof rawDetail === 'object' && !Array.isArray(rawDetail);
    const detailObj = isDetailObj ? (rawDetail as Record<string, any>) : undefined;
    const detail = Array.isArray(rawDetail)
      ? rawDetail.map((d: any) => d?.msg || JSON.stringify(d)).join('; ')
      : detailObj
      ? (typeof detailObj.message === 'string' && detailObj.message.trim()
          ? detailObj.message
          : typeof detailObj.code === 'string' && detailObj.code.trim()
          ? detailObj.code
          : `HTTP ${res.status}`)
      : typeof rawDetail === 'string' && rawDetail.trim()
      ? rawDetail
      : `HTTP ${res.status}`;
    const rawCode =
      (detailObj && typeof detailObj.code === 'string' && detailObj.code.trim()
        ? detailObj.code
        : undefined) ?? err?.code;
    const isTenantRequired =
      res.status === 400 && detail.includes('TENANT_SELECTION_REQUIRED');
    const isPermissionDenied =
      res.status === 403 && (detail.includes('PERMISSION_DENIED') || rawCode === 'PERMISSION_DENIED');

    if (isTenantRequired && typeof window !== 'undefined') {
      window.dispatchEvent(
        new CustomEvent('cyberai:tenant_selection_required', { detail: { endpoint, detail } })
      );
    }

    throw new ApiError(
      detail,
      res.status,
      endpoint,
      isTenantRequired
        ? 'TENANT_SELECTION_REQUIRED'
        : isPermissionDenied
        ? 'PERMISSION_DENIED'
        : rawCode,
      detailObj,
    );
  }

  if (responseType === 'blob') return res.blob();
  if (responseType === 'text') return res.text();
  const ct = res.headers.get('content-type') || '';
  if (ct.includes('application/pdf') || ct.includes('octet-stream')) return res.blob();
  return res.json();
}

export async function login(username: string, password: string): Promise<LoginResponse> {
  const url = getBaseUrl();
  const fd = new FormData();
  fd.append('username', username);
  fd.append('password', password);

  const res = await fetch(`${url}/api/v1/auth/login`, {
    method: 'POST',
    body: fd,
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new ApiError(err.detail || 'Invalid credentials', res.status, '/api/v1/auth/login');
  }
  const data: LoginResponse = await res.json();
  if (!data || typeof data.access_token !== 'string' || !data.access_token.trim()) {
    throw new ApiError('Invalid authentication response from server', 502, '/api/v1/auth/login');
  }
  setToken(data.access_token);
  localStorage.setItem(USER_KEY, JSON.stringify({ username, role: data.role, plan: data.plan }));
  return data;
}

export async function getCurrentUser(): Promise<any> {
  return authFetch(`${API_PREFIX}/auth/me`);
}

export async function getAuthContext(selectors?: { orgId?: string | null; wsId?: string | null }): Promise<AuthContextResponse> {
  const headers: Record<string, string> = {};
  if (selectors !== undefined) {
    headers['X-Organization-ID'] = selectors.orgId ?? '';
    headers['X-Workspace-ID'] = selectors.wsId ?? '';
  }
  return authFetch(`${API_PREFIX}/auth/context`, { headers });
}

export async function refreshToken(): Promise<string | null> {
  return refreshAccessTokenSingleFlight();
}

export type QueryParams = string | Record<string, string | number | boolean | undefined | null>;

function formatQueryString(params?: QueryParams): string {
  if (!params) return '';
  if (typeof params === 'string') {
    if (!params.trim()) return '';
    return params.startsWith('?') ? params : `?${params}`;
  }
  const searchParams = new URLSearchParams();
  for (const [key, val] of Object.entries(params)) {
    if (val !== undefined && val !== null && val !== '') {
      searchParams.set(key, String(val));
    }
  }
  const str = searchParams.toString();
  return str ? `?${str}` : '';
}

export async function getDashboardStats(caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/dashboard/stats`, 'GET');
}

export async function getAlerts(
  paramsOrCaller?: QueryParams | ApiCaller,
  caller?: ApiCaller,
): Promise<any> {
  const actualCaller = typeof paramsOrCaller === 'function' ? paramsOrCaller : caller;
  const qs = typeof paramsOrCaller === 'function' ? '' : formatQueryString(paramsOrCaller);
  return invokeEndpoint(actualCaller, `${API_PREFIX}/soc/alerts${qs}`, 'GET');
}

export const getSocAlerts = getAlerts;

export async function runRedNmap(
  payload: { target: string; scan_type?: string; options?: string; [key: string]: any },
  caller?: ApiCaller,
): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/red/nmap`, 'POST', payload);
}

export async function startNmapScan(
  target: string,
  scan_type = 'quick',
  options = '',
  caller?: ApiCaller,
): Promise<any> {
  return runRedNmap({ target, scan_type, options }, caller);
}

export async function triggerAiRecon(
  payload: { target: string; [key: string]: any },
  caller?: ApiCaller,
): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/red/airecon`, 'POST', payload);
}

export async function getRedStatus(
  paramsOrCaller?: QueryParams | ApiCaller,
  caller?: ApiCaller,
): Promise<any> {
  const actualCaller = typeof paramsOrCaller === 'function' ? paramsOrCaller : caller;
  const qs = typeof paramsOrCaller === 'function' ? '' : formatQueryString(paramsOrCaller);
  return invokeEndpoint(actualCaller, `${API_PREFIX}/red/status${qs}`, 'GET');
}

export async function runFfuf(
  targetOrPayload: string | { target: string; wordlist?: string; options?: string; [key: string]: any },
  wordlistOrCaller?: string | ApiCaller,
  optionsOrCaller?: string | ApiCaller,
  caller?: ApiCaller,
): Promise<any> {
  let payload: Record<string, any>;
  let actualCaller: ApiCaller | undefined;

  if (typeof targetOrPayload === 'string') {
    const wordlist = typeof wordlistOrCaller === 'string' ? wordlistOrCaller : 'common';
    const options = typeof optionsOrCaller === 'string' ? optionsOrCaller : '';
    payload = { target: targetOrPayload, wordlist, options };
    actualCaller = typeof wordlistOrCaller === 'function'
      ? wordlistOrCaller
      : typeof optionsOrCaller === 'function'
        ? optionsOrCaller
        : caller;
  } else {
    payload = targetOrPayload;
    actualCaller = typeof wordlistOrCaller === 'function'
      ? wordlistOrCaller
      : typeof optionsOrCaller === 'function'
        ? optionsOrCaller
        : caller;
  }

  return invokeEndpoint(actualCaller, `${API_PREFIX}/red/ffuf`, 'POST', payload);
}

export async function runNikto(
  targetOrPayload: string | { target: string; [key: string]: any },
  caller?: ApiCaller,
): Promise<any> {
  const payload = typeof targetOrPayload === 'string'
    ? { target: targetOrPayload, scan_type: 'nikto' }
    : targetOrPayload;
  return invokeEndpoint(caller, `${API_PREFIX}/red/nikto`, 'POST', payload);
}

export async function runSqlmap(
  targetOrPayload: string | { target: string; options?: string; [key: string]: any },
  optionsOrCaller?: string | ApiCaller,
  caller?: ApiCaller,
): Promise<any> {
  let payload: Record<string, any>;
  let actualCaller: ApiCaller | undefined;

  if (typeof targetOrPayload === 'string') {
    const options = typeof optionsOrCaller === 'string' ? optionsOrCaller : '';
    payload = { target: targetOrPayload, scan_type: 'sqlmap', options };
    actualCaller = typeof optionsOrCaller === 'function' ? optionsOrCaller : caller;
  } else {
    payload = targetOrPayload;
    actualCaller = typeof optionsOrCaller === 'function' ? optionsOrCaller : caller;
  }

  return invokeEndpoint(actualCaller, `${API_PREFIX}/red/sqlmap`, 'POST', payload);
}

export async function runGobuster(target: string): Promise<any> {
  return authFetch(`${API_PREFIX}/red/gobuster`, {
    method: 'POST',
    body: JSON.stringify({ target, scan_type: 'gobuster' }),
  });
}

export async function runWhatweb(target: string): Promise<any> {
  return authFetch(`${API_PREFIX}/red/whatweb`, {
    method: 'POST',
    body: JSON.stringify({ target, scan_type: 'whatweb' }),
  });
}

export async function getExploitStatus(caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/red/exploit/status`, 'GET');
}

export async function searchExploits(
  queryOrParams: string | { query?: string; [key: string]: any },
  caller?: ApiCaller,
): Promise<any> {
  let queryStr = '';
  if (typeof queryOrParams === 'string') {
    queryStr = `?query=${encodeURIComponent(queryOrParams)}`;
  } else if (queryOrParams && typeof queryOrParams === 'object') {
    const q = queryOrParams.query ?? '';
    queryStr = q ? `?query=${encodeURIComponent(q)}` : '';
  }
  return invokeEndpoint(caller, `${API_PREFIX}/red/searchsploit${queryStr}`, 'POST');
}

export async function getPayloadStatus(caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/red/payload/status`, 'GET');
}

export async function runMsfvenom(
  payloadOrType: string | { payload_type: string; lhost: string; lport: string; format: string; [key: string]: any },
  lhostOrCaller?: string | ApiCaller,
  lport?: string,
  format?: string,
  caller?: ApiCaller,
): Promise<any> {
  let payload: Record<string, any>;
  let actualCaller: ApiCaller | undefined;

  if (typeof payloadOrType === 'string') {
    payload = {
      payload_type: payloadOrType,
      lhost: typeof lhostOrCaller === 'string' ? lhostOrCaller : '',
      lport: lport || '',
      format: format || '',
    };
    actualCaller = caller;
  } else {
    payload = payloadOrType;
    actualCaller = typeof lhostOrCaller === 'function' ? lhostOrCaller : caller;
  }

  return invokeEndpoint(actualCaller, `${API_PREFIX}/red/msfvenom`, 'POST', payload);
}

export async function getSystemCapabilities(): Promise<any> {
  return authFetch(`${API_PREFIX}/system/capabilities`);
}

export async function getToolsStatus(caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/red/tools/status`, 'GET');
}

export async function getTerminalCommands(caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/terminal/commands`, 'GET');
}

export async function getTerminalHistory(
  paramsOrCaller?: QueryParams | string | ApiCaller,
  caller?: ApiCaller,
): Promise<any> {
  let queryStr = '';
  let actualCaller = caller;

  if (typeof paramsOrCaller === 'string') {
    queryStr = paramsOrCaller.startsWith('?') ? paramsOrCaller : `?${paramsOrCaller}`;
  } else if (typeof paramsOrCaller === 'function') {
    actualCaller = paramsOrCaller;
  } else if (paramsOrCaller && typeof paramsOrCaller === 'object') {
    queryStr = formatQueryString(paramsOrCaller);
  }

  return invokeEndpoint(actualCaller, `${API_PREFIX}/terminal/history${queryStr}`, 'GET');
}

export async function getTerminalSuggestions(
  paramsOrCaller?: QueryParams | string | ApiCaller,
  caller?: ApiCaller,
): Promise<any> {
  let queryStr = '';
  let actualCaller = caller;

  if (typeof paramsOrCaller === 'string') {
    queryStr = paramsOrCaller.startsWith('?') ? paramsOrCaller : `?${paramsOrCaller}`;
  } else if (typeof paramsOrCaller === 'function') {
    actualCaller = paramsOrCaller;
  } else if (paramsOrCaller && typeof paramsOrCaller === 'object') {
    queryStr = formatQueryString(paramsOrCaller);
  }

  return invokeEndpoint(actualCaller, `${API_PREFIX}/terminal/suggestions${queryStr}`, 'GET');
}

export async function execTerminal(
  commandOrPayload: string | { command: string; [key: string]: any },
  caller?: ApiCaller,
): Promise<any> {
  const payload = typeof commandOrPayload === 'string'
    ? { command: commandOrPayload }
    : commandOrPayload;
  return invokeEndpoint(caller, `${API_PREFIX}/terminal/exec`, 'POST', payload);
}

export async function getFirewallRules(caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/blue/firewall`, 'GET');
}

export async function blockIP(ip: string, caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/blue/firewall/block`, 'POST', { ip });
}

export async function getBlueBlacklist(caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/blue/blacklist`, 'GET');
}

export async function unblockBlueIP(ip: string, caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/blue/firewall/unblock/${ip}`, 'DELETE');
}

export async function emergencyLockdown(caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/blue/emergency-lockdown`, 'POST');
}

export async function getBlueDecoys(caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/blue/decoys`, 'GET');
}

export async function toggleBlueDecoy(decoy_id: string, caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/blue/decoys/toggle`, 'POST', { decoy_id });
}

export async function getBlueAssets(caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/blue/assets`, 'GET');
}

export async function discoverBlueAssets(caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/blue/discover`, 'POST');
}

export async function getNetworkDevices(caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/network/devices`, 'GET');
}

export interface WorkspaceWhitelistDetailItem {
  cidr: string;
  ip_version: number;
  prefixlen: number;
  classification: string;
  num_addresses: number;
}

export interface WorkspaceWhitelistIssue {
  code: string;
  message: string;
  raw_value?: string;
  index?: number | null;
}

export interface WorkspaceWhitelistValidationError {
  code: string;
  message: string;
  issues?: WorkspaceWhitelistIssue[];
}

export interface WorkspaceWhitelistResponse {
  organization_id: string;
  workspace_id: string;
  workspace_name: string;
  environment: string;
  entries: string[];
  details: WorkspaceWhitelistDetailItem[];
  raw_count: number;
  policy_valid: boolean;
  validation_error?: WorkspaceWhitelistValidationError | null;
  can_update: boolean;
  updated_at: string | null;
}

export interface WorkspaceWhitelistUpdatePayload {
  entries: string[];
  expected_updated_at: string;
  reason?: string;
}

export interface WorkspaceWhitelistUpdateResponse extends WorkspaceWhitelistResponse {
  added: string[];
  removed: string[];
  unchanged: string[];
  audit_logged: boolean;
  cache_invalidated: boolean;
  warning?: string;
}

export async function getWorkspaceWhitelist(caller?: ApiCaller): Promise<WorkspaceWhitelistResponse> {
  return invokeEndpoint(caller, `${API_PREFIX}/workspaces/current/whitelist`, 'GET');
}

export async function updateWorkspaceWhitelist(
  payload: WorkspaceWhitelistUpdatePayload,
  caller?: ApiCaller,
): Promise<WorkspaceWhitelistUpdateResponse> {
  const expectedUpdatedAt =
    typeof payload?.expected_updated_at === 'string' ? payload.expected_updated_at.trim() : '';
  if (!expectedUpdatedAt) {
    throw new ApiError(
      'expected_updated_at is required for optimistic concurrency control.',
      422,
      `${API_PREFIX}/workspaces/current/whitelist`,
      'MISSING_EXPECTED_TIMESTAMP',
    );
  }
  const body: Record<string, any> = {
    entries: Array.isArray(payload.entries) ? payload.entries : [],
    expected_updated_at: expectedUpdatedAt,
  };
  if (typeof payload.reason === 'string' && payload.reason.trim()) {
    body.reason = payload.reason.trim();
  }
  return invokeEndpoint(caller, `${API_PREFIX}/workspaces/current/whitelist`, 'PUT', body);
}

export async function triggerNetworkScan(caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/network/scan-now`, 'POST');
}

export async function getIntegrationsStatus(caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/integrations/status`, 'GET');
}

export async function networkScan(target: string, caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/blue/network-scan`, 'POST', { target });
}

export async function forensicAnalysis(filepath: string, caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(
    caller,
    `${API_PREFIX}/blue/forensic/metadata?filepath=${encodeURIComponent(filepath)}`,
    'POST',
  );
}

export async function getIncidentLogs(caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/blue/logs`, 'GET');
}

export async function getCVEFeed(
  paramsOrCaller?: QueryParams | ApiCaller,
  caller?: ApiCaller,
): Promise<any> {
  const actualCaller = typeof paramsOrCaller === 'function' ? paramsOrCaller : caller;
  const qs = typeof paramsOrCaller === 'function' ? '' : formatQueryString(paramsOrCaller);
  return invokeEndpoint(actualCaller, `${API_PREFIX}/threat/cve-feed${qs}`, 'GET');
}

export async function checkIOC(indicator: string, caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(
    caller,
    `${API_PREFIX}/threat/ioc-check/${encodeURIComponent(indicator)}`,
    'GET',
  );
}

export async function sendChat(message: string, model = 'claude'): Promise<any> {
  return authFetch(`${API_PREFIX}/ai/chat`, {
    method: 'POST',
    body: JSON.stringify({ message, model, context: 'soc' }),
  });
}

export async function getLearningLog(caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/ai/learning-log`, 'GET');
}

export async function getGraphAttack(caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/graph/attack`, 'GET');
}

export async function getGraphChains(caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/graph/chains`, 'GET');
}

export async function getSOCRules(caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/soc/rules`, 'GET');
}

export async function addSOCRule(
  condition: string,
  action: string,
  priority = 'medium',
  caller?: ApiCaller,
): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/soc/rules`, 'POST', { condition, action, priority });
}

export async function deleteSocRule(ruleId: string | number, caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/soc/rules/${ruleId}`, 'DELETE');
}

export async function getSocEvidence(caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/soc/evidence`, 'GET');
}

export async function getSocMetrics(caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/soc/metrics`, 'GET');
}

export async function getRiskHistory(caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/soc/telemetry/risk-history`, 'GET');
}

export async function getSocDashboard(caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/soc/dashboard`, 'GET');
}

export async function getSocAudit(
  paramsOrCaller?: QueryParams | ApiCaller,
  caller?: ApiCaller,
): Promise<any> {
  const actualCaller = typeof paramsOrCaller === 'function' ? paramsOrCaller : caller;
  const qs = typeof paramsOrCaller === 'function' ? '' : formatQueryString(paramsOrCaller);
  return invokeEndpoint(actualCaller, `${API_PREFIX}/soc/audit${qs}`, 'GET');
}

export async function getSocIncidents(caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/soc/incidents`, 'GET');
}

export async function getSocIncident(id: string | number, caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/soc/incidents/${id}`, 'GET');
}

export async function createSocIncident(payload: any, caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/soc/incidents`, 'POST', payload);
}

export async function updateSocIncidentStatus(
  id: string | number,
  status: string,
  caller?: ApiCaller,
): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/soc/incidents/${id}/status`, 'PUT', { status });
}

export async function assignSocIncident(
  id: string | number,
  assignee: string,
  caller?: ApiCaller,
): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/soc/incidents/${id}/assign`, 'PUT', { assignee });
}

export async function addSocIncidentNote(
  id: string | number,
  note: { author: string; text: string },
  caller?: ApiCaller,
): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/soc/incidents/${id}/notes`, 'POST', note);
}

export async function linkSocIncidentAlerts(
  id: string | number,
  alertIds: (string | number)[],
  caller?: ApiCaller,
): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/soc/incidents/${id}/link-alerts`, 'POST', { alert_ids: alertIds });
}

export async function updateAlertStatus(
  id: string | number,
  status: string,
  caller?: ApiCaller,
): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/soc/alerts/${id}/status`, 'PUT', { status });
}

export async function assignAlert(
  id: string | number,
  assignee: string,
  caller?: ApiCaller,
): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/soc/alerts/${id}/assign`, 'PUT', { assignee });
}

export async function bulkUpdateAlerts(
  ids: (string | number)[],
  status: string,
  caller?: ApiCaller,
): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/soc/alerts/bulk`, 'POST', { ids, status });
}

export async function getUsers(caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/auth/users`, 'GET');
}

export const getAuthUsers = getUsers;

// ── AI & Missions ────────────────────────────────────────────────

export async function getMissionStatus(caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/ai/mission/status`, 'GET');
}

export async function stopAiMission(caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/ai/stop`, 'POST');
}

export async function getMissions(
  paramsOrCaller?: QueryParams | ApiCaller,
  caller?: ApiCaller,
): Promise<any> {
  const actualCaller = typeof paramsOrCaller === 'function' ? paramsOrCaller : caller;
  const qs = typeof paramsOrCaller === 'function' ? '' : formatQueryString(paramsOrCaller);
  return invokeEndpoint(actualCaller, `${API_PREFIX}/missions${qs}`, 'GET');
}

export async function getMission(
  missionId: string | number,
  caller?: ApiCaller,
): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/missions/${encodeURIComponent(String(missionId))}`, 'GET');
}

export async function getAiTokens(
  paramsOrCaller?: QueryParams | ApiCaller,
  caller?: ApiCaller,
): Promise<any> {
  const actualCaller = typeof paramsOrCaller === 'function' ? paramsOrCaller : caller;
  const qs = typeof paramsOrCaller === 'function' ? '' : formatQueryString(paramsOrCaller);
  return invokeEndpoint(actualCaller, `${API_PREFIX}/ai/tokens${qs}`, 'GET');
}

export async function getAiSessionReport(
  paramsOrCaller?: QueryParams | ApiCaller,
  caller?: ApiCaller,
): Promise<any> {
  const actualCaller = typeof paramsOrCaller === 'function' ? paramsOrCaller : caller;
  const qs = typeof paramsOrCaller === 'function' ? '' : formatQueryString(paramsOrCaller);
  return invokeEndpoint(actualCaller, `${API_PREFIX}/ai/session-report${qs}`, 'GET');
}

export async function sendAiChat(
  payload: any,
  caller?: ApiCaller,
): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/ai/chat`, 'POST', payload);
}

export async function generateReport(type = 'pentest', target = '192.168.1.0/24', findings: any[] = [], chat_history: any[] = []): Promise<any> {
  return authFetch(`${API_PREFIX}/dashboard/report/generate`, {
    method: 'POST',
    body: JSON.stringify({ type, target, findings, chat_history }),
  });
}

export async function generatePdfReport(type = 'pentest', target = '127.0.0.1', findings: any[] = [], chat_history: any[] = []): Promise<Blob> {
  return authFetch(`${API_PREFIX}/dashboard/report/generate-pdf`, {
    method: 'POST',
    body: JSON.stringify({ type, target, findings, chat_history }),
    responseType: 'blob',
  });
}

export async function getCurrentConfig(): Promise<any> {
  return authFetch(`${API_PREFIX}/config/current`);
}

export async function getVaultStatus(): Promise<any> {
  return authFetch(`${API_PREFIX}/config/vault/status`);
}

export async function setVaultCredential(provider: string, secret: string): Promise<any> {
  return authFetch(`${API_PREFIX}/config/vault/credentials`, {
    method: 'POST',
    body: JSON.stringify({ provider, secret }),
  });
}

export async function deleteVaultCredential(provider: string): Promise<any> {
  return authFetch(`${API_PREFIX}/config/vault/credentials/${encodeURIComponent(provider)}`, {
    method: 'DELETE',
  });
}

export async function updateBackendConfig(payload: ConfigPayload, caller?: ApiCaller): Promise<any> {
  // Non-secret runtime model/bridge preferences only.
  // Provider secrets must use Vault endpoints; unrestricted mode is server-controlled.
  const sanitized = {
    geminiModel: payload.geminiModel,
    redisHost: payload.redisHost,
    redisPort: payload.redisPort,
    model: payload.model,
    hexstrikeMode: payload.hexstrikeMode,
    ollamaModel: payload.ollamaModel,
    grokModel: payload.grokModel,
    mcpEnabled: payload.mcpEnabled,
    hexstrikePrimaryModel: payload.hexstrikePrimaryModel,
  };
  return invokeEndpoint(caller, `${API_PREFIX}/config/update`, 'POST', sanitized);
}

// ── Enterprise Authorization & Credentials ─────────────────────────

export interface EnterpriseCredentialPayload {
  request_id: string;
  password: string;
  mission_id?: string;
  [key: string]: any;
}

export async function submitSudoPassword(
  payloadOrRequestId: string | EnterpriseCredentialPayload,
  passwordOrCaller?: string | ApiCaller,
  caller?: ApiCaller,
): Promise<any> {
  let payload: EnterpriseCredentialPayload;
  let actualCaller: ApiCaller | undefined = caller;

  if (typeof payloadOrRequestId === 'object' && payloadOrRequestId !== null) {
    payload = payloadOrRequestId;
    actualCaller = typeof passwordOrCaller === 'function' ? passwordOrCaller : caller;
  } else {
    payload = { request_id: String(payloadOrRequestId), password: String(passwordOrCaller || '') };
  }

  return invokeEndpoint(actualCaller, `${API_PREFIX}/enterprise/sudo_password`, 'POST', payload);
}

export async function submitSshCredentials(
  payloadOrRequestId: string | EnterpriseCredentialPayload,
  passwordOrCaller?: string | ApiCaller,
  caller?: ApiCaller,
): Promise<any> {
  let payload: EnterpriseCredentialPayload;
  let actualCaller: ApiCaller | undefined = caller;

  if (typeof payloadOrRequestId === 'object' && payloadOrRequestId !== null) {
    payload = payloadOrRequestId;
    actualCaller = typeof passwordOrCaller === 'function' ? passwordOrCaller : caller;
  } else {
    payload = { request_id: String(payloadOrRequestId), password: String(passwordOrCaller || '') };
  }

  return invokeEndpoint(actualCaller, `${API_PREFIX}/enterprise/ssh_credentials`, 'POST', payload);
}

export async function checkHealth(): Promise<any> {
  const url = getBaseUrl();
  const res = await fetch(`${url}${API_PREFIX}/health`, {
    signal: AbortSignal.timeout(3000),
  });
  if (!res.ok) throw new Error('Backend offline');
  return res.json();
}

export interface WSConnectOptions {
  orgId?: string | null;
  wsId?: string | null;
  onOpen?: () => void;
  onMessage?: WSCallback;
  onError?: WSErrorCallback;
  onClose?: (event: CloseEvent) => void;
}

export function websocketConnect(
  onMessageOrOpts?: WSCallback | WSConnectOptions,
  onErrorArg?: WSErrorCallback,
): WebSocket {
  const opts: WSConnectOptions =
    typeof onMessageOrOpts === 'function'
      ? { onMessage: onMessageOrOpts, onError: onErrorArg }
      : onMessageOrOpts || {};

  const effectiveOrgId = opts.orgId !== undefined ? opts.orgId : _activeTenantSelectors.orgId;
  const effectiveWsId = opts.wsId !== undefined ? opts.wsId : _activeTenantSelectors.wsId;

  const rawBase =
    getBaseUrl() || (typeof window !== 'undefined' && window.location?.origin ? window.location.origin : 'http://localhost:8005');
  const baseUrl = rawBase.replace(/^http:\/\//i, 'ws://').replace(/^https:\/\//i, 'wss://').replace(/\/+$/, '');
  const clientId = 'frontend-' + Date.now();
  const token = getToken();

  // Pass tenant selectors in query params; NEVER place JWT in URL query params.
  const params = new URLSearchParams();
  if (effectiveOrgId) params.set('org_id', effectiveOrgId);
  if (effectiveWsId) params.set('ws_id', effectiveWsId);
  const qs = params.toString();

  const protocols = token ? ['aegiscore.v1', token] : [];
  const ws = new WebSocket(`${baseUrl}/ws/${clientId}${qs ? `?${qs}` : ''}`, protocols.length ? protocols : undefined);

  ws.onopen = () => {
    if (token && ws.protocol !== 'aegiscore.v1') {
      console.error('[WS] Subprotocol negotiation failed, expected aegiscore.v1, got:', ws.protocol);
      ws.close(4002, 'Subprotocol mismatch');
      return;
    }
    console.log('[WS] Connected to backend');
    if (opts.onOpen) opts.onOpen();
  };
  ws.onmessage = (event: MessageEvent) => {
    try {
      const data = JSON.parse(event.data);
      if (!data || typeof data !== 'object' || typeof data.type !== 'string') {
        console.warn('[WS] Ignoring malformed message frame');
        return;
      }
      if (opts.onMessage) opts.onMessage(data);
    } catch (e) { console.error('[WS] Parse error', e); }
  };
  ws.onerror = (e: Event) => {
    console.error('[WS] Error', e);
    if (opts.onError) opts.onError(e);
  };
  ws.onclose = (e) => {
    if (e.code === 4001) {
      clearToken();
      console.log('[WS] Auth failed — token cleared.');
    }
    if (opts.onClose) opts.onClose(e);
    console.log('[WS] Disconnected.');
  };

  return ws;
}

export type ApiCaller = (endpoint: string, method?: string, body?: any) => Promise<any>;

function invokeEndpoint(
  caller: ApiCaller | undefined,
  endpoint: string,
  method = 'GET',
  body?: any,
): Promise<any> {
  if (caller) {
    return body !== undefined ? caller(endpoint, method, body) : caller(endpoint, method);
  }
  return body !== undefined ? apiCall(endpoint, method, body) : apiCall(endpoint, method);
}

export async function apiCall(endpoint: string, method = 'GET', body: any = null): Promise<any> {
  const opts: FetchOpts = { method };
  if (body) opts.body = JSON.stringify(body);
  return authFetch(endpoint, opts);
}

// ── Ghidra RE Lab API ────────────────────────────────────────────

export async function ghidraGetStatus(): Promise<any> {
  return authFetch(`${API_PREFIX}/ghidra/status`);
}

export async function ghidraAnalyze(binaryPath: string): Promise<any> {
  return authFetch(`${API_PREFIX}/ghidra/analyze`, {
    method: 'POST',
    body: JSON.stringify({ binary_path: binaryPath }),
  });
}

export async function ghidraListFunctions(binaryPath: string): Promise<any> {
  return authFetch(`${API_PREFIX}/ghidra/list-functions`, {
    method: 'POST',
    body: JSON.stringify({ binary_path: binaryPath }),
  });
}

export async function ghidraListStrings(binaryPath: string): Promise<any> {
  return authFetch(`${API_PREFIX}/ghidra/list-strings`, {
    method: 'POST',
    body: JSON.stringify({ binary_path: binaryPath }),
  });
}

export async function ghidraListSegments(binaryPath: string): Promise<any> {
  return authFetch(`${API_PREFIX}/ghidra/list-segments`, {
    method: 'POST',
    body: JSON.stringify({ binary_path: binaryPath }),
  });
}

export async function ghidraListImports(binaryPath: string): Promise<any> {
  return authFetch(`${API_PREFIX}/ghidra/list-imports`, {
    method: 'POST',
    body: JSON.stringify({ binary_path: binaryPath }),
  });
}

export async function ghidraListExports(binaryPath: string): Promise<any> {
  return authFetch(`${API_PREFIX}/ghidra/list-exports`, {
    method: 'POST',
    body: JSON.stringify({ binary_path: binaryPath }),
  });
}

export async function ghidraDecompile(binaryPath: string, functionName: string): Promise<any> {
  return authFetch(`${API_PREFIX}/ghidra/decompile`, {
    method: 'POST',
    body: JSON.stringify({ binary_path: binaryPath, function_name: functionName }),
  });
}

export async function ghidraXrefs(binaryPath: string, address: string): Promise<any> {
  return authFetch(`${API_PREFIX}/ghidra/xrefs`, {
    method: 'POST',
    body: JSON.stringify({ binary_path: binaryPath, address }),
  });
}

export async function ghidraRenameFunction(binaryPath: string, oldName: string, newName: string): Promise<any> {
  return authFetch(`${API_PREFIX}/ghidra/rename-function`, {
    method: 'POST',
    body: JSON.stringify({ binary_path: binaryPath, old_name: oldName, new_name: newName }),
  });
}

export async function ghidraSetComment(binaryPath: string, address: string, comment: string, commentType = 'plate'): Promise<any> {
  return authFetch(`${API_PREFIX}/ghidra/set-comment`, {
    method: 'POST',
    body: JSON.stringify({ binary_path: binaryPath, address, comment, comment_type: commentType }),
  });
}

export async function ghidraRenameVariable(binaryPath: string, functionName: string, oldName: string, newName: string): Promise<any> {
  return authFetch(`${API_PREFIX}/ghidra/rename-variable`, {
    method: 'POST',
    body: JSON.stringify({ binary_path: binaryPath, function_name: functionName, old_name: oldName, new_name: newName }),
  });
}

export async function ghidraSetVariableType(binaryPath: string, functionName: string, varName: string, typeStr: string): Promise<any> {
  return authFetch(`${API_PREFIX}/ghidra/set-variable-type`, {
    method: 'POST',
    body: JSON.stringify({ binary_path: binaryPath, function_name: functionName, var_name: varName, type_str: typeStr }),
  });
}

export async function ghidraSetPrototype(binaryPath: string, functionName: string, returnType: string, paramsJson = '[]'): Promise<any> {
  return authFetch(`${API_PREFIX}/ghidra/set-prototype`, {
    method: 'POST',
    body: JSON.stringify({ binary_path: binaryPath, function_name: functionName, return_type: returnType, params_json: paramsJson }),
  });
}

export async function ghidraSearchFunctions(binaryPath: string, pattern: string): Promise<any> {
  return authFetch(`${API_PREFIX}/ghidra/search-functions`, {
    method: 'POST',
    body: JSON.stringify({ binary_path: binaryPath, pattern }),
  });
}

export async function ghidraDisassemble(binaryPath: string, functionName: string): Promise<any> {
  return authFetch(`${API_PREFIX}/ghidra/disassemble`, {
    method: 'POST',
    body: JSON.stringify({ binary_path: binaryPath, function_name: functionName }),
  });
}

export async function ghidraListClasses(binaryPath: string): Promise<any> {
  return authFetch(`${API_PREFIX}/ghidra/list-classes`, {
    method: 'POST',
    body: JSON.stringify({ binary_path: binaryPath }),
  });
}

export async function ghidraListDataItems(binaryPath: string): Promise<any> {
  return authFetch(`${API_PREFIX}/ghidra/list-data`, {
    method: 'POST',
    body: JSON.stringify({ binary_path: binaryPath }),
  });
}

export async function ghidraRenameData(binaryPath: string, address: string, newName: string): Promise<any> {
  return authFetch(`${API_PREFIX}/ghidra/rename-data`, {
    method: 'POST',
    body: JSON.stringify({ binary_path: binaryPath, address, new_name: newName }),
  });
}

export async function ghidraDecompileByAddress(binaryPath: string, address: string): Promise<any> {
  return authFetch(`${API_PREFIX}/ghidra/decompile-by-address`, {
    method: 'POST',
    body: JSON.stringify({ binary_path: binaryPath, address }),
  });
}

export async function ghidraFunctionByAddress(binaryPath: string, address: string): Promise<any> {
  return authFetch(`${API_PREFIX}/ghidra/function-by-address`, {
    method: 'POST',
    body: JSON.stringify({ binary_path: binaryPath, address }),
  });
}

export async function ghidraListStringsFiltered(binaryPath: string, filterStr = ''): Promise<any> {
  return authFetch(`${API_PREFIX}/ghidra/list-strings-filtered`, {
    method: 'POST',
    body: JSON.stringify({ binary_path: binaryPath, filter_str: filterStr }),
  });
}

// ── Tactical Loot & Capture Hub API ──────────────────────────────

export interface LootItem {
  id: number;
  mission_id?: string;
  target: string;
  flag_type: string;
  flag_hash: string;
  points: number;
  captured_by: string;
  captured_at: string | null;
  proof: string;
}

export interface LootStats {
  total_loot: number;
  total_points: number;
  user_flags: number;
  root_flags: number;
  proof_trophies: number;
  unique_targets_count: number;
  unique_targets: string[];
  rank: string;
  recent_captures: LootItem[];
}

export async function getRedLoot(caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/red/loot`, 'GET');
}

export async function getLootList(caller?: ApiCaller): Promise<LootItem[]> {
  return getRedLoot(caller);
}

export async function getLootStats(): Promise<LootStats> {
  return authFetch(`${API_PREFIX}/red/loot/stats`);
}

export async function captureRedFlag(
  data: { target: string; flag: string; user?: string; flag_type?: string; [key: string]: any },
  caller?: ApiCaller,
): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/red/capture`, 'POST', data);
}

export async function submitCaptureFlag(
  data: { target: string; flag: string; user?: string; flag_type?: string; [key: string]: any },
  caller?: ApiCaller,
): Promise<any> {
  return captureRedFlag(data, caller);
}

export async function verifyLootProof(data: { loot_id?: number; target?: string; flag?: string; proof: string }): Promise<any> {
  return authFetch(`${API_PREFIX}/red/loot/verify`, {
    method: 'POST',
    body: JSON.stringify(data),
  });
}

export async function deleteLootItem(lootId: number): Promise<any> {
  return authFetch(`${API_PREFIX}/red/loot/${lootId}`, {
    method: 'DELETE',
  });
}

export async function exportLootData(format = 'json'): Promise<any> {
  return authFetch(`${API_PREFIX}/red/loot/export?format=${format}`);
}

// ── Phase 5: Bug Bounty ────────────────────────────────────

export async function bugBountyScan(target: string, phases = ''): Promise<any> {
  return authFetch(`${API_PREFIX}/bugbounty/scan`, {
    method: 'POST',
    body: JSON.stringify({ target, phases }),
  });
}

export async function bugBountyPhases(): Promise<any> {
  return authFetch(`${API_PREFIX}/bugbounty/phases`);
}

export async function bugBountyStatus(): Promise<any> {
  return authFetch(`${API_PREFIX}/bugbounty/status`);
}

export async function bugBountyExport(report: any, format = 'markdown'): Promise<any> {
  return authFetch(`${API_PREFIX}/bugbounty/export?format=${format}`, {
    method: 'POST',
    body: JSON.stringify({ report, format }),
  });
}

// ── Phase 5: CTF Workflow ──────────────────────────────────

export async function ctfRunWorkflow(goal: string, target = '', category = ''): Promise<any> {
  return authFetch(`${API_PREFIX}/ctf-workflow/run`, {
    method: 'POST',
    body: JSON.stringify({ goal, target, category }),
  });
}

export async function ctfListCategories(): Promise<any> {
  return authFetch(`${API_PREFIX}/ctf-workflow/categories`);
}

export async function ctfGetCategory(category: string): Promise<any> {
  return authFetch(`${API_PREFIX}/ctf-workflow/category/${encodeURIComponent(category)}`);
}

export async function ctfGetHint(category: string, step = 0): Promise<any> {
  return authFetch(`${API_PREFIX}/ctf-workflow/hint/${encodeURIComponent(category)}?step=${step}`);
}

export async function ctfDetectCategory(goal: string, target = ''): Promise<any> {
  return authFetch(`${API_PREFIX}/ctf-workflow/detect`, {
    method: 'POST',
    body: JSON.stringify({ goal, target }),
  });
}

export async function ctfWorkflowStatus(): Promise<any> {
  return authFetch(`${API_PREFIX}/ctf-workflow/status`);
}

export async function ctfWorkflowExport(playbook: any, format = 'markdown'): Promise<any> {
  return authFetch(`${API_PREFIX}/ctf-workflow/export?format=${format}`, {
    method: 'POST',
    body: JSON.stringify({ playbook, format }),
  });
}

// ── Phase 5: Decision Engine ───────────────────────────────

export async function decisionProfile(goal: string, target = ''): Promise<any> {
  return authFetch(`${API_PREFIX}/decision/profile`, {
    method: 'POST',
    body: JSON.stringify({ goal, target }),
  });
}

export async function decisionRecommendations(goal: string, target = ''): Promise<any> {
  return authFetch(`${API_PREFIX}/decision/recommendations`, {
    method: 'POST',
    body: JSON.stringify({ goal, target }),
  });
}

export async function decisionComplexity(goal: string): Promise<any> {
  return authFetch(`${API_PREFIX}/decision/complexity`, {
    method: 'POST',
    body: JSON.stringify({ goal }),
  });
}

// ── Decision Engine Pro ────────────────────────────────

export async function decisionDetectTech(text: string): Promise<any> {
  return authFetch(`${API_PREFIX}/decision/detect-tech`, {
    method: 'POST',
    body: JSON.stringify({ text }),
  });
}

export async function decisionTechSignatures(): Promise<any> {
  return authFetch(`${API_PREFIX}/decision/tech-signatures`);
}

export async function decisionOptimizeParams(tool: string, targetType = 'default', extraContext = ''): Promise<any> {
  return authFetch(`${API_PREFIX}/decision/optimize-params`, {
    method: 'POST',
    body: JSON.stringify({ tool, target_type: targetType, extra_context: extraContext }),
  });
}

export async function decisionParamPresets(): Promise<any> {
  return authFetch(`${API_PREFIX}/decision/param-presets`);
}

export async function decisionBuildChain(targetType = 'web_server'): Promise<any> {
  return authFetch(`${API_PREFIX}/decision/build-chain`, {
    method: 'POST',
    body: JSON.stringify({ target_type: targetType }),
  });
}

export async function decisionChains(): Promise<any> {
  return authFetch(`${API_PREFIX}/decision/chains`);
}

export async function decisionProfileFromScan(scanOutput: string, target = ''): Promise<any> {
  return authFetch(`${API_PREFIX}/decision/profile-from-scan`, {
    method: 'POST',
    body: JSON.stringify({ scan_output: scanOutput, target }),
  });
}

export async function decisionAvailableTypes(): Promise<any> {
  return authFetch(`${API_PREFIX}/decision/available-types`);
}

export async function decisionStatus(): Promise<any> {
  return authFetch(`${API_PREFIX}/decision/status`);
}

export async function decisionExport(profile: any, format = 'markdown'): Promise<any> {
  return authFetch(`${API_PREFIX}/decision/export?format=${encodeURIComponent(format)}`, {
    method: 'POST',
    body: JSON.stringify({ profile, format }),
    responseType: format === 'markdown' ? 'text' : 'json',
  });
}

export async function decisionEvaluate(data: { target?: string; goal?: string; scan_output?: string }): Promise<any> {
  return authFetch(`${API_PREFIX}/decision/evaluate`, {
    method: 'POST',
    body: JSON.stringify(data),
  });
}

// ── Phase 3: Process Management ────────────────────────────────

export async function listProcesses(): Promise<any> {
  return authFetch(`${API_PREFIX}/processes/list`);
}

export async function processStatus(pid: number): Promise<any> {
  return authFetch(`${API_PREFIX}/processes/status/${pid}`);
}

export async function processAITriage(data: { pid?: number; name?: string; command?: string; cpu_percent?: number; memory_percent?: number; user?: string }): Promise<any> {
  return authFetch(`${API_PREFIX}/processes/ai-triage`, {
    method: 'POST',
    body: JSON.stringify(data),
  });
}

export async function processAIScan(): Promise<any> {
  return authFetch(`${API_PREFIX}/processes/ai-scan`);
}

export async function processAIQuery(query: string): Promise<any> {
  return authFetch(`${API_PREFIX}/processes/ai-query`, {
    method: 'POST',
    body: JSON.stringify({ query }),
  });
}

export async function processExport(format = 'markdown'): Promise<any> {
  return authFetch(`${API_PREFIX}/processes/export?format=${encodeURIComponent(format)}`, {
    method: 'POST',
    body: JSON.stringify({ format }),
    responseType: format === 'markdown' ? 'text' : 'json',
  });
}


export async function terminateProcess(pid: number): Promise<any> {
  return authFetch(`${API_PREFIX}/processes/terminate/${pid}`, { method: 'POST' });
}

export async function pauseProcess(pid: number): Promise<any> {
  return authFetch(`${API_PREFIX}/processes/pause/${pid}`, { method: 'POST' });
}

export async function resumeProcess(pid: number): Promise<any> {
  return authFetch(`${API_PREFIX}/processes/resume/${pid}`, { method: 'POST' });
}

export async function processDashboard(): Promise<any> {
  return authFetch(`${API_PREFIX}/processes/dashboard`);
}

// Security note: /process/execute-async (410 Gone) was removed from the backend RCE surface.

export async function getAsyncTaskResult(taskId: string): Promise<any> {
  return authFetch(`${API_PREFIX}/process/get-task-result/${taskId}`);
}

export async function processPoolStats(): Promise<any> {
  return authFetch(`${API_PREFIX}/process/pool-stats`);
}

export async function processCacheStats(): Promise<any> {
  return authFetch(`${API_PREFIX}/process/cache-stats`);
}

export async function processClearCache(): Promise<any> {
  return authFetch(`${API_PREFIX}/process/clear-cache`, { method: 'POST' });
}

export async function processResourceUsage(): Promise<any> {
  return authFetch(`${API_PREFIX}/process/resource-usage`);
}

export async function processPerformanceDashboard(): Promise<any> {
  return authFetch(`${API_PREFIX}/process/performance-dashboard`);
}

export async function processTerminateGracefully(pid: number): Promise<any> {
  return authFetch(`${API_PREFIX}/process/terminate-gracefully/${pid}`, { method: 'POST' });
}

export async function processConfigureScaling(enabled?: boolean, cpuHigh?: number, memHigh?: number): Promise<any> {
  return authFetch(`${API_PREFIX}/process/auto-scaling`, {
    method: 'POST',
    body: JSON.stringify({ enabled, cpu_high: cpuHigh, mem_high: memHigh }),
  });
}

export async function processScalePool(count: number): Promise<any> {
  return authFetch(`${API_PREFIX}/process/scale-pool`, {
    method: 'POST',
    body: JSON.stringify({ count }),
  });
}

export async function processHealthCheck(): Promise<any> {
  return authFetch(`${API_PREFIX}/process/health-check`);
}

// ── Phase 4: Strix Tools ────────────────────────────────

export async function strixProxyListRequests(filterStr = '', page = 1, pageSize = 20): Promise<any> {
  return authFetch(`${API_PREFIX}/strix/proxy/list-requests`, {
    method: 'POST',
    body: JSON.stringify({ filter_str: filterStr, page, page_size: pageSize }),
  });
}

export async function strixProxyViewRequest(reqId: string, part = 'request'): Promise<any> {
  return authFetch(`${API_PREFIX}/strix/proxy/view-request`, {
    method: 'POST',
    body: JSON.stringify({ req_id: reqId, part }),
  });
}

// Security note: /strix/proxy/send-request and /strix/proxy/repeat-request (410 Gone)
// were removed to eliminate arbitrary SSRF replay surfaces.

export async function strixProxyClearRequests(): Promise<any> {
  return authFetch(`${API_PREFIX}/strix/proxy/clear-requests`, { method: 'POST' });
}

export async function strixProxySitemap(page = 1): Promise<any> {
  return authFetch(`${API_PREFIX}/strix/proxy/sitemap`, {
    method: 'POST',
    body: JSON.stringify({ page }),
  });
}

export async function strixProxySitemapEntry(entryId: string): Promise<any> {
  return authFetch(`${API_PREFIX}/strix/proxy/sitemap-entry`, {
    method: 'POST',
    body: JSON.stringify({ req_id: entryId }),
  });
}

// Security note: /strix/python/* session endpoints (410 Gone) were removed to
// eliminate unisolated Python remote code execution.

export async function strixTodoCreate(title: string, description = '', priority = 'normal'): Promise<any> {
  return authFetch(`${API_PREFIX}/strix/todo/create`, {
    method: 'POST',
    body: JSON.stringify({ title, description, priority }),
  });
}

export async function strixTodoList(status = '', priority = ''): Promise<any> {
  return authFetch(`${API_PREFIX}/strix/todo/list`, {
    method: 'POST',
    body: JSON.stringify({ status: status || undefined, priority: priority || undefined }),
  });
}

export async function strixTodoUpdate(todoId: string, title = '', description = '', priority = '', status = ''): Promise<any> {
  return authFetch(`${API_PREFIX}/strix/todo/update`, {
    method: 'POST',
    body: JSON.stringify({
      todo_id: todoId,
      title: title || undefined,
      description: description || undefined,
      priority: priority || undefined,
      status: status || undefined,
    }),
  });
}

export async function strixTodoMarkDone(todoId: string): Promise<any> {
  return authFetch(`${API_PREFIX}/strix/todo/mark-done`, {
    method: 'POST',
    body: JSON.stringify({ todo_id: todoId }),
  });
}

export async function strixTodoMarkPending(todoId: string): Promise<any> {
  return authFetch(`${API_PREFIX}/strix/todo/mark-pending`, {
    method: 'POST',
    body: JSON.stringify({ todo_id: todoId }),
  });
}

export async function strixTodoDelete(todoId: string): Promise<any> {
  return authFetch(`${API_PREFIX}/strix/todo/delete`, {
    method: 'POST',
    body: JSON.stringify({ todo_id: todoId }),
  });
}

export async function strixGetStatus(): Promise<any> {
  return authFetch(`${API_PREFIX}/strix/status`);
}

export async function strixProxyAIAnalyze(reqId?: string, request?: any, response?: any): Promise<any> {
  return authFetch(`${API_PREFIX}/strix/proxy/ai-analyze`, {
    method: 'POST',
    body: JSON.stringify({ req_id: reqId, request, response }),
  });
}

export async function strixTodoAIGenerate(targetType = 'web_application', targetHost = ''): Promise<any> {
  return authFetch(`${API_PREFIX}/strix/todo/ai-generate`, {
    method: 'POST',
    body: JSON.stringify({ target_type: targetType, target_host: targetHost }),
  });
}

export async function strixExportReport(format = 'markdown'): Promise<any> {
  return authFetch(`${API_PREFIX}/strix/export?format=${encodeURIComponent(format)}`, {
    method: 'POST',
    body: JSON.stringify({ format }),
    responseType: format === 'markdown' ? 'text' : 'json',
  });
}

// ── Phase 6: Cloud Security ────────────────────────────────

export async function cloudAudit(tool = '', target = '', flags = ''): Promise<any> {
  return authFetch(`${API_PREFIX}/cloud/audit`, {
    method: 'POST',
    body: JSON.stringify({ tool, target, flags }),
  });
}

export async function cloudListTools(): Promise<any> {
  return authFetch(`${API_PREFIX}/cloud/tools`);
}

export async function cloudCheckTool(toolName: string): Promise<any> {
  return authFetch(`${API_PREFIX}/cloud/check-tool`, {
    method: 'POST',
    body: JSON.stringify({ tool_name: toolName }),
  });
}

export async function cloudDetectProvider(target: string): Promise<any> {
  return authFetch(`${API_PREFIX}/cloud/detect-provider`, {
    method: 'POST',
    body: JSON.stringify({ target }),
  });
}

// ── Phase 6: API Security ──────────────────────────────────

export async function apiDiscover(targetUrl: string): Promise<any> {
  return authFetch(`${API_PREFIX}/api-security/discover`, {
    method: 'POST',
    body: JSON.stringify({ target_url: targetUrl }),
  });
}

export async function apiAuthTest(targetUrl: string): Promise<any> {
  return authFetch(`${API_PREFIX}/api-security/auth-test`, {
    method: 'POST',
    body: JSON.stringify({ target_url: targetUrl }),
  });
}

export async function apiFuzz(targetUrl: string): Promise<any> {
  return authFetch(`${API_PREFIX}/api-security/fuzz`, {
    method: 'POST',
    body: JSON.stringify({ target_url: targetUrl }),
  });
}

export async function apiGraphqlScan(targetUrl: string): Promise<any> {
  return authFetch(`${API_PREFIX}/api-security/graphql-scan`, {
    method: 'POST',
    body: JSON.stringify({ target_url: targetUrl }),
  });
}

// ── Phase 6: OSINT Suite ───────────────────────────────────

export async function osintLookup(source: string, query: string): Promise<any> {
  return authFetch(`${API_PREFIX}/osint/lookup`, {
    method: 'POST',
    body: JSON.stringify({ source, query }),
  });
}

export async function osintFull(domain: string): Promise<any> {
  return authFetch(`${API_PREFIX}/osint/full`, {
    method: 'POST',
    body: JSON.stringify({ domain }),
  });
}

export async function osintSources(): Promise<any> {
  return authFetch(`${API_PREFIX}/osint/sources`);
}

export async function osintCheckSource(source: string): Promise<any> {
  return authFetch(`${API_PREFIX}/osint/check-source`, {
    method: 'POST',
    body: JSON.stringify({ source }),
  });
}

export async function osintCrtsh(domain: string): Promise<any> {
  return authFetch(`${API_PREFIX}/osint/crtsh`, {
    method: 'POST',
    body: JSON.stringify({ domain }),
  });
}

// ── Phase 6: File Upload Testing ───────────────────────────

export async function fileUploadTest(targetUrl: string, fieldName = 'file'): Promise<any> {
  return authFetch(`${API_PREFIX}/file-upload/test`, {
    method: 'POST',
    body: JSON.stringify({ target_url: targetUrl, field_name: fieldName }),
  });
}

export async function fileUploadPrepare(): Promise<any> {
  return authFetch(`${API_PREFIX}/file-upload/prepare`, {
    method: 'POST',
  });
}

export async function fileUploadBypasses(): Promise<any> {
  return authFetch(`${API_PREFIX}/file-upload/bypasses`);
}

export async function fileUploadShells(): Promise<any> {
  return authFetch(`${API_PREFIX}/file-upload/shells`);
}

// ── Phase 7: Linux PE ──────────────────────────────────────

export async function linuxPeSuid(): Promise<any> {
  return authFetch(`${API_PREFIX}/linux-pe/suid`, { method: 'POST' });
}

export async function linuxPeKernel(): Promise<any> {
  return authFetch(`${API_PREFIX}/linux-pe/kernel`, { method: 'POST' });
}

export async function linuxPeCron(): Promise<any> {
  return authFetch(`${API_PREFIX}/linux-pe/cron`, { method: 'POST' });
}

export async function linuxPeFull(targetIp = '127.0.0.1'): Promise<any> {
  return authFetch(`${API_PREFIX}/linux-pe/full`, {
    method: 'POST',
    body: JSON.stringify({ target_ip: targetIp }),
  });
}

// ── Phase 7: Windows PE ────────────────────────────────────

export async function windowsPeServices(): Promise<any> {
  return authFetch(`${API_PREFIX}/windows-pe/services`, { method: 'POST' });
}

export async function windowsPeRegistry(): Promise<any> {
  return authFetch(`${API_PREFIX}/windows-pe/registry`, { method: 'POST' });
}

export async function windowsPeTokens(): Promise<any> {
  return authFetch(`${API_PREFIX}/windows-pe/tokens`, { method: 'POST' });
}

export async function windowsPeChecklist(): Promise<any> {
  return authFetch(`${API_PREFIX}/windows-pe/checklist`);
}

// ── Phase 7: Pivoting ──────────────────────────────────────

export async function pivotingTools(): Promise<any> {
  return authFetch(`${API_PREFIX}/pivoting/tools`);
}

export async function pivotingSetup(tool: string, jumpHost: string, targetNet = '', localPort = 1080, username = 'root'): Promise<any> {
  return authFetch(`${API_PREFIX}/pivoting/setup`, {
    method: 'POST',
    body: JSON.stringify({ tool, jump_host: jumpHost, target_net: targetNet, local_port: localPort, username }),
  });
}

export async function pivotingStrategy(scenario: string): Promise<any> {
  return authFetch(`${API_PREFIX}/pivoting/strategy`, {
    method: 'POST',
    body: JSON.stringify({ scenario }),
  });
}

// ── Phase 7: Payload Extras ────────────────────────────────

export async function generateReverseShell(lhost: string, lport: number, lang = 'python'): Promise<any> {
  return authFetch(`${API_PREFIX}/payload/reverse-shell`, {
    method: 'POST',
    body: JSON.stringify({ lhost, lport, lang }),
  });
}

export async function generateWebShell(lang = 'php'): Promise<any> {
  return authFetch(`${API_PREFIX}/payload/web-shell`, {
    method: 'POST',
    body: JSON.stringify({ lang }),
  });
}

export async function listPayloadTypes(): Promise<any> {
  return authFetch(`${API_PREFIX}/payload/types`);
}

export async function listPayloadEncoders(): Promise<any> {
  return authFetch(`${API_PREFIX}/payload/encoders`);
}

// ── Phase 8: Vulnerability Aggregator ──────────────────────

export async function vulnAggregate(text: string, source: string, target = ''): Promise<any> {
  return authFetch(`${API_PREFIX}/vuln-aggregator/aggregate`, {
    method: 'POST',
    body: JSON.stringify({ text, source, target }),
  });
}

export async function vulnNormalize(tool: string, output: string, target = ''): Promise<any> {
  return authFetch(`${API_PREFIX}/vuln-aggregator/normalize`, {
    method: 'POST',
    body: JSON.stringify({ tool, output, target }),
  });
}

export async function vulnSummary(findingsJson = '[]'): Promise<any> {
  return authFetch(`${API_PREFIX}/vuln-aggregator/summary`, {
    method: 'POST',
    body: JSON.stringify({ findings_json: findingsJson }),
  });
}

// ── Phase 8: Report Generator ──────────────────────────────

export async function genReport(findingsJson = '[]', title = 'Security Assessment Report', fmt = 'md'): Promise<any> {
  return authFetch(`${API_PREFIX}/report/generate`, {
    method: 'POST',
    body: JSON.stringify({ findings_json: findingsJson, title, fmt }),
  });
}

export async function genEvidenceReport(evidenceLogPath = ''): Promise<any> {
  return authFetch(`${API_PREFIX}/report/evidence`, {
    method: 'POST',
    body: JSON.stringify({ evidence_log_path: evidenceLogPath }),
  });
}

export async function listReports(): Promise<any> {
  return authFetch(`${API_PREFIX}/report/list`);
}

export async function downloadReportFile(filename: string): Promise<Blob> {
  return authFetch(`${API_PREFIX}/report/download/${encodeURIComponent(filename)}`, {
    responseType: 'blob',
  });
}

// ── Phase 8: Workflow Automation ───────────────────────────

export async function automationRunWorkflow(workflowName: string, target = ''): Promise<any> {
  return authFetch(`${API_PREFIX}/automation/run`, {
    method: 'POST',
    body: JSON.stringify({ workflow_name: workflowName, target }),
  });
}

export async function automationListWorkflows(): Promise<any> {
  return authFetch(`${API_PREFIX}/automation/workflows`);
}

export async function automationCreateWorkflow(name: string, description: string, stepsJson: string): Promise<any> {
  return authFetch(`${API_PREFIX}/automation/workflows`, {
    method: 'POST',
    body: JSON.stringify({ name, description, steps_json: stepsJson }),
  });
}

export async function automationScheduleTask(name: string, workflow: string, schedule = 'manual', target = ''): Promise<any> {
  return authFetch(`${API_PREFIX}/automation/schedule`, {
    method: 'POST',
    body: JSON.stringify({ name, workflow, schedule, target }),
  });
}

export async function automationListSchedules(): Promise<any> {
  return authFetch(`${API_PREFIX}/automation/schedules`);
}

export async function automationRemoveSchedule(taskId: string): Promise<any> {
  return authFetch(`${API_PREFIX}/automation/schedules/remove`, {
    method: 'POST',
    body: JSON.stringify({ task_id: taskId }),
  });
}

// ── Phase 8: Multi-Agent Collaboration ─────────────────────

export async function collabShareFinding(title: string, content: string, source = 'manual', tags = '', severity = 'info'): Promise<any> {
  return authFetch(`${API_PREFIX}/collaboration/share`, {
    method: 'POST',
    body: JSON.stringify({ title, content, source, tags, severity }),
  });
}

export async function collabGetFindings(tag = '', severity = '', source = ''): Promise<any> {
  return authFetch(`${API_PREFIX}/collaboration/findings?tag=${encodeURIComponent(tag)}&severity=${encodeURIComponent(severity)}&source=${encodeURIComponent(source)}`);
}

export async function collabGetFinding(findingId: string): Promise<any> {
  return authFetch(`${API_PREFIX}/collaboration/findings/${encodeURIComponent(findingId)}`);
}

export async function collabUpdateFinding(findingId: string, title = '', content = '', severity = ''): Promise<any> {
  return authFetch(`${API_PREFIX}/collaboration/findings/update`, {
    method: 'POST',
    body: JSON.stringify({ finding_id: findingId, title, content, severity }),
  });
}

export async function collabDeleteFinding(findingId: string): Promise<any> {
  return authFetch(`${API_PREFIX}/collaboration/findings/delete`, {
    method: 'POST',
    body: JSON.stringify({ finding_id: findingId }),
  });
}

export async function collabStats(): Promise<any> {
  return authFetch(`${API_PREFIX}/collaboration/stats`);
}

// ── Phase 9: AD Security ────────────────────────────

export async function adEnum(domain: string, dcIp: string, username = '', password = ''): Promise<any> {
  return authFetch(`${API_PREFIX}/ad/enum`, {
    method: 'POST',
    body: JSON.stringify({ domain, dc_ip: dcIp, username, password }),
  });
}

export async function adAttack(domain: string, dcIp: string, vector: string, username = '', password = ''): Promise<any> {
  return authFetch(`${API_PREFIX}/ad/attack`, {
    method: 'POST',
    body: JSON.stringify({ domain, dc_ip: dcIp, vector, username, password }),
  });
}

export async function adVectors(): Promise<any> {
  return authFetch(`${API_PREFIX}/ad/vectors`);
}

export async function adBloodhound(domain: string, dcIp: string, username: string, password: string): Promise<any> {
  return authFetch(`${API_PREFIX}/ad/bloodhound`, {
    method: 'POST',
    body: JSON.stringify({ domain, dc_ip: dcIp, username, password }),
  });
}

// ── Phase 9: Container Security ─────────────────────

export async function containerEnum(targetContext = ''): Promise<any> {
  return authFetch(`${API_PREFIX}/container/enum`, {
    method: 'POST',
    body: JSON.stringify({ target_context: targetContext }),
  });
}

export async function containerEscapeCheck(): Promise<any> {
  return authFetch(`${API_PREFIX}/container/escape-check`, {
    method: 'POST',
    body: JSON.stringify({}),
  });
}

export async function containerK8sAudit(): Promise<any> {
  return authFetch(`${API_PREFIX}/container/k8s-audit`, {
    method: 'POST',
    body: JSON.stringify({}),
  });
}

export async function containerEscapeTechniques(): Promise<any> {
  return authFetch(`${API_PREFIX}/container/escape-techniques`);
}

export async function containerTools(): Promise<any> {
  return authFetch(`${API_PREFIX}/container/tools`);
}

// ── Phase 9: Wireless & IoT ─────────────────────────

export async function wirelessWifiScan(interface_ = 'wlan0'): Promise<any> {
  return authFetch(`${API_PREFIX}/wireless/wifi-scan`, {
    method: 'POST',
    body: JSON.stringify({ interface: interface_ }),
  });
}

export async function wirelessBtScan(): Promise<any> {
  return authFetch(`${API_PREFIX}/wireless/bt-scan`, {
    method: 'POST',
    body: JSON.stringify({}),
  });
}

export async function wirelessFirmwareAnalysis(filepath: string): Promise<any> {
  return authFetch(`${API_PREFIX}/wireless/firmware-analysis`, {
    method: 'POST',
    body: JSON.stringify({ filepath }),
  });
}

export async function wirelessTools(): Promise<any> {
  return authFetch(`${API_PREFIX}/wireless/tools`);
}

export async function wirelessFirmwareTools(): Promise<any> {
  return authFetch(`${API_PREFIX}/wireless/firmware-tools`);
}

// ── Phase 9: Orchestrator / Integration ─────────────

export async function orchestratorAssessment(target: string, focus = 'web'): Promise<any> {
  return authFetch(`${API_PREFIX}/orchestrator/assessment`, {
    method: 'POST',
    body: JSON.stringify({ target, focus }),
  });
}

export async function orchestratorPhases(): Promise<any> {
  return authFetch(`${API_PREFIX}/orchestrator/phases`);
}

export async function orchestratorPhaseDetail(phaseId: string): Promise<any> {
  return authFetch(`${API_PREFIX}/orchestrator/phases/${encodeURIComponent(phaseId)}`);
}

export async function orchestratorPlan(target: string, focus = 'web'): Promise<any> {
  return authFetch(`${API_PREFIX}/orchestrator/plan`, {
    method: 'POST',
    body: JSON.stringify({ target, focus }),
  });
}

export async function orchestratorRoles(): Promise<any> {
  return authFetch(`${API_PREFIX}/orchestrator/roles`);
}

// ── Universal File Upload & Artifact Management ────────────

export interface UploadResult {
  status: string;
  filename: string;
  stored_name: string;
  filepath: string;
  size: number;
  sha256: string;
  content_type: string;
  category: string;
}

export async function uploadFile(file: File, category = 'general'): Promise<UploadResult> {
  const formData = new FormData();
  formData.append('file', file);
  formData.append('category', category);

  return authFetch(`${API_PREFIX}/upload/file`, {
    method: 'POST',
    body: formData,
  });
}

export async function listUploadedFiles(): Promise<{ files: any[] }> {
  return authFetch(`${API_PREFIX}/upload/list`);
}

export async function downloadUploadedFile(filename: string): Promise<Blob> {
  return authFetch(`${API_PREFIX}/upload/download/${encodeURIComponent(filename)}`, {
    responseType: 'blob',
  });
}

// ── Benchmark Evaluation & Stability History ───────────────────

export async function getBenchmarkManifest(): Promise<any> {
  return authFetch(`${API_PREFIX}/benchmark/manifest`);
}

export async function importBenchmarkRun(payload: {
  run_id?: string;
  observations?: any[];
  tool_call_count?: number;
  elapsed_seconds?: number;
}): Promise<any> {
  return authFetch(`${API_PREFIX}/benchmark/import`, {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function compareBenchmarkRuns(runs?: any[]): Promise<any> {
  return authFetch(`${API_PREFIX}/benchmark/compare`, {
    method: 'POST',
    body: JSON.stringify(runs ? { runs } : {}),
  });
}

export async function getBenchmarkHistory(): Promise<any[]> {
  return authFetch(`${API_PREFIX}/benchmark/history`);
}

// ── CVE Deep Intelligence (vuln-intel) ─────────────────────────

export async function getVulnIntelCves(hours = 24, severity = 'HIGH,CRITICAL'): Promise<any> {
  const qs = formatQueryString({ hours, severity });
  return authFetch(`${API_PREFIX}/vuln-intel/cves${qs}`);
}

export async function analyzeVulnIntelCve(cveId: string): Promise<any> {
  return authFetch(`${API_PREFIX}/vuln-intel/cves/${encodeURIComponent(cveId)}/analyze`);
}

export async function getVulnIntelExploits(cveId: string): Promise<any> {
  return authFetch(`${API_PREFIX}/vuln-intel/cves/${encodeURIComponent(cveId)}/exploits`);
}

export async function getVulnIntelFull(cveId: string): Promise<any> {
  return authFetch(`${API_PREFIX}/vuln-intel/cves/${encodeURIComponent(cveId)}/full`);
}

// ── Blue Team Log Analysis, Suricata & Enterprise Integrations ─

export async function analyzeBlueLog(log: string, caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/blue/analyze-log`, 'POST', { log });
}

export async function generateSuricataRule(type: string, target = 'any', caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/blue/suricata-rule`, 'POST', { type, target });
}

export async function monitorBlueThreat(log: string, caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/blue/monitor`, 'POST', { log });
}

export async function testWazohConnection(): Promise<any> {
  return authFetch(`${API_PREFIX}/integrations/wazoh/test`, { method: 'POST' });
}

export async function testZabbixConnection(): Promise<any> {
  return authFetch(`${API_PREFIX}/integrations/zabbix/test`, { method: 'POST' });
}

// ── Graph SARIF & MCP Tool Discovery ───────────────────────────

export async function getGraphSarif(caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/graph/sarif`, 'GET');
}

export async function getGraphTools(caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/graph/tools`, 'GET');
}

// ── Extended OSINT, Red Tool Check & Admin Missions ────────────

export async function osintSubdomains(domain: string): Promise<any> {
  return authFetch(`${API_PREFIX}/osint/subdomains`, {
    method: 'POST',
    body: JSON.stringify({ domain }),
  });
}

export async function osintWaf(domain: string): Promise<any> {
  return authFetch(`${API_PREFIX}/osint/waf`, {
    method: 'POST',
    body: JSON.stringify({ domain }),
  });
}

export async function osintIdentities(username: string, site?: string, timeout = 15): Promise<any> {
  return authFetch(`${API_PREFIX}/osint/identities`, {
    method: 'POST',
    body: JSON.stringify({ username, ...(site ? { site } : {}), timeout }),
  });
}

export async function osintBrowse(url: string, timeoutMs = 15000): Promise<any> {
  return authFetch(`${API_PREFIX}/osint/browse`, {
    method: 'POST',
    body: JSON.stringify({ url, timeout_ms: timeoutMs }),
  });
}

export async function osintMission(domain: string, username?: string, includeBrowser = true, browserTimeoutMs = 12000): Promise<any> {
  return authFetch(`${API_PREFIX}/osint/mission`, {
    method: 'POST',
    body: JSON.stringify({
      domain,
      ...(username ? { username } : {}),
      include_browser: includeBrowser,
      browser_timeout_ms: browserTimeoutMs,
    }),
  });
}

export async function checkRedTool(tool: string): Promise<any> {
  return authFetch(`${API_PREFIX}/red/tools/check`, {
    method: 'POST',
    body: JSON.stringify({ tool }),
  });
}

export async function getAllMissions(caller?: ApiCaller): Promise<any> {
  return invokeEndpoint(caller, `${API_PREFIX}/missions/all`, 'GET');
}

// ── Workspace Notes CRUD ───────────────────────────────────────

export async function listNotes(params?: { category?: string; tags?: string; search?: string; include_content?: boolean }): Promise<any> {
  const qs = formatQueryString(params);
  return authFetch(`${API_PREFIX}/notes/${qs}`);
}

export async function getNote(noteId: string): Promise<any> {
  return authFetch(`${API_PREFIX}/notes/${encodeURIComponent(noteId)}`);
}

export async function createNote(payload: { title: string; content: string; category?: string; tags?: string[] }): Promise<any> {
  return authFetch(`${API_PREFIX}/notes/`, {
    method: 'POST',
    body: JSON.stringify({ category: 'general', tags: [], ...payload }),
  });
}

export async function updateNote(noteId: string, payload: { title?: string; content?: string; tags?: string[] }): Promise<any> {
  return authFetch(`${API_PREFIX}/notes/${encodeURIComponent(noteId)}`, {
    method: 'PATCH',
    body: JSON.stringify(payload),
  });
}

export async function deleteNote(noteId: string): Promise<any> {
  return authFetch(`${API_PREFIX}/notes/${encodeURIComponent(noteId)}`, {
    method: 'DELETE',
  });
}
