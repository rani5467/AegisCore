const TOKEN_KEY = 'cyberai_token';
const USER_KEY = 'cyberai_user';
const API_PREFIX = '/api/v1';

interface LoginResponse {
  access_token: string;
  token_type: string;
  role: string;
  plan: string;
}

interface UserInfo {
  username: string;
  role: string;
  plan: string;
  email?: string;
}

interface ConfigPayload {
  claudeKey?: string;
  deepseekKey?: string;
  geminiKey?: string;
  geminiModel?: string;
  virustotalKey?: string;
  redisHost?: string;
  redisPort?: number;
  model?: string;
  hexstrikeMode?: string;
  hexstrikeApiKey?: string;
  ollamaCloudKey?: string;
  ollamaModel?: string;
  grokKey?: string;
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
      return cfg.apiUrl || '';
    }
  } catch { /* ignore */ }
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
}

export function getStoredUser(): UserInfo | null {
  try {
    const raw = localStorage.getItem(USER_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch { return null; }
}

let _loginPromise: Promise<string | null> | null = null;

async function ensureLoggedIn(): Promise<string | null> {
  if (_loginPromise) return _loginPromise;
  _loginPromise = (async () => {
    try {
      const stored = getStoredUser();
      if (!stored) return null;
      const data = await authFetch(`${API_PREFIX}/auth/refresh`, { method: 'POST' }, true);
      setToken(data.access_token);
      return data.access_token;
    } catch {
      clearToken();
      return null;
    }
  })();
  const result = await _loginPromise;
  _loginPromise = null;
  return result;
}

interface FetchOpts extends RequestInit {
  headers?: Record<string, string>;
}

async function authFetch(endpoint: string, opts: FetchOpts = {}, _retried = false): Promise<any> {
  const url = getBaseUrl();
  const token = getToken();
  const headers: Record<string, string> = { ...opts.headers as Record<string, string> };

  if (token) headers['Authorization'] = `Bearer ${token}`;
  if (!(opts.body instanceof FormData)) headers['Content-Type'] = 'application/json';

  const res = await fetch(`${url}${endpoint}`, { ...opts, headers });

  if (res.status === 401 && !_retried) {
    clearToken();
    const newToken = await ensureLoggedIn();
    if (newToken) return authFetch(endpoint, opts, true);
    throw new Error('AUTH_FAILED');
  }

  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(err.detail || err.error || `HTTP ${res.status}`);
  }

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
    throw new Error(err.detail || 'Identifiants incorrects');
  }
  const data: LoginResponse = await res.json();
  setToken(data.access_token);
  localStorage.setItem(USER_KEY, JSON.stringify({ role: data.role, plan: data.plan }));
  return data;
}

export async function getCurrentUser(): Promise<any> {
  return authFetch(`${API_PREFIX}/auth/me`);
}

export async function refreshToken(): Promise<string | null> {
  try {
    const data = await authFetch(`${API_PREFIX}/auth/refresh`, { method: 'POST' });
    setToken(data.access_token);
    return data.access_token;
  } catch {
    return null;
  }
}

export async function getDashboardStats(): Promise<any> {
  return authFetch(`${API_PREFIX}/dashboard/stats`);
}

export async function getAlerts(): Promise<any> {
  return authFetch(`${API_PREFIX}/soc/alerts`);
}

export async function startNmapScan(target: string, scan_type = 'quick', options = ''): Promise<any> {
  return authFetch(`${API_PREFIX}/red/nmap`, {
    method: 'POST',
    body: JSON.stringify({ target, scan_type, options }),
  });
}

export async function runNikto(target: string): Promise<any> {
  return authFetch(`${API_PREFIX}/red/nikto`, {
    method: 'POST',
    body: JSON.stringify({ target, scan_type: 'nikto' }),
  });
}

export async function runSqlmap(target: string, options = ''): Promise<any> {
  return authFetch(`${API_PREFIX}/red/sqlmap`, {
    method: 'POST',
    body: JSON.stringify({ target, scan_type: 'sqlmap', options }),
  });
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

export async function runMsfvenom(payload_type: string, lhost: string, lport: string, format: string): Promise<any> {
  return authFetch(`${API_PREFIX}/red/msfvenom`, {
    method: 'POST',
    body: JSON.stringify({ payload_type, lhost, lport, format }),
  });
}

export async function execTerminal(command: string): Promise<any> {
  return authFetch(`${API_PREFIX}/terminal/exec`, {
    method: 'POST',
    body: JSON.stringify({ command }),
  });
}

export async function getFirewallRules(): Promise<any> {
  return authFetch(`${API_PREFIX}/blue/firewall`);
}

export async function blockIP(ip: string): Promise<any> {
  return authFetch(`${API_PREFIX}/blue/firewall/block`, {
    method: 'POST',
    body: JSON.stringify({ ip }),
  });
}

export async function networkScan(target: string): Promise<any> {
  return authFetch(`${API_PREFIX}/blue/network-scan`, {
    method: 'POST',
    body: JSON.stringify({ target }),
  });
}

export async function forensicAnalysis(filepath: string): Promise<any> {
  return authFetch(`${API_PREFIX}/blue/forensic/metadata?filepath=${encodeURIComponent(filepath)}`, {
    method: 'POST',
  });
}

export async function getIncidentLogs(): Promise<any> {
  return authFetch(`${API_PREFIX}/blue/logs`);
}

export async function getCVEFeed(): Promise<any> {
  return authFetch(`${API_PREFIX}/threat/cve-feed`);
}

export async function checkIOC(indicator: string): Promise<any> {
  return authFetch(`${API_PREFIX}/threat/ioc-check/${encodeURIComponent(indicator)}`);
}

export async function sendChat(message: string, model = 'claude'): Promise<any> {
  return authFetch(`${API_PREFIX}/ai/chat`, {
    method: 'POST',
    body: JSON.stringify({ message, model, context: 'soc' }),
  });
}

export async function getLearningLog(): Promise<any> {
  return authFetch(`${API_PREFIX}/ai/learning-log`);
}

export async function getSOCRules(): Promise<any> {
  return authFetch(`${API_PREFIX}/soc/rules`);
}

export async function addSOCRule(condition: string, action: string, priority = 'medium'): Promise<any> {
  return authFetch(`${API_PREFIX}/soc/rules`, {
    method: 'POST',
    body: JSON.stringify({ condition, action, priority }),
  });
}

export async function generateReport(type = 'pentest', target = '192.168.1.0/24', findings: any[] = [], chat_history: any[] = []): Promise<any> {
  return authFetch(`${API_PREFIX}/dashboard/report/generate`, {
    method: 'POST',
    body: JSON.stringify({ type, target, findings, chat_history }),
  });
}

export async function updateBackendConfig(payload: ConfigPayload): Promise<any> {
  return authFetch(`${API_PREFIX}/config/update`, {
    method: 'POST',
    body: JSON.stringify({
      claudeKey: payload.claudeKey,
      deepseekKey: payload.deepseekKey,
      geminiKey: payload.geminiKey,
      geminiModel: payload.geminiModel,
      virustotalKey: payload.virustotalKey,
      redisHost: payload.redisHost,
      redisPort: payload.redisPort,
      model: payload.model,
      hexstrikeMode: payload.hexstrikeMode,
      hexstrikeApiKey: payload.hexstrikeApiKey,
      ollamaCloudKey: payload.ollamaCloudKey,
      ollamaModel: payload.ollamaModel,
      grokKey: payload.grokKey,
      grokModel: payload.grokModel,
      mcpEnabled: payload.mcpEnabled,
      hexstrikePrimaryModel: payload.hexstrikePrimaryModel,

    }),
  });
}

export async function checkHealth(): Promise<any> {
  const url = getBaseUrl();
  const res = await fetch(`${url}${API_PREFIX}/health`, {
    signal: AbortSignal.timeout(3000),
  });
  if (!res.ok) throw new Error('Backend offline');
  return res.json();
}

export function websocketConnect(onMessage?: WSCallback, onError?: WSErrorCallback): WebSocket {
  const baseUrl = getBaseUrl().replace('http://', 'ws://').replace('https://', 'wss://');
  const clientId = 'frontend-' + Date.now();
  const token = getToken();
  const protocols = token ? [token] : [];
  const ws = new WebSocket(`${baseUrl}/ws/${clientId}`, protocols.length ? protocols : undefined);

  ws.onopen = () => console.log('[WS] Connected to backend');
  ws.onmessage = (event: MessageEvent) => {
    try {
      const data = JSON.parse(event.data);
      if (onMessage) onMessage(data);
    } catch (e) { console.error('[WS] Parse error', e); }
  };
  ws.onerror = (e: Event) => {
    console.error('[WS] Error', e);
    if (onError) onError(e);
  };
  ws.onclose = (e) => {
    if (e.code === 4001 || e.code === 403) {
      clearToken();
      console.log('[WS] Auth failed — token cleared.');
    }
    console.log('[WS] Disconnected, reconnecting in 5s...');
    setTimeout(() => websocketConnect(onMessage, onError), 5000);
  };

  return ws;
}

export async function apiCall(endpoint: string, method = 'GET', body: any = null): Promise<any> {
  const opts: FetchOpts = { method };
  if (body) opts.body = JSON.stringify(body);
  return authFetch(endpoint, opts);
}

// ── Ghidra RE Lab API ────────────────────────────────────────────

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

// ── Phase 3: Process Management ────────────────────────────────

export async function listProcesses(): Promise<any> {
  return authFetch(`${API_PREFIX}/processes/list`);
}

export async function processStatus(pid: number): Promise<any> {
  return authFetch(`${API_PREFIX}/processes/status/${pid}`);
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

export async function executeCommandAsync(command: string, useCache = true): Promise<any> {
  return authFetch(`${API_PREFIX}/process/execute-async`, {
    method: 'POST',
    body: JSON.stringify({ command, use_cache: useCache }),
  });
}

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

export async function strixProxySendRequest(method: string, url: string, headers: Record<string, string> = {}, body = ''): Promise<any> {
  return authFetch(`${API_PREFIX}/strix/proxy/send-request`, {
    method: 'POST',
    body: JSON.stringify({ method, url, headers, body }),
  });
}

export async function strixProxyRepeatRequest(reqId: string, modifications: Record<string, any> = {}): Promise<any> {
  return authFetch(`${API_PREFIX}/strix/proxy/repeat-request`, {
    method: 'POST',
    body: JSON.stringify({ req_id: reqId, modifications }),
  });
}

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

export async function strixPythonCreateSession(code = ''): Promise<any> {
  return authFetch(`${API_PREFIX}/strix/python/create-session`, {
    method: 'POST',
    body: JSON.stringify({ initial_code: code || undefined }),
  });
}

export async function strixPythonExecute(code: string, sessionId = 'default'): Promise<any> {
  return authFetch(`${API_PREFIX}/strix/python/execute`, {
    method: 'POST',
    body: JSON.stringify({ code, session_id: sessionId }),
  });
}

export async function strixPythonCloseSession(sessionId = 'default'): Promise<any> {
  return authFetch(`${API_PREFIX}/strix/python/close-session`, {
    method: 'POST',
    body: JSON.stringify({ session_id: sessionId }),
  });
}

export async function strixPythonListSessions(): Promise<any> {
  return authFetch(`${API_PREFIX}/strix/python/sessions`);
}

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
