/**
 * CyberAI Agent — Centralized API Service
 * All frontend ↔ backend communication goes through here.
 * NO mock data. NO fake responses. Backend-only.
 */

const TOKEN_KEY = 'cyberai_token';
const USER_KEY = 'cyberai_user';

export function getBaseUrl() {
  try {
    const saved = localStorage.getItem('cyberai_cfg');
    if (saved) {
      const cfg = JSON.parse(saved);
      return cfg.apiUrl || '';
    }
  } catch (e) {}
  return '';
}

// ──────────────────────────────────────────────
// Token management
// ──────────────────────────────────────────────
export function getToken() {
  return localStorage.getItem(TOKEN_KEY) || '';
}

export function setToken(token) {
  localStorage.setItem(TOKEN_KEY, token);
}

export function clearToken() {
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(USER_KEY);
}

export function getStoredUser() {
  try {
    const raw = localStorage.getItem(USER_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch { return null; }
}

// ──────────────────────────────────────────────
// Auto-login helper (silent, no UI)
// ──────────────────────────────────────────────
let _loginPromise = null;

async function ensureLoggedIn() {
  if (_loginPromise) return _loginPromise;
  _loginPromise = (async () => {
    try {
      const data = await login('admin', 'admin123');
      return data.access_token;
    } catch { return null; } finally { _loginPromise = null; }
  })();
  return _loginPromise;
}

// ──────────────────────────────────────────────
// Core fetch wrapper
// ──────────────────────────────────────────────
async function authFetch(endpoint, opts = {}, _retried = false) {
  const url = getBaseUrl();
  const token = getToken();
  const headers = { ...opts.headers };

  if (token) headers['Authorization'] = `Bearer ${token}`;
  if (!(opts.body instanceof FormData)) headers['Content-Type'] = 'application/json';

  const res = await fetch(`${url}${endpoint}`, { ...opts, headers });

  if (res.status === 401 && !_retried) {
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

// ──────────────────────────────────────────────
// AUTH
// ──────────────────────────────────────────────
export async function login(username, password) {
  const url = getBaseUrl();
  const fd = new FormData();
  fd.append('username', username);
  fd.append('password', password);

  const res = await fetch(`${url}/api/auth/login`, {
    method: 'POST',
    body: fd,
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || 'Identifiants incorrects');
  }
  const data = await res.json();
  setToken(data.access_token);
  localStorage.setItem(USER_KEY, JSON.stringify({ role: data.role, plan: data.plan }));
  return data;
}

export async function getCurrentUser() {
  return authFetch('/api/auth/me');
}

// ──────────────────────────────────────────────
// DASHBOARD
// ──────────────────────────────────────────────
export async function getDashboardStats() {
  return authFetch('/api/dashboard/stats');
}

// ──────────────────────────────────────────────
// ALERTS
// ──────────────────────────────────────────────
export async function getAlerts() {
  return authFetch('/api/alerts');
}

// ──────────────────────────────────────────────
// SCANS (RED TEAM)
// ──────────────────────────────────────────────
export async function startNmapScan(target, scan_type = 'quick', options = '') {
  return authFetch('/api/red/nmap', {
    method: 'POST',
    body: JSON.stringify({ target, scan_type, options }),
  });
}

export async function runNikto(target) {
  return authFetch('/api/red/nikto', {
    method: 'POST',
    body: JSON.stringify({ target, scan_type: 'nikto' }),
  });
}

export async function runSqlmap(target, options = '') {
  return authFetch('/api/red/sqlmap', {
    method: 'POST',
    body: JSON.stringify({ target, scan_type: 'sqlmap', options }),
  });
}

export async function runGobuster(target) {
  return authFetch('/api/red/gobuster', {
    method: 'POST',
    body: JSON.stringify({ target, scan_type: 'gobuster' }),
  });
}

export async function runWhatweb(target) {
  return authFetch('/api/red/whatweb', {
    method: 'POST',
    body: JSON.stringify({ target, scan_type: 'whatweb' }),
  });
}

export async function runMsfvenom(payload_type, lhost, lport, format) {
  return authFetch('/api/red/msfvenom', {
    method: 'POST',
    body: JSON.stringify({ payload_type, lhost, lport, format }),
  });
}

// ──────────────────────────────────────────────
// TERMINAL
// ──────────────────────────────────────────────
export async function execTerminal(command) {
  return authFetch('/api/terminal/exec', {
    method: 'POST',
    body: JSON.stringify({ command }),
  });
}

// ──────────────────────────────────────────────
// BLUE TEAM
// ──────────────────────────────────────────────
export async function getFirewallRules() {
  return authFetch('/api/blue/firewall');
}

export async function blockIP(ip) {
  return authFetch('/api/blue/firewall/block', {
    method: 'POST',
    body: JSON.stringify({ ip }),
  });
}

export async function networkScan(target) {
  return authFetch('/api/blue/network-scan', {
    method: 'POST',
    body: JSON.stringify({ target }),
  });
}

export async function forensicAnalysis(filepath) {
  return authFetch('/api/blue/forensic', {
    method: 'POST',
    body: JSON.stringify({ filepath }),
  });
}

export async function getIncidentLogs() {
  return authFetch('/api/blue/logs');
}

// ──────────────────────────────────────────────
// THREAT INTEL
// ──────────────────────────────────────────────
export async function getCVEFeed() {
  return authFetch('/api/threat/cve-feed');
}

export async function checkIOC(indicator) {
  return authFetch(`/api/threat/ioc-check/${encodeURIComponent(indicator)}`);
}

// ──────────────────────────────────────────────
// AI CHAT
// ──────────────────────────────────────────────
export async function sendChat(message, model = 'claude') {
  return authFetch('/api/ai/chat', {
    method: 'POST',
    body: JSON.stringify({ message, model, context: 'soc' }),
  });
}

export async function getLearningLog() {
  return authFetch('/api/ai/learning-log');
}

// ──────────────────────────────────────────────
// SOC RULES
// ──────────────────────────────────────────────
export async function getSOCRules() {
  return authFetch('/api/soc/rules');
}

export async function addSOCRule(condition, action, priority = 'medium') {
  return authFetch('/api/soc/rules', {
    method: 'POST',
    body: JSON.stringify({ condition, action, priority }),
  });
}

// ──────────────────────────────────────────────
// REPORT
// ──────────────────────────────────────────────
export async function generateReport(type = 'pentest', target = '192.168.1.0/24', findings = [], chat_history = []) {
  return authFetch('/api/report/generate', {
    method: 'POST',
    body: JSON.stringify({ type, target, findings, chat_history }),
  });
}

// ──────────────────────────────────────────────
// CONFIG
// ──────────────────────────────────────────────
export async function updateBackendConfig(payload) {
  return authFetch('/api/config/update', {
    method: 'POST',
    body: JSON.stringify({
      claudeKey: payload.claudeKey,
      deepseekKey: payload.deepseekKey,
      geminiKey: payload.geminiKey,
      geminiModel: payload.geminiModel,
      virustotalKey: payload.virustotalKey,
      deepseekKey: payload.deepseekKey,
      redisHost: payload.redisHost,
      redisPort: payload.redisPort,
      model: payload.model,
      hexstrikeMode: payload.hexstrikeMode,
      hexstrikeApiKey: payload.hexstrikeApiKey,
      ollamaCloudKey: payload.ollamaCloudKey,
      ollamaModel: payload.ollamaModel
    }),
  });
}

// ──────────────────────────────────────────────
// HEALTH
// ──────────────────────────────────────────────
export async function checkHealth() {
  const url = getBaseUrl();
  const res = await fetch(`${url}/api/health`, {
    signal: AbortSignal.timeout(3000),
  });
  if (!res.ok) throw new Error('Backend offline');
  return res.json();
}

// ──────────────────────────────────────────────
// WEBSOCKET
// ──────────────────────────────────────────────
export function websocketConnect(onMessage, onError) {
  const baseUrl = getBaseUrl().replace('http://', 'ws://').replace('https://', 'wss://');
  const clientId = 'frontend-' + Date.now();
  const ws = new WebSocket(`${baseUrl}/ws/${clientId}`);

  ws.onopen = () => console.log('[WS] Connected to backend');
  ws.onmessage = (event) => {
    try {
      const data = JSON.parse(event.data);
      if (onMessage) onMessage(data);
    } catch (e) { console.error('[WS] Parse error', e); }
  };
  ws.onerror = (e) => {
    console.error('[WS] Error', e);
    if (onError) onError(e);
  };
  ws.onclose = () => {
    console.log('[WS] Disconnected, reconnecting in 5s...');
    setTimeout(() => websocketConnect(onMessage, onError), 5000);
  };

  return ws;
}

export async function apiCall(endpoint, method = 'GET', body = null) {
  const opts = { method };
  if (body) opts.body = JSON.stringify(body);
  return authFetch(endpoint, opts);
}
