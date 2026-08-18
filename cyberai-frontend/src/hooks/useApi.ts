import { useState, useCallback, useEffect, useRef } from 'react';
import {
  login as apiLogin,
  getCurrentUser,
  checkHealth,
  getToken,
  clearToken,
  apiCall,
  websocketConnect,
  refreshToken,
} from '../services/api';

interface AppConfig {
  apiUrl: string;
  deepseekKey: string;
  virustotalKey: string;
  redisHost: string;
  redisPort: number;
  model: string;
  geminiModel: string;
  team: string;
  hexstrikeMode: string;
  hexstrikeApiKey: string;
  hexstrikeUnrestricted: boolean;
  ollamaCloudKey: string;
  ollamaModel: string;
  claudeKey: string;
  grokKey: string;
  grokModel: string;
  mcpEnabled: boolean;
  hexstrikePrimaryModel: string;

}

interface User {
  username: string;
  role: string;
  plan: string;
}

interface UseApiReturn {
  call: (endpoint: string, method?: string, body?: any) => Promise<any>;
  config: AppConfig;
  setConfig: (next: AppConfig) => void;
  token: string;
  backendOnline: boolean;
  tryConnect: () => Promise<boolean>;
  login: (username?: string, password?: string) => Promise<boolean>;
  user: User | null;
}

const DEFAULT_CFG: AppConfig = {
  apiUrl: 'http://localhost:8005',
  deepseekKey: '',
  virustotalKey: '',
  redisHost: 'localhost',
  redisPort: 6379,
  model: 'local_gemma',
  geminiModel: 'gemini-3.1-pro-preview',
  team: 'red',
  hexstrikeMode: 'cloud',
  hexstrikeApiKey: '',
  hexstrikeUnrestricted: false,
  ollamaCloudKey: '',
  ollamaModel: 'glm-5.1:cloud',
  claudeKey: '',
  grokKey: '',
  grokModel: 'grok-4.20-reasoning',
  mcpEnabled: false,
  hexstrikePrimaryModel: '',

};

function loadConfig(): AppConfig {
  try {
    const saved = localStorage.getItem('cyberai_cfg');
    if (saved) {
      const parsed = JSON.parse(saved);
      if (parsed.geminiModel === 'gemini-1.5-pro') {
        parsed.geminiModel = 'gemini-1.5-flash';
      }
      if (parsed.apiUrl === 'http://localhost:8000') {
        parsed.apiUrl = 'http://localhost:8005';
      }
      return { ...DEFAULT_CFG, ...parsed };
    }
  } catch { /* ignore */ }
  return { ...DEFAULT_CFG };
}

export function useApi(): UseApiReturn {
  const [backendOnline, setBackendOnline] = useState(false);
  const [user, setUser] = useState<User | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const [config, setConfigState] = useState<AppConfig>(loadConfig);

  const setConfig = useCallback((next: AppConfig) => {
    setConfigState(next);
    // WARNING: API keys stored in localStorage plaintext.
    // In production, use backend-side key management (config/update endpoint).
    // Keys are sent to backend which uses them server-side only.
    localStorage.setItem('cyberai_cfg', JSON.stringify(next));
  }, []);

  const login = useCallback(async (username: string, password: string): Promise<boolean> => {
    try {
      const data = await apiLogin(username, password);
      setUser({ username, role: data.role, plan: data.plan });
      return true;
    } catch {
      return false;
    }
  }, []);

  const tryConnect = useCallback(async (): Promise<boolean> => {
    try {
      await checkHealth();
      if (getToken()) {
        try {
          const me = await getCurrentUser();
          setUser(me);
        } catch {
          clearToken();
        }
      }
      setBackendOnline(true);
      return true;
    } catch {
      setBackendOnline(false);
      return false;
    }
  }, []);

  useEffect(() => {
    if (backendOnline && !wsRef.current) {
      wsRef.current = websocketConnect((event) => {
        window.dispatchEvent(new CustomEvent('cyberai:ws', { detail: event }));
      });
    }
    return () => {
      if (wsRef.current) {
        wsRef.current.close();
        wsRef.current = null;
      }
    };
  }, [backendOnline]);

  useEffect(() => { tryConnect(); }, [tryConnect]);

  // Periodic token refresh (every 6 hours, token expires in 480 min)
  useEffect(() => {
    if (!backendOnline) return;
    const interval = setInterval(async () => {
      await refreshToken();
    }, 6 * 60 * 60 * 1000);
    return () => clearInterval(interval);
  }, [backendOnline]);

  const call = useCallback(async (endpoint: string, method = 'GET', body: any = null): Promise<any> => {
    try {
      return await apiCall(endpoint, method, body);
    } catch (e: any) {
      console.warn(`[API] ${endpoint} failed:`, e.message);
      window.dispatchEvent(new CustomEvent('cyberai:error', {
        detail: { endpoint, message: e.message || 'API request failed' }
      }));
      return null;
    }
  }, []);

  return {
    call,
    config,
    setConfig,
    token: getToken(),
    backendOnline,
    tryConnect,
    login,
    user,
  };
}
