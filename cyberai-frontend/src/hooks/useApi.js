import { useState, useCallback, useEffect, useRef } from 'react';
import {
  login as apiLogin,
  getCurrentUser,
  checkHealth,
  getToken,
  apiCall,
  websocketConnect,
} from '../services/api';

const DEFAULT_CFG = {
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
  ollamaCloudKey: '',
  ollamaModel: 'glm-5.1:cloud',
};

export function useApi() {
  const [backendOnline, setBackendOnline] = useState(false);
  const [user, setUser] = useState(null);
  const wsRef = useRef(null);
  const [config, setConfigState] = useState(() => {
    try {
      const saved = localStorage.getItem('cyberai_cfg');
      if (saved) {
        let parsed = JSON.parse(saved);
        // Migration: If they have the old default 'gemini-1.5-pro', force it to 'gemini-1.5-flash'
        if (parsed.geminiModel === 'gemini-1.5-pro') {
          parsed.geminiModel = 'gemini-1.5-flash';
        }
        if (parsed.apiUrl === 'http://localhost:8000') {
          parsed.apiUrl = 'http://localhost:8005';
        }
        return { ...DEFAULT_CFG, ...parsed };
      }
      return { ...DEFAULT_CFG };
    } catch { 
      return { ...DEFAULT_CFG }; 
    }
  });

  const setConfig = useCallback((next) => {
    setConfigState(next);
    localStorage.setItem('cyberai_cfg', JSON.stringify(next));
  }, []);

  // Login function
  const login = useCallback(async (username = 'admin', password = 'admin123') => {
    try {
      const data = await apiLogin(username, password);
      setUser({ username, role: data.role, plan: data.plan });
      return true;
    } catch {
      return false;
    }
  }, []);

  // Try connecting to backend
  const tryConnect = useCallback(async () => {
    try {
      await checkHealth();
      setBackendOnline(true);

      // Always get a fresh token on connect
      const loggedIn = await login();
      if (loggedIn) {
        try {
          const me = await getCurrentUser();
          setUser(me);
        } catch { /* token just set, should work */ }
      }
      return true;
    } catch {
      setBackendOnline(false);
      return false;
    }
  }, [login]);

  // WebSocket connection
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

  // Auto-connect on mount
  useEffect(() => { tryConnect(); }, [tryConnect]);

  // Legacy `call` bridge — auth is handled automatically inside apiCall
  const call = useCallback(async (endpoint, method = 'GET', body = null) => {
    try {
      return await apiCall(endpoint, method, body);
    } catch (e) {
      console.warn(`[API] ${endpoint} failed:`, e.message);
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
