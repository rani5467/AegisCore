import { describe, it, expect, vi, beforeEach } from 'vitest';

beforeEach(() => {
  localStorage.clear();
});

describe('API Service', () => {
  it('should return empty token when not set', async () => {
    const { getToken } = await import('../services/api.js');
    expect(getToken()).toBe('');
  });

  it('should store and retrieve token', async () => {
    const { setToken, getToken } = await import('../services/api.js');
    setToken('test-token-123');
    expect(getToken()).toBe('test-token-123');
  });

  it('should clear token on logout', async () => {
    const { setToken, clearToken, getToken } = await import('../services/api.js');
    setToken('test-token');
    clearToken();
    expect(getToken()).toBe('');
  });

  it('should return default base URL when no config saved', async () => {
    const { getBaseUrl } = await import('../services/api.js');
    expect(getBaseUrl()).toBe('http://localhost:8005');
  });
});
