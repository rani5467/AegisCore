import { describe, it, expect, vi, beforeEach } from 'vitest';
import { renderHook, act } from '@testing-library/react';

beforeEach(() => {
  localStorage.clear();
});

describe('useApi hook', () => {
  it('should have default config', async () => {
    const { useApi } = await import('../hooks/useApi.js');
    const { result } = renderHook(() => useApi());

    expect(result.current.config.apiUrl).toBe('http://localhost:8005');
    expect(result.current.backendOnline).toBe(false);
  });

  it('should persist config to localStorage', async () => {
    const { useApi } = await import('../hooks/useApi.js');
    const { result } = renderHook(() => useApi());

    act(() => {
      result.current.setConfig({ apiUrl: 'http://localhost:9000' });
    });

    const saved = JSON.parse(localStorage.getItem('cyberai_cfg'));
    expect(saved.apiUrl).toBe('http://localhost:9000');
  });
});
