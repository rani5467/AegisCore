import React from 'react';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import SudoPasswordModal from '../components/SudoPasswordModal';
import SSHPasswordModal from '../components/SSHPasswordModal';
import {
  clearActiveTenantSelectors,
  setActiveTenantSelectors,
  setToken,
  clearToken,
  submitSudoPassword,
  submitSshCredentials,
  ApiError,
} from '../services/api';

describe('Phase 2.4.3 — Batch 1D App Enterprise Credential API Synchronization', () => {
  const originalFetch = globalThis.fetch;
  const originalWebSocket = globalThis.WebSocket;

  beforeEach(() => {
    localStorage.clear();
    clearToken();
    clearActiveTenantSelectors();
    globalThis.WebSocket = vi.fn(() => ({
      close: vi.fn(),
      send: vi.fn(),
      readyState: 1,
      onopen: null,
      onmessage: null,
      onclose: null,
      onerror: null,
    }));
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    globalThis.WebSocket = originalWebSocket;
    vi.restoreAllMocks();
    localStorage.clear();
    clearToken();
    clearActiveTenantSelectors();
  });

  it('1. Wrappers preserve exact endpoint paths, HTTP POST methods, payloads, and tenant headers', async () => {
    setToken('jwt-enterprise-test-token');
    setActiveTenantSelectors({ orgId: 'org-ent-99', wsId: 'ws-ent-42' });

    const requests = [];
    globalThis.fetch = vi.fn(async (url, opts = {}) => {
      requests.push({
        url: String(url),
        method: opts.method || 'GET',
        headers: opts.headers || {},
        body: opts.body ? JSON.parse(opts.body) : undefined,
      });
      return new Response(JSON.stringify({ status: 'Password received' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    // Test submitSudoPassword with object payload
    const sudoRes = await submitSudoPassword({
      request_id: 'dummy-sudo-req-101',
      password: 'dummy-mock-password-alpha',
      mission_id: 'dummy-mission-1',
    });
    expect(sudoRes).toEqual({ status: 'Password received' });

    expect(requests[0].url).toMatch(/\/api\/v1\/enterprise\/sudo_password$/);
    expect(requests[0].method).toBe('POST');
    expect(requests[0].headers['Authorization']).toBe('Bearer jwt-enterprise-test-token');
    expect(requests[0].headers['X-Organization-ID']).toBe('org-ent-99');
    expect(requests[0].headers['X-Workspace-ID']).toBe('ws-ent-42');
    expect(requests[0].body).toEqual({
      request_id: 'dummy-sudo-req-101',
      password: 'dummy-mock-password-alpha',
      mission_id: 'dummy-mission-1',
    });

    // Test submitSshCredentials with object payload
    const sshRes = await submitSshCredentials({
      request_id: 'dummy-ssh-req-202',
      password: 'dummy-mock-password-beta',
    });
    expect(sshRes).toEqual({ status: 'Password received' });

    expect(requests[1].url).toMatch(/\/api\/v1\/enterprise\/ssh_credentials$/);
    expect(requests[1].method).toBe('POST');
    expect(requests[1].headers['Authorization']).toBe('Bearer jwt-enterprise-test-token');
    expect(requests[1].headers['X-Organization-ID']).toBe('org-ent-99');
    expect(requests[1].headers['X-Workspace-ID']).toBe('ws-ent-42');
    expect(requests[1].body).toEqual({
      request_id: 'dummy-ssh-req-202',
      password: 'dummy-mock-password-beta',
    });

    // Test positional parameter support
    await submitSudoPassword('dummy-sudo-req-303', 'dummy-mock-password-gamma');
    expect(requests[2].url).toMatch(/\/api\/v1\/enterprise\/sudo_password$/);
    expect(requests[2].method).toBe('POST');
    expect(requests[2].body).toEqual({
      request_id: 'dummy-sudo-req-303',
      password: 'dummy-mock-password-gamma',
    });

    await submitSshCredentials('dummy-ssh-req-404', 'dummy-mock-password-delta');
    expect(requests[3].url).toMatch(/\/api\/v1\/enterprise\/ssh_credentials$/);
    expect(requests[3].method).toBe('POST');
    expect(requests[3].body).toEqual({
      request_id: 'dummy-ssh-req-404',
      password: 'dummy-mock-password-delta',
    });
  });

  it('2. Wrappers delegate directly to injected caller prop without bypassing caller mock', async () => {
    const mockCaller = vi.fn(async (endpoint, method, body) => {
      return { status: 'mock-caller-ack', endpoint, method, body };
    });

    // Call submitSudoPassword with caller
    const sudoResult = await submitSudoPassword(
      { request_id: 'dummy-req-505', password: 'dummy-mock-password' },
      mockCaller,
    );
    expect(mockCaller).toHaveBeenCalledWith(
      '/api/v1/enterprise/sudo_password',
      'POST',
      { request_id: 'dummy-req-505', password: 'dummy-mock-password' },
    );
    expect(sudoResult.status).toBe('mock-caller-ack');

    // Call submitSshCredentials with caller
    const sshResult = await submitSshCredentials(
      { request_id: 'dummy-req-606', password: 'dummy-mock-password' },
      mockCaller,
    );
    expect(mockCaller).toHaveBeenCalledWith(
      '/api/v1/enterprise/ssh_credentials',
      'POST',
      { request_id: 'dummy-req-606', password: 'dummy-mock-password' },
    );
    expect(sshResult.status).toBe('mock-caller-ack');

    // Positional call with caller
    await submitSudoPassword('dummy-pos-707', 'dummy-mock-password', mockCaller);
    expect(mockCaller).toHaveBeenCalledWith(
      '/api/v1/enterprise/sudo_password',
      'POST',
      { request_id: 'dummy-pos-707', password: 'dummy-mock-password' },
    );

    await submitSshCredentials('dummy-pos-808', 'dummy-mock-password', mockCaller);
    expect(mockCaller).toHaveBeenCalledWith(
      '/api/v1/enterprise/ssh_credentials',
      'POST',
      { request_id: 'dummy-pos-808', password: 'dummy-mock-password' },
    );
  });

  it('3. Sudo elevation submit flow in modal submits through wrapper and handles success', async () => {
    const mockCall = vi.fn(async (url, method, body) => {
      expect(url).toBe('/api/v1/enterprise/sudo_password');
      expect(method).toBe('POST');
      expect(body.request_id).toBe('dummy-sudo-modal-req');
      expect(body.password).toBe('dummy-modal-input-secret');
      return { status: 'Password received' };
    });

    let submitted = false;
    const handleSubmit = async (id, password) => {
      await submitSudoPassword({ request_id: id, password }, mockCall);
      submitted = true;
    };

    const dummyRequest = {
      id: 'dummy-sudo-modal-req',
      command: 'systemctl restart nginx',
      target: '192.168.1.50',
      reason: 'Tier 3 service maintenance',
      timestamp: Date.now(),
    };

    const { container, unmount } = render(
      <SudoPasswordModal
        open={true}
        request={dummyRequest}
        onSubmit={handleSubmit}
        onCancel={() => {}}
      />,
    );

    expect(screen.getByText(/Elevation Required/i)).toBeTruthy();
    expect(screen.getByText(/Tier 3 service maintenance/i)).toBeTruthy();

    const passwordInput = container.querySelector('input[type="password"]');
    expect(passwordInput).toBeTruthy();
    fireEvent.change(passwordInput, { target: { value: 'dummy-modal-input-secret' } });

    const submitBtn = screen.getByRole('button', { name: /AUTHORIZE COMMAND/i });
    fireEvent.click(submitBtn);

    await waitFor(() => {
      expect(mockCall).toHaveBeenCalledTimes(1);
      expect(submitted).toBe(true);
    });

    unmount();
  });

  it('4. SSH credential submit flow in modal submits through wrapper and handles success', async () => {
    const mockCall = vi.fn(async (url, method, body) => {
      expect(url).toBe('/api/v1/enterprise/ssh_credentials');
      expect(method).toBe('POST');
      expect(body.request_id).toBe('dummy-ssh-modal-req');
      expect(body.password).toBe('dummy-ssh-input-secret');
      return { status: 'SSH credentials received' };
    });

    let submitted = false;
    const handleSubmit = async (id, password) => {
      await submitSshCredentials({ request_id: id, password }, mockCall);
      submitted = true;
    };

    const dummySshRequest = {
      id: 'dummy-ssh-modal-req',
      host: '10.0.0.25',
      port: 22,
      username: 'bastion-admin',
      reason: 'Remote pivot inspection',
      timestamp: Date.now(),
    };

    const { container, unmount } = render(
      <SSHPasswordModal
        open={true}
        request={dummySshRequest}
        onSubmit={handleSubmit}
        onCancel={() => {}}
      />,
    );

    expect(screen.getByText(/SSH Access Required/i)).toBeTruthy();
    expect(screen.getByText(/ssh -p 22 bastion-admin@10\.0\.0\.25/i)).toBeTruthy();
    expect(screen.getByText(/Remote pivot inspection/i)).toBeTruthy();

    const passwordInput = container.querySelector('input[type="password"]');
    expect(passwordInput).toBeTruthy();
    fireEvent.change(passwordInput, { target: { value: 'dummy-ssh-input-secret' } });

    const submitBtn = screen.getByRole('button', { name: /CONNECT/i });
    fireEvent.click(submitBtn);

    await waitFor(() => {
      expect(mockCall).toHaveBeenCalledTimes(1);
      expect(submitted).toBe(true);
    });

    unmount();
  });

  it('5. Handles backend rejections (403 Gate Denied) and network errors without silent failure', async () => {
    // 403 HTTP Error test via fetch
    setToken('jwt-test-token');
    globalThis.fetch = vi.fn(async () => {
      return new Response(
        JSON.stringify({ detail: "Sudo credential request 'req-fail' rejected: gate_denied" }),
        { status: 403, headers: { 'Content-Type': 'application/json' } },
      );
    });

    await expect(
      submitSudoPassword({ request_id: 'req-fail', password: 'dummy-bad-pass' }),
    ).rejects.toThrow(/rejected: gate_denied/i);

    // Network transport error test via fetch
    globalThis.fetch = vi.fn(async () => {
      throw new Error('Network transport offline');
    });

    await expect(
      submitSshCredentials({ request_id: 'req-net-fail', password: 'dummy-bad-pass' }),
    ).rejects.toThrow(/Network transport offline/i);

    // Error in modal onSubmit displays error message
    const failingSubmit = async (id, password) => {
      throw new ApiError('Sudo credentials rejected by backend policy', 403, '/api/v1/enterprise/sudo_password');
    };

    const dummyRequest = {
      id: 'dummy-sudo-err-req',
      command: 'iptables -F',
      target: '192.168.1.1',
      reason: 'Flush rules',
      timestamp: Date.now(),
    };

    const { container, unmount } = render(
      <SudoPasswordModal
        open={true}
        request={dummyRequest}
        onSubmit={failingSubmit}
        onCancel={() => {}}
      />,
    );

    const passwordInput = container.querySelector('input[type="password"]');
    expect(passwordInput).toBeTruthy();
    fireEvent.change(passwordInput, { target: { value: 'dummy-fail-secret' } });

    const submitBtn = screen.getByRole('button', { name: /AUTHORIZE COMMAND/i });
    fireEvent.click(submitBtn);

    await waitFor(() => {
      expect(screen.getByText(/Sudo credentials rejected by backend policy/i)).toBeTruthy();
    });

    unmount();
  });
});
