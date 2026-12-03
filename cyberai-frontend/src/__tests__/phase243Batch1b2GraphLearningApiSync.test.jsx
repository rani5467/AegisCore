import React from 'react';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, screen, fireEvent, waitFor, act } from '@testing-library/react';
import AttackGraph from '../components/AttackGraph';
import MitreAttackGraph from '../components/MitreAttackGraph';
import AILearning from '../components/AILearning';
import { TenantProvider } from '../context/TenantContext';
import { Permission } from '../utils/permissions';
import {
  clearActiveTenantSelectors,
  setActiveTenantSelectors,
  setToken,
  clearToken,
  getGraphAttack,
  getGraphChains,
  getCVEFeed,
  getLearningLog,
} from '../services/api';

describe('Phase 2.4.3 — Batch 1B-2 Graph & Learning API Synchronization', () => {
  const originalFetch = globalThis.fetch;
  const originalWebSocket = globalThis.WebSocket;
  const originalResizeObserver = globalThis.ResizeObserver;

  const mockTenantContext = {
    user: {
      username: 'graph_analyst',
      role: 'analyst',
      plan: 'enterprise',
      effective_permissions: Object.values(Permission),
    },
    organizations: [{ id: 'org-graph-1', name: 'Graph Org' }],
    workspaces: [{ id: 'ws-graph-1', name: 'Graph WS' }],
    activeContext: { organization_id: 'org-graph-1', workspace_id: 'ws-graph-1' },
    effectivePermissions: Object.values(Permission),
    tenantSelectionRequired: false,
    tenantLoading: false,
    tenantError: null,
    tenantEpoch: 1,
    isDemoMode: false,
    selectOrganization: async () => true,
    selectWorkspace: async () => true,
  };

  beforeEach(() => {
    localStorage.clear();
    clearToken();
    clearActiveTenantSelectors();
    globalThis.ResizeObserver = class ResizeObserver {
      observe() {}
      unobserve() {}
      disconnect() {}
    };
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
    globalThis.ResizeObserver = originalResizeObserver;
    vi.restoreAllMocks();
    localStorage.clear();
    clearToken();
    clearActiveTenantSelectors();
  });

  it('1. Graph and Learning wrappers preserve exact paths, methods, query strings, and tenant headers', async () => {
    setToken('jwt-graph-1b2-token');
    setActiveTenantSelectors({ orgId: 'org-graph-1', wsId: 'ws-graph-1' });

    const calls = [];
    globalThis.fetch = vi.fn(async (url, opts = {}) => {
      calls.push({
        url: String(url),
        method: opts.method || 'GET',
        headers: opts.headers || {},
        body: opts.body ? JSON.parse(opts.body) : undefined,
      });
      return new Response(JSON.stringify({ ok: true, nodes: [], edges: [], cves: [], log: [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    await getGraphAttack();
    await getGraphChains();
    await getCVEFeed();
    await getCVEFeed('?limit=6');
    await getCVEFeed({ limit: 12 });
    await getLearningLog();

    const expected = [
      { path: '/api/v1/graph/attack', method: 'GET' },
      { path: '/api/v1/graph/chains', method: 'GET' },
      { path: '/api/v1/threat/cve-feed', method: 'GET' },
      { path: '/api/v1/threat/cve-feed?limit=6', method: 'GET' },
      { path: '/api/v1/threat/cve-feed?limit=12', method: 'GET' },
      { path: '/api/v1/ai/learning-log', method: 'GET' },
    ];

    expect(calls).toHaveLength(expected.length);
    calls.forEach((actual, idx) => {
      const exp = expected[idx];
      expect(actual.url.endsWith(exp.path)).toBe(true);
      expect(actual.method).toBe(exp.method);
      expect(actual.headers.Authorization).toBe('Bearer jwt-graph-1b2-token');
      expect(actual.headers['X-Organization-ID']).toBe('org-graph-1');
      expect(actual.headers['X-Workspace-ID']).toBe('ws-graph-1');
    });
  });

  it('2. Graph and Learning wrappers delegate cleanly to injected caller when provided', async () => {
    const caller = vi.fn(async (endpoint, method = 'GET', body = null) => ({
      endpoint,
      method,
      body,
    }));

    await getGraphAttack(caller);
    await getGraphChains(caller);
    await getCVEFeed(caller);
    await getCVEFeed('?limit=6', caller);
    await getCVEFeed({ limit: 15 }, caller);
    await getLearningLog(caller);

    expect(caller).toHaveBeenCalledTimes(6);
    expect(caller).toHaveBeenNthCalledWith(1, '/api/v1/graph/attack', 'GET');
    expect(caller).toHaveBeenNthCalledWith(2, '/api/v1/graph/chains', 'GET');
    expect(caller).toHaveBeenNthCalledWith(3, '/api/v1/threat/cve-feed', 'GET');
    expect(caller).toHaveBeenNthCalledWith(4, '/api/v1/threat/cve-feed?limit=6', 'GET');
    expect(caller).toHaveBeenNthCalledWith(5, '/api/v1/threat/cve-feed?limit=15', 'GET');
    expect(caller).toHaveBeenNthCalledWith(6, '/api/v1/ai/learning-log', 'GET');
  });

  it('3. MitreAttackGraph, AttackGraph, and AILearning route requests through centralized API with tenant headers when call prop is omitted', async () => {
    setToken('jwt-omitted-call-token');
    setActiveTenantSelectors({ orgId: 'org-graph-1', wsId: 'ws-graph-1' });

    const seenUrls = [];
    globalThis.fetch = vi.fn(async (url, opts = {}) => {
      seenUrls.push({
        url: String(url),
        method: opts.method || 'GET',
        headers: opts.headers || {},
      });
      if (String(url).includes('/api/v1/graph/attack')) {
        return new Response(JSON.stringify({
          graph: {
            nodes: [
              { id: 'T1190', data: { id: 'T1190', label: 'Exploit Public-Facing Application' } },
            ],
            edges: [],
          },
          total_nodes: 1,
          total_edges: 0,
          findings_count: 1,
        }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (String(url).includes('/api/v1/graph/chains')) {
        return new Response(JSON.stringify({
          graph: { nodes: [], edges: [] },
          chains: [],
          summary: { chains_created: 0 },
        }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (String(url).includes('/api/v1/threat/cve-feed')) {
        return new Response(JSON.stringify({
          cves: [{ id: 'CVE-2024-1234', cvss: '9.8', description: 'Critical Remote Code Execution' }],
        }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (String(url).includes('/api/v1/ai/learning-log')) {
        return new Response(JSON.stringify({ log: ['Ingested NVD indicators into graph'] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({}), { status: 200, headers: { 'Content-Type': 'application/json' } });
    });

    // 1. MitreAttackGraph without call prop
    const { unmount: unmountMitre } = render(
      <TenantProvider value={mockTenantContext}>
        <MitreAttackGraph />
      </TenantProvider>,
    );

    await waitFor(() => {
      const urls = seenUrls.map((s) => s.url);
      expect(urls.some((u) => u.includes('/api/v1/graph/attack'))).toBe(true);
      expect(screen.getByText('MITRE ATT&CK Navigator')).toBeTruthy();
      expect(screen.getByText('T1190')).toBeTruthy();
    });
    unmountMitre();

    // 2. AttackGraph without call prop
    const { unmount: unmountAttack } = render(
      <TenantProvider value={mockTenantContext}>
        <AttackGraph />
      </TenantProvider>,
    );

    await waitFor(() => {
      const urls = seenUrls.map((s) => s.url);
      expect(urls.some((u) => u.includes('/api/v1/graph/chains'))).toBe(true);
    });
    unmountAttack();

    // 3. AILearning without call prop
    render(
      <TenantProvider value={mockTenantContext}>
        <AILearning />
      </TenantProvider>,
    );

    await waitFor(() => {
      expect(screen.getByText('Neural Intelligence Hub')).toBeTruthy();
    });

    // Verify all outbound requests used authentication and tenant boundary headers
    for (const req of seenUrls) {
      expect(req.headers.Authorization).toBe('Bearer jwt-omitted-call-token');
      expect(req.headers['X-Organization-ID']).toBe('org-graph-1');
      expect(req.headers['X-Workspace-ID']).toBe('ws-graph-1');
    }
  });

  it('4. MitreAttackGraph, AttackGraph, and AILearning delegate to injected call prop', async () => {
    // 1. MitreAttackGraph with mitreCall
    const mitreCall = vi.fn(async (url) => {
      if (url === '/api/v1/graph/attack') {
        return {
          graph: {
            nodes: [
              { id: 'T1190', data: { id: 'T1190', label: 'Exploit Public App' } },
              { id: 'T1059', data: { id: 'T1059', label: 'Command Scripting Interpreter' } },
            ],
            edges: [{ id: 'e1', source: 'T1190', target: 'T1059' }],
          },
          total_nodes: 2,
          total_edges: 1,
          findings_count: 2,
          cvss_scores: [{ cvss: 8.5 }],
        };
      }
      return {};
    });

    const { unmount: unmountMitre } = render(
      <TenantProvider value={mockTenantContext}>
        <MitreAttackGraph call={mitreCall} />
      </TenantProvider>,
    );

    await waitFor(() => {
      expect(mitreCall).toHaveBeenCalledWith('/api/v1/graph/attack', 'GET');
      expect(screen.getByText('T1190')).toBeTruthy();
      expect(screen.getByText('T1059')).toBeTruthy();
    });
    unmountMitre();

    // 2. AttackGraph with attackCall
    const attackCall = vi.fn(async (url) => {
      if (url === '/api/v1/graph/chains') {
        return {
          graph: {
            nodes: [
              { id: 'cn-1', type: 'SURFACE', label: 'Port 80 HTTP', confidence: 0.9, status: 'READY' },
            ],
            edges: [],
          },
          chains: [{ chain_id: 'ch-1', status: 'READY', score: 95, confidence: 0.9, estimated_cost: 'low' }],
          summary: {
            chains_created: 1,
            chains_active: 1,
            chains_blocked: 0,
            chains_succeeded: 0,
            chains_refuted: 0,
            top_chain_score: 95,
          },
        };
      }
      if (url === '/api/v1/graph/attack') {
        return {
          graph: {
            nodes: [{ id: 't-1', label: 'Recon Technique' }],
            edges: [],
          },
          total_nodes: 1,
          total_edges: 0,
          findings_count: 1,
        };
      }
      return {};
    });

    const { unmount: unmountAttack } = render(
      <TenantProvider value={mockTenantContext}>
        <AttackGraph call={attackCall} />
      </TenantProvider>,
    );

    await waitFor(() => {
      expect(attackCall).toHaveBeenCalledWith('/api/v1/graph/chains', 'GET');
      expect(attackCall).toHaveBeenCalledWith('/api/v1/graph/attack', 'GET');
      expect(screen.getByText('1 chains')).toBeTruthy();
    });

    // Click "Techniques" button to trigger attack graph view fetch
    const techniquesBtn = screen.getByRole('button', { name: /Techniques/i });
    fireEvent.click(techniquesBtn);

    await waitFor(() => {
      expect(attackCall).toHaveBeenCalledWith('/api/v1/graph/attack', 'GET');
    });
    unmountAttack();

    // 3. AILearning with learningCall
    const learningCall = vi.fn(async (url) => {
      if (url.includes('/api/v1/threat/cve-feed')) {
        return { cves: [{ id: 'CVE-2024-9999', cvss: '9.9', description: 'Critical auth bypass' }] };
      }
      if (url === '/api/v1/ai/learning-log') {
        return { log: ['Chain ch-1 synthesized from recon finding'] };
      }
      if (url === '/api/v1/dashboard/stats') {
        return { cve_analyzed: 45, scan_count: 12, attacks_blocked: 7 };
      }
      return {};
    });

    render(
      <TenantProvider value={mockTenantContext}>
        <AILearning call={learningCall} />
      </TenantProvider>,
    );

    await waitFor(() => {
      expect(screen.getByText('Neural Intelligence Hub')).toBeTruthy();
    });

    await waitFor(
      () => {
        expect(learningCall).toHaveBeenCalled();
      },
      { timeout: 3500 },
    );
  });

  it('5. Graph & Learning components gracefully handle endpoint failures without crashing', async () => {
    const failingCall = vi.fn(async () => {
      throw new Error('Connection refused by host kernel');
    });

    // MitreAttackGraph handles error gracefully
    const { unmount: unmountMitre } = render(
      <TenantProvider value={mockTenantContext}>
        <MitreAttackGraph call={failingCall} />
      </TenantProvider>,
    );
    await waitFor(() => {
      expect(screen.getByText('MITRE ATT&CK Navigator')).toBeTruthy();
      expect(screen.getByRole('status').textContent).toMatch(/live assessment unavailable: request failed/i);
    });
    unmountMitre();

    // AttackGraph handles error gracefully
    const { unmount: unmountAttack } = render(
      <TenantProvider value={mockTenantContext}>
        <AttackGraph call={failingCall} />
      </TenantProvider>,
    );
    await waitFor(() => {
      expect(screen.getByRole('alert').textContent).toMatch(/mission chains unavailable: request failed/i);
    });
    unmountAttack();

    // AILearning handles error gracefully
    render(
      <TenantProvider value={mockTenantContext}>
        <AILearning call={failingCall} />
      </TenantProvider>,
    );
    await waitFor(() => {
      expect(screen.getByText('Neural Intelligence Hub')).toBeTruthy();
    });
  });
});
