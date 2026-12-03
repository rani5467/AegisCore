import React from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import WebAttacks from '../components/WebAttacks';
import AttackGraph from '../components/AttackGraph';
import MitreAttackGraph from '../components/MitreAttackGraph';
import AILearning from '../components/AILearning';
import Dashboard from '../components/Dashboard';

describe('Phase 2.4.4 — Batch 2: Error handling and failure-state clarity', () => {
  const notifications = [];
  const notifyListener = (event) => notifications.push(event.detail);

  beforeEach(() => {
    notifications.length = 0;
    window.addEventListener('cyberai:notify', notifyListener);
    globalThis.ResizeObserver = class ResizeObserver {
      observe() {}
      unobserve() {}
      disconnect() {}
    };
  });

  afterEach(() => {
    cleanup();
    window.removeEventListener('cyberai:notify', notifyListener);
    vi.restoreAllMocks();
  });

  it('shows a safe terminal warning rather than success when WebAttacks returns no output', async () => {
    const call = vi.fn().mockResolvedValue({ status: 'completed' });
    render(<WebAttacks call={call} backendOnline />);

    fireEvent.click(screen.getByRole('button', { name: /start ffuf fuzzing/i }));

    await waitFor(() => {
      expect(screen.getByText(/scan completed without usable terminal output/i)).toBeTruthy();
      expect(notifications).toContainEqual(expect.objectContaining({
        type: 'warning',
        title: 'Web Attack Output Unavailable',
      }));
    });
    expect(screen.queryByText(/FFUF SEQUENCE COMPLETE/i)).toBeNull();
  });

  it('distinguishes AttackGraph request failure from an empty chain result', async () => {
    const failedCall = vi.fn((endpoint) => {
      if (endpoint === '/api/v1/graph/chains') return Promise.reject(new Error('failed to fetch'));
      return Promise.resolve({ graph: { nodes: [], edges: [] } });
    });
    const { unmount } = render(<AttackGraph call={failedCall} />);

    await waitFor(() => {
      expect(screen.getByRole('alert').textContent).toMatch(/mission chains unavailable: network unreachable/i);
      expect(screen.getByText(/mission-chain data could not be loaded/i)).toBeTruthy();
    });
    expect(screen.queryByText(/no mission chains yet/i)).toBeNull();
    unmount();

    const emptyCall = vi.fn((endpoint) => Promise.resolve(
      endpoint === '/api/v1/graph/chains'
        ? { graph: { nodes: [], edges: [] }, chains: [], summary: { chains_created: 0 } }
        : { graph: { nodes: [], edges: [] } },
    ));
    render(<AttackGraph call={emptyCall} />);

    await waitFor(() => expect(screen.getByText(/no mission chains yet/i)).toBeTruthy());
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('labels MITRE reference content when the live assessment fails', async () => {
    render(<MitreAttackGraph call={vi.fn().mockRejectedValue(new Error('failed to fetch'))} />);

    await waitFor(() => {
      expect(screen.getByRole('status').textContent).toMatch(/live assessment unavailable: network unreachable/i);
    });
    expect(screen.getAllByText('—')).toHaveLength(2);
    expect(screen.getByText(/reference techniques/i)).toBeTruthy();
  });

  it('keeps AILearning source failures scoped to the failed feed', async () => {
    const call = vi.fn((endpoint) => {
      if (endpoint.startsWith('/api/v1/threat/cve-feed')) return Promise.reject(new Error('failed to fetch'));
      if (endpoint === '/api/v1/dashboard/stats') return Promise.resolve({ scan_count: 3, ai_models: true });
      if (endpoint === '/api/v1/ai/learning-log') return Promise.resolve({ log: ['Learning log online'] });
      return Promise.resolve({});
    });
    render(<AILearning call={call} />);

    await waitFor(() => {
      expect(screen.getByRole('alert').textContent).toMatch(/nvd feed unavailable: network unreachable/i);
    }, { timeout: 4000 });
    expect(screen.queryByText(/cognitive metrics unavailable/i)).toBeNull();
  });

  it('keeps Dashboard sections rendering when assets fail and does not show an empty-assets claim', async () => {
    const call = vi.fn((endpoint) => {
      if (endpoint === '/api/v1/blue/assets') return Promise.reject(new Error('failed to fetch'));
      if (endpoint === '/api/v1/soc/evidence') return Promise.resolve([]);
      return Promise.resolve({});
    });
    render(
      <Dashboard
        call={call}
        backendOnline
        wsConnected
        stats={{ scan_count: 7, threats_active: 2 }}
        alerts={[{ severity: 'high', timestamp: '2026-01-01T00:00:00Z', description: 'Unaffected alert feed', source_ip: '10.0.0.8' }]}
      />,
    );

    await waitFor(() => {
      expect(screen.getByRole('alert').textContent).toMatch(/assets unavailable: network unreachable/i);
    });
    expect(screen.getByText('Unaffected alert feed')).toBeTruthy();
    expect(screen.queryByText(/no scanned hosts in database/i)).toBeNull();
  });
});
