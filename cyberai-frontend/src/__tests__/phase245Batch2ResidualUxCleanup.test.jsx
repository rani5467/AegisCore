/**
 * Phase 2.4.5 Batch 2 — Residual UX State & Initialization Cleanup
 *
 * Tests:
 *  1. NetworkMap — API fetch failure suppresses misleading empty state
 *  2. NetworkMap — Successful zero-device fetch shows empty state
 *  3. AILearning — Initial loadStats fires immediately (no 2000ms delay)
 *  4. AILearning — Recurring 20s polling is preserved
 *  5. Forensic   — Empty state contains METADATA, not METADONNÉES
 */

import React from 'react';
import { render, screen, act, waitFor, cleanup } from '@testing-library/react';
import { vi, describe, it, expect, beforeEach, afterEach } from 'vitest';

// ─── service mocks ────────────────────────────────────────────────────────────
vi.mock('../services/api', async (importOriginal) => {
  const actual = await importOriginal();
  return {
    ...actual,
    getNetworkDevices: vi.fn(),
    getIntegrationsStatus: vi.fn(),
    triggerNetworkScan: vi.fn(),
    getDashboardStats: vi.fn(),
    getCVEFeed: vi.fn(),
    getLearningLog: vi.fn(),
    forensicAnalysis: vi.fn(),
  };
});

import {
  ApiError,
  getNetworkDevices,
  getIntegrationsStatus,
  getDashboardStats,
  getCVEFeed,
  getLearningLog,
} from '../services/api';

import NetworkMap from '../components/NetworkMap';
import AILearning from '../components/AILearning';
import Forensic from '../components/Forensic';

// ─── helpers ──────────────────────────────────────────────────────────────────
const EMPTY_NETWORK_SUMMARY = {
  devices: [],
  total_devices: 0,
  online_count: 0,
  stealth_count: 0,
  wazoh_agents_count: 0,
  zabbix_hosts_count: 0,
  gateways: [],
  interfaces: [],
  scan_count: 0,
};

// ─── NetworkMap suite ─────────────────────────────────────────────────────────
describe('NetworkMap – empty-state vs error-state', () => {
  beforeEach(() => {
    getIntegrationsStatus.mockResolvedValue({ integrations: [] });
  });

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it('suppresses empty-state text when API fetch fails', async () => {
    getNetworkDevices.mockRejectedValue(
      new ApiError('Discovery daemon offline', 500, '/api/v1/network/devices', 'SERVER_ERROR')
    );

    render(<NetworkMap backendOnline={true} />);

    // Error banner should be visible
    await waitFor(() => {
      expect(screen.queryByText(/discovery daemon offline/i)).not.toBeNull();
    });

    // Misleading empty-state text must NOT appear
    expect(screen.queryByText(/No devices found matching filter/i)).toBeNull();
    expect(screen.queryByText(/Discovery engine scans all local subnets/i)).toBeNull();
  });

  it('shows empty-state text when fetch succeeds with zero devices', async () => {
    getNetworkDevices.mockResolvedValue(EMPTY_NETWORK_SUMMARY);

    render(<NetworkMap backendOnline={true} />);

    await waitFor(() => {
      expect(screen.queryByText(/No devices found matching filter/i)).not.toBeNull();
    });

    // Error banner must NOT appear
    expect(screen.queryByText(/Discovery daemon offline/i)).toBeNull();
  });
});

// ─── AILearning suite ─────────────────────────────────────────────────────────
describe('AILearning – initial load timing', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    getCVEFeed.mockResolvedValue({ cves: [] });
    getLearningLog.mockResolvedValue({ log: [] });
  });

  afterEach(() => {
    cleanup();
    vi.useRealTimers();
    vi.clearAllMocks();
  });

  it('calls getDashboardStats immediately on mount (no 2000ms delay)', async () => {
    getDashboardStats.mockResolvedValue({ threats_blocked: 0 });

    await act(async () => {
      render(<AILearning />);
      // Flush microtasks only — well before the old 2000ms timeout
      await vi.advanceTimersByTimeAsync(1);
    });

    expect(getDashboardStats).toHaveBeenCalledTimes(1);
  });

  it('preserves the 20s recurring polling interval', async () => {
    getDashboardStats.mockResolvedValue({ threats_blocked: 0 });

    await act(async () => {
      render(<AILearning />);
      await vi.advanceTimersByTimeAsync(1);
    });

    const callsAfterMount = getDashboardStats.mock.calls.length;
    expect(callsAfterMount).toBe(1);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(20000);
    });

    expect(getDashboardStats.mock.calls.length).toBeGreaterThan(callsAfterMount);
  });
});

// ─── Forensic suite ───────────────────────────────────────────────────────────
describe('Forensic – empty-state language', () => {
  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it('shows METADATA (English) in the empty state, not METADONNÉES', () => {
    render(<Forensic backendOnline={false} />);

    // Specific empty-state prompt uses English METADATA
    expect(
      screen.queryByText(/ENTER A LOCAL FILEPATH TO EXTRACT DEEP METADATA AND FORENSIC FINGERPRINTS\./i)
    ).not.toBeNull();

    // The untranslated French term must be absent anywhere in the rendered component
    const allText = document.body.textContent || '';
    expect(allText.includes('METADONNÉES')).toBe(false);
  });
});
