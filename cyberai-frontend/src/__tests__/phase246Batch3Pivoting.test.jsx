/**
 * Phase 2.4.6 Batch 3 — Pivoting & Tunneling Tool Normalization & Rendering Tests
 *
 * Verifies that Pivoting:
 *  1. Parses JSON-serialized tool dictionaries from `/api/v1/pivoting/tools` into real tool buttons.
 *  2. Never emits character-index buttons ("0", "1", ...) from string or malformed payloads.
 *  3. Deduplicates tools and supports selecting tools for Tunnel Configuration.
 *  4. Safely displays empty or unreadable states without fabricating tools.
 *  5. Preserves Tunnel Configuration, Commands rendering, and Strategy Advisor switching.
 */

import React from 'react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';
import Pivoting, { normalizePivotTools } from '../components/Pivoting';
import * as api from '../services/api';

vi.mock('../services/api', async (importOriginal) => {
  const actual = await importOriginal();
  return {
    ...actual,
    pivotingTools: vi.fn(),
    pivotingSetup: vi.fn(),
    pivotingStrategy: vi.fn(),
  };
});

const SAMPLE_SERIALIZED_TOOLS = JSON.stringify(
  {
    ssh: { tool: 'ssh', description: 'SSH local/remote/dynamic port forwarding', available: true },
    chisel: { tool: 'chisel', description: 'Fast TCP/UDP tunnel over HTTP', available: false },
    socat: { tool: 'socat', description: 'Bidirectional data relay', available: true },
    metasploit_pivot: { tool: 'metasploit_pivot', description: 'Metasploit route add', available: true },
  },
  null,
  2
);

describe('Phase 2.4.6 Batch 3 — Pivoting & Tunneling Tool Rendering', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  afterEach(() => {
    cleanup();
  });

  it('normalizes serialized JSON, object dictionaries, and deduplicates arrays while rejecting invalid data', () => {
    const fromJson = normalizePivotTools(SAMPLE_SERIALIZED_TOOLS);
    expect(Object.keys(fromJson)).toEqual(['ssh', 'chisel', 'socat', 'metasploit_pivot']);

    const fromArray = normalizePivotTools([
      { tool: 'ssh', description: 'SSH forwarding', available: true },
      { tool: 'ssh', description: 'Duplicate ignored', available: false },
      'chisel',
      null,
      123,
    ]);
    expect(Object.keys(fromArray)).toEqual(['ssh', 'chisel']);
    expect(fromArray.ssh.description).toBe('SSH forwarding');

    // Rejects malformed JSON, primitives, and character-index spread objects
    expect(normalizePivotTools('{bad-json')).toEqual({});
    expect(normalizePivotTools('"just a string"')).toEqual({});
    expect(normalizePivotTools(42)).toEqual({});
    expect(normalizePivotTools({ '0': '{', '1': '\n', '2': ' ' })).toEqual({});
  });

  it('renders actual tool names (no numeric index buttons) from serialized backend JSON', async () => {
    api.pivotingTools.mockResolvedValue({ tools: SAMPLE_SERIALIZED_TOOLS });

    render(<Pivoting backendOnline={true} />);

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /ssh/i })).toBeTruthy();
    });

    expect(screen.getByRole('button', { name: /chisel/i })).toBeTruthy();
    expect(screen.getByRole('button', { name: /socat/i })).toBeTruthy();
    expect(screen.getByRole('button', { name: /metasploit pivot/i })).toBeTruthy();

    // Ensure zero numeric character-index buttons exist
    expect(screen.queryByRole('button', { name: '0' })).toBeNull();
    expect(screen.queryByRole('button', { name: '1' })).toBeNull();
    expect(screen.queryByRole('button', { name: '10' })).toBeNull();
  });

  it('updates selected tool state and submits selected tool in Tunnel Configuration', async () => {
    api.pivotingTools.mockResolvedValue({ tools: SAMPLE_SERIALIZED_TOOLS });
    api.pivotingSetup.mockResolvedValue({
      result: { commands: ['chisel client 192.168.1.50:8000 R:1080:127.0.0.1:80'] },
    });

    render(<Pivoting backendOnline={true} />);

    const chiselBtn = await screen.findByRole('button', { name: /chisel/i });
    fireEvent.click(chiselBtn);
    expect(chiselBtn.className).toContain('bg-cyan-400/20');

    fireEvent.change(screen.getByPlaceholderText('192.168.1.100'), {
      target: { value: '192.168.1.50' },
    });
    fireEvent.change(screen.getByPlaceholderText('10.0.0.0/24'), {
      target: { value: '10.0.0.0/24' },
    });

    fireEvent.click(screen.getByRole('button', { name: /setup tunnel/i }));

    await waitFor(() => {
      expect(api.pivotingSetup).toHaveBeenCalledWith('chisel', '192.168.1.50', '10.0.0.0/24', 1080, 'root');
    });

    expect(
      screen.getByText('chisel client 192.168.1.50:8000 R:1080:127.0.0.1:80')
    ).toBeTruthy();
  });

  it('handles empty tool list cleanly without fabricating fallback tools', async () => {
    api.pivotingTools.mockResolvedValue({ tools: '{}' });

    render(<Pivoting backendOnline={true} />);

    await waitFor(() => {
      expect(screen.getByText(/no pivoting tools available\./i)).toBeTruthy();
    });

    expect(screen.queryByRole('button', { name: /^ssh$/i })).toBeNull();
    expect(screen.queryByRole('button', { name: '0' })).toBeNull();
  });

  it('handles malformed tool payload and API rejection safely without crashing', async () => {
    api.pivotingTools.mockResolvedValueOnce({ tools: '{not-valid-json' });

    const { unmount } = render(<Pivoting backendOnline={true} />);

    await waitFor(() => {
      expect(screen.getByText(/tool catalog returned an unreadable format\./i)).toBeTruthy();
    });
    expect(screen.queryByRole('button', { name: '0' })).toBeNull();
    unmount();

    api.pivotingTools.mockRejectedValueOnce(new Error('Network error'));
    render(<Pivoting backendOnline={true} />);

    await waitFor(() => {
      expect(screen.getByText(/unable to load pivoting tools\./i)).toBeTruthy();
    });
  });

  it('preserves Strategy Advisor view and Commands string fallback rendering', async () => {
    api.pivotingTools.mockResolvedValue({ tools: SAMPLE_SERIALIZED_TOOLS });
    api.pivotingSetup.mockResolvedValue({
      result: '$ ssh -D 1080 root@127.0.0.1 -N -f\n---\n$ ssh -L 1080:10.0.0.0/24:80',
    });
    api.pivotingStrategy.mockResolvedValue({
      result: { description: 'Direct hop strategy', tools: ['ssh -D'] },
    });

    render(<Pivoting backendOnline={true} />);

    await screen.findByRole('button', { name: /^ssh/i });

    fireEvent.change(screen.getByPlaceholderText('192.168.1.100'), {
      target: { value: '127.0.0.1' },
    });
    fireEvent.click(screen.getByRole('button', { name: /setup tunnel/i }));

    await waitFor(() => {
      expect(screen.getByText(/ssh -D 1080 root@127\.0\.0\.1/i)).toBeTruthy();
    });

    fireEvent.click(screen.getByRole('button', { name: /strategy advisor/i }));
    expect(screen.getByText(/scenarios/i)).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: /get strategy/i }));

    await waitFor(() => {
      expect(api.pivotingStrategy).toHaveBeenCalledWith('direct');
    });
  });
});
