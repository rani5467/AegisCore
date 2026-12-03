import React from 'react';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup, within } from '@testing-library/react';
import ExploitDB from '../components/ExploitDB';
import PayloadGen from '../components/PayloadGen';
import CTFHub from '../components/CTFHub';
import CTFWorkflow from '../components/CTFWorkflow';
import BugBounty from '../components/BugBounty';
import DecisionEngine from '../components/DecisionEngine';
import ProcessManager from '../components/ProcessManager';
import StrixTools from '../components/StrixTools';
import { notifyFeedback, getApiErrorMessage } from '../utils/apiError';
import { ApiError } from '../services/api';

describe('Phase 2.4.4 — Batch 1: Centralized Toast Notification Migration', () => {
  const originalFetch = globalThis.fetch;
  let dispatchedEvents = [];

  const notifyListener = (event) => {
    dispatchedEvents.push(event.detail);
  };

  beforeEach(() => {
    dispatchedEvents = [];
    window.addEventListener('cyberai:notify', notifyListener);
    globalThis.fetch = vi.fn().mockImplementation(() =>
      Promise.resolve(
        new Response(JSON.stringify({}), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        })
      )
    );
  });

  afterEach(() => {
    cleanup();
    window.removeEventListener('cyberai:notify', notifyListener);
    globalThis.fetch = originalFetch;
    vi.restoreAllMocks();
  });

  it('1. notifyFeedback dispatches unified cyberai:notify events with type, title, and message', () => {
    notifyFeedback('success', 'Operation completed successfully', 'Test Module');
    expect(dispatchedEvents).toHaveLength(1);
    expect(dispatchedEvents[0]).toEqual({
      type: 'success',
      title: 'Test Module',
      message: 'Operation completed successfully',
    });

    notifyFeedback('error', 'Operation failed', 'Error Module');
    expect(dispatchedEvents).toHaveLength(2);
    expect(dispatchedEvents[1]).toEqual({
      type: 'error',
      title: 'Error Module',
      message: 'Operation failed',
    });
  });

  it('2. getApiErrorMessage formats sanitized errors without leaking credentials', () => {
    const sensitiveErr = new ApiError(
      'Database query error Bearer sk-1234567890abcdef1234567890',
      500,
      'SERVER_ERROR',
      '/api/v1/query',
      'Internal Server Error with sensitive token Bearer sk-1234567890abcdef1234567890'
    );
    const msg = getApiErrorMessage(sensitiveErr, 'Fallback error');
    expect(msg).toContain('Server Error:');
    expect(msg).not.toContain('sk-1234567890abcdef1234567890');
    expect(msg).toContain('[REDACTED]');
  });

  it('3. ExploitDB uses centralized notifications and removes local toast DOM', async () => {
    const mockCall = vi.fn().mockImplementation((endpoint) => {
      if (endpoint === '/api/v1/red/exploit/status') {
        return Promise.resolve({ searchsploit_installed: true, exploits_count: 45000 });
      }
      if (endpoint === '/api/v1/red/searchsploit?query=apache') {
        return Promise.resolve({
          output: {
            RESULTS_EXPLOIT: [{
              'EDB-ID': '123',
              Title: 'Apache 2.4 Exploit',
              Path: '/exploits/123',
              Platform: 'linux',
              Type: 'remote',
            }],
          },
        });
      }
      return Promise.resolve({});
    });

    const { container } = render(<ExploitDB call={mockCall} />);

    // Verify no local toast banner container
    expect(container.querySelector('.fixed.bottom-6.right-6')).toBeNull();

    // Trigger search
    const searchInput = screen.getByPlaceholderText(/Search CVE, Application, or Version/i);
    fireEvent.change(searchInput, { target: { value: 'apache' } });
    const searchBtn = screen.getByRole('button', { name: /Query Database/i });
    fireEvent.click(searchBtn);

    await waitFor(() => {
      const match = dispatchedEvents.find(e => e.title === 'Exploit DB' && e.type === 'success');
      expect(match).toBeDefined();
      expect(match.message).toContain('Found 1 advisories for "apache"');
    });

    // Verify still no local toast DOM rendered
    expect(container.querySelector('.fixed.bottom-6.right-6')).toBeNull();
  });

  it('4. PayloadGen uses centralized notifications for validation and removes local toast DOM', async () => {
    const { container } = render(<PayloadGen backendOnline={true} />);

    // Verify no local toast container
    expect(container.querySelector('.fixed.bottom-6.right-6')).toBeNull();

    // PayloadGen starts with valid defaults; enter an invalid LHOST to exercise validation.
    fireEvent.change(screen.getByDisplayValue('192.168.1.5'), { target: { value: 'invalid host!' } });
    const genBtn = screen.getByRole('button', { name: /Forge Payload/i });
    fireEvent.click(genBtn);

    await waitFor(() => {
      const match = dispatchedEvents.find(
        e => e.title === 'Exploit Forge' && e.message.includes('Please correct validation errors'),
      );
      expect(match).toBeDefined();
      expect(match.type).toBe('warning');
      expect(match.message).toContain('Please correct validation errors');
    });

    // Ensure still no local toast DOM
    expect(container.querySelector('.fixed.bottom-6.right-6')).toBeNull();
  });

  it('5. CTFHub uses centralized notifications and removes local toast DOM', async () => {
    const mockCall = vi.fn().mockImplementation((endpoint) => {
      if (endpoint === '/api/v1/red/loot') {
        return Promise.resolve({ flags: [] });
      }
      return Promise.resolve({});
    });

    const { container } = render(<CTFHub call={mockCall} backendOnline={true} />);

    // Verify no local toast container
    expect(container.querySelector('.fixed.bottom-6.right-6')).toBeNull();

    // Submit empty flag
    const submitBtn = screen.getByRole('button', { name: /Register Loot Capture/i });
    fireEvent.click(submitBtn);

    await waitFor(() => {
      const match = dispatchedEvents.find(e => e.title === 'Capture Loot');
      expect(match).toBeDefined();
      expect(match.type).toBe('error');
      expect(match.message).toContain('Flag string cannot be empty');
    });

    // Ensure still no local toast DOM
    expect(container.querySelector('.fixed.bottom-6.right-6')).toBeNull();
  });

  it('6. CTFWorkflow uses centralized notifications and removes local toast DOM', async () => {
    const { container } = render(<CTFWorkflow backendOnline={true} />);

    // Verify no local toast container
    expect(container.querySelector('.fixed.bottom-6.right-6')).toBeNull();

    // Presets are available in the Execution Pipeline view.
    fireEvent.click(screen.getByRole('button', { name: /Execution Pipeline/i }));
    const webPresetBtn = screen.getByRole('button', { name: /Web: SQLi Admin Auth Bypass/i });
    fireEvent.click(webPresetBtn);

    await waitFor(() => {
      const match = dispatchedEvents.find(e => e.title === 'CTF Workflow');
      expect(match).toBeDefined();
      expect(match.type).toBe('info');
      expect(match.message).toContain('Loaded preset: Web: SQLi Admin Auth Bypass');
    });

    // Ensure still no local toast DOM
    expect(container.querySelector('.fixed.bottom-6.right-6')).toBeNull();
  });

  it('7. BugBounty uses centralized notifications and removes local toast DOM', async () => {
    const { container } = render(<BugBounty backendOnline={true} />);

    // Verify no local toast container
    expect(container.querySelector('.fixed.bottom-6.right-6')).toBeNull();

    // Select the current loopback quick preset, then run the supported scan path.
    const presetBtn = screen.getByRole('button', { name: /Loopback Host/i });
    fireEvent.click(presetBtn);

    // Now trigger scan
    const startBtn = screen.getByRole('button', { name: /Launch Autonomous Assessment/i });
    fireEvent.click(startBtn);

    await waitFor(() => {
      const match = dispatchedEvents.find(e => e.title === 'Bug Bounty');
      expect(match).toBeDefined();
      expect(match.type).toBe('success');
      expect(match.message).toContain('Scan complete');
    });

    // Ensure still no local toast DOM
    expect(container.querySelector('.fixed.bottom-6.right-6')).toBeNull();
  });

  it('8. DecisionEngine uses centralized notifications and removes local toast DOM', async () => {
    globalThis.fetch = vi.fn().mockImplementation((url) => {
      if (typeof url === 'string' && url.includes('/decision/profile')) {
        return Promise.resolve(
          new Response(JSON.stringify({ target_type: 'web_application', target_type_label: 'Web Application Surface' }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          })
        );
      }
      return Promise.resolve(
        new Response(JSON.stringify({}), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        })
      );
    });

    const { container } = render(<DecisionEngine backendOnline={true} />);

    // Verify no local toast container
    expect(container.querySelector('.fixed.bottom-6.right-6')).toBeNull();

    // Scope the selector to the tactical-preset panel; the empty-state suggestion
    // intentionally renders a second button with the same preset name.
    const presetPanel = screen.getByText('Tactical Target Presets').parentElement;
    expect(presetPanel).not.toBeNull();
    if (!presetPanel) throw new Error('Tactical preset panel was not rendered');
    const presetBtn = within(presetPanel).getByRole('button', { name: /E-Commerce Web Portal/i });
    fireEvent.click(presetBtn);

    await waitFor(() => {
      const match = dispatchedEvents.find(e => e.title === 'Decision Engine');
      expect(match).toBeDefined();
      expect(match.type).toBe('success');
      expect(match.message).toContain('Target classified as Web Application Surface');
    });

    // Ensure still no local toast DOM
    expect(container.querySelector('.fixed.bottom-6.right-6')).toBeNull();
  });

  it('9. ProcessManager uses centralized notifications and removes local toast DOM', async () => {
    globalThis.fetch = vi.fn().mockImplementation((url) => {
      if (typeof url === 'string' && url.includes('/processes/export')) {
        return Promise.resolve(
          new Response(JSON.stringify('# Process Audit Report'), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          })
        );
      }
      return Promise.resolve(
        new Response(JSON.stringify({ processes: [], total_processes_evaluated: 0, anomalies_count: 0 }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        })
      );
    });

    // Mock document.createElement and URL methods for export
    const originalCreateObjectURL = URL.createObjectURL;
    const originalRevokeObjectURL = URL.revokeObjectURL;
    URL.createObjectURL = vi.fn(() => 'blob:mock-url');
    URL.revokeObjectURL = vi.fn();

    const { container } = render(<ProcessManager backendOnline={true} />);

    // Verify no local toast container
    expect(container.querySelector('.fixed.bottom-6.right-6')).toBeNull();

    // Find export button
    const exportBtn = screen.getByRole('button', { name: /Audit\.md/i });
    fireEvent.click(exportBtn);

    await waitFor(() => {
      const match = dispatchedEvents.find(
        e => e.title === 'Process Manager' && e.message === 'Exported MARKDOWN process audit report',
      );
      expect(match).toBeDefined();
      expect(match.type).toBe('success');
      expect(match.message).toContain('Exported MARKDOWN process audit report');
    });

    // Ensure still no local toast DOM
    expect(container.querySelector('.fixed.bottom-6.right-6')).toBeNull();

    URL.createObjectURL = originalCreateObjectURL;
    URL.revokeObjectURL = originalRevokeObjectURL;
  });

  it('10. StrixTools uses centralized notifications and removes local toast DOM', async () => {
    globalThis.fetch = vi.fn().mockImplementation(() =>
      Promise.resolve(
        new Response(JSON.stringify({ status: 'ok', requests: [], entries: [], todos: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        })
      )
    );

    const { container } = render(<StrixTools backendOnline={true} />);

    // Verify no local toast container (StrixTools previously had .fixed.top-4.right-4)
    expect(container.querySelector('.fixed.top-4.right-4')).toBeNull();

    // Clear proxy request log button
    const clearBtn = screen.getByRole('button', { name: /Clear Log/i });
    fireEvent.click(clearBtn);

    await waitFor(() => {
      const match = dispatchedEvents.find(e => e.title === 'Strix Tools' && e.message.includes('Proxy request log cleared'));
      expect(match).toBeDefined();
      expect(match.type).toBe('info');
    });

    // Ensure still no local toast DOM
    expect(container.querySelector('.fixed.top-4.right-4')).toBeNull();
  });

  it('11. Error handling in migrated components accurately categorizes failures as error type', async () => {
    const networkError = new ApiError('Backend unavailable', 0, 'NETWORK_ERROR', '/api/v1/strix/status');
    const formattedMsg = getApiErrorMessage(networkError, 'Failed to fetch');

    notifyFeedback('error', formattedMsg, 'Strix Tools');

    const lastEvent = dispatchedEvents[dispatchedEvents.length - 1];
    expect(lastEvent.type).toBe('error');
    expect(lastEvent.title).toBe('Strix Tools');
    expect(lastEvent.message).toContain('Network Unreachable');
  });
});
