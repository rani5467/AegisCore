/**
 * Phase 2.4.6 Batch 1 — ReportModal Rules of Hooks Regression Tests
 *
 * Verifies that ReportModal maintains identical hook call order across
 * closed -> open -> closed -> open prop transitions (matching App.tsx mount flow),
 * preventing React error #310 ("Rendered more hooks than during the previous render").
 */

import React, { useState } from 'react';
import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';
import ReportModal from '../components/ReportModal';
import ApprovalModal from '../components/ApprovalModal';
import ErrorBoundary from '../components/ErrorBoundary';

function ReportModalHost({ onGenerate = vi.fn(), chatMessages = [] }) {
  const [open, setOpen] = useState(false);

  return (
    <ErrorBoundary>
      <button type="button" onClick={() => setOpen(true)}>
        Generate Intel
      </button>
      <ReportModal
        open={open}
        onClose={() => setOpen(false)}
        onGenerate={onGenerate}
        chatMessages={chatMessages}
      />
    </ErrorBoundary>
  );
}

describe('Phase 2.4.6 Batch 1 — ReportModal Hooks & Lifecycle Regression', () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('mounts closed (open=false) and opens cleanly without Rules of Hooks violation', () => {
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    render(<ReportModalHost />);

    expect(screen.queryByText(/generate intelligence report/i)).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: /generate intel/i }));

    expect(screen.queryByText(/aegiscore platform exception/i)).toBeNull();
    expect(screen.getByText(/generate intelligence report/i)).toBeTruthy();

    const hookErrors = errorSpy.mock.calls
      .flat()
      .map(String)
      .filter((msg) => /hook|rendered more hooks|#310/i.test(msg));
    expect(hookErrors).toHaveLength(0);
  });

  it('supports repeated close and reopen transitions without crashing and detaches Escape when closed', () => {
    const onClose = vi.fn();
    const { rerender } = render(
      <ErrorBoundary>
        <ReportModal open={false} onClose={onClose} onGenerate={vi.fn()} chatMessages={[]} />
      </ErrorBoundary>
    );

    // Closed state should ignore Escape
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(onClose).not.toHaveBeenCalled();

    // Open -> Close -> Open -> Close -> Open
    rerender(
      <ErrorBoundary>
        <ReportModal open={true} onClose={onClose} onGenerate={vi.fn()} chatMessages={[]} />
      </ErrorBoundary>
    );
    expect(screen.getByText(/generate intelligence report/i)).toBeTruthy();

    fireEvent.keyDown(window, { key: 'Escape' });
    expect(onClose).toHaveBeenCalledTimes(1);

    rerender(
      <ErrorBoundary>
        <ReportModal open={false} onClose={onClose} onGenerate={vi.fn()} chatMessages={[]} />
      </ErrorBoundary>
    );
    expect(screen.queryByText(/generate intelligence report/i)).toBeNull();

    rerender(
      <ErrorBoundary>
        <ReportModal open={true} onClose={onClose} onGenerate={vi.fn()} chatMessages={[]} />
      </ErrorBoundary>
    );
    expect(screen.getByText(/generate intelligence report/i)).toBeTruthy();
    expect(screen.queryByText(/aegiscore platform exception/i)).toBeNull();
  });

  it('preserves state selection, chat history preview, and generation submission after closed->open transition', async () => {
    const onGenerate = vi.fn().mockResolvedValue(undefined);
    const messages = [
      { role: 'user', text: 'Inspect local baseline telemetry' },
      { role: 'assistant', text: 'Telemetry baseline nominal' },
    ];

    render(<ReportModalHost onGenerate={onGenerate} chatMessages={messages} />);

    // Open via host button (closed -> open)
    fireEvent.click(screen.getByRole('button', { name: /generate intel/i }));

    // Select Compliance Audit report focus and enter safe loopback target
    fireEvent.click(screen.getByRole('button', { name: /compliance audit/i }));
    const targetInput = screen.getByPlaceholderText(/e\.g\. 192\.168\.1\.0\/24/i);
    fireEvent.change(targetInput, { target: { value: '127.0.0.1' } });

    expect(screen.getByText(/preview:\s*2 messages will be included/i)).toBeTruthy();

    // Switch scope to Last 24 Hours, then submit
    fireEvent.click(screen.getByRole('button', { name: /last 24 hours/i }));
    fireEvent.click(screen.getByRole('button', { name: /generate pdf/i }));

    await waitFor(() => {
      expect(onGenerate).toHaveBeenCalledTimes(1);
    });

    expect(onGenerate).toHaveBeenCalledWith({
      type: 'compliance',
      target: '127.0.0.1',
      include_history: true,
      chat_history: [
        { role: 'user', text: 'Inspect local baseline telemetry' },
        { role: 'assistant', text: 'Telemetry baseline nominal' },
      ],
    });
  });

  it('clears prior generation error when closed and reopened', async () => {
    const onGenerate = vi.fn().mockRejectedValueOnce(new Error('Report backend offline'));

    render(<ReportModalHost onGenerate={onGenerate} chatMessages={[]} />);

    fireEvent.click(screen.getByRole('button', { name: /generate intel/i }));
    fireEvent.click(screen.getByRole('button', { name: /generate pdf/i }));

    await waitFor(() => {
      expect(screen.getByText(/report backend offline/i)).toBeTruthy();
    });

    fireEvent.click(screen.getByRole('button', { name: /cancel/i }));
    expect(screen.queryByText(/generate intelligence report/i)).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: /generate intel/i }));
    expect(screen.getByText(/generate intelligence report/i)).toBeTruthy();
    expect(screen.queryByText(/report backend offline/i)).toBeNull();
  });

  it('ApprovalModal transitions closed (open=false, request=null) -> open -> closed without React #310 hook error', () => {
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const onApprove = vi.fn();
    const onReject = vi.fn();
    const onDismiss = vi.fn();

    const { rerender } = render(
      <ErrorBoundary>
        <ApprovalModal
          open={false}
          request={null}
          onApprove={onApprove}
          onReject={onReject}
          onDismiss={onDismiss}
        />
      </ErrorBoundary>
    );

    expect(screen.queryByTestId('hitl-approval-modal')).toBeNull();

    // Open with a pending HITL approval request (triggers Escape useEffect transition)
    rerender(
      <ErrorBoundary>
        <ApprovalModal
          open={true}
          request={{ id: 'hitl-310', command: 'nmap -sV 127.0.0.1', status: 'pending', risk: 'NETWORK' }}
          onApprove={onApprove}
          onReject={onReject}
          onDismiss={onDismiss}
        />
      </ErrorBoundary>
    );

    expect(screen.queryByText(/aegiscore platform exception/i)).toBeNull();
    expect(screen.getByTestId('hitl-approval-modal')).toBeTruthy();

    // Close and reopen with an expired request
    rerender(
      <ErrorBoundary>
        <ApprovalModal
          open={false}
          request={null}
          onApprove={onApprove}
          onReject={onReject}
          onDismiss={onDismiss}
        />
      </ErrorBoundary>
    );
    expect(screen.queryByTestId('hitl-approval-modal')).toBeNull();

    rerender(
      <ErrorBoundary>
        <ApprovalModal
          open={true}
          request={{ id: 'hitl-310-exp', command: 'sqlmap -u http://test', status: 'expired', risk: 'DESTRUCTIVE' }}
          onApprove={onApprove}
          onReject={onReject}
          onDismiss={onDismiss}
        />
      </ErrorBoundary>
    );
    expect(screen.getByTestId('hitl-approval-modal')).toBeTruthy();
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(onDismiss).toHaveBeenCalledTimes(1);

    const hookErrors = errorSpy.mock.calls
      .flat()
      .map(String)
      .filter((msg) => /hook|rendered more hooks|#310/i.test(msg));
    expect(hookErrors).toHaveLength(0);
  });
});
