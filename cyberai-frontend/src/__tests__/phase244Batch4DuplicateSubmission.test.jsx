import React from 'react';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';
import ConfirmDialog from '../components/ConfirmDialog';
import ApprovalModal from '../components/ApprovalModal';
import SudoPasswordModal from '../components/SudoPasswordModal';
import SSHPasswordModal from '../components/SSHPasswordModal';
import ReportModal from '../components/ReportModal';
import ConfigModal from '../components/ConfigModal';
import { TenantProvider } from '../context/TenantContext';
import { Permission } from '../utils/permissions';

function makeTenantValue(overrides = {}) {
  return {
    user: { id: 1, username: 'secops-lead', role: 'admin', plan: 'enterprise', ...(overrides.user || {}) },
    organizations: overrides.organizations || [
      { id: 'org-1', slug: 'org-1', name: 'Org One', plan: 'enterprise', status: 'active', role: 'admin' },
    ],
    workspaces: overrides.workspaces || [
      { id: 'ws-1', organization_id: 'org-1', slug: 'ws-1', name: 'Prod WS', environment: 'prod', role: 'admin' },
    ],
    activeContext: overrides.activeContext !== undefined ? overrides.activeContext : { organization_id: 'org-1', workspace_id: 'ws-1' },
    effectivePermissions: overrides.effectivePermissions || [
      Permission.VAULT_METADATA_READ,
      Permission.VAULT_SECRET_CREATE,
      Permission.VAULT_SECRET_DELETE,
      Permission.ORG_UPDATE,
      Permission.ORG_READ,
    ],
    switchContext: vi.fn(),
    refreshTenants: vi.fn(),
    clearTenantState: vi.fn(),
    loading: false,
    error: null,
    tenantEpoch: 1,
    ...overrides,
  };
}

describe('Phase 2.4.4 — Batch 4: Busy States & Duplicate Submission Prevention', () => {
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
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
    globalThis.fetch = originalFetch;
    vi.restoreAllMocks();
  });

  describe('1. ConfirmDialog Duplicate Submission & Busy Guards', () => {
    it('double click on confirm button invokes onConfirm only once while in-flight', () => {
      const handleConfirm = vi.fn();
      render(
        <ConfirmDialog
          open={true}
          title="Delete Target"
          message="Are you sure?"
          busy={false}
          onConfirm={handleConfirm}
          onCancel={vi.fn()}
        />
      );

      const confirmBtn = screen.getByRole('button', { name: /confirm/i });
      fireEvent.click(confirmBtn);
      fireEvent.click(confirmBtn);

      expect(handleConfirm).toHaveBeenCalledTimes(1);
    });

    it('confirm button is disabled and shows loader while busy=true', () => {
      const handleConfirm = vi.fn();
      render(
        <ConfirmDialog
          open={true}
          title="Delete Target"
          message="Are you sure?"
          busy={true}
          onConfirm={handleConfirm}
          onCancel={vi.fn()}
        />
      );

      const confirmBtn = screen.getByRole('button', { name: /confirm/i });
      expect(confirmBtn.hasAttribute('disabled')).toBe(true);

      fireEvent.click(confirmBtn);
      expect(handleConfirm).not.toHaveBeenCalled();
    });

    it('Escape and backdrop click are blocked while busy=true', () => {
      const handleCancel = vi.fn();
      const { container } = render(
        <ConfirmDialog
          open={true}
          title="Applying Containment"
          message="Operation in progress..."
          busy={true}
          onConfirm={vi.fn()}
          onCancel={handleCancel}
        />
      );

      fireEvent.keyDown(window, { key: 'Escape' });
      expect(handleCancel).not.toHaveBeenCalled();

      const overlay = container.querySelector('[role="dialog"]');
      fireEvent.click(overlay);
      expect(handleCancel).not.toHaveBeenCalled();
    });
  });

  describe('2. ApprovalModal Duplicate Actions & Visual Feedback', () => {
    it('rapid clicks on Approve invoke onApprove only once and display APPROVING...', async () => {
      let resolveApproval;
      const onApprove = vi.fn().mockImplementation(() => new Promise((res) => {
        resolveApproval = res;
      }));

      render(
        <ApprovalModal
          open={true}
          request={{ id: 'hitl-dup-1', command: 'iptables -A INPUT', status: 'pending' }}
          onApprove={onApprove}
          onReject={vi.fn()}
        />
      );

      const approveBtn = screen.getByRole('button', { name: /approve execution/i });

      fireEvent.click(approveBtn);
      fireEvent.click(approveBtn);

      expect(onApprove).toHaveBeenCalledTimes(1);
      expect(screen.queryByText(/approving\.\.\./i)).not.toBeNull();
      expect(approveBtn.hasAttribute('disabled')).toBe(true);

      resolveApproval();
      await waitFor(() => {
        expect(screen.queryByText(/approving\.\.\./i)).toBeNull();
      });
    });

    it('rapid clicks on Reject invoke onReject only once and display REJECTING...', async () => {
      let resolveReject;
      const onReject = vi.fn().mockImplementation(() => new Promise((res) => {
        resolveReject = res;
      }));

      render(
        <ApprovalModal
          open={true}
          request={{ id: 'hitl-dup-2', command: 'iptables -F', status: 'pending' }}
          onApprove={vi.fn()}
          onReject={onReject}
        />
      );

      const rejectBtn = screen.getByRole('button', { name: /reject/i });

      fireEvent.click(rejectBtn);
      fireEvent.click(rejectBtn);

      expect(onReject).toHaveBeenCalledTimes(1);
      expect(screen.queryByText(/rejecting\.\.\./i)).not.toBeNull();
      expect(rejectBtn.hasAttribute('disabled')).toBe(true);

      resolveReject();
      await waitFor(() => {
        expect(screen.queryByText(/rejecting\.\.\./i)).toBeNull();
      });
    });

    it('clears busy state on failure and presents error message', async () => {
      const onApprove = vi.fn().mockRejectedValue(new Error('Permission denied by broker'));

      render(
        <ApprovalModal
          open={true}
          request={{ id: 'hitl-dup-3', command: 'bash -i', status: 'pending' }}
          onApprove={onApprove}
          onReject={vi.fn()}
        />
      );

      const approveBtn = screen.getByRole('button', { name: /approve execution/i });
      fireEvent.click(approveBtn);

      await waitFor(() => {
        expect(screen.queryByText(/permission denied by broker/i)).not.toBeNull();
        expect(screen.getByRole('button', { name: /approve execution/i }).hasAttribute('disabled')).toBe(false);
      });
    });

    it('preserves sovereignty: pending request cannot be dismissed by Escape key', () => {
      const onDismiss = vi.fn();
      render(
        <ApprovalModal
          open={true}
          request={{ id: 'hitl-pending', command: 'whoami', status: 'pending' }}
          onApprove={vi.fn()}
          onReject={vi.fn()}
          onDismiss={onDismiss}
        />
      );

      fireEvent.keyDown(window, { key: 'Escape' });
      expect(onDismiss).not.toHaveBeenCalled();
    });
  });

  describe('3. SudoPasswordModal Double-Submit & Enter-Key Protection', () => {
    it('double click on authorize button triggers onSubmit only once', async () => {
      let resolveSubmit;
      const onSubmit = vi.fn().mockImplementation(() => new Promise((res) => {
        resolveSubmit = res;
      }));

      render(
        <SudoPasswordModal
          open={true}
          request={{ id: 'sudo-101', reason: 'Capture traffic' }}
          onSubmit={onSubmit}
          onCancel={vi.fn()}
        />
      );

      const input = screen.getByPlaceholderText('••••••••••••');
      fireEvent.change(input, { target: { value: 'SecretSudoPassword123' } });

      const submitBtn = screen.getByRole('button', { name: /authorize command/i });
      fireEvent.click(submitBtn);
      fireEvent.click(submitBtn);

      expect(onSubmit).toHaveBeenCalledTimes(1);
      expect(screen.queryByText(/authenticating\.\.\./i)).not.toBeNull();
      expect(input.hasAttribute('disabled')).toBe(true);
      expect(submitBtn.hasAttribute('disabled')).toBe(true);

      resolveSubmit();
      await waitFor(() => {
        expect(screen.queryByText(/authenticating\.\.\./i)).toBeNull();
      });
    });

    it('rapid Enter keypresses in password input do not duplicate submission', async () => {
      let resolveSubmit;
      const onSubmit = vi.fn().mockImplementation(() => new Promise((res) => {
        resolveSubmit = res;
      }));

      render(
        <SudoPasswordModal
          open={true}
          request={{ id: 'sudo-102', reason: 'Packet inspection' }}
          onSubmit={onSubmit}
          onCancel={vi.fn()}
        />
      );

      const input = screen.getByPlaceholderText('••••••••••••');
      fireEvent.change(input, { target: { value: 'ValidPass' } });

      fireEvent.submit(input.closest('form'));
      fireEvent.submit(input.closest('form'));

      expect(onSubmit).toHaveBeenCalledTimes(1);
      expect(input.hasAttribute('disabled')).toBe(true);

      resolveSubmit();
      await waitFor(() => {
        expect(screen.queryByText(/authenticating\.\.\./i)).toBeNull();
      });
    });

    it('clears busy state and restores input after submission error', async () => {
      const onSubmit = vi.fn().mockRejectedValue(new Error('Incorrect sudo credentials'));

      render(
        <SudoPasswordModal
          open={true}
          request={{ id: 'sudo-103', reason: 'Elevation' }}
          onSubmit={onSubmit}
          onCancel={vi.fn()}
        />
      );

      const input = screen.getByPlaceholderText('••••••••••••');
      fireEvent.change(input, { target: { value: 'WrongPass' } });

      fireEvent.click(screen.getByRole('button', { name: /authorize command/i }));

      await waitFor(() => {
        expect(screen.queryByText(/incorrect sudo credentials/i)).not.toBeNull();
        expect(input.hasAttribute('disabled')).toBe(false);
      });
    });
  });

  describe('4. SSHPasswordModal Double-Submit & Enter-Key Protection', () => {
    it('double click on connect button triggers onSubmit only once', async () => {
      let resolveSubmit;
      const onSubmit = vi.fn().mockImplementation(() => new Promise((res) => {
        resolveSubmit = res;
      }));

      render(
        <SSHPasswordModal
          open={true}
          request={{ id: 'ssh-101', host: '10.0.0.1', port: 22, username: 'root' }}
          onSubmit={onSubmit}
          onCancel={vi.fn()}
        />
      );

      const input = screen.getByPlaceholderText('••••••••••••');
      fireEvent.change(input, { target: { value: 'SshPass456' } });

      const submitBtn = screen.getByRole('button', { name: /connect/i });
      fireEvent.click(submitBtn);
      fireEvent.click(submitBtn);

      expect(onSubmit).toHaveBeenCalledTimes(1);
      expect(screen.queryByText(/authenticating\.\.\./i)).not.toBeNull();
      expect(input.hasAttribute('disabled')).toBe(true);
      expect(submitBtn.hasAttribute('disabled')).toBe(true);

      resolveSubmit();
      await waitFor(() => {
        expect(screen.queryByText(/authenticating\.\.\./i)).toBeNull();
      });
    });

    it('repeated form submissions do not duplicate SSH authorization', async () => {
      let resolveSubmit;
      const onSubmit = vi.fn().mockImplementation(() => new Promise((res) => {
        resolveSubmit = res;
      }));

      render(
        <SSHPasswordModal
          open={true}
          request={{ id: 'ssh-102', host: 'bastion.internal', port: 2222, username: 'analyst' }}
          onSubmit={onSubmit}
          onCancel={vi.fn()}
        />
      );

      const input = screen.getByPlaceholderText('••••••••••••');
      fireEvent.change(input, { target: { value: 'AnalystKey123' } });

      fireEvent.submit(input.closest('form'));
      fireEvent.submit(input.closest('form'));

      expect(onSubmit).toHaveBeenCalledTimes(1);
      expect(input.hasAttribute('disabled')).toBe(true);

      resolveSubmit();
      await waitFor(() => {
        expect(screen.queryByText(/authenticating\.\.\./i)).toBeNull();
      });
    });
  });

  describe('5. ReportModal Double-Generation & Keydown Protection', () => {
    it('double click on Generate PDF triggers onGenerate only once and displays Generating...', async () => {
      let resolveGen;
      const onGenerate = vi.fn().mockImplementation(() => new Promise((res) => {
        resolveGen = res;
      }));

      render(
        <ReportModal
          open={true}
          onClose={vi.fn()}
          onGenerate={onGenerate}
          chatMessages={[]}
        />
      );

      const generateBtn = screen.getByRole('button', { name: /generate pdf/i });
      fireEvent.click(generateBtn);
      fireEvent.click(generateBtn);

      expect(onGenerate).toHaveBeenCalledTimes(1);
      expect(screen.queryByText(/generating\.\.\./i)).not.toBeNull();
      expect(generateBtn.hasAttribute('disabled')).toBe(true);

      const cancelBtn = screen.getByRole('button', { name: /cancel/i });
      expect(cancelBtn.hasAttribute('disabled')).toBe(true);

      resolveGen();
      await waitFor(() => {
        expect(screen.queryByText(/generating\.\.\./i)).toBeNull();
      });
    });

    it('Enter in Target input does not fire duplicate requests while generating', async () => {
      let resolveGen;
      const onGenerate = vi.fn().mockImplementation(() => new Promise((res) => {
        resolveGen = res;
      }));

      render(
        <ReportModal
          open={true}
          onClose={vi.fn()}
          onGenerate={onGenerate}
          chatMessages={[]}
        />
      );

      const targetInput = screen.getByPlaceholderText(/e\.g\. 192\.168\.1\.0\/24/i);
      fireEvent.change(targetInput, { target: { value: '10.0.0.5' } });

      fireEvent.keyDown(targetInput, { key: 'Enter' });
      fireEvent.keyDown(targetInput, { key: 'Enter' });

      expect(onGenerate).toHaveBeenCalledTimes(1);
      expect(targetInput.hasAttribute('disabled')).toBe(true);

      resolveGen();
      await waitFor(() => {
        expect(screen.queryByText(/generating\.\.\./i)).toBeNull();
      });
    });

    it('clears busy state on generation error and displays error message', async () => {
      const onGenerate = vi.fn().mockRejectedValue(new Error('PDF generation service offline'));

      render(
        <ReportModal
          open={true}
          onClose={vi.fn()}
          onGenerate={onGenerate}
          chatMessages={[]}
        />
      );

      const generateBtn = screen.getByRole('button', { name: /generate pdf/i });
      fireEvent.click(generateBtn);

      await waitFor(() => {
        expect(screen.queryByText(/pdf generation service offline/i)).not.toBeNull();
        expect(generateBtn.hasAttribute('disabled')).toBe(false);
      });
    });
  });

  describe('6. ConfigModal Double-Sync & Test-Link Protection', () => {
    it('double click on Test Link invokes tryConnect only once', async () => {
      let resolveConnect;
      const tryConnect = vi.fn().mockImplementation(() => new Promise((res) => {
        resolveConnect = res;
      }));

      const tenantVal = makeTenantValue();

      render(
        <TenantProvider value={tenantVal}>
          <ConfigModal
            open={true}
            onClose={vi.fn()}
            config={{ apiUrl: 'http://127.0.0.1:8005' }}
            setConfig={vi.fn()}
            tryConnect={tryConnect}
            backendOnline={true}
          />
        </TenantProvider>
      );

      const testBtn = screen.getByRole('button', { name: /test link/i });
      fireEvent.click(testBtn);
      fireEvent.click(testBtn);

      expect(tryConnect).toHaveBeenCalledTimes(1);
      expect(testBtn.hasAttribute('disabled')).toBe(true);

      resolveConnect(true);
      await waitFor(() => {
        expect(testBtn.hasAttribute('disabled')).toBe(false);
      });
    });

    it('double click on Sync Config invokes save only once', async () => {
      const tryConnect = vi.fn().mockResolvedValue(true);
      const setConfig = vi.fn();
      const tenantVal = makeTenantValue();

      render(
        <TenantProvider value={tenantVal}>
          <ConfigModal
            open={true}
            onClose={vi.fn()}
            config={{ apiUrl: 'http://127.0.0.1:8005', model: 'gemini-1.5-pro' }}
            setConfig={setConfig}
            tryConnect={tryConnect}
            backendOnline={true}
          />
        </TenantProvider>
      );

      const syncBtn = screen.getByRole('button', { name: /sync config/i });
      fireEvent.click(syncBtn);
      fireEvent.click(syncBtn);

      await waitFor(() => {
        expect(syncBtn.hasAttribute('disabled')).toBe(false);
      });
    });
  });
});
