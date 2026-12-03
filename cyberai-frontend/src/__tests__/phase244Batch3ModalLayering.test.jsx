import React from 'react';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';
import ConfigModal from '../components/ConfigModal';
import ReportModal from '../components/ReportModal';
import ApprovalModal from '../components/ApprovalModal';
import SudoPasswordModal from '../components/SudoPasswordModal';
import SSHPasswordModal from '../components/SSHPasswordModal';
import ConfirmDialog from '../components/ConfirmDialog';

describe('Phase 2.4.4 — Batch 3: Modal Layering & Interaction Reliability', () => {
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

  describe('1. Z-Index Stacking Strategy & Hierarchy', () => {
    it('ConfigModal renders at lower-tier z-[60] so critical modals are never hidden', () => {
      const { container } = render(
        <ConfigModal
          open={true}
          onClose={vi.fn()}
          config={{}}
          setConfig={vi.fn()}
          tryConnect={vi.fn()}
          backendOnline={true}
        />
      );
      const modalOverlay = container.querySelector('.fixed.inset-0');
      expect(modalOverlay).not.toBeNull();
      expect(modalOverlay?.className).toContain('z-[60]');
      expect(modalOverlay?.className).not.toContain('z-[999]');
    });

    it('ReportModal renders at utility tier z-[60]', () => {
      const { container } = render(
        <ReportModal
          open={true}
          onClose={vi.fn()}
          onGenerate={vi.fn()}
          chatMessages={[]}
        />
      );
      const modalOverlay = container.querySelector('.fixed.inset-0');
      expect(modalOverlay).not.toBeNull();
      expect(modalOverlay?.className).toContain('z-[60]');
    });

    it('ApprovalModal renders at critical gate tier z-[800], higher than ConfigModal and ReportModal', () => {
      const dummyRequest = {
        id: 'hitl-req-123',
        command: 'nmap -sV 10.10.10.5',
        requester_username: 'analyst_1',
        risk: 'HIGH',
        status: 'pending',
      };
      const { container } = render(
        <ApprovalModal
          open={true}
          request={dummyRequest}
          onApprove={vi.fn()}
          onReject={vi.fn()}
        />
      );
      const modalOverlay = container.querySelector('[data-testid="hitl-approval-modal"]');
      expect(modalOverlay).not.toBeNull();
      expect(modalOverlay?.className).toContain('z-[800]');
      expect(modalOverlay?.className).not.toContain('z-[100]');
    });

    it('SudoPasswordModal renders at elevated gate tier z-[850], higher than ApprovalModal and ConfigModal', () => {
      const dummySudo = {
        id: 'sudo-req-456',
        reason: 'Packet capture on eth0 requires elevated root privileges',
      };
      const { container } = render(
        <SudoPasswordModal
          open={true}
          request={dummySudo}
          onSubmit={vi.fn()}
          onCancel={vi.fn()}
        />
      );
      const modalOverlay = container.querySelector('.fixed.inset-0');
      expect(modalOverlay).not.toBeNull();
      expect(modalOverlay?.className).toContain('z-[850]');
    });

    it('SSHPasswordModal renders at elevated gate tier z-[850], higher than ApprovalModal and ConfigModal', () => {
      const dummySsh = {
        id: 'ssh-req-789',
        reason: 'Remote pivot to staging bastion',
      };
      const { container } = render(
        <SSHPasswordModal
          open={true}
          request={dummySsh}
          onSubmit={vi.fn()}
          onCancel={vi.fn()}
        />
      );
      const modalOverlay = container.querySelector('.fixed.inset-0');
      expect(modalOverlay).not.toBeNull();
      expect(modalOverlay?.className).toContain('z-[850]');
    });

    it('ConfirmDialog renders at top confirmation tier z-[1050], higher than all modals', () => {
      const { container } = render(
        <ConfirmDialog
          open={true}
          title="Confirm Emergency Action"
          message="Are you sure you want to proceed?"
          onConfirm={vi.fn()}
          onCancel={vi.fn()}
        />
      );
      const modalOverlay = container.querySelector('[role="dialog"]');
      expect(modalOverlay).not.toBeNull();
      expect(modalOverlay?.className).toContain('z-[1050]');
    });

    it('Critical modals stack strictly higher than ConfigModal (z-[800]+ > z-[60])', () => {
      const dummyApproval = {
        id: 'hitl-req-999',
        command: 'iptables -F',
        status: 'pending',
      };

      const { container } = render(
        <div>
          <ConfigModal
            open={true}
            onClose={vi.fn()}
            config={{}}
            setConfig={vi.fn()}
            tryConnect={vi.fn()}
            backendOnline={true}
          />
          <ApprovalModal
            open={true}
            request={dummyApproval}
            onApprove={vi.fn()}
            onReject={vi.fn()}
          />
        </div>
      );

      const overlays = container.querySelectorAll('.fixed.inset-0');
      expect(overlays.length).toBe(2);

      const configOverlay = Array.from(overlays).find(el => el.className.includes('z-[60]'));
      const approvalOverlay = Array.from(overlays).find(el => el.className.includes('z-[800]'));

      expect(configOverlay).toBeDefined();
      expect(approvalOverlay).toBeDefined();
      // ApprovalModal has z-[800] which is mathematically greater than ConfigModal z-[60]
      const configZ = parseInt(configOverlay.className.match(/z-\[(\d+)\]/)[1], 10);
      const approvalZ = parseInt(approvalOverlay.className.match(/z-\[(\d+)\]/)[1], 10);
      expect(approvalZ).toBeGreaterThan(configZ);
    });
  });

  describe('2. Keyboard & Backdrop Interaction Reliability', () => {
    it('ConfigModal closes on Escape key and backdrop click', () => {
      const handleClose = vi.fn();
      const { container } = render(
        <ConfigModal
          open={true}
          onClose={handleClose}
          config={{}}
          setConfig={vi.fn()}
          tryConnect={vi.fn()}
          backendOnline={true}
        />
      );

      // Press Escape
      fireEvent.keyDown(window, { key: 'Escape' });
      expect(handleClose).toHaveBeenCalledTimes(1);

      // Click backdrop (outer container)
      const overlay = container.querySelector('.fixed.inset-0');
      fireEvent.click(overlay);
      expect(handleClose).toHaveBeenCalledTimes(2);

      // Clicking modal content stops propagation and does not close
      const modalContent = overlay.querySelector('.glass-strong');
      fireEvent.click(modalContent);
      expect(handleClose).toHaveBeenCalledTimes(2);
    });

    it('ReportModal closes on Escape key and backdrop click when not generating', () => {
      const handleClose = vi.fn();
      const { container } = render(
        <ReportModal
          open={true}
          onClose={handleClose}
          onGenerate={vi.fn()}
          chatMessages={[]}
        />
      );

      // Press Escape
      fireEvent.keyDown(window, { key: 'Escape' });
      expect(handleClose).toHaveBeenCalledTimes(1);

      // Click backdrop
      const overlay = container.querySelector('.fixed.inset-0');
      fireEvent.click(overlay);
      expect(handleClose).toHaveBeenCalledTimes(2);
    });

    it('ConfirmDialog cancels on Escape key and backdrop click when not busy', () => {
      const handleCancel = vi.fn();
      const { container } = render(
        <ConfirmDialog
          open={true}
          title="Reset Target Whitelist"
          message="Are you sure?"
          busy={false}
          onConfirm={vi.fn()}
          onCancel={handleCancel}
        />
      );

      // Press Escape
      fireEvent.keyDown(window, { key: 'Escape' });
      expect(handleCancel).toHaveBeenCalledTimes(1);

      // Click backdrop
      const overlay = container.querySelector('[role="dialog"]');
      fireEvent.click(overlay);
      expect(handleCancel).toHaveBeenCalledTimes(2);
    });

    it('ConfirmDialog does NOT cancel on Escape or backdrop click when busy', () => {
      const handleCancel = vi.fn();
      const { container } = render(
        <ConfirmDialog
          open={true}
          title="Reset Target Whitelist"
          message="Are you sure?"
          busy={true}
          onConfirm={vi.fn()}
          onCancel={handleCancel}
        />
      );

      // Press Escape while busy
      fireEvent.keyDown(window, { key: 'Escape' });
      expect(handleCancel).not.toHaveBeenCalled();

      // Click backdrop while busy
      const overlay = container.querySelector('[role="dialog"]');
      fireEvent.click(overlay);
      expect(handleCancel).not.toHaveBeenCalled();
    });

    it('SudoPasswordModal cancels on Escape key when not busy, but ignores backdrop clicks', () => {
      const handleCancel = vi.fn();
      const dummySudo = {
        id: 'sudo-1',
        reason: 'Sudo required for network scan',
      };
      const { container } = render(
        <SudoPasswordModal
          open={true}
          request={dummySudo}
          onSubmit={vi.fn()}
          onCancel={handleCancel}
        />
      );

      // Backdrop click should not accidentally cancel elevation
      const overlay = container.querySelector('.fixed.inset-0');
      fireEvent.click(overlay);
      expect(handleCancel).not.toHaveBeenCalled();

      // Escape key cancels
      fireEvent.keyDown(window, { key: 'Escape' });
      expect(handleCancel).toHaveBeenCalledTimes(1);
    });

    it('SSHPasswordModal cancels on Escape key when not busy, but ignores backdrop clicks', () => {
      const handleCancel = vi.fn();
      const dummySsh = {
        id: 'ssh-1',
        reason: 'SSH key authorization',
      };
      const { container } = render(
        <SSHPasswordModal
          open={true}
          request={dummySsh}
          onSubmit={vi.fn()}
          onCancel={handleCancel}
        />
      );

      // Backdrop click should not cancel
      const overlay = container.querySelector('.fixed.inset-0');
      fireEvent.click(overlay);
      expect(handleCancel).not.toHaveBeenCalled();

      // Escape key cancels
      fireEvent.keyDown(window, { key: 'Escape' });
      expect(handleCancel).toHaveBeenCalledTimes(1);
    });

    it('ApprovalModal guards sovereignty: Escape does NOT dismiss active pending requests, but dismisses expired or disconnected ones', () => {
      const handleDismiss = vi.fn();
      const pendingRequest = {
        id: 'hitl-pending',
        command: 'rm -rf /tmp/test',
        status: 'pending',
      };

      // 1. Pending request: Escape does nothing
      const { unmount } = render(
        <ApprovalModal
          open={true}
          request={pendingRequest}
          onApprove={vi.fn()}
          onReject={vi.fn()}
          onDismiss={handleDismiss}
        />
      );

      fireEvent.keyDown(window, { key: 'Escape' });
      expect(handleDismiss).not.toHaveBeenCalled();
      unmount();

      // 2. Expired request: Escape triggers onDismiss
      const expiredRequest = {
        id: 'hitl-expired',
        command: 'rm -rf /tmp/test',
        status: 'expired',
      };

      render(
        <ApprovalModal
          open={true}
          request={expiredRequest}
          onApprove={vi.fn()}
          onReject={vi.fn()}
          onDismiss={handleDismiss}
        />
      );

      fireEvent.keyDown(window, { key: 'Escape' });
      expect(handleDismiss).toHaveBeenCalledTimes(1);
    });
  });

  describe('3. Stacked Modal Escape Isolation & Priority Ownership', () => {
    it('data-modal-priority attributes are correctly stamped on all modal tiers', () => {
      const { container: cfg } = render(
        <ConfigModal open={true} onClose={vi.fn()} config={{}} setConfig={vi.fn()} tryConnect={vi.fn()} backendOnline={true} />
      );
      expect(cfg.querySelector('[data-modal-priority="60"]')).not.toBeNull();
      cleanup();

      const { container: rep } = render(
        <ReportModal open={true} onClose={vi.fn()} onGenerate={vi.fn()} chatMessages={[]} />
      );
      expect(rep.querySelector('[data-modal-priority="60"]')).not.toBeNull();
      cleanup();

      const { container: app } = render(
        <ApprovalModal open={true} request={{ id: '1', command: 'ls', status: 'pending' }} onApprove={vi.fn()} onReject={vi.fn()} />
      );
      expect(app.querySelector('[data-modal-priority="800"]')).not.toBeNull();
      cleanup();

      const { container: sudo } = render(
        <SudoPasswordModal open={true} request={{ id: '1', reason: 'r' }} onSubmit={vi.fn()} onCancel={vi.fn()} />
      );
      expect(sudo.querySelector('[data-modal-priority="850"]')).not.toBeNull();
      cleanup();

      const { container: ssh } = render(
        <SSHPasswordModal open={true} request={{ id: '1', reason: 'r' }} onSubmit={vi.fn()} onCancel={vi.fn()} />
      );
      expect(ssh.querySelector('[data-modal-priority="850"]')).not.toBeNull();
      cleanup();

      const { container: conf } = render(
        <ConfirmDialog open={true} title="t" message="m" onConfirm={vi.fn()} onCancel={vi.fn()} />
      );
      expect(conf.querySelector('[data-modal-priority="1050"]')).not.toBeNull();
    });

    it('ConfigModal + pending ApprovalModal: Escape does NOT close either modal', () => {
      const configOnClose = vi.fn();
      const approvalOnDismiss = vi.fn();
      const pendingReq = { id: 'hitl-1', command: 'reboot', status: 'pending' };

      render(
        <div>
          <ConfigModal open={true} onClose={configOnClose} config={{}} setConfig={vi.fn()} tryConnect={vi.fn()} backendOnline={true} />
          <ApprovalModal open={true} request={pendingReq} onApprove={vi.fn()} onReject={vi.fn()} onDismiss={approvalOnDismiss} />
        </div>
      );

      // Trigger Escape
      fireEvent.keyDown(window, { key: 'Escape' });

      // ApprovalModal guards pending request sovereignty -> not dismissed
      expect(approvalOnDismiss).not.toHaveBeenCalled();
      // ConfigModal detects higher-priority modal (priority 800 > 60) -> not closed
      expect(configOnClose).not.toHaveBeenCalled();
    });

    it('ConfigModal + expired ApprovalModal: Escape dismisses expired ApprovalModal but leaves ConfigModal open', () => {
      const configOnClose = vi.fn();
      const approvalOnDismiss = vi.fn();
      const expiredReq = { id: 'hitl-2', command: 'reboot', status: 'expired' };

      render(
        <div>
          <ConfigModal open={true} onClose={configOnClose} config={{}} setConfig={vi.fn()} tryConnect={vi.fn()} backendOnline={true} />
          <ApprovalModal open={true} request={expiredReq} onApprove={vi.fn()} onReject={vi.fn()} onDismiss={approvalOnDismiss} />
        </div>
      );

      fireEvent.keyDown(window, { key: 'Escape' });

      // Expired approval is dismissed
      expect(approvalOnDismiss).toHaveBeenCalledTimes(1);
      // ConfigModal ignores the event because ApprovalModal was topmost -> ConfigModal remains open
      expect(configOnClose).not.toHaveBeenCalled();
    });

    it('ConfigModal + ConfirmDialog: Escape cancels ConfirmDialog only, leaving ConfigModal open', () => {
      const configOnClose = vi.fn();
      const confirmOnCancel = vi.fn();

      render(
        <div>
          <ConfigModal open={true} onClose={configOnClose} config={{}} setConfig={vi.fn()} tryConnect={vi.fn()} backendOnline={true} />
          <ConfirmDialog open={true} title="Discard changes?" message="Unsaved config will be lost" onConfirm={vi.fn()} onCancel={confirmOnCancel} />
        </div>
      );

      fireEvent.keyDown(window, { key: 'Escape' });

      expect(confirmOnCancel).toHaveBeenCalledTimes(1);
      expect(configOnClose).not.toHaveBeenCalled();
    });

    it('ConfigModal + SudoPasswordModal: Escape cancels SudoPasswordModal only, leaving ConfigModal open', () => {
      const configOnClose = vi.fn();
      const sudoOnCancel = vi.fn();

      render(
        <div>
          <ConfigModal open={true} onClose={configOnClose} config={{}} setConfig={vi.fn()} tryConnect={vi.fn()} backendOnline={true} />
          <SudoPasswordModal open={true} request={{ id: 'sudo-1', reason: 'Test' }} onSubmit={vi.fn()} onCancel={sudoOnCancel} />
        </div>
      );

      fireEvent.keyDown(window, { key: 'Escape' });

      expect(sudoOnCancel).toHaveBeenCalledTimes(1);
      expect(configOnClose).not.toHaveBeenCalled();
    });

    it('ConfigModal + SSHPasswordModal: Escape cancels SSHPasswordModal only, leaving ConfigModal open', () => {
      const configOnClose = vi.fn();
      const sshOnCancel = vi.fn();

      render(
        <div>
          <ConfigModal open={true} onClose={configOnClose} config={{}} setConfig={vi.fn()} tryConnect={vi.fn()} backendOnline={true} />
          <SSHPasswordModal open={true} request={{ id: 'ssh-1', reason: 'Test' }} onSubmit={vi.fn()} onCancel={sshOnCancel} />
        </div>
      );

      fireEvent.keyDown(window, { key: 'Escape' });

      expect(sshOnCancel).toHaveBeenCalledTimes(1);
      expect(configOnClose).not.toHaveBeenCalled();
    });

    it('ReportModal + ConfirmDialog: Escape cancels ConfirmDialog only, leaving ReportModal open', () => {
      const reportOnClose = vi.fn();
      const confirmOnCancel = vi.fn();

      render(
        <div>
          <ReportModal open={true} onClose={reportOnClose} onGenerate={vi.fn()} chatMessages={[]} />
          <ConfirmDialog open={true} title="Overwrite Report?" message="Existing export will be overwritten" onConfirm={vi.fn()} onCancel={confirmOnCancel} />
        </div>
      );

      fireEvent.keyDown(window, { key: 'Escape' });

      expect(confirmOnCancel).toHaveBeenCalledTimes(1);
      expect(reportOnClose).not.toHaveBeenCalled();
    });

    it('ReportModal + pending ApprovalModal: Escape closes neither modal', () => {
      const reportOnClose = vi.fn();
      const approvalOnDismiss = vi.fn();

      render(
        <div>
          <ReportModal open={true} onClose={reportOnClose} onGenerate={vi.fn()} chatMessages={[]} />
          <ApprovalModal open={true} request={{ id: 'hitl-rep', command: 'scan', status: 'pending' }} onApprove={vi.fn()} onReject={vi.fn()} onDismiss={approvalOnDismiss} />
        </div>
      );

      fireEvent.keyDown(window, { key: 'Escape' });

      expect(approvalOnDismiss).not.toHaveBeenCalled();
      expect(reportOnClose).not.toHaveBeenCalled();
    });

    it('ReportModal + SudoPasswordModal: Escape cancels elevation only, leaving ReportModal open', () => {
      const reportOnClose = vi.fn();
      const sudoOnCancel = vi.fn();

      render(
        <div>
          <ReportModal open={true} onClose={reportOnClose} onGenerate={vi.fn()} chatMessages={[]} />
          <SudoPasswordModal open={true} request={{ id: 'sudo-rep', reason: 'Elevate' }} onSubmit={vi.fn()} onCancel={sudoOnCancel} />
        </div>
      );

      fireEvent.keyDown(window, { key: 'Escape' });

      expect(sudoOnCancel).toHaveBeenCalledTimes(1);
      expect(reportOnClose).not.toHaveBeenCalled();
    });

    it('Kernel Hardening Violation alert (priority 900) prevents lower modals from closing on Escape', () => {
      const configOnClose = vi.fn();

      render(
        <div>
          <ConfigModal open={true} onClose={configOnClose} config={{}} setConfig={vi.fn()} tryConnect={vi.fn()} backendOnline={true} />
          <div data-modal-priority="900" className="fixed inset-0 z-[900]">
            <div>Security Policy Violation</div>
          </div>
        </div>
      );

      fireEvent.keyDown(window, { key: 'Escape' });

      expect(configOnClose).not.toHaveBeenCalled();
    });
  });
});
