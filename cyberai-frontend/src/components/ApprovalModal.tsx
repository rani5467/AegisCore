import React, { useState, useEffect, useRef } from 'react';
import { ShieldAlert, CheckCircle, XCircle, Terminal, Clock, User, Layers, AlertTriangle, WifiOff, Loader2 } from 'lucide-react';
import {
  HITL_APPROVAL_TTL_SECONDS,
  HitlApprovalRequest,
  HitlLifecycleStatus,
  getHitlTiming,
  parseApprovalFailure,
} from '../utils/nexusHelpers';

interface ApprovalModalProps {
  open: boolean;
  request?: HitlApprovalRequest | any;
  channelConnected?: boolean;
  onApprove: (id: any) => Promise<void> | void;
  onReject: (id: any) => Promise<void> | void;
  onDismiss?: () => void;
}

function formatCountdown(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  const mins = Math.floor(s / 60);
  const rem = s % 60;
  return `${mins}:${String(rem).padStart(2, '0')}`;
}

export default function ApprovalModal({
  open,
  request,
  channelConnected = true,
  onApprove,
  onReject,
  onDismiss,
}: ApprovalModalProps) {
  const [busy, setBusy] = useState<'approve' | 'reject' | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [localStatus, setLocalStatus] = useState<HitlLifecycleStatus | null>(null);
  const [nowMs, setNowMs] = useState<number>(() => Date.now());
  const submittingRef = useRef(false);

  useEffect(() => {
    submittingRef.current = false;
    setBusy(null);
    setError(null);
    setLocalStatus(null);
    setNowMs(Date.now());
  }, [request?.id, open]);

  useEffect(() => {
    if (!open || !request) return;
    const timer = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [open, request]);

  const { remainingSeconds, isExpired } = request
    ? getHitlTiming(request, nowMs, HITL_APPROVAL_TTL_SECONDS)
    : { remainingSeconds: 0, isExpired: false };
  const effectiveStatus: HitlLifecycleStatus = isExpired
    ? 'expired'
    : (localStatus || request?.status || 'pending');
  const isTerminalState =
    effectiveStatus === 'expired'
    || effectiveStatus === 'already_decided'
    || effectiveStatus === 'approved'
    || effectiveStatus === 'rejected';

  const isDisconnected = channelConnected === false;

  useEffect(() => {
    if (!open || !request) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        if ((isTerminalState || isDisconnected) && onDismiss) {
          onDismiss();
        }
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [open, request, isTerminalState, isDisconnected, onDismiss]);

  if (!open || !request) return null;

  const requester = request.requester_username || request.user || 'system';
  const riskLabel = request.risk || 'Server Policy Gate (Risk unclassified)';

  const handleAction = async (kind: 'approve' | 'reject') => {
    if (submittingRef.current || busy) return;
    if (isDisconnected) {
      setError('Authorized HITL WebSocket channel is disconnected; approval actions cannot be completed while offline.');
      return;
    }
    if (kind === 'approve' && isTerminalState) {
      setError('Cannot approve an expired or already-decided HITL request.');
      return;
    }
    submittingRef.current = true;
    setBusy(kind);
    setError(null);
    try {
      if (kind === 'approve') {
        await onApprove(request.id);
      } else {
        await onReject(request.id);
      }
    } catch (err) {
      const parsed = parseApprovalFailure(err);
      if (parsed.status === 'already_decided' || parsed.status === 'expired') {
        setLocalStatus(parsed.status);
      }
      setError(parsed.message);
    } finally {
      submittingRef.current = false;
      setBusy(null);
    }
  };

  const stateBadgeClass =
    effectiveStatus === 'expired'
      ? 'bg-amber-500/20 text-amber-300 border-amber-500/40'
      : effectiveStatus === 'already_decided'
      ? 'bg-slate-700/60 text-slate-300 border-slate-600'
      : effectiveStatus === 'approved'
      ? 'bg-cyber-lime/20 text-cyber-lime border-cyber-lime/40'
      : 'bg-alert-red/20 text-alert-red border-alert-red/40';

  return (
    <div
      data-testid="hitl-approval-modal"
      data-modal-priority="800"
      className="fixed inset-0 z-[800] flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-in fade-in duration-300"
    >
      <div className="w-full max-w-lg bg-slate-900 border-2 border-alert-red/50 rounded-2xl shadow-[0_0_50px_rgba(255,34,85,0.3)] overflow-hidden animate-in zoom-in-95 duration-300">
        {/* Header */}
        <div className="bg-alert-red p-4 flex items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <ShieldAlert className="w-6 h-6 text-white animate-pulse" />
            <h2 className="text-sm font-black text-white uppercase tracking-[0.2em]">
              Sovereignty Gate: Approval Required
            </h2>
          </div>
          <span className={`px-2 py-0.5 rounded border text-[10px] font-black uppercase tracking-wider bg-black/30 ${stateBadgeClass}`}>
            {effectiveStatus.replace('_', ' ')}
          </span>
        </div>

        {/* Content */}
        <div className="p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] text-slate-400 font-bold uppercase tracking-widest">
            <div className="flex items-center gap-2">
              <Clock className="w-3.5 h-3.5 text-amber-400" />
              Request ID: <span className="text-alert-red font-mono">{request.id}</span>
            </div>
            <div className={isExpired ? 'text-amber-300 font-mono' : 'text-cyan-300 font-mono'}>
              {isExpired ? 'Expired (TTL 600s elapsed)' : `Expires in ${formatCountdown(remainingSeconds)}`}
            </div>
          </div>

          {/* Scope, Requester, Target & Risk Metadata */}
          <div className="grid grid-cols-2 gap-2.5 bg-black/40 border border-slate-800 rounded-xl p-3 text-[11px] font-mono">
            <div className="flex items-center gap-1.5 text-slate-300 truncate">
              <User className="w-3.5 h-3.5 text-nexus-blue shrink-0" />
              <span className="text-slate-500">Requester:</span>
              <span className="text-white truncate">{requester}</span>
            </div>
            <div className="flex items-center gap-1.5 text-slate-300 truncate">
              <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
              <span className="text-slate-500">Risk:</span>
              <span className="text-amber-200 truncate" title={riskLabel}>{riskLabel}</span>
            </div>
            <div className="col-span-2 flex items-center gap-1.5 text-slate-300 truncate">
              <Layers className="w-3.5 h-3.5 text-purple-400 shrink-0" />
              <span className="text-slate-500">Scope:</span>
              <span className="truncate">
                org={request.organization_id || 'active'} · ws={request.workspace_id || 'active'}
                {request.mission_id ? ` · mission=${request.mission_id}` : ''}
                {request.target ? ` · target=${request.target}` : ''}
              </span>
            </div>
          </div>

          <div className="space-y-2">
            <label className="text-[10px] font-black text-slate-400 uppercase tracking-widest flex items-center gap-2">
              <Terminal className="w-3 h-3" /> Execution / Plan Approval
            </label>
            <div className="bg-black/60 border border-slate-800 rounded-xl p-4 font-mono text-sm text-cyber-lime break-all whitespace-pre-wrap shadow-inner max-h-48 overflow-y-auto custom-scrollbar">
              {request.command}
            </div>
          </div>

          <div className="bg-alert-red/10 border border-alert-red/20 rounded-xl p-3.5">
            <p className="text-[11px] text-alert-red leading-relaxed font-medium">
              {effectiveStatus === 'expired' ? (
                <>
                  <strong>Request Expired:</strong> This approval window has timed out (600s limit). Execution must be re-requested by NEXUS; client cannot authorize expired tokens.
                </>
              ) : effectiveStatus === 'already_decided' ? (
                <>
                  <strong>Already Decided / Invalidated:</strong> This request is no longer active on the server.
                </>
              ) : (
                <>
                  <strong>Authorization Required:</strong> Execution is paused at ExecGate / HITL Sovereignty Gate until explicitly approved or rejected by an authorized Workspace Lead.
                </>
              )}
            </p>
          </div>

          {isDisconnected && (
            <div
              data-testid="hitl-disconnected-banner"
              className="bg-amber-500/15 border border-amber-500/40 rounded-xl p-3 text-xs font-mono text-amber-200 flex items-center gap-2"
            >
              <WifiOff className="w-4 h-4 shrink-0 text-amber-400" />
              <span>
                Authorized HITL WebSocket channel is disconnected. Approval and rejection actions cannot be completed while disconnected.
              </span>
            </div>
          )}

          {error && (
            <div className="bg-alert-red/15 border border-alert-red/40 rounded-xl p-3 text-xs font-mono text-alert-red">
              {error}
            </div>
          )}
        </div>

        {/* Actions */}
        <div className="p-6 bg-slate-900/50 border-t border-slate-800 flex gap-3">
          <button
            type="button"
            disabled={!!busy || isTerminalState || isDisconnected}
            onClick={() => void handleAction('approve')}
            className="flex-1 bg-cyber-lime hover:bg-lime-600 text-black font-black py-4 rounded-xl transition-all active:scale-95 flex items-center justify-center gap-2 shadow-lg shadow-cyber-lime/10 disabled:opacity-40 disabled:cursor-not-allowed"
          >
            {busy === 'approve' ? (
              <Loader2 className="w-5 h-5 animate-spin" />
            ) : (
              <CheckCircle className="w-5 h-5" />
            )}
            {busy === 'approve'
              ? 'APPROVING...'
              : effectiveStatus === 'expired'
              ? 'REQUEST EXPIRED'
              : isDisconnected
              ? 'CHANNEL DISCONNECTED'
              : 'APPROVE EXECUTION'}
          </button>
          <button
            type="button"
            disabled={!!busy || (isDisconnected && !isTerminalState && !onDismiss)}
            onClick={() => {
              if (busy || submittingRef.current) return;
              if ((isTerminalState || isDisconnected) && onDismiss) {
                onDismiss();
              } else {
                void handleAction('reject');
              }
            }}
            title={isTerminalState || isDisconnected ? 'Dismiss prompt locally' : 'Reject execution request'}
            className="px-6 border border-slate-700 hover:bg-slate-800 text-slate-300 hover:text-white rounded-xl transition-all flex items-center justify-center gap-2 disabled:opacity-50 text-xs font-bold uppercase"
          >
            {busy === 'reject' ? (
              <Loader2 className="w-5 h-5 animate-spin" />
            ) : (
              <XCircle className="w-5 h-5" />
            )}
            <span>
              {busy === 'reject'
                ? 'REJECTING...'
                : isTerminalState || isDisconnected
                ? 'Dismiss'
                : 'Reject'}
            </span>
          </button>
        </div>

        <div className="bg-black/40 p-2 text-center">
          <span className="text-[8px] font-black text-slate-700 uppercase tracking-[0.5em]">
            AegisCore Sovereignty Protocol v4.1
          </span>
        </div>
      </div>
    </div>
  );
}
