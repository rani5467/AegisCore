import React, { useEffect, useRef } from 'react';
import { AlertTriangle, Loader2, ShieldAlert, X } from 'lucide-react';

interface ConfirmDialogProps {
  open: boolean;
  title: string;
  message: string;
  confirmLabel?: string;
  cancelLabel?: string;
  danger?: boolean;
  busy?: boolean;
  error?: string | null;
  onConfirm: () => void;
  onCancel: () => void;
}

export default function ConfirmDialog({
  open,
  title,
  message,
  confirmLabel = 'Confirm',
  cancelLabel = 'Cancel',
  danger = false,
  busy = false,
  error = null,
  onConfirm,
  onCancel,
}: ConfirmDialogProps) {
  const confirmingRef = useRef(false);

  useEffect(() => {
    confirmingRef.current = false;
  }, [open, busy]);

  useEffect(() => {
    if (!open) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !busy) {
        onCancel();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [open, busy, onCancel]);

  const handleConfirm = () => {
    if (busy || confirmingRef.current) return;
    confirmingRef.current = true;
    onConfirm();
  };

  if (!open) return null;

  return (
    <div
      data-modal-priority="1050"
      className="fixed inset-0 z-[1050] flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="confirm-dialog-title"
      onClick={() => {
        if (!busy) onCancel();
      }}
    >
      <div
        className={`w-full max-w-md bg-slate-950 border rounded-2xl p-6 shadow-2xl space-y-4 ${
          danger ? 'border-alert-red/50' : 'border-nexus-blue/40'
        }`}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-3">
            <div
              className={`p-2.5 rounded-xl border ${
                danger
                  ? 'bg-alert-red/15 border-alert-red/40 text-alert-red'
                  : 'bg-nexus-blue/15 border-nexus-blue/40 text-nexus-blue'
              }`}
            >
              {danger ? <AlertTriangle className="w-5 h-5" /> : <ShieldAlert className="w-5 h-5" />}
            </div>
            <h3 id="confirm-dialog-title" className="text-sm font-black uppercase tracking-wider text-white">
              {title}
            </h3>
          </div>
          <button
            type="button"
            onClick={onCancel}
            disabled={busy}
            aria-label="Close dialog"
            className="text-slate-500 hover:text-white disabled:opacity-40"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <p className="text-xs text-slate-300 leading-relaxed font-mono">{message}</p>

        {error && (
          <div className="p-3 rounded-xl bg-alert-red/10 border border-alert-red/40 text-alert-red text-xs font-mono">
            {error}
          </div>
        )}

        <div className="flex items-center justify-end gap-3 pt-2 border-t border-slate-800/80">
          <button
            type="button"
            onClick={onCancel}
            disabled={busy}
            className="px-4 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 text-[11px] font-bold uppercase tracking-wider disabled:opacity-40"
          >
            {cancelLabel}
          </button>
          <button
            type="button"
            onClick={handleConfirm}
            disabled={busy}
            className={`px-4 py-2 rounded-xl text-white text-[11px] font-black uppercase tracking-wider flex items-center gap-2 disabled:opacity-50 ${
              danger
                ? 'bg-alert-red hover:bg-red-600'
                : 'bg-nexus-blue hover:bg-blue-600'
            }`}
          >
            {busy && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
            {confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
