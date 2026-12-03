import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Lock,
  Plus,
  RefreshCw,
  Shield,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import { useTenant } from '../context/TenantContext';
import {
  ApiError,
  getWorkspaceWhitelist,
  updateWorkspaceWhitelist,
  type ApiCaller,
  type WorkspaceWhitelistDetailItem,
  type WorkspaceWhitelistIssue,
  type WorkspaceWhitelistResponse,
  type WorkspaceWhitelistUpdateResponse,
} from '../services/api';
import { formatApiError } from '../utils/apiError';
import { Permission, hasPermission } from '../utils/permissions';

interface WorkspaceWhitelistPanelProps {
  call?: ApiCaller;
  onUpdated?: (res: WorkspaceWhitelistUpdateResponse) => void;
  compact?: boolean;
}

const CLASSIFICATION_STYLES: Record<string, { label: string; cls: string }> = {
  rfc1918_private: {
    label: 'RFC1918 Private',
    cls: 'bg-emerald-950/80 text-emerald-300 border-emerald-500/40',
  },
  cgnat: {
    label: 'CGNAT',
    cls: 'bg-cyan-950/80 text-cyan-300 border-cyan-500/40',
  },
  ipv6_ula: {
    label: 'IPv6 ULA',
    cls: 'bg-blue-950/80 text-blue-300 border-blue-500/40',
  },
  public: {
    label: 'Public IP',
    cls: 'bg-amber-950/80 text-amber-300 border-amber-500/40',
  },
  documentation: {
    label: 'Documentation',
    cls: 'bg-purple-950/80 text-purple-300 border-purple-500/40',
  },
};

function advisorySyntaxHint(raw: string): string | null {
  const t = raw.trim();
  if (!t) return null;
  if (t.includes('://')) return 'URLs/schemes are not permitted by backend policy; enter an IP or CIDR.';
  if (t.includes('%')) return 'IPv6 zone IDs (%) are rejected by backend policy.';
  if (/[\s,*?\\]/.test(t)) return 'Spaces, commas, or wildcards are rejected; enter one IP or CIDR per entry.';
  return null;
}

export default function WorkspaceWhitelistPanel({
  call,
  onUpdated,
  compact = false,
}: WorkspaceWhitelistPanelProps) {
  const { activeContext, effectivePermissions, tenantEpoch, isDemoMode } = useTenant();

  const orgId = activeContext?.organization_id ?? null;
  const wsId = activeContext?.workspace_id ?? null;
  const canRead = !isDemoMode && !!wsId && hasPermission(effectivePermissions, Permission.WS_WHITELIST_READ);
  const clientHasUpdatePerm =
    !isDemoMode && !!wsId && hasPermission(effectivePermissions, Permission.WS_WHITELIST_UPDATE);

  const [data, setData] = useState<WorkspaceWhitelistResponse | null>(null);
  const [draftEntries, setDraftEntries] = useState<string[]>([]);
  const [newEntry, setNewEntry] = useState('');
  const [reason, setReason] = useState('');
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [errorState, setErrorState] = useState<{
    title: string;
    code?: string;
    message: string;
    issues?: WorkspaceWhitelistIssue[];
  } | null>(null);
  const [conflictState, setConflictState] = useState<{
    message: string;
    currentUpdatedAt?: string;
  } | null>(null);
  const [successNotice, setSuccessNotice] = useState<{
    message: string;
    warning?: string;
  } | null>(null);

  const savingRef = useRef(false);
  const loadingRef = useRef(false);

  const loadWhitelist = useCallback(async () => {
    if (!canRead || loadingRef.current) return;
    loadingRef.current = true;
    setLoading(true);
    setErrorState(null);
    setConflictState(null);
    try {
      const res = await getWorkspaceWhitelist(call);
      const nextEntries = Array.isArray(res?.entries) ? [...res.entries] : [];
      setData(res);
      setDraftEntries(nextEntries);
      setSuccessNotice(null);
    } catch (err) {
      const parsed = formatApiError(err, 'Failed to load workspace target whitelist');
      setErrorState({
        title: parsed.title,
        code: parsed.code,
        message: parsed.message,
        issues: err instanceof ApiError && Array.isArray(err.details?.issues) ? err.details.issues : undefined,
      });
    } finally {
      loadingRef.current = false;
      setLoading(false);
    }
  }, [canRead, call]);

  useEffect(() => {
    setData(null);
    setDraftEntries([]);
    setNewEntry('');
    setReason('');
    setErrorState(null);
    setConflictState(null);
    setSuccessNotice(null);
    if (canRead) {
      void loadWhitelist();
    }
  }, [tenantEpoch, orgId, wsId, canRead, loadWhitelist]);

  const canEdit = Boolean(data?.can_update) && clientHasUpdatePerm;

  const detailsByCidr = useMemo(() => {
    const map: Record<string, WorkspaceWhitelistDetailItem> = {};
    if (data && Array.isArray(data.details)) {
      for (const item of data.details) {
        if (item?.cidr) map[item.cidr] = item;
      }
    }
    return map;
  }, [data]);

  const serverEntries = useMemo(
    () => (data && Array.isArray(data.entries) ? data.entries : []),
    [data],
  );

  const isDirty = useMemo(() => {
    if (!data) return false;
    if (data.policy_valid === false && draftEntries.length === 0) return true;
    if (draftEntries.length !== serverEntries.length) return true;
    return draftEntries.some((val, idx) => val !== serverEntries[idx]);
  }, [data, draftEntries, serverEntries]);

  const inputHint = useMemo(() => advisorySyntaxHint(newEntry), [newEntry]);

  const handleAddDraftEntry = (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (!canEdit || saving) return;
    const trimmed = newEntry.trim();
    if (!trimmed) {
      setErrorState({
        title: 'Entry Required',
        code: 'INVALID_WHITELIST_TARGET',
        message: 'Enter an IPv4/IPv6 address or canonical CIDR before adding.',
      });
      return;
    }
    setErrorState(null);
    setSuccessNotice(null);
    setDraftEntries((prev) => (prev.includes(trimmed) ? prev : [...prev, trimmed]));
    setNewEntry('');
  };

  const handleRemoveDraftEntry = (idx: number) => {
    if (!canEdit || saving) return;
    setErrorState(null);
    setSuccessNotice(null);
    setDraftEntries((prev) => prev.filter((_, i) => i !== idx));
  };

  const handleResetDraft = () => {
    if (saving) return;
    setDraftEntries([...serverEntries]);
    setReason('');
    setErrorState(null);
    setConflictState(null);
    setSuccessNotice(null);
  };

  const handleSave = async () => {
    if (!canEdit || saving || savingRef.current) return;
    const expectedUpdatedAt = data?.updated_at;
    if (!expectedUpdatedAt || !expectedUpdatedAt.trim()) {
      setErrorState({
        title: 'Version Required',
        code: 'MISSING_EXPECTED_TIMESTAMP',
        message: 'Cannot save without a server concurrency timestamp. Click Reload Latest and retry.',
      });
      return;
    }

    savingRef.current = true;
    setSaving(true);
    setErrorState(null);
    setConflictState(null);
    setSuccessNotice(null);

    try {
      const res = await updateWorkspaceWhitelist(
        {
          entries: draftEntries,
          expected_updated_at: expectedUpdatedAt,
          ...(reason.trim() ? { reason: reason.trim() } : {}),
        },
        call,
      );
      setData(res);
      setDraftEntries(Array.isArray(res.entries) ? [...res.entries] : []);
      setReason('');
      setSuccessNotice({
        message: `Workspace scope saved (${res.entries.length} target${res.entries.length === 1 ? '' : 's'}). Added: ${res.added.length}, Removed: ${res.removed.length}.`,
        warning: res.warning,
      });
      onUpdated?.(res);
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        // Preserve draftEntries and reason verbatim — never auto-retry or overwrite
        setConflictState({
          message:
            err.detail ||
            'Workspace target_whitelist was modified elsewhere. Your unsaved draft is preserved; reload the latest version before saving again.',
          currentUpdatedAt:
            typeof err.details?.current_updated_at === 'string'
              ? err.details.current_updated_at
              : undefined,
        });
      } else {
        const parsed = formatApiError(err, 'Failed to save workspace target whitelist');
        const issues =
          err instanceof ApiError && Array.isArray(err.details?.issues)
            ? (err.details.issues as WorkspaceWhitelistIssue[])
            : undefined;
        setErrorState({
          title: parsed.title,
          code: parsed.code,
          message: parsed.message,
          issues,
        });
      }
    } finally {
      savingRef.current = false;
      setSaving(false);
    }
  };

  if (isDemoMode || !wsId) {
    return (
      <div
        data-testid="workspace-whitelist-panel"
        className="bg-[#0d1b2a] border border-slate-800 rounded-xl p-4 font-mono text-xs text-slate-300 space-y-2 min-w-0"
      >
        <div className="flex items-center gap-2 text-amber-300 font-bold">
          <Lock className="w-4 h-4 shrink-0" />
          <span>Active Workspace Required</span>
        </div>
        <p className="text-slate-400 break-words">
          Select an active Organization and Workspace in the header bar to inspect or manage authorized target scope.
        </p>
      </div>
    );
  }

  if (!canRead) {
    return (
      <div
        data-testid="workspace-whitelist-panel"
        className="bg-[#0d1b2a] border border-red-500/30 rounded-xl p-4 font-mono text-xs text-red-200 space-y-2 min-w-0"
      >
        <div className="flex items-center gap-2 font-bold">
          <ShieldAlert className="w-4 h-4 text-red-400 shrink-0" />
          <span>Whitelist Scope Access Restricted</span>
        </div>
        <p className="text-slate-300 break-words">
          Requires <code className="text-cyan-300">ws:whitelist:read</code> permission in active workspace <code className="text-white">{wsId}</code>.
        </p>
      </div>
    );
  }

  return (
    <div
      data-testid="workspace-whitelist-panel"
      className={`bg-[#0d1b2a] border border-cyan-500/25 rounded-xl font-mono text-xs text-slate-200 min-w-0 ${
        compact ? 'p-3 sm:p-4 space-y-3' : 'p-4 sm:p-5 space-y-4'
      }`}
    >
      {/* Header & Workspace Boundary Identity */}
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-800 pb-3 min-w-0">
        <div className="space-y-1 min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <Shield className="w-4 h-4 text-cyan-400 shrink-0" />
            <h3 className="text-xs sm:text-sm font-bold text-white uppercase tracking-wider">
              Workspace Target Whitelist
            </h3>
            {data && (
              <span
                className={`px-2 py-0.5 rounded text-[10px] font-bold border ${
                  canEdit
                    ? 'bg-emerald-950/70 text-emerald-300 border-emerald-500/40'
                    : 'bg-slate-900 text-slate-300 border-slate-700'
                }`}
              >
                {canEdit ? 'Workspace Lead (Read/Write)' : 'Read-Only (ws:whitelist:read)'}
              </span>
            )}
            {isDirty && canEdit && (
              <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-amber-500/20 text-amber-300 border border-amber-400/40">
                Unsaved Draft
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-slate-400 break-words">
            <span>
              Workspace:{' '}
              <strong className="text-white">{data?.workspace_name || wsId}</strong>
            </span>
            <span>
              ID: <code className="text-cyan-300">{data?.workspace_id || wsId}</code>
            </span>
            {data?.environment && (
              <span>
                Env: <code className="text-slate-200">{data.environment}</code>
              </span>
            )}
            <span>
              Version:{' '}
              <code data-testid="whitelist-updated-at" className="text-slate-300">
                {data?.updated_at || 'Not loaded'}
              </code>
            </span>
          </div>
        </div>

        <button
          type="button"
          onClick={() => void loadWhitelist()}
          disabled={loading || saving}
          className="px-2.5 py-1.5 rounded-lg bg-[#070b14] hover:bg-slate-800 border border-slate-700 text-slate-300 hover:text-white text-[11px] font-bold flex items-center gap-1.5 cursor-pointer disabled:opacity-50 shrink-0"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>{loading ? 'Loading...' : 'Reload'}</span>
        </button>
      </div>

      {/* Legacy Stored Validation Diagnostic (Never Hidden) */}
      {data && data.policy_valid === false && (
        <div
          data-testid="whitelist-legacy-invalid-banner"
          className="bg-red-950/45 border border-red-500/50 rounded-lg p-3 text-red-200 space-y-1.5 min-w-0"
        >
          <div className="flex items-center gap-2 font-bold text-red-300">
            <AlertCircle className="w-4 h-4 shrink-0" />
            <span>
              Stored Policy Invalid ({data.validation_error?.code || 'POLICY_INVALID'})
            </span>
          </div>
          <p className="text-[11px] break-words">
            {data.validation_error?.message ||
              'The currently stored target_whitelist violates strict validation policy and is locked until replaced with valid entries.'}
          </p>
          {Array.isArray(data.validation_error?.issues) && data.validation_error.issues.length > 0 && (
            <ul className="list-disc pl-5 text-[11px] text-red-300 space-y-0.5">
              {data.validation_error.issues.map((issue, i) => (
                <li key={`${issue.code}-${i}`} className="break-words">
                  <code>{issue.code}</code>
                  {issue.raw_value ? ` (${issue.raw_value})` : ''}: {issue.message}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {/* 409 Conflict Banner — Preserves Unsaved Draft */}
      {conflictState && (
        <div
          data-testid="whitelist-conflict-banner"
          className="bg-amber-950/50 border border-amber-400/60 rounded-lg p-3 text-amber-100 space-y-2 min-w-0"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-bold text-amber-300">
              <AlertCircle className="w-4 h-4 shrink-0" />
              <span>409 Conflict • Workspace Whitelist Modified Elsewhere</span>
            </div>
            <button
              type="button"
              onClick={() => void loadWhitelist()}
              disabled={loading || saving}
              className="px-3 py-1 rounded bg-amber-500/25 hover:bg-amber-500/40 border border-amber-400 text-amber-100 font-bold text-[11px] cursor-pointer disabled:opacity-50"
            >
              Reload Latest
            </button>
          </div>
          <p className="text-[11px] text-amber-200 break-words">{conflictState.message}</p>
          {conflictState.currentUpdatedAt && (
            <div className="text-[10px] text-amber-300/90 break-words">
              Latest server timestamp: <code>{conflictState.currentUpdatedAt}</code> (your unsaved draft remains below)
            </div>
          )}
        </div>
      )}

      {/* Request / Validation / Permission Error Banner */}
      {errorState && (
        <div
          data-testid="whitelist-error-banner"
          className="bg-red-950/45 border border-red-500/45 rounded-lg p-3 text-red-200 space-y-1.5 min-w-0"
        >
          <div className="flex items-start justify-between gap-2">
            <div className="flex items-center gap-2 font-bold text-red-300 min-w-0">
              <AlertCircle className="w-4 h-4 shrink-0" />
              <span className="break-words">
                {errorState.title}
                {errorState.code ? ` (${errorState.code})` : ''}
              </span>
            </div>
            <button
              type="button"
              onClick={() => setErrorState(null)}
              aria-label="Dismiss whitelist error"
              className="text-red-300 hover:text-white cursor-pointer shrink-0"
            >
              ✕
            </button>
          </div>
          <p className="text-[11px] break-words">{errorState.message}</p>
          {Array.isArray(errorState.issues) && errorState.issues.length > 0 && (
            <ul className="list-disc pl-5 text-[11px] text-red-300 space-y-0.5">
              {errorState.issues.map((issue, idx) => (
                <li key={`${issue.code}-${idx}`} className="break-words">
                  {issue.index !== null && issue.index !== undefined ? `[#${issue.index + 1}] ` : ''}
                  <code>{issue.code}</code>
                  {issue.raw_value ? ` "${issue.raw_value}"` : ''}: {issue.message}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {/* Success Banner */}
      {successNotice && (
        <div
          data-testid="whitelist-success-banner"
          className="bg-emerald-950/40 border border-emerald-500/45 rounded-lg p-3 text-emerald-200 space-y-1 min-w-0"
        >
          <div className="flex items-center gap-2 font-bold text-emerald-300">
            <CheckCircle2 className="w-4 h-4 shrink-0" />
            <span className="break-words">{successNotice.message}</span>
          </div>
          {successNotice.warning && (
            <div className="text-[11px] text-amber-300 break-words">⚠️ {successNotice.warning}</div>
          )}
        </div>
      )}

      {/* Entries Display / Locked State */}
      {loading && !data ? (
        <div className="bg-[#070b14] border border-slate-800 rounded-lg p-4 text-center text-slate-400">
          Loading authorized workspace targets...
        </div>
      ) : !data ? null : draftEntries.length === 0 ? (
        <div
          data-testid="whitelist-empty-locked"
          className="bg-[#070b14] border border-amber-500/35 rounded-lg p-4 text-center space-y-1.5"
        >
          <div className="text-amber-300 font-bold flex items-center justify-center gap-1.5">
            <Lock className="w-4 h-4" />
            <span>Scope Locked — 0 Authorized Targets</span>
          </div>
          <p className="text-[11px] text-slate-400 break-words">
            {canEdit
              ? 'No IPv4/IPv6 targets are authorized in this workspace. Add explicit CIDRs (/16–/32 IPv4, /48–/128 IPv6) and save to authorize discovery.'
              : 'No targets are configured in target_whitelist. A Workspace Lead (ws:whitelist:update) must explicitly authorize targets before discovery can run.'}
          </p>
        </div>
      ) : (
        <div className="space-y-1.5 min-w-0" data-testid="whitelist-entries-list">
          {draftEntries.map((cidr, idx) => {
            const meta = detailsByCidr[cidr];
            const clsBadge = meta
              ? CLASSIFICATION_STYLES[meta.classification] || {
                  label: meta.classification,
                  cls: 'bg-slate-800 text-slate-300 border-slate-700',
                }
              : null;

            return (
              <div
                key={`${cidr}-${idx}`}
                className="flex flex-wrap items-center justify-between gap-2 bg-[#070b14] border border-slate-800 rounded-lg px-3 py-2 min-w-0"
              >
                <div className="flex flex-wrap items-center gap-2 min-w-0">
                  <code className="text-white font-bold break-all">{cidr}</code>
                  {meta ? (
                    <>
                      <span className="px-1.5 py-0.5 rounded text-[10px] bg-slate-900 text-slate-300 border border-slate-700">
                        IPv{meta.ip_version} /{meta.prefixlen}
                      </span>
                      {clsBadge && (
                        <span className={`px-1.5 py-0.5 rounded text-[10px] border ${clsBadge.cls}`}>
                          {clsBadge.label}
                        </span>
                      )}
                      <span className="text-[10px] text-slate-500">
                        {meta.num_addresses.toLocaleString()} addr{meta.num_addresses === 1 ? '' : 's'}
                      </span>
                    </>
                  ) : (
                    <span className="px-1.5 py-0.5 rounded text-[10px] bg-amber-500/15 text-amber-300 border border-amber-500/30">
                      Pending validation
                    </span>
                  )}
                </div>
                {canEdit && (
                  <button
                    type="button"
                    onClick={() => handleRemoveDraftEntry(idx)}
                    disabled={saving}
                    aria-label={`Remove ${cidr}`}
                    className="p-1 text-slate-400 hover:text-red-400 rounded cursor-pointer disabled:opacity-40 shrink-0"
                    title="Remove from draft"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            );
          })}
        </div>
      )}

      {/* Workspace Lead Edit Controls (Absent for Read-Only Operators/Viewers) */}
      {canEdit && (
        <div className="pt-2 border-t border-slate-800 space-y-3 min-w-0" data-testid="whitelist-editor-controls">
          <form onSubmit={handleAddDraftEntry} className="flex flex-col sm:flex-row gap-2 min-w-0">
            <input
              type="text"
              value={newEntry}
              onChange={(e) => setNewEntry(e.target.value)}
              disabled={saving || loading}
              placeholder="Add IPv4/IPv6 or CIDR (e.g. 10.10.0.0/24)"
              aria-label="Add target IP or CIDR"
              className="flex-1 min-w-0 bg-[#070b14] border border-slate-700 rounded-lg px-3 py-2 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-cyan-400"
            />
            <button
              type="submit"
              disabled={saving || loading || !newEntry.trim()}
              className="px-3 py-2 rounded-lg bg-cyan-600/25 hover:bg-cyan-600/40 border border-cyan-500/50 text-cyan-200 font-bold text-xs flex items-center justify-center gap-1.5 cursor-pointer disabled:opacity-40 shrink-0"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Add Target</span>
            </button>
          </form>

          {inputHint && (
            <div className="text-[11px] text-amber-300 break-words">
              Advisory check: {inputHint}
            </div>
          )}

          <div className="space-y-1 min-w-0">
            <label
              htmlFor="whitelist-audit-reason"
              className="block text-[10px] text-slate-400 uppercase tracking-wider"
            >
              Audit Reason (Optional, max 256 chars)
            </label>
            <input
              id="whitelist-audit-reason"
              type="text"
              maxLength={256}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              disabled={saving || loading}
              placeholder="Reason recorded in AuditLog..."
              className="w-full min-w-0 bg-[#070b14] border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-cyan-400"
            />
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              {draftEntries.length > 0 && (
                <button
                  type="button"
                  onClick={() => {
                    setErrorState(null);
                    setSuccessNotice(null);
                    setDraftEntries([]);
                  }}
                  disabled={saving || loading}
                  className="px-2.5 py-1.5 rounded-lg bg-red-950/40 hover:bg-red-900/50 border border-red-500/40 text-red-300 text-[11px] font-bold cursor-pointer disabled:opacity-40"
                >
                  Clear All
                </button>
              )}
              {isDirty && (
                <button
                  type="button"
                  onClick={handleResetDraft}
                  disabled={saving || loading}
                  className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-300 text-[11px] font-bold cursor-pointer disabled:opacity-40"
                >
                  Discard Draft
                </button>
              )}
            </div>

            <button
              type="button"
              onClick={() => void handleSave()}
              disabled={saving || loading || !isDirty || !data?.updated_at}
              className="px-4 py-2 rounded-lg bg-gradient-to-r from-cyan-600 to-teal-500 hover:from-cyan-500 hover:to-teal-400 text-black font-bold text-xs cursor-pointer disabled:opacity-40"
            >
              {saving ? 'Saving...' : 'Save Whitelist'}
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
