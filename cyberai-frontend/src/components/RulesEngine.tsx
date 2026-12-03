import React, { useState, useEffect, useMemo, useCallback } from 'react';
import { Gavel, Plus, Shield, Trash2, Zap, AlertCircle, Lock, Search } from 'lucide-react';
import { useTenant } from '../context/TenantContext';
import { formatApiError, getApiErrorMessage, notifyFeedback } from '../utils/apiError';
import { addSOCRule, deleteSocRule, getSOCRules } from '../services/api';
import {
  canCreateAutomationRules,
  canDeleteAutomationRules,
  canReadAutomationRules,
  hasActiveTenantContext,
} from '../utils/socPermissions';

interface RulesEngineProps {
  call?: (url: string, method?: string, body?: any) => Promise<any>;
  backendOnline?: boolean;
}

const PAGE_SIZE = 10;

export default function RulesEngine({ call, backendOnline = true }: RulesEngineProps) {
  const {
    activeContext,
    effectivePermissions,
    tenantEpoch,
    isDemoMode,
  } = useTenant();

  const hasContext = hasActiveTenantContext(activeContext);
  const canRead = !hasContext ? !isDemoMode : canReadAutomationRules(activeContext, effectivePermissions, isDemoMode);
  const canCreate = !hasContext ? !isDemoMode : canCreateAutomationRules(activeContext, effectivePermissions, isDemoMode);
  const canDelete = !hasContext ? !isDemoMode : canDeleteAutomationRules(activeContext, effectivePermissions, isDemoMode);

  const [rules, setRules] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [queryError, setQueryError] = useState<{ message: string; canRetry: boolean } | null>(null);
  const [mutationError, setMutationError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [deletingId, setDeletingId] = useState<any>(null);
  const [newRule, setNewRule] = useState<any>({ condition: '', action: '', priority: 'medium' });
  const [priorityFilter, setPriorityFilter] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [page, setPage] = useState(1);

  useEffect(() => {
    setRules([]);
    setQueryError(null);
    setMutationError(null);
    setPage(1);
  }, [tenantEpoch, activeContext?.organization_id]);

  const fetchRules = useCallback(async () => {
    if (!backendOnline) {
      setQueryError({ message: 'Backend offline — automation rules unavailable.', canRetry: false });
      setLoading(false);
      return;
    }
    if (hasContext && !canRead) {
      setQueryError({
        message: 'Permission Denied: Requires organization permission automation:rule:read.',
        canRetry: false,
      });
      setLoading(false);
      return;
    }
    setLoading(true);
    setQueryError(null);
    try {
      const res = await getSOCRules(call);
      if (res && Array.isArray(res.rules)) setRules(res.rules);
    } catch (e) {
      const formatted = formatApiError(e, 'Failed to load automation rules');
      setQueryError({
        message: getApiErrorMessage(e, 'Failed to load automation rules'),
        canRetry: formatted.category !== 'forbidden',
      });
    } finally {
      setLoading(false);
    }
  }, [backendOnline, hasContext, canRead, call]);

  useEffect(() => {
    void fetchRules();
  }, [fetchRules, tenantEpoch]);

  const addRule = async () => {
    if (!newRule.condition.trim() || !newRule.action.trim()) return;
    if (!canCreate) {
      const msg = 'Permission Denied: Creating rules requires automation:rule:create.';
      setMutationError(msg);
      notifyFeedback('error', msg, 'Permission Denied');
      return;
    }
    setSubmitting(true);
    setMutationError(null);
    try {
      const res = await addSOCRule(
        newRule.condition.trim(),
        newRule.action.trim(),
        newRule.priority,
        call,
      );
      if (res) {
        setRules((prev) => [res, ...prev]);
        setNewRule({ condition: '', action: '', priority: 'medium' });
      }
    } catch (e) {
      const msg = getApiErrorMessage(e, 'Failed to create rule');
      setMutationError(msg);
      notifyFeedback('error', msg, 'Rule Creation Failed');
    } finally {
      setSubmitting(false);
    }
  };

  const deleteRule = async (ruleId: any) => {
    if (!canDelete) {
      const msg = 'Permission Denied: Deleting rules requires automation:rule:delete.';
      setMutationError(msg);
      notifyFeedback('error', msg, 'Permission Denied');
      return;
    }
    setDeletingId(ruleId);
    setMutationError(null);
    try {
      await deleteSocRule(ruleId, call);
      setRules((prev) => prev.filter((r: any) => r.id !== ruleId));
    } catch (e) {
      const msg = getApiErrorMessage(e, 'Failed to delete rule');
      setMutationError(msg);
      notifyFeedback('error', msg, 'Rule Deletion Failed');
    } finally {
      setDeletingId(null);
    }
  };

  const filteredRules = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return rules.filter((r) => {
      if (priorityFilter && r.priority !== priorityFilter) return false;
      if (q) {
        const hay = `${r.condition || ''} ${r.action || ''} ${r.created_by || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [rules, priorityFilter, searchQuery]);

  const totalPages = Math.max(1, Math.ceil(filteredRules.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const pagedRules = filteredRules.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE);

  return (
    <div className="space-y-6 animate-in slide-in-from-bottom-2 duration-500">
      <div className="flex flex-wrap justify-between items-center gap-4 mb-4">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight">Sovereignty Protocols</h2>
          <p className="text-sm text-text-dim flex items-center gap-2 font-mono">
            <Shield className="w-3 h-3 text-nexus-blue" />
            <span>Organization-Scoped Automation Rule Catalog · Scope: {activeContext?.organization_id || 'Standalone'}</span>
          </p>
        </div>
      </div>

      {queryError && (
        <div className="p-3.5 rounded-xl bg-alert-red/10 border border-alert-red/40 text-alert-red text-xs font-mono flex items-center justify-between gap-3">
          <span className="flex items-center gap-2">
            <AlertCircle className="w-4 h-4 shrink-0" />
            {queryError.message}
          </span>
          {queryError.canRetry && (
            <button type="button" onClick={() => void fetchRules()} className="underline text-[11px] font-bold">
              Retry
            </button>
          )}
        </div>
      )}

      {mutationError && (
        <div className="p-3.5 rounded-xl bg-alert-red/10 border border-alert-red/40 text-alert-red text-xs font-mono flex items-center justify-between gap-3">
          <span className="flex items-center gap-2">
            <AlertCircle className="w-4 h-4 shrink-0" />
            {mutationError}
          </span>
          <button
            type="button"
            onClick={() => setMutationError(null)}
            aria-label="Dismiss error"
            className="underline text-[11px] font-bold"
          >
            Dismiss
          </button>
        </div>
      )}

      {canCreate ? (
        <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-6 rounded-2xl shadow-xl">
          <h4 className="text-[10px] font-black text-cyber-lime uppercase tracking-[0.2em] mb-4 flex items-center gap-2">
            <Plus className="w-3 h-3" /> Define Automation Rule
          </h4>
          <div className="flex flex-col lg:flex-row gap-4">
            <div className="flex-1">
              <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">
                If Condition Detected
              </label>
              <input
                className="w-full bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none transition-all placeholder:text-slate-600 font-mono text-xs"
                placeholder="e.g. SQLi detected on critical_asset"
                value={newRule.condition}
                onChange={(e) => setNewRule({ ...newRule, condition: e.target.value })}
              />
            </div>
            <div className="flex-1">
              <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">
                Action Policy
              </label>
              <input
                className="w-full bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none transition-all placeholder:text-slate-600 font-mono text-xs"
                placeholder="e.g. alert_soc_lead && contain_host"
                value={newRule.action}
                onChange={(e) => setNewRule({ ...newRule, action: e.target.value })}
              />
            </div>
            <div className="w-full lg:w-48">
              <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">
                Priority
              </label>
              <select
                aria-label="Rule priority"
                className="w-full bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none transition-all font-mono text-xs cursor-pointer"
                value={newRule.priority}
                onChange={(e) => setNewRule({ ...newRule, priority: e.target.value })}
              >
                <option value="low">LOW</option>
                <option value="medium">MEDIUM</option>
                <option value="high">HIGH</option>
                <option value="critical">CRITICAL</option>
              </select>
            </div>
            <button
              type="button"
              onClick={() => void addRule()}
              disabled={submitting || !newRule.condition.trim() || !newRule.action.trim()}
              className="self-end px-8 py-3 bg-nexus-blue text-white rounded-xl font-bold text-xs uppercase tracking-widest hover:bg-blue-700 active:scale-95 transition-all flex items-center gap-2 shadow-lg shadow-nexus-blue/20 disabled:opacity-50"
            >
              <Plus className="w-4 h-4" /> {submitting ? 'Saving...' : 'Save Rule'}
            </button>
          </div>
          <p className="text-[10px] font-mono text-slate-500 mt-3">
            Note: Rules are stored organization policy records; runtime rule triggering/execution is managed server-side.
          </p>
        </div>
      ) : (
        hasContext &&
        canRead && (
          <div className="p-3.5 rounded-xl bg-slate-900/60 border border-slate-700/60 text-slate-300 text-xs font-mono flex items-center gap-2">
            <Lock className="w-4 h-4 text-slate-400 shrink-0" />
            <span>Read-only rules catalog (creating rules requires automation:rule:create).</span>
          </div>
        )
      )}

      <div className="bg-panel/20 backdrop-blur-lg border border-slate-800/50 rounded-2xl overflow-hidden shadow-2xl">
        <div className="p-4 border-b border-slate-800/50 bg-slate-900/40 flex flex-wrap justify-between items-center gap-3">
          <h3 className="text-xs font-bold text-white uppercase tracking-widest flex items-center gap-2">
            <Gavel className="w-3 h-3 text-nexus-blue" />
            Stored Automation Rules ({filteredRules.length})
          </h3>
          <div className="flex items-center gap-2">
            <select
              aria-label="Filter rules by priority"
              value={priorityFilter}
              onChange={(e) => {
                setPriorityFilter(e.target.value);
                setPage(1);
              }}
              className="bg-ink/70 border border-slate-700 text-white px-2.5 py-1 rounded-lg text-[11px] font-mono outline-none"
            >
              <option value="">All Priorities</option>
              <option value="critical">CRITICAL</option>
              <option value="high">HIGH</option>
              <option value="medium">MEDIUM</option>
              <option value="low">LOW</option>
            </select>
            <div className="flex items-center gap-1.5 bg-ink/70 border border-slate-700 rounded-lg px-2.5 py-1">
              <Search className="w-3 h-3 text-slate-500" />
              <input
                aria-label="Search automation rules"
                value={searchQuery}
                onChange={(e) => {
                  setSearchQuery(e.target.value);
                  setPage(1);
                }}
                placeholder="Filter condition/action..."
                className="bg-transparent text-white text-[11px] font-mono outline-none w-40 placeholder:text-slate-600"
              />
            </div>
          </div>
        </div>

        <div className="p-4 space-y-3">
          {loading && (
            <div className="text-center py-10 animate-pulse text-text-dim flex flex-col items-center gap-2">
              <Zap className="w-6 h-6" /> Loading Organization Rules...
            </div>
          )}
          {!loading && pagedRules.length === 0 && (
            <div className="text-center py-10 text-text-dim italic border-2 border-dashed border-slate-800/50 rounded-2xl">
              No automation rules stored for this filter/organization.
            </div>
          )}

          {!loading &&
            pagedRules.map((r) => (
              <div
                key={r.id}
                className="group flex flex-col md:flex-row items-center gap-4 p-4 bg-deep/40 border border-slate-800/40 rounded-2xl hover:border-nexus-blue/30 hover:bg-deep/60 transition-all"
              >
                <div
                  className={`text-[9px] font-bold px-3 py-1 rounded border min-w-[80px] text-center ${
                    r.priority === 'critical'
                      ? 'bg-alert-red/20 text-alert-red border-alert-red/30'
                      : r.priority === 'high'
                      ? 'bg-orange-500/20 text-orange-500 border-orange-500/30'
                      : 'bg-slate-800/50 text-slate-400 border-slate-700'
                  }`}
                >
                  {r.priority?.toUpperCase()}
                </div>

                <div className="flex-1 font-mono text-[11px] leading-relaxed">
                  <span className="text-text-dim">IF</span>{' '}
                  <span className="text-white font-bold">{r.condition}</span>
                  <br />
                  <span className="text-text-dim">THEN</span>{' '}
                  <span className="text-cyber-lime">{r.action}</span>
                </div>

                <div className="flex items-center gap-4 text-[10px] text-text-dim font-mono">
                  <div className="flex flex-col items-end">
                    <span className="text-nexus-blue">@{r.created_by || 'unknown'}</span>
                    <span>
                      Created: {r.created_at ? new Date(r.created_at).toLocaleString() : 'Not recorded'}
                    </span>
                    <span className="text-slate-500">Triggers: {r.trigger_count ?? 0}</span>
                  </div>
                  {canDelete && (
                    <button
                      type="button"
                      onClick={() => void deleteRule(r.id)}
                      disabled={deletingId === r.id}
                      title="Delete Rule"
                      aria-label="Delete Rule"
                      className="p-2 text-slate-500 hover:text-alert-red hover:bg-alert-red/10 rounded-lg transition-colors disabled:opacity-40"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  )}
                </div>
              </div>
            ))}
        </div>

        {totalPages > 1 && (
          <div className="px-4 py-3 border-t border-slate-800/50 bg-slate-900/40 flex items-center justify-between text-[11px] font-mono text-slate-400">
            <span>
              Page {safePage} of {totalPages}
            </span>
            <div className="flex gap-2">
              <button
                type="button"
                disabled={safePage <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="px-2.5 py-1 rounded bg-ink/70 border border-slate-700 disabled:opacity-30"
              >
                Prev
              </button>
              <button
                type="button"
                disabled={safePage >= totalPages}
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                className="px-2.5 py-1 rounded bg-ink/70 border border-slate-700 disabled:opacity-30"
              >
                Next
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
