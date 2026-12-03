import React, { useState, useEffect, useRef, useMemo, useCallback } from 'react';
import {
  AlertTriangle,
  Activity,
  RefreshCw,
  ShieldAlert,
  Cpu,
  Clock,
  Target,
  CheckCircle,
  XCircle,
  User,
  Filter,
  Search,
  Zap,
  Eye,
  X,
  Lock,
} from 'lucide-react';
import { useTenant } from '../context/TenantContext';
import { formatApiError, getApiErrorMessage, notifyFeedback } from '../utils/apiError';
import {
  canMutateSocData,
  canReadSocData,
  hasActiveTenantContext,
  isWsEventForCurrentTenant,
} from '../utils/socPermissions';
import {
  getAlerts,
  getUsers,
  updateAlertStatus,
  assignAlert as assignAlertApi,
  bulkUpdateAlerts,
} from '../services/api';

interface AlertsViewProps {
  call?: (url: string, method?: string, body?: any) => Promise<any>;
  backendOnline?: boolean;
  onAsk?: (msg: string) => void;
}

const STATUS_ACTIONS = ['acknowledged', 'investigating', 'resolved', 'dismissed'];
const STATUS_COLORS: Record<string, string> = {
  new: 'text-alert-red bg-alert-red/10 border-alert-red/30',
  acknowledged: 'text-yellow-400 bg-yellow-500/10 border-yellow-500/30',
  investigating: 'text-nexus-blue bg-nexus-blue/10 border-nexus-blue/30',
  resolved: 'text-cyber-lime bg-cyber-lime/10 border-cyber-lime/30',
  dismissed: 'text-slate-500 bg-slate-900/50 border-slate-700/50',
};

export default function AlertsView({ call, backendOnline = true, onAsk }: AlertsViewProps) {
  const {
    user,
    activeContext,
    effectivePermissions,
    tenantEpoch,
    isDemoMode,
  } = useTenant();

  const hasContext = hasActiveTenantContext(activeContext);
  const canRead = !hasContext ? !isDemoMode : canReadSocData(activeContext, effectivePermissions, isDemoMode);
  const canMutate = !hasContext ? !isDemoMode : canMutateSocData(activeContext, effectivePermissions, isDemoMode);
  const isPlatformAdmin = user?.role === 'admin';

  const [alerts, setAlerts] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [mutatingId, setMutatingId] = useState<string | null>(null);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [filterStatus, setFilterStatus] = useState('');
  const [filterSeverity, setFilterSeverity] = useState('');
  const [filterType, setFilterType] = useState('');
  const [sortOrder, setSortOrder] = useState<'newest' | 'oldest'>('newest');
  const [searchQuery, setSearchQuery] = useState('');
  const [selected, setSelected] = useState<Set<any>>(new Set());
  const [detailAlert, setDetailAlert] = useState<any | null>(null);
  const [users, setUsers] = useState<any[]>([]);
  const [assigneeInputs, setAssigneeInputs] = useState<Record<string, string>>({});
  const [queryError, setQueryError] = useState<{ message: string; canRetry: boolean } | null>(null);
  const [mutationError, setMutationError] = useState<string | null>(null);
  const [lastSyncedAt, setLastSyncedAt] = useState<string | null>(null);

  const fetchAlertsRef = useRef<(() => void) | null>(null);

  // Clear all tenant-owned alert state immediately on tenant switch
  useEffect(() => {
    setAlerts([]);
    setSelected(new Set());
    setDetailAlert(null);
    setAssigneeInputs({});
    setUsers([]);
    setQueryError(null);
    setMutationError(null);
    setLastSyncedAt(null);
  }, [tenantEpoch, activeContext?.organization_id, activeContext?.workspace_id]);

  const fetchAlerts = useCallback(async () => {
    if (!backendOnline) {
      setQueryError({ message: 'Backend offline — unable to fetch alert queue.', canRetry: false });
      setLoading(false);
      return;
    }
    if (hasContext && !canRead) {
      setQueryError({
        message: activeContext?.workspace_id
          ? 'Permission Denied: Requires incident:read in active workspace.'
          : 'Permission Denied: Requires org:read in active organization.',
        canRetry: false,
      });
      setLoading(false);
      return;
    }

    setQueryError(null);
    try {
      const params = new URLSearchParams();
      if (filterStatus) params.set('status', filterStatus);
      if (filterSeverity) params.set('severity', filterSeverity);
      if (filterType.trim()) params.set('type', filterType.trim());
      if (searchQuery) params.set('q', searchQuery);
      if (sortOrder === 'oldest') params.set('sort', 'oldest');
      const qs = params.toString();
      const res = await getAlerts(qs, call);
      if (res && Array.isArray(res.alerts)) {
        setAlerts(res.alerts);
        setLastSyncedAt(new Date().toISOString());
      }
    } catch (e) {
      const formatted = formatApiError(e, 'Failed to load alerts');
      setQueryError({
        message: getApiErrorMessage(e, 'Failed to load alerts'),
        canRetry: formatted.category !== 'forbidden',
      });
    } finally {
      setLoading(false);
    }
  }, [
    backendOnline,
    hasContext,
    canRead,
    activeContext?.workspace_id,
    filterStatus,
    filterSeverity,
    filterType,
    searchQuery,
    sortOrder,
    call,
  ]);

  fetchAlertsRef.current = () => {
    void fetchAlerts();
  };

  useEffect(() => {
    if (!backendOnline || !isPlatformAdmin || !canRead) {
      setUsers([]);
      return;
    }
    getUsers(call)
      .then((res) => {
        if (Array.isArray(res?.users)) setUsers(res.users);
      })
      .catch(() => {
        setUsers([]);
      });
  }, [backendOnline, isPlatformAdmin, canRead, tenantEpoch, call]);

  useEffect(() => {
    void fetchAlerts();
  }, [fetchAlerts, tenantEpoch]);

  useEffect(() => {
    const interval = setInterval(() => fetchAlertsRef.current?.(), 15000);
    return () => clearInterval(interval);
  }, []);

  // Tenant-isolated, deduplicated real-time updates
  useEffect(() => {
    const handler = (e: Event) => {
      const ev = (e as CustomEvent).detail;
      if (!isWsEventForCurrentTenant(ev, tenantEpoch, activeContext)) return;

      if (ev.type === 'alert' && ev.data && typeof ev.data === 'object') {
        setAlerts((prev) => {
          const incomingId = ev.data.id;
          if (incomingId && prev.some((a) => a.id === incomingId)) {
            return prev.map((a) => (a.id === incomingId ? { ...a, ...ev.data } : a));
          }
          return [ev.data, ...prev];
        });
      } else if (ev.type === 'alert_update' && ev.data?.alert_id) {
        setAlerts((prev) =>
          prev.map((a) => {
            if (a.id !== ev.data.alert_id) return a;
            if (ev.data.type === 'status_change') return { ...a, status: ev.data.new_status };
            if (ev.data.type === 'assigned') return { ...a, assignee: ev.data.assignee };
            return a;
          }),
        );
      }
    };
    window.addEventListener('cyberai:ws', handler);
    return () => window.removeEventListener('cyberai:ws', handler);
  }, [tenantEpoch, activeContext]);

  // Build available assignee choices without relying on admin-only /auth/users
  const availableAssignees = useMemo(() => {
    const names = new Set<string>();
    if (user?.username) names.add(user.username);
    for (const u of users) {
      if (u?.username) names.add(u.username);
    }
    for (const a of alerts) {
      if (a?.assignee && a.assignee !== 'unassigned') names.add(a.assignee);
    }
    return Array.from(names).sort();
  }, [user?.username, users, alerts]);

  const updateStatus = async (id: string, status: string) => {
    if (!canMutate) {
      const msg = 'Permission Denied: Alert status changes require incident:update (or org:update in org scope).';
      setMutationError(msg);
      notifyFeedback('error', msg, 'Permission Denied');
      return;
    }
    setMutatingId(id);
    setMutationError(null);
    try {
      await updateAlertStatus(id, status, call);
      await fetchAlerts();
      if (detailAlert?.id === id) {
        setDetailAlert((prev: any) => (prev ? { ...prev, status } : null));
      }
    } catch (e) {
      const msg = getApiErrorMessage(e, 'Failed to update alert status');
      setMutationError(msg);
      notifyFeedback('error', msg, 'Alert Update Failed');
    } finally {
      setMutatingId(null);
    }
  };

  const assignAlert = async (id: string, assignee: string) => {
    if (!canMutate) {
      const msg = 'Permission Denied: Alert assignment requires incident:update (or org:update in org scope).';
      setMutationError(msg);
      notifyFeedback('error', msg, 'Permission Denied');
      return;
    }
    setMutatingId(id);
    setMutationError(null);
    try {
      const normalized = assignee.trim();
      await assignAlertApi(id, normalized, call);
      setAssigneeInputs((prev) => ({ ...prev, [id]: '' }));
      await fetchAlerts();
      if (detailAlert?.id === id) {
        setDetailAlert((prev: any) => (prev ? { ...prev, assignee: normalized || null } : null));
      }
    } catch (e) {
      const msg = getApiErrorMessage(e, 'Failed to assign alert');
      setMutationError(msg);
      notifyFeedback('error', msg, 'Alert Assignment Failed');
    } finally {
      setMutatingId(null);
    }
  };

  const bulkUpdate = async (status: string) => {
    if (selected.size === 0) return;
    if (!canMutate) {
      const msg = 'Permission Denied: Bulk updates require incident:update (or org:update in org scope).';
      setMutationError(msg);
      notifyFeedback('error', msg, 'Permission Denied');
      return;
    }
    setBulkBusy(true);
    setMutationError(null);
    try {
      await bulkUpdateAlerts(Array.from(selected), status, call);
      setSelected(new Set());
      await fetchAlerts();
    } catch (e) {
      const msg = getApiErrorMessage(e, 'Failed to bulk-update alerts');
      setMutationError(msg);
      notifyFeedback('error', msg, 'Bulk Update Failed');
    } finally {
      setBulkBusy(false);
    }
  };

  const toggleSelect = (id: any) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const getSeverityStyle = (s: any) => {
    const sev = s?.toLowerCase();
    if (sev === 'critical' || sev === 'high') {
      return { color: 'text-alert-red', bg: 'bg-alert-red/10', border: 'border-alert-red/30' };
    }
    if (sev === 'medium') {
      return { color: 'text-orange-400', bg: 'bg-orange-500/10', border: 'border-orange-500/30' };
    }
    return { color: 'text-nexus-blue', bg: 'bg-nexus-blue/10', border: 'border-nexus-blue/30' };
  };

  return (
    <div className="space-y-6 animate-in slide-in-from-right-4 duration-500">
      <div className="flex justify-between items-center mb-2">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">
            Alert Triage Queue
          </h2>
          <p className="text-sm text-text-dim flex flex-wrap items-center gap-2 font-mono">
            <AlertTriangle className="w-3 h-3 text-alert-red" />
            <span>SOC alert feed with server-enforced triage workflow</span>
            <span>·</span>
            <span className="text-cyber-lime font-bold">{alerts.length} alerts</span>
            {lastSyncedAt && (
              <>
                <span>·</span>
                <span className="text-slate-400">Synced {new Date(lastSyncedAt).toLocaleTimeString()}</span>
              </>
            )}
          </p>
        </div>
        <button
          type="button"
          onClick={() => void fetchAlerts()}
          disabled={loading}
          aria-label="Refresh alerts"
          className="p-2.5 bg-panel/30 border border-slate-800 rounded-xl hover:bg-panel/50 text-slate-400 hover:text-white transition-all disabled:opacity-40"
        >
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
        </button>
      </div>

      {!canMutate && hasContext && canRead && (
        <div className="p-3 rounded-xl bg-slate-900/60 border border-slate-700/60 text-slate-300 text-xs font-mono flex items-center gap-2">
          <Lock className="w-3.5 h-3.5 text-slate-400 shrink-0" />
          <span>Read-only triage access: status updates, assignment, and bulk actions require incident:update.</span>
        </div>
      )}

      {queryError && (
        <div className="p-3.5 rounded-xl bg-alert-red/10 border border-alert-red/40 text-alert-red text-xs font-mono flex items-center justify-between gap-2">
          <span>{queryError.message}</span>
          {queryError.canRetry && (
            <button type="button" onClick={() => void fetchAlerts()} className="underline text-[11px] font-bold">
              Retry
            </button>
          )}
        </div>
      )}

      {mutationError && (
        <div className="p-3.5 rounded-xl bg-alert-red/10 border border-alert-red/40 text-alert-red text-xs font-mono flex items-center justify-between gap-2">
          <span>{mutationError}</span>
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

      <div className="flex items-center gap-3 flex-wrap">
        <div className="flex items-center gap-1 bg-panel/30 border border-slate-800 rounded-xl px-3 py-2">
          <Filter className="w-3 h-3 text-slate-500" />
          <select
            aria-label="Filter by status"
            value={filterStatus}
            onChange={(e) => setFilterStatus(e.target.value)}
            className="bg-transparent border-none outline-none text-white text-[11px] cursor-pointer"
          >
            <option value="">All Status</option>
            <option value="new">New</option>
            <option value="acknowledged">Acknowledged</option>
            <option value="investigating">Investigating</option>
            <option value="resolved">Resolved</option>
            <option value="dismissed">Dismissed</option>
          </select>
        </div>
        <div className="flex items-center gap-1 bg-panel/30 border border-slate-800 rounded-xl px-3 py-2">
          <ShieldAlert className="w-3 h-3 text-slate-500" />
          <select
            aria-label="Filter by severity"
            value={filterSeverity}
            onChange={(e) => setFilterSeverity(e.target.value)}
            className="bg-transparent border-none outline-none text-white text-[11px] cursor-pointer"
          >
            <option value="">All Severity</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>
        <div className="flex items-center gap-1 bg-panel/30 border border-slate-800 rounded-xl px-3 py-2">
          <Cpu className="w-3 h-3 text-slate-500" />
          <input
            aria-label="Filter by type"
            value={filterType}
            onChange={(e) => setFilterType(e.target.value)}
            placeholder="Alert type..."
            className="bg-transparent border-none outline-none text-white text-[11px] w-28 placeholder:text-slate-600"
          />
        </div>
        <div className="flex items-center gap-1 bg-panel/30 border border-slate-800 rounded-xl px-3 py-2">
          <Clock className="w-3 h-3 text-slate-500" />
          <select
            aria-label="Sort order"
            value={sortOrder}
            onChange={(e) => setSortOrder(e.target.value === 'oldest' ? 'oldest' : 'newest')}
            className="bg-transparent border-none outline-none text-white text-[11px] cursor-pointer"
          >
            <option value="newest">Newest First</option>
            <option value="oldest">Oldest First</option>
          </select>
        </div>
        <div className="flex items-center gap-1 bg-panel/30 border border-slate-800 rounded-xl px-3 py-2 flex-1 max-w-xs">
          <Search className="w-3 h-3 text-slate-500" />
          <input
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search descriptions..."
            className="bg-transparent border-none outline-none text-white text-[11px] w-full placeholder:text-slate-600"
          />
        </div>
        {canMutate && selected.size > 0 && (
          <div className="flex items-center gap-2">
            <span className="text-[10px] text-slate-400">{selected.size} selected</span>
            {STATUS_ACTIONS.map((s) => (
              <button
                key={s}
                type="button"
                disabled={bulkBusy}
                onClick={() => void bulkUpdate(s)}
                className="px-3 py-1.5 bg-nexus-blue/20 hover:bg-nexus-blue text-nexus-blue hover:text-white border border-nexus-blue/30 rounded-lg text-[9px] font-black uppercase tracking-widest transition-all disabled:opacity-40"
              >
                {s}
              </button>
            ))}
            <button
              type="button"
              disabled={bulkBusy}
              onClick={() => setSelected(new Set())}
              className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-white rounded-lg text-[9px] font-black uppercase tracking-widest transition-all"
            >
              Clear
            </button>
          </div>
        )}
      </div>

      {detailAlert && (
        <div className="bg-panel/40 border border-nexus-blue/40 rounded-2xl p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-black text-white uppercase tracking-wider">
              Alert Detail · {detailAlert.id}
            </h3>
            <button
              type="button"
              onClick={() => setDetailAlert(null)}
              aria-label="Close alert detail"
              className="text-slate-400 hover:text-white"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
          <p className="text-sm text-white font-medium">{detailAlert.description}</p>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-[11px] font-mono">
            <div className="bg-black/30 rounded-lg p-2.5">
              <span className="text-slate-500 block text-[9px] uppercase">Status</span>
              <span className="text-white uppercase">{detailAlert.status}</span>
            </div>
            <div className="bg-black/30 rounded-lg p-2.5">
              <span className="text-slate-500 block text-[9px] uppercase">Severity / Type</span>
              <span className="text-white uppercase">
                {detailAlert.severity} / {detailAlert.type || 'unknown'}
              </span>
            </div>
            <div className="bg-black/30 rounded-lg p-2.5">
              <span className="text-slate-500 block text-[9px] uppercase">Source IP</span>
              <span className="text-nexus-blue">{detailAlert.source_ip || 'N/A'}</span>
            </div>
            <div className="bg-black/30 rounded-lg p-2.5">
              <span className="text-slate-500 block text-[9px] uppercase">Assignee</span>
              <span className="text-cyber-lime">{detailAlert.assignee || 'Unassigned'}</span>
            </div>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono text-slate-400">
            <span>
              Created: {detailAlert.timestamp ? new Date(detailAlert.timestamp).toLocaleString() : 'N/A'} · Updated:{' '}
              {detailAlert.updated_at ? new Date(detailAlert.updated_at).toLocaleString() : 'Not updated'}
            </span>
            {onAsk && (
              <button
                type="button"
                onClick={() =>
                  onAsk(
                    `Investigate alert ${detailAlert.id} (${detailAlert.severity} ${detailAlert.type}) from ${detailAlert.source_ip}: ${detailAlert.description}`,
                  )
                }
                className="px-3 py-1 bg-nexus-blue/20 hover:bg-nexus-blue text-nexus-blue hover:text-white border border-nexus-blue/30 rounded-lg text-[10px] font-bold uppercase"
              >
                Triage with NEXUS
              </button>
            )}
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 gap-3">
        {loading && alerts.length === 0 && (
          <div className="col-span-full py-20 flex flex-col items-center justify-center opacity-20">
            <Activity className="w-12 h-12 animate-pulse mb-4 text-nexus-blue" />
            <p className="text-xs uppercase tracking-widest font-black">Syncing with SOC Intelligence Feed...</p>
          </div>
        )}

        {!loading && alerts.length === 0 && !queryError && (
          <div className="col-span-full py-20 bg-panel/10 border-2 border-dashed border-slate-800/50 rounded-3xl flex flex-col items-center justify-center text-text-dim">
            <ShieldAlert className="w-12 h-12 mb-4 opacity-10" />
            <p className="text-sm font-medium tracking-wide">Signal Clean. No alerts matching filters.</p>
          </div>
        )}

        {alerts.map((a) => {
          const style = getSeverityStyle(a.severity);
          const isBusy = mutatingId === a.id;
          const typedAssignee = assigneeInputs[a.id] ?? '';

          return (
            <div
              key={a.id}
              className={`bg-panel/20 backdrop-blur-md border ${style.border} p-4 rounded-2xl group hover:bg-panel/30 transition-all shadow-xl ${
                selected.has(a.id) ? 'ring-2 ring-nexus-blue' : ''
              }`}
            >
              <div className="flex items-start gap-4">
                {canMutate && (
                  <div className="pt-1">
                    <input
                      type="checkbox"
                      aria-label={`Select alert ${a.id}`}
                      checked={selected.has(a.id)}
                      onChange={() => toggleSelect(a.id)}
                      className="w-4 h-4 rounded border-slate-700 bg-slate-900 text-nexus-blue focus:ring-nexus-blue"
                    />
                  </div>
                )}
                <div className="flex-1 min-w-0">
                  <div className="flex items-center justify-between gap-2 mb-2 flex-wrap">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span
                        className={`text-[9px] font-black px-2.5 py-1 rounded-full uppercase tracking-widest border ${
                          STATUS_COLORS[a.status] || STATUS_COLORS.new
                        }`}
                      >
                        {a.status}
                      </span>
                      <span className={`${style.bg} ${style.color} text-[9px] font-black px-2 py-0.5 rounded uppercase tracking-widest`}>
                        {a.severity?.toUpperCase()}
                      </span>
                      <span className="text-[10px] text-slate-500 font-mono flex items-center gap-1">
                        <Clock className="w-2.5 h-2.5" />{' '}
                        {a.timestamp ? new Date(a.timestamp).toLocaleString() : 'No timestamp'}
                      </span>
                      {a.assignee && (
                        <span className="text-[10px] font-mono text-cyber-lime flex items-center gap-1">
                          <User className="w-2.5 h-2.5" /> {a.assignee}
                        </span>
                      )}
                    </div>
                    <button
                      type="button"
                      onClick={() => setDetailAlert(detailAlert?.id === a.id ? null : a)}
                      className="px-2.5 py-1 rounded-lg bg-slate-900/60 hover:bg-slate-800 border border-slate-700/60 text-slate-300 text-[9px] font-bold uppercase tracking-wider flex items-center gap-1"
                    >
                      <Eye className="w-3 h-3" /> Details
                    </button>
                  </div>

                  <h4 className="text-sm font-bold text-white mb-1 group-hover:text-nexus-blue transition-colors">
                    {a.description}
                  </h4>

                  <div className="flex items-center gap-4 text-[10px] mb-3">
                    <span className="flex items-center gap-1 text-text-dim">
                      <Target className="w-3 h-3 text-nexus-blue" /> {a.source_ip || 'unknown'}
                    </span>
                    <span className="flex items-center gap-1 text-text-dim uppercase">
                      <Cpu className="w-3 h-3" /> {a.type || 'alert'}
                    </span>
                  </div>

                  {canMutate && (
                    <div className="flex items-center gap-2 flex-wrap">
                      {a.status === 'new' && (
                        <>
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => void updateStatus(a.id, 'acknowledged')}
                            className="px-3 py-1.5 bg-yellow-500/10 hover:bg-yellow-500/20 text-yellow-400 border border-yellow-500/20 rounded-lg text-[9px] font-black uppercase tracking-widest transition-all flex items-center gap-1 disabled:opacity-40"
                          >
                            <CheckCircle className="w-3 h-3" /> Acknowledge
                          </button>
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => void updateStatus(a.id, 'investigating')}
                            className="px-3 py-1.5 bg-nexus-blue/10 hover:bg-nexus-blue/20 text-nexus-blue border border-nexus-blue/20 rounded-lg text-[9px] font-black uppercase tracking-widest transition-all flex items-center gap-1 disabled:opacity-40"
                          >
                            <Zap className="w-3 h-3" /> Investigate
                          </button>
                        </>
                      )}
                      {a.status === 'acknowledged' && (
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => void updateStatus(a.id, 'investigating')}
                          className="px-3 py-1.5 bg-nexus-blue/10 hover:bg-nexus-blue/20 text-nexus-blue border border-nexus-blue/20 rounded-lg text-[9px] font-black uppercase tracking-widest transition-all flex items-center gap-1 disabled:opacity-40"
                        >
                          <Zap className="w-3 h-3" /> Investigate
                        </button>
                      )}
                      {(a.status === 'investigating' || a.status === 'acknowledged') && (
                        <>
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => void updateStatus(a.id, 'resolved')}
                            className="px-3 py-1.5 bg-cyber-lime/10 hover:bg-cyber-lime/20 text-cyber-lime border border-cyber-lime/20 rounded-lg text-[9px] font-black uppercase tracking-widest transition-all flex items-center gap-1 disabled:opacity-40"
                          >
                            <CheckCircle className="w-3 h-3" /> Resolve
                          </button>
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => void updateStatus(a.id, 'dismissed')}
                            className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-400 border border-slate-700/50 rounded-lg text-[9px] font-black uppercase tracking-widest transition-all flex items-center gap-1 disabled:opacity-40"
                          >
                            <XCircle className="w-3 h-3" /> Dismiss
                          </button>
                        </>
                      )}
                      {a.status === 'new' && (
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => void updateStatus(a.id, 'dismissed')}
                          className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-400 border border-slate-700/50 rounded-lg text-[9px] font-black uppercase tracking-widest transition-all flex items-center gap-1 disabled:opacity-40"
                        >
                          <XCircle className="w-3 h-3" /> Dismiss
                        </button>
                      )}

                      <div className="flex items-center gap-1.5 bg-ink/50 border border-slate-800 rounded-lg px-2 py-1">
                        <User className="w-3 h-3 text-slate-500" />
                        <select
                          aria-label={`Assign alert ${a.id}`}
                          disabled={isBusy}
                          value={a.assignee || ''}
                          onChange={(e) => void assignAlert(a.id, e.target.value)}
                          className="bg-transparent border-none outline-none text-white text-[9px] cursor-pointer disabled:opacity-40"
                        >
                          <option value="" className="bg-slate-900">Unassigned</option>
                          {availableAssignees.map((uname) => (
                            <option key={uname} value={uname} className="bg-slate-900">
                              {uname === user?.username ? `${uname} (me)` : uname}
                            </option>
                          ))}
                        </select>
                      </div>

                      {user?.username && a.assignee !== user.username && (
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => void assignAlert(a.id, user.username)}
                          className="px-2.5 py-1 bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-700 rounded-lg text-[9px] font-bold uppercase tracking-wider disabled:opacity-40"
                        >
                          Assign to me
                        </button>
                      )}

                      <div className="flex items-center gap-1">
                        <input
                          type="text"
                          aria-label={`Custom assignee for alert ${a.id}`}
                          value={typedAssignee}
                          onChange={(e) =>
                            setAssigneeInputs((prev) => ({ ...prev, [a.id]: e.target.value }))
                          }
                          placeholder="Username..."
                          className="w-24 bg-ink/50 border border-slate-800 text-white px-2 py-1 rounded-lg text-[9px] font-mono outline-none focus:border-nexus-blue"
                        />
                        <button
                          type="button"
                          disabled={isBusy || !typedAssignee.trim()}
                          onClick={() => void assignAlert(a.id, typedAssignee)}
                          className="px-2 py-1 bg-nexus-blue/20 hover:bg-nexus-blue text-nexus-blue hover:text-white border border-nexus-blue/30 rounded-lg text-[9px] font-bold uppercase disabled:opacity-40"
                        >
                          Assign
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
