import React, { useState, useEffect, useMemo, useCallback } from 'react';
import {
  Activity,
  Shield,
  Plus,
  ChevronRight,
  Clock,
  User,
  MessageSquare,
  Link,
  X,
  Radio,
  AlertCircle,
  Lock,
} from 'lucide-react';
import { useTenant } from '../context/TenantContext';
import { getApiErrorMessage } from '../utils/apiError';
import {
  canCreateIncident,
  canMutateSocData,
  canReadSocData,
  hasActiveTenantContext,
  isWorkspaceScoped,
  isWsEventForCurrentTenant,
} from '../utils/socPermissions';
import {
  getAlerts,
  getSocIncidents,
  getSocIncident,
  createSocIncident,
  updateSocIncidentStatus,
  assignSocIncident,
  addSocIncidentNote,
  linkSocIncidentAlerts,
} from '../services/api';

interface IncidentManagerProps {
  call?: (url: string, method?: string, body?: any) => Promise<any>;
  backendOnline?: boolean;
  onAsk?: (msg: string) => void;
}

const STATUS_FLOW = ['open', 'investigating', 'contained', 'eradicated', 'recovered', 'closed'];
const STATUS_COLORS: Record<string, string> = {
  open: 'text-alert-red bg-alert-red/10 border-alert-red/30',
  investigating: 'text-yellow-400 bg-yellow-500/10 border-yellow-500/30',
  contained: 'text-orange-400 bg-orange-500/10 border-orange-500/30',
  eradicated: 'text-nexus-blue bg-nexus-blue/10 border-nexus-blue/30',
  recovered: 'text-cyber-lime bg-cyber-lime/10 border-cyber-lime/30',
  closed: 'text-slate-500 bg-slate-900/50 border-slate-700/50',
};

export default function IncidentManager({ call, backendOnline = true, onAsk }: IncidentManagerProps) {
  const {
    user,
    activeContext,
    effectivePermissions,
    tenantEpoch,
    isDemoMode,
  } = useTenant();

  const hasContext = hasActiveTenantContext(activeContext);
  const wsScoped = !hasContext || isWorkspaceScoped(activeContext);
  const canRead = !hasContext ? !isDemoMode : canReadSocData(activeContext, effectivePermissions, isDemoMode);
  const canCreate = !hasContext ? !isDemoMode : canCreateIncident(activeContext, effectivePermissions, isDemoMode);
  const canMutate = !hasContext ? !isDemoMode : canMutateSocData(activeContext, effectivePermissions, isDemoMode);

  const [incidents, setIncidents] = useState<any[]>([]);
  const [alerts, setAlerts] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [mutating, setMutating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedIncident, setSelectedIncident] = useState<any>(null);
  const [showCreate, setShowCreate] = useState(false);
  const [createForm, setCreateForm] = useState<any>({
    title: '',
    description: '',
    severity: 'medium',
    alertIds: [],
  });
  const [noteText, setNoteText] = useState('');
  const [assigneeInput, setAssigneeInput] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');

  // Immediately clear all incident & linked alert state on tenant switch
  useEffect(() => {
    setIncidents([]);
    setAlerts([]);
    setSelectedIncident(null);
    setShowCreate(false);
    setNoteText('');
    setAssigneeInput('');
    setError(null);
  }, [tenantEpoch, activeContext?.organization_id, activeContext?.workspace_id]);

  const fetchAll = useCallback(async () => {
    if (!backendOnline) {
      setError('Backend offline — incident queue unavailable.');
      setLoading(false);
      return;
    }
    if (hasContext && !canRead) {
      setError(
        activeContext?.workspace_id
          ? 'Permission Denied: Requires incident:read in active workspace.'
          : 'Permission Denied: Requires org:read in active organization.',
      );
      setLoading(false);
      return;
    }

    setLoading(true);
    setError(null);
    try {
      const [incRes, alertRes] = await Promise.all([
        getSocIncidents(call),
        getAlerts(call),
      ]);
      if (Array.isArray(incRes?.incidents)) setIncidents(incRes.incidents);
      if (Array.isArray(alertRes?.alerts)) setAlerts(alertRes.alerts);
    } catch (e) {
      setError(getApiErrorMessage(e, 'Failed to load incident queue'));
    } finally {
      setLoading(false);
    }
  }, [backendOnline, hasContext, canRead, activeContext?.workspace_id, call]);

  useEffect(() => {
    void fetchAll();
  }, [fetchAll, tenantEpoch]);

  // Tenant-isolated live incident updates
  useEffect(() => {
    const handler = (e: Event) => {
      const ev = (e as CustomEvent).detail;
      if (!isWsEventForCurrentTenant(ev, tenantEpoch, activeContext)) return;
      if (ev.type === 'incident_update' || ev.type === 'alert') {
        void fetchAll();
        if (selectedIncident?.id && ev.data?.incident_id === selectedIncident.id) {
          getSocIncident(selectedIncident.id, call)
            .then((res) => {
              if (res) setSelectedIncident(res);
            })
            .catch(() => {});
        }
      }
    };
    window.addEventListener('cyberai:ws', handler);
    return () => window.removeEventListener('cyberai:ws', handler);
  }, [tenantEpoch, activeContext, selectedIncident?.id, fetchAll, call]);

  const knownAssignees = useMemo(() => {
    const set = new Set<string>();
    if (user?.username) set.add(user.username);
    for (const i of incidents) {
      if (i?.assignee) set.add(i.assignee);
    }
    for (const a of alerts) {
      if (a?.assignee && a.assignee !== 'unassigned') set.add(a.assignee);
    }
    return Array.from(set).sort();
  }, [user?.username, incidents, alerts]);

  const openIncidentDetail = async (incId: string) => {
    if (selectedIncident?.id === incId) {
      setSelectedIncident(null);
      return;
    }
    setError(null);
    try {
      const res = await getSocIncident(incId, call);
      if (res) {
        setSelectedIncident(res);
        setAssigneeInput(res.assignee || '');
      }
    } catch (e) {
      setError(getApiErrorMessage(e, 'Failed to load incident details'));
    }
  };

  const createIncident = async () => {
    if (!createForm.title.trim()) return;
    if (!canCreate) {
      setError('Permission Denied: Incident creation requires incident:create (or org:update for org incidents).');
      return;
    }
    setMutating(true);
    setError(null);
    try {
      const alertIdsToLink = wsScoped ? createForm.alertIds : [];
      const res = await createSocIncident({
        title: createForm.title.trim(),
        description: createForm.description.trim(),
        severity: createForm.severity,
        related_alert_ids: alertIdsToLink,
        alertIds: alertIdsToLink,
        ...(activeContext?.workspace_id ? { workspace_id: activeContext.workspace_id } : {}),
      }, call);
      if (res) {
        setShowCreate(false);
        setCreateForm({ title: '', description: '', severity: 'medium', alertIds: [] });
        await fetchAll();
      }
    } catch (e) {
      setError(getApiErrorMessage(e, 'Failed to create incident'));
    } finally {
      setMutating(false);
    }
  };

  const updateStatus = async (incidentId: any, status: any) => {
    if (!canMutate) {
      setError('Permission Denied: Updating incident status requires incident:update.');
      return;
    }
    setMutating(true);
    setError(null);
    try {
      await updateSocIncidentStatus(incidentId, status, call);
      await fetchAll();
      const refreshed = await getSocIncident(incidentId, call);
      if (refreshed) setSelectedIncident(refreshed);
    } catch (e) {
      setError(getApiErrorMessage(e, 'Failed to update incident status'));
    } finally {
      setMutating(false);
    }
  };

  const assignIncident = async (incidentId: string, nextAssignee: string) => {
    const clean = nextAssignee.trim();
    if (!clean) return;
    if (!canMutate) {
      setError('Permission Denied: Assigning an incident requires incident:update.');
      return;
    }
    setMutating(true);
    setError(null);
    try {
      await assignSocIncident(incidentId, clean, call);
      setAssigneeInput(clean);
      await fetchAll();
      const refreshed = await getSocIncident(incidentId, call);
      if (refreshed) setSelectedIncident(refreshed);
    } catch (e) {
      setError(getApiErrorMessage(e, 'Failed to assign incident'));
    } finally {
      setMutating(false);
    }
  };

  const addNote = async () => {
    if (!noteText.trim() || !selectedIncident) return;
    if (!canMutate) {
      setError('Permission Denied: Adding investigation notes requires incident:update.');
      return;
    }
    if (!user?.username) {
      setError('Authenticated user identity is required to author investigation notes.');
      return;
    }
    setMutating(true);
    setError(null);
    try {
      await addSocIncidentNote(selectedIncident.id, {
        author: user.username,
        text: noteText.trim(),
      }, call);
      setNoteText('');
      const res = await getSocIncident(selectedIncident.id, call);
      if (res) setSelectedIncident(res);
    } catch (e) {
      setError(getApiErrorMessage(e, 'Failed to append incident note'));
    } finally {
      setMutating(false);
    }
  };

  const linkAlerts = async (incidentId: any, alertIds: any[]) => {
    if (!canMutate) {
      setError('Permission Denied: Linking alerts requires incident:update.');
      return;
    }
    if (!wsScoped) {
      setError('Workspace scope is required to link workspace alerts to an incident.');
      return;
    }
    setMutating(true);
    setError(null);
    try {
      await linkSocIncidentAlerts(incidentId, alertIds, call);
      await fetchAll();
      const res = await getSocIncident(incidentId, call);
      if (res) setSelectedIncident(res);
    } catch (e) {
      setError(getApiErrorMessage(e, 'Failed to link alerts to incident'));
    } finally {
      setMutating(false);
    }
  };

  const filteredIncidents = incidents.filter((i: any) => {
    if (statusFilter && i.status !== statusFilter) return false;
    if (severityFilter && i.severity !== severityFilter) return false;
    return true;
  });

  const linkableAlerts = alerts.filter(
    (a: any) => !(selectedIncident?.related_alert_ids || []).includes(a.id),
  );
  const unassignedAlerts = alerts.filter((a: any) => a.status === 'new');

  if (loading && incidents.length === 0) {
    return (
      <div className="flex items-center justify-center h-64">
        <Activity className="w-8 h-8 text-nexus-blue animate-pulse" />
      </div>
    );
  }

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      <div className="flex justify-between items-center">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">
            Incident Management
          </h2>
          <p className="text-sm text-text-dim flex items-center gap-2">
            <Radio className="w-3 h-3 text-cyber-lime" />
            <span>Full incident lifecycle · Scope: {activeContext?.workspace_id ? `WS (${activeContext.workspace_id})` : activeContext?.organization_id ? `Org (${activeContext.organization_id})` : 'Standalone'}</span>
          </p>
        </div>
        <div className="flex items-center gap-3">
          {canCreate && (
            <button
              type="button"
              onClick={() => setShowCreate(!showCreate)}
              className="px-4 py-2.5 bg-nexus-blue/20 hover:bg-nexus-blue text-nexus-blue hover:text-white border border-nexus-blue/30 rounded-xl text-[10px] font-black uppercase tracking-widest transition-all flex items-center gap-2"
            >
              <Plus className="w-3.5 h-3.5" /> New Incident
            </button>
          )}
          <button
            type="button"
            onClick={() => void fetchAll()}
            aria-label="Refresh incidents"
            className="p-2.5 bg-panel/30 border border-slate-800 rounded-xl hover:bg-panel/50 text-slate-400 hover:text-white transition-all"
          >
            <Activity className="w-4 h-4" />
          </button>
        </div>
      </div>

      {!canMutate && hasContext && canRead && (
        <div className="p-3 rounded-xl bg-slate-900/60 border border-slate-700/60 text-slate-300 text-xs font-mono flex items-center gap-2">
          <Lock className="w-3.5 h-3.5 text-slate-400 shrink-0" />
          <span>Read-only incident access: mutations require incident:create / incident:update.</span>
        </div>
      )}

      {error && (
        <div className="p-3.5 rounded-xl bg-alert-red/10 border border-alert-red/40 text-alert-red text-xs font-mono flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {showCreate && canCreate && (
        <div className="bg-panel/30 backdrop-blur-md border border-nexus-blue/30 rounded-2xl p-6 animate-in slide-in-from-top-2 duration-300">
          <h3 className="text-sm font-black text-white uppercase tracking-widest mb-4">Create New Incident</h3>
          <div className="space-y-3">
            <input
              value={createForm.title}
              onChange={(e) => setCreateForm({ ...createForm, title: e.target.value })}
              placeholder="Incident title..."
              className="w-full bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none text-sm"
            />
            <textarea
              value={createForm.description}
              onChange={(e) => setCreateForm({ ...createForm, description: e.target.value })}
              placeholder="Description..."
              rows={2}
              className="w-full bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none text-sm"
            />
            <div className="flex items-center gap-3 flex-wrap">
              <select
                aria-label="Incident severity"
                value={createForm.severity}
                onChange={(e) => setCreateForm({ ...createForm, severity: e.target.value })}
                className="bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none text-sm"
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
              {wsScoped && unassignedAlerts.length > 0 && (
                <div className="flex-1">
                  <div className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-1">
                    Link workspace alerts ({unassignedAlerts.length} available)
                  </div>
                  <select
                    multiple
                    value={createForm.alertIds}
                    onChange={(e) =>
                      setCreateForm({
                        ...createForm,
                        alertIds: Array.from(e.target.selectedOptions, (o) => o.value),
                      })
                    }
                    className="w-full bg-ink/50 border border-slate-800 text-white p-2 rounded-xl text-[11px] h-20"
                  >
                    {unassignedAlerts.map((a) => (
                      <option key={a.id} value={a.id}>
                        [{a.severity}] {a.description?.slice(0, 60)}
                      </option>
                    ))}
                  </select>
                </div>
              )}
              {!wsScoped && (
                <span className="text-[11px] font-mono text-slate-400">
                  Org-level incident (switch to a workspace context to link workspace alerts).
                </span>
              )}
            </div>
            <div className="flex gap-2">
              <button
                type="button"
                disabled={mutating || !createForm.title.trim()}
                onClick={() => void createIncident()}
                className="px-6 py-2.5 bg-nexus-blue hover:bg-blue-700 text-white rounded-xl text-[10px] font-black uppercase tracking-widest transition-all disabled:opacity-40"
              >
                {mutating ? 'Creating...' : 'Create Incident'}
              </button>
              <button
                type="button"
                onClick={() => setShowCreate(false)}
                className="px-4 py-2.5 bg-slate-800 hover:bg-slate-700 text-white rounded-xl text-[10px] font-black uppercase tracking-widest transition-all"
              >
                Cancel
              </button>
            </div>
          </div>
        </div>
      )}

      <div className="flex flex-wrap items-center gap-2 mb-2">
        <button
          type="button"
          onClick={() => setStatusFilter('')}
          className={`text-[10px] font-bold px-3 py-1.5 rounded-xl uppercase tracking-widest transition-all ${
            !statusFilter
              ? 'bg-nexus-blue/20 text-nexus-blue border border-nexus-blue/30'
              : 'bg-slate-900/50 text-slate-500 border border-slate-800/50'
          }`}
        >
          All
        </button>
        {STATUS_FLOW.map((s) => (
          <button
            type="button"
            key={s}
            onClick={() => setStatusFilter(s)}
            className={`text-[10px] font-bold px-3 py-1.5 rounded-xl uppercase tracking-widest transition-all ${
              statusFilter === s
                ? 'bg-nexus-blue/20 text-nexus-blue border border-nexus-blue/30'
                : 'bg-slate-900/50 text-slate-500 border border-slate-800/50'
            }`}
          >
            {s}
          </button>
        ))}
        <select
          aria-label="Filter incidents by severity"
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          className="ml-auto bg-ink/60 border border-slate-800 text-white px-3 py-1.5 rounded-xl text-[11px] font-mono outline-none"
        >
          <option value="">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
      </div>

      <div className="grid grid-cols-1 gap-3">
        {filteredIncidents.length === 0 && !error && (
          <div className="py-16 bg-panel/10 border-2 border-dashed border-slate-800/50 rounded-3xl flex flex-col items-center justify-center text-text-dim">
            <Shield className="w-12 h-12 mb-4 opacity-10" />
            <p className="text-sm font-medium">No incidents found</p>
          </div>
        )}
        {filteredIncidents.map((inc) => (
          <div
            key={inc.id}
            className={`bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-5 hover:bg-panel/30 transition-all cursor-pointer ${
              selectedIncident?.id === inc.id ? 'ring-2 ring-nexus-blue' : ''
            }`}
            onClick={() => void openIncidentDetail(inc.id)}
          >
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center gap-3">
                <span
                  className={`text-[9px] font-black px-2.5 py-1 rounded-full uppercase tracking-widest border ${
                    STATUS_COLORS[inc.status] || STATUS_COLORS.open
                  }`}
                >
                  {inc.status}
                </span>
                <span className="text-[10px] font-bold text-white bg-slate-900/60 px-2 py-0.5 rounded font-mono">
                  {inc.severity?.toUpperCase()}
                </span>
              </div>
              <div className="flex items-center gap-3 text-[10px] text-slate-500">
                <span className="flex items-center gap-1">
                  <Clock className="w-3 h-3" />{' '}
                  {inc.created_at ? new Date(inc.created_at).toLocaleString() : 'Unknown time'}
                </span>
                {inc.assignee && (
                  <span className="flex items-center gap-1 text-cyber-lime">
                    <User className="w-3 h-3" /> {inc.assignee}
                  </span>
                )}
              </div>
            </div>
            <h4 className="text-base font-bold text-white mb-1">{inc.title}</h4>
            <p className="text-xs text-text-dim mb-2">{inc.description}</p>
            <div className="flex items-center gap-3 text-[10px] text-slate-600">
              <span className="flex items-center gap-1">
                <Link className="w-3 h-3" /> {(inc.related_alert_ids || []).length} alerts
              </span>
              <span className="flex items-center gap-1">
                <MessageSquare className="w-3 h-3" /> {(inc.notes || []).length} notes
              </span>
            </div>
          </div>
        ))}
      </div>

      {selectedIncident && (
        <div className="bg-panel/30 backdrop-blur-md border border-nexus-blue/30 rounded-2xl p-6 animate-in slide-in-from-bottom-2 duration-300 space-y-5">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-lg font-black text-white uppercase tracking-widest">{selectedIncident.title}</h3>
              <p className="text-xs text-slate-400 font-mono">
                ID: {selectedIncident.id} · Assignee: {selectedIncident.assignee || 'Unassigned'}
              </p>
            </div>
            <button
              type="button"
              onClick={() => setSelectedIncident(null)}
              aria-label="Close incident detail"
              className="text-slate-500 hover:text-white transition-colors"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          {/* Status progression */}
          <div className="flex flex-wrap items-center gap-2">
            {STATUS_FLOW.map((s, i) => {
              const currentIdx = STATUS_FLOW.indexOf(selectedIncident.status);
              const isActive = i <= currentIdx;
              const isCurrent = selectedIncident.status === s;
              return (
                <React.Fragment key={s}>
                  <button
                    type="button"
                    disabled={!canMutate || mutating}
                    onClick={() => void updateStatus(selectedIncident.id, s)}
                    className={`text-[9px] font-black px-2.5 py-1 rounded uppercase tracking-widest border transition-all disabled:opacity-40 ${
                      isCurrent
                        ? 'bg-nexus-blue/20 text-nexus-blue border-nexus-blue/30 ring-1 ring-nexus-blue'
                        : isActive
                        ? 'bg-slate-800/50 text-slate-300 border-slate-700/50 hover:text-white'
                        : 'bg-slate-900/30 text-slate-500 border-slate-800/30 hover:text-white'
                    }`}
                  >
                    {s}
                  </button>
                  {i < STATUS_FLOW.length - 1 && <ChevronRight className="w-3 h-3 text-slate-700" />}
                </React.Fragment>
              );
            })}
          </div>

          {/* Incident Assignment */}
          {canMutate && (
            <div className="flex flex-wrap items-center gap-2 bg-black/20 border border-slate-800/70 rounded-xl p-3">
              <User className="w-3.5 h-3.5 text-nexus-blue" />
              <span className="text-[10px] font-black uppercase tracking-wider text-slate-400">Assignee:</span>
              <select
                aria-label="Select incident assignee"
                disabled={mutating}
                value={selectedIncident.assignee || ''}
                onChange={(e) => {
                  if (e.target.value) void assignIncident(selectedIncident.id, e.target.value);
                }}
                className="bg-ink/60 border border-slate-800 text-white px-2.5 py-1.5 rounded-lg text-[11px] font-mono outline-none"
              >
                <option value="">Choose assignee...</option>
                {knownAssignees.map((uname) => (
                  <option key={uname} value={uname}>
                    {uname === user?.username ? `${uname} (me)` : uname}
                  </option>
                ))}
              </select>
              <input
                type="text"
                aria-label="Incident assignee username"
                value={assigneeInput}
                onChange={(e) => setAssigneeInput(e.target.value)}
                placeholder="Username..."
                className="bg-ink/60 border border-slate-800 text-white px-2.5 py-1.5 rounded-lg text-[11px] font-mono outline-none w-36"
              />
              <button
                type="button"
                disabled={mutating || !assigneeInput.trim()}
                onClick={() => void assignIncident(selectedIncident.id, assigneeInput)}
                className="px-3 py-1.5 bg-nexus-blue/20 hover:bg-nexus-blue text-nexus-blue hover:text-white border border-nexus-blue/30 rounded-lg text-[10px] font-black uppercase tracking-wider disabled:opacity-40"
              >
                Assign
              </button>
              {onAsk && (
                <button
                  type="button"
                  onClick={() =>
                    onAsk(
                      `Analyze incident ${selectedIncident.id} (${selectedIncident.title}): ${selectedIncident.description}`,
                    )
                  }
                  className="ml-auto px-3 py-1.5 bg-purple-500/20 hover:bg-purple-500/30 text-purple-300 border border-purple-500/30 rounded-lg text-[10px] font-bold uppercase"
                >
                  Ask NEXUS
                </button>
              )}
            </div>
          )}

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div>
              <h4 className="text-[10px] font-black text-white uppercase tracking-widest mb-3">Timeline</h4>
              <div className="space-y-2 max-h-48 overflow-y-auto custom-scrollbar">
                {(selectedIncident.timeline || []).slice(-10).reverse().map((entry: any, i: number) => (
                  <div key={i} className="bg-black/20 border border-slate-800/50 rounded-lg p-2">
                    <div className="text-[10px] text-text-dim">{entry.action}</div>
                    <div className="text-[9px] text-slate-600 flex items-center gap-2 mt-1">
                      <span>{entry.by}</span>
                      <span>{entry.timestamp ? new Date(entry.timestamp).toLocaleString() : ''}</span>
                    </div>
                  </div>
                ))}
                {(selectedIncident.timeline || []).length === 0 && (
                  <div className="text-[11px] text-slate-600">No timeline entries</div>
                )}
              </div>

              <h4 className="text-[10px] font-black text-white uppercase tracking-widest mb-3 mt-4">Linked Alerts</h4>
              <div className="space-y-2 max-h-32 overflow-y-auto custom-scrollbar">
                {(selectedIncident.related_alert_ids || []).length === 0 && (
                  <div className="text-[11px] text-slate-600">No linked alerts</div>
                )}
                {(selectedIncident.related_alert_ids || []).map((alertId: any) => {
                  const a = alerts.find((al) => al.id === alertId);
                  return (
                    <div
                      key={alertId}
                      className="bg-black/20 border border-slate-800/50 rounded-lg p-2 flex items-center justify-between"
                    >
                      <span className="text-[11px] text-white font-mono">{a?.description || alertId}</span>
                      <span className="text-[9px] text-text-dim">{a?.severity || 'linked'}</span>
                    </div>
                  );
                })}
              </div>

              {canMutate && wsScoped && (
                <div className="flex items-center gap-2 mt-3">
                  <select
                    aria-label="Link additional alert"
                    disabled={mutating}
                    className="flex-1 bg-ink/50 border border-slate-800 text-white p-2 rounded-xl text-[11px] disabled:opacity-40"
                    value=""
                    onChange={(e) => {
                      if (e.target.value) {
                        void linkAlerts(selectedIncident.id, [e.target.value]);
                      }
                    }}
                  >
                    <option value="">Link additional alert...</option>
                    {linkableAlerts.map((a) => (
                      <option key={a.id} value={a.id}>
                        [{a.severity}] {a.description?.slice(0, 60)}
                      </option>
                    ))}
                  </select>
                </div>
              )}
              {!wsScoped && (
                <div className="text-[10px] font-mono text-slate-500 mt-2">
                  Alert linking requires a workspace context.
                </div>
              )}
            </div>

            <div>
              <h4 className="text-[10px] font-black text-white uppercase tracking-widest mb-3">
                Investigation Notes
              </h4>
              <div className="space-y-2 max-h-48 overflow-y-auto custom-scrollbar mb-3">
                {(selectedIncident.notes || []).slice(-10).reverse().map((note: any, i: number) => (
                  <div key={i} className="bg-black/20 border border-slate-800/50 rounded-lg p-3">
                    <div className="text-[11px] text-white mb-1">{note.text}</div>
                    <div className="text-[9px] text-slate-600 flex items-center gap-2">
                      <span>{note.author}</span>
                      <span>{note.timestamp ? new Date(note.timestamp).toLocaleString() : ''}</span>
                    </div>
                  </div>
                ))}
                {(selectedIncident.notes || []).length === 0 && (
                  <div className="text-[11px] text-slate-600">No notes yet</div>
                )}
              </div>
              {canMutate && (
                <div className="space-y-1.5">
                  <div className="text-[9px] font-mono text-slate-500">
                    Author: <strong className="text-slate-300">{user?.username || 'Unauthenticated'}</strong>
                  </div>
                  <div className="flex gap-2">
                    <input
                      value={noteText}
                      onChange={(e) => setNoteText(e.target.value)}
                      placeholder="Add investigation note..."
                      className="flex-1 bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none text-sm"
                      onKeyDown={(e) => e.key === 'Enter' && void addNote()}
                    />
                    <button
                      type="button"
                      disabled={mutating || !noteText.trim()}
                      onClick={() => void addNote()}
                      className="px-4 py-2.5 bg-nexus-blue/20 hover:bg-nexus-blue text-nexus-blue hover:text-white border border-nexus-blue/30 rounded-xl text-[10px] font-black uppercase tracking-widest transition-all disabled:opacity-40"
                    >
                      Add
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
