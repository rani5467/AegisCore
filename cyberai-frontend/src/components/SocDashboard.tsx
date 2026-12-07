import React, { useState, useEffect, useCallback } from 'react';
import {
  Activity,
  AlertTriangle,
  Globe,
  Zap,
  FileText,
  BarChart3,
  Target,
  Radio,
  ShieldAlert,
  Clock,
  RefreshCw,
  Database,
  Lock,
} from 'lucide-react';
import {
  AreaChart,
  Area,
  BarChart,
  Bar,
  PieChart,
  Pie,
  Cell,
  ResponsiveContainer,
  XAxis,
  YAxis,
  Tooltip,
} from 'recharts';
import { useTenant } from '../context/TenantContext';
import { getApiErrorMessage } from '../utils/apiError';
import {
  canReadAuditLogs,
  canReadSocData,
  hasActiveTenantContext,
  isWsEventForCurrentTenant,
} from '../utils/socPermissions';
import {
  getAlerts,
  getRiskHistory,
  getSocAudit,
  getSocDashboard,
  getSocEvidence,
  getSocIncidents,
  getSocMetrics,
} from '../services/api';

interface SocDashboardProps {
  call?: (url: string, method?: string, body?: any) => Promise<any>;
  backendOnline?: boolean;
  onAsk?: (msg: string) => void;
  onSetTab?: (tab: string) => void;
  alerts?: any[];
  stats?: Record<string, any>;
}

interface SliceState<T> {
  status: 'idle' | 'loading' | 'ready' | 'unavailable' | 'denied';
  data: T | null;
  error?: string | null;
  fetchedAt?: string | null;
}

const SEVERITY_COLORS: Record<string, string> = {
  critical: '#ef4444',
  high: '#f97316',
  medium: '#eab308',
  low: '#3b82f6',
  info: '#6b7280',
};

function initialSlice<T>(): SliceState<T> {
  return { status: 'idle', data: null, error: null, fetchedAt: null };
}

export default function SocDashboard({
  call,
  backendOnline = true,
  onSetTab,
}: SocDashboardProps) {
  const {
    activeContext,
    effectivePermissions,
    tenantSelectionRequired,
    tenantEpoch,
    isDemoMode,
  } = useTenant();

  const hasContext = hasActiveTenantContext(activeContext);
  // If mounted standalone without TenantProvider, allow read calls (backend enforces auth);
  // if TenantProvider is active, enforce canonical permissions strictly.
  const canReadSoc = !hasContext ? !isDemoMode : canReadSocData(activeContext, effectivePermissions, isDemoMode);
  const canReadAudit = !hasContext ? !isDemoMode : canReadAuditLogs(activeContext, effectivePermissions, isDemoMode);

  const [dashboardSlice, setDashboardSlice] = useState<SliceState<any>>(initialSlice);
  const [metricsSlice, setMetricsSlice] = useState<SliceState<any>>(initialSlice);
  const [incidentsSlice, setIncidentsSlice] = useState<SliceState<any[]>>(initialSlice);
  const [alertsSlice, setAlertsSlice] = useState<SliceState<any[]>>(initialSlice);
  const [evidenceSlice, setEvidenceSlice] = useState<SliceState<any[]>>(initialSlice);
  const [riskSlice, setRiskSlice] = useState<SliceState<{ risk_history: any[]; current_risk?: number }>>(initialSlice);
  const [auditSlice, setAuditSlice] = useState<SliceState<any[]>>(initialSlice);
  const [loading, setLoading] = useState(true);
  const [lastSyncedAt, setLastSyncedAt] = useState<string | null>(null);

  // Immediately wipe all stale tenant-scoped state when tenant context changes
  useEffect(() => {
    setDashboardSlice(initialSlice());
    setMetricsSlice(initialSlice());
    setIncidentsSlice(initialSlice());
    setAlertsSlice(initialSlice());
    setEvidenceSlice(initialSlice());
    setRiskSlice(initialSlice());
    setAuditSlice(initialSlice());
    setLastSyncedAt(null);
  }, [tenantEpoch, activeContext?.organization_id, activeContext?.workspace_id]);

  const fetchData = useCallback(async () => {
    if (!backendOnline) {
      const offlineMsg = 'Backend offline — live telemetry unavailable.';
      setDashboardSlice({ status: 'unavailable', data: null, error: offlineMsg, fetchedAt: null });
      setMetricsSlice({ status: 'unavailable', data: null, error: offlineMsg, fetchedAt: null });
      setIncidentsSlice({ status: 'unavailable', data: null, error: offlineMsg, fetchedAt: null });
      setAlertsSlice({ status: 'unavailable', data: null, error: offlineMsg, fetchedAt: null });
      setEvidenceSlice({ status: 'unavailable', data: null, error: offlineMsg, fetchedAt: null });
      setRiskSlice({ status: 'unavailable', data: null, error: offlineMsg, fetchedAt: null });
      setAuditSlice({ status: 'unavailable', data: null, error: offlineMsg, fetchedAt: null });
      setLoading(false);
      return;
    }

    if (tenantSelectionRequired && !hasContext) {
      const selMsg = 'Select an authorized Organization and Workspace to view SOC telemetry.';
      setDashboardSlice({ status: 'idle', data: null, error: selMsg, fetchedAt: null });
      setMetricsSlice({ status: 'idle', data: null, error: selMsg, fetchedAt: null });
      setIncidentsSlice({ status: 'idle', data: null, error: selMsg, fetchedAt: null });
      setAlertsSlice({ status: 'idle', data: null, error: selMsg, fetchedAt: null });
      setEvidenceSlice({ status: 'idle', data: null, error: selMsg, fetchedAt: null });
      setRiskSlice({ status: 'idle', data: null, error: selMsg, fetchedAt: null });
      setAuditSlice({ status: 'idle', data: null, error: selMsg, fetchedAt: null });
      setLoading(false);
      return;
    }

    if (hasContext && !canReadSoc) {
      const deniedMsg = activeContext?.workspace_id
        ? 'Requires workspace permission incident:read.'
        : 'Requires organization permission org:read.';
      setDashboardSlice({ status: 'denied', data: null, error: deniedMsg });
      setMetricsSlice({ status: 'denied', data: null, error: deniedMsg });
      setIncidentsSlice({ status: 'denied', data: null, error: deniedMsg });
      setAlertsSlice({ status: 'denied', data: null, error: deniedMsg });
      setEvidenceSlice({ status: 'denied', data: null, error: deniedMsg });
      setRiskSlice({ status: 'denied', data: null, error: deniedMsg });
      setAuditSlice({ status: 'denied', data: null, error: 'Requires permission org:audit:read.' });
      setLoading(false);
      return;
    }

    setLoading(true);
    const nowIso = new Date().toISOString();

    const auditPromise = canReadAudit
      ? getSocAudit('?limit=15', call)
      : Promise.reject(Object.assign(new Error('PERMISSION_DENIED: org:audit:read required'), { status: 403 }));

    const [dashRes, metRes, incRes, alertRes, evRes, riskRes, audRes] = await Promise.allSettled([
      getSocDashboard(call),
      getSocMetrics(call),
      getSocIncidents(call),
      getAlerts('?sort=newest', call),
      getSocEvidence(call),
      getRiskHistory(call),
      auditPromise,
    ]);

    const toState = <T,>(
      settled: PromiseSettledResult<any>,
      extract: (val: any) => T | null,
      fallbackErr: string,
    ): SliceState<T> => {
      if (settled.status === 'fulfilled') {
        const extracted = extract(settled.value);
        if (extracted !== null) {
          return { status: 'ready', data: extracted, error: null, fetchedAt: nowIso };
        }
        return { status: 'unavailable', data: null, error: fallbackErr, fetchedAt: nowIso };
      }
      const err: any = settled.reason;
      const isDenied = err?.status === 403 || err?.code === 'PERMISSION_DENIED';
      return {
        status: isDenied ? 'denied' : 'unavailable',
        data: null,
        error: getApiErrorMessage(err, fallbackErr),
        fetchedAt: nowIso,
      };
    };

    setDashboardSlice(toState(dashRes, (v) => (v && typeof v === 'object' ? v : null), 'SOC dashboard data unavailable'));
    setMetricsSlice(toState(metRes, (v) => (v && typeof v === 'object' ? v : null), 'SOC metrics unavailable'));
    setIncidentsSlice(
      toState(
        incRes,
        (v) => (Array.isArray(v?.incidents) ? v.incidents : null),
        'Incident feed unavailable',
      ),
    );
    setAlertsSlice(
      toState(
        alertRes,
        (v) => (Array.isArray(v?.alerts) ? v.alerts : null),
        'Alerts feed unavailable',
      ),
    );
    setEvidenceSlice(
      toState(
        evRes,
        (v) => (Array.isArray(v) ? v : Array.isArray(v?.evidence) ? v.evidence : null),
        'Evidence endpoint unavailable',
      ),
    );
    setRiskSlice(
      toState(
        riskRes,
        (v) => (v && Array.isArray(v.risk_history) ? v : null),
        'Risk history unavailable',
      ),
    );

    if (!canReadAudit) {
      setAuditSlice({
        status: 'denied',
        data: null,
        error: 'Audit events restricted (requires organization permission org:audit:read).',
        fetchedAt: nowIso,
      });
    } else {
      setAuditSlice(
        toState(
          audRes,
          (v) => (Array.isArray(v?.audit) ? v.audit : null),
          'Audit events unavailable',
        ),
      );
    }

    setLastSyncedAt(nowIso);
    setLoading(false);
  }, [backendOnline, hasContext, canReadSoc, canReadAudit, activeContext?.workspace_id, call]);

  useEffect(() => {
    void fetchData();
  }, [fetchData, tenantEpoch, activeContext?.organization_id, activeContext?.workspace_id]);

  // Refresh SOC dashboard only on tenant-validated server WebSocket events
  useEffect(() => {
    const handler = (e: Event) => {
      const ev = (e as CustomEvent).detail;
      if (!isWsEventForCurrentTenant(ev, tenantEpoch, activeContext)) return;
      if (ev.type === 'alert' || ev.type === 'alert_update' || ev.type === 'incident_update') {
        void fetchData();
      }
    };
    window.addEventListener('cyberai:ws', handler);
    return () => window.removeEventListener('cyberai:ws', handler);
  }, [tenantEpoch, activeContext, fetchData]);

  if (loading && dashboardSlice.status === 'idle') {
    return (
      <div className="flex items-center justify-center h-64" role="status" aria-label="Loading SOC telemetry">
        <Activity className="w-8 h-8 text-nexus-blue animate-pulse" />
      </div>
    );
  }

  const d = dashboardSlice.data;
  const m = metricsSlice.data;
  const incidents = incidentsSlice.data || [];
  const recentAlerts = (alertsSlice.data || []).slice(0, 8);
  const evidenceItems = evidenceSlice.data || [];
  const riskPoints = riskSlice.data?.risk_history || [];
  const auditEvents = (auditSlice.data || []).slice(0, 10);

  const volumeData = d ? (d.alert_volume_24h || []).slice(-12) : [];
  const severityData = d
    ? Object.entries(d.severity_distribution || {}).map(([k, v]) => ({ name: k, value: Number(v) }))
    : [];
  const incidentStatusEntries = d ? Object.entries(d.incident_status || {}) : [];
  const topTypes = d ? d.top_alert_types || [] : [];
  const topSourceIps = d ? d.top_source_ips || [] : [];

  const renderKpiVal = (sliceReady: boolean, val: number | undefined | null) => {
    if (!sliceReady) return <span className="text-sm font-mono text-slate-500 uppercase">Unavailable</span>;
    return val ?? 0;
  };

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      <div className="flex flex-wrap justify-between items-start gap-4 mb-2">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">
            SOC Command Center
          </h2>
          <div className="text-xs text-text-dim flex flex-wrap items-center gap-3 font-mono">
            <span className="flex items-center gap-1.5">
              <Radio className={`w-3 h-3 ${backendOnline ? 'text-cyber-lime' : 'text-alert-red'}`} />
              <span>{backendOnline ? 'Backend Online' : 'Backend Offline'}</span>
            </span>
            <span>·</span>
            <span>
              Scope:{' '}
              <strong className="text-white">
                {tenantSelectionRequired
                  ? 'Selection Required'
                  : activeContext?.workspace_id
                  ? `WS (${activeContext.workspace_id})`
                  : activeContext?.organization_id
                  ? `Org (${activeContext.organization_id})`
                  : 'Standalone'}
              </strong>
            </span>
            <span>·</span>
            <span className="flex items-center gap-1">
              <Clock className="w-3 h-3 text-slate-500" />
              {lastSyncedAt ? `Synced ${new Date(lastSyncedAt).toLocaleTimeString()}` : 'Not synced'}
            </span>
          </div>
        </div>
        <button
          type="button"
          onClick={() => void fetchData()}
          disabled={loading}
          aria-label="Refresh SOC Dashboard"
          className="p-2.5 bg-panel/30 border border-slate-800 rounded-xl hover:bg-panel/50 text-slate-400 hover:text-white transition-all disabled:opacity-40"
        >
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
        </button>
      </div>

      {dashboardSlice.error && (
        <div className="p-3.5 rounded-xl bg-alert-red/10 border border-alert-red/40 text-alert-red text-xs font-mono flex items-center justify-between gap-3">
          <span>{dashboardSlice.error}</span>
          {backendOnline && (
            <button type="button" onClick={() => void fetchData()} className="underline font-bold text-[11px]">
              Retry
            </button>
          )}
        </div>
      )}

      {/* KPI Summary Row: distinguishes 0 from Unavailable */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-5">
          <div className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-1">Total Alerts</div>
          <div className="text-3xl font-black text-white">
            {renderKpiVal(dashboardSlice.status === 'ready', d?.total_alerts)}
          </div>
          <div className="text-[9px] font-mono text-slate-500 mt-1">Source: /soc/dashboard</div>
        </div>
        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-5">
          <div className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-1">Open Alerts</div>
          <div className="text-3xl font-black text-alert-red">
            {renderKpiVal(dashboardSlice.status === 'ready', d?.open_alerts)}
          </div>
          <div className="text-[9px] font-mono text-slate-500 mt-1">Status: new</div>
        </div>
        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-5">
          <div className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-1">Investigating</div>
          <div className="text-3xl font-black text-yellow-400">
            {renderKpiVal(dashboardSlice.status === 'ready', d?.investigating_alerts)}
          </div>
          <div className="text-[9px] font-mono text-slate-500 mt-1">Active triage</div>
        </div>
        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-5">
          <div className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-1">Incidents</div>
          <div className="text-3xl font-black text-nexus-blue">
            {renderKpiVal(dashboardSlice.status === 'ready', d?.total_incidents)}
          </div>
          <div className="text-[9px] font-mono text-slate-500 mt-1">Scoped investigations</div>
        </div>
        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-5">
          <div className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-1">SLA Breaches</div>
          <div className="text-3xl font-black text-orange-400">
            {renderKpiVal(metricsSlice.status === 'ready', m?.sla_breach_count)}
          </div>
          <div className="text-[9px] font-mono text-slate-500 mt-1">Source: /soc/metrics</div>
        </div>
      </div>

      {/* Volume & Severity Distribution */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-5 lg:col-span-2">
          <div className="flex items-center justify-between gap-2 mb-4">
            <div className="flex items-center gap-2">
              <Activity className="w-4 h-4 text-nexus-blue" />
              <h3 className="text-[10px] font-black text-white uppercase tracking-widest">
                Alert Volume (Last 24h)
              </h3>
            </div>
            <span className="text-[9px] font-mono text-slate-500">
              {dashboardSlice.status === 'ready' ? `${volumeData.length} buckets` : 'Unavailable'}
            </span>
          </div>
          {dashboardSlice.status !== 'ready' ? (
            <div className="h-48 flex items-center justify-center text-xs font-mono text-slate-500 border border-dashed border-slate-800 rounded-xl">
              {dashboardSlice.error || 'Alert volume telemetry unavailable.'}
            </div>
          ) : volumeData.length === 0 ? (
            <div className="h-48 flex items-center justify-center text-xs font-mono text-slate-500 border border-dashed border-slate-800 rounded-xl">
              No alert events recorded in the last 24 hours.
            </div>
          ) : (
            <div className="h-48">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={volumeData}>
                  <defs>
                    <linearGradient id="alertGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#3b82f6" stopOpacity={0.3} />
                      <stop offset="100%" stopColor="#3b82f6" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <XAxis dataKey="time" tick={{ fill: '#64748b', fontSize: 10 }} tickFormatter={(v) => v?.slice(11, 16) || ''} />
                  <YAxis tick={{ fill: '#64748b', fontSize: 10 }} />
                  <Tooltip contentStyle={{ background: '#0f172a', border: '1px solid #1e293b', borderRadius: '12px', fontSize: '12px' }} />
                  <Area type="monotone" dataKey="count" stroke="#3b82f6" strokeWidth={2} fill="url(#alertGrad)" />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-5">
          <div className="flex items-center gap-2 mb-4">
            <AlertTriangle className="w-4 h-4 text-orange-400" />
            <h3 className="text-[10px] font-black text-white uppercase tracking-widest">
              Severity Distribution
            </h3>
          </div>
          {dashboardSlice.status !== 'ready' ? (
            <div className="h-48 flex items-center justify-center text-xs font-mono text-slate-500 border border-dashed border-slate-800 rounded-xl">
              Unavailable
            </div>
          ) : severityData.length === 0 ? (
            <div className="h-48 flex items-center justify-center text-xs font-mono text-slate-500 border border-dashed border-slate-800 rounded-xl">
              No alerts to classify.
            </div>
          ) : (
            <>
              <div className="h-44 flex items-center justify-center">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie data={severityData} cx="50%" cy="50%" innerRadius={42} outerRadius={62} dataKey="value" stroke="none">
                      {severityData.map((entry) => (
                        <Cell key={entry.name} fill={SEVERITY_COLORS[entry.name] || '#6b7280'} />
                      ))}
                    </Pie>
                    <Tooltip contentStyle={{ background: '#0f172a', border: '1px solid #1e293b', borderRadius: '12px', fontSize: '12px' }} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <div className="flex flex-wrap gap-2 justify-center mt-2">
                {severityData.map((s) => (
                  <span
                    key={s.name}
                    className="text-[9px] font-bold uppercase tracking-widest"
                    style={{ color: SEVERITY_COLORS[s.name] || '#6b7280' }}
                  >
                    {s.name}: {String(s.value)}
                  </span>
                ))}
              </div>
            </>
          )}
        </div>
      </div>

      {/* Risk History & Investigation Status */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-5">
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-2">
              <Zap className="w-4 h-4 text-alert-red" />
              <h3 className="text-[10px] font-black text-white uppercase tracking-widest">
                12h Tenant Risk History
              </h3>
            </div>
            <span className="text-[10px] font-mono text-slate-300">
              {riskSlice.status === 'ready'
                ? `Current Risk: ${riskSlice.data?.current_risk ?? '--'}`
                : 'Unavailable'}
            </span>
          </div>
          {riskSlice.status !== 'ready' ? (
            <div className="h-44 flex items-center justify-center text-xs font-mono text-slate-500 border border-dashed border-slate-800 rounded-xl">
              {riskSlice.error || 'Risk history unavailable'}
            </div>
          ) : riskPoints.length === 0 ? (
            <div className="h-44 flex items-center justify-center text-xs font-mono text-slate-500 border border-dashed border-slate-800 rounded-xl">
              No risk telemetry points recorded.
            </div>
          ) : (
            <div className="h-44">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={riskPoints}>
                  <XAxis dataKey="t" tick={{ fill: '#64748b', fontSize: 10 }} />
                  <YAxis domain={[0, 100]} tick={{ fill: '#64748b', fontSize: 10 }} />
                  <Tooltip contentStyle={{ background: '#0f172a', border: '1px solid #1e293b', borderRadius: '12px', fontSize: '12px' }} />
                  <Area type="monotone" dataKey="risk" stroke="#ef4444" strokeWidth={2} fill="#ef444420" />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-5">
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-2">
              <Radio className="w-4 h-4 text-cyber-lime" />
              <h3 className="text-[10px] font-black text-white uppercase tracking-widest">
                Investigation Status
              </h3>
            </div>
            <span className="text-[9px] font-mono text-slate-500">
              {incidentsSlice.status === 'ready' ? `${incidents.length} incident(s)` : 'Unavailable'}
            </span>
          </div>
          {dashboardSlice.status !== 'ready' && incidentsSlice.status !== 'ready' ? (
            <div className="h-44 flex items-center justify-center text-xs font-mono text-slate-500 border border-dashed border-slate-800 rounded-xl">
              {incidentsSlice.error || 'Investigation telemetry unavailable'}
            </div>
          ) : (
            <div className="space-y-3">
              <div className="flex flex-wrap gap-2">
                {incidentStatusEntries.length === 0 ? (
                  <span className="text-xs font-mono text-slate-500">No active or historical incidents.</span>
                ) : (
                  incidentStatusEntries.map(([st, count]) => (
                    <span
                      key={st}
                      className="px-2.5 py-1 rounded-lg bg-black/30 border border-slate-800 text-[10px] font-mono uppercase text-slate-200"
                    >
                      {st}: <strong className="text-nexus-blue">{String(count)}</strong>
                    </span>
                  ))
                )}
              </div>
              <div className="space-y-2 max-h-32 overflow-y-auto custom-scrollbar">
                {incidents.slice(0, 4).map((inc: any) => (
                  <div
                    key={inc.id}
                    className="flex items-center justify-between bg-black/20 border border-slate-800/60 rounded-lg px-3 py-2 text-xs"
                  >
                    <span className="font-bold text-white truncate max-w-[60%]">{inc.title}</span>
                    <span className="text-[10px] font-mono uppercase text-slate-400">
                      {inc.status} · {inc.assignee || 'unassigned'}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Recent Security Events & Tenant-Scoped Evidence */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-5">
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-2">
              <FileText className="w-4 h-4 text-nexus-blue" />
              <h3 className="text-[10px] font-black text-white uppercase tracking-widest">
                Recent Security Events
              </h3>
            </div>
            <span className="text-[9px] font-mono text-slate-500">
              {auditSlice.status === 'ready'
                ? 'Source: /soc/audit'
                : alertsSlice.status === 'ready'
                ? 'Source: /soc/alerts'
                : 'Unavailable'}
            </span>
          </div>

          {auditSlice.status === 'denied' && alertsSlice.status !== 'ready' ? (
            <div className="p-4 rounded-xl bg-slate-900/60 border border-slate-800 text-xs font-mono text-slate-400 flex items-center gap-2">
              <Lock className="w-4 h-4 text-slate-500 shrink-0" />
              <span>{auditSlice.error}</span>
            </div>
          ) : auditEvents.length === 0 && recentAlerts.length === 0 ? (
            <div className="text-xs font-mono text-slate-500 text-center py-8 border border-dashed border-slate-800 rounded-xl">
              {auditSlice.status === 'unavailable' && alertsSlice.status === 'unavailable'
                ? 'Recent security events unavailable.'
                : 'No recent audit or alert events recorded.'}
            </div>
          ) : (
            <div className="space-y-2 max-h-56 overflow-y-auto custom-scrollbar">
              {auditEvents.map((aud: any) => (
                <div key={`aud-${aud.id}`} className="bg-black/25 border border-slate-800/60 rounded-lg p-2.5 text-[11px] font-mono">
                  <div className="flex justify-between text-slate-400 text-[10px]">
                    <span className="text-nexus-blue font-bold">AUDIT · @{aud.username}</span>
                    <span>{aud.timestamp ? new Date(aud.timestamp).toLocaleString() : 'No timestamp'}</span>
                  </div>
                  <div className="text-slate-200 mt-0.5 truncate">
                    {aud.action} · {aud.target || 'local'} ({aud.status || 'unknown'})
                  </div>
                </div>
              ))}
              {recentAlerts.map((a: any) => (
                <div key={`al-${a.id}`} className="bg-black/25 border border-slate-800/60 rounded-lg p-2.5 text-[11px] font-mono">
                  <div className="flex justify-between text-slate-400 text-[10px]">
                    <span className="text-orange-400 font-bold uppercase">
                      ALERT · {a.severity} ({a.status})
                    </span>
                    <span>{a.timestamp ? new Date(a.timestamp).toLocaleString() : 'No timestamp'}</span>
                  </div>
                  <div className="text-slate-200 mt-0.5 truncate">{a.description}</div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-5">
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-2">
              <Database className="w-4 h-4 text-cyber-lime" />
              <h3 className="text-[10px] font-black text-white uppercase tracking-widest">
                Tenant-Scoped Evidence
              </h3>
            </div>
            <span className="text-[9px] font-mono text-slate-500">
              {evidenceSlice.fetchedAt
                ? `Verified ${new Date(evidenceSlice.fetchedAt).toLocaleTimeString()}`
                : 'Not synced'}
            </span>
          </div>

          {evidenceSlice.status === 'denied' || evidenceSlice.status === 'unavailable' ? (
            <div className="p-4 rounded-xl bg-alert-red/10 border border-alert-red/30 text-xs font-mono text-alert-red">
              {evidenceSlice.error || 'Evidence unavailable for current tenant.'}
            </div>
          ) : evidenceItems.length === 0 ? (
            <div className="text-xs font-mono text-slate-500 text-center py-8 border border-dashed border-slate-800 rounded-xl">
              No scan evidence recorded in this tenant scope.
            </div>
          ) : (
            <div className="space-y-2 max-h-56 overflow-y-auto custom-scrollbar">
              {evidenceItems.slice(0, 50).map((item: any, idx: number) => {
                const isObj = item && typeof item === 'object';
                const summary = isObj
                  ? item.summary || item.description || `${item.target || 'scan'} (${item.tool || 'scanner'})`
                  : String(item);
                const ts = isObj && item.timestamp ? new Date(item.timestamp).toLocaleString() : null;
                return (
                  <div key={`ev-${idx}`} className="bg-black/25 border border-slate-800/60 rounded-lg p-2.5 text-[11px] font-mono">
                    <div className="flex justify-between text-[9px] text-slate-500 mb-0.5">
                      <span>Source: /api/v1/soc/evidence ({activeContext?.workspace_id || activeContext?.organization_id || 'tenant'})</span>
                      <span>{ts || (evidenceSlice.fetchedAt ? `Retrieved ${new Date(evidenceSlice.fetchedAt).toLocaleTimeString()}` : '')}</span>
                    </div>
                    <div className="text-cyber-lime break-all">{summary}</div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>

      {/* Top Attack Types & Top Source IPs */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-5">
          <div className="flex items-center gap-2 mb-4">
            <Target className="w-4 h-4 text-cyber-lime" />
            <h3 className="text-[10px] font-black text-white uppercase tracking-widest">Top Attack Types</h3>
          </div>
          {dashboardSlice.status !== 'ready' ? (
            <div className="h-40 flex items-center justify-center text-xs font-mono text-slate-500">Unavailable</div>
          ) : topTypes.length === 0 ? (
            <div className="h-40 flex items-center justify-center text-xs font-mono text-slate-500">No attack types recorded.</div>
          ) : (
            <div className="h-40">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={topTypes} layout="vertical">
                  <XAxis type="number" tick={{ fill: '#64748b', fontSize: 10 }} />
                  <YAxis type="category" dataKey="type" tick={{ fill: '#64748b', fontSize: 10 }} width={100} />
                  <Tooltip contentStyle={{ background: '#0f172a', border: '1px solid #1e293b', borderRadius: '12px', fontSize: '12px' }} />
                  <Bar dataKey="count" fill="#3b82f6" radius={[0, 4, 4, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-5">
          <div className="flex items-center gap-2 mb-4">
            <Globe className="w-4 h-4 text-purple-400" />
            <h3 className="text-[10px] font-black text-white uppercase tracking-widest">Top Source IPs</h3>
          </div>
          <div className="space-y-2">
            {dashboardSlice.status !== 'ready' ? (
              <div className="text-[11px] font-mono text-slate-500 text-center py-4">Unavailable</div>
            ) : (
              <>
                {topSourceIps.map((item: any, i: number) => (
                  <div key={i} className="flex items-center justify-between bg-black/20 rounded-lg px-3 py-2">
                    <span className="text-sm font-mono text-white">{item.ip}</span>
                    <span className="text-[10px] font-bold text-nexus-blue">{item.count} alerts</span>
                  </div>
                ))}
                {topSourceIps.length === 0 && (
                  <div className="text-[11px] text-slate-500 text-center py-4">No source data yet</div>
                )}
              </>
            )}
          </div>
        </div>
      </div>

      {/* Quick Navigation */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <button onClick={() => onSetTab?.('alerts')} className="bg-panel/30 border border-slate-800/50 hover:border-nexus-blue/50 rounded-2xl p-4 text-left transition-all group">
          <ShieldAlert className="w-5 h-5 text-orange-400 mb-2" />
          <div className="text-[10px] font-black text-white uppercase tracking-widest">View Queue</div>
          <div className="text-[9px] text-text-dim">Open alert triage</div>
        </button>
        <button onClick={() => onSetTab?.('incidents')} className="bg-panel/30 border border-slate-800/50 hover:border-nexus-blue/50 rounded-2xl p-4 text-left transition-all group">
          <Zap className="w-5 h-5 text-yellow-400 mb-2" />
          <div className="text-[10px] font-black text-white uppercase tracking-widest">Incidents</div>
          <div className="text-[9px] text-text-dim">Manage investigations</div>
        </button>
        <button onClick={() => onSetTab?.('attack-graph')} className="bg-panel/30 border border-slate-800/50 hover:border-nexus-blue/50 rounded-2xl p-4 text-left transition-all group">
          <BarChart3 className="w-5 h-5 text-cyan-400 mb-2" />
          <div className="text-[10px] font-black text-white uppercase tracking-widest">MITRE ATT&amp;CK</div>
          <div className="text-[9px] text-text-dim">TTP coverage map</div>
        </button>
        <button onClick={() => onSetTab?.('metrics')} className="bg-panel/30 border border-slate-800/50 hover:border-nexus-blue/50 rounded-2xl p-4 text-left transition-all group">
          <BarChart3 className="w-5 h-5 text-cyber-lime mb-2" />
          <div className="text-[10px] font-black text-white uppercase tracking-widest">SLA Metrics</div>
          <div className="text-[9px] text-text-dim">MTTR &amp; MTTD tracking</div>
        </button>
      </div>
    </div>
  );
}
