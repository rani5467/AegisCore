import React, { useState, useEffect, useCallback } from 'react';
import { Activity, Clock, AlertTriangle, TrendingUp, Shield, Users, BarChart3, Zap, RefreshCw } from 'lucide-react';
import { AreaChart, Area, ResponsiveContainer, XAxis, YAxis, Tooltip } from 'recharts';
import { useTenant } from '../context/TenantContext';
import { getApiErrorMessage } from '../utils/apiError';
import { canReadSocData, hasActiveTenantContext } from '../utils/socPermissions';
import { getSocMetrics } from '../services/api';

interface SocMetricsProps {
  call?: (url: string, method?: string, body?: any) => Promise<any>;
  backendOnline?: boolean;
}

export default function SocMetrics({ call, backendOnline = true }: SocMetricsProps) {
  const {
    activeContext,
    effectivePermissions,
    tenantEpoch,
    isDemoMode,
  } = useTenant();

  const hasContext = hasActiveTenantContext(activeContext);
  const canRead = !hasContext ? !isDemoMode : canReadSocData(activeContext, effectivePermissions, isDemoMode);

  const [metrics, setMetrics] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [windowDays, setWindowDays] = useState<7 | 14 | 30>(30);
  const [lastSyncedAt, setLastSyncedAt] = useState<string | null>(null);

  useEffect(() => {
    setMetrics(null);
    setError(null);
    setLastSyncedAt(null);
  }, [tenantEpoch, activeContext?.organization_id, activeContext?.workspace_id]);

  const fetchMetrics = useCallback(async () => {
    if (!backendOnline) {
      setError('Backend offline — SOC SLA metrics unavailable.');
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
      const m = await getSocMetrics(call);
      if (m) {
        setMetrics(m);
        setLastSyncedAt(new Date().toISOString());
      }
    } catch (e) {
      setError(getApiErrorMessage(e, 'Failed to load SOC SLA metrics'));
    } finally {
      setLoading(false);
    }
  }, [backendOnline, hasContext, canRead, activeContext?.workspace_id, call]);

  useEffect(() => {
    void fetchMetrics();
  }, [fetchMetrics, tenantEpoch]);

  if (loading && !metrics) {
    return (
      <div className="flex items-center justify-center h-64">
        <Activity className="w-8 h-8 text-nexus-blue animate-pulse" />
      </div>
    );
  }

  const m = metrics;
  const volumeData = m ? (m.alert_volume_30d || []).slice(-windowDays) : [];

  const formatDuration = (seconds: any) => {
    if (!m) return 'Unavailable';
    if (seconds === null || seconds === undefined) return '--';
    const h = Math.floor(seconds / 3600);
    const min = Math.floor((seconds % 3600) / 60);
    if (h > 0) return `${h}h ${min}m`;
    return `${min}m`;
  };

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      <div className="flex justify-between items-center mb-2">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">SOC Metrics</h2>
          <p className="text-sm text-text-dim flex flex-wrap items-center gap-2 font-mono">
            <BarChart3 className="w-3 h-3 text-cyber-lime" />
            <span>SLA compliance, analyst performance &amp; volume trends</span>
            {lastSyncedAt && (
              <>
                <span>·</span>
                <span>Synced {new Date(lastSyncedAt).toLocaleTimeString()}</span>
              </>
            )}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <select
            aria-label="Metrics date window"
            value={windowDays}
            onChange={(e) => setWindowDays(Number(e.target.value) as 7 | 14 | 30)}
            className="bg-ink/60 border border-slate-800 text-white px-3 py-2 rounded-xl text-xs font-mono outline-none"
          >
            <option value={7}>Last 7 Days</option>
            <option value={14}>Last 14 Days</option>
            <option value={30}>Last 30 Days</option>
          </select>
          <button
            type="button"
            onClick={() => void fetchMetrics()}
            aria-label="Refresh SOC metrics"
            className="p-2.5 bg-panel/30 border border-slate-800 rounded-xl hover:bg-panel/50 text-slate-400 hover:text-white transition-all"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3.5 rounded-xl bg-alert-red/10 border border-alert-red/40 text-alert-red text-xs font-mono flex items-center justify-between gap-3">
          <span>{error}</span>
          <button type="button" onClick={() => void fetchMetrics()} className="underline text-[11px] font-bold">
            Retry
          </button>
        </div>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-6">
          <div className="flex items-center gap-2 mb-3">
            <Clock className="w-4 h-4 text-cyber-lime" />
            <span className="text-[10px] font-black text-text-dim uppercase tracking-widest">MTTR</span>
          </div>
          <div className="text-3xl font-black text-white">{formatDuration(m?.mttr_seconds)}</div>
          <div className="text-[9px] text-text-dim mt-1">
            {m ? (m.mttr_seconds == null ? 'No closed incidents' : 'Mean time to resolve') : 'Telemetry unavailable'}
          </div>
        </div>
        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-6">
          <div className="flex items-center gap-2 mb-3">
            <Zap className="w-4 h-4 text-nexus-blue" />
            <span className="text-[10px] font-black text-text-dim uppercase tracking-widest">MTTD</span>
          </div>
          <div className="text-3xl font-black text-white">{formatDuration(m?.mttd_seconds)}</div>
          <div className="text-[9px] text-text-dim mt-1">
            {m ? (m.mttd_seconds == null ? 'No acknowledged alerts' : 'Mean time to detect') : 'Telemetry unavailable'}
          </div>
        </div>
        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-6">
          <div className="flex items-center gap-2 mb-3">
            <AlertTriangle className="w-4 h-4 text-alert-red" />
            <span className="text-[10px] font-black text-text-dim uppercase tracking-widest">SLA Breaches</span>
          </div>
          <div className="text-3xl font-black text-alert-red">
            {m ? m.sla_breach_count ?? 0 : <span className="text-sm font-mono text-slate-500">Unavailable</span>}
          </div>
          <div className="text-[9px] text-text-dim mt-1">Alerts open &gt; 24h</div>
        </div>
        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-6">
          <div className="flex items-center gap-2 mb-3">
            <Shield className="w-4 h-4 text-purple-400" />
            <span className="text-[10px] font-black text-text-dim uppercase tracking-widest">Closed Incidents</span>
          </div>
          <div className="text-3xl font-black text-white">
            {m ? m.total_closed_incidents ?? 0 : <span className="text-sm font-mono text-slate-500">Unavailable</span>}
          </div>
          <div className="text-[9px] text-text-dim mt-1">Total resolved</div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-5">
          <div className="flex items-center gap-2 mb-4">
            <TrendingUp className="w-4 h-4 text-nexus-blue" />
            <h3 className="text-[10px] font-black text-white uppercase tracking-widest">
              Alert Volume ({windowDays} Days)
            </h3>
          </div>
          {!m ? (
            <div className="h-48 flex items-center justify-center text-xs font-mono text-slate-500 border border-dashed border-slate-800 rounded-xl">
              Volume telemetry unavailable
            </div>
          ) : volumeData.length === 0 ? (
            <div className="h-48 flex items-center justify-center text-xs font-mono text-slate-500 border border-dashed border-slate-800 rounded-xl">
              No alert volume recorded in the last {windowDays} days.
            </div>
          ) : (
            <div className="h-48">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={volumeData}>
                  <defs>
                    <linearGradient id="volGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#3b82f6" stopOpacity={0.3} />
                      <stop offset="100%" stopColor="#3b82f6" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <XAxis dataKey="date" tick={{ fill: '#64748b', fontSize: 10 }} tickFormatter={(v) => v?.slice(5) || ''} />
                  <YAxis tick={{ fill: '#64748b', fontSize: 10 }} />
                  <Tooltip contentStyle={{ background: '#0f172a', border: '1px solid #1e293b', borderRadius: '12px', fontSize: '12px' }} />
                  <Area type="monotone" dataKey="count" stroke="#3b82f6" strokeWidth={2} fill="url(#volGrad)" />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-5">
          <div className="flex items-center gap-2 mb-4">
            <Users className="w-4 h-4 text-cyber-lime" />
            <h3 className="text-[10px] font-black text-white uppercase tracking-widest">Analyst Performance</h3>
          </div>
          <div className="space-y-3">
            {!m ? (
              <div className="text-[11px] font-mono text-slate-500 text-center py-8">Analyst telemetry unavailable</div>
            ) : (m.analyst_stats || []).length === 0 ? (
              <div className="text-[11px] text-slate-500 text-center py-8">No analyst data yet</div>
            ) : (
              (m.analyst_stats || []).map((a: any, i: number) => (
                <div key={i} className="bg-black/20 border border-slate-800/50 rounded-xl p-3">
                  <div className="flex items-center justify-between mb-2">
                    <span className="text-sm font-bold text-white">{a.analyst}</span>
                    <span className="text-[10px] text-text-dim">{a.assigned} assigned</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <div className="flex-1 bg-slate-800 rounded-full h-1.5 overflow-hidden">
                      <div
                        className="bg-cyber-lime h-full rounded-full"
                        style={{ width: `${a.assigned ? (a.resolved / a.assigned) * 100 : 0}%` }}
                      />
                    </div>
                    <span className="text-[10px] font-bold text-cyber-lime">{a.resolved} resolved</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
