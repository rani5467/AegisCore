import React, { useState, useEffect } from 'react';
import { Activity, Clock, AlertTriangle, TrendingUp, Shield, Users, BarChart3, Zap } from 'lucide-react';
import { AreaChart, Area, ResponsiveContainer, XAxis, YAxis, Tooltip } from 'recharts';

interface SocMetricsProps {
  call?: (url: string, method?: string, body?: any) => Promise<any>;
}

export default function SocMetrics({ call }: SocMetricsProps) {
  const [metrics, setMetrics] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetchMetrics();
  }, []);

  const fetchMetrics = async () => {
    setLoading(true);
    try {
      const m = await call('/api/v1/soc/metrics', 'GET');
      if (m) setMetrics(m);
    } catch {}
    setLoading(false);
  };

  if (loading && !metrics) {
    return <div className="flex items-center justify-center h-64"><Activity className="w-8 h-8 text-nexus-blue animate-pulse" /></div>;
  }

  const m = metrics || {};
  const volumeData = (m.alert_volume_30d || []).slice(-30);

  const formatDuration = (seconds) => {
    if (!seconds) return '--';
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
          <p className="text-sm text-text-dim flex items-center gap-2">
            <BarChart3 className="w-3 h-3 text-cyber-lime" />
            SLA compliance, analyst performance & volume trends
          </p>
        </div>
        <button onClick={fetchMetrics} className="p-2.5 bg-panel/30 border border-slate-800 rounded-xl hover:bg-panel/50 text-slate-400 hover:text-white transition-all">
          <Activity className="w-4 h-4" />
        </button>
      </div>

      <div className="grid grid-cols-4 gap-4">
        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-6">
          <div className="flex items-center gap-2 mb-3">
            <Clock className="w-4 h-4 text-cyber-lime" />
            <span className="text-[10px] font-black text-text-dim uppercase tracking-widest">MTTR</span>
          </div>
          <div className="text-3xl font-black text-white">{formatDuration(m.mttr_seconds)}</div>
          <div className="text-[9px] text-text-dim mt-1">Mean time to resolve</div>
        </div>
        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-6">
          <div className="flex items-center gap-2 mb-3">
            <Zap className="w-4 h-4 text-nexus-blue" />
            <span className="text-[10px] font-black text-text-dim uppercase tracking-widest">MTTD</span>
          </div>
          <div className="text-3xl font-black text-white">{formatDuration(m.mttd_seconds)}</div>
          <div className="text-[9px] text-text-dim mt-1">Mean time to detect</div>
        </div>
        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-6">
          <div className="flex items-center gap-2 mb-3">
            <AlertTriangle className="w-4 h-4 text-alert-red" />
            <span className="text-[10px] font-black text-text-dim uppercase tracking-widest">SLA Breaches</span>
          </div>
          <div className="text-3xl font-black text-alert-red">{m.sla_breach_count || 0}</div>
          <div className="text-[9px] text-text-dim mt-1">Alerts open &gt; 24h</div>
        </div>
        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-6">
          <div className="flex items-center gap-2 mb-3">
            <Shield className="w-4 h-4 text-purple-400" />
            <span className="text-[10px] font-black text-text-dim uppercase tracking-widest">Closed Incidents</span>
          </div>
          <div className="text-3xl font-black text-white">{m.total_closed_incidents || 0}</div>
          <div className="text-[9px] text-text-dim mt-1">Total resolved</div>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-6">
        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-5">
          <div className="flex items-center gap-2 mb-4">
            <TrendingUp className="w-4 h-4 text-nexus-blue" />
            <h3 className="text-[10px] font-black text-white uppercase tracking-widest">Alert Volume (30 Days)</h3>
          </div>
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
        </div>

        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-5">
          <div className="flex items-center gap-2 mb-4">
            <Users className="w-4 h-4 text-cyber-lime" />
            <h3 className="text-[10px] font-black text-white uppercase tracking-widest">Analyst Performance</h3>
          </div>
          <div className="space-y-3">
            {(m.analyst_stats || []).length === 0 && (
              <div className="text-[11px] text-slate-500 text-center py-8">No analyst data yet</div>
            )}
            {(m.analyst_stats || []).map((a, i) => (
              <div key={i} className="bg-black/20 border border-slate-800/50 rounded-xl p-3">
                <div className="flex items-center justify-between mb-2">
                  <span className="text-sm font-bold text-white">{a.analyst}</span>
                  <span className="text-[10px] text-text-dim">{a.assigned} assigned</span>
                </div>
                <div className="flex items-center gap-2">
                  <div className="flex-1 bg-slate-800 rounded-full h-1.5 overflow-hidden">
                    <div className="bg-cyber-lime h-full rounded-full" style={{ width: `${a.assigned ? (a.resolved / a.assigned) * 100 : 0}%` }} />
                  </div>
                  <span className="text-[10px] font-bold text-cyber-lime">{a.resolved} resolved</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
