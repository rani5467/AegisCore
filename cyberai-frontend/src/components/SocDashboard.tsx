import React, { useState, useEffect } from 'react';
import { Activity, Shield, ShieldAlert, AlertTriangle, Globe, Zap, FileText, BarChart3, Target, Radio } from 'lucide-react';
import { AreaChart, Area, BarChart, Bar, PieChart, Pie, Cell, ResponsiveContainer, XAxis, YAxis, Tooltip } from 'recharts';

interface SocDashboardProps {
  call?: (url: string, method?: string, body?: any) => Promise<any>;
  onAsk?: (msg: string) => void;
  onSetTab?: (tab: string) => void;
  alerts?: any[];
  stats?: Record<string, any>;
}

const SEVERITY_COLORS = { critical: '#ef4444', high: '#f97316', medium: '#eab308', low: '#3b82f6', info: '#6b7280' };

export default function SocDashboard({ call, onAsk, onSetTab, alerts, stats }: SocDashboardProps) {
  const [dashboard, setDashboard] = useState(null);
  const [metrics, setMetrics] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetchData();
  }, []);

  const fetchData = async () => {
    setLoading(true);
    try {
      const [d, m] = await Promise.all([
        call('/api/v1/soc/dashboard', 'GET'),
        call('/api/v1/soc/metrics', 'GET'),
      ]);
      if (d) setDashboard(d);
      if (m) setMetrics(m);
    } catch {}
    setLoading(false);
  };

  if (loading && !dashboard) {
    return (
      <div className="flex items-center justify-center h-64">
        <Activity className="w-8 h-8 text-nexus-blue animate-pulse" />
      </div>
    );
  }

  const d = dashboard || {};
  const m = metrics || {};
  const volumeData = (d.alert_volume_24h || []).slice(-12);
  const severityData = Object.entries(d.severity_distribution || {}).map(([k, v]) => ({ name: k, value: v }));
  const topTypes = d.top_alert_types || [];

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      <div className="flex justify-between items-center mb-2">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">SOC Command Center</h2>
          <p className="text-sm text-text-dim flex items-center gap-2">
            <Radio className="w-3 h-3 text-cyber-lime" />
            Real-time enterprise security posture & threat monitoring
          </p>
        </div>
        <button onClick={fetchData} className="p-2.5 bg-panel/30 border border-slate-800 rounded-xl hover:bg-panel/50 text-slate-400 hover:text-white transition-all">
          <Activity className="w-4 h-4" />
        </button>
      </div>

      <div className="grid grid-cols-5 gap-4">
        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-5">
          <div className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-1">Total Alerts</div>
          <div className="text-3xl font-black text-white">{d.total_alerts || 0}</div>
        </div>
        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-5">
          <div className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-1">Open</div>
          <div className="text-3xl font-black text-alert-red">{d.open_alerts || 0}</div>
        </div>
        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-5">
          <div className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-1">Investigating</div>
          <div className="text-3xl font-black text-yellow-400">{d.investigating_alerts || 0}</div>
        </div>
        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-5">
          <div className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-1">Incidents</div>
          <div className="text-3xl font-black text-nexus-blue">{d.total_incidents || 0}</div>
        </div>
        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-5">
          <div className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-1">SLA Breaches</div>
          <div className="text-3xl font-black text-orange-400">{m.sla_breach_count || 0}</div>
        </div>
      </div>

      <div className="grid grid-cols-3 gap-6">
        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-5 col-span-2">
          <div className="flex items-center gap-2 mb-4">
            <Activity className="w-4 h-4 text-nexus-blue" />
            <h3 className="text-[10px] font-black text-white uppercase tracking-widest">Alert Volume (Last 24h)</h3>
          </div>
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
        </div>

        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-5">
          <div className="flex items-center gap-2 mb-4">
            <AlertTriangle className="w-4 h-4 text-orange-400" />
            <h3 className="text-[10px] font-black text-white uppercase tracking-widest">Severity Distribution</h3>
          </div>
          <div className="h-48 flex items-center justify-center">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={severityData} cx="50%" cy="50%" innerRadius={45} outerRadius={65} dataKey="value" stroke="none">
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
              <span key={s.name} className="text-[9px] font-bold uppercase tracking-widest" style={{ color: SEVERITY_COLORS[s.name] || '#6b7280' }}>
                {s.name}: {s.value}
              </span>
            ))}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-6">
        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-5">
          <div className="flex items-center gap-2 mb-4">
            <Target className="w-4 h-4 text-cyber-lime" />
            <h3 className="text-[10px] font-black text-white uppercase tracking-widest">Top Attack Types</h3>
          </div>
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
        </div>

        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-5">
          <div className="flex items-center gap-2 mb-4">
            <Globe className="w-4 h-4 text-purple-400" />
            <h3 className="text-[10px] font-black text-white uppercase tracking-widest">Top Source IPs</h3>
          </div>
          <div className="space-y-2">
            {(d.top_source_ips || []).map((item, i) => (
              <div key={i} className="flex items-center justify-between bg-black/20 rounded-lg px-3 py-2">
                <span className="text-sm font-mono text-white">{item.ip}</span>
                <span className="text-[10px] font-bold text-nexus-blue">{item.count} alerts</span>
              </div>
            ))}
            {(d.top_source_ips || []).length === 0 && (
              <div className="text-[11px] text-slate-500 text-center py-4">No source data yet</div>
            )}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-4 gap-4">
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
          <div className="text-[10px] font-black text-white uppercase tracking-widest">MITRE ATT&CK</div>
          <div className="text-[9px] text-text-dim">TTP coverage map</div>
        </button>
        <button onClick={() => onSetTab?.('metrics')} className="bg-panel/30 border border-slate-800/50 hover:border-nexus-blue/50 rounded-2xl p-4 text-left transition-all group">
          <BarChart3 className="w-5 h-5 text-cyber-lime mb-2" />
          <div className="text-[10px] font-black text-white uppercase tracking-widest">SLA Metrics</div>
          <div className="text-[9px] text-text-dim">MTTR & MTTD tracking</div>
        </button>
      </div>
    </div>
  );
}
