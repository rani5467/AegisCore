import React, { useState, useEffect, useRef } from 'react';
import { AlertTriangle, Activity, RefreshCw, ShieldAlert, Cpu, Brain, Clock, Target, CheckCircle, XCircle, User, Filter, Search, Zap } from 'lucide-react';

interface AlertsViewProps {
  call?: (url: string, method?: string, body?: any) => Promise<any>;
  onAsk?: (msg: string) => void;
}

const STATUS_ACTIONS = ['acknowledged', 'investigating', 'resolved', 'dismissed'];
const STATUS_COLORS = {
  new: 'text-alert-red bg-alert-red/10 border-alert-red/30',
  acknowledged: 'text-yellow-400 bg-yellow-500/10 border-yellow-500/30',
  investigating: 'text-nexus-blue bg-nexus-blue/10 border-nexus-blue/30',
  resolved: 'text-cyber-lime bg-cyber-lime/10 border-cyber-lime/30',
  dismissed: 'text-slate-500 bg-slate-900/50 border-slate-700/50',
};

export default function AlertsView({ call, onAsk }: AlertsViewProps) {
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [filterStatus, setFilterStatus] = useState('');
  const [filterSeverity, setFilterSeverity] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [selected, setSelected] = useState(new Set());
  const [users, setUsers] = useState([]);

  const fetchAlertsRef = useRef(null);

  const fetchAlerts = async () => {
    try {
      const params = new URLSearchParams();
      if (filterStatus) params.set('status', filterStatus);
      if (filterSeverity) params.set('severity', filterSeverity);
      if (searchQuery) params.set('q', searchQuery);
      const qs = params.toString();
      const res = await call(`/api/v1/soc/alerts${qs ? '?' + qs : ''}`, 'GET');
      if (res && res.alerts) setAlerts(res.alerts);
    } catch {}
    setLoading(false);
  };

  fetchAlertsRef.current = fetchAlerts;

  useEffect(() => {
    fetchAlerts();
    fetchUsers();
    const interval = setInterval(() => fetchAlertsRef.current(), 10000);
    return () => clearInterval(interval);
  }, []);

  useEffect(() => {
    fetchAlerts();
  }, [filterStatus, filterSeverity, searchQuery]);

  const fetchUsers = async () => {
    try {
      const res = await call('/api/v1/auth/users', 'GET');
      if (res?.users) setUsers(res.users);
    } catch {} // non-admin users won't have access
  };

  const updateStatus = async (id, status) => {
    try {
      await call(`/api/v1/soc/alerts/${id}/status`, 'PUT', { status });
      fetchAlerts();
    } catch {}
  };

  const assignAlert = async (id, assignee) => {
    try {
      await call(`/api/v1/soc/alerts/${id}/assign`, 'PUT', { assignee });
      fetchAlerts();
    } catch {}
  };

  const bulkUpdate = async (status) => {
    if (selected.size === 0) return;
    try {
      await call('/api/v1/soc/alerts/bulk', 'POST', { ids: Array.from(selected), status });
      setSelected(new Set());
      fetchAlerts();
    } catch {}
  };

  const toggleSelect = (id) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const getSeverityStyle = (s) => {
    const sev = s?.toLowerCase();
    if (sev === 'critical' || sev === 'high') return { color: 'text-alert-red', bg: 'bg-alert-red/10', border: 'border-alert-red/30' };
    if (sev === 'medium') return { color: 'text-orange-400', bg: 'bg-orange-500/10', border: 'border-orange-500/30' };
    return { color: 'text-nexus-blue', bg: 'bg-nexus-blue/10', border: 'border-nexus-blue/30' };
  };

  return (
    <div className="space-y-6 animate-in slide-in-from-right-4 duration-500">
      <div className="flex justify-between items-center mb-2">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">Alert Triage Queue</h2>
          <p className="text-sm text-text-dim flex items-center gap-2">
            <AlertTriangle className="w-3 h-3 text-alert-red" />
            Live SOC alert feed with triage workflow | <span className="text-cyber-lime font-bold">{alerts.length} active</span>
          </p>
        </div>
        <button onClick={fetchAlerts} className="p-2.5 bg-panel/30 border border-slate-800 rounded-xl hover:bg-panel/50 text-slate-400 hover:text-white transition-all">
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
        </button>
      </div>

      <div className="flex items-center gap-3 flex-wrap">
        <div className="flex items-center gap-1 bg-panel/30 border border-slate-800 rounded-xl px-3 py-2">
          <Filter className="w-3 h-3 text-slate-500" />
          <select value={filterStatus} onChange={(e) => setFilterStatus(e.target.value)} className="bg-transparent border-none outline-none text-white text-[11px] cursor-pointer">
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
          <select value={filterSeverity} onChange={(e) => setFilterSeverity(e.target.value)} className="bg-transparent border-none outline-none text-white text-[11px] cursor-pointer">
            <option value="">All Severity</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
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
        {selected.size > 0 && (
          <div className="flex items-center gap-2">
            <span className="text-[10px] text-slate-400">{selected.size} selected</span>
            {STATUS_ACTIONS.map((s) => (
              <button key={s} onClick={() => bulkUpdate(s)} className="px-3 py-1.5 bg-nexus-blue/20 hover:bg-nexus-blue text-nexus-blue hover:text-white border border-nexus-blue/30 rounded-lg text-[9px] font-black uppercase tracking-widest transition-all">
                {s}
              </button>
            ))}
            <button onClick={() => setSelected(new Set())} className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-white rounded-lg text-[9px] font-black uppercase tracking-widest transition-all">
              Clear
            </button>
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 gap-3">
        {loading && alerts.length === 0 && (
          <div className="col-span-full py-20 flex flex-col items-center justify-center opacity-20">
            <Activity className="w-12 h-12 animate-pulse mb-4 text-nexus-blue" />
            <p className="text-xs uppercase tracking-widest font-black">Syncing with SOC Intelligence Feed...</p>
          </div>
        )}

        {!loading && alerts.length === 0 && (
          <div className="col-span-full py-20 bg-panel/10 border-2 border-dashed border-slate-800/50 rounded-3xl flex flex-col items-center justify-center text-text-dim">
            <ShieldAlert className="w-12 h-12 mb-4 opacity-10" />
            <p className="text-sm font-medium tracking-wide">Signal Clean. No alerts matching filters.</p>
          </div>
        )}

        {alerts.map((a) => {
          const style = getSeverityStyle(a.severity);
          return (
            <div key={a.id || Math.random()} className={`bg-panel/20 backdrop-blur-md border ${style.border} p-4 rounded-2xl group hover:bg-panel/30 transition-all shadow-xl ${selected.has(a.id) ? 'ring-2 ring-nexus-blue' : ''}`}>
              <div className="flex items-start gap-4">
                <div className="pt-1">
                  <input
                    type="checkbox"
                    checked={selected.has(a.id)}
                    onChange={() => toggleSelect(a.id)}
                    className="w-4 h-4 rounded border-slate-700 bg-slate-900 text-nexus-blue focus:ring-nexus-blue"
                  />
                </div>
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2 mb-2 flex-wrap">
                    <span className={`text-[9px] font-black px-2.5 py-1 rounded-full uppercase tracking-widest border ${STATUS_COLORS[a.status] || STATUS_COLORS.new}`}>
                      {a.status}
                    </span>
                    <span className={`${style.bg} ${style.color} text-[9px] font-black px-2 py-0.5 rounded uppercase tracking-widest`}>
                      {a.severity?.toUpperCase()}
                    </span>
                    <span className="text-[10px] text-slate-500 font-mono flex items-center gap-1">
                      <Clock className="w-2.5 h-2.5" /> {new Date(a.timestamp).toLocaleString()}
                    </span>
                  </div>

                  <h4 className="text-sm font-bold text-white mb-1 group-hover:text-nexus-blue transition-colors">{a.description}</h4>

                  <div className="flex items-center gap-4 text-[10px] mb-3">
                    <span className="flex items-center gap-1 text-text-dim"><Target className="w-3 h-3 text-nexus-blue" /> {a.source_ip}</span>
                    <span className="flex items-center gap-1 text-text-dim uppercase"><Cpu className="w-3 h-3" /> {a.type}</span>
                  </div>

                  <div className="flex items-center gap-2 flex-wrap">
                    {a.status === 'new' && (
                      <>
                        <button onClick={() => updateStatus(a.id, 'acknowledged')} className="px-3 py-1.5 bg-yellow-500/10 hover:bg-yellow-500/20 text-yellow-400 border border-yellow-500/20 rounded-lg text-[9px] font-black uppercase tracking-widest transition-all flex items-center gap-1">
                          <CheckCircle className="w-3 h-3" /> Acknowledge
                        </button>
                        <button onClick={() => updateStatus(a.id, 'investigating')} className="px-3 py-1.5 bg-nexus-blue/10 hover:bg-nexus-blue/20 text-nexus-blue border border-nexus-blue/20 rounded-lg text-[9px] font-black uppercase tracking-widest transition-all flex items-center gap-1">
                          <Zap className="w-3 h-3" /> Investigate
                        </button>
                      </>
                    )}
                    {a.status === 'acknowledged' && (
                      <button onClick={() => updateStatus(a.id, 'investigating')} className="px-3 py-1.5 bg-nexus-blue/10 hover:bg-nexus-blue/20 text-nexus-blue border border-nexus-blue/20 rounded-lg text-[9px] font-black uppercase tracking-widest transition-all flex items-center gap-1">
                        <Zap className="w-3 h-3" /> Investigate
                      </button>
                    )}
                    {(a.status === 'investigating' || a.status === 'acknowledged') && (
                      <>
                        <button onClick={() => updateStatus(a.id, 'resolved')} className="px-3 py-1.5 bg-cyber-lime/10 hover:bg-cyber-lime/20 text-cyber-lime border border-cyber-lime/20 rounded-lg text-[9px] font-black uppercase tracking-widest transition-all flex items-center gap-1">
                          <CheckCircle className="w-3 h-3" /> Resolve
                        </button>
                        <button onClick={() => updateStatus(a.id, 'dismissed')} className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-400 border border-slate-700/50 rounded-lg text-[9px] font-black uppercase tracking-widest transition-all flex items-center gap-1">
                          <XCircle className="w-3 h-3" /> Dismiss
                        </button>
                      </>
                    )}
                    {a.status === 'new' && (
                      <button onClick={() => updateStatus(a.id, 'dismissed')} className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-400 border border-slate-700/50 rounded-lg text-[9px] font-black uppercase tracking-widest transition-all flex items-center gap-1">
                        <XCircle className="w-3 h-3" /> Dismiss
                      </button>
                    )}

                    <div className="flex items-center gap-1 bg-ink/50 border border-slate-800 rounded-lg px-2 py-1">
                      <User className="w-3 h-3 text-slate-500" />
                      <select
                        value={a.assignee || ''}
                        onChange={(e) => assignAlert(a.id, e.target.value)}
                        className="bg-transparent border-none outline-none text-white text-[9px] cursor-pointer"
                      >
                        <option value="">Assign...</option>
                        {Array.isArray(users) && users.map((u) => (
                          <option key={u.username} value={u.username}>{u.username}</option>
                        ))}
                        <option value="unassigned">Unassigned</option>
                      </select>
                    </div>

                    <button onClick={() => onAsk?.(`SOC ALERT: ${a.severity.toUpperCase()} — Source: ${a.source_ip} — Incident: "${a.description}"\n\nProvide deep forensics, impact analysis, and suggested response commands.`)} className="px-3 py-1.5 bg-purple-500/10 hover:bg-purple-500/20 text-purple-400 border border-purple-500/20 rounded-lg text-[9px] font-black uppercase tracking-widest transition-all flex items-center gap-1">
                      <Brain className="w-3 h-3" /> AI Triage
                    </button>
                  </div>
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
