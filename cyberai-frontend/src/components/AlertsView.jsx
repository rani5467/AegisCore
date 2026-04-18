import React, { useState, useEffect } from 'react';
import { AlertTriangle, Activity, RefreshCw, ShieldAlert, Cpu, Brain, ChevronRight, Clock, Target } from 'lucide-react';

export default function AlertsView({ call, onAsk }) {
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetchAlerts();
    const interval = setInterval(fetchAlerts, 10000);
    return () => clearInterval(interval);
  }, []);

  const fetchAlerts = async () => {
    try {
      const res = await call('/api/alerts', 'GET');
      if (res && res.alerts) {
        setAlerts(res.alerts);
      }
    } catch {
      // Offline 
    }
    setLoading(false);
  };

  const handleAlertAsk = (a) => {
    if (onAsk) onAsk(`SOC ALERT: ${a.severity.toUpperCase()} — Source: ${a.source_ip} — Incident: "${a.description}"\n\nProvide deep forensics, impact analysis, and suggested response commands.`);
  };

  const getSeverityStyle = (s) => {
    const sev = s.toLowerCase();
    if (sev === 'critical' || sev === 'high' || sev === 'error') return { color: 'text-alert-red', bg: 'bg-alert-red/10', border: 'border-alert-red/30', shadow: 'shadow-alert-red/10' };
    if (sev === 'medium' || sev === 'warning' || sev === 'orange') return { color: 'text-orange-400', bg: 'bg-orange-500/10', border: 'border-orange-500/30', shadow: 'shadow-orange-500/10' };
    return { color: 'text-nexus-blue', bg: 'bg-nexus-blue/10', border: 'border-nexus-blue/30', shadow: 'shadow-nexus-blue/10' };
  };

  return (
    <div className="space-y-6 animate-in slide-in-from-right-4 duration-500">
      
      {/* HUD Header */}
      <div className="flex justify-between items-center mb-6">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">Tactical Triage</h2>
          <p className="text-sm text-text-dim flex items-center gap-2">
            <AlertTriangle className="w-3 h-3 text-alert-red" />
            Live SOC Alert Propagation & Database Sync | 
            <span className="text-cyber-lime font-bold">Monitor: Online</span>
          </p>
        </div>
        <button 
          onClick={fetchAlerts}
          className="p-2.5 bg-panel/30 border border-slate-800 rounded-xl hover:bg-panel/50 text-slate-400 hover:text-white transition-all"
        >
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
        </button>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        {loading && alerts.length === 0 && (
          <div className="col-span-full py-20 flex flex-col items-center justify-center opacity-20">
             <Activity className="w-12 h-12 animate-pulse mb-4 text-nexus-blue" />
             <p className="text-xs uppercase tracking-widest font-black">Syncing with SOC Intelligence Feed...</p>
          </div>
        )}
        
        {!loading && alerts.length === 0 && (
          <div className="col-span-full py-20 bg-panel/10 border-2 border-dashed border-slate-800/50 rounded-3xl flex flex-col items-center justify-center text-text-dim">
             <ShieldAlert className="w-12 h-12 mb-4 opacity-10" />
             <p className="text-sm font-medium tracking-wide">Signal Clean. No critical alerts currently propagating.</p>
          </div>
        )}
        
        {alerts.map((a, i) => {
          const style = getSeverityStyle(a.severity);
          return (
            <div key={i} className={`bg-panel/20 backdrop-blur-md border ${style.border} ${style.shadow} p-5 rounded-2xl group hover:bg-panel/30 transition-all cursor-pointer shadow-xl`} onClick={() => handleAlertAsk(a)}>
               <div className="flex justify-between items-start mb-4">
                  <div className="flex items-center gap-2">
                     <span className={`${style.bg} ${style.color} text-[9px] font-black px-2.5 py-1 rounded-full uppercase tracking-widest border border-white/5`}>
                        {a.severity.toUpperCase()}
                     </span>
                     <span className="text-[10px] text-slate-500 font-mono flex items-center gap-1">
                        <Clock className="w-2.5 h-2.5" /> {new Date(a.timestamp).toLocaleTimeString()}
                     </span>
                  </div>
                  <div className="text-[9px] font-bold text-slate-600 uppercase tracking-tighter">Event ID: {Math.random().toString(36).substr(2, 6).toUpperCase()}</div>
               </div>

               <h4 className="text-sm font-bold text-white mb-2 leading-relaxed group-hover:text-nexus-blue transition-colors">
                  {a.description}
               </h4>

               <div className="flex items-center gap-4 text-[10px] mb-6">
                  <div className="flex items-center gap-1.5 text-text-dim">
                     <Target className="w-3 h-3 text-nexus-blue" /> {a.source_ip}
                  </div>
                  <div className="flex items-center gap-1.5 text-text-dim uppercase tracking-widest text-[9px]">
                     <Cpu className="w-3 h-3" /> {a.type}
                  </div>
               </div>

               <div className="flex items-center gap-2 pt-4 border-t border-slate-800/50 opacity-60 group-hover:opacity-100 transition-opacity">
                  <button className="flex-1 py-2 bg-nexus-blue/10 hover:bg-nexus-blue/20 text-nexus-blue border border-nexus-blue/20 rounded-lg text-[9px] font-black uppercase tracking-widest flex items-center justify-center gap-2">
                     <Brain className="w-3 h-3" /> Neural Triage
                  </button>
                  <div className="bg-slate-900/40 p-2 rounded-lg text-slate-600 group-hover:text-nexus-blue transition-all">
                     <ChevronRight className="w-3.5 h-3.5" />
                  </div>
               </div>
            </div>
          );
        })}
      </div>

    </div>
  );
}
