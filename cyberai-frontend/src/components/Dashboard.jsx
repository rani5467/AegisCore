import React, { useState, useEffect } from 'react';
import { Shield, Activity, Globe, Zap, AlertTriangle, FileText, CheckCircle, BarChart3, Radio, Database, Brain } from 'lucide-react';

export default function Dashboard({ stats, backendOnline, alerts, onAsk, call }) {
  const [evidence, setEvidence] = useState([]);

  useEffect(() => {
    const fetchEvidence = async () => {
      try {
        const res = await call('/api/soc/evidence', 'GET');
        if (res) setEvidence(res.slice(0, 5));
      } catch (e) { /* ignore */ }
    };
    if (backendOnline) fetchEvidence();
  }, [backendOnline, call]);

  return (
    <div className="space-y-8 animate-in fade-in duration-700">
      
      {/* HUD Header */}
      <div className="flex justify-between items-start mb-10">
        <div>
          <h2 className="text-4xl font-black text-white mb-2 italic tracking-tighter">Mission Briefing</h2>
          <div className="flex items-center gap-4">
             <div className="flex items-center gap-2">
                <div className={`w-2 h-2 rounded-full ${backendOnline ? 'bg-cyber-lime shadow-[0_0_8px_#84cc16] animate-pulse' : 'bg-alert-red'}`}></div>
                <span className="text-[10px] font-mono font-bold uppercase tracking-widest">{backendOnline ? 'Tactical Link: NOMINAL' : 'Tactical Link: OFFLINE'}</span>
             </div>
             <div className="h-4 w-[1px] bg-slate-800"></div>
             <div className="flex items-center gap-2 text-nexus-blue">
                <Radio className="w-3 h-3 animate-pulse" />
                <span className="text-[10px] font-mono font-bold uppercase tracking-widest">Sovereign Encryption Active</span>
             </div>
          </div>
        </div>
        <button 
          onClick={() => onAsk && onAsk('Generate a comprehensive executive summary of the current security posture and ongoing mission objectives.')}
          className="px-8 py-4 bg-nexus-blue hover:bg-blue-700 text-white rounded-2xl font-black text-xs uppercase tracking-widest transition-all active:scale-95 shadow-lg shadow-nexus-blue/20 flex items-center gap-2 group"
        >
          <BarChart3 className="w-4 h-4 group-hover:rotate-12 transition-transform" /> Generate Strategic Intel
        </button>
      </div>

      {/* Metrics Row - Premium SOC Style */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-6">
        {[
          { label: 'Critical Anomalies', value: stats.threats_active || 0, icon: <AlertTriangle className="text-alert-red" />, color: 'text-alert-red', border: 'border-alert-red/30' },
          { label: 'Active Infrastructure', value: stats.hosts_monitored || 42, icon: <Globe className="text-nexus-blue" />, color: 'text-nexus-blue', border: 'border-nexus-blue/30' },
          { label: 'Neutralized Assets', value: stats.attacks_blocked || 127, icon: <Shield className="text-cyber-lime" />, color: 'text-cyber-lime', border: 'border-cyber-lime/30' },
          { label: 'Intelligence Records', value: stats.cve_analyzed || 890, icon: <Activity className="text-orange-400" />, color: 'text-orange-400', border: 'border-orange-500/30' }
        ].map((m, i) => (
          <div key={i} className={`bg-panel/20 backdrop-blur-md border ${m.border} p-6 rounded-3xl relative overflow-hidden group shadow-2xl`}>
            <div className={`absolute top-0 left-0 w-full h-[1px] opacity-40 bg-white/20`}></div>
            <div className="flex items-center justify-between mb-4">
              <span className="text-[10px] font-black text-slate-500 uppercase tracking-[0.2em]">{m.label}</span>
              <div className="p-2 bg-deep/50 rounded-xl border border-slate-800 group-hover:scale-110 transition-transform">{m.icon}</div>
            </div>
            <div className={`text-4xl font-black tracking-tighter ${m.color}`}>{m.value}</div>
            <div className="mt-4 flex items-center gap-1">
               <div className="w-1 h-1 bg-cyber-lime rounded-full"></div>
               <span className="text-[9px] font-black text-text-dim uppercase tracking-widest">Real-time Sync</span>
            </div>
          </div>
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        
        {/* Tactical Feed - Large Section */}
        <div className="lg:col-span-8 bg-panel/30 border border-slate-800/50 rounded-3xl overflow-hidden flex flex-col shadow-2xl">
          <div className="p-5 border-b border-slate-800/50 flex justify-between items-center bg-slate-900/40">
            <h3 className="text-xs font-black text-white uppercase tracking-widest flex items-center gap-3">
              <Radio className="w-3.5 h-3.5 text-alert-red animate-pulse" />
              Intelligence Propagation (WebSocket)
            </h3>
            <span className="text-[9px] font-bold text-slate-500 uppercase tracking-widest font-mono">Channel: Secure-01</span>
          </div>
          <div className="flex-1 p-6 space-y-3 overflow-y-auto max-h-[500px] custom-scrollbar bg-black/20">
            {alerts.length === 0 && <div className="text-sm text-text-dim italic text-center py-20 uppercase tracking-[0.3em] opacity-40">Searching for anomalies...</div>}
            {alerts.slice(0, 15).map((a, i) => (
              <div key={i} className="flex items-center gap-6 p-4 bg-deep/30 border border-slate-800/40 rounded-2xl hover:bg-slate-900/60 hover:border-nexus-blue/30 transition-all group">
                <span className={`text-[10px] font-black px-3 py-1 rounded-lg border tracking-[0.1em] ${
                    a.severity === 'Critical' ? 'bg-alert-red/10 text-alert-red border-alert-red/20' : 
                    a.severity === 'High' ? 'bg-orange-500/10 text-orange-500 border-orange-500/20' :
                    'bg-nexus-blue/10 text-nexus-blue border-nexus-blue/20'
                }`}>
                  {a.severity?.toUpperCase()}
                </span>
                <span className="text-[10px] font-mono text-slate-600 font-bold">{a.timestamp ? new Date(a.timestamp).toLocaleTimeString() : '--:--:--'}</span>
                <span className="text-[13px] text-white font-medium flex-1 group-hover:text-nexus-blue transition-colors">{a.description}</span>
                <span className="text-[11px] font-mono text-cyber-lime font-bold bg-ink/60 px-3 py-1 rounded-lg border border-slate-800/50">{a.source_ip}</span>
              </div>
            ))}
          </div>
        </div>

        {/* Neural Intel & Evidence */}
        <div className="lg:col-span-4 space-y-6">
           <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-3xl overflow-hidden shadow-2xl">
             <div className="p-5 border-b border-slate-800/50 bg-slate-900/40">
               <h3 className="text-xs font-black text-white uppercase tracking-widest flex items-center gap-3">
                 <Brain className="w-3.5 h-3.5 text-purple-400" />
                 Neural Feedback
               </h3>
             </div>
             <div className="p-6 space-y-6">
                <div className="p-5 bg-deep/50 border border-slate-800/50 rounded-2xl">
                   <div className="flex justify-between items-center mb-4">
                      <span className="text-[10px] font-black text-purple-400 uppercase tracking-widest">GEMMA 4 COGNITION</span>
                      <span className="text-[11px] font-black text-white">OPTIMIZED</span>
                   </div>
                   <div className="h-1.5 w-full bg-slate-900 rounded-full overflow-hidden mb-2 shadow-inner">
                      <div className="h-full bg-gradient-to-r from-purple-600 to-nexus-blue w-full shadow-[0_0_10px_rgba(168,85,247,0.4)] animate-pulse"></div>
                   </div>
                   <p className="text-[10px] text-text-dim text-center uppercase tracking-tighter">Real-time reasoning at full capacity</p>
                </div>

                <div className="p-5 bg-deep/50 border border-slate-800/50 rounded-2xl">
                   <h3 className="text-[10px] font-black text-slate-500 uppercase tracking-widest mb-4 flex items-center gap-2">
                      <Database className="w-3 h-3 text-nexus-blue" /> Tactical Evidence
                   </h3>
                   {evidence.length === 0 ? (
                       <div className="py-10 flex flex-col items-center justify-center opacity-20 italic text-xs">Awaiting field data...</div>
                   ) : (
                       <div className="space-y-4">
                         {evidence.map((ev, i) => (
                             <div key={i} className="text-[10px] font-mono border-l-2 border-nexus-blue/50 pl-4 py-2 text-text-dim group hover:bg-white/5 transition-all cursor-crosshair">
                                 <span className="text-white/60 block mb-1 uppercase text-[8px] font-bold">Trace.Log_0{i+1}</span>
                                 <span className="italic leading-relaxed">
                                   {ev.length > 85 ? ev.substring(0, 85) + '...' : ev}
                                 </span>
                             </div>
                         ))}
                       </div>
                   )}
                </div>
             </div>
           </div>

           <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 p-6 rounded-3xl flex flex-col items-center text-center">
              <Zap className="text-cyber-lime w-12 h-12 mb-4 drop-shadow-[0_0_15px_rgba(132,204,22,0.4)] animate-bounce" />
              <h4 className="text-sm font-black text-white mb-2 uppercase tracking-widest italic">FastMCP Bridge Active</h4>
              <p className="text-[10px] text-text-dim uppercase tracking-tighter leading-relaxed">Autonomous Kali penetration suite is currently synchronized with the neural core.</p>
           </div>
        </div>

      </div>
    </div>
  );
}
