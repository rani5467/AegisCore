import React, { useState, useEffect, useRef } from 'react';
import { Brain, Cpu, Database, Zap, ShieldCheck, Activity, Globe, Terminal, History, Activity as Pulse } from 'lucide-react';

export default function AILearning({ call }) {
  const [logs, setLogs] = useState([]);
  const [cves, setCves] = useState([]);
  const [stats, setStats] = useState(null);
  const [loadAttempts, setLoadAttempts] = useState(0);
  const logRef = useRef(null);

  useEffect(() => {
    if (!call) return;
    let mounted = true;
    const loadStats = async () => {
      try {
        const s = await call('/api/v1/dashboard/stats', 'GET');
        if (s && mounted) setStats(s);
      } catch {}
    };
    const delay = setTimeout(() => {
      loadStats();
      setLoadAttempts(1);
    }, 2000);
    const t = setInterval(loadStats, 20000);
    return () => { mounted = false; clearTimeout(delay); clearInterval(t); };
  }, [call]);

  useEffect(() => {
    if (loadAttempts === 1 && !stats && call) {
      const retry = setTimeout(async () => {
        try {
          const s = await call('/api/v1/dashboard/stats', 'GET');
          if (s) setStats(s);
        } catch {}
      }, 4000);
      return () => clearTimeout(retry);
    }
  }, [loadAttempts, stats, call]);

  useEffect(() => {
    if (!call) return;
    const loadCves = async () => {
      try {
        const r = await call('/api/v1/threat/cve-feed?limit=6', 'GET');
        if (r?.cves) setCves(r.cves);
      } catch {}
    };
    const delay = setTimeout(loadCves, 2500);
    return () => clearTimeout(delay);
  }, [call]);

  useEffect(() => {
    if (!call) return;
    const loadLog = async () => {
      try {
        const r = await call('/api/v1/ai/learning-log', 'GET');
        if (r?.log) {
          const ts = new Date().toLocaleTimeString('en-GB', { hour12: false });
          setLogs(r.log.map(entry => ({ ts, color: 'text-purple-400', tag: '[AI LEARNING]', msg: entry })));
        }
      } catch {}
    };
    const delay = setTimeout(loadLog, 3000);
    const t = setInterval(loadLog, 30000);
    return () => { clearTimeout(delay); clearInterval(t); };
  }, [call]);

  useEffect(() => {
    const handler = (e) => {
      const ev = e.detail;
      const ts = new Date().toLocaleTimeString('en-GB', { hour12: false });
      
      // Filter out high-volume terminal output to prevent lag
      if (ev.type === 'nexus_update' && ev.data?.event === 'step_output') {
        return;
      }

      setLogs(prev => [...prev.slice(-40), { ts, color: 'text-nexus-blue', tag: `[${ev.type.toUpperCase()}]`, msg: JSON.stringify(ev.data) }]);
    };

    window.addEventListener('cyberai:ws', handler);
    return () => window.removeEventListener('cyberai:ws', handler);
  }, []);

  useEffect(() => {
    if (logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight;
  }, [logs]);

  const backendConnected = stats !== null;

  return (
    <div className="space-y-6 animate-in slide-in-from-right-4 duration-500">
      
      {/* HUD Header */}
      <div className="flex justify-between items-center mb-6">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">Neural Intelligence Hub</h2>
          <p className="text-sm text-text-dim flex items-center gap-2">
            <Brain className="w-3 h-3 text-purple-400 animate-pulse" />
            Autonomous Threat Ingestion & Knowledge Propagation | 
            <span className="text-cyber-lime font-bold">MODE: MISSION_AWARE</span>
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* Learning Sources Panel */}
        <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-6 rounded-2xl shadow-xl flex flex-col relative overflow-hidden">
          <div className="absolute top-0 right-0 p-3 opacity-5"><Globe className="w-12 h-12" /></div>
          <h4 className="text-[10px] font-black text-white uppercase tracking-[0.2em] mb-6 flex items-center gap-2">
             <Database className="w-3.5 h-3.5 text-nexus-blue" /> Knowledge Ingestion
          </h4>
          <div className="space-y-6 flex-1">
             {[
               { name: 'NVD Vulnerability Feed', connected: cves.length > 0, info: 'CVSS/CPE Analysis' },
               { name: 'Local MCP Interface', connected: backendConnected, info: 'Tool execution logs' },
               { name: 'Neural Memory Core', connected: backendConnected && stats?.ai_models, info: 'Model state syncing' },
               { name: 'Temporal Cache', connected: stats?.redis_available, info: 'Fast IO propagation' },
             ].map((s, i) => (
               <div key={i} className="group">
                  <div className="flex justify-between items-end mb-2 px-1">
                     <div>
                        <span className="text-xs font-black text-white block uppercase tracking-tighter">{s.name}</span>
                        <span className="text-[9px] text-slate-500 font-bold uppercase tracking-widest">{s.info}</span>
                     </div>
                     <span className={`text-[10px] font-black tracking-widest ${s.connected ? 'text-cyber-lime' : 'text-orange-400'}`}>
                        {s.connected ? 'LINKED' : 'SYNCING'}
                     </span>
                  </div>
                  <div className="h-1.5 w-full bg-black/40 rounded-full overflow-hidden border border-slate-900 shadow-inner">
                     <div className={`h-full transition-all duration-[2000ms] ${s.connected ? 'bg-gradient-to-r from-nexus-blue to-cyber-lime w-full shadow-[0_0_8px_rgba(132,204,22,0.3)]' : 'bg-orange-500 w-1/4 animate-pulse'}`} />
                  </div>
               </div>
             ))}
          </div>
        </div>

        {/* Live Threat Triage Panel */}
        <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-6 rounded-2xl shadow-xl relative overflow-hidden">
           <div className="absolute top-0 right-0 p-3 opacity-5"><Zap className="w-12 h-12" /></div>
           <h4 className="text-[10px] font-black text-white uppercase tracking-[0.2em] mb-6 flex items-center gap-2">
              <ShieldCheck className="w-3.5 h-3.5 text-alert-red" /> Global Intel Propagation
           </h4>
           <div className="space-y-3">
              {cves.length === 0 ? (
                <div className="py-20 flex flex-col items-center justify-center opacity-20 italic text-xs uppercase tracking-widest">Awaiting Live NVD Broadcast...</div>
              ) : cves.map(c => (
                <div key={c.id} className="p-3 bg-deep/40 border border-slate-800/40 rounded-xl hover:bg-slate-900 hover:border-nexus-blue/30 transition-all group cursor-help">
                   <div className="flex justify-between items-center mb-1">
                      <span className="text-[11px] font-black text-nexus-blue group-hover:text-white transition-colors tracking-tighter">{c.id}</span>
                      <span className={`text-[10px] font-black px-2 py-0.5 rounded ${parseFloat(c.cvss) >= 9 ? 'bg-alert-red/20 text-alert-red' : 'bg-orange-500/20 text-orange-500'}`}>CVSS {c.cvss || 'N/A'}</span>
                   </div>
                   <div className="text-[10px] text-text-dim leading-relaxed italic">{c.description || 'Decompressing CVE artifacts...'}</div>
                </div>
              ))}
           </div>
        </div>

        {/* Neural Experience Stats */}
        <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-6 rounded-2xl shadow-xl relative overflow-hidden">
           <div className="absolute top-0 right-0 p-3 opacity-5"><History className="w-12 h-12" /></div>
           <h4 className="text-[10px] font-black text-white uppercase tracking-[0.2em] mb-6 flex items-center gap-2">
              <Activity className="w-3.5 h-3.5 text-cyber-lime" /> Cognitive Metrics
           </h4>
           <div className="space-y-4">
              {[
                { label: 'Threat Indicators Ingested', val: stats?.cve_analyzed || 0, color: 'text-alert-red' },
                { label: 'Autonomous Sequences', val: stats?.scan_count || 0, color: 'text-orange-500' },
                { label: 'Platform Mitigations', val: stats?.attacks_blocked || 0, color: 'text-nexus-blue' }
              ].map((s, i) => (
                <div key={i} className="flex justify-between items-center p-4 bg-deep/40 border border-slate-800/40 rounded-xl hover:bg-white/5 transition-all">
                   <span className="text-[10px] font-black text-slate-500 uppercase tracking-widest">{s.label}</span>
                   <span className={`${s.color} text-2xl font-black tabular-nums tracking-tighter drop-shadow-sm`}>{s.val}</span>
                </div>
              ))}
              <div className="pt-4 border-t border-slate-800/50 mt-2">
                 <div className="flex justify-between items-center text-[10px]">
                    <span className="text-slate-500 font-black uppercase tracking-widest">Cognitive State</span>
                    <span className="text-cyber-lime font-black uppercase tracking-widest bg-cyber-lime/10 px-2 py-0.5 rounded shadow-[0_0_8px_rgba(132,204,22,0.2)] animate-pulse">OPTIMIZED</span>
                 </div>
              </div>
           </div>
        </div>
      </div>

      {/* Neural Auto-Learning Console */}
      <div className="bg-black/40 border border-slate-800/80 rounded-3xl flex flex-col shadow-2xl relative overflow-hidden h-[450px]">
         <div className="absolute inset-0 pointer-events-none opacity-[0.03] z-10" style={{ backgroundImage: 'linear-gradient(rgba(18, 16, 16, 0) 50%, rgba(0, 0, 0, 0.25) 50%), linear-gradient(90deg, rgba(255, 0, 0, 0.06), rgba(0, 255, 0, 0.02), rgba(0, 0, 255, 0.06))', backgroundSize: '100% 2px, 3px 100%' }}></div>
         
         <div className="p-5 border-b border-slate-800/50 bg-slate-900/40 flex justify-between items-center z-20">
            <div className="flex items-center gap-3">
               <Terminal className="w-3.5 h-3.5 text-purple-400" />
               <span className="text-xs font-black text-white uppercase tracking-[0.2em]">Neural Auto-Learning Log</span>
            </div>
            <div className="flex items-center gap-3">
               <Pulse className="w-3.5 h-3.5 text-cyber-lime animate-pulse" />
               <span className="text-[10px] font-black text-cyber-lime uppercase tracking-widest">Syncing Intelligence Stream</span>
            </div>
         </div>

         <div className="flex-1 p-8 overflow-y-auto font-mono text-[11px] leading-relaxed custom-scrollbar bg-black/40 z-0" ref={logRef}>
            {logs.length === 0 && (
              <div className="h-full flex flex-col items-center justify-center opacity-20 italic space-y-4">
                 <Brain className="w-16 h-16" />
                 <p className="text-center text-xs tracking-[0.4em] uppercase font-black">Initializing Sovereign Perception Layer...</p>
              </div>
            )}
            {logs.map((l, i) => (
              <div key={i} className="flex gap-4 mb-2 hover:bg-white/5 px-2 py-1 rounded-lg transition-all border border-transparent hover:border-slate-800/50 group">
                <span className="text-slate-600 shrink-0 font-bold group-hover:text-slate-400 transition-colors">[{l.ts}]</span>
                <span className={`${l.color} shrink-0 font-black uppercase tracking-tighter opacity-80 decoration-purple-500/30 group-hover:opacity-100 transition-all`}>{l.tag}</span>
                <span className="text-slate-400 break-words group-hover:text-white transition-colors italic leading-relaxed">{l.msg}</span>
              </div>
            ))}
         </div>
      </div>
    </div>
  );
}
