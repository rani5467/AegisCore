import React, { useState, useEffect, useRef } from 'react';
import { Activity, Shield, AlertTriangle, Cpu, Terminal, Zap, Brain, Radio, Clock, BarChart3 } from 'lucide-react';

import BlacklistTable from './BlacklistTable';

export default function Siem({ call, onAsk }) {
  const [logs, setLogs] = useState([]);
  const [stats, setStats] = useState({ alerts_count: 0, scan_count: 0 });
  const logRef = useRef(null);

  useEffect(() => {
    const handler = (e) => {
      const ev = e.detail;
      const ts = new Date().toLocaleTimeString('en-GB', { hour12: false });
      let color = 'text-nexus-blue', tag = '[EVENT]', msg = JSON.stringify(ev.data);

      if (ev.type === 'alert') {
        color = 'text-alert-red font-black';
        tag = '[ALERT]';
        msg = `${ev.data.severity} — ${ev.data.source_ip} — ${ev.data.description}`;
      } else if (ev.type === 'scan_start') {
        color = 'text-nexus-blue';
        tag = '[SCAN]';
        msg = `${ev.data.tool} sequence initiated on ${ev.data.target}`;
      } else if (ev.type === 'scan_complete') {
        color = 'text-cyber-lime';
        tag = '[DONE]';
        msg = `${ev.data.tool} complete — ${ev.data.vulns || 0} vulnerabilities, ${ev.data.ports || 0} ports indexed.`;
      } else if (ev.type === 'exploit_run') {
        color = 'text-orange-400';
        tag = '[EXPL]';
        msg = `${ev.data.exploit} executed against ${ev.data.target}`;
      } else if (ev.type === 'quarantine') {
        color = ev.data.reasoning_type === 'ai' ? 'text-purple-400 font-bold' : 'text-yellow-400 font-bold';
        tag = ev.data.reasoning_type === 'ai' ? '[AI_DEFENSE]' : '[HEURISTIC]';
        msg = ev.data.output;
      } else if (ev.type === 'SPV_ALERT') {
        color = 'text-alert-red font-black animate-pulse';
        tag = '[SPV_VIOLATION]';
        msg = `${ev.data.reason} (Cmd: ${ev.data.command})`;
      }

      setLogs(prev => [...prev.slice(-150), { ts, color, tag, msg }]);
    };
    window.addEventListener('cyberai:ws', handler);
    return () => window.removeEventListener('cyberai:ws', handler);
  }, []);

  useEffect(() => {
    const load = async () => {
      try {
        const s = await call('/api/v1/dashboard/stats', 'GET');
        if (s) setStats(s);
      } catch {}
    };
    load();
    const t = setInterval(load, 30000);
    return () => clearInterval(t);
  }, [call]);

  useEffect(() => {
    if (logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight;
  }, [logs]);

  const analyzeLog = () => {
    const last = logs[logs.length - 1];
    if (last && onAsk) {
      onAsk(`Analyze this SIEM event: "${last.tag} ${last.msg}" — identify attack patterns, MITRE ATT&CK techniques, and propose automated remediation steps.`);
    }
  };

  return (
    <div className="space-y-6 animate-in slide-in-from-left-4 duration-500">
      
      {/* HUD Header */}
      <div className="flex justify-between items-center mb-6">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">Signal Core SIEM</h2>
          <p className="text-sm text-text-dim flex items-center gap-2">
            <Radio className="w-3 h-3 text-nexus-blue animate-pulse" />
            Live Distributed Monitoring & Event Sequencing | 
            <span className="text-cyber-lime font-bold">Sync: Nominal</span>
          </p>
        </div>
      </div>

      {/* Metrics Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4 mb-8">
        {[
          { label: 'Active Alerts', val: stats.alerts_count || 0, color: 'text-alert-red', border: 'border-alert-red/30', icon: <AlertTriangle className="w-4 h-4" /> },
          { label: 'Total Scans', val: stats.scan_count || 0, color: 'text-nexus-blue', border: 'border-nexus-blue/30', icon: <Cpu className="w-4 h-4" /> },
          { label: 'Threats Active', val: stats.threats_active || 0, color: 'text-orange-400', border: 'border-orange-500/30', icon: <Shield className="w-4 h-4" /> },
          { label: 'Hosts Monitored', val: stats.hosts_monitored || 0, color: 'text-white', border: 'border-slate-800', icon: <BarChart3 className="w-4 h-4" /> }
        ].map((m, i) => (
          <div key={i} className={`bg-panel/20 backdrop-blur-md border ${m.border} p-5 rounded-2xl flex flex-col items-center justify-center text-center shadow-xl`}>
             <div className={`${m.color} mb-3 opacity-60`}>{m.icon}</div>
             <div className={`text-3xl font-black mb-1 tracking-tighter ${m.color}`}>{m.val}</div>
             <div className="text-[10px] font-bold text-slate-500 uppercase tracking-widest">{m.label}</div>
          </div>
        ))}
      </div>

      <div className="grid grid-cols-1 gap-6 mb-8">
        <BlacklistTable call={call} />
      </div>

      {/* Main SIEM Panel */}
      <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 rounded-2xl flex flex-col shadow-2xl relative overflow-hidden h-[600px]">
         {/* CRT Overlays */}
         <div className="absolute inset-0 pointer-events-none opacity-[0.03] z-30" style={{ backgroundImage: 'linear-gradient(rgba(18, 16, 16, 0) 50%, rgba(0, 0, 0, 0.25) 50%), linear-gradient(90deg, rgba(255, 0, 0, 0.06), rgba(0, 255, 0, 0.02), rgba(0, 0, 255, 0.06))', backgroundSize: '100% 2px, 3px 100%' }}></div>
         
         <div className="p-4 border-b border-slate-800/50 bg-slate-900/40 flex justify-between items-center z-40">
            <div className="flex items-center gap-3">
               <Terminal className="w-3.5 h-3.5 text-nexus-blue" />
               <span className="text-[10px] font-black text-white uppercase tracking-widest">Signal Stream (WebSocket Live)</span>
            </div>
            <button 
               onClick={analyzeLog}
               disabled={logs.length === 0}
               className="px-4 py-1.5 bg-deep/50 hover:bg-deep border border-slate-800 rounded-lg text-[9px] font-black text-text-dim hover:text-white uppercase tracking-widest transition-all disabled:opacity-20 flex items-center gap-2"
            >
               <Brain className="w-3 h-3 text-nexus-blue" /> Analyze Signal
            </button>
         </div>

         <div className="flex-1 p-6 overflow-y-auto font-mono text-[11px] leading-relaxed custom-scrollbar bg-black/40" ref={logRef}>
            {logs.length === 0 && (
              <div className="h-full flex flex-col items-center justify-center opacity-30 italic space-y-4">
                 <Radio className="w-12 h-12 animate-pulse" />
                 <p className="text-center text-xs tracking-widest">AWAITING SYSTEM BROADCAST SIGNALS...</p>
              </div>
            )}
            {logs.map((l, i) => (
              <div key={i} className="flex gap-4 mb-2 hover:bg-white/5 p-1 rounded transition-colors group">
                <span className="text-slate-600 shrink-0 group-hover:text-slate-400">[{l.ts}]</span>
                <span className={`${l.color} shrink-0 opacity-80`}>{l.tag}</span>
                <span className="text-slate-300 break-all">{l.msg}</span>
              </div>
            ))}
         </div>
      </div>

    </div>
  );
}
