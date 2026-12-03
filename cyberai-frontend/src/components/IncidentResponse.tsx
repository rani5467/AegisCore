import React, { useState, useEffect } from 'react';
import { Activity, RefreshCw, Terminal, History, Shield, Zap, Search, Cpu, FileText } from 'lucide-react';
import { getApiErrorMessage } from '../utils/apiError';
import { getIncidentLogs } from '../services/api';

interface IncidentResponseProps {
  call?: (url: string, method?: string, body?: any) => Promise<any>;
  backendOnline?: boolean;
}

export default function IncidentResponse({ call, backendOnline }: IncidentResponseProps) {
  const [logs, setLogs] = useState('Awaiting system log query...');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    fetchLogs();
  }, [backendOnline]);

  const fetchLogs = async () => {
    if (!backendOnline) { setLogs('COMMUNICATION FAILURE: Direct system log access requires an active backend link.'); return; }
    setBusy(true);
    try {
      const res = await getIncidentLogs(call);
      setLogs(res?.logs || 'TRUNCATION: No recent system logs indexed or file access restricted.');
    } catch (e) {
      setLogs(`EXCEPTION: ${getApiErrorMessage(e, 'Failed to query system logs through backend')}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6 animate-in slide-in-from-right-4 duration-500">
      
      {/* HUD Header */}
      <div className="flex justify-between items-center mb-6">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">Incident Response</h2>
          <p className="text-sm text-text-dim flex items-center gap-2">
            <History className="w-3 h-3 text-nexus-blue" />
            Direct System Log Observation & Triage | 
            <span className={backendOnline ? 'text-cyber-lime font-bold' : 'text-alert-red font-bold'}>
              Forensics {backendOnline ? 'Enabled' : 'Offline'}
            </span>
          </p>
        </div>
        <button 
          onClick={fetchLogs}
          className="p-2.5 bg-panel/30 border border-slate-800 rounded-xl hover:bg-panel/50 text-slate-400 hover:text-white transition-all shadow-xl"
        >
          <RefreshCw className={`w-4 h-4 ${busy ? 'animate-spin' : ''}`} />
        </button>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-4 gap-6">
        
        {/* Telemetry Sidebar */}
        <div className="space-y-4">
           <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 p-6 rounded-2xl shadow-xl">
              <h4 className="text-[10px] font-black text-white uppercase tracking-[0.2em] mb-6 flex items-center gap-2">
                 <Shield className="w-3.5 h-3.5 text-nexus-blue" /> Agent Integrity
              </h4>
              <div className="space-y-4">
                 {[
                   { label: 'Evidence Collection', val: backendOnline ? 'Active' : 'Offline', color: backendOnline ? 'text-cyber-lime' : 'text-alert-red' },
                   { label: 'Log Aggregation', val: backendOnline ? 'Local MCP' : 'Disconnected', color: backendOnline ? 'text-white' : 'text-slate-500' },
                   { label: 'Anomaly Heuristics', val: backendOnline ? 'Enabled' : 'Disabled', color: backendOnline ? 'text-nexus-blue' : 'text-slate-500' }
                 ].map((t, i) => (
                   <div key={i} className="flex justify-between items-center text-[10px]">
                      <span className="text-slate-500 font-bold uppercase tracking-tighter">{t.label}</span>
                      <span className={`${t.color} font-black uppercase`}>{t.val}</span>
                   </div>
                 ))}
              </div>
           </div>

           <div className="bg-panel/10 border border-slate-800/40 p-5 rounded-2xl">
              <p className="text-[10px] text-text-dim leading-relaxed italic">
                 "Directly triaging /var/log/syslog for lateral movement indicators and service authentication failures."
              </p>
           </div>
        </div>

        {/* Evidence Console */}
        <div className="xl:col-span-3 flex flex-col">
          <div className="bg-black/60 border border-slate-800/80 rounded-2xl flex-1 flex flex-col shadow-2xl overflow-hidden relative min-h-[700px]">
             {/* CRT Scanline Overlay */}
             <div className="absolute inset-0 pointer-events-none opacity-[0.05] z-10" style={{ backgroundImage: 'linear-gradient(rgba(18, 16, 16, 0) 50%, rgba(0, 0, 0, 0.25) 50%), linear-gradient(90deg, rgba(255, 0, 0, 0.06), rgba(0, 255, 0, 0.02), rgba(0, 0, 255, 0.06))', backgroundSize: '100% 2px, 3px 100%' }}></div>
             
             <div className="p-4 border-b border-slate-800/50 bg-slate-900/40 flex justify-between items-center z-20">
                <div className="flex items-center gap-3">
                   <FileText className="w-3.5 h-3.5 text-nexus-blue" />
                   <span className="text-[10px] font-black text-white uppercase tracking-widest">Incident Evidence Log (syslog)</span>
                </div>
                <div className="text-[9px] font-bold text-slate-500 uppercase tracking-widest">Last Updated: {new Date().toLocaleTimeString()}</div>
             </div>

             <div className="flex-1 p-6 font-mono text-[11px] leading-relaxed text-slate-400 overflow-y-auto custom-scrollbar bg-black/40 z-0">
                {logs.split('\n').map((line, i) => (
                   <div key={i} className={line.includes('error') || line.includes('fail') ? 'text-alert-red font-bold' : line.includes('Accepted') ? 'text-cyber-lime font-bold' : ''}>
                      {line}
                   </div>
                ))}
             </div>
          </div>
        </div>

      </div>
    </div>
  );
}
