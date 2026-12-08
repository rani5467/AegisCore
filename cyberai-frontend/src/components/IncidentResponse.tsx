import React, { useState, useEffect } from 'react';
import { Activity, RefreshCw, Terminal, History, Shield, Zap, Search, Cpu, FileText } from 'lucide-react';
import { getApiErrorMessage } from '../utils/apiError';
import {
  analyzeBlueLog,
  generateSuricataRule,
  getIncidentLogs,
  monitorBlueThreat,
} from '../services/api';

interface IncidentResponseProps {
  call?: (url: string, method?: string, body?: any) => Promise<any>;
  backendOnline?: boolean;
}

export default function IncidentResponse({ call, backendOnline }: IncidentResponseProps) {
  const [logs, setLogs] = useState('Awaiting system log query...');
  const [busy, setBusy] = useState(false);
  const [sampleLog, setSampleLog] = useState('');
  const [logAnalysis, setLogAnalysis] = useState<any>(null);
  const [suricataType, setSuricataType] = useState('sqli');
  const [suricataTarget, setSuricataTarget] = useState('any');
  const [suricataOut, setSuricataOut] = useState<any>(null);
  const [blueBusy, setBlueBusy] = useState(false);
  const [blueErr, setBlueErr] = useState<string | null>(null);

  const runLogTriage = async (useMonitor: boolean) => {
    const payload = sampleLog.trim();
    if (!payload) return;
    setBlueBusy(true);
    setBlueErr(null);
    try {
      const res = useMonitor
        ? await monitorBlueThreat(payload, call)
        : await analyzeBlueLog(payload, call);
      setLogAnalysis(res);
    } catch (e) {
      setBlueErr(getApiErrorMessage(e, 'Blue-team log triage failed'));
    } finally {
      setBlueBusy(false);
    }
  };

  const buildSuricata = async () => {
    setBlueBusy(true);
    setBlueErr(null);
    try {
      const res = await generateSuricataRule(suricataType, suricataTarget || 'any', call);
      setSuricataOut(res);
    } catch (e) {
      setBlueErr(getApiErrorMessage(e, 'Suricata rule generation failed'));
    } finally {
      setBlueBusy(false);
    }
  };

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

           {/* Log Analyzer & AI Monitor */}
           <div className="bg-panel/25 border border-slate-800/60 p-4 rounded-2xl space-y-3">
              <h4 className="text-[10px] font-black text-white uppercase tracking-[0.18em] flex items-center gap-1.5">
                <Search className="w-3.5 h-3.5 text-cyan-400" /> Log Analyzer &amp; Monitor
              </h4>
              <textarea
                aria-label="Log sample for triage"
                rows={3}
                value={sampleLog}
                onChange={(e) => setSampleLog(e.target.value)}
                placeholder="Paste suspicious log line (e.g. Failed password or SQLi probe with IP)..."
                className="w-full rounded-xl bg-black/50 border border-slate-800 p-2.5 text-[11px] font-mono text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/50 outline-none"
              />
              <div className="flex gap-2">
                <button
                  type="button"
                  disabled={!backendOnline || blueBusy || !sampleLog.trim()}
                  onClick={() => void runLogTriage(false)}
                  className="flex-1 py-1.5 px-2 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-200 border border-cyan-500/30 text-[10px] font-bold uppercase tracking-wider disabled:opacity-50"
                >
                  Analyze Log
                </button>
                <button
                  type="button"
                  disabled={!backendOnline || blueBusy || !sampleLog.trim()}
                  onClick={() => void runLogTriage(true)}
                  className="flex-1 py-1.5 px-2 rounded-lg bg-purple-500/15 hover:bg-purple-500/25 text-purple-200 border border-purple-500/30 text-[10px] font-bold uppercase tracking-wider disabled:opacity-50"
                >
                  AI Monitor
                </button>
              </div>
              {logAnalysis && (
                <pre className="p-2 rounded-lg bg-black/60 border border-slate-800 text-[10px] font-mono text-cyber-lime whitespace-pre-wrap max-h-32 overflow-y-auto">
                  {JSON.stringify(logAnalysis, null, 2)}
                </pre>
              )}
           </div>

           {/* Suricata Rule Generator */}
           <div className="bg-panel/25 border border-slate-800/60 p-4 rounded-2xl space-y-2.5">
              <h4 className="text-[10px] font-black text-white uppercase tracking-[0.18em] flex items-center gap-1.5">
                <Zap className="w-3.5 h-3.5 text-amber-400" /> Suricata Rule Forge
              </h4>
              <div className="flex gap-2">
                <select
                  aria-label="Suricata signature type"
                  value={suricataType}
                  onChange={(e) => setSuricataType(e.target.value)}
                  className="px-2 py-1.5 rounded-lg bg-black/50 border border-slate-800 text-[11px] font-mono text-slate-200"
                >
                  <option value="sqli">SQLi</option>
                  <option value="xss">XSS</option>
                  <option value="scan">Port Scan</option>
                  <option value="generic">Generic</option>
                </select>
                <input
                  type="text"
                  aria-label="Suricata target CIDR"
                  value={suricataTarget}
                  onChange={(e) => setSuricataTarget(e.target.value)}
                  placeholder="any"
                  className="flex-1 min-w-0 px-2 py-1.5 rounded-lg bg-black/50 border border-slate-800 text-[11px] font-mono text-slate-200"
                />
              </div>
              <button
                type="button"
                disabled={!backendOnline || blueBusy}
                onClick={() => void buildSuricata()}
                className="w-full py-1.5 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 text-amber-200 border border-amber-500/30 text-[10px] font-bold uppercase tracking-wider disabled:opacity-50"
              >
                Generate Suricata Rule
              </button>
              {blueErr && <div className="text-[10px] font-mono text-alert-red">{blueErr}</div>}
              {suricataOut && (
                <div className="p-2 rounded-lg bg-black/60 border border-slate-800 text-[10px] font-mono text-amber-200 break-all space-y-1">
                  <div>{suricataOut.rule}</div>
                </div>
              )}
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
