import React, { useState, useCallback } from 'react';
import { Shield, Search, List, FileText, ChevronRight, ChevronDown, CheckCircle2, Zap, AlertTriangle } from 'lucide-react';
import { windowsPeServices, windowsPeRegistry, windowsPeTokens, windowsPeChecklist } from '../services/api';

const SCANS = [
  { id: 'services', label: 'Service Enum', icon: <Shield className="w-3 h-3" />, color: 'text-blue-400 border-blue-400/30 bg-blue-400/10' },
  { id: 'registry', label: 'Registry Check', icon: <Search className="w-3 h-3" />, color: 'text-amber-400 border-amber-400/30 bg-amber-400/10' },
  { id: 'tokens', label: 'Token Check', icon: <AlertTriangle className="w-3 h-3" />, color: 'text-purple-400 border-purple-400/30 bg-purple-400/10' },
  { id: 'checklist', label: 'Full Checklist', icon: <FileText className="w-3 h-3" />, color: 'text-cyan-400 border-cyan-400/30 bg-cyan-400/10' },
];

export default function WindowsPE({ backendOnline }: { backendOnline: boolean }) {
  const [activeScan, setActiveScan] = useState('services');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<any>(null);
  const [output, setOutput] = useState('');
  const [expandedSection, setExpandedSection] = useState<string | null>(null);

  const runScan = useCallback(async () => {
    setBusy(true);
    setOutput(`[~] Running ${activeScan} scan...`);
    setResult(null);
    try {
      let res;
      switch (activeScan) {
        case 'services': res = await windowsPeServices(); break;
        case 'registry': res = await windowsPeRegistry(); break;
        case 'tokens': res = await windowsPeTokens(); break;
        case 'checklist': res = await windowsPeChecklist(); break;
      }
      setResult(res);
      setOutput(`[+] ${activeScan} scan complete.`);
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [activeScan]);

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      <div className="flex justify-between items-center mb-6">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">Windows Privilege Escalation</h2>
          <div className="flex items-center gap-2 text-xs text-text-dim">
            <Shield className="w-3 h-3 text-blue-400" />
            Service Misconfigs, Registry, Token Privileges & PowerUp
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        <div className="xl:col-span-3 space-y-4">
          <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-5 rounded-2xl shadow-xl">
            <h4 className="text-[10px] font-black text-white uppercase tracking-[0.2em] mb-4 flex items-center gap-2">
              <List className="w-3.5 h-3.5 text-blue-400" /> Scan Types
            </h4>
            <div className="space-y-2">
              {SCANS.map(s => (
                <button key={s.id} onClick={() => setActiveScan(s.id)}
                  className={`w-full text-left px-3 py-2.5 rounded-lg border text-[10px] font-bold transition-all ${
                    activeScan === s.id ? s.color : 'bg-ink/40 text-slate-400 border-slate-800 hover:text-white'
                  }`}>
                  <div className="flex items-center gap-2">
                    {s.icon}
                    <span className="uppercase tracking-widest">{s.label}</span>
                  </div>
                </button>
              ))}
            </div>
            <button onClick={runScan} disabled={busy || !backendOnline}
              className="w-full mt-3 py-2.5 bg-blue-500/20 border border-blue-500/30 rounded-xl text-[10px] font-bold text-blue-300 hover:bg-blue-500/30 uppercase tracking-widest">
              {busy ? 'SCANNING...' : 'Run Scan'}
            </button>
          </div>
        </div>

        <div className="xl:col-span-9 flex flex-col space-y-4">
          <div className="bg-black/60 border border-slate-800/80 rounded-2xl flex-1 flex flex-col shadow-2xl overflow-hidden min-h-[400px]">
            <div className="p-4 border-b border-slate-800/50 bg-slate-900/40 flex justify-between items-center">
              <span className="text-[10px] font-black text-white uppercase tracking-widest">Output</span>
              {output && <button onClick={() => { setResult(null); setOutput(''); }} className="text-[10px] font-bold text-slate-600 hover:text-white">CLEAR</button>}
            </div>
            <div className="flex-1 p-4 font-mono text-[11px] text-slate-300 overflow-y-auto custom-scrollbar">
              {!result ? (
                <div className="flex flex-col items-center justify-center h-64 opacity-30 italic space-y-4">
                  <Shield className="w-12 h-12" />
                  <p className="tracking-[0.2em] uppercase font-black text-xs">Run a privilege escalation scan</p>
                </div>
              ) : activeScan === 'checklist' ? (
                <div className="space-y-3">
                  {(result?.result?.checklist || result?.result || []).map((item: any, i: number) => (
                    <div key={i} className="p-3 bg-slate-800/40 rounded-xl border border-slate-700/50">
                      <div className="text-[10px] font-bold text-cyber-lime uppercase tracking-widest mb-1">{item.category || item.name || `Step ${i + 1}`}</div>
                      <p className="text-[11px] text-slate-400">{item.description || item.command || (typeof item === 'string' ? item : JSON.stringify(item))}</p>
                    </div>
                  ))}
                </div>
              ) : (
                <pre className="whitespace-pre-wrap"><code>{typeof result?.result === 'string' ? result.result : JSON.stringify(result, null, 2)}</code></pre>
              )}
            </div>
          </div>

          {output && (
            <div className="bg-black/40 border border-slate-800/50 p-3 rounded-xl max-h-24 overflow-y-auto">
              <pre className="text-[10px] text-slate-400"><code>{output}</code></pre>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
