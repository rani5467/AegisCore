import React, { useState, useCallback } from 'react';
import { Terminal, Shield, Search, AlertTriangle, List, ChevronRight, ChevronDown, CheckCircle2, Zap } from 'lucide-react';
import { linuxPeSuid, linuxPeKernel, linuxPeCron, linuxPeFull } from '../services/api';

const SCANS = [
  { id: 'suid', label: 'SUID/SGID Scan', icon: <Shield className="w-3 h-3" />, color: 'text-red-400 border-red-400/30 bg-red-400/10' },
  { id: 'kernel', label: 'Kernel Check', icon: <Terminal className="w-3 h-3" />, color: 'text-amber-400 border-amber-400/30 bg-amber-400/10' },
  { id: 'cron', label: 'Cron Inspection', icon: <AlertTriangle className="w-3 h-3" />, color: 'text-cyan-400 border-cyan-400/30 bg-cyan-400/10' },
  { id: 'full', label: 'Full Privesc Scan', icon: <Zap className="w-3 h-3" />, color: 'text-purple-400 border-purple-400/30 bg-purple-400/10' },
];

export default function LinuxPE({ backendOnline }: { backendOnline: boolean }) {
  const [targetIp, setTargetIp] = useState('127.0.0.1');
  const [activeScan, setActiveScan] = useState('suid');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<any>(null);
  const [output, setOutput] = useState('');

  const runScan = useCallback(async () => {
    setBusy(true);
    setOutput(`[~] Running ${activeScan} scan...`);
    setResult(null);
    try {
      let res;
      switch (activeScan) {
        case 'suid': res = await linuxPeSuid(); break;
        case 'kernel': res = await linuxPeKernel(); break;
        case 'cron': res = await linuxPeCron(); break;
        case 'full': res = await linuxPeFull(targetIp); break;
      }
      setResult(res);
      setOutput(`[+] ${activeScan} scan complete.`);
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [activeScan, targetIp]);

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      <div className="flex justify-between items-center mb-6">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">Linux Privilege Escalation</h2>
          <div className="flex items-center gap-2 text-xs text-text-dim">
            <Terminal className="w-3 h-3 text-red-400" />
            SUID, Kernel, Cron, Capabilities & GTFOBins
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        <div className="xl:col-span-3 space-y-4">
          <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-5 rounded-2xl shadow-xl">
            <h4 className="text-[10px] font-black text-white uppercase tracking-[0.2em] mb-4 flex items-center gap-2">
              <List className="w-3.5 h-3.5 text-red-400" /> Scan Types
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
            {activeScan === 'full' && (
              <div className="mt-3">
                <input className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono"
                  value={targetIp} onChange={e => setTargetIp(e.target.value)} placeholder="Target IP" />
              </div>
            )}
            <button onClick={runScan} disabled={busy || !backendOnline}
              className="w-full mt-3 py-2.5 bg-red-500/20 border border-red-500/30 rounded-xl text-[10px] font-bold text-red-300 hover:bg-red-500/30 uppercase tracking-widest">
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
