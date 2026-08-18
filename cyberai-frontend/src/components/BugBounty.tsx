import React, { useState, useCallback, useEffect } from 'react';
import { Target, List, Search, Shield, Globe, FileText, Zap, CheckCircle2, AlertCircle, ChevronRight, ChevronDown } from 'lucide-react';
import { bugBountyScan, bugBountyPhases } from '../services/api';

const PHASE_COLORS: Record<string, string> = {
  recon: 'text-cyan-400 border-cyan-400/30 bg-cyan-400/10',
  http: 'text-blue-400 border-blue-400/30 bg-blue-400/10',
  content: 'text-purple-400 border-purple-400/30 bg-purple-400/10',
  param: 'text-amber-400 border-amber-400/30 bg-amber-400/10',
  vuln: 'text-red-400 border-red-400/30 bg-red-400/10',
  osint: 'text-emerald-400 border-emerald-400/30 bg-emerald-400/10',
};

export default function BugBounty({ call, backendOnline }: { call: any; backendOnline: boolean }) {
  const [target, setTarget] = useState('');
  const [phases, setPhases] = useState<string[]>([]);
  const [allPhases, setAllPhases] = useState<any[]>([]);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<any>(null);
  const [output, setOutput] = useState('');
  const [expandedPhase, setExpandedPhase] = useState<string | null>(null);

  useEffect(() => {
    (async () => {
      try {
        const res = await bugBountyPhases();
        if (res?.phases) setAllPhases(res.phases);
      } catch {}
    })();
  }, []);

  const togglePhase = (name: string) => {
    setPhases(prev => prev.includes(name) ? prev.filter(p => p !== name) : [...prev, name]);
  };

  const doScan = useCallback(async () => {
    if (!target) return;
    setBusy(true);
    setOutput(`[~] Starting bug bounty scan against ${target}...`);
    try {
      const res = await bugBountyScan(target, phases.join(','));
      setResult(res);
      setOutput(`[+] Scan complete. ${Object.keys(res || {}).length} results received.`);
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [target, phases]);

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      <div className="flex justify-between items-center mb-6">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">Bug Bounty Pipeline</h2>
          <div className="flex items-center gap-2 text-xs text-text-dim">
            <Globe className="w-3 h-3 text-cyber-lime" />
            Automated 6-Phase Security Assessment
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        <div className="xl:col-span-3 space-y-4">
          <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-5 rounded-2xl shadow-xl">
            <h4 className="text-[10px] font-black text-white uppercase tracking-[0.2em] mb-4 flex items-center gap-2">
              <Target className="w-3.5 h-3.5 text-red-400" /> Target Configuration
            </h4>
            <div className="space-y-3">
              <div>
                <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">Target URL / Hostname</label>
                <input
                  className="w-full bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none transition-all font-mono text-xs"
                  value={target}
                  onChange={e => setTarget(e.target.value)}
                  placeholder="https://example.com"
                />
              </div>
              <button
                onClick={doScan}
                disabled={busy || !backendOnline || !target}
                className="w-full py-3 bg-red-500/20 hover:bg-red-500/30 text-red-300 font-black rounded-xl text-xs uppercase tracking-[0.2em] transition-all border border-red-500/30"
              >
                {busy ? 'SCANNING...' : 'Launch Full Scan'}
              </button>
            </div>
          </div>

          <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 p-4 rounded-2xl">
            <h4 className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-3 flex items-center gap-2">
              <List className="w-3 h-3" /> Phases
            </h4>
            <div className="space-y-2">
              {allPhases.map((p, i) => {
                const selected = phases.length === 0 || phases.includes(p.name);
                return (
                  <button
                    key={i}
                    onClick={() => togglePhase(p.name)}
                    className={`w-full text-left px-3 py-2 rounded-lg border text-[10px] font-bold transition-all ${
                      PHASE_COLORS[p.name] || 'text-slate-400 border-slate-700 bg-slate-800/30'
                    } ${selected ? 'opacity-100' : 'opacity-40'}`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="uppercase tracking-widest">{p.title}</span>
                      <span className="text-[8px]">{selected ? '✓' : ''}</span>
                    </div>
                    <div className="text-[8px] text-slate-500 mt-0.5 font-normal">{p.description}</div>
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        <div className="xl:col-span-9 flex flex-col space-y-4">
          <div className="bg-black/60 border border-slate-800/80 rounded-2xl flex-1 flex flex-col shadow-2xl overflow-hidden min-h-[400px]">
            <div className="p-4 border-b border-slate-800/50 bg-slate-900/40 flex justify-between items-center">
              <span className="text-[10px] font-black text-white uppercase tracking-widest flex items-center gap-2">
                <Search className="w-3 h-3 text-cyber-lime" /> Scan Results
              </span>
              {output && (
                <button onClick={() => { setResult(null); setOutput(''); }} className="text-[10px] font-bold text-slate-600 hover:text-white transition-all">CLEAR</button>
              )}
            </div>

            <div className="flex-1 p-4 font-mono text-[11px] text-slate-300 overflow-y-auto custom-scrollbar">
              {!result ? (
                <div className="flex flex-col items-center justify-center h-64 opacity-30 italic space-y-4">
                  <Target className="w-12 h-12" />
                  <p className="tracking-[0.2em] uppercase font-black text-xs">Set target and launch scan</p>
                </div>
              ) : (
                <div className="space-y-4">
                  {Object.entries(result).map(([phaseName, phaseData]: [string, any]) => (
                    <div key={phaseName} className="border border-slate-800/50 rounded-xl overflow-hidden">
                      <div
                        onClick={() => setExpandedPhase(expandedPhase === phaseName ? null : phaseName)}
                        className="flex items-center gap-2 px-4 py-3 bg-slate-800/30 hover:bg-slate-800/50 cursor-pointer transition-all"
                      >
                        {expandedPhase === phaseName ? <ChevronDown className="w-3 h-3 text-nexus-blue" /> : <ChevronRight className="w-3 h-3 text-slate-600" />}
                        <span className="text-[10px] font-black uppercase tracking-widest text-cyber-lime">{phaseName}</span>
                      </div>
                      {expandedPhase === phaseName && (
                        <div className="p-4 space-y-2 text-[10px]">
                          {typeof phaseData === 'string' ? (
                            <pre className="whitespace-pre-wrap text-slate-400"><code>{phaseData}</code></pre>
                          ) : (
                            Object.entries(phaseData).map(([k, v]: [string, any]) => (
                              <div key={k} className="flex gap-2">
                                <span className="text-nexus-blue shrink-0">{k}:</span>
                                <span className="text-slate-400">{typeof v === 'object' ? JSON.stringify(v) : String(v)}</span>
                              </div>
                            ))
                          )}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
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
