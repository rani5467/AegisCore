import React, { useState, useCallback, useEffect } from 'react';
import { Cloud, Shield, Search, List, CheckCircle2, AlertCircle, XCircle, Zap } from 'lucide-react';
import { cloudAudit, cloudListTools, cloudCheckTool, cloudDetectProvider } from '../services/api';

const PROVIDER_ICONS: Record<string, string> = {
  aws: '☁️', azure: '🔷', gcp: '🟢', digitalocean: '🔵', kubernetes: '⎈',
};

export default function CloudSecurity({ backendOnline }: { backendOnline: boolean }) {
  const [tools, setTools] = useState<Record<string, any>>({});
  const [target, setTarget] = useState('');
  const [selectedTool, setSelectedTool] = useState('');
  const [flags, setFlags] = useState('');
  const [busy, setBusy] = useState(false);
  const [output, setOutput] = useState('');
  const [providerResult, setProviderResult] = useState<string | null>(null);
  const [toolStatus, setToolStatus] = useState<Record<string, boolean>>({});

  useEffect(() => {
    (async () => {
      try {
        const res = await cloudListTools();
        if (res?.tools) setTools(res.tools);
      } catch {}
    })();
  }, []);

  const doAudit = useCallback(async () => {
    if (!selectedTool) return;
    setBusy(true);
    setOutput(`[~] Running ${selectedTool} against ${target || 'default target'}...`);
    try {
      const res = await cloudAudit(selectedTool, target, flags);
      setOutput(typeof res?.result === 'string' ? res.result : JSON.stringify(res?.result || res, null, 2));
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [selectedTool, target, flags]);

  const doDetectProvider = useCallback(async () => {
    if (!target) return;
    try {
      const res = await cloudDetectProvider(target);
      setProviderResult(res?.provider || 'unknown');
    } catch { setProviderResult('error'); }
  }, [target]);

  const doCheckTool = useCallback(async (toolName: string) => {
    try {
      const res = await cloudCheckTool(toolName);
      setToolStatus(prev => ({ ...prev, [toolName]: res?.installed || false }));
    } catch {}
  }, []);

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      <div className="flex justify-between items-center mb-6">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">Cloud Security Suite</h2>
          <div className="flex items-center gap-2 text-xs text-text-dim">
            <Cloud className="w-3 h-3 text-sky-400" />
            Multi-Provider Security Auditing & Assessment
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        <div className="xl:col-span-3 space-y-4">
          <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-5 rounded-2xl shadow-xl">
            <h4 className="text-[10px] font-black text-white uppercase tracking-[0.2em] mb-4 flex items-center gap-2">
              <Shield className="w-3.5 h-3.5 text-sky-400" /> Cloud Tools
            </h4>
            <div className="space-y-2">
              {Object.entries(tools).map(([name, info]: [string, any]) => (
                <button
                  key={name}
                  onClick={() => { setSelectedTool(name); doCheckTool(name); }}
                  className={`w-full text-left px-3 py-2 rounded-lg border text-[10px] font-bold transition-all ${
                    selectedTool === name
                      ? 'bg-sky-400/20 text-white border-sky-400/40'
                      : 'bg-ink/40 text-slate-400 border-slate-800 hover:text-white'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="uppercase tracking-widest">{name}</span>
                    {toolStatus[name] !== undefined && (
                      toolStatus[name]
                        ? <CheckCircle2 className="w-3 h-3 text-cyber-lime" />
                        : <XCircle className="w-3 h-3 text-slate-600" />
                    )}
                  </div>
                  <div className="text-[8px] text-slate-500 mt-0.5 font-normal truncate">{info.description}</div>
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="xl:col-span-9 flex flex-col space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 p-4 rounded-2xl">
              <h4 className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-3 flex items-center gap-2">
                <Zap className="w-3 h-3" /> Run Audit
              </h4>
              <div className="space-y-2">
                <input className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono" placeholder="Target (URL, ARN, config dir)" value={target} onChange={e => setTarget(e.target.value)} />
                <input className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono" placeholder="Extra flags (optional)" value={flags} onChange={e => setFlags(e.target.value)} />
                <button onClick={doAudit} disabled={busy || !backendOnline || !selectedTool}
                  className="w-full py-2.5 bg-sky-400/20 border border-sky-400/30 rounded-xl text-[10px] font-bold text-sky-300 hover:bg-sky-400/30 uppercase tracking-widest">
                  {busy ? 'RUNNING...' : `Run ${selectedTool || 'Tool'}`}
                </button>
              </div>
            </div>

            <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 p-4 rounded-2xl">
              <h4 className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-3 flex items-center gap-2">
                <Search className="w-3 h-3" /> Provider Detection
              </h4>
              <div className="space-y-2">
                <input className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono" placeholder="URL or hostname" value={target} onChange={e => setTarget(e.target.value)} />
                <button onClick={doDetectProvider} disabled={!target}
                  className="w-full py-2.5 bg-emerald-400/20 border border-emerald-400/30 rounded-xl text-[10px] font-bold text-emerald-300 hover:bg-emerald-400/30 uppercase tracking-widest">
                  Detect Provider
                </button>
                {providerResult && (
                  <div className="flex items-center gap-2 px-3 py-2 bg-slate-800/40 rounded-lg">
                    <span className="text-lg">{PROVIDER_ICONS[providerResult] || '❓'}</span>
                    <span className="text-[11px] font-bold text-white uppercase">{providerResult}</span>
                  </div>
                )}
              </div>
            </div>
          </div>

          <div className="bg-black/60 border border-slate-800/80 rounded-2xl flex-1 flex flex-col shadow-2xl overflow-hidden min-h-[300px]">
            <div className="p-4 border-b border-slate-800/50 bg-slate-900/40 flex justify-between items-center">
              <span className="text-[10px] font-black text-white uppercase tracking-widest">Output</span>
              {output && <button onClick={() => setOutput('')} className="text-[10px] font-bold text-slate-600 hover:text-white">CLEAR</button>}
            </div>
            <div className="flex-1 p-4 font-mono text-[11px] text-slate-300 overflow-y-auto custom-scrollbar">
              {!output ? (
                <div className="flex flex-col items-center justify-center h-48 opacity-30 italic space-y-4">
                  <Cloud className="w-12 h-12" />
                  <p className="tracking-[0.2em] uppercase font-black text-xs">Select a tool and run audit</p>
                </div>
              ) : (
                <pre className="whitespace-pre-wrap"><code>{output}</code></pre>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
