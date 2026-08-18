import React, { useState, useCallback } from 'react';
import { Shield, Terminal, Server, Search, AlertTriangle, Activity, Container, Layers, Copy, Check } from 'lucide-react';
import { containerEnum, containerEscapeCheck, containerK8sAudit, containerEscapeTechniques, containerTools } from '../services/api';

export default function ContainerSecurity({ backendOnline }: { backendOnline: boolean }) {
  const [targetContext, setTargetContext] = useState('');
  const [output, setOutput] = useState('');
  const [loading, setLoading] = useState(false);
  const [activeMode, setActiveMode] = useState<'enum' | 'escape' | 'k8s'>('enum');
  const [tools, setTools] = useState<Record<string, any>>({});
  const [techniques, setTechniques] = useState<any[]>([]);
  const [showTools, setShowTools] = useState(false);
  const [showTechniques, setShowTechniques] = useState(false);

  const handleEnum = useCallback(async () => {
    if (!backendOnline) return;
    setLoading(true);
    setOutput('');
    try {
      const r = await containerEnum(targetContext);
      setOutput(r?.result || JSON.stringify(r, null, 2));
    } catch (e: any) { setOutput('Error: ' + e.message); }
    setLoading(false);
  }, [backendOnline, targetContext]);

  const handleEscapeCheck = useCallback(async () => {
    if (!backendOnline) return;
    setLoading(true);
    setOutput('');
    try {
      const r = await containerEscapeCheck();
      setOutput(r?.result || JSON.stringify(r, null, 2));
    } catch (e: any) { setOutput('Error: ' + e.message); }
    setLoading(false);
  }, [backendOnline]);

  const handleK8sAudit = useCallback(async () => {
    if (!backendOnline) return;
    setLoading(true);
    setOutput('');
    try {
      const r = await containerK8sAudit();
      setOutput(r?.result || JSON.stringify(r, null, 2));
    } catch (e: any) { setOutput('Error: ' + e.message); }
    setLoading(false);
  }, [backendOnline]);

  const loadTools = useCallback(async () => {
    if (!backendOnline) return;
    try {
      const r = await containerTools();
      if (r?.tools) setTools(r.tools);
    } catch {}
    setShowTools(!showTools);
  }, [backendOnline, showTools]);

  const loadTechniques = useCallback(async () => {
    if (!backendOnline) return;
    try {
      const r = await containerEscapeTechniques();
      if (r?.techniques) setTechniques(r.techniques);
    } catch {}
    setShowTechniques(!showTechniques);
  }, [backendOnline, showTechniques]);

  const runMode = () => {
    if (activeMode === 'enum') handleEnum();
    else if (activeMode === 'escape') handleEscapeCheck();
    else handleK8sAudit();
  };

  return (
    <div className="flex h-full bg-deep text-white font-mono text-xs">
      <div className="w-80 border-r border-slate-800/50 p-4 space-y-4 overflow-y-auto flex-shrink-0">
        <h2 className="text-sm font-bold tracking-wider flex items-center gap-2"><Container className="w-4 h-4 text-cyan-400" />Container / K8s</h2>

        <div className="flex gap-1 bg-ink rounded-lg p-1 border border-slate-800">
          {(['enum', 'escape', 'k8s'] as const).map(mode => (
            <button key={mode} onClick={() => setActiveMode(mode)} className={`flex-1 px-3 py-2 rounded text-[10px] font-bold uppercase tracking-wider transition ${activeMode === mode ? 'bg-cyan-600 text-white' : 'text-slate-500 hover:text-white'}`}>
              {mode === 'enum' ? 'Enum' : mode === 'escape' ? 'Escape' : 'K8s Audit'}
            </button>
          ))}
        </div>

        {activeMode === 'enum' && (
          <div className="space-y-2">
            <label className="text-[10px] text-slate-500 uppercase tracking-widest">Target Context</label>
            <input className="w-full bg-ink border border-slate-700 rounded px-3 py-2 text-white text-xs" value={targetContext} onChange={e => setTargetContext(e.target.value)} placeholder="namespace, cluster, or leave empty" />
          </div>
        )}

        <button onClick={runMode} disabled={loading || !backendOnline} className="w-full flex items-center justify-center gap-2 px-4 py-3 bg-cyan-600 hover:bg-cyan-500 disabled:opacity-40 rounded text-xs font-bold transition">
          <Activity className="w-3 h-3" />{loading ? 'Running...' : `Run ${activeMode === 'enum' ? 'Container Enum' : activeMode === 'escape' ? 'Escape Check' : 'K8s Audit'}`}
        </button>

        <div className="space-y-1">
          <button onClick={loadTools} className="w-full flex items-center gap-2 px-3 py-2 hover:bg-slate-800/50 rounded text-left">
            <Layers className="w-3 h-3 text-sky-400" />
            <span className="text-[11px]">{showTools ? 'Hide' : 'Show'} Container Tools</span>
          </button>
          {showTools && Object.entries(tools).map(([k, v]: [string, any]) => (
            <div key={k} className="flex items-center gap-2 px-4 py-1">
              <div className={`w-1.5 h-1.5 rounded-full ${v.available ? 'bg-green-400' : 'bg-red-400'}`} />
              <span className="text-[10px] text-slate-400">{k}</span>
            </div>
          ))}
        </div>

        <div className="space-y-1">
          <button onClick={loadTechniques} className="w-full flex items-center gap-2 px-3 py-2 hover:bg-slate-800/50 rounded text-left">
            <AlertTriangle className="w-3 h-3 text-amber-400" />
            <span className="text-[11px]">{showTechniques ? 'Hide' : 'Show'} Escape Techniques</span>
          </button>
          {showTechniques && techniques.map((t: any, i: number) => (
            <div key={i} className="px-4 py-2 border border-slate-800 rounded">
              <div className="text-[11px] text-cyan-400">{t.name}</div>
              <div className="text-[10px] text-slate-500 mt-1">{t.description}</div>
            </div>
          ))}
        </div>
      </div>

      <div className="flex-1 p-4 overflow-y-auto">
        <div className="flex items-center gap-2 mb-3">
          <Terminal className="w-4 h-4 text-slate-500" />
          <span className="text-[10px] text-slate-500 uppercase tracking-widest">Output</span>
          {output && <button onClick={() => setOutput('')} className="ml-auto text-[10px] text-slate-600 hover:text-white transition">Clear</button>}
        </div>
        <pre className="bg-ink border border-slate-800 rounded-lg p-4 text-[11px] text-slate-300 overflow-auto whitespace-pre-wrap max-h-full">{output || 'Select a mode and run...'}</pre>
      </div>
    </div>
  );
}
