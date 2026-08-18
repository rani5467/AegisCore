import React, { useState, useCallback } from 'react';
import { Brain, Target, Crosshair, List, BarChart3, ChevronRight, ChevronDown, Shield, Zap, Cpu, AlertTriangle, CheckCircle2, Wrench, Search, FileText } from 'lucide-react';
import {
  decisionProfile, decisionRecommendations, decisionComplexity,
  decisionDetectTech, decisionOptimizeParams, decisionBuildChain,
  decisionProfileFromScan, decisionAvailableTypes,
} from '../services/api';

const TYPE_COLORS: Record<string, string> = {
  web_server: 'text-emerald-400 border-emerald-400/30 bg-emerald-400/10',
  api: 'text-blue-400 border-blue-400/30 bg-blue-400/10',
  database: 'text-purple-400 border-purple-400/30 bg-purple-400/10',
  linux_host: 'text-cyan-400 border-cyan-400/30 bg-cyan-400/10',
  windows_host: 'text-cyan-300 border-cyan-300/30 bg-cyan-300/10',
  network_device: 'text-amber-400 border-amber-400/30 bg-amber-400/10',
  mobile_app: 'text-pink-400 border-pink-400/30 bg-pink-400/10',
  cloud_service: 'text-sky-400 border-sky-400/30 bg-sky-400/10',
  container: 'text-indigo-400 border-indigo-400/30 bg-indigo-400/10',
  firmware: 'text-orange-400 border-orange-400/30 bg-orange-400/10',
  ctf_challenge: 'text-red-400 border-red-400/30 bg-red-400/10',
  unknown: 'text-slate-400 border-slate-600/30 bg-slate-700/10',
};

type ProTab = 'tech-detect' | 'param-opt' | 'attack-chain' | 'scan-profile';

export default function DecisionEngine({ backendOnline }: { backendOnline: boolean }) {
  const [goal, setGoal] = useState('');
  const [target, setTarget] = useState('');
  const [profile, setProfile] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const [output, setOutput] = useState('');
  const [expandedChain, setExpandedChain] = useState<number | null>(null);
  const [proTab, setProTab] = useState<ProTab>('tech-detect');

  const [techText, setTechText] = useState('');
  const [techResults, setTechResults] = useState<any[]>([]);

  const [optTool, setOptTool] = useState('nmap');
  const [optTargetType, setOptTargetType] = useState('default');
  const [optResult, setOptResult] = useState('');

  const [chainType, setChainType] = useState('web_server');
  const [chainData, setChainData] = useState<any[]>([]);

  const [scanText, setScanText] = useState('');
  const [scanResult, setScanResult] = useState<any>(null);

  const doProfile = useCallback(async () => {
    if (!goal) return;
    setBusy(true);
    setOutput(`[~] Profiling target: "${goal}"...`);
    try {
      const res = await decisionProfile(goal, target);
      setProfile(res);
      setOutput(`[+] Target profiled as: ${res?.target_type || 'unknown'}`);
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [goal, target]);

  const doTechDetect = useCallback(async () => {
    if (!techText) return;
    setBusy(true);
    try {
      const res = await decisionDetectTech(techText);
      setTechResults(res?.technologies || []);
      setOutput(`[+] Detected ${(res?.technologies || []).length} technologies`);
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [techText]);

  const doOptimize = useCallback(async () => {
    setBusy(true);
    try {
      const res = await decisionOptimizeParams(optTool, optTargetType);
      setOptResult(res?.optimized_params || '');
      setOutput(`[+] Optimized parameters for ${optTool} (${optTargetType})`);
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [optTool, optTargetType]);

  const doBuildChain = useCallback(async () => {
    setBusy(true);
    try {
      const res = await decisionBuildChain(chainType);
      setChainData(res?.chain || []);
      setOutput(`[+] Built attack chain for ${chainType} (${(res?.chain || []).length} steps)`);
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [chainType]);

  const doScanProfile = useCallback(async () => {
    if (!scanText) return;
    setBusy(true);
    try {
      const res = await decisionProfileFromScan(scanText, target);
      setScanResult(res?.profile || res);
      setOutput(`[+] Profiled from scan: ${res?.profile?.classified_type || 'unknown'}`);
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [scanText, target]);

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      <div className="flex justify-between items-center mb-6">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">AI Decision Engine</h2>
          <div className="flex items-center gap-2 text-xs text-text-dim">
            <Brain className="w-3 h-3 text-purple-400" />
            Intelligent Target Profiling & Attack Planning
          </div>
        </div>
        <div className={`px-3 py-1.5 rounded-lg border text-[10px] font-bold uppercase tracking-widest ${
          profile ? TYPE_COLORS[profile.target_type] || TYPE_COLORS.unknown : 'text-slate-600 border-slate-700 bg-slate-800/30'
        }`}>
          {profile ? profile.target_type?.replace(/_/g, ' ') : 'No Target'}
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        <div className="xl:col-span-3 space-y-4">
          <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-5 rounded-2xl shadow-xl">
            <h4 className="text-[10px] font-black text-white uppercase tracking-[0.2em] mb-4 flex items-center gap-2">
              <Target className="w-3.5 h-3.5 text-purple-400" /> Target Input
            </h4>
            <div className="space-y-3">
              <div>
                <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">Goal / Objective</label>
                <textarea className="w-full bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none transition-all font-mono text-xs h-20" value={goal} onChange={e => setGoal(e.target.value)} placeholder="e.g. Enumerate SQL database on internal server" />
              </div>
              <div>
                <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">Target (optional)</label>
                <input className="w-full bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none transition-all font-mono text-xs" value={target} onChange={e => setTarget(e.target.value)} placeholder="hostname, IP, or path" />
              </div>
              <button onClick={doProfile} disabled={busy || !backendOnline || !goal} className="w-full py-3 bg-purple-500/20 hover:bg-purple-500/30 text-purple-300 font-black rounded-xl text-xs uppercase tracking-[0.2em] transition-all border border-purple-500/30">
                {busy ? 'PROFILING...' : 'Profile Target'}
              </button>
            </div>
          </div>

          <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 p-4 rounded-2xl">
            <h4 className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-3 flex items-center gap-2"><Wrench className="w-3 h-3 text-amber-400" /> Pro Engine</h4>
            <div className="space-y-1">
              {([
                { id: 'tech-detect' as ProTab, label: 'Tech Detection', icon: <Search className="w-3 h-3" /> },
                { id: 'param-opt' as ProTab, label: 'Parameter Optimizer', icon: <Wrench className="w-3 h-3" /> },
                { id: 'attack-chain' as ProTab, label: 'Attack Chain Builder', icon: <Crosshair className="w-3 h-3" /> },
                { id: 'scan-profile' as ProTab, label: 'Profile from Scan', icon: <FileText className="w-3 h-3" /> },
              ]).map(t => (
                <button key={t.id} onClick={() => setProTab(t.id)} className={`w-full flex items-center gap-2 px-3 py-2 rounded-lg text-[10px] font-bold transition-all ${proTab === t.id ? 'bg-amber-500/20 text-amber-300 border border-amber-500/30' : 'text-slate-500 hover:text-white'}`}>
                  {t.icon} {t.label}
                </button>
              ))}
            </div>
          </div>

          {proTab === 'tech-detect' && (
            <div className="bg-panel/20 border border-slate-800/50 p-4 rounded-2xl">
              <h5 className="text-[10px] font-bold text-amber-400 uppercase tracking-widest mb-2">Scan Output / Headers</h5>
              <textarea className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono h-28" value={techText} onChange={e => setTechText(e.target.value)} placeholder="Paste scan output, HTTP headers, or banner text..." />
              <button onClick={doTechDetect} disabled={busy || !techText} className="w-full mt-2 py-2 bg-amber-500/20 border border-amber-500/30 rounded-xl text-xs font-bold text-amber-300 hover:bg-amber-500/30">Detect Technologies</button>
            </div>
          )}

          {proTab === 'param-opt' && (
            <div className="bg-panel/20 border border-slate-800/50 p-4 rounded-2xl">
              <h5 className="text-[10px] font-bold text-amber-400 uppercase tracking-widest mb-2">Tool Parameters</h5>
              <div className="space-y-2">
                <input className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono" value={optTool} onChange={e => setOptTool(e.target.value)} placeholder="Tool name (e.g. nmap)" />
                <select className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs" value={optTargetType} onChange={e => setOptTargetType(e.target.value)}>
                  <option value="default">Default</option>
                  <option value="web_server">Web Server</option>
                  <option value="api">API</option>
                  <option value="network">Network</option>
                  <option value="windows">Windows</option>
                  <option value="linux">Linux</option>
                  <option value="cloud">Cloud</option>
                  <option value="ctf">CTF</option>
                  <option value="stealth">Stealth</option>
                  <option value="quick">Quick</option>
                </select>
                <button onClick={doOptimize} disabled={busy} className="w-full py-2 bg-amber-500/20 border border-amber-500/30 rounded-xl text-xs font-bold text-amber-300 hover:bg-amber-500/30">Optimize</button>
              </div>
            </div>
          )}

          {proTab === 'attack-chain' && (
            <div className="bg-panel/20 border border-slate-800/50 p-4 rounded-2xl">
              <h5 className="text-[10px] font-bold text-amber-400 uppercase tracking-widest mb-2">Chain Target Type</h5>
              <select className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs" value={chainType} onChange={e => setChainType(e.target.value)}>
                <option value="web_server">Web Server</option>
                <option value="api">API Service</option>
                <option value="windows_host">Windows Host</option>
                <option value="linux_host">Linux Host</option>
                <option value="ctf_challenge">CTF Challenge</option>
                <option value="cloud_service">Cloud Service</option>
                <option value="container">Container / K8s</option>
              </select>
              <button onClick={doBuildChain} disabled={busy} className="w-full mt-2 py-2 bg-amber-500/20 border border-amber-500/30 rounded-xl text-xs font-bold text-amber-300 hover:bg-amber-500/30">Build Chain</button>
            </div>
          )}

          {proTab === 'scan-profile' && (
            <div className="bg-panel/20 border border-slate-800/50 p-4 rounded-2xl">
              <h5 className="text-[10px] font-bold text-amber-400 uppercase tracking-widest mb-2">Scan Output</h5>
              <textarea className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono h-28" value={scanText} onChange={e => setScanText(e.target.value)} placeholder="Paste nmap/whatweb/nikto output..." />
              <button onClick={doScanProfile} disabled={busy || !scanText} className="w-full mt-2 py-2 bg-amber-500/20 border border-amber-500/30 rounded-xl text-xs font-bold text-amber-300 hover:bg-amber-500/30">Build Profile</button>
            </div>
          )}
        </div>

        <div className="xl:col-span-9 flex flex-col space-y-4">
          <div className="bg-black/60 border border-slate-800/80 rounded-2xl flex-1 flex flex-col shadow-2xl overflow-hidden min-h-[400px]">
            <div className="p-4 border-b border-slate-800/50 bg-slate-900/40 flex justify-between items-center">
              <span className="text-[10px] font-black text-white uppercase tracking-widest flex items-center gap-2">
                <Brain className="w-3 h-3 text-purple-400" /> {proTab === 'tech-detect' ? 'Technology Detection' : proTab === 'param-opt' ? 'Parameter Optimizer' : proTab === 'attack-chain' ? 'Attack Chain' : 'Scan Profile'}
              </span>
              {output && <button onClick={() => { setProfile(null); setTechResults([]); setOptResult(''); setChainData([]); setScanResult(null); setOutput(''); }} className="text-[10px] font-bold text-slate-600 hover:text-white transition-all">CLEAR</button>}
            </div>

            <div className="flex-1 p-4 font-mono text-[11px] text-slate-300 overflow-y-auto custom-scrollbar">
              {proTab === 'tech-detect' && techResults.length > 0 && (
                <div className="space-y-2">
                  {techResults.map((t, i) => (
                    <div key={i} className="flex items-center gap-3 px-3 py-2 bg-slate-800/40 rounded-lg border border-slate-700/50">
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                      <span className="text-amber-300 font-bold">{t.name}</span>
                      <span className="text-slate-500 text-[9px] uppercase tracking-wider">{t.category}</span>
                    </div>
                  ))}
                </div>
              )}

              {proTab === 'param-opt' && optResult && (
                <div className="p-4 bg-ink/50 border border-amber-500/30 rounded-xl">
                  <h5 className="text-[10px] font-bold text-amber-400 uppercase tracking-widest mb-2">Optimized: {optTool} ({optTargetType})</h5>
                  <code className="text-sm text-emerald-300 break-all">{optResult}</code>
                </div>
              )}

              {proTab === 'attack-chain' && chainData.length > 0 && (
                <div className="space-y-3">
                  {chainData.map((step, i) => (
                    <div key={i} className="border border-slate-800/50 rounded-xl overflow-hidden">
                      <div className="flex items-center gap-2 px-4 py-2.5 bg-slate-800/30">
                        <span className="w-5 h-5 rounded-full bg-amber-500/20 border border-amber-500/30 flex items-center justify-center text-[8px] text-amber-400 font-black">{i + 1}</span>
                        <span className="text-[10px] font-bold uppercase tracking-widest text-amber-300">{step.phase}</span>
                        <span className="text-[9px] text-nexus-blue ml-2">{step.tool}</span>
                        <div className="ml-auto flex items-center gap-2">
                          <div className="w-16 h-1.5 bg-slate-700 rounded-full overflow-hidden">
                            <div className="h-full rounded-full" style={{ width: `${step.step_probability * 100}%`, background: step.step_probability > 0.8 ? '#22c55e' : step.step_probability > 0.5 ? '#f59e0b' : '#ef4444' }} />
                          </div>
                          <span className="text-[9px] text-slate-500">{Math.round(step.step_probability * 100)}%</span>
                        </div>
                      </div>
                      <div className="px-4 py-2 text-[10px] text-slate-400">
                        {step.description}
                        {step.depends_on?.length > 0 && (
                          <div className="mt-1 text-[9px] text-slate-600">Depends on: {step.depends_on.join(', ')}</div>
                        )}
                      </div>
                    </div>
                  ))}
                  <div className="p-3 bg-slate-800/40 rounded-xl text-[10px] text-slate-500">
                    Overall success probability: <span className="text-white font-bold">{Math.round(chainData[chainData.length - 1]?.cumulative_probability * 100)}%</span>
                  </div>
                </div>
              )}

              {proTab === 'scan-profile' && scanResult && (
                <div className="space-y-4">
                  <div className="flex items-center gap-2 p-3 bg-slate-800/40 rounded-xl">
                    <Target className="w-4 h-4 text-purple-400" />
                    <span className="text-[10px] text-slate-400">Classified as: </span>
                    <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${TYPE_COLORS[scanResult.classified_type] || TYPE_COLORS.unknown}`}>
                      {scanResult.classified_type?.replace(/_/g, ' ')}
                    </span>
                  </div>
                  {scanResult.detected_technologies?.length > 0 && (
                    <div>
                      <h5 className="text-[10px] font-bold text-amber-400 uppercase tracking-widest mb-2">Detected Technologies ({scanResult.technology_count})</h5>
                      <div className="flex flex-wrap gap-2">
                        {scanResult.detected_technologies.map((t: any, i: number) => (
                          <span key={i} className="px-2 py-1 bg-slate-800/60 border border-slate-700 rounded text-[9px] text-slate-300">{t.name} <span className="text-slate-600">({t.category})</span></span>
                        ))}
                      </div>
                    </div>
                  )}
                  {scanResult.type_scores && (
                    <div>
                      <h5 className="text-[10px] font-bold text-cyan-400 uppercase tracking-widest mb-2">Type Scores</h5>
                      <div className="space-y-1">
                        {Object.entries(scanResult.type_scores).sort(([,a]: any, [,b]: any) => b - a).map(([type, score]: [string, any]) => (
                          <div key={type} className="flex items-center gap-2">
                            <span className="text-[9px] text-slate-500 w-24">{type.replace(/_/g, ' ')}</span>
                            <div className="flex-1 h-1.5 bg-slate-700 rounded-full overflow-hidden">
                              <div className="h-full rounded-full bg-cyan-500/60" style={{ width: `${Math.min((score as number) * 20, 100)}%` }} />
                            </div>
                            <span className="text-[9px] text-slate-500 w-4 text-right">{score as number}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {!profile && techResults.length === 0 && !optResult && chainData.length === 0 && !scanResult && (
                <div className="flex flex-col items-center justify-center h-64 opacity-30 italic space-y-4">
                  <Brain className="w-12 h-12" />
                  <p className="tracking-[0.2em] uppercase font-black text-xs">Select a Pro Engine tool from the sidebar</p>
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
