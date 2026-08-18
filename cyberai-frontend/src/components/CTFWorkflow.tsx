import React, { useState, useCallback, useEffect } from 'react';
import { Flag, List, BookOpen, Lightbulb, Search, Play, ChevronRight, ChevronDown, CheckCircle2, AlertCircle, Zap } from 'lucide-react';
import { ctfListCategories, ctfGetCategory, ctfGetHint, ctfRunWorkflow, ctfDetectCategory } from '../services/api';

const CATEGORY_ICONS: Record<string, string> = {
  web: '🌐', pwn: '💥', rev: '🔧', crypto: '🔐',
  forensics: '🔍', misc: '📦', osint: '🕵️',
};

export default function CTFWorkflow({ backendOnline }: { backendOnline: boolean }) {
  const [categories, setCategories] = useState<Record<string, string>>({});
  const [selectedCat, setSelectedCat] = useState<string | null>(null);
  const [catInfo, setCatInfo] = useState<any>(null);
  const [hint, setHint] = useState('');
  const [hintStep, setHintStep] = useState(0);
  const [goal, setGoal] = useState('');
  const [target, setTarget] = useState('');
  const [result, setResult] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const [output, setOutput] = useState('');
  const [activeView, setActiveView] = useState<'browse' | 'workflow'>('browse');

  useEffect(() => {
    (async () => {
      try {
        const res = await ctfListCategories();
        if (res?.categories) setCategories(res.categories);
      } catch {}
    })();
  }, []);

  const selectCategory = useCallback(async (cat: string) => {
    setSelectedCat(cat);
    setHintStep(0);
    setHint('');
    try {
      const info = await ctfGetCategory(cat);
      setCatInfo(info);
    } catch (e: any) {
      setOutput(`[!] Error loading category: ${e.message}`);
    }
  }, []);

  const getHint = useCallback(async () => {
    if (!selectedCat) return;
    try {
      const res = await ctfGetHint(selectedCat, hintStep);
      setHint(res?.hint || 'No hint available');
    } catch (e: any) {
      setHint(`Error: ${e.message}`);
    }
  }, [selectedCat, hintStep]);

  const doRunWorkflow = useCallback(async () => {
    if (!goal) return;
    setBusy(true);
    setOutput(`[~] Running CTF workflow for: ${goal}...`);
    try {
      const res = await ctfRunWorkflow(goal, target, selectedCat || '');
      setResult(res);
      setOutput(`[+] Workflow complete. Category: ${res?.category || 'auto-detected'}`);
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [goal, target, selectedCat]);

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      <div className="flex justify-between items-center mb-6">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">CTF Workflow Engine</h2>
          <div className="flex items-center gap-2 text-xs text-text-dim">
            <Flag className="w-3 h-3 text-red-400" />
            7-Category Challenge Solving Pipeline
          </div>
        </div>
        <div className="flex gap-2">
          <button onClick={() => setActiveView('browse')}
            className={`px-4 py-1.5 rounded-lg text-[10px] font-black uppercase tracking-widest transition-all ${activeView === 'browse' ? 'bg-nexus-blue/20 text-white border border-nexus-blue/40' : 'bg-slate-900 text-slate-500 border border-slate-800'}`}>
            <BookOpen className="w-3 h-3 inline mr-1" /> Category Guide
          </button>
          <button onClick={() => setActiveView('workflow')}
            className={`px-4 py-1.5 rounded-lg text-[10px] font-black uppercase tracking-widest transition-all ${activeView === 'workflow' ? 'bg-nexus-blue/20 text-white border border-nexus-blue/40' : 'bg-slate-900 text-slate-500 border border-slate-800'}`}>
            <Play className="w-3 h-3 inline mr-1" /> Run Workflow
          </button>
        </div>
      </div>

      {activeView === 'browse' ? (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
          <div className="xl:col-span-4 space-y-4">
            <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-5 rounded-2xl shadow-xl">
              <h4 className="text-[10px] font-black text-white uppercase tracking-[0.2em] mb-4 flex items-center gap-2">
                <List className="w-3.5 h-3.5 text-nexus-blue" /> Challenge Categories
              </h4>
              <div className="space-y-2">
                {Object.entries(categories).map(([key, name]) => (
                  <button
                    key={key}
                    onClick={() => selectCategory(key)}
                    className={`w-full text-left px-4 py-3 rounded-xl border text-xs font-bold transition-all ${
                      selectedCat === key
                        ? 'bg-nexus-blue/20 text-white border-nexus-blue/40'
                        : 'bg-ink/40 text-slate-400 border-slate-800 hover:text-white hover:border-slate-600'
                    }`}
                  >
                    <span className="mr-2">{CATEGORY_ICONS[key] || '?'}</span>
                    {name as string}
                  </button>
                ))}
              </div>
            </div>
          </div>

          <div className="xl:col-span-8">
            <div className="bg-black/60 border border-slate-800/80 rounded-2xl min-h-[400px] flex flex-col shadow-2xl overflow-hidden">
              <div className="p-4 border-b border-slate-800/50 bg-slate-900/40">
                <span className="text-[10px] font-black text-white uppercase tracking-widest flex items-center gap-2">
                  <BookOpen className="w-3 h-3 text-cyber-lime" />
                  {selectedCat ? categories[selectedCat] || selectedCat : 'Category Guide'}
                </span>
              </div>
              <div className="flex-1 p-4 font-mono text-[11px] text-slate-300 overflow-y-auto custom-scrollbar">
                {!catInfo ? (
                  <div className="flex flex-col items-center justify-center h-64 opacity-30 italic space-y-4">
                    <BookOpen className="w-12 h-12" />
                    <p className="tracking-[0.2em] uppercase font-black text-xs">Select a category</p>
                  </div>
                ) : (
                  <div className="space-y-6">
                    <div>
                      <h5 className="text-[10px] font-bold text-nexus-blue uppercase tracking-widest mb-2">Description</h5>
                      <p className="text-slate-400">{catInfo.description}</p>
                    </div>
                    <div>
                      <h5 className="text-[10px] font-bold text-cyber-lime uppercase tracking-widest mb-2">Methodology</h5>
                      <p className="text-slate-400">{catInfo.methodology}</p>
                    </div>
                    <div>
                      <h5 className="text-[10px] font-bold text-purple-400 uppercase tracking-widest mb-2">Toolkit</h5>
                      <div className="flex flex-wrap gap-2">
                        {(catInfo.common_tools || []).map((t: string, i: number) => (
                          <span key={i} className="px-2 py-1 bg-slate-800/60 rounded text-[10px] text-slate-300 border border-slate-700">{t}</span>
                        ))}
                      </div>
                    </div>
                    <div>
                      <h5 className="text-[10px] font-bold text-amber-400 uppercase tracking-widest mb-3">Checklist</h5>
                      <div className="space-y-1">
                        {(catInfo.checklist || []).map((item: string, i: number) => (
                          <div key={i} className="flex items-start gap-2 px-2 py-1.5 rounded hover:bg-slate-800/40">
                            <CheckCircle2 className="w-3 h-3 text-cyber-lime shrink-0 mt-0.5" />
                            <span className="text-slate-400 text-[11px]">{item}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                    <div className="border-t border-slate-800/50 pt-4">
                      <h5 className="text-[10px] font-bold text-cyan-400 uppercase tracking-widest mb-3">Hint System</h5>
                      <div className="flex items-center gap-2 mb-2">
                        <button onClick={() => setHintStep(Math.max(0, hintStep - 1))} className="px-2 py-1 bg-slate-800 rounded text-[10px] text-slate-400 hover:text-white">-</button>
                        <span className="text-[10px] text-slate-400">Step {hintStep + 1}/{(catInfo.checklist || []).length}</span>
                        <button onClick={() => setHintStep(Math.min((catInfo.checklist || []).length - 1, hintStep + 1))} className="px-2 py-1 bg-slate-800 rounded text-[10px] text-slate-400 hover:text-white">+</button>
                        <button onClick={getHint} className="ml-2 px-3 py-1 bg-cyan-400/20 border border-cyan-400/30 rounded text-[10px] text-cyan-300 font-bold">Get Hint</button>
                      </div>
                      {hint && (
                        <div className="p-3 bg-amber-400/10 border border-amber-400/20 rounded-xl">
                          <p className="text-[11px] text-amber-200"><Lightbulb className="w-3 h-3 inline mr-1" />{hint}</p>
                        </div>
                      )}
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>
        </div>
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
          <div className="xl:col-span-4 space-y-4">
            <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-5 rounded-2xl shadow-xl">
              <h4 className="text-[10px] font-black text-white uppercase tracking-[0.2em] mb-4 flex items-center gap-2">
                <Play className="w-3.5 h-3.5 text-red-400" /> Workflow Config
              </h4>
              <div className="space-y-3">
                <div>
                  <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">Goal / Description</label>
                  <textarea
                    className="w-full bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none transition-all font-mono text-xs h-20"
                    value={goal}
                    onChange={e => setGoal(e.target.value)}
                    placeholder="e.g. Exploit SQL injection on login page"
                  />
                </div>
                <div>
                  <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">Target (optional)</label>
                  <input
                    className="w-full bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none transition-all font-mono text-xs"
                    value={target}
                    onChange={e => setTarget(e.target.value)}
                    placeholder="target file or host"
                  />
                </div>
                <div>
                  <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">Category (optional)</label>
                  <select
                    className="w-full bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none transition-all text-xs"
                    value={selectedCat || ''}
                    onChange={e => setSelectedCat(e.target.value || null)}
                  >
                    <option value="">Auto-detect</option>
                    {Object.entries(categories).map(([k, v]) => (
                      <option key={k} value={k}>{v as string}</option>
                    ))}
                  </select>
                </div>
                <button
                  onClick={doRunWorkflow}
                  disabled={busy || !backendOnline || !goal}
                  className="w-full py-3 bg-red-500/20 hover:bg-red-500/30 text-red-300 font-black rounded-xl text-xs uppercase tracking-[0.2em] transition-all border border-red-500/30"
                >
                  {busy ? 'RUNNING...' : 'Run Workflow'}
                </button>
              </div>
            </div>
          </div>

          <div className="xl:col-span-8">
            <div className="bg-black/60 border border-slate-800/80 rounded-2xl min-h-[400px] flex flex-col shadow-2xl overflow-hidden">
              <div className="p-4 border-b border-slate-800/50 bg-slate-900/40">
                <span className="text-[10px] font-black text-white uppercase tracking-widest flex items-center gap-2">
                  <Flag className="w-3 h-3 text-red-400" /> Workflow Results
                </span>
              </div>
              <div className="flex-1 p-4 font-mono text-[11px] text-slate-300 overflow-y-auto custom-scrollbar">
                {!result ? (
                  <div className="flex flex-col items-center justify-center h-64 opacity-30 italic space-y-4">
                    <Flag className="w-12 h-12" />
                    <p className="tracking-[0.2em] uppercase font-black text-xs">Configure and run a workflow</p>
                  </div>
                ) : (
                  <div className="space-y-4">
                    {result.category && (
                      <div className="flex items-center gap-2 px-3 py-2 bg-nexus-blue/10 border border-nexus-blue/30 rounded-xl">
                        <Zap className="w-3 h-3 text-nexus-blue" />
                        <span className="text-[10px] font-bold text-nexus-blue uppercase">Category: {result.category}</span>
                      </div>
                    )}
                    {result.info && (
                      <div className="space-y-3">
                        <div className="p-3 bg-slate-800/40 rounded-xl">
                          <h5 className="text-[10px] font-bold text-cyber-lime uppercase tracking-widest mb-2">Methodology</h5>
                          <p className="text-slate-400 text-[11px]">{result.info.methodology}</p>
                        </div>
                        <div>
                          <h5 className="text-[10px] font-bold text-purple-400 uppercase tracking-widest mb-2">Checklist</h5>
                          {(result.info.checklist || []).map((item: string, i: number) => (
                            <div key={i} className="flex items-start gap-2 px-2 py-1">
                              <CheckCircle2 className="w-3 h-3 text-cyber-lime shrink-0 mt-0.5" />
                              <span className="text-slate-400 text-[11px]">{item}</span>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                    {result.recon_steps?.length > 0 && (
                      <div>
                        <h5 className="text-[10px] font-bold text-amber-400 uppercase tracking-widest mb-2">Recon Output</h5>
                        {(result.recon_steps || []).map((step: any, i: number) => (
                          <div key={i} className="p-2 bg-black/40 rounded-lg mb-1">
                            <div className="text-nexus-blue text-[10px]">{step.command}</div>
                            <pre className="text-slate-500 text-[9px] mt-1 whitespace-pre-wrap">{step.output}</pre>
                          </div>
                        ))}
                      </div>
                    )}
                    {result.tactical_recommendations && (
                      <div className="p-3 bg-amber-400/5 border border-amber-400/20 rounded-xl">
                        <h5 className="text-[10px] font-bold text-amber-400 uppercase tracking-widest mb-2">Tactical Recommendations</h5>
                        <pre className="text-slate-400 text-[10px] whitespace-pre-wrap">{JSON.stringify(result.tactical_recommendations, null, 2)}</pre>
                      </div>
                    )}
                  </div>
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {output && (
        <div className="bg-black/40 border border-slate-800/50 p-3 rounded-xl max-h-24 overflow-y-auto">
          <pre className="text-[10px] text-slate-400"><code>{output}</code></pre>
        </div>
      )}
    </div>
  );
}
