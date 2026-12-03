import React, { useState, useCallback, useEffect } from 'react';
import {
  Flag, List, BookOpen, Lightbulb, Search, Play, ChevronRight, ChevronDown,
  CheckCircle2, AlertCircle, Zap, Download, Copy, Check, RefreshCw, Award,
  Target, Sparkles, CheckSquare, Square
} from 'lucide-react';
import {
  ctfListCategories, ctfGetCategory, ctfGetHint, ctfRunWorkflow,
  ctfDetectCategory, ctfWorkflowStatus, ctfWorkflowExport
} from '../services/api';
import { notifyFeedback, getApiErrorMessage } from '../utils/apiError';

const CATEGORY_META: Record<string, { icon: string; color: string; badge: string; border: string }> = {
  web: { icon: '🌐', color: 'text-cyan-400', badge: 'bg-cyan-950/80 text-cyan-400 border-cyan-800/50', border: 'border-cyan-500/40' },
  pwn: { icon: '💥', color: 'text-rose-400', badge: 'bg-rose-950/80 text-rose-400 border-rose-800/50', border: 'border-rose-500/40' },
  rev: { icon: '🔬', color: 'text-purple-400', badge: 'bg-purple-950/80 text-purple-400 border-purple-800/50', border: 'border-purple-500/40' },
  crypto: { icon: '🔐', color: 'text-amber-400', badge: 'bg-amber-950/80 text-amber-400 border-amber-800/50', border: 'border-amber-500/40' },
  forensics: { icon: '🔍', color: 'text-blue-400', badge: 'bg-blue-950/80 text-blue-400 border-blue-800/50', border: 'border-blue-500/40' },
  osint: { icon: '🛰️', color: 'text-emerald-400', badge: 'bg-emerald-950/80 text-emerald-400 border-emerald-800/50', border: 'border-emerald-500/40' },
  misc: { icon: '🧩', color: 'text-indigo-400', badge: 'bg-indigo-950/80 text-indigo-400 border-indigo-800/50', border: 'border-indigo-500/40' },
};

const CHALLENGE_PRESETS = [
  { label: 'Web: SQLi Admin Auth Bypass', goal: 'Exploit SQL injection on login form to bypass authentication and extract admin flag', target: 'http://localhost:8005/login', cat: 'web' },
  { label: 'Pwn: x64 Buffer Overflow', goal: 'Identify buffer overflow vulnerability in binary, leak libc, and craft ROP chain to spawn shell', target: '/tmp/sample_crackme.elf', cat: 'pwn' },
  { label: 'Rev: Crackme Keygen Algorithm', goal: 'Decompile key verification routine and reconstruct keygen algorithm in Python', target: '/tmp/sample_crackme.elf', cat: 'rev' },
  { label: 'Crypto: RSA Small Public Exponent', goal: 'Recover plaintext message encrypted with RSA using small public exponent e=3', target: '', cat: 'crypto' },
  { label: 'Forensics: PCAP Credential Harvest', goal: 'Inspect captured network packet trace for plaintext credentials and exfiltrated flag data', target: 'capture.pcap', cat: 'forensics' },
  { label: 'OSINT: Social & Domain Geolocation', goal: 'Enumerate subdomain infrastructure and extract geolocation metadata from public endpoints', target: 'target.lab', cat: 'osint' },
];

export default function CTFWorkflow({ backendOnline }: { backendOnline: boolean }) {
  const [categories, setCategories] = useState<Record<string, string>>({});
  const [selectedCat, setSelectedCat] = useState<string>('web');
  const [catInfo, setCatInfo] = useState<any>(null);
  const [engineStatus, setEngineStatus] = useState<any>(null);
  const [hint, setHint] = useState('');
  const [hintStep, setHintStep] = useState(0);
  const [goal, setGoal] = useState('');
  const [target, setTarget] = useState('');
  const [result, setResult] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const [output, setOutput] = useState('');
  const [activeView, setActiveView] = useState<'browse' | 'workflow'>('browse');
  const [checkedSteps, setCheckedSteps] = useState<Record<string, boolean>>({});
  const [copiedIndex, setCopiedIndex] = useState<string | null>(null);

  const showToast = (message: string, type: 'success' | 'error' | 'info' = 'info') => {
    notifyFeedback(type, message, 'CTF Workflow');
  };

  const loadStatus = useCallback(async () => {
    try {
      const [catsRes, statusRes] = await Promise.allSettled([
        ctfListCategories(),
        ctfWorkflowStatus()
      ]);
      if (catsRes.status === 'fulfilled' && catsRes.value?.categories) {
        setCategories(catsRes.value.categories);
      }
      if (statusRes.status === 'fulfilled' && statusRes.value) {
        setEngineStatus(statusRes.value);
      }
    } catch (e: any) {
      console.warn('Failed to load CTF workflow metadata:', e);
    }
  }, []);

  useEffect(() => {
    if (backendOnline) loadStatus();
  }, [backendOnline, loadStatus]);

  const selectCategory = useCallback(async (cat: string) => {
    setSelectedCat(cat);
    setHintStep(0);
    setHint('');
    try {
      const info = await ctfGetCategory(cat);
      setCatInfo(info);
    } catch (e: any) {
      showToast(getApiErrorMessage(e, 'Error loading category'), 'error');
    }
  }, []);

  useEffect(() => {
    if (selectedCat) {
      selectCategory(selectedCat);
    }
  }, [selectedCat, selectCategory]);

  const getHint = useCallback(async () => {
    if (!selectedCat) return;
    try {
      const res = await ctfGetHint(selectedCat, hintStep);
      setHint(res?.hint || 'No hint available for this step');
      showToast(`Tactical Hint for Step ${hintStep + 1} retrieved`, 'info');
    } catch (e: any) {
      setHint(`Error: ${e.message}`);
      showToast(getApiErrorMessage(e, 'Hint retrieval failed'), 'error');
    }
  }, [selectedCat, hintStep]);

  const toggleStep = (stepKey: string) => {
    setCheckedSteps(prev => ({ ...prev, [stepKey]: !prev[stepKey] }));
  };

  const copyToClipboard = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedIndex(id);
    setTimeout(() => setCopiedIndex(null), 2000);
    showToast('Copied to clipboard', 'success');
  };

  const detectCategoryLive = async () => {
    if (!goal.trim()) {
      showToast('Enter challenge goal first to auto-detect category', 'info');
      return;
    }
    try {
      const res = await ctfDetectCategory(goal, target);
      if (res?.category) {
        setSelectedCat(res.category);
        showToast(`Auto-detected category: ${categories[res.category] || res.category.toUpperCase()}`, 'success');
      }
    } catch (e: any) {
      showToast('Category detection failed', 'error');
    }
  };

  const applyPreset = (preset: typeof CHALLENGE_PRESETS[0]) => {
    setGoal(preset.goal);
    setTarget(preset.target);
    setSelectedCat(preset.cat);
    showToast(`Loaded preset: ${preset.label}`, 'info');
  };

  const doRunWorkflow = useCallback(async () => {
    if (!goal.trim()) {
      showToast('Challenge goal or objective description is required', 'error');
      return;
    }
    setBusy(true);
    setOutput(`[~] Initializing CTF workflow triage for: ${goal}...`);
    try {
      const res = await ctfRunWorkflow(goal.trim(), target.trim(), selectedCat || '');
      setResult(res);
      const catName = categories[res?.category] || res?.category?.toUpperCase() || 'General';
      setOutput(`[+] Workflow triage complete. Category classified as ${catName}. Tactical plan prepared.`);
      showToast(`Challenge workflow mapped to ${catName}`, 'success');
    } catch (e: any) {
      const err = e.message || 'Workflow run failed';
      setOutput(`[!] Error: ${err}`);
      showToast(err, 'error');
    } finally {
      setBusy(false);
    }
  }, [goal, target, selectedCat, categories]);

  const handleExport = async (format: 'markdown' | 'json') => {
    const playbookData = result || {
      goal: goal || 'CTF Challenge Playbook',
      target: target || 'N/A',
      category: selectedCat,
      info: catInfo,
      recon_steps: [],
      tactical_recommendations: []
    };

    try {
      const res = await ctfWorkflowExport(playbookData, format);
      const content = format === 'markdown'
        ? (typeof res === 'string' ? res : JSON.stringify(res, null, 2))
        : JSON.stringify(res, null, 2);

      const blob = new Blob([content], {
        type: format === 'markdown' ? 'text/markdown' : 'application/json'
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `ctf-playbook-${selectedCat}-${new Date().toISOString().split('T')[0]}.${format === 'markdown' ? 'md' : 'json'}`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      showToast(`Exported playbook as ${format.toUpperCase()}`, 'success');
    } catch (e: any) {
      showToast(getApiErrorMessage(e, 'Export failed'), 'error');
    }
  };

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      {/* Header & Controls */}
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 border-b border-slate-800/60 pb-5">
        <div>
          <div className="flex items-center gap-3">
            <h2 className="text-3xl font-black text-white uppercase tracking-tight italic flex items-center gap-2">
              <Flag className="w-7 h-7 text-indigo-400 inline" />
              CTF Workflow & Playbook Engine
            </h2>
            <span className="px-2.5 py-1 rounded-full text-[10px] font-black uppercase tracking-wider bg-indigo-400/10 text-indigo-400 border border-indigo-400/30 flex items-center gap-1.5 shadow-sm">
              <Award className="w-3 h-3" /> 7 Disciplines Playbook
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-1 flex items-center gap-2 font-mono">
            Structured Attack Methodologies, Automated Triage & Competition Hints
            {engineStatus && (
              <span className="text-emerald-400 font-bold">
                | {engineStatus.available_tools_count}/{engineStatus.total_tools_count} Tools Armed
              </span>
            )}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="flex bg-slate-900 p-1 rounded-xl border border-slate-800 text-xs font-mono">
            <button
              onClick={() => setActiveView('browse')}
              className={`px-3.5 py-1.5 rounded-lg text-xs font-bold transition-all flex items-center gap-1.5 ${
                activeView === 'browse'
                  ? 'bg-indigo-500/20 text-indigo-300 border border-indigo-500/40 shadow-sm'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              <BookOpen className="w-3.5 h-3.5" /> Category Playbooks
            </button>
            <button
              onClick={() => setActiveView('workflow')}
              className={`px-3.5 py-1.5 rounded-lg text-xs font-bold transition-all flex items-center gap-1.5 ${
                activeView === 'workflow'
                  ? 'bg-indigo-500/20 text-indigo-300 border border-indigo-500/40 shadow-sm'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              <Play className="w-3.5 h-3.5" /> Execution Pipeline
            </button>
          </div>

          <button
            onClick={() => handleExport('markdown')}
            className="px-3.5 py-2 rounded-xl bg-slate-900/90 border border-slate-700 text-xs text-slate-200 hover:bg-slate-800 hover:border-cyan-500/50 flex items-center gap-2 font-mono transition-all"
            title="Download CTF Playbook as Markdown"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" /> Export MD
          </button>
          <button
            onClick={() => handleExport('json')}
            className="px-3.5 py-2 rounded-xl bg-slate-900/90 border border-slate-700 text-xs text-slate-200 hover:bg-slate-800 hover:border-indigo-500/50 flex items-center gap-2 font-mono transition-all"
            title="Download CTF Playbook as JSON"
          >
            <Download className="w-3.5 h-3.5 text-indigo-400" /> Export JSON
          </button>
        </div>
      </div>

      {activeView === 'browse' ? (
        /* Category Playbooks Guide View */
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
          <div className="xl:col-span-4 space-y-3">
            <div className="bg-slate-900/40 backdrop-blur-md border border-slate-800 p-4 rounded-2xl shadow-xl">
              <h4 className="text-[10px] font-black text-slate-400 uppercase tracking-widest mb-3 flex items-center gap-2">
                <List className="w-3.5 h-3.5 text-indigo-400" /> Competition Disciplines
              </h4>
              <div className="space-y-2">
                {Object.entries(categories).map(([key, name]) => {
                  const meta = CATEGORY_META[key] || { icon: '🎯', color: 'text-slate-300', badge: 'bg-slate-800 text-slate-300 border-slate-700', border: 'border-slate-800' };
                  const isSelected = selectedCat === key;
                  return (
                    <button
                      key={key}
                      onClick={() => selectCategory(key)}
                      className={`w-full text-left p-3 rounded-xl border transition-all flex items-center justify-between ${
                        isSelected
                          ? `bg-slate-900/90 ${meta.border} ring-1 ring-slate-700/60 shadow-lg`
                          : 'bg-slate-950/60 border-slate-800/80 hover:border-slate-700 text-slate-400'
                      }`}
                    >
                      <div className="flex items-center gap-3">
                        <span className="text-xl">{meta.icon}</span>
                        <div>
                          <span className={`text-xs font-black uppercase tracking-wider block ${isSelected ? meta.color : 'text-white'}`}>
                            {name}
                          </span>
                          <span className="text-[9px] font-mono text-slate-500">Category: {key}</span>
                        </div>
                      </div>
                      <ChevronRight className={`w-4 h-4 transition-transform ${isSelected ? 'rotate-90 ' + meta.color : 'text-slate-600'}`} />
                    </button>
                  );
                })}
              </div>
            </div>
          </div>

          <div className="xl:col-span-8">
            <div className="bg-slate-950/80 border border-slate-800 rounded-2xl min-h-[500px] flex flex-col shadow-2xl overflow-hidden">
              <div className="p-4 border-b border-slate-800 bg-slate-900/60 flex items-center justify-between">
                <div className="flex items-center gap-2.5">
                  <span className="text-xl">{CATEGORY_META[selectedCat]?.icon || '📖'}</span>
                  <span className="text-xs font-black text-white uppercase tracking-widest">
                    {catInfo?.name || categories[selectedCat] || selectedCat} Playbook
                  </span>
                </div>
                {catInfo && (
                  <button
                    onClick={() => {
                      setGoal(`Solve ${catInfo.name} challenge`);
                      setActiveView('workflow');
                    }}
                    className="px-3 py-1 bg-indigo-500/20 hover:bg-indigo-500/30 border border-indigo-500/40 rounded-lg text-[10px] font-mono font-bold text-indigo-300 flex items-center gap-1.5 transition-all"
                  >
                    <Play className="w-3 h-3" /> Launch Workflow
                  </button>
                )}
              </div>

              <div className="flex-1 p-5 font-mono text-xs text-slate-300 overflow-y-auto custom-scrollbar space-y-6">
                {!catInfo ? (
                  <div className="flex flex-col items-center justify-center h-80 opacity-30 italic space-y-4">
                    <BookOpen className="w-12 h-12" />
                    <p className="tracking-[0.2em] uppercase font-black text-xs">Select a category playbook to inspect</p>
                  </div>
                ) : (
                  <>
                    {/* Description & Overview */}
                    <div className="p-4 bg-slate-900/40 border border-slate-800/80 rounded-xl space-y-2">
                      <span className="text-[10px] font-bold text-indigo-400 uppercase tracking-widest block">Playbook Scope</span>
                      <p className="text-slate-300 leading-relaxed text-xs">{catInfo.description}</p>
                    </div>

                    {/* Attack Methodology */}
                    <div className="p-4 bg-slate-900/40 border border-slate-800/80 rounded-xl space-y-2">
                      <span className="text-[10px] font-bold text-emerald-400 uppercase tracking-widest block">Tactical Methodology Flow</span>
                      <div className="p-3 bg-slate-950/80 rounded-lg border border-slate-800 text-emerald-300 text-xs font-mono font-bold leading-relaxed">
                        {catInfo.methodology}
                      </div>
                    </div>

                    {/* Common Toolkit */}
                    <div>
                      <span className="text-[10px] font-bold text-cyan-400 uppercase tracking-widest block mb-2">Recommended Tools</span>
                      <div className="flex flex-wrap gap-2">
                        {(catInfo.common_tools || []).map((t: string, i: number) => (
                          <span key={i} className="px-2.5 py-1 bg-slate-900 text-slate-200 border border-slate-800 rounded-lg text-[11px] font-mono">
                            {t}
                          </span>
                        ))}
                      </div>
                    </div>

                    {/* Interactive Attack Checklist */}
                    <div>
                      <div className="flex items-center justify-between mb-2">
                        <span className="text-[10px] font-bold text-amber-400 uppercase tracking-widest">
                          Operational Checklist
                        </span>
                        <span className="text-[10px] font-mono text-slate-500">
                          {Object.keys(checkedSteps).filter(k => k.startsWith(selectedCat) && checkedSteps[k]).length}/{(catInfo.checklist || []).length} Completed
                        </span>
                      </div>

                      <div className="space-y-2">
                        {(catInfo.checklist || []).map((item: string, i: number) => {
                          const stepKey = `${selectedCat}-${i}`;
                          const isDone = !!checkedSteps[stepKey];
                          return (
                            <div
                              key={i}
                              onClick={() => toggleStep(stepKey)}
                              className={`p-3 rounded-xl border transition-all cursor-pointer flex items-center gap-3 ${
                                isDone
                                  ? 'bg-emerald-950/20 border-emerald-500/30 text-emerald-300'
                                  : 'bg-slate-900/30 border-slate-800/80 hover:border-slate-700 text-slate-300'
                              }`}
                            >
                              {isDone ? (
                                <CheckSquare className="w-4 h-4 text-emerald-400 shrink-0" />
                              ) : (
                                <Square className="w-4 h-4 text-slate-600 shrink-0" />
                              )}
                              <span className={`text-xs ${isDone ? 'line-through text-slate-400' : ''}`}>{item}</span>
                            </div>
                          );
                        })}
                      </div>
                    </div>

                    {/* Step-by-Step Hint System */}
                    <div className="p-4 bg-slate-900/50 border border-slate-800 rounded-xl space-y-3">
                      <div className="flex items-center justify-between">
                        <span className="text-[10px] font-bold text-cyan-400 uppercase tracking-widest flex items-center gap-1.5">
                          <Lightbulb className="w-3.5 h-3.5 text-cyan-400" /> Contextual Hint Engine
                        </span>
                        <div className="flex items-center gap-1 text-[10px]">
                          <button
                            onClick={() => setHintStep(Math.max(0, hintStep - 1))}
                            className="px-2 py-0.5 bg-slate-800 hover:bg-slate-700 rounded text-slate-300"
                          >
                            Prev
                          </button>
                          <span className="text-slate-400 px-2 font-mono">
                            Step {hintStep + 1}/{(catInfo.checklist || []).length || 1}
                          </span>
                          <button
                            onClick={() => setHintStep(Math.min((catInfo.checklist || []).length - 1, hintStep + 1))}
                            className="px-2 py-0.5 bg-slate-800 hover:bg-slate-700 rounded text-slate-300"
                          >
                            Next
                          </button>
                          <button
                            onClick={getHint}
                            className="ml-2 px-3 py-1 bg-cyan-400/20 hover:bg-cyan-400/30 border border-cyan-400/40 rounded-lg text-cyan-300 font-bold"
                          >
                            Reveal Hint
                          </button>
                        </div>
                      </div>

                      {hint && (
                        <div className="p-3.5 bg-amber-950/40 border border-amber-500/30 rounded-xl text-amber-200 text-xs flex items-start gap-2 shadow-inner">
                          <Lightbulb className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                          <p className="leading-relaxed font-mono">{hint}</p>
                        </div>
                      )}
                    </div>
                  </>
                )}
              </div>
            </div>
          </div>
        </div>
      ) : (
        /* Execution Pipeline View */
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">

          {/* Left Column: Workflow Config */}
          <div className="xl:col-span-4 space-y-4">
            <div className="bg-slate-900/40 backdrop-blur-md border border-slate-800 p-5 rounded-2xl shadow-xl space-y-4">
              <h4 className="text-[10px] font-black text-white uppercase tracking-[0.2em] flex items-center gap-2">
                <Play className="w-3.5 h-3.5 text-indigo-400" /> Challenge Configuration
              </h4>

              {/* Challenge Presets */}
              <div>
                <span className="text-[9px] font-bold text-slate-500 uppercase tracking-widest block mb-1.5">Challenge Presets</span>
                <div className="space-y-1.5">
                  {CHALLENGE_PRESETS.map((p, idx) => (
                    <button
                      key={idx}
                      onClick={() => applyPreset(p)}
                      className="w-full text-left p-2 rounded-lg bg-slate-950/70 border border-slate-800 hover:border-indigo-500/40 hover:bg-slate-900 text-[10px] font-mono text-slate-300 flex items-center justify-between group transition-all"
                    >
                      <span className="truncate">{p.label}</span>
                      <ChevronRight className="w-3 h-3 text-slate-600 group-hover:text-indigo-400 shrink-0" />
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <label className="text-[10px] font-bold text-slate-400 uppercase tracking-widest block mb-2">Objective / Description</label>
                <textarea
                  className="w-full bg-slate-950/80 border border-slate-800 text-white p-3 rounded-xl focus:border-indigo-400 outline-none transition-all font-mono text-xs h-24"
                  value={goal}
                  onChange={e => setGoal(e.target.value)}
                  placeholder="e.g. Exploit SQL injection on login form to bypass authentication and retrieve admin flag"
                />
              </div>

              <div>
                <label className="text-[10px] font-bold text-slate-400 uppercase tracking-widest block mb-2">Target Host or Local File</label>
                <input
                  className="w-full bg-slate-950/80 border border-slate-800 text-white p-3 rounded-xl focus:border-indigo-400 outline-none transition-all font-mono text-xs"
                  value={target}
                  onChange={e => setTarget(e.target.value)}
                  placeholder="e.g. http://10.10.10.5 or /tmp/sample_crackme.elf"
                />
              </div>

              <div>
                <div className="flex justify-between items-center mb-2">
                  <label className="text-[10px] font-bold text-slate-400 uppercase tracking-widest">Discipline Category</label>
                  <button
                    onClick={detectCategoryLive}
                    className="text-[10px] text-cyan-400 hover:text-cyan-300 flex items-center gap-1 font-mono"
                    title="Auto-detect category from goal"
                  >
                    <Sparkles className="w-3 h-3" /> Auto-Detect
                  </button>
                </div>
                <select
                  className="w-full bg-slate-950/80 border border-slate-800 text-white p-3 rounded-xl focus:border-indigo-400 outline-none transition-all text-xs font-mono cursor-pointer"
                  value={selectedCat || ''}
                  onChange={e => setSelectedCat(e.target.value)}
                >
                  {Object.entries(categories).map(([k, v]) => (
                    <option key={k} value={k}>{v as string} ({k})</option>
                  ))}
                </select>
              </div>

              <button
                onClick={doRunWorkflow}
                disabled={busy || !backendOnline || !goal.trim()}
                className="w-full py-3.5 bg-indigo-500 hover:bg-indigo-600 disabled:opacity-50 text-white font-black rounded-xl text-xs uppercase tracking-wider shadow-lg shadow-indigo-500/20 transition-all active:scale-95 flex items-center justify-center gap-2"
              >
                {busy ? (
                  <>
                    <RefreshCw className="w-4 h-4 animate-spin text-white" />
                    Executing Triage...
                  </>
                ) : (
                  <>
                    <Zap className="w-4 h-4 fill-white" />
                    Launch Tactical Triage
                  </>
                )}
              </button>
            </div>
          </div>

          {/* Right Column: Workflow Results & Tactical Guidance */}
          <div className="xl:col-span-8 flex flex-col space-y-4">
            <div className="bg-slate-950/80 border border-slate-800 rounded-2xl min-h-[500px] flex flex-col shadow-2xl overflow-hidden">
              <div className="p-4 border-b border-slate-800 bg-slate-900/60 flex items-center justify-between">
                <span className="text-xs font-black text-white uppercase tracking-widest flex items-center gap-2">
                  <Flag className="w-4 h-4 text-indigo-400" /> Challenge Triage & Tactical Guidance
                </span>
                {result && (
                  <button
                    onClick={() => handleExport('markdown')}
                    className="text-[10px] font-mono text-cyan-400 hover:text-cyan-300 flex items-center gap-1"
                  >
                    <Download className="w-3 h-3" /> Export Report
                  </button>
                )}
              </div>

              <div className="flex-1 p-5 font-mono text-xs text-slate-300 overflow-y-auto custom-scrollbar">
                {!result ? (
                  <div className="flex flex-col items-center justify-center h-80 opacity-40 space-y-4">
                    <Target className="w-14 h-14 text-indigo-400" />
                    <div className="text-center">
                      <p className="tracking-[0.2em] uppercase font-black text-xs text-white">Awaiting Challenge Input</p>
                      <p className="text-[10px] text-slate-400 mt-1 font-mono">Select a preset or describe the objective to generate attack playbooks</p>
                    </div>
                  </div>
                ) : (
                  <div className="space-y-6">

                    {/* Category Classification Banner */}
                    <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 p-4 bg-indigo-950/30 border border-indigo-500/30 rounded-xl">
                      <div className="flex items-center gap-3">
                        <span className="text-2xl">{CATEGORY_META[result.category]?.icon || '🎯'}</span>
                        <div>
                          <span className="text-xs font-black text-white uppercase">
                            Classified: {result.info?.name || result.category?.toUpperCase()}
                          </span>
                          <p className="text-[10px] text-slate-400 font-mono mt-0.5">
                            Target: {result.target || 'Not specified'}
                          </p>
                        </div>
                      </div>
                      <span className="px-2.5 py-1 rounded text-[10px] font-mono uppercase font-bold bg-indigo-500/20 text-indigo-300 border border-indigo-500/40">
                        {result.category}
                      </span>
                    </div>

                    {/* Methodology */}
                    {result.info?.methodology && (
                      <div className="p-4 bg-slate-900/40 border border-slate-800 rounded-xl space-y-1.5">
                        <span className="text-[10px] font-bold text-emerald-400 uppercase tracking-widest block">Attack Methodology</span>
                        <p className="text-slate-300 text-xs font-mono">{result.info.methodology}</p>
                      </div>
                    )}

                    {/* Operational Checklist */}
                    {result.info?.checklist && (
                      <div>
                        <span className="text-[10px] font-bold text-amber-400 uppercase tracking-widest block mb-2">Tactical Checklist</span>
                        <div className="space-y-1.5">
                          {result.info.checklist.map((item: string, i: number) => {
                            const stepKey = `run-${result.category}-${i}`;
                            const isDone = !!checkedSteps[stepKey];
                            return (
                              <div
                                key={i}
                                onClick={() => toggleStep(stepKey)}
                                className={`p-2.5 rounded-lg border transition-all cursor-pointer flex items-center gap-2.5 ${
                                  isDone
                                    ? 'bg-emerald-950/30 border-emerald-500/30 text-emerald-300'
                                    : 'bg-slate-900/40 border-slate-800/80 hover:border-slate-700 text-slate-300'
                                }`}
                              >
                                {isDone ? (
                                  <CheckSquare className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                                ) : (
                                  <Square className="w-3.5 h-3.5 text-slate-600 shrink-0" />
                                )}
                                <span className={`text-[11px] ${isDone ? 'line-through text-slate-400' : ''}`}>{item}</span>
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    )}

                    {/* Recon Probes */}
                    {result.recon_steps?.length > 0 && (
                      <div>
                        <span className="text-[10px] font-bold text-cyan-400 uppercase tracking-widest block mb-2">Reconnaissance Probes</span>
                        <div className="space-y-3">
                          {result.recon_steps.map((step: any, i: number) => (
                            <div key={i} className="bg-slate-900/60 border border-slate-800 rounded-xl p-3.5 space-y-2">
                              <div className="flex items-center justify-between border-b border-slate-800/60 pb-2">
                                <code className="text-xs text-rose-300">{step.command}</code>
                                <div className="flex items-center gap-2">
                                  <span className={`px-1.5 py-0.5 rounded text-[9px] font-mono ${
                                    step.return_code === 0 ? 'bg-emerald-950 text-emerald-400 border border-emerald-800/40' : 'bg-amber-950 text-amber-400 border border-amber-800/40'
                                  }`}>
                                    RC {step.return_code ?? 0}
                                  </span>
                                  <button
                                    onClick={() => copyToClipboard(step.output || '', `step-${i}`)}
                                    className="p-1 hover:bg-slate-800 rounded text-slate-400 hover:text-white"
                                  >
                                    {copiedIndex === `step-${i}` ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                                  </button>
                                </div>
                              </div>
                              <pre className="text-[11px] font-mono text-slate-400 bg-slate-950 p-2.5 rounded-lg whitespace-pre-wrap max-h-40 overflow-y-auto">
                                <code>{step.output}</code>
                              </pre>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    {/* Tactical Recommendations */}
                    {result.tactical_recommendations && (
                      <div>
                        <span className="text-[10px] font-bold text-indigo-400 uppercase tracking-widest block mb-2">Next Tactic Recommendations</span>
                        <div className="space-y-2">
                          {Array.isArray(result.tactical_recommendations) ? (
                            result.tactical_recommendations.map((t: any, idx: number) => (
                              <div key={idx} className="p-3 bg-slate-900/40 border border-slate-800 rounded-xl flex items-start gap-3">
                                <span className="p-1.5 bg-indigo-500/10 rounded-lg text-indigo-400 mt-0.5">
                                  <Zap className="w-3.5 h-3.5" />
                                </span>
                                <div>
                                  <span className="text-xs font-bold text-white block">
                                    {typeof t === 'object' ? t.title || t.name || 'Tactic Recommendation' : String(t)}
                                  </span>
                                  {typeof t === 'object' && t.description && (
                                    <p className="text-[11px] text-slate-400 mt-0.5">{t.description}</p>
                                  )}
                                  {typeof t === 'object' && t.tool && (
                                    <span className="inline-block mt-1 px-1.5 py-0.5 bg-slate-800 text-[9px] font-mono text-cyan-300 rounded border border-slate-700">
                                      Tool: {t.tool}
                                    </span>
                                  )}
                                </div>
                              </div>
                            ))
                          ) : typeof result.tactical_recommendations === 'object' ? (
                            Object.entries(result.tactical_recommendations).map(([k, v]: [string, any], idx: number) => (
                              <div key={idx} className="p-3 bg-slate-900/40 border border-slate-800 rounded-xl space-y-1">
                                <span className="text-xs font-bold text-white capitalize">{k.replace(/_/g, ' ')}</span>
                                <p className="text-[11px] text-slate-400">{typeof v === 'object' ? JSON.stringify(v) : String(v)}</p>
                              </div>
                            ))
                          ) : (
                            <p className="text-slate-400 text-xs">{String(result.tactical_recommendations)}</p>
                          )}
                        </div>
                      </div>
                    )}

                  </div>
                )}
              </div>
            </div>
          </div>

        </div>
      )}

      {/* Activity Logs Console */}
      {output && (
        <div className="bg-slate-950 border border-slate-800/80 p-3 rounded-xl flex items-center justify-between">
          <pre className="text-[10px] font-mono text-slate-400 truncate"><code>{output}</code></pre>
          <button
            onClick={() => setOutput('')}
            className="text-[10px] font-mono text-slate-500 hover:text-white px-2 py-0.5"
          >
            Clear
          </button>
        </div>
      )}

    </div>
  );
}
