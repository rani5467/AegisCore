import React, { useState, useCallback, useEffect } from 'react';
import {
  Target, List, Search, Shield, Globe, FileText, Zap, CheckCircle2,
  AlertCircle, ChevronRight, ChevronDown, Download, Copy, Check,
  RefreshCw, Award, Clock
} from 'lucide-react';
import {
  bugBountyScan, bugBountyPhases, bugBountyStatus, bugBountyExport
} from '../services/api';
import { notifyFeedback, getApiErrorMessage } from '../utils/apiError';

const PHASE_COLORS: Record<string, { text: string; border: string; bg: string; badge: string }> = {
  recon: { text: 'text-cyan-400', border: 'border-cyan-400/30', bg: 'bg-cyan-400/10', badge: 'bg-cyan-950 text-cyan-400 border-cyan-700/50' },
  http: { text: 'text-blue-400', border: 'border-blue-400/30', bg: 'bg-blue-400/10', badge: 'bg-blue-950 text-blue-400 border-blue-700/50' },
  content: { text: 'text-purple-400', border: 'border-purple-400/30', bg: 'bg-purple-400/10', badge: 'bg-purple-950 text-purple-400 border-purple-700/50' },
  param: { text: 'text-amber-400', border: 'border-amber-400/30', bg: 'bg-amber-400/10', badge: 'bg-amber-950 text-amber-400 border-amber-700/50' },
  vuln: { text: 'text-rose-400', border: 'border-rose-400/30', bg: 'bg-rose-400/10', badge: 'bg-rose-950 text-rose-400 border-rose-700/50' },
  osint: { text: 'text-emerald-400', border: 'border-emerald-400/30', bg: 'bg-emerald-400/10', badge: 'bg-emerald-950 text-emerald-400 border-emerald-700/50' },
};

const TARGET_PRESETS = [
  { label: 'Localhost Web', target: 'http://localhost:8005' },
  { label: 'Loopback Host', target: '127.0.0.1' },
  { label: 'Scanme Test', target: 'scanme.nmap.org' },
  { label: 'Example Corp', target: 'example.com' },
];

export default function BugBounty({ call, backendOnline }: { call?: any; backendOnline: boolean }) {
  const [target, setTarget] = useState('127.0.0.1');
  const [phases, setPhases] = useState<string[]>([]);
  const [allPhases, setAllPhases] = useState<any[]>([]);
  const [engineStatus, setEngineStatus] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<any>(null);
  const [output, setOutput] = useState('');
  const [expandedPhase, setExpandedPhase] = useState<string | null>(null);
  const [copiedIndex, setCopiedIndex] = useState<string | null>(null);
  const [searchFilter, setSearchFilter] = useState('');

  const showToast = (message: string, type: 'success' | 'error' | 'info' = 'info') => {
    notifyFeedback(type, message, 'Bug Bounty');
  };

  const loadCapabilities = useCallback(async () => {
    try {
      const [phasesRes, statusRes] = await Promise.allSettled([
        bugBountyPhases(),
        bugBountyStatus()
      ]);
      if (phasesRes.status === 'fulfilled' && phasesRes.value?.phases) {
        setAllPhases(phasesRes.value.phases);
      }
      if (statusRes.status === 'fulfilled' && statusRes.value) {
        setEngineStatus(statusRes.value);
      }
    } catch (e: any) {
      console.warn('Failed to load bug bounty metadata:', e);
    }
  }, []);

  useEffect(() => {
    if (backendOnline) loadCapabilities();
  }, [backendOnline, loadCapabilities]);

  const togglePhase = (name: string) => {
    setPhases(prev => prev.includes(name) ? prev.filter(p => p !== name) : [...prev, name]);
  };

  const selectAllPhases = () => {
    setPhases(allPhases.map(p => p.name));
  };

  const clearPhases = () => {
    setPhases([]);
  };

  const copyToClipboard = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedIndex(id);
    setTimeout(() => setCopiedIndex(null), 2000);
    showToast('Copied output to clipboard', 'success');
  };

  const doScan = useCallback(async () => {
    if (!target.trim()) {
      showToast('Target host or URL is required', 'error');
      return;
    }
    setBusy(true);
    const chosenPhases = phases.length === 0 ? allPhases.map(p => p.name) : phases;
    setOutput(`[~] Launching autonomous bug bounty scan against ${target} (${chosenPhases.length} phases)...`);
    try {
      const res = await bugBountyScan(target.trim(), phases.join(','));
      setResult(res);
      const phasesDict = res?.phases || {};
      const phaseCount = Object.keys(phasesDict).length;
      const findingsCount = res?.result_count ?? 0;
      setOutput(`[+] Scan complete. Evaluated ${phaseCount} phases with ${findingsCount} total probe findings.`);
      showToast(`Scan complete: ${phaseCount} phases evaluated (${findingsCount} findings)`, 'success');

      // Auto-expand first phase that has findings
      const firstActive = Object.keys(phasesDict).find(k => phasesDict[k]?.findings?.length > 0);
      if (firstActive) setExpandedPhase(firstActive);
    } catch (e: any) {
      const err = e.message || 'Scan execution failed';
      setOutput(`[!] Error: ${err}`);
      showToast(err, 'error');
    } finally {
      setBusy(false);
    }
  }, [target, phases, allPhases]);

  const handleExport = async (format: 'markdown' | 'json') => {
    if (!result) {
      showToast('No active scan results to export', 'error');
      return;
    }
    try {
      const res = await bugBountyExport(result, format);
      const content = format === 'markdown'
        ? (typeof res === 'string' ? res : JSON.stringify(res, null, 2))
        : JSON.stringify(res, null, 2);

      const blob = new Blob([content], {
        type: format === 'markdown' ? 'text/markdown' : 'application/json'
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `bug-bounty-report-${target.replace(/[^a-zA-Z0-9.-]/g, '_')}-${new Date().toISOString().split('T')[0]}.${format === 'markdown' ? 'md' : 'json'}`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      showToast(`Downloaded report as ${format.toUpperCase()}`, 'success');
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
              <Target className="w-7 h-7 text-rose-400 inline" />
              Bug Bounty Assessment Pipeline
            </h2>
            <span className="px-2.5 py-1 rounded-full text-[10px] font-black uppercase tracking-wider bg-rose-400/10 text-rose-400 border border-rose-400/30 flex items-center gap-1.5 shadow-sm">
              <Shield className="w-3 h-3" /> NEXUS v4.1 Autonomous
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-1 flex items-center gap-2 font-mono">
            Modular 6-Phase Vulnerability Hunting, Surface Discovery & Policy Execution
            {engineStatus && (
              <span className="text-emerald-400 font-bold">
                | {engineStatus.available_tools_count}/{engineStatus.total_tools_count} Tools Armed
              </span>
            )}
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() => loadCapabilities()}
            disabled={busy}
            className="p-2.5 rounded-xl bg-slate-900 border border-slate-700/60 text-slate-300 hover:text-white hover:border-slate-500 transition-all"
            title="Refresh Tool Capabilities"
          >
            <RefreshCw className="w-4 h-4 text-slate-300" />
          </button>
          <button
            onClick={() => handleExport('markdown')}
            disabled={!result}
            className="px-3.5 py-2 rounded-xl bg-slate-900/90 border border-slate-700 disabled:opacity-40 text-xs text-slate-200 hover:bg-slate-800 hover:border-cyan-500/50 flex items-center gap-2 font-mono transition-all"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" /> Export MD
          </button>
          <button
            onClick={() => handleExport('json')}
            disabled={!result}
            className="px-3.5 py-2 rounded-xl bg-slate-900/90 border border-slate-700 disabled:opacity-40 text-xs text-slate-200 hover:bg-slate-800 hover:border-rose-500/50 flex items-center gap-2 font-mono transition-all"
          >
            <Download className="w-3.5 h-3.5 text-rose-400" /> Export JSON
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">

        {/* Left Column: Target & Phase Configuration */}
        <div className="xl:col-span-4 space-y-4">
          <div className="bg-slate-900/40 backdrop-blur-md border border-slate-800 p-5 rounded-2xl shadow-xl">
            <h4 className="text-[10px] font-black text-white uppercase tracking-[0.2em] mb-4 flex items-center gap-2">
              <Target className="w-3.5 h-3.5 text-rose-400" /> Target Configuration
            </h4>

            <div className="space-y-3">
              <div>
                <label className="text-[10px] font-bold text-slate-400 uppercase tracking-widest block mb-2">Target Hostname or URL</label>
                <input
                  className="w-full bg-slate-950/80 border border-slate-800 text-white p-3 rounded-xl focus:border-rose-400 outline-none transition-all font-mono text-xs"
                  value={target}
                  onChange={e => setTarget(e.target.value)}
                  placeholder="e.g. 127.0.0.1 or https://target.lab"
                />
              </div>

              {/* Target Presets */}
              <div>
                <span className="text-[9px] font-bold text-slate-500 uppercase tracking-widest block mb-1.5">Quick Presets</span>
                <div className="flex flex-wrap gap-1.5">
                  {TARGET_PRESETS.map((preset, idx) => (
                    <button
                      key={idx}
                      onClick={() => setTarget(preset.target)}
                      className={`px-2 py-1 rounded-lg text-[9px] font-mono border transition-all ${
                        target === preset.target
                          ? 'bg-rose-500/20 text-rose-300 border-rose-500/40'
                          : 'bg-slate-950/60 text-slate-400 border-slate-800 hover:text-white'
                      }`}
                    >
                      {preset.label}
                    </button>
                  ))}
                </div>
              </div>

              <button
                onClick={doScan}
                disabled={busy || !backendOnline || !target.trim()}
                className="w-full py-3.5 bg-rose-500 hover:bg-rose-600 disabled:opacity-50 text-white font-black rounded-xl text-xs uppercase tracking-wider shadow-lg shadow-rose-500/20 transition-all active:scale-95 flex items-center justify-center gap-2"
              >
                {busy ? (
                  <>
                    <RefreshCw className="w-4 h-4 animate-spin text-white" />
                    Executing Pipeline...
                  </>
                ) : (
                  <>
                    <Zap className="w-4 h-4 fill-white" />
                    Launch Autonomous Assessment
                  </>
                )}
              </button>
            </div>
          </div>

          {/* Modular Phases Selector */}
          <div className="bg-slate-900/40 backdrop-blur-md border border-slate-800 p-5 rounded-2xl shadow-xl">
            <div className="flex items-center justify-between mb-3">
              <h4 className="text-[10px] font-bold text-slate-300 uppercase tracking-widest flex items-center gap-2">
                <List className="w-3.5 h-3.5 text-cyan-400" /> Assessment Phases
              </h4>
              <div className="flex items-center gap-2 text-[9px] font-mono">
                <button onClick={selectAllPhases} className="text-cyan-400 hover:text-cyan-300">All</button>
                <span className="text-slate-600">|</span>
                <button onClick={clearPhases} className="text-slate-500 hover:text-slate-400">Clear</button>
              </div>
            </div>

            <div className="space-y-2">
              {allPhases.map((p, i) => {
                const selected = phases.length === 0 || phases.includes(p.name);
                const col = PHASE_COLORS[p.name] || {
                  text: 'text-slate-400', border: 'border-slate-800', bg: 'bg-slate-900/40', badge: 'bg-slate-950 text-slate-400 border-slate-800'
                };
                return (
                  <button
                    key={i}
                    onClick={() => togglePhase(p.name)}
                    className={`w-full text-left p-3 rounded-xl border transition-all ${col.bg} ${col.border} ${
                      selected ? 'opacity-100 ring-1 ring-slate-600/50' : 'opacity-40 hover:opacity-70'
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className={`text-[11px] font-black uppercase tracking-wider ${col.text}`}>
                        {p.title}
                      </span>
                      <span className="text-[10px] font-bold font-mono">
                        {selected ? '✓ ACTIVE' : 'SKIP'}
                      </span>
                    </div>
                    <p className="text-[9px] text-slate-400 mt-1 line-clamp-2 leading-relaxed">
                      {p.description}
                    </p>
                    {p.tools && (
                      <div className="flex flex-wrap gap-1 mt-2">
                        {p.tools.map((t: string) => (
                          <span key={t} className={`px-1.5 py-0.5 rounded text-[8px] font-mono border ${col.badge}`}>
                            {t}
                          </span>
                        ))}
                      </div>
                    )}
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        {/* Right Column: Scan Findings & Explorer */}
        <div className="xl:col-span-8 flex flex-col space-y-4">

          {/* Executive Summary HUD if result is available */}
          {result && (
            <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
              {[
                { label: 'Target Host', val: result.target, color: 'text-white' },
                { label: 'Phases Evaluated', val: result.phases_completed || '6/6', color: 'text-cyan-400' },
                { label: 'Total Findings', val: result.result_count ?? 0, color: 'text-amber-400' },
                { label: 'Audit Duration', val: `${result.elapsed_seconds ?? 0}s`, color: 'text-emerald-400' },
              ].map((c, i) => (
                <div key={i} className="p-3.5 bg-slate-900/60 border border-slate-800 rounded-xl">
                  <span className="text-[9px] font-bold text-slate-500 uppercase tracking-widest block mb-0.5">{c.label}</span>
                  <span className={`text-base font-black font-mono truncate block ${c.color}`}>{c.val}</span>
                </div>
              ))}
            </div>
          )}

          {/* Results Explorer Card */}
          <div className="bg-slate-950/70 border border-slate-800 rounded-2xl flex-1 flex flex-col shadow-2xl overflow-hidden min-h-[500px]">
            <div className="p-4 border-b border-slate-800/80 bg-slate-900/60 flex flex-col sm:flex-row justify-between items-start sm:items-center gap-3">
              <div className="flex items-center gap-2">
                <Search className="w-4 h-4 text-rose-400" />
                <span className="text-xs font-black text-white uppercase tracking-widest">
                  Assessment Findings & Command Traces
                </span>
              </div>

              {result && (
                <div className="relative w-full sm:w-56">
                  <Search className="w-3 h-3 absolute left-2.5 top-2.5 text-slate-500" />
                  <input
                    type="text"
                    value={searchFilter}
                    onChange={e => setSearchFilter(e.target.value)}
                    placeholder="Filter findings..."
                    className="w-full bg-slate-900 border border-slate-800 rounded-lg pl-8 pr-2 py-1 text-xs text-white placeholder-slate-500 focus:border-rose-400 outline-none font-mono"
                  />
                </div>
              )}
            </div>

            <div className="flex-1 p-4 font-mono text-xs text-slate-300 overflow-y-auto custom-scrollbar">
              {!result ? (
                <div className="flex flex-col items-center justify-center h-80 opacity-40 space-y-4">
                  <Target className="w-14 h-14 text-rose-400" />
                  <div className="text-center">
                    <p className="tracking-[0.2em] uppercase font-black text-xs text-white">Pipeline In Standby</p>
                    <p className="text-[10px] text-slate-400 mt-1 font-mono">Configure target and launch full scan to inspect reconnaissance results</p>
                  </div>
                </div>
              ) : (
                <div className="space-y-4">
                  {Object.entries(result.phases || {}).map(([phaseName, phaseData]: [string, any]) => {
                    const findings = (phaseData.findings || []).filter((f: any) => {
                      if (!searchFilter) return true;
                      const q = searchFilter.toLowerCase();
                      return (f.command || '').toLowerCase().includes(q) || (f.output || '').toLowerCase().includes(q);
                    });

                    const isExpanded = expandedPhase === phaseName;
                    const col = PHASE_COLORS[phaseName] || {
                      text: 'text-slate-300', border: 'border-slate-800', bg: 'bg-slate-900/40', badge: 'bg-slate-950 text-slate-400 border-slate-800'
                    };

                    return (
                      <div key={phaseName} className="border border-slate-800 rounded-xl overflow-hidden bg-slate-900/20">
                        <div
                          onClick={() => setExpandedPhase(isExpanded ? null : phaseName)}
                          className="flex items-center justify-between px-4 py-3 bg-slate-900/50 hover:bg-slate-900 cursor-pointer transition-all border-b border-slate-800/40"
                        >
                          <div className="flex items-center gap-3">
                            {isExpanded ? <ChevronDown className="w-4 h-4 text-rose-400" /> : <ChevronRight className="w-4 h-4 text-slate-500" />}
                            <span className={`text-xs font-black uppercase tracking-wider ${col.text}`}>
                              {phaseData.title || phaseName}
                            </span>
                            <span className="text-[10px] font-mono text-slate-500">
                              ({findings.length} probe{findings.length !== 1 ? 's' : ''})
                            </span>
                          </div>

                          <div className="flex items-center gap-2">
                            <span className={`px-2 py-0.5 rounded text-[9px] font-mono uppercase font-bold border ${
                              phaseData.status === 'done' ? 'bg-emerald-950 text-emerald-400 border-emerald-800/50' :
                              phaseData.status === 'running' ? 'bg-amber-950 text-amber-400 border-amber-800/50 animate-pulse' :
                              'bg-rose-950 text-rose-400 border-rose-800/50'
                            }`}>
                              {phaseData.status}
                            </span>
                          </div>
                        </div>

                        {isExpanded && (
                          <div className="p-4 space-y-4">
                            {findings.length === 0 ? (
                              <div className="text-center py-6 text-slate-500 text-xs italic">
                                {searchFilter ? 'No probes matching search filter.' : 'No command executions recorded in this phase.'}
                              </div>
                            ) : (
                              findings.map((finding: any, fIdx: number) => {
                                const probeId = `${phaseName}-${fIdx}`;
                                const isCopied = copiedIndex === probeId;
                                return (
                                  <div key={fIdx} className="bg-slate-950/80 border border-slate-800/80 rounded-xl p-3.5 space-y-2">
                                    <div className="flex items-center justify-between gap-2 border-b border-slate-800/60 pb-2">
                                      <div className="flex items-center gap-2 overflow-hidden">
                                        <span className="text-[10px] font-mono text-slate-500">#{fIdx + 1}</span>
                                        <code className="text-xs font-mono text-rose-300 truncate">
                                          {finding.command}
                                        </code>
                                      </div>

                                      <div className="flex items-center gap-2 shrink-0">
                                        <span className={`px-1.5 py-0.5 rounded text-[9px] font-mono font-bold ${
                                          finding.return_code === 0 ? 'bg-emerald-950/80 text-emerald-400 border border-emerald-800/40' :
                                          'bg-amber-950/80 text-amber-400 border border-amber-800/40'
                                        }`}>
                                          RC {finding.return_code}
                                        </span>
                                        <button
                                          onClick={() => copyToClipboard(finding.output || '', probeId)}
                                          className="p-1 hover:bg-slate-800 rounded text-slate-400 hover:text-white"
                                          title="Copy Raw Output"
                                        >
                                          {isCopied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                                        </button>
                                      </div>
                                    </div>

                                    <div className="relative">
                                      <pre className="text-[11px] font-mono text-slate-300 bg-slate-900/60 p-3 rounded-lg overflow-x-auto max-h-56 custom-scrollbar whitespace-pre-wrap leading-relaxed">
                                        <code>{finding.output || '(No stdout/stderr output produced)'}</code>
                                      </pre>
                                    </div>
                                  </div>
                                );
                              })
                            )}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>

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

      </div>

    </div>
  );
}
