import React, { useState, useCallback, useEffect } from 'react';
import {
  Activity, Play, Square, Pause, BarChart3, Cpu, HardDrive, Wifi,
  Database, Heart, List, Terminal, Zap, RefreshCw, ChevronDown,
  ChevronRight, AlertTriangle, CheckCircle2, Server, Layers,
  Brain, Shield, ShieldAlert, Sparkles, Download, Copy, Check,
  Search, X, HelpCircle, Code, Trash2, ArrowRight
} from 'lucide-react';
import {
  listProcesses, processStatus, terminateProcess, pauseProcess, resumeProcess,
  processDashboard, processPoolStats, processCacheStats, processClearCache,
  processResourceUsage, processPerformanceDashboard,
  processTerminateGracefully, processConfigureScaling,
  processScalePool, processHealthCheck,
  processAITriage, processAIScan, processAIQuery, processExport,
} from '../services/api';
import { notifyFeedback, getApiErrorMessage } from '../utils/apiError';

type ProcTab = 'processes' | 'anomalies' | 'dashboard' | 'pool' | 'health';

const CATEGORY_COLORS: Record<string, { badge: string; text: string }> = {
  system_core: { badge: 'text-blue-400 border-blue-500/30 bg-blue-500/10', text: 'text-blue-400' },
  security_tool: { badge: 'text-purple-400 border-purple-500/30 bg-purple-500/10', text: 'text-purple-400' },
  runtime: { badge: 'text-cyan-400 border-cyan-500/30 bg-cyan-500/10', text: 'text-cyan-400' },
  suspicious: { badge: 'text-red-400 border-red-500/30 bg-red-500/10', text: 'text-red-400' },
  untrusted_path: { badge: 'text-orange-400 border-orange-500/30 bg-orange-500/10', text: 'text-orange-400' },
  user_process: { badge: 'text-slate-300 border-slate-700 bg-slate-800/40', text: 'text-slate-300' },
};

const RISK_BADGES: Record<string, string> = {
  CRITICAL: 'bg-red-500/20 border-red-500/40 text-red-300',
  HIGH: 'bg-orange-500/20 border-orange-500/40 text-orange-300',
  MEDIUM: 'bg-amber-500/20 border-amber-500/40 text-amber-300',
  LOW: 'bg-emerald-500/20 border-emerald-500/40 text-emerald-300',
};

const SUGGESTED_QUERIES = [
  '🔥 High CPU & resource hogs',
  '🐍 Python & web servers',
  '⚔️ Active security scanners',
  '⚠️ Suspicious & /tmp execution',
  '🐧 Core system daemons',
];

export default function ProcessManager({ backendOnline }: { backendOnline: boolean }) {
  const [tab, setTab] = useState<ProcTab>('processes');
  const [procs, setProcs] = useState<any[]>([]);
  const [dash, setDash] = useState<any>(null);
  const [usage, setUsage] = useState<any>(null);
  const [pool, setPool] = useState<any>(null);
  const [cache, setCache] = useState<any>(null);
  const [health, setHealth] = useState<any>(null);
  const [perf, setPerf] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // AI Sentinel & Triage states
  const [aiScanData, setAiScanData] = useState<any>(null);
  const [triageData, setTriageData] = useState<any>(null);
  const [triageLoading, setTriageLoading] = useState(false);
  const [showTriageModal, setShowTriageModal] = useState(false);

  // Natural Language Search state
  const [aiQueryText, setAiQueryText] = useState('');
  const [aiQueryResult, setAiQueryResult] = useState<any>(null);
  const [queryLoading, setQueryLoading] = useState(false);
  const [filterText, setFilterText] = useState('');

  // Kill confirmation
  const [confirmKillPid, setConfirmKillPid] = useState<number | null>(null);
  const [confirmKillReason, setConfirmKillReason] = useState<string | null>(null);

  const showToast = (message: string, type: 'success' | 'error' | 'info' | 'warning' = 'info') => {
    notifyFeedback(type, message, 'Process Manager');
  };

  const copyToClipboard = (text: string, key: string, label = 'Copied') => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    showToast(`${label} to clipboard`, 'success');
    setTimeout(() => setCopiedKey(null), 2000);
  };

  // Load telemetry
  const loadAll = useCallback(async () => {
    if (!backendOnline) return;
    try {
      const p = await listProcesses();
      if (p?.processes) setProcs(p.processes);
    } catch {}
    try {
      const d = await processDashboard();
      if (d) setDash(d);
    } catch {}
    try {
      const u = await processResourceUsage();
      if (u) setUsage(u);
    } catch {}
    try {
      const s = await processPoolStats();
      if (s) setPool(s);
    } catch {}
    try {
      const c = await processCacheStats();
      if (c) setCache(c);
    } catch {}
    try {
      const h = await processHealthCheck();
      if (h) setHealth(h);
    } catch {}
    try {
      const p = await processPerformanceDashboard();
      if (p) setPerf(p);
    } catch {}
  }, [backendOnline]);

  useEffect(() => {
    loadAll();
    const t = setInterval(loadAll, 6000);
    return () => clearInterval(t);
  }, [loadAll]);

  // Run AI Fleet Anomaly Scan
  const doAiScan = useCallback(async () => {
    setBusy(true);
    try {
      const res = await processAIScan();
      setAiScanData(res);
      showToast(`Fleet scan evaluated ${res?.total_processes_evaluated || 0} processes (${res?.anomalies_count || 0} anomalies)`, 'success');
    } catch (e: any) {
      showToast(getApiErrorMessage(e, 'AI Scan error'), 'error');
    }
    setBusy(false);
  }, []);

  // Initial scan on mount
  useEffect(() => {
    if (backendOnline) {
      doAiScan();
    }
  }, [backendOnline, doAiScan]);

  // Run AI Triage on specific process
  const doAiTriage = async (proc: any) => {
    setTriageLoading(true);
    setShowTriageModal(true);
    try {
      let cpu = 0.0;
      let mem = 0.0;
      if (proc.last_output) {
        const mCpu = proc.last_output.match(/CPU:\s*([\d\.]+)%/);
        if (mCpu) cpu = parseFloat(mCpu[1]);
        const mMem = proc.last_output.match(/Memory:\s*([\d\.]+)%/);
        if (mMem) mem = parseFloat(mMem[1]);
      }
      const res = await processAITriage({
        pid: proc.pid,
        name: proc.name || '',
        command: proc.command || '',
        cpu_percent: cpu,
        memory_percent: mem,
        user: proc.user || '',
      });
      setTriageData(res);
    } catch (e: any) {
      showToast(getApiErrorMessage(e, 'Triage failed'), 'error');
    }
    setTriageLoading(false);
  };

  // Run Natural Language Query
  const doAiQuery = async (queryTextOverride?: string) => {
    const q = queryTextOverride !== undefined ? queryTextOverride : aiQueryText;
    if (!q.trim()) {
      setAiQueryResult(null);
      return;
    }
    setQueryLoading(true);
    try {
      const res = await processAIQuery(q);
      setAiQueryResult(res);
      showToast(res?.answer || `Matched ${res?.match_count || 0} processes`, 'info');
    } catch (e: any) {
      showToast(getApiErrorMessage(e, 'AI Query failed'), 'error');
    }
    setQueryLoading(false);
  };

  // Terminate process with safety check
  const requestTerminate = (p: any) => {
    const cmd = (p.command || '').toLowerCase();
    const isCore = p.pid === 1 || ['systemd', 'init', 'kthreadd', 'dbus', 'sshd'].some(c => cmd.includes(c));
    if (isCore) {
      setConfirmKillPid(p.pid);
      setConfirmKillReason('CRITICAL OS PROCESS: Terminating this daemon will destabilize the operating system or terminate your session.');
    } else {
      executeTerminate(p.pid);
    }
  };

  const executeTerminate = async (pid: number) => {
    setConfirmKillPid(null);
    setConfirmKillReason(null);
    try {
      const res = await terminateProcess(pid);
      if (res?.error) {
        showToast(`Termination warning: ${res.error}`, 'error');
      } else {
        showToast(`Process PID ${pid} terminated`, 'success');
      }
      loadAll();
      doAiScan();
    } catch (e: any) {
      showToast(getApiErrorMessage(e, `Failed terminating PID ${pid}`), 'error');
    }
  };

  const doPause = async (pid: number) => {
    try {
      const res = await pauseProcess(pid);
      if (res?.error) {
        showToast(`Pause notice: ${res.error}`, 'info');
      } else {
        showToast(`Paused PID ${pid}`, 'success');
      }
      loadAll();
    } catch (e: any) {
      showToast(getApiErrorMessage(e, 'Pause error'), 'error');
    }
  };

  const doResume = async (pid: number) => {
    try {
      const res = await resumeProcess(pid);
      if (res?.error) {
        showToast(`Resume notice: ${res.error}`, 'info');
      } else {
        showToast(`Resumed PID ${pid}`, 'success');
      }
      loadAll();
    } catch (e: any) {
      showToast(getApiErrorMessage(e, 'Resume error'), 'error');
    }
  };

  // Export report
  const handleExport = async (format: 'markdown' | 'json') => {
    try {
      const result = await processExport(format);
      const filename = `Process_Audit_Report_${Date.now()}.${format === 'markdown' ? 'md' : 'json'}`;
      const content = format === 'markdown' ? result : JSON.stringify(result, null, 2);
      const blob = new Blob([content], { type: format === 'markdown' ? 'text/markdown' : 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      showToast(`Exported ${format.toUpperCase()} process audit report`, 'success');
    } catch (e: any) {
      showToast(getApiErrorMessage(e, 'Export error'), 'error');
    }
  };

  // Filtered processes
  const displayedProcs = procs.filter(p => {
    // If AI query result active
    if (aiQueryResult && aiQueryResult.matching_processes) {
      const matchPids = new Set(aiQueryResult.matching_processes.map((m: any) => m.pid));
      if (!matchPids.has(p.pid)) return false;
    }
    // Text search filter
    if (filterText.trim()) {
      const f = filterText.toLowerCase();
      const cmd = (p.command || '').toLowerCase();
      const pidStr = String(p.pid);
      return cmd.includes(f) || pidStr.includes(f);
    }
    return true;
  });

  const fleetHealth = aiScanData?.fleet_health_score ?? (health?.score ?? 90);
  const healthStatus = aiScanData?.health_status ?? 'EXCELLENT';
  const anomalyCount = aiScanData?.anomalies_count ?? 0;

  return (
    <div className="space-y-6 animate-in fade-in duration-500 max-w-[1600px] mx-auto pb-12">
      {/* Header HUD with Live Telemetry & AI Guardian */}
      <div className="flex flex-col lg:flex-row justify-between items-start lg:items-center gap-4 bg-gradient-to-r from-panel/60 via-panel/40 to-panel/20 backdrop-blur-md border border-slate-800/80 p-5 rounded-2xl shadow-2xl">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-xl bg-cyan-500/10 border border-cyan-500/30 shadow-inner">
            <Activity className="w-6 h-6 text-cyan-400 animate-pulse" />
          </div>
          <div>
            <h2 className="text-2xl font-black text-white uppercase tracking-tight flex items-center gap-2">
              Process Manager
              <span className="text-[10px] px-2 py-0.5 rounded-full font-mono bg-cyan-500/20 text-cyan-300 border border-cyan-500/30">
                AI Sentinel Enabled
              </span>
            </h2>
            <p className="text-xs text-slate-400">
              Live Process Lifecycle, Resource Observability & AI Threat Triage Guardian
            </p>
          </div>
        </div>

        {/* System Resource & AI Health Badges */}
        <div className="flex flex-wrap items-center gap-2.5">
          {/* Fleet Health Gauge */}
          <div className="flex items-center gap-2 px-3 py-1.5 rounded-xl bg-ink/40 border border-slate-800 text-[11px] font-mono">
            <span className={`w-2 h-2 rounded-full ${fleetHealth >= 80 ? 'bg-emerald-400 animate-pulse' : fleetHealth >= 60 ? 'bg-amber-400' : 'bg-red-400'}`} />
            <span className="text-slate-400">Fleet Health:</span>
            <span className={`font-bold ${fleetHealth >= 80 ? 'text-emerald-400' : fleetHealth >= 60 ? 'text-amber-400' : 'text-red-400'}`}>
              {fleetHealth}/100
            </span>
          </div>

          {/* System CPU */}
          <div className="flex items-center gap-2 px-3 py-1.5 rounded-xl bg-ink/40 border border-slate-800 text-[11px] font-mono">
            <Cpu className="w-3.5 h-3.5 text-nexus-blue" />
            <span className="text-slate-400">CPU:</span>
            <span className="text-white font-bold">{dash?.system_cpu_percent ?? 0}%</span>
          </div>

          {/* System RAM */}
          <div className="flex items-center gap-2 px-3 py-1.5 rounded-xl bg-ink/40 border border-slate-800 text-[11px] font-mono">
            <HardDrive className="w-3.5 h-3.5 text-purple-400" />
            <span className="text-slate-400">RAM:</span>
            <span className="text-white font-bold">{dash?.system_memory_percent ?? 0}%</span>
          </div>

          {/* Anomalies Badge */}
          {anomalyCount > 0 && (
            <button
              onClick={() => setTab('anomalies')}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-red-500/20 border border-red-500/40 text-red-300 text-[11px] font-mono font-bold animate-bounce"
            >
              <AlertTriangle className="w-3.5 h-3.5 text-red-400" />
              <span>{anomalyCount} Anomalies</span>
            </button>
          )}

          {/* Quick Action Buttons */}
          <button
            onClick={doAiScan}
            disabled={busy}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-purple-500/20 hover:bg-purple-500/30 border border-purple-500/40 text-purple-200 text-xs font-semibold transition-all shadow-sm"
          >
            <Brain className="w-3.5 h-3.5 text-purple-300" />
            <span>AI Fleet Scan</span>
          </button>

          <button
            onClick={() => handleExport('markdown')}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-slate-800/80 hover:bg-slate-700 border border-slate-700 text-slate-300 text-xs font-semibold transition-all shadow-sm"
            title="Export Markdown Audit Report"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Audit.md</span>
          </button>
        </div>
      </div>

      {/* Navigation Tabs */}
      <div className="flex gap-2 border-b border-slate-800/80 pb-2 flex-wrap">
        {[
          { id: 'processes' as ProcTab, label: `Active Processes (${procs.length})`, icon: <List className="w-3.5 h-3.5" /> },
          { id: 'anomalies' as ProcTab, label: `AI Sentinel & Anomalies (${anomalyCount})`, icon: <Brain className="w-3.5 h-3.5" />, badge: anomalyCount > 0 ? anomalyCount : null },
          { id: 'dashboard' as ProcTab, label: 'System Resources', icon: <BarChart3 className="w-3.5 h-3.5" /> },
          { id: 'pool' as ProcTab, label: 'Worker Pool & Cache', icon: <Layers className="w-3.5 h-3.5" /> },
          { id: 'health' as ProcTab, label: 'System Health Checks', icon: <Heart className="w-3.5 h-3.5" /> },
        ].map(t => {
          const active = tab === t.id;
          return (
            <button
              key={t.id}
              onClick={() => setTab(t.id)}
              className={`flex items-center gap-2 px-4 py-2.5 rounded-xl text-xs font-bold transition-all ${
                active
                  ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/40 shadow-md'
                  : 'text-slate-400 hover:text-white hover:bg-slate-800/30 border border-transparent'
              }`}
            >
              {t.icon}
              <span>{t.label}</span>
              {t.badge && (
                <span className="px-1.5 py-0.2 rounded-full text-[10px] bg-red-500 text-white font-mono">
                  {t.badge}
                </span>
              )}
            </button>
          );
        })}
      </div>

      {/* TAB 1: ACTIVE PROCESSES WITH AI QUERY & TRIAGE */}
      {tab === 'processes' && (
        <div className="space-y-4">
          {/* AI Natural Language Query & Filter Bar */}
          <div className="bg-panel/40 border border-slate-800/80 p-4 rounded-2xl shadow-xl space-y-3">
            <div className="flex flex-col md:flex-row items-center gap-2">
              <div className="relative flex-1 w-full">
                <Search className="w-4 h-4 text-purple-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                <input
                  className="w-full bg-ink/70 border border-slate-800 text-white pl-10 pr-24 py-2.5 rounded-xl text-xs font-mono focus:border-purple-500 focus:ring-1 focus:ring-purple-500 outline-none transition-all placeholder:text-slate-500"
                  value={aiQueryText}
                  onChange={e => setAiQueryText(e.target.value)}
                  onKeyDown={e => e.key === 'Enter' && doAiQuery()}
                  placeholder="Ask AI Sentinel about running processes (e.g. 'high CPU', 'Python servers', 'active scanners')..."
                />
                <button
                  onClick={() => doAiQuery()}
                  disabled={queryLoading}
                  className="absolute right-1.5 top-1/2 -translate-y-1/2 px-3 py-1.5 bg-purple-500/20 hover:bg-purple-500/30 text-purple-300 border border-purple-500/40 rounded-lg text-[10px] font-mono font-bold transition-all flex items-center gap-1"
                >
                  <Brain className="w-3 h-3 text-purple-400" />
                  <span>{queryLoading ? 'Thinking...' : 'Ask AI'}</span>
                </button>
              </div>

              {/* Quick Substring Filter */}
              <div className="w-full md:w-56">
                <input
                  className="w-full bg-ink/70 border border-slate-800 text-white px-3 py-2.5 rounded-xl text-xs font-mono focus:border-cyan-500 outline-none transition-all placeholder:text-slate-600"
                  value={filterText}
                  onChange={e => setFilterText(e.target.value)}
                  placeholder="Grep name or PID..."
                />
              </div>
            </div>

            {/* Suggested Prompt Chips */}
            <div className="flex flex-wrap items-center gap-1.5 pt-1">
              <span className="text-[10px] font-mono text-slate-500 uppercase tracking-widest mr-1">Suggestions:</span>
              {SUGGESTED_QUERIES.map((sq, idx) => (
                <button
                  key={idx}
                  onClick={() => {
                    setAiQueryText(sq);
                    doAiQuery(sq);
                  }}
                  className="px-2.5 py-1 rounded-lg bg-ink/60 hover:bg-purple-500/20 border border-slate-800 hover:border-purple-500/40 text-[10px] font-mono text-slate-300 transition-all"
                >
                  {sq}
                </button>
              ))}
              {aiQueryResult && (
                <button
                  onClick={() => {
                    setAiQueryResult(null);
                    setAiQueryText('');
                  }}
                  className="ml-auto text-[10px] font-mono text-purple-400 hover:text-purple-300 flex items-center gap-1"
                >
                  <X className="w-3 h-3" />
                  <span>Clear AI Filter</span>
                </button>
              )}
            </div>

            {/* AI Query Answer Summary Banner */}
            {aiQueryResult && (
              <div className="p-3 rounded-xl bg-purple-500/10 border border-purple-500/30 flex items-center justify-between animate-in fade-in duration-300">
                <div className="flex items-center gap-2">
                  <Brain className="w-4 h-4 text-purple-400 shrink-0" />
                  <span className="text-xs text-purple-200 font-mono font-medium">
                    {aiQueryResult.answer}
                  </span>
                </div>
                <span className="text-[10px] px-2 py-0.5 rounded bg-purple-500/20 text-purple-300 font-mono font-bold">
                  {aiQueryResult.match_count} PIDs
                </span>
              </div>
            )}
          </div>

          {/* Process Table Card */}
          <div className="bg-panel/40 border border-slate-800/80 rounded-2xl overflow-hidden shadow-2xl">
            <div className="px-5 py-3.5 bg-slate-900/60 border-b border-slate-800/80 flex justify-between items-center">
              <div className="flex items-center gap-2">
                <List className="w-4 h-4 text-cyan-400" />
                <span className="text-xs font-black text-white uppercase tracking-wider">
                  Process Inventory ({displayedProcs.length} / {procs.length})
                </span>
              </div>
              <button
                onClick={loadAll}
                className="text-[10px] font-mono text-slate-400 hover:text-white flex items-center gap-1"
              >
                <RefreshCw className="w-3 h-3" />
                <span>Refresh</span>
              </button>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-800/80 text-[10px] font-mono uppercase tracking-widest text-slate-500 bg-ink/30">
                    <th className="py-3 px-4">PID</th>
                    <th className="py-3 px-4">Command / Executable</th>
                    <th className="py-3 px-4">Classification</th>
                    <th className="py-3 px-4">Resource Usage</th>
                    <th className="py-3 px-4">Status</th>
                    <th className="py-3 px-4 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/40 text-xs font-mono">
                  {displayedProcs.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="py-12 text-center text-slate-500 italic">
                        No processes matching active filters
                      </td>
                    </tr>
                  ) : (
                    displayedProcs.map(p => {
                      const cmd = p.command || p.name || 'unknown';
                      const isRunning = p.status === 'running';
                      const isPaused = p.status === 'paused';

                      // Extract CPU/RAM
                      let cpu = 0.0;
                      let mem = 0.0;
                      if (p.last_output) {
                        const mCpu = p.last_output.match(/CPU:\s*([\d\.]+)%/);
                        if (mCpu) cpu = parseFloat(mCpu[1]);
                        const mMem = p.last_output.match(/Memory:\s*([\d\.]+)%/);
                        if (mMem) mem = parseFloat(mMem[1]);
                      }

                      // Quick heuristics for table tag
                      let tag = 'user_process';
                      let catLabel = 'User Process';
                      const cmdLower = cmd.toLowerCase();
                      if (p.pid === 1 || ['systemd', 'init', 'kworker', 'dbus'].some(c => cmdLower.includes(c))) {
                        tag = 'system_core';
                        catLabel = 'Core OS Daemon';
                      } else if (['nmap', 'sqlmap', 'hydra', 'nuclei', 'metasploit', 'wireshark'].some(c => cmdLower.includes(c))) {
                        tag = 'security_tool';
                        catLabel = 'Security Tool';
                      } else if (['python', 'node', 'nginx', 'apache', 'postgres'].some(c => cmdLower.includes(c))) {
                        tag = 'runtime';
                        catLabel = 'Runtime / Server';
                      } else if (['/tmp', '/dev/shm'].some(c => cmdLower.includes(c))) {
                        tag = 'untrusted_path';
                        catLabel = 'Untrusted Path';
                      }

                      const badgeStyle = CATEGORY_COLORS[tag] || CATEGORY_COLORS.user_process;

                      return (
                        <tr key={p.pid} className="hover:bg-slate-800/30 transition-colors group">
                          {/* PID */}
                          <td className="py-3 px-4 font-bold text-slate-300">
                            {p.pid}
                          </td>

                          {/* Command Line */}
                          <td className="py-3 px-4 max-w-md truncate" title={cmd}>
                            <div className="flex items-center gap-1.5">
                              <span className="text-slate-200 truncate">{cmd}</span>
                              <button
                                onClick={() => copyToClipboard(cmd, `cmd-${p.pid}`, 'Command')}
                                className="opacity-0 group-hover:opacity-100 p-1 text-slate-500 hover:text-white transition-opacity"
                              >
                                {copiedKey === `cmd-${p.pid}` ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                              </button>
                            </div>
                          </td>

                          {/* AI Classification Badge */}
                          <td className="py-3 px-4">
                            <span className={`px-2 py-0.5 rounded text-[10px] border uppercase tracking-wider font-bold ${badgeStyle.badge}`}>
                              {catLabel}
                            </span>
                          </td>

                          {/* Resource Usage */}
                          <td className="py-3 px-4">
                            <div className="flex items-center gap-3">
                              <span className={`text-[11px] ${cpu > 70 ? 'text-red-400 font-bold' : cpu > 30 ? 'text-amber-400' : 'text-slate-400'}`}>
                                CPU: {cpu}%
                              </span>
                              <span className="text-[11px] text-slate-500">
                                RAM: {mem}%
                              </span>
                            </div>
                          </td>

                          {/* Status */}
                          <td className="py-3 px-4">
                            <span className={`px-2 py-0.5 rounded-full text-[9px] uppercase tracking-widest font-bold ${
                              isRunning ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/30' :
                              isPaused ? 'bg-amber-500/10 text-amber-400 border border-amber-500/30' :
                              'bg-slate-800 text-slate-400'
                            }`}>
                              {p.status || 'running'}
                            </span>
                          </td>

                          {/* Actions */}
                          <td className="py-3 px-4 text-right">
                            <div className="flex items-center justify-end gap-1.5">
                              {/* 1-Click AI Triage */}
                              <button
                                onClick={() => doAiTriage(p)}
                                className="flex items-center gap-1 px-2.5 py-1 rounded-lg bg-purple-500/20 hover:bg-purple-500/30 border border-purple-500/40 text-purple-300 text-[10px] font-bold transition-all shadow-sm"
                                title="Run AI Threat Triage"
                              >
                                <Brain className="w-3 h-3 text-purple-400" />
                                <span>AI Triage</span>
                              </button>

                              {/* Pause / Resume */}
                              {isRunning && (
                                <button
                                  onClick={() => doPause(p.pid)}
                                  className="p-1 rounded-lg bg-amber-500/10 hover:bg-amber-500/20 border border-amber-500/30 text-amber-300 transition-all"
                                  title="Pause (SIGSTOP)"
                                >
                                  <Pause className="w-3.5 h-3.5" />
                                </button>
                              )}
                              {isPaused && (
                                <button
                                  onClick={() => doResume(p.pid)}
                                  className="p-1 rounded-lg bg-emerald-500/10 hover:bg-emerald-500/20 border border-emerald-500/30 text-emerald-300 transition-all"
                                  title="Resume (SIGCONT)"
                                >
                                  <Play className="w-3.5 h-3.5" />
                                </button>
                              )}

                              {/* Terminate with Safe-Kill Guard */}
                              <button
                                onClick={() => requestTerminate(p)}
                                className="p-1 rounded-lg bg-red-500/10 hover:bg-red-500/20 border border-red-500/30 text-red-400 hover:text-red-300 transition-all"
                                title="Terminate (SIGTERM)"
                              >
                                <Square className="w-3.5 h-3.5" />
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: AI SENTINEL & ANOMALIES */}
      {tab === 'anomalies' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {/* Health Score Card */}
            <div className="bg-panel/40 border border-slate-800/80 p-5 rounded-2xl flex flex-col justify-between shadow-xl">
              <span className="text-[10px] font-mono uppercase tracking-widest text-slate-400">Fleet Health Rating</span>
              <div className="my-2">
                <div className="flex items-baseline gap-2">
                  <span className="text-4xl font-black text-white">{fleetHealth}</span>
                  <span className="text-xs text-slate-500 font-mono">/ 100</span>
                </div>
                <div className="w-full h-2 bg-slate-800 rounded-full mt-2 overflow-hidden">
                  <div
                    className="h-full rounded-full transition-all duration-700"
                    style={{
                      width: `${fleetHealth}%`,
                      background: fleetHealth >= 80 ? '#10b981' : fleetHealth >= 60 ? '#f59e0b' : '#ef4444',
                    }}
                  />
                </div>
              </div>
              <span className={`text-[10px] font-mono font-bold uppercase ${fleetHealth >= 80 ? 'text-emerald-400' : 'text-amber-400'}`}>
                Status: {healthStatus}
              </span>
            </div>

            {/* Evaluated Total */}
            <div className="bg-panel/40 border border-slate-800/80 p-5 rounded-2xl flex flex-col justify-between shadow-xl">
              <span className="text-[10px] font-mono uppercase tracking-widest text-slate-400">Evaluated Processes</span>
              <div className="my-2">
                <span className="text-4xl font-black text-white">
                  {aiScanData?.total_processes_evaluated || procs.length}
                </span>
                <p className="text-[10px] text-slate-400 mt-1">Host active threads and daemons</p>
              </div>
              <span className="text-[10px] font-mono text-slate-500">Continuous Heuristic Sentinel</span>
            </div>

            {/* Flagged Anomalies */}
            <div className="bg-panel/40 border border-slate-800/80 p-5 rounded-2xl flex flex-col justify-between shadow-xl">
              <span className="text-[10px] font-mono uppercase tracking-widest text-slate-400">Flagged Anomalies</span>
              <div className="my-2">
                <span className={`text-4xl font-black ${anomalyCount > 0 ? 'text-red-400' : 'text-emerald-400'}`}>
                  {anomalyCount}
                </span>
                <p className="text-[10px] text-slate-400 mt-1">
                  {anomalyCount > 0 ? 'Requires operator review' : 'No critical anomalies detected'}
                </p>
              </div>
              <button
                onClick={doAiScan}
                disabled={busy}
                className="text-[10px] font-mono text-purple-400 hover:text-purple-300 flex items-center gap-1 w-fit"
              >
                <RefreshCw className="w-3 h-3" />
                <span>Re-scan Fleet</span>
              </button>
            </div>
          </div>

          {/* Anomaly Cards List */}
          <div className="space-y-3">
            <h4 className="text-xs font-black text-white uppercase tracking-[0.2em] flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-red-400" />
              Prioritized Anomalies & Threat Warnings
            </h4>

            {(!aiScanData?.anomalies || aiScanData.anomalies.length === 0) ? (
              <div className="p-12 border border-slate-800/80 rounded-2xl bg-panel/20 text-center space-y-2">
                <CheckCircle2 className="w-8 h-8 text-emerald-400 mx-auto" />
                <h5 className="text-sm font-bold text-white">System Fleet Operating Nominally</h5>
                <p className="text-xs text-slate-400 max-w-md mx-auto">
                  No runaway CPU processes, unauthorized /tmp paths, or suspicious shell sockets detected.
                </p>
              </div>
            ) : (
              aiScanData.anomalies.map((anom: any, idx: number) => (
                <div
                  key={idx}
                  className="p-4 rounded-2xl bg-panel/40 border border-red-500/30 shadow-xl flex flex-col md:flex-row md:items-center justify-between gap-4"
                >
                  <div className="space-y-1.5">
                    <div className="flex items-center gap-2.5">
                      <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-slate-800 text-slate-300">
                        PID {anom.pid}
                      </span>
                      <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border uppercase ${RISK_BADGES[anom.risk_level] || RISK_BADGES.MEDIUM}`}>
                        {anom.risk_level}
                      </span>
                      <span className="text-xs font-bold text-white font-mono">
                        {anom.category}
                      </span>
                    </div>
                    <code className="text-xs text-slate-300 font-mono block break-all">
                      {anom.command}
                    </code>
                    <div className="flex flex-wrap gap-1 text-[10px] text-red-300 font-mono">
                      {anom.reasons?.map((r: string, ridx: number) => (
                        <span key={ridx} className="px-2 py-0.5 rounded bg-red-950/60 border border-red-500/30">
                          {r}
                        </span>
                      ))}
                    </div>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      onClick={() => doAiTriage({ pid: anom.pid, command: anom.command })}
                      className="px-3 py-1.5 rounded-xl bg-purple-500/20 hover:bg-purple-500/30 border border-purple-500/40 text-purple-300 text-xs font-bold font-mono transition-all flex items-center gap-1.5"
                    >
                      <Brain className="w-3.5 h-3.5" />
                      <span>Deep Triage</span>
                    </button>
                    <button
                      onClick={() => executeTerminate(anom.pid)}
                      className="px-3 py-1.5 rounded-xl bg-red-500/20 hover:bg-red-500/30 border border-red-500/40 text-red-300 text-xs font-bold font-mono transition-all flex items-center gap-1.5"
                    >
                      <Square className="w-3.5 h-3.5" />
                      <span>Terminate</span>
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* TAB 3: SYSTEM RESOURCES & PERFORMANCE */}
      {tab === 'dashboard' && dash && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <div className="bg-panel/40 border border-slate-800/80 p-4 rounded-2xl">
              <span className="text-[10px] font-mono text-slate-400 uppercase">System CPU</span>
              <div className="text-2xl font-black text-white mt-1">{dash.system_cpu_percent}%</div>
            </div>
            <div className="bg-panel/40 border border-slate-800/80 p-4 rounded-2xl">
              <span className="text-[10px] font-mono text-slate-400 uppercase">System Memory</span>
              <div className="text-2xl font-black text-white mt-1">{dash.system_memory_percent}%</div>
            </div>
            <div className="bg-panel/40 border border-slate-800/80 p-4 rounded-2xl">
              <span className="text-[10px] font-mono text-slate-400 uppercase">Managed Processes</span>
              <div className="text-2xl font-black text-white mt-1">{dash.active_processes_count}</div>
            </div>
            <div className="bg-panel/40 border border-slate-800/80 p-4 rounded-2xl">
              <span className="text-[10px] font-mono text-slate-400 uppercase">Worker Pool Size</span>
              <div className="text-2xl font-black text-white mt-1">{dash.pool_size}</div>
            </div>
          </div>

          {/* Performance Dashboard breakdown */}
          {perf && (
            <div className="bg-panel/40 border border-slate-800/80 p-5 rounded-2xl space-y-3">
              <h4 className="text-xs font-black text-white uppercase tracking-[0.2em] flex items-center gap-2">
                <BarChart3 className="w-4 h-4 text-cyan-400" />
                Performance Telemetry
              </h4>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs font-mono">
                <div className="p-3 bg-ink/50 border border-slate-800 rounded-xl">
                  <span className="text-slate-500 block text-[10px]">CPU Cores</span>
                  <span className="text-white font-bold">{perf.cpu_count || 'N/A'}</span>
                </div>
                <div className="p-3 bg-ink/50 border border-slate-800 rounded-xl">
                  <span className="text-slate-500 block text-[10px]">Total Memory (MB)</span>
                  <span className="text-white font-bold">{perf.total_memory_mb || 'N/A'} MB</span>
                </div>
                <div className="p-3 bg-ink/50 border border-slate-800 rounded-xl">
                  <span className="text-slate-500 block text-[10px]">Cached Commands</span>
                  <span className="text-white font-bold">{perf.cache_entries_count || 0}</span>
                </div>
                <div className="p-3 bg-ink/50 border border-slate-800 rounded-xl">
                  <span className="text-slate-500 block text-[10px]">Auto-Scaling</span>
                  <span className="text-emerald-400 font-bold">{perf.auto_scaling_enabled ? 'ENABLED' : 'DISABLED'}</span>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB 4: WORKER POOL & CACHE */}
      {tab === 'pool' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="bg-panel/40 border border-slate-800/80 p-5 rounded-2xl space-y-3">
              <h4 className="text-xs font-black text-white uppercase tracking-[0.2em] flex items-center gap-2">
                <Layers className="w-4 h-4 text-purple-400" />
                Process Worker Pool
              </h4>
              <div className="space-y-2 text-xs font-mono">
                <div className="flex justify-between py-1 border-b border-slate-800">
                  <span className="text-slate-400">Total Workers:</span>
                  <span className="text-white font-bold">{pool?.total_workers || 0}</span>
                </div>
                <div className="flex justify-between py-1 border-b border-slate-800">
                  <span className="text-slate-400">Busy Workers:</span>
                  <span className="text-amber-400 font-bold">{pool?.busy_workers || 0}</span>
                </div>
                <div className="flex justify-between py-1 border-b border-slate-800">
                  <span className="text-slate-400">Idle Workers:</span>
                  <span className="text-emerald-400 font-bold">{pool?.idle_workers || 0}</span>
                </div>
              </div>
            </div>

            <div className="bg-panel/40 border border-slate-800/80 p-5 rounded-2xl space-y-3">
              <div className="flex justify-between items-center">
                <h4 className="text-xs font-black text-white uppercase tracking-[0.2em] flex items-center gap-2">
                  <Database className="w-4 h-4 text-cyan-400" />
                  Process Output Cache
                </h4>
                <button
                  onClick={async () => {
                    await processClearCache();
                    showToast('Process output cache cleared', 'success');
                    loadAll();
                  }}
                  className="px-2.5 py-1 rounded-lg bg-red-500/10 hover:bg-red-500/20 text-red-300 text-[10px] font-mono border border-red-500/30 flex items-center gap-1"
                >
                  <Trash2 className="w-3 h-3" />
                  <span>Clear Cache</span>
                </button>
              </div>
              <div className="space-y-2 text-xs font-mono">
                <div className="flex justify-between py-1 border-b border-slate-800">
                  <span className="text-slate-400">Total Entries:</span>
                  <span className="text-white font-bold">{cache?.total_entries || 0}</span>
                </div>
                <div className="flex justify-between py-1 border-b border-slate-800">
                  <span className="text-slate-400">Cache Hits:</span>
                  <span className="text-emerald-400 font-bold">{cache?.hits || 0}</span>
                </div>
                <div className="flex justify-between py-1 border-b border-slate-800">
                  <span className="text-slate-400">Cache Misses:</span>
                  <span className="text-slate-400 font-bold">{cache?.misses || 0}</span>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 5: SYSTEM HEALTH */}
      {tab === 'health' && health && (
        <div className="bg-panel/40 border border-slate-800/80 p-5 rounded-2xl space-y-4 shadow-xl">
          <div className="flex justify-between items-center pb-3 border-b border-slate-800">
            <h4 className="text-xs font-black text-white uppercase tracking-[0.2em] flex items-center gap-2">
              <Heart className="w-4 h-4 text-red-400" />
              Process Manager Host Health Check
            </h4>
            <span className={`px-3 py-1 rounded-xl text-xs font-mono font-bold uppercase ${
              health.status === 'healthy' ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40' : 'bg-red-500/20 text-red-300 border border-red-500/40'
            }`}>
              {health.status}
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs font-mono">
            <div className="p-3 bg-ink/50 border border-slate-800 rounded-xl">
              <span className="text-slate-500 text-[10px] block">Overall Score</span>
              <span className="text-xl font-bold text-white">{health.score}/100</span>
            </div>
            <div className="p-3 bg-ink/50 border border-slate-800 rounded-xl">
              <span className="text-slate-500 text-[10px] block">Subprocess Execution Engine</span>
              <span className="text-emerald-400 font-bold">{health.checks?.subprocess || 'PASS'}</span>
            </div>
            <div className="p-3 bg-ink/50 border border-slate-800 rounded-xl">
              <span className="text-slate-500 text-[10px] block">Database Storage Link</span>
              <span className="text-emerald-400 font-bold">{health.checks?.database || 'PASS'}</span>
            </div>
          </div>
        </div>
      )}

      {/* SLIDE-OUT AI PROCESS TRIAGE DRAWER / MODAL */}
      {showTriageModal && (
        <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4 animate-in fade-in duration-200">
          <div className="bg-panel border border-slate-800 rounded-2xl w-full max-w-2xl max-h-[85vh] flex flex-col shadow-2xl overflow-hidden">
            {/* Modal Header */}
            <div className="p-4 border-b border-slate-800/80 bg-slate-900/60 flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <Brain className="w-5 h-5 text-purple-400" />
                <div>
                  <h3 className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2">
                    AI Process Threat Triage
                    {triageData && (
                      <span className="text-slate-400 font-mono text-xs">
                        (PID {triageData.pid})
                      </span>
                    )}
                  </h3>
                </div>
              </div>
              <button
                onClick={() => setShowTriageModal(false)}
                className="text-slate-400 hover:text-white p-1 rounded-lg hover:bg-slate-800"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Modal Body */}
            <div className="p-5 overflow-y-auto space-y-4 font-mono text-xs flex-1">
              {triageLoading ? (
                <div className="py-16 text-center space-y-3">
                  <Brain className="w-10 h-10 text-purple-400 animate-pulse mx-auto" />
                  <p className="text-slate-300 font-bold">Analyzing process behavior & threat indicators...</p>
                  <p className="text-slate-500 text-[10px]">Evaluating command syntax, execution paths, and safe-to-kill verdict</p>
                </div>
              ) : triageData ? (
                <>
                  {/* Top Verdict Row */}
                  <div className="grid grid-cols-2 gap-3">
                    <div className="p-3 rounded-xl bg-ink/50 border border-slate-800 space-y-1">
                      <span className="text-[10px] text-slate-500 uppercase tracking-widest block">Threat Risk Level</span>
                      <span className={`inline-block px-2.5 py-0.5 rounded text-xs font-black border uppercase ${RISK_BADGES[triageData.risk_level] || RISK_BADGES.LOW}`}>
                        {triageData.risk_level} RISK
                      </span>
                    </div>

                    <div className="p-3 rounded-xl bg-ink/50 border border-slate-800 space-y-1">
                      <span className="text-[10px] text-slate-500 uppercase tracking-widest block">Safe to Kill?</span>
                      <span className={`inline-block px-2.5 py-0.5 rounded text-xs font-black border uppercase ${
                        triageData.safe_to_kill ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40' : 'bg-red-500/20 text-red-300 border-red-500/40'
                      }`}>
                        {triageData.safe_kill_verdict}
                      </span>
                    </div>
                  </div>

                  {/* Plain-English Behavioral Explanation */}
                  <div className="p-4 rounded-xl bg-panel/60 border border-slate-800 space-y-1.5">
                    <span className="text-[10px] font-bold text-purple-400 uppercase tracking-widest block flex items-center gap-1.5">
                      <Sparkles className="w-3 h-3 text-purple-400" />
                      Plain-English Behavioral Explanation
                    </span>
                    <p className="text-xs text-slate-200 leading-relaxed font-sans">
                      {triageData.summary}
                    </p>
                  </div>

                  {/* Safety & Termination Impact */}
                  <div className="p-4 rounded-xl bg-panel/60 border border-slate-800 space-y-1.5">
                    <span className="text-[10px] font-bold text-cyan-400 uppercase tracking-widest block flex items-center gap-1.5">
                      <Shield className="w-3 h-3 text-cyan-400" />
                      Termination Impact Analysis
                    </span>
                    <p className="text-xs text-slate-300 leading-relaxed font-sans">
                      {triageData.safe_kill_details}
                    </p>
                  </div>

                  {/* Command & Metadata */}
                  <div className="p-3 rounded-xl bg-black/60 border border-slate-800 space-y-1">
                    <span className="text-[10px] text-slate-500 uppercase tracking-widest block">Full Command Line</span>
                    <code className="text-xs text-emerald-300 break-all select-all block">
                      {triageData.command}
                    </code>
                  </div>

                  {/* Actionable Advice */}
                  <div className="p-4 rounded-xl bg-purple-500/10 border border-purple-500/30 space-y-1">
                    <span className="text-[10px] font-bold text-purple-300 uppercase tracking-widest block">
                      Recommended Operator Action
                    </span>
                    <p className="text-xs text-purple-200 font-sans">
                      {triageData.recommendation}
                    </p>
                  </div>
                </>
              ) : null}
            </div>

            {/* Modal Footer Actions */}
            {triageData && (
              <div className="p-4 border-t border-slate-800/80 bg-slate-900/60 flex items-center justify-between">
                <button
                  onClick={() => copyToClipboard(triageData.command, 'modal-cmd', 'Command')}
                  className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-mono flex items-center gap-1.5"
                >
                  {copiedKey === 'modal-cmd' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>Copy Command</span>
                </button>

                <div className="flex items-center gap-2">
                  <button
                    onClick={() => {
                      setShowTriageModal(false);
                      requestTerminate(triageData);
                    }}
                    className={`px-4 py-1.5 rounded-lg text-xs font-mono font-bold flex items-center gap-1.5 ${
                      triageData.safe_to_kill
                        ? 'bg-red-500/20 hover:bg-red-500/30 border border-red-500/40 text-red-300'
                        : 'bg-red-950/80 hover:bg-red-900 border border-red-700 text-red-200'
                    }`}
                  >
                    <Square className="w-3.5 h-3.5" />
                    <span>Terminate Process</span>
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* SAFE-KILL CONFIRMATION WARNING MODAL */}
      {confirmKillPid && (
        <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4 animate-in fade-in duration-200">
          <div className="bg-panel border border-red-500/50 rounded-2xl w-full max-w-lg p-5 shadow-2xl space-y-4">
            <div className="flex items-center gap-3">
              <div className="p-2.5 rounded-xl bg-red-500/20 border border-red-500/40 text-red-400">
                <ShieldAlert className="w-6 h-6 animate-pulse" />
              </div>
              <div>
                <h3 className="text-base font-bold text-white uppercase tracking-tight">
                  High-Risk Process Termination Warning
                </h3>
                <span className="text-xs text-red-400 font-mono">PID {confirmKillPid}</span>
              </div>
            </div>

            <p className="text-xs text-slate-300 leading-relaxed font-sans bg-red-950/40 border border-red-500/30 p-3 rounded-xl">
              {confirmKillReason}
            </p>

            <div className="flex items-center justify-end gap-2 pt-2">
              <button
                onClick={() => {
                  setConfirmKillPid(null);
                  setConfirmKillReason(null);
                }}
                className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-mono font-bold"
              >
                Cancel (Safe)
              </button>
              <button
                onClick={() => executeTerminate(confirmKillPid)}
                className="px-4 py-2 rounded-xl bg-red-600 hover:bg-red-500 text-white text-xs font-mono font-bold shadow-lg"
              >
                Force Terminate Anyway
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
