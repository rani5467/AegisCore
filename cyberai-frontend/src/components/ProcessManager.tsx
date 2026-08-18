import React, { useState, useCallback, useEffect } from 'react';
import { Activity, Play, Square, Pause, PlayIcon, BarChart3, Cpu, HardDrive, Wifi, Database, Heart, List, Terminal, Zap, RefreshCw, ChevronDown, ChevronRight, AlertTriangle, CheckCircle2, Server, Layers } from 'lucide-react';
import {
  listProcesses, processStatus, terminateProcess, pauseProcess, resumeProcess,
  processDashboard, executeCommandAsync, getAsyncTaskResult,
  processPoolStats, processCacheStats, processClearCache,
  processResourceUsage, processPerformanceDashboard,
  processTerminateGracefully, processConfigureScaling,
  processScalePool, processHealthCheck,
} from '../services/api';

type ProcTab = 'processes' | 'dashboard' | 'async' | 'pool' | 'health';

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
  const [output, setOutput] = useState('');
  const [selectedPid, setSelectedPid] = useState<number | null>(null);
  const [detail, setDetail] = useState<any>(null);
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [cmdText, setCmdText] = useState('');
  const [taskId, setTaskId] = useState('');
  const [taskResult, setTaskResult] = useState<any>(null);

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

  useEffect(() => { loadAll(); const t = setInterval(loadAll, 5000); return () => clearInterval(t); }, [loadAll]);

  const doTerminate = useCallback(async (pid: number) => {
    setOutput(`[~] Terminating PID ${pid}...`);
    try {
      const res = await terminateProcess(pid);
      setOutput(`[+] Terminated PID ${pid}: ${JSON.stringify(res)}`);
      loadAll();
    } catch (e: any) { setOutput(`[!] ${e.message}`); }
  }, [loadAll]);

  const doPause = useCallback(async (pid: number) => {
    try {
      await pauseProcess(pid);
      setOutput(`[+] Paused PID ${pid}`);
      loadAll();
    } catch (e: any) { setOutput(`[!] ${e.message}`); }
  }, [loadAll]);

  const doResume = useCallback(async (pid: number) => {
    try {
      await resumeProcess(pid);
      setOutput(`[+] Resumed PID ${pid}`);
      loadAll();
    } catch (e: any) { setOutput(`[!] ${e.message}`); }
  }, [loadAll]);

  const doStatus = useCallback(async (pid: number) => {
    setSelectedPid(pid);
    try {
      const res = await processStatus(pid);
      setDetail(res);
    } catch (e: any) { setOutput(`[!] ${e.message}`); }
  }, []);

  const doExecuteAsync = useCallback(async () => {
    if (!cmdText) return;
    setBusy(true);
    setOutput(`[~] Submitting: ${cmdText}...`);
    try {
      const res = await executeCommandAsync(cmdText);
      setTaskId(res?.task_id || '');
      setOutput(`[+] Task submitted: ${res?.task_id}. Poll for results.`);
    } catch (e: any) { setOutput(`[!] ${e.message}`); }
    setBusy(false);
  }, [cmdText]);

  const doPollTask = useCallback(async () => {
    if (!taskId) return;
    try {
      const res = await getAsyncTaskResult(taskId);
      setTaskResult(res);
      setOutput(`[+] Task ${taskId}: ${res?.status || 'unknown'}`);
    } catch (e: any) { setOutput(`[!] ${e.message}`); }
  }, [taskId]);

  const doClearCache = useCallback(async () => {
    try {
      await processClearCache();
      setOutput('[+] Cache cleared');
      loadAll();
    } catch (e: any) { setOutput(`[!] ${e.message}`); }
  }, [loadAll]);

  const STATUS_COLORS: Record<string, string> = {
    running: 'text-emerald-400',
    paused: 'text-amber-400',
    terminated: 'text-red-400',
    completed: 'text-cyan-400',
    failed: 'text-red-500',
    pending: 'text-slate-400',
  };

  const STATUS_BG: Record<string, string> = {
    running: 'bg-emerald-400/10 border-emerald-400/30',
    paused: 'bg-amber-400/10 border-amber-400/30',
    terminated: 'bg-red-400/10 border-red-400/30',
    completed: 'bg-cyan-400/10 border-cyan-400/30',
    failed: 'bg-red-500/10 border-red-500/30',
  };

  const PROC_TABS: { id: ProcTab; label: string; icon: any }[] = [
    { id: 'processes', label: 'Active Processes', icon: <List className="w-3 h-3" /> },
    { id: 'dashboard', label: 'Resource Dashboard', icon: <BarChart3 className="w-3 h-3" /> },
    { id: 'async', label: 'Async Execution', icon: <Terminal className="w-3 h-3" /> },
    { id: 'pool', label: 'Pool & Cache', icon: <Layers className="w-3 h-3" /> },
    { id: 'health', label: 'Health Check', icon: <Heart className="w-3 h-3" /> },
  ];

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      <div className="flex justify-between items-center mb-6">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">Process Manager</h2>
          <div className="flex items-center gap-2 text-xs text-text-dim">
            <Activity className="w-3 h-3 text-emerald-400" />
            Process Lifecycle, Async Execution & Resource Monitoring
          </div>
        </div>
        <div className="flex items-center gap-2">
          {health && (
            <div className={`px-3 py-1.5 rounded-lg border text-[10px] font-bold uppercase tracking-widest ${
              health.score >= 70 ? 'text-emerald-400 border-emerald-400/30 bg-emerald-400/10' :
              health.score >= 40 ? 'text-amber-400 border-amber-400/30 bg-amber-400/10' :
              'text-red-400 border-red-400/30 bg-red-400/10'
            }`}>
              Health: {health.score}/100
            </div>
          )}
          <button onClick={loadAll} className="px-3 py-1.5 rounded-lg border border-slate-700 text-[10px] font-bold text-slate-400 hover:text-white transition-all flex items-center gap-1"><RefreshCw className="w-3 h-3" /> Refresh</button>
        </div>
      </div>

      <div className="flex gap-2 mb-4 flex-wrap">
        {PROC_TABS.map(t => (
          <button key={t.id} onClick={() => setTab(t.id)} className={`flex items-center gap-1.5 px-3 py-2 rounded-lg text-[10px] font-bold transition-all ${tab === t.id ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/30' : 'text-slate-500 hover:text-white'}`}>
            {t.icon} {t.label}
          </button>
        ))}
      </div>

      {tab === 'processes' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
          <div className="xl:col-span-8 space-y-3">
            <div className="bg-black/60 border border-slate-800/80 rounded-2xl overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-800/50 bg-slate-900/40 flex justify-between items-center">
                <span className="text-[10px] font-black text-white uppercase tracking-widest flex items-center gap-2">
                  <List className="w-3 h-3 text-emerald-400" /> Active Processes ({procs.length})
                </span>
              </div>
              <div className="divide-y divide-slate-800/50 max-h-96 overflow-y-auto custom-scrollbar">
                {procs.length === 0 && (
                  <div className="p-8 text-center text-slate-600 text-xs italic">No active processes</div>
                )}
                {procs.map((p, i) => (
                  <div key={p.pid || i} className={`px-4 py-3 transition-all hover:bg-slate-800/20 ${selectedPid === p.pid ? 'bg-emerald-900/10' : ''}`}>
                    <div className="flex items-center justify-between" onClick={() => doStatus(p.pid)}>
                      <div className="flex items-center gap-3 min-w-0">
                        <Server className="w-3.5 h-3.5 text-slate-500 shrink-0" />
                        <span className={`text-[10px] font-bold uppercase tracking-wider shrink-0 ${STATUS_COLORS[p.status] || 'text-slate-400'}`}>{p.status}</span>
                        <span className="text-xs text-slate-200 font-mono truncate">{p.command?.substring(0, 80)}</span>
                      </div>
                      <div className="flex items-center gap-3 shrink-0">
                        <span className="text-[9px] text-slate-500">PID {p.pid}</span>
                        <div className="w-16 h-1.5 bg-slate-700 rounded-full overflow-hidden hidden sm:block">
                          <div className="h-full rounded-full" style={{ width: `${p.progress * 100}%`, background: p.progress >= 1 ? '#22c55e' : '#f59e0b' }} />
                        </div>
                        <span className={`text-[9px] ${p.progress >= 1 ? 'text-emerald-400' : 'text-amber-400'}`}>{Math.round(p.progress * 100)}%</span>
                      </div>
                    </div>
                    {selectedPid === p.pid && detail && (
                      <div className="mt-3 ml-9 p-3 bg-slate-800/40 rounded-xl border border-slate-700/50 space-y-2">
                        <div className="grid grid-cols-2 gap-2 text-[10px]">
                          <div><span className="text-slate-500">Runtime:</span> <span className="text-white">{p.runtime_seconds}s</span></div>
                          <div><span className="text-slate-500">ETA:</span> <span className="text-white">{p.eta_seconds ? `${p.eta_seconds}s` : 'N/A'}</span></div>
                          <div><span className="text-slate-500">Bytes:</span> <span className="text-white">{p.bytes_processed || 0}</span></div>
                          <div><span className="text-slate-500">Started:</span> <span className="text-slate-300 truncate block">{p.start_time?.substring(11, 19)}</span></div>
                        </div>
                        {p.last_output && (
                          <div className="text-[9px] text-slate-400 font-mono bg-black/40 p-2 rounded-lg truncate">{p.last_output?.substring(0, 200)}</div>
                        )}
                        <div className="flex gap-2 mt-2">
                          <button onClick={(e) => { e.stopPropagation(); doTerminate(p.pid); }} className="px-2.5 py-1 bg-red-500/20 border border-red-500/30 rounded-lg text-[9px] font-bold text-red-400 hover:bg-red-500/30"><Square className="w-2.5 h-2.5 inline mr-1" />Kill</button>
                          <button onClick={(e) => { e.stopPropagation(); doPause(p.pid); }} className="px-2.5 py-1 bg-amber-500/20 border border-amber-500/30 rounded-lg text-[9px] font-bold text-amber-400 hover:bg-amber-500/30"><Pause className="w-2.5 h-2.5 inline mr-1" />Pause</button>
                          <button onClick={(e) => { e.stopPropagation(); doResume(p.pid); }} className="px-2.5 py-1 bg-emerald-500/20 border border-emerald-500/30 rounded-lg text-[9px] font-bold text-emerald-400 hover:bg-emerald-500/30"><PlayIcon className="w-2.5 h-2.5 inline mr-1" />Resume</button>
                        </div>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          </div>

          <div className="xl:col-span-4 space-y-4">
            <div className="bg-black/60 border border-slate-800/80 rounded-2xl p-4">
              <h5 className="text-[10px] font-bold text-slate-300 uppercase tracking-widest mb-3 flex items-center gap-2"><BarChart3 className="w-3 h-3 text-emerald-400" /> Summary</h5>
              {dash && (
                <div className="grid grid-cols-2 gap-2 text-[10px]">
                  <div className="p-2 bg-slate-800/40 rounded-lg"><span className="text-slate-500 block">Total</span><span className="text-white font-bold">{dash.total}</span></div>
                  <div className="p-2 bg-emerald-900/20 rounded-lg"><span className="text-slate-500 block">Running</span><span className="text-emerald-400 font-bold">{dash.running}</span></div>
                  <div className="p-2 bg-amber-900/20 rounded-lg"><span className="text-slate-500 block">Paused</span><span className="text-amber-400 font-bold">{dash.paused}</span></div>
                  <div className="p-2 bg-cyan-900/20 rounded-lg"><span className="text-slate-500 block">Completed</span><span className="text-cyan-400 font-bold">{dash.completed}</span></div>
                  <div className="p-2 bg-red-900/20 rounded-lg col-span-2"><span className="text-slate-500 block">Failed</span><span className="text-red-400 font-bold">{dash.failed}</span></div>
                </div>
              )}
            </div>
            {usage && (
              <div className="bg-black/60 border border-slate-800/80 rounded-2xl p-4">
                <h5 className="text-[10px] font-bold text-slate-300 uppercase tracking-widest mb-3 flex items-center gap-2"><Cpu className="w-3 h-3 text-cyan-400" /> System Resources</h5>
                <div className="space-y-2">
                  <div><div className="flex justify-between text-[9px]"><span className="text-slate-500">CPU</span><span className="text-white">{usage.cpu_percent}%</span></div>
                    <div className="h-1.5 bg-slate-700 rounded-full overflow-hidden"><div className="h-full rounded-full" style={{ width: `${usage.cpu_percent}%`, background: usage.cpu_percent > 80 ? '#ef4444' : usage.cpu_percent > 60 ? '#f59e0b' : '#22c55e' }} /></div></div>
                  <div><div className="flex justify-between text-[9px]"><span className="text-slate-500">RAM</span><span className="text-white">{usage.memory_used_gb}/{usage.memory_total_gb} GB ({usage.memory_percent}%)</span></div>
                    <div className="h-1.5 bg-slate-700 rounded-full overflow-hidden"><div className="h-full rounded-full" style={{ width: `${usage.memory_percent}%`, background: usage.memory_percent > 85 ? '#ef4444' : usage.memory_percent > 70 ? '#f59e0b' : '#22c55e' }} /></div></div>
                  <div><div className="flex justify-between text-[9px]"><span className="text-slate-500">Disk</span><span className="text-white">{usage.disk_used_gb}/{usage.disk_total_gb} GB ({usage.disk_percent}%)</span></div>
                    <div className="h-1.5 bg-slate-700 rounded-full overflow-hidden"><div className="h-full rounded-full" style={{ width: `${usage.disk_percent}%`, background: usage.disk_percent > 90 ? '#ef4444' : usage.disk_percent > 80 ? '#f59e0b' : '#22c55e' }} /></div></div>
                  <div className="text-[9px] flex justify-between"><span className="text-slate-500">Net ↓</span><span className="text-white">{usage.net_bytes_recv_mb} MB</span><span className="text-slate-500 ml-2">Net ↑</span><span className="text-white">{usage.net_bytes_sent_mb} MB</span></div>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {tab === 'dashboard' && (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
          <div className="bg-black/60 border border-slate-800/80 rounded-2xl p-5">
            <h5 className="text-[10px] font-bold text-cyan-400 uppercase tracking-widest mb-4 flex items-center gap-2"><BarChart3 className="w-3 h-3" /> Performance Dashboard</h5>
            {perf ? (
              <div className="space-y-4 text-[10px]">
                <div className="grid grid-cols-2 gap-3">
                  <div className="p-3 bg-slate-800/40 rounded-xl"><span className="text-slate-500 block">Success Rate</span><span className={`text-lg font-black ${perf.success_rate >= 80 ? 'text-emerald-400' : perf.success_rate >= 50 ? 'text-amber-400' : 'text-red-400'}`}>{perf.success_rate}%</span></div>
                  <div className="p-3 bg-slate-800/40 rounded-xl"><span className="text-slate-500 block">Avg Time</span><span className="text-lg font-black text-white">{perf.avg_execution_time_s}s</span></div>
                </div>
                <div className="flex items-center gap-2">
                  <span className="text-slate-500">System Health:</span>
                  <span className={`px-2 py-0.5 rounded text-[9px] font-bold border ${
                    perf.system_health === 'healthy' ? 'text-emerald-400 border-emerald-400/30 bg-emerald-400/10' :
                    perf.system_health === 'warning' ? 'text-amber-400 border-amber-400/30 bg-amber-400/10' :
                    'text-red-400 border-red-400/30 bg-red-400/10'
                  }`}>{perf.system_health}</span>
                </div>
              </div>
            ) : <div className="text-slate-600 italic text-xs">Loading...</div>}
          </div>
          <div className="bg-black/60 border border-slate-800/80 rounded-2xl p-5">
            <h5 className="text-[10px] font-bold text-cyan-400 uppercase tracking-widest mb-4 flex items-center gap-2"><Cpu className="w-3 h-3" /> Resource Usage</h5>
            {usage ? (
              <div className="text-[10px] space-y-3">
                {[['CPU', usage.cpu_percent, 80], ['RAM', usage.memory_percent, 85], ['Disk', usage.disk_percent, 90]].map(([label, val, warn]) => (
                  <div key={label as string}>
                    <div className="flex justify-between mb-1"><span className="text-slate-500">{label}</span><span className="text-white">{val}%</span></div>
                    <div className="h-2 bg-slate-700 rounded-full overflow-hidden">
                      <div className="h-full rounded-full transition-all duration-500" style={{ width: `${val}%`, background: (val as number) > (warn as number) ? '#ef4444' : (val as number) > (warn as number) * 0.8 ? '#f59e0b' : '#22c55e' }} />
                    </div>
                  </div>
                ))}
                <div className="flex justify-between text-[9px] pt-2 border-t border-slate-800/50">
                  <span className="text-slate-400"><Wifi className="w-2.5 h-2.5 inline mr-1" />↓ {usage.net_bytes_recv_mb} MB</span>
                  <span className="text-slate-400"><Wifi className="w-2.5 h-2.5 inline mr-1" />↑ {usage.net_bytes_sent_mb} MB</span>
                  <span className="text-slate-400">PID count: {usage.total_processes}</span>
                </div>
              </div>
            ) : <div className="text-slate-600 italic text-xs">Loading...</div>}
          </div>
        </div>
      )}

      {tab === 'async' && (
        <div className="bg-black/60 border border-slate-800/80 rounded-2xl p-5">
          <h5 className="text-[10px] font-bold text-amber-400 uppercase tracking-widest mb-4 flex items-center gap-2"><Terminal className="w-3 h-3" /> Async Command Execution</h5>
          <div className="space-y-4">
            <div>
              <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">Shell Command</label>
              <div className="flex gap-2">
                <input className="flex-1 bg-ink/50 border border-slate-800 text-white p-3 rounded-xl text-xs font-mono" value={cmdText} onChange={e => setCmdText(e.target.value)} placeholder="nmap -sV target.local" />
                <button onClick={doExecuteAsync} disabled={busy || !cmdText} className="px-5 py-3 bg-amber-500/20 border border-amber-500/30 rounded-xl text-[10px] font-bold text-amber-300 hover:bg-amber-500/30"><Zap className="w-3 h-3 inline mr-1" />Submit</button>
              </div>
            </div>
            {taskId && (
              <div className="p-4 bg-slate-800/40 rounded-xl space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-[10px] text-slate-300">Task: <code className="text-amber-300">{taskId}</code></span>
                  <button onClick={doPollTask} className="px-3 py-1.5 bg-cyan-500/20 border border-cyan-500/30 rounded-lg text-[9px] font-bold text-cyan-400">Poll Result</button>
                </div>
                {taskResult && (
                  <div className="space-y-2 text-[10px]">
                    <div className="flex items-center gap-2">
                      <span className="text-slate-500">Status:</span>
                      <span className={`font-bold ${taskResult.status === 'completed' ? 'text-emerald-400' : taskResult.status === 'failed' ? 'text-red-400' : 'text-amber-400'}`}>{taskResult.status}</span>
                    </div>
                    {taskResult.exit_code !== undefined && <div><span className="text-slate-500">Exit Code:</span> <span className="text-white">{taskResult.exit_code}</span></div>}
                    {taskResult.output && <pre className="bg-black/60 p-3 rounded-lg text-[9px] text-emerald-300 font-mono max-h-48 overflow-y-auto">{taskResult.output?.substring(0, 2000)}</pre>}
                    {taskResult.cached && <span className="text-amber-400 text-[9px]">(cached result)</span>}
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {tab === 'pool' && (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
          <div className="bg-black/60 border border-slate-800/80 rounded-2xl p-5">
            <h5 className="text-[10px] font-bold text-purple-400 uppercase tracking-widest mb-4 flex items-center gap-2"><Layers className="w-3 h-3" /> Pool Stats</h5>
            {pool ? (
              <div className="grid grid-cols-2 gap-3 text-[10px]">
                <div className="p-3 bg-slate-800/40 rounded-xl"><span className="text-slate-500 block">Workers</span><span className="text-lg font-black text-white">{pool.active_workers}</span><span className="text-[9px] text-slate-600 ml-1">/ {pool.max_workers}</span></div>
                <div className="p-3 bg-slate-800/40 rounded-xl"><span className="text-slate-500 block">Active Tasks</span><span className="text-lg font-black text-cyan-400">{pool.active_tasks}</span></div>
                <div className="p-3 bg-slate-800/40 rounded-xl"><span className="text-slate-500 block">Queue</span><span className="text-lg font-black text-amber-400">{pool.queue_size}</span></div>
                <div className="p-3 bg-slate-800/40 rounded-xl"><span className="text-slate-500 block">Auto Scaling</span><span className={`text-lg font-black ${pool.auto_scaling ? 'text-emerald-400' : 'text-slate-500'}`}>{pool.auto_scaling ? 'ON' : 'OFF'}</span></div>
              </div>
            ) : <div className="text-slate-600 italic text-xs">Loading...</div>}
          </div>
          <div className="bg-black/60 border border-slate-800/80 rounded-2xl p-5">
            <h5 className="text-[10px] font-bold text-cyan-400 uppercase tracking-widest mb-4 flex items-center gap-2"><Database className="w-3 h-3" /> Cache Stats</h5>
            {cache ? (
              <div className="space-y-3 text-[10px]">
                <div className="grid grid-cols-2 gap-3">
                  <div className="p-3 bg-slate-800/40 rounded-xl"><span className="text-slate-500 block">Entries</span><span className="text-lg font-black text-white">{cache.size}<span className="text-[9px] text-slate-600 ml-1">/ {cache.max_size}</span></span></div>
                  <div className="p-3 bg-slate-800/40 rounded-xl"><span className="text-slate-500 block">Hit Ratio</span><span className={`text-lg font-black ${cache.hit_ratio > 0.5 ? 'text-emerald-400' : 'text-amber-400'}`}>{Math.round(cache.hit_ratio * 100)}%</span></div>
                </div>
                <div className="flex justify-between text-[9px] text-slate-500">
                  <span>Hits: {cache.hits}</span>
                  <span>Misses: {cache.misses}</span>
                </div>
                <button onClick={doClearCache} className="w-full py-2 bg-red-500/20 border border-red-500/30 rounded-xl text-[9px] font-bold text-red-400 hover:bg-red-500/30">Clear Cache</button>
              </div>
            ) : <div className="text-slate-600 italic text-xs">Loading...</div>}
          </div>
        </div>
      )}

      {tab === 'health' && (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
          <div className="bg-black/60 border border-slate-800/80 rounded-2xl p-5">
            <h5 className="text-[10px] font-bold text-pink-400 uppercase tracking-widest mb-4 flex items-center gap-2"><Heart className="w-3 h-3" /> System Health</h5>
            {health ? (
              <div className="space-y-4">
                <div className="flex items-center gap-4">
                  <div className={`w-20 h-20 rounded-full flex items-center justify-center text-2xl font-black border-4 ${
                    health.score >= 70 ? 'border-emerald-400 text-emerald-400' :
                    health.score >= 40 ? 'border-amber-400 text-amber-400' :
                    'border-red-400 text-red-400'
                  }`}>
                    {health.score}
                  </div>
                  <div>
                    <div className={`text-lg font-black uppercase ${
                      health.status === 'excellent' ? 'text-emerald-400' :
                      health.status === 'good' ? 'text-cyan-400' :
                      health.status === 'fair' ? 'text-amber-400' :
                      health.status === 'poor' ? 'text-orange-400' :
                      'text-red-400'
                    }`}>{health.status}</div>
                    <div className="text-[10px] text-slate-500">{health.total_processes} processes, {health.running} running</div>
                  </div>
                </div>
                {health.issues?.length > 0 && (
                  <div>
                    <h6 className="text-[9px] font-bold text-red-400 uppercase tracking-widest mb-2">Issues</h6>
                    {health.issues.map((iss: string, i: number) => (
                      <div key={i} className="flex items-center gap-2 text-[9px] text-red-300 p-1.5"><AlertTriangle className="w-2.5 h-2.5 shrink-0" /> {iss}</div>
                    ))}
                  </div>
                )}
                {health.recommendations?.length > 0 && (
                  <div>
                    <h6 className="text-[9px] font-bold text-cyan-400 uppercase tracking-widest mb-2">Recommendations</h6>
                    {health.recommendations.map((rec: string, i: number) => (
                      <div key={i} className="flex items-center gap-2 text-[9px] text-cyan-300 p-1.5"><CheckCircle2 className="w-2.5 h-2.5 shrink-0" /> {rec}</div>
                    ))}
                  </div>
                )}
                {health.issues?.length === 0 && (
                  <div className="flex items-center gap-2 text-[10px] text-emerald-400"><CheckCircle2 className="w-3 h-3" /> All systems nominal</div>
                )}
              </div>
            ) : <div className="text-slate-600 italic text-xs">Loading...</div>}
          </div>
          <div className="space-y-4">
            <div className="bg-black/60 border border-slate-800/80 rounded-2xl p-5">
              <h5 className="text-[10px] font-bold text-purple-400 uppercase tracking-widest mb-4 flex items-center gap-2"><BarChart3 className="w-3 h-3" /> Performance</h5>
              {perf ? (
                <div className="text-[10px] space-y-2">
                  <div className="flex justify-between"><span className="text-slate-500">Completed</span><span className="text-white">{perf.completed}</span></div>
                  <div className="flex justify-between"><span className="text-slate-500">Failed</span><span className="text-red-400">{perf.failed}</span></div>
                  <div className="flex justify-between"><span className="text-slate-500">Success Rate</span><span className="text-emerald-400">{perf.success_rate}%</span></div>
                  <div className="flex justify-between"><span className="text-slate-500">Avg Execution</span><span className="text-white">{perf.avg_execution_time_s}s</span></div>
                </div>
              ) : <div className="text-slate-600 italic text-xs">Loading...</div>}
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
