import React, { useState, useCallback, useEffect } from 'react';
import { Zap, List, Plus, Clock, Trash2, Play, ChevronRight, ChevronDown, CheckCircle2, XCircle } from 'lucide-react';
import { automationRunWorkflow, automationListWorkflows, automationCreateWorkflow, automationScheduleTask, automationListSchedules, automationRemoveSchedule } from '../services/api';

export default function AutomationEngine({ backendOnline }: { backendOnline: boolean }) {
  const [workflows, setWorkflows] = useState<any[]>([]);
  const [schedules, setSchedules] = useState<any[]>([]);
  const [activeView, setActiveView] = useState<'run' | 'create' | 'schedule'>('run');
  const [target, setTarget] = useState('');
  const [selectedWorkflow, setSelectedWorkflow] = useState('');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<any>(null);
  const [output, setOutput] = useState('');
  const [expandedWorkflow, setExpandedWorkflow] = useState<number | null>(null);

  // create workflow form
  const [newName, setNewName] = useState('');
  const [newDesc, setNewDesc] = useState('');
  const [newSteps, setNewSteps] = useState('[{"name":"step1","tool":"","params":{}}]');

  // schedule form
  const [schedName, setSchedName] = useState('');
  const [schedWorkflow, setSchedWorkflow] = useState('');
  const [schedFreq, setSchedFreq] = useState('manual');
  const [schedTarget, setSchedTarget] = useState('');

  const normalizeList = (raw: any, key: string): any[] => {
    let val = raw;
    if (typeof val === 'string') {
      try {
        val = JSON.parse(val);
      } catch {
        return [];
      }
    }
    if (Array.isArray(val)) return val;
    if (val && typeof val === 'object' && Array.isArray(val[key])) return val[key];
    return [];
  };

  useEffect(() => {
    loadWorkflows();
    loadSchedules();
  }, []);

  const loadWorkflows = async () => {
    try {
      const res = await automationListWorkflows();
      setWorkflows(normalizeList(res?.workflows, 'workflows'));
    } catch {
      setWorkflows([]);
    }
  };

  const loadSchedules = async () => {
    try {
      const res = await automationListSchedules();
      setSchedules(normalizeList(res?.tasks, 'tasks'));
    } catch {
      setSchedules([]);
    }
  };

  const doRun = useCallback(async () => {
    if (!selectedWorkflow) return;
    setBusy(true);
    setOutput(`[~] Running workflow: ${selectedWorkflow}...`);
    try {
      const res = await automationRunWorkflow(selectedWorkflow, target);
      setResult(res);
      setOutput(`[+] Workflow ${selectedWorkflow} complete.`);
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [selectedWorkflow, target]);

  const doCreate = useCallback(async () => {
    if (!newName) return;
    setBusy(true);
    try {
      const res = await automationCreateWorkflow(newName, newDesc, newSteps);
      setResult(res);
      setOutput(`[+] Workflow "${newName}" created.`);
      await loadWorkflows();
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [newName, newDesc, newSteps]);

  const doSchedule = useCallback(async () => {
    if (!schedName || !schedWorkflow) return;
    setBusy(true);
    try {
      const res = await automationScheduleTask(schedName, schedWorkflow, schedFreq, schedTarget);
      setResult(res);
      setOutput(`[+] Task "${schedName}" scheduled (${schedFreq}).`);
      await loadSchedules();
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [schedName, schedWorkflow, schedFreq, schedTarget]);

  const doRemoveSchedule = useCallback(async (taskId: string) => {
    try {
      await automationRemoveSchedule(taskId);
      await loadSchedules();
    } catch {}
  }, []);

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      <div className="flex justify-between items-center mb-6">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">Workflow Automation</h2>
          <div className="flex items-center gap-2 text-xs text-text-dim">
            <Zap className="w-3 h-3 text-amber-400" />
            Predefined Pipelines & Scheduled Task Execution
          </div>
        </div>
        <div className="flex gap-2">
          {['run', 'create', 'schedule'].map(v => (
            <button key={v} onClick={() => setActiveView(v as any)}
              className={`px-4 py-1.5 rounded-lg text-[10px] font-black uppercase tracking-widest transition-all ${activeView === v ? 'bg-amber-400/20 text-white border border-amber-400/40' : 'bg-slate-900 text-slate-500 border border-slate-800'}`}>
              {v === 'run' ? <Play className="w-3 h-3 inline mr-1" /> : v === 'create' ? <Plus className="w-3 h-3 inline mr-1" /> : <Clock className="w-3 h-3 inline mr-1" />}
              {v}
            </button>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        <div className="xl:col-span-4 space-y-4">
          {activeView === 'run' && (
            <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-5 rounded-2xl shadow-xl">
              <h4 className="text-[10px] font-black text-white uppercase tracking-[0.2em] mb-4">Workflows ({workflows.length})</h4>
              <div className="space-y-2 mb-4">
                {workflows.map((w, i) => (
                  <button key={i} onClick={() => setSelectedWorkflow(w.name)}
                    className={`w-full text-left px-3 py-2.5 rounded-lg border text-[10px] font-bold transition-all ${selectedWorkflow === w.name ? 'bg-amber-400/20 text-white border-amber-400/40' : 'bg-ink/40 text-slate-400 border-slate-800 hover:text-white'}`}>
                    <span className="uppercase tracking-widest">{w.name.replace(/_/g, ' ')}</span>
                    <div className="text-[8px] text-slate-500 mt-0.5 font-normal truncate">{w.description}</div>
                  </button>
                ))}
              </div>
              <input className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono mb-3"
                placeholder="Target (optional)" value={target} onChange={e => setTarget(e.target.value)} />
              <button onClick={doRun} disabled={busy || !backendOnline || !selectedWorkflow}
                className="w-full py-3 bg-amber-500/20 border border-amber-500/30 rounded-xl text-[10px] font-bold text-amber-300 uppercase tracking-widest">
                {busy ? 'RUNNING...' : 'Run Workflow'}
              </button>
            </div>
          )}

          {activeView === 'create' && (
            <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-5 rounded-2xl shadow-xl">
              <h4 className="text-[10px] font-black text-white uppercase tracking-[0.2em] mb-4">New Workflow</h4>
              <div className="space-y-3">
                <input className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono"
                  placeholder="Name" value={newName} onChange={e => setNewName(e.target.value)} />
                <input className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono"
                  placeholder="Description" value={newDesc} onChange={e => setNewDesc(e.target.value)} />
                <textarea className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono h-28 resize-none"
                  placeholder='[{"name":"step1","tool":"run_nmap","params":{"target":""}}]'
                  value={newSteps} onChange={e => setNewSteps(e.target.value)} />
                <button onClick={doCreate} disabled={busy || !backendOnline || !newName}
                  className="w-full py-3 bg-amber-500/20 border border-amber-500/30 rounded-xl text-[10px] font-bold text-amber-300 uppercase tracking-widest">
                  Create Workflow
                </button>
              </div>
            </div>
          )}

          {activeView === 'schedule' && (
            <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-5 rounded-2xl shadow-xl">
              <h4 className="text-[10px] font-black text-white uppercase tracking-[0.2em] mb-4">Schedule Task</h4>
              <div className="space-y-3">
                <input className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono"
                  placeholder="Task name" value={schedName} onChange={e => setSchedName(e.target.value)} />
                <select className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs"
                  value={schedWorkflow} onChange={e => setSchedWorkflow(e.target.value)}>
                  <option value="">Select workflow</option>
                  {workflows.map((w, i) => <option key={i} value={w.name}>{w.name}</option>)}
                </select>
                <select className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs"
                  value={schedFreq} onChange={e => setSchedFreq(e.target.value)}>
                  <option value="manual">Manual</option>
                  <option value="hourly">Hourly</option>
                  <option value="daily">Daily</option>
                  <option value="weekly">Weekly</option>
                </select>
                <input className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono"
                  placeholder="Target" value={schedTarget} onChange={e => setSchedTarget(e.target.value)} />
                <button onClick={doSchedule} disabled={busy || !backendOnline || !schedName || !schedWorkflow}
                  className="w-full py-3 bg-amber-500/20 border border-amber-500/30 rounded-xl text-[10px] font-bold text-amber-300 uppercase tracking-widest">
                  Schedule Task
                </button>
              </div>
            </div>
          )}
        </div>

        <div className="xl:col-span-8 flex flex-col space-y-4">
          {activeView === 'schedule' && schedules.length > 0 && (
            <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 p-4 rounded-2xl">
              <h4 className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-3">Scheduled Tasks ({schedules.length})</h4>
              <div className="space-y-2">
                {schedules.map((s, i) => (
                  <div key={i} className="flex items-center justify-between p-3 bg-slate-800/40 rounded-xl border border-slate-700/50">
                    <div>
                      <span className="text-[10px] font-bold text-white">{s.name}</span>
                      <span className="text-[9px] text-slate-500 ml-2">{s.workflow} ({s.schedule})</span>
                    </div>
                    <button onClick={() => doRemoveSchedule(s.id)} className="text-slate-600 hover:text-red-400"><Trash2 className="w-3 h-3" /></button>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="bg-black/60 border border-slate-800/80 rounded-2xl flex-1 flex flex-col shadow-2xl overflow-hidden min-h-[300px]">
            <div className="p-4 border-b border-slate-800/50 bg-slate-900/40">
              <span className="text-[10px] font-black text-white uppercase tracking-widest">{activeView === 'run' ? 'Workflow Details' : 'Output'}</span>
            </div>
            <div className="flex-1 p-4 overflow-y-auto custom-scrollbar">
              {activeView === 'run' && !result ? (
                <div className="space-y-2">
                  {workflows.filter(w => w.name === selectedWorkflow).map((w, i) => (
                    <div key={i}>
                      <div className="text-[11px] text-slate-400 mb-3">{w.description}</div>
                      {(w.steps || []).map((step: any, j: number) => (
                        <div key={j} className="flex items-center gap-3 p-3 bg-slate-800/40 rounded-xl mb-2">
                          <span className="w-5 h-5 rounded-full bg-amber-400/20 border border-amber-400/30 flex items-center justify-center text-[8px] text-amber-400 font-black">{j + 1}</span>
                          <div>
                            <div className="text-[10px] font-bold text-white">{step.name}</div>
                            <div className="text-[9px] text-nexus-blue font-mono">{step.tool}</div>
                          </div>
                        </div>
                      ))}
                    </div>
                  ))}
                </div>
              ) : result ? (
                <pre className="whitespace-pre-wrap text-[11px]"><code>{JSON.stringify(result, null, 2)}</code></pre>
              ) : (
                <div className="flex flex-col items-center justify-center h-48 opacity-30 italic space-y-4">
                  <Zap className="w-12 h-12" />
                  <p className="tracking-[0.2em] uppercase font-black text-xs">Select view to begin</p>
                </div>
              )}
            </div>
          </div>
        </div>
      </div>

      {output && (
        <div className="bg-black/40 border border-slate-800/50 p-3 rounded-xl max-h-24 overflow-y-auto">
          <pre className="text-[10px] text-slate-400"><code>{output}</code></pre>
        </div>
      )}
    </div>
  );
}
