import React, { useState, useCallback } from 'react';
import { Globe, Layers, Target, Activity, ChevronDown, ChevronRight, Users } from 'lucide-react';
import { orchestratorAssessment, orchestratorPhases, orchestratorPhaseDetail, orchestratorPlan, orchestratorRoles } from '../services/api';
import Phase9SplitLayout from './Phase9SplitLayout';

export default function FinalIntegration({ backendOnline }: { backendOnline: boolean }) {
  const [target, setTarget] = useState('');
  const [focus, setFocus] = useState('web');
  const [output, setOutput] = useState('');
  const [loading, setLoading] = useState(false);
  const [phases, setPhases] = useState<Record<string, any>>({});
  const [roles, setRoles] = useState<Record<string, any>>({});
  const [expandedPhase, setExpandedPhase] = useState<string | null>(null);
  const [showPhases, setShowPhases] = useState(false);
  const [showRoles, setShowRoles] = useState(false);
  const [phaseDetail, setPhaseDetail] = useState<any>(null);

  const handleAssessment = useCallback(async () => {
    if (!backendOnline || !target) return;
    setLoading(true);
    setOutput('');
    try {
      const r = await orchestratorAssessment(target, focus);
      setOutput(r?.result || JSON.stringify(r, null, 2));
    } catch (e: any) { setOutput('Error: ' + e.message); }
    setLoading(false);
  }, [backendOnline, target, focus]);

  const handlePlan = useCallback(async () => {
    if (!backendOnline || !target) return;
    setLoading(true);
    setOutput('');
    try {
      const r = await orchestratorPlan(target, focus);
      setOutput(JSON.stringify(r?.plan || r, null, 2));
    } catch (e: any) { setOutput('Error: ' + e.message); }
    setLoading(false);
  }, [backendOnline, target, focus]);

  const loadPhases = useCallback(async () => {
    if (!backendOnline) return;
    try {
      const r = await orchestratorPhases();
      if (r?.phases) setPhases(r.phases);
    } catch {}
    setShowPhases(!showPhases);
  }, [backendOnline, showPhases]);

  const loadRoles = useCallback(async () => {
    if (!backendOnline) return;
    try {
      const r = await orchestratorRoles();
      if (r?.roles) setRoles(r.roles);
    } catch {}
    setShowRoles(!showRoles);
  }, [backendOnline, showRoles]);

  const loadPhaseDetail = useCallback(async (phaseId: string) => {
    if (!backendOnline) return;
    try {
      const r = await orchestratorPhaseDetail(phaseId);
      setPhaseDetail(r?.phase || r);
    } catch {}
    setExpandedPhase(expandedPhase === phaseId ? null : phaseId);
  }, [backendOnline, expandedPhase]);

  return (
    <Phase9SplitLayout
      output={output}
      outputLabel="Assessment Output"
      emptyOutputText="Enter a target and focus area, then build an assessment plan..."
      onClearOutput={() => setOutput('')}
    >
      <h2 className="text-sm font-bold tracking-wider flex items-center gap-2"><Globe className="w-4 h-4 text-purple-400" />Integration</h2>

        <div className="space-y-2">
          <label className="text-[10px] text-slate-500 uppercase tracking-widest">Target</label>
          <input className="w-full bg-ink border border-slate-700 rounded px-3 py-2 text-white text-xs" value={target} onChange={e => setTarget(e.target.value)} placeholder="example.com or IP" />
        </div>

        <div className="space-y-2">
          <label className="text-[10px] text-slate-500 uppercase tracking-widest">Focus Area</label>
          <select className="w-full bg-ink border border-slate-700 rounded px-3 py-2 text-white text-xs" value={focus} onChange={e => setFocus(e.target.value)}>
            <option value="web">Web Application</option>
            <option value="network">Network</option>
            <option value="full">Full Assessment</option>
            <option value="ad">Active Directory</option>
            <option value="ctf">CTF Challenge</option>
          </select>
        </div>

        <div className="flex flex-col gap-2">
          <button onClick={handleAssessment} disabled={loading || !backendOnline || !target} className="flex items-center justify-center gap-2 px-4 py-3 bg-purple-600 hover:bg-purple-500 disabled:opacity-40 rounded text-xs font-bold transition">
            <Activity className="w-3 h-3" />{loading ? 'Running...' : 'Full Assessment Plan'}
          </button>
          <button onClick={handlePlan} disabled={loading || !backendOnline || !target} className="flex items-center justify-center gap-2 px-4 py-2 bg-indigo-600 hover:bg-indigo-500 disabled:opacity-40 rounded text-xs font-bold transition">
            <Target className="w-3 h-3" />Build Assessment Plan
          </button>
        </div>

        <div className="space-y-1">
          <button onClick={loadPhases} className="w-full flex items-center gap-2 px-3 py-2 hover:bg-slate-800/50 rounded text-left">
            <Layers className="w-3 h-3 text-purple-400" />
            <span className="text-[11px]">{showPhases ? 'Hide' : 'Show'} All Phases</span>
          </button>
          {showPhases && Object.entries(phases).map(([k, v]: [string, any]) => (
            <div key={k}>
              <button onClick={() => loadPhaseDetail(k)} className="w-full flex items-center gap-2 px-4 py-1.5 hover:bg-slate-800/50 text-left">
                {expandedPhase === k ? <ChevronDown className="w-2.5 h-2.5 text-slate-500" /> : <ChevronRight className="w-2.5 h-2.5 text-slate-500" />}
                <span className="text-[10px] text-slate-400">{v.name}</span>
                <span className="ml-auto text-[9px] text-slate-600">{v.tool_count} tools</span>
              </button>
              {expandedPhase === k && phaseDetail && (
                <div className="px-6 pb-2">
                  <div className="text-[10px] text-slate-500">Services: {phaseDetail.services?.join(', ')}</div>
                  <div className="text-[10px] text-slate-500 mt-1">Tools:</div>
                  <div className="text-[10px] text-slate-400 ml-2">{phaseDetail.tools?.join(', ')}</div>
                </div>
              )}
            </div>
          ))}
        </div>

        <div className="space-y-1">
          <button onClick={loadRoles} className="w-full flex items-center gap-2 px-3 py-2 hover:bg-slate-800/50 rounded text-left">
            <Users className="w-3 h-3 text-indigo-400" />
            <span className="text-[11px]">{showRoles ? 'Hide' : 'Show'} Participant Roles</span>
          </button>
          {showRoles && Object.entries(roles).map(([k, v]: [string, any]) => (
            <div key={k} className="px-4 py-2 border border-slate-800 rounded">
              <div className="text-[11px] text-indigo-400">{k}</div>
              <div className="text-[10px] text-slate-500">{v.description}</div>
              <div className="text-[9px] text-slate-600 mt-1">{v.tools?.slice(0, 4).join(', ')}{v.tools?.length > 4 ? '...' : ''}</div>
            </div>
          ))}
        </div>
    </Phase9SplitLayout>
  );
}
