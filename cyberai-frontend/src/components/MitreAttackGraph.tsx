import React, { useState, useEffect } from 'react';
import { Activity, Target, ExternalLink, Search } from 'lucide-react';
import { getGraphAttack } from '../services/api';
import { getApiErrorMessage } from '../utils/apiError';

interface MitreAttackGraphProps {
  call?: (url: string, method?: string, body?: any) => Promise<any>;
}

const KILL_CHAIN = ['Recon', 'Resource Dev', 'Initial Access', 'Execution', 'Persistence', 'Privilege Esc', 'Defense Evasion', 'Credential Access', 'Discovery', 'Lateral Movement', 'Collection', 'C2', 'Exfil', 'Impact'];

const TECHNIQUE_CATEGORIES: Record<string, string[]> = {
  'Initial Access': ['T1190', 'T1133', 'T1566', 'T1078'],
  'Execution': ['T1059', 'T1204', 'T1053', 'T1047'],
  'Persistence': ['T1098', 'T1136', 'T1505', 'T1547'],
  'Privilege Escalation': ['T1068', 'T1055', 'T1548', 'T1134'],
  'Defense Evasion': ['T1562', 'T1070', 'T1027', 'T1036'],
  'Credential Access': ['T1110', 'T1555', 'T1003', 'T1056'],
  'Discovery': ['T1046', 'T1082', 'T1083', 'T1016'],
  'Lateral Movement': ['T1021', 'T1570', 'T1080', 'T1550'],
  'Collection': ['T1005', 'T1074', 'T1114', 'T1213'],
  'Command & Control': ['T1071', 'T1572', 'T1095', 'T1105'],
  'Exfiltration': ['T1048', 'T1052', 'T1567', 'T1029'],
};

export default function MitreAttackGraph({ call }: MitreAttackGraphProps) {
  const [graphData, setGraphData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedTechnique, setSelectedTechnique] = useState<any>(null);
  const [search, setSearch] = useState('');

  useEffect(() => {
    fetchGraph();
  }, []);

  const fetchGraph = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await getGraphAttack(call);
      setGraphData(data?.graph ? data : null);
    } catch (err) {
      setGraphData(null);
      setError(getApiErrorMessage(err, 'Unable to load live ATT&CK assessment'));
    } finally {
      setLoading(false);
    }
  };

  const detectedTechniques = new Set<string>();
  if (graphData?.graph?.nodes) {
    graphData.graph.nodes.forEach((n: any) => {
      const tid = n.data?.id || n.id;
      if (tid) detectedTechniques.add(tid);
    });
  }

  const allTechniques = Object.entries(TECHNIQUE_CATEGORIES).flatMap(([phase, techs]) =>
    techs.map((id) => ({ id, phase, detected: detectedTechniques.has(id) }))
  );

  const filteredTechniques = search
    ? allTechniques.filter((t) => t.id.toLowerCase().includes(search.toLowerCase()) || t.phase.toLowerCase().includes(search.toLowerCase()))
    : allTechniques;

  const detectedCount = allTechniques.filter((t) => t.detected).length;
  const coverage = allTechniques.length ? Math.round((detectedCount / allTechniques.length) * 100) : 0;
  const hasLiveAssessment = Boolean(graphData?.graph);

  if (loading && !graphData) {
    return <div className="flex items-center justify-center h-64"><Activity className="w-8 h-8 text-nexus-blue animate-pulse" /></div>;
  }

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      <div className="flex justify-between items-center">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">MITRE ATT&CK Navigator</h2>
          <p className="text-sm text-text-dim flex items-center gap-2">
            <Target className="w-3 h-3 text-nexus-blue" />
            TTP coverage mapping & detection gap analysis
          </p>
        </div>
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2 bg-panel/30 border border-slate-800 rounded-xl px-3 py-2">
            <Search className="w-3 h-3 text-slate-500" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search technique..."
              className="bg-transparent border-none outline-none text-white text-[11px] w-32 placeholder:text-slate-600"
            />
          </div>
          <button onClick={fetchGraph} className="p-2.5 bg-panel/30 border border-slate-800 rounded-xl hover:bg-panel/50 text-slate-400 hover:text-white transition-all">
            <Activity className="w-4 h-4" />
          </button>
        </div>
      </div>

      <div className="grid grid-cols-3 gap-4 mb-4">
        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-4">
          <div className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-1">Live Coverage</div>
          <div className="text-2xl font-black text-cyber-lime">{hasLiveAssessment ? `${coverage}%` : '—'}</div>
        </div>
        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-4">
          <div className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-1">Live Detected</div>
          <div className="text-2xl font-black text-alert-red">{hasLiveAssessment ? detectedCount : '—'}</div>
        </div>
        <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-4">
          <div className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-1">Reference Techniques</div>
          <div className="text-2xl font-black text-slate-500">{allTechniques.length}</div>
        </div>
      </div>

      {!hasLiveAssessment && (
        <div role="status" className={`rounded-xl border p-3 text-xs ${error ? 'border-alert-red/40 bg-alert-red/10 text-alert-red' : 'border-slate-700 bg-slate-900/40 text-slate-400'}`}>
          {error ? `Live assessment unavailable: ${error}` : 'Reference MITRE catalog shown. No live assessment data is available yet.'}
        </div>
      )}

      <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-5">
        <div className="flex flex-wrap gap-2 mb-4">
          {Object.entries(TECHNIQUE_CATEGORIES).map(([phase]) => (
            <span key={phase} className="text-[8px] font-bold text-slate-400 uppercase tracking-widest bg-black/20 px-2 py-1 rounded">
              {phase}
            </span>
          ))}
        </div>
        <div className="grid grid-cols-4 sm:grid-cols-5 md:grid-cols-6 lg:grid-cols-8 gap-2">
          {filteredTechniques.map((t) => (
            <button
              key={t.id}
              onClick={() => setSelectedTechnique(selectedTechnique === t.id ? null : t.id)}
              className={`p-2 rounded-lg border text-center transition-all ${
                t.detected
                  ? 'bg-alert-red/20 border-alert-red/40 text-alert-red hover:bg-alert-red/30'
                  : 'bg-slate-900/40 border-slate-800/30 text-slate-600 hover:bg-slate-900/60'
              } ${selectedTechnique === t.id ? 'ring-2 ring-nexus-blue' : ''}`}
            >
              <div className="text-[9px] font-mono font-bold">{t.id}</div>
              <div className="text-[6px] uppercase tracking-widest mt-0.5 opacity-60">{t.phase}</div>
            </button>
          ))}
        </div>
      </div>

      {selectedTechnique && (
        <div className="bg-panel/30 backdrop-blur-md border border-nexus-blue/30 rounded-2xl p-5 animate-in slide-in-from-bottom-2 duration-300">
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-sm font-black text-white uppercase tracking-widest">{selectedTechnique}</h3>
            <a
              href={`https://attack.mitre.org/techniques/${selectedTechnique.replace('.', '/')}/`}
              target="_blank"
              rel="noopener noreferrer"
              className="flex items-center gap-1 text-[10px] text-nexus-blue hover:text-white transition-colors"
            >
              <ExternalLink className="w-3 h-3" /> MITRE Page
            </a>
          </div>
          <div className="text-[11px] text-text-dim">
            {detectedTechniques.has(selectedTechnique)
              ? 'Technique detected in environment. Review associated alerts for remediation.'
              : 'No detection coverage for this technique. Consider adding monitoring rules.'}
          </div>
          <div className="mt-3 flex items-center gap-2">
            <span className={`text-[10px] font-bold px-2 py-0.5 rounded uppercase tracking-widest ${
              detectedTechniques.has(selectedTechnique)
                ? 'bg-alert-red/20 text-alert-red border border-alert-red/30'
                : 'bg-slate-800/50 text-slate-500 border border-slate-700/50'
            }`}>
              {detectedTechniques.has(selectedTechnique) ? 'DETECTED' : 'NO COVERAGE'}
            </span>
          </div>
        </div>
      )}
    </div>
  );
}
