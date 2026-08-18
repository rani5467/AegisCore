import React, { useState, useCallback } from 'react';
import { Shield, Search, AlertTriangle, Database, FileCode, Zap, Globe, ChevronRight, ChevronDown } from 'lucide-react';
import { apiDiscover, apiAuthTest, apiFuzz, apiGraphqlScan } from '../services/api';

const TESTS = [
  { id: 'discover', label: 'Endpoint Discovery', icon: <Search className="w-3 h-3" />, color: 'text-blue-400 border-blue-400/30 bg-blue-400/10' },
  { id: 'auth', label: 'Auth Testing', icon: <Shield className="w-3 h-3" />, color: 'text-amber-400 border-amber-400/30 bg-amber-400/10' },
  { id: 'fuzz', label: 'Fuzzing', icon: <Zap className="w-3 h-3" />, color: 'text-red-400 border-red-400/30 bg-red-400/10' },
  { id: 'graphql', label: 'GraphQL Scan', icon: <Database className="w-3 h-3" />, color: 'text-purple-400 border-purple-400/30 bg-purple-400/10' },
];

export default function APISecurity({ backendOnline }: { backendOnline: boolean }) {
  const [targetUrl, setTargetUrl] = useState('');
  const [activeTest, setActiveTest] = useState('discover');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<any>(null);
  const [output, setOutput] = useState('');
  const [expandedSection, setExpandedSection] = useState<string | null>(null);

  const runTest = useCallback(async () => {
    if (!targetUrl) return;
    setBusy(true);
    setOutput(`[~] Running ${activeTest} against ${targetUrl}...`);
    setResult(null);
    try {
      let res;
      switch (activeTest) {
        case 'discover': res = await apiDiscover(targetUrl); break;
        case 'auth': res = await apiAuthTest(targetUrl); break;
        case 'fuzz': res = await apiFuzz(targetUrl); break;
        case 'graphql': res = await apiGraphqlScan(targetUrl); break;
      }
      setResult(res);
      setOutput(`[+] ${activeTest} completed.`);
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [targetUrl, activeTest]);

  const renderCommands = (cmds: string[]) => (
    <div className="space-y-1">
      {(cmds || []).map((cmd, i) => (
        <div key={i} className="p-2 bg-black/40 rounded-lg text-[10px] font-mono text-nexus-blue">{cmd}</div>
      ))}
    </div>
  );

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      <div className="flex justify-between items-center mb-6">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">API Security Testing</h2>
          <div className="flex items-center gap-2 text-xs text-text-dim">
            <Globe className="w-3 h-3 text-blue-400" />
            Automated API Vulnerability Assessment
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        <div className="xl:col-span-3 space-y-4">
          <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-5 rounded-2xl shadow-xl">
            <h4 className="text-[10px] font-black text-white uppercase tracking-[0.2em] mb-4 flex items-center gap-2">
              <Globe className="w-3.5 h-3.5 text-blue-400" /> Target
            </h4>
            <div className="space-y-3">
              <input
                className="w-full bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none transition-all font-mono text-xs"
                value={targetUrl}
                onChange={e => setTargetUrl(e.target.value)}
                placeholder="https://api.target.com"
              />
              <button onClick={runTest} disabled={busy || !backendOnline || !targetUrl}
                className="w-full py-3 bg-blue-500/20 hover:bg-blue-500/30 text-blue-300 font-black rounded-xl text-xs uppercase tracking-[0.2em] transition-all border border-blue-500/30">
                {busy ? 'RUNNING...' : 'Run Test'}
              </button>
            </div>
          </div>

          <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 p-4 rounded-2xl">
            <h4 className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-3">Test Types</h4>
            <div className="space-y-2">
              {TESTS.map(t => (
                <button key={t.id} onClick={() => setActiveTest(t.id)}
                  className={`w-full text-left px-3 py-2 rounded-lg border text-[10px] font-bold transition-all ${
                    activeTest === t.id ? t.color : 'bg-ink/40 text-slate-400 border-slate-800 hover:text-white'
                  }`}>
                  <div className="flex items-center gap-2">
                    {t.icon}
                    <span className="uppercase tracking-widest">{t.label}</span>
                  </div>
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="xl:col-span-9 flex flex-col space-y-4">
          <div className="bg-black/60 border border-slate-800/80 rounded-2xl flex-1 flex flex-col shadow-2xl overflow-hidden min-h-[400px]">
            <div className="p-4 border-b border-slate-800/50 bg-slate-900/40 flex justify-between items-center">
              <span className="text-[10px] font-black text-white uppercase tracking-widest flex items-center gap-2">
                {TESTS.find(t => t.id === activeTest)?.icon}
                {TESTS.find(t => t.id === activeTest)?.label}
              </span>
              {output && <button onClick={() => { setResult(null); setOutput(''); }} className="text-[10px] font-bold text-slate-600 hover:text-white">CLEAR</button>}
            </div>

            <div className="flex-1 p-4 font-mono text-[11px] text-slate-300 overflow-y-auto custom-scrollbar">
              {!result ? (
                <div className="flex flex-col items-center justify-center h-64 opacity-30 italic space-y-4">
                  <Shield className="w-12 h-12" />
                  <p className="tracking-[0.2em] uppercase font-black text-xs">Enter API URL and run test</p>
                </div>
              ) : (
                <div className="space-y-4">
                  {Object.entries(result?.result || result || {}).map(([key, val]: [string, any]) => (
                    <div key={key} className="border border-slate-800/50 rounded-xl overflow-hidden">
                      <div
                        onClick={() => setExpandedSection(expandedSection === key ? null : key)}
                        className="flex items-center gap-2 px-4 py-2.5 bg-slate-800/30 hover:bg-slate-800/50 cursor-pointer transition-all"
                      >
                        {expandedSection === key ? <ChevronDown className="w-3 h-3 text-nexus-blue" /> : <ChevronRight className="w-3 h-3 text-slate-600" />}
                        <span className="text-[10px] font-bold uppercase tracking-widest text-cyber-lime">{key.replace(/_/g, ' ')}</span>
                      </div>
                      {expandedSection === key && (
                        <div className="p-3 space-y-2">
                          {Array.isArray(val) ? renderCommands(val) : (
                            <pre className="text-[10px] text-slate-400 whitespace-pre-wrap">{typeof val === 'string' ? val : JSON.stringify(val, null, 2)}</pre>
                          )}
                        </div>
                      )}
                    </div>
                  ))}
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
