import React, { useState, useCallback, useEffect } from 'react';
import { Globe, Terminal, List, ChevronRight, ChevronDown, CheckCircle2, XCircle, Zap, Copy } from 'lucide-react';
import { pivotingTools, pivotingSetup, pivotingStrategy } from '../services/api';

const SCENARIOS = [
  { id: 'direct', label: 'Direct Pivot (SSH)' },
  { id: 'double_hop', label: 'Double Hop Pivot' },
  { id: 'restricted_egress', label: 'Restricted Egress' },
  { id: 'no_ssh', label: 'No SSH Available' },
  { id: 'windows_jump', label: 'Windows Jump Box' },
];

export interface PivotToolInfo {
  tool?: string;
  description?: string;
  available?: boolean;
}

export function parsePivotToolsPayload(raw: unknown): {
  tools: Record<string, PivotToolInfo>;
  malformed: boolean;
} {
  if (raw === null || raw === undefined) {
    return { tools: {}, malformed: false };
  }

  let parsed: unknown = raw;
  if (typeof parsed === 'string') {
    const trimmed = parsed.trim();
    if (!trimmed) {
      return { tools: {}, malformed: false };
    }
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      return { tools: {}, malformed: true };
    }
  }

  if (!parsed || typeof parsed !== 'object') {
    return { tools: {}, malformed: true };
  }

  const out: Record<string, PivotToolInfo> = {};

  if (Array.isArray(parsed)) {
    if (parsed.length === 0) {
      return { tools: {}, malformed: false };
    }
    for (const item of parsed) {
      if (typeof item === 'string') {
        const name = item.trim();
        if (name && !Object.prototype.hasOwnProperty.call(out, name)) {
          out[name] = { tool: name, description: '' };
        }
      } else if (item && typeof item === 'object' && !Array.isArray(item)) {
        const record = item as Record<string, unknown>;
        const rawName =
          typeof record.tool === 'string'
            ? record.tool
            : typeof record.name === 'string'
              ? record.name
              : typeof record.id === 'string'
                ? record.id
                : '';
        const name = rawName.trim();
        if (name && !Object.prototype.hasOwnProperty.call(out, name)) {
          out[name] = {
            tool: name,
            description: typeof record.description === 'string' ? record.description : '',
            available: typeof record.available === 'boolean' ? record.available : undefined,
          };
        }
      }
    }
    return { tools: out, malformed: Object.keys(out).length === 0 };
  }

  const entries = Object.entries(parsed as Record<string, unknown>);
  if (entries.length === 0) {
    return { tools: {}, malformed: false };
  }

  for (const [rawKey, rawVal] of entries) {
    const name = rawKey.trim();
    if (!name || !rawVal || typeof rawVal !== 'object' || Array.isArray(rawVal)) {
      continue;
    }
    if (!Object.prototype.hasOwnProperty.call(out, name)) {
      const info = rawVal as Record<string, unknown>;
      out[name] = {
        tool: typeof info.tool === 'string' ? info.tool : name,
        description: typeof info.description === 'string' ? info.description : '',
        available: typeof info.available === 'boolean' ? info.available : undefined,
      };
    }
  }

  return { tools: out, malformed: Object.keys(out).length === 0 };
}

/**
 * Normalize the `/api/v1/pivoting/tools` payload into a tool dictionary keyed by tool name.
 * The backend may return a JSON-serialized dictionary string (shared with MCP tooling),
 * a parsed object dictionary, or an array of tool descriptors/names.
 * Invalid, primitive, or malformed payloads safely return an empty map without fabricating tools.
 */
export function normalizePivotTools(raw: unknown): Record<string, PivotToolInfo> {
  return parsePivotToolsPayload(raw).tools;
}

export default function Pivoting({ backendOnline }: { backendOnline: boolean }) {
  const [tools, setTools] = useState<Record<string, PivotToolInfo>>({});
  const [toolsLoading, setToolsLoading] = useState(true);
  const [toolsError, setToolsError] = useState<string | null>(null);
  const [selectedTool, setSelectedTool] = useState('ssh');
  const [jumpHost, setJumpHost] = useState('');
  const [targetNet, setTargetNet] = useState('');
  const [localPort, setLocalPort] = useState('1080');
  const [username, setUsername] = useState('root');
  const [activeView, setActiveView] = useState<'setup' | 'strategy'>('setup');
  const [selectedScenario, setSelectedScenario] = useState('direct');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<any>(null);
  const [output, setOutput] = useState('');

  useEffect(() => {
    let cancelled = false;
    setToolsLoading(true);
    setToolsError(null);
    (async () => {
      try {
        const res = await pivotingTools();
        if (cancelled) return;
        const rawTools = res && typeof res === 'object' && 'tools' in res ? res.tools : res;
        const { tools: normalized, malformed } = parsePivotToolsPayload(rawTools);
        const toolKeys = Object.keys(normalized);
        if (malformed) {
          setTools({});
          setToolsError('Tool catalog returned an unreadable format.');
          return;
        }
        setTools(normalized);
        if (toolKeys.length > 0) {
          setSelectedTool((prev) =>
            Object.prototype.hasOwnProperty.call(normalized, prev) ? prev : toolKeys[0]
          );
        }
      } catch {
        if (!cancelled) {
          setTools({});
          setToolsError('Unable to load pivoting tools.');
        }
      } finally {
        if (!cancelled) setToolsLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  const doSetup = useCallback(async () => {
    if (!jumpHost) return;
    setBusy(true);
    setOutput(`[~] Setting up ${selectedTool} pivot via ${jumpHost}...`);
    try {
      const res = await pivotingSetup(selectedTool, jumpHost, targetNet, parseInt(localPort), username);
      setResult(res);
      setOutput(`[+] ${selectedTool} pivot setup complete.`);
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [selectedTool, jumpHost, targetNet, localPort, username]);

  const doStrategy = useCallback(async () => {
    setBusy(true);
    setOutput(`[~] Getting strategy for ${selectedScenario}...`);
    try {
      const res = await pivotingStrategy(selectedScenario);
      setResult(res);
      setOutput(`[+] Strategy loaded.`);
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [selectedScenario]);

  const copyToClipboard = (text: string) => navigator.clipboard.writeText(text);

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      <div className="flex justify-between items-center mb-6">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">Pivoting & Tunneling</h2>
          <div className="flex items-center gap-2 text-xs text-text-dim">
            <Globe className="w-3 h-3 text-cyan-400" />
            SSH Tunnels, Chisel, Socat, Proxychains & More
          </div>
        </div>
        <div className="flex gap-2">
          <button onClick={() => setActiveView('setup')}
            className={`px-4 py-1.5 rounded-lg text-[10px] font-black uppercase tracking-widest transition-all ${activeView === 'setup' ? 'bg-cyan-400/20 text-white border border-cyan-400/40' : 'bg-slate-900 text-slate-500 border border-slate-800'}`}>
            Tunnel Setup
          </button>
          <button onClick={() => setActiveView('strategy')}
            className={`px-4 py-1.5 rounded-lg text-[10px] font-black uppercase tracking-widest transition-all ${activeView === 'strategy' ? 'bg-cyan-400/20 text-white border border-cyan-400/40' : 'bg-slate-900 text-slate-500 border border-slate-800'}`}>
            Strategy Advisor
          </button>
        </div>
      </div>

      {activeView === 'setup' ? (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
          <div className="xl:col-span-3 space-y-4">
            <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-5 rounded-2xl shadow-xl">
              <h4 className="text-[10px] font-black text-white uppercase tracking-[0.2em] mb-4 flex items-center gap-2">
                <List className="w-3.5 h-3.5 text-cyan-400" /> Tools
              </h4>
              <div className="space-y-2">
                {toolsLoading ? (
                  <div className="text-[10px] font-mono text-slate-500 py-2">Loading pivoting tools...</div>
                ) : toolsError ? (
                  <div className="text-[10px] font-mono text-alert-red bg-alert-red/10 border border-alert-red/30 rounded-lg px-3 py-2">
                    {toolsError}
                  </div>
                ) : Object.keys(tools).length === 0 ? (
                  <div className="text-[10px] font-mono text-slate-500 py-2">No pivoting tools available.</div>
                ) : (
                  Object.entries(tools).map(([name, info]) => (
                    <button
                      key={name}
                      type="button"
                      onClick={() => setSelectedTool(name)}
                      className={`w-full text-left px-3 py-2 rounded-lg border text-[10px] font-bold transition-all ${
                        selectedTool === name ? 'bg-cyan-400/20 text-white border-cyan-400/40' : 'bg-ink/40 text-slate-400 border-slate-800 hover:text-white'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="uppercase tracking-widest truncate">{name.replace(/_/g, ' ')}</span>
                        {info?.available !== undefined && (info.available ? <CheckCircle2 className="w-3 h-3 text-cyber-lime shrink-0" /> : <XCircle className="w-3 h-3 text-slate-600 shrink-0" />)}
                      </div>
                      {info?.description && (
                        <div className="text-[8px] text-slate-500 mt-0.5 font-normal truncate">{info.description}</div>
                      )}
                    </button>
                  ))
                )}
              </div>
            </div>
          </div>

          <div className="xl:col-span-9 flex flex-col space-y-4">
            <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 p-5 rounded-2xl">
              <h4 className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-4">Tunnel Configuration</h4>
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
                <div>
                  <label className="text-[8px] font-bold text-text-dim uppercase tracking-widest block mb-1">Jump Host</label>
                  <input className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono" value={jumpHost} onChange={e => setJumpHost(e.target.value)} placeholder="192.168.1.100" />
                </div>
                <div>
                  <label className="text-[8px] font-bold text-text-dim uppercase tracking-widest block mb-1">Target Net</label>
                  <input className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono" value={targetNet} onChange={e => setTargetNet(e.target.value)} placeholder="10.0.0.0/24" />
                </div>
                <div>
                  <label className="text-[8px] font-bold text-text-dim uppercase tracking-widest block mb-1">Local Port</label>
                  <input className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono" value={localPort} onChange={e => setLocalPort(e.target.value)} placeholder="1080" />
                </div>
                <div>
                  <label className="text-[8px] font-bold text-text-dim uppercase tracking-widest block mb-1">Username</label>
                  <input className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono" value={username} onChange={e => setUsername(e.target.value)} placeholder="root" />
                </div>
              </div>
              <button onClick={doSetup} disabled={busy || !backendOnline || !jumpHost}
                className="w-full mt-4 py-3 bg-cyan-500/20 border border-cyan-500/30 rounded-xl text-[10px] font-bold text-cyan-300 hover:bg-cyan-500/30 uppercase tracking-widest">
                {busy ? 'SETTING UP...' : 'Setup Tunnel'}
              </button>
            </div>

            <div className="bg-black/60 border border-slate-800/80 rounded-2xl flex-1 flex flex-col shadow-2xl overflow-hidden min-h-[250px]">
              <div className="p-4 border-b border-slate-800/50 bg-slate-900/40 flex justify-between items-center">
                <span className="text-[10px] font-black text-white uppercase tracking-widest">Commands</span>
                {output && <button onClick={() => { setResult(null); setOutput(''); }} className="text-[10px] font-bold text-slate-600 hover:text-white">CLEAR</button>}
              </div>
              <div className="flex-1 p-4 space-y-2 overflow-y-auto custom-scrollbar">
                {!result ? (
                  <div className="flex flex-col items-center justify-center h-48 opacity-30 italic space-y-4">
                    <Globe className="w-12 h-12" />
                    <p className="tracking-[0.2em] uppercase font-black text-xs">Configure and setup tunnel</p>
                  </div>
                ) : (
                  (Array.isArray(result?.result?.commands)
                    ? result.result.commands
                    : Array.isArray(result?.result)
                      ? result.result
                      : typeof result?.result === 'string' && result.result.trim()
                        ? result.result.split(/\n---\n/).filter(Boolean)
                        : []
                  ).map((cmd: string, i: number) => (
                    <div key={i} className="flex items-start gap-2 p-3 bg-slate-800/40 rounded-xl border border-slate-700/50 group">
                      <code className="flex-1 text-[10px] text-nexus-blue font-mono whitespace-pre-wrap">{cmd}</code>
                      <button onClick={() => copyToClipboard(cmd)} className="text-slate-600 hover:text-cyber-lime opacity-0 group-hover:opacity-100 transition-all">
                        <Copy className="w-3 h-3" />
                      </button>
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>
        </div>
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
          <div className="xl:col-span-3 space-y-4">
            <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-5 rounded-2xl shadow-xl">
              <h4 className="text-[10px] font-black text-white uppercase tracking-[0.2em] mb-4 flex items-center gap-2">
                <List className="w-3.5 h-3.5 text-cyan-400" /> Scenarios
              </h4>
              <div className="space-y-2">
                {SCENARIOS.map(s => (
                  <button key={s.id} onClick={() => setSelectedScenario(s.id)}
                    className={`w-full text-left px-3 py-2.5 rounded-lg border text-[10px] font-bold transition-all ${
                      selectedScenario === s.id ? 'bg-cyan-400/20 text-white border-cyan-400/40' : 'bg-ink/40 text-slate-400 border-slate-800 hover:text-white'
                    }`}>
                    <span className="uppercase tracking-widest">{s.label}</span>
                  </button>
                ))}
              </div>
              <button onClick={doStrategy} disabled={busy || !backendOnline}
                className="w-full mt-3 py-2.5 bg-cyan-500/20 border border-cyan-500/30 rounded-xl text-[10px] font-bold text-cyan-300 hover:bg-cyan-500/30 uppercase tracking-widest">
                Get Strategy
              </button>
            </div>
          </div>

          <div className="xl:col-span-9">
            <div className="bg-black/60 border border-slate-800/80 rounded-2xl min-h-[400px] flex flex-col shadow-2xl overflow-hidden">
              <div className="p-4 border-b border-slate-800/50 bg-slate-900/40">
                <span className="text-[10px] font-black text-white uppercase tracking-widest">Strategy</span>
              </div>
              <div className="flex-1 p-4 font-mono text-[11px] text-slate-300 overflow-y-auto custom-scrollbar">
                {!result ? (
                  <div className="flex flex-col items-center justify-center h-64 opacity-30 italic space-y-4">
                    <Globe className="w-12 h-12" />
                    <p className="tracking-[0.2em] uppercase font-black text-xs">Select a scenario</p>
                  </div>
                ) : (
                  <pre className="whitespace-pre-wrap"><code>{JSON.stringify(result, null, 2)}</code></pre>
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
