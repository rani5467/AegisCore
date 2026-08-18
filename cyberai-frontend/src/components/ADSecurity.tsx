import React, { useState, useEffect, useCallback } from 'react';
import { Shield, Server, Search, AlertTriangle, Activity, Target, Terminal, ChevronDown, ChevronRight, Copy, Check } from 'lucide-react';
import { adEnum, adAttack, adVectors, adBloodhound } from '../services/api';

export default function ADSecurity({ backendOnline }: { backendOnline: boolean }) {
  const [domain, setDomain] = useState('corp.local');
  const [dcIp, setDcIp] = useState('192.168.1.10');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [vectors, setVectors] = useState<Record<string, any>>({});
  const [selectedVector, setSelectedVector] = useState('kerberoast');
  const [output, setOutput] = useState('');
  const [loading, setLoading] = useState(false);
  const [expandedVectors, setExpandedVectors] = useState<Record<string, boolean>>({});
  const [copiedCmd, setCopiedCmd] = useState('');

  useEffect(() => {
    if (!backendOnline) return;
    adVectors().then(r => { if (r?.vectors) setVectors(r.vectors); }).catch(() => {});
  }, [backendOnline]);

  const handleEnum = useCallback(async () => {
    if (!backendOnline) return;
    setLoading(true);
    setOutput('');
    try {
      const r = await adEnum(domain, dcIp, username, password);
      setOutput(r?.result || JSON.stringify(r, null, 2));
    } catch (e: any) { setOutput('Error: ' + e.message); }
    setLoading(false);
  }, [backendOnline, domain, dcIp, username, password]);

  const handleAttack = useCallback(async () => {
    if (!backendOnline) return;
    setLoading(true);
    setOutput('');
    try {
      const r = await adAttack(domain, dcIp, selectedVector, username, password);
      setOutput(r?.result || JSON.stringify(r, null, 2));
    } catch (e: any) { setOutput('Error: ' + e.message); }
    setLoading(false);
  }, [backendOnline, domain, dcIp, selectedVector, username, password]);

  const handleBloodhound = useCallback(async () => {
    if (!backendOnline) return;
    setLoading(true);
    setOutput('');
    try {
      const r = await adBloodhound(domain, dcIp, username, password);
      setOutput(r?.result || JSON.stringify(r, null, 2));
    } catch (e: any) { setOutput('Error: ' + e.message); }
    setLoading(false);
  }, [backendOnline, domain, dcIp, username, password]);

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedCmd(text);
    setTimeout(() => setCopiedCmd(''), 2000);
  };

  const toggleVector = (key: string) => setExpandedVectors(prev => ({ ...prev, [key]: !prev[key] }));

  return (
    <div className="flex h-full bg-deep text-white font-mono text-xs">
      <div className="w-80 border-r border-slate-800/50 p-4 space-y-4 overflow-y-auto flex-shrink-0">
        <h2 className="text-sm font-bold tracking-wider flex items-center gap-2"><Shield className="w-4 h-4 text-red-400" />AD / Kerberos</h2>

        <div className="space-y-2">
          <label className="text-[10px] text-slate-500 uppercase tracking-widest">Domain</label>
          <input className="w-full bg-ink border border-slate-700 rounded px-3 py-2 text-white text-xs" value={domain} onChange={e => setDomain(e.target.value)} placeholder="corp.local" />
        </div>
        <div className="space-y-2">
          <label className="text-[10px] text-slate-500 uppercase tracking-widest">DC IP</label>
          <input className="w-full bg-ink border border-slate-700 rounded px-3 py-2 text-white text-xs" value={dcIp} onChange={e => setDcIp(e.target.value)} placeholder="192.168.1.10" />
        </div>
        <div className="space-y-2">
          <label className="text-[10px] text-slate-500 uppercase tracking-widest">Username</label>
          <input className="w-full bg-ink border border-slate-700 rounded px-3 py-2 text-white text-xs" value={username} onChange={e => setUsername(e.target.value)} placeholder="(optional)" />
        </div>
        <div className="space-y-2">
          <label className="text-[10px] text-slate-500 uppercase tracking-widest">Password</label>
          <input className="w-full bg-ink border border-slate-700 rounded px-3 py-2 text-white text-xs" type="password" value={password} onChange={e => setPassword(e.target.value)} placeholder="(optional)" />
        </div>

        <div className="space-y-2">
          <label className="text-[10px] text-slate-500 uppercase tracking-widest">Attack Vector</label>
          <select className="w-full bg-ink border border-slate-700 rounded px-3 py-2 text-white text-xs" value={selectedVector} onChange={e => setSelectedVector(e.target.value)}>
            {Object.entries(vectors).map(([k, v]: [string, any]) => (
              <option key={k} value={k}>{v.name}</option>
            ))}
          </select>
        </div>

        <div className="flex flex-col gap-2">
          <button onClick={handleEnum} disabled={loading || !backendOnline} className="flex items-center justify-center gap-2 px-4 py-2 bg-blue-600 hover:bg-blue-500 disabled:opacity-40 rounded text-xs font-bold transition">
            <Search className="w-3 h-3" />{loading ? 'Running...' : 'AD Enumeration'}
          </button>
          <button onClick={handleAttack} disabled={loading || !backendOnline} className="flex items-center justify-center gap-2 px-4 py-2 bg-red-600 hover:bg-red-500 disabled:opacity-40 rounded text-xs font-bold transition">
            <Target className="w-3 h-3" />{loading ? 'Running...' : 'Run Attack'}
          </button>
          <button onClick={handleBloodhound} disabled={loading || !backendOnline} className="flex items-center justify-center gap-2 px-4 py-2 bg-purple-600 hover:bg-purple-500 disabled:opacity-40 rounded text-xs font-bold transition">
            <Activity className="w-3 h-3" />{loading ? 'Running...' : 'BloodHound Enum'}
          </button>
        </div>

        <div className="space-y-1">
          <div className="text-[10px] text-slate-500 uppercase tracking-widest mb-2">Available Vectors</div>
          {Object.entries(vectors).map(([k, v]: [string, any]) => (
            <div key={k} className="border border-slate-800 rounded overflow-hidden">
              <button onClick={() => toggleVector(k)} className="w-full flex items-center gap-2 px-3 py-2 hover:bg-slate-800/50 text-left">
                {expandedVectors[k] ? <ChevronDown className="w-3 h-3 text-slate-500 flex-shrink-0" /> : <ChevronRight className="w-3 h-3 text-slate-500 flex-shrink-0" />}
                <span className="text-[11px]">{v.name}</span>
              </button>
              {expandedVectors[k] && (
                <div className="px-3 pb-2 space-y-1">
                  <div className="text-[10px] text-slate-500">{v.description}</div>
                  {v.commands?.map((cmd: string, i: number) => (
                    <div key={i} className="flex items-center gap-1 bg-black/30 rounded px-2 py-1 group">
                      <code className="text-[10px] text-cyan-400 flex-1 truncate">{cmd}</code>
                      <button onClick={() => copyToClipboard(cmd)} className="opacity-0 group-hover:opacity-100 transition">
                        {copiedCmd === cmd ? <Check className="w-3 h-3 text-green-400" /> : <Copy className="w-3 h-3 text-slate-500" />}
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          ))}
        </div>
      </div>

      <div className="flex-1 p-4 overflow-y-auto">
        <div className="flex items-center gap-2 mb-3">
          <Terminal className="w-4 h-4 text-slate-500" />
          <span className="text-[10px] text-slate-500 uppercase tracking-widest">Output</span>
          {output && <button onClick={() => setOutput('')} className="ml-auto text-[10px] text-slate-600 hover:text-white transition">Clear</button>}
        </div>
        <pre className="bg-ink border border-slate-800 rounded-lg p-4 text-[11px] text-slate-300 overflow-auto whitespace-pre-wrap max-h-full">{output || 'Configure domain/DC and run enumeration or an attack...'}</pre>
      </div>
    </div>
  );
}
