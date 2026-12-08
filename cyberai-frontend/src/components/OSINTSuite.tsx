import React, { useState, useCallback, useEffect } from 'react';
import { Globe, Search, List, Users, FileText, ChevronRight, ChevronDown, CheckCircle2, XCircle, Zap, ExternalLink, Shield } from 'lucide-react';
import {
  osintBrowse,
  osintCheckSource,
  osintCrtsh,
  osintFull,
  osintIdentities,
  osintLookup,
  osintMission,
  osintSources,
  osintSubdomains,
  osintWaf,
} from '../services/api';

const SOURCE_ICONS: Record<string, string> = {
  shodan: '🌐', censys: '🔍', hibp: '🛡️', crtsh: '📜', hunterio: '📧', builtwith: '🏗️',
};

export default function OSINTSuite({ backendOnline }: { backendOnline: boolean }) {
  const [sources, setSources] = useState<Record<string, any>>({});
  const [query, setQuery] = useState('');
  const [domain, setDomain] = useState('');
  const [username, setUsername] = useState('');
  const [selectedSource, setSelectedSource] = useState('shodan');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<any>(null);
  const [output, setOutput] = useState('');
  const [expandedSection, setExpandedSection] = useState<string | null>(null);

  useEffect(() => {
    (async () => {
      try {
        const res = await osintSources();
        if (res?.sources) setSources(res.sources);
      } catch {}
    })();
  }, []);

  const doLookup = useCallback(async () => {
    if (!query) return;
    setBusy(true);
    setOutput(`[~] OSINT lookup on ${selectedSource} for "${query}"...`);
    try {
      const res = await osintLookup(selectedSource, query);
      setResult(res);
      setOutput(`[+] ${selectedSource} lookup complete.`);
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [selectedSource, query]);

  const doFull = useCallback(async () => {
    if (!domain) return;
    setBusy(true);
    setOutput(`[~] Full OSINT sweep for ${domain}...`);
    try {
      const res = await osintFull(domain);
      setResult(res);
      setOutput(`[+] Full OSINT sweep for ${domain} complete.`);
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [domain]);

  const doCrtsh = useCallback(async () => {
    if (!domain) return;
    setBusy(true);
    setOutput(`[~] Querying crt.sh for ${domain}...`);
    try {
      const res = await osintCrtsh(domain);
      setResult(res);
      setOutput(`[+] crt.sh results received.`);
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [domain]);

  const doSubdomains = useCallback(async () => {
    if (!domain) return;
    setBusy(true);
    setOutput(`[~] Enumerating subdomains via subfinder for ${domain}...`);
    try {
      const res = await osintSubdomains(domain);
      setResult(res);
      setOutput(`[+] Discovered ${res?.count ?? 0} subdomains.`);
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [domain]);

  const doWaf = useCallback(async () => {
    if (!domain) return;
    setBusy(true);
    setOutput(`[~] Detecting perimeter WAF via wafw00f for ${domain}...`);
    try {
      const res = await osintWaf(domain);
      setResult(res);
      setOutput(`[+] WAF check finished.`);
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [domain]);

  const doBrowse = useCallback(async () => {
    const raw = domain.trim();
    if (!raw) return;
    const url = raw.startsWith('http') ? raw : `http://${raw}`;
    setBusy(true);
    setOutput(`[~] Headless crawling ${url} for DOM links and APIs...`);
    try {
      const res = await osintBrowse(url);
      setResult(res);
      setOutput(`[+] Target browse finished.`);
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [domain]);

  const doIdentities = useCallback(async () => {
    if (!username.trim()) return;
    setBusy(true);
    setOutput(`[~] Hunting identities across platforms for "${username.trim()}"...`);
    try {
      const res = await osintIdentities(username.trim());
      setResult(res);
      setOutput(`[+] Found ${res?.count ?? 0} profile matches.`);
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [username]);

  const doMission = useCallback(async () => {
    if (!domain.trim()) return;
    setBusy(true);
    setOutput(`[~] Running autonomous OSINT mission for ${domain.trim()}...`);
    try {
      const res = await osintMission(domain.trim(), username.trim() || undefined);
      setResult(res);
      setOutput(`[+] Autonomous OSINT mission complete.`);
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [domain, username]);

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      <div className="flex justify-between items-center mb-6">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">OSINT Suite</h2>
          <div className="flex items-center gap-2 text-xs text-text-dim">
            <Globe className="w-3 h-3 text-emerald-400" />
            Multi-Source Open Source Intelligence Gathering
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        <div className="xl:col-span-3 space-y-4">
          <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-5 rounded-2xl shadow-xl">
            <h4 className="text-[10px] font-black text-white uppercase tracking-[0.2em] mb-4 flex items-center gap-2">
              <List className="w-3.5 h-3.5 text-emerald-400" /> Sources
            </h4>
            <div className="space-y-2">
              {Object.entries(sources).map(([name, info]: [string, any]) => (
                <button key={name} onClick={() => setSelectedSource(name)}
                  className={`w-full text-left px-3 py-2 rounded-lg border text-[10px] font-bold transition-all ${
                    selectedSource === name
                      ? 'bg-emerald-400/20 text-white border-emerald-400/40'
                      : 'bg-ink/40 text-slate-400 border-slate-800 hover:text-white'
                  }`}>
                  <div className="flex items-center justify-between">
                    <span><span className="mr-1">{SOURCE_ICONS[name] || '?'}</span>{name}</span>
                    {info?.installed !== undefined && (
                      info.installed
                        ? <CheckCircle2 className="w-3 h-3 text-cyber-lime" />
                        : <ExternalLink className="w-3 h-3 text-slate-600" />
                    )}
                  </div>
                  <div className="text-[8px] text-slate-500 mt-0.5 font-normal truncate">{info?.description || info?.desc || ''}</div>
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="xl:col-span-9 flex flex-col space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 p-4 rounded-2xl">
              <h4 className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-3">Single Source Lookup</h4>
              <div className="space-y-2">
                <input className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono"
                  placeholder="Domain, IP, or email" value={query} onChange={e => setQuery(e.target.value)} />
                <button onClick={doLookup} disabled={busy || !backendOnline || !query}
                  className="w-full py-2.5 bg-emerald-400/20 border border-emerald-400/30 rounded-xl text-[10px] font-bold text-emerald-300 uppercase tracking-widest">
                  Lookup {selectedSource}
                </button>
              </div>
            </div>

            <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 p-4 rounded-2xl">
              <h4 className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-3">Domain Sweep &amp; Reconnaissance</h4>
              <div className="space-y-2">
                <input className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono"
                  placeholder="example.com or http://127.0.0.1:3000" value={domain} onChange={e => setDomain(e.target.value)} />
                <input className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono"
                  placeholder="Optional username for Identity Hunt" value={username} onChange={e => setUsername(e.target.value)} />
                <div className="grid grid-cols-2 gap-2">
                  <button onClick={doFull} disabled={busy || !backendOnline || !domain}
                    className="py-2 px-2 bg-purple-400/20 border border-purple-400/30 rounded-xl text-[10px] font-bold text-purple-300 uppercase tracking-wider disabled:opacity-50">
                    Full Sweep
                  </button>
                  <button onClick={doCrtsh} disabled={busy || !backendOnline || !domain}
                    className="py-2 px-2 bg-cyan-400/20 border border-cyan-400/30 rounded-xl text-[10px] font-bold text-cyan-300 uppercase tracking-wider disabled:opacity-50">
                    crt.sh
                  </button>
                  <button onClick={doSubdomains} disabled={busy || !backendOnline || !domain}
                    className="py-2 px-2 bg-emerald-400/15 border border-emerald-400/30 rounded-xl text-[10px] font-bold text-emerald-200 uppercase tracking-wider disabled:opacity-50">
                    Subfinder
                  </button>
                  <button onClick={doWaf} disabled={busy || !backendOnline || !domain}
                    className="py-2 px-2 bg-amber-400/15 border border-amber-400/30 rounded-xl text-[10px] font-bold text-amber-200 uppercase tracking-wider disabled:opacity-50">
                    WAF Detect
                  </button>
                  <button onClick={doBrowse} disabled={busy || !backendOnline || !domain}
                    className="py-2 px-2 bg-blue-400/15 border border-blue-400/30 rounded-xl text-[10px] font-bold text-blue-200 uppercase tracking-wider disabled:opacity-50">
                    Headless Browse
                  </button>
                  <button onClick={doIdentities} disabled={busy || !backendOnline || !username.trim()}
                    className="py-2 px-2 bg-pink-400/15 border border-pink-400/30 rounded-xl text-[10px] font-bold text-pink-200 uppercase tracking-wider disabled:opacity-50">
                    Hunt Username
                  </button>
                </div>
                <button onClick={doMission} disabled={busy || !backendOnline || !domain}
                  className="w-full py-2.5 bg-gradient-to-r from-purple-500/25 to-cyan-500/25 border border-cyan-400/40 rounded-xl text-[10px] font-black text-white uppercase tracking-widest disabled:opacity-50">
                  Run Autonomous OSINT Mission
                </button>
              </div>
            </div>
          </div>

          <div className="bg-black/60 border border-slate-800/80 rounded-2xl flex-1 flex flex-col shadow-2xl overflow-hidden min-h-[300px]">
            <div className="p-4 border-b border-slate-800/50 bg-slate-900/40 flex justify-between items-center">
              <span className="text-[10px] font-black text-white uppercase tracking-widest">Results</span>
              {output && <button onClick={() => { setResult(null); setOutput(''); }} className="text-[10px] font-bold text-slate-600 hover:text-white">CLEAR</button>}
            </div>
            <div className="flex-1 p-4 font-mono text-[11px] text-slate-300 overflow-y-auto custom-scrollbar">
              {!result ? (
                <div className="flex flex-col items-center justify-center h-48 opacity-30 italic space-y-4">
                  <Search className="w-12 h-12" />
                  <p className="tracking-[0.2em] uppercase font-black text-xs">Run an OSINT lookup</p>
                </div>
              ) : (
                <div className="space-y-3">
                  {Object.entries(result?.result || result || {}).map(([key, val]: [string, any]) => (
                    <div key={key} className="border border-slate-800/50 rounded-xl overflow-hidden">
                      <div onClick={() => setExpandedSection(expandedSection === key ? null : key)}
                        className="flex items-center gap-2 px-4 py-2 bg-slate-800/30 hover:bg-slate-800/50 cursor-pointer">
                        {expandedSection === key ? <ChevronDown className="w-3 h-3 text-nexus-blue" /> : <ChevronRight className="w-3 h-3 text-slate-600" />}
                        <span className="text-[10px] font-bold uppercase tracking-widest text-cyber-lime">{key.replace(/_/g, ' ')}</span>
                      </div>
                      {expandedSection === key && (
                        <div className="p-3">
                          {Array.isArray(val) ? val.map((v: any, i: number) => (
                            <div key={i} className="text-[10px] text-slate-400 py-0.5">{typeof v === 'object' ? JSON.stringify(v) : String(v)}</div>
                          )) : (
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
