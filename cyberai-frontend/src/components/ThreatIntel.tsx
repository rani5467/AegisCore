import React, { useState } from 'react';
import { Shield, Search, Zap, AlertTriangle, Globe, Database, Trash2, ShieldCheck, ShieldAlert, Cpu, Flame, ExternalLink, Activity } from 'lucide-react';
import { getApiErrorMessage } from '../utils/apiError';
import {
  blockIP as blockIpApi,
  checkIOC,
  getVulnIntelCves,
  getVulnIntelFull,
} from '../services/api';

interface ThreatIntelProps {
  call?: (url: string, method?: string, body?: any) => Promise<any>;
  onAsk?: (msg: string) => void;
}

export default function ThreatIntel({ call, onAsk }: ThreatIntelProps) {
  const [iocInput, setIocInput] = useState('');
  const [results, setResults] = useState<any[]>([]);
  const [blocked, setBlocked] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [cveSeverity, setCveSeverity] = useState('HIGH,CRITICAL');
  const [cveHours, setCveHours] = useState(48);
  const [cveFeed, setCveFeed] = useState<any[]>([]);
  const [cveLoading, setCveLoading] = useState(false);
  const [cveDetail, setCveDetail] = useState<{ id: string; data: any } | null>(null);
  const [cveAnalyzingId, setCveAnalyzingId] = useState<string | null>(null);

  const loadRecentCves = async () => {
    setCveLoading(true);
    setError(null);
    try {
      const res = await getVulnIntelCves(cveHours, cveSeverity);
      const list = Array.isArray(res) ? res : Array.isArray(res?.cves) ? res.cves : Array.isArray(res?.vulnerabilities) ? res.vulnerabilities : [];
      setCveFeed(list);
    } catch (e) {
      setError(getApiErrorMessage(e, 'Failed to fetch live NVD CVE feed'));
    } finally {
      setCveLoading(false);
    }
  };

  const inspectCveFull = async (cveId: string) => {
    const clean = cveId.trim().toUpperCase();
    if (!clean) return;
    setCveAnalyzingId(clean);
    setError(null);
    try {
      const data = await getVulnIntelFull(clean);
      setCveDetail({ id: clean, data });
    } catch (e) {
      setError(getApiErrorMessage(e, `Failed to analyze ${clean}`));
    } finally {
      setCveAnalyzingId(null);
    }
  };

  const searchIOC = async () => {
    const indicator = iocInput.trim();
    if (!indicator) return;
    setBusy(true);
    setError(null);
    try {
      const r = await checkIOC(indicator, call);
      if (r) {
        setResults(prev => [{ indicator, data: r, ts: new Date().toLocaleTimeString() }, ...prev].slice(0, 20));
        setIocInput('');
      }
    } catch (e) {
      const msg = getApiErrorMessage(e, 'IOC verification failed');
      setError(msg);
      setResults(prev => [{ indicator, data: { error: msg }, ts: new Date().toLocaleTimeString() }, ...prev].slice(0, 20));
    } finally {
      setBusy(false);
    }
  };

  const blockIP = async (value: string) => {
    setError(null);
    try {
      await blockIpApi(value, call);
      setBlocked(prev => new Set([...prev, value]));
      if (onAsk) onAsk(`IP BLOCK REQUEST: ${value}. Generate full iptables rules, Suricata signatures, and permanent blacklist registry.`);
    } catch (e) {
      setError(getApiErrorMessage(e, `Failed to block IP ${value}`));
    }
  };

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      
      {/* HUD Header */}
      <div className="flex justify-between items-center mb-6">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">Threat Intelligence</h2>
          <p className="text-sm text-text-dim flex items-center gap-2">
            <Globe className="w-3 h-3 text-nexus-blue" />
            Global IOC Propagation & Reputation Scanning | 
            <span className="text-cyber-lime font-bold">Database: V3.1 Sync</span>
          </p>
        </div>
      </div>

      {error && (
        <div className="p-3.5 rounded-xl bg-alert-red/10 border border-alert-red/40 text-alert-red text-xs font-mono">
          {error}
        </div>
      )}

      {/* Modern Search Container */}
      <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-6 rounded-2xl shadow-xl">
        <div className="flex flex-col md:flex-row gap-4">
     <div className="flex-1 relative group">
             <div className="absolute inset-y-0 left-4 flex items-center pointer-events-none">
               <Search className="w-5 h-5 text-slate-500 group-focus-within:text-nexus-blue transition-colors" />
             </div>
             <input 
               type="text" 
               placeholder="Query Hash (MD5/SHA), CVE-ID, Email, or IP Address..." 
               className="w-full bg-ink/60 border border-slate-800 text-white p-4 pl-12 rounded-2xl focus:border-nexus-blue focus:ring-1 focus:ring-nexus-blue/20 outline-none transition-all placeholder:text-slate-600 font-medium text-sm"
               value={iocInput}
               onChange={e => setIocInput(e.target.value)}
               onKeyDown={e => e.key === 'Enter' && searchIOC()}
             />
           </div>
           <button 
             onClick={searchIOC} 
             disabled={busy}
             className="px-8 py-4 bg-nexus-blue hover:bg-blue-700 text-white rounded-2xl font-black text-xs uppercase tracking-widest transition-all active:scale-95 disabled:opacity-50 flex items-center gap-2 shadow-lg shadow-nexus-blue/20"
           >
             {busy ? <Cpu className="w-4 h-4 animate-spin" /> : <ShieldCheck className="w-4 h-4" />}
             {busy ? 'Scanning...' : 'Verify IOC'}
           </button>
        </div>
      </div>

      {/* Results Feed */}
      <div className="space-y-3">
        {results.length === 0 && !busy && (
          <div className="py-20 bg-panel/10 border-2 border-dashed border-slate-800/50 rounded-3xl flex flex-col items-center justify-center text-text-dim">
             <Database className="w-12 h-12 mb-4 opacity-10" />
             <p className="text-sm font-medium tracking-wide">Enter an Indicator of Compromise to initiate global reputation cross-referencing.</p>
          </div>
        )}
        
        {results.map((r, i) => (
          <div key={i} className="bg-panel/20 backdrop-blur-md border border-slate-800/40 p-4 rounded-xl flex items-center justify-between group hover:border-slate-700 transition-all">
             <div className="flex items-center gap-4 flex-1">
                <div className="w-10 h-10 bg-deep/50 rounded-lg flex items-center justify-center border border-slate-800 group-hover:bg-slate-900 transition-all">
                   <Zap className={`w-4 h-4 ${r.data.error ? 'text-slate-600' : 'text-nexus-blue'}`} />
                </div>
                <div className="flex-1">
                   <div className="flex items-center gap-2 mb-1">
                      <span className="text-[10px] text-slate-500 font-bold uppercase tracking-tighter">[{r.ts}]</span>
                      <span className="text-sm font-bold text-white font-mono">{r.indicator}</span>
                      {r.data.source && (
                        <span className="text-[9px] font-bold text-nexus-blue bg-nexus-blue/10 border border-nexus-blue/30 px-2 rounded uppercase tracking-widest">
                           Source: {r.data.source}
                        </span>
                      )}
                   </div>
                   <div className="text-[11px] text-text-dim font-medium italic">
                      {r.data.error ? (
                        <span className="text-alert-red">{r.data.error}</span>
                      ) : (
                        <div className="mt-2 space-y-1">
                           {r.data.type === 'cve' && (
                              <>
                                 <div><strong className="text-slate-400">CVSS:</strong> <span className={r.data.details.cvss >= 7 ? 'text-alert-red' : 'text-orange-400'}>{r.data.details.cvss}</span></div>
                                 <div className="line-clamp-2"><strong className="text-slate-400">Summary:</strong> {r.data.details.summary}</div>
                              </>
                           )}
                           {r.data.type === 'hash' && (
                              <>
                                 <div><strong className="text-slate-400">File Name:</strong> {r.data.details.file_name || 'N/A'}</div>
                                 <div><strong className="text-slate-400">Known Malware:</strong> <span className={r.data.details.known_malware === 'Potentiel' ? 'text-alert-red' : 'text-cyber-lime'}>{r.data.details.known_malware}</span></div>
                              </>
                           )}
                           {r.data.type === 'email' && (
                              <>
                                 <div><strong className="text-slate-400">Reputation:</strong> <span className={r.data.details.reputation === 'high' ? 'text-cyber-lime' : 'text-alert-red'}>{r.data.details.reputation}</span></div>
                                 <div><strong className="text-slate-400">Suspicious:</strong> {r.data.details.suspicious ? 'Yes' : 'No'} | <strong className="text-slate-400">Blacklisted:</strong> {r.data.details.blacklisted ? 'Yes' : 'No'}</div>
                              </>
                           )}
                           {r.data.type === 'network' && (
                              <>
                                 <div><strong className="text-slate-400">Reputation:</strong> <span className={r.data.details.malicious > 0 ? 'text-alert-red font-bold' : 'text-cyber-lime'}>
                                   {r.data.details.malicious || 0} Malicious
                                 </span> | {r.data.details.suspicious || 0} Suspicious</div>
                              </>
                           )}
                        </div>
                      )}
                   </div>
                </div>
             </div>

             <div className="flex items-center gap-3">
                {!r.data.error && /^cve-\d{4}-\d+/i.test(r.indicator.trim()) && (
                  <button
                    onClick={() => void inspectCveFull(r.indicator)}
                    disabled={cveAnalyzingId === r.indicator.trim().toUpperCase()}
                    className="px-3 py-2 rounded-lg bg-purple-500/15 hover:bg-purple-500/25 text-purple-200 border border-purple-500/30 text-[10px] font-black uppercase tracking-wider transition-all"
                  >
                    {cveAnalyzingId === r.indicator.trim().toUpperCase() ? 'Analyzing...' : 'Deep Exploit Intel'}
                  </button>
                )}
                {!r.data.error && r.indicator.match(/^\d/) && (
                  <button 
                    onClick={() => blockIP(r.indicator)}
                    disabled={blocked.has(r.indicator)}
                    className={`px-4 py-2 rounded-lg text-[10px] font-black uppercase tracking-widest transition-all ${
                      blocked.has(r.indicator) 
                        ? 'bg-cyber-lime/10 text-cyber-lime border border-cyber-lime/30' 
                        : 'bg-alert-red hover:bg-red-700 text-black shadow-lg shadow-alert-red/20'
                    }`}
                  >
                    {blocked.has(r.indicator) ? 'Asset Neutralized' : 'Block Asset'}
                  </button>
                )}
             </div>
          </div>
        ))}
      </div>

      {/* Live NVD CVE Feed & Deep Exploit Analysis */}
      <div className="bg-panel/25 backdrop-blur-md border border-slate-800/60 p-6 rounded-2xl shadow-xl space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-black text-white uppercase tracking-wider flex items-center gap-2">
              <Flame className="w-4 h-4 text-orange-400" /> NVD CVE Feed &amp; Exploit Intelligence
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">Fetch live high/critical NVD disclosures and inspect exploitability &amp; PoC availability.</p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="CVE severity filter"
              value={cveSeverity}
              onChange={(e) => setCveSeverity(e.target.value)}
              className="px-2.5 py-1.5 rounded-lg bg-ink/80 border border-slate-700 text-xs font-mono text-slate-200"
            >
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH,CRITICAL">HIGH + CRITICAL</option>
              <option value="MEDIUM,HIGH,CRITICAL">MEDIUM+</option>
            </select>
            <select
              aria-label="CVE time window"
              value={cveHours}
              onChange={(e) => setCveHours(Number(e.target.value))}
              className="px-2.5 py-1.5 rounded-lg bg-ink/80 border border-slate-700 text-xs font-mono text-slate-200"
            >
              <option value={24}>Last 24h</option>
              <option value={48}>Last 48h</option>
              <option value={168}>Last 7d</option>
            </select>
            <button
              type="button"
              onClick={() => void loadRecentCves()}
              disabled={cveLoading}
              className="px-4 py-1.5 rounded-lg bg-orange-500/15 hover:bg-orange-500/25 text-orange-200 border border-orange-500/30 text-xs font-bold uppercase tracking-wider flex items-center gap-1.5 disabled:opacity-50"
            >
              <Activity className={`w-3.5 h-3.5 ${cveLoading ? 'animate-spin' : ''}`} />
              {cveLoading ? 'Loading Feed...' : 'Fetch Live CVEs'}
            </button>
          </div>
        </div>

        {cveDetail && (
          <div className="p-4 rounded-xl bg-ink/80 border border-purple-500/30 space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-mono font-bold text-purple-300">{cveDetail.id} — Full Exploitability &amp; PoC Intel</span>
              <button type="button" onClick={() => setCveDetail(null)} className="text-[11px] text-slate-400 hover:text-white underline">Close</button>
            </div>
            <pre className="text-[11px] font-mono text-slate-200 whitespace-pre-wrap max-h-60 overflow-y-auto custom-scrollbar">
              {JSON.stringify(cveDetail.data, null, 2)}
            </pre>
          </div>
        )}

        {cveFeed.length > 0 && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 max-h-80 overflow-y-auto custom-scrollbar">
            {cveFeed.slice(0, 20).map((item: any, idx: number) => {
              const cid = item?.id || item?.cve_id || item?.cve?.id || `CVE-${idx}`;
              const desc = item?.description || item?.summary || item?.cve?.descriptions?.[0]?.value || 'No description';
              const sev = item?.severity || item?.cvss_severity || 'HIGH';
              return (
                <div key={cid} className="p-3.5 rounded-xl bg-ink/60 border border-slate-800/80 flex flex-col justify-between gap-2">
                  <div>
                    <div className="flex items-center justify-between gap-2 mb-1">
                      <span className="font-mono text-xs font-bold text-cyan-300">{cid}</span>
                      <span className="text-[9px] font-mono uppercase px-1.5 py-0.5 rounded bg-alert-red/15 text-alert-red border border-alert-red/30">{String(sev)}</span>
                    </div>
                    <p className="text-[11px] text-slate-300 line-clamp-2">{desc}</p>
                  </div>
                  <div className="flex items-center justify-end gap-2">
                    <button
                      type="button"
                      onClick={() => void inspectCveFull(cid)}
                      disabled={cveAnalyzingId === cid}
                      className="px-2.5 py-1 rounded bg-purple-500/15 hover:bg-purple-500/25 text-purple-200 border border-purple-500/30 text-[10px] font-bold uppercase tracking-wider flex items-center gap-1"
                    >
                      <ExternalLink className="w-3 h-3" />
                      {cveAnalyzingId === cid ? 'Analyzing...' : 'Analyze & Exploits'}
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

    </div>
  );
}
