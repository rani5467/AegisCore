import React, { useState, useRef, useEffect, useCallback } from 'react';
import { Target, Search, Zap, Cpu, Terminal as TermIcon, Shield, Flag, Activity, Power, Brain, Download, Clock, History, AlertTriangle, CheckCircle2, ShieldAlert, Award, ExternalLink } from 'lucide-react';
import { useTenantStorage } from '../hooks/useTenantStorage';
import {
  getRedLoot,
  getRedStatus,
  captureRedFlag,
  runRedNmap,
  triggerAiRecon,
} from '../services/api';

const SCAN_TYPES = [
  { value: 'quick', label: 'Quick (top 1000 ports)' },
  { value: 'full', label: 'Full (-A -sV -sC -O)' },
  { value: 'stealth', label: 'Stealth (SYN stealth)' },
  { value: 'vuln', label: 'Vulnerability (vuln scripts)' },
  { value: 'oscp', label: 'OSCP style (-Pn -sV -sC -p-)' },
  { value: 'udp_deep', label: 'UDP deep (top 100 UDP)' },
  { value: 'evasion', label: 'Evasion (frag + decoy)' },
];

interface ReconProps {
  call?: (url: string, method?: string, body?: any) => Promise<any>;
  backendOnline?: boolean;
  onAsk?: (msg: string) => void;
}

export default function Recon({ call, backendOnline, onAsk }: ReconProps) {
  const [target, setTarget] = useState('');
  const [scanType, setScanType] = useState('quick');
  const [busy, setBusy] = useState(false);
  const [pipeline, setPipeline] = useState({ phase: 'idle', status: 'Agent Ready' });
  const [flagData, setFlagData] = useState({ user: 'user', flag: '' });
  const [termLines, setTermLines] = useState([
    { cls: 'text-text-dim', text: 'Sovereign Recon Bridge established...' },
    { cls: 'text-nexus-blue', text: 'Neural Link: Active. Red Team Elite protocols loaded.' },
  ]);
  const [ports, setPorts] = useState<any[] | null>(null);
  const [vulns, setVulns] = useState<any[] | null>(null);
  const [capturedLoot, setCapturedLoot] = useState<any[]>([]);
  const [latestProof, setLatestProof] = useState<{ proof: string; points: number; user: string } | null>(null);
  const sliceScanHistory = useCallback((items: any[]) => items.slice(-20), []);
  const [scanHistory, setScanHistory] = useTenantStorage<any[]>('cyberai_scan_history', [], {
    transformBeforeSave: sliceScanHistory,
  });
  const termRef = useRef<HTMLDivElement>(null);

  // Target format validation
  const trimmedTarget = target.trim();
  const isIp = /^(\d{1,3}\.){3}\d{1,3}$/.test(trimmedTarget);
  const isCidr = /^(\d{1,3}\.){3}\d{1,3}\/\d{1,2}$/.test(trimmedTarget);
  const isHost = /^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/.test(trimmedTarget) || trimmedTarget === 'localhost';
  const targetType = isIp ? 'IPv4 Host' : isCidr ? 'Subnet CIDR' : isHost ? 'Domain / Host' : trimmedTarget ? 'Custom / Incomplete' : null;

  useEffect(() => {
    if (termRef.current) termRef.current.scrollTop = termRef.current.scrollHeight;
  }, [termLines]);

  // Load loot from backend
  useEffect(() => {
    if (backendOnline) {
      getRedLoot(call).then(res => {
        if (Array.isArray(res)) setCapturedLoot(res);
      }).catch(() => {});
    }
  }, [backendOnline, call]);

  useEffect(() => {
    let timer: any;
    if (pipeline.phase !== 'idle' && pipeline.phase !== 'error') {
      timer = setInterval(async () => {
        try {
          const res = await getRedStatus(`?target=${encodeURIComponent(target)}`, call);
          if (res) {
            setPipeline(res);
            if (res.phase === 'idle') clearInterval(timer);
          }
        } catch (e) { /* ignore */ }
      }, 5000);
    }
    return () => clearInterval(timer);
  }, [pipeline.phase, target, call]);

  const addLine = (cls: string, text: string) => setTermLines(prev => [...prev, { cls, text }]);

  const captureFlag = async () => {
    if (!flagData.flag.trim()) return;
    try {
      const res = await captureRedFlag({
        target: trimmedTarget || '127.0.0.1',
        user: flagData.user,
        flag: flagData.flag.trim()
      }, call);
      if (res?.status === 'success') {
        setLatestProof({ proof: res.proof, points: res.points, user: flagData.user });
        addLine('text-cyber-lime', `[🚩] Flag verified (${res.message || flagData.user}). Points: +${res.points}. Proof: ${res.proof?.slice(0, 16)}...`);
        setFlagData({ ...flagData, flag: '' });
        // Refresh loot list
        getRedLoot(call).then(lootRes => {
          if (Array.isArray(lootRes)) setCapturedLoot(lootRes);
        }).catch(() => {});
      } else {
        addLine('text-alert-red', `[!] Flag rejected: ${res?.message || 'Verification failure'}`);
      }
    } catch {
      addLine('text-alert-red', '[!] Registry failure communicating with Loot Hub.');
    }
  };

  const runNmap = async () => {
    const t = trimmedTarget;
    if (!t) {
      addLine('text-orange-400', '[!] TARGET IDENTIFIER REQUIRED: Enter valid IP or hostname');
      return;
    }
    if (!backendOnline) {
      addLine('text-alert-red', '[!] LINK OFFLINE: Backend server not reachable');
      return;
    }

    setBusy(true);
    addLine('text-nexus-blue', `admin@cyberai:~# nmap -profile ${scanType} ${t}`);

    try {
      const res = await runRedNmap({ target: t, scan_type: scanType }, call);
      if (res) {
        if (res.status === 'security_violation' || res.status === 'error') {
          addLine('text-alert-red font-bold', `[!] SCAN WARNING: ${res.output || 'Scan encountered execution restriction'}`);
        } else {
          addLine('text-cyber-lime', `[+] Scan sequence completed in ${res.elapsed != null ? res.elapsed + 's' : 'nominal time'}`);
        }

        // Populate ports (or set empty array so user knows 0 ports were found)
        if (Array.isArray(res.ports) && res.ports.length > 0) {
          setPorts(res.ports.map((p: any) => ({
            port: `${p.port}/${p.protocol}`,
            state: p.state,
            service: p.service,
            version: p.version,
            cls: 'text-nexus-blue'
          })));
          addLine('text-cyber-lime', `[*] Discovered ${res.ports.length} open network ports on ${t}`);
        } else {
          setPorts([]);
          addLine('text-text-dim italic', `[-] Zero open ports reported for ${t} (host may be down or filtered)`);
        }

        // Populate vulnerabilities
        if (Array.isArray(res.vulnerabilities)) {
          setVulns(res.vulnerabilities);
          if (res.vulnerabilities.length > 0) {
            addLine('text-alert-red', `[!] Script scanning flagged ${res.vulnerabilities.length} vulnerability findings/CVEs!`);
          }
        } else {
          setVulns([]);
        }

        if (res.output) {
          res.output.split('\n').slice(0, 15).forEach((l: string) => {
            if (l.trim()) addLine('text-text-dim italic', l);
          });
        }

        setScanHistory((prev: any[]) => [{
          target: t,
          type: scanType,
          timestamp: new Date().toISOString(),
          portCount: res.ports?.length || 0,
          vulnCount: res.vulnerabilities?.length || 0
        }, ...prev].slice(0, 20));

        const services = [...new Set((res.ports || []).map((p: any) => p.service).filter(Boolean))];
        if (services.length > 0) {
          window.dispatchEvent(new CustomEvent('cyberai:search_exploit', { detail: { query: services.join(' ') } }));
          addLine('text-cyber-lime', `[*] Dispatched exploit database search for: ${services.join(', ')}`);
        }
      }
    } catch (e: any) {
      addLine('text-alert-red', `[!] SCAN EXCEPTION: ${e.message || 'Execution error'}`);
    }
    setBusy(false);
  };

  const runAIRecon = async () => {
    const t = trimmedTarget;
    if (!t) { addLine('text-orange-400', '[!] TARGET IDENTIFIER REQUIRED'); return; }
    if (!backendOnline) {
      addLine('text-alert-red', '[!] LINK OFFLINE: Backend server not reachable');
      return;
    }
    setPipeline({ phase: 'recon', status: 'Initializing Neural Recon Pipeline...' });
    addLine('text-purple-400', `[NEURAL] Initiating autonomous recon on ${t}...`);

    try {
      await triggerAiRecon({ target: t }, call);
      setBusy(true);
    } catch (e) {
      setPipeline({ phase: 'idle', status: 'Neural Feedback: Error' });
      addLine('text-alert-red', '[!] PIPELINE FAILURE');
    }
  };

  const exportResults = () => {
    const data = JSON.stringify({
      target: trimmedTarget,
      scanType,
      ports,
      vulnerabilities: vulns,
      timestamp: new Date().toISOString(),
      log: termLines
    }, null, 2);
    const blob = new Blob([data], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-recon-${trimmedTarget || 'target'}-${Date.now()}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    addLine('text-cyber-lime', '[+] Results exported to JSON artifact.');
  };

  const restoreFromHistory = (entry: any) => {
    setTarget(entry.target);
    setScanType(entry.type);
    addLine('text-nexus-blue', `[*] Restored target from history: ${entry.target} (${entry.type})`);
  };

  return (
    <div className="space-y-6 animate-in slide-in-from-right-4 duration-500">

      {/* HUD Header */}
      <div className="flex justify-between items-center mb-6">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">Tactical Reconnaissance</h2>
          <p className="text-sm text-text-dim flex items-center gap-2">
            <Cpu className={`w-3 h-3 ${pipeline.phase !== 'idle' ? 'text-cyber-lime animate-pulse' : 'text-nexus-blue'}`} />
            {pipeline.phase !== 'idle' ? `AGENT ACTIVE: ${pipeline.status}` : 'AGENT STANDBY: Awaiting Mission Parameters'}
          </p>
        </div>
        {(ports !== null || vulns !== null) && (
          <button onClick={exportResults} className="px-3 py-1.5 bg-cyan-600/20 hover:bg-cyan-600/30 text-cyan-400 border border-cyan-400/30 rounded-lg text-[10px] font-black uppercase tracking-widest transition-all flex items-center gap-1.5 shadow-sm">
            <Download className="w-3 h-3" /> Export Report
          </button>
        )}
      </div>

      {/* Controls Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">

        {/* Main Panel */}
        <div className="lg:col-span-8 space-y-6">
          <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-6 rounded-2xl shadow-xl">
             <div className="flex flex-col md:flex-row gap-4 mb-6">
               <div className="flex-1">
                 <div className="flex justify-between items-center mb-2">
                   <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block">Target Asset</label>
                   {targetType && (
                     <span className={`text-[9px] font-mono font-bold px-2 py-0.5 rounded border ${
                       isIp || isCidr ? 'bg-cyan-500/10 text-cyan-400 border-cyan-500/30' :
                       isHost ? 'bg-purple-500/10 text-purple-400 border-purple-500/30' :
                       'bg-amber-500/10 text-amber-400 border-amber-500/30'
                     }`}>
                       {targetType}
                     </span>
                   )}
                 </div>
                 <div className="relative">
                   <Target className="absolute left-3 top-3.5 w-4 h-4 text-slate-600" />
                   <input
                      className="w-full bg-ink/50 border border-slate-800 text-white p-3 pl-10 rounded-xl focus:border-nexus-blue outline-none transition-all font-mono text-sm"
                      placeholder="e.g. 192.168.1.1, 10.0.0.0/24, or target.local"
                      value={target}
                      onChange={e => setTarget(e.target.value)}
                   />
                 </div>
               </div>
               <div className="w-full md:w-64">
                 <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">Scan Signature</label>
                 <select
                    className="w-full bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none transition-all font-mono text-sm cursor-pointer appearance-none"
                    value={scanType}
                    onChange={e => setScanType(e.target.value)}
                 >
                    {SCAN_TYPES.map(s => <option key={s.value} value={s.value}>{s.label}</option>)}
                 </select>
               </div>
               <div className="flex items-end gap-2">
                 <button
                    onClick={runNmap}
                    disabled={busy || pipeline.phase !== 'idle'}
                    className="px-6 py-3 bg-nexus-blue hover:bg-blue-700 text-white rounded-xl font-bold text-xs uppercase tracking-widest transition-all active:scale-95 disabled:opacity-50"
                 >
                    {busy ? 'Scanning...' : 'Execute'}
                 </button>
                 <button
                    onClick={runAIRecon}
                    disabled={busy || pipeline.phase !== 'idle'}
                    className="px-6 py-3 bg-purple-600 hover:bg-purple-700 text-white rounded-xl font-bold text-xs uppercase tracking-widest transition-all active:scale-95 disabled:opacity-50 flex items-center gap-2"
                 >
                    <Brain className="w-4 h-4" /> Neural
                 </button>
               </div>
             </div>

             {/* Modern Stepper */}
             <div className="flex items-center gap-4 mb-6">
                {[
                  { id: 'recon', label: '1. Recon' },
                  { id: 'analysis', label: '2. Analysis' },
                  { id: 'exploit', label: '3. Exploit' }
                ].map((s, idx) => {
                  const isActive = pipeline.phase === s.id;
                  const isDone = (s.id === 'recon' && (pipeline.phase === 'analysis' || pipeline.phase === 'exploit')) || (s.id === 'analysis' && pipeline.phase === 'exploit');
                  return (
                    <React.Fragment key={s.id}>
                      <div className={`text-[10px] font-black uppercase tracking-[0.2em] px-4 py-2 rounded-full border transition-all ${
                        isActive ? 'bg-nexus-blue/20 border-nexus-blue text-white shadow-[0_0_15px_rgba(56,189,248,0.2)]' :
                        isDone ? 'bg-cyber-lime/10 border-cyber-lime/30 text-cyber-lime' :
                        'bg-slate-900/50 border-slate-800 text-slate-700'
                      }`}>
                        {s.label}
                      </div>
                      {idx < 2 && <div className={`flex-1 h-[1px] ${isDone ? 'bg-cyber-lime/30' : 'bg-slate-800'}`} />}
                    </React.Fragment>
                  );
                })}
             </div>

             {/* Glass Console */}
             <div className="bg-black/40 border border-slate-800/80 rounded-2xl p-4 h-72 overflow-y-auto font-mono text-[11px] leading-relaxed relative custom-scrollbar" ref={termRef}>
                <div className="absolute inset-0 pointer-events-none opacity-[0.03]" style={{ backgroundImage: 'linear-gradient(rgba(18, 16, 16, 0) 50%, rgba(0, 0, 0, 0.25) 50%), linear-gradient(90deg, rgba(255, 0, 0, 0.06), rgba(0, 255, 0, 0.02), rgba(0, 0, 255, 0.06))', backgroundSize: '100% 2px, 3px 100%' }}></div>
                {termLines.map((l, i) => (
                  <div key={i} className={`${l.cls} flex gap-3`}>
                    <span className="opacity-30">[{new Date().toLocaleTimeString([], { hour12: false })}]</span>
                    <span>{l.text}</span>
                  </div>
                ))}
             </div>
          </div>

          {/* Discovered Vulnerabilities & CVE Card */}
          {vulns && vulns.length > 0 && (
            <div className="bg-panel/30 backdrop-blur-md border border-alert-red/30 p-6 rounded-2xl shadow-xl space-y-4">
              <div className="flex items-center justify-between border-b border-alert-red/20 pb-3">
                <h3 className="text-sm font-black text-white uppercase tracking-wider flex items-center gap-2">
                  <ShieldAlert className="w-4 h-4 text-alert-red animate-pulse" />
                  Discovered Script Vulnerabilities & CVEs ({vulns.length})
                </h3>
                <span className="text-[9px] font-mono font-bold text-alert-red uppercase bg-alert-red/10 px-2 py-0.5 rounded border border-alert-red/30">
                  Script Findings
                </span>
              </div>
              <div className="space-y-3 max-h-60 overflow-y-auto custom-scrollbar">
                {vulns.map((v, i) => (
                  <div key={i} className="p-3 bg-black/40 rounded-xl border border-slate-800 flex items-start justify-between gap-4">
                    <div className="space-y-1">
                      <div className="flex items-center gap-2">
                        <span className="text-xs font-mono font-bold text-amber-400">{v.cve || 'Script Finding'}</span>
                        <span className="text-[9px] font-bold px-1.5 py-0.5 rounded bg-alert-red/20 text-alert-red border border-alert-red/30 uppercase">
                          {v.severity || 'HIGH'}
                        </span>
                        {v.cvss && (
                          <span className="text-[9px] font-mono text-slate-400">CVSS {v.cvss}</span>
                        )}
                      </div>
                      <p className="text-[11px] text-slate-300 font-mono leading-relaxed line-clamp-2">
                        {v.description}
                      </p>
                    </div>
                    <div className="flex flex-col gap-1 shrink-0">
                      <button
                        onClick={() => {
                          window.dispatchEvent(new CustomEvent('cyberai:search_exploit', { detail: { query: v.cve } }));
                          addLine('text-cyber-lime', `[*] Firing exploit search for: ${v.cve}`);
                        }}
                        className="px-2.5 py-1 bg-alert-red/10 hover:bg-alert-red/20 text-alert-red rounded text-[9px] font-bold uppercase tracking-wider border border-alert-red/30"
                      >
                        Search Exploit
                      </button>
                      {onAsk && (
                        <button
                          onClick={() => onAsk(`Analyze script vulnerability finding: ${v.cve} — ${v.description}. Provide tactical validation steps.`)}
                          className="px-2.5 py-1 bg-purple-500/10 hover:bg-purple-500/20 text-purple-400 rounded text-[9px] font-bold uppercase tracking-wider border border-purple-500/30"
                        >
                          Ask AI
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Status Panel */}
        <div className="lg:col-span-4 space-y-6">

          {/* Discovered Ports */}
          <div className="bg-panel/20 backdrop-blur-lg border border-slate-800/50 rounded-2xl overflow-hidden shadow-2xl">
            <div className="p-4 border-b border-slate-800/50 bg-slate-900/40 flex justify-between items-center">
              <h3 className="text-xs font-bold text-white uppercase tracking-widest flex items-center gap-2">
                <Search className="w-3 h-3 text-nexus-blue" /> Discovered Ports
              </h3>
              {ports && (
                <span className="text-[9px] font-mono font-bold text-cyber-lime bg-cyber-lime/10 px-2 py-0.5 rounded border border-cyber-lime/30">
                  {ports.length} Open
                </span>
              )}
            </div>
            <div className="p-4 space-y-0 max-h-[320px] overflow-y-auto custom-scrollbar">
              {ports === null ? (
                <div className="text-center py-16 text-text-dim italic text-xs flex flex-col items-center gap-4">
                   <div className={`w-2 h-2 rounded-full ${pipeline.phase !== 'idle' ? 'bg-cyber-lime animate-ping' : 'bg-slate-700'}`} />
                   Awaiting mission telemetry...
                </div>
              ) : ports.length === 0 ? (
                <div className="text-center py-12 text-slate-500 text-xs flex flex-col items-center gap-2">
                   <CheckCircle2 className="w-8 h-8 text-slate-700" />
                   <p className="font-bold uppercase tracking-wider text-[10px]">Zero Open Ports</p>
                   <p className="text-[9px] text-slate-600 max-w-[200px]">Host may be offline or filtering probe traffic.</p>
                </div>
              ) : (
                <table className="w-full text-left border-collapse">
                   <thead>
                      <tr className="border-b border-slate-800/50">
                         <th className="text-[9px] font-black text-slate-500 uppercase py-2">Port/Proto</th>
                         <th className="text-[9px] font-black text-slate-500 uppercase py-2">Service</th>
                         <th className="text-[9px] font-black text-slate-500 uppercase py-2 text-right">Actions</th>
                      </tr>
                   </thead>
                   <tbody>
                      {ports.map((p, i) => (
                        <tr key={i} className="border-b border-slate-800/20 hover:bg-white/[0.02] transition-colors group">
                           <td className="py-2.5">
                              <span className={`text-[11px] font-mono font-bold ${p.state === 'open' ? 'text-cyber-lime' : 'text-slate-500'}`}>
                                 {p.port}
                              </span>
                           </td>
                           <td className="py-2.5">
                              <span className="text-[10px] text-white font-medium uppercase tracking-tight block">{p.service}</span>
                              {p.version && (
                                <span className="text-[8px] text-text-dim font-mono block truncate max-w-[110px]">{p.version}</span>
                              )}
                           </td>
                           <td className="py-2.5 text-right">
                              <div className="flex items-center justify-end gap-1">
                                <button
                                  onClick={() => {
                                    const q = `${p.service} ${p.version || ''}`.trim();
                                    window.dispatchEvent(new CustomEvent('cyberai:search_exploit', { detail: { query: q } }));
                                    addLine('text-cyber-lime', `[*] Firing exploit search for: ${q}`);
                                  }}
                                  title="Search Exploit DB"
                                  className="p-1 hover:bg-nexus-blue/20 text-slate-400 hover:text-nexus-blue rounded transition-colors"
                                >
                                  <Zap className="w-3 h-3" />
                                </button>
                                {onAsk && (
                                  <button
                                    onClick={() => onAsk(`Analyze port ${p.port} running service ${p.service} ${p.version || ''} on target ${trimmedTarget}. Suggest enumeration and triage steps.`)}
                                    title="AI Triage"
                                    className="p-1 hover:bg-purple-500/20 text-slate-400 hover:text-purple-400 rounded transition-colors"
                                  >
                                    <Brain className="w-3 h-3" />
                                  </button>
                                )}
                              </div>
                           </td>
                        </tr>
                      ))}
                   </tbody>
                </table>
              )}
            </div>
          </div>

          {/* Scan History */}
          {scanHistory.length > 0 && (
            <div className="bg-panel/20 backdrop-blur-lg border border-slate-800/50 rounded-2xl overflow-hidden shadow-2xl">
              <div className="p-4 border-b border-slate-800/50 bg-slate-900/40">
                <h3 className="text-xs font-bold text-white uppercase tracking-widest flex items-center gap-2">
                  <History className="w-3 h-3 text-cyan-400" /> Scan History
                </h3>
              </div>
              <div className="p-3 space-y-1 max-h-[160px] overflow-y-auto custom-scrollbar">
                {scanHistory.map((h: any, i: number) => (
                  <button key={i} onClick={() => restoreFromHistory(h)} className="w-full flex items-center justify-between p-2 hover:bg-white/5 rounded-lg transition-all text-left group">
                    <div className="flex items-center gap-2 min-w-0">
                      <Clock className="w-2.5 h-2.5 text-slate-600 shrink-0" />
                      <span className="text-[10px] font-mono text-slate-400 truncate group-hover:text-nexus-blue transition-colors">{h.target}</span>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <span className={`text-[8px] font-bold uppercase px-1 py-0.5 rounded ${
                        h.type === 'full' || h.type === 'oscp' ? 'bg-purple-900/30 text-purple-300' :
                        h.type === 'stealth' || h.type === 'evasion' ? 'bg-orange-900/30 text-orange-300' :
                        'bg-nexus-blue/20 text-nexus-blue'
                      }`}>{h.type}</span>
                      <span className="text-[8px] text-slate-600">{h.portCount}p</span>
                    </div>
                  </button>
                ))}
              </div>
            </div>
          )}

          {/* Extraction Point & Loot Hub */}
          <div className="bg-panel/20 backdrop-blur-lg border border-slate-800/50 rounded-2xl overflow-hidden shadow-2xl">
            <div className="p-4 border-b border-slate-800/50 bg-slate-900/40 flex justify-between items-center">
              <h3 className="text-xs font-bold text-white uppercase tracking-widest flex items-center gap-2">
                <Flag className="w-3 h-3 text-alert-red" /> Extraction Point
              </h3>
              {capturedLoot.length > 0 && (
                <span className="text-[9px] font-mono font-bold text-amber-400 bg-amber-500/10 px-2 py-0.5 rounded border border-amber-500/30">
                  {capturedLoot.length} Flags
                </span>
              )}
            </div>
            <div className="p-5 space-y-4">
               <div>
                  <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">Privilege</label>
                  <select
                    className="w-full bg-ink/50 border border-slate-800 text-white p-2 rounded-lg text-xs font-mono"
                    value={flagData.user}
                    onChange={e => setFlagData({...flagData, user: e.target.value})}
                  >
                    <option value="user">USER (25 pts)</option>
                    <option value="root">ROOT (100 pts)</option>
                    <option value="proof">PROOF (50 pts)</option>
                  </select>
               </div>
               <div>
                  <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">Flag Token</label>
                  <input
                    className="w-full bg-ink/50 border border-slate-800 text-cyber-lime p-2 rounded-lg text-[10px] font-mono"
                    placeholder="flag{...} or proof hash"
                    value={flagData.flag}
                    onChange={e => setFlagData({...flagData, flag: e.target.value})}
                  />
               </div>
               <button
                  onClick={captureFlag}
                  disabled={!flagData.flag.trim()}
                  className="w-full py-2.5 bg-red-600/20 hover:bg-red-600/30 text-alert-red border border-alert-red/40 rounded-xl text-[10px] font-black uppercase tracking-widest transition-all disabled:opacity-40"
               >
                 Register Capture
               </button>

               {/* Latest Proof Display */}
               {latestProof && (
                 <div className="p-3 bg-cyber-lime/5 border border-cyber-lime/20 rounded-xl space-y-1">
                   <div className="flex items-center justify-between">
                     <span className="text-[9px] font-bold text-cyber-lime uppercase flex items-center gap-1">
                       <Award className="w-3 h-3" /> Captured: +{latestProof.points} pts
                     </span>
                     <span className="text-[8px] font-mono text-slate-500 uppercase">{latestProof.user}</span>
                   </div>
                   <div className="text-[8px] font-mono text-slate-400 truncate">
                     Proof: {latestProof.proof}
                   </div>
                 </div>
               )}

               {/* Recent Captured Loot */}
               {capturedLoot.length > 0 && (
                 <div className="border-t border-slate-800/50 pt-3 space-y-1.5">
                   <label className="text-[9px] font-bold text-slate-500 uppercase tracking-wider block">Captured Flags</label>
                   <div className="max-h-24 overflow-y-auto custom-scrollbar space-y-1">
                     {capturedLoot.slice(0, 5).map((l: any, i: number) => (
                       <div key={i} className="flex items-center justify-between p-1.5 bg-black/40 rounded border border-slate-800/50 text-[9px] font-mono">
                         <span className="text-slate-300 truncate max-w-[120px]">{l.target}</span>
                         <span className={`px-1 rounded uppercase font-bold text-[8px] ${
                           l.flag_type === 'root' ? 'bg-red-900/30 text-alert-red' : 'bg-cyan-900/30 text-cyan-400'
                         }`}>
                           {l.flag_type} (+{l.points})
                         </span>
                       </div>
                     ))}
                   </div>
                 </div>
               )}
            </div>
          </div>
        </div>

      </div>
    </div>
  );
}
