import React, { useState, useRef, useEffect } from 'react';
import { Target, Search, Zap, Cpu, Terminal as TermIcon, Shield, Flag, Activity, Power } from 'lucide-react';

const SCAN_TYPES = [
  { value: 'quick', label: 'Quick (-F -T4)' },
  { value: 'full', label: 'Full (-A -sV -sC)' },
  { value: 'stealth', label: 'Stealth (-sS -T2)' },
  { value: 'vuln', label: 'Vuln (--script vuln)' },
  { value: 'oscp', label: 'OSCP (Full -p- -sV)' },
  { value: 'udp_deep', label: 'UDP Deep Scan (-sU)' },
  { value: 'evasion', label: 'Evasion (MTU/Decoy)' },
];

export default function Recon({ call, backendOnline, onAsk }) {
  const [target, setTarget] = useState('');
  const [scanType, setScanType] = useState('quick');
  const [busy, setBusy] = useState(false);
  const [pipeline, setPipeline] = useState({ phase: 'idle', status: 'Agent Ready' });
  const [flagData, setFlagData] = useState({ user: 'user', flag: '' });
  const [termLines, setTermLines] = useState([
    { cls: 'text-text-dim', text: 'Sovereign Recon Bridge established...' },
    { cls: 'text-nexus-blue', text: 'Neural Link: Active. Red Team Elite protocols loaded.' },
  ]);
  const [ports, setPorts] = useState(null);
  const [termInput, setTermInput] = useState('');
  const termRef = useRef(null);

  useEffect(() => {
    if (termRef.current) termRef.current.scrollTop = termRef.current.scrollHeight;
  }, [termLines]);

  useEffect(() => {
    let timer;
    if (pipeline.phase !== 'idle' && pipeline.phase !== 'error') {
      timer = setInterval(async () => {
        try {
          const res = await call(`/api/red/status?target=${target}`, 'GET');
          if (res) {
            setPipeline(res);
            if (res.phase === 'idle') clearInterval(timer);
          }
        } catch (e) { /* ignore */ }
      }, 5000);
    }
    return () => clearInterval(timer);
  }, [pipeline.phase, target]);

  const addLine = (cls, text) => setTermLines(prev => [...prev, { cls, text }]);

  const captureFlag = async () => {
    if (!flagData.flag) return;
    try {
      await call('/api/red/capture', 'POST', { target, user: flagData.user, flag: flagData.flag });
      addLine('text-cyber-lime', `[🚩] Flag ${flagData.user} registry complete.`);
      setFlagData({ ...flagData, flag: '' });
    } catch { addLine('text-alert-red', '[!] Registry failure.'); }
  };

  const runNmap = async () => {
    const t = target.trim();
    if (!t) { addLine('text-orange-400', '[!] TARGET IDENTIFIER REQUIRED'); return; }
    if (!backendOnline) { addLine('text-alert-red', '[!] LINK OFFLINE'); return; }

    setBusy(true);
    addLine('text-nexus-blue', `admin@cyberai:~# nmap ${scanType} ${t}`);

    try {
      const res = await call('/api/red/nmap', 'POST', { target: t, scan_type: scanType });
      if (res) {
        addLine('text-cyber-lime', `[+] Scan manual sequence complete: ${res.elapsed || '?'}s`);
        if (res.ports?.length) {
          setPorts(res.ports.map(p => ({
            port: `${p.port}/${p.protocol}`, state: p.state,
            service: p.service, version: p.version, cls: 'text-nexus-blue'
          })));
        }
        if (res.output) {
          res.output.split('\n').slice(0, 15).forEach(l => { if (l.trim()) addLine('text-text-dim italic', l); });
        }
      }
    } catch (e) { addLine('text-alert-red', `[!] EXCEPTION: ${e.message}`); }
    setBusy(false);
  };

  const runAIRecon = async () => {
    const t = target.trim();
    if (!t) { addLine('text-orange-400', '[!] TARGET IDENTIFIER REQUIRED'); return; }
    setPipeline({ phase: 'recon', status: 'Initializing Neural Recon Pipeline...' });
    addLine('text-purple-400', `[NEURAL] Initiating autonomous recon on ${t}...`);
    
    try {
      await call('/api/red/airecon', 'POST', { target: t });
      setBusy(true);
    } catch (e) {
      setPipeline({ phase: 'idle', status: 'Neural Feedback: Error' });
      addLine('text-alert-red', '[!] PIPELINE FAILURE');
    }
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
      </div>

      {/* Controls Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        
        {/* Main Panel */}
        <div className="lg:col-span-8 space-y-6">
          <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-6 rounded-2xl shadow-xl">
             <div className="flex flex-col md:flex-row gap-4 mb-8">
               <div className="flex-1">
                 <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">Target Asset</label>
                 <div className="relative">
                   <Target className="absolute left-3 top-3.5 w-4 h-4 text-slate-600" />
                   <input 
                      className="w-full bg-ink/50 border border-slate-800 text-white p-3 pl-10 rounded-xl focus:border-nexus-blue outline-none transition-all font-mono text-sm" 
                      placeholder="IP Address or Domain"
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
                   {busy ? 'Busy' : 'Execute'}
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
             <div className="flex items-center gap-4 mb-8">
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
             <div className="bg-black/40 border border-slate-800/80 rounded-2xl p-4 h-80 overflow-y-auto font-mono text-[11px] leading-relaxed relative custom-scrollbar" ref={termRef}>
                <div className="absolute inset-0 pointer-events-none opacity-[0.03]" style={{ backgroundImage: 'linear-gradient(rgba(18, 16, 16, 0) 50%, rgba(0, 0, 0, 0.25) 50%), linear-gradient(90deg, rgba(255, 0, 0, 0.06), rgba(0, 255, 0, 0.02), rgba(0, 0, 255, 0.06))', backgroundSize: '100% 2px, 3px 100%' }}></div>
                {termLines.map((l, i) => (
                  <div key={i} className={`${l.cls} flex gap-3`}>
                    <span className="opacity-30">[{new Date().toLocaleTimeString([], { hour12: false })}]</span>
                    <span>{l.text}</span>
                  </div>
                ))}
             </div>
          </div>
        </div>

        {/* Status Panel */}
        <div className="lg:col-span-4 space-y-6">
          <div className="bg-panel/20 backdrop-blur-lg border border-slate-800/50 rounded-2xl overflow-hidden shadow-2xl">
            <div className="p-4 border-b border-slate-800/50 bg-slate-900/40">
              <h3 className="text-xs font-bold text-white uppercase tracking-widest flex items-center gap-2">
                <Search className="w-3 h-3 text-nexus-blue" /> Discovered Ports
              </h3>
            </div>
            <div className="p-4 space-y-3 max-h-64 overflow-y-auto custom-scrollbar">
              {!ports ? <div className="text-center py-10 text-text-dim italic text-xs">Waiting for telemetry...</div> : (
                ports.map((p, i) => (
                  <div key={i} className="flex items-center justify-between p-3 bg-deep/40 border border-slate-800/40 rounded-xl">
                    <div className="flex flex-col">
                       <span className={`text-[11px] font-black ${p.cls}`}>{p.port}</span>
                       <span className="text-[9px] text-text-dim uppercase tracking-tighter">{p.service}</span>
                    </div>
                    <div className="text-right">
                       <span className="text-[10px] text-white block font-mono">{p.version}</span>
                       <span className="text-[8px] text-cyber-lime font-bold uppercase">{p.state}</span>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="bg-panel/20 backdrop-blur-lg border border-slate-800/50 rounded-2xl overflow-hidden shadow-2xl">
            <div className="p-4 border-b border-slate-800/50 bg-slate-900/40">
              <h3 className="text-xs font-bold text-white uppercase tracking-widest flex items-center gap-2">
                <Flag className="w-3 h-3 text-alert-red" /> Extraction Point
              </h3>
            </div>
            <div className="p-6 space-y-4">
               <div>
                  <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">Privilege</label>
                  <select 
                    className="w-full bg-ink/50 border border-slate-800 text-white p-2 rounded-lg text-xs font-mono"
                    value={flagData.user} 
                    onChange={e => setFlagData({...flagData, user: e.target.value})}
                  >
                    <option value="user">USER</option>
                    <option value="root">ROOT</option>
                    <option value="proof">PROOF</option>
                  </select>
               </div>
               <div>
                  <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">Hash Payload</label>
                  <input 
                    className="w-full bg-ink/50 border border-slate-800 text-cyber-lime p-2 rounded-lg text-[10px] font-mono"
                    placeholder="flag{...}" 
                    value={flagData.flag}
                    onChange={e => setFlagData({...flagData, flag: e.target.value})}
                  />
               </div>
               <button 
                  onClick={captureFlag}
                  className="w-full py-3 bg-red-600/20 hover:bg-red-600/30 text-alert-red border border-alert-red/40 rounded-xl text-[10px] font-black uppercase tracking-widest transition-all"
               >
                 Register Capture
               </button>
            </div>
          </div>
        </div>

      </div>
    </div>
  );
}

// Helper to prevent Brain import errors
const Brain = (props) => (
  <svg {...props} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <path d="M9.5 2A2.5 2.5 0 0 1 12 4.5v15a2.5 2.5 0 0 1-4.96.44 2.5 2.5 0 0 1-2.96-3.08 3 3 0 0 1-.34-5.58 2.5 2.5 0 0 1 1.32-4.24 2.5 2.5 0 0 1 4.44-2.54Z" />
    <path d="M14.5 2A2.5 2.5 0 0 0 12 4.5v15a2.5 2.5 0 0 0 4.96.44 2.5 2.5 0 0 0 2.96-3.08 3 3 0 0 0 .34-5.58 2.5 2.5 0 0 0-1.32-4.24 2.5 2.5 0 0 0-4.44-2.54Z" />
  </svg>
);
