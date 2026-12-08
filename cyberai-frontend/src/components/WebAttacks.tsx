import React, { useState, useRef, useEffect } from 'react';
import { Globe, Zap, Shield, Search, Terminal, Activity, FileSearch, Code, Bug, Power } from 'lucide-react';
import { runFfuf, runGobuster, runNikto, runSqlmap, runWhatweb } from '../services/api';
import { getApiErrorMessage, notifyFeedback } from '../utils/apiError';

interface WebAttacksProps {
  call?: (url: string, method?: string, body?: any) => Promise<any>;
  backendOnline?: boolean;
}

export default function WebAttacks({ call, backendOnline }: WebAttacksProps) {
  const [target, setTarget] = useState('');
  const [busy, setBusy] = useState(false);
  const [mode, setMode] = useState('fuzz'); // fuzz, vuln
  const [termLines, setTermLines] = useState<any[]>([
    { cls: 'text-text-dim italic', text: 'Neural Web Vulnerability Bridge initialized.' },
    { cls: 'text-nexus-blue', text: 'KALI AGENT — Agentic Web Suite loaded.' },
    { cls: 'text-cyber-lime', text: '[READY] Monitoring session for autonomous fuzzing opportunities.' },
  ]);
  const termRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (termRef.current) termRef.current.scrollTop = termRef.current.scrollHeight;
  }, [termLines]);

  const addLine = (cls: string, text: string) => setTermLines(prev => [...prev, { cls, text }]);

  const runTool = async (
    tool: 'ffuf' | 'gobuster' | 'nikto' | 'sqlmap' | 'whatweb',
    extraArgs: Record<string, any> = {},
  ) => {
    const t = target.trim() || '127.0.0.1';
    setBusy(true);
    setTermLines([
      { cls: 'text-text-dim italic', text: `Initiating ${tool.toUpperCase()} sequence against ${t}...` },
    ]);
    addLine('text-nexus-blue font-mono', `admin@aegiscore:~# ${tool.toUpperCase()} -u ${t} --verbose`);

    try {
      let res: any;
      if (tool === 'ffuf') {
        res = await runFfuf({ target: t, ...extraArgs }, call);
      } else if (tool === 'gobuster') {
        res = await runGobuster(t);
      } else if (tool === 'nikto') {
        res = await runNikto({ target: t, ...extraArgs }, call);
      } else if (tool === 'sqlmap') {
        res = await runSqlmap({ target: t, ...extraArgs }, call);
      } else if (tool === 'whatweb') {
        res = await runWhatweb(t);
      }

      if (typeof res?.output === 'string' && res.output.trim()) {
        res.output.split('\n').forEach((l: string) => {
          if (l.trim()) {
            let cls = 'text-slate-400 font-mono text-[10px]';
            if (l.includes('200 OK') || l.includes('FOUND')) cls = 'text-cyber-lime font-bold font-mono text-[10px]';
            if (l.includes('403') || l.includes('ERROR') || l.includes('404')) cls = 'text-alert-red font-mono text-[10px]';
            addLine(cls, l);
          }
        });
        addLine('text-nexus-blue font-black tracking-widest uppercase mt-2', `[ ✓ ] ${tool.toUpperCase()} SEQUENCE COMPLETE.`);
      } else {
        const message = 'The scan completed without usable terminal output. Review the target and try again.';
        addLine('text-orange-400 italic', `[!] ${message}`);
        notifyFeedback('warning', message, 'Web Attack Output Unavailable');
      }
    } catch (err) {
      const message = getApiErrorMessage(err, `${tool.toUpperCase()} execution failed`);
      addLine('text-alert-red italic', `[!] ${message}`);
      notifyFeedback('error', message, 'Web Attack Failed');
    }
    setBusy(false);
  };

  return (
    <div className="space-y-6 animate-in slide-in-from-bottom-4 duration-500">

      {/* HUD Header */}
      <div className="flex justify-between items-center mb-6">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">Agentic Web Suite</h2>
          <p className="text-sm text-text-dim flex items-center gap-2">
            <Globe className="w-3 h-3 text-nexus-blue" />
            Distributed Web Vulnerability Research |
            <span className={backendOnline ? 'text-cyber-lime font-bold' : 'text-alert-red font-bold'}>
              API {backendOnline ? 'Linked' : 'Offline'}
            </span>
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">

        {/* Navigation & Controls */}
        <div className="xl:col-span-4 space-y-6">
           <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-6 rounded-2xl shadow-xl">
              <h4 className="text-[10px] font-black text-white uppercase tracking-[0.2em] mb-6 flex items-center gap-2">
                 <Bug className="w-3.5 h-3.5 text-nexus-blue" /> Target Parameters
              </h4>

              <div className="space-y-4">
                 <div className="relative group">
                    <div className="absolute inset-y-0 left-4 flex items-center pointer-events-none">
                      <Search className="w-4 h-4 text-slate-500 group-focus-within:text-nexus-blue transition-colors" />
                    </div>
                    <input
                       className="w-full bg-ink/60 border border-slate-800 text-white p-3.5 pl-11 rounded-xl focus:border-nexus-blue outline-none transition-all placeholder:text-slate-700 font-medium text-sm"
                       placeholder="Target URL: https://target.com"
                       value={target}
                       onChange={e => setTarget(e.target.value)}
                    />
                 </div>

                 <div className="flex gap-2 p-1 bg-deep/50 rounded-xl border border-slate-800/50">
                    <button
                       onClick={() => setMode('fuzz')}
                       className={`flex-1 py-2 text-[10px] font-black uppercase tracking-widest rounded-lg transition-all ${mode === 'fuzz' ? 'bg-nexus-blue text-white shadow-lg shadow-nexus-blue/20' : 'text-text-dim hover:text-white'}`}
                    >
                       Directory Fuzz
                    </button>
                    <button
                       onClick={() => setMode('vuln')}
                       className={`flex-1 py-2 text-[10px] font-black uppercase tracking-widest rounded-lg transition-all ${mode === 'vuln' ? 'bg-nexus-blue text-white shadow-lg shadow-nexus-blue/20' : 'text-text-dim hover:text-white'}`}
                    >
                       Vulnerability
                    </button>
                 </div>

                 {mode === 'fuzz' ? (
                   <div className="grid grid-cols-1 gap-2">
                     <button
                        onClick={() => runTool('ffuf', { wordlist: '/usr/share/seclists/Discovery/Web-Content/common.txt' })}
                        disabled={busy || !backendOnline}
                        className="w-full py-3.5 bg-nexus-blue/20 hover:bg-nexus-blue/30 text-nexus-blue border border-nexus-blue/40 rounded-xl font-black text-xs uppercase tracking-[0.2em] shadow-lg shadow-nexus-blue/10 transition-all active:scale-95 disabled:opacity-50 flex items-center justify-center gap-2"
                     >
                       <Zap className="w-4 h-4" /> Start FFUF Fuzzing
                     </button>
                     <button
                        onClick={() => runTool('gobuster')}
                        disabled={busy || !backendOnline}
                        className="w-full py-3 bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/35 rounded-xl font-black text-[10px] uppercase tracking-widest transition-all disabled:opacity-50 flex items-center justify-center gap-2"
                     >
                       <FileSearch className="w-3.5 h-3.5" /> Run Gobuster Dir Scan
                     </button>
                   </div>
                 ) : (
                   <div className="grid grid-cols-1 gap-2">
                     <button
                        onClick={() => runTool('whatweb')}
                        disabled={busy || !backendOnline}
                        className="w-full py-3 bg-emerald-600/20 hover:bg-emerald-600/30 text-emerald-300 border border-emerald-500/40 rounded-xl font-black text-[10px] uppercase tracking-widest flex items-center justify-center gap-2 transition-all opacity-90 hover:opacity-100 disabled:opacity-50"
                     >
                        <Globe className="w-3.5 h-3.5" /> Fingerprint (WhatWeb)
                     </button>
                     <button
                        onClick={() => runTool('nikto')}
                        disabled={busy || !backendOnline}
                        className="w-full py-3 bg-purple-600/20 hover:bg-purple-600/30 text-purple-400 border border-purple-500/40 rounded-xl font-black text-[10px] uppercase tracking-widest flex items-center justify-center gap-2 transition-all opacity-80 hover:opacity-100"
                     >
                        <Shield className="w-3.5 h-3.5" /> Execute Nikto
                     </button>
                     <button
                        onClick={() => runTool('sqlmap', { options: '--dbs --batch' })}
                        disabled={busy || !backendOnline}
                        className="w-full py-3 bg-red-600/20 hover:bg-red-600/30 text-alert-red border border-alert-red/40 rounded-xl font-black text-[10px] uppercase tracking-widest flex items-center justify-center gap-2 transition-all opacity-80 hover:opacity-100"
                     >
                        <Code className="w-3.5 h-3.5" /> Automate SQLmap
                     </button>
                   </div>
                 )}
              </div>
           </div>

           <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 p-6 rounded-2xl">
              <h4 className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-4 flex items-center gap-2">
                 <Activity className="w-3.5 h-3.5" /> Engine Telemetry
              </h4>
              <div className="space-y-4">
                 {[
                   { label: 'Neural Link Status', val: 'Optimized', color: 'text-cyber-lime' },
                   { label: 'Vulnerability Database', val: 'V3.1.2 Sync', color: 'text-white' },
                   { label: 'Active Sessions', val: busy ? '1 Active' : 'Idle', color: busy ? 'text-nexus-blue animate-pulse' : 'text-slate-500' }
                 ].map((t, i) => (
                   <div key={i} className="flex justify-between items-center text-[10px]">
                      <span className="text-slate-500 font-bold uppercase tracking-tighter">{t.label}</span>
                      <span className={`${t.color} font-black uppercase`}>{t.val}</span>
                   </div>
                 ))}
              </div>
           </div>
        </div>

        {/* Tactical Terminal */}
        <div className="xl:col-span-8 flex flex-col">
          <div className="bg-black/60 border border-slate-800/80 rounded-2xl flex-1 flex flex-col shadow-2xl relative overflow-hidden h-[700px]">
             {/* CRT Scanline Overlay */}
             <div className="absolute inset-0 pointer-events-none opacity-[0.05] z-30" style={{ backgroundImage: 'linear-gradient(rgba(18, 16, 16, 0) 50%, rgba(0, 0, 0, 0.25) 50%), linear-gradient(90deg, rgba(255, 0, 0, 0.06), rgba(0, 255, 0, 0.02), rgba(0, 0, 255, 0.06))', backgroundSize: '100% 2px, 3px 100%' }}></div>

             <div className="p-4 border-b border-slate-800/50 bg-slate-900/40 flex justify-between items-center z-40">
                <div className="flex items-center gap-3">
                   <Terminal className="w-3.5 h-3.5 text-nexus-blue" />
                   <span className="text-[10px] font-black text-white uppercase tracking-widest">Web Research Log</span>
                </div>
                {busy && (
                  <div className="flex items-center gap-2 text-nexus-blue animate-pulse text-[10px] font-black uppercase">
                     ● Agentic Fuzzing Sequence Active
                  </div>
                )}
             </div>

             <div className="flex-1 p-6 font-mono text-[11px] leading-relaxed overflow-y-auto custom-scrollbar bg-black/40" ref={termRef}>
                {termLines.map((l, i) => (
                  <div key={i} className={`${l.cls} flex gap-3 mb-1`}>
                    <span className="opacity-20 shrink-0">[{new Date().toLocaleTimeString([], { hour12: false })}]</span>
                    <span className="break-all">{l.text}</span>
                  </div>
                ))}
             </div>
          </div>
        </div>

      </div>
    </div>
  );
}
