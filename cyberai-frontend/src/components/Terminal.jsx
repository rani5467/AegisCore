import React, { useState, useRef, useEffect } from 'react';
import { Terminal as TermIcon, Zap, Shield, Sword, Globe, Code, Cpu, ChevronRight, Activity } from 'lucide-react';

const NMAP_CMDS = [
  { label: 'nmap -sV -sC -O TARGET', cmd: 'nmap -sV -sC -O 192.168.1.1' },
  { label: 'nmap stealth full scan', cmd: 'nmap -sS -p- --min-rate 5000 192.168.1.1' },
  { label: 'nmap UDP top 200', cmd: 'nmap -sU --top-ports 200 -T4 192.168.1.1' },
];
const MSF_CMDS = [
  { label: 'msfconsole -q', cmd: 'msfconsole -q' },
  { label: 'EternalBlue MS17_010', cmd: 'use exploit/windows/smb/ms17_010_eternalblue' },
  { label: 'local privesc suggester', cmd: 'use post/multi/recon/local_exploit_suggester' },
];
const WEB_CMDS = [
  { label: 'nikto web scan', cmd: 'nikto -h http://192.168.1.1 -Tuning 13' },
  { label: 'sqlmap dump DBs', cmd: 'sqlmap -u "http://target/?id=1" --dbs --batch' },
  { label: 'gobuster dir fuzz', cmd: 'gobuster dir -u http://192.168.1.1 -w /usr/share/wordlists/common.txt' },
];

export default function Terminal({ call, backendOnline }) {
  const [lines, setLines] = useState([
    { type: 'text-nexus-blue font-bold', text: '┌──(root㉿cyberai)-[~]' },
    { type: 'text-nexus-blue font-bold', text: '└─# Initialize Secure Bridge...' },
    { type: 'text-text-dim italic', text: 'Authentication successful. KALI MCP active on terminal.' },
    { type: 'text-cyber-lime', text: '[+] Neural Link Status: INTEGRATED' },
  ]);
  const [input, setInput] = useState('');
  const [busy, setBusy] = useState(false);
  const [suggestions, setSuggestions] = useState([]);
  const termRef = useRef(null);

  useEffect(() => {
    if (termRef.current) termRef.current.scrollTop = termRef.current.scrollHeight;
  }, [lines]);

  useEffect(() => {
    const handler = (e) => { if (e.detail) run(e.detail); };
    window.addEventListener('cyberai:exec', handler);
    return () => window.removeEventListener('cyberai:exec', handler);
  }, []);

  useEffect(() => {
    if (backendOnline) {
      call('/api/terminal/suggestions').then(res => {
        if (res?.suggestions) setSuggestions(res.suggestions);
      }).catch(() => {});
    }
  }, [backendOnline]);

  const addLine = (type, text) => setLines(prev => [...prev, { type, text }]);

  const run = async (cmdOverride) => {
    const cmd = (cmdOverride || input).trim();
    if (!cmd || busy) return;
    
    addLine('text-nexus-blue font-bold', '┌──(root㉿cyberai)-[~]');
    addLine('text-white font-mono', `└─# ${cmd}`);
    if (!cmdOverride) setInput('');
    setBusy(true);

    if (backendOnline) {
      try {
        const res = await call('/api/terminal/exec', 'POST', { command: cmd });
        if (res?.output) {
          res.output.split('\n').slice(0, 100).forEach(line => {
             if (line.trim()) addLine('text-slate-300 font-mono text-[13px]', line);
          });
          addLine('text-cyber-lime font-bold text-[14px]', `[✓] EXECUTION COMPLETE (${res.elapsed || '?'}s)`);
        } else {
          addLine('text-alert-red font-bold', '[!] COMMAND RETURNED NO DATA');
        }
      } catch {
        addLine('text-orange-400 font-bold', '[!] BACKEND UNREACHABLE — DROPPING TO SIMULATION');
        simulate(cmd);
      }
    } else {
      addLine('text-orange-400 font-bold', '[!] OFFLINE MODE — SIMULATION ENABLED');
      simulate(cmd);
    }
    setBusy(false);
  };

  const simulate = (cmd) => {
    const c = cmd.toLowerCase();
    let out = ['[*] Processing command...', '[+] Request sent to simulated core.'];
    if (c.includes('nmap')) out = ['Starting Nmap 7.94...', 'Scanning target...', 'Host is up.', 'Port 22/tcp OPEN', 'Port 80/tcp OPEN', 'Nmap done.'];
    out.forEach((line, i) => {
      setTimeout(() => addLine('text-slate-500 italic', line), i * 150);
    });
  };

  const inject = (cmd) => { setInput(cmd); };

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      
      {/* HUD Header */}
      <div className="flex justify-between items-center mb-6">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">Enterprise Console</h2>
          <p className="text-sm text-text-dim flex items-center gap-2">
            <TermIcon className="w-3 h-3 text-nexus-blue" />
            Direct Kali Linux Access | 
            <span className={backendOnline ? 'text-cyber-lime' : 'text-alert-red'}>
               System {backendOnline ? 'Linked' : 'Disconnected'}
            </span>
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-4 gap-6 h-[850px]">
        
        {/* Terminal Viewport */}
        <div className="xl:col-span-3 bg-panel/30 backdrop-blur-md border border-slate-800/50 rounded-2xl flex flex-col shadow-2xl relative overflow-hidden">
           {/* CRT Scanline Overlay */}
           <div className="absolute inset-0 pointer-events-none opacity-[0.05] z-30" style={{ backgroundImage: 'linear-gradient(rgba(18, 16, 16, 0) 50%, rgba(0, 0, 0, 0.25) 50%), linear-gradient(90deg, rgba(255, 0, 0, 0.06), rgba(0, 255, 0, 0.02), rgba(0, 0, 255, 0.06))', backgroundSize: '100% 2px, 3px 100%' }}></div>
           
           <div className="flex-1 p-6 overflow-y-auto font-mono text-[14px] leading-relaxed custom-scrollbar bg-black/40" ref={termRef}>
              {lines.map((l, i) => (
                <div key={i} className={l.type}>
                  {l.text}
                </div>
              ))}
              {busy && (
                 <div className="text-orange-400 animate-pulse mt-2 flex items-center gap-2">
                    <Activity className="w-3 h-3" /> EXECUTING COMMAND...
                 </div>
              )}
           </div>

           <div className="p-4 bg-deep/80 border-t border-slate-800/50 flex items-center gap-4 z-40">
              <span className="text-nexus-blue font-black font-mono text-sm shrink-0">#&#62;</span>
              <input 
                 autoFocus
                 className="flex-1 bg-transparent border-none outline-none text-white font-mono text-sm placeholder:text-slate-700"
                 placeholder="Enter Kali command (e.g. nmap, msfconsole, hydra)..."
                 value={input}
                 onChange={e => setInput(e.target.value)}
                 onKeyDown={e => e.key === 'Enter' && run()}
              />
              <button 
                 onClick={() => run()} 
                 disabled={busy}
                 className="px-6 py-2 bg-nexus-blue text-white rounded-lg font-black text-xs uppercase tracking-widest hover:bg-blue-700 active:scale-95 disabled:opacity-50 transition-all shadow-[0_0_15px_rgba(56,189,248,0.2)]"
              >
                {busy ? 'Busy' : 'Run'}
              </button>
           </div>
        </div>

        {/* Quick Commands Sidebar */}
        <div className="space-y-4 overflow-y-auto custom-scrollbar">
           
           {suggestions.length > 0 && (
             <div className="bg-purple-900/10 border border-purple-500/20 rounded-2xl p-4">
                <h4 className="text-[10px] font-black text-purple-400 uppercase tracking-widest mb-3 flex items-center gap-2">
                   <Zap className="w-3 h-3" /> AI Suggested
                </h4>
                <div className="space-y-2">
                   {suggestions.map((s, i) => (
                     <button key={i} onClick={() => inject(s.command)} className="w-full text-left p-2.5 bg-purple-900/20 hover:bg-purple-900/40 border border-purple-500/30 rounded-xl transition-all">
                        <div className="text-[10px] text-white font-bold">{s.name}</div>
                        <div className="text-[8px] text-purple-300 font-mono truncate opacity-60">{s.file}</div>
                     </button>
                   ))}
                </div>
             </div>
           )}

           {[
             { label: 'NMAP Arsenal', icon: <Globe className="w-3 h-3" />, cmds: NMAP_CMDS, color: 'text-nexus-blue' },
             { label: 'MSF Payloads', icon: <Sword className="w-3 h-3" />, cmds: MSF_CMDS, color: 'text-alert-red' },
             { label: 'Web Attacks', icon: <Code className="w-3 h-3" />, cmds: WEB_CMDS, color: 'text-cyber-lime' }
           ].map((g, i) => (
             <div key={i} className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-4">
                <h4 className={`text-[10px] font-black ${g.color} uppercase tracking-widest mb-3 flex items-center gap-2`}>
                   {g.icon} {g.label}
                </h4>
                <div className="space-y-1">
                   {g.cmds.map((c, idx) => (
                     <button key={idx} onClick={() => inject(c.cmd)} className="w-full text-left px-3 py-2 hover:bg-white/5 rounded-lg text-[10px] text-text-dim hover:text-white transition-all font-medium flex items-center justify-between group">
                        <span className="truncate">{c.label}</span>
                        <ChevronRight className="w-3 h-3 opacity-0 group-hover:opacity-100 transition-all text-nexus-blue" />
                     </button>
                   ))}
                </div>
             </div>
           ))}
        </div>

      </div>
    </div>
  );
}
