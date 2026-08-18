import React, { useState, useRef, useEffect } from 'react';
import { Terminal as TermIcon, Zap, Shield, Sword, Globe, Code, Cpu, ChevronRight, Activity, Copy, Trash2, Eye, Key, Search, Flag } from 'lucide-react';

const NMAP_CMDS = [
  { label: 'nmap -sV -sC -O TARGET', cmd: 'nmap -sV -sC -O 192.168.1.1' },
  { label: 'nmap stealth full scan', cmd: 'nmap -sS -p- --min-rate 5000 192.168.1.1' },
  { label: 'nmap UDP top 200', cmd: 'nmap -sU --top-ports 200 -T4 192.168.1.1' },
  { label: 'nmap vuln scripts', cmd: 'nmap --script vuln,exploit,auth -T4 192.168.1.1' },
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
const POST_CMDS = [
  { label: 'enum4linux', cmd: 'enum4linux -a 192.168.1.1' },
  { label: 'smbmap share list', cmd: 'smbmap -H 192.168.1.1' },
  { label: 'netexec smb', cmd: 'netexec smb 192.168.1.1' },
];
const FORENSICS_CMDS = [
  { label: 'strings binary', cmd: 'strings ./file | head -50' },
  { label: 'exiftool metadata', cmd: 'exiftool ./file' },
  { label: 'binwalk extract', cmd: 'binwalk -Me ./firmware.bin' },
];
const PASSWORD_CMDS = [
  { label: 'john crack', cmd: 'john --wordlist=/usr/share/wordlists/rockyou.txt hash.txt' },
  { label: 'hashcat md5', cmd: 'hashcat -m 0 -a 0 hash.txt /usr/share/wordlists/rockyou.txt' },
  { label: 'crunch wordlist', cmd: 'crunch 8 10 abcdef123 -o wordlist.txt' },
];
const OSINT_CMDS = [
  { label: 'theHarvester', cmd: 'theHarvester -d example.com -b google' },
  { label: 'subfinder', cmd: 'subfinder -d example.com' },
  { label: 'httpx probe', cmd: 'echo "example.com" | httpx -status-code -title' },
];

interface TerminalProps {
  call?: (url: string, method?: string, body?: any) => Promise<any>;
  backendOnline?: boolean;
}

export default function Terminal({ call, backendOnline }: TerminalProps) {
  const [lines, setLines] = useState([
    { type: 'text-nexus-blue font-bold', text: '┌──(root㉿cyberai)-[~]' },
    { type: 'text-nexus-blue font-bold', text: '└─# Initialize Secure Bridge...' },
    { type: 'text-text-dim italic', text: 'Authentication successful. KALI MCP active on terminal.' },
    { type: 'text-cyber-lime', text: '[+] Neural Link Status: INTEGRATED' },
  ]);
  const [input, setInput] = useState('');
  const [busy, setBusy] = useState(false);
  const [suggestions, setSuggestions] = useState([]);
  const [cmdHistory, setCmdHistory] = useState(() => {
    try { return JSON.parse(localStorage.getItem('cyberai_terminal_history') || '[]'); } catch { return []; }
  });
  const [historyIdx, setHistoryIdx] = useState(-1);
  const termRef = useRef(null);
  const inputRef = useRef(null);

  useEffect(() => {
    localStorage.setItem('cyberai_terminal_history', JSON.stringify(cmdHistory.slice(-100)));
  }, [cmdHistory]);

  useEffect(() => {
    if (termRef.current) termRef.current.scrollTop = termRef.current.scrollHeight;
  }, [lines]);

  useEffect(() => {
    const handler = (e) => {
      const ev = e.detail;
      
      if (ev.type === 'AI_SUGGESTION') {
        setLines(prev => [...prev, { 
          type: 'bg-purple-900/10 border border-purple-500/20 p-2 rounded-lg my-1', 
          text: (
            <div className="flex flex-col gap-1">
               <div className="flex items-center gap-2 text-purple-400 font-bold text-[9px] uppercase">
                  <Zap className="w-3 h-3" /> Autonomous Reasoning
               </div>
               <div className="text-slate-200 text-[11px] italic">{ev.suggestion}</div>
            </div>
          ),
          suggestion_data: ev 
        }]);
      }

      if (ev.type === 'nexus_update') {
        const { event, data } = ev.data;
        
        if (event === 'step_start') {
          addLine('text-nexus-blue font-bold mt-4', '┌──(autonomous㉿nexus)-[mission]');
          addLine('text-white font-mono', `└─# ${data.command} (${data.tool})`);
          setBusy(true);
        }
        
        if (event === 'step_output') {
          addLine('text-slate-300 font-mono text-[13px]', data.line.replace(/\n$/, ''));
        }
        
        if (event === 'step_end') {
          setBusy(false);
          const color = data.status === 'done' ? 'text-cyber-lime' : 'text-alert-red';
          addLine(`${color} font-bold text-[14px] mt-1`, `[${data.status === 'done' ? '✓' : '✗'}] STEP COMPLETE: ${data.status.toUpperCase()}`);
        }
      }
    };
    window.addEventListener('cyberai:ws', handler);
    return () => window.removeEventListener('cyberai:ws', handler);
  }, []);


  useEffect(() => {
    const handler = (e) => { if (e.detail) run(e.detail); };
    window.addEventListener('cyberai:exec', handler);
    return () => window.removeEventListener('cyberai:exec', handler);
  }, []);

  useEffect(() => {
    if (backendOnline) {
      call('/api/v1/terminal/suggestions').then(res => {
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
    if (!cmdOverride) {
      setInput('');
      setCmdHistory(prev => [...prev.filter(c => c !== cmd), cmd]);
      setHistoryIdx(-1);
    }
    setBusy(true);

    if (backendOnline) {
      try {
        const res = await call('/api/v1/terminal/exec', 'POST', { command: cmd });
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

  const inject = (cmd) => { setInput(cmd); setHistoryIdx(-1); if (inputRef.current) inputRef.current.focus(); };

  const clearOutput = () => setLines([]);

  const copyOutput = () => {
    const text = lines.map(l => typeof l.text === 'string' ? l.text : '').join('\n');
    navigator.clipboard.writeText(text);
  };

  const extractFlag = () => {
    const fullText = lines.map(l => typeof l.text === 'string' ? l.text : '').join('\n');
    const flagPattern = /(?:flag|THM|HTB|CTF)\{[^}]+\}/gi;
    const matches = fullText.match(flagPattern);
    if (matches && matches.length > 0) {
      const flag = matches[0];
      window.dispatchEvent(new CustomEvent('cyberai:flag_found', { detail: { flag } }));
      addLine('text-cyber-lime', `[🚩] Flag extracted: ${flag}`);
      window.dispatchEvent(new CustomEvent('cyberai:nav', { detail: { tab: 'ctf' } }));
    } else {
      addLine('text-orange-400', '[!] No flag pattern found in output.');
    }
  };

  const handleKeyDown = (e) => {
    if (e.key === 'Enter') {
      run();
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (cmdHistory.length === 0) return;
      const newIdx = historyIdx === -1 ? cmdHistory.length - 1 : Math.max(0, historyIdx - 1);
      setHistoryIdx(newIdx);
      setInput(cmdHistory[newIdx]);
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (historyIdx === -1) return;
      const newIdx = historyIdx + 1;
      if (newIdx >= cmdHistory.length) {
        setHistoryIdx(-1);
        setInput('');
      } else {
        setHistoryIdx(newIdx);
        setInput(cmdHistory[newIdx]);
      }
    }
  };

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
            {cmdHistory.length > 0 && <span className="text-slate-600">| {cmdHistory.length} cmds in history</span>}
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-4 gap-6 h-[850px]">
        
        {/* Terminal Viewport */}
        <div className="xl:col-span-3 bg-panel/30 backdrop-blur-md border border-slate-800/50 rounded-2xl flex flex-col shadow-2xl relative overflow-hidden">
           {/* CRT Scanline Overlay */}
           <div className="absolute inset-0 pointer-events-none opacity-[0.05] z-30" style={{ backgroundImage: 'linear-gradient(rgba(18, 16, 16, 0) 50%, rgba(0, 0, 0, 0.25) 50%), linear-gradient(90deg, rgba(255, 0, 0, 0.06), rgba(0, 255, 0, 0.02), rgba(0, 0, 255, 0.06))', backgroundSize: '100% 2px, 3px 100%' }}></div>
           
           {/* Terminal Toolbar */}
           <div className="p-2 border-b border-slate-800/50 bg-slate-900/40 flex justify-between items-center z-10 shrink-0">
             <span className="text-[9px] font-mono text-slate-600">{lines.length} lines</span>
             <div className="flex items-center gap-2">
               <button onClick={copyOutput} className="p-1.5 text-slate-600 hover:text-cyber-lime transition-colors" title="Copy output">
                 <Copy className="w-3 h-3" />
               </button>
               <button onClick={clearOutput} className="p-1.5 text-slate-600 hover:text-alert-red transition-colors" title="Clear output">
                 <Trash2 className="w-3 h-3" />
               </button>
               <button onClick={extractFlag} className="p-1.5 text-slate-600 hover:text-gold transition-colors" title="Extract flag from output">
                 <Flag className="w-3 h-3" />
               </button>
             </div>
           </div>

           <div className="flex-1 p-6 overflow-y-auto font-mono text-[14px] leading-relaxed custom-scrollbar bg-black/40" ref={termRef}>
              {lines.length === 0 ? (
                <div className="flex items-center justify-center h-full text-slate-700 italic text-xs">Terminal cleared. Enter a command to begin.</div>
              ) : (
                lines.map((l, i) => (
                  <div key={i} className={l.type}>
                    {l.text}
                  </div>
                ))
              )}
              {busy && (
                 <div className="text-orange-400 animate-pulse mt-2 flex items-center gap-2">
                    <Activity className="w-3 h-3" /> EXECUTING COMMAND...
                 </div>
              )}
           </div>

           <div className="p-4 bg-deep/80 border-t border-slate-800/50 flex flex-col gap-4 z-40">
              
              {/* Tactical Suggestions Bar */}
              <div id="tactical-suggestions" className="flex items-center gap-3 overflow-x-auto pb-1 custom-scrollbar">
                 <div className="flex items-center gap-2 text-[10px] font-black text-purple-400 uppercase tracking-widest shrink-0">
                    <Zap className="w-3 h-3" /> Intel:
                 </div>
                 <div className="flex gap-2">
                    {lines.filter(l => l.suggestion_data).map((l, i) => (
                       <button 
                         key={i} 
                         onClick={() => setInput(l.suggestion_data.next_command)}
                         className="px-3 py-1.5 bg-purple-900/30 hover:bg-purple-900/50 border border-purple-500/30 rounded-full text-[10px] text-white font-medium whitespace-nowrap transition-all active:scale-95 flex items-center gap-2"
                       >
                          <Activity className="w-3 h-3 text-purple-400" />
                          {l.suggestion_data.next_command}
                       </button>
                    ))}
                    {lines.filter(l => l.suggestion_data).length === 0 && (
                       <span className="text-[10px] text-slate-600 italic">Awaiting AI tactical analysis...</span>
                    )}
                 </div>
              </div>

              <div className="flex items-center gap-4">
                 <span className="text-nexus-blue font-black font-mono text-sm shrink-0">#&#62;</span>
                 <input 
                    ref={inputRef}
                    autoFocus
                    className="flex-1 bg-transparent border-none outline-none text-white font-mono text-sm placeholder:text-slate-700"
                    placeholder="Enter Kali command (e.g. nmap, msfconsole, hydra)..."
                    value={input}
                    onChange={e => setInput(e.target.value)}
                    onKeyDown={handleKeyDown}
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
             { label: 'Web Attacks', icon: <Code className="w-3 h-3" />, cmds: WEB_CMDS, color: 'text-cyber-lime' },
             { label: 'Post-Exploit', icon: <Shield className="w-3 h-3" />, cmds: POST_CMDS, color: 'text-orange-400' },
             { label: 'Forensics', icon: <Eye className="w-3 h-3" />, cmds: FORENSICS_CMDS, color: 'text-purple-400' },
             { label: 'Password Attack', icon: <Key className="w-3 h-3" />, cmds: PASSWORD_CMDS, color: 'text-yellow-400' },
             { label: 'OSINT', icon: <Search className="w-3 h-3" />, cmds: OSINT_CMDS, color: 'text-cyan-400' },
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
