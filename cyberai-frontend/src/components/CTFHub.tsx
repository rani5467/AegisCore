import React, { useState, useEffect } from 'react';
import { Flag, Trophy, Target, Shield, Zap, CheckCircle2, AlertCircle, Clipboard, Clock, BookOpen } from 'lucide-react';

const PLATFORMS = [
  { id: 'htb', label: 'HTB', color: 'text-green-400', bg: 'bg-green-400/10', border: 'border-green-400/30' },
  { id: 'thm', label: 'THM', color: 'text-red-400', bg: 'bg-red-400/10', border: 'border-red-400/30' },
  { id: 'rootme', label: 'Root-Me', color: 'text-blue-400', bg: 'bg-blue-400/10', border: 'border-blue-400/30' },
];

export default function CTFHub({ call, backendOnline }) {
  const [flags, setFlags] = useState([]);
  const [input, setInput] = useState({ target: '', user: 'user', flag: '' });
  const [stats, setStats] = useState({ user: 0, root: 0, proof: 0 });

  useEffect(() => {
    const load = async () => {
      try {
        const res = await call('/api/v1/red/loot', 'GET');
        if (res) {
          setFlags(res);
          setStats({
            user: res.filter(f => f.flag_type === 'user').length,
            root: res.filter(f => f.flag_type === 'root').length,
            proof: res.filter(f => f.flag_type === 'proof').length,
          });
        }
      } catch (e) { console.error('CTF load error', e); }
    };
    if (backendOnline) load();
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, [backendOnline, call]);

  useEffect(() => {
    const handler = (e) => {
      setInput(prev => ({ ...prev, flag: e.detail.flag }));
    };
    window.addEventListener('cyberai:flag_found', handler);
    return () => window.removeEventListener('cyberai:flag_found', handler);
  }, []);

  const submitFlag = async () => {
    if (!input.flag) return;
    try {
      await call('/api/v1/red/capture', 'POST', input);
      setInput({ ...input, flag: '' });
    } catch (e) { alert('Capture failure'); }
  };

  const pasteFromClipboard = async () => {
    try {
      const text = await navigator.clipboard.readText();
      const flagMatch = text.match(/(?:flag|THM|HTB|CTF)\{[^}]+\}/i);
      const ipMatch = text.match(/\b(\d{1,3}\.){3}\d{1,3}\b/);
      if (flagMatch) setInput(prev => ({ ...prev, flag: flagMatch[0] }));
      if (ipMatch && !input.target) setInput(prev => ({ ...prev, target: ipMatch[0] }));
    } catch {}
  };

  const detectPlatform = (target) => {
    const t = (target || '').toLowerCase();
    if (t.includes('hackthebox') || t.includes('htb')) return PLATFORMS[0];
    if (t.includes('tryhackme') || t.includes('thm')) return PLATFORMS[1];
    if (t.includes('root-me') || t.includes('rootme')) return PLATFORMS[2];
    return null;
  };

  const uniqueTargets = [...new Set(flags.map(f => f.target).filter(Boolean))];

  return (
    <div className="space-y-6 animate-in fade-in zoom-in-95 duration-500">
      
      {/* HUD Header */}
      <div className="flex justify-between items-center mb-6">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">Mission Trophy Hub</h2>
          <p className="text-sm text-text-dim flex items-center gap-2">
            <Trophy className="w-3 h-3 text-gold" />
            Vulnerability Exploitation & Asset Domination Log
            {flags.length > 0 && <span className="text-slate-500">| {uniqueTargets.length} target{uniqueTargets.length !== 1 ? 's' : ''}</span>}
          </p>
        </div>
      </div>

      {/* Flag Metrics Dashboard */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-6 mb-8">
        {[
          { label: 'User Flags', value: stats.user, color: 'text-gold', bg: 'bg-gold/10', border: 'border-gold/30', icon: <Target className="w-4 h-4" /> },
          { label: 'Root Flags', value: stats.root, color: 'text-alert-red', bg: 'bg-alert-red/10', border: 'border-alert-red/30', icon: <Trophy className="w-4 h-4" /> },
          { label: 'Proof Trophies', value: stats.proof, color: 'text-nexus-blue', bg: 'bg-nexus-blue/10', border: 'border-nexus-blue/30', icon: <Shield className="w-4 h-4" /> },
          { label: 'Total Targets', value: uniqueTargets.length, color: 'text-cyan-400', bg: 'bg-cyan-400/10', border: 'border-cyan-400/30', icon: <BookOpen className="w-4 h-4" /> }
        ].map((m, i) => (
          <div key={i} className={`${m.bg} ${m.border} border p-6 rounded-2xl flex items-center justify-between group hover:scale-[1.02] transition-all`}>
            <div>
              <span className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-1">{m.label}</span>
              <span className={`text-4xl font-black ${m.color}`}>{m.value}</span>
            </div>
            <div className={`p-3 rounded-full ${m.bg} border ${m.border}`}>
              {m.icon}
            </div>
          </div>
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* Loot Submission Panel */}
        <div className="lg:col-span-1 bg-panel/30 backdrop-blur-md border border-slate-800/50 rounded-2xl overflow-hidden shadow-2xl">
          <div className="p-4 border-b border-slate-800/50 bg-slate-900/40">
            <h3 className="text-xs font-bold text-white uppercase tracking-widest flex items-center gap-2">
              <Flag className="w-3 h-3 text-gold" /> Submit Field Loot
            </h3>
          </div>
          <div className="p-6 space-y-4">
            <div>
              <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">Target Asset Identifier</label>
              <div className="relative">
                <input 
                  className="w-full bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-gold outline-none transition-all font-mono text-xs" 
                  value={input.target} 
                  onChange={e => setInput({...input, target: e.target.value})} 
                  placeholder="e.g. 10.10.10.123" 
                />
                {detectPlatform(input.target) && (
                  <span className={`absolute right-3 top-2.5 px-2 py-0.5 rounded text-[8px] font-black uppercase tracking-widest ${detectPlatform(input.target).bg} ${detectPlatform(input.target).color} ${detectPlatform(input.target).border} border`}>
                    {detectPlatform(input.target).label}
                  </span>
                )}
              </div>
            </div>
            <div>
              <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">Privilege Escalation Level</label>
              <select 
                className="w-full bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-gold outline-none transition-all font-mono text-xs cursor-pointer appearance-none"
                value={input.user} 
                onChange={e => setInput({...input, user: e.target.value})}
              >
                <option value="user">USER / INITIAL ACCESS</option>
                <option value="root">ROOT / SYSTEM DOMINANCE</option>
                <option value="proof">PROOF / TASK COMPLETION</option>
              </select>
            </div>
            <div>
              <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">Extracted Flag Hash</label>
              <div className="relative">
                <input 
                  className="w-full bg-ink/50 border border-slate-800 text-cyber-lime p-3 rounded-xl focus:border-cyber-lime outline-none transition-all font-mono text-xs pr-10" 
                  value={input.flag} 
                  onChange={e => setInput({...input, flag: e.target.value})} 
                  placeholder="THM{...} or HTB{...}" 
                />
                <button onClick={pasteFromClipboard} className="absolute right-2 top-2.5 p-1 text-slate-600 hover:text-cyber-lime transition-colors" title="Paste flag from clipboard">
                  <Clipboard className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
            <button 
              className="w-full py-4 bg-gold hover:bg-yellow-600 text-black font-black rounded-xl text-xs uppercase tracking-[0.2em] shadow-lg shadow-gold/20 transition-all active:scale-95 flex items-center justify-center gap-2"
              onClick={submitFlag}
            >
              <Zap className="w-4 h-4 fill-black" /> Register Loot
            </button>
          </div>
        </div>

        {/* Global Progress Track */}
        <div className="lg:col-span-2 space-y-6">
          <div className="bg-panel/20 backdrop-blur-lg border border-slate-800/50 rounded-2xl p-6 shadow-2xl">
             <h3 className="text-xs font-bold text-white uppercase tracking-widest mb-6 flex items-center gap-2">
                <Shield className="w-3 h-3 text-nexus-blue" /> Mission Phase Progression
             </h3>
             <div className="space-y-8">
                {[
                  { label: 'Asset Exploitation', val: stats.user * 20, color: 'bg-gold' },
                  { label: 'Privilege Escalation', val: stats.root * 33, color: 'bg-alert-red' },
                  { label: 'Infrastructure Dominance', val: stats.proof * 50, color: 'bg-nexus-blue' }
                ].map((p, i) => (
                  <div key={i}>
                    <div className="flex justify-between text-[11px] font-bold mb-2">
                      <span className="text-text-dim uppercase tracking-widest">{p.label}</span>
                      <span className="text-white">{Math.min(100, p.val)}%</span>
                    </div>
                    <div className="h-2 bg-slate-900 rounded-full overflow-hidden border border-slate-800">
                      <div 
                        className={`h-full ${p.color} transition-all duration-1000 shadow-[0_0_10px_rgba(0,0,0,0.5)]`}
                        style={{ width: `${Math.min(100, p.val)}%` }}
                      ></div>
                    </div>
                  </div>
                ))}
             </div>
          </div>

          <div className="bg-panel/20 backdrop-blur-lg border border-slate-800/50 rounded-2xl overflow-hidden shadow-2xl">
            <div className="p-4 border-b border-slate-800/50 bg-slate-900/40">
              <h3 className="text-xs font-bold text-white uppercase tracking-widest">Evidence Registry</h3>
            </div>
            <div className="p-4 space-y-2 max-h-[400px] overflow-y-auto custom-scrollbar">
              {flags.length === 0 ? <div className="text-center py-10 text-text-dim italic text-sm">Waiting for field success logs...</div> : (
                <div className="space-y-3">
                   {flags.map((f, i) => (
                     <div key={i} className="bg-deep/40 border border-slate-800/40 p-4 rounded-xl flex items-center justify-between group hover:border-gold/30 transition-all">
                        <div className="flex items-center gap-4">
                           <div className="p-2 bg-gold/10 rounded-lg">
                              <Flag className="w-4 h-4 text-gold" />
                           </div>
                           <div className="flex flex-col">
                              <div className="flex items-center gap-2">
                                 <span className="text-xs font-black text-white uppercase tracking-tight">{f.flag_type} access</span>
                                 <div className="flex items-center gap-1 px-1.5 py-0.5 bg-cyber-lime/10 border border-cyber-lime/30 rounded text-[8px] font-black text-cyber-lime uppercase">
                                    <Shield className="w-2 h-2" /> Verified
                                 </div>
                              </div>
                              <span className="text-[10px] text-text-dim font-mono">{f.target}</span>
                           </div>
                        </div>
                        <div className="text-right">
                           {f.timestamp && (
                             <div className="text-[8px] text-slate-600 font-mono mb-1 flex items-center gap-1 justify-end">
                               <Clock className="w-2 h-2" /> {new Date(f.timestamp).toLocaleString()}
                             </div>
                           )}
                           <div className="text-[9px] text-slate-500 font-mono mb-1 truncate max-w-[150px]">{f.proof}</div>
                           <div className="text-[10px] font-black text-gold">+{f.points} PTS</div>
                        </div>
                     </div>
                   ))}
                </div>
              )}
            </div>
          </div>
        </div>

      </div>

    </div>
  );
}
