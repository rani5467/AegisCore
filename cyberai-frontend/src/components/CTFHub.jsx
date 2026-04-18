import React, { useState, useEffect } from 'react';
import { Flag, Trophy, Target, Shield, Zap, CheckCircle2, AlertCircle } from 'lucide-react';

export default function CTFHub({ call, backendOnline }) {
  const [flags, setFlags] = useState([]);
  const [input, setInput] = useState({ target: '', user: 'user', flag: '' });
  const [stats, setStats] = useState({ user: 0, root: 0, proof: 0 });

  useEffect(() => {
    const load = async () => {
      try {
        const res = await call('/api/soc/evidence', 'GET');
        if (res) {
          const flagLogs = res.filter(l => l.includes('flag') || l.includes('captured'));
          setFlags(flagLogs);
          setStats({
            user: res.filter(l => l.includes('USER')).length,
            root: res.filter(l => l.includes('ROOT')).length,
            proof: res.filter(l => l.includes('PROOF')).length,
          });
        }
      } catch (e) { console.error('CTF load error', e); }
    };
    if (backendOnline) load();
    const t = setInterval(load, 10000);
    return () => clearInterval(t);
  }, [backendOnline, call]);

  const submitFlag = async () => {
    if (!input.flag) return;
    try {
      await call('/api/red/capture', 'POST', input);
      setInput({ ...input, flag: '' });
    } catch (e) { alert('Capture failure'); }
  };

  return (
    <div className="space-y-6 animate-in fade-in zoom-in-95 duration-500">
      
      {/* HUD Header */}
      <div className="flex justify-between items-center mb-6">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">Mission Trophy Hub</h2>
          <p className="text-sm text-text-dim flex items-center gap-2">
            <Trophy className="w-3 h-3 text-gold" />
            Vulnerability Exploitation & Asset Domination Log
          </p>
        </div>
      </div>

      {/* Flag Metrics Dashboard */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mb-8">
        {[
          { label: 'User Flags', value: stats.user, color: 'text-gold', bg: 'bg-gold/10', border: 'border-gold/30', icon: <Target className="w-4 h-4" /> },
          { label: 'Root Flags', value: stats.root, color: 'text-alert-red', bg: 'bg-alert-red/10', border: 'border-alert-red/30', icon: <Trophy className="w-4 h-4" /> },
          { label: 'Proof Trophies', value: stats.proof, color: 'text-nexus-blue', bg: 'bg-nexus-blue/10', border: 'border-nexus-blue/30', icon: <Shield className="w-4 h-4" /> }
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
              <input 
                className="w-full bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-gold outline-none transition-all font-mono text-xs" 
                value={input.target} 
                onChange={e => setInput({...input, target: e.target.value})} 
                placeholder="e.g. 10.10.10.123" 
              />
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
              <input 
                className="w-full bg-ink/50 border border-slate-800 text-cyber-lime p-3 rounded-xl focus:border-cyber-lime outline-none transition-all font-mono text-xs" 
                value={input.flag} 
                onChange={e => setInput({...input, flag: e.target.value})} 
                placeholder="THM{...} or HTB{...}" 
              />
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
            <div className="p-4 space-y-2 max-h-[220px] overflow-y-auto custom-scrollbar">
              {flags.length === 0 ? <div className="text-center py-6 text-text-dim italic text-sm">Waiting for field success logs...</div> : (
                flags.map((f, i) => (
                  <div key={i} className="flex items-center gap-4 p-3 bg-deep/40 border border-slate-800/40 rounded-xl">
                    <CheckCircle2 className="w-4 h-4 text-cyber-lime" />
                    <span className="text-[10px] font-mono text-white flex-1 leading-relaxed">
                      Captured: <span className="text-gold font-bold">{f}</span>
                    </span>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>

      </div>

    </div>
  );
}
