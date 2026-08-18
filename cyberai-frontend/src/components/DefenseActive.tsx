import React, { useState, useEffect } from 'react';
import { Shield, ShieldAlert, Cpu, RefreshCw, Trash2, Flame, ShieldCheck, Zap, Activity, Terminal } from 'lucide-react';

export default function DefenseActive({ call, backendOnline }) {
  const [rules, setRules] = useState('Initializing Firewall State...');
  const [ipToBlock, setIpToBlock] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    fetchRules();
  }, [backendOnline]);

  const fetchRules = async () => {
    if (!backendOnline) { setRules('INTERFACE DISCONNECTED: Backend link required for local firewall orchestration.'); return; }
    try {
      const res = await call('/api/v1/blue/firewall', 'GET');
      setRules(res.rules || 'SYSCALL_RESTRICT: No active iptables policy detected or permission denied.');
    } catch {
      setRules('EXCEPTION: Error retrieving local firewall state.');
    }
  };

  const blockIp = async () => {
    if (!ipToBlock || !backendOnline) return;
    setBusy(true);
    setRules(`[~] PROPAGATING BLOCK RULE: dropping all packets from source ${ipToBlock}...`);
    try {
      await call('/api/v1/blue/firewall/block', 'POST', { ip: ipToBlock });
      setIpToBlock('');
      setTimeout(fetchRules, 500);
    } catch {
      setRules('FAILURE: Block request rejected (Root privileges may be missing).');
    }
    setBusy(false);
  };

  return (
    <div className="space-y-6 animate-in slide-in-from-top-4 duration-500">
      
      {/* HUD Header */}
      <div className="flex justify-between items-center mb-6">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">Sovereignty Firewall</h2>
          <p className="text-sm text-text-dim flex items-center gap-2">
            <ShieldCheck className="w-3 h-3 text-cyber-lime" />
            Active Blue Team Defense & Iptables Orchestration | 
            <span className={backendOnline ? 'text-cyber-lime font-bold' : 'text-alert-red font-bold'}>
               Link: {backendOnline ? 'Nominal' : 'Offline'}
            </span>
          </p>
        </div>
        <button 
          onClick={fetchRules}
          className="p-2.5 bg-panel/30 border border-slate-800 rounded-xl hover:bg-panel/50 text-slate-400 hover:text-white transition-all"
        >
          <RefreshCw className={`w-4 h-4 ${busy ? 'animate-spin' : ''}`} />
        </button>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        
        {/* Controls Panel */}
        <div className="xl:col-span-4 space-y-6">
           <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-6 rounded-2xl shadow-xl">
              <h4 className="text-[10px] font-black text-white uppercase tracking-[0.2em] mb-6 flex items-center gap-2">
                 <ShieldAlert className="w-3.5 h-3.5 text-alert-red" /> Defensive Override
              </h4>

              <div className="space-y-4">
                 <div>
                    <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">Target IP to DROP</label>
                    <input 
                       className="w-full bg-ink/50 border border-slate-800 text-white p-3.5 rounded-xl focus:border-alert-red focus:ring-1 focus:ring-alert-red/20 outline-none transition-all font-mono text-sm placeholder:text-slate-700"
                       placeholder="Source IP (e.g. 185.0.0.1)"
                       value={ipToBlock}
                       onChange={e => setIpToBlock(e.target.value)}
                    />
                 </div>

                 <button 
                    onClick={blockIp} 
                    disabled={busy || !backendOnline || !ipToBlock}
                    className="w-full py-4 bg-alert-red hover:bg-red-700 text-black font-black rounded-xl text-xs uppercase tracking-[0.2em] shadow-lg shadow-alert-red/20 transition-all active:scale-95 disabled:opacity-50 flex items-center justify-center gap-2 group"
                 >
                   {busy ? <Cpu className="w-4 h-4 animate-spin text-black" /> : <Flame className="w-4 h-4 group-hover:scale-125 transition-transform" />}
                   {busy ? 'SYNCHRONIZING...' : 'DROP PACKETS (IPTABLES)'}
                 </button>
              </div>
           </div>

            <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-6 rounded-2xl shadow-xl">
               <h4 className="text-[10px] font-black text-white uppercase tracking-[0.2em] mb-6 flex items-center gap-2">
                  <Zap className="w-3.5 h-3.5 text-cyber-lime" /> Honeypot Orchestration
               </h4>
               <div className="space-y-4">
                  {[
                    { name: 'SSH Decoy (Port 22)', active: true },
                    { name: 'Web Portal Honey (80)', active: false },
                    { name: 'SMB Ghost Share', active: false },
                  ].map((h, i) => (
                    <div key={i} className="flex justify-between items-center p-3 bg-deep/50 border border-slate-800/40 rounded-xl">
                       <span className="text-[10px] font-bold text-slate-300 uppercase tracking-tighter">{h.name}</span>
                       <div className={`w-8 h-4 rounded-full relative transition-colors ${h.active ? 'bg-cyber-lime' : 'bg-slate-800'}`}>
                          <div className={`absolute top-1 w-2 h-2 rounded-full bg-white transition-all ${h.active ? 'right-1' : 'left-1'}`} />
                       </div>
                    </div>
                  ))}
                  <button className="w-full py-3 mt-2 bg-nexus-blue/10 hover:bg-nexus-blue text-nexus-blue hover:text-white border border-nexus-blue/30 rounded-xl text-[9px] font-black uppercase tracking-widest transition-all">Deploy Decoys</button>
               </div>
            </div>

            <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 p-6 rounded-2xl">
               <h4 className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-4 flex items-center gap-2">
                  <Activity className="w-3.5 h-3.5" /> Firewall Telemetry
               </h4>
              <div className="space-y-3">
                 <div className="flex justify-between text-[11px]">
                    <span className="text-slate-500 font-medium">Policy Mode</span>
                    <span className="text-cyber-lime font-black uppercase">Adaptive</span>
                 </div>
                 <div className="flex justify-between text-[11px]">
                    <span className="text-slate-500 font-medium">Integration</span>
                    <span className="text-white font-mono">Iptables V1.8</span>
                 </div>
                 <div className="flex justify-between text-[11px]">
                    <span className="text-slate-500 font-medium">Active Blocks</span>
                    <span className="text-nexus-blue font-bold tracking-widest">ENABLED</span>
                 </div>
              </div>
           </div>
        </div>

        {/* Policy Console */}
        <div className="xl:col-span-8 flex flex-col">
          <div className="bg-black/60 border border-slate-800/80 rounded-2xl flex-1 flex flex-col shadow-2xl overflow-hidden relative h-[600px]">
             {/* CRT Scanline Overlay */}
             <div className="absolute inset-0 pointer-events-none opacity-[0.05] z-10" style={{ backgroundImage: 'linear-gradient(rgba(18, 16, 16, 0) 50%, rgba(0, 0, 0, 0.25) 50%), linear-gradient(90deg, rgba(255, 0, 0, 0.06), rgba(0, 255, 0, 0.02), rgba(0, 0, 255, 0.06))', backgroundSize: '100% 2px, 3px 100%' }}></div>
             
             <div className="p-4 border-b border-slate-800/50 bg-slate-900/40 flex justify-between items-center z-20">
                <div className="flex items-center gap-3">
                   <Terminal className="w-3.5 h-3.5 text-nexus-blue" />
                   <span className="text-[10px] font-black text-white uppercase tracking-widest">Active Policy Ruleset</span>
                </div>
                <div className="text-[9px] font-bold text-slate-500 uppercase">ReadOnly System View</div>
             </div>

             <div className="flex-1 p-6 font-mono text-[11px] leading-relaxed text-slate-400 overflow-y-auto custom-scrollbar bg-black/40 z-0">
                {rules.split('\n').map((line, i) => (
                   <div key={i} className={line.includes('DROP') ? 'text-alert-red font-bold' : line.includes('Chain') ? 'text-nexus-blue font-black' : ''}>
                      {line}
                   </div>
                ))}
             </div>
          </div>
        </div>

      </div>
    </div>
  );
}
