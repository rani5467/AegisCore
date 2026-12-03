import React, { useState, useEffect } from 'react';
import { Shield, ShieldAlert, Cpu, RefreshCw, Trash2, Flame, ShieldCheck, Zap, Activity, Terminal } from 'lucide-react';
import { getApiErrorMessage } from '../utils/apiError';
import { blockIP as blockIpApi, getBlueDecoys, getFirewallRules, toggleBlueDecoy } from '../services/api';

interface DefenseActiveProps {
  call?: (url: string, method?: string, body?: any) => Promise<any>;
  backendOnline?: boolean;
}

export default function DefenseActive({ call, backendOnline }: DefenseActiveProps) {
  const [rules, setRules] = useState('Awaiting firewall status from backend...');
  const [ipToBlock, setIpToBlock] = useState('');
  const [busy, setBusy] = useState(false);
  const [decoys, setDecoys] = useState<Array<{ id: string; name: string; active: boolean }>>([]);
  const [decoysLoading, setDecoysLoading] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);

  useEffect(() => {
    fetchRules();
    fetchDecoys();
  }, [backendOnline]);

  const fetchDecoys = async () => {
    if (!backendOnline) {
      setDecoys([]);
      return;
    }
    setDecoysLoading(true);
    try {
      const res = await getBlueDecoys(call);
      if (Array.isArray(res?.decoys)) {
        setDecoys(res.decoys);
      } else {
        setDecoys([]);
      }
    } catch (e) {
      setActionError(getApiErrorMessage(e, 'Failed to load decoy telemetry'));
    } finally {
      setDecoysLoading(false);
    }
  };

  const toggleDecoy = async (id: any) => {
    if (!backendOnline) return;
    setActionError(null);
    setActionSuccess(null);
    try {
      const res = await toggleBlueDecoy(String(id), call);
      if (res?.status === 'success') {
        setDecoys(prev => prev.map(d => d.id === id ? { ...d, active: Boolean(res.active) } : d));
      } else {
        setActionError('Decoy state change was not confirmed by backend.');
      }
    } catch (e) {
      setActionError(getApiErrorMessage(e, 'Failed to toggle decoy state'));
    }
  };

  const deployAllDecoys = async () => {
    for (const d of decoys) {
      if (!d.active) {
        await toggleDecoy(d.id);
      }
    }
  };

  const fetchRules = async () => {
    if (!backendOnline) {
      setRules('INTERFACE DISCONNECTED: Backend link required for local firewall orchestration.');
      return;
    }
    setActionError(null);
    try {
      const res = await getFirewallRules(call);
      setRules(res?.rules || 'SYSCALL_RESTRICT: No active iptables policy detected or permission denied.');
    } catch (e) {
      const msg = getApiErrorMessage(e, 'Error retrieving local firewall state');
      setRules(`EXCEPTION: ${msg}`);
      setActionError(msg);
    }
  };

  const blockIp = async () => {
    if (!ipToBlock.trim() || !backendOnline) return;
    setBusy(true);
    setActionError(null);
    setActionSuccess(null);
    setRules(`[~] PROPAGATING BLOCK RULE: dropping all packets from source ${ipToBlock.trim()}...`);
    try {
      await blockIpApi(ipToBlock.trim(), call);
      setActionSuccess(`Blocked traffic from ${ipToBlock.trim()}.`);
      setIpToBlock('');
      await fetchRules();
    } catch (e) {
      const msg = getApiErrorMessage(e, 'Block request rejected');
      setActionError(msg);
      setRules(`FAILURE: ${msg}`);
    } finally {
      setBusy(false);
    }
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
          onClick={() => { void fetchRules(); void fetchDecoys(); }}
          className="p-2.5 bg-panel/30 border border-slate-800 rounded-xl hover:bg-panel/50 text-slate-400 hover:text-white transition-all"
        >
          <RefreshCw className={`w-4 h-4 ${busy || decoysLoading ? 'animate-spin' : ''}`} />
        </button>
      </div>

      {actionError && (
        <div className="p-3.5 rounded-xl bg-alert-red/10 border border-alert-red/40 text-alert-red text-xs font-mono">
          {actionError}
        </div>
      )}
      {actionSuccess && (
        <div className="p-3.5 rounded-xl bg-cyber-lime/10 border border-cyber-lime/40 text-cyber-lime text-xs font-mono">
          {actionSuccess}
        </div>
      )}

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
                  {decoysLoading ? (
                    <div className="text-xs font-mono text-slate-500 py-3">Loading decoy telemetry...</div>
                  ) : decoys.length === 0 ? (
                    <div className="text-xs font-mono text-slate-500 py-3 border border-dashed border-slate-800 rounded-xl px-3">
                      {backendOnline ? 'No decoys reported by backend.' : 'Backend offline — decoy telemetry unavailable.'}
                    </div>
                  ) : (
                    decoys.map((h, i) => (
                      <div
                         key={h.id || i}
                         onClick={() => toggleDecoy(h.id)}
                         className="flex justify-between items-center p-3 bg-deep/50 border border-slate-800/40 rounded-xl cursor-pointer hover:border-nexus-blue/30 transition-all group"
                      >
                         <span className="text-[10px] font-bold text-slate-300 group-hover:text-white uppercase tracking-tighter">{h.name}</span>
                         <div className={`w-8 h-4 rounded-full relative transition-colors ${h.active ? 'bg-cyber-lime' : 'bg-slate-800'}`}>
                            <div className={`absolute top-1 w-2 h-2 rounded-full bg-white transition-all ${h.active ? 'right-1' : 'left-1'}`} />
                         </div>
                      </div>
                    ))
                  )}
                  <button
                     onClick={deployAllDecoys}
                     disabled={!backendOnline || busy || decoys.length === 0}
                     className="w-full py-3 mt-2 bg-nexus-blue/10 hover:bg-nexus-blue text-nexus-blue hover:text-white border border-nexus-blue/30 rounded-xl text-[9px] font-black uppercase tracking-widest transition-all disabled:opacity-50"
                  >
                     Deploy Decoys
                  </button>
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
