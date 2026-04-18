import React, { useState, useEffect } from 'react';
import { Settings, Shield, Globe, Database, Zap, Cpu, RefreshCw, X, CheckCircle2, AlertCircle, Save } from 'lucide-react';

export default function ConfigModal({ open, onClose, config, setConfig, tryConnect, backendOnline }) {
  const [local, setLocal] = useState({ ...config });
  const [status, setStatus] = useState('');
  const [testing, setTesting] = useState(false);

  useEffect(() => {
    if (open) {
      setLocal({ ...config });
      setStatus('');
    }
  }, [open, config]);

  const save = async () => {
    try {
      const { updateBackendConfig } = await import('../services/api');
      await updateBackendConfig(local);
      setConfig(local);
      setStatus('✅ Configuration synchronized with backend core');
      setTimeout(() => onClose(), 1500);
    } catch (err) {
      setStatus(`❌ Backend Sync Error: ${err.message}`);
    }
  };

  const test = async () => {
    setTesting(true);
    setStatus('⏳ Validating system handshake...');
    const ok = await tryConnect();
    setStatus(ok
      ? `✅ Connection Established: Kali MCP is active on ${local.apiUrl}`
      : `❌ Handshake failed: Check /etc/systemd/system/cyberai.service status`
    );
    setTesting(false);
  };

  if (!open) return null;

  return (
    <div className="fixed inset-0 z-[100] flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm transition-all animate-in fade-in duration-300" onClick={onClose}>
      <div 
        className="w-full max-w-2xl bg-deep/90 border border-slate-700/50 rounded-3xl shadow-2xl overflow-hidden flex flex-col animate-in zoom-in-95 duration-300" 
        onClick={e => e.stopPropagation()}
      >
        
        {/* Modal Header */}
        <div className="p-6 border-b border-slate-800/50 bg-slate-900/60 flex items-center justify-between">
          <div className="flex items-center gap-3">
             <div className="p-2 bg-nexus-blue/10 rounded-lg border border-nexus-blue/30">
                <Settings className="w-5 h-5 text-nexus-blue" />
             </div>
             <div>
                <h2 className="text-sm font-black text-white uppercase tracking-widest leading-none">System Configuration</h2>
                <p className="text-[10px] text-text-dim mt-1 uppercase tracking-tighter">Strategic Mission Parameters</p>
             </div>
          </div>
          <button onClick={onClose} className="p-2 text-slate-500 hover:text-white transition-colors">
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Modal Body */}
        <div className="p-8 space-y-8 overflow-y-auto max-h-[60vh] custom-scrollbar">
          
          {/* Section: Strategic Link */}
          <section className="space-y-4">
             <div className="flex items-center gap-2 mb-2">
                <Globe className="w-3.5 h-3.5 text-nexus-blue" />
                <h3 className="text-[10px] font-black text-slate-400 uppercase tracking-widest">Strategic Bridge (API)</h3>
             </div>
             <div>
                <label className="text-[9px] font-bold text-text-dim uppercase tracking-widest block mb-2 px-1">Kali MCP Terminal Interface</label>
                <input 
                  className="w-full bg-ink/60 border border-slate-800 text-white p-4 rounded-2xl focus:border-nexus-blue outline-none transition-all font-mono text-xs placeholder:text-slate-800 shadow-inner"
                  value={local.apiUrl} 
                  onChange={e => setLocal({ ...local, apiUrl: e.target.value })} 
                  placeholder="https://kali.mcp:8000" 
                />
             </div>
          </section>

          {/* Section: Tactical Sync */}
          <section className="space-y-4">
             <div className="flex items-center gap-2 mb-2">
                <Database className="w-3.5 h-3.5 text-cyber-lime" />
                <h3 className="text-[10px] font-black text-slate-400 uppercase tracking-widest">Tactical Sync Services</h3>
             </div>
             <div className="grid grid-cols-2 gap-4">
                <div className="col-span-2">
                   <label className="text-[9px] font-bold text-text-dim uppercase tracking-widest block mb-2 px-1">VirusTotal Intelligence Key</label>
                   <input 
                      type="password"
                      className="w-full bg-ink/60 border border-slate-800 text-white p-4 rounded-2xl focus:border-nexus-blue outline-none transition-all font-mono text-xs placeholder:text-slate-800 shadow-inner"
                      value={local.virustotalKey || ''} 
                      onChange={e => setLocal({ ...local, virustotalKey: e.target.value })} 
                      placeholder="v3_api_hash_integration_..." 
                   />
                </div>
                <div>
                   <label className="text-[9px] font-bold text-text-dim uppercase tracking-widest block mb-1 px-1">Redis Host</label>
                   <input className="w-full bg-ink/40 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none text-xs font-mono" value={local.redisHost || 'localhost'} onChange={e => setLocal({ ...local, redisHost: e.target.value })} />
                </div>
                <div>
                  <label className="text-[9px] font-bold text-text-dim uppercase tracking-widest block mb-1 px-1">Port</label>
                  <input className="w-full bg-ink/40 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none text-xs font-mono" value={local.redisPort || 6379} type="number" onChange={e => setLocal({ ...local, redisPort: parseInt(e.target.value) })} />
                </div>
             </div>
          </section>

          {/* Section: Neural Lab */}
          <section className="bg-purple-900/10 border border-purple-500/20 p-5 rounded-2xl">
              <div className="flex justify-between items-center">
                 <div className="flex items-center gap-3">
                    <div className="w-10 h-10 bg-purple-500/10 rounded-xl flex items-center justify-center border border-purple-500/30 shadow-[0_0_15px_rgba(168,85,247,0.1)]">
                       <Zap className="w-5 h-5 text-purple-400 group-hover:scale-110 transition-transform" />
                    </div>
                    <div>
                       <h3 className="text-[11px] font-black text-white uppercase tracking-widest">Active Neural Engine</h3>
                       <p className="text-[9px] text-purple-400 font-bold uppercase tracking-tight">Ollama Native Integration</p>
                    </div>
                 </div>
                 <div className="text-xs font-black text-cyber-lime bg-cyber-lime/10 px-3 py-1 rounded-full border border-cyber-lime/30 uppercase tracking-widest shadow-[0_0_10px_rgba(132,204,22,0.1)] animate-pulse">
                    GEMMA 4: ACTIVE
                 </div>
              </div>
          </section>

          {status && (
            <div className={`p-4 rounded-2xl text-[10px] font-bold border transition-all animate-in slide-in-from-bottom-2 duration-300 ${status.includes('❌') ? 'bg-alert-red/10 border-alert-red/30 text-alert-red' : 'bg-cyber-lime/10 border-cyber-lime/30 text-cyber-lime'}`}>
               <div className="flex items-center gap-2">
                  {status.includes('✅') ? <CheckCircle2 className="w-3 h-3" /> : <AlertCircle className="w-3 h-3" />}
                  {status}
               </div>
            </div>
          )}
        </div>

        {/* Modal Footer */}
        <div className="p-6 bg-slate-900/40 border-t border-slate-800/50 flex items-center justify-between">
           <div className="flex items-center gap-2">
              <div className={`w-2 h-2 rounded-full ${backendOnline ? 'bg-cyber-lime shadow-[0_0_8px_#84cc16]' : 'bg-alert-red shadow-[0_0_8px_#ef4444]'}`}></div>
              <span className="text-[10px] font-bold text-text-dim uppercase tracking-tighter">Handshake: {backendOnline ? 'NOMINAL' : 'WAITING'}</span>
           </div>
           <div className="flex gap-3">
              <button 
                onClick={test} 
                className="px-6 py-2.5 bg-deep hover:bg-slate-900 text-slate-400 hover:text-white border border-slate-800 rounded-xl text-[10px] font-black uppercase tracking-widest transition-all active:scale-95 disabled:opacity-50 flex items-center gap-2"
                disabled={testing}
              >
                <RefreshCw className={`w-3 h-3 ${testing ? 'animate-spin' : ''}`} /> Test Link
              </button>
              <button 
                onClick={save} 
                className="px-8 py-2.5 bg-nexus-blue hover:bg-blue-700 text-white rounded-xl text-[10px] font-black uppercase tracking-widest transition-all active:scale-95 shadow-lg shadow-nexus-blue/20 flex items-center gap-2"
              >
                <Save className="w-3 h-3" /> Sync Config
              </button>
           </div>
        </div>
      </div>
    </div>
  );
}
