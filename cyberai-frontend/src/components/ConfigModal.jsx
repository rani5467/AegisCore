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
      document.body.style.overflow = 'hidden';
    } else {
      document.body.style.overflow = 'unset';
    }
    return () => { document.body.style.overflow = 'unset'; };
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
    <div className="fixed inset-0 z-[999] flex items-center justify-center p-4 bg-black/80 backdrop-blur-md transition-all animate-in fade-in duration-300" 
         onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      
      <div 
        className="w-full max-w-2xl bg-slate-900 border border-slate-700/50 rounded-3xl shadow-[0_20px_50px_rgba(0,0,0,0.5)] overflow-hidden flex flex-col animate-in zoom-in-95 duration-300 relative" 
        onClick={e => e.stopPropagation()}
      >
        
        {/* Modal Header */}
        <div className="p-6 border-b border-slate-800/50 bg-slate-900/60 flex items-center justify-between shrink-0">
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
        <div className="p-8 space-y-8 overflow-y-auto max-h-[70vh] custom-scrollbar flex-1">
          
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

          {/* Section: HexStrike Core */}
          <section className="bg-purple-900/10 border border-purple-500/20 p-5 rounded-2xl">
              <div className="flex justify-between items-center mb-3">
                 <div className="flex items-center gap-3">
                    <div className="w-10 h-10 bg-purple-500/10 rounded-xl flex items-center justify-center border border-purple-500/30 shadow-[0_0_15px_rgba(168,85,247,0.1)]">
                       <Zap className="w-5 h-5 text-purple-400 group-hover:scale-110 transition-transform" />
                    </div>
                    <div>
                       <h3 className="text-[11px] font-black text-white uppercase tracking-widest">HexStrike Dual-Mode Core</h3>
                       <p className="text-[9px] text-purple-400 font-bold uppercase tracking-tight">Cloud (OpenRouter) ➔ Local (Ollama) Fallback</p>
                    </div>
                 </div>
                 <div className="text-xs font-black text-cyber-lime bg-cyber-lime/10 px-3 py-1 rounded-full border border-cyber-lime/30 uppercase tracking-widest shadow-[0_0_10px_rgba(132,204,22,0.1)] animate-pulse">
                    HEXSTRIKE: ACTIVE
                 </div>
              </div>
              <div className="text-[10px] text-text-dim border-t border-purple-500/20 pt-3 flex items-center gap-2">
                 <Shield className="w-3 h-3 text-orange-400" />
                 <span><b>Memory Guard:</b> Local fallback is restricted to Quantized 4-bit models for 8GB RAM stability.</span>
              </div>
              
              <div className="mt-4 pt-4 border-t border-purple-500/20 space-y-4">
                 <div>
                    <label className="text-[9px] font-bold text-purple-400 uppercase tracking-widest block mb-2 px-1">AI Mode Selection</label>
                    <div className="flex bg-ink/60 p-1 rounded-xl border border-purple-500/30">
                       <button
                          className={`flex-1 py-2 rounded-lg text-xs font-black tracking-widest uppercase transition-all ${local.hexstrikeMode === 'cloud' ? 'bg-purple-600 text-white shadow-lg' : 'text-slate-500 hover:text-purple-300'}`}
                          onClick={() => setLocal({ ...local, hexstrikeMode: 'cloud' })}
                       >Cloud (OpenRouter)</button>
                        <button
                           className={`flex-1 py-2 rounded-lg text-xs font-black tracking-widest uppercase transition-all ${local.hexstrikeMode === 'local' ? 'bg-purple-600 text-white shadow-lg' : 'text-slate-500 hover:text-purple-300'}`}
                           onClick={() => setLocal({ ...local, hexstrikeMode: 'local' })}
                        >Local (Ollama)</button>
                     </div>
                  </div>

                  {/* Section: Gemini Direct Link */}
                  <div className="pt-4 border-t border-purple-500/20 space-y-4 animate-in fade-in duration-300">
                     <div className="flex items-center gap-2 mb-1">
                        <Cpu className="w-3.5 h-3.5 text-nexus-blue" />
                        <h3 className="text-[10px] font-black text-slate-300 uppercase tracking-widest">Frontier Intelligence (Gemini Direct)</h3>
                     </div>
                     <div>
                        <label className="text-[9px] font-bold text-text-dim uppercase tracking-widest block mb-2 px-1">Google Gemini API Key</label>
                        <input 
                           type="password"
                           className="w-full bg-ink/60 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none transition-all font-mono text-xs placeholder:text-slate-700 shadow-inner"
                           value={local.geminiKey || ''} 
                           onChange={e => setLocal({ ...local, geminiKey: e.target.value })} 
                           placeholder="AIzaSy..." 
                        />
                     </div>
                     <div>
                        <label className="text-[9px] font-bold text-text-dim uppercase tracking-widest block mb-2 px-1">Primary Reasoning Model</label>
                        <select 
                           className="w-full bg-ink/60 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none transition-all font-mono text-xs shadow-inner cursor-pointer"
                           value={local.geminiModel || 'gemini-3.1-pro-preview'} 
                           onChange={e => setLocal({ ...local, geminiModel: e.target.value })}
                        >
                           <option value="gemini-3.1-pro-preview">Gemini 3.1 Pro (Verified Flagship)</option>
                           <option value="gemini-3.1-flash-lite-preview">Gemini 3.1 Flash Lite (Verified Fast)</option>
                           <option value="gemini-3-pro-preview">Gemini 3 Pro (Stable)</option>
                           <option value="gemini-3-flash-preview">Gemini 3 Flash (Fast)</option>
                           <option value="gemini-1.5-pro">Gemini 1.5 Pro (Legacy)</option>
                        </select>
                        <p className="text-[8px] text-text-dim mt-2 px-1">Using <b>Gemini 3.1</b> ensures maximum reasoning depth for autonomous security planning.</p>
                     </div>
                  </div>

                  {local.hexstrikeMode === 'local' && (
                  <div className="animate-in fade-in zoom-in-95 duration-200 space-y-4">
                     <div>
                        <label className="text-[9px] font-bold text-purple-400 uppercase tracking-widest block mb-2 px-1">Ollama Cloud API Key (Optional)</label>
                        <input 
                           type="password"
                           className="w-full bg-ink/60 border border-purple-500/30 text-white p-3 rounded-xl focus:border-purple-400 outline-none transition-all font-mono text-xs placeholder:text-slate-600 shadow-inner"
                           value={local.ollamaCloudKey || ''} 
                           onChange={e => setLocal({ ...local, ollamaCloudKey: e.target.value })} 
                           placeholder="ollama_cloud_key_..." 
                        />
                     </div>
                     <div>
                        <label className="text-[9px] font-bold text-purple-400 uppercase tracking-widest block mb-2 px-1">Ollama Model Selection</label>
                        <select 
                           className="w-full bg-ink/60 border border-purple-500/30 text-white p-3 rounded-xl focus:border-purple-400 outline-none transition-all font-mono text-xs shadow-inner cursor-pointer"
                           value={['gemma:2b', 'glm-4.7:cloud', 'glm-5.1:cloud'].includes(local.ollamaModel) ? local.ollamaModel : 'custom'} 
                           onChange={e => {
                              if (e.target.value !== 'custom') {
                                 setLocal({ ...local, ollamaModel: e.target.value });
                              }
                           }}
                        >
                           <option value="gemma:2b">Gemma 2:2B (Local Default)</option>
                           <option value="glm-4.7:cloud">GLM-4.7 Cloud (Free)</option>
                           <option value="glm-5.1:cloud">GLM-5.1 Cloud (Pro)</option>
                           <option value="custom">-- Custom Model --</option>
                        </select>
                     </div>

                     {(!['gemma:2b', 'glm-4.7:cloud', 'glm-5.1:cloud'].includes(local.ollamaModel) || local.ollamaModel === 'custom') && (
                     <div className="animate-in slide-in-from-top-2 duration-200">
                        <label className="text-[9px] font-bold text-text-dim uppercase tracking-widest block mb-2 px-1">Custom Model Name</label>
                        <input 
                           className="w-full bg-ink/60 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none transition-all font-mono text-xs shadow-inner"
                           value={local.ollamaModel === 'custom' ? '' : local.ollamaModel} 
                           onChange={e => setLocal({ ...local, ollamaModel: e.target.value })} 
                           placeholder="Enter custom model string..." 
                        />
                     </div>
                     )}
                     <p className="text-[8px] text-text-dim mt-1 px-1">Select <b>GLM-5.1:cloud</b> for elite reasoning or <b>Gemma 2</b> for fast local tasks.</p>
                  </div>
                  )}

                 {local.hexstrikeMode === 'cloud' && (
                 <div className="animate-in fade-in zoom-in-95 duration-200">
                    <label className="text-[9px] font-bold text-purple-400 uppercase tracking-widest block mb-2 px-1">OpenRouter API Key (Gemini Free Tier)</label>
                    <input 
                       type="password"
                       className="w-full bg-ink/60 border border-purple-500/30 text-white p-3 rounded-xl focus:border-purple-400 outline-none transition-all font-mono text-xs placeholder:text-slate-600 shadow-inner"
                       value={local.hexstrikeApiKey || ''} 
                       onChange={e => setLocal({ ...local, hexstrikeApiKey: e.target.value })} 
                       placeholder="sk-or-v1-..." 
                    />
                 </div>
                 )}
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
        <div className="p-6 bg-slate-900/40 border-t border-slate-800/50 flex items-center justify-between shrink-0">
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
