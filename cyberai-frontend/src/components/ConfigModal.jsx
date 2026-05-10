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
                  <div className="mt-4 pt-4 border-t border-purple-500/20 space-y-6">
                  <div>
                     <label className="text-[10px] font-black text-purple-400 uppercase tracking-widest block mb-3 px-1">Primary Intelligence Engine</label>
                     <div className="grid grid-cols-2 gap-2 bg-ink/60 p-1.5 rounded-xl border border-purple-500/30">
                        {[
                          { id: 'gemini', label: 'Google Gemini', icon: <Cpu className="w-3 h-3" /> },
                          { id: 'deepseek', label: 'DeepSeek V3', icon: <Zap className="w-3 h-3" /> },
                          { id: 'cloud', label: 'OpenRouter', icon: <Globe className="w-3 h-3" /> },
                          { id: 'local', label: 'Local Ollama', icon: <Shield className="w-3 h-3" /> }
                        ].map(mode => (
                          <button
                             key={mode.id}
                             className={`flex items-center justify-center gap-2 py-2.5 rounded-lg text-[10px] font-black tracking-widest uppercase transition-all ${local.hexstrikeMode === mode.id ? 'bg-purple-600 text-white shadow-lg' : 'text-slate-500 hover:text-purple-300 hover:bg-white/5'}`}
                             onClick={() => setLocal({ ...local, hexstrikeMode: mode.id })}
                          >
                            {mode.icon}
                            {mode.label}
                          </button>
                        ))}
                     </div>
                  </div>

                  {/* Contextual Model Selection based on Mode */}
                  <div>
                      <label className="text-[9px] font-bold text-text-dim uppercase tracking-widest block mb-2 px-1">Active Reasoning Model</label>
                      <select 
                         className="w-full bg-ink/60 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none transition-all font-mono text-xs shadow-inner cursor-pointer"
                         value={local.geminiModel} 
                         onChange={e => setLocal({ ...local, geminiModel: e.target.value })}
                      >
                         {local.hexstrikeMode === 'gemini' && (
                           <>
                             <option value="gemini-3.1-pro-preview">Gemini 3.1 Pro (Flagship)</option>
                             <option value="gemini-3.1-flash-lite-preview">Gemini 3.1 Flash Lite (Fastest)</option>
                             <option value="gemini-3-pro-preview">Gemini 3.0 Pro (Stable)</option>
                             <option value="gemini-1.5-flash-latest">Gemini 1.5 Flash (Compatibility)</option>
                           </>
                         )}
                         {local.hexstrikeMode === 'deepseek' && (
                           <option value="deepseek/deepseek-chat">DeepSeek V3 (Elite Reasoning)</option>
                         )}
                         {local.hexstrikeMode === 'cloud' && (
                           <>
                             <option value="openrouter/auto">Smart Free Router (Auto-select)</option>
                             <option value="openrouter/google/gemini-2.0-pro-exp-02-05:free">Gemini 2.0 Pro (Free)</option>
                             <option value="openrouter/google/gemini-2.0-flash-exp:free">Gemini 2.0 Flash (Free)</option>
                             <option value="openrouter/google/gemini-2.0-flash-lite-preview-02-05:free">Gemini 2.0 Flash Lite (Free)</option>
                             <option value="openrouter/deepseek/deepseek-r1:free">DeepSeek R1 (Free)</option>
                             <option value="openrouter/meta-llama/llama-3.3-70b-instruct:free">Llama 3.3 70B (Free)</option>
                             <option value="openrouter/meta-llama/llama-3.1-405b-instruct:free">Llama 3.1 405B (Free)</option>
                             <option value="openrouter/meta-llama/llama-3.1-70b-instruct:free">Llama 3.1 70B (Free)</option>
                             <option value="openrouter/meta-llama/llama-3.2-3b-instruct:free">Llama 3.2 3B (Free)</option>
                             <option value="openrouter/qwen/qwen-2.5-72b-instruct:free">Qwen 2.5 72B (Free)</option>
                             <option value="openrouter/nvidia/llama-3.1-nemotron-70b-instruct:free">Nemotron 70B (Free)</option>
                             <option value="openrouter/mistralai/mistral-7b-instruct:free">Mistral 7B (Free)</option>
                             <option value="openrouter/microsoft/phi-3-mini-128k-instruct:free">Phi-3 Mini (Free)</option>
                             <option value="openrouter/cognitivecomputations/dolphin-mistral-24b-venice-edition:free">Dolphin 24B (Free)</option>
                             <option value="custom">-- Custom OpenRouter Model --</option>
                           </>
                         )}
                         {local.hexstrikeMode === 'local' && (
                           <>
                             <option value="ollama/gemma:2b">Gemma 2:2B (Balanced)</option>
                             <option value="ollama/llama3.1:8b">Llama 3.1:8B (Heavy)</option>
                             <option value="ollama/phi3:latest">Phi-3 Mini (Fast)</option>
                           </>
                         )}
                      </select>
                      
                      {local.hexstrikeMode === 'cloud' && (local.geminiModel === 'custom' || !local.geminiModel?.startsWith('openrouter/')) && (
                        <div className="mt-3 animate-in slide-in-from-top-2 duration-200">
                           <label className="text-[9px] font-bold text-nexus-blue uppercase tracking-widest block mb-2 px-1">Custom OpenRouter ID</label>
                           <input 
                              className="w-full bg-ink/60 border border-nexus-blue/50 text-white p-3 rounded-xl focus:border-nexus-blue outline-none transition-all font-mono text-xs shadow-inner"
                              value={local.geminiModel === 'custom' ? '' : (local.geminiModel || '')} 
                              onChange={e => setLocal({ ...local, geminiModel: e.target.value })} 
                              placeholder="e.g. meta-llama/llama-3.1-405b:free" 
                           />
                        </div>
                      )}
                      <p className="text-[8px] text-text-dim mt-2 px-1">HexStrike will prioritize <b>{local.hexstrikeMode.toUpperCase()}</b> for autonomous mission planning.</p>
                  </div>

                  {/* API Key Vault (All keys kept persistent) */}
                  <div className="space-y-4 pt-4 border-t border-purple-500/10">
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                        <div>
                           <label className="text-[9px] font-bold text-slate-500 uppercase tracking-widest block mb-2 px-1">Gemini API Key</label>
                           <input 
                              type="password"
                              className={`w-full bg-ink/40 border ${local.hexstrikeMode === 'gemini' ? 'border-nexus-blue' : 'border-slate-800'} text-white p-3 rounded-xl outline-none transition-all font-mono text-xs placeholder:text-slate-800`}
                              value={local.geminiKey || ''} 
                              onChange={e => setLocal({ ...local, geminiKey: e.target.value })} 
                              placeholder="AIzaSy..." 
                           />
                        </div>
                        <div>
                           <label className="text-[9px] font-bold text-slate-500 uppercase tracking-widest block mb-2 px-1">DeepSeek API Key</label>
                           <input 
                              type="password"
                              className={`w-full bg-ink/40 border ${local.hexstrikeMode === 'deepseek' ? 'border-cyber-lime' : 'border-slate-800'} text-white p-3 rounded-xl outline-none transition-all font-mono text-xs placeholder:text-slate-800`}
                              value={local.deepseekKey || ''} 
                              onChange={e => setLocal({ ...local, deepseekKey: e.target.value })} 
                              placeholder="sk-..." 
                           />
                        </div>
                    </div>
                    <div>
                       <label className="text-[9px] font-bold text-slate-500 uppercase tracking-widest block mb-2 px-1">OpenRouter Key (Gemini Free Tier)</label>
                       <input 
                          type="password"
                          className={`w-full bg-ink/40 border ${local.hexstrikeMode === 'cloud' ? 'border-purple-400' : 'border-slate-800'} text-white p-3 rounded-xl outline-none transition-all font-mono text-xs placeholder:text-slate-800`}
                          value={local.hexstrikeApiKey || ''} 
                          onChange={e => setLocal({ ...local, hexstrikeApiKey: e.target.value })} 
                          placeholder="sk-or-v1-..." 
                       />
                    </div>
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
