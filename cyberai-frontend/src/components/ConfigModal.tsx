import React, { useState, useEffect, useMemo } from 'react';
import { Settings, Shield, Globe, Database, Zap, Cpu, RefreshCw, X, CheckCircle2, AlertCircle, Save, Search } from 'lucide-react';
import { updateBackendConfig, fetchModels } from '../services/api';

export default function ConfigModal({ open, onClose, config, setConfig, tryConnect, backendOnline }) {
  const [local, setLocal] = useState({ ...config });
  const [status, setStatus] = useState('');
  const [testing, setTesting] = useState(false);
  const [availableModels, setAvailableModels] = useState<Array<{id:string,name:string,free:boolean}>>([]);
  const [modelSearch, setModelSearch] = useState('');
  const [loadingModels, setLoadingModels] = useState(false);

  useEffect(() => {
    if (!open) return;
    setLoadingModels(true);
    fetchModels().then(models => {
      setAvailableModels(models);
      setLoadingModels(false);
    }).catch(() => setLoadingModels(false));
  }, [open]);

  const filteredModels = useMemo(() => {
    if (!modelSearch) return availableModels.slice(0, 100);
    const q = modelSearch.toLowerCase();
    return availableModels.filter(m =>
      m.id.toLowerCase().includes(q) || m.name.toLowerCase().includes(q)
    ).slice(0, 100);
  }, [availableModels, modelSearch]);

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

  const brandColors: Record<string, string> = {
    gemini: 'from-blue-500 to-purple-600',
    deepseek: 'from-cyan-400 to-teal-500',
    claude: 'from-purple-500 to-pink-500',
    grok: 'from-cyan-400 to-blue-500',
    cloud: 'from-purple-400 to-cyan-400',
    local: 'from-slate-500 to-slate-700',
  };

  return (
    <div className="fixed inset-0 z-[999] flex items-center justify-center p-4 bg-[#0a0e1a]/90 backdrop-blur-md transition-all animate-in fade-in duration-300" 
         onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      
      <div 
        className="w-full max-w-2xl glass-strong rounded-3xl overflow-hidden flex flex-col animate-in zoom-in-95 duration-300 relative" 
        onClick={e => e.stopPropagation()}
      >
        
        {/* Modal Header */}
        <div className="p-6 border-b border-white/5 bg-ink/30 flex items-center justify-between shrink-0">
          <div className="flex items-center gap-3">
             <div className="p-2 bg-nexus-blue/10 rounded-lg border border-nexus-blue/30 shadow-[0_0_12px_rgba(59,130,246,0.1)]">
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
                  className="w-full bg-ink/60 border border-white/10 text-white p-4 rounded-2xl focus:border-cyan-400/50 outline-none transition-all font-mono text-xs placeholder:text-slate-800 shadow-inner focus:shadow-[0_0_15px_rgba(0,240,200,0.06)]"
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
                      className="w-full bg-ink/60 border border-white/10 text-white p-4 rounded-2xl focus:border-cyan-400/50 outline-none transition-all font-mono text-xs placeholder:text-slate-800 shadow-inner focus:shadow-[0_0_15px_rgba(0,240,200,0.06)]"
                      value={local.virustotalKey || ''} 
                      onChange={e => setLocal({ ...local, virustotalKey: e.target.value })} 
                      placeholder="v3_api_hash_integration_..." 
                   />
                </div>
                <div>
                   <label className="text-[9px] font-bold text-text-dim uppercase tracking-widest block mb-1 px-1">Redis Host</label>
                   <input className="w-full bg-ink/40 border border-white/10 text-white p-3 rounded-xl focus:border-cyan-400/50 outline-none text-xs font-mono focus:shadow-[0_0_12px_rgba(0,240,200,0.04)]" value={local.redisHost || 'localhost'} onChange={e => setLocal({ ...local, redisHost: e.target.value })} />
                </div>
                <div>
                  <label className="text-[9px] font-bold text-text-dim uppercase tracking-widest block mb-1 px-1">Port</label>
                  <input className="w-full bg-ink/40 border border-white/10 text-white p-3 rounded-xl focus:border-cyan-400/50 outline-none text-xs font-mono focus:shadow-[0_0_12px_rgba(0,240,200,0.04)]" value={local.redisPort || 6379} type="number" onChange={e => setLocal({ ...local, redisPort: parseInt(e.target.value) })} />
                </div>
             </div>
          </section>

          {/* Section: AegisCore Core */}
          <section className="bg-purple-900/10 border border-purple-500/20 p-5 rounded-2xl shadow-[0_0_30px_rgba(168,85,247,0.04)]">
              <div className="flex justify-between items-center mb-3">
                 <div className="flex items-center gap-3">
                    <div className="w-10 h-10 bg-purple-500/10 rounded-xl flex items-center justify-center border border-purple-500/30 shadow-[0_0_15px_rgba(168,85,247,0.1)]">
                       <Zap className="w-5 h-5 text-purple-400 group-hover:scale-110 transition-transform" />
                    </div>
                    <div>
                       <h3 className="text-[11px] font-black text-white uppercase tracking-widest">AegisCore Dual-Mode Core</h3>
                       <p className="text-[9px] text-purple-400 font-bold uppercase tracking-tight">Cloud (OpenRouter) ➔ Local (Ollama) Fallback</p>
                    </div>
                 </div>
                 <div className="text-xs font-black text-cyber-lime bg-cyber-lime/10 px-3 py-1 rounded-full border border-cyber-lime/30 uppercase tracking-widest shadow-[0_0_10px_rgba(0,240,200,0.1)] animate-pulse">
                    AEGISCORE: ACTIVE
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
                          { id: 'claude', label: 'Anthropic Claude', icon: <Cpu className="w-3 h-3" /> },
                          { id: 'grok', label: 'xAI Grok', icon: <Zap className="w-3 h-3" /> },
                          { id: 'cloud', label: 'OpenRouter', icon: <Globe className="w-3 h-3" /> },
                          { id: 'local', label: 'Local Ollama', icon: <Shield className="w-3 h-3" /> },
                        ].map(mode => (
                          <button
                             key={mode.id}
                             className={`flex items-center justify-center gap-2 py-2.5 rounded-lg text-[10px] font-black tracking-widest uppercase transition-all ${
                               local.hexstrikeMode === mode.id
                                 ? `bg-gradient-to-r ${brandColors[mode.id]} text-white shadow-lg shadow-purple-500/10 border border-white/10`
                                 : 'text-slate-500 hover:text-purple-300 hover:bg-white/5 border border-transparent'
                             }`}
                             onClick={() => setLocal({ ...local, hexstrikeMode: mode.id })}
                          >
                            {mode.icon}
                            {mode.label}
                          </button>
                        ))}
                     </div>
                  </div>

                  {/* Model Picker — shows ALL available models from OpenRouter */}
                  <div>
                      <label className="text-[9px] font-bold text-text-dim uppercase tracking-widest block mb-2 px-1">Active Reasoning Model</label>
                      {loadingModels ? (
                        <div className="w-full bg-ink/60 border border-white/10 text-slate-500 p-3 rounded-xl text-xs font-mono animate-pulse">
                          Loading models from OpenRouter...
                        </div>
                      ) : (
                        <>
                          {local.hexstrikeMode === 'cloud' && availableModels.length > 0 && (
                            <div className="relative mb-2">
                              <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-slate-500" />
                              <input
                                className="w-full bg-ink/60 border border-white/10 text-white pl-8 pr-3 py-2 rounded-xl focus:border-cyan-400/50 outline-none transition-all font-mono text-xs focus:shadow-[0_0_12px_rgba(0,240,200,0.04)]"
                                value={modelSearch}
                                onChange={e => setModelSearch(e.target.value)}
                                placeholder="Search models..."
                              />
                            </div>
                          )}
                          <select
                            className="w-full bg-ink/60 border border-white/10 text-white p-3 rounded-xl focus:border-cyan-400/50 outline-none transition-all font-mono text-xs shadow-inner cursor-pointer focus:shadow-[0_0_15px_rgba(0,240,200,0.06)]"
                            value={local.hexstrikePrimaryModel || local.geminiModel}
                            onChange={e => {
                              const val = e.target.value;
                              setLocal({ ...local, hexstrikePrimaryModel: val, geminiModel: val });
                            }}
                          >
                            {local.hexstrikeMode === 'cloud' && availableModels.length > 0 ? (
                              <>
                                <option value="openrouter/auto">🔄 Smart Router (Auto-select)</option>
                                <option disabled>────────── FREE MODELS ──────────</option>
                                {filteredModels.filter(m => m.free).map(m => (
                                  <option key={m.id} value={m.id}>{m.name || m.id}</option>
                                ))}
                                <option disabled>────────── PAID MODELS ──────────</option>
                                {filteredModels.filter(m => !m.free).map(m => (
                                  <option key={m.id} value={m.id}>{m.name || m.id}</option>
                                ))}
                                <option disabled>────────── ──────────</option>
                                <option value="__custom__">✏️ Custom Model ID</option>
                              </>
                            ) : (
                              <>
                                {local.hexstrikeMode === 'gemini' && (
                                  <>
                                    <option value="gemini/gemini-3.1-pro-preview">Gemini 3.1 Pro (Flagship)</option>
                                    <option value="gemini/gemini-3.1-flash-lite-preview">Gemini 3.1 Flash Lite (Fastest)</option>
                                    <option value="gemini/gemini-3-pro-preview">Gemini 3.0 Pro (Stable)</option>
                                    <option value="gemini/gemini-1.5-flash-latest">Gemini 1.5 Flash (Compatibility)</option>
                                  </>
                                )}
                                {local.hexstrikeMode === 'deepseek' && (
                                  <option value="deepseek/deepseek-chat">DeepSeek V3 (Elite Reasoning)</option>
                                )}
                                {local.hexstrikeMode === 'claude' && (
                                  <>
                                    <option value="anthropic/claude-sonnet-4-20250514">Claude Sonnet 4 (Latest)</option>
                                    <option value="anthropic/claude-3-5-sonnet-20241022">Claude 3.5 Sonnet (Stable)</option>
                                    <option value="anthropic/claude-3-haiku-20240307">Claude 3 Haiku (Fast)</option>
                                    <option value="anthropic/claude-3-opus-20240229">Claude 3 Opus (Powerful)</option>
                                  </>
                                )}
                                {local.hexstrikeMode === 'grok' && (
                                  <>
                                    <option value="xai/grok-2-1212">Grok 2 (Stable)</option>
                                  </>
                                )}
                                {local.hexstrikeMode === 'local' && (
                                  <>
                                    <option value="ollama/gemma:2b">Gemma 2:2B (Balanced)</option>
                                    <option value="ollama/llama3.1:8b">Llama 3.1:8B (Heavy)</option>
                                    <option value="ollama/phi3:latest">Phi-3 Mini (Fast)</option>
                                  </>
                                )}
                                <option value="__custom__">✏️ Custom Model ID</option>
                              </>
                            )}
                          </select>
                          {(local.hexstrikePrimaryModel === '__custom__' || (local.hexstrikeMode === 'cloud' && !local.hexstrikePrimaryModel?.startsWith('openrouter/') && !availableModels.find(m => m.id === local.hexstrikePrimaryModel))) && (
                            <div className="mt-3 animate-in slide-in-from-top-2 duration-200">
                              <label className="text-[9px] font-bold text-nexus-blue uppercase tracking-widest block mb-2 px-1">Custom Model ID</label>
                              <input
                                className="w-full bg-ink/60 border border-nexus-blue/50 text-white p-3 rounded-xl focus:border-cyan-400/50 outline-none transition-all font-mono text-xs shadow-inner focus:shadow-[0_0_15px_rgba(0,240,200,0.06)]"
                                value={local.hexstrikePrimaryModel === '__custom__' ? '' : local.hexstrikePrimaryModel}
                                onChange={e => setLocal({ ...local, hexstrikePrimaryModel: e.target.value, geminiModel: e.target.value })}
                                placeholder="e.g. openrouter/openai/gpt-oss-120b:free"
                              />
                            </div>
                          )}
                        </>
                      )}
                      <p className="text-[8px] text-text-dim mt-2 px-1">Current model: <b>{local.hexstrikePrimaryModel || local.geminiModel || 'not set'}</b></p>
                  </div>

                  {/* API Key Vault (All keys kept persistent) */}
                  <div className="space-y-4 pt-4 border-t border-purple-500/10">
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                        <div>
                           <label className="text-[9px] font-bold text-slate-500 uppercase tracking-widest block mb-2 px-1">Gemini API Key</label>
                           <input 
                              type="password"
                              className={`w-full bg-ink/40 border ${local.hexstrikeMode === 'gemini' ? 'border-nexus-blue/50 shadow-[0_0_12px_rgba(59,130,246,0.06)]' : 'border-white/10'} text-white p-3 rounded-xl outline-none transition-all font-mono text-xs placeholder:text-slate-800 focus:border-cyan-400/50`}
                              value={local.geminiKey || ''} 
                              onChange={e => setLocal({ ...local, geminiKey: e.target.value })} 
                              placeholder="AIzaSy..." 
                           />
                        </div>
                        <div>
                           <label className="text-[9px] font-bold text-slate-500 uppercase tracking-widest block mb-2 px-1">DeepSeek API Key</label>
                           <input 
                              type="password"
                              className={`w-full bg-ink/40 border ${local.hexstrikeMode === 'deepseek' ? 'border-cyber-lime/50 shadow-[0_0_12px_rgba(0,240,200,0.06)]' : 'border-white/10'} text-white p-3 rounded-xl outline-none transition-all font-mono text-xs placeholder:text-slate-800 focus:border-cyan-400/50`}
                              value={local.deepseekKey || ''} 
                              onChange={e => setLocal({ ...local, deepseekKey: e.target.value })} 
                              placeholder="sk-..." 
                           />
                        </div>
                    </div>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                        <div>
                           <label className="text-[9px] font-bold text-slate-500 uppercase tracking-widest block mb-2 px-1">Claude API Key</label>
                           <input 
                              type="password"
                              className={`w-full bg-ink/40 border ${local.hexstrikeMode === 'claude' ? 'border-purple-400/50 shadow-[0_0_12px_rgba(168,85,247,0.06)]' : 'border-white/10'} text-white p-3 rounded-xl outline-none transition-all font-mono text-xs placeholder:text-slate-800 focus:border-cyan-400/50`}
                              value={local.claudeKey || ''} 
                              onChange={e => setLocal({ ...local, claudeKey: e.target.value })} 
                              placeholder="sk-ant-..." 
                           />
                        </div>
                        <div>
                           <label className="text-[9px] font-bold text-slate-500 uppercase tracking-widest block mb-2 px-1">xAI Grok API Key</label>
                           <input 
                              type="password"
                              className={`w-full bg-ink/40 border ${local.hexstrikeMode === 'grok' ? 'border-cyan-400/50 shadow-[0_0_12px_rgba(34,211,238,0.06)]' : 'border-white/10'} text-white p-3 rounded-xl outline-none transition-all font-mono text-xs placeholder:text-slate-800 focus:border-cyan-400/50`}
                              value={local.grokKey || ''} 
                              onChange={e => setLocal({ ...local, grokKey: e.target.value })} 
                              placeholder="xai-..." 
                           />
                        </div>
                    </div>
                    <div>
                       <label className="text-[9px] font-bold text-slate-500 uppercase tracking-widest block mb-2 px-1">OpenRouter Key (Gemini Free Tier)</label>
                       <input 
                          type="password"
                          className={`w-full bg-ink/40 border ${local.hexstrikeMode === 'cloud' ? 'border-purple-400/50 shadow-[0_0_12px_rgba(168,85,247,0.06)]' : 'border-white/10'} text-white p-3 rounded-xl outline-none transition-all font-mono text-xs placeholder:text-slate-800 focus:border-cyan-400/50`}
                          value={local.hexstrikeApiKey || ''} 
                          onChange={e => setLocal({ ...local, hexstrikeApiKey: e.target.value })} 
                          placeholder="sk-or-v1-..." 
                       />
                    </div>
                   </div>
                </div>
          </section>

          {/* MCP Bridge Section */}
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
        <div className="p-6 bg-ink/30 border-t border-white/5 flex items-center justify-between shrink-0">
           <div className="flex items-center gap-2">
              <div className={`w-2 h-2 rounded-full animate-heartbeat ${backendOnline ? 'bg-cyber-lime shadow-[0_0_8px_#00f0c8]' : 'bg-alert-red shadow-[0_0_8px_#ff2255]'}`}></div>
              <span className="text-[10px] font-bold text-text-dim uppercase tracking-tighter">Handshake: {backendOnline ? 'NOMINAL' : 'WAITING'}</span>
           </div>
           <div className="flex gap-3">
              <button 
                onClick={test} 
                className="px-6 py-2.5 bg-deep hover:bg-slate-900 text-slate-400 hover:text-white border border-white/10 rounded-xl text-[10px] font-black uppercase tracking-widest transition-all active:scale-95 disabled:opacity-50 flex items-center gap-2"
                disabled={testing}
              >
                <RefreshCw className={`w-3 h-3 ${testing ? 'animate-spin' : ''}`} /> Test Link
              </button>
              <button 
                onClick={save} 
                className="px-8 py-2.5 bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-white rounded-xl text-[10px] font-black uppercase tracking-widest transition-all active:scale-95 shadow-lg shadow-cyan-500/10 flex items-center gap-2"
              >
                <Save className="w-3 h-3" /> Sync Config
              </button>
           </div>
        </div>
      </div>
    </div>
  );
}
