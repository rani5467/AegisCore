import React, { useState } from 'react';
import { Key, ShieldCheck, XCircle, Info, Lock } from 'lucide-react';

export default function SudoPasswordModal({ open, request, onSubmit, onCancel }) {
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);

  if (!open || !request) return null;

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!password || busy) return;
    setBusy(true);
    await onSubmit(request.id, password);
    setPassword('');
    setBusy(false);
  };

  return (
    <div className="fixed inset-0 z-[110] flex items-center justify-center p-4 bg-black/90 backdrop-blur-md animate-in fade-in duration-300">
      <div className="w-full max-w-md bg-slate-900 border border-nexus-blue/50 rounded-3xl shadow-[0_0_60px_rgba(59,130,246,0.2)] overflow-hidden animate-in zoom-in-95 duration-300">
        
        {/* Decorative Header */}
        <div className="bg-gradient-to-r from-nexus-blue to-indigo-600 p-6 flex flex-col items-center text-center">
          <div className="w-16 h-16 bg-white/10 rounded-2xl flex items-center justify-center mb-4 backdrop-blur-md border border-white/20">
            <Lock className="w-8 h-8 text-white animate-pulse" />
          </div>
          <h2 className="text-xl font-black text-white uppercase tracking-widest mb-1">Elevation Required</h2>
          <p className="text-[10px] text-white/70 font-bold uppercase tracking-[0.2em]">Sudo Authentication Protocol</p>
        </div>

        {/* Form Body */}
        <form onSubmit={handleSubmit} className="p-8 space-y-6">
          <div className="bg-blue-500/5 border border-blue-500/20 rounded-2xl p-4 flex gap-4">
             <Info className="w-5 h-5 text-nexus-blue shrink-0" />
             <div className="space-y-1">
                <span className="text-[10px] font-black text-nexus-blue uppercase tracking-widest block">Reason for Access</span>
                <p className="text-xs text-slate-300 leading-relaxed font-mono">
                   {request.reason}
                </p>
             </div>
          </div>

          <div className="space-y-3">
            <label className="text-[10px] font-black text-slate-400 uppercase tracking-widest flex items-center gap-2">
              <Key className="w-3 h-3 text-nexus-blue" /> User Password (kam)
            </label>
            <div className="relative group">
              <input 
                autoFocus
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••••"
                className="w-full bg-black/60 border border-slate-800 focus:border-nexus-blue focus:ring-1 focus:ring-nexus-blue/20 text-white p-4 rounded-2xl outline-none transition-all font-mono text-center tracking-widest"
              />
              <div className="absolute inset-0 rounded-2xl pointer-events-none border border-white/5 group-hover:border-white/10 transition-colors"></div>
            </div>
            <p className="text-[9px] text-slate-600 text-center italic">
              Your password will be securely cached for the duration of this mission.
            </p>
          </div>

          <div className="flex gap-4 pt-2">
            <button 
              type="submit"
              disabled={!password || busy}
              className="flex-1 bg-white hover:bg-nexus-blue text-black hover:text-white font-black py-4 rounded-2xl transition-all active:scale-95 flex items-center justify-center gap-2 disabled:opacity-30 disabled:grayscale"
            >
              <ShieldCheck className="w-5 h-5" />
              {busy ? 'AUTHENTICATING...' : 'AUTHORIZE COMMAND'}
            </button>
            <button 
              type="button"
              onClick={() => onCancel()}
              className="px-4 text-slate-500 hover:text-alert-red transition-colors"
            >
              <XCircle className="w-6 h-6" />
            </button>
          </div>
        </form>

        <div className="bg-black/40 p-4 border-t border-slate-800/50 flex justify-between items-center">
           <span className="text-[8px] font-black text-slate-700 uppercase tracking-[0.3em]">AES-256 Sudo Bridge</span>
           <div className="flex gap-1">
              <div className="w-1 h-1 rounded-full bg-nexus-blue animate-ping"></div>
              <div className="w-1 h-1 rounded-full bg-nexus-blue/40"></div>
              <div className="w-1 h-1 rounded-full bg-nexus-blue/20"></div>
           </div>
        </div>
      </div>
    </div>
  );
}
