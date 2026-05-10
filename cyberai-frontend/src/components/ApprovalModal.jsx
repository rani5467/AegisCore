import React from 'react';
import { ShieldAlert, CheckCircle, XCircle, Terminal, Clock } from 'lucide-react';

export default function ApprovalModal({ open, request, onApprove, onReject }) {
  if (!open || !request) return null;

  return (
    <div className="fixed inset-0 z-[100] flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-in fade-in duration-300">
      <div className="w-full max-w-lg bg-slate-900 border-2 border-alert-red/50 rounded-2xl shadow-[0_0_50px_rgba(239,68,68,0.3)] overflow-hidden animate-in zoom-in-95 duration-300">
        
        {/* Header */}
        <div className="bg-alert-red p-4 flex items-center gap-3">
          <ShieldAlert className="w-6 h-6 text-white animate-pulse" />
          <h2 className="text-sm font-black text-white uppercase tracking-[0.2em]">Sovereignty Gate: Approval Required</h2>
        </div>

        {/* Content */}
        <div className="p-6 space-y-6">
          <div className="flex items-center justify-between text-[10px] text-slate-500 font-bold uppercase tracking-widest">
            <div className="flex items-center gap-2">
              <Clock className="w-3 h-3" />
              Request ID: <span className="text-alert-red">{request.id}</span>
            </div>
            <div>Level: Tactical Root</div>
          </div>

          <div className="space-y-2">
            <label className="text-[10px] font-black text-slate-400 uppercase tracking-widest flex items-center gap-2">
              <Terminal className="w-3 h-3" /> Execution / Plan Approval
            </label>
            <div className="bg-black/60 border border-slate-800 rounded-xl p-4 font-mono text-sm text-cyber-lime break-all whitespace-pre-wrap shadow-inner">
              {request.command}
            </div>
          </div>

          <div className="bg-alert-red/10 border border-alert-red/20 rounded-xl p-4">
             <p className="text-[11px] text-alert-red leading-relaxed font-medium">
                <strong>Authorization Required:</strong> The agent has requested permission to proceed with the mission. Autonomous execution has been halted per Sovereignty Protocols.
             </p>
          </div>
        </div>

        {/* Actions */}
        <div className="p-6 bg-slate-900/50 border-t border-slate-800 flex gap-4">
          <button 
            onClick={() => onApprove(request.id)}
            className="flex-1 bg-cyber-lime hover:bg-lime-600 text-black font-black py-4 rounded-xl transition-all active:scale-95 flex items-center justify-center gap-2 shadow-lg shadow-cyber-lime/10"
          >
            <CheckCircle className="w-5 h-5" />
            APPROVE EXECUTION
          </button>
          <button 
            onClick={() => onReject(request.id)}
            className="px-6 border border-slate-700 hover:bg-slate-800 text-slate-400 hover:text-white rounded-xl transition-all flex items-center justify-center"
          >
            <XCircle className="w-5 h-5" />
          </button>
        </div>

        <div className="bg-black/40 p-2 text-center">
           <span className="text-[8px] font-black text-slate-700 uppercase tracking-[0.5em]">CyberAI Sovereignty Protocol v4.1</span>
        </div>
      </div>
    </div>
  );
}
