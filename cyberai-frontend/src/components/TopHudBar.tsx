import React from 'react';
import { Cpu, Zap, Globe, Shield, ShieldAlert, Settings, Lock, AlertTriangle } from 'lucide-react';

interface TopHudBarProps {
  config: Record<string, any>;
  backendOnline: boolean;
  clock: string;
  user: { username?: string } | null;
  approvalRequest: any;
  sudoRequest: any;
  onOpenModal: () => void;
  onSwitchModel: (id: string) => void;
  onToggleUnrestricted: () => void;
}

const MODELS = [
  { id: 'gemini', icon: <Cpu className="w-3 h-3" />, label: 'GEM' },
  { id: 'deepseek', icon: <Zap className="w-3 h-3" />, label: 'DSK' },
  { id: 'claude', icon: <Cpu className="w-3 h-3" />, label: 'CLA' },
  { id: 'grok', icon: <Zap className="w-3 h-3" />, label: 'GRK' },
  { id: 'cloud', icon: <Globe className="w-3 h-3" />, label: 'OR' },
  { id: 'local', icon: <Shield className="w-3 h-3" />, label: 'LOC' },
];

export default function TopHudBar({ config, backendOnline, clock, user, approvalRequest, sudoRequest, onOpenModal, onSwitchModel, onToggleUnrestricted }: TopHudBarProps) {
  return (
    <div className="h-14 border-b border-slate-800/50 bg-deep/80 backdrop-blur-md flex items-center justify-between px-8 z-30 shrink-0">
      <div className="flex items-center gap-6">
        <div className="flex items-center bg-ink/80 border border-slate-700/50 rounded-lg p-0.5 shadow-inner">
          {MODELS.map(m => (
            <button
              key={m.id}
              onClick={() => onSwitchModel(m.id)}
              className={`flex items-center gap-1 px-2.5 py-1.5 rounded transition-all text-[9px] font-black tracking-tighter ${config.hexstrikeMode === m.id ? 'bg-purple-600 text-white shadow-md' : 'text-slate-500 hover:text-slate-300'}`}
              title={`Quick Switch to ${m.id.toUpperCase()}`}
            >
              {m.icon}
              {m.label}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-2">
          <div className={`w-2 h-2 rounded-full animate-heartbeat ${backendOnline ? 'bg-cyber-lime shadow-[0_0_8px_#00f0c8]' : 'bg-alert-red'}`} />
          <span className="text-[10px] font-mono font-bold uppercase tracking-widest">{backendOnline ? 'SYSTEM ONLINE' : 'SYSTEM OFFLINE'}</span>
        </div>
        {approvalRequest && (
          <div className="flex items-center gap-2 text-alert-red animate-pulse">
            <ShieldAlert className="w-4 h-4" />
            <span className="text-[10px] font-mono font-black uppercase tracking-widest">HITL PENDING</span>
          </div>
        )}
        {sudoRequest && (
          <div className="flex items-center gap-2 text-nexus-blue animate-pulse">
            <Lock className="w-4 h-4" />
            <span className="text-[10px] font-mono font-black uppercase tracking-widest">ROOT AUTH</span>
          </div>
        )}
        <div className="h-4 w-[1px] bg-slate-800" />
        <div className="flex items-center gap-2 text-nexus-blue">
          <Cpu className="w-3 h-3" />
          <span className="text-[10px] font-mono font-bold uppercase tracking-widest">Neural Link: Stable</span>
        </div>
      </div>

      <div className="flex items-center gap-6">
        {config.hexstrikeUnrestricted && (
          <div className="flex items-center gap-2 bg-alert-red/20 border border-alert-red/50 rounded-lg px-3 py-1.5 animate-pulse">
            <AlertTriangle className="w-3 h-3 text-alert-red" />
            <span className="text-[9px] font-black text-alert-red uppercase tracking-widest">OFFENSIVE MODE</span>
          </div>
        )}
        <button
          onClick={onToggleUnrestricted}
          className={`p-2 border rounded-lg transition-colors ${config.hexstrikeUnrestricted ? 'bg-alert-red/20 border-alert-red/50 text-alert-red' : 'border-slate-700 hover:bg-slate-800 text-text-dim'}`}
          title={config.hexstrikeUnrestricted ? 'Disable unrestricted mode' : 'Enable unrestricted mode'}
        >
          <AlertTriangle className="w-4 h-4" />
        </button>
        <div className="text-xl font-mono font-bold text-white tracking-tighter bg-ink px-3 py-1 rounded border border-slate-800">
          {clock}
        </div>
        <button
          onClick={onOpenModal}
          className="p-2 border border-slate-700 rounded-lg hover:bg-slate-800 transition-colors"
          title="Settings"
        >
          <Settings className="w-4 h-4 text-text-dim" />
        </button>
        {user && (
          <div className="flex items-center gap-2">
            <div className="w-7 h-7 bg-nexus-blue/20 rounded-full border border-nexus-blue/40 flex items-center justify-center text-xs font-bold text-nexus-blue">
              {user.username?.[0]?.toUpperCase()}
            </div>
            <div className="flex flex-col">
              <span className="text-[10px] font-black text-white leading-none">{user.username}</span>
              <span className="text-[8px] text-text-dim font-bold uppercase tracking-tighter">Root Administrator</span>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
