import React from 'react';
import { Brain, X, Shield, AlertTriangle } from 'lucide-react';

interface MissionStatusBarProps {
  mission: { status: string; detail: string };
  onStop: () => void;
}

export default function MissionStatusBar({ mission, onStop }: MissionStatusBarProps) {
  const isExecuting = mission.status === 'executing' || mission.status?.toLowerCase().includes('exec');
  const isError = mission.status === 'error' || mission.status?.toLowerCase().includes('fail') || mission.status?.toLowerCase().includes('denied');
  const isHITL = mission.status?.toLowerCase().includes('approval') || mission.status?.toLowerCase().includes('hitl') || mission.status?.toLowerCase().includes('sovereignty');
  const isObserving = mission.status === 'observing' || mission.status?.toLowerCase().includes('analyze');

  const borderClass = isError
    ? 'border-alert-red/40 shadow-[0_0_15px_rgba(255,34,85,0.15)]'
    : isHITL
    ? 'border-[#f0b429]/40 shadow-[0_0_15px_rgba(240,180,41,0.15)]'
    : isExecuting
    ? 'border-cyan-400/40 shadow-[0_0_15px_rgba(0,240,200,0.15)]'
    : 'border-nexus-blue/20';

  const bgClass = isError
    ? 'bg-alert-red/10'
    : isHITL
    ? 'bg-[#f0b429]/10'
    : isExecuting
    ? 'bg-cyan-400/10'
    : 'bg-nexus-blue/10';

  const iconColor = isError
    ? 'text-alert-red'
    : isHITL
    ? 'text-[#f0b429]'
    : isExecuting
    ? 'text-cyan-400'
    : 'text-nexus-blue';

  const StatusIcon = isError ? AlertTriangle : isHITL ? Shield : Brain;

  return (
    <div className={`${bgClass} border-b ${borderClass} p-3 animate-fade-slide ${isExecuting ? 'animate-neural-pulse' : ''} ${isError ? 'animate-[shake_0.5s_ease-in-out]' : ''}`}>
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="relative">
            <StatusIcon className={`w-4 h-4 ${iconColor} ${isExecuting ? 'animate-pulse' : ''}`} />
            <div className={`absolute -top-1 -right-1 w-2 h-2 rounded-full animate-ping ${isError ? 'bg-alert-red' : isHITL ? 'bg-[#f0b429]' : 'bg-cyan-400'}`} />
          </div>
          <div>
            <div className="text-[10px] font-black text-white uppercase tracking-widest leading-none">
              {isError ? 'Mission Error' : isHITL ? 'HITL Gate' : isExecuting ? 'Executing' : 'Autonomous Mission'}
            </div>
            <div className={`text-[8px] font-bold uppercase tracking-widest mt-1 flex items-center gap-1 ${iconColor}`}>
              <span className={`w-1 h-1 rounded-full ${isError ? 'bg-alert-red' : isHITL ? 'bg-[#f0b429]' : 'bg-cyan-400'}`} />
              {mission.status}: {mission.detail}
            </div>
          </div>
        </div>
        <div className="flex items-center gap-4">
          <div className="flex flex-col items-end">
            <div className="h-1 w-24 bg-slate-800 rounded-full overflow-hidden mb-1">
              <div className={`h-full rounded-full ${isError ? 'bg-alert-red' : isHITL ? 'bg-[#f0b429]' : isExecuting ? 'bg-cyan-400' : 'bg-nexus-blue'}`}
                style={{
                  width: isExecuting ? '60%' : isHITL ? '80%' : isError ? '100%' : '45%',
                  animation: isExecuting ? 'pulse-glow 1.5s ease-in-out infinite' : 'none'
                }}
              />
            </div>
            <span className="text-[7px] text-slate-500 font-mono tracking-tighter uppercase">
              {(mission as any).latencyMs != null
                ? `Signal Latency: ${(mission as any).latencyMs}ms`
                : 'Signal Latency: Unavailable'}
            </span>
          </div>
          <button
            onClick={onStop}
            className="px-3 py-1.5 bg-alert-red/20 hover:bg-alert-red text-alert-red hover:text-white border border-alert-red/30 rounded-lg text-[9px] font-black uppercase tracking-widest transition-all active:scale-95 flex items-center gap-2 group"
          >
            <X className="w-3 h-3 group-hover:rotate-90 transition-transform" />
            Terminate
          </button>
        </div>
      </div>
    </div>
  );
}
