import React, { useState } from 'react';
import { Shield, ShieldAlert, Cpu, AlertTriangle, CheckCircle, Power } from 'lucide-react';

interface SecurityOverviewCardProps {
  ip?: string;
  deviceName?: string;
  os?: string;
  healthStatus?: string;
  riskLevel?: string;
}

export default function SecurityOverviewCard({ ip, deviceName, os, healthStatus, riskLevel }: SecurityOverviewCardProps) {
  const [showOptions, setShowOptions] = useState(false);
  const [isolated, setIsolated] = useState(false);

  const isSecure = healthStatus === 'Secure' && riskLevel === 'Low';
  const isCompromised = healthStatus === 'Compromised' || riskLevel === 'Critical';

  return (
    <div className={`relative p-5 rounded-2xl border backdrop-blur-xl transition-all duration-500 group hover:scale-[1.02] ${
      isCompromised 
        ? 'bg-alert-red/[0.08] border-alert-red/30 shadow-[0_0_20px_rgba(255,34,85,0.1)]' 
        : isSecure 
          ? 'bg-cyber-lime/[0.04] border-white/10 hover:border-cyber-lime/40' 
          : 'bg-white/[0.02] border-white/10'
    }`}>
      {/* Glow Effect */}
      <div className={`absolute -inset-px rounded-2xl opacity-0 group-hover:opacity-100 transition-opacity duration-500 pointer-events-none ${
        isCompromised ? 'bg-gradient-to-br from-alert-red/20 to-transparent' : 'bg-gradient-to-br from-nexus-blue/10 to-transparent'
      }`}></div>

      {/* Header & Badges */}
      <div className="flex justify-between items-start mb-4">
        <div>
          <h3 className="text-lg font-bold text-text-main flex items-center gap-2">
            <Cpu className="w-5 h-5 text-nexus-blue" />
            {deviceName || 'Unknown Asset'}
          </h3>
          <p className="font-mono text-sm text-text-dim mt-1">{ip}</p>
        </div>
        
        {/* AI Health Badge */}
        <div className={`px-3 py-1 rounded-full text-xs font-bold border flex items-center gap-1.5 ${
          isCompromised ? 'bg-alert-red/20 text-alert-red border-alert-red/50' :
          isSecure ? 'bg-cyber-lime/20 text-cyber-lime border-cyber-lime/50' :
          'bg-yellow-500/20 text-yellow-500 border-yellow-500/50'
        }`}>
          {isCompromised ? <ShieldAlert className="w-3 h-3" /> : 
           isSecure ? <Shield className="w-3 h-3" /> : 
           <AlertTriangle className="w-3 h-3" />}
          {healthStatus}
        </div>
      </div>

      {/* Meta Info */}
      <div className="grid grid-cols-2 gap-4 mb-4">
        <div className="bg-panel rounded-lg p-2 border border-border">
          <span className="text-xs text-text-dim block mb-1">Detected OS</span>
          <span className="text-sm font-semibold text-text-main">{os || 'Unknown'}</span>
        </div>
        <div className="bg-panel rounded-lg p-2 border border-border">
          <span className="text-xs text-text-dim block mb-1">Risk Level</span>
          <span className={`text-sm font-bold ${
            riskLevel === 'Critical' ? 'text-alert-red' : 
            riskLevel === 'High' ? 'text-orange-500' : 'text-cyber-lime'
          }`}>{riskLevel}</span>
        </div>
      </div>

      {/* Action Area */}
      <div className="relative mt-2 border-t border-border pt-4 flex justify-between items-center">
        <span className="text-xs font-mono text-text-dim">
          {isolated ? 'NETWORK ISOLATED' : 'ACTIVE ON DOMAIN'}
        </span>
        
        <div className="relative">
          <button 
            onClick={() => setShowOptions(!showOptions)}
            disabled={isolated}
            className={`px-4 py-2 text-sm font-bold rounded-lg transition-colors ${
              isolated 
                ? 'bg-slate-800 text-slate-500 cursor-not-allowed' 
                : 'bg-nexus-blue hover:bg-blue-600 text-white'
            }`}
          >
            Take Action
          </button>

          {/* Action Dropdown */}
          {showOptions && !isolated && (
            <div className="absolute right-0 bottom-full mb-2 w-48 bg-panel border border-border rounded-lg shadow-xl overflow-hidden z-20">
              <div className="p-2 border-b border-border bg-slate-900/50">
                <span className="text-xs text-text-dim uppercase tracking-wider font-bold">Override Gate</span>
              </div>
              <button 
                onClick={() => {
                  setIsolated(true);
                  setShowOptions(false);
                }}
                className="w-full text-left px-4 py-3 text-sm text-alert-red hover:bg-alert-red/10 flex items-center gap-2 transition-colors"
              >
                <Power className="w-4 h-4" />
                Emergency Isolate
              </button>
              <button 
                onClick={() => setShowOptions(false)}
                className="w-full text-left px-4 py-3 text-sm text-cyber-lime hover:bg-cyber-lime/10 flex items-center gap-2 transition-colors"
              >
                <CheckCircle className="w-4 h-4" />
                Approve & Ignore
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
