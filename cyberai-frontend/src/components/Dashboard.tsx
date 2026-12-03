import React, { useState, useEffect } from 'react';
import { Shield, Activity, Globe, Zap, AlertTriangle, FileText, CheckCircle, BarChart3, Radio, Database, Brain, RefreshCw } from 'lucide-react';
import MissionCenterPanel from './MissionCenterPanel';
import { getBlueAssets, getSocEvidence } from '../services/api';
import { getApiErrorMessage } from '../utils/apiError';

interface Stats {
  threats_active?: number;
  hosts_monitored?: number;
  attacks_blocked?: number;
  scan_count?: number;
  alerts_count?: number;
  ai_models?: Record<string, any>;
  kali_tools?: Record<string, any>;
}

interface DashboardProps {
  stats?: Stats;
  backendOnline?: boolean;
  wsConnected?: boolean;
  alerts?: any[];
  onAsk?: (msg: string) => void;
  call?: (url: string, method?: string, body?: any) => Promise<any>;
}

export default function Dashboard({ stats, backendOnline, wsConnected, alerts, onAsk, call }: DashboardProps) {
  const [evidence, setEvidence] = useState<any[]>([]);
  const [assets, setAssets] = useState<any[]>([]);
  const [loadingAssets, setLoadingAssets] = useState(false);
  const [evidenceError, setEvidenceError] = useState<string | null>(null);
  const [assetsError, setAssetsError] = useState<string | null>(null);

  useEffect(() => {
    if (!backendOnline || !call) return;
    const fetchEvidence = async () => {
      try {
        setEvidenceError(null);
        const res = await getSocEvidence(call);
        if (res) setEvidence(Array.isArray(res) ? res.slice(0, 5) : []);
      } catch (e) { setEvidenceError(getApiErrorMessage(e, 'Unable to load SOC evidence')); }
    };
    fetchEvidence();
  }, [backendOnline, call]);

  useEffect(() => {
    if (!backendOnline || !call) return;
    const fetchAssets = async () => {
      setLoadingAssets(true);
      try {
        setAssetsError(null);
        const res = await getBlueAssets(call);
        setAssets(Array.isArray(res?.assets) ? res.assets : []);
      } catch (e) { setAssetsError(getApiErrorMessage(e, 'Unable to load discovered assets')); }
      finally { setLoadingAssets(false); }
    };
    fetchAssets();
  }, [backendOnline, call]);

  const handleGenerateIntel = () => {
    if (onAsk) {
      onAsk(`Generate a comprehensive executive summary of the current security posture. Current data: ${stats?.threats_active || 0} active threats, ${stats?.hosts_monitored || 0} monitored hosts, ${stats?.scan_count || 0} scans completed, ${stats?.attacks_blocked || 0} attacks blocked.`);
    }
  };

  // Real model status from backend
  const activeModels = Object.entries(stats?.ai_models || {}).filter(([,v]) => v);
  const kaliToolCount = Object.values(stats?.kali_tools || {}).filter(Boolean).length;
  const alertList = Array.isArray(alerts) ? alerts : [];
  const assetList = Array.isArray(assets) ? assets : [];

  return (
    <div className="space-y-8 animate-in fade-in duration-700">
      
      {/* HUD Header */}
      <div className="flex justify-between items-start mb-10">
        <div>
          <h2 className="text-4xl font-black text-white mb-2 italic tracking-tighter">Mission Briefing</h2>
          <div className="flex items-center gap-4">
             <div className="flex items-center gap-2">
                <div className={`w-2 h-2 rounded-full animate-heartbeat ${backendOnline ? 'bg-cyber-lime shadow-[0_0_8px_#00f0c8]' : 'bg-alert-red'}`}></div>
                <span className="text-[10px] font-mono font-bold uppercase tracking-widest">{backendOnline ? 'Tactical Link: NOMINAL' : 'Tactical Link: OFFLINE'}</span>
             </div>
             <div className="h-4 w-[1px] bg-slate-800"></div>
             <div className="flex items-center gap-2 text-nexus-blue">
                <Radio className="w-3 h-3 animate-pulse" />
                <span className="text-[10px] font-mono font-bold uppercase tracking-widest">
                  Kali Tools: {kaliToolCount} Active
                </span>
             </div>
          </div>
        </div>
        <button 
          onClick={handleGenerateIntel}
          disabled={!backendOnline}
          className="px-8 py-4 bg-nexus-blue hover:bg-blue-700 text-white rounded-2xl font-black text-xs uppercase tracking-widest transition-all active:scale-95 shadow-lg shadow-nexus-blue/20 flex items-center gap-2 group disabled:opacity-50"
        >
          <BarChart3 className="w-4 h-4 group-hover:rotate-12 transition-transform" /> Generate Strategic Intel
        </button>
      </div>

      {/* Metrics Row — all from real stats */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-6">
        {[
          { label: 'Active Threats', value: stats?.threats_active || 0, icon: <AlertTriangle className="text-alert-red" />, color: 'text-alert-red', border: 'border-alert-red/30' },
          { label: 'Monitored Hosts', value: stats?.hosts_monitored || 0, icon: <Globe className="text-nexus-blue" />, color: 'text-nexus-blue', border: 'border-nexus-blue/30' },
          { label: 'Total Scans', value: stats?.scan_count || 0, icon: <CheckCircle className="text-cyber-lime" />, color: 'text-cyber-lime', border: 'border-cyber-lime/30' },
          { label: 'Attacks Blocked', value: stats?.attacks_blocked || 0, icon: <Shield className="text-orange-400" />, color: 'text-orange-400', border: 'border-orange-500/30' }
        ].map((m, i) => (
          <div key={i} className={`bg-panel/20 backdrop-blur-md border ${m.border} p-6 rounded-3xl relative overflow-hidden group shadow-2xl transition-all hover:translate-y-[-2px]`}>
            <div className="flex items-center justify-between mb-4">
              <span className="text-[10px] font-black text-slate-500 uppercase tracking-[0.2em]">{m.label}</span>
              <div className="p-2 bg-deep/50 rounded-xl border border-slate-800 group-hover:scale-110 transition-transform">{m.icon}</div>
            </div>
            <div className={`text-4xl font-black tracking-tighter ${m.color}`}>{m.value}</div>
          </div>
        ))}
      </div>

      {/* NEXUS Mission Center — persisted missions, live execution telemetry, tokens & reports */}
      <MissionCenterPanel call={call} backendOnline={backendOnline} wsConnected={wsConnected} onAsk={onAsk} />

      {evidenceError && (
        <div role="alert" className="rounded-2xl border border-alert-red/30 bg-alert-red/10 px-4 py-3 text-xs text-alert-red">
          SOC evidence unavailable: {evidenceError}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        
        {/* Tactical Feed — Real alerts from backend */}
        <div className="lg:col-span-8 bg-panel/30 border border-slate-800/50 rounded-3xl overflow-hidden flex flex-col shadow-2xl">
          <div className="p-5 border-b border-slate-800/50 flex justify-between items-center bg-slate-900/40">
            <h3 className="text-xs font-black text-white uppercase tracking-widest flex items-center gap-3">
              <Radio className="w-3.5 h-3.5 text-alert-red animate-pulse" />
              Alert Feed
            </h3>
            <span className="text-[9px] font-bold text-slate-500 uppercase tracking-widest font-mono">{alertList.length} Events</span>
          </div>
          <div className="flex-1 p-6 space-y-3 overflow-y-auto max-h-[600px] custom-scrollbar bg-black/20">
            {alertList.length === 0 && (
              <div className="py-20 flex flex-col items-center justify-center text-center">
                <Shield className="w-12 h-12 text-slate-800 mb-4" />
                <p className="text-sm text-text-dim italic uppercase tracking-[0.2em] opacity-40">No alerts in database</p>
              </div>
            )}
            {alertList.map((a, i) => (
              <div 
                key={i} 
                className="flex items-center gap-6 p-4 bg-deep/30 border border-slate-800/40 rounded-2xl hover:bg-slate-900/60 hover:border-nexus-blue/30 transition-all group cursor-pointer"
                onClick={() => onAsk && onAsk(`Analyze this alert: ${a.severity} — Source: ${a.source_ip} — "${a.description}". Provide forensics and response steps.`)}
              >
                <span className={`text-[10px] font-black px-3 py-1 rounded-lg border tracking-[0.1em] ${
                    a.severity === 'Critical' || a.severity === 'critical' ? 'bg-alert-red/10 text-alert-red border-alert-red/20' : 
                    a.severity === 'High' || a.severity === 'high' ? 'bg-orange-500/10 text-orange-500 border-orange-500/20' :
                    'bg-nexus-blue/10 text-nexus-blue border-nexus-blue/20'
                }`}>
                  {a.severity?.toUpperCase()}
                </span>
                <span className="text-[10px] font-mono text-slate-600 font-bold">{a.timestamp ? new Date(a.timestamp).toLocaleTimeString() : '--:--:--'}</span>
                <span className="text-[13px] text-white font-medium flex-1 group-hover:text-nexus-blue transition-colors">{a.description}</span>
                <span className="text-[11px] font-mono text-cyber-lime font-bold bg-ink/60 px-3 py-1 rounded-lg border border-slate-800/50">{a.source_ip}</span>
              </div>
            ))}
          </div>
        </div>

        {/* Right Sidebar — Real data panels */}
        <div className="lg:col-span-4 space-y-6">

           {/* AI Model Status — real from stats.ai_models */}
           <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-3xl overflow-hidden shadow-2xl">
             <div className="p-5 border-b border-slate-800/50 bg-slate-900/40 flex items-center justify-between">
                <h3 className="text-xs font-black text-white uppercase tracking-widest flex items-center gap-3">
                  <Brain className="w-3.5 h-3.5 text-purple-400" />
                  AI Engine Status
                </h3>
                <div className={`text-[10px] font-black ${activeModels.length > 0 ? 'text-cyber-lime animate-pulse' : 'text-slate-500'}`}>
                  {activeModels.length > 0 ? 'LINKED' : 'NO KEYS'}
                </div>
             </div>
             <div className="p-6 space-y-4">
                {activeModels.length === 0 ? (
                   <div className="p-5 bg-deep/50 border border-slate-800/50 rounded-2xl text-center">
                      <p className="text-[10px] text-slate-500 uppercase tracking-widest">No API keys configured. Use Settings to add keys.</p>
                   </div>
                ) : (
                   activeModels.map(([name]) => (
                      <div key={name} className="flex items-center justify-between p-3 bg-deep/50 border border-slate-800/50 rounded-xl">
                         <span className="text-[10px] font-black text-white uppercase tracking-widest">{name}</span>
                         <span className="text-[9px] font-black text-cyber-lime bg-cyber-lime/10 px-2 py-0.5 rounded border border-cyber-lime/30">ACTIVE</span>
                      </div>
                   ))
                )}

                {/* Kali tools real status */}
                <div className="p-5 bg-deep/50 border border-slate-800/50 rounded-2xl">
                   <h3 className="text-[10px] font-black text-slate-500 uppercase tracking-widest mb-4 flex items-center gap-2">
                      <Zap className="w-3 h-3 text-cyber-lime" /> Kali Toolchain
                   </h3>
                   <div className="grid grid-cols-2 gap-2">
                      {Object.entries(stats?.kali_tools || {}).map(([tool, available]) => (
                         <div key={tool} className="flex items-center justify-between p-2 bg-ink/40 rounded-lg border border-slate-800/50">
                            <span className="text-[9px] font-mono text-slate-400 uppercase">{tool}</span>
                            <div className={`w-2 h-2 rounded-full ${available ? 'bg-cyber-lime shadow-[0_0_4px_#00f0c8]' : 'bg-slate-700'}`}></div>
                         </div>
                      ))}
                   </div>
                </div>
             </div>
           </div>

           {/* Discovered Assets — from real scan results */}
           <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-3xl overflow-hidden shadow-2xl">
             <div className="p-5 border-b border-slate-800/50 bg-slate-900/40 flex items-center justify-between">
                <h3 className="text-xs font-black text-white uppercase tracking-widest flex items-center gap-3">
                  <Database className="w-3.5 h-3.5 text-nexus-blue" />
                  Discovered Assets
                </h3>
                <span className="text-[10px] font-mono text-slate-500">{assetList.length} hosts</span>
             </div>
             <div className="p-4 space-y-2 max-h-[250px] overflow-y-auto custom-scrollbar">
                {loadingAssets && <div className="text-center py-6 text-[10px] text-slate-500 animate-pulse uppercase tracking-widest">Loading...</div>}
                {!loadingAssets && assetsError && (
                   <div role="alert" className="text-center py-6 text-[10px] text-alert-red uppercase tracking-widest">Assets unavailable: {assetsError}</div>
                )}
                {!loadingAssets && !assetsError && assetList.length === 0 && (
                   <div className="text-center py-8">
                      <p className="text-[10px] text-slate-600 italic uppercase tracking-widest">No scanned hosts in database</p>
                   </div>
                )}
                {assetList.map((a, i) => (
                   <div key={i} className="flex items-center justify-between p-3 bg-ink/40 rounded-xl border border-slate-800/50 hover:border-nexus-blue/30 transition-all">
                      <div>
                         <span className="text-[10px] font-mono text-white block">{a.ip}</span>
                         <span className="text-[8px] text-slate-500 uppercase">{a.tool || 'scan'} • {a.status || 'discovered'}</span>
                      </div>
                      <span className="text-[9px] font-black text-nexus-blue bg-nexus-blue/10 px-2 py-0.5 rounded border border-nexus-blue/30">INDEXED</span>
                   </div>
                ))}
             </div>
           </div>

        </div>

      </div>
    </div>
  );
}
