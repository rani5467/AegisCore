import React from 'react';
import { Globe, ShieldAlert, Power, FileText, Activity, BarChart3 } from 'lucide-react';
import SecurityOverviewCard from './SecurityOverviewCard';
import { PieChart, Pie, Cell, ResponsiveContainer } from 'recharts';

interface DefaultSocContentProps {
  stats: Record<string, any>;
  backendOnline: boolean;
  discoveredAssets: any[];
  onSetTab: (tab: string) => void;
  onEmergencyLockdown: () => void;
}

export default function DefaultSocContent({ stats, backendOnline, discoveredAssets, onSetTab, onEmergencyLockdown }: DefaultSocContentProps) {
  const realRisk = Math.min(100, Math.round(
    ((stats.threats_active || 0) * 15) + ((stats.alerts_count || 0) * 3)
  ));
  const gaugeData = [{ value: realRisk }, { value: 100 - realRisk }];

  return (
    <>
      <div className="flex justify-between items-start mb-10">
        <div>
          <h2 className="text-3xl font-bold text-white mb-2">Enterprise SOC</h2>
          <div className="flex items-center gap-4">
            <div className={`px-3 py-1 bg-panel border ${backendOnline ? 'border-cyber-lime/30' : 'border-alert-red/30'} rounded-full flex items-center text-xs font-mono ${backendOnline ? 'text-cyber-lime' : 'text-alert-red'}`}>
              <span className="relative flex h-2 w-2 mr-2">
                {backendOnline && <span className="animate-ping absolute inline-flex h-full w-full rounded-full opacity-75 bg-cyber-lime" />}
                <span className={`relative inline-flex rounded-full h-2 w-2 ${backendOnline ? 'bg-cyber-lime' : 'bg-alert-red'}`} />
              </span>
              {backendOnline ? 'BACKEND CONNECTED' : 'BACKEND OFFLINE'}
            </div>
            <div className="text-sm text-text-dim">
              Kali Tools: <span className={`font-bold ${Object.values(stats.kali_tools || {}).some(Boolean) ? 'text-cyber-lime' : 'text-slate-500'}`}>
                {Object.values(stats.kali_tools || {}).filter(Boolean).length} ACTIVE
              </span>
            </div>
          </div>
        </div>

        <div className="flex items-center gap-3">
          <button
            onClick={() => onSetTab('soc-dashboard')}
            className="px-6 py-4 bg-nexus-blue/10 hover:bg-nexus-blue text-nexus-blue hover:text-white border border-nexus-blue/30 rounded-xl text-[10px] font-black uppercase tracking-widest transition-all flex flex-col items-center"
          >
            <BarChart3 className="w-5 h-5 mb-1" />
            <span>SOC Dashboard</span>
          </button>
          <button
            className="group relative px-8 py-4 bg-alert-red hover:bg-red-700 text-white font-black rounded-xl shadow-[0_0_20px_rgba(255,34,85,0.4)] transition-all active:scale-95 flex flex-col items-center"
            onClick={onEmergencyLockdown}
          >
            <Power className="w-6 h-6 mb-1" />
            <span className="text-xs uppercase tracking-tighter">Emergency Kill Switch</span>
            <div className="absolute inset-0 rounded-xl border-2 border-white/20 animate-pulse pointer-events-none" />
          </button>
        </div>
      </div>

      <div className="grid grid-cols-4 gap-6 mb-8">
        <div className="col-span-1 bg-slate-900/80 border border-border rounded-2xl p-6 flex flex-col items-center justify-center relative overflow-hidden">
          <div className="absolute top-0 left-0 w-full h-1 bg-gradient-to-r from-cyan-400 via-yellow-500 to-alert-red" />
          <h4 className="text-xs font-bold text-text-dim uppercase tracking-widest mb-4">Network Risk Score</h4>
          <div className="relative w-32 h-32">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={gaugeData} cx="50%" cy="50%" innerRadius={45} outerRadius={55} startAngle={180} endAngle={0} dataKey="value" stroke="none">
                  <Cell fill={realRisk > 70 ? '#ff2255' : realRisk > 40 ? '#f0b429' : '#00f0c8'} />
                  <Cell fill="#0d1b2a" />
                </Pie>
              </PieChart>
            </ResponsiveContainer>
            <div className="absolute inset-0 flex flex-col items-center justify-center pt-8">
              <span className="text-2xl font-black text-white">{realRisk}%</span>
              <span className="text-[10px] text-text-dim uppercase">Threat Level</span>
            </div>
          </div>
        </div>

        <div className="col-span-3 bg-panel/30 border border-border rounded-2xl p-6 flex items-center justify-between">
          <div className="flex gap-12">
            <div>
              <span className="text-xs text-text-dim font-bold uppercase block mb-1">Monitored Hosts</span>
              <span className="text-3xl font-black text-white">{stats.hosts_monitored || 0}</span>
            </div>
            <div>
              <span className="text-xs text-text-dim font-bold uppercase block mb-1">Active Threats</span>
              <span className="text-3xl font-black text-alert-red">{stats.threats_active || 0}</span>
            </div>
            <div>
              <span className="text-xs text-text-dim font-bold uppercase block mb-1">Blocked IPs</span>
              <span className="text-3xl font-black text-nexus-blue">{stats.attacks_blocked || 0}</span>
            </div>
            <div>
              <span className="text-xs text-text-dim font-bold uppercase block mb-1">Scans Run</span>
              <span className="text-3xl font-black text-purple-400">{stats.scan_count || 0}</span>
            </div>
          </div>
          <div className="text-right space-y-2">
            {Object.entries(stats.ai_models || {}).filter(([, v]) => v).map(([k]) => (
              <div key={k} className="text-[10px] font-mono text-cyber-lime bg-cyber-lime/10 px-3 py-1 rounded inline-block border border-cyber-lime/30 ml-2 uppercase">
                {k}: Linked
              </div>
            ))}
            {Object.entries(stats.ai_models || {}).filter(([, v]) => v).length === 0 && (
              <div className="text-[10px] font-mono text-slate-500 bg-slate-900 px-3 py-1 rounded inline-block border border-slate-800">
                No API Keys Configured
              </div>
            )}
          </div>
        </div>
      </div>

      {(stats.scan_count || 0) === 0 && (stats.hosts_monitored || 0) === 0 ? (
        <div className="border-2 border-dashed border-slate-800/50 rounded-2xl p-16 flex flex-col items-center justify-center text-center">
          <Globe className="w-16 h-16 text-slate-800 mb-6" />
          <h3 className="text-lg font-black text-slate-500 uppercase tracking-widest mb-2">No Asset Data Available</h3>
          <p className="text-[11px] text-slate-600 max-w-md leading-relaxed">
            Run an autonomous scan or use the Kali Console to discover network assets. Real results will populate this topology view.
          </p>
          <button
            onClick={() => onSetTab('recon')}
            className="mt-6 px-6 py-3 bg-nexus-blue/10 hover:bg-nexus-blue text-nexus-blue hover:text-white border border-nexus-blue/30 rounded-xl text-[10px] font-black uppercase tracking-widest transition-all"
          >
            Launch Reconnaissance
          </button>
        </div>
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-2 2xl:grid-cols-3 gap-6">
          {discoveredAssets.map((asset: any) => (
            <SecurityOverviewCard
              key={asset.id}
              ip={asset.ip}
              deviceName={asset.name}
              os={asset.os}
              healthStatus={asset.health}
              riskLevel={asset.risk}
            />
          ))}
        </div>
      )}
    </>
  );
}
