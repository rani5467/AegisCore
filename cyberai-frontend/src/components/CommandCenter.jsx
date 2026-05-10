import React, { useState, useEffect, useRef } from 'react';
import { Activity, ShieldAlert, Zap, Globe, FileText, Database, Power, Cpu, Clock, Terminal, Sword, Target, Flag, Shield, Search, BookOpen, AlertCircle, Settings, Lock } from 'lucide-react';
import SecurityOverviewCard from './SecurityOverviewCard';
import AIChat from './AIChat';
import ApprovalModal from './ApprovalModal';
import SudoPasswordModal from './SudoPasswordModal';
import {
  LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, PieChart, Pie, Cell
} from 'recharts';

export default function CommandCenter({ 
  stats, alerts, backendOnline, clock, user, activeTab, setTab, onReport, openModal, call, config,
  approvalRequest, onApprove, onReject,
  sudoRequest, onSudoSubmit, onSudoCancel,
  children 
}) {
  const [wsConnected, setWsConnected] = useState(false);
  const [missionActive, setMissionActive] = useState(false);
  const [missionBusy, setMissionBusy] = useState(false);

  // No fake data - default to empty or real values from backend
  const threatData = [];
  const overallRisk = 0; 
  const gaugeData = [{ value: overallRisk }, { value: 100 - overallRisk }];

  // Discovered assets should come from real scans, default empty
  const [discoveredAssets, setDiscoveredAssets] = useState([]);

  useEffect(() => {
    if (backendOnline) {
      call('/api/blue/assets', 'GET').then(res => {
        if (res?.assets) setDiscoveredAssets(res.assets.slice(0, 3));
      }).catch(() => {});

      // Poll mission status
      const checkMission = () => {
         call('/api/ai/mission/status', 'GET').then(res => {
            if (res) setMissionActive(res.active);
         }).catch(() => {});
      };
      checkMission();
      const interval = setInterval(checkMission, 3000);
      return () => clearInterval(interval);
    }
  }, [backendOnline, call]);

  const stopMission = async () => {
    setMissionBusy(true);
    try {
      await call('/api/ai/stop', 'POST');
      setMissionActive(false);
      window.dispatchEvent(new CustomEvent('cyberai:ws', { 
        detail: { type: 'nexus_update', data: { event: 'status', data: { status: 'Mission Aborted by User' } } } 
      }));
    } catch (e) {
      alert("Failed to stop mission.");
    }
    setMissionBusy(false);
  };

  const NAVIGATION = [
    { section: 'MISSION CONTROL' },
    { id: 'soc', icon: <Globe className="w-4 h-4" />, label: 'Enterprise SOC' },
    { id: 'dashboard', icon: <FileText className="w-4 h-4" />, label: 'Mission Briefing' },
    { divider: true },
    { section: '🔴 OFFENSIVE OPS' },
    { id: 'recon', icon: <Cpu className="w-4 h-4 text-red-400" />, label: 'Agentic Recon' },
    { id: 'terminal', icon: <Terminal className="w-4 h-4 text-red-500" />, label: 'Kali Console' },
    { id: 'exploit', icon: <Sword className="w-4 h-4 text-red-500" />, label: 'Exploit DB' },
    { id: 'payload', icon: <Target className="w-4 h-4 text-red-400" />, label: 'Exploit Forge' },
    { id: 'ctf', icon: <Flag className="w-4 h-4 text-red-500" />, label: 'Capture Loot' },
    { divider: true },
    { section: '🔵 DEFENSIVE OPS' },
    { id: 'siem', icon: <Activity className="w-4 h-4 text-blue-400" />, label: 'Live SIEM' },
    { id: 'alerts', icon: <ShieldAlert className="w-4 h-4 text-orange-400" />, label: 'Tactical Alerts' },
    { id: 'defense', icon: <Shield className="w-4 h-4 text-blue-500" />, label: 'Active Defense' },
    { id: 'ir', icon: <Zap className="w-4 h-4 text-cyan-400" />, label: 'Incident Response' },
    { id: 'rules', icon: <Shield className="w-4 h-4 text-blue-400" />, label: 'Sovereignty' },
    { divider: true },
    { section: '🧠 AI INTELLIGENCE' },
    { id: 'learning', icon: <BookOpen className="w-4 h-4 text-purple-400" />, label: 'Agent Memory' },
    { id: 'threat', icon: <Search className="w-4 h-4 text-purple-400" />, label: 'Threat Intel' },
    { id: 'network', icon: <Globe className="w-4 h-4 text-purple-400" />, label: 'Network Map' },
    { id: 'forensic', icon: <Database className="w-4 h-4 text-purple-400" />, label: 'Forensic Lab' },
    { id: 'report', icon: <FileText className="w-4 h-4 text-purple-400" />, label: 'Generate Intel', action: 'report' },
  ];

  // Baseline risk data for the mini chart (shows system heartbeat even when idle)
  const baselineRisk = [
    { t: '00', risk: 12 }, { t: '01', risk: 15 }, { t: '02', risk: 8 },
    { t: '03', risk: 22 }, { t: '04', risk: 18 }, { t: '05', risk: 14 },
    { t: '06', risk: 25 }, { t: '07', risk: 20 }, { t: '08', risk: 16 },
    { t: '09', risk: 30 }, { t: '10', risk: 24 }, { t: '11', risk: 19 },
  ];
  const riskChartData = threatData.length > 0 ? threatData : baselineRisk;

  // Compute real risk score from actual backend data
  const realRisk = Math.min(100, Math.round(
    ((stats.threats_active || 0) * 15) + ((stats.alerts_count || 0) * 3)
  ));
  const realGaugeData = [{ value: realRisk }, { value: 100 - realRisk }];

  const renderDefaultSocContent = () => (
    <>
      <div className="flex justify-between items-start mb-10">
        <div>
          <h2 className="text-3xl font-bold text-white mb-2">Enterprise SOC</h2>
          <div className="flex items-center gap-4">
            <div className={`px-3 py-1 bg-panel border ${backendOnline ? 'border-cyber-lime/30' : 'border-alert-red/30'} rounded-full flex items-center text-xs font-mono ${backendOnline ? 'text-cyber-lime' : 'text-alert-red'}`}>
              <span className="relative flex h-2 w-2 mr-2">
                {backendOnline && <span className="animate-ping absolute inline-flex h-full w-full rounded-full opacity-75 bg-cyber-lime"></span>}
                <span className={`relative inline-flex rounded-full h-2 w-2 ${backendOnline ? 'bg-cyber-lime' : 'bg-alert-red'}`}></span>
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

        <button 
          className="group relative px-8 py-4 bg-alert-red hover:bg-red-700 text-white font-black rounded-xl shadow-[0_0_20px_rgba(239,68,68,0.4)] transition-all active:scale-95 flex flex-col items-center"
          onClick={async () => {
            if (confirm("⚠️ ATTENTION: This will DROP ALL incoming network traffic via iptables. Only localhost and established connections will be allowed. Proceed?")) {
              try {
                const res = await call('/api/blue/emergency-lockdown', 'POST');
                alert(res?.message || 'Lockdown activated.');
              } catch (e) {
                alert('Lockdown failed: ' + (e.message || 'Backend error'));
              }
            }
          }}
        >
          <Power className="w-6 h-6 mb-1" />
          <span className="text-xs uppercase tracking-tighter">Emergency Kill Switch</span>
          <div className="absolute inset-0 rounded-xl border-2 border-white/20 animate-pulse pointer-events-none"></div>
        </button>
      </div>

      <div className="grid grid-cols-4 gap-6 mb-8">
        <div className="col-span-1 bg-slate-900/80 border border-border rounded-2xl p-6 flex flex-col items-center justify-center relative overflow-hidden">
           <div className="absolute top-0 left-0 w-full h-1 bg-gradient-to-r from-cyber-lime via-yellow-500 to-alert-red"></div>
           <h4 className="text-xs font-bold text-text-dim uppercase tracking-widest mb-4">Network Risk Score</h4>
           <div className="relative w-32 h-32">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={realGaugeData} cx="50%" cy="50%" innerRadius={45} outerRadius={55} startAngle={180} endAngle={0} dataKey="value" stroke="none">
                    <Cell fill={realRisk > 70 ? '#ef4444' : realRisk > 40 ? '#f59e0b' : '#84cc16'} />
                    <Cell fill="#1e293b" />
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
              {Object.entries(stats.ai_models || {}).filter(([,v]) => v).map(([k]) => (
                 <div key={k} className="text-[10px] font-mono text-cyber-lime bg-cyber-lime/10 px-3 py-1 rounded inline-block border border-cyber-lime/30 ml-2 uppercase">
                    {k}: Linked
                 </div>
              ))}
              {Object.entries(stats.ai_models || {}).filter(([,v]) => v).length === 0 && (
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
              onClick={() => setTab('recon')}
              className="mt-6 px-6 py-3 bg-nexus-blue/10 hover:bg-nexus-blue text-nexus-blue hover:text-white border border-nexus-blue/30 rounded-xl text-[10px] font-black uppercase tracking-widest transition-all"
           >
              Launch Reconnaissance
           </button>
        </div>
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-2 2xl:grid-cols-3 gap-6">
          {discoveredAssets.map((asset) => (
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

  return (
    <div className="flex h-screen bg-ink text-text-main overflow-hidden font-sans">
      
      {/* COLUMN 1: LEFT SIDEBAR */}
      <div className="w-64 bg-deep border-r border-slate-800/50 flex flex-col z-20 shadow-2xl overflow-hidden">
        <div className="p-6 border-b border-slate-800/50">
          <h1 className="text-2xl font-black tracking-tighter text-white flex items-center gap-2 italic">
            <ShieldAlert className="text-cyber-lime w-6 h-6" />
            HEX<span className="text-nexus-blue">STRIKE</span>
          </h1>
          <div className="mt-3 flex flex-col gap-1">
             <div className="flex items-center gap-2">
                <div className={`w-1.5 h-1.5 rounded-full animate-pulse ${
                   config.hexstrikeMode === 'gemini' ? 'bg-nexus-blue' : 
                   config.hexstrikeMode === 'deepseek' ? 'bg-cyber-lime' : 
                   'bg-purple-400'
                }`}></div>
                <span className="text-[8px] font-black text-white uppercase tracking-widest">Neural Link: Active</span>
             </div>
             <div className={`text-[7px] uppercase font-bold tracking-widest px-2 py-0.5 bg-ink/50 border rounded truncate ${
                config.hexstrikeMode === 'gemini' ? 'text-nexus-blue border-nexus-blue/30' : 
                config.hexstrikeMode === 'deepseek' ? 'text-cyber-lime border-cyber-lime/30' : 
                'text-purple-400 border-purple-400/30'
             }`}>
                {config.geminiModel || (config.hexstrikeMode === 'deepseek' ? 'deepseek/deepseek-chat' : 'Auto-Negotiating...')}
             </div>
          </div>
        </div>
        
        <nav className="flex-1 p-4 space-y-1 overflow-y-auto custom-scrollbar">
          {NAVIGATION.map((item, idx) => {
            if (item.divider) return <div key={idx} className="h-[1px] bg-slate-800 my-3 mx-2" />;
            if (item.section) return <div key={idx} className="text-[10px] text-slate-500 font-bold uppercase tracking-widest mt-4 mb-2 px-4">{item.section}</div>;
            
            const isSelected = activeTab === item.id;
            return (
              <button 
                key={item.id}
                onClick={() => item.action === 'report' ? onReport() : setTab(item.id)}
                className={`w-full flex items-center gap-3 px-4 py-2 rounded-md transition-all text-sm font-medium ${
                  isSelected 
                    ? 'bg-nexus-blue/10 text-white border-l-2 border-nexus-blue' 
                    : 'text-text-dim hover:text-white hover:bg-panel/50'
                }`}
              >
                {item.icon}
                {item.label}
                {item.id === 'alerts' && stats.alerts_count > 0 && (
                   <span className="ml-auto bg-alert-red/20 text-alert-red text-[10px] px-1.5 py-0.5 rounded border border-alert-red/30">
                      {stats.alerts_count}
                   </span>
                )}
              </button>
            );
          })}
        </nav>

        {/* Mini Threat Trend */}
        <div className="p-4 border-t border-slate-800/50 bg-ink/30">
          <h3 className="text-[10px] font-bold text-text-dim uppercase mb-3 flex items-center gap-2 tracking-widest">
            <Activity className="w-3 h-3" /> Real-time Risk
          </h3>
          <div className="h-20 rounded-lg overflow-hidden">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={riskChartData}>
                <Line type="monotone" dataKey="risk" stroke="#ef4444" strokeWidth={2} dot={false} />
              </LineChart>
            </ResponsiveContainer>
          </div>
          <div className="flex justify-between items-center mt-3">
             <span className="text-[8px] font-bold text-slate-600 uppercase tracking-widest">Baseline Monitor</span>
             <span className="text-[8px] font-black text-cyber-lime uppercase tracking-widest animate-pulse">Nominal</span>
          </div>
        </div>
      </div>

      {/* COLUMN 2: MAIN CONTENT */}
      <div className="flex-1 flex flex-col relative overflow-hidden bg-[#010409]">
        {/* TOP HUD BAR */}
        <div className="h-14 border-b border-slate-800/50 bg-deep/80 backdrop-blur-md flex items-center justify-between px-8 z-30 shrink-0">
          <div className="flex items-center gap-6">
            {/* Quick Model Switcher */}
            <div className="flex items-center bg-ink/80 border border-slate-700/50 rounded-lg p-0.5 shadow-inner">
               {[
                 { id: 'gemini', icon: <Cpu className="w-3 h-3" />, label: 'GEM' },
                 { id: 'deepseek', icon: <Zap className="w-3 h-3" />, label: 'DSK' },
                 { id: 'cloud', icon: <Globe className="w-3 h-3" />, label: 'OR' },
                 { id: 'local', icon: <Shield className="w-3 h-3" />, label: 'LOC' }
               ].map(m => (
                 <button
                   key={m.id}
                   onClick={async () => {
                      const newCfg = { ...config, hexstrikeMode: m.id };
                      if (m.id === 'gemini') newCfg.geminiModel = 'gemini-3.1-pro-preview';
                      if (m.id === 'deepseek') newCfg.geminiModel = 'deepseek/deepseek-chat';
                      if (m.id === 'cloud') newCfg.geminiModel = 'openrouter/auto';
                      if (m.id === 'local') newCfg.geminiModel = 'ollama/gemma:2b';
                      
                      await call('/api/config/update', 'POST', newCfg);
                      localStorage.setItem('cyberai_cfg', JSON.stringify(newCfg));
                      window.location.reload(); 
                   }}
                   className={`flex items-center gap-1 px-2.5 py-1.5 rounded transition-all text-[9px] font-black tracking-tighter ${config.hexstrikeMode === m.id ? 'bg-purple-600 text-white shadow-md' : 'text-slate-500 hover:text-slate-300'}`}
                   title={`Quick Switch to ${m.id.toUpperCase()}`}
                 >
                   {m.icon}
                   {m.label}
                 </button>
               ))}
            </div>

            <div className="flex items-center gap-2">
              <div className={`w-2 h-2 rounded-full animate-pulse ${backendOnline ? 'bg-cyber-lime shadow-[0_0_8px_#84cc16]' : 'bg-alert-red'}`}></div>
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
            <div className="h-4 w-[1px] bg-slate-800"></div>
            <div className="flex items-center gap-2 text-nexus-blue">
               <Cpu className="w-3 h-3" />
               <span className="text-[10px] font-mono font-bold uppercase tracking-widest">Neural Link: Stable</span>
            </div>
          </div>

          <div className="flex items-center gap-6">
            <div className="text-xl font-mono font-bold text-white tracking-tighter bg-ink px-3 py-1 rounded border border-slate-800">
              {clock}
            </div>
            <button 
              onClick={openModal}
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

        {/* Background Grid */}
        <div className="absolute inset-0 opacity-[0.05] pointer-events-none" style={{ backgroundImage: 'radial-gradient(#84cc16 1px, transparent 1px)', backgroundSize: '32px 32px' }}></div>
        
        <div className="flex-1 overflow-y-auto p-8 relative z-10 custom-scrollbar">
           {/* Unified view logic: if children exists (legacy but modernized), show it. If activeTab is soc, show topology. */}
           {activeTab === 'soc' ? renderDefaultSocContent() : children}
        </div>
      </div>

      {/* COLUMN 3: AI BRAIN PANEL (ENLARGED) */}
      <div className="w-[30%] bg-deep border-l border-border flex flex-col z-10 overflow-hidden shadow-2xl">
        <div className="p-4 border-b border-border flex justify-between items-center bg-slate-900/80 shrink-0">
          <h3 className="font-bold flex items-center gap-2 text-xs uppercase tracking-wider text-text-main">
            <Zap className="w-4 h-4 text-orange-500 animate-pulse" />
            Neural Brain: HexStrike
          </h3>
          <div className="flex items-center gap-2">
             {missionActive && (
               <button 
                 onClick={stopMission} 
                 disabled={missionBusy}
                 className="px-2 py-1 bg-alert-red/20 hover:bg-alert-red/40 text-alert-red border border-alert-red/40 rounded text-[9px] font-black uppercase tracking-widest transition-all shadow-[0_0_10px_rgba(239,68,68,0.2)] disabled:opacity-50 flex items-center gap-1"
               >
                 <Power className="w-3 h-3" />
                 {missionBusy ? 'Stopping...' : 'Stop Mission'}
               </button>
             )}
             <span className={`text-[10px] px-2 py-0.5 rounded font-mono font-bold ${backendOnline ? 'bg-cyber-lime/10 text-cyber-lime border border-cyber-lime/30' : 'bg-alert-red/10 text-alert-red border border-alert-red/30'}`}>
               {backendOnline ? 'LIVE AGENT' : 'AGENT OFFLINE'}
             </span>
          </div>
        </div>
        
        <div className="flex-1 overflow-hidden">
           {/* Real AI Chat integrated into the Column 3 Sidebar */}
           <AIChat call={call} model={config?.model} config={config} backendOnline={backendOnline} />
        </div>
      </div>

      <ApprovalModal 
        open={!!approvalRequest}
        request={approvalRequest}
        onApprove={onApprove}
        onReject={onReject}
      />

      <SudoPasswordModal
        open={!!sudoRequest}
        request={sudoRequest}
        onSubmit={onSudoSubmit}
        onCancel={onSudoCancel}
      />

    </div>
  );
}
