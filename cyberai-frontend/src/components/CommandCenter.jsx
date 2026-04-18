import React, { useState, useEffect, useRef } from 'react';
import { Activity, ShieldAlert, Zap, Globe, FileText, Database, Power, Cpu, Clock, Terminal, Sword, Target, Flag, Shield, Search, BookOpen, AlertCircle, Settings } from 'lucide-react';
import SecurityOverviewCard from './SecurityOverviewCard';
import AIChat from './AIChat';
import {
  LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, PieChart, Pie, Cell
} from 'recharts';

export default function CommandCenter({ 
  stats, alerts, backendOnline, clock, user, activeTab, setTab, onReport, openModal, call, config, children 
}) {
  const [wsConnected, setWsConnected] = useState(false);

  // Mock Threat Trend Data for Recharts
  const threatData = [
    { time: '10:00', risk: 20 },
    { time: '10:15', risk: 35 },
    { time: '10:30', risk: 80 },
    { time: '10:45', risk: 45 },
    { time: '11:00', risk: 10 }
  ];

  const overallRisk = 65; 
  const gaugeData = [{ value: overallRisk }, { value: 100 - overallRisk }];

  // Dummy Assets for the default 'soc' view
  const discoveredAssets = [
    { id: 1, ip: '10.0.0.5', name: 'HR-DB-SERVER', os: 'Linux', health: 'Compromised', risk: 'Critical' },
    { id: 2, ip: '10.0.0.12', name: 'CORP-DC-01', os: 'Windows Server', health: 'Secure', risk: 'Low' },
    { id: 3, ip: '10.0.0.45', name: 'DEV-WKSTN-9', os: 'Windows 11', health: 'Warning', risk: 'High' }
  ];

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
    { id: 'report', icon: <FileText className="w-4 h-4 text-slate-400" />, label: 'Generate Intel', action: 'report' },
  ];

  const renderDefaultSocContent = () => (
    <>
      <div className="flex justify-between items-start mb-10">
        <div>
          <h2 className="text-3xl font-bold text-white mb-2">Live Asset Topology</h2>
          <div className="flex items-center gap-4">
            <div className="px-3 py-1 bg-panel border border-border rounded-full flex items-center text-xs font-mono text-nexus-blue">
              <span className="relative flex h-2 w-2 mr-2">
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-nexus-blue opacity-75"></span>
                <span className="relative inline-flex rounded-full h-2 w-2 bg-nexus-blue"></span>
              </span>
              SCANNING 10.0.0.0/24
            </div>
            <div className="text-sm text-text-dim">
              Status: <span className="text-cyber-lime font-bold">SOVEREIGN CONTROL ACTIVE</span>
            </div>
          </div>
        </div>

        <button 
          className="group relative px-8 py-4 bg-alert-red hover:bg-red-700 text-white font-black rounded-xl shadow-[0_0_20px_rgba(239,68,68,0.4)] transition-all active:scale-95 flex flex-col items-center"
          onClick={() => confirm("⚠️ ATTENTION: This will trigger a complete network isolation. Proceed?")}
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
                  <Pie
                    data={gaugeData}
                    cx="50%" cy="50%"
                    innerRadius={45} outerRadius={55}
                    startAngle={180} endAngle={0}
                    dataKey="value" stroke="none"
                  >
                    <Cell fill={overallRisk > 70 ? '#ef4444' : overallRisk > 40 ? '#f59e0b' : '#84cc16'} />
                    <Cell fill="#1e293b" />
                  </Pie>
                </PieChart>
              </ResponsiveContainer>
              <div className="absolute inset-0 flex flex-col items-center justify-center pt-8">
                 <span className="text-2xl font-black text-white">{overallRisk}%</span>
                 <span className="text-[10px] text-text-dim uppercase">Threat Level</span>
              </div>
           </div>
        </div>
        
        <div className="col-span-3 bg-panel/30 border border-border rounded-2xl p-6 flex items-center justify-between">
           <div className="flex gap-12">
              <div>
                <span className="text-xs text-text-dim font-bold uppercase block mb-1">Total Assets</span>
                <span className="text-3xl font-black text-white">42</span>
              </div>
              <div>
                <span className="text-xs text-text-dim font-bold uppercase block mb-1">Policy Violations</span>
                <span className="text-3xl font-black text-alert-red">03</span>
              </div>
              <div>
                <span className="text-xs text-text-dim font-bold uppercase block mb-1">Blocked IPs</span>
                <span className="text-3xl font-black text-nexus-blue">{stats.attacks_blocked || 127}</span>
              </div>
           </div>
           <div className="text-right">
              <div className="text-xs font-mono text-cyber-lime bg-cyber-lime/10 px-3 py-1 rounded inline-block border border-cyber-lime/30">
                 Ollama E4B Core: Ready
              </div>
           </div>
        </div>
      </div>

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
    </>
  );

  return (
    <div className="flex h-screen bg-ink text-text-main overflow-hidden font-sans">
      
      {/* COLUMN 1: LEFT SIDEBAR */}
      <div className="w-64 bg-deep border-r border-slate-800/50 flex flex-col z-20 shadow-2xl overflow-hidden">
        <div className="p-6 border-b border-slate-800/50">
          <h1 className="text-2xl font-black tracking-tighter text-white flex items-center gap-2 italic">
            <ShieldAlert className="text-cyber-lime w-6 h-6" />
            CYBER<span className="text-nexus-blue">AI</span>
          </h1>
          <p className="text-[10px] text-text-dim mt-1 uppercase tracking-[0.3em] font-bold">Enterprise SOC v4.0</p>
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
              <LineChart data={threatData}>
                <Line type="monotone" dataKey="risk" stroke="#ef4444" strokeWidth={2} dot={false} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* COLUMN 2: MAIN CONTENT */}
      <div className="flex-1 flex flex-col relative overflow-hidden bg-[#010409]">
        {/* TOP HUD BAR */}
        <div className="h-14 border-b border-slate-800/50 bg-deep/80 backdrop-blur-md flex items-center justify-between px-8 z-30 shrink-0">
          <div className="flex items-center gap-6">
            <div className="flex items-center gap-2">
              <div className={`w-2 h-2 rounded-full animate-pulse ${backendOnline ? 'bg-cyber-lime shadow-[0_0_8px_#84cc16]' : 'bg-alert-red'}`}></div>
              <span className="text-[10px] font-mono font-bold uppercase tracking-widest">{backendOnline ? 'SYSTEM ONLINE' : 'SYSTEM OFFLINE'}</span>
            </div>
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

      {/* COLUMN 3: AI BRAIN PANEL */}
      <div className="w-96 bg-deep border-l border-border flex flex-col z-10 overflow-hidden shadow-2xl">
        <div className="p-4 border-b border-border flex justify-between items-center bg-slate-900/80 shrink-0">
          <h3 className="font-bold flex items-center gap-2 text-xs uppercase tracking-wider text-text-main">
            <Zap className="w-4 h-4 text-orange-500 animate-pulse" />
            Neural Brain: Gemma 4
          </h3>
          <span className={`text-[10px] px-2 py-0.5 rounded font-mono font-bold ${backendOnline ? 'bg-cyber-lime/10 text-cyber-lime border border-cyber-lime/30' : 'bg-alert-red/10 text-alert-red border border-alert-red/30'}`}>
            {backendOnline ? 'LIVE AGENT' : 'AGENT OFFLINE'}
          </span>
        </div>
        
        <div className="flex-1 overflow-hidden">
           {/* Real AI Chat integrated into the Column 3 Sidebar */}
           <AIChat call={call} model={config?.model} config={config} backendOnline={backendOnline} />
        </div>
      </div>

    </div>
  );
}
