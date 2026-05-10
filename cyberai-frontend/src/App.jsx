import React, { useState, useEffect, useCallback } from 'react';
import './App.css';
import { useApi } from './hooks/useApi';
import AIChat from './components/AIChat';
import Terminal from './components/Terminal';
import Recon from './components/Recon';
import Siem from './components/Siem';
import ExploitDB from './components/ExploitDB';
import ThreatIntel from './components/ThreatIntel';
import AILearning from './components/AILearning';
import ConfigModal from './components/ConfigModal';
import AlertsView from './components/AlertsView';
import WebAttacks from './components/WebAttacks';
import RulesEngine from './components/RulesEngine';
import NetworkMap from './components/NetworkMap';
import PayloadGen from './components/PayloadGen';
import CTFHub from './components/CTFHub';
import DefenseActive from './components/DefenseActive';
import Forensic from './components/Forensic';
import IncidentResponse from './components/IncidentResponse';
import CommandCenter from './components/CommandCenter';
import Dashboard from './components/Dashboard';
import ApprovalModal from './components/ApprovalModal';
import SudoPasswordModal from './components/SudoPasswordModal';
import ReportModal from './components/ReportModal';
import { getDashboardStats, getAlerts, generateReport } from './services/api';

/* ═══════════════════════════════════════════════════════
   KALI TOOLS
   ═══════════════════════════════════════════════════════ */
const KALI_TOOLS = ['nmap', 'msf', 'nikto', 'sqlmap', 'ffuf', 'exploitdb', 'hashcat', 'john'];

/* ═══════════════════════════════════════════════════════
   SIDEBAR ITEMS — ELITE MISSION CONFIG
   ═══════════════════════════════════════════ */
const SIDEBAR = [
  { section: 'MISSION CONTROL' },
  { id: 'soc', icon: '🛡️', label: 'Command Center', pro: true },
  { id: 'dashboard', icon: '📊', label: 'Briefing' },
  { id: 'siem', icon: '📡', label: 'Monitor Live' },
  { id: 'alerts', icon: '🚨', label: 'Tactical Alerts' },
  { id: 'network', icon: '🌐', label: 'Target Map' },
  { divider: true },
  { section: '🔴 OFFENSIVE OPS (PRO)' },
  { id: 'recon', icon: '🧠', label: 'AGENTIC MISSION', red: true, pro: true },
  { id: 'terminal', icon: '⚔️', label: 'Kali Console', red: true },
  { id: 'exploit', icon: '💥', label: 'Exploit DB', red: true },
  { id: 'payload', icon: '🎯', label: 'Exploit Forge', red: true },
  { id: 'web', icon: '🌐', label: 'Web Fuzzing', red: true },
  { id: 'ctf', icon: '🚩', label: 'CTF HUB', red: true, pro: true },
  { divider: true },
  { section: '🔵 DEFENSIVE OPS' },
  { id: 'defense', icon: '🛡️', label: 'Active Defense' },
  { id: 'threat', icon: '🕵️', label: 'Threat Intel' },
  { id: 'ir', icon: '⚡', label: 'Incident Response' },
  { id: 'rules', icon: '⚖️', label: 'Policy Engine' },
  { divider: true },
  { section: '🧠 AI ASSET' },
  { id: 'learning', icon: '📚', label: 'Mission Recap' },
  { id: 'report', icon: '📄', label: 'Final Report', action: 'report' },
];

/* ═══════════════════════════════════════════════════════
   HEADER
   ═══════════════════════════════════════════════════════ */
function Header({ model, setModel, team, setTeam, clock, openModal, user, backendOnline, kaliTools }) {
  return (
    <header className="soc-header">
      <a className="logo" href="#">
        <div className="logo-mark">
          <svg viewBox="0 0 30 30" fill="none">
            <polygon points="15,2 28,25 2,25" stroke="#00f0c8" strokeWidth="1.5" fill="none" />
            <circle cx="15" cy="18" r="4" fill="#00f0c8" opacity=".8" />
            <line x1="15" y1="6" x2="15" y2="14" stroke="#ff2255" strokeWidth="1.5" />
          </svg>
        </div>
        <div>
          <div className="logo-text"><span className="r">HEX</span><span className="b">STRIKE</span></div>
          <div className="logo-sub">TACTICAL INTELLIGENCE</div>
        </div>
      </a>

      <div className="h-pills">
        <div className="pill"><div className={`pdot ${backendOnline ? 'green' : 'red'}`} />{backendOnline ? 'BACKEND: LIVE' : 'BACKEND: OFF'}</div>
        <div className="pill" style={{ borderColor: 'var(--purple)' }}>
            <div className={`pdot ${backendOnline ? 'pro' : 'red'}`} />
            {backendOnline ? 'KALI MCP: BRIDGE ACTIVE' : 'KALI MCP: DISCONNECTED'}
        </div>
        {user && <div className="pill"><div className="pdot cyan" />{user.username}</div>}
      </div>

      <div className="h-models">
        <div className="mchip local_gemma on">
          🟢 GEMMA 4 PRO
        </div>
      </div>

      <div className="h-right">
        <div className="team-sw">
          <button className={`tsw red ${team === 'red' ? 'on' : ''}`} onClick={() => setTeam('red')}>🔴 RED</button>
          <button className={`tsw blue ${team === 'blue' ? 'on' : ''}`} onClick={() => setTeam('blue')}>🔵 BLUE</button>
        </div>
        <div className="hclock">{clock}</div>
        <button className="btn ghost" onClick={openModal}>⚙️ API</button>
      </div>
    </header>
  );
}

/* ═══════════════════════════════════════════════════════
   SIDEBAR COMPONENT
   ═══════════════════════════════════════════════════════ */
function Sidebar({ activeTab, setTab, onReport, backendOnline, kaliTools, stats }) {
  return (
    <nav className="sidebar">
      {SIDEBAR.map((item, idx) => {
        if (item.divider) return <div key={idx} className="ndiv" />;
        if (item.section) return <div key={idx} className="ns">{item.section}</div>;
        return (
          <div
            key={item.id}
            className={`ni ${activeTab === item.id ? 'on' : ''} ${item.red ? 'ri' : ''}`}
            data-pro={item.pro ? 'true' : 'false'}
            onClick={() => item.action === 'report' ? (onReport && onReport()) : setTab(item.id)}
          >
            <span className="ic">{item.icon}</span>
            {item.label}
            {item.id === 'alerts' && stats.alerts_count > 0 && (
              <span className="nbadge red">{stats.alerts_count}</span>
            )}
          </div>
        );
      })}

      {/* Kali Tools Status */}
      <div className="kbox">
        <div className="kt">⚡ KALI TOOLS STATUS</div>
        <div className="kg">
          {KALI_TOOLS.map(t => (
            <div
              key={t}
              className={`ktool ${kaliTools[t] || kaliTools[t === 'msf' ? 'metasploit' : t] ? 'active' : ''}`}
              onClick={() => setTab('terminal')}
            >{t}</div>
          ))}
        </div>
      </div>

      <div className="brain">
        <div className="brain-t">🧠 PRO ENGINE STATUS</div>
        <div className="bs"><span>Field Scans</span><span style={{ color: 'var(--purple)' }}>{stats.scan_count || 0}</span></div>
        <div className="bb"><div className="bf" style={{ width: `${Math.min(100, (stats.scan_count||0)*2)}%`, background: 'linear-gradient(90deg, var(--purple), var(--cyan))' }} /></div>
        <div className="brain-info">
          🟢 Local Engine: GEMMA 4 (Ollama)
        </div>
      </div>
    </nav>
  );
}

/* ═══════════════════════════════════════════════════════
   APP
   ═══════════════════════════════════════════════════════ */
function App() {
  const { call, config, setConfig, backendOnline, tryConnect, login, user, wsEvents } = useApi();
  const [activeTab, setTab] = useState('soc');
  const [clock, setClock] = useState('--:--:--');
  const [modalOpen, setModalOpen] = useState(false);
  const [reportModalOpen, setReportModalOpen] = useState(false);
  const [chatMessages, setChatMessages] = useState([]);
  const [stats, setStats] = useState({
    threats_active: 0, hosts_monitored: 0, attacks_blocked: 0,
    cve_analyzed: 0, scan_count: 0, alerts_count: 0,
    uptime: 'N/A', detection_latency: 'N/A',
    ai_models: {}, kali_tools: {}, redis_available: false,
  });
  const [alerts, setAlerts] = useState([]);
  const [approvalRequest, setApprovalRequest] = useState(null);
  const [sudoRequest, setSudoRequest] = useState(null);

  useEffect(() => {
    const t = setInterval(() => setClock(new Date().toLocaleTimeString('fr-FR', { hour12: false })), 1000);
    return () => clearInterval(t);
  }, []);

  useEffect(() => {
    if (!backendOnline) return;
    const load = async () => {
      try {
        const s = await getDashboardStats();
        if (s) setStats(s);
      } catch { /* offline */ }
      try {
        const a = await getAlerts();
        if (a?.alerts) setAlerts(a.alerts);
      } catch { /* offline */ }
    };
    load();
    const t = setInterval(load, 15000);
    return () => clearInterval(t);
  }, [backendOnline]);

  useEffect(() => {
    const handler = (e) => {
      const ev = e.detail;
      if (ev.type === 'alert') {
        setAlerts(prev => [ev.data, ...prev].slice(0, 50));
        setStats(prev => ({ ...prev, alerts_count: (prev.alerts_count || 0) + 1 }));
      }
      if (ev.type === 'scan_complete') {
        setStats(prev => ({ ...prev, scan_count: (prev.scan_count || 0) + 1 }));
      }
      if (ev.type === 'approval_required') {
        console.log("[HITL] Approval required:", ev.data);
        setApprovalRequest(ev.data);
      }
      if (ev.type === 'sudo_password_required') {
        console.log("[SUDO] Password required:", ev.data);
        setSudoRequest(ev.data);
      }
    };
    window.addEventListener('cyberai:ws', handler);
    // Fallback: Check for global approval triggers
    window._cyberai_set_approval = (data) => setApprovalRequest(data);
    
    return () => window.removeEventListener('cyberai:ws', handler);
  }, []);

  // Listen for chat message updates from AIChat so we can pass them to ReportModal
  useEffect(() => {
    const handler = (e) => {
      if (e.detail?.messages) {
        setChatMessages(e.detail.messages);
      }
    };
    window.addEventListener('cyberai:chat_update', handler);
    return () => window.removeEventListener('cyberai:chat_update', handler);
  }, []);

  const doGenerateReport = useCallback(() => {
    if (!backendOnline) return;
    setReportModalOpen(true);
  }, [backendOnline]);

  const handleGenerateReport = useCallback(async (reportConfig) => {
    try {
      const blob = await generateReport(
        reportConfig.type, 
        reportConfig.target, 
        [],
        reportConfig.chat_history
      );
      if (blob instanceof Blob) {
        const url = URL.createObjectURL(blob);
        window.open(url);
        // Auto-revoke after a delay
        setTimeout(() => URL.revokeObjectURL(url), 30000);
      }
      setReportModalOpen(false);
    } catch (e) {
      console.error('Report generation error:', e);
      alert('Report generation failed: ' + e.message);
    }
  }, []);

  const handleAsk = useCallback((msg) => {
    // Dispatch to AIChat via custom event
    window.dispatchEvent(new CustomEvent('cyberai:ask', { detail: { message: msg } }));
  }, []);

  const renderTabContent = () => {
    const commonProps = { call, backendOnline, onAsk: handleAsk };
    switch (activeTab) {
      case 'dashboard': return <Dashboard stats={stats} alerts={alerts} {...commonProps} />;
      case 'siem': return <Siem {...commonProps} />;
      case 'recon': return <Recon {...commonProps} />;
      case 'terminal': return <Terminal {...commonProps} />;
      case 'exploit': return <ExploitDB {...commonProps} />;
      case 'threat': return <ThreatIntel {...commonProps} />;
      case 'learning': return <AILearning call={call} />;
      case 'alerts': return <AlertsView {...commonProps} />;
      case 'network': return <NetworkMap {...commonProps} />;
      case 'payload': return <PayloadGen {...commonProps} />;
      case 'web': return <WebAttacks {...commonProps} />;
      case 'ctf': return <CTFHub {...commonProps} />;
      case 'defense': return <DefenseActive {...commonProps} />;
      case 'forensic': return <Forensic {...commonProps} />;
      case 'ir': return <IncidentResponse {...commonProps} />;
      case 'rules': return <RulesEngine {...commonProps} />;
      default: return null; // Default view is the SOC Grid in CommandCenter
    }
  };

  return (
    <>
      <CommandCenter 
        activeTab={activeTab}
        setTab={setTab}
        stats={stats} 
        alerts={alerts}
        backendOnline={backendOnline} 
        clock={clock} 
        user={user} 
        onReport={doGenerateReport}
        openModal={() => setModalOpen(true)}
        call={call}
        config={config}
        approvalRequest={approvalRequest}
        onApprove={async (id) => {
          try {
            await call('/api/enterprise/approve', 'POST', { request_id: id });
            setApprovalRequest(null);
          } catch (e) { alert("Approval failed"); }
        }}
        onReject={async (id) => {
          try {
            await call('/api/enterprise/reject', 'POST', { request_id: id });
            setApprovalRequest(null);
          } catch (e) { alert("Rejection failed"); }
        }}
        sudoRequest={sudoRequest}
        onSudoSubmit={async (id, password) => {
          try {
            await call('/api/enterprise/sudo_password', 'POST', { request_id: id, password });
            setSudoRequest(null);
          } catch (e) { alert("Submission failed"); }
        }}
        onSudoCancel={() => setSudoRequest(null)}
      >
        {renderTabContent()}
      </CommandCenter>

      <ConfigModal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        config={config}
        setConfig={setConfig}
        tryConnect={tryConnect}
        backendOnline={backendOnline}
      />

      <ReportModal
        open={reportModalOpen}
        onClose={() => setReportModalOpen(false)}
        onGenerate={handleGenerateReport}
        chatMessages={chatMessages}
      />

      {/* Approval Modal removed from here, now inside CommandCenter for better layering */}
    </>
  );
}

export default App;
