import React, { useState, useEffect, useCallback, lazy, Suspense } from 'react';
import './App.css';
import { useApi } from './hooks/useApi';
import Siem from './components/Siem';
import ExploitDB from './components/ExploitDB';
import ThreatIntel from './components/ThreatIntel';
import AILearning from './components/AILearning';
import WebAttacks from './components/WebAttacks';
import RulesEngine from './components/RulesEngine';
import CTFHub from './components/CTFHub';
import SSHPasswordModal from './components/SSHPasswordModal';
import CommandCenter from './components/CommandCenter';
import LoginScreen from './components/LoginScreen';
import { getDashboardStats, getAlerts, generateReport } from './services/api';
import { Shield } from 'lucide-react';

const Terminal = lazy(() => import('./components/Terminal'));
const Recon = lazy(() => import('./components/Recon'));
const ConfigModal = lazy(() => import('./components/ConfigModal'));
const AlertsView = lazy(() => import('./components/AlertsView'));
const NetworkMap = lazy(() => import('./components/NetworkMap'));
const PayloadGen = lazy(() => import('./components/PayloadGen'));
const DefenseActive = lazy(() => import('./components/DefenseActive'));
const Forensic = lazy(() => import('./components/Forensic'));
const IncidentResponse = lazy(() => import('./components/IncidentResponse'));
const AttackGraph = lazy(() => import('./components/AttackGraph'));
const Dashboard = lazy(() => import('./components/Dashboard'));
const ReportModal = lazy(() => import('./components/ReportModal'));
const ToolLibrary = lazy(() => import('./components/ToolLibrary'));
const SocDashboard = lazy(() => import('./components/SocDashboard'));
const IncidentManager = lazy(() => import('./components/IncidentManager'));
const MitreAttackGraph = lazy(() => import('./components/MitreAttackGraph'));
const SocMetrics = lazy(() => import('./components/SocMetrics'));
const GhidraView = lazy(() => import('./components/GhidraView'));
const BugBounty = lazy(() => import('./components/BugBounty'));
const CTFWorkflow = lazy(() => import('./components/CTFWorkflow'));
const DecisionEngine = lazy(() => import('./components/DecisionEngine'));
const ProcessManager = lazy(() => import('./components/ProcessManager'));
const StrixTools = lazy(() => import('./components/StrixTools'));
const CloudSecurity = lazy(() => import('./components/CloudSecurity'));
const APISecurity = lazy(() => import('./components/APISecurity'));
const OSINTSuite = lazy(() => import('./components/OSINTSuite'));
const FileUploadTest = lazy(() => import('./components/FileUploadTest'));
const LinuxPE = lazy(() => import('./components/LinuxPE'));
const WindowsPE = lazy(() => import('./components/WindowsPE'));
const Pivoting = lazy(() => import('./components/Pivoting'));
const ADSecurity = lazy(() => import('./components/ADSecurity'));
const ContainerSecurity = lazy(() => import('./components/ContainerSecurity'));
const WirelessIoT = lazy(() => import('./components/WirelessIoT'));
const FinalIntegration = lazy(() => import('./components/FinalIntegration'));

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
  const [sshRequest, setSshRequest] = useState(null);
  const [spvAlert, setSpvAlert] = useState(null);
  const [showPulse, setShowPulse] = useState(false);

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
      if (ev.type === 'ssh_credentials_required') {
        console.log("[SSH] Credentials required:", ev.data);
        setSshRequest(ev.data);
      }
      if (ev.type === 'SPV_ALERT') {
        setSpvAlert(ev.data);
        setShowPulse(true);
        setTimeout(() => setShowPulse(false), 1000);
      }
    };
    window.addEventListener('cyberai:ws', handler);
    // Fallback: Check for global approval triggers
      window._cyberai_set_approval = (data) => setApprovalRequest(data);
      
      const errorHandler = (e) => {
        console.warn('[API Error]', e.detail?.message);
      };
      window.addEventListener('cyberai:error', errorHandler);
    
    const navHandler = (e) => {
      if (e.detail?.tab) setTab(e.detail.tab);
    };
    window.addEventListener('cyberai:nav', navHandler);
    
    return () => {
      window.removeEventListener('cyberai:ws', handler);
      window.removeEventListener('cyberai:nav', navHandler);
      window.removeEventListener('cyberai:error', errorHandler);
    };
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
    const fallback = <div className="flex items-center justify-center h-64 text-slate-500 text-xs font-mono">Loading...</div>;
    switch (activeTab) {
      case 'dashboard': return <Suspense fallback={fallback}><Dashboard stats={stats} alerts={alerts} {...commonProps} /></Suspense>;
      case 'siem': return <Siem {...commonProps} />;
      case 'recon': return <Suspense fallback={fallback}><Recon {...commonProps} /></Suspense>;
      case 'toolkit': return <Suspense fallback={fallback}><ToolLibrary {...commonProps} /></Suspense>;
      case 'terminal': return <Suspense fallback={fallback}><Terminal {...commonProps} /></Suspense>;
      case 'exploit': return <ExploitDB {...commonProps} />;
      case 'threat': return <ThreatIntel {...commonProps} />;
      case 'learning': return <AILearning call={call} />;
      case 'alerts': return <Suspense fallback={fallback}><AlertsView {...commonProps} /></Suspense>;
      case 'network': return <Suspense fallback={fallback}><NetworkMap {...commonProps} /></Suspense>;
      case 'attackgraph': return <Suspense fallback={fallback}><AttackGraph call={call} /></Suspense>;
      case 'payload': return <Suspense fallback={fallback}><PayloadGen {...commonProps} /></Suspense>;
      case 'web': return <WebAttacks {...commonProps} />;
      case 'ctf': return <CTFHub {...commonProps} />;
      case 'defense': return <Suspense fallback={fallback}><DefenseActive {...commonProps} /></Suspense>;
      case 'forensic': return <Suspense fallback={fallback}><Forensic {...commonProps} /></Suspense>;
      case 'ir': return <Suspense fallback={fallback}><IncidentResponse {...commonProps} /></Suspense>;
      case 'rules': return <RulesEngine {...commonProps} />;
      case 'soc-dashboard': return <Suspense fallback={fallback}><SocDashboard {...commonProps} stats={stats} alerts={alerts} onSetTab={setTab} /></Suspense>;
      case 'incidents': return <Suspense fallback={fallback}><IncidentManager {...commonProps} /></Suspense>;
      case 'attack-graph': return <Suspense fallback={fallback}><MitreAttackGraph call={call} /></Suspense>;
      case 'metrics': return <Suspense fallback={fallback}><SocMetrics call={call} /></Suspense>;
      case 'ghidra': return <Suspense fallback={fallback}><GhidraView backendOnline={backendOnline} /></Suspense>;
      case 'bugbounty': return <Suspense fallback={fallback}><BugBounty call={call} backendOnline={backendOnline} /></Suspense>;
      case 'ctf-workflow': return <Suspense fallback={fallback}><CTFWorkflow backendOnline={backendOnline} /></Suspense>;
      case 'decision-engine': return <Suspense fallback={fallback}><DecisionEngine backendOnline={backendOnline} /></Suspense>;
      case 'process-manager': return <Suspense fallback={fallback}><ProcessManager backendOnline={backendOnline} /></Suspense>;
      case 'strix-tools': return <Suspense fallback={fallback}><StrixTools backendOnline={backendOnline} /></Suspense>;
      case 'cloud-security': return <Suspense fallback={fallback}><CloudSecurity backendOnline={backendOnline} /></Suspense>;
      case 'api-security': return <Suspense fallback={fallback}><APISecurity backendOnline={backendOnline} /></Suspense>;
      case 'osint': return <Suspense fallback={fallback}><OSINTSuite backendOnline={backendOnline} /></Suspense>;
      case 'file-upload': return <Suspense fallback={fallback}><FileUploadTest backendOnline={backendOnline} /></Suspense>;
      case 'linux-pe': return <Suspense fallback={fallback}><LinuxPE backendOnline={backendOnline} /></Suspense>;
      case 'windows-pe': return <Suspense fallback={fallback}><WindowsPE backendOnline={backendOnline} /></Suspense>;
      case 'pivoting': return <Suspense fallback={fallback}><Pivoting backendOnline={backendOnline} /></Suspense>;
      case 'ad-security': return <Suspense fallback={fallback}><ADSecurity backendOnline={backendOnline} /></Suspense>;
      case 'container-security': return <Suspense fallback={fallback}><ContainerSecurity backendOnline={backendOnline} /></Suspense>;
      case 'wireless-iot': return <Suspense fallback={fallback}><WirelessIoT backendOnline={backendOnline} /></Suspense>;
      case 'final-integration': return <Suspense fallback={fallback}><FinalIntegration backendOnline={backendOnline} /></Suspense>;
      default: return null;
    }
  };

  if (!user) {
    if (!backendOnline) {
      return <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', height: '100vh', background: '#020617', color: '#3b82f6', fontFamily: 'monospace' }}>Connecting...</div>;
    }
    return <LoginScreen onLogin={login} onSkip={() => setTab('soc')} />;
  }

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
            await call('/api/v1/enterprise/approve', 'POST', { request_id: id });
            setApprovalRequest(null);
          } catch (e) { alert("Approval failed"); }
        }}
        onReject={async (id) => {
          try {
            await call('/api/v1/enterprise/reject', 'POST', { request_id: id });
            setApprovalRequest(null);
          } catch (e) { alert("Rejection failed"); }
        }}
        sudoRequest={sudoRequest}
        onSudoSubmit={async (id, password) => {
          try {
            await call('/api/v1/enterprise/sudo_password', 'POST', { request_id: id, password });
            setSudoRequest(null);
          } catch (e) { alert("Submission failed"); }
        }}
        onSudoCancel={() => setSudoRequest(null)}
      >
        {renderTabContent()}
      </CommandCenter>

      <SSHPasswordModal
        open={!!sshRequest}
        request={sshRequest}
        onSubmit={async (id, password) => {
          try {
            await call('/api/v1/enterprise/ssh_credentials', 'POST', { request_id: id, password });
            setSshRequest(null);
          } catch (e) { alert("Submission failed"); }
        }}
        onCancel={() => setSshRequest(null)}
      />

      <Suspense fallback={null}>
        <ConfigModal
          open={modalOpen}
          onClose={() => setModalOpen(false)}
          config={config}
          setConfig={setConfig}
          tryConnect={tryConnect}
          backendOnline={backendOnline}
        />
      </Suspense>

      <Suspense fallback={null}>
        <ReportModal
          open={reportModalOpen}
          onClose={() => setReportModalOpen(false)}
          onGenerate={handleGenerateReport}
          chatMessages={chatMessages}
        />
      </Suspense>

      {/* --- SPV ALERT MODAL --- */}
      {spvAlert && (
        <div className="fixed inset-0 z-[999] flex items-center justify-center p-4 bg-black/80 backdrop-blur-md animate-in fade-in duration-300">
          <div className="bg-slate-900 border-2 border-alert-red p-8 rounded-3xl max-w-lg w-full shadow-[0_0_50px_rgba(255,34,85,0.4)] relative overflow-hidden">
             <div className="absolute top-0 left-0 w-full h-1 bg-alert-red animate-pulse" />
             <div className="flex flex-col items-center text-center">
                <div className="w-16 h-16 bg-alert-red/10 rounded-full flex items-center justify-center mb-6 border border-alert-red/30">
                   <Shield className="w-8 h-8 text-alert-red animate-bounce" />
                </div>
                <h2 className="text-2xl font-black text-white uppercase tracking-tighter mb-2">SECURITY POLICY VIOLATION</h2>
                <p className="text-alert-red font-bold text-[10px] tracking-[0.2em] mb-6 uppercase">Kernel Hardening Active</p>
                
                <div className="bg-black/40 border border-slate-800 p-4 rounded-xl w-full mb-6 font-mono text-[11px] text-left">
                   <div className="text-slate-500 mb-1 uppercase tracking-widest text-[9px]">Justification:</div>
                   <div className="text-slate-200">{spvAlert.reason}</div>
                   <div className="mt-4 text-slate-500 mb-1 uppercase tracking-widest text-[9px]">Blocked Command:</div>
                   <div className="text-nexus-blue truncate">{spvAlert.command}</div>
                </div>

                <button 
                  onClick={() => setSpvAlert(null)}
                  className="w-full py-4 bg-alert-red hover:bg-alert-red/80 text-white font-black uppercase tracking-widest rounded-xl transition-all shadow-lg"
                >
                  ACKNOWLEDGE & DISMISS
                </button>
             </div>
          </div>
        </div>
      )}

      {/* --- RED PULSE OVERLAY --- */}
      {showPulse && (
        <div className="fixed inset-0 z-[1000] pointer-events-none bg-alert-red/20 animate-spv-pulse" />
      )}

      {/* Approval Modal removed from here, now inside CommandCenter for better layering */}
    </>
  );
}

export default App;
