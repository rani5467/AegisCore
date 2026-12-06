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
import {
  getDashboardStats,
  getAlerts,
  generateReport,
  submitSudoPassword,
  submitSshCredentials,
  ApiError,
} from './services/api';
import { Shield, Lock, CheckCircle2, AlertTriangle, Info, X } from 'lucide-react';
import ErrorBoundary from './components/ErrorBoundary';
import SkeletonLoader from './components/SkeletonLoader';
import { TenantProvider } from './context/TenantContext';
import { Permission, PermissionKey, hasAnyPermission, hasPermission } from './utils/permissions';
import { isWsEventForCurrentTenant } from './utils/socPermissions';
import { getApiErrorMessage, notifyFeedback } from './utils/apiError';
import {
  HITL_APPROVAL_TTL_SECONDS,
  HITL_CREDENTIAL_TTL_SECONDS,
  getHitlTiming,
  isHitlRequestForCurrentTenant,
  parseApprovalFailure,
} from './utils/nexusHelpers';
import type { UserInfo } from './types/tenant';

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
const AutomationEngine = lazy(() => import('./components/AutomationEngine'));
const VulnerabilityAggregator = lazy(() => import('./components/VulnerabilityAggregator'));
const ReportGenerator = lazy(() => import('./components/ReportGenerator'));

const TAB_REQUIRED_PERMISSIONS: Record<string, PermissionKey[]> = {
  dashboard: [Permission.ORG_READ, Permission.WS_READ, Permission.NEXUS_MISSION_READ],
  'soc-dashboard': [Permission.ORG_READ, Permission.WS_READ],
  siem: [Permission.ORG_AUDIT_READ, Permission.INCIDENT_READ],
  recon: [Permission.SCAN_LAUNCH_ACTIVE, Permission.SCAN_LAUNCH_PASSIVE],
  toolkit: [Permission.SCAN_READ, Permission.EXECGATE_TIER1_RUN],
  terminal: [Permission.EXECGATE_TERMINAL],
  exploit: [Permission.RED_EXPLOIT_EXECUTE, Permission.SCAN_READ],
  threat: [Permission.SCAN_READ, Permission.INCIDENT_READ],
  learning: [Permission.NEXUS_MEMORY_READ],
  alerts: [Permission.INCIDENT_READ, Permission.ORG_READ],
  network: [Permission.WS_READ, Permission.SCAN_READ],
  attackgraph: [Permission.INCIDENT_READ, Permission.SCAN_READ],
  payload: [Permission.RED_PAYLOAD_GENERATE],
  web: [Permission.RED_EXPLOIT_EXECUTE],
  ctf: [Permission.RED_LOOT_READ],
  defense: [Permission.INCIDENT_CONTAINMENT],
  forensic: [Permission.FORENSICS_ANALYZE],
  ir: [Permission.INCIDENT_READ, Permission.FORENSICS_ANALYZE],
  rules: [Permission.AUTOMATION_RULE_READ],
  incidents: [Permission.INCIDENT_READ, Permission.ORG_READ],
  'attack-graph': [Permission.INCIDENT_READ, Permission.SCAN_READ],
  metrics: [Permission.ORG_READ, Permission.WS_READ],
  ghidra: [Permission.FORENSICS_ANALYZE, Permission.EXECGATE_TIER2_RUN],
  bugbounty: [Permission.SCAN_LAUNCH_ACTIVE],
  'ctf-workflow': [Permission.RED_EXPLOIT_EXECUTE],
  'decision-engine': [Permission.NEXUS_MISSION_PLAN],
  'process-manager': [Permission.EXECGATE_TIER2_RUN],
  'strix-tools': [Permission.RED_EXPLOIT_EXECUTE],
  'cloud-security': [Permission.SCAN_LAUNCH_PASSIVE, Permission.SCAN_LAUNCH_ACTIVE],
  'api-security': [Permission.SCAN_LAUNCH_ACTIVE],
  osint: [Permission.SCAN_LAUNCH_PASSIVE],
  'file-upload': [Permission.RED_EXPLOIT_EXECUTE],
  'linux-pe': [Permission.EXECGATE_TIER3_RUN],
  'windows-pe': [Permission.EXECGATE_TIER3_RUN],
  pivoting: [Permission.RED_C2_CONTROL],
  'ad-security': [Permission.RED_EXPLOIT_EXECUTE],
  'container-security': [Permission.SCAN_LAUNCH_ACTIVE],
  'wireless-iot': [Permission.SCAN_LAUNCH_ACTIVE],
  'final-integration': [Permission.NEXUS_MISSION_PLAN],
  automation: [Permission.AUTOMATION_RULE_READ],
  'vuln-aggregator': [Permission.VULN_TRIAGE, Permission.SCAN_READ],
  'report-generator': [Permission.VULN_EXPORT],
};

const EMPTY_STATS = {
  threats_active: 0, hosts_monitored: 0, attacks_blocked: 0,
  cve_analyzed: 0, scan_count: 0, alerts_count: 0,
  uptime: 'N/A', detection_latency: 'N/A',
  ai_models: {}, kali_tools: {}, redis_available: false,
};

function App() {
  const {
    call,
    config,
    setConfig,
    backendOnline,
    tryConnect,
    login,
    logout,
    user,
    organizations,
    workspaces,
    activeContext,
    effectivePermissions,
    tenantSelectionRequired,
    tenantLoading,
    tenantError,
    tenantEpoch,
    authExpired,
    selectOrganization,
    selectWorkspace,
    wsConnected,
    sendWsAction,
  } = useApi();

  // Explicit isolated demo mode only (never fabricates role: 'admin')
  const [demoUser, setDemoUser] = useState<UserInfo | null>(null);
  const isDemoMode = !user && !!demoUser;
  const effectiveUser = user || demoUser;

  const [activeTab, setTab] = useState('soc');
  const [clock, setClock] = useState('--:--:--');
  const [modalOpen, setModalOpen] = useState(false);
  const [reportModalOpen, setReportModalOpen] = useState(false);
  const [chatMessages, setChatMessages] = useState<any[]>([]);
  const [stats, setStats] = useState<any>(EMPTY_STATS);
  const [alerts, setAlerts] = useState<any[]>([]);
  const [approvalRequest, setApprovalRequest] = useState<any>(null);
  const [sudoRequest, setSudoRequest] = useState<any>(null);
  const [sshRequest, setSshRequest] = useState<any>(null);
  const [spvAlert, setSpvAlert] = useState<any>(null);
  const [showPulse, setShowPulse] = useState(false);
  const [toasts, setToasts] = useState<Array<{ id: number; type: 'success' | 'error' | 'warning' | 'info'; title?: string; message: string }>>([]);

  const canReadStats = !isDemoMode && !!activeContext && hasAnyPermission(effectivePermissions, [Permission.ORG_READ, Permission.WS_READ]);
  const canReadAlerts = !isDemoMode && !!activeContext && hasAnyPermission(effectivePermissions, [Permission.INCIDENT_READ, Permission.ORG_READ]);
  const canConfigure =
    !isDemoMode &&
    !!activeContext &&
    (hasAnyPermission(effectivePermissions, [Permission.ORG_UPDATE, Permission.VAULT_METADATA_READ]) ||
      (!!activeContext.workspace_id &&
        hasAnyPermission(effectivePermissions, [Permission.WS_WHITELIST_READ, Permission.WS_WHITELIST_UPDATE])));
  const canExportReport = !isDemoMode && !!activeContext && hasAnyPermission(effectivePermissions, [Permission.VULN_EXPORT]);
  const canApproveHitl = !isDemoMode && !!activeContext && hasPermission(effectivePermissions, Permission.NEXUS_HITL_APPROVE);
  const canSubmitSsh = !isDemoMode && !!activeContext && hasAnyPermission(effectivePermissions, [Permission.EXECGATE_TERMINAL, Permission.EXECGATE_TIER3_RUN]);

  // Reset all tenant-owned UI state whenever active tenant or user changes
  useEffect(() => {
    setStats(EMPTY_STATS);
    setAlerts([]);
    setChatMessages([]);
    setApprovalRequest(null);
    setSudoRequest(null);
    setSshRequest(null);
    setSpvAlert(null);
    setModalOpen(false);
    setReportModalOpen(false);
    setTab('soc');
  }, [tenantEpoch]);

  useEffect(() => {
    const t = setInterval(() => setClock(new Date().toLocaleTimeString('en-GB', { hour12: false })), 1000);
    return () => clearInterval(t);
  }, []);

  useEffect(() => {
    if (!backendOnline || isDemoMode || tenantSelectionRequired || !activeContext?.organization_id) {
      return;
    }
    const load = async () => {
      if (canReadStats) {
        try {
          const s = await getDashboardStats();
          if (s) setStats(s);
        } catch { /* ignore */ }
      }
      if (canReadAlerts) {
        try {
          const a = await getAlerts();
          if (a?.alerts) setAlerts(a.alerts);
        } catch { /* ignore */ }
      }
    };
    load();
    const t = setInterval(load, 15000);
    return () => clearInterval(t);
  }, [
    backendOnline,
    isDemoMode,
    tenantSelectionRequired,
    activeContext?.organization_id,
    activeContext?.workspace_id,
    canReadStats,
    canReadAlerts,
  ]);

  useEffect(() => {
    const handler = (e: any) => {
      const ev = e.detail;
      if (!isWsEventForCurrentTenant(ev, tenantEpoch, activeContext)) return;
      if (ev.type === 'alert' && ev.data && typeof ev.data === 'object') {
        setAlerts((prev) => {
          const incomingId = ev.data.id;
          if (incomingId && prev.some((a) => a.id === incomingId)) {
            return prev.map((a) => (a.id === incomingId ? { ...a, ...ev.data } : a));
          }
          setStats((sPrev: any) => ({ ...sPrev, alerts_count: (sPrev.alerts_count || 0) + 1 }));
          return [ev.data, ...prev].slice(0, 50);
        });
      }
      if (ev.type === 'alert_update' && ev.data?.alert_id) {
        setAlerts((prev) =>
          prev.map((a) => {
            if (a.id !== ev.data.alert_id) return a;
            if (ev.data.type === 'status_change') return { ...a, status: ev.data.new_status };
            if (ev.data.type === 'assigned') return { ...a, assignee: ev.data.assignee };
            return a;
          }),
        );
      }
      if (ev.type === 'scan_complete') {
        setStats((prev: any) => ({ ...prev, scan_count: (prev.scan_count || 0) + 1 }));
      }
      if (ev.type === 'approval_required' && ev.data?.id) {
        if (!isHitlRequestForCurrentTenant(ev.data, activeContext)) return;
        setApprovalRequest({
          ...ev.data,
          organization_id: ev.data.organization_id || activeContext?.organization_id,
          workspace_id: ev.data.workspace_id || activeContext?.workspace_id,
          receivedAtMs: Date.now(),
          ttlSeconds: HITL_APPROVAL_TTL_SECONDS,
          status: 'pending',
        });
      }
      if (ev.type === 'sudo_password_required' && ev.data?.id) {
        if (!isHitlRequestForCurrentTenant(ev.data, activeContext)) return;
        setSudoRequest({
          ...ev.data,
          receivedAtMs: Date.now(),
          ttlSeconds: HITL_CREDENTIAL_TTL_SECONDS,
        });
      }
      if (ev.type === 'ssh_credentials_required' && ev.data?.id) {
        if (!isHitlRequestForCurrentTenant(ev.data, activeContext)) return;
        setSshRequest({
          ...ev.data,
          receivedAtMs: Date.now(),
          ttlSeconds: HITL_CREDENTIAL_TTL_SECONDS,
        });
      }
      if (ev.type === 'SPV_ALERT') {
        setSpvAlert(ev.data);
        setShowPulse(true);
        setTimeout(() => setShowPulse(false), 1000);
      }
    };
    window.addEventListener('cyberai:ws', handler);
    window._cyberai_set_approval = (data: any) => setApprovalRequest(data);

    const errorHandler = (e: any) => {
      console.warn('[API Error]', e.detail?.message);
    };
    window.addEventListener('cyberai:error', errorHandler);

    const notifyHandler = (e: any) => {
      const detail = e.detail;
      if (!detail?.message) return;
      const id = Date.now() + Math.floor(Math.random() * 1000);
      setToasts((prev) => [...prev, { id, type: detail.type || 'info', title: detail.title, message: detail.message }].slice(-4));
      setTimeout(() => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, 6000);
    };
    window.addEventListener('cyberai:notify', notifyHandler);

    const navHandler = (e: any) => {
      if (e.detail?.tab) setTab(e.detail.tab);
    };
    window.addEventListener('cyberai:nav', navHandler);

    const preloadHandler = () => {
      console.warn('[Vite Preload Error] Auto-refreshing to load new build chunks...');
      window.location.reload();
    };
    window.addEventListener('vite:preloadError', preloadHandler);

    return () => {
      window.removeEventListener('cyberai:ws', handler);
      window.removeEventListener('cyberai:nav', navHandler);
      window.removeEventListener('cyberai:error', errorHandler);
      window.removeEventListener('cyberai:notify', notifyHandler);
      window.removeEventListener('vite:preloadError', preloadHandler);
    };
  }, [tenantEpoch, activeContext?.organization_id, activeContext?.workspace_id]);

  useEffect(() => {
    const handler = (e: any) => {
      if (e.detail?.messages) {
        setChatMessages(e.detail.messages);
      }
    };
    window.addEventListener('cyberai:chat_update', handler);
    return () => window.removeEventListener('cyberai:chat_update', handler);
  }, []);

  useEffect(() => {
    if (!spvAlert) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setSpvAlert(null);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [spvAlert]);

  const doGenerateReport = useCallback(() => {
    if (!backendOnline || !canExportReport) return;
    setReportModalOpen(true);
  }, [backendOnline, canExportReport]);

  const handleGenerateReport = useCallback(async (reportConfig: any) => {
    try {
      const blob = await generateReport(
        reportConfig.type,
        reportConfig.target,
        [],
        reportConfig.chat_history
      );
      if (blob instanceof Blob) {
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `aegiscore-report-${reportConfig.type || 'pentest'}-${new Date().toISOString().slice(0, 10)}.pdf`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        setTimeout(() => URL.revokeObjectURL(url), 10000);
        setReportModalOpen(false);
        notifyFeedback('success', 'Report exported successfully.', 'Intel Report');
      } else {
        throw new Error('Server did not return a valid report document.');
      }
    } catch (e: any) {
      console.error('Report generation error:', e);
      notifyFeedback('error', getApiErrorMessage(e, 'Report generation failed'), 'Report Export Failed');
      throw e;
    }
  }, []);

  const handleAsk = useCallback((msg: any) => {
    window.dispatchEvent(new CustomEvent('cyberai:ask', { detail: { message: msg } }));
  }, []);

  const enterIsolatedDemo = useCallback(() => {
    setDemoUser({ username: 'Demo Viewer', role: 'demo', plan: 'offline', isDemo: true });
    setTab('soc');
  }, []);

  const handleLogout = useCallback(() => {
    setDemoUser(null);
    logout();
  }, [logout]);

  const isTabAuthorized = (tabId: string): boolean => {
    if (tabId === 'soc') return true;
    if (isDemoMode || tenantLoading || !activeContext) return false;
    const reqPerms = TAB_REQUIRED_PERMISSIONS[tabId];
    if (!reqPerms || reqPerms.length === 0) return false;
    return hasAnyPermission(effectivePermissions, reqPerms);
  };

  const renderTabContent = () => {
    if (!isTabAuthorized(activeTab)) {
      return (
        <div className="flex flex-col items-center justify-center h-64 border-2 border-dashed border-slate-800 rounded-2xl p-8 text-center">
          <Lock className="w-10 h-10 text-slate-600 mb-3" />
          <h3 className="text-sm font-black text-white uppercase tracking-widest mb-1">Access Restricted</h3>
          <p className="text-xs text-text-dim font-mono max-w-md">
            {isDemoMode
              ? 'Isolated Demo Mode cannot access live security modules.'
              : tenantSelectionRequired
              ? 'Select an authorized Organization and Workspace to continue.'
              : 'Your active tenant context lacks the required permissions for this module.'}
          </p>
        </div>
      );
    }

    const commonProps = { call, backendOnline, onAsk: handleAsk };
    const fallback = <SkeletonLoader lines={6} className="my-4 p-4" />;
    switch (activeTab) {
      case 'dashboard': return <Suspense fallback={fallback}><Dashboard stats={stats} alerts={alerts} wsConnected={Boolean(wsConnected)} {...commonProps} /></Suspense>;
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
      case 'soc':
      case 'soc-dashboard': return <Suspense fallback={fallback}><SocDashboard {...commonProps} stats={stats} alerts={alerts} onSetTab={setTab} /></Suspense>;
      case 'incidents': return <Suspense fallback={fallback}><IncidentManager {...commonProps} /></Suspense>;
      case 'attack-graph': return <Suspense fallback={fallback}><MitreAttackGraph call={call} /></Suspense>;
      case 'metrics': return <Suspense fallback={fallback}><SocMetrics call={call} backendOnline={backendOnline} /></Suspense>;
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
      case 'automation': return <Suspense fallback={fallback}><AutomationEngine backendOnline={backendOnline} /></Suspense>;
      case 'vuln-aggregator': return <Suspense fallback={fallback}><VulnerabilityAggregator backendOnline={backendOnline} /></Suspense>;
      case 'report-generator': return <Suspense fallback={fallback}><ReportGenerator backendOnline={backendOnline} /></Suspense>;
      default: return null;
    }
  };

  if (!effectiveUser) {
    if (!backendOnline) {
      return (
        <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', height: '100vh', background: '#020617', color: '#38bdf8', fontFamily: 'monospace' }}>
          <div className="mb-4 text-cyan-400 font-bold">Connecting to AegisCore Backend...</div>
          <button
            onClick={enterIsolatedDemo}
            className="px-4 py-2 rounded-lg text-xs bg-slate-900 border border-cyan-500/30 text-cyan-300 hover:bg-slate-800 hover:border-cyan-400 transition cursor-pointer"
          >
            Enter Isolated Demo Mode (Offline)
          </button>
        </div>
      );
    }
    return (
      <LoginScreen
        onLogin={async (u, p) => {
          const ok = await login(u, p);
          if (ok) setDemoUser(null);
          return ok;
        }}
        onSkip={enterIsolatedDemo}
        authExpired={authExpired}
      />
    );
  }

  return (
    <TenantProvider
      value={{
        user: effectiveUser,
        organizations: isDemoMode ? [] : organizations,
        workspaces: isDemoMode ? [] : workspaces,
        activeContext: isDemoMode ? null : activeContext,
        effectivePermissions: isDemoMode ? [] : effectivePermissions,
        tenantSelectionRequired: isDemoMode ? false : tenantSelectionRequired,
        tenantLoading: isDemoMode ? false : tenantLoading,
        tenantError: isDemoMode ? null : tenantError,
        tenantEpoch,
        isDemoMode,
        selectOrganization,
        selectWorkspace,
      }}
    >
      <CommandCenter
        key={tenantEpoch}
        activeTab={activeTab}
        setTab={setTab}
        stats={stats}
        alerts={alerts}
        backendOnline={backendOnline && !isDemoMode}
        wsConnected={Boolean(wsConnected)}
        clock={clock}
        user={effectiveUser}
        onReport={doGenerateReport}
        openModal={() => { if (canConfigure) setModalOpen(true); }}
        onLogout={handleLogout}
        call={call}
        config={config}
        approvalRequest={approvalRequest}
        onApprove={async (id: any) => {
          if (!canApproveHitl) {
            const err = new ApiError('Permission nexus:hitl:approve is required.', 403, 'hitl', 'PERMISSION_DENIED');
            notifyFeedback('error', err.message, 'Approval Denied');
            throw err;
          }
          if (approvalRequest && getHitlTiming(approvalRequest, Date.now(), HITL_APPROVAL_TTL_SECONDS).isExpired) {
            const err = new ApiError('Approval request has expired (600s window elapsed).', 410, 'hitl', 'APPROVAL_EXPIRED');
            setApprovalRequest((prev: any) => (prev ? { ...prev, status: 'expired' } : prev));
            notifyFeedback('error', err.message, 'Approval Expired');
            throw err;
          }
          if (!wsConnected || !sendWsAction) {
            const err = new ApiError(
              'Authorized HITL WebSocket channel is disconnected. Approval cannot be completed while disconnected.',
              503,
              '/ws',
              'WS_NOT_CONNECTED',
            );
            notifyFeedback('error', err.message, 'Channel Disconnected');
            throw err;
          }
          try {
            await sendWsAction('approve_action', {
              request_id: id,
              granted: true,
              ...(approvalRequest?.mission_id ? { mission_id: approvalRequest.mission_id } : {}),
            });
            setApprovalRequest(null);
            notifyFeedback('success', 'Execution request approved.', 'Sovereignty Gate');
          } catch (err) {
            const parsed = parseApprovalFailure(err);
            if (parsed.status === 'already_decided' || parsed.status === 'expired') {
              setApprovalRequest((prev: any) => (prev ? { ...prev, status: parsed.status } : prev));
            }
            notifyFeedback('error', parsed.message, 'Approval Rejected');
            throw err;
          }
        }}
        onReject={async (id: any) => {
          if (!canApproveHitl) {
            const err = new ApiError('Permission nexus:hitl:approve is required.', 403, 'hitl', 'PERMISSION_DENIED');
            notifyFeedback('error', err.message, 'Rejection Denied');
            throw err;
          }
          if (!wsConnected || !sendWsAction) {
            const err = new ApiError(
              'Authorized HITL WebSocket channel is disconnected. Rejection cannot be completed while disconnected.',
              503,
              '/ws',
              'WS_NOT_CONNECTED',
            );
            notifyFeedback('error', err.message, 'Channel Disconnected');
            throw err;
          }
          try {
            await sendWsAction('approve_action', {
              request_id: id,
              granted: false,
              ...(approvalRequest?.mission_id ? { mission_id: approvalRequest.mission_id } : {}),
            });
            setApprovalRequest(null);
            notifyFeedback('info', 'Execution request rejected.', 'Sovereignty Gate');
          } catch (err) {
            const parsed = parseApprovalFailure(err);
            if (parsed.status === 'already_decided' || parsed.status === 'expired') {
              setApprovalRequest((prev: any) => (prev ? { ...prev, status: parsed.status } : prev));
            }
            notifyFeedback('error', parsed.message, 'Rejection Error');
            throw err;
          }
        }}
        onDismissApproval={() => setApprovalRequest(null)}
        sudoRequest={sudoRequest}
        onSudoSubmit={async (id: any, password: any) => {
          try {
            await submitSudoPassword({ request_id: id, password }, call);
            setSudoRequest(null);
            notifyFeedback('success', 'Elevated authorization submitted.', 'Sudo Gate');
          } catch (err) {
            notifyFeedback('error', getApiErrorMessage(err, 'Sudo authentication failed'), 'Elevation Failed');
            throw err;
          }
        }}
        onSudoCancel={() => setSudoRequest(null)}
      >
        <ErrorBoundary key={`${tenantEpoch}:${activeTab}`} fallbackTitle="Module Execution Error" onReset={() => setTab('soc')}>
          {renderTabContent()}
        </ErrorBoundary>
      </CommandCenter>

      {canSubmitSsh && (
        <SSHPasswordModal
          open={!!sshRequest}
          request={sshRequest}
          onSubmit={async (id, password) => {
            try {
              await submitSshCredentials({ request_id: id, password }, call);
              setSshRequest(null);
              notifyFeedback('success', 'SSH credentials submitted.', 'SSH Gate');
            } catch (err) {
              notifyFeedback('error', getApiErrorMessage(err, 'SSH credential submission failed'), 'SSH Auth Failed');
              throw err;
            }
          }}
          onCancel={() => setSshRequest(null)}
        />
      )}

      {canConfigure && (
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
      )}

      {canExportReport && (
        <Suspense fallback={null}>
          <ReportModal
            open={reportModalOpen}
            onClose={() => setReportModalOpen(false)}
            onGenerate={handleGenerateReport}
            chatMessages={chatMessages}
          />
        </Suspense>
      )}

      {spvAlert && (
        <div data-modal-priority="900" className="fixed inset-0 z-[900] flex items-center justify-center p-4 bg-black/80 backdrop-blur-md animate-in fade-in duration-300">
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

      {showPulse && (
        <div className="fixed inset-0 z-[1000] pointer-events-none bg-alert-red/20 animate-spv-pulse" />
      )}

      {toasts.length > 0 && (
        <div className="fixed bottom-4 right-4 z-[1100] flex flex-col gap-2 max-w-sm w-full pointer-events-none" aria-live="polite">
          {toasts.map((toast) => (
            <div
              key={toast.id}
              className={`pointer-events-auto rounded-xl border p-3.5 shadow-2xl backdrop-blur-md flex items-start gap-3 text-xs font-mono ${
                toast.type === 'error'
                  ? 'bg-slate-950/95 border-alert-red/60 text-alert-red'
                  : toast.type === 'warning'
                  ? 'bg-slate-950/95 border-amber-500/60 text-amber-300'
                  : toast.type === 'success'
                  ? 'bg-slate-950/95 border-cyber-lime/60 text-cyber-lime'
                  : 'bg-slate-950/95 border-nexus-blue/60 text-nexus-blue'
              }`}
            >
              {toast.type === 'success' ? (
                <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
              ) : toast.type === 'error' || toast.type === 'warning' ? (
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              ) : (
                <Info className="w-4 h-4 shrink-0 mt-0.5" />
              )}
              <div className="flex-1 min-w-0">
                {toast.title && <div className="font-black uppercase tracking-wider text-[10px] mb-0.5">{toast.title}</div>}
                <div className="text-slate-200 break-words">{toast.message}</div>
              </div>
              <button
                type="button"
                onClick={() => setToasts((prev) => prev.filter((t) => t.id !== toast.id))}
                aria-label="Dismiss notification"
                className="text-slate-500 hover:text-white shrink-0"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          ))}
        </div>
      )}
    </TenantProvider>
  );
}

export default App;
