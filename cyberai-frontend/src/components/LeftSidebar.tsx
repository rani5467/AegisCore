import React from 'react';
import { Activity, Globe, ShieldAlert, Terminal, Sword, Target, Flag, Shield, Search, BookOpen, FileText, Cpu, Zap, Database, Wrench, BarChart3, Radio, Users, Brain, Cloud, Upload, Server, Container, Wifi, Layers, FileCode } from 'lucide-react';
import { LineChart, Line, ResponsiveContainer } from 'recharts';
import { useTenant } from '../context/TenantContext';
import { Permission, PermissionKey, hasAnyPermission } from '../utils/permissions';

interface LeftSidebarProps {
  config: Record<string, any>;
  activeTab: string;
  stats: Record<string, any>;
  onNavigate: (tab: string) => void;
  onReport: () => void;
  riskChartData: { t: string; risk: number }[];
  effectivePermissions?: readonly string[];
}

interface NavItem {
  id?: string;
  section?: string;
  divider?: boolean;
  icon?: React.ReactNode;
  label?: string;
  action?: string;
  permissions?: PermissionKey[];
  allowWithoutContext?: boolean;
}

const NAVIGATION: NavItem[] = [
  { section: 'MISSION CONTROL' },
  { id: 'soc', icon: <Globe className="w-4 h-4" />, label: 'Enterprise Overview', allowWithoutContext: true },
  { id: 'dashboard', icon: <FileText className="w-4 h-4" />, label: 'Mission Briefing', permissions: [Permission.ORG_READ, Permission.WS_READ, Permission.NEXUS_MISSION_READ] },
  { divider: true },
  { section: '🔴 OFFENSIVE OPS' },
  { id: 'recon', icon: <Cpu className="w-4 h-4 text-red-400" />, label: 'Agentic Recon', permissions: [Permission.SCAN_LAUNCH_ACTIVE, Permission.SCAN_LAUNCH_PASSIVE] },
  { id: 'web', icon: <Globe className="w-4 h-4 text-red-400" />, label: 'Web Attacks', permissions: [Permission.RED_EXPLOIT_EXECUTE] },
  { id: 'toolkit', icon: <Wrench className="w-4 h-4 text-red-400" />, label: 'Tool Library', permissions: [Permission.SCAN_READ, Permission.EXECGATE_TIER1_RUN] },
  { id: 'terminal', icon: <Terminal className="w-4 h-4 text-red-500" />, label: 'Kali Console', permissions: [Permission.EXECGATE_TERMINAL] },
  { id: 'exploit', icon: <Sword className="w-4 h-4 text-red-500" />, label: 'Exploit DB', permissions: [Permission.RED_EXPLOIT_EXECUTE, Permission.SCAN_READ] },
  { id: 'payload', icon: <Target className="w-4 h-4 text-red-400" />, label: 'Exploit Forge', permissions: [Permission.RED_PAYLOAD_GENERATE] },
  { id: 'ghidra', icon: <FileCode className="w-4 h-4 text-red-400" />, label: 'Ghidra RE Lab', permissions: [Permission.FORENSICS_ANALYZE, Permission.EXECGATE_TIER2_RUN] },
  { id: 'ctf', icon: <Flag className="w-4 h-4 text-red-500" />, label: 'Capture Loot', permissions: [Permission.RED_LOOT_READ] },
  { id: 'bugbounty', icon: <Target className="w-4 h-4 text-red-400" />, label: 'Bug Bounty', permissions: [Permission.SCAN_LAUNCH_ACTIVE] },
  { id: 'ctf-workflow', icon: <Zap className="w-4 h-4 text-red-400" />, label: 'CTF Workflow', permissions: [Permission.RED_EXPLOIT_EXECUTE] },
  { id: 'decision-engine', icon: <Brain className="w-4 h-4 text-purple-400" />, label: 'AI Decision Engine', permissions: [Permission.NEXUS_MISSION_PLAN] },
  { id: 'attackgraph', icon: <Target className="w-4 h-4 text-red-400" />, label: 'Attack Chain Graph', permissions: [Permission.INCIDENT_READ, Permission.SCAN_READ] },
  { id: 'process-manager', icon: <Activity className="w-4 h-4 text-emerald-400" />, label: 'Process Manager', permissions: [Permission.EXECGATE_TIER2_RUN] },
  { id: 'strix-tools', icon: <Layers className="w-4 h-4 text-cyan-400" />, label: 'Strix Tools', permissions: [Permission.RED_EXPLOIT_EXECUTE] },
  { divider: true },
  { section: '🟡 SPECIALIZED OPS' },
  { id: 'cloud-security', icon: <Cloud className="w-4 h-4 text-sky-400" />, label: 'Cloud Security', permissions: [Permission.SCAN_LAUNCH_PASSIVE, Permission.SCAN_LAUNCH_ACTIVE] },
  { id: 'api-security', icon: <Shield className="w-4 h-4 text-blue-400" />, label: 'API Security', permissions: [Permission.SCAN_LAUNCH_ACTIVE] },
  { id: 'osint', icon: <Search className="w-4 h-4 text-emerald-400" />, label: 'OSINT Suite', permissions: [Permission.SCAN_LAUNCH_PASSIVE] },
  { id: 'file-upload', icon: <Upload className="w-4 h-4 text-amber-400" />, label: 'Upload Testing', permissions: [Permission.RED_EXPLOIT_EXECUTE] },
  { divider: true },
  { section: '🟢 POST-EXPLOITATION' },
  { id: 'linux-pe', icon: <Terminal className="w-4 h-4 text-red-400" />, label: 'Linux PE', permissions: [Permission.EXECGATE_TIER3_RUN] },
  { id: 'windows-pe', icon: <Shield className="w-4 h-4 text-blue-400" />, label: 'Windows PE', permissions: [Permission.EXECGATE_TIER3_RUN] },
  { id: 'pivoting', icon: <Globe className="w-4 h-4 text-cyan-400" />, label: 'Pivoting', permissions: [Permission.RED_C2_CONTROL] },
  { divider: true },
  { section: '⚡ PHASE 9 - ADVANCED' },
  { id: 'ad-security', icon: <Server className="w-4 h-4 text-orange-400" />, label: 'AD / Kerberos', permissions: [Permission.RED_EXPLOIT_EXECUTE] },
  { id: 'container-security', icon: <Container className="w-4 h-4 text-cyan-400" />, label: 'Container / K8s', permissions: [Permission.SCAN_LAUNCH_ACTIVE] },
  { id: 'wireless-iot', icon: <Wifi className="w-4 h-4 text-emerald-400" />, label: 'Wireless / IoT', permissions: [Permission.SCAN_LAUNCH_ACTIVE] },
  { id: 'final-integration', icon: <Layers className="w-4 h-4 text-purple-400" />, label: 'Final Integration', permissions: [Permission.NEXUS_MISSION_PLAN] },
  { divider: true },
  { section: '🔵 DEFENSIVE OPS' },
  { id: 'soc-dashboard', icon: <BarChart3 className="w-4 h-4 text-blue-400" />, label: 'SOC Dashboard', permissions: [Permission.ORG_READ, Permission.WS_READ] },
  { id: 'siem', icon: <Activity className="w-4 h-4 text-blue-400" />, label: 'Live SIEM', permissions: [Permission.ORG_AUDIT_READ, Permission.INCIDENT_READ] },
  { id: 'alerts', icon: <ShieldAlert className="w-4 h-4 text-orange-400" />, label: 'Alert Queue', permissions: [Permission.INCIDENT_READ, Permission.ORG_READ] },
  { id: 'incidents', icon: <Radio className="w-4 h-4 text-cyan-400" />, label: 'Incidents', permissions: [Permission.INCIDENT_READ, Permission.ORG_READ] },
  { id: 'defense', icon: <Shield className="w-4 h-4 text-blue-500" />, label: 'Active Defense', permissions: [Permission.INCIDENT_CONTAINMENT] },
  { id: 'ir', icon: <Zap className="w-4 h-4 text-cyan-400" />, label: 'Incident Response', permissions: [Permission.INCIDENT_READ, Permission.FORENSICS_ANALYZE] },
  { id: 'rules', icon: <Shield className="w-4 h-4 text-blue-400" />, label: 'Sovereignty', permissions: [Permission.AUTOMATION_RULE_READ] },
  { id: 'attack-graph', icon: <Target className="w-4 h-4 text-blue-400" />, label: 'ATT&CK Navigator', permissions: [Permission.INCIDENT_READ, Permission.SCAN_READ] },
  { id: 'metrics', icon: <Users className="w-4 h-4 text-blue-400" />, label: 'SOC Metrics', permissions: [Permission.ORG_READ, Permission.WS_READ] },
  { divider: true },
  { section: '🧠 AI INTELLIGENCE' },
  { id: 'learning', icon: <BookOpen className="w-4 h-4 text-purple-400" />, label: 'Agent Memory', permissions: [Permission.NEXUS_MEMORY_READ] },
  { id: 'threat', icon: <Search className="w-4 h-4 text-purple-400" />, label: 'Threat Intel', permissions: [Permission.SCAN_READ, Permission.INCIDENT_READ] },
  { id: 'network', icon: <Globe className="w-4 h-4 text-purple-400" />, label: 'Network Map', permissions: [Permission.WS_READ, Permission.SCAN_READ] },
  { id: 'forensic', icon: <Database className="w-4 h-4 text-purple-400" />, label: 'Forensic Lab', permissions: [Permission.FORENSICS_ANALYZE] },
  { id: 'report', icon: <FileText className="w-4 h-4 text-purple-400" />, label: 'Generate Intel', action: 'report', permissions: [Permission.VULN_EXPORT] },
];

export default function LeftSidebar({
  config,
  activeTab,
  stats,
  onNavigate,
  onReport,
  riskChartData,
  effectivePermissions: propPermissions,
}: LeftSidebarProps) {
  const tenant = useTenant();
  const perms = propPermissions ?? tenant.effectivePermissions;
  const failClosed = propPermissions === undefined && (tenant.tenantLoading || tenant.isDemoMode || !tenant.activeContext);

  const isVisible = (item: NavItem): boolean => {
    if (item.allowWithoutContext) return true;
    if (failClosed) return false;
    if (!item.permissions || item.permissions.length === 0) return false;
    return hasAnyPermission(perms, item.permissions);
  };

  // Group into sections so empty sections and orphan dividers are omitted cleanly
  const visibleItems: NavItem[] = [];
  let pendingSection: NavItem | null = null;
  let pendingDivider = false;

  for (const item of NAVIGATION) {
    if (item.divider) {
      pendingDivider = visibleItems.length > 0;
      pendingSection = null;
      continue;
    }
    if (item.section) {
      pendingSection = item;
      continue;
    }
    if (isVisible(item)) {
      if (pendingDivider) {
        visibleItems.push({ divider: true });
        pendingDivider = false;
      }
      if (pendingSection) {
        visibleItems.push(pendingSection);
        pendingSection = null;
      }
      visibleItems.push(item);
    }
  }

  return (
    <div className="w-64 bg-deep border-r border-slate-800/50 flex flex-col z-20 shadow-2xl overflow-hidden">
      <div className="p-6 border-b border-slate-800/50">
        <h1 className="text-2xl font-black tracking-tighter text-white flex items-center gap-2 italic">
          <ShieldAlert className="text-cyber-lime w-6 h-6" />
          AEGIS<span className="text-nexus-blue">CORE</span>
        </h1>
        <div className="mt-3 flex flex-col gap-1">
          <div className="flex items-center gap-2">
            <div className={`w-1.5 h-1.5 rounded-full animate-pulse ${
              config.hexstrikeMode === 'gemini' ? 'bg-nexus-blue' :
              config.hexstrikeMode === 'deepseek' ? 'bg-cyber-lime' :
              config.hexstrikeMode === 'claude' ? 'bg-purple-400' :
              config.hexstrikeMode === 'grok' ? 'bg-cyan-400' :
              'bg-purple-400'
            }`} />
            <span className="text-[8px] font-black text-white uppercase tracking-widest">Neural Link: Active</span>
          </div>
          <div className={`text-[7px] uppercase font-bold tracking-widest px-2 py-0.5 bg-ink/50 border rounded truncate ${
            config.hexstrikeMode === 'gemini' ? 'text-nexus-blue border-nexus-blue/30' :
            config.hexstrikeMode === 'deepseek' ? 'text-cyber-lime border-cyber-lime/30' :
            config.hexstrikeMode === 'claude' ? 'text-purple-400 border-purple-400/30' :
            config.hexstrikeMode === 'grok' ? 'text-cyan-400 border-cyan-400/30' :
            'text-purple-400 border-purple-400/30'
          }`}>
            {config.geminiModel || config.grokModel || (config.hexstrikeMode === 'deepseek' ? 'deepseek/deepseek-chat' : 'Auto-Negotiating...')}
          </div>
        </div>
      </div>

      <nav className="flex-1 p-4 space-y-1 overflow-y-auto custom-scrollbar">
        {visibleItems.map((item, idx) => {
          if (item.divider) return <div key={`div-${idx}`} className="h-[1px] bg-slate-800 my-3 mx-2" />;
          if (item.section) return <div key={`sec-${idx}`} className="text-[10px] text-slate-500 font-bold uppercase tracking-widest mt-4 mb-2 px-4">{item.section}</div>;

          const isSelected = activeTab === item.id;
          return (
            <button
              key={item.id}
              onClick={() => item.action === 'report' ? onReport() : onNavigate(item.id!)}
              className={`w-full flex items-center gap-3 px-4 py-2 rounded-md transition-all text-sm font-medium ${
                isSelected
                  ? 'bg-nexus-blue/10 text-white border-l-2 border-nexus-blue'
                  : 'text-text-dim hover:text-white hover:bg-panel/50'
              }`}
            >
              {item.icon}
              {item.label}
              {item.id === 'alerts' && (stats.alerts_count || 0) > 0 && (
                <span className="ml-auto bg-alert-red/20 text-alert-red text-[10px] px-1.5 py-0.5 rounded border border-alert-red/30">
                  {stats.alerts_count}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      <div className="p-4 border-t border-slate-800/50 bg-ink/30">
        <h3 className="text-[10px] font-bold text-text-dim uppercase mb-3 flex items-center gap-2 tracking-widest">
          <Activity className="w-3 h-3" /> Real-time Risk
        </h3>
        {riskChartData.length > 0 ? (
          <div className="h-20 rounded-lg overflow-hidden">
            <ResponsiveContainer width="100%" height="100%">
                <LineChart data={riskChartData}>
                  <Line type="monotone" dataKey="risk" stroke="#ff2255" strokeWidth={2} dot={false} />
                </LineChart>
            </ResponsiveContainer>
          </div>
        ) : (
          <div className="h-20 rounded-lg border border-dashed border-slate-800/80 bg-black/20 flex items-center justify-center px-3 text-center">
            <span className="text-[9px] font-mono text-slate-500 uppercase tracking-wider">
              Telemetry unavailable
            </span>
          </div>
        )}
        <div className="flex justify-between items-center mt-3">
          <span className="text-[8px] font-bold text-slate-600 uppercase tracking-widest">Baseline Monitor</span>
          <span
            className={`text-[8px] font-black uppercase tracking-widest ${
              riskChartData.length > 0 ? 'text-cyber-lime animate-pulse' : 'text-slate-500'
            }`}
          >
            {riskChartData.length > 0 ? 'Live Telemetry' : 'No Samples'}
          </span>
        </div>
      </div>
    </div>
  );
}
