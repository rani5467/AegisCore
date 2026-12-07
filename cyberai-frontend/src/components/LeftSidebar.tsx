import React, { useMemo, useState } from 'react';
import {
  Activity, Globe, ShieldAlert, Terminal, Sword, Target, Flag, Shield,
  Search, BookOpen, FileText, Cpu, Zap, Database, Wrench, BarChart3, Radio,
  Users, Brain, Cloud, Upload, Server, Container, Wifi, Layers, FileCode,
  ChevronDown, ChevronRight, Compass, KeyRound, Command, PanelLeftClose, PanelLeftOpen,
} from 'lucide-react';
import { LineChart, Line, ResponsiveContainer } from 'recharts';
import { useTenant } from '../context/TenantContext';
import { hasAnyPermission } from '../utils/permissions';
import { NAV_GROUPS, NAV_ITEMS, NavGroupId, NavItemDef } from '../data/navigation';

interface LeftSidebarProps {
  config: Record<string, any>;
  activeTab: string;
  stats: Record<string, any>;
  onNavigate: (tab: string) => void;
  onReport: () => void;
  onOpenPalette?: () => void;
  riskChartData: { t: string; risk: number }[];
  effectivePermissions?: readonly string[];
  compact?: boolean;
  onToggleCompact?: () => void;
}

const ITEM_ICONS: Record<string, React.ReactNode> = {
  soc: <Globe className="w-4 h-4 text-cyan-400" />,
  dashboard: <FileText className="w-4 h-4 text-sky-400" />,
  recon: <Cpu className="w-4 h-4 text-red-400" />,
  web: <Globe className="w-4 h-4 text-red-400" />,
  toolkit: <Wrench className="w-4 h-4 text-red-400" />,
  terminal: <Terminal className="w-4 h-4 text-red-500" />,
  exploit: <Sword className="w-4 h-4 text-red-500" />,
  payload: <Target className="w-4 h-4 text-red-400" />,
  ghidra: <FileCode className="w-4 h-4 text-red-400" />,
  ctf: <Flag className="w-4 h-4 text-red-500" />,
  bugbounty: <Target className="w-4 h-4 text-red-400" />,
  'ctf-workflow': <Zap className="w-4 h-4 text-red-400" />,
  'decision-engine': <Brain className="w-4 h-4 text-purple-400" />,
  attackgraph: <Target className="w-4 h-4 text-red-400" />,
  'process-manager': <Activity className="w-4 h-4 text-emerald-400" />,
  'strix-tools': <Layers className="w-4 h-4 text-cyan-400" />,
  'cloud-security': <Cloud className="w-4 h-4 text-sky-400" />,
  'api-security': <Shield className="w-4 h-4 text-blue-400" />,
  osint: <Search className="w-4 h-4 text-emerald-400" />,
  'file-upload': <Upload className="w-4 h-4 text-amber-400" />,
  'linux-pe': <Terminal className="w-4 h-4 text-red-400" />,
  'windows-pe': <Shield className="w-4 h-4 text-blue-400" />,
  pivoting: <Globe className="w-4 h-4 text-cyan-400" />,
  'ad-security': <Server className="w-4 h-4 text-orange-400" />,
  'container-security': <Container className="w-4 h-4 text-cyan-400" />,
  'wireless-iot': <Wifi className="w-4 h-4 text-emerald-400" />,
  'final-integration': <Layers className="w-4 h-4 text-purple-400" />,
  'soc-dashboard': <BarChart3 className="w-4 h-4 text-blue-400" />,
  siem: <Activity className="w-4 h-4 text-blue-400" />,
  alerts: <ShieldAlert className="w-4 h-4 text-orange-400" />,
  incidents: <Radio className="w-4 h-4 text-cyan-400" />,
  defense: <Shield className="w-4 h-4 text-blue-500" />,
  ir: <Zap className="w-4 h-4 text-cyan-400" />,
  rules: <Shield className="w-4 h-4 text-blue-400" />,
  'attack-graph': <Target className="w-4 h-4 text-blue-400" />,
  metrics: <Users className="w-4 h-4 text-blue-400" />,
  learning: <BookOpen className="w-4 h-4 text-purple-400" />,
  threat: <Search className="w-4 h-4 text-purple-400" />,
  network: <Globe className="w-4 h-4 text-purple-400" />,
  forensic: <Database className="w-4 h-4 text-purple-400" />,
  automation: <Zap className="w-4 h-4 text-cyan-400" />,
  'vuln-aggregator': <BarChart3 className="w-4 h-4 text-amber-400" />,
  'report-generator': <FileText className="w-4 h-4 text-purple-400" />,
  report: <FileText className="w-4 h-4 text-purple-400" />,
};

const GROUP_ICONS: Record<NavGroupId, React.ReactNode> = {
  command: <Compass className="w-3.5 h-3.5 text-cyan-400" />,
  offensive: <Sword className="w-3.5 h-3.5 text-red-400" />,
  specialized: <Cloud className="w-3.5 h-3.5 text-amber-400" />,
  postex: <KeyRound className="w-3.5 h-3.5 text-emerald-400" />,
  defensive: <Shield className="w-3.5 h-3.5 text-blue-400" />,
  automation: <Brain className="w-3.5 h-3.5 text-purple-400" />,
};

const COLLAPSED_STORAGE_KEY = 'cyberai_nav_collapsed';

function loadCollapsedGroups(): Record<string, boolean> {
  try {
    const raw = localStorage.getItem(COLLAPSED_STORAGE_KEY);
    return raw ? JSON.parse(raw) : {};
  } catch {
    return {};
  }
}

export default function LeftSidebar({
  config,
  activeTab,
  stats,
  onNavigate,
  onReport,
  onOpenPalette,
  riskChartData,
  effectivePermissions: propPermissions,
  compact = false,
  onToggleCompact,
}: LeftSidebarProps) {
  const tenant = useTenant();
  const perms = propPermissions ?? tenant.effectivePermissions;
  const failClosed = propPermissions === undefined && (tenant.tenantLoading || tenant.isDemoMode || !tenant.activeContext);

  const [navFilter, setNavFilter] = useState('');
  const [collapsedGroups, setCollapsedGroups] = useState<Record<string, boolean>>(loadCollapsedGroups);

  const toggleGroup = (groupId: string) => {
    setCollapsedGroups((prev) => {
      const next = { ...prev, [groupId]: !prev[groupId] };
      try {
        localStorage.setItem(COLLAPSED_STORAGE_KEY, JSON.stringify(next));
      } catch { /* ignore */ }
      return next;
    });
  };

  const isVisible = (item: NavItemDef): boolean => {
    if (item.allowWithoutContext) return true;
    if (failClosed) return false;
    if (!item.permissions || item.permissions.length === 0) return false;
    return hasAnyPermission(perms, item.permissions);
  };

  const groupedSections = useMemo(() => {
    const query = navFilter.trim().toLowerCase();
    return NAV_GROUPS.map((group) => {
      const items = NAV_ITEMS.filter((item) => {
        if (item.group !== group.id || !isVisible(item)) return false;
        if (!query) return true;
        return (
          item.label.toLowerCase().includes(query) ||
          (item.description || '').toLowerCase().includes(query) ||
          item.id.toLowerCase().includes(query) ||
          (item.keywords || []).some((k) => k.toLowerCase().includes(query))
        );
      });
      return { ...group, items };
    }).filter((sec) => sec.items.length > 0);
  }, [failClosed, navFilter, perms]);

  const modelLabel =
    config.hexstrikePrimaryModel ||
    config.geminiModel ||
    config.grokModel ||
    (config.hexstrikeMode === 'deepseek' ? 'deepseek/deepseek-chat' : 'Auto-Negotiating...');

  return (
    <aside
      data-testid="left-sidebar"
      data-compact={compact ? 'true' : 'false'}
      className={`${compact ? 'w-16' : 'w-64'} shrink-0 bg-deep border-r border-slate-800/60 flex flex-col z-20 shadow-2xl overflow-hidden transition-[width] duration-150`}
    >
      <div className={`${compact ? 'px-2.5 py-3.5' : 'px-5 py-4'} border-b border-slate-800/60`}>
        <div className={`flex items-center ${compact ? 'flex-col gap-2' : 'justify-between gap-2'}`}>
          <h1 className="text-xl font-black tracking-tight text-white flex items-center gap-2 italic">
            <ShieldAlert className="text-cyber-lime w-5 h-5 shrink-0" />
            {!compact && (
              <span>
                AEGIS<span className="text-nexus-blue">CORE</span>
              </span>
            )}
          </h1>
          <div className="flex items-center gap-1">
            {onOpenPalette && !compact && (
              <button
                type="button"
                onClick={onOpenPalette}
                title="Open Quick Jump (Ctrl+K / Cmd+K)"
                aria-label="Open Command Palette"
                className="px-2 py-1 rounded-md bg-ink/80 border border-slate-700/70 hover:border-cyan-400/50 text-[10px] font-mono text-slate-300 hover:text-white flex items-center gap-1 transition-colors"
              >
                <Command className="w-3 h-3 text-cyan-400" />
                K
              </button>
            )}
            {onToggleCompact && (
              <button
                type="button"
                onClick={onToggleCompact}
                aria-label={compact ? 'Expand Sidebar' : 'Collapse Sidebar'}
                title={compact ? 'Expand Left Sidebar (Ctrl+B)' : 'Compact Left Sidebar (Ctrl+B)'}
                className="p-1.5 rounded-md bg-ink/80 border border-slate-700/70 hover:border-cyan-400/50 text-slate-300 hover:text-white transition-colors"
              >
                {compact ? <PanelLeftOpen className="w-3.5 h-3.5" /> : <PanelLeftClose className="w-3.5 h-3.5" />}
              </button>
            )}
          </div>
        </div>
        {!compact && (
          <div className="mt-2.5 flex flex-col gap-1.5">
            <div className="flex items-center gap-2">
              <div
                className={`w-2 h-2 rounded-full animate-pulse ${
                  config.hexstrikeMode === 'gemini' ? 'bg-nexus-blue' :
                  config.hexstrikeMode === 'deepseek' ? 'bg-cyber-lime' :
                  config.hexstrikeMode === 'claude' ? 'bg-purple-400' :
                  config.hexstrikeMode === 'grok' ? 'bg-cyan-400' :
                  'bg-purple-400'
                }`}
              />
              <span className="text-[10px] font-bold text-slate-200 uppercase tracking-wider">Neural Link: Active</span>
            </div>
            <div
              className={`text-[10px] font-mono px-2.5 py-1 bg-ink/60 border rounded-md truncate ${
                config.hexstrikeMode === 'gemini' ? 'text-blue-300 border-nexus-blue/30' :
                config.hexstrikeMode === 'deepseek' ? 'text-emerald-300 border-cyber-lime/30' :
                config.hexstrikeMode === 'claude' ? 'text-purple-300 border-purple-400/30' :
                config.hexstrikeMode === 'grok' ? 'text-cyan-300 border-cyan-400/30' :
                'text-purple-300 border-purple-400/30'
              }`}
              title={modelLabel}
            >
              {modelLabel}
            </div>
          </div>
        )}
      </div>

      {/* Compact inline sidebar filter */}
      {!compact && (
        <div className="px-3 pt-3 pb-1.5">
          <div className="relative flex items-center">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 pointer-events-none" />
            <input
              type="search"
              value={navFilter}
              onChange={(e) => setNavFilter(e.target.value)}
              placeholder="Filter modules..."
              aria-label="Filter navigation modules"
              className="w-full bg-ink/70 border border-slate-800 focus:border-cyan-500/50 rounded-lg pl-8 pr-2.5 py-1.5 text-xs text-slate-200 placeholder-slate-500 outline-none transition-colors"
            />
          </div>
        </div>
      )}

      <nav className={`flex-1 ${compact ? 'px-1.5 py-2 space-y-1' : 'px-3 py-2 space-y-2'} overflow-y-auto custom-scrollbar`} aria-label="Main navigation">
        {compact ? (
          <div className="space-y-1">
            {groupedSections.flatMap((sec) => sec.items).map((item) => {
              const isSelected = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => (item.action === 'report' ? onReport() : onNavigate(item.id))}
                  title={`${item.label}${item.description ? ` — ${item.description}` : ''}`}
                  aria-label={item.label}
                  className={`relative w-full flex items-center justify-center p-2.5 rounded-lg transition-all ${
                    isSelected
                      ? 'bg-nexus-blue/20 text-white border border-nexus-blue/40 shadow-sm'
                      : 'text-slate-300 hover:text-white hover:bg-panel/50'
                  }`}
                >
                  {ITEM_ICONS[item.id] || <Layers className="w-4 h-4 text-slate-400" />}
                  {item.id === 'alerts' && (stats.alerts_count || 0) > 0 && (
                    <span className="absolute top-1.5 right-1.5 w-2 h-2 rounded-full bg-alert-red" />
                  )}
                </button>
              );
            })}
          </div>
        ) : (
          groupedSections.map((section) => {
          const containsActive = section.items.some((item) => item.id === activeTab);
          const isCollapsed = Boolean(collapsedGroups[section.id]) && !navFilter.trim() && !containsActive;

          return (
            <div key={section.id} className="space-y-0.5">
              <button
                type="button"
                aria-expanded={!isCollapsed}
                onClick={() => toggleGroup(section.id)}
                className="w-full flex items-center justify-between px-2.5 py-1.5 rounded-md text-[11px] font-bold uppercase tracking-wider text-slate-400 hover:text-slate-200 hover:bg-panel/40 transition-colors"
              >
                <span className="flex items-center gap-2 min-w-0">
                  {GROUP_ICONS[section.id]}
                  <span className="truncate">{section.label}</span>
                </span>
                {isCollapsed ? (
                  <ChevronRight className="w-3.5 h-3.5 shrink-0 text-slate-500" />
                ) : (
                  <ChevronDown className="w-3.5 h-3.5 shrink-0 text-slate-500" />
                )}
              </button>

              {!isCollapsed && (
                <div className="space-y-0.5 pl-1">
                  {section.items.map((item) => {
                    const isSelected = activeTab === item.id;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        onClick={() => (item.action === 'report' ? onReport() : onNavigate(item.id))}
                        title={item.description}
                        className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-lg transition-all text-[13px] font-medium text-left ${
                          isSelected
                            ? 'bg-nexus-blue/15 text-white border-l-2 border-nexus-blue shadow-sm'
                            : 'text-slate-300 hover:text-white hover:bg-panel/50'
                        }`}
                      >
                        <span className="shrink-0">{ITEM_ICONS[item.id] || <Layers className="w-4 h-4 text-slate-400" />}</span>
                        <span className="truncate">{item.label}</span>
                        {item.id === 'alerts' && (stats.alerts_count || 0) > 0 && (
                          <span className="ml-auto bg-alert-red/20 text-alert-red text-[10px] font-mono font-bold px-1.5 py-0.5 rounded border border-alert-red/30">
                            {stats.alerts_count}
                          </span>
                        )}
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          );
        })
        )}

        {groupedSections.length === 0 && (
          <div className="px-3 py-6 text-center text-xs font-mono text-slate-400">
            No matching modules.
          </div>
        )}
      </nav>

      {!compact ? (
        <div className="p-4 border-t border-slate-800/60 bg-ink/40">
          <h3 className="text-[11px] font-bold text-slate-300 uppercase mb-2.5 flex items-center gap-2 tracking-wider">
            <Activity className="w-3.5 h-3.5 text-cyan-400" /> Real-time Risk
          </h3>
          {riskChartData.length > 0 ? (
            <div className="h-16 rounded-lg overflow-hidden">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={riskChartData}>
                  <Line type="monotone" dataKey="risk" stroke="#ff2255" strokeWidth={2} dot={false} />
                </LineChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-16 rounded-lg border border-dashed border-slate-800 bg-black/20 flex items-center justify-center px-3 text-center">
              <span className="text-[10px] font-mono text-slate-400 uppercase tracking-wider">
                Telemetry unavailable
              </span>
            </div>
          )}
          <div className="flex justify-between items-center mt-2.5">
            <span className="text-[10px] font-semibold text-slate-400 uppercase tracking-wider">Baseline Monitor</span>
            <span
              className={`text-[10px] font-bold uppercase tracking-wider ${
                riskChartData.length > 0 ? 'text-cyber-lime animate-pulse' : 'text-slate-400'
              }`}
            >
              {riskChartData.length > 0 ? 'Live Telemetry' : 'No Samples'}
            </span>
          </div>
        </div>
      ) : (
        <div className="p-3 border-t border-slate-800/60 bg-ink/40 flex flex-col items-center gap-2" title={riskChartData.length > 0 ? 'Live Telemetry Active' : 'Baseline Telemetry Unavailable'}>
          <Activity className={`w-4 h-4 ${riskChartData.length > 0 ? 'text-cyber-lime animate-pulse' : 'text-slate-500'}`} />
        </div>
      )}
    </aside>
  );
}
