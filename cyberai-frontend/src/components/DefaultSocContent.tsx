import React, { useState } from 'react';
import {
  Globe, Power, BarChart3, Radar, Building2, ShieldAlert,
  CheckCircle2, Sparkles, Terminal, ShieldCheck, X, ArrowRight,
} from 'lucide-react';
import SecurityOverviewCard from './SecurityOverviewCard';
import { PieChart, Pie, Cell, ResponsiveContainer } from 'recharts';
import { Can } from './Can';
import { useTenant } from '../context/TenantContext';
import { Permission } from '../utils/permissions';

interface DefaultSocContentProps {
  stats: Record<string, any>;
  backendOnline: boolean;
  discoveredAssets: any[];
  onSetTab: (tab: string) => void;
  onOpenSettings?: () => void;
  onEmergencyLockdown: () => void;
  onDiscoverNetwork?: () => void;
  isDiscovering?: boolean;
}

export default function DefaultSocContent({
  stats, backendOnline, discoveredAssets, onSetTab, onOpenSettings, onEmergencyLockdown, onDiscoverNetwork, isDiscovering
}: DefaultSocContentProps) {
  const {
    organizations,
    workspaces,
    activeContext,
    tenantSelectionRequired,
    tenantError,
    isDemoMode,
    selectOrganization,
    selectWorkspace,
  } = useTenant();

  const safeStats = stats || {};
  const assets = Array.isArray(discoveredAssets) ? discoveredAssets : [];
  const [guideDismissed, setGuideDismissed] = useState<boolean>(() => {
    try {
      return localStorage.getItem('cyberai_onboarding_dismissed') === 'true';
    } catch {
      return false;
    }
  });
  const toggleGuide = (dismiss: boolean) => {
    setGuideDismissed(dismiss);
    try {
      localStorage.setItem('cyberai_onboarding_dismissed', String(dismiss));
    } catch { /* ignore */ }
  };

  const linkedToolsCount = Object.values(safeStats.kali_tools || {}).filter(Boolean).length;
  const hasApiKeys = Object.values(safeStats.ai_models || {}).some(Boolean);
  const hasWorkspaceScope = Boolean(activeContext?.organization_id && activeContext?.workspace_id);
  const hasScannedOrAssets = assets.length > 0 || (safeStats.scan_count || 0) > 0;
  const realRisk = Math.min(100, Math.round(
    (((safeStats.threats_active || 0) * 15) + ((safeStats.alerts_count || 0) * 3))
  ));
  const gaugeData = [{ value: realRisk }, { value: 100 - realRisk }];

  return (
    <>
      {isDemoMode && (
        <div className="mb-6 bg-amber-500/10 border border-amber-500/30 rounded-2xl p-4 flex items-center gap-3 text-amber-200 text-xs font-mono">
          <ShieldAlert className="w-5 h-5 text-amber-400 shrink-0" />
          <div>
            <strong className="uppercase tracking-wider">Isolated Demo Mode (Offline):</strong> Authenticated API calls, tenant data, and privileged operations are disabled. Sign in with an authorized account to access tenant resources.
          </div>
        </div>
      )}

      {!isDemoMode && tenantError && (
        <div className="mb-6 bg-alert-red/10 border border-alert-red/30 rounded-2xl p-4 text-alert-red text-xs font-mono">
          <strong>Tenant Context Error:</strong> {tenantError}
        </div>
      )}

      {!isDemoMode && tenantSelectionRequired && (
        <div className="mb-8 bg-panel/40 border border-nexus-blue/40 rounded-2xl p-6 space-y-4">
          <div className="flex items-center gap-3">
            <Building2 className="w-5 h-5 text-nexus-blue" />
            <div>
              <h3 className="text-sm font-black text-white uppercase tracking-wider">Tenant Selection Required</h3>
              <p className="text-xs text-text-dim">
                {organizations.length === 0
                  ? 'Your account does not currently have any active Organization or Workspace memberships. Contact an organization administrator to be invited.'
                  : 'Select an authorized Organization (and optional Workspace) to load tenant-scoped security operations.'}
              </p>
            </div>
          </div>
          {organizations.length > 0 && (
            <div className="flex flex-wrap gap-3">
              {organizations.map((org) => {
                const orgWs = workspaces.filter((w) => w.organization_id === org.id);
                return (
                  <div key={org.id} className="bg-ink/70 border border-slate-700/60 rounded-xl p-3 flex flex-col gap-2 min-w-[220px]">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-bold text-white">{org.name}</span>
                      <span className="text-[9px] font-mono uppercase px-2 py-0.5 rounded bg-nexus-blue/20 text-nexus-blue border border-nexus-blue/30">
                        {org.role}
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => void selectOrganization(org.id)}
                      className="px-3 py-1.5 bg-nexus-blue/20 hover:bg-nexus-blue text-nexus-blue hover:text-white border border-nexus-blue/30 rounded-lg text-[10px] font-black uppercase tracking-wider transition-all"
                    >
                      Enter {org.name}
                    </button>
                    {orgWs.length > 0 && (
                      <div className="flex flex-wrap gap-1.5 pt-1 border-t border-slate-800">
                        {orgWs.map((ws) => (
                          <button
                            key={ws.id}
                            type="button"
                            onClick={async () => {
                              const ok = await selectOrganization(org.id);
                              if (ok) await selectWorkspace(ws.id);
                            }}
                            className="px-2 py-1 bg-slate-800/80 hover:bg-cyan-500/20 text-slate-300 hover:text-cyan-300 border border-slate-700 rounded text-[9px] font-mono"
                          >
                            {ws.name} ({ws.role})
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      <div className="flex flex-wrap justify-between items-start gap-4 mb-8">
        <div>
          <div className="flex items-center gap-3 mb-2">
            <h2 className="text-3xl font-bold text-white">Enterprise Overview</h2>
            {!isDemoMode && guideDismissed && (
              <button
                type="button"
                onClick={() => toggleGuide(false)}
                className="px-2.5 py-1 rounded-full bg-cyan-500/10 border border-cyan-500/30 text-[11px] font-mono text-cyan-300 hover:bg-cyan-500/20 transition-colors flex items-center gap-1"
              >
                <Sparkles className="w-3 h-3" /> Quick Guide
              </button>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-3 sm:gap-4">
            <div className={`px-3 py-1 bg-panel border ${backendOnline && !isDemoMode ? 'border-cyber-lime/30' : 'border-alert-red/30'} rounded-full flex items-center text-xs font-mono ${backendOnline && !isDemoMode ? 'text-cyber-lime' : 'text-alert-red'}`}>
              <span className="relative flex h-2 w-2 mr-2">
                {backendOnline && !isDemoMode && <span className="animate-ping absolute inline-flex h-full w-full rounded-full opacity-75 bg-cyber-lime" />}
                <span className={`relative inline-flex rounded-full h-2 w-2 ${backendOnline && !isDemoMode ? 'bg-cyber-lime' : 'bg-alert-red'}`} />
              </span>
              {isDemoMode ? 'ISOLATED DEMO MODE' : backendOnline ? 'BACKEND CONNECTED' : 'BACKEND OFFLINE'}
            </div>
            {activeContext?.organization_id && (
              <div className="text-xs font-mono text-slate-300">
                Scope: <span className="text-white font-bold">{activeContext.scope}</span>
              </div>
            )}
            <div className="text-sm text-slate-300">
              Kali Tools: <span className={`font-bold ${linkedToolsCount > 0 ? 'text-cyber-lime' : 'text-slate-400'}`}>
                {linkedToolsCount} ACTIVE
              </span>
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <Can permission={Permission.SCAN_LAUNCH_ACTIVE}>
            {onDiscoverNetwork && (
              <button
                onClick={onDiscoverNetwork}
                disabled={isDiscovering || !backendOnline}
                className="px-6 py-4 bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-400 border border-emerald-500/30 rounded-xl text-[10px] font-black uppercase tracking-widest transition-all flex flex-col items-center disabled:opacity-50"
              >
                <Radar className={`w-5 h-5 mb-1 ${isDiscovering ? 'animate-spin text-emerald-300' : ''}`} />
                <span>{isDiscovering ? 'Scanning Subnet...' : 'Discover Network'}</span>
              </button>
            )}
          </Can>
          <Can permissions={[Permission.ORG_READ, Permission.WS_READ]}>
            <button
              onClick={() => onSetTab('soc-dashboard')}
              className="px-6 py-4 bg-nexus-blue/10 hover:bg-nexus-blue text-nexus-blue hover:text-white border border-nexus-blue/30 rounded-xl text-[10px] font-black uppercase tracking-widest transition-all flex flex-col items-center"
            >
              <BarChart3 className="w-5 h-5 mb-1" />
              <span>SOC Dashboard</span>
            </button>
          </Can>
          <Can permission={Permission.INCIDENT_CONTAINMENT}>
            <button
              className="group relative px-8 py-4 bg-alert-red hover:bg-red-700 text-white font-black rounded-xl shadow-[0_0_20px_rgba(255,34,85,0.4)] transition-all active:scale-95 flex flex-col items-center"
              onClick={onEmergencyLockdown}
            >
              <Power className="w-6 h-6 mb-1" />
              <span className="text-xs uppercase tracking-tighter">Emergency Kill Switch</span>
              <div className="absolute inset-0 rounded-xl border-2 border-white/20 animate-pulse pointer-events-none" />
            </button>
          </Can>
        </div>
      </div>

      {!isDemoMode && !guideDismissed && (
        <section
          aria-label="Quick Start Onboarding Checklist"
          className="mb-8 bg-gradient-to-br from-slate-900/90 via-panel/60 to-slate-900/80 border border-cyan-500/25 rounded-2xl p-5 shadow-xl"
        >
          <div className="flex items-center justify-between gap-3 mb-4">
            <div className="flex items-center gap-2.5">
              <div className="w-8 h-8 rounded-lg bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center text-cyan-300">
                <Sparkles className="w-4 h-4" />
              </div>
              <div>
                <h3 className="text-sm font-bold text-white tracking-wide">Quick Start Workflow</h3>
                <p className="text-xs text-slate-300">Three steps to verify scope, tools, and your first safe assessment.</p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => toggleGuide(true)}
              aria-label="Dismiss Quick Guide"
              className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800/80 transition-colors"
              title="Dismiss Quick Guide"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className={`rounded-xl border p-4 transition-colors ${hasWorkspaceScope ? 'bg-emerald-500/5 border-emerald-500/30' : 'bg-ink/60 border-slate-800'}`}>
              <div className="flex items-center justify-between mb-1.5">
                <span className="text-[11px] font-mono uppercase tracking-wider text-cyan-300">Step 1 · Tenant Scope</span>
                {hasWorkspaceScope && <CheckCircle2 className="w-4 h-4 text-cyber-lime" />}
              </div>
              <p className="text-xs font-semibold text-white mb-1">Confirm Organization & Workspace</p>
              <p className="text-xs text-slate-300 mb-3">
                {hasWorkspaceScope
                  ? `Active workspace scope ready (${activeContext?.scope}). Configure authorized IPs in Settings.`
                  : 'Select a workspace from the top bar so scans stay strictly scope-bounded.'}
              </p>
              <button
                type="button"
                onClick={() => onSetTab('network')}
                className="text-xs font-semibold text-cyan-300 hover:text-white flex items-center gap-1 transition-colors"
              >
                Review Target Map <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>

            <div className={`rounded-xl border p-4 transition-colors ${hasApiKeys && linkedToolsCount > 0 ? 'bg-emerald-500/5 border-emerald-500/30' : 'bg-ink/60 border-slate-800'}`}>
              <div className="flex items-center justify-between mb-1.5">
                <span className="text-[11px] font-mono uppercase tracking-wider text-cyan-300">Step 2 · Toolchain & AI Keys</span>
                {hasApiKeys && linkedToolsCount > 0 && <CheckCircle2 className="w-4 h-4 text-cyber-lime" />}
              </div>
              <p className="text-xs font-semibold text-white mb-1">Inspect Host & Provider Readiness</p>
              <p className="text-xs text-slate-300 mb-3">
                {linkedToolsCount > 0
                  ? `${linkedToolsCount} local security binaries verified ready${hasApiKeys ? ' and AI provider keys configured' : ' — add an AI API key to activate NEXUS'}.`
                  : 'Check installed binaries, AI provider keys, and integration health.'}
              </p>
              <div className="flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  onClick={() => onSetTab('toolkit')}
                  className="text-xs font-semibold text-cyan-300 hover:text-white flex items-center gap-1 transition-colors"
                >
                  Open Tool Library <ArrowRight className="w-3.5 h-3.5" />
                </button>
                {onOpenSettings && (
                  <button
                    type="button"
                    onClick={onOpenSettings}
                    className={`px-2.5 py-1 rounded-md text-[11px] font-semibold transition-colors ${
                      hasApiKeys
                        ? 'bg-slate-800/80 hover:bg-slate-700 text-slate-200'
                        : 'bg-amber-500/20 hover:bg-amber-500/30 text-amber-200 border border-amber-500/40'
                    }`}
                  >
                    {hasApiKeys ? 'Manage API Keys' : 'Add API Key'}
                  </button>
                )}
              </div>
            </div>

            <div className={`rounded-xl border p-4 transition-colors ${hasScannedOrAssets ? 'bg-emerald-500/5 border-emerald-500/30' : 'bg-ink/60 border-slate-800'}`}>
              <div className="flex items-center justify-between mb-1.5">
                <span className="text-[11px] font-mono uppercase tracking-wider text-cyan-300">Step 3 · Operate</span>
                {hasScannedOrAssets && <CheckCircle2 className="w-4 h-4 text-cyber-lime" />}
              </div>
              <p className="text-xs font-semibold text-white mb-1">Launch Recon, RE, or Threat Check</p>
              <p className="text-xs text-slate-300 mb-3">
                Jump directly into authorized recon, drag-and-drop binary RE, or CVE lookups.
              </p>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => onSetTab('recon')}
                  className="px-2.5 py-1 rounded-md bg-nexus-blue/20 hover:bg-nexus-blue text-blue-200 hover:text-white text-[11px] font-semibold transition-colors flex items-center gap-1"
                >
                  <Terminal className="w-3 h-3" /> Recon
                </button>
                <button
                  type="button"
                  onClick={() => onSetTab('ghidra')}
                  className="px-2.5 py-1 rounded-md bg-purple-500/20 hover:bg-purple-500 text-purple-200 hover:text-white text-[11px] font-semibold transition-colors flex items-center gap-1"
                >
                  <ShieldCheck className="w-3 h-3" /> Ghidra Lab
                </button>
              </div>
            </div>
          </div>
        </section>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-4 gap-6 mb-8">
        <div className="lg:col-span-1 bg-slate-900/80 border border-border rounded-2xl p-6 flex flex-col items-center justify-center relative overflow-hidden">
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
              <span className="text-2xl font-black text-white">
                {backendOnline && !isDemoMode ? `${realRisk}%` : '--'}
              </span>
              <span className="text-[10px] text-text-dim uppercase">
                {backendOnline && !isDemoMode ? 'Threat Level' : 'Unavailable'}
              </span>
            </div>
          </div>
        </div>

        <div className="lg:col-span-3 bg-panel/30 border border-border rounded-2xl p-6 flex flex-wrap items-center justify-between gap-6">
          <div className="flex flex-wrap gap-6 sm:gap-10">
            <div>
              <span className="text-xs text-text-dim font-bold uppercase block mb-1">Monitored Hosts</span>
              <span className="text-3xl font-black text-white">
                {backendOnline && !isDemoMode ? (assets.length > 0 ? assets.length : (safeStats.hosts_monitored || 0)) : '--'}
              </span>
            </div>
            <div>
              <span className="text-xs text-text-dim font-bold uppercase block mb-1">Active Threats</span>
              <span className="text-3xl font-black text-alert-red">
                {backendOnline && !isDemoMode ? (safeStats.threats_active || 0) : '--'}
              </span>
            </div>
            <div>
              <span className="text-xs text-text-dim font-bold uppercase block mb-1">Blocked IPs</span>
              <span className="text-3xl font-black text-nexus-blue">
                {backendOnline && !isDemoMode ? (safeStats.attacks_blocked || 0) : '--'}
              </span>
            </div>
            <div>
              <span className="text-xs text-text-dim font-bold uppercase block mb-1">Scans Run</span>
              <span className="text-3xl font-black text-purple-400">
                {backendOnline && !isDemoMode ? (safeStats.scan_count || 0) : '--'}
              </span>
            </div>
          </div>
          <div className="text-right space-y-2">
            {Object.entries(safeStats.ai_models || {}).filter(([, v]) => v).map(([k]) => (
              <div key={k} className="text-[10px] font-mono text-cyber-lime bg-cyber-lime/10 px-3 py-1 rounded inline-block border border-cyber-lime/30 ml-2 uppercase">
                {k}: Linked
              </div>
            ))}
            {Object.entries(safeStats.ai_models || {}).filter(([, v]) => v).length === 0 && (
              <div className="text-[10px] font-mono text-slate-500 bg-slate-900 px-3 py-1 rounded inline-block border border-slate-800">
                No API Keys Configured
              </div>
            )}
          </div>
        </div>
      </div>

      {assets.length === 0 ? (
        <div className="border-2 border-dashed border-slate-700/70 bg-panel/15 rounded-2xl p-10 sm:p-14 flex flex-col items-center justify-center text-center">
          <Globe className="w-12 h-12 text-slate-400 mb-4" />
          <h3 className="text-lg font-black text-slate-200 uppercase tracking-widest mb-2">No Asset Data Available</h3>
          <p className="text-xs text-slate-300 max-w-md leading-relaxed">
            Run an autonomous network sweep or use the Kali Console to discover authorized targets. Live host findings and telemetry will appear here automatically.
          </p>
          <Can permission={Permission.SCAN_LAUNCH_ACTIVE}>
            <div className="flex flex-wrap justify-center gap-3 mt-6">
              {onDiscoverNetwork && (
                <button
                  onClick={onDiscoverNetwork}
                  disabled={isDiscovering}
                  className="px-5 py-2.5 bg-emerald-500/15 hover:bg-emerald-500 text-emerald-300 hover:text-white border border-emerald-500/40 rounded-xl text-xs font-bold uppercase tracking-wider transition-all flex items-center gap-2"
                >
                  <Radar className={`w-4 h-4 ${isDiscovering ? 'animate-spin' : ''}`} />
                  <span>{isDiscovering ? 'Discovering Network...' : 'Scan Local Subnet Now'}</span>
                </button>
              )}
              <button
                onClick={() => onSetTab('recon')}
                className="px-5 py-2.5 bg-nexus-blue/15 hover:bg-nexus-blue text-blue-300 hover:text-white border border-nexus-blue/40 rounded-xl text-xs font-bold uppercase tracking-wider transition-all"
              >
                Launch Reconnaissance
              </button>
            </div>
          </Can>
        </div>
      ) : (
        <>
          <div className="flex flex-wrap items-center justify-between gap-3 mb-4 bg-cyan-950/40 border border-cyan-500/30 rounded-xl p-3">
            <div className="flex items-center gap-2">
              <Radar className="w-4 h-4 text-cyan-400 shrink-0" />
              <span className="text-xs font-mono text-cyan-100">
                Real-time continuous 60s network daemon active — {assets.length} devices mapped across all interfaces.
              </span>
            </div>
            <Can permissions={[Permission.WS_READ, Permission.SCAN_READ]}>
              <button
                onClick={() => onSetTab('network')}
                className="px-3 py-1.5 bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-200 border border-cyan-500/50 rounded-lg text-xs font-mono font-bold flex items-center gap-1.5 cursor-pointer transition-all"
              >
                <Globe className="w-3.5 h-3.5" /> Open Network Radar View
              </button>
            </Can>
          </div>
          <div className="grid grid-cols-1 xl:grid-cols-2 2xl:grid-cols-3 gap-6">
            {assets.map((asset: any) => (
              <SecurityOverviewCard
                key={asset.id || asset.ip}
                ip={asset.ip}
                deviceName={asset.deviceName || asset.name}
                os={asset.os || 'Linux / Network Asset'}
                healthStatus={asset.healthStatus || asset.health || 'Secure'}
                riskLevel={asset.riskLevel || asset.risk || 'Low'}
              />
            ))}
          </div>
        </>
      )}
    </>
  );
}
