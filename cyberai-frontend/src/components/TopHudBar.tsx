import React from 'react';
import {
  Cpu, Zap, Globe, Shield, ShieldAlert, Settings, Lock, AlertTriangle,
  Building2, FolderKanban, LogOut, Search, PanelRightClose, PanelRightOpen, Maximize2, Minimize2,
} from 'lucide-react';
import { useTenant } from '../context/TenantContext';
import { Permission, hasAnyPermission } from '../utils/permissions';
import type { UserInfo } from '../types/tenant';

interface TopHudBarProps {
  config: Record<string, any>;
  backendOnline: boolean;
  clock: string;
  user: UserInfo | null;
  approvalRequest: any;
  sudoRequest: any;
  onOpenModal: () => void;
  onSwitchModel: (id: string) => void;
  onLogout?: () => void;
  onOpenPalette?: () => void;
  drawerOpen?: boolean;
  onToggleDrawer?: () => void;
  agentFullscreen?: boolean;
  onToggleFullscreen?: () => void;
}

const MODELS = [
  { id: 'gemini', icon: <Cpu className="w-3 h-3" />, label: 'GEM' },
  { id: 'deepseek', icon: <Zap className="w-3 h-3" />, label: 'DSK' },
  { id: 'claude', icon: <Cpu className="w-3 h-3" />, label: 'CLA' },
  { id: 'grok', icon: <Zap className="w-3 h-3" />, label: 'GRK' },
  { id: 'cloud', icon: <Globe className="w-3 h-3" />, label: 'OR' },
  { id: 'local', icon: <Shield className="w-3 h-3" />, label: 'LOC' },
];

export default function TopHudBar({
  config,
  backendOnline,
  clock,
  user,
  approvalRequest,
  sudoRequest,
  onOpenModal,
  onSwitchModel,
  onLogout,
  onOpenPalette,
  drawerOpen = true,
  onToggleDrawer,
  agentFullscreen = false,
  onToggleFullscreen,
}: TopHudBarProps) {
  const {
    organizations,
    workspaces,
    activeContext,
    effectivePermissions,
    tenantLoading,
    isDemoMode,
    selectOrganization,
    selectWorkspace,
  } = useTenant();

  const selectedOrgId = activeContext?.organization_id ?? '';
  const selectedWsId = activeContext?.workspace_id ?? '';
  const orgWorkspaces = workspaces.filter((w) => w.organization_id === selectedOrgId);

  const canConfigure =
    !isDemoMode &&
    (hasAnyPermission(effectivePermissions, [
      Permission.ORG_UPDATE,
      Permission.VAULT_METADATA_READ,
    ]) ||
      (!!selectedWsId &&
        hasAnyPermission(effectivePermissions, [
          Permission.WS_WHITELIST_READ,
          Permission.WS_WHITELIST_UPDATE,
        ])));
  const canSwitchModel = !isDemoMode && hasAnyPermission(effectivePermissions, [
    Permission.ORG_UPDATE,
    Permission.NEXUS_MISSION_PLAN,
  ]);

  return (
    <header className="min-h-14 w-full min-w-0 border-b border-slate-800/50 bg-deep/80 backdrop-blur-md px-3 sm:px-5 py-2 z-30 shrink-0 flex flex-col gap-2">
      {/* Row 1: Model Switcher, System Status, Alerts, Settings, Clock, User Identity */}
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2 min-w-0 w-full">
        <div className="flex flex-wrap items-center gap-2 sm:gap-3 min-w-0">
          {canSwitchModel && (
            <div className="flex flex-wrap items-center bg-ink/80 border border-slate-700/50 rounded-lg p-0.5 shadow-inner max-w-full">
              {MODELS.map(m => (
                <button
                  key={m.id}
                  onClick={() => onSwitchModel(m.id)}
                  className={`flex items-center gap-1 px-1.5 sm:px-2 py-1 rounded transition-all text-[9px] font-black tracking-tighter whitespace-nowrap ${config.hexstrikeMode === m.id ? 'bg-purple-600 text-white shadow-md' : 'text-slate-500 hover:text-slate-300'}`}
                  title={`Quick Switch to ${m.id.toUpperCase()}`}
                >
                  {m.icon}
                  {m.label}
                </button>
              ))}
            </div>
          )}

          <div className="flex items-center gap-1.5 shrink-0">
            <div className={`w-2 h-2 rounded-full animate-heartbeat ${backendOnline && !isDemoMode ? 'bg-cyber-lime shadow-[0_0_8px_#00f0c8]' : 'bg-alert-red'}`} />
            <span className="text-[10px] font-mono font-bold uppercase tracking-wider whitespace-nowrap">
              {isDemoMode ? 'ISOLATED DEMO' : backendOnline ? 'SYSTEM ONLINE' : 'SYSTEM OFFLINE'}
            </span>
          </div>

          {approvalRequest && (
            <div className="flex items-center gap-1.5 text-alert-red animate-pulse shrink-0">
              <ShieldAlert className="w-4 h-4" />
              <span className="text-[10px] font-mono font-black uppercase tracking-wider whitespace-nowrap">HITL PENDING</span>
            </div>
          )}
          {sudoRequest && (
            <div className="flex items-center gap-1.5 text-nexus-blue animate-pulse shrink-0">
              <Lock className="w-4 h-4" />
              <span className="text-[10px] font-mono font-black uppercase tracking-wider whitespace-nowrap">ROOT AUTH</span>
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2 sm:gap-3 min-w-0 ml-auto">
          {(config.unrestrictedModeActive === true || config.hexstrikeUnrestricted === true) && !isDemoMode && (
            <div
              className="flex items-center gap-1.5 bg-alert-red/20 border border-alert-red/50 rounded-lg px-2.5 py-1 shrink-0"
              title={config.unrestrictedModeReason || 'Server-reported unrestricted execution mode active'}
            >
              <AlertTriangle className="w-3 h-3 text-alert-red shrink-0" />
              <span className="text-[9px] font-black text-alert-red uppercase tracking-wider whitespace-nowrap">
                UNRESTRICTED (SERVER)
              </span>
            </div>
          )}
          {canConfigure && (
            <button
              onClick={onOpenModal}
              aria-label="Settings"
              className="p-1.5 sm:p-2 border border-slate-700 rounded-lg hover:bg-slate-800 transition-colors shrink-0"
              title="Settings"
            >
              <Settings className="w-4 h-4 text-text-dim" />
            </button>
          )}
          <div className="text-sm sm:text-base font-mono font-bold text-white tracking-tighter bg-ink px-2 py-0.5 sm:px-2.5 sm:py-1 rounded border border-slate-800 shrink-0 whitespace-nowrap">
            {clock}
          </div>
          {user && (
            <div className="flex items-center gap-2 min-w-0">
              <div className="w-7 h-7 bg-nexus-blue/20 rounded-full border border-nexus-blue/40 flex items-center justify-center text-xs font-bold text-nexus-blue shrink-0">
                {user.username?.[0]?.toUpperCase()}
              </div>
              <div className="flex flex-col min-w-0">
                <div className="flex items-center gap-1.5 flex-wrap">
                  <span className="text-[10px] font-black text-white leading-none">{user.username}</span>
                  {user.isDemo ? (
                    <span className="text-[8px] px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-300 border border-amber-500/30 font-mono uppercase whitespace-nowrap">
                      Demo (Offline)
                    </span>
                  ) : user.role === 'admin' ? (
                    <span className="text-[8px] px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700 font-mono uppercase whitespace-nowrap">
                      Platform: admin
                    </span>
                  ) : null}
                </div>
                {!user.isDemo && (
                  <div className="flex items-center gap-1.5 mt-0.5 text-[8px] font-mono text-text-dim uppercase flex-wrap">
                    <span>Org: {activeContext?.organization_role ?? 'none'}</span>
                    <span>·</span>
                    <span>WS: {activeContext?.workspace_role ?? (activeContext?.organization_id ? 'org-only' : 'none')}</span>
                  </div>
                )}
              </div>
              {onLogout && (
                <button
                  type="button"
                  onClick={onLogout}
                  aria-label={user.isDemo ? 'Exit Demo Mode' : 'Sign Out'}
                  title={user.isDemo ? 'Exit Demo Mode' : 'Sign Out'}
                  className="p-1.5 border border-slate-700/70 rounded-lg hover:bg-slate-800 text-slate-400 hover:text-white transition-colors shrink-0"
                >
                  <LogOut className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Row 2: Tenant Context Selectors & Workspace Comfort Utilities */}
      <div className="flex flex-wrap items-center justify-between gap-2 pt-1.5 border-t border-slate-800/40 min-w-0 w-full">
        {!isDemoMode && user ? (
          <div className="flex flex-wrap items-center gap-2 min-w-0 flex-1">
            <div className="flex items-center gap-1.5 bg-ink/80 border border-slate-700/60 rounded-lg px-2.5 py-1 min-w-0 flex-1 sm:flex-initial sm:max-w-[230px]">
              <Building2 className="w-3.5 h-3.5 text-nexus-blue shrink-0" />
              <select
                aria-label="Organization"
                value={selectedOrgId}
                disabled={tenantLoading || organizations.length === 0}
                onChange={(e) => {
                  if (e.target.value) void selectOrganization(e.target.value);
                }}
                className="bg-transparent text-[11px] font-mono text-white outline-none cursor-pointer disabled:opacity-50 min-w-0 w-full truncate"
              >
                {organizations.length === 0 ? (
                  <option value="" className="bg-slate-900">No Organization</option>
                ) : (
                  <>
                    {!selectedOrgId && <option value="" className="bg-slate-900">Select Org...</option>}
                    {organizations.map((org) => (
                      <option key={org.id} value={org.id} className="bg-slate-900">
                        {org.name} ({org.role})
                      </option>
                    ))}
                  </>
                )}
              </select>
            </div>

            <div className="flex items-center gap-1.5 bg-ink/80 border border-slate-700/60 rounded-lg px-2.5 py-1 min-w-0 flex-1 sm:flex-initial sm:max-w-[240px]">
              <FolderKanban className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
              <select
                aria-label="Workspace"
                value={selectedWsId}
                disabled={tenantLoading || !selectedOrgId || orgWorkspaces.length === 0}
                onChange={(e) => {
                  const next = e.target.value || null;
                  void selectWorkspace(next);
                }}
                className="bg-transparent text-[11px] font-mono text-white outline-none cursor-pointer disabled:opacity-50 min-w-0 w-full truncate"
              >
                {!selectedOrgId ? (
                  <option value="" className="bg-slate-900">Select Org First</option>
                ) : orgWorkspaces.length === 0 ? (
                  <option value="" className="bg-slate-900">No Workspace Access</option>
                ) : (
                  <>
                    <option value="" className="bg-slate-900">Org Scope Only</option>
                    {orgWorkspaces.map((ws) => (
                      <option key={ws.id} value={ws.id} className="bg-slate-900">
                        {ws.name} ({ws.role})
                      </option>
                    ))}
                  </>
                )}
              </select>
            </div>
          </div>
        ) : <div />}

        {(onOpenPalette || onToggleDrawer) && (
          <div className="flex items-center gap-2 shrink-0 ml-auto">
            {onOpenPalette && (
              <button
                type="button"
                onClick={onOpenPalette}
                aria-label="Quick Jump"
                title="Quick Jump across tools & actions (Ctrl+K / Cmd+K)"
                className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-ink/80 border border-slate-700/70 hover:border-cyan-400/50 text-[11px] font-mono text-slate-300 hover:text-white transition-colors"
              >
                <Search className="w-3 h-3 text-cyan-400" />
                <span className="hidden sm:inline">Quick Jump</span>
                <kbd className="text-[10px] px-1 rounded bg-slate-800 text-slate-300 border border-slate-700">⌘K</kbd>
              </button>
            )}
            {onToggleDrawer && (
              <button
                type="button"
                onClick={onToggleDrawer}
                aria-label="Toggle AI Assistant"
                aria-pressed={drawerOpen}
                title="Collapse or expand AegisCore AI Assistant (Ctrl+\)"
                className={`flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-[11px] font-mono transition-colors ${
                  drawerOpen
                    ? 'bg-cyan-500/10 border-cyan-500/40 text-cyan-300 hover:bg-cyan-500/20'
                    : 'bg-ink/80 border-slate-700/70 text-slate-300 hover:text-white hover:border-slate-500'
                }`}
              >
                {drawerOpen ? <PanelRightClose className="w-3.5 h-3.5" /> : <PanelRightOpen className="w-3.5 h-3.5" />}
                <span className="hidden sm:inline">{drawerOpen ? 'Hide AI' : 'Show AI'}</span>
              </button>
            )}
            {onToggleFullscreen && (
              <button
                type="button"
                onClick={onToggleFullscreen}
                aria-label={agentFullscreen ? 'Exit Full Screen AI' : 'Full Screen AI'}
                aria-pressed={agentFullscreen}
                title="Toggle Full Screen Agent Workspace (Ctrl+Shift+F)"
                className={`flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-[11px] font-mono transition-colors ${
                  agentFullscreen
                    ? 'bg-purple-500/20 border-purple-400/50 text-purple-200 hover:bg-purple-500/30'
                    : 'bg-ink/80 border-slate-700/70 text-slate-300 hover:text-white hover:border-purple-400/50'
                }`}
              >
                {agentFullscreen ? <Minimize2 className="w-3.5 h-3.5" /> : <Maximize2 className="w-3.5 h-3.5" />}
                <span className="hidden md:inline">{agentFullscreen ? 'Exit Full' : 'Full Screen AI'}</span>
              </button>
            )}
          </div>
        )}
      </div>
    </header>
  );
}
