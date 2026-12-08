import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  Zap,
  Power,
  Lock,
  PanelRightClose,
  PanelRightOpen,
  Maximize2,
  Minimize2,
  Settings,
  Search,
} from 'lucide-react';
import AIChat from './AIChat';
import ApprovalModal from './ApprovalModal';
import SudoPasswordModal from './SudoPasswordModal';
import ConfirmDialog from './ConfirmDialog';
import CommandPalette from './CommandPalette';
import LeftSidebar from './LeftSidebar';
import TopHudBar from './TopHudBar';
import DefaultSocContent from './DefaultSocContent';
import { sanitizeConfigForStorage } from '../hooks/useApi';
import { useTenant } from '../context/TenantContext';
import { Permission, hasAnyPermission, hasPermission } from '../utils/permissions';
import { getApiErrorMessage, notifyFeedback } from '../utils/apiError';
import {
  discoverBlueAssets,
  emergencyLockdown,
  getBlueAssets,
  getMissionStatus,
  getRiskHistory,
  stopAiMission,
  updateBackendConfig,
} from '../services/api';

interface CommandCenterProps {
  stats?: any;
  alerts?: any[];
  backendOnline?: boolean;
  wsConnected?: boolean;
  clock?: string;
  user?: any;
  activeTab?: string;
  setTab?: (tab: string) => void;
  onReport?: () => void;
  openModal?: () => void;
  onLogout?: () => void;
  call?: (url: string, method?: string, body?: any) => Promise<any>;
  config?: any;
  approvalRequest?: any;
  onApprove?: (id: any) => Promise<void> | void;
  onReject?: (id: any) => Promise<void> | void;
  onDismissApproval?: () => void;
  sudoRequest?: any;
  onSudoSubmit?: (id: any, password: any) => Promise<void> | void;
  onSudoCancel?: () => void;
  children?: React.ReactNode;
}

export default function CommandCenter({
  stats = {}, alerts = [], backendOnline = false, wsConnected, clock = '--:--:--', user = null,
  activeTab = 'soc', setTab = () => {}, onReport = () => {}, openModal = () => {}, onLogout,
  call, config,
  approvalRequest, onApprove = () => {}, onReject = () => {}, onDismissApproval,
  sudoRequest, onSudoSubmit = () => {}, onSudoCancel = () => {},
  children
}: CommandCenterProps) {
  const {
    activeContext,
    effectivePermissions,
    tenantLoading,
    tenantSelectionRequired,
    tenantEpoch,
    isDemoMode,
  } = useTenant();

  const [missionActive, setMissionActive] = useState(false);
  const [missionBusy, setMissionBusy] = useState(false);
  const [lockdownConfirmOpen, setLockdownConfirmOpen] = useState(false);
  const [lockdownBusy, setLockdownBusy] = useState(false);
  const [lockdownError, setLockdownError] = useState<string | null>(null);
  const [discoveredAssets, setDiscoveredAssets] = useState<any[]>([]);
  const [isDiscovering, setIsDiscovering] = useState(false);
  const [riskHistory, setRiskHistory] = useState<any[]>([]);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState<boolean>(() => {
    try {
      const saved = localStorage.getItem('cyberai_ai_drawer');
      return saved !== 'false';
    } catch {
      return true;
    }
  });
  const [agentFullscreen, setAgentFullscreen] = useState<boolean>(false);
  const [agentWidth, setAgentWidth] = useState<number>(() => {
    try {
      const raw = Number(localStorage.getItem('cyberai_ai_width'));
      return Number.isFinite(raw) && raw >= 320 && raw <= 680 ? raw : 380;
    } catch {
      return 380;
    }
  });
  const [sidebarCompact, setSidebarCompact] = useState<boolean>(() => {
    try {
      return localStorage.getItem('cyberai_sidebar_compact') === 'true';
    } catch {
      return false;
    }
  });
  const resizingRef = useRef<{ startX: number; startW: number } | null>(null);

  const toggleDrawer = useCallback(() => {
    setDrawerOpen((prev) => {
      const next = !prev;
      if (!next) setAgentFullscreen(false);
      try {
        localStorage.setItem('cyberai_ai_drawer', String(next));
      } catch { /* ignore */ }
      return next;
    });
  }, []);

  const toggleAgentFullscreen = useCallback(() => {
    setAgentFullscreen((prev) => {
      const next = !prev;
      if (next) {
        setDrawerOpen(true);
        try {
          localStorage.setItem('cyberai_ai_drawer', 'true');
        } catch { /* ignore */ }
      }
      return next;
    });
  }, []);

  const toggleSidebarCompact = useCallback(() => {
    setSidebarCompact((prev) => {
      const next = !prev;
      try {
        localStorage.setItem('cyberai_sidebar_compact', String(next));
      } catch { /* ignore */ }
      return next;
    });
  }, []);

  const handleNavigate = useCallback(
    (tab: string) => {
      setAgentFullscreen(false);
      setTab(tab);
    },
    [setTab],
  );

  const startResizeDrawer = useCallback(
    (e: React.MouseEvent<HTMLDivElement>) => {
      if (agentFullscreen) return;
      e.preventDefault();
      const prevUserSelect = document.body.style.userSelect;
      const prevCursor = document.body.style.cursor;
      document.body.style.userSelect = 'none';
      document.body.style.cursor = 'col-resize';
      resizingRef.current = { startX: e.clientX, startW: agentWidth };
      const onMove = (ev: MouseEvent) => {
        if (!resizingRef.current) return;
        const delta = resizingRef.current.startX - ev.clientX;
        const nextW = Math.min(680, Math.max(320, resizingRef.current.startW + delta));
        setAgentWidth(nextW);
      };
      const onUp = () => {
        document.body.style.userSelect = prevUserSelect;
        document.body.style.cursor = prevCursor;
        if (resizingRef.current) {
          setAgentWidth((w) => {
            try {
              localStorage.setItem('cyberai_ai_width', String(w));
            } catch { /* ignore */ }
            return w;
          });
        }
        resizingRef.current = null;
        window.removeEventListener('mousemove', onMove);
        window.removeEventListener('mouseup', onUp);
      };
      window.addEventListener('mousemove', onMove);
      window.addEventListener('mouseup', onUp);
    },
    [agentFullscreen, agentWidth],
  );

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
      } else if ((e.metaKey || e.ctrlKey) && e.shiftKey && e.key.toLowerCase() === 'f') {
        e.preventDefault();
        toggleAgentFullscreen();
      } else if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'b') {
        e.preventDefault();
        toggleSidebarCompact();
      } else if ((e.metaKey || e.ctrlKey) && e.key === '\\') {
        e.preventDefault();
        toggleDrawer();
      } else if (
        e.key === 'Escape' &&
        agentFullscreen &&
        !paletteOpen &&
        !lockdownConfirmOpen &&
        !approvalRequest &&
        !sudoRequest
      ) {
        setAgentFullscreen(false);
      }
    };
    const onAsk = () => {
      setDrawerOpen(true);
    };
    window.addEventListener('keydown', onKeyDown);
    window.addEventListener('cyberai:ask', onAsk);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      window.removeEventListener('cyberai:ask', onAsk);
    };
  }, [
    agentFullscreen,
    approvalRequest,
    lockdownConfirmOpen,
    paletteOpen,
    sudoRequest,
    toggleAgentFullscreen,
    toggleDrawer,
    toggleSidebarCompact,
  ]);

  const canReadAssets = !isDemoMode && hasAnyPermission(effectivePermissions, [Permission.SCAN_READ, Permission.WS_READ]);
  const canReadRisk = !isDemoMode && hasAnyPermission(effectivePermissions, [Permission.ORG_READ, Permission.WS_READ, Permission.INCIDENT_READ]);
  const canReadNexus = !isDemoMode && hasPermission(effectivePermissions, Permission.NEXUS_MISSION_READ);
  const canAbortNexus = !isDemoMode && hasPermission(effectivePermissions, Permission.NEXUS_MISSION_ABORT);
  const canApproveHitl = !isDemoMode && hasPermission(effectivePermissions, Permission.NEXUS_HITL_APPROVE);
  const canSubmitSudo = !isDemoMode && hasAnyPermission(effectivePermissions, [Permission.EXECGATE_TERMINAL, Permission.EXECGATE_TIER3_RUN]);
  const canConfigure =
    !isDemoMode &&
    (hasAnyPermission(effectivePermissions, [Permission.ORG_UPDATE, Permission.VAULT_METADATA_READ]) ||
      (!!activeContext?.workspace_id &&
        hasAnyPermission(effectivePermissions, [Permission.WS_WHITELIST_READ, Permission.WS_WHITELIST_UPDATE])));

  // Reset tenant-scoped component state immediately on tenant switch
  useEffect(() => {
    setMissionActive(false);
    setDiscoveredAssets([]);
    setRiskHistory([]);
  }, [tenantEpoch]);

  useEffect(() => {
    if (config?.hexstrikeMode) {
      document.body.className = `theme-${config.hexstrikeMode}`;
    }
  }, [config?.hexstrikeMode]);

  useEffect(() => {
    if (!backendOnline || isDemoMode || tenantSelectionRequired || !activeContext?.organization_id) {
      return;
    }

    if (canReadAssets && activeContext?.workspace_id) {
      getBlueAssets(call).then(res => {
        if (Array.isArray(res?.assets)) setDiscoveredAssets(res.assets);
      }).catch(() => {});
    }

    let riskInterval: ReturnType<typeof setInterval> | null = null;
    if (canReadRisk) {
      const loadRisk = () => {
        getRiskHistory(call).then(res => {
          if (Array.isArray(res?.risk_history) && res.risk_history.length > 0) {
            setRiskHistory(res.risk_history);
          }
        }).catch(() => {});
      };
      loadRisk();
      riskInterval = setInterval(loadRisk, 15000);
    }

    let missionInterval: ReturnType<typeof setInterval> | null = null;
    const checkMission = () => {
      getMissionStatus(call).then(res => {
        if (res) setMissionActive(Boolean(res.active));
      }).catch(() => {});
    };
    if (canReadNexus) {
      checkMission();
      missionInterval = setInterval(checkMission, 3000);
    }

    const handleWsUpdate = (e: Event) => {
      const ce = e as CustomEvent;
      if (ce.detail?.type === 'network_devices_update' && canReadAssets && activeContext?.workspace_id) {
        getBlueAssets(call).then(res => {
          if (Array.isArray(res?.assets)) setDiscoveredAssets(res.assets);
        }).catch(() => {});
      }
    };
    window.addEventListener('cyberai:ws', handleWsUpdate);

    return () => {
      if (missionInterval) clearInterval(missionInterval);
      if (riskInterval) clearInterval(riskInterval);
      window.removeEventListener('cyberai:ws', handleWsUpdate);
    };
  }, [
    backendOnline,
    isDemoMode,
    tenantSelectionRequired,
    activeContext?.organization_id,
    activeContext?.workspace_id,
    wsConnected,
    canReadAssets,
    canReadRisk,
    canReadNexus,
    call,
  ]);

  const handleDiscoverNetwork = async () => {
    setIsDiscovering(true);
    try {
      const res = await discoverBlueAssets(call);
      if (Array.isArray(res?.assets)) {
        setDiscoveredAssets(res.assets);
        notifyFeedback('success', `Discovered ${res.assets.length} network asset(s).`, 'Network Discovery');
      }
    } catch (e) {
      notifyFeedback('error', getApiErrorMessage(e, 'Network discovery failed'), 'Network Discovery');
    } finally {
      setIsDiscovering(false);
    }
  };

  const handleSwitchModel = async (id: string) => {
    const modelMap: Record<string, string> = {
      gemini: 'gemini/gemini-2.5-flash',
      deepseek: 'deepseek/deepseek-chat',
      claude: 'claude-sonnet-4-20250514',
      grok: 'grok-4.20-reasoning',
      cloud: 'openrouter/auto',
      local: 'ollama/gemma:2b',
    };
    const updatePayload: Record<string, any> = {
      hexstrikeMode: id,
      geminiModel: id === 'claude' ? modelMap.claude : modelMap[id] || config?.geminiModel,
    };
    if (id === 'grok') {
      updatePayload.grokModel = modelMap.grok;
    }
    try {
      await updateBackendConfig(updatePayload, call);
      const nextCfg = { ...(config || {}), ...updatePayload };
      localStorage.setItem('cyberai_cfg', JSON.stringify(sanitizeConfigForStorage(nextCfg)));
      notifyFeedback('success', `Active provider switched to ${id.toUpperCase()}.`, 'Engine Updated');
    } catch (e) {
      notifyFeedback('error', getApiErrorMessage(e, 'Failed to switch engine'), 'Model Switch Rejected');
    }
  };

  const handleEmergencyLockdown = () => {
    setLockdownError(null);
    setLockdownConfirmOpen(true);
  };

  const confirmEmergencyLockdown = async () => {
    setLockdownBusy(true);
    setLockdownError(null);
    try {
      const res = await emergencyLockdown(call);
      setLockdownConfirmOpen(false);
      notifyFeedback('success', res?.message || 'Emergency lockdown activated.', 'Sovereignty Lockdown');
    } catch (e) {
      const msg = getApiErrorMessage(e, 'Lockdown failed');
      setLockdownError(msg);
      notifyFeedback('error', msg, 'Lockdown Rejected');
    } finally {
      setLockdownBusy(false);
    }
  };

  const stopMission = async () => {
    setMissionBusy(true);
    try {
      await stopAiMission(call);
      setMissionActive(false);
      notifyFeedback('info', 'Mission termination requested.', 'NEXUS Engine');
    } catch (e) {
      notifyFeedback('error', getApiErrorMessage(e, 'Failed to stop mission'), 'Mission Stop Failed');
    } finally {
      setMissionBusy(false);
    }
  };

  return (
    <div className="flex h-screen bg-ink text-text-main overflow-hidden font-sans">
      <div className="hex-grid-overlay" />
      <LeftSidebar
        config={config}
        activeTab={activeTab}
        stats={stats}
        onNavigate={handleNavigate}
        onReport={onReport}
        onOpenPalette={() => setPaletteOpen(true)}
        riskChartData={riskHistory}
        compact={sidebarCompact}
        onToggleCompact={toggleSidebarCompact}
      />

      <div className="flex-1 min-w-0 flex flex-col relative overflow-hidden bg-ink">
        <TopHudBar
          config={config}
          backendOnline={backendOnline}
          clock={clock}
          user={user}
          approvalRequest={canApproveHitl ? approvalRequest : null}
          sudoRequest={canSubmitSudo ? sudoRequest : null}
          onOpenModal={openModal}
          onSwitchModel={handleSwitchModel}
          onLogout={onLogout}
          onOpenPalette={() => setPaletteOpen(true)}
          drawerOpen={drawerOpen}
          onToggleDrawer={toggleDrawer}
          agentFullscreen={agentFullscreen}
          onToggleFullscreen={toggleAgentFullscreen}
        />

        <div className="flex-1 overflow-y-auto p-4 sm:p-6 lg:p-8 relative z-10 custom-scrollbar animate-fade-slide">
          {activeTab === 'soc' ? (
            <DefaultSocContent
              stats={stats}
              backendOnline={backendOnline}
              discoveredAssets={discoveredAssets}
              onSetTab={handleNavigate}
              onOpenSettings={canConfigure ? openModal : undefined}
              onEmergencyLockdown={handleEmergencyLockdown}
              onDiscoverNetwork={handleDiscoverNetwork}
              isDiscovering={isDiscovering}
            />
          ) : children}
        </div>
      </div>

      {drawerOpen ? (
        <aside
          data-testid="ai-agent-panel"
          data-fullscreen={agentFullscreen ? 'true' : 'false'}
          style={agentFullscreen ? undefined : { width: `${agentWidth}px` }}
          className={
            agentFullscreen
              ? 'fixed inset-0 z-[55] bg-ink/98 backdrop-blur-2xl flex flex-col overflow-hidden shadow-2xl'
              : 'shrink-0 glass border-l border-white/5 flex flex-col z-10 overflow-hidden shadow-2xl relative max-w-[85vw]'
          }
        >
          {!agentFullscreen && (
            <div
              role="separator"
              aria-orientation="vertical"
              aria-label="Resize AI Drawer"
              title="Drag to resize AI Assistant width"
              onMouseDown={startResizeDrawer}
              className="hidden md:flex items-center justify-center group absolute left-0 top-0 bottom-0 w-2 cursor-col-resize hover:bg-cyan-400/20 active:bg-cyan-400/40 transition-colors z-20"
            >
              <span className="pointer-events-none w-0.5 h-10 rounded-full bg-slate-600/50 group-hover:bg-cyan-300 transition-colors" />
            </div>
          )}
          <div className="px-4 py-3 border-b border-white/5 flex flex-wrap justify-between items-center shrink-0 bg-ink/40 gap-2">
            <div className="flex items-center gap-2.5 min-w-0 flex-wrap">
              <h3 className="font-bold flex items-center gap-2 text-xs uppercase tracking-wider text-transparent bg-clip-text bg-gradient-to-r from-cyan-400 to-purple-400 truncate">
                <Zap className="w-4 h-4 text-cyan-400 animate-neural-pulse shrink-0" />
                Neural Brain: AegisCore
              </h3>
              {agentFullscreen && activeContext?.organization_id && (
                <span className="hidden sm:inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md bg-panel/70 border border-slate-700/70 text-[10px] font-mono text-slate-300">
                  Scope: {activeContext.scope || activeContext.organization_id}
                </span>
              )}
              {agentFullscreen && (config?.hexstrikePrimaryModel || config?.geminiModel || config?.hexstrikeMode) && (
                <span
                  data-testid="fullscreen-active-model"
                  className="hidden sm:inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md bg-cyan-500/10 border border-cyan-500/30 text-[10px] font-mono text-cyan-200 max-w-[260px] truncate"
                  title={config?.hexstrikePrimaryModel || config?.geminiModel || config?.hexstrikeMode}
                >
                  Model: {config?.hexstrikePrimaryModel || config?.geminiModel || config?.hexstrikeMode}
                </span>
              )}
              {agentFullscreen && config?.hexstrikeMode && (
                <span className="hidden md:inline-flex px-2 py-0.5 rounded bg-purple-500/15 border border-purple-500/30 text-[10px] font-mono uppercase text-purple-200">
                  {config.hexstrikeMode}
                </span>
              )}
            </div>
            <div className="flex items-center gap-1.5 shrink-0">
              {missionActive && canAbortNexus && (
                <button
                  onClick={stopMission}
                  disabled={missionBusy}
                  className="px-2 py-1 bg-alert-red/20 hover:bg-alert-red/40 text-alert-red border border-alert-red/40 rounded text-[9px] font-black uppercase tracking-widest transition-all shadow-[0_0_10px_rgba(255,34,85,0.2)] disabled:opacity-50 flex items-center gap-1"
                >
                  <Power className="w-3 h-3" />
                  {missionBusy ? 'Stopping...' : 'Stop Mission'}
                </button>
              )}
              <span className={`text-[10px] px-2 py-0.5 rounded font-mono font-bold animate-heartbeat ${backendOnline && !isDemoMode ? 'bg-cyber-lime/10 text-cyber-lime border border-cyber-lime/30' : 'bg-alert-red/10 text-alert-red border border-alert-red/30'}`}>
                {isDemoMode ? 'DEMO MODE' : backendOnline ? 'LIVE AGENT' : 'AGENT OFFLINE'}
              </span>
              {agentFullscreen && (
                <button
                  type="button"
                  onClick={() => setPaletteOpen(true)}
                  aria-label="Quick Jump from Full Screen"
                  title="Quick Jump (Ctrl+K)"
                  className="p-1.5 rounded-md text-slate-300 hover:text-white hover:bg-slate-800/80 transition-colors"
                >
                  <Search className="w-3.5 h-3.5" />
                </button>
              )}
              {agentFullscreen && canConfigure && (
                <button
                  type="button"
                  onClick={openModal}
                  aria-label="Open Settings from Full Screen"
                  title="System Settings & API Keys"
                  className="p-1.5 rounded-md text-slate-300 hover:text-white hover:bg-slate-800/80 transition-colors"
                >
                  <Settings className="w-3.5 h-3.5" />
                </button>
              )}
              <button
                type="button"
                onClick={toggleAgentFullscreen}
                aria-label={agentFullscreen ? 'Exit Full Screen AI' : 'Full Screen AI'}
                title={agentFullscreen ? 'Exit Full Screen (Esc / Ctrl+Shift+F)' : 'Open Agent in Full Screen (Ctrl+Shift+F)'}
                className="p-1.5 rounded-md text-cyan-300 hover:text-white hover:bg-cyan-500/20 border border-cyan-500/30 transition-colors"
              >
                {agentFullscreen ? <Minimize2 className="w-3.5 h-3.5" /> : <Maximize2 className="w-3.5 h-3.5" />}
              </button>
              <button
                type="button"
                onClick={toggleDrawer}
                aria-label="Collapse AI Drawer"
                title="Collapse AI Assistant (Ctrl+\)"
                className="p-1 rounded-md text-slate-400 hover:text-white hover:bg-slate-800/80 transition-colors"
              >
                <PanelRightClose className="w-4 h-4" />
              </button>
            </div>
          </div>
          <div className="flex-1 overflow-hidden">
            {canReadNexus ? (
              <AIChat
                call={call}
                model={config?.model}
                config={config}
                backendOnline={backendOnline}
                wsConnected={wsConnected}
                isFullscreen={agentFullscreen}
              />
            ) : (
              <div className="h-full flex flex-col items-center justify-center p-6 text-center text-slate-400 space-y-3">
                <Lock className="w-8 h-8 text-slate-600" />
                <div className="text-xs font-black uppercase tracking-widest text-slate-300">
                  NEXUS Assistant Unavailable
                </div>
                <p className="text-[11px] font-mono text-slate-400 max-w-xs">
                  {isDemoMode
                    ? 'Isolated demo mode cannot access live NEXUS operations.'
                    : tenantSelectionRequired
                    ? 'Select an active Organization and Workspace to initialize NEXUS.'
                    : 'Requires workspace permission nexus:mission:read.'}
                </p>
              </div>
            )}
          </div>
        </aside>
      ) : (
        <aside className="w-11 shrink-0 bg-deep/90 border-l border-slate-800/70 flex flex-col items-center py-4 gap-3 z-10">
          <button
            type="button"
            onClick={toggleDrawer}
            aria-label="Expand AI Drawer"
            title="Expand Neural Brain: AegisCore (Ctrl+\)"
            className="p-2 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-300 hover:bg-cyan-500/20 transition-colors"
          >
            <PanelRightOpen className="w-4 h-4" />
          </button>
          <button
            type="button"
            onClick={toggleAgentFullscreen}
            aria-label="Full Screen AI"
            title="Open Agent in Full Screen (Ctrl+Shift+F)"
            className="p-2 rounded-lg bg-purple-500/10 border border-purple-500/30 text-purple-300 hover:bg-purple-500/20 transition-colors"
          >
            <Maximize2 className="w-3.5 h-3.5" />
          </button>
          <span
            className="text-[10px] font-mono font-bold uppercase tracking-widest text-slate-400 select-none"
            style={{ writingMode: 'vertical-rl' }}
          >
            Neural Brain: AegisCore
          </span>
        </aside>
      )}

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        effectivePermissions={effectivePermissions}
        failClosed={tenantLoading || isDemoMode || !activeContext}
        canConfigure={canConfigure}
        onNavigate={handleNavigate}
        onReport={onReport}
        onOpenSettings={openModal}
        onToggleDrawer={toggleDrawer}
        drawerOpen={drawerOpen}
        agentFullscreen={agentFullscreen}
        onToggleFullscreen={toggleAgentFullscreen}
        sidebarCompact={sidebarCompact}
        onToggleSidebarCompact={toggleSidebarCompact}
      />

      {canApproveHitl && (
        <ApprovalModal
          open={!!approvalRequest}
          request={approvalRequest}
          channelConnected={wsConnected}
          onApprove={onApprove}
          onReject={onReject}
          onDismiss={onDismissApproval}
        />
      )}

      {canSubmitSudo && (
        <SudoPasswordModal
          open={!!sudoRequest}
          request={sudoRequest}
          onSubmit={onSudoSubmit}
          onCancel={onSudoCancel}
        />
      )}

      <ConfirmDialog
        open={lockdownConfirmOpen}
        title="Emergency Network Lockdown"
        message="This will request iptables containment to DROP ALL incoming network traffic except localhost and established connections. Proceed only if active containment is required."
        confirmLabel="Activate Lockdown"
        danger={true}
        busy={lockdownBusy}
        error={lockdownError}
        onConfirm={() => void confirmEmergencyLockdown()}
        onCancel={() => {
          if (!lockdownBusy) {
            setLockdownConfirmOpen(false);
            setLockdownError(null);
          }
        }}
      />
    </div>
  );
}
