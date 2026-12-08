import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  Activity,
  AlertTriangle,
  Brain,
  CheckCircle,
  Clock,
  Flag,
  Lock,
  Play,
  Power,
  RefreshCw,
  Shield,
  Terminal,
  User,
  WifiOff,
  XCircle,
} from 'lucide-react';
import { useTenant } from '../context/TenantContext';
import { Permission, hasPermission } from '../utils/permissions';
import { getApiErrorMessage, notifyFeedback } from '../utils/apiError';
import { isWsEventForCurrentTenant } from '../utils/socPermissions';
import { sanitizeHtml } from '../utils/formatChat';
import {
  BoundedEventDeduplicator,
  MissionDetail,
  MissionSummary,
  NexusStreamEventItem,
  TokenUsageSummary,
  classifyNexusEvent,
  extractNexusEventKey,
  normalizeMissionList,
} from '../utils/nexusHelpers';
import {
  compareBenchmarkRuns,
  createNote,
  deleteNote,
  getAiSessionReport,
  getAiTokens,
  getAllMissions,
  getBenchmarkHistory,
  getBenchmarkManifest,
  getMission,
  getMissions,
  getMissionStatus,
  listNotes,
  stopAiMission,
} from '../services/api';

interface MissionCenterPanelProps {
  call?: (url: string, method?: string, body?: any) => Promise<any>;
  backendOnline?: boolean;
  wsConnected?: boolean;
  onAsk?: (msg: string) => void;
}

const STATUS_BADGE_MAP: Record<string, string> = {
  complete: 'bg-cyber-lime/10 text-cyber-lime border-cyber-lime/30',
  completed: 'bg-cyber-lime/10 text-cyber-lime border-cyber-lime/30',
  running: 'bg-nexus-blue/10 text-nexus-blue border-nexus-blue/30 animate-pulse',
  executing: 'bg-nexus-blue/10 text-nexus-blue border-nexus-blue/30 animate-pulse',
  interrupted: 'bg-amber-500/10 text-amber-300 border-amber-500/30',
  failed: 'bg-alert-red/10 text-alert-red border-alert-red/30',
  incomplete: 'bg-slate-700/40 text-slate-300 border-slate-700',
};

const CATEGORY_BADGE_MAP: Record<string, string> = {
  plan: 'bg-purple-500/10 text-purple-300 border-purple-500/30',
  execution: 'bg-cyan-500/10 text-cyan-300 border-cyan-500/30',
  observer: 'bg-cyber-lime/10 text-cyber-lime border-cyber-lime/30',
  critic: 'bg-indigo-500/10 text-indigo-300 border-indigo-500/30',
  execgate: 'bg-alert-red/10 text-alert-red border-alert-red/30',
  hitl: 'bg-amber-500/10 text-amber-300 border-amber-500/30',
  status: 'bg-slate-800/80 text-slate-300 border-slate-700',
  error: 'bg-alert-red/15 text-alert-red border-alert-red/40',
  complete: 'bg-cyber-lime/15 text-cyber-lime border-cyber-lime/40',
};

function formatTs(value?: string | null): string {
  if (!value) return 'N/A';
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? String(value) : d.toLocaleString();
}

export default function MissionCenterPanel({
  call,
  backendOnline = false,
  wsConnected,
  onAsk,
}: MissionCenterPanelProps) {
  const {
    activeContext,
    effectivePermissions,
    tenantSelectionRequired,
    tenantLoading,
    tenantEpoch,
    isDemoMode,
  } = useTenant();

  const hasTenantScope = Boolean(!isDemoMode && activeContext?.organization_id);
  const canReadMission = hasTenantScope && (
    activeContext?.workspace_id
      ? hasPermission(effectivePermissions, Permission.NEXUS_MISSION_READ)
      : hasPermission(effectivePermissions, Permission.ORG_READ)
  );
  const canAbortMission = hasTenantScope && (
    activeContext?.workspace_id
      ? hasPermission(effectivePermissions, Permission.NEXUS_MISSION_ABORT)
      : hasPermission(effectivePermissions, Permission.ORG_UPDATE)
  );
  const canStartMission = hasTenantScope && hasPermission(effectivePermissions, Permission.NEXUS_MISSION_START);

  const [missions, setMissions] = useState<MissionSummary[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [selectedDetail, setSelectedDetail] = useState<MissionDetail | null>(null);
  const [missionTokens, setMissionTokens] = useState<TokenUsageSummary | null>(null);
  const [activeStatus, setActiveStatus] = useState<{ active: boolean; evidence?: any[] } | null>(null);
  const [globalTokens, setGlobalTokens] = useState<TokenUsageSummary | null>(null);
  const [streamEvents, setStreamEvents] = useState<NexusStreamEventItem[]>([]);

  const [loading, setLoading] = useState(false);
  const [detailLoading, setDetailLoading] = useState(false);
  const [abortBusy, setAbortBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [lastUpdated, setLastUpdated] = useState<string | null>(null);
  const [showAllMissions, setShowAllMissions] = useState(false);

  // Benchmark Evaluation & Comparison State
  const [benchHistory, setBenchHistory] = useState<any[]>([]);
  const [benchCompare, setBenchCompare] = useState<any>(null);
  const [benchManifest, setBenchManifest] = useState<any>(null);
  const [benchBusy, setBenchBusy] = useState(false);

  // Workspace Notes State
  const [notes, setNotes] = useState<any[]>([]);
  const [noteTitle, setNoteTitle] = useState('');
  const [noteContent, setNoteContent] = useState('');
  const [noteBusy, setNoteBusy] = useState(false);

  const reqSeqRef = useRef(0);
  const detailSeqRef = useRef(0);
  const dedupRef = useRef(new BoundedEventDeduplicator(250));

  // Hard reset tenant-scoped mission state on any org/workspace/user switch
  useEffect(() => {
    reqSeqRef.current += 1;
    detailSeqRef.current += 1;
    dedupRef.current.clear();
    setMissions([]);
    setSelectedId(null);
    setSelectedDetail(null);
    setMissionTokens(null);
    setActiveStatus(null);
    setGlobalTokens(null);
    setStreamEvents([]);
    setLoading(false);
    setDetailLoading(false);
    setAbortBusy(false);
    setError(null);
    setDetailError(null);
    setLastUpdated(null);
  }, [tenantEpoch]);

  const loadMissions = useCallback(async () => {
    if (!backendOnline || !canReadMission) return;
    const seq = ++reqSeqRef.current;
    setLoading(true);
    setError(null);

    try {
      const [listRes, statusRes, tokRes] = await Promise.allSettled([
        showAllMissions ? getAllMissions(call) : getMissions('?limit=50', call),
        getMissionStatus(call),
        getAiTokens(call),
      ]);

      if (seq !== reqSeqRef.current) return;

      if (listRes.status === 'fulfilled') {
        setMissions(normalizeMissionList(listRes.value));
      } else {
        setError(getApiErrorMessage(listRes.reason, 'Failed to load persisted missions'));
      }

      if (statusRes.status === 'fulfilled' && statusRes.value) {
        setActiveStatus({
          active: Boolean(statusRes.value.active),
          evidence: Array.isArray(statusRes.value.evidence) ? statusRes.value.evidence : [],
        });
      }

      if (tokRes.status === 'fulfilled' && tokRes.value && typeof tokRes.value === 'object') {
        setGlobalTokens(tokRes.value);
      }

      setLastUpdated(new Date().toLocaleTimeString('en-GB', { hour12: false }));
    } catch (err) {
      if (seq !== reqSeqRef.current) return;
      setError(getApiErrorMessage(err, 'Unable to load NEXUS Mission Center'));
    } finally {
      if (seq === reqSeqRef.current) setLoading(false);
    }
  }, [call, backendOnline, canReadMission, showAllMissions]);

  const loadBenchmarksAndNotes = useCallback(async () => {
    if (!backendOnline || !canReadMission) return;
    try {
      const [bh, nl] = await Promise.allSettled([
        getBenchmarkHistory(),
        listNotes({ include_content: true }),
      ]);
      if (bh.status === 'fulfilled' && Array.isArray(bh.value)) setBenchHistory(bh.value);
      if (nl.status === 'fulfilled') {
        const list = Array.isArray(nl.value) ? nl.value : Array.isArray(nl.value?.notes) ? nl.value.notes : [];
        setNotes(list);
      }
    } catch { /* non-fatal */ }
  }, [backendOnline, canReadMission]);

  const runBenchCompare = useCallback(async () => {
    setBenchBusy(true);
    try {
      const res = await compareBenchmarkRuns();
      setBenchCompare(res);
    } catch (e: any) {
      notifyFeedback('error', getApiErrorMessage(e, 'Benchmark comparison unavailable (needs imported runs)'), 'Benchmark Compare');
    } finally {
      setBenchBusy(false);
    }
  }, []);

  const fetchBenchManifest = useCallback(async () => {
    setBenchBusy(true);
    try {
      const res = await getBenchmarkManifest();
      setBenchManifest(res);
    } catch (e: any) {
      notifyFeedback('error', getApiErrorMessage(e, 'Ground truth manifest requires admin privileges'), 'Benchmark Manifest');
    } finally {
      setBenchBusy(false);
    }
  }, []);

  const addWorkspaceNote = useCallback(async () => {
    if (!noteTitle.trim() || !noteContent.trim()) return;
    setNoteBusy(true);
    try {
      await createNote({ title: noteTitle.trim(), content: noteContent.trim(), category: 'mission' });
      setNoteTitle('');
      setNoteContent('');
      void loadBenchmarksAndNotes();
      notifyFeedback('success', 'Workspace note saved.', 'Operator Notes');
    } catch (e: any) {
      notifyFeedback('error', getApiErrorMessage(e, 'Failed to save note'), 'Operator Notes');
    } finally {
      setNoteBusy(false);
    }
  }, [noteTitle, noteContent, loadBenchmarksAndNotes]);

  const removeWorkspaceNote = useCallback(async (id: string) => {
    try {
      await deleteNote(id);
      setNotes((prev) => prev.filter((n) => (n.id || n.note_id) !== id));
    } catch (e: any) {
      notifyFeedback('error', getApiErrorMessage(e, 'Failed to delete note'), 'Operator Notes');
    }
  }, []);

  const prevWsConnectedRef = useRef<boolean | undefined>(wsConnected);
  useEffect(() => {
    if (prevWsConnectedRef.current === false && wsConnected === true && backendOnline && canReadMission) {
      void loadMissions();
    }
    prevWsConnectedRef.current = wsConnected;
  }, [wsConnected, backendOnline, canReadMission, loadMissions]);

  useEffect(() => {
    if (backendOnline && canReadMission && !tenantLoading) {
      void loadMissions();
      void loadBenchmarksAndNotes();
    }
  }, [backendOnline, canReadMission, tenantLoading, tenantEpoch, loadMissions, loadBenchmarksAndNotes]);

  const inspectMission = useCallback(async (missionId: string) => {
    if (!backendOnline || !canReadMission) return;
    const seq = ++detailSeqRef.current;
    setSelectedId(missionId);
    setDetailLoading(true);
    setDetailError(null);
    setSelectedDetail(null);
    setMissionTokens(null);

    try {
      const [detailRes, reportRes, tokRes] = await Promise.allSettled([
        getMission(missionId, call),
        getAiSessionReport({ mission_id: missionId }, call),
        getAiTokens({ mission_id: missionId }, call),
      ]);
      if (seq !== detailSeqRef.current) return;

      if (detailRes.status === 'fulfilled' && detailRes.value) {
        const merged: MissionDetail = {
          ...detailRes.value,
          report: detailRes.value.report || (reportRes.status === 'fulfilled' ? reportRes.value?.report : ''),
        };
        setSelectedDetail(merged);
      } else if (detailRes.status === 'rejected') {
        setDetailError(getApiErrorMessage(detailRes.reason, 'Failed to load mission details'));
      }

      if (tokRes.status === 'fulfilled' && tokRes.value && typeof tokRes.value === 'object') {
        setMissionTokens(tokRes.value);
      }
    } catch (err) {
      if (seq !== detailSeqRef.current) return;
      setDetailError(getApiErrorMessage(err, 'Failed to inspect mission'));
    } finally {
      if (seq === detailSeqRef.current) setDetailLoading(false);
    }
  }, [call, backendOnline, canReadMission]);

  const handleAbortActive = async () => {
    if (!backendOnline || !canAbortMission || abortBusy) return;
    setAbortBusy(true);
    try {
      const res = await stopAiMission(call);
      notifyFeedback('info', res?.message || 'Active mission termination requested.', 'NEXUS Engine');
      await loadMissions();
    } catch (err) {
      const msg = getApiErrorMessage(err, 'Failed to abort active mission');
      setError(msg);
      notifyFeedback('error', msg, 'Mission Abort Rejected');
    } finally {
      setAbortBusy(false);
    }
  };

  // Tenant-guarded, deduplicated WS mission stream listener
  useEffect(() => {
    if (!canReadMission) return;
    const handler = (e: Event) => {
      const ev = (e as CustomEvent).detail;
      if (!isWsEventForCurrentTenant(ev, tenantEpoch, activeContext)) return;

      const dedupKey = extractNexusEventKey(ev);
      if (dedupRef.current.hasSeen(dedupKey)) return;

      let innerName: string | null = null;
      let innerData: any = null;
      if (ev.type === 'nexus_update' && ev.data?.event) {
        innerName = ev.data.event;
        innerData = ev.data.data;
      } else if (ev.type === 'mission_event' && ev.data?.event) {
        innerName = ev.data.event;
        innerData = ev.data;
      }

      if (!innerName || innerName === 'step_output') return;

      const item = classifyNexusEvent(innerName, innerData, dedupKey, Date.now());
      setStreamEvents((prev) => [item, ...prev].slice(0, 25));

      if (innerName === 'status' && innerData?.status) {
        setActiveStatus((prev) => ({
          active: !['complete', 'completed', 'failed', 'incomplete'].includes(String(innerData.status).toLowerCase()),
          evidence: prev?.evidence || [],
        }));
      }
      if (innerName === 'mission_complete') {
        setActiveStatus((prev) => ({ active: false, evidence: prev?.evidence || [] }));
        void loadMissions();
      }
    };

    window.addEventListener('cyberai:ws', handler);
    return () => window.removeEventListener('cyberai:ws', handler);
  }, [canReadMission, tenantEpoch, activeContext, loadMissions]);

  return (
    <div
      data-testid="mission-center-panel"
      className="bg-panel/30 border border-slate-800/60 rounded-3xl overflow-hidden shadow-2xl"
    >
      {/* Header */}
      <div className="p-5 border-b border-slate-800/60 bg-slate-900/50 flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <Brain className="w-4 h-4 text-purple-400" />
            <h3 className="text-sm font-black text-white uppercase tracking-widest">
              NEXUS Mission Center
            </h3>
            {activeStatus?.active ? (
              <span className="px-2 py-0.5 rounded-md text-[10px] font-black uppercase bg-nexus-blue/15 text-nexus-blue border border-nexus-blue/30 animate-pulse">
                Active Run
              </span>
            ) : (
              <span className="px-2 py-0.5 rounded-md text-[10px] font-mono uppercase bg-slate-800 text-slate-400 border border-slate-700">
                Idle
              </span>
            )}
          </div>
          <p className="text-[11px] font-mono text-slate-500 mt-1">
            Tenant-scoped persisted records (verified active organization &amp; workspace boundary)
            {lastUpdated ? ` · Synced ${lastUpdated}` : ''}
          </p>
        </div>

        <div className="flex items-center gap-2">
          {canAbortMission && activeStatus?.active && backendOnline && (
            <button
              type="button"
              disabled={abortBusy}
              onClick={() => void handleAbortActive()}
              className="px-3 py-1.5 rounded-xl bg-alert-red/20 hover:bg-alert-red/30 text-alert-red border border-alert-red/40 text-[10px] font-black uppercase tracking-wider flex items-center gap-1.5 disabled:opacity-50"
            >
              <Power className="w-3.5 h-3.5" />
              {abortBusy ? 'Aborting...' : 'Abort Active'}
            </button>
          )}
          {canReadMission && (
            <>
              {canAbortMission && (
                <button
                  type="button"
                  onClick={() => setShowAllMissions((p) => !p)}
                  className={`px-3 py-1.5 rounded-xl border text-[10px] font-black uppercase tracking-wider transition-colors ${
                    showAllMissions
                      ? 'bg-purple-500/20 text-purple-200 border-purple-500/40'
                      : 'bg-ink/80 text-slate-400 border-slate-700 hover:text-white'
                  }`}
                >
                  {showAllMissions ? 'All Missions' : 'My Scope'}
                </button>
              )}
              <button
                type="button"
                disabled={!backendOnline || loading}
                onClick={() => void loadMissions()}
                className="px-3 py-1.5 rounded-xl bg-ink/80 hover:bg-slate-800 text-slate-300 border border-slate-700 text-[10px] font-black uppercase tracking-wider flex items-center gap-1.5 disabled:opacity-40"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
                Refresh
              </button>
            </>
          )}
        </div>
      </div>

      {/* State Guards */}
      {isDemoMode && (
        <div className="p-6 text-center text-xs font-mono text-slate-400 space-y-2">
          <Lock className="w-6 h-6 text-slate-600 mx-auto" />
          <div>Mission Center is unavailable in Isolated Demo Mode.</div>
        </div>
      )}

      {!isDemoMode && tenantSelectionRequired && (
        <div className="p-6 text-center text-xs font-mono text-amber-300 space-y-2">
          <Shield className="w-6 h-6 text-amber-400 mx-auto" />
          <div>Select an authorized Organization and Workspace to access Mission Center.</div>
        </div>
      )}

      {!isDemoMode && !tenantSelectionRequired && !backendOnline && (
        <div className="p-6 flex items-center gap-3 text-xs font-mono text-amber-300 bg-amber-500/5 border-b border-amber-500/20">
          <WifiOff className="w-4 h-4 shrink-0" />
          <span>Backend offline — cannot retrieve missions or live execution streams.</span>
        </div>
      )}

      {!isDemoMode && !tenantSelectionRequired && hasTenantScope && !canReadMission && (
        <div className="p-6 text-center text-xs font-mono text-slate-400 space-y-2">
          <Lock className="w-6 h-6 text-slate-600 mx-auto" />
          <div>Access Denied: active tenant context lacks permission `nexus:mission:read`.</div>
        </div>
      )}

      {canReadMission && (
        <div className="p-6 space-y-6">
          {error && (
            <div className="p-3.5 rounded-xl bg-alert-red/10 border border-alert-red/30 text-alert-red text-xs font-mono flex items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>{error}</span>
              </div>
              <button
                type="button"
                onClick={() => void loadMissions()}
                className="px-2.5 py-1 rounded bg-alert-red/20 hover:bg-alert-red/30 text-[10px] font-black uppercase"
              >
                Retry
              </button>
            </div>
          )}

          {/* Token & Stream Overview */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="p-4 rounded-2xl bg-deep/40 border border-slate-800/60">
              <div className="text-[10px] font-black uppercase tracking-widest text-slate-500">Persisted Missions</div>
              <div className="text-2xl font-black text-white mt-1 font-mono">{missions.length}</div>
            </div>
            <div className="p-4 rounded-2xl bg-deep/40 border border-slate-800/60">
              <div className="text-[10px] font-black uppercase tracking-widest text-slate-500">Evidence Buffer</div>
              <div className="text-2xl font-black text-cyan-400 mt-1 font-mono">
                {activeStatus?.evidence ? activeStatus.evidence.length : 0}
              </div>
            </div>
            <div className="p-4 rounded-2xl bg-deep/40 border border-slate-800/60">
              <div className="text-[10px] font-black uppercase tracking-widest text-slate-500">Tracked Token Usage</div>
              <div className="text-2xl font-black text-purple-300 mt-1 font-mono">
                {typeof globalTokens?.total_tokens === 'number'
                  ? globalTokens.total_tokens.toLocaleString()
                  : 'N/A'}
              </div>
              {typeof globalTokens?.calls === 'number' && (
                <div className="text-[10px] font-mono text-slate-500 mt-0.5">{globalTokens.calls} LLM calls</div>
              )}
            </div>
          </div>

          {/* Live Stage Boundary Feed (Planner / Executor / Observer / Critic / ExecGate) */}
          {streamEvents.length > 0 && (
            <div className="rounded-2xl bg-black/30 border border-slate-800/60 p-4 space-y-2">
              <div className="text-[10px] font-black uppercase tracking-widest text-slate-400">
                Real-Time Stage Telemetry ({streamEvents.length})
              </div>
              <div className="space-y-1.5 max-h-40 overflow-y-auto custom-scrollbar">
                {streamEvents.map((ev) => (
                  <div
                    key={ev.dedupKey}
                    className="flex items-center justify-between gap-3 text-xs font-mono bg-deep/40 px-3 py-1.5 rounded-lg border border-slate-800/50"
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <span className={`px-1.5 py-0.5 rounded border text-[9px] font-black shrink-0 ${CATEGORY_BADGE_MAP[ev.category] || CATEGORY_BADGE_MAP.status}`}>
                        {ev.stageLabel}
                      </span>
                      <span className="text-slate-200 truncate">{ev.summary}</span>
                    </div>
                    <span className="text-[10px] text-slate-500 shrink-0">
                      {new Date(ev.tsMs).toLocaleTimeString('en-GB', { hour12: false })}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Mission Table + Detail Inspector */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-6 space-y-2.5 max-h-[420px] overflow-y-auto custom-scrollbar">
              {loading && missions.length === 0 ? (
                <div className="p-8 text-center text-xs font-mono text-slate-500 animate-pulse">
                  Loading persisted missions...
                </div>
              ) : missions.length === 0 ? (
                <div className="p-8 text-center border border-dashed border-slate-800 rounded-2xl text-xs font-mono text-slate-500 space-y-2">
                  <Terminal className="w-6 h-6 text-slate-700 mx-auto" />
                  <div>No persisted missions found.</div>
                  {canStartMission && onAsk && (
                    <button
                      type="button"
                      disabled={!backendOnline}
                      onClick={() => onAsk('List available authorized reconnaissance steps against target')}
                      className="mt-2 inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-nexus-blue/20 text-nexus-blue border border-nexus-blue/30 text-[10px] font-black uppercase disabled:opacity-40"
                    >
                      <Play className="w-3 h-3" /> Ask NEXUS to Plan
                    </button>
                  )}
                </div>
              ) : (
                missions.map((m) => {
                  const isSelected = selectedId === m.id;
                  const statusClass = STATUS_BADGE_MAP[String(m.status || '').toLowerCase()] || STATUS_BADGE_MAP.incomplete;
                  return (
                    <button
                      key={m.id}
                      type="button"
                      onClick={() => void inspectMission(m.id)}
                      className={`w-full text-left p-4 rounded-2xl border transition-all ${
                        isSelected
                          ? 'bg-nexus-blue/10 border-nexus-blue/50'
                          : 'bg-deep/40 border-slate-800/60 hover:border-slate-700'
                      }`}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="text-xs font-bold text-white truncate">{m.goal || m.id}</div>
                          <div className="text-[10px] font-mono text-slate-400 mt-0.5 truncate">
                            ID: {m.id} · Target: {m.target || 'unspecified'}
                          </div>
                        </div>
                        <span className={`px-2 py-0.5 rounded border text-[9px] font-black uppercase shrink-0 ${statusClass}`}>
                          {m.status}
                        </span>
                      </div>

                      <div className="mt-2.5 flex flex-wrap items-center gap-3 text-[10px] font-mono text-slate-500">
                        <span className="flex items-center gap-1">
                          <User className="w-3 h-3" /> {m.username || 'unknown'}
                        </span>
                        <span className="flex items-center gap-1">
                          <Activity className="w-3 h-3" /> Iter {m.iterations ?? 0} · Steps {m.steps_total ?? 0}
                        </span>
                        <span className="flex items-center gap-1">
                          <Flag className="w-3 h-3" /> {(m.findings || []).length} findings / {(m.flags_captured || []).length} flags
                        </span>
                        <span className="flex items-center gap-1">
                          <Clock className="w-3 h-3" /> {Math.round(m.duration_seconds || 0)}s
                        </span>
                      </div>

                      {m.stopped_reason && (
                        <div className="mt-1.5 text-[10px] font-mono text-amber-300/90 truncate">
                          Stop reason: {m.stopped_reason}
                        </div>
                      )}
                    </button>
                  );
                })
              )}
            </div>

            {/* Mission Detail Pane */}
            <div className="lg:col-span-6 bg-deep/40 border border-slate-800/60 rounded-2xl p-5 max-h-[420px] overflow-y-auto custom-scrollbar">
              {!selectedId ? (
                <div className="h-full min-h-[220px] flex flex-col items-center justify-center text-center text-xs font-mono text-slate-500">
                  Select a mission to inspect execution stages, tokens, findings, and report.
                </div>
              ) : detailLoading ? (
                <div className="py-12 text-center text-xs font-mono text-slate-500 animate-pulse">
                  Loading mission {selectedId}...
                </div>
              ) : detailError ? (
                <div className="p-4 rounded-xl bg-alert-red/10 border border-alert-red/30 text-alert-red text-xs font-mono flex items-center gap-2">
                  <XCircle className="w-4 h-4 shrink-0" />
                  <span>{detailError}</span>
                </div>
              ) : selectedDetail ? (
                <div className="space-y-4">
                  <div className="flex items-start justify-between gap-2 border-b border-slate-800 pb-3">
                    <div>
                      <div className="text-sm font-black text-white">{selectedDetail.goal}</div>
                      <div className="text-[11px] font-mono text-slate-400 mt-1">
                        Mission `{selectedDetail.id}` · Target: {selectedDetail.target || 'N/A'}
                      </div>
                    </div>
                    <span className={`px-2 py-0.5 rounded border text-[10px] font-black uppercase ${STATUS_BADGE_MAP[String(selectedDetail.status).toLowerCase()] || STATUS_BADGE_MAP.incomplete}`}>
                      {selectedDetail.status}
                    </span>
                  </div>

                  <div className="grid grid-cols-2 gap-2 text-[11px] font-mono text-slate-300">
                    <div>Owner: {selectedDetail.username || 'N/A'}</div>
                    <div>Model: {selectedDetail.model_used || 'N/A'}</div>
                    <div>Plan Source: {selectedDetail.plan_source || 'N/A'}</div>
                    <div>Stop Reason: {selectedDetail.stopped_reason || 'N/A'}</div>
                    <div>Started: {formatTs(selectedDetail.started_at)}</div>
                    <div>Finished: {formatTs(selectedDetail.finished_at)}</div>
                    {missionTokens && typeof missionTokens.total_tokens === 'number' && (
                      <div className="col-span-2 text-purple-300">
                        Mission Tokens: {missionTokens.total_tokens.toLocaleString()} (in: {missionTokens.prompt_tokens ?? 0}, out: {missionTokens.completion_tokens ?? 0})
                      </div>
                    )}
                  </div>

                  {Array.isArray(selectedDetail.state?.steps) && selectedDetail.state!.steps.length > 0 && (
                    <div className="space-y-1.5">
                      <div className="text-[10px] font-black uppercase tracking-widest text-slate-400">
                        Recorded Stages ({selectedDetail.state!.steps.length})
                      </div>
                      <div className="space-y-1 max-h-36 overflow-y-auto custom-scrollbar">
                        {selectedDetail.state!.steps.map((step: any, idx: number) => (
                          <div key={step.id || idx} className="p-2 rounded-lg bg-black/40 border border-slate-800/60 text-[11px] font-mono flex items-center justify-between gap-2">
                            <span className="text-slate-200 truncate">
                              #{step.id || idx + 1}: {step.description || step.command || 'Step'}
                            </span>
                            <span className="text-[10px] text-cyan-300 uppercase shrink-0">{step.status || 'recorded'}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {Array.isArray(selectedDetail.findings) && selectedDetail.findings.length > 0 && (
                    <div className="space-y-1.5">
                      <div className="text-[10px] font-black uppercase tracking-widest text-slate-400 flex items-center gap-1">
                        <CheckCircle className="w-3 h-3 text-cyber-lime" /> Findings ({selectedDetail.findings.length})
                      </div>
                      <ul className="space-y-1 text-[11px] font-mono text-slate-300">
                        {selectedDetail.findings.map((f: any, idx: number) => (
                          <li key={idx} className="p-2 rounded-lg bg-black/40 border border-slate-800/50">
                            {typeof f === 'string' ? f : f?.title || f?.name || f?.description || JSON.stringify(f)}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {selectedDetail.report && (
                    <div className="space-y-1.5">
                      <div className="text-[10px] font-black uppercase tracking-widest text-slate-400">
                        Assessment Report
                      </div>
                      <div
                        className="p-3 rounded-xl bg-black/40 border border-slate-800/60 text-xs text-slate-200 leading-relaxed"
                        dangerouslySetInnerHTML={{ __html: sanitizeHtml(selectedDetail.report) }}
                      />
                    </div>
                  )}

                  {selectedDetail.status === 'running' && (
                    <div className="text-[10px] font-mono text-slate-500 border-t border-slate-800 pt-2">
                      Note: Per-ID historical cancellation is not exposed by backend; use Abort Active to stop the current operator&apos;s running task.
                    </div>
                  )}
                </div>
              ) : null}
            </div>
          </div>

          {/* Benchmark Stability & Workspace Notes */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 pt-2">
            <div className="bg-deep/40 border border-slate-800/60 rounded-2xl p-5 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-xs font-black uppercase tracking-wider text-white flex items-center gap-2">
                  <Activity className="w-4 h-4 text-cyan-400" /> Benchmark History ({benchHistory.length})
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={!backendOnline || benchBusy}
                    onClick={() => void runBenchCompare()}
                    className="px-2.5 py-1 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/30 text-[10px] font-bold text-cyan-200 uppercase disabled:opacity-50"
                  >
                    Compare Runs
                  </button>
                  <button
                    type="button"
                    disabled={!backendOnline || benchBusy}
                    onClick={() => void fetchBenchManifest()}
                    className="px-2.5 py-1 rounded-lg bg-purple-500/15 hover:bg-purple-500/25 border border-purple-500/30 text-[10px] font-bold text-purple-200 uppercase disabled:opacity-50"
                  >
                    Manifest
                  </button>
                </div>
              </div>
              {benchHistory.length === 0 ? (
                <div className="text-[11px] font-mono text-slate-500">No offline benchmark imports recorded in this backend session yet.</div>
              ) : (
                <div className="space-y-1.5 max-h-36 overflow-y-auto custom-scrollbar">
                  {benchHistory.map((b: any, i: number) => (
                    <div key={b?.run_id || i} className="p-2 rounded-lg bg-black/40 border border-slate-800/60 text-[11px] font-mono flex justify-between">
                      <span className="text-cyan-300">{b?.run_id || `run-${i + 1}`}</span>
                      <span className="text-slate-300">Score: {b?.score ?? b?.matched_ground_truth ?? 'N/A'}</span>
                    </div>
                  ))}
                </div>
              )}
              {(benchCompare || benchManifest) && (
                <pre className="p-2.5 rounded-lg bg-black/50 border border-slate-800 text-[10px] font-mono text-slate-300 max-h-40 overflow-y-auto whitespace-pre-wrap">
                  {JSON.stringify(benchCompare || benchManifest, null, 2)}
                </pre>
              )}
            </div>

            <div className="bg-deep/40 border border-slate-800/60 rounded-2xl p-5 space-y-3">
              <div className="text-xs font-black uppercase tracking-wider text-white flex items-center gap-2">
                <Flag className="w-4 h-4 text-cyber-lime" /> Operator Workspace Notes ({notes.length})
              </div>
              <div className="flex flex-col gap-2">
                <input
                  type="text"
                  placeholder="Note title..."
                  value={noteTitle}
                  onChange={(e) => setNoteTitle(e.target.value)}
                  className="px-3 py-1.5 rounded-lg bg-black/50 border border-slate-800 text-xs font-mono text-white outline-none focus:border-cyan-500/40"
                />
                <div className="flex gap-2">
                  <input
                    type="text"
                    placeholder="Observation, credential path, or target detail..."
                    value={noteContent}
                    onChange={(e) => setNoteContent(e.target.value)}
                    className="flex-1 px-3 py-1.5 rounded-lg bg-black/50 border border-slate-800 text-xs font-mono text-white outline-none focus:border-cyan-500/40"
                  />
                  <button
                    type="button"
                    disabled={!backendOnline || noteBusy || !noteTitle.trim() || !noteContent.trim()}
                    onClick={() => void addWorkspaceNote()}
                    className="px-3 py-1.5 rounded-lg bg-cyber-lime/15 hover:bg-cyber-lime/25 border border-cyber-lime/30 text-[10px] font-black text-cyber-lime uppercase disabled:opacity-40"
                  >
                    Save
                  </button>
                </div>
              </div>
              {notes.length > 0 && (
                <div className="space-y-1.5 max-h-36 overflow-y-auto custom-scrollbar">
                  {notes.map((n: any) => {
                    const nid = n.id || n.note_id;
                    return (
                      <div key={nid} className="p-2 rounded-lg bg-black/40 border border-slate-800/60 text-[11px] font-mono flex items-center justify-between gap-2">
                        <div className="min-w-0">
                          <div className="text-white font-bold truncate">{n.title}</div>
                          {n.content && <div className="text-slate-400 truncate">{n.content}</div>}
                        </div>
                        {nid && (
                          <button
                            type="button"
                            onClick={() => void removeWorkspaceNote(String(nid))}
                            className="text-[10px] text-alert-red hover:underline shrink-0"
                          >
                            Delete
                          </button>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
