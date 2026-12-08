import React, { useState, useEffect, useRef, useCallback } from 'react';
import {
  Brain,
  Zap,
  ChevronDown,
  ChevronUp,
  Copy,
  Check,
  Download,
  FileText,
  Lock,
  WifiOff,
  AlertTriangle,
  ArrowDown,
  Sparkles,
} from 'lucide-react';
import { motion, AnimatePresence } from 'framer-motion';
import { sanitizeHtml } from '../utils/formatChat';
import { getApiErrorMessage } from '../utils/apiError';
import { useTenant } from '../context/TenantContext';
import { Permission, hasAnyPermission, hasPermission } from '../utils/permissions';
import { isWsEventForCurrentTenant } from '../utils/socPermissions';
import {
  BoundedEventDeduplicator,
  ChatMode,
  NexusStreamEventItem,
  TokenUsageSummary,
  classifyNexusEvent,
  extractNexusEventKey,
} from '../utils/nexusHelpers';
import {
  getMissionStatus,
  getAiSessionReport,
  stopAiMission,
  getAiTokens,
  sendAiChat,
} from '../services/api';
import MissionStatusBar from './MissionStatusBar';
import QuickCommands from './QuickCommands';
import ChatInput from './ChatInput';

interface AIChatProps {
  call?: (url: string, method?: string, body?: any) => Promise<any>;
  model?: string;
  config?: Record<string, any>;
  backendOnline?: boolean;
  wsConnected?: boolean;
  isFullscreen?: boolean;
}

interface BenchmarkRun {
  startedAt: number;
  secondsRemaining: number;
  elapsedSeconds: number;
  phase: string;
  completedSteps: number;
  totalSteps: number;
  confirmedFindings: number;
  rejectedFalsePositives: number;
  matchedGroundTruth: number | null;
  targetScore: number;
  precision: number | null;
  status: string;
}

const INITIAL_WELCOME_MESSAGE = {
  role: 'ai',
  text:
    `Sovereign AI Link Established.\n\nI am the **AegisCore Tactical Intelligence Engine**. I am currently monitoring the local network for anomalies and preparing exploitation strategies for authorized assets.`,
};

const formatDuration = (totalSec: number) => {
  const s = Math.max(0, Math.floor(totalSec));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
};

const STAGE_STYLE_MAP: Record<string, string> = {
  plan: 'bg-purple-500/15 text-purple-300 border-purple-500/30',
  execution: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30',
  observer: 'bg-cyber-lime/15 text-cyber-lime border-cyber-lime/30',
  critic: 'bg-indigo-500/15 text-indigo-300 border-indigo-500/30',
  execgate: 'bg-alert-red/15 text-alert-red border-alert-red/30',
  hitl: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  error: 'bg-alert-red/15 text-alert-red border-alert-red/30',
  complete: 'bg-cyber-lime/15 text-cyber-lime border-cyber-lime/30',
  status: 'bg-slate-800 text-slate-300 border-slate-700',
};

const AIChat: React.FC<AIChatProps> = ({ call, model, config, backendOnline, wsConnected, isFullscreen = false }) => {
  const {
    user,
    activeContext,
    effectivePermissions,
    tenantSelectionRequired,
    tenantLoading,
    tenantEpoch,
    isDemoMode,
  } = useTenant();

  const hasTenantContext = Boolean(!isDemoMode && activeContext?.organization_id);
  const isStandaloneTestMode =
    !user && !activeContext && !isDemoMode && !tenantSelectionRequired && !tenantLoading;

  const isOffline = backendOnline === false;
  const isUnavailable =
    isDemoMode || tenantSelectionRequired || tenantLoading || (!isStandaloneTestMode && !hasTenantContext);

  const canPlanOrChat =
    isStandaloneTestMode ||
    (hasTenantContext &&
      hasAnyPermission(effectivePermissions, [Permission.NEXUS_MISSION_PLAN, Permission.NEXUS_MISSION_START]));
  const canStartMission =
    isStandaloneTestMode || (hasTenantContext && hasPermission(effectivePermissions, Permission.NEXUS_MISSION_START));
  const canAbortMission =
    isStandaloneTestMode || (hasTenantContext && hasPermission(effectivePermissions, Permission.NEXUS_MISSION_ABORT));
  const canReadTokens =
    isStandaloneTestMode || (hasTenantContext && hasPermission(effectivePermissions, Permission.NEXUS_MISSION_READ));

  const [messages, setMessages] = useState<any[]>([INITIAL_WELCOME_MESSAGE]);
  const [input, setInput] = useState('');
  const [chatMode, setChatMode] = useState<ChatMode>('auto');
  const [busy, setBusy] = useState(false);
  const [activeMission, setActiveMission] = useState<any>(null);
  const [benchmarkRun, setBenchmarkRun] = useState<BenchmarkRun | null>(null);
  const [tokenSummary, setTokenSummary] = useState<TokenUsageSummary | null>(null);
  const [stageEvents, setStageEvents] = useState<NexusStreamEventItem[]>([]);
  const [lastError, setLastError] = useState<string | null>(null);
  const [isAtBottom, setIsAtBottom] = useState(true);
  const [expandedOutputs, setExpandedOutputs] = useState<Record<number, boolean>>({});
  const [copiedId, setCopiedId] = useState<string | number | null>(null);
  const [presetsOpen, setPresetsOpen] = useState<boolean>(() => {
    try {
      const saved = localStorage.getItem('cyberai_ai_presets');
      return saved !== 'false';
    } catch {
      return true;
    }
  });

  const togglePresets = useCallback(() => {
    setPresetsOpen((prev) => {
      const next = !prev;
      try {
        localStorage.setItem('cyberai_ai_presets', String(next));
      } catch { /* ignore */ }
      return next;
    });
  }, []);

  const endRef = useRef<HTMLDivElement>(null);
  const dedupRef = useRef(new BoundedEventDeduplicator(300));
  const tenantEpochRef = useRef(tenantEpoch);
  tenantEpochRef.current = tenantEpoch;
  const activeContextRef = useRef(activeContext);
  activeContextRef.current = activeContext;

  // Reset all tenant-scoped conversation, mission state, stage feed & deduplication on tenant switch
  useEffect(() => {
    dedupRef.current.clear();
    setMessages([INITIAL_WELCOME_MESSAGE]);
    setInput('');
    setChatMode('auto');
    setBusy(false);
    setActiveMission(null);
    setBenchmarkRun(null);
    setTokenSummary(null);
    setStageEvents([]);
    setLastError(null);
    setExpandedOutputs({});
  }, [tenantEpoch, activeContext?.organization_id, activeContext?.workspace_id]);

  // If operator loses mission:start permission while 'mission' was selected, downgrade cleanly
  useEffect(() => {
    if (!canStartMission && chatMode === 'mission') {
      setChatMode('auto');
    }
  }, [canStartMission, chatMode]);

  // Refresh authoritative mission status after WebSocket reconnection
  const prevWsConnectedRef = useRef<boolean | undefined>(wsConnected);
  useEffect(() => {
    const reconnected = prevWsConnectedRef.current === false && wsConnected === true;
    prevWsConnectedRef.current = wsConnected;
    if (!reconnected || !canReadTokens || isOffline || isUnavailable) return;

    const boundEpoch = tenantEpochRef.current;
    void getMissionStatus(call)
      .then((res) => {
        if (boundEpoch !== tenantEpochRef.current || !res) return;
        setActiveMission(
          res.active
            ? { status: 'executing', detail: 'Active mission synced on reconnect' }
            : null,
        );
      })
      .catch(() => {});
  }, [wsConnected, call, canReadTokens, isOffline, isUnavailable]);

  const toggleOutput = useCallback((stepId: number) => {
    setExpandedOutputs(prev => ({ ...prev, [stepId]: !prev[stepId] }));
  }, []);

  const copyToClipboard = useCallback(async (text: string, identifier?: string | number) => {
    try {
      if (navigator?.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const textArea = document.createElement('textarea');
        textArea.value = text;
        textArea.style.position = 'fixed';
        textArea.style.opacity = '0';
        document.body.appendChild(textArea);
        textArea.focus();
        textArea.select();
        document.execCommand('copy');
        document.body.removeChild(textArea);
      }
      if (identifier !== undefined) {
        setCopiedId(identifier);
        setTimeout(() => setCopiedId(null), 2000);
      }
      return true;
    } catch (err) {
      console.error('Failed to copy text:', err);
      return false;
    }
  }, []);

  const copyFullSession = useCallback(() => {
    const formatted = messages.map(m => {
      const sender = m.role === 'user' ? '### User / Operator' : '### Neural Link (AegisCore)';
      const output = m._fullOutput ? `\n\n\`\`\`text\n${m._fullOutput}\n\`\`\`` : '';
      return `${sender}\n\n${m.text}${output}\n`;
    }).join('\n---\n\n');

    const sessionDoc = `# AegisCore Mission Session Log\nExported: ${new Date().toISOString()}\n\n---\n\n${formatted}`;
    copyToClipboard(sessionDoc, 'session');
  }, [messages, copyToClipboard]);

  const copyLatestReport = useCallback(async () => {
    const reportMsg = messages.slice().reverse().find(m => m.text?.includes('# Security Assessment') || m.text?.includes('MISSION ACCOMPLISHED'));
    let reportText = '';
    if (reportMsg) {
      const match = reportMsg.text.indexOf('# Security Assessment');
      reportText = match !== -1 ? reportMsg.text.slice(match) : reportMsg.text;
    }
    if (!reportText && !isOffline && !isUnavailable) {
      try {
        const res = await getAiSessionReport(call);
        if (res?.report) reportText = res.report;
      } catch (e) {
        console.error('Fetch session report failed', e);
      }
    }
    if (reportText) {
      copyToClipboard(reportText, 'report');
    } else {
      copyToClipboard('No report available yet. Run a mission to generate an assessment report.', 'report');
    }
  }, [messages, call, isOffline, isUnavailable, copyToClipboard]);

  const downloadReport = useCallback(async () => {
    let reportText = '';
    const reportMsg = messages.slice().reverse().find(m => m.text?.includes('# Security Assessment'));
    if (reportMsg) {
      const match = reportMsg.text.indexOf('# Security Assessment');
      reportText = match !== -1 ? reportMsg.text.slice(match) : reportMsg.text;
    }
    if (!reportText && !isOffline && !isUnavailable) {
      try {
        const res = await getAiSessionReport(call);
        if (res?.report) reportText = res.report;
      } catch {
        // ignore missing session report
      }
    }
    if (!reportText) {
      reportText = '# AegisCore Assessment Report\n\nNo active mission data found.';
    }
    const blob = new Blob([reportText], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-session-report-${new Date().toISOString().slice(0, 10)}.md`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  }, [messages, call, isOffline, isUnavailable]);

  const abortMission = useCallback(async () => {
    if (isOffline || isUnavailable || !canAbortMission) return;
    try {
      await stopAiMission(call);
      setMessages(prev => [...prev, { role: 'ai', text: '⚠️ **Mission Aborted**: Tactical execution stopped by supervisor.' }]);
      setActiveMission(null);
    } catch (e) {
      console.error('Abort failed', e);
      setMessages(prev => [...prev, { role: 'ai', text: `❌ **Abort Failed**: ${getApiErrorMessage(e, 'Unable to stop mission')}` }]);
    }
  }, [call, isOffline, isUnavailable, canAbortMission]);

  useEffect(() => {
    window.dispatchEvent(new CustomEvent('cyberai:chat_update', { detail: { messages } }));
  }, [messages]);

  const handleScroll = (e: React.UIEvent<HTMLDivElement>) => {
    const { scrollTop, scrollHeight, clientHeight } = e.target as HTMLDivElement;
    setIsAtBottom(scrollHeight - scrollTop - clientHeight < 50);
  };

  useEffect(() => {
    const handler = (e: Event) => {
      const ev = (e as CustomEvent).detail;
      if (!isWsEventForCurrentTenant(ev, tenantEpochRef.current, activeContextRef.current)) return;

      let event: string | null = null;
      let data: any = null;

      if (ev?.type === 'nexus_update' && ev.data?.event) {
        event = ev.data.event;
        data = ev.data.data || {};
      } else if (ev?.type === 'mission_event' && ev.data?.event) {
        event = ev.data.event;
        data = ev.data;
      }

      if (!event) return;

      const dedupKey = extractNexusEventKey(ev);
      if (dedupRef.current.hasSeen(dedupKey)) return;

      if (event === 'step_output') return;

      const classified = classifyNexusEvent(event, data, dedupKey, Date.now());
      setStageEvents(prev => [classified, ...prev].slice(0, 12));

      let text = '';

      switch (event) {
        case 'status': {
          const st = String(data.status || 'unknown');
          text = `🔄 **System Status:** ${st.toUpperCase()}${data.message ? ` — ${data.message}` : ''}`;
          setActiveMission({ status: st, detail: data.message || 'Calculating next steps...' });
          break;
        }
        case 'mode_banner':
          if (data.line) text = `ℹ️ **Execution Mode:** ${data.line}`;
          break;
        case 'step_start':
        case 'execution_start': {
          const sid = data.step_id ?? ev?.data?.step_id ?? '?';
          const cmd = data.command || data.data?.command || '';
          text = `⚙️ **Executing Task #${sid}**\n\`\`\`bash\n${cmd}\n\`\`\``;
          setActiveMission({ status: 'executing', detail: `Step #${sid}: ${String(cmd).split(' ')[0] || 'running'}` });
          break;
        }
        case 'step_end':
        case 'execution_end': {
          const sid = data.step_id ?? ev?.data?.step_id ?? '?';
          const rawStatus = String(data.status || 'complete');
          const upperStatus = rawStatus.toUpperCase();
          const isFailureOrBlock = [
            'BLOCKED',
            'POLICY_DENIED',
            'SCOPE_DENIED',
            'DEPENDENCY_MISSING',
            'FAILED',
            'TIMEOUT',
            'NOT_INSTALLED',
          ].includes(upperStatus);
          const fullOutput = data.output || (isFailureOrBlock ? (data.failure_cause || data.reason || `Execution ${upperStatus}`) : 'No output.');
          const snippet = String(fullOutput).slice(0, 500);
          const isTruncated = String(fullOutput).length > 500;
          text = isFailureOrBlock
            ? `⛔ **Task #${sid} ${upperStatus}**${data.failure_cause ? ` (${data.failure_cause})` : ''}\n**Detail:**\n\`\`\`text\n${snippet}${isTruncated ? '\n[... truncated]' : ''}\n\`\`\``
            : `✅ **Task #${sid} Complete (${rawStatus})**\n**Output:**\n\`\`\`text\n${snippet}${isTruncated ? '\n[... truncated]' : ''}\n\`\`\``;
          setMessages(prev => [...prev, { role: 'ai', text, _fullOutput: isTruncated ? fullOutput : null, _stepId: sid }]);
          setActiveMission({ status: 'observing', detail: 'Analyzing artifacts...' });
          if (!isFailureOrBlock) {
            setBenchmarkRun(prev => prev ? {
              ...prev,
              completedSteps: prev.completedSteps + 1,
              status: 'running',
            } : prev);
          }
          return;
        }
        case 'findings': {
          const items = Array.isArray(data.findings) ? data.findings : [];
          text = `💡 **Observer Intelligence Discovered:**\n${items.map((f: any) => `- ${typeof f === 'string' ? f : f?.title || JSON.stringify(f)}`).join('\n')}`;
          break;
        }
        case 'plan_updated': {
          const steps = Array.isArray(data.new_steps) ? data.new_steps : [];
          const listPreview = steps
            .slice(0, 5)
            .map((s: any, idx: number) => `- Step ${s.id ?? idx + 1}: ${s.description || s.command || 'Task'}`)
            .join('\n');
          text = `📝 **Planner Proposal (${steps.length} new task(s)):**${listPreview ? `\n${listPreview}` : ''}`;
          break;
        }
        case 'validation_decision':
          text = `🧪 **Critic Validation:** ${data.decision || data.verdict || 'evaluated'}${data.reason ? ` — ${data.reason}` : ''}`;
          break;
        case 'error':
          text = `⛔ **ExecGate / Execution Error:** ${data.error || data.detail || 'Execution halted by policy gate.'}`;
          setActiveMission((prev: any) => prev ? { status: 'error', detail: data.error || 'Halted' } : prev);
          break;
        case 'benchmark_progress':
          setBenchmarkRun(prev => {
            const base: BenchmarkRun = prev || {
              startedAt: Date.now(),
              secondsRemaining: 600,
              elapsedSeconds: 0,
              phase: 'RECON',
              completedSteps: 0,
              totalSteps: 16,
              confirmedFindings: 0,
              rejectedFalsePositives: 0,
              matchedGroundTruth: null,
              targetScore: 6,
              precision: null,
              status: 'running',
            };
            return {
              ...base,
              phase: data.phase || base.phase,
              completedSteps: typeof data.completed_steps === 'number' ? data.completed_steps : base.completedSteps,
              totalSteps: typeof data.total_steps === 'number' && data.total_steps > 0 ? data.total_steps : base.totalSteps,
              confirmedFindings: typeof data.confirmed_findings === 'number' ? data.confirmed_findings : base.confirmedFindings,
              rejectedFalsePositives: typeof data.rejected_false_positives === 'number' ? data.rejected_false_positives : base.rejectedFalsePositives,
              elapsedSeconds: typeof data.elapsed_seconds === 'number' ? data.elapsed_seconds : base.elapsedSeconds,
              secondsRemaining: typeof data.remaining_seconds === 'number' ? Math.ceil(data.remaining_seconds) : base.secondsRemaining,
              targetScore: typeof data.target_score === 'number' ? data.target_score : base.targetScore,
              status: 'running',
            };
          });
          return;
        case 'mission_complete': {
          const missionReport = data.state?.report || '';
          const stateFindings = data.state?.findings || [];
          const confirmedCount = stateFindings.filter((f: any) => f.validation_status === 'confirmed' || f.finding_status === 'confirmed').length;
          const rejectedFindingsCount = stateFindings.filter((f: any) => f.validation_status === 'rejected').length;
          const refutedCandidatesCount = (data.state?.potential_findings || []).filter((p: any) => p.validation_state === 'REFUTED' || p.validation_state === 'REJECTED').length;
          const totalFindingsCount = stateFindings.length;
          const evidenceCount = (data.state?.evidence || []).length;
          const benchScore = data.state?.benchmark_score || data.state?.benchmark_extended_telemetry?.benchmark_score || null;
          text = `🏁 **MISSION ACCOMPLISHED**\n\nFinal Status: **${data.state?.status?.toUpperCase() || 'COMPLETE'}**${data.state?.stopped_reason ? ` (${data.state.stopped_reason})` : ''}\nIterations: ${data.state?.iteration}\nConfirmed Findings: ${confirmedCount} (Total in State: ${totalFindingsCount}) | Evidence Facts: ${evidenceCount}`;
          if (benchScore) {
            text += `\nBenchmark Score: **${benchScore.found} / ${benchScore.total || 6}** | Precision: **${Math.round((benchScore.precision ?? 1) * 100)}%** | Rejected False Positives: **${benchScore.rejected_false_positives ?? 0}** | Elapsed: **${formatDuration(benchScore.elapsed_seconds ?? 0)}**`;
          }
          if (missionReport) {
            text += `\n\n---\n\n${missionReport}`;
          }
          setBenchmarkRun(prev => {
            if (!prev && !benchScore) return prev;
            const nowElapsed = prev ? Math.max(0, Math.floor((Date.now() - prev.startedAt) / 1000)) : 0;
            const elapsedSec = typeof benchScore?.elapsed_seconds === 'number' ? benchScore.elapsed_seconds : nowElapsed;
            const matchedGt = typeof benchScore?.found === 'number' ? benchScore.found : null;
            const precisionVal = typeof benchScore?.precision === 'number'
              ? benchScore.precision
              : (confirmedCount > 0 ? 1 : 0);
            const rejectedTotal = typeof benchScore?.rejected_false_positives === 'number'
              ? benchScore.rejected_false_positives
              : (rejectedFindingsCount + refutedCandidatesCount);
            const completedStepsCount = (data.state?.steps || []).filter((s: any) => s.status === 'done').length;
            const totalStepsCount = (data.state?.steps || []).length;
            return {
              startedAt: prev?.startedAt || Date.now(),
              secondsRemaining: 0,
              elapsedSeconds: elapsedSec,
              phase: 'COMPLETE',
              completedSteps: completedStepsCount || prev?.completedSteps || 0,
              totalSteps: totalStepsCount || prev?.totalSteps || 16,
              confirmedFindings: confirmedCount,
              rejectedFalsePositives: rejectedTotal,
              matchedGroundTruth: matchedGt,
              targetScore: benchScore?.total || prev?.targetScore || 6,
              precision: precisionVal,
              status: data.state?.stopped_reason || data.state?.status || 'complete',
            };
          });
          setActiveMission(null);
          if (canReadTokens) {
            const boundEpoch = tenantEpochRef.current;
            const mid = data.state?.mission_id;
            void getAiTokens(mid ? { mission_id: mid } : undefined, call).then((tok) => {
              if (boundEpoch === tenantEpochRef.current && tok && typeof tok === 'object') {
                setTokenSummary(tok);
              }
            }).catch(() => {});
          }
          break;
        }
        case 'chat_message':
          if (data.text) {
            setMessages(prev => [...prev, { role: 'ai', text: data.text }]);
          }
          return;
        default:
          return;
      }

      if (text) {
        setMessages(prev => [...prev, { role: 'ai', text }]);
      }
    };
    window.addEventListener('cyberai:ws', handler);
    return () => window.removeEventListener('cyberai:ws', handler);
  }, [call, canReadTokens]);

  useEffect(() => {
    if (isAtBottom) {
      endRef.current?.scrollIntoView({ behavior: 'smooth' });
    }
  }, [messages, isAtBottom]);

  useEffect(() => {
    if (!benchmarkRun || benchmarkRun.status !== 'running') return;
    const timer = window.setInterval(() => {
      setBenchmarkRun(prev => {
        if (!prev || prev.status !== 'running') return prev;
        const elapsedSeconds = Math.floor((Date.now() - prev.startedAt) / 1000);
        const secondsRemaining = Math.max(0, 600 - elapsedSeconds);
        return {
          ...prev,
          elapsedSeconds,
          secondsRemaining,
          status: secondsRemaining === 0 ? 'time_budget' : 'running',
        };
      });
    }, 1000);
    return () => window.clearInterval(timer);
  }, [benchmarkRun?.status, benchmarkRun?.startedAt]);

  const sendMsg = useCallback(async (text?: string, benchmarkProfile?: string) => {
    const msg = text || input.trim();
    if (!msg || busy) return;

    if (isOffline) {
      setLastError('NEXUS backend is offline.');
      return;
    }
    if (isUnavailable || !canPlanOrChat) {
      setLastError('NEXUS execution denied for current tenant context or permission set.');
      return;
    }
    if ((benchmarkProfile || chatMode === 'mission') && !canStartMission) {
      setLastError('Launching autonomous missions requires nexus:mission:start permission.');
      return;
    }

    const requestEpoch = tenantEpochRef.current;
    setLastError(null);
    setInput('');
    setMessages(prev => [...prev, { role: 'user', text: msg }]);
    setBusy(true);

    try {
      const urlMatch = msg.match(/https?:\/\/([^\/\s,;)`]+)/);
      const hostPortMatch = msg.match(/\b(?:localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.\d+\.\d+\.\d+):(\d{2,5})\b/);
      const isJuiceShop = /\b(?:juice\s*shop|juiceshop)\b/i.test(msg);
      const isOsint = /\b(?:find|search|whois|osint|person|someone|somwane|profile|username|identity|sherlock|theharvester|algeria|algerai)\b/i.test(msg);
      const rawTarget = urlMatch
        ? urlMatch[1]
        : hostPortMatch
        ? hostPortMatch[0]
        : isJuiceShop
        ? 'http://127.0.0.1:3000'
        : isOsint
        ? 'osint_entity'
        : (config?.target || '127.0.0.1');
      const extractedTarget = (rawTarget || '').replace(/[`'"]/g, '').replace(/[.,;:)\/]+$/, '').trim();

      const payload: Record<string, any> = {
        message: msg,
        model,
        target: extractedTarget,
        mode: benchmarkProfile ? 'mission' : chatMode,
      };
      if (benchmarkProfile) {
        payload.is_benchmark = true;
        payload.benchmark_profile = benchmarkProfile;
      }

      const r = await sendAiChat(payload, call);

      // Ignore stale response if operator switched tenants mid-request
      if (requestEpoch !== tenantEpochRef.current) return;

      if (r?.status === 'mission_started' || r?.status === 'conversation') {
        let finalMsg = r.response;
        if (r.thought) {
          finalMsg = `<|think|>${r.thought}</|think|>\n\n${r.response}`;
        }
        setMessages(prev => [...prev, { role: 'ai', text: finalMsg, status: r.status, model: r.model }]);
        if (r?.status === 'mission_started') {
          setActiveMission((prev: any) => prev || { status: 'planning', detail: `Target: ${extractedTarget}` });
        }
        if (r?.status === 'mission_started' && benchmarkProfile) {
          setBenchmarkRun({
            startedAt: Date.now(),
            secondsRemaining: 600,
            elapsedSeconds: 0,
            phase: 'RECON',
            completedSteps: 0,
            totalSteps: 16,
            confirmedFindings: 0,
            rejectedFalsePositives: 0,
            matchedGroundTruth: null,
            targetScore: 6,
            precision: null,
            status: 'running',
          });
        }
      } else if (r?.status === 'error') {
        const deniedMsg = r.response || r.error || 'Server rejected request.';
        setLastError(deniedMsg);
        setMessages(prev => [...prev, { role: 'ai', text: `⚠️ **Mission Denied**: ${deniedMsg}` }]);
      } else if (!r) {
        setLastError('NEXUS endpoint returned no response.');
      }
    } catch (e) {
      if (requestEpoch !== tenantEpochRef.current) return;
      const errMsg = getApiErrorMessage(e, 'Failed to sync with AI Core');
      setLastError(errMsg);
      setMessages(prev => [...prev, { role: 'ai', text: `❌ **Request Failed**: ${errMsg}` }]);
    } finally {
      if (requestEpoch === tenantEpochRef.current) {
        setBusy(false);
      }
    }
  }, [input, busy, isOffline, isUnavailable, canPlanOrChat, canStartMission, chatMode, config?.target, model, call]);

  useEffect(() => {
    const handler = (e: Event) => {
      const msg = (e as CustomEvent).detail?.message;
      if (msg) void sendMsg(msg);
    };
    window.addEventListener('cyberai:ask', handler);
    return () => window.removeEventListener('cyberai:ask', handler);
  }, [sendMsg]);

  const hasReport = messages.some(m => m.text?.includes('# Security Assessment') || m.text?.includes('MISSION ACCOMPLISHED'));
  const controlsDisabled = busy || isOffline || isUnavailable || !canPlanOrChat;

  return (
    <div className="h-full flex flex-col bg-deep/50 backdrop-blur-xl">
      {/* Top Action Bar with Copy, Mode Selector & Export Controls */}
      <div className="px-4 py-2 border-b border-white/5 bg-ink/40 flex flex-wrap items-center justify-between gap-2 text-xs shrink-0">
        <div className="flex items-center gap-2 text-text-dim text-[11px] font-mono">
          <Brain className="w-3.5 h-3.5 text-purple-400" />
          <span>Session Feed</span>
          {typeof tokenSummary?.total_tokens === 'number' && (
            <span className="px-1.5 py-0.5 rounded bg-purple-500/10 border border-purple-500/30 text-purple-300 text-[9px] font-mono">
              {tokenSummary.total_tokens.toLocaleString()} tok
            </span>
          )}
        </div>
        <div className="flex items-center gap-1.5">
          {!isUnavailable && canPlanOrChat && (
            <select
              aria-label="Execution Mode"
              value={chatMode}
              onChange={(e) => setChatMode(e.target.value as ChatMode)}
              disabled={busy || isOffline}
              className="px-2 py-1 rounded bg-panel/80 border border-slate-800 text-[10px] font-mono text-slate-300 outline-none disabled:opacity-50"
            >
              <option value="auto" className="bg-slate-900">Mode: Auto</option>
              <option value="chat" className="bg-slate-900">Advisor Chat</option>
              {canStartMission && (
                <option value="mission" className="bg-slate-900">Launch Mission</option>
              )}
            </select>
          )}
          <button
            onClick={copyFullSession}
            className="flex items-center gap-1 px-2 py-1 rounded bg-panel/60 hover:bg-panel text-slate-300 hover:text-white border border-slate-800 text-[10px] font-bold tracking-wider uppercase transition-colors"
            title="Copy entire session history to clipboard"
          >
            {copiedId === 'session' ? (
              <>
                <Check className="w-3 h-3 text-cyber-lime" />
                <span className="text-cyber-lime">Copied!</span>
              </>
            ) : (
              <>
                <Copy className="w-3 h-3 text-cyan-400" />
                <span>Copy Session</span>
              </>
            )}
          </button>
          {hasReport && (
            <>
              <button
                onClick={copyLatestReport}
                className="flex items-center gap-1 px-2 py-1 rounded bg-purple-500/10 hover:bg-purple-500/20 text-purple-300 hover:text-white border border-purple-500/30 text-[10px] font-bold tracking-wider uppercase transition-colors"
                title="Copy latest markdown report"
              >
                {copiedId === 'report' ? (
                  <>
                    <Check className="w-3 h-3 text-cyber-lime" />
                    <span className="text-cyber-lime">Copied!</span>
                  </>
                ) : (
                  <>
                    <FileText className="w-3 h-3 text-purple-400" />
                    <span>Copy Report</span>
                  </>
                )}
              </button>
              <button
                onClick={downloadReport}
                className="p-1 rounded bg-panel/60 hover:bg-panel text-slate-300 hover:text-cyan-400 border border-slate-800 transition-colors"
                title="Download report (.md)"
              >
                <Download className="w-3 h-3" />
              </button>
            </>
          )}
        </div>
      </div>

      {/* Distinct Assistant Availability / Permission States */}
      <div className={isFullscreen ? 'max-w-4xl mx-auto w-full shrink-0' : 'shrink-0'}>
      {isOffline && (
        <div
          data-testid="nexus-offline-banner"
          className="mx-4 mt-3 px-3 py-2 rounded-lg border border-amber-500/30 bg-amber-500/10 text-amber-200 text-[11px] font-mono flex items-center gap-2"
        >
          <WifiOff className="w-3.5 h-3.5 shrink-0" />
          <span>NEXUS Backend Offline — commands disabled until link recovers.</span>
        </div>
      )}

      {!isOffline && isUnavailable && (
        <div
          data-testid="nexus-unavailable-banner"
          className="mx-4 mt-3 px-3 py-2 rounded-lg border border-slate-700 bg-slate-900/70 text-slate-300 text-[11px] font-mono flex items-center gap-2"
        >
          <Lock className="w-3.5 h-3.5 shrink-0 text-slate-400" />
          <span>
            {isDemoMode
              ? 'NEXUS Assistant is unavailable in Isolated Demo Mode.'
              : 'Select an authorized Organization and Workspace to activate NEXUS.'}
          </span>
        </div>
      )}

      {!isOffline && !isUnavailable && !canPlanOrChat && (
        <div
          data-testid="nexus-denied-banner"
          className="mx-4 mt-3 px-3 py-2 rounded-lg border border-alert-red/30 bg-alert-red/10 text-alert-red text-[11px] font-mono flex items-center gap-2"
        >
          <Lock className="w-3.5 h-3.5 shrink-0" />
          <span>Read-only access: planning or execution requires `nexus:mission:plan` or `nexus:mission:start`.</span>
        </div>
      )}

      {lastError && (
        <div
          data-testid="nexus-error-banner"
          className="mx-4 mt-2 px-3 py-2 rounded-lg border border-alert-red/40 bg-alert-red/10 text-alert-red text-[11px] font-mono flex items-center justify-between gap-2"
        >
          <div className="flex items-center gap-2 min-w-0">
            <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
            <span className="truncate">{lastError}</span>
          </div>
          <button
            type="button"
            onClick={() => setLastError(null)}
            className="text-[10px] underline shrink-0"
          >
            Dismiss
          </button>
        </div>
      )}

      {activeMission && (
        <MissionStatusBar mission={activeMission} onStop={abortMission} />
      )}

      {/* Stage Boundary Telemetry Strip */}
      {stageEvents.length > 0 && (
        <div className="mx-4 mt-2 px-3 py-1.5 rounded-lg bg-black/30 border border-slate-800/70 flex items-center gap-2 overflow-x-auto custom-scrollbar shrink-0">
          {stageEvents.slice(0, isFullscreen ? 8 : 4).map((se) => (
            <span
              key={se.dedupKey}
              className={`px-2 py-0.5 rounded border text-[9px] font-mono whitespace-nowrap ${STAGE_STYLE_MAP[se.category] || STAGE_STYLE_MAP.status}`}
              title={se.summary}
            >
              {se.stageLabel}: {se.summary.slice(0, isFullscreen ? 48 : 32)}
            </span>
          ))}
        </div>
      )}

      {benchmarkRun && (
        <div
          data-testid="benchmark-status-panel"
          className="mx-4 mt-3 rounded-lg border border-cyan-500/30 bg-cyan-500/5 px-3 py-2.5 text-xs text-cyan-100 space-y-1.5"
        >
          <div className="flex items-center justify-between font-bold uppercase tracking-wide">
            <div className="flex items-center gap-2">
              <span>Juice Shop benchmark</span>
              <span className="rounded bg-cyan-500/20 px-1.5 py-0.5 text-[10px] font-mono text-cyan-200 border border-cyan-400/30">
                Phase: {benchmarkRun.phase}
              </span>
            </div>
            <span className="font-mono">
              {benchmarkRun.status === 'running'
                ? `${formatDuration(benchmarkRun.secondsRemaining)} remaining`
                : `Finished (${benchmarkRun.status}) · ${formatDuration(benchmarkRun.elapsedSeconds)} elapsed`}
            </span>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px] text-slate-300">
            <div>
              High-value checks: <span className="font-mono text-white">{benchmarkRun.completedSteps}/{benchmarkRun.totalSteps}</span>
            </div>
            <div>
              Confirmed valid: <span className="font-mono text-cyber-lime">{benchmarkRun.confirmedFindings}</span>
            </div>
            <div>
              Rejected FP: <span className="font-mono text-amber-300">{benchmarkRun.rejectedFalsePositives}</span>
            </div>
            <div>
              {benchmarkRun.status === 'running' ? (
                <>Elapsed: <span className="font-mono text-white">{formatDuration(benchmarkRun.elapsedSeconds)}</span></>
              ) : (
                <>
                  Score:{' '}
                  <span className="font-mono text-cyan-300 font-bold">
                    {benchmarkRun.matchedGroundTruth !== null ? benchmarkRun.matchedGroundTruth : benchmarkRun.confirmedFindings} / {benchmarkRun.targetScore}
                  </span>
                  {benchmarkRun.precision !== null && (
                    <> · Precision: <span className="font-mono text-cyber-lime">{Math.round(benchmarkRun.precision * 100)}%</span></>
                  )}
                </>
              )}
            </div>
          </div>
        </div>
      )}
      </div>

      <div onScroll={handleScroll} className="flex-1 overflow-y-auto p-4 sm:p-6 custom-scrollbar relative">
        <div className={isFullscreen ? 'max-w-4xl mx-auto w-full space-y-6' : 'space-y-6'}>
        <AnimatePresence initial={false}>
          {messages.map((m: any, i: number) => {
            const hasFullOutput = m._fullOutput && m._stepId;
            const isExpanded = hasFullOutput && expandedOutputs[m._stepId!];
            const isReportCard = m.text?.includes('# Security Assessment');
            return (
              <motion.div
                key={i}
                initial={{ opacity: 0, y: 10 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.25, ease: 'easeOut' }}
                className={`flex flex-col ${m.role === 'user' ? 'items-end' : 'items-start'}`}
              >
                <div className={`flex items-center gap-3 max-w-[95%] mb-1 px-1 ${m.role === 'user' ? 'justify-end' : 'justify-between w-full'}`}>
                  <div className="flex items-center gap-2">
                    {m.role === 'ai' && <Brain className="w-3 h-3 text-purple-400" />}
                    <span className="text-[10px] font-bold text-text-dim uppercase tracking-widest">
                      {m.role === 'ai' ? 'Neural Link' : 'Operator'}
                    </span>
                  </div>
                  <button
                    onClick={() => copyToClipboard(m._fullOutput ? `${m.text}\n\nFull Output:\n${m._fullOutput}` : m.text, i)}
                    className="flex items-center gap-1 text-[10px] text-slate-400 hover:text-cyan-400 transition-colors px-1.5 py-0.5 rounded hover:bg-white/5"
                    title="Copy message to clipboard"
                  >
                    {copiedId === i ? (
                      <>
                        <Check className="w-3 h-3 text-cyber-lime" />
                        <span className="text-cyber-lime text-[9px] font-bold">Copied!</span>
                      </>
                    ) : (
                      <>
                        <Copy className="w-3 h-3" />
                        <span className="text-[9px]">Copy</span>
                      </>
                    )}
                  </button>
                </div>

                <div
                  className={`max-w-[95%] min-w-0 p-5 rounded-2xl text-[15px] leading-relaxed relative group ${
                    m.role === 'user'
                      ? 'bg-nexus-blue text-white shadow-lg shadow-nexus-blue/10'
                      : 'bg-panel/60 border border-slate-800/80 text-text-main shadow-xl hover:shadow-0'
                  }`}
                  style={m.role === 'ai' ? { boxShadow: '0 0 20px rgba(155,89,255,0.06), 0 4px 20px rgba(0,0,0,0.2)' } : {}}
                >
                  <div className="overflow-x-auto max-w-full custom-scrollbar" dangerouslySetInnerHTML={{ __html: sanitizeHtml(m.text) }} />

                  {isReportCard && (
                    <div className="mt-4 pt-3 border-t border-slate-800/80 flex items-center justify-end gap-2">
                      <button
                        onClick={copyLatestReport}
                        className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-400/10 hover:bg-cyan-400/20 text-cyan-300 border border-cyan-400/30 text-xs font-bold transition-all"
                      >
                        {copiedId === 'report' ? <Check className="w-3.5 h-3.5 text-cyber-lime" /> : <Copy className="w-3.5 h-3.5" />}
                        <span>{copiedId === 'report' ? 'Report Copied!' : 'Copy Full Report'}</span>
                      </button>
                      <button
                        onClick={downloadReport}
                        className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-panel/80 hover:bg-panel text-slate-300 hover:text-white border border-slate-700 text-xs font-bold transition-all"
                      >
                        <Download className="w-3.5 h-3.5" />
                        <span>Download (.md)</span>
                      </button>
                    </div>
                  )}

                  {hasFullOutput && (
                    <button
                      onClick={() => toggleOutput(m._stepId!)}
                      className="mt-2 flex items-center gap-1 text-[10px] font-bold text-nexus-blue hover:text-white transition-colors uppercase tracking-widest"
                    >
                      {isExpanded ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />}
                      {isExpanded ? 'Hide full output' : 'Show full output'}
                    </button>
                  )}
                  {isExpanded && hasFullOutput && (
                    <motion.div
                      initial={{ height: 0, opacity: 0 }}
                      animate={{ height: 'auto', opacity: 1 }}
                      transition={{ duration: 0.2 }}
                      className={`mt-2 p-3 bg-black/40 rounded-xl border border-slate-800/60 overflow-y-auto ${isFullscreen ? 'max-h-[65vh]' : 'max-h-96'}`}
                    >
                      <pre className="text-[11px] text-cyber-lime font-mono whitespace-pre-wrap break-all leading-relaxed">
                        {m._fullOutput}
                      </pre>
                    </motion.div>
                  )}
                </div>
              </motion.div>
            );
          })}
        </AnimatePresence>
        {busy && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            className="flex flex-col items-start"
          >
            <div className="flex items-center gap-2 mb-1 text-purple-400">
              <Zap className="w-3 h-3" />
              <span className="text-[10px] font-bold uppercase tracking-widest">Neural Processing</span>
            </div>
            <div className="flex items-center gap-1.5">
              <div className="w-2 h-2 bg-cyan-400 rounded-full animate-bounce [animation-delay:-0.3s]" />
              <div className="w-2 h-2 bg-purple-400 rounded-full animate-bounce [animation-delay:-0.15s]" />
              <div className="w-2 h-2 bg-green-400 rounded-full animate-bounce" />
            </div>
          </motion.div>
        )}
        <div ref={endRef} />
        </div>
        {!isAtBottom && messages.length > 1 && (
          <div className="sticky bottom-2 flex justify-center pointer-events-none">
            <button
              type="button"
              onClick={() => {
                setIsAtBottom(true);
                endRef.current?.scrollIntoView({ behavior: 'smooth' });
              }}
              aria-label="Jump to latest message"
              className="pointer-events-auto flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-slate-900/95 border border-cyan-500/40 text-cyan-300 hover:text-white shadow-xl text-[11px] font-mono transition-colors"
            >
              <ArrowDown className="w-3 h-3" /> Jump to latest
            </button>
          </div>
        )}
      </div>

      <div className={isFullscreen ? 'border-t border-slate-800/60 bg-ink/40 shrink-0' : 'shrink-0'}>
        <div className={isFullscreen ? 'max-w-4xl mx-auto w-full' : ''}>
          <div className="px-4 py-1.5 border-t border-slate-800/50 bg-slate-900/20 flex items-center justify-between">
            <button
              type="button"
              onClick={togglePresets}
              aria-expanded={presetsOpen}
              className="flex items-center gap-1.5 text-[10px] font-mono uppercase tracking-wider text-slate-400 hover:text-cyan-300 transition-colors"
            >
              <Sparkles className="w-3 h-3 text-purple-400" />
              <span>{presetsOpen ? 'Hide Quick Presets' : 'Show Quick Presets'}</span>
              {presetsOpen ? <ChevronDown className="w-3 h-3" /> : <ChevronUp className="w-3 h-3" />}
            </button>
            <span className="text-[10px] font-mono text-slate-500 hidden sm:inline">
              Enter send · Shift+Enter newline
            </span>
          </div>
          {presetsOpen && (
            <>
              <QuickCommands onSend={(m) => void sendMsg(m)} disabled={controlsDisabled} />
              <div className="px-4 pb-2">
                <button
                  type="button"
                  disabled={controlsDisabled || !canStartMission}
                  onClick={() => void sendMsg(
                    'Run the guided local OWASP Juice Shop validation benchmark against http://127.0.0.1:3000. Report only validator-backed findings.',
                    'juice_shop_10m',
                  )}
                  className="w-full rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-2 text-xs font-bold uppercase tracking-wide text-cyan-200 hover:bg-cyan-500/20 disabled:opacity-50 disabled:cursor-not-allowed"
                >
                  Juice Shop · 10 min validated benchmark
                </button>
              </div>
            </>
          )}
          <ChatInput value={input} onChange={setInput} onSend={() => void sendMsg()} busy={controlsDisabled} />
        </div>
      </div>
    </div>
  );
};

export default React.memo(AIChat);
