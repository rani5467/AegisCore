import type { ActiveTenantContext } from '../types/tenant';
import { getApiErrorMessage } from './apiError';

/** Matches backend `ApprovalStore.request_approval` wait_for(..., timeout=600). */
export const HITL_APPROVAL_TTL_SECONDS = 600;
/** Matches backend `SudoStore` / `SSHStore` wait_for(..., timeout=120). */
export const HITL_CREDENTIAL_TTL_SECONDS = 120;

export type ChatMode = 'auto' | 'chat' | 'mission';

export type NexusStageCategory =
  | 'plan'
  | 'execution'
  | 'observer'
  | 'critic'
  | 'execgate'
  | 'hitl'
  | 'status'
  | 'error'
  | 'complete';

export type HitlLifecycleStatus = 'pending' | 'approved' | 'rejected' | 'expired' | 'already_decided';

export interface HitlApprovalRequest {
  id: string;
  command: string;
  user?: string;
  requester_username?: string;
  user_id?: number;
  organization_id?: string | null;
  workspace_id?: string | null;
  mission_id?: string | null;
  target?: string | null;
  risk?: string | null;
  timestamp?: number;
  receivedAtMs?: number;
  ttlSeconds?: number;
  status?: HitlLifecycleStatus;
  decidedAt?: string;
  decisionChannel?: 'ws' | 'rest';
}

export interface MissionSummary {
  id: string;
  goal: string;
  target?: string | null;
  username?: string | null;
  status: string;
  stopped_reason?: string;
  plan_source?: string;
  model_used?: string;
  iterations?: number;
  steps_total?: number;
  flags_captured?: any[];
  findings?: any[];
  started_at?: string | null;
  finished_at?: string | null;
  duration_seconds?: number;
}

export interface MissionDetail extends MissionSummary {
  report?: string;
  state?: Record<string, any> | null;
}

export interface TokenUsageSummary {
  mission_id?: string;
  prompt_tokens?: number;
  completion_tokens?: number;
  total_tokens?: number;
  estimated_cost_usd?: number;
  calls?: number;
  [key: string]: any;
}

export interface NexusStreamEventItem {
  dedupKey: string;
  event: string;
  category: NexusStageCategory;
  stageLabel: string;
  summary: string;
  tsMs: number;
  missionId?: string;
  stepId?: string | number;
  status?: string;
}

/**
 * Normalize backend Unix timestamp (seconds or milliseconds) to milliseconds.
 */
export function toEpochMs(ts: number | undefined | null, fallbackMs: number): number {
  if (typeof ts !== 'number' || !Number.isFinite(ts) || ts <= 0) {
    return fallbackMs;
  }
  // Values < 1e12 are Unix seconds from Python `time.time()`
  return ts < 1_000_000_000_000 ? Math.round(ts * 1000) : Math.round(ts);
}

/**
 * Compute HITL expiration metadata from server timestamp + TTL window.
 */
export function getHitlTiming(
  request: Pick<HitlApprovalRequest, 'timestamp' | 'receivedAtMs' | 'ttlSeconds' | 'status'> | null | undefined,
  nowMs = Date.now(),
  defaultTtlSeconds = HITL_APPROVAL_TTL_SECONDS,
): { expiresAtMs: number; remainingSeconds: number; isExpired: boolean } {
  if (!request) {
    return { expiresAtMs: nowMs, remainingSeconds: 0, isExpired: true };
  }
  const ttlSec = typeof request.ttlSeconds === 'number' && request.ttlSeconds > 0
    ? request.ttlSeconds
    : defaultTtlSeconds;
  const createdMs = toEpochMs(request.timestamp, request.receivedAtMs || nowMs);
  const expiresAtMs = createdMs + ttlSec * 1000;
  const remainingSeconds = Math.max(0, Math.ceil((expiresAtMs - nowMs) / 1000));
  const isExpired = request.status === 'expired' || remainingSeconds <= 0;
  return { expiresAtMs, remainingSeconds, isExpired };
}

/**
 * Verify HITL WS request payload matches active tenant context when tenant IDs are attached.
 */
export function isHitlRequestForCurrentTenant(
  req: Record<string, any> | null | undefined,
  activeContext: ActiveTenantContext | null | undefined,
): boolean {
  if (!req || typeof req !== 'object') return false;
  if (!activeContext?.organization_id) return false;
  if (req.organization_id && req.organization_id !== activeContext.organization_id) {
    return false;
  }
  if (req.workspace_id && activeContext.workspace_id && req.workspace_id !== activeContext.workspace_id) {
    return false;
  }
  return true;
}

/**
 * Classify server-side HITL approval rejection errors distinctly from transient errors.
 */
export function parseApprovalFailure(err: any): {
  status: HitlLifecycleStatus | 'error';
  message: string;
} {
  const code = String(err?.code || '').toUpperCase();
  const status = typeof err?.status === 'number' ? err.status : 0;
  const msg = getApiErrorMessage(err, 'Approval decision failed');
  const upperMsg = msg.toUpperCase();

  if (code === 'APPROVAL_EXPIRED' || upperMsg.includes('EXPIRED')) {
    return { status: 'expired', message: msg };
  }
  if (
    code === 'APPROVAL_NOT_FOUND'
    || status === 404
    || upperMsg.includes('ALREADY CONSUMED')
    || upperMsg.includes('APPROVAL_NOT_FOUND')
  ) {
    return {
      status: 'already_decided',
      message: 'This HITL request was already decided, expired, or no longer exists on the backend.',
    };
  }
  return { status: 'error', message: msg };
}

/**
 * Compute deterministic deduplication key for inbound NEXUS WS frames.
 */
export function extractNexusEventKey(rawEv: any): string {
  const topType = rawEv?.type || rawEv?.event || 'unknown';
  if (topType === 'nexus_update' && rawEv?.data?.event) {
    const innerEvent = rawEv.data.event;
    const innerData = rawEv.data.data || {};
    const missionId = innerData.mission_id || innerData.state?.mission_id || '';
    const stepId = innerData.step_id ?? '';
    const execId = innerData.execution_id ?? '';
    const stateVer = innerData.state_version ?? '';
    const ts = rawEv.ts ?? innerData.timestamp ?? '';
    const sig = innerData.status
      || innerData.phase
      || innerData.command
      || innerData.line
      || innerData.text
      || innerData.error
      || innerData.completed_steps
      || '';
    return `nexus:${innerEvent}:${missionId}:${stepId}:${execId}:${stateVer}:${ts}:${String(sig).slice(0, 80)}`;
  }

  if (topType === 'mission_event' && rawEv?.data) {
    const env = rawEv.data;
    return `me:${env.event || ''}:${env.mission_id || ''}:${env.iteration ?? ''}:${env.step_id || ''}:${env.attempt_id || ''}:${env.execution_id || ''}:${env.state_version ?? ''}:${env.timestamp ?? ''}`;
  }

  return `ws:${topType}:${rawEv?.ts ?? ''}:${JSON.stringify(rawEv?.data || {}).slice(0, 120)}`;
}

/**
 * Bounded deduplicator rejecting replayed WS events within a tenant session.
 */
export class BoundedEventDeduplicator {
  private seen: Set<string> = new Set();
  private order: string[] = [];
  private maxEntries: number;

  constructor(maxEntries = 300) {
    this.maxEntries = maxEntries;
  }

  hasSeen(key: string): boolean {
    if (this.seen.has(key)) return true;
    this.seen.add(key);
    this.order.push(key);
    if (this.order.length > this.maxEntries) {
      const oldest = this.order.shift();
      if (oldest) this.seen.delete(oldest);
    }
    return false;
  }

  clear(): void {
    this.seen.clear();
    this.order = [];
  }
}

/**
 * Classify NEXUS WS event into authentic Planner / Executor / Observer / Critic / ExecGate categories.
 */
export function classifyNexusEvent(
  eventName: string,
  data: any,
  dedupKey: string,
  tsMs = Date.now(),
): NexusStreamEventItem {
  const safeData = data && typeof data === 'object' ? data : {};
  const stepId = safeData.step_id;
  const missionId = safeData.mission_id || safeData.state?.mission_id;

  switch (eventName) {
    case 'plan_updated':
    case 'plan_trimmed_for_budget':
    case 'planner_fallback_invoked':
    case 'strategy':
    case 'attack_chain':
      return {
        dedupKey,
        event: eventName,
        category: 'plan',
        stageLabel: 'PLANNER',
        summary: eventName === 'plan_updated'
          ? `Adjusted plan (+${Array.isArray(safeData.new_steps) ? safeData.new_steps.length : 0} steps)`
          : eventName === 'plan_trimmed_for_budget'
          ? 'Plan trimmed to fit budget'
          : eventName === 'planner_fallback_invoked'
          ? 'Planner fallback strategy invoked'
          : eventName === 'attack_chain'
          ? `Attack chain updated`
          : `Strategy updated`,
        tsMs,
        missionId,
        stepId,
      };
    case 'step_start':
    case 'step_end':
    case 'execution_start':
    case 'execution_end':
    case 'benchmark_progress':
    case 'surface_updated': {
      const statusText = String(safeData.status || '').toUpperCase();
      const isGateBlock = statusText === 'POLICY_DENIED' || statusText === 'BLOCKED' || statusText === 'SCOPE_DENIED';
      return {
        dedupKey,
        event: eventName,
        category: isGateBlock ? 'execgate' : 'execution',
        stageLabel: isGateBlock ? 'EXECGATE' : 'EXECUTOR',
        summary: eventName === 'benchmark_progress'
          ? `Benchmark ${safeData.phase || 'RUN'}: ${safeData.completed_steps ?? 0}/${safeData.total_steps ?? 0}`
          : eventName === 'surface_updated'
          ? 'Attack surface updated'
          : `Step #${stepId ?? '?'} ${eventName === 'step_start' || eventName === 'execution_start' ? 'started' : statusText || 'finished'}`,
        tsMs,
        missionId,
        stepId,
        status: safeData.status,
      };
    }
    case 'validation_decision':
    case 'reflection_fallback_invoked':
      return {
        dedupKey,
        event: eventName,
        category: 'critic',
        stageLabel: 'CRITIC',
        summary: safeData.decision || safeData.verdict
          ? `Critic verdict: ${safeData.decision || safeData.verdict}`
          : 'Critic / validation evaluation recorded',
        tsMs,
        missionId,
        stepId,
        status: safeData.decision || safeData.verdict,
      };
    case 'findings':
    case 'objective':
    case 'investigation_trace':
    case 'security_memory_loaded':
      return {
        dedupKey,
        event: eventName,
        category: 'observer',
        stageLabel: 'OBSERVER',
        summary: eventName === 'findings'
          ? `${Array.isArray(safeData.findings) ? safeData.findings.length : 1} finding(s) observed`
          : eventName === 'security_memory_loaded'
          ? 'Target memory loaded'
          : safeData.message || safeData.summary || `Observer event: ${eventName}`,
        tsMs,
        missionId,
        stepId,
      };
    case 'mission_complete':
      return {
        dedupKey,
        event: eventName,
        category: 'complete',
        stageLabel: 'COMPLETE',
        summary: `Mission ended: ${safeData.state?.status || 'complete'} (${safeData.state?.stopped_reason || 'finished'})`,
        tsMs,
        missionId,
        status: safeData.state?.status,
      };
    case 'error':
      return {
        dedupKey,
        event: eventName,
        category: 'error',
        stageLabel: 'EXECGATE / ERROR',
        summary: safeData.error || safeData.detail || 'Execution error',
        tsMs,
        missionId,
        stepId,
      };
    case 'status': {
      const s = String(safeData.status || '').toLowerCase();
      const isHitl = s.includes('approval') || s.includes('hitl');
      return {
        dedupKey,
        event: eventName,
        category: isHitl ? 'hitl' : 'status',
        stageLabel: isHitl ? 'HITL GATE' : 'STATUS',
        summary: safeData.message || `Status: ${String(safeData.status || 'updated').toUpperCase()}`,
        tsMs,
        missionId,
        status: safeData.status,
      };
    }
    default:
      return {
        dedupKey,
        event: eventName,
        category: 'status',
        stageLabel: 'NEXUS',
        summary: safeData.line || safeData.message || safeData.text || eventName,
        tsMs,
        missionId,
        stepId,
      };
  }
}

/**
 * Normalize backend mission listing payload from `/api/v1/missions` or `/api/v1/missions/all`.
 */
export function normalizeMissionList(res: any): MissionSummary[] {
  if (!res) return [];
  if (Array.isArray(res)) return res;
  if (Array.isArray(res.missions)) return res.missions;
  return [];
}
