/**
 * P41 — missionStateReducer
 *
 * The single canonical way the frontend turns raw WS event envelopes
 * into the UI state used by MissionStatusBar, Terminal, and ReportModal.
 *
 * The audit identified that policy blocks, dependency failures, and
 * recovery events were being merged into a generic "success/failed"
 * label on the frontend.  This reducer never collapses execution,
 * observation, evidence, and recovery into one status — each lives in
 * its own field on the per-execution record so the UI can render them
 * distinctly.
 */

import {
  ExecutionRecord,
  ExecutionStatus,
  FailureCause,
  MissionEventEnvelope,
  ObservationStatus,
  ProcessStatus,
  RecoveryStatus,
} from '../types/missionEvents';

export interface MissionUIState {
  processStatus: ProcessStatus;
  actualStopReason?: string;
  executions: Record<string, ExecutionRecord>;     // keyed by execution_id
  stepExecutions: Record<string, string[]>;        // step_id -> [execution_id]
  evidenceCount: number;
  positiveObservationCount: number;
  proofCount: number;
  recoveryActive: boolean;
  lastFailureCause?: FailureCause;
  lastRecovery?: { cause: string; resolved: boolean; tool?: string };
}

export function createInitialMissionState(): MissionUIState {
  return {
    processStatus: 'PLANNING',
    executions: {},
    stepExecutions: {},
    evidenceCount: 0,
    positiveObservationCount: 0,
    proofCount: 0,
    recoveryActive: false,
  };
}

function parseFailureCause(value: any): FailureCause | undefined {
  if (!value) return undefined;
  if (typeof value !== 'string') return undefined;
  const allowed: FailureCause[] = [
    'POLICY_DENIED',
    'DEPENDENCY_MISSING',
    'PATH_DENIED',
    'SCOPE_DENIED',
    'TIME_BUDGET',
    'UNKNOWN_FAILURE',
    'ENVIRONMENT_ERROR',
    'ROOT_CAUSE_BLOCKED',
    'ADAPTIVE_SUPPRESSED',
    'NOT_INSTALLED',
    'UNKNOWN_TOOL',
  ];
  if (allowed.includes(value as FailureCause)) return value as FailureCause;
  return undefined;
}

export function reduceMissionEvent(
  state: MissionUIState,
  env: MissionEventEnvelope,
): MissionUIState {
  const ev = env.event;
  const data = env.data || {};
  const execId = env.execution_id || `legacy-${env.step_id || Date.now()}`;

  switch (ev) {
    case 'execution_start': {
      const next = { ...state, executions: { ...state.executions } };
      next.processStatus = 'EXECUTING';
      const rec: ExecutionRecord = {
        execution_id: execId,
        step_id: env.step_id || '',
        tool: data.tool || '',
        command: data.command || '',
        argv: data.argv || [],
        target: data.target || '',
        status: 'PENDING',
        started_at: env.timestamp,
      };
      next.executions[execId] = rec;
      next.stepExecutions = { ...state.stepExecutions };
      const list = next.stepExecutions[rec.step_id] || [];
      next.stepExecutions[rec.step_id] = [...list, execId];
      return next;
    }
    case 'execution_end': {
      const rec = state.executions[execId];
      if (!rec) return state;
      const status: ExecutionStatus = (() => {
        const s = data.status;
        if (s === 'done') return 'EXECUTED';
        if (s === 'failed' || s === 'error') {
          // Failure cause decides which exact bucket — never collapse to
          // a generic "failed".
          const cause = parseFailureCause(data.failure_cause);
          if (cause === 'DEPENDENCY_MISSING') return 'DEPENDENCY_MISSING';
          if (cause === 'POLICY_DENIED') return 'POLICY_DENIED';
          if (cause === 'TIME_BUDGET') return 'TIMEOUT';
          if (cause === 'PATH_DENIED' || cause === 'SCOPE_DENIED') return 'BLOCKED';
          return 'FAILED';
        }
        return 'EXECUTED';
      })();
      const cause = parseFailureCause(data.failure_cause);
      const next = { ...state, executions: { ...state.executions } };
      next.executions[execId] = {
        ...rec,
        status,
        ended_at: env.timestamp,
        failure_cause: cause,
        artifact_type: data.artifact_type,
      };
      if (cause) next.lastFailureCause = cause;
      next.processStatus = 'OBSERVING';
      return next;
    }
    case 'observation_created': {
      const next = { ...state };
      next.processStatus = 'OBSERVING';
      if ((data.new_facts || 0) > 0) {
        next.positiveObservationCount += 1;
        const rec = state.executions[execId];
        if (rec) {
          next.executions = { ...state.executions };
          next.executions[execId] = {
            ...rec,
            observation: 'POSITIVE_OBSERVATION',
          };
        }
      }
      return next;
    }
    case 'evidence_created': {
      const next = { ...state };
      next.evidenceCount += (data.evidence_ids || []).length;
      const rec = state.executions[execId];
      if (rec) {
        next.executions = { ...state.executions };
        const conf = typeof data.confidence === 'number' ? data.confidence : 0;
        const strength: ObservationStatus = conf >= 0.9 ? 'PROOF'
          : conf >= 0.7 ? 'POSITIVE_OBSERVATION'
          : 'NEUTRAL';
        next.executions[execId] = {
          ...rec,
          observation: strength,
          evidence_strength: conf >= 0.9 ? 'CONFIRMED'
            : conf >= 0.7 ? 'HIGH'
            : conf >= 0.4 ? 'MEDIUM'
            : 'LOW',
        };
        if (strength === 'PROOF') next.proofCount += 1;
      }
      return next;
    }
    case 'failure_recorded': {
      const cause = parseFailureCause(data.failure_type || data.failure_cause);
      const next = { ...state };
      if (cause) next.lastFailureCause = cause;
      const rec = state.executions[execId];
      if (rec) {
        next.executions = { ...state.executions };
        next.executions[execId] = {
          ...rec,
          failure_cause: cause || rec.failure_cause,
          status: cause === 'DEPENDENCY_MISSING' ? 'DEPENDENCY_MISSING'
            : cause === 'POLICY_DENIED' ? 'POLICY_DENIED'
            : cause === 'TIME_BUDGET' ? 'TIMEOUT'
            : cause === 'PATH_DENIED' || cause === 'SCOPE_DENIED' ? 'BLOCKED'
            : rec.status,
        };
      }
      return next;
    }
    case 'recovery_started': {
      return {
        ...state,
        recoveryActive: true,
        lastRecovery: { cause: data.cause || 'unknown', resolved: false, tool: data.tool },
      };
    }
    case 'recovery_completed': {
      return {
        ...state,
        recoveryActive: false,
        lastRecovery: { cause: data.cause || 'unknown', resolved: !!data.resolved, tool: data.tool },
      };
    }
    case 'objective_updated': {
      // Just bump process status — the backend's CTF objective state is
      // already authoritative; the UI mirrors.
      return state;
    }
    case 'mission_stop':
    case 'mission_complete': {
      const status: ProcessStatus = (() => {
        switch (data.status) {
          case 'complete': return 'COMPLETE';
          case 'incomplete': return 'INCOMPLETE';
          case 'failed': return 'INCOMPLETE';
          default: return state.processStatus;
        }
      })();
      return {
        ...state,
        processStatus: status,
        actualStopReason: data.actual_stop_reason
          || data.stopped_reason
          || state.actualStopReason,
      };
    }
    case 'status': {
      // Legacy planner status event (planning/executing/observing/etc.)
      const s = (data.status || '').toLowerCase();
      if (s === 'planning') return { ...state, processStatus: 'PLANNING' };
      if (s === 'executing') return { ...state, processStatus: 'EXECUTING' };
      if (s === 'observing') return { ...state, processStatus: 'OBSERVING' };
      if (s === 'reflecting') return { ...state, processStatus: 'REFLECTING' };
      if (s.includes('approval')) return { ...state, processStatus: 'AWAITING_APPROVAL' };
      return state;
    }
    default:
      return state;
  }
}