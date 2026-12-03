/**
 * P41 — Frontend mission event model.
 *
 * The backend now emits a canonical set of mission events (see
 * `backend/app/nexus/event_bus.py`).  This module is the typed
 * TypeScript surface the React UI uses to render them — every state
 * that the operator can see in the UI MUST be representable here, and
 * the mapping from raw event payloads to UI state MUST go through the
 * helper in `missionStateReducer.ts` so policy blocks, dependency
 * failures, and positive observations are NEVER collapsed to generic
 * "success/failed".
 */

export type ExecutionStatus =
  | 'EXECUTED'
  | 'BLOCKED'
  | 'DEPENDENCY_MISSING'
  | 'POLICY_DENIED'
  | 'TIMEOUT'
  | 'FAILED'
  | 'PENDING';

export type ProcessStatus =
  | 'PLANNING'
  | 'EXECUTING'
  | 'OBSERVING'
  | 'REFLECTING'
  | 'AWAITING_APPROVAL'
  | 'COMPLETE'
  | 'INCOMPLETE';

export type ObservationStatus =
  | 'PENDING'
  | 'POSITIVE_OBSERVATION'
  | 'NEUTRAL'
  | 'PROOF'
  | 'CONTRADICTED';

export type EvidenceStrength = 'LOW' | 'MEDIUM' | 'HIGH' | 'CONFIRMED';

export type FailureCause =
  | 'POLICY_DENIED'
  | 'DEPENDENCY_MISSING'
  | 'PATH_DENIED'
  | 'SCOPE_DENIED'
  | 'TIME_BUDGET'
  | 'UNKNOWN_FAILURE'
  | 'ENVIRONMENT_ERROR'
  | 'ROOT_CAUSE_BLOCKED'
  | 'ADAPTIVE_SUPPRESSED'
  | 'NOT_INSTALLED'
  | 'UNKNOWN_TOOL';

export type RecoveryStatus =
  | 'NONE'
  | 'RECOVERING'
  | 'RESOLVED'
  | 'UNRESOLVED';

export type MissionStopReason =
  | 'objective_achieved'
  | 'objective_not_met'
  | 'vulnerability_confirmed'
  | 'objective_achieved_by_reflection'
  | 'plan_exhausted'
  | 'iteration_cap_reached'
  | 'time_budget'
  | 'plateau'
  | 'execution_crashed'
  | 'user_terminated'
  | 'hitl_rejected'
  | 'plan_failed'
  | 'unknown';

export type ActualStopReason = MissionStopReason
  | 'provider_unavailable'
  | 'environment_blocked'
  | 'dependency_missing'
  | 'timeout';

export interface MissionEventEnvelope {
  event: string;
  data: any;
  mission_id: string;
  iteration: number;
  step_id: string;
  attempt_id: string;
  execution_id: string;
  timestamp: number;
  state_version: number;
  provenance: string;
}

export interface ExecutionRecord {
  execution_id: string;
  step_id: string;
  tool: string;
  command: string;
  argv: string[];
  target: string;
  status: ExecutionStatus;
  process_status?: ProcessStatus;
  failure_cause?: FailureCause;
  artifact_type?: string;
  started_at: number;
  ended_at?: number;
  returncode?: number;
  observation?: ObservationStatus;
  evidence_strength?: EvidenceStrength;
  recovery?: RecoveryStatus;
}

export interface MissionStateSummary {
  mission_id: string;
  goal: string;
  target: string;
  status: ProcessStatus;
  actual_stop_reason: ActualStopReason;
  allowed_stop_reasons: MissionStopReason[];
  iterations: number;
  steps_total: number;
  flags_captured: string[];
  findings_count: number;
  evidence_count: number;
}

export const ALLOWED_STOP_REASONS: MissionStopReason[] = [
  'objective_achieved',
  'objective_not_met',
  'vulnerability_confirmed',
  'objective_achieved_by_reflection',
  'plan_exhausted',
  'iteration_cap_reached',
  'time_budget',
  'plateau',
  'execution_crashed',
  'user_terminated',
  'hitl_rejected',
  'plan_failed',
];

export function describeActualStopReason(reason: ActualStopReason): string {
  switch (reason) {
    case 'objective_achieved': return 'Objective Achieved';
    case 'objective_not_met': return 'Objective Not Met';
    case 'vulnerability_confirmed': return 'Vulnerability Confirmed';
    case 'objective_achieved_by_reflection': return 'Objective Achieved (Reflection)';
    case 'plan_exhausted': return 'Plan Exhausted';
    case 'iteration_cap_reached': return 'Iteration Cap Reached';
    case 'time_budget': return 'Time Budget Exhausted';
    case 'plateau': return 'Strategy Plateau';
    case 'execution_crashed': return 'Execution Crashed';
    case 'user_terminated': return 'User Terminated';
    case 'hitl_rejected': return 'Rejected by Supervisor';
    case 'plan_failed': return 'Plan Generation Failed';
    case 'provider_unavailable': return 'Provider Unavailable';
    case 'environment_blocked': return 'Environment Blocked';
    case 'dependency_missing': return 'Dependency Missing';
    case 'timeout': return 'Timeout';
    case 'unknown': return 'Unknown';
  }
}

export function describeExecutionStatus(status: ExecutionStatus): string {
  switch (status) {
    case 'EXECUTED': return 'Executed';
    case 'BLOCKED': return 'Blocked';
    case 'DEPENDENCY_MISSING': return 'Dependency Missing';
    case 'POLICY_DENIED': return 'Policy Denied';
    case 'TIMEOUT': return 'Timeout';
    case 'FAILED': return 'Failed';
    case 'PENDING': return 'Pending';
  }
}

export function describeFailureCause(cause: FailureCause | undefined): string {
  if (!cause) return '';
  switch (cause) {
    case 'POLICY_DENIED': return 'Policy Denied';
    case 'DEPENDENCY_MISSING': return 'Dependency Missing';
    case 'PATH_DENIED': return 'Path Denied';
    case 'SCOPE_DENIED': return 'Scope Denied';
    case 'TIME_BUDGET': return 'Time Budget Exceeded';
    case 'UNKNOWN_FAILURE': return 'Unknown Failure';
    case 'ENVIRONMENT_ERROR': return 'Environment Error';
    case 'ROOT_CAUSE_BLOCKED': return 'Root Cause Blocked';
    case 'ADAPTIVE_SUPPRESSED': return 'Adaptive Suppression';
    case 'NOT_INSTALLED': return 'Tool Not Installed';
    case 'UNKNOWN_TOOL': return 'Unknown Tool';
  }
}