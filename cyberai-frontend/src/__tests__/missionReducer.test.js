/**
 * P41 — mission state reducer tests.
 *
 * Locks the contract that:
 *   - policy blocks and dependency failures render distinct UI states
 *   - positive observations do NOT get collapsed into "tool execution failed"
 *   - recovery events keep a separate slot
 *   - mission_stop carries actual_stop_reason, not just status
 */

import { describe, it, expect } from 'vitest';
import {
  createInitialMissionState,
  reduceMissionEvent,
} from '../utils/missionStateReducer';

function makeEnv(event, data, opts = {}) {
  return {
    event,
    data,
    mission_id: opts.mission_id || 'm-test',
    iteration: opts.iteration || 1,
    step_id: opts.step_id || 's1',
    attempt_id: opts.attempt_id || '',
    execution_id: opts.execution_id || 'e-test',
    timestamp: opts.timestamp || Date.now() / 1000,
    state_version: 0,
    provenance: opts.provenance || 'planner',
  };
}

describe('missionStateReducer', () => {
  it('initial state is PLANNING with no executions', () => {
    const s = createInitialMissionState();
    expect(s.processStatus).toBe('PLANNING');
    expect(Object.keys(s.executions)).toHaveLength(0);
  });

  it('execution_start creates a PENDING execution record', () => {
    let s = createInitialMissionState();
    s = reduceMissionEvent(s, makeEnv('execution_start',
      { tool: 'nmap', command: 'nmap -sV 127.0.0.1', argv: ['nmap', '-sV', '127.0.0.1'], target: '127.0.0.1' }));
    expect(s.processStatus).toBe('EXECUTING');
    expect(Object.keys(s.executions)).toHaveLength(1);
    expect(s.executions['e-test'].status).toBe('PENDING');
    expect(s.executions['e-test'].tool).toBe('nmap');
  });

  it('execution_end with status=done is EXECUTED', () => {
    let s = createInitialMissionState();
    s = reduceMissionEvent(s, makeEnv('execution_start', { tool: 'nmap' }));
    s = reduceMissionEvent(s, makeEnv('execution_end', { status: 'done' }));
    expect(s.executions['e-test'].status).toBe('EXECUTED');
    expect(s.processStatus).toBe('OBSERVING');
  });

  it('execution_end with DEPENDENCY_MISSING is NOT collapsed to FAILED', () => {
    let s = createInitialMissionState();
    s = reduceMissionEvent(s, makeEnv('execution_start', { tool: 'ffuf' }));
    s = reduceMissionEvent(s, makeEnv('execution_end', {
      status: 'failed', failure_cause: 'DEPENDENCY_MISSING',
    }));
    expect(s.executions['e-test'].status).toBe('DEPENDENCY_MISSING');
    expect(s.executions['e-test'].failure_cause).toBe('DEPENDENCY_MISSING');
    expect(s.lastFailureCause).toBe('DEPENDENCY_MISSING');
  });

  it('execution_end with POLICY_DENIED is BLOCKED not FAILED', () => {
    let s = createInitialMissionState();
    s = reduceMissionEvent(s, makeEnv('execution_start', { tool: 'bash' }));
    s = reduceMissionEvent(s, makeEnv('execution_end', {
      status: 'failed', failure_cause: 'POLICY_DENIED',
    }));
    expect(s.executions['e-test'].status).toBe('POLICY_DENIED');
  });

  it('execution_end with PATH_DENIED is BLOCKED', () => {
    let s = createInitialMissionState();
    s = reduceMissionEvent(s, makeEnv('execution_start', { tool: 'sqlmap' }));
    s = reduceMissionEvent(s, makeEnv('execution_end', {
      status: 'failed', failure_cause: 'PATH_DENIED',
    }));
    expect(s.executions['e-test'].status).toBe('BLOCKED');
  });

  it('observation_created marks positive observation WITHOUT changing execution status', () => {
    let s = createInitialMissionState();
    s = reduceMissionEvent(s, makeEnv('execution_start', { tool: 'nmap' }));
    s = reduceMissionEvent(s, makeEnv('execution_end', { status: 'done' }));
    s = reduceMissionEvent(s, makeEnv('observation_created', {
      new_facts: 2, observation_count: 5,
    }));
    expect(s.positiveObservationCount).toBe(1);
    expect(s.executions['e-test'].observation).toBe('POSITIVE_OBSERVATION');
    expect(s.executions['e-test'].status).toBe('EXECUTED');
  });

  it('evidence_created promotes to PROOF when confidence >= 0.9', () => {
    let s = createInitialMissionState();
    s = reduceMissionEvent(s, makeEnv('execution_start', { tool: 'nmap' }));
    s = reduceMissionEvent(s, makeEnv('evidence_created', {
      evidence_ids: ['e1'], confidence: 0.95,
    }));
    expect(s.evidenceCount).toBe(1);
    expect(s.proofCount).toBe(1);
    expect(s.executions['e-test'].observation).toBe('PROOF');
    expect(s.executions['e-test'].evidence_strength).toBe('CONFIRMED');
  });

  it('recovery_started sets recoveryActive and lastRecovery', () => {
    let s = createInitialMissionState();
    s = reduceMissionEvent(s, makeEnv('recovery_started', {
      cause: 'WORDLIST_MISSING', tool: 'ffuf',
    }));
    expect(s.recoveryActive).toBe(true);
    expect(s.lastRecovery?.cause).toBe('WORDLIST_MISSING');
    expect(s.lastRecovery?.tool).toBe('ffuf');
  });

  it('recovery_completed clears recoveryActive and records resolved flag', () => {
    let s = createInitialMissionState();
    s = reduceMissionEvent(s, makeEnv('recovery_started', {
      cause: 'WORDLIST_MISSING', tool: 'ffuf',
    }));
    s = reduceMissionEvent(s, makeEnv('recovery_completed', {
      cause: 'WORDLIST_MISSING', resolved: false,
    }));
    expect(s.recoveryActive).toBe(false);
    expect(s.lastRecovery?.resolved).toBe(false);
  });

  it('mission_stop carries actual_stop_reason', () => {
    let s = createInitialMissionState();
    s = reduceMissionEvent(s, makeEnv('mission_stop', {
      status: 'incomplete',
      actual_stop_reason: 'environment_blocked',
      stopped_reason: 'plan_exhausted',
    }));
    expect(s.processStatus).toBe('INCOMPLETE');
    expect(s.actualStopReason).toBe('environment_blocked');
  });

  it('mission_stop does not promote OBJECTIVE_ACHIEVED without proof', () => {
    let s = createInitialMissionState();
    s = reduceMissionEvent(s, makeEnv('mission_stop', {
      status: 'complete',
      actual_stop_reason: 'plan_exhausted',
    }));
    // The UI surfaces the actual reason — never silently rebrands to
    // objective_achieved.
    expect(s.actualStopReason).toBe('plan_exhausted');
  });

  it('legacy status event maps PLANNING', () => {
    let s = createInitialMissionState();
    s = reduceMissionEvent(s, makeEnv('status', { status: 'planning' }));
    expect(s.processStatus).toBe('PLANNING');
  });

  it('failure_recorded updates lastFailureCause', () => {
    let s = createInitialMissionState();
    s = reduceMissionEvent(s, makeEnv('execution_start', { tool: 'sqlmap' }));
    s = reduceMissionEvent(s, makeEnv('failure_recorded', {
      failure_type: 'DEPENDENCY_MISSING',
    }));
    expect(s.lastFailureCause).toBe('DEPENDENCY_MISSING');
  });
});