/**
 * P41 — useMissionState hook.
 *
 * Wires the canonical mission event stream from the WS bus into the
 * typed MissionUIState used by MissionStatusBar, Terminal, and
 * ReportModal.  See `missionStateReducer.ts` for the event mapping.
 */

import { useEffect, useReducer, useMemo } from 'react';
import {
  createInitialMissionState,
  reduceMissionEvent,
  MissionUIState,
} from '../utils/missionStateReducer';
import { ActualStopReason } from '../types/missionEvents';

interface UseMissionStateResult {
  state: MissionUIState;
  lastEnvelope?: any;
  reset: () => void;
}

export function useMissionState(missionId?: string): UseMissionStateResult {
  const [state, dispatch] = useReducer(
    (prev: MissionUIState, env: any) => reduceMissionEvent(prev, env),
    undefined,
    createInitialMissionState,
  );

  useEffect(() => {
    const handler = (e: any) => {
      const ev = e.detail;
      // Two event shapes:
      //   1. legacy {"type": "nexus_update", "data": {"event": ..., "data": ...}}
      //   2. canonical mission_event envelope
      let envelope: any = null;
      if (ev?.type === 'mission_event' && ev.data) {
        envelope = ev.data;
      } else if (ev?.type === 'nexus_update' && ev.data?.event) {
        envelope = ev.data;
      } else if (ev?.event) {
        envelope = ev;
      }
      if (!envelope) return;
      if (missionId && envelope.mission_id && envelope.mission_id !== missionId) return;
      // Allow both enriched envelopes and bare {event, data} for legacy
      // emit paths; the reducer tolerates missing fields.
      dispatch(envelope);
    };
    window.addEventListener('cyberai:ws', handler);
    return () => window.removeEventListener('cyberai:ws', handler);
  }, [missionId]);

  const lastEnvelope = useMemo(() => state, [state]);

  return {
    state,
    lastEnvelope,
    reset: () => dispatch({ event: '__reset__', data: {} } as any),
  };
}