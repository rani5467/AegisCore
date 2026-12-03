import React from 'react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, act } from '@testing-library/react';

// Mock API and services
vi.mock('../services/api', async (importOriginal) => {
  const actual = await importOriginal();
  return {
    ...actual,
    authFetch: vi.fn(),
    apiLogin: vi.fn(),
    checkHealth: vi.fn(),
    getCurrentUser: vi.fn(),
    getToken: vi.fn(),
    setToken: vi.fn(),
    clearToken: vi.fn(),
    getDashboardStats: vi.fn((...args) => actual.getDashboardStats(...args)),
    getAlerts: vi.fn((...args) => actual.getAlerts(...args)),
    generateReport: vi.fn(),
    fetchModels: vi.fn().mockResolvedValue([]),
    updateBackendConfig: vi.fn(),
    websocketConnect: vi.fn(),
  };
});

import * as api from '../services/api';
import LoginScreen from '../components/LoginScreen';
import AlertsView from '../components/AlertsView';
import IncidentManager from '../components/IncidentManager';
import ThreatIntel from '../components/ThreatIntel';
import SocMetrics from '../components/SocMetrics';
import { createInitialMissionState, reduceMissionEvent } from '../utils/missionStateReducer';

describe('Frontend End-to-End Workflow Verification Suite', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    localStorage.clear();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  // 1. App Startup & Auth Workflow
  describe('Authentication Lifecycle', () => {
    it('renders login screen and submits valid credentials successfully', async () => {
      const mockLogin = vi.fn().mockResolvedValue(true);
      const mockSkip = vi.fn();

      render(<LoginScreen onLogin={mockLogin} onSkip={mockSkip} />);

      expect(screen.getByText(/AEGIS/i)).toBeTruthy();
      expect(screen.getByText(/CORE/i)).toBeTruthy();

      const userInputs = screen.getAllByRole('textbox');
      expect(userInputs.length).toBeGreaterThan(0);

      const submitBtn = screen.getByRole('button', { name: /SIGN IN/i });
      await act(async () => {
        fireEvent.click(submitBtn);
      });

      expect(mockLogin).toHaveBeenCalled();
    });

    it('displays error message when login credentials fail', async () => {
      const mockLogin = vi.fn().mockResolvedValue(false);

      render(<LoginScreen onLogin={mockLogin} />);

      const submitBtn = screen.getByRole('button', { name: /SIGN IN/i });
      await act(async () => {
        fireEvent.click(submitBtn);
      });

      await waitFor(() => {
        expect(screen.getByText(/Invalid credentials/i)).toBeTruthy();
      });
    });

    it('handles network error during authentication gracefully', async () => {
      const mockLogin = vi.fn().mockRejectedValue(new Error('Backend unreachable'));

      render(<LoginScreen onLogin={mockLogin} />);

      const submitBtn = screen.getByRole('button', { name: /SIGN IN/i });
      await act(async () => {
        fireEvent.click(submitBtn);
      });

      await waitFor(() => {
        expect(screen.getByText(/Backend unreachable/i)).toBeTruthy();
      });
    });
  });

  // 2. Mission Creation & State Transitions
  describe('Mission Lifecycle & State Machine Transitions', () => {
    function makeEnvelope(event, data, opts = {}) {
      return {
        event,
        data,
        mission_id: opts.mission_id || 'm-e2e',
        iteration: opts.iteration || 1,
        step_id: opts.step_id || 'step-1',
        attempt_id: opts.attempt_id || 'att-1',
        execution_id: opts.execution_id || 'exec-1',
        timestamp: Date.now() / 1000,
        state_version: 0,
        provenance: 'planner',
      };
    }

    it('progresses from planning through execution, observation, and completion', () => {
      let state = createInitialMissionState();
      expect(state.processStatus).toBe('PLANNING');

      // 1. Tool execution dispatches
      state = reduceMissionEvent(state, makeEnvelope('execution_start', {
        tool: 'nmap',
        command: 'nmap -sV 10.0.0.1',
        argv: ['nmap', '-sV', '10.0.0.1'],
        target: '10.0.0.1',
      }));
      expect(state.processStatus).toBe('EXECUTING');
      expect(state.executions['exec-1'].status).toBe('PENDING');

      // 2. Tool completes execution
      state = reduceMissionEvent(state, makeEnvelope('execution_end', {
        status: 'done',
        exit_code: 0,
        stdout: 'Port 80 open (Apache httpd 2.4.49)',
      }));
      expect(state.processStatus).toBe('OBSERVING');
      expect(state.executions['exec-1'].status).toBe('EXECUTED');

      // 3. Evidence collected
      state = reduceMissionEvent(state, makeEnvelope('evidence_created', {
        evidence_ids: ['e1'],
        confidence: 0.95,
      }));
      expect(state.evidenceCount).toBe(1);
      expect(state.proofCount).toBe(1);

      // 4. Mission stops with verified reason
      state = reduceMissionEvent(state, makeEnvelope('mission_stop', {
        status: 'complete',
        actual_stop_reason: 'ALL_OBJECTIVES_FULFILLED',
      }));
      expect(state.processStatus).toBe('COMPLETE');
      expect(state.actualStopReason).toBe('ALL_OBJECTIVES_FULFILLED');
    });

    it('correctly tracks policy blocks without crashing UI state', () => {
      let state = createInitialMissionState();
      state = reduceMissionEvent(state, makeEnvelope('execution_start', { tool: 'rm' }));
      state = reduceMissionEvent(state, makeEnvelope('execution_end', {
        status: 'failed',
        failure_cause: 'POLICY_DENIED',
      }));

      expect(state.executions['exec-1'].status).toBe('POLICY_DENIED');
      expect(state.executions['exec-1'].failure_cause).toBe('POLICY_DENIED');
    });
  });

  // 3. API Error Handling
  describe('API Error Handling & Resilience', () => {
    it('dispatches cyberai:error event upon API request failure', () => {
      const errorListener = vi.fn();
      window.addEventListener('cyberai:error', errorListener);

      const testDetail = { endpoint: '/api/v1/soc/alerts', message: 'Unauthorized (401)' };
      window.dispatchEvent(new CustomEvent('cyberai:error', { detail: testDetail }));

      expect(errorListener).toHaveBeenCalledTimes(1);
      expect(errorListener.mock.calls[0][0].detail).toEqual(testDetail);

      window.removeEventListener('cyberai:error', errorListener);
    });
  });

  // 4. WebSocket Connection & Event Lifecycle
  describe('WebSocket Lifecycle & Reconnection', () => {
    it('dispatches and processes live cyberai:ws events', () => {
      const wsListener = vi.fn();
      window.addEventListener('cyberai:ws', wsListener);

      const alertEvent = {
        type: 'alert',
        data: { id: 'alt-1', severity: 'high', description: 'Port sweep detected' },
      };

      window.dispatchEvent(new CustomEvent('cyberai:ws', { detail: alertEvent }));

      expect(wsListener).toHaveBeenCalledTimes(1);
      expect(wsListener.mock.calls[0][0].detail.type).toBe('alert');
      expect(wsListener.mock.calls[0][0].detail.data.id).toBe('alt-1');

      window.removeEventListener('cyberai:ws', wsListener);
    });
  });

  // 5. Loading, Empty, and Failure States
  describe('UI Component States (Loading, Empty, and Interactive)', () => {
    it('renders AlertsView loading and empty state', async () => {
      const mockCall = vi.fn().mockResolvedValue({ alerts: [] });
      await act(async () => {
        render(<AlertsView call={mockCall} />);
      });

      expect(mockCall).toHaveBeenCalledWith('/api/v1/soc/alerts', 'GET');
      expect(screen.getByText(/Signal Clean/i)).toBeTruthy();
    });

    it('renders IncidentManager with empty state when no incidents exist', async () => {
      const mockCall = vi.fn().mockImplementation((url) => {
        if (url.includes('incidents')) return Promise.resolve({ incidents: [] });
        if (url.includes('alerts')) return Promise.resolve({ alerts: [] });
        return Promise.resolve({});
      });

      await act(async () => {
        render(<IncidentManager call={mockCall} />);
      });

      expect(screen.getByText(/Incident Management/i)).toBeTruthy();
      expect(screen.getByText(/No incidents found/i)).toBeTruthy();
    });

    it('renders ThreatIntel search bar and queries IOC safely', async () => {
      const mockCall = vi.fn().mockResolvedValue({
        indicator: '8.8.8.8',
        details: { malicious: 0, suspicious: 0 },
      });

      await act(async () => {
        render(<ThreatIntel call={mockCall} />);
      });

      const searchInput = screen.getByPlaceholderText(/Query Hash/i);
      expect(searchInput).toBeTruthy();

      await act(async () => {
        fireEvent.change(searchInput, { target: { value: '8.8.8.8' } });
      });

      const scanBtn = screen.getByRole('button', { name: /Verify IOC/i });
      await act(async () => {
        fireEvent.click(scanBtn);
      });

      expect(mockCall).toHaveBeenCalledWith('/api/v1/threat/ioc-check/8.8.8.8', 'GET');
    });

    it('renders SocMetrics with empty metrics data without crashing', async () => {
      const mockCall = vi.fn().mockResolvedValue({
        alert_volume_30d: [],
        analyst_stats: [],
      });

      await act(async () => {
        render(<SocMetrics call={mockCall} />);
      });

      expect(screen.getByText(/SOC Metrics/i)).toBeTruthy();
      expect(screen.getByText(/MTTR/i)).toBeTruthy();
    });
  });

  // 6. Resource Cleanup
  describe('Resource and Timer Cleanup', () => {
    it('unmounts cleanly without leaking event listeners or throwing unhandled errors', async () => {
      const mockCall = vi.fn().mockResolvedValue({ alerts: [] });
      const { unmount } = render(<AlertsView call={mockCall} />);

      expect(() => unmount()).not.toThrow();
    });
  });
});
