import React from 'react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup, waitFor } from '@testing-library/react';
import ThreatIntel from '../components/ThreatIntel';
import IncidentResponse from '../components/IncidentResponse';
import WebAttacks from '../components/WebAttacks';
import ToolLibrary from '../components/ToolLibrary';

vi.mock('../services/api', async (importOriginal) => {
  const actual = await importOriginal();
  return {
    ...actual,
    getVulnIntelCves: vi.fn().mockResolvedValue({
      cves: [{ id: 'CVE-2026-1234', severity: 'CRITICAL', description: 'Remote test advisory' }],
    }),
    getVulnIntelFull: vi.fn().mockResolvedValue({ analysis: { score: 9.8 }, exploits: [] }),
    analyzeBlueLog: vi.fn().mockResolvedValue({ severity: 'critical', matches: [{ type: 'sqli' }] }),
    monitorBlueThreat: vi.fn().mockResolvedValue({ status: 'monitored', threat_score: 88 }),
    generateSuricataRule: vi.fn().mockResolvedValue({ rule: 'alert http any any -> any any (sid:9000001;)' }),
    getIncidentLogs: vi.fn().mockResolvedValue({ logs: 'syslog ok' }),
    runGobuster: vi.fn().mockResolvedValue({ output: '200 OK /admin' }),
    runWhatweb: vi.fn().mockResolvedValue({ output: 'Express[4.22.1]' }),
    getToolsStatus: vi.fn().mockResolvedValue({ total: 10, available_count: 8, tools: {} }),
    getSystemCapabilities: vi.fn().mockResolvedValue({ platform: 'Linux-kali' }),
    checkRedTool: vi.fn().mockResolvedValue({ tool: 'trivy', binary: 'trivy', available: true, path: '/usr/bin/trivy' }),
  };
});

import * as api from '../services/api';

beforeEach(() => {
  vi.clearAllMocks();
});

afterEach(() => {
  cleanup();
});

describe('Full Platform Parity — Backend Feature & Tool UI Wiring', () => {
  it('1. ThreatIntel fetches NVD CVEs and triggers deep exploit intel lookup', async () => {
    render(<ThreatIntel />);
    fireEvent.click(screen.getByRole('button', { name: /Fetch Live CVEs/i }));

    await waitFor(() => {
      expect(api.getVulnIntelCves).toHaveBeenCalled();
      expect(screen.getByText('CVE-2026-1234')).toBeTruthy();
    });

    fireEvent.click(screen.getByRole('button', { name: /Analyze & Exploits/i }));
    await waitFor(() => {
      expect(api.getVulnIntelFull).toHaveBeenCalledWith('CVE-2026-1234');
      expect(screen.getByText(/Full Exploitability & PoC Intel/i)).toBeTruthy();
    });
  });

  it('2. IncidentResponse runs Blue Team log analyzer, AI monitor, and Suricata rule generator', async () => {
    render(<IncidentResponse backendOnline={true} />);

    const logBox = screen.getByLabelText('Log sample for triage');
    fireEvent.change(logBox, { target: { value: '192.168.1.10 UNION SELECT 1,2,3' } });

    fireEvent.click(screen.getByRole('button', { name: 'Analyze Log' }));
    await waitFor(() => {
      expect(api.analyzeBlueLog).toHaveBeenCalledWith('192.168.1.10 UNION SELECT 1,2,3', undefined);
    });

    fireEvent.click(screen.getByRole('button', { name: 'AI Monitor' }));
    await waitFor(() => {
      expect(api.monitorBlueThreat).toHaveBeenCalled();
    });

    fireEvent.click(screen.getByRole('button', { name: 'Generate Suricata Rule' }));
    await waitFor(() => {
      expect(api.generateSuricataRule).toHaveBeenCalled();
      expect(screen.getByText(/sid:9000001/)).toBeTruthy();
    });
  });

  it('3. WebAttacks runs Gobuster and WhatWeb scans', async () => {
    render(<WebAttacks backendOnline={true} />);

    fireEvent.click(screen.getByRole('button', { name: /Run Gobuster Dir Scan/i }));
    await waitFor(() => {
      expect(api.runGobuster).toHaveBeenCalledWith('127.0.0.1');
    });

    fireEvent.click(screen.getByRole('button', { name: 'Vulnerability' }));
    fireEvent.click(screen.getByRole('button', { name: /Fingerprint \(WhatWeb\)/i }));
    await waitFor(() => {
      expect(api.runWhatweb).toHaveBeenCalledWith('127.0.0.1');
    });
  });

  it('4. ToolLibrary probes any ExecGate binary and dispatches to Kali Console', async () => {
    const navEvents = [];
    const onNav = (e) => navEvents.push(e.detail);
    window.addEventListener('cyberai:nav', onNav);

    render(<ToolLibrary backendOnline={true} />);
    const input = screen.getByLabelText('Probe binary name');
    fireEvent.change(input, { target: { value: 'trivy' } });
    fireEvent.click(screen.getByRole('button', { name: 'Check Binary' }));

    await waitFor(() => {
      expect(api.checkRedTool).toHaveBeenCalledWith('trivy');
      expect(screen.getByText(/\/usr\/bin\/trivy/)).toBeTruthy();
    });

    fireEvent.click(screen.getByRole('button', { name: 'Open in Console' }));
    expect(navEvents.some((d) => d?.tab === 'terminal')).toBe(true);
    window.removeEventListener('cyberai:nav', onNav);
  });
});
