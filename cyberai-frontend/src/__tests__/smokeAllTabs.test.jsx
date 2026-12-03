import React from 'react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, cleanup } from '@testing-library/react';

// Mock common APIs
vi.mock('../services/api', async (importOriginal) => {
  const actual = await importOriginal();
  return {
    ...actual,
    authFetch: vi.fn().mockResolvedValue({}),
    getDashboardStats: vi.fn((...args) => actual.getDashboardStats(...args)),
    getAlerts: vi.fn((...args) => actual.getAlerts(...args)),
    generateReport: vi.fn().mockResolvedValue(new Blob()),
  };
});

// Import components
import Dashboard from '../components/Dashboard';
import DefaultSocContent from '../components/DefaultSocContent';
import Recon from '../components/Recon';
import ToolLibrary from '../components/ToolLibrary';
import Terminal from '../components/Terminal';
import ExploitDB from '../components/ExploitDB';
import PayloadGen from '../components/PayloadGen';
import GhidraView from '../components/GhidraView';
import CTFHub from '../components/CTFHub';
import BugBounty from '../components/BugBounty';
import CTFWorkflow from '../components/CTFWorkflow';
import DecisionEngine from '../components/DecisionEngine';
import ProcessManager from '../components/ProcessManager';
import StrixTools from '../components/StrixTools';
import CloudSecurity from '../components/CloudSecurity';
import APISecurity from '../components/APISecurity';
import OSINTSuite from '../components/OSINTSuite';
import FileUploadTest from '../components/FileUploadTest';
import LinuxPE from '../components/LinuxPE';
import WindowsPE from '../components/WindowsPE';
import Pivoting from '../components/Pivoting';
import ADSecurity from '../components/ADSecurity';
import ContainerSecurity from '../components/ContainerSecurity';
import WirelessIoT from '../components/WirelessIoT';
import FinalIntegration from '../components/FinalIntegration';
import SocDashboard from '../components/SocDashboard';
import Siem from '../components/Siem';
import AlertsView from '../components/AlertsView';
import IncidentManager from '../components/IncidentManager';
import DefenseActive from '../components/DefenseActive';
import IncidentResponse from '../components/IncidentResponse';
import RulesEngine from '../components/RulesEngine';
import MitreAttackGraph from '../components/MitreAttackGraph';
import SocMetrics from '../components/SocMetrics';
import AILearning from '../components/AILearning';
import ThreatIntel from '../components/ThreatIntel';
import NetworkMap from '../components/NetworkMap';
import Forensic from '../components/Forensic';

const dummyProps = {
  call: vi.fn().mockResolvedValue({}),
  backendOnline: true,
  onAsk: vi.fn(),
  stats: {},
  alerts: [],
  onSetTab: vi.fn(),
};

describe('Smoke test for all navigation components', () => {
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    globalThis.fetch = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({}), { status: 200, headers: { 'Content-Type': 'application/json' } }),
    );
  });

  afterEach(() => {
    cleanup();
    globalThis.fetch = originalFetch;
  });
  const components = [
    { name: 'Dashboard', Component: () => <Dashboard {...dummyProps} /> },
    { name: 'DefaultSocContent', Component: () => <DefaultSocContent {...dummyProps} /> },
    { name: 'Recon', Component: () => <Recon {...dummyProps} /> },
    { name: 'ToolLibrary', Component: () => <ToolLibrary {...dummyProps} /> },
    { name: 'Terminal', Component: () => <Terminal {...dummyProps} /> },
    { name: 'ExploitDB', Component: () => <ExploitDB {...dummyProps} /> },
    { name: 'PayloadGen', Component: () => <PayloadGen {...dummyProps} /> },
    { name: 'GhidraView', Component: () => <GhidraView {...dummyProps} /> },
    { name: 'CTFHub', Component: () => <CTFHub {...dummyProps} /> },
    { name: 'BugBounty', Component: () => <BugBounty {...dummyProps} /> },
    { name: 'CTFWorkflow', Component: () => <CTFWorkflow {...dummyProps} /> },
    { name: 'DecisionEngine', Component: () => <DecisionEngine {...dummyProps} /> },
    { name: 'ProcessManager', Component: () => <ProcessManager {...dummyProps} /> },
    { name: 'StrixTools', Component: () => <StrixTools {...dummyProps} /> },
    { name: 'CloudSecurity', Component: () => <CloudSecurity {...dummyProps} /> },
    { name: 'APISecurity', Component: () => <APISecurity {...dummyProps} /> },
    { name: 'OSINTSuite', Component: () => <OSINTSuite {...dummyProps} /> },
    { name: 'FileUploadTest', Component: () => <FileUploadTest {...dummyProps} /> },
    { name: 'LinuxPE', Component: () => <LinuxPE {...dummyProps} /> },
    { name: 'WindowsPE', Component: () => <WindowsPE {...dummyProps} /> },
    { name: 'Pivoting', Component: () => <Pivoting {...dummyProps} /> },
    { name: 'ADSecurity', Component: () => <ADSecurity {...dummyProps} /> },
    { name: 'ContainerSecurity', Component: () => <ContainerSecurity {...dummyProps} /> },
    { name: 'WirelessIoT', Component: () => <WirelessIoT {...dummyProps} /> },
    { name: 'FinalIntegration', Component: () => <FinalIntegration {...dummyProps} /> },
    { name: 'SocDashboard', Component: () => <SocDashboard {...dummyProps} /> },
    { name: 'Siem', Component: () => <Siem {...dummyProps} /> },
    { name: 'AlertsView', Component: () => <AlertsView {...dummyProps} /> },
    { name: 'IncidentManager', Component: () => <IncidentManager {...dummyProps} /> },
    { name: 'DefenseActive', Component: () => <DefenseActive {...dummyProps} /> },
    { name: 'IncidentResponse', Component: () => <IncidentResponse {...dummyProps} /> },
    { name: 'RulesEngine', Component: () => <RulesEngine {...dummyProps} /> },
    { name: 'MitreAttackGraph', Component: () => <MitreAttackGraph {...dummyProps} /> },
    { name: 'SocMetrics', Component: () => <SocMetrics {...dummyProps} /> },
    { name: 'AILearning', Component: () => <AILearning {...dummyProps} /> },
    { name: 'ThreatIntel', Component: () => <ThreatIntel {...dummyProps} /> },
    { name: 'NetworkMap', Component: () => <NetworkMap {...dummyProps} /> },
    { name: 'Forensic', Component: () => <Forensic {...dummyProps} /> },
  ];

  for (const { name, Component } of components) {
    it(`renders ${name} without throwing`, () => {
      const { container, unmount } = render(<Component />);
      expect(container).toBeDefined();
      unmount();
    });
  }
});
