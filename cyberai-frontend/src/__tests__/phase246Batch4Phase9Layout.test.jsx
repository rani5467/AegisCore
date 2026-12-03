/**
 * Phase 2.4.6 Batch 4 — Phase 9 Output Panel Layout & Functionality Regression Tests
 *
 * Verifies that ADSecurity, ContainerSecurity, WirelessIoT, and FinalIntegration:
 *  1. Render both configuration and output panels inside Phase9SplitLayout.
 *  2. Remove rigid w-80 flex-shrink-0 single-row overflow and apply responsive flex-wrap.
 *  3. Enforce sensible minimum width and wrapping classes on the output panel & <pre>.
 *  4. Preserve interactive actions, output rendering, empty placeholders, and Clear buttons.
 */

import React from 'react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';
import ADSecurity from '../components/ADSecurity';
import ContainerSecurity from '../components/ContainerSecurity';
import WirelessIoT from '../components/WirelessIoT';
import FinalIntegration from '../components/FinalIntegration';
import * as api from '../services/api';

vi.mock('../services/api', async (importOriginal) => {
  const actual = await importOriginal();
  return {
    ...actual,
    adVectors: vi.fn(),
    adEnum: vi.fn(),
    containerEscapeTechniques: vi.fn(),
    containerTools: vi.fn(),
    containerEnum: vi.fn(),
    wirelessTools: vi.fn(),
    wirelessFirmwareTools: vi.fn(),
    wirelessWifiScan: vi.fn(),
    orchestratorPhases: vi.fn(),
    orchestratorRoles: vi.fn(),
    orchestratorPlan: vi.fn(),
  };
});

function assertResponsiveSplitLayout(container, expectedOutputLabel = 'Output') {
  const split = container.querySelector('[data-testid="phase9-split-layout"]');
  const configPanel = container.querySelector('[data-testid="phase9-config-panel"]');
  const outputPanel = container.querySelector('[data-testid="phase9-output-panel"]');

  expect(split).not.toBeNull();
  expect(configPanel).not.toBeNull();
  expect(outputPanel).not.toBeNull();

  // Responsive wrapping without rigid w-80 column lock
  expect(split.className).toContain('flex-wrap');
  expect(split.className).toContain('min-w-0');
  expect(configPanel.className.split(/\s+/)).not.toContain('w-80');
  expect(configPanel.className.split(/\s+/)).not.toContain('flex-shrink-0');

  // Output panel enforces sensible minimum width and natural wrapping
  expect(outputPanel.className).toContain('min-w-[min(280px,100%)]');
  expect(outputPanel.className).toContain('flex-[2_1_300px]');
  expect(screen.getByText(expectedOutputLabel)).toBeTruthy();

  const pre = outputPanel.querySelector('pre');
  expect(pre).not.toBeNull();
  expect(pre.className).toContain('min-w-0');
  expect(pre.className).toContain('whitespace-pre-wrap');
  expect(pre.className).toContain('break-words');
  expect(pre.className).toContain('overflow-x-auto');
}

describe('Phase 2.4.6 Batch 4 — Phase 9 Responsive Output Layout', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    api.adVectors.mockResolvedValue({
      vectors: {
        kerberoast: { name: 'Kerberoasting', description: 'TGS ticket extraction', commands: ['GetUserSPNs.py'] },
      },
    });
  });

  afterEach(() => {
    cleanup();
  });

  it('ADSecurity applies responsive split layout and preserves AD Enumeration + Clear flow', async () => {
    api.adEnum.mockResolvedValue({ result: 'DC=corp,DC=local enumeration complete with long_unbroken_token_1234567890' });

    const { container } = render(<ADSecurity backendOnline={true} />);
    assertResponsiveSplitLayout(container, 'Output');

    fireEvent.click(screen.getByRole('button', { name: /ad enumeration/i }));

    await waitFor(() => {
      expect(screen.getByText(/enumeration complete/i)).toBeTruthy();
    });

    fireEvent.click(screen.getByRole('button', { name: /clear/i }));
    expect(screen.getByText(/configure domain\/dc and run enumeration or an attack/i)).toBeTruthy();
  });

  it('ContainerSecurity applies responsive split layout and preserves mode tabs & Escape Techniques toggle', async () => {
    api.containerEscapeTechniques.mockResolvedValue({
      techniques: [{ name: 'Docker Socket', description: 'Exposed /var/run/docker.sock' }],
    });
    api.containerEnum.mockResolvedValue({ result: 'Container runtime: containerd' });

    const { container } = render(<ContainerSecurity backendOnline={true} />);
    assertResponsiveSplitLayout(container, 'Output');

    fireEvent.click(screen.getByRole('button', { name: /show escape techniques/i }));
    await waitFor(() => {
      expect(screen.getByText('Docker Socket')).toBeTruthy();
    });

    fireEvent.click(screen.getByRole('button', { name: /run container enum/i }));
    await waitFor(() => {
      expect(screen.getByText(/container runtime: containerd/i)).toBeTruthy();
    });
  });

  it('WirelessIoT applies responsive split layout and preserves mode switching & scan output', async () => {
    api.wirelessTools.mockResolvedValue({ tools: { wifi: { aircrack: true } } });
    api.wirelessWifiScan.mockResolvedValue({ result: 'wlan0 ready — 0 APs in mock scan' });

    const { container } = render(<WirelessIoT backendOnline={true} />);
    assertResponsiveSplitLayout(container, 'Output');

    fireEvent.click(screen.getByRole('button', { name: /show wireless tools/i }));
    await waitFor(() => {
      expect(screen.getByText('aircrack')).toBeTruthy();
    });

    fireEvent.click(screen.getByRole('button', { name: /run wifi scan/i }));
    await waitFor(() => {
      expect(screen.getByText(/wlan0 ready/i)).toBeTruthy();
    });
  });

  it('FinalIntegration applies responsive split layout with Assessment Output label and preserves plan workflow', async () => {
    api.orchestratorPhases.mockResolvedValue({
      phases: { phase1: { name: 'Recon', tool_count: 5 } },
    });
    api.orchestratorPlan.mockResolvedValue({
      plan: { target: '127.0.0.1', steps: ['enum', 'verify'] },
    });

    const { container } = render(<FinalIntegration backendOnline={true} />);
    assertResponsiveSplitLayout(container, 'Assessment Output');

    fireEvent.click(screen.getByRole('button', { name: /show all phases/i }));
    await waitFor(() => {
      expect(screen.getByText('Recon')).toBeTruthy();
    });

    fireEvent.change(screen.getByPlaceholderText('example.com or IP'), {
      target: { value: '127.0.0.1' },
    });
    fireEvent.click(screen.getByRole('button', { name: /build assessment plan/i }));

    await waitFor(() => {
      expect(screen.getByText(/"target": "127\.0\.0\.1"/i)).toBeTruthy();
    });
  });
});
