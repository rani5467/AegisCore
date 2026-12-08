import React from 'react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup, waitFor, act } from '@testing-library/react';
import { TenantProvider } from '../context/TenantContext';
import { Permission } from '../utils/permissions';
import LeftSidebar from '../components/LeftSidebar';
import CommandCenter from '../components/CommandCenter';
import DefaultSocContent from '../components/DefaultSocContent';
import GhidraView from '../components/GhidraView';

function makeFullTenantCtx(overrides = {}) {
  return {
    user: { id: 1, username: 'operator', role: 'admin', plan: 'enterprise' },
    organizations: [{ id: 'org-1', name: 'Org Alpha', slug: 'org-alpha', role: 'owner', status: 'active' }],
    workspaces: [{ id: 'ws-1', organization_id: 'org-1', name: 'Lab WS', slug: 'lab-ws', role: 'lead' }],
    activeContext: {
      organization_id: 'org-1',
      workspace_id: 'ws-1',
      organization_role: 'owner',
      workspace_role: 'lead',
      scope: 'workspace',
    },
    effectivePermissions: Object.values(Permission),
    tenantLoading: false,
    tenantSelectionRequired: false,
    tenantError: null,
    tenantEpoch: 1,
    isDemoMode: false,
    selectOrganization: vi.fn().mockResolvedValue(true),
    selectWorkspace: vi.fn().mockResolvedValue(true),
    refreshContext: vi.fn().mockResolvedValue(true),
    ...overrides,
  };
}

beforeEach(() => {
  localStorage.clear();
  vi.stubGlobal(
    'fetch',
    vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      headers: { get: () => 'application/json' },
      json: async () => ({ status: 'ready', engine: 'binutils', tools: { objdump: true } }),
    }),
  );
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('Track B — Domain Navigation, Command Palette, Drawer & Onboarding UX', () => {
  it('1. LeftSidebar exposes Automation Engine, Vuln Aggregator, Report Center, inline filter, and collapsible sections', () => {
    const onNavigate = vi.fn();
    render(
      <TenantProvider value={makeFullTenantCtx()}>
        <LeftSidebar
          config={{ hexstrikeMode: 'gemini' }}
          activeTab="soc"
          stats={{ alerts_count: 2 }}
          onNavigate={onNavigate}
          onReport={vi.fn()}
          riskChartData={[]}
        />
      </TenantProvider>,
    );

    expect(screen.getByRole('button', { name: /Automation Engine/i })).toBeTruthy();
    expect(screen.getByRole('button', { name: /Vuln Aggregator/i })).toBeTruthy();
    expect(screen.getByRole('button', { name: /Report Center/i })).toBeTruthy();

    // Filter down to Ghidra
    const filterInput = screen.getByLabelText('Filter navigation modules');
    fireEvent.change(filterInput, { target: { value: 'ghidra' } });
    expect(screen.getByRole('button', { name: /Ghidra RE Lab/i })).toBeTruthy();
    expect(screen.queryByRole('button', { name: /Automation Engine/i })).toBeNull();

    // Clear filter and collapse Offensive Ops group
    fireEvent.change(filterInput, { target: { value: '' } });
    const offHeader = screen.getByRole('button', { name: /Offensive Ops/i });
    expect(offHeader.getAttribute('aria-expanded')).toBe('true');
    fireEvent.click(offHeader);
    expect(offHeader.getAttribute('aria-expanded')).toBe('false');
  });

  it('2. CommandCenter toggles right AI drawer cleanly and opens Ctrl+K Command Palette', () => {
    const setTab = vi.fn();
    render(
      <TenantProvider value={makeFullTenantCtx()}>
        <CommandCenter
          stats={{}}
          alerts={[]}
          backendOnline={true}
          wsConnected={true}
          user={{ id: 1, username: 'operator', role: 'admin', plan: 'enterprise' }}
          activeTab="soc"
          setTab={setTab}
          config={{ hexstrikeMode: 'gemini' }}
          call={vi.fn().mockResolvedValue({})}
        />
      </TenantProvider>,
    );

    // Drawer starts open
    expect(screen.getByRole('button', { name: 'Collapse AI Drawer' })).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Collapse AI Drawer' }));
    expect(screen.getByRole('button', { name: 'Expand AI Drawer' })).toBeTruthy();

    // Inline cyberai:ask auto-expands AI drawer
    act(() => {
      window.dispatchEvent(new CustomEvent('cyberai:ask', { detail: { message: 'Explain scan' } }));
    });
    expect(screen.getByRole('button', { name: 'Collapse AI Drawer' })).toBeTruthy();

    // Ctrl+K opens Command Palette and navigates on click
    fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    const paletteInput = screen.getByLabelText('Command palette search');
    fireEvent.change(paletteInput, { target: { value: 'Automation Engine' } });
    fireEvent.keyDown(paletteInput, { key: 'Enter' });
    expect(setTab).toHaveBeenCalledWith('automation');
  });

  it('3. DefaultSocContent renders 3-step Quick Start Workflow that dismisses and re-opens cleanly', () => {
    render(
      <TenantProvider value={makeFullTenantCtx()}>
        <DefaultSocContent
          stats={{ kali_tools: { nmap: true, nuclei: true }, scan_count: 1 }}
          backendOnline={true}
          discoveredAssets={[]}
          onSetTab={vi.fn()}
          onEmergencyLockdown={vi.fn()}
        />
      </TenantProvider>,
    );

    expect(screen.getByText('Quick Start Workflow')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Dismiss Quick Guide' }));
    expect(screen.queryByText('Quick Start Workflow')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: /Quick Guide/i }));
    expect(screen.getByText('Quick Start Workflow')).toBeTruthy();
  });

  it('4. GhidraView supports ELF binary upload via /api/v1/upload/file and lists functions', async () => {
    const fetchMock = vi.fn(async (url) => {
      const s = String(url);
      if (s.includes('/ghidra/status')) {
        return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => ({ status: 'ready', engine: 'binutils', tools: { objdump: true } }) };
      }
      if (s.includes('/upload/file')) {
        return {
          ok: true,
          status: 200,
          headers: { get: () => 'application/json' },
          json: async () => ({ status: 'success', filename: 'crackme.elf', filepath: '/uploads/tenants/t1/ab_crackme.elf', sha256: 'deadbeef1234' }),
        };
      }
      if (s.includes('/ghidra/list-functions')) {
        return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => [{ name: 'main', address: '0x401000', size: 64 }] };
      }
      return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => ({}) };
    });
    vi.stubGlobal('fetch', fetchMock);
    localStorage.setItem('cyberai_token', 'test-jwt-token');

    const { container } = render(
      <TenantProvider value={makeFullTenantCtx()}>
        <GhidraView backendOnline={true} />
      </TenantProvider>,
    );

    const fileInput = container.querySelector('input[type="file"]');
    expect(fileInput).toBeTruthy();
    const binFile = new File([new Uint8Array([0x7f, 0x45, 0x4c, 0x46])], 'crackme.elf', { type: 'application/octet-stream' });
    fireEvent.change(fileInput, { target: { files: [binFile] } });

    await waitFor(() => {
      expect(screen.getByText('main')).toBeTruthy();
    });
    expect(fetchMock).toHaveBeenCalledWith(expect.stringContaining('/api/v1/upload/file'), expect.anything());
  });

  it('5. CommandCenter toggles Full-Screen Agent Mode (button, Ctrl+Shift+F, Esc) and compact LeftSidebar (Ctrl+B)', () => {
    const onOpenModal = vi.fn();
    render(
      <TenantProvider value={makeFullTenantCtx()}>
        <CommandCenter
          stats={{}}
          alerts={[]}
          backendOnline={true}
          wsConnected={true}
          user={{ id: 1, username: 'operator', role: 'admin', plan: 'enterprise' }}
          activeTab="soc"
          setTab={vi.fn()}
          openModal={onOpenModal}
          config={{ hexstrikeMode: 'gemini' }}
          call={vi.fn().mockResolvedValue({})}
        />
      </TenantProvider>,
    );

    const agentPanel = screen.getByTestId('ai-agent-panel');
    expect(agentPanel.getAttribute('data-fullscreen')).toBe('false');

    // Click Full Screen AI button in docked header (or top HUD)
    const fullBtns = screen.getAllByRole('button', { name: 'Full Screen AI' });
    fireEvent.click(fullBtns[0]);
    expect(screen.getByTestId('ai-agent-panel').getAttribute('data-fullscreen')).toBe('true');

    // Escape exits Full Screen AI cleanly
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(screen.getByTestId('ai-agent-panel').getAttribute('data-fullscreen')).toBe('false');

    // Ctrl+Shift+F enters Full Screen AI, surfaces active model pill, and renders settings shortcut
    fireEvent.keyDown(window, { key: 'F', ctrlKey: true, shiftKey: true });
    expect(screen.getByTestId('ai-agent-panel').getAttribute('data-fullscreen')).toBe('true');
    expect(screen.getByTestId('fullscreen-active-model').textContent).toContain('gemini');
    fireEvent.click(screen.getByRole('button', { name: 'Open Settings from Full Screen' }));
    expect(onOpenModal).toHaveBeenCalledTimes(1);

    // Ctrl+B toggles compact LeftSidebar rail
    const sidebar = screen.getByTestId('left-sidebar');
    expect(sidebar.getAttribute('data-compact')).toBe('false');
    fireEvent.keyDown(window, { key: 'b', ctrlKey: true });
    expect(screen.getByTestId('left-sidebar').getAttribute('data-compact')).toBe('true');
  });

  it('6. DefaultSocContent displays 1-click Add API Key action when ai_models has no configured providers', () => {
    const onOpenSettings = vi.fn();
    render(
      <TenantProvider value={makeFullTenantCtx()}>
        <DefaultSocContent
          stats={{ kali_tools: { nmap: true }, ai_models: {} }}
          backendOnline={true}
          discoveredAssets={[]}
          onSetTab={vi.fn()}
          onOpenSettings={onOpenSettings}
          onEmergencyLockdown={vi.fn()}
        />
      </TenantProvider>,
    );

    const apiKeyBtn = screen.getByRole('button', { name: 'Add API Key' });
    fireEvent.click(apiKeyBtn);
    expect(onOpenSettings).toHaveBeenCalledTimes(1);
  });
});
