import React, { useState, useEffect, useMemo, useCallback } from 'react';
import { getApiErrorMessage } from '../utils/apiError';
import {
  getIntegrationsStatus,
  getNetworkDevices,
  testWazohConnection,
  testZabbixConnection,
  triggerNetworkScan,
} from '../services/api';
import { useTenant } from '../context/TenantContext';
import { Permission, hasPermission } from '../utils/permissions';
import WorkspaceWhitelistPanel from './WorkspaceWhitelistPanel';

export interface ServiceDetail {
  port: number;
  service: string;
  banner?: string;
}

export interface NetworkDevice {
  id: string;
  ip: string;
  mac: string;
  hostname: string;
  device_name: string;
  model: string;
  os: string;
  firmware: string;
  vendor: string;
  device_type: string;
  status: 'online' | 'stealth' | 'monitored' | 'remote' | 'offline';
  interface: string;
  rtt_ms: number;
  uptime_seconds?: number;
  is_stealth: boolean;
  is_gateway: boolean;
  is_local_host: boolean;
  open_ports: number[];
  services?: ServiceDetail[];
  protocols_detected?: string[];
  wazoh_agent?: {
    id: string;
    name: string;
    status: string;
    os?: string;
    version?: string;
  } | null;
  zabbix_host?: {
    host_id: string;
    name: string;
    status: string;
    error?: string;
  } | null;
  detection_method: string;
  first_seen: string;
  last_seen: string;
}

export interface NetworkSummary {
  total_devices: number;
  online_count: number;
  stealth_count: number;
  wazoh_agents_count: number;
  zabbix_hosts_count: number;
  gateways: string[];
  interfaces: Array<{ interface: string; subnet: string; ip: string }>;
  last_scan_time?: string;
  next_scan_time?: string;
  scan_count: number;
  scan_duration_seconds: number;
  is_scanning: boolean;
  devices: NetworkDevice[];
}

interface NetworkMapProps {
  call?: (url: string, method?: string, body?: any) => Promise<any>;
  backendOnline?: boolean;
  onAsk?: (prompt: string) => void;
}

type FilterTab = 'ALL' | 'ONLINE' | 'STEALTH' | 'GATEWAYS' | 'MEDIA' | 'CONTAINERS' | 'ENTERPRISE';
type ViewMode = 'GRID' | 'TABLE';

export default function NetworkMap({ call, backendOnline = true, onAsk }: NetworkMapProps) {
  const { activeContext, effectivePermissions, isDemoMode } = useTenant();
  const wsId = activeContext?.workspace_id ?? null;
  const canViewWhitelist = !isDemoMode && !!wsId && hasPermission(effectivePermissions, Permission.WS_WHITELIST_READ);
  const canUpdateWhitelist = !isDemoMode && !!wsId && hasPermission(effectivePermissions, Permission.WS_WHITELIST_UPDATE);

  const [devices, setDevices] = useState<NetworkDevice[]>([]);
  const [summary, setSummary] = useState<NetworkSummary | null>(null);
  const [integrations, setIntegrations] = useState<any>(null);
  const [loading, setLoading] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [integrationNote, setIntegrationNote] = useState<{ wazoh?: string; zabbix?: string }>({});

  const runIntegrationTest = async (kind: 'wazoh' | 'zabbix') => {
    setIntegrationNote((prev) => ({ ...prev, [kind]: 'Testing...' }));
    try {
      const res = kind === 'wazoh' ? await testWazohConnection() : await testZabbixConnection();
      setIntegrationNote((prev) => ({
        ...prev,
        [kind]: res?.message || (res?.connected ? 'Connected' : 'Unreachable'),
      }));
      void fetchIntegrations();
    } catch (e) {
      setIntegrationNote((prev) => ({ ...prev, [kind]: getApiErrorMessage(e, 'Connection test failed') }));
    }
  };
  const [countdown, setCountdown] = useState(60);
  const [activeTab, setActiveTab] = useState<FilterTab>('ALL');
  const [viewMode, setViewMode] = useState<ViewMode>('GRID');
  const [search, setSearch] = useState('');
  const [selectedDevice, setSelectedDevice] = useState<NetworkDevice | null>(null);
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState('');
  const [scopeLocked, setScopeLocked] = useState(false);
  const [showWhitelistPanel, setShowWhitelistPanel] = useState(false);

  const isScopePolicyError = (message: string) => {
    const upper = String(message || '').toUpperCase();
    return (
      upper.includes('NETWORK_TARGET_SCOPE_REQUIRED') ||
      upper.includes('CROSS_TARGET_DENIED') ||
      upper.includes('TARGET_WHITELIST')
    );
  };

  const fetchNetworkDevices = useCallback(async () => {
    try {
      setLoading(true);
      setErrorMsg('');
      const data: NetworkSummary = await getNetworkDevices(call);
      if (data && data.devices) {
        setDevices(data.devices);
        setSummary(data);
        setScopeLocked(false);
      }
    } catch (e) {
      const msg = getApiErrorMessage(e, 'Failed to sync network topology from discovery daemon');
      setErrorMsg(msg);
      if (isScopePolicyError(msg)) {
        setScopeLocked(true);
      }
    } finally {
      setLoading(false);
    }
  }, [call]);

  const fetchIntegrations = useCallback(async () => {
    try {
      const data = await getIntegrationsStatus(call);
      if (data) setIntegrations(data);
    } catch {
      // Integrations summary is optional
    }
  }, [call]);

  const triggerScanNow = async () => {
    try {
      setScanning(true);
      setErrorMsg('');
      const res: NetworkSummary = await triggerNetworkScan(call);
      if (res && res.devices) {
        setDevices(res.devices);
        setSummary(res);
        setScopeLocked(false);
        setCountdown(60);
      }
    } catch (e) {
      const msg = getApiErrorMessage(e, 'On-demand scan cycle encountered an error');
      setErrorMsg(msg);
      if (isScopePolicyError(msg)) {
        setScopeLocked(true);
      }
    } finally {
      setScanning(false);
    }
  };

  useEffect(() => {
    fetchNetworkDevices();
    fetchIntegrations();

    const handleWsEvent = (e: Event) => {
      const customEvent = e as CustomEvent;
      const eventData = customEvent.detail;
      if (eventData && eventData.type === 'network_devices_update' && eventData.data) {
        const update: NetworkSummary = eventData.data;
        if (update.devices) {
          setDevices(update.devices);
          setSummary(update);
          setScopeLocked(false);
          setErrorMsg('');
          setCountdown(60);
        }
      }
    };

    window.addEventListener('cyberai:ws', handleWsEvent);

    const ticker = setInterval(() => {
      setCountdown((prev) => {
        if (prev <= 1) {
          fetchNetworkDevices();
          return 60;
        }
        return prev - 1;
      });
    }, 1000);

    return () => {
      window.removeEventListener('cyberai:ws', handleWsEvent);
      clearInterval(ticker);
    };
  }, [fetchNetworkDevices, fetchIntegrations]);

  const copyToClipboard = (text: string, id: string, e: React.MouseEvent) => {
    e.stopPropagation();
    navigator.clipboard?.writeText(text);
    setCopiedField(id);
    setTimeout(() => setCopiedField(null), 1800);
  };

  const filteredDevices = useMemo(() => {
    return devices.filter((dev) => {
      if (activeTab === 'ONLINE' && dev.status !== 'online') return false;
      if (activeTab === 'STEALTH' && !dev.is_stealth) return false;
      if (activeTab === 'GATEWAYS' && !dev.is_gateway) return false;
      if (activeTab === 'MEDIA' && !dev.device_type.toLowerCase().includes('smart tv') && !dev.device_type.toLowerCase().includes('media')) return false;
      if (activeTab === 'CONTAINERS' && !dev.device_type.toLowerCase().includes('container')) return false;
      if (activeTab === 'ENTERPRISE' && !dev.wazoh_agent && !dev.zabbix_host) return false;

      if (search.trim()) {
        const q = search.toLowerCase();
        const matchesIp = dev.ip.toLowerCase().includes(q);
        const matchesMac = dev.mac.toLowerCase().includes(q);
        const matchesName = (dev.device_name || '').toLowerCase().includes(q);
        const matchesHost = (dev.hostname || '').toLowerCase().includes(q);
        const matchesVendor = (dev.vendor || '').toLowerCase().includes(q);
        const matchesOs = (dev.os || '').toLowerCase().includes(q);
        const matchesType = (dev.device_type || '').toLowerCase().includes(q);
        return matchesIp || matchesMac || matchesName || matchesHost || matchesVendor || matchesOs || matchesType;
      }
      return true;
    });
  }, [devices, activeTab, search]);

  const isScopeError = useMemo(() => isScopePolicyError(errorMsg), [errorMsg]);

  const gatewayDisplay = useMemo(() => {
    if (summary?.gateways && summary.gateways.length > 0) {
      return summary.gateways.join(', ');
    }
    if (scopeLocked || isScopeError) {
      return 'Scope Locked';
    }
    if (summary) {
      return 'None detected';
    }
    return '—';
  }, [summary, scopeLocked, isScopeError]);

  const getDeviceIcon = (dev: NetworkDevice) => {
    if (dev.is_gateway) return '🛡️';
    if (dev.device_type.includes('Smart TV') || dev.device_type.includes('Media')) return '📺';
    if (dev.is_stealth) return '🥷';
    if (dev.device_type.includes('Container')) return '🐳';
    if (dev.device_type.includes('Industrial')) return '🏭';
    if (dev.device_type.includes('Mobile')) return '📱';
    if (dev.device_type.includes('Server')) return '🖥️';
    if (dev.device_type.includes('IoT')) return '📡';
    return '💻';
  };

  const getStatusBadge = (dev: NetworkDevice) => {
    if (dev.is_stealth) {
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded text-[11px] font-mono font-bold bg-purple-950/90 text-purple-300 border border-purple-500/50 animate-pulse">
          🥷 STEALTH ACTIVE
        </span>
      );
    }
    if (dev.status === 'online') {
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded text-[11px] font-mono font-bold bg-emerald-950/80 text-emerald-300 border border-emerald-500/40">
          <span className="w-1.5 h-1.5 mr-1.5 rounded-full bg-emerald-400 animate-ping"></span>
          ONLINE
        </span>
      );
    }
    if (dev.status === 'monitored') {
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded text-[11px] font-mono font-bold bg-blue-950/90 text-blue-300 border border-blue-500/50">
          🛡️ MONITORED
        </span>
      );
    }
    return (
      <span className="inline-flex items-center px-2 py-0.5 rounded text-[11px] font-mono font-semibold bg-slate-800 text-slate-400 border border-slate-700">
        REMOTE / PASSIVE
      </span>
    );
  };

  const getLatencyBadge = (rtt: number) => {
    if (!rtt || rtt <= 0) return null;
    const color = rtt < 15 ? 'text-cyan-400 bg-cyan-950/60 border-cyan-800/60' : rtt < 80 ? 'text-emerald-400 bg-emerald-950/60 border-emerald-800/60' : 'text-amber-400 bg-amber-950/60 border-amber-800/60';
    return (
      <span className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-mono border ${color}`}>
        <span>⚡</span> {rtt}ms
      </span>
    );
  };

  return (
    <div className="flex flex-col min-w-0 w-full max-w-full bg-[#070b14] text-slate-100 p-3 sm:p-4 space-y-3 sm:space-y-4 rounded-xl border border-slate-800/70">
      {/* Top Banner & Control HUD */}
      <div className="bg-[#0d1b2a] border border-cyan-500/30 rounded-xl p-3 sm:p-4 shadow-xl flex flex-col 2xl:flex-row 2xl:items-center justify-between gap-3 shrink-0 min-w-0">
        <div className="flex items-start sm:items-center gap-3 min-w-0">
          <div className="relative flex items-center justify-center w-9 h-9 sm:w-10 sm:h-10 rounded-xl bg-cyan-950/80 border border-cyan-400 shadow-[0_0_15px_rgba(0,240,200,0.15)] shrink-0">
            <span className="absolute w-full h-full rounded-xl bg-cyan-400/20 animate-ping"></span>
            <span className="text-cyan-400 text-base sm:text-lg">📡</span>
          </div>
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="text-base sm:text-lg font-black text-white tracking-wider font-mono break-words">
                ENTERPRISE NETWORK RADAR
              </h1>
              <span className="text-[10px] sm:text-xs px-2 py-0.5 bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 rounded-full font-mono whitespace-nowrap">
                60s CONTINUOUS ENGINE
              </span>
            </div>
            <p className="text-[11px] sm:text-xs text-slate-400 font-mono mt-0.5 break-words">
              Deep asset discovery: SSDP/UPnP device models, Cast firmware, reverse DNS, and non-ICMP stealth detection.
            </p>
          </div>
        </div>

        {/* Action Controls & View Switcher */}
        <div className="flex flex-wrap items-center justify-between sm:justify-end gap-2 sm:gap-3 w-full 2xl:w-auto min-w-0">
          {/* View Mode Toggle */}
          <div className="flex bg-[#070b14] p-1 rounded-lg border border-slate-800 text-xs font-mono shrink-0">
            <button
              onClick={() => setViewMode('GRID')}
              className={`px-2.5 py-1 rounded cursor-pointer transition-all ${
                viewMode === 'GRID' ? 'bg-cyan-500/20 text-cyan-300 font-bold border border-cyan-500/40' : 'text-slate-400 hover:text-white'
              }`}
              title="Card Grid View"
            >
              🗂️ Grid
            </button>
            <button
              onClick={() => setViewMode('TABLE')}
              className={`px-2.5 py-1 rounded cursor-pointer transition-all ${
                viewMode === 'TABLE' ? 'bg-cyan-500/20 text-cyan-300 font-bold border border-cyan-500/40' : 'text-slate-400 hover:text-white'
              }`}
              title="High-Density Table View"
            >
              📋 Table
            </button>
          </div>

          {/* Auto-Scan Countdown */}
          <div className="bg-[#070b14] border border-cyan-900/60 rounded-lg px-3 py-1 text-right font-mono shrink-0">
            <div className="text-[9px] text-slate-400 uppercase tracking-wider">Next Auto-Scan</div>
            <div className="text-xs sm:text-sm font-bold text-cyan-400 flex items-center justify-end gap-1.5">
              <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 animate-pulse"></span>
              {countdown}s
            </div>
          </div>

          {canViewWhitelist && (
            <button
              type="button"
              data-testid="network-whitelist-toggle-btn"
              onClick={() => setShowWhitelistPanel((prev) => !prev)}
              className={`flex items-center gap-1.5 px-3 py-2 font-mono font-bold text-xs rounded-lg border transition-all cursor-pointer shrink-0 ${
                showWhitelistPanel
                  ? 'bg-cyan-500/20 text-cyan-300 border-cyan-400/60'
                  : 'bg-[#070b14] text-slate-300 hover:text-white border-slate-700 hover:border-cyan-500/40'
              }`}
              title="Inspect or manage workspace authorized network target whitelist"
            >
              <span>🛡️</span>
              <span>
                {showWhitelistPanel ? 'HIDE SCOPE' : canUpdateWhitelist ? 'TARGET SCOPE' : 'VIEW SCOPE'}
              </span>
            </button>
          )}

          <button
            onClick={triggerScanNow}
            disabled={scanning || loading}
            className="flex items-center gap-1.5 px-3 sm:px-4 py-2 bg-gradient-to-r from-cyan-600 to-teal-500 hover:from-cyan-500 hover:to-teal-400 text-black font-mono font-bold text-xs rounded-lg transition-all shadow active:scale-95 disabled:opacity-50 cursor-pointer shrink-0"
          >
            {scanning ? (
              <>
                <svg className="animate-spin h-3.5 w-3.5 text-black" viewBox="0 0 24 24" fill="none">
                  <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"></circle>
                  <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8v8H4z"></path>
                </svg>
                <span>SCANNING...</span>
              </>
            ) : (
              <>
                <span>⚡</span>
                <span>SCAN NOW</span>
              </>
            )}
          </button>
        </div>
      </div>

      {/* KPI Stats Tiles */}
      <div
        data-testid="network-kpi-grid"
        className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-6 gap-2.5 sm:gap-3 shrink-0 min-w-0"
      >
        <div className="bg-[#0d1b2a] border border-slate-800 rounded-lg p-3 min-w-0">
          <div className="text-[10px] sm:text-[11px] text-slate-400 font-mono uppercase">Discovered Devices</div>
          <div className="text-xl sm:text-2xl font-bold font-mono text-white mt-0.5">
            {summary?.total_devices ?? (summary ? devices.length : '—')}
          </div>
          <div className="text-[10px] text-cyan-400 font-mono break-words">Multi-subnet mapped</div>
        </div>

        <div className="bg-[#0d1b2a] border border-emerald-900/40 rounded-lg p-3 min-w-0">
          <div className="text-[10px] sm:text-[11px] text-emerald-400 font-mono uppercase">Online & Active</div>
          <div className="text-xl sm:text-2xl font-bold font-mono text-emerald-400 mt-0.5">
            {summary ? summary.online_count : '—'}
          </div>
          <div className="text-[10px] text-slate-400 font-mono break-words">Responding nodes</div>
        </div>

        <div className="bg-[#0d1b2a] border border-purple-900/40 rounded-lg p-3 min-w-0">
          <div className="text-[10px] sm:text-[11px] text-purple-400 font-mono uppercase">Stealth Hosts</div>
          <div className="text-xl sm:text-2xl font-bold font-mono text-purple-300 mt-0.5">
            {summary ? summary.stealth_count : '—'}
          </div>
          <div className="text-[10px] text-purple-400/80 font-mono break-words">ICMP Blocked (TCP RST)</div>
        </div>

        <div className="bg-[#0d1b2a] border border-amber-900/40 rounded-lg p-3 min-w-0">
          <div className="text-[10px] sm:text-[11px] text-amber-400 font-mono uppercase">Gateway & DNS</div>
          <div className="text-xs sm:text-sm font-bold font-mono text-amber-300 mt-1 break-words">
            {gatewayDisplay}
          </div>
          <div className="text-[10px] text-slate-400 font-mono break-words">
            {scopeLocked || isScopeError ? 'Requires target_whitelist' : 'Default Route'}
          </div>
        </div>

        <div className="bg-[#0d1b2a] border border-blue-900/40 rounded-lg p-3 min-w-0">
          <div className="flex items-center justify-between gap-2">
            <div className="text-[10px] sm:text-[11px] text-blue-400 font-mono uppercase">Wazoh SIEM / EDR</div>
            <button
              type="button"
              onClick={() => void runIntegrationTest('wazoh')}
              className="px-2 py-0.5 rounded bg-blue-500/15 hover:bg-blue-500/25 border border-blue-500/30 text-[9px] font-mono text-blue-200 uppercase"
            >
              Test
            </button>
          </div>
          <div className="text-xs font-bold font-mono text-blue-300 mt-1 flex items-center gap-1.5 flex-wrap">
            <span className={`w-2 h-2 rounded-full shrink-0 ${integrations?.wazoh?.connected ? 'bg-emerald-400' : 'bg-slate-500'}`}></span>
            <span className="break-words">{integrations?.wazoh?.status === 'connected' ? 'CONNECTED' : 'STANDALONE MODE'}</span>
          </div>
          <div className="text-[10px] text-slate-400 font-mono break-words">
            {integrationNote.wazoh || 'Modular agent integration'}
          </div>
        </div>

        <div className="bg-[#0d1b2a] border border-blue-900/40 rounded-lg p-3 min-w-0">
          <div className="flex items-center justify-between gap-2">
            <div className="text-[10px] sm:text-[11px] text-blue-400 font-mono uppercase">Zabbix Monitoring</div>
            <button
              type="button"
              onClick={() => void runIntegrationTest('zabbix')}
              className="px-2 py-0.5 rounded bg-blue-500/15 hover:bg-blue-500/25 border border-blue-500/30 text-[9px] font-mono text-blue-200 uppercase"
            >
              Test
            </button>
          </div>
          <div className="text-xs font-bold font-mono text-blue-300 mt-1 flex items-center gap-1.5 flex-wrap">
            <span className={`w-2 h-2 rounded-full shrink-0 ${integrations?.zabbix?.connected ? 'bg-emerald-400' : 'bg-slate-500'}`}></span>
            <span className="break-words">{integrations?.zabbix?.status === 'connected' ? 'CONNECTED' : 'STANDALONE MODE'}</span>
          </div>
          <div className="text-[10px] text-slate-400 font-mono break-words">
            {integrationNote.zabbix || 'Modular trigger integration'}
          </div>
        </div>
      </div>

      {/* Filter Tabs & Search Controls */}
      <div className="flex flex-col gap-2.5 shrink-0 min-w-0">
        {/* Wrap-safe Filter Tabs */}
        <div
          data-testid="network-filter-tabs"
          className="flex flex-wrap gap-1.5 bg-[#0d1b2a] p-1.5 rounded-lg border border-slate-800 min-w-0"
        >
          {(
            [
              { key: 'ALL', label: 'ALL', count: devices.length },
              { key: 'ONLINE', label: 'ONLINE', count: devices.filter((d) => d.status === 'online').length },
              { key: 'STEALTH', label: 'STEALTH', count: devices.filter((d) => d.is_stealth).length },
              { key: 'GATEWAYS', label: 'GATEWAYS', count: devices.filter((d) => d.is_gateway).length },
              {
                key: 'MEDIA',
                label: 'SMART TV / MEDIA',
                count: devices.filter((d) => d.device_type.toLowerCase().includes('smart tv') || d.device_type.toLowerCase().includes('media')).length,
              },
              {
                key: 'CONTAINERS',
                label: 'DOCKER',
                count: devices.filter((d) => d.device_type.toLowerCase().includes('container')).length,
              },
              {
                key: 'ENTERPRISE',
                label: 'EDR AGENTS',
                count: devices.filter((d) => d.wazoh_agent || d.zabbix_host).length,
              },
            ] as const
          ).map((t) => (
            <button
              key={t.key}
              onClick={() => setActiveTab(t.key)}
              className={`px-2.5 py-1 rounded font-mono text-[11px] font-semibold whitespace-nowrap cursor-pointer transition-all flex items-center gap-1.5 ${
                activeTab === t.key
                  ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/50 shadow-sm'
                  : 'text-slate-400 hover:text-white hover:bg-slate-800/40'
              }`}
            >
              <span>{t.label}</span>
              <span className="px-1.5 py-0.2 rounded-full text-[9px] bg-[#070b14] border border-slate-700">
                {t.count}
              </span>
            </button>
          ))}
        </div>

        {/* Real-time Search Filter */}
        <div className="relative w-full sm:max-w-md min-w-0">
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search IP, Real Name, Model, OS, MAC..."
            className="w-full bg-[#0d1b2a] border border-slate-700 rounded-lg px-3 py-2 pl-8 text-xs font-mono text-white placeholder-slate-500 focus:outline-none focus:border-cyan-400"
          />
          <span className="absolute left-2.5 top-2.5 text-slate-500 text-xs">🔍</span>
          {search && (
            <button
              onClick={() => setSearch('')}
              aria-label="Clear search filter"
              className="absolute right-2.5 top-2 text-slate-400 hover:text-white text-xs cursor-pointer"
            >
              ✕
            </button>
          )}
        </div>
      </div>

      {errorMsg && isScopeError && (
        <div
          data-testid="network-scope-required-banner"
          className="bg-amber-950/35 border border-amber-500/45 text-amber-100 p-4 rounded-xl text-xs font-mono space-y-2.5 min-w-0"
        >
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div className="min-w-0 space-y-1">
              <div className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-amber-500/20 border border-amber-400/40 text-amber-300 text-[10px] font-bold uppercase tracking-wider">
                403 Forbidden • Workspace Scope Policy
              </div>
              <h2 className="text-sm font-bold text-white break-words">
                Authorized Network Target Scope Required
              </h2>
            </div>
            <div className="flex flex-wrap items-center gap-2 shrink-0">
              {canViewWhitelist && !showWhitelistPanel && (
                <button
                  type="button"
                  data-testid="scope-banner-manage-whitelist-btn"
                  onClick={() => setShowWhitelistPanel(true)}
                  className="px-2.5 py-1 bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-400/50 text-cyan-200 rounded text-[11px] font-bold cursor-pointer"
                >
                  {canUpdateWhitelist ? 'Configure Target Whitelist' : 'View Target Whitelist'}
                </button>
              )}
              <button
                onClick={fetchNetworkDevices}
                disabled={loading}
                className="px-2.5 py-1 bg-amber-500/20 hover:bg-amber-500/30 border border-amber-400/50 text-amber-200 rounded text-[11px] font-bold cursor-pointer disabled:opacity-50"
              >
                {loading ? 'Checking...' : 'Retry'}
              </button>
              <button
                onClick={() => setErrorMsg('')}
                aria-label="Dismiss error banner"
                className="text-amber-300 hover:text-white px-1.5 py-1 cursor-pointer"
              >
                ✕
              </button>
            </div>
          </div>

          <div className="bg-[#070b14] border border-amber-900/60 rounded-lg px-3 py-2 text-amber-300 break-words">
            ⚠️ {errorMsg}
          </div>

          <div className="text-slate-300 leading-relaxed space-y-1 break-words">
            <p>
              Network discovery is enforced with fail-closed tenant isolation. The active workspace currently has no authorized CIDRs or host IPs in{' '}
              <code className="text-cyan-300">target_whitelist</code>.
            </p>
            <p className="text-slate-400">
              How to configure: A workspace administrator must add explicit authorized targets (IPv4 <code className="text-slate-200">/16</code>–<code className="text-slate-200">/32</code> or IPv6 <code className="text-slate-200">/48</code>–<code className="text-slate-200">/128</code>) to{' '}
              <code className="text-slate-200">Workspace.target_whitelist</code> (<code className="text-slate-200">ws:whitelist:update</code> required). Broad wildcard or unverified private ranges are never auto-authorized.
            </p>
          </div>
        </div>
      )}

      {showWhitelistPanel && canViewWhitelist && (
        <div data-testid="network-whitelist-drawer" className="min-w-0">
          <WorkspaceWhitelistPanel
            call={call}
            compact
            onUpdated={() => {
              void fetchNetworkDevices();
            }}
          />
        </div>
      )}

      {errorMsg && !isScopeError && (
        <div className="bg-red-950/40 border border-red-500/40 text-red-300 px-3 py-2.5 rounded-lg text-xs font-mono flex flex-wrap items-center justify-between gap-2 min-w-0">
          <span className="break-words min-w-0 flex-1">⚠️ {errorMsg}</span>
          <div className="flex items-center gap-2 shrink-0">
            <button
              onClick={fetchNetworkDevices}
              disabled={loading}
              className="px-2 py-0.5 bg-red-500/20 hover:bg-red-500/30 border border-red-400/40 text-red-200 rounded text-[11px] font-bold cursor-pointer disabled:opacity-50"
            >
              Retry
            </button>
            <button
              onClick={() => setErrorMsg('')}
              aria-label="Dismiss error banner"
              className="text-red-400 hover:text-white cursor-pointer"
            >
              ✕
            </button>
          </div>
        </div>
      )}

      {/* Main Content View (Grid or High-Density Table) */}
      {loading && filteredDevices.length === 0 && !errorMsg ? (
        <div className="bg-[#0d1b2a] border border-slate-800 rounded-xl p-8 text-center text-slate-400 font-mono">
          <div className="text-sm font-bold text-cyan-300">Syncing workspace network topology...</div>
          <div className="text-xs text-slate-500 mt-1">Validating authorized workspace target scope and discovery daemon status.</div>
        </div>
      ) : filteredDevices.length === 0 && !errorMsg && !scopeLocked ? (
        <div className="bg-[#0d1b2a] border border-slate-800 rounded-xl p-10 text-center text-slate-400 font-mono">
          <div className="text-3xl mb-2">📡</div>
          <div className="text-sm font-bold text-white">No devices found matching filter</div>
          <div className="text-xs text-slate-500 mt-1">Discovery engine scans all local subnets continuously every 60 seconds.</div>
          <button
            onClick={triggerScanNow}
            className="mt-3 px-4 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-black text-xs font-bold rounded-lg cursor-pointer"
          >
            REFRESH DISCOVERY
          </button>
        </div>
      ) : filteredDevices.length === 0 && scopeLocked && !errorMsg ? (
        <div className="bg-[#0d1b2a] border border-amber-500/35 rounded-xl p-6 text-center text-slate-300 font-mono space-y-2">
          <div className="text-sm font-bold text-amber-300">Workspace target_whitelist scope required</div>
          <div className="text-xs text-slate-400">Network discovery remains locked until authorized targets are configured for this workspace.</div>
          <button
            onClick={fetchNetworkDevices}
            className="mt-2 px-4 py-1.5 bg-amber-500/20 hover:bg-amber-500/30 border border-amber-400/50 text-amber-200 text-xs font-bold rounded-lg cursor-pointer"
          >
            Retry Scope Check
          </button>
        </div>
      ) : filteredDevices.length === 0 ? null : viewMode === 'GRID' ? (
        /* Responsive Card Grid sized for CommandCenter center column */
        <div
          data-testid="network-device-grid"
          className="grid grid-cols-1 xl:grid-cols-2 2xl:grid-cols-3 gap-3.5 pb-6 min-w-0"
        >
          {filteredDevices.map((dev) => (
            <div
              key={dev.id}
              onClick={() => setSelectedDevice(dev)}
              className={`group bg-[#0d1b2a] rounded-xl p-3.5 border transition-all duration-200 cursor-pointer hover:shadow-cyan-500/10 hover:shadow-lg relative overflow-hidden flex flex-col justify-between ${
                dev.is_gateway
                  ? 'border-amber-500/40 hover:border-amber-400'
                  : dev.is_stealth
                  ? 'border-purple-500/40 hover:border-purple-400'
                  : 'border-slate-800 hover:border-cyan-500/50'
              }`}
            >
              <div
                className={`absolute top-0 left-0 right-0 h-1 ${
                  dev.is_gateway
                    ? 'bg-amber-400'
                    : dev.is_stealth
                    ? 'bg-purple-500'
                    : dev.status === 'online'
                    ? 'bg-cyan-400'
                    : 'bg-slate-700'
                }`}
              />

              <div>
                {/* Header: Device Role, Status & Latency */}
                <div className="flex items-center justify-between mb-2">
                  <span className="text-xs font-mono font-semibold text-slate-300 flex items-center gap-1.5 truncate max-w-[65%]">
                    <span className="text-base shrink-0">{getDeviceIcon(dev)}</span>
                    <span className="truncate">{dev.device_type}</span>
                  </span>
                  <div className="flex items-center gap-1.5 shrink-0">
                    {getLatencyBadge(dev.rtt_ms)}
                    {getStatusBadge(dev)}
                  </div>
                </div>

                {/* Real Device Name & Model */}
                <div className="mb-2">
                  <h3 className="text-sm font-bold font-sans text-white truncate tracking-wide group-hover:text-cyan-300 transition-colors">
                    {dev.device_name || dev.hostname || dev.ip}
                  </h3>
                  <div className="text-[11px] text-slate-400 font-mono truncate">
                    {dev.model ? (
                      <span className="text-cyan-300/90 font-medium">{dev.model}</span>
                    ) : dev.hostname ? (
                      <span>Host: {dev.hostname}</span>
                    ) : (
                      <span className="italic text-slate-500">Unspecified hardware model</span>
                    )}
                  </div>
                </div>

                {/* Network & Hardware Spec Box */}
                <div className="bg-[#070b14] rounded-lg p-2.5 my-2 border border-slate-800/80 space-y-1 font-mono text-[11px]">
                  <div className="flex justify-between items-center">
                    <span className="text-slate-500 uppercase text-[10px]">IP Address</span>
                    <div className="flex items-center gap-1">
                      <span className="text-white font-bold select-all">{dev.ip}</span>
                      <button
                        onClick={(e) => copyToClipboard(dev.ip, `ip_${dev.id}`, e)}
                        className="text-slate-500 hover:text-cyan-400 text-[10px] p-0.5"
                        title="Copy IP"
                      >
                        {copiedField === `ip_${dev.id}` ? '✓' : '📋'}
                      </button>
                    </div>
                  </div>

                  <div className="flex justify-between items-center">
                    <span className="text-slate-500 uppercase text-[10px]">MAC / Vendor</span>
                    <div className="flex items-center gap-1 truncate max-w-[65%]">
                      <span className="text-slate-300 select-all truncate text-[10px]">{dev.mac}</span>
                      <button
                        onClick={(e) => copyToClipboard(dev.mac, `mac_${dev.id}`, e)}
                        className="text-slate-500 hover:text-cyan-400 text-[10px] p-0.5"
                        title="Copy MAC"
                      >
                        {copiedField === `mac_${dev.id}` ? '✓' : '📋'}
                      </button>
                    </div>
                  </div>

                  <div className="flex justify-between items-center">
                    <span className="text-slate-500 uppercase text-[10px]">Manufacturer</span>
                    <span className="text-cyan-400 font-semibold truncate max-w-[65%]">{dev.vendor}</span>
                  </div>

                  <div className="flex justify-between items-center">
                    <span className="text-slate-500 uppercase text-[10px]">OS / Platform</span>
                    <span className="text-slate-200 truncate max-w-[65%]">{dev.os}</span>
                  </div>
                </div>

                {/* Open Ports & Services Tags */}
                <div className="flex flex-wrap gap-1 my-2 min-h-[22px]">
                  {dev.open_ports && dev.open_ports.length > 0 ? (
                    dev.open_ports.slice(0, 4).map((p) => (
                      <span
                        key={p}
                        className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-cyan-950/60 text-cyan-300 border border-cyan-800/60"
                      >
                        Port {p}
                      </span>
                    ))
                  ) : dev.is_stealth ? (
                    <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-purple-950/70 text-purple-300 border border-purple-800/60">
                      Discovered via TCP RST
                    </span>
                  ) : (
                    <span className="text-[10px] font-mono text-slate-600">No public listening ports</span>
                  )}
                  {dev.open_ports && dev.open_ports.length > 4 && (
                    <span className="text-[10px] font-mono text-slate-500">+{dev.open_ports.length - 4} more</span>
                  )}
                </div>
              </div>

              {/* Card Footer: Discovery Protocols & Inspect Link */}
              <div className="pt-2 border-t border-slate-800/60 flex items-center justify-between text-[11px] font-mono mt-1">
                <span className="text-[10px] text-slate-500 truncate max-w-[60%]">
                  {dev.protocols_detected?.slice(0, 2).join(' • ') || dev.detection_method}
                </span>
                <span className="text-cyan-400 font-semibold group-hover:translate-x-0.5 transition-transform flex items-center gap-1">
                  Inspect →
                </span>
              </div>
            </div>
          ))}
        </div>
      ) : (
        /* High-Density Tabular View for Enterprise SOC Operations */
        <div className="bg-[#0d1b2a] border border-slate-800 rounded-xl overflow-x-auto shadow-xl">
          <table className="w-full text-left font-mono text-xs">
            <thead className="bg-[#070b14] border-b border-slate-800 text-slate-400 uppercase text-[10px] tracking-wider">
              <tr>
                <th className="p-3">Status</th>
                <th className="p-3">Real Device Name & Model</th>
                <th className="p-3">IP Address</th>
                <th className="p-3">Hardware MAC</th>
                <th className="p-3">Manufacturer</th>
                <th className="p-3">OS & Version</th>
                <th className="p-3">Latency</th>
                <th className="p-3">Open Ports</th>
                <th className="p-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {filteredDevices.map((dev) => (
                <tr
                  key={dev.id}
                  onClick={() => setSelectedDevice(dev)}
                  className="hover:bg-slate-800/40 cursor-pointer transition-colors"
                >
                  <td className="p-3 whitespace-nowrap">{getStatusBadge(dev)}</td>
                  <td className="p-3">
                    <div className="font-bold text-white flex items-center gap-1.5">
                      <span>{getDeviceIcon(dev)}</span>
                      <span className="truncate max-w-[200px]">{dev.device_name || dev.hostname || dev.ip}</span>
                    </div>
                    {dev.model && <div className="text-[10px] text-cyan-300 truncate max-w-[200px]">{dev.model}</div>}
                  </td>
                  <td className="p-3 font-bold text-white whitespace-nowrap select-all">{dev.ip}</td>
                  <td className="p-3 text-slate-300 whitespace-nowrap select-all text-[11px]">{dev.mac}</td>
                  <td className="p-3 text-cyan-400 whitespace-nowrap font-medium">{dev.vendor}</td>
                  <td className="p-3 text-slate-200 truncate max-w-[180px]">{dev.os}</td>
                  <td className="p-3 whitespace-nowrap">{getLatencyBadge(dev.rtt_ms) || <span className="text-slate-600">—</span>}</td>
                  <td className="p-3 whitespace-nowrap">
                    {dev.open_ports && dev.open_ports.length > 0 ? (
                      <span className="text-cyan-300 text-[11px] font-semibold">
                        {dev.open_ports.slice(0, 3).join(', ')}
                        {dev.open_ports.length > 3 && ` (+${dev.open_ports.length - 3})`}
                      </span>
                    ) : (
                      <span className="text-slate-600">—</span>
                    )}
                  </td>
                  <td className="p-3 text-right whitespace-nowrap">
                    <button
                      onClick={(e) => {
                        e.stopPropagation();
                        setSelectedDevice(dev);
                      }}
                      className="px-2.5 py-1 bg-cyan-950 text-cyan-300 border border-cyan-800 rounded hover:bg-cyan-900 transition-colors text-[10px] font-bold"
                    >
                      Details
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Enterprise Device Inspection Drawer / Modal */}
      {selectedDevice && (
        <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-3 sm:p-6">
          <div className="bg-[#0d1b2a] border border-cyan-500/50 rounded-2xl max-w-3xl w-full p-4 sm:p-6 shadow-2xl relative max-h-[92vh] overflow-y-auto">
            {/* Close Button */}
            <button
              onClick={() => setSelectedDevice(null)}
              className="absolute top-4 right-4 text-slate-400 hover:text-white text-xl font-mono cursor-pointer"
            >
              ✕
            </button>

            {/* Modal Header */}
            <div className="flex items-start gap-3.5 mb-4">
              <span className="text-3xl sm:text-4xl p-2 bg-[#070b14] border border-slate-800 rounded-xl">
                {getDeviceIcon(selectedDevice)}
              </span>
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <h2 className="text-lg sm:text-xl font-bold font-mono text-white">
                    {selectedDevice.device_name || selectedDevice.ip}
                  </h2>
                  {getStatusBadge(selectedDevice)}
                  {getLatencyBadge(selectedDevice.rtt_ms)}
                </div>
                <p className="text-xs text-slate-400 font-mono mt-0.5">
                  IP: <span className="text-white select-all">{selectedDevice.ip}</span> • Hostname:{' '}
                  <span className="text-cyan-300">{selectedDevice.hostname || 'None (Direct IP)'}</span>
                </p>
              </div>
            </div>

            {/* Hardware & System Specifications Grid */}
            <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5 sm:gap-3 bg-[#070b14] border border-slate-800 rounded-xl p-3 sm:p-4 font-mono text-xs my-3">
              <div>
                <span className="text-slate-500 block uppercase text-[9px]">Hardware Model</span>
                <span className="text-cyan-300 font-semibold truncate block">
                  {selectedDevice.model || 'Standard Network Hardware'}
                </span>
              </div>
              <div>
                <span className="text-slate-500 block uppercase text-[9px]">Operating System</span>
                <span className="text-slate-200 font-semibold truncate block">{selectedDevice.os}</span>
              </div>
              <div>
                <span className="text-slate-500 block uppercase text-[9px]">Firmware / Kernel</span>
                <span className="text-slate-200 truncate block">
                  {selectedDevice.firmware || 'Embedded Firmware'}
                </span>
              </div>
              <div>
                <span className="text-slate-500 block uppercase text-[9px]">MAC Address</span>
                <span className="text-slate-300 select-all font-semibold truncate block">
                  {selectedDevice.mac}
                </span>
              </div>
              <div>
                <span className="text-slate-500 block uppercase text-[9px]">Manufacturer</span>
                <span className="text-amber-400 font-semibold truncate block">{selectedDevice.vendor}</span>
              </div>
              <div>
                <span className="text-slate-500 block uppercase text-[9px]">Network Interface</span>
                <span className="text-slate-300 truncate block">{selectedDevice.interface}</span>
              </div>
              {selectedDevice.uptime_seconds && selectedDevice.uptime_seconds > 0 ? (
                <div>
                  <span className="text-slate-500 block uppercase text-[9px]">Device Uptime</span>
                  <span className="text-emerald-400 font-semibold">
                    {Math.round(selectedDevice.uptime_seconds / 3600)} hours
                  </span>
                </div>
              ) : null}
            </div>

            {/* Protocol Discovery Fingerprinting */}
            <div className="bg-[#070b14]/70 border border-slate-800/80 rounded-xl p-3 my-3 font-mono text-xs">
              <div className="text-slate-400 font-bold uppercase text-[10px] mb-1.5 flex items-center gap-1.5">
                <span>📡</span> PROTOCOLS & RECONNAISSANCE VECTORS
              </div>
              <div className="flex flex-wrap gap-1.5">
                {selectedDevice.protocols_detected?.map((proto) => (
                  <span
                    key={proto}
                    className="px-2 py-0.5 rounded text-[10px] font-mono bg-cyan-950/80 text-cyan-300 border border-cyan-800"
                  >
                    ✓ {proto}
                  </span>
                ))}
              </div>
            </div>

            {/* Stealth Analysis for Firewalled Hosts */}
            {selectedDevice.is_stealth && (
              <div className="bg-purple-950/30 border border-purple-500/40 rounded-xl p-3.5 my-3 font-mono text-xs">
                <div className="text-purple-300 font-bold mb-1 flex items-center gap-1.5">
                  <span>🥷</span> STEALTH HOST INTELLIGENCE (NON-ICMP DISCOVERY)
                </div>
                <p className="text-purple-200/90 leading-relaxed text-[11px]">
                  This machine has active firewall policies configured to drop standard ICMP Echo (ping) requests.
                  The continuous engine revealed its presence via asynchronous TCP SYN probing, capturing kernel RST
                  responses verifying an active operating system TCP/IP stack.
                </p>
              </div>
            )}

            {/* Services & Open Ports */}
            <div className="my-3">
              <h3 className="text-xs font-mono uppercase text-slate-400 tracking-wider mb-2">
                Listening Ports & Exposed Services
              </h3>
              {selectedDevice.services && selectedDevice.services.length > 0 ? (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 font-mono text-xs">
                  {selectedDevice.services.map((svc) => (
                    <div
                      key={svc.port}
                      className="bg-[#070b14] border border-cyan-900/60 rounded-lg p-2.5 flex items-center justify-between"
                    >
                      <div>
                        <div className="font-bold text-cyan-300">Port {svc.port}</div>
                        <div className="text-[11px] text-slate-300">{svc.service}</div>
                      </div>
                      {svc.banner && (
                        <div className="text-[10px] text-slate-500 bg-slate-900 px-2 py-0.5 rounded max-w-[150px] truncate">
                          {svc.banner}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs font-mono text-slate-500 italic bg-[#070b14] p-3 rounded-lg border border-slate-800">
                  No open public listening ports detected during rapid reconnaissance.
                </p>
              )}
            </div>

            {/* Enterprise EDR / Supervision Telemetry */}
            {(selectedDevice.wazoh_agent || selectedDevice.zabbix_host) && (
              <div className="bg-blue-950/30 border border-blue-500/40 rounded-xl p-3.5 my-3 font-mono text-xs space-y-1.5">
                <div className="text-blue-300 font-bold flex items-center gap-1.5 text-xs">
                  <span>🛡️</span> ENTERPRISE SUPERVISION TELEMETRY
                </div>
                {selectedDevice.wazoh_agent && (
                  <div className="text-slate-300 text-[11px]">
                    <span className="text-blue-400 font-semibold">Wazoh Agent:</span> ID #{selectedDevice.wazoh_agent.id} (
                    {selectedDevice.wazoh_agent.name}) • Status: {selectedDevice.wazoh_agent.status}
                  </div>
                )}
                {selectedDevice.zabbix_host && (
                  <div className="text-slate-300 text-[11px]">
                    <span className="text-blue-400 font-semibold">Zabbix Host:</span> ID #{selectedDevice.zabbix_host.host_id} (
                    {selectedDevice.zabbix_host.name}) • Status: {selectedDevice.zabbix_host.status}
                  </div>
                )}
              </div>
            )}

            {/* Action Buttons Footer */}
            <div className="mt-5 pt-3.5 border-t border-slate-800 flex flex-wrap justify-between items-center gap-2">
              <button
                onClick={() => setSelectedDevice(null)}
                className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-mono font-semibold rounded-lg cursor-pointer"
              >
                Close
              </button>

              <div className="flex gap-2">
                <button
                  onClick={() => {
                    const jsonStr = JSON.stringify(selectedDevice, null, 2);
                    navigator.clipboard?.writeText(jsonStr);
                    setCopiedField('json_export');
                    setTimeout(() => setCopiedField(null), 1800);
                  }}
                  className="px-3 py-2 bg-[#070b14] hover:bg-slate-800 text-slate-300 border border-slate-700 text-xs font-mono rounded-lg cursor-pointer transition-colors"
                >
                  {copiedField === 'json_export' ? '✓ Copied JSON' : '📋 Export JSON'}
                </button>

                {onAsk && (
                  <button
                    onClick={() => {
                      const ip = selectedDevice.ip;
                      const devName = selectedDevice.device_name || selectedDevice.model || ip;
                      setSelectedDevice(null);
                      onAsk(`Conduct security audit and vulnerability assessment on ${devName} (IP: ${ip}, OS: ${selectedDevice.os}).`);
                    }}
                    className="px-4 py-2 bg-gradient-to-r from-cyan-600 to-teal-500 hover:from-cyan-500 hover:to-teal-400 text-black font-mono font-bold text-xs rounded-lg transition-all shadow cursor-pointer"
                  >
                    🤖 Audit Host with AI
                  </button>
                )}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
