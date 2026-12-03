import React, { useState, useEffect, useMemo, useCallback, useRef } from 'react';
import {
  Activity,
  Shield,
  AlertTriangle,
  Cpu,
  Terminal,
  Brain,
  Radio,
  BarChart3,
  Search,
  RefreshCw,
  ChevronLeft,
  ChevronRight,
  Lock,
} from 'lucide-react';
import BlacklistTable from './BlacklistTable';
import { useTenant } from '../context/TenantContext';
import { getApiErrorMessage } from '../utils/apiError';
import {
  canReadAuditLogs,
  canReadSocData,
  hasActiveTenantContext,
  isWsEventForCurrentTenant,
} from '../utils/socPermissions';
import { Permission, hasPermission } from '../utils/permissions';
import {
  getAlerts,
  getDashboardStats,
  getSocAudit,
} from '../services/api';

interface SiemProps {
  call?: (url: string, method?: string, body?: any) => Promise<any>;
  backendOnline?: boolean;
  onAsk?: (msg: string) => void;
}

interface SiemLogEntry {
  key: string;
  tsIso: string;
  tsDisplay: string;
  kind: 'audit' | 'alert' | 'ws';
  color: string;
  tag: string;
  msg: string;
  username?: string;
  action?: string;
  target?: string;
  command?: string;
  status?: string;
}

const PAGE_SIZE = 20;

export default function Siem({ call, backendOnline = true, onAsk }: SiemProps) {
  const {
    activeContext,
    effectivePermissions,
    tenantEpoch,
    isDemoMode,
  } = useTenant();

  const hasContext = hasActiveTenantContext(activeContext);
  const canReadAudit = !hasContext ? !isDemoMode : canReadAuditLogs(activeContext, effectivePermissions, isDemoMode);
  const canReadAlerts = !hasContext ? !isDemoMode : canReadSocData(activeContext, effectivePermissions, isDemoMode);
  const canReadStats = !hasContext
    ? !isDemoMode
    : activeContext?.workspace_id
    ? hasPermission(effectivePermissions, Permission.WS_READ)
    : hasPermission(effectivePermissions, Permission.ORG_READ);
  const canViewBlacklist = !hasContext
    ? !isDemoMode
    : hasPermission(effectivePermissions, Permission.INCIDENT_CONTAINMENT) ||
      hasPermission(effectivePermissions, Permission.ORG_READ);

  const [logs, setLogs] = useState<SiemLogEntry[]>([]);
  const [stats, setStats] = useState<any | null>(null);
  const [statsStatus, setStatsStatus] = useState<'idle' | 'ready' | 'unavailable'>('idle');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [auditNotice, setAuditNotice] = useState<string | null>(null);
  const [lastSyncedAt, setLastSyncedAt] = useState<string | null>(null);

  const [kindFilter, setKindFilter] = useState<'all' | 'audit' | 'alert' | 'ws'>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [dateRangePreset, setDateRangePreset] = useState<'all' | '1h' | '24h' | '7d' | 'custom'>('all');
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');
  const [page, setPage] = useState(1);

  const logRef = useRef<HTMLDivElement | null>(null);

  // Immediately clear tenant-owned events and metrics on tenant switch
  useEffect(() => {
    setLogs([]);
    setStats(null);
    setStatsStatus('idle');
    setError(null);
    setAuditNotice(null);
    setLastSyncedAt(null);
    setPage(1);
  }, [tenantEpoch, activeContext?.organization_id, activeContext?.workspace_id]);

  // Tenant-isolated, deduplicated live WebSocket stream
  useEffect(() => {
    const handler = (e: Event) => {
      const ev = (e as CustomEvent).detail;
      if (!isWsEventForCurrentTenant(ev, tenantEpoch, activeContext)) return;

      const tsIso = ev.ts || new Date().toISOString();
      const tsDisplay = new Date(tsIso).toLocaleTimeString('en-GB', { hour12: false });
      const data = ev.data || {};
      const eventKey = `ws:${ev.type}:${data.id || data.alert_id || data.incident_id || ''}:${tsIso}:${JSON.stringify(data).slice(0, 64)}`;

      let color = 'text-nexus-blue';
      let tag = '[EVENT]';
      let msg = JSON.stringify(data);

      if (ev.type === 'alert') {
        color = 'text-alert-red font-black';
        tag = '[ALERT]';
        msg = `${data.severity || 'unknown'} — ${data.source_ip || 'unknown'} — ${data.description || data.type || 'Alert received'}`;
      } else if (ev.type === 'alert_update') {
        color = 'text-yellow-400 font-bold';
        tag = '[ALERT_UPDATE]';
        msg = `Alert ${data.alert_id || ''} ${data.type || 'updated'} (${data.new_status || data.assignee || ''})`;
      } else if (ev.type === 'incident_update') {
        color = 'text-purple-400 font-bold';
        tag = '[INCIDENT]';
        msg = `Incident ${data.incident_id || ''} ${data.type || 'updated'} (${data.new_status || ''})`;
      } else if (ev.type === 'scan_start') {
        color = 'text-nexus-blue';
        tag = '[SCAN]';
        msg = `${data.tool || 'scanner'} sequence initiated on ${data.target || 'target'}`;
      } else if (ev.type === 'scan_complete') {
        color = 'text-cyber-lime';
        tag = '[DONE]';
        msg = `${data.tool || 'scanner'} complete — ${data.vulns || 0} vulnerabilities, ${data.ports || 0} ports indexed.`;
      } else if (ev.type === 'SPV_ALERT') {
        color = 'text-alert-red font-black animate-pulse';
        tag = '[SPV_VIOLATION]';
        msg = `${data.reason || 'Policy violation'} (Cmd: ${data.command || ''})`;
      }

      setLogs((prev) => {
        if (prev.some((entry) => entry.key === eventKey)) return prev;
        return [{ key: eventKey, tsIso, tsDisplay, kind: 'ws' as const, color, tag, msg }, ...prev].slice(0, 200);
      });
    };

    window.addEventListener('cyberai:ws', handler);
    return () => window.removeEventListener('cyberai:ws', handler);
  }, [tenantEpoch, activeContext]);

  const loadSiemData = useCallback(async () => {
    if (!backendOnline) {
      setError('Backend offline — SIEM telemetry unavailable.');
      setStatsStatus('unavailable');
      setLoading(false);
      return;
    }

    setLoading(true);
    setError(null);
    setAuditNotice(null);

    const auditPromise = canReadAudit
      ? getSocAudit('?limit=100', call)
      : Promise.resolve({ __denied: true });
    const alertsPromise = canReadAlerts
      ? getAlerts('?sort=newest', call)
      : Promise.resolve({ __denied: true });
    const statsPromise = canReadStats
      ? getDashboardStats(call)
      : Promise.resolve({ __denied: true });

    const [auditRes, alertRes, statsRes] = await Promise.allSettled([
      auditPromise,
      alertsPromise,
      statsPromise,
    ]);

    const nextEntries: SiemLogEntry[] = [];
    const errors: string[] = [];

    if (auditRes.status === 'fulfilled') {
      if (auditRes.value?.__denied) {
        setAuditNotice('Audit log restricted (requires organization permission org:audit:read).');
      } else if (Array.isArray(auditRes.value?.audit)) {
        for (const aud of auditRes.value.audit) {
          const tsIso = aud.timestamp || '';
          const tsDisplay = tsIso ? new Date(tsIso).toLocaleTimeString('en-GB', { hour12: false }) : '--:--:--';
          nextEntries.push({
            key: `audit:${aud.id}`,
            tsIso,
            tsDisplay,
            kind: 'audit',
            color: 'text-nexus-blue',
            tag: '[AUDIT]',
            username: aud.username,
            action: aud.action,
            target: aud.target,
            command: aud.command,
            status: aud.status,
            msg: `@${aud.username || 'unknown'} ${aud.action || 'action'} target: ${aud.target || 'local'}${aud.command ? ` cmd: ${aud.command}` : ''} (${aud.status || 'unknown'})`,
          });
        }
      }
    } else {
      errors.push(getApiErrorMessage(auditRes.reason, 'Failed to fetch audit log'));
    }

    if (alertRes.status === 'fulfilled') {
      if (!alertRes.value?.__denied && Array.isArray(alertRes.value?.alerts)) {
        for (const a of alertRes.value.alerts) {
          const tsIso = a.timestamp || '';
          const tsDisplay = tsIso ? new Date(tsIso).toLocaleTimeString('en-GB', { hour12: false }) : '--:--:--';
          nextEntries.push({
            key: `alert:${a.id}`,
            tsIso,
            tsDisplay,
            kind: 'alert',
            color:
              a.severity === 'critical' || a.severity === 'high'
                ? 'text-alert-red font-black'
                : 'text-yellow-400 font-bold',
            tag: '[ALERT]',
            msg: `${String(a.severity || 'info').toUpperCase()} — ${a.source_ip || 'unknown'} — ${a.description || a.type || ''}`,
          });
        }
      }
    } else {
      errors.push(getApiErrorMessage(alertRes.reason, 'Failed to fetch alerts'));
    }

    if (statsRes.status === 'fulfilled' && statsRes.value && !statsRes.value.__denied) {
      setStats(statsRes.value);
      setStatsStatus('ready');
    } else {
      setStats(null);
      setStatsStatus('unavailable');
      if (statsRes.status === 'rejected') {
        errors.push(getApiErrorMessage(statsRes.reason, 'Dashboard stats unavailable'));
      }
    }

    nextEntries.sort((a, b) => (b.tsIso || '').localeCompare(a.tsIso || ''));

    setLogs((prev) => {
      const wsOnly = prev.filter((item) => item.kind === 'ws');
      const seen = new Set<string>();
      const merged: SiemLogEntry[] = [];
      for (const item of [...wsOnly, ...nextEntries]) {
        if (seen.has(item.key)) continue;
        seen.add(item.key);
        merged.push(item);
      }
      return merged.slice(0, 200);
    });

    if (errors.length > 0) setError(errors.join(' | '));
    setLastSyncedAt(new Date().toISOString());
    setLoading(false);
  }, [backendOnline, canReadAudit, canReadAlerts, canReadStats, call]);

  useEffect(() => {
    void loadSiemData();
  }, [loadSiemData, tenantEpoch]);

  const filteredLogs = useMemo(() => {
    const nowMs = Date.now();
    const qLower = searchQuery.trim().toLowerCase();

    return logs.filter((entry) => {
      if (kindFilter !== 'all' && entry.kind !== kindFilter) return false;
      if (qLower) {
        const hay = `${entry.tag} ${entry.msg} ${entry.username || ''} ${entry.action || ''} ${entry.target || ''} ${entry.command || ''} ${entry.status || ''}`.toLowerCase();
        if (!hay.includes(qLower)) return false;
      }

      if (dateRangePreset !== 'all') {
        if (!entry.tsIso) return false;
        const entryMs = Date.parse(entry.tsIso);
        if (Number.isNaN(entryMs)) return false;

        if (dateRangePreset === '1h' && nowMs - entryMs > 3600 * 1000) return false;
        if (dateRangePreset === '24h' && nowMs - entryMs > 24 * 3600 * 1000) return false;
        if (dateRangePreset === '7d' && nowMs - entryMs > 7 * 24 * 3600 * 1000) return false;
        if (dateRangePreset === 'custom') {
          if (startDate) {
            const startMs = Date.parse(`${startDate}T00:00:00Z`);
            if (!Number.isNaN(startMs) && entryMs < startMs) return false;
          }
          if (endDate) {
            const endMs = Date.parse(`${endDate}T23:59:59.999Z`);
            if (!Number.isNaN(endMs) && entryMs > endMs) return false;
          }
        }
      }

      return true;
    });
  }, [logs, kindFilter, searchQuery, dateRangePreset, startDate, endDate]);

  const totalPages = Math.max(1, Math.ceil(filteredLogs.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const pagedLogs = filteredLogs.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE);

  useEffect(() => {
    setPage(1);
  }, [kindFilter, searchQuery, dateRangePreset, startDate, endDate]);

  const analyzeLog = () => {
    const first = pagedLogs[0] || logs[0];
    if (first && onAsk) {
      onAsk(
        `Analyze this SIEM event: "${first.tag} ${first.msg}" — identify attack patterns, MITRE ATT&CK techniques, and propose automated remediation steps.`,
      );
    }
  };

  const renderStatValue = (val: unknown) => {
    if (statsStatus !== 'ready' || stats === null) {
      return <span className="text-sm font-mono text-slate-500 uppercase">Unavailable</span>;
    }
    return Number(val ?? 0);
  };

  return (
    <div className="space-y-6 animate-in slide-in-from-left-4 duration-500">
      <div className="flex flex-wrap justify-between items-center gap-4 mb-4">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">Signal Core SIEM</h2>
          <p className="text-xs text-text-dim flex flex-wrap items-center gap-2 font-mono">
            <Radio className={`w-3 h-3 ${backendOnline ? 'text-nexus-blue animate-pulse' : 'text-alert-red'}`} />
            <span>Distributed Monitoring &amp; Organization Audit Stream</span>
            <span>·</span>
            <span className={backendOnline ? 'text-cyber-lime font-bold' : 'text-alert-red font-bold'}>
              {backendOnline ? 'Connected' : 'Offline'}
            </span>
            {lastSyncedAt && (
              <>
                <span>·</span>
                <span>Synced {new Date(lastSyncedAt).toLocaleTimeString()}</span>
              </>
            )}
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadSiemData()}
          disabled={loading}
          aria-label="Refresh SIEM feed"
          className="p-2.5 bg-panel/30 border border-slate-800 rounded-xl hover:bg-panel/50 text-slate-400 hover:text-white transition-all disabled:opacity-40"
        >
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
        </button>
      </div>

      {error && (
        <div className="p-3.5 rounded-xl bg-alert-red/10 border border-alert-red/40 text-alert-red text-xs font-mono">
          {error}
        </div>
      )}

      {auditNotice && (
        <div className="p-3.5 rounded-xl bg-slate-900/70 border border-slate-700/60 text-slate-300 text-xs font-mono flex items-center gap-2">
          <Lock className="w-4 h-4 text-slate-400 shrink-0" />
          <span>{auditNotice}</span>
        </div>
      )}

      {/* Metrics Grid: distinguishes 0 from Unavailable */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4 mb-6">
        {[
          {
            label: 'Active Alerts',
            val: renderStatValue(stats?.alerts_count),
            color: 'text-alert-red',
            border: 'border-alert-red/30',
            icon: <AlertTriangle className="w-4 h-4" />,
          },
          {
            label: 'Total Scans',
            val: renderStatValue(stats?.scan_count),
            color: 'text-nexus-blue',
            border: 'border-nexus-blue/30',
            icon: <Cpu className="w-4 h-4" />,
          },
          {
            label: 'Threats Active',
            val: renderStatValue(stats?.threats_active),
            color: 'text-orange-400',
            border: 'border-orange-500/30',
            icon: <Shield className="w-4 h-4" />,
          },
          {
            label: 'Hosts Monitored',
            val: renderStatValue(stats?.hosts_monitored),
            color: 'text-white',
            border: 'border-slate-800',
            icon: <BarChart3 className="w-4 h-4" />,
          },
        ].map((m, i) => (
          <div
            key={i}
            className={`bg-panel/20 backdrop-blur-md border ${m.border} p-5 rounded-2xl flex flex-col items-center justify-center text-center shadow-xl`}
          >
            <div className={`${m.color} mb-3 opacity-60`}>{m.icon}</div>
            <div className={`text-3xl font-black mb-1 tracking-tighter ${m.color}`}>{m.val}</div>
            <div className="text-[10px] font-bold text-slate-500 uppercase tracking-widest">{m.label}</div>
          </div>
        ))}
      </div>

      {canViewBlacklist && (
        <div className="space-y-2 mb-6">
          <div className="text-[10px] font-mono uppercase tracking-widest text-slate-500">
            Host-Level Firewall Status (Non-Tenant Global Host State)
          </div>
          <BlacklistTable call={call} />
        </div>
      )}

      {/* Filter & Pagination Bar + Event Log */}
      <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 rounded-2xl flex flex-col shadow-2xl relative overflow-hidden">
        <div className="p-4 border-b border-slate-800/50 bg-slate-900/40 flex flex-wrap justify-between items-center gap-3 z-20">
          <div className="flex items-center gap-3">
            <Terminal className="w-3.5 h-3.5 text-nexus-blue" />
            <span className="text-[10px] font-black text-white uppercase tracking-widest">
              SIEM Signal &amp; Audit Feed ({filteredLogs.length} events)
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Filter SIEM event kind"
              value={kindFilter}
              onChange={(e) => setKindFilter(e.target.value as any)}
              className="bg-ink/70 border border-slate-700 text-white px-2.5 py-1.5 rounded-lg text-[11px] font-mono outline-none"
            >
              <option value="all">All Sources</option>
              <option value="audit">Audit Log</option>
              <option value="alert">Alerts</option>
              <option value="ws">Live WS</option>
            </select>

            <select
              aria-label="Filter SIEM date range"
              value={dateRangePreset}
              onChange={(e) => setDateRangePreset(e.target.value as any)}
              className="bg-ink/70 border border-slate-700 text-white px-2.5 py-1.5 rounded-lg text-[11px] font-mono outline-none"
            >
              <option value="all">All Time</option>
              <option value="1h">Last 1h</option>
              <option value="24h">Last 24h</option>
              <option value="7d">Last 7d</option>
              <option value="custom">Custom Dates</option>
            </select>

            {dateRangePreset === 'custom' && (
              <>
                <input
                  type="date"
                  aria-label="Start date"
                  value={startDate}
                  onChange={(e) => setStartDate(e.target.value)}
                  className="bg-ink/70 border border-slate-700 text-white px-2 py-1 rounded-lg text-[11px] font-mono outline-none"
                />
                <input
                  type="date"
                  aria-label="End date"
                  value={endDate}
                  onChange={(e) => setEndDate(e.target.value)}
                  className="bg-ink/70 border border-slate-700 text-white px-2 py-1 rounded-lg text-[11px] font-mono outline-none"
                />
              </>
            )}

            <div className="flex items-center gap-1.5 bg-ink/70 border border-slate-700 rounded-lg px-2.5 py-1">
              <Search className="w-3 h-3 text-slate-500" />
              <input
                aria-label="Search SIEM events"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search user, action, target..."
                className="bg-transparent text-white text-[11px] font-mono outline-none w-44 placeholder:text-slate-600"
              />
            </div>

            {onAsk && (
              <button
                type="button"
                onClick={analyzeLog}
                disabled={pagedLogs.length === 0}
                className="px-3 py-1.5 bg-deep/50 hover:bg-deep border border-slate-800 rounded-lg text-[9px] font-black text-text-dim hover:text-white uppercase tracking-widest transition-all disabled:opacity-20 flex items-center gap-2"
              >
                <Brain className="w-3 h-3 text-nexus-blue" /> Analyze Signal
              </button>
            )}
          </div>
        </div>

        <div className="p-6 overflow-y-auto font-mono text-[11px] leading-relaxed custom-scrollbar bg-black/40 min-h-[320px] max-h-[520px]" ref={logRef}>
          {loading && logs.length === 0 ? (
            <div className="py-20 text-center text-slate-500">Loading SIEM &amp; audit events...</div>
          ) : pagedLogs.length === 0 ? (
            <div className="py-20 flex flex-col items-center justify-center opacity-50 italic space-y-3 text-slate-400">
              <Radio className="w-10 h-10" />
              <p className="text-center text-xs tracking-widest">
                {logs.length === 0 ? 'No SIEM or audit events recorded.' : 'No events match active filters.'}
              </p>
            </div>
          ) : (
            pagedLogs.map((l) => (
              <div key={l.key} className="flex gap-4 mb-2 hover:bg-white/5 p-1.5 rounded transition-colors group">
                <span className="text-slate-600 shrink-0 group-hover:text-slate-400">[{l.tsDisplay}]</span>
                <span className={`${l.color} shrink-0`}>{l.tag}</span>
                <span className="text-slate-300 break-all">{l.msg}</span>
              </div>
            ))
          )}
        </div>

        <div className="px-4 py-3 border-t border-slate-800/50 bg-slate-900/40 flex items-center justify-between text-[11px] font-mono text-slate-400">
          <span>
            Page {safePage} of {totalPages} · Showing {pagedLogs.length} of {filteredLogs.length} events
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={safePage <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              aria-label="Previous SIEM page"
              className="px-2.5 py-1 rounded-lg bg-ink/70 border border-slate-700 hover:text-white disabled:opacity-30 flex items-center gap-1"
            >
              <ChevronLeft className="w-3.5 h-3.5" /> Prev
            </button>
            <button
              type="button"
              disabled={safePage >= totalPages}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              aria-label="Next SIEM page"
              className="px-2.5 py-1 rounded-lg bg-ink/70 border border-slate-700 hover:text-white disabled:opacity-30 flex items-center gap-1"
            >
              Next <ChevronRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
