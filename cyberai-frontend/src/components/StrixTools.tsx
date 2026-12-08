import React, { useState, useCallback, useEffect } from 'react';
import {
  Activity, Layers, Search, Trash2, Plus, CheckCircle2,
  X, CheckSquare, Square, Brain, Download,
  Shield, Globe, FileText, Sparkles, RefreshCw, ChevronRight,
  Lock, Check, AlertTriangle, Terminal, ChevronDown
} from 'lucide-react';
import {
  strixProxyListRequests, strixProxyViewRequest, strixProxyClearRequests,
  strixProxySitemap, strixProxySitemapEntry, strixTodoCreate, strixTodoList,
  strixTodoUpdate, strixTodoMarkDone, strixTodoMarkPending, strixTodoDelete,
  strixGetStatus, strixProxyAIAnalyze, strixTodoAIGenerate, strixExportReport,
} from '../services/api';
import { notifyFeedback, getApiErrorMessage } from '../utils/apiError';

type StrixTab = 'proxy' | 'sitemap' | 'todos';

export default function StrixTools({ backendOnline }: { backendOnline: boolean }) {
  const [tab, setTab] = useState<StrixTab>('proxy');

  // Telemetry & Status HUD
  const [statusData, setStatusData] = useState<any>(null);

  // Proxy Traffic State
  const [requests, setRequests] = useState<any[]>([]);
  const [selectedReqId, setSelectedReqId] = useState<string | null>(null);
  const [reqDetail, setReqDetail] = useState<any>(null);
  const [reqDetailTab, setReqDetailTab] = useState<'request' | 'response'>('request');
  const [filterStr, setFilterStr] = useState('');

  // AI Traffic Triage State
  const [aiTriageLoading, setAiTriageLoading] = useState(false);
  const [aiTriageResult, setAiTriageResult] = useState<any>(null);

  // Sitemap State
  const [sitemap, setSitemap] = useState<any[]>([]);
  const [sitemapLoading, setSitemapLoading] = useState(false);
  const [selectedSitemapEntry, setSelectedSitemapEntry] = useState<any>(null);

  // Todo & AI Methodology State
  const [todos, setTodos] = useState<any[]>([]);
  const [todoSummary, setTodoSummary] = useState<any>({ pending: 0, in_progress: 0, done: 0 });
  const [todoFilter, setTodoFilter] = useState('');
  const [todoPriorityFilter, setTodoPriorityFilter] = useState('');
  const [todoTitle, setTodoTitle] = useState('');
  const [todoDesc, setTodoDesc] = useState('');
  const [todoPriority, setTodoPriority] = useState('normal');

  // AI Task Generator State
  const [aiGenTargetType, setAiGenTargetType] = useState('web_application');
  const [aiGenTargetHost, setAiGenTargetHost] = useState('');
  const [aiGenLoading, setAiGenLoading] = useState(false);
  const [aiGenSuccessCount, setAiGenSuccessCount] = useState<number | null>(null);

  // Export State
  const [exportLoading, setExportLoading] = useState(false);

  const showToast = useCallback((message: string, type: 'success' | 'error' | 'info' = 'info') => {
    notifyFeedback(type, message, 'Strix Tools');
  }, []);

  // ── Data Fetching ──────────────────────────────────────────

  const loadStatus = useCallback(async () => {
    try {
      const res = await strixGetStatus();
      if (res) setStatusData(res);
    } catch {
      // Backend might be offline
    }
  }, []);

  const loadRequests = useCallback(async () => {
    try {
      const res = await strixProxyListRequests(filterStr || undefined, 1, 100);
      if (res?.requests) {
        setRequests(res.requests);
      }
    } catch (e: any) {
      showToast(getApiErrorMessage(e, 'Failed loading proxy traffic'), 'error');
    }
  }, [filterStr, showToast]);

  const loadSitemap = useCallback(async () => {
    setSitemapLoading(true);
    try {
      const res = await strixProxySitemap(1);
      if (res?.entries) {
        setSitemap(res.entries);
      }
    } catch (e: any) {
      showToast(getApiErrorMessage(e, 'Failed loading sitemap'), 'error');
    } finally {
      setSitemapLoading(false);
    }
  }, [showToast]);

  const loadTodos = useCallback(async () => {
    try {
      const res = await strixTodoList(todoFilter || undefined, todoPriorityFilter || undefined);
      if (res?.todos) setTodos(res.todos);
      if (res?.summary) setTodoSummary(res.summary);
    } catch (e: any) {
      showToast(getApiErrorMessage(e, 'Failed loading tasks'), 'error');
    }
  }, [todoFilter, todoPriorityFilter, showToast]);

  useEffect(() => {
    loadStatus();
  }, [loadStatus]);

  useEffect(() => {
    if (tab === 'proxy') {
      loadRequests();
    } else if (tab === 'sitemap') {
      loadSitemap();
    } else if (tab === 'todos') {
      loadTodos();
    }
  }, [tab, loadRequests, loadSitemap, loadTodos]);

  // ── Traffic Operations ────────────────────────────────────

  const handleSelectRequest = useCallback(async (reqId: string) => {
    setSelectedReqId(reqId);
    setAiTriageResult(null);
    try {
      const detail = await strixProxyViewRequest(reqId, 'request');
      const respDetail = await strixProxyViewRequest(reqId, 'response');
      setReqDetail({
        request: detail,
        response: respDetail?.status_code ? respDetail : null,
      });
    } catch (e: any) {
      showToast(getApiErrorMessage(e, 'Error viewing request'), 'error');
    }
  }, [showToast]);

  const handleRunAiTriage = useCallback(async () => {
    if (!selectedReqId && !reqDetail) return;
    setAiTriageLoading(true);
    try {
      const res = await strixProxyAIAnalyze(selectedReqId || undefined, reqDetail?.request, reqDetail?.response);
      setAiTriageResult(res);
      showToast(`AI Triage complete: Risk is ${res.risk_level}`, res.risk_level === 'CRITICAL' || res.risk_level === 'HIGH' ? 'error' : 'success');
    } catch (e: any) {
      showToast(getApiErrorMessage(e, 'AI Triage failed'), 'error');
    } finally {
      setAiTriageLoading(false);
    }
  }, [selectedReqId, reqDetail, showToast]);

  const handleClearProxy = useCallback(async () => {
    try {
      await strixProxyClearRequests();
      setRequests([]);
      setSelectedReqId(null);
      setReqDetail(null);
      setAiTriageResult(null);
      loadStatus();
      showToast('Proxy request log cleared', 'info');
    } catch (e: any) {
      showToast(getApiErrorMessage(e, 'Clear failed'), 'error');
    }
  }, [loadStatus, showToast]);

  // ── Sitemap Operations ────────────────────────────────────

  const handleViewSitemapEntry = useCallback(async (entry: any) => {
    try {
      const res = await strixProxySitemapEntry(entry.label || entry.id);
      setSelectedSitemapEntry(res?.entry || entry);
    } catch {
      setSelectedSitemapEntry(entry);
    }
  }, []);

  const handleGenerateTasksFromSitemap = useCallback((domain: string) => {
    setAiGenTargetHost(domain);
    setTab('todos');
    showToast(`Target set to "${domain}". Ready to generate engagement checklist.`, 'info');
  }, [showToast]);

  // ── Todo & Methodology Operations ─────────────────────────

  const handleCreateTodo = useCallback(async () => {
    if (!todoTitle.trim()) return;
    try {
      const res = await strixTodoCreate(todoTitle.trim(), todoDesc.trim() || undefined, todoPriority);
      if (res?.success) {
        setTodoTitle('');
        setTodoDesc('');
        loadTodos();
        loadStatus();
        showToast('Task added to engagement backlog', 'success');
      }
    } catch (e: any) {
      showToast(getApiErrorMessage(e, 'Failed to create task'), 'error');
    }
  }, [todoTitle, todoDesc, todoPriority, loadTodos, loadStatus, showToast]);

  const handleToggleTodoStatus = useCallback(async (todo: any) => {
    try {
      if (todo.status === 'done') {
        await strixTodoMarkPending(todo.todo_id);
      } else {
        await strixTodoMarkDone(todo.todo_id);
      }
      loadTodos();
      loadStatus();
    } catch (e: any) {
      showToast(getApiErrorMessage(e, 'Status update failed'), 'error');
    }
  }, [loadTodos, loadStatus, showToast]);

  const handleDeleteTodo = useCallback(async (todoId: string) => {
    try {
      await strixTodoDelete(todoId);
      loadTodos();
      loadStatus();
      showToast('Task removed', 'info');
    } catch (e: any) {
      showToast(getApiErrorMessage(e, 'Delete failed'), 'error');
    }
  }, [loadTodos, loadStatus, showToast]);

  const handleRunAiMethodologyGenerator = useCallback(async () => {
    setAiGenLoading(true);
    setAiGenSuccessCount(null);
    try {
      const res = await strixTodoAIGenerate(aiGenTargetType, aiGenTargetHost.trim());
      if (res?.success) {
        setAiGenSuccessCount(res.tasks_created);
        loadTodos();
        loadStatus();
        showToast(`AI generated ${res.tasks_created} tactical methodology tasks!`, 'success');
      }
    } catch (e: any) {
      showToast(getApiErrorMessage(e, 'Task generation failed'), 'error');
    } finally {
      setAiGenLoading(false);
    }
  }, [aiGenTargetType, aiGenTargetHost, loadTodos, loadStatus, showToast]);

  // ── Export Operations ─────────────────────────────────────

  const handleExport = useCallback(async (format: 'markdown' | 'json') => {
    setExportLoading(true);
    try {
      const data = await strixExportReport(format);
      const blob = new Blob([typeof data === 'string' ? data : JSON.stringify(data, null, 2)], {
        type: format === 'markdown' ? 'text/markdown;charset=utf-8' : 'application/json;charset=utf-8',
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `strix_engagement_audit_${new Date().toISOString().substring(0, 10)}.${format === 'markdown' ? 'md' : 'json'}`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      showToast(`Downloaded Strix ${format.toUpperCase()} report`, 'success');
    } catch (e: any) {
      showToast(getApiErrorMessage(e, 'Export failed'), 'error');
    } finally {
      setExportLoading(false);
    }
  }, [showToast]);

  // ── Color & Badge Helpers ─────────────────────────────────

  const getMethodBadgeClass = (method: string) => {
    switch (method?.toUpperCase()) {
      case 'GET': return 'bg-emerald-500/20 text-emerald-300 border-emerald-500/30';
      case 'POST': return 'bg-amber-500/20 text-amber-300 border-amber-500/30';
      case 'PUT':
      case 'PATCH': return 'bg-cyan-500/20 text-cyan-300 border-cyan-500/30';
      case 'DELETE': return 'bg-red-500/20 text-red-300 border-red-500/30';
      default: return 'bg-slate-700/50 text-slate-300 border-slate-600/30';
    }
  };

  const getStatusCodeBadge = (code: number | null | undefined) => {
    if (!code) return <span className="text-slate-500 text-[10px]">…</span>;
    const str = String(code);
    if (str.startsWith('2')) return <span className="text-emerald-400 font-mono font-bold text-[10px]">{code}</span>;
    if (str.startsWith('3')) return <span className="text-cyan-400 font-mono font-bold text-[10px]">{code}</span>;
    if (str.startsWith('4')) return <span className="text-amber-400 font-mono font-bold text-[10px]">{code}</span>;
    if (str.startsWith('5')) return <span className="text-red-400 font-mono font-bold text-[10px]">{code}</span>;
    return <span className="text-slate-400 font-mono text-[10px]">{code}</span>;
  };

  const getRiskBadge = (level: string) => {
    switch (level?.toUpperCase()) {
      case 'CRITICAL':
        return <span className="px-2 py-0.5 rounded text-[10px] font-black uppercase bg-red-500/20 text-red-400 border border-red-500/40 animate-pulse">CRITICAL</span>;
      case 'HIGH':
        return <span className="px-2 py-0.5 rounded text-[10px] font-black uppercase bg-orange-500/20 text-orange-400 border border-orange-500/40">HIGH</span>;
      case 'MEDIUM':
        return <span className="px-2 py-0.5 rounded text-[10px] font-black uppercase bg-amber-500/20 text-amber-400 border border-amber-500/40">MEDIUM</span>;
      case 'LOW':
        return <span className="px-2 py-0.5 rounded text-[10px] font-black uppercase bg-blue-500/20 text-blue-400 border border-blue-500/40">LOW</span>;
      default:
        return <span className="px-2 py-0.5 rounded text-[10px] font-black uppercase bg-emerald-500/20 text-emerald-400 border border-emerald-500/40">CLEAN</span>;
    }
  };

  const getPriorityBadge = (prio: string) => {
    switch (prio?.toLowerCase()) {
      case 'critical': return 'bg-red-500/20 text-red-300 border-red-500/30';
      case 'high': return 'bg-orange-500/20 text-orange-300 border-orange-500/30';
      case 'normal': return 'bg-cyan-500/20 text-cyan-300 border-cyan-500/30';
      default: return 'bg-slate-500/20 text-slate-300 border-slate-500/30';
    }
  };

  return (
    <div className="space-y-6 animate-in fade-in duration-500 relative">
      {/* Header & Status HUD */}
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 bg-gradient-to-r from-slate-900/80 via-slate-900/40 to-slate-900/80 border border-slate-800/80 rounded-2xl p-5 shadow-xl backdrop-blur-sm">
        <div>
          <div className="flex items-center gap-3">
            <h2 className="text-3xl font-black text-white uppercase tracking-tight italic">Strix Tools</h2>
            <span className="px-2.5 py-0.5 rounded-full text-[10px] font-bold uppercase tracking-wider bg-purple-500/20 text-purple-300 border border-purple-500/30 flex items-center gap-1.5">
              <Shield className="w-3 h-3 text-purple-400" />
              Tactical Proxy & AI Methodology
            </span>
          </div>
          <div className="flex items-center gap-3 text-xs text-text-dim mt-1.5">
            <span className="flex items-center gap-1">
              <Activity className="w-3.5 h-3.5 text-emerald-400 animate-pulse" />
              Proxy Port: <span className="font-mono text-white font-bold">{statusData?.proxy_port || 48080}</span>
            </span>
            <span>•</span>
            <span className="flex items-center gap-1">
              <Brain className="w-3.5 h-3.5 text-cyan-400" />
              AI Engine: <span className="text-cyan-300 font-semibold">{statusData?.ai_engine?.status || 'Operational'}</span>
            </span>
            <span>•</span>
            <span className="text-slate-500 font-mono text-[10px]">v2.4 Enterprise</span>
            <span>•</span>
            <span
              className="px-2 py-0.5 rounded bg-amber-500/10 border border-amber-500/30 text-amber-300 text-[10px] font-mono flex items-center gap-1"
              title="Arbitrary raw Python execution sessions are intentionally disabled by ExecGate security policy."
            >
              <Lock className="w-3 h-3" /> ExecGate Locked (No Raw Python)
            </span>
          </div>
        </div>

        {/* HUD Telemetry Gauges */}
        <div className="flex items-center gap-3 flex-wrap">
          <div className="bg-black/50 border border-slate-800 px-3.5 py-2 rounded-xl text-center min-w-[90px]">
            <div className="text-[10px] text-slate-400 uppercase font-semibold">Captured</div>
            <div className="text-base font-mono font-bold text-cyan-400">{statusData?.captured_requests ?? requests.length}</div>
          </div>

          <div className="bg-black/50 border border-slate-800 px-3.5 py-2 rounded-xl text-center min-w-[90px]">
            <div className="text-[10px] text-slate-400 uppercase font-semibold">Sitemap</div>
            <div className="text-base font-mono font-bold text-purple-400">{statusData?.sitemap_hosts ?? sitemap.length}</div>
          </div>

          <div className="bg-black/50 border border-slate-800 px-3.5 py-2 rounded-xl text-center min-w-[100px]">
            <div className="text-[10px] text-slate-400 uppercase font-semibold">Tasks Completed</div>
            <div className="text-base font-mono font-bold text-emerald-400">
              {statusData?.todos_summary?.done ?? todoSummary.done ?? 0}
              <span className="text-slate-500 text-xs font-normal"> / {statusData?.total_todos ?? todos.length}</span>
            </div>
          </div>

          {/* Export Dropdown Button */}
          <div className="flex items-center gap-1.5 bg-black/40 border border-slate-800 rounded-xl p-1">
            <button
              onClick={() => handleExport('markdown')}
              disabled={exportLoading}
              title="Download Markdown Report"
              className="px-3 py-1.5 text-xs font-bold bg-slate-800/80 hover:bg-slate-700 text-slate-200 rounded-lg flex items-center gap-1.5 transition-all"
            >
              <FileText className="w-3.5 h-3.5 text-cyan-400" />
              MD
            </button>
            <button
              onClick={() => handleExport('json')}
              disabled={exportLoading}
              title="Download JSON Report"
              className="px-3 py-1.5 text-xs font-bold bg-slate-800/80 hover:bg-slate-700 text-slate-200 rounded-lg flex items-center gap-1.5 transition-all"
            >
              <Download className="w-3.5 h-3.5 text-purple-400" />
              JSON
            </button>
          </div>
        </div>
      </div>

      {/* Operational Mode Navigation Tabs */}
      <div className="flex gap-2 border-b border-slate-800/80 pb-3 flex-wrap">
        {[
          { id: 'proxy' as StrixTab, label: 'HTTP Proxy Traffic', icon: <Layers className="w-4 h-4" />, count: requests.length },
          { id: 'sitemap' as StrixTab, label: 'Sitemap & Target Scope', icon: <Globe className="w-4 h-4" />, count: sitemap.length },
          { id: 'todos' as StrixTab, label: 'Tactical Engagement Tasks', icon: <CheckSquare className="w-4 h-4" />, count: todos.length },
        ].map(t => (
          <button
            key={t.id}
            onClick={() => setTab(t.id)}
            className={`flex items-center gap-2 px-4 py-2.5 rounded-xl text-xs font-bold transition-all ${
              tab === t.id
                ? 'bg-purple-500/20 text-purple-300 border border-purple-500/40 shadow-lg shadow-purple-950/30'
                : 'text-slate-400 hover:text-white bg-slate-900/40 hover:bg-slate-800/60 border border-slate-800/60'
            }`}
          >
            {t.icon}
            <span>{t.label}</span>
            {t.count !== undefined && (
              <span className="px-1.5 py-0.5 rounded-full text-[9px] font-mono bg-black/40 text-slate-300">
                {t.count}
              </span>
            )}
          </button>
        ))}
      </div>

      {/* ────────────────────────────────────────────────────────── */}
      {/* TAB 1: HTTP PROXY TRAFFIC & AI TRAFFIC TRIAGE              */}
      {/* ────────────────────────────────────────────────────────── */}
      {tab === 'proxy' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
          {/* Left Column: Captured Requests List */}
          <div className="xl:col-span-6 space-y-4">
            <div className="bg-black/60 border border-slate-800/80 rounded-2xl overflow-hidden shadow-xl">
              <div className="px-4 py-3.5 border-b border-slate-800/60 bg-slate-900/50 flex flex-wrap justify-between items-center gap-2">
                <div className="flex items-center gap-2">
                  <span className="text-xs font-black text-white uppercase tracking-wider flex items-center gap-1.5">
                    <Layers className="w-3.5 h-3.5 text-cyan-400" />
                    Captured Requests ({requests.length})
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <div className="relative">
                    <input
                      className="bg-black/60 border border-slate-800 text-white pl-7 pr-3 py-1.5 rounded-lg text-xs font-mono w-44 focus:outline-none focus:border-cyan-500"
                      value={filterStr}
                      onChange={e => setFilterStr(e.target.value)}
                      placeholder="Filter host/path..."
                    />
                    <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2 top-2" />
                  </div>
                  <button
                    onClick={loadRequests}
                    className="p-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg transition-all"
                    title="Refresh"
                  >
                    <RefreshCw className="w-3.5 h-3.5" />
                  </button>
                  <button
                    onClick={handleClearProxy}
                    className="p-1.5 bg-red-500/20 hover:bg-red-500/30 text-red-400 border border-red-500/30 rounded-lg transition-all"
                    title="Clear Log"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>

              <div className="divide-y divide-slate-800/40 max-h-[550px] overflow-y-auto custom-scrollbar">
                {requests.length === 0 ? (
                  <div className="p-12 text-center text-slate-500 text-xs italic">
                    No HTTP traffic captured yet.
                    <div className="mt-2 text-[11px] text-slate-600">
                      Configure your browser or client proxy to point to <span className="font-mono text-cyan-400">127.0.0.1:{statusData?.proxy_port || 48080}</span>.
                    </div>
                  </div>
                ) : (
                  requests.map((r, i) => (
                    <div
                      key={r.id || i}
                      onClick={() => handleSelectRequest(r.id)}
                      className={`px-4 py-3 cursor-pointer transition-all hover:bg-slate-800/30 text-xs flex items-center gap-3 ${
                        selectedReqId === r.id ? 'bg-purple-900/20 border-l-4 border-purple-400 pl-3' : ''
                      }`}
                    >
                      <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${getMethodBadgeClass(r.method)}`}>
                        {r.method}
                      </span>
                      <span className="w-8 shrink-0">
                        {getStatusCodeBadge(r.status_code)}
                      </span>
                      <div className="flex-1 min-w-0">
                        <div className="text-slate-200 font-mono truncate text-[11px]">{r.url}</div>
                        <div className="text-[10px] text-slate-500 flex items-center gap-2 mt-0.5">
                          <span>{r.host}</span>
                          <span>•</span>
                          <span>{r.timestamp?.substring(11, 19)}</span>
                        </div>
                      </div>
                      <ChevronRight className={`w-4 h-4 shrink-0 transition-transform ${selectedReqId === r.id ? 'text-purple-400 rotate-90' : 'text-slate-600'}`} />
                    </div>
                  ))
                )}
              </div>
            </div>

            {/* Platform Security Hardening Notice */}
            <div className="bg-slate-900/40 border border-slate-800/60 rounded-xl p-3.5 text-xs text-slate-400 flex items-start gap-2.5">
              <Lock className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
              <div>
                <span className="font-bold text-slate-300">Enterprise Security Policy:</span> Direct server-side packet replay and arbitrary Python execution are disabled to eliminate SSRF and RCE attack surfaces. Use the passive traffic inspector and AI Triage below for safe vulnerability assessment.
              </div>
            </div>
          </div>

          {/* Right Column: Request/Response Inspector & AI Triage */}
          <div className="xl:col-span-6 space-y-4">
            {selectedReqId && reqDetail ? (
              <div className="bg-black/60 border border-slate-800/80 rounded-2xl p-5 shadow-xl space-y-4">
                {/* Inspector Header with Action Buttons */}
                <div className="flex flex-wrap justify-between items-center gap-2 border-b border-slate-800/60 pb-3">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-black text-white uppercase tracking-wider">
                      Request Inspector: <span className="font-mono text-purple-400">{selectedReqId}</span>
                    </span>
                  </div>

                  <div className="flex items-center gap-2">
                    {/* AI Traffic Triage Action Button */}
                    <button
                      onClick={handleRunAiTriage}
                      disabled={aiTriageLoading}
                      className="px-3.5 py-1.5 bg-gradient-to-r from-purple-600 to-indigo-600 hover:from-purple-500 hover:to-indigo-500 text-white rounded-xl text-xs font-bold shadow-md shadow-purple-900/30 flex items-center gap-1.5 transition-all"
                    >
                      <Brain className={`w-3.5 h-3.5 ${aiTriageLoading ? 'animate-spin' : 'text-purple-200'}`} />
                      {aiTriageLoading ? 'Analyzing Traffic...' : 'AI Traffic Triage 🧠'}
                    </button>

                    <div className="flex bg-slate-900/80 p-0.5 rounded-lg border border-slate-800">
                      <button
                        onClick={() => setReqDetailTab('request')}
                        className={`px-3 py-1 rounded text-[11px] font-bold transition-all ${
                          reqDetailTab === 'request' ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400 hover:text-white'
                        }`}
                      >
                        Request
                      </button>
                      <button
                        onClick={() => setReqDetailTab('response')}
                        className={`px-3 py-1 rounded text-[11px] font-bold transition-all ${
                          reqDetailTab === 'response' ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400 hover:text-white'
                        }`}
                      >
                        Response
                      </button>
                    </div>
                  </div>
                </div>

                {/* AI Traffic Triage Results Card (if run) */}
                {aiTriageResult && (
                  <div className="bg-slate-900/80 border border-purple-500/40 rounded-xl p-4 space-y-3 animate-in fade-in duration-300">
                    <div className="flex justify-between items-start gap-2">
                      <div className="flex items-center gap-2">
                        <Sparkles className="w-4 h-4 text-purple-400" />
                        <span className="text-xs font-black text-white uppercase tracking-wider">AI Security Assessment</span>
                      </div>
                      <div className="flex items-center gap-2">
                        {getRiskBadge(aiTriageResult.risk_level)}
                        <span className="text-[10px] font-mono text-slate-400">Score: {aiTriageResult.risk_score} / 10</span>
                      </div>
                    </div>

                    <p className="text-xs text-slate-300 leading-relaxed font-sans">
                      {aiTriageResult.executive_summary}
                    </p>

                    {/* Identified Vulnerabilities / Findings List */}
                    {aiTriageResult.findings && aiTriageResult.findings.length > 0 && (
                      <div className="space-y-2 mt-2">
                        <span className="text-[10px] font-bold text-slate-400 uppercase tracking-widest block">
                          Identified Weaknesses ({aiTriageResult.findings.length})
                        </span>
                        <div className="space-y-2 max-h-48 overflow-y-auto custom-scrollbar">
                          {aiTriageResult.findings.map((f: any, idx: number) => (
                            <div key={idx} className="bg-black/50 border border-slate-800 rounded-lg p-3 text-xs space-y-1.5">
                              <div className="flex justify-between items-center">
                                <span className="font-bold text-white flex items-center gap-1.5">
                                  <AlertTriangle className={`w-3.5 h-3.5 ${
                                    f.severity === 'CRITICAL' ? 'text-red-400' :
                                    f.severity === 'HIGH' ? 'text-orange-400' :
                                    f.severity === 'MEDIUM' ? 'text-amber-400' : 'text-blue-400'
                                  }`} />
                                  {f.title}
                                </span>
                                <div className="flex items-center gap-1">
                                  <span className="px-1.5 py-0.5 rounded text-[9px] font-mono bg-slate-800 text-slate-300">{f.cwe}</span>
                                  {getRiskBadge(f.severity)}
                                </div>
                              </div>
                              <p className="text-[11px] text-slate-400">{f.description}</p>
                              {f.evidence && (
                                <div className="bg-black/60 px-2 py-1 rounded font-mono text-[10px] text-emerald-300 truncate">
                                  Evidence: {f.evidence}
                                </div>
                              )}
                              <div className="text-[10px] text-cyan-300 font-sans">
                                💡 <span className="font-semibold text-cyan-200">Remediation:</span> {f.remediation}
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    {/* Verification Checklist */}
                    {aiTriageResult.checklist && aiTriageResult.checklist.length > 0 && (
                      <div className="pt-2 border-t border-slate-800/80">
                        <span className="text-[10px] font-bold text-slate-400 uppercase tracking-widest block mb-1">
                          Analyst Verification Steps
                        </span>
                        <ul className="space-y-1">
                          {aiTriageResult.checklist.map((step: string, sIdx: number) => (
                            <li key={sIdx} className="text-[11px] text-slate-300 flex items-start gap-1.5">
                              <Check className="w-3.5 h-3.5 text-cyan-400 shrink-0 mt-0.5" />
                              <span>{step}</span>
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                )}

                {/* Raw HTTP Details Viewer */}
                <div className="space-y-2">
                  <div className="flex justify-between items-center">
                    <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider">
                      {reqDetailTab === 'request' ? 'Request Headers & Body' : 'Response Headers & Payload'}
                    </span>
                  </div>
                  <pre className="text-[10px] font-mono text-emerald-300 bg-black/60 p-4 rounded-xl max-h-72 overflow-y-auto whitespace-pre-wrap break-all border border-slate-800/80 custom-scrollbar">
                    {JSON.stringify(reqDetailTab === 'request' ? reqDetail.request : (reqDetail.response || { status: 'No response captured' }), null, 2)}
                  </pre>
                </div>
              </div>
            ) : (
              <div className="bg-black/40 border border-slate-800/60 rounded-2xl p-12 text-center text-slate-500 text-xs">
                <Layers className="w-8 h-8 text-slate-600 mx-auto mb-3" />
                Select any captured HTTP request from the list on the left to inspect headers, query parameters, payloads, and execute 1-Click AI Traffic Triage.
              </div>
            )}
          </div>
        </div>
      )}

      {/* ────────────────────────────────────────────────────────── */}
      {/* TAB 2: SITEMAP & SCOPE DISCOVERY                           */}
      {/* ────────────────────────────────────────────────────────── */}
      {tab === 'sitemap' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
          <div className="xl:col-span-5 space-y-4">
            <div className="bg-black/60 border border-slate-800/80 rounded-2xl overflow-hidden shadow-xl">
              <div className="px-4 py-3.5 border-b border-slate-800/60 bg-slate-900/50 flex justify-between items-center">
                <span className="text-xs font-black text-white uppercase tracking-wider flex items-center gap-1.5">
                  <Globe className="w-3.5 h-3.5 text-purple-400" />
                  Discovered Hosts ({sitemap.length})
                </span>
                <button
                  onClick={loadSitemap}
                  disabled={sitemapLoading}
                  className="p-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg transition-all"
                  title="Refresh Sitemap"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${sitemapLoading ? 'animate-spin' : ''}`} />
                </button>
              </div>

              <div className="divide-y divide-slate-800/40 max-h-[500px] overflow-y-auto custom-scrollbar">
                {sitemap.length === 0 ? (
                  <div className="p-10 text-center text-slate-500 text-xs italic">
                    No domains discovered in traffic yet.
                  </div>
                ) : (
                  sitemap.map((entry, idx) => (
                    <div
                      key={entry.id || idx}
                      onClick={() => handleViewSitemapEntry(entry)}
                      className={`px-4 py-3 cursor-pointer transition-all hover:bg-slate-800/30 text-xs flex items-center justify-between gap-3 ${
                        selectedSitemapEntry?.label === entry.label ? 'bg-purple-900/20 border-l-4 border-purple-400 pl-3' : ''
                      }`}
                    >
                      <div className="flex items-center gap-2.5 min-w-0">
                        <Globe className="w-4 h-4 text-purple-400 shrink-0" />
                        <span className="text-white font-mono font-semibold truncate text-[11px]">{entry.label}</span>
                      </div>
                      <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-slate-800 text-slate-300 shrink-0">
                        {entry.request_count} reqs
                      </span>
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>

          <div className="xl:col-span-7 space-y-4">
            {selectedSitemapEntry ? (
              <div className="bg-black/60 border border-slate-800/80 rounded-2xl p-5 shadow-xl space-y-4">
                <div className="flex flex-wrap justify-between items-center gap-2 border-b border-slate-800/60 pb-3">
                  <div>
                    <h3 className="text-sm font-bold text-white font-mono flex items-center gap-2">
                      <Globe className="w-4 h-4 text-purple-400" />
                      {selectedSitemapEntry.label}
                    </h3>
                    <span className="text-[10px] text-slate-400">Host profile and discovered endpoint scope</span>
                  </div>
                  <button
                    onClick={() => handleGenerateTasksFromSitemap(selectedSitemapEntry.label)}
                    className="px-3.5 py-1.5 bg-purple-600/30 hover:bg-purple-600/50 border border-purple-500/40 text-purple-200 rounded-xl text-xs font-bold flex items-center gap-1.5 transition-all"
                  >
                    <Sparkles className="w-3.5 h-3.5 text-purple-300" />
                    Generate Engagement Tasks 🤖
                  </button>
                </div>

                <div className="space-y-3">
                  <span className="text-[10px] font-bold text-slate-400 uppercase tracking-widest block">
                    Discovered Endpoints & Paths
                  </span>
                  <div className="bg-black/40 border border-slate-800 rounded-xl p-3 max-h-80 overflow-y-auto custom-scrollbar">
                    {selectedSitemapEntry.requests && selectedSitemapEntry.requests.length > 0 ? (
                      <div className="space-y-1.5">
                        {selectedSitemapEntry.requests.map((req: any, rIdx: number) => (
                          <div key={rIdx} className="text-xs font-mono flex items-center gap-2.5 p-1.5 hover:bg-slate-800/20 rounded">
                            <span className={`px-1.5 py-0.5 rounded text-[9px] font-bold ${getMethodBadgeClass(req.method)}`}>
                              {req.method}
                            </span>
                            <span className="text-slate-300 truncate flex-1">{req.path}</span>
                            {getStatusCodeBadge(req.status)}
                          </div>
                        ))}
                      </div>
                    ) : (
                      <div className="text-slate-500 text-xs italic p-4 text-center">
                        Select a domain from the left list to review routes.
                      </div>
                    )}
                  </div>
                </div>
              </div>
            ) : (
              <div className="bg-black/40 border border-slate-800/60 rounded-2xl p-12 text-center text-slate-500 text-xs">
                <Globe className="w-8 h-8 text-slate-600 mx-auto mb-3" />
                Select any domain from the left to view discovered endpoints and launch AI engagement task generation for that target.
              </div>
            )}
          </div>
        </div>
      )}

      {/* ────────────────────────────────────────────────────────── */}
      {/* TAB 3: TACTICAL ENGAGEMENT TASKS (AI METHODOLOGY TRACKER) */}
      {/* ────────────────────────────────────────────────────────── */}
      {tab === 'todos' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
          {/* Left Column: AI Methodology Generator & Quick Add */}
          <div className="xl:col-span-5 space-y-4">
            {/* AI Methodology Task Generator Card */}
            <div className="bg-gradient-to-br from-purple-950/40 via-black/60 to-black/60 border border-purple-500/40 rounded-2xl p-5 shadow-xl space-y-4">
              <div className="flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-purple-400" />
                <h4 className="text-xs font-black text-white uppercase tracking-wider">AI Methodology Checklist Generator</h4>
              </div>
              <p className="text-[11px] text-slate-300 leading-relaxed">
                Generate a structured, battle-tested penetration testing or CTF methodology checklist directly into your active task backlog.
              </p>

              <div className="space-y-3">
                <div>
                  <label className="text-[10px] font-bold text-slate-400 uppercase tracking-widest block mb-1">Target Engagement Type</label>
                  <select
                    className="w-full bg-slate-900 border border-slate-800 text-white px-3 py-2 rounded-xl text-xs font-sans focus:outline-none focus:border-purple-500"
                    value={aiGenTargetType}
                    onChange={e => setAiGenTargetType(e.target.value)}
                  >
                    <option value="web_application">🌐 Web Application (OWASP Top 10)</option>
                    <option value="rest_api">🔌 REST & GraphQL API (API Security)</option>
                    <option value="active_directory">🏰 Active Directory Domain (Kerberoast / AD CS)</option>
                    <option value="cloud_infrastructure">☁️ Cloud Infrastructure (S3 / IAM / SSRF)</option>
                    <option value="ctf_challenge">🚩 CTF Challenge (Box Pawn Methodology)</option>
                  </select>
                </div>

                <div>
                  <label className="text-[10px] font-bold text-slate-400 uppercase tracking-widest block mb-1">Target Host / Domain / Scope</label>
                  <input
                    className="w-full bg-slate-900 border border-slate-800 text-white px-3 py-2 rounded-xl text-xs font-mono focus:outline-none focus:border-purple-500"
                    value={aiGenTargetHost}
                    onChange={e => setAiGenTargetHost(e.target.value)}
                    placeholder="e.g. app.target.corp or 10.10.11.88"
                  />
                </div>

                <button
                  onClick={handleRunAiMethodologyGenerator}
                  disabled={aiGenLoading}
                  className="w-full py-2.5 bg-gradient-to-r from-purple-600 to-indigo-600 hover:from-purple-500 hover:to-indigo-500 text-white rounded-xl text-xs font-bold shadow-md shadow-purple-900/30 flex items-center justify-center gap-2 transition-all disabled:opacity-50"
                >
                  <Sparkles className={`w-4 h-4 ${aiGenLoading ? 'animate-spin' : ''}`} />
                  {aiGenLoading ? 'Generating Methodology...' : 'Generate Engagement Tasks 🤖'}
                </button>

                {aiGenSuccessCount !== null && (
                  <div className="text-[10px] font-mono text-emerald-400 text-center animate-in fade-in">
                    ✓ Successfully created {aiGenSuccessCount} tactical tasks for active engagement!
                  </div>
                )}
              </div>
            </div>

            {/* Quick Add Manual Task */}
            <div className="bg-black/60 border border-slate-800/80 rounded-2xl p-5 space-y-3 shadow-xl">
              <h5 className="text-[10px] font-bold text-cyan-400 uppercase tracking-widest flex items-center gap-1.5">
                <Plus className="w-3.5 h-3.5" />
                Quick Add Task
              </h5>
              <input
                className="w-full bg-slate-900 border border-slate-800 text-white px-3 py-2 rounded-xl text-xs focus:outline-none focus:border-cyan-500"
                value={todoTitle}
                onChange={e => setTodoTitle(e.target.value)}
                placeholder="Task title..."
              />
              <textarea
                className="w-full bg-slate-900 border border-slate-800 text-white px-3 py-2 rounded-xl text-[11px] font-mono h-16 focus:outline-none focus:border-cyan-500"
                value={todoDesc}
                onChange={e => setTodoDesc(e.target.value)}
                placeholder="Description or notes (optional)..."
              />
              <div className="flex gap-2">
                <select
                  className="w-1/2 bg-slate-900 border border-slate-800 text-white px-2.5 py-1.5 rounded-xl text-xs"
                  value={todoPriority}
                  onChange={e => setTodoPriority(e.target.value)}
                >
                  <option value="low">Low Priority</option>
                  <option value="normal">Normal Priority</option>
                  <option value="high">High Priority</option>
                  <option value="critical">Critical Priority</option>
                </select>
                <button
                  onClick={handleCreateTodo}
                  disabled={!todoTitle.trim()}
                  className="flex-1 py-1.5 bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/30 text-cyan-300 font-bold text-xs rounded-xl transition-all disabled:opacity-40"
                >
                  Add Task
                </button>
              </div>
            </div>
          </div>

          {/* Right Column: Task Board & Summary */}
          <div className="xl:col-span-7 space-y-4">
            <div className="bg-black/60 border border-slate-800/80 rounded-2xl overflow-hidden shadow-xl">
              <div className="px-4 py-3.5 border-b border-slate-800/60 bg-slate-900/50 flex flex-wrap justify-between items-center gap-2">
                <div className="flex items-center gap-2">
                  <CheckSquare className="w-4 h-4 text-purple-400" />
                  <span className="text-xs font-black text-white uppercase tracking-wider">
                    Engagement Backlog ({todos.length})
                  </span>
                </div>

                <div className="flex items-center gap-2">
                  <select
                    className="bg-slate-900 border border-slate-800 text-white px-2.5 py-1 rounded-lg text-xs"
                    value={todoFilter}
                    onChange={e => setTodoFilter(e.target.value)}
                  >
                    <option value="">All Statuses</option>
                    <option value="pending">Pending</option>
                    <option value="in_progress">In Progress</option>
                    <option value="done">Completed</option>
                  </select>

                  <select
                    className="bg-slate-900 border border-slate-800 text-white px-2.5 py-1 rounded-lg text-xs"
                    value={todoPriorityFilter}
                    onChange={e => setTodoPriorityFilter(e.target.value)}
                  >
                    <option value="">All Priorities</option>
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="normal">Normal</option>
                    <option value="low">Low</option>
                  </select>

                  <button
                    onClick={loadTodos}
                    className="p-1 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg transition-all"
                  >
                    <RefreshCw className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>

              {/* Task Items List */}
              <div className="divide-y divide-slate-800/40 max-h-[580px] overflow-y-auto custom-scrollbar">
                {todos.length === 0 ? (
                  <div className="p-12 text-center text-slate-500 text-xs italic">
                    No engagement tasks match the current filter.
                    <div className="mt-2 text-slate-400">
                      Use the <span className="text-purple-400 font-semibold">AI Methodology Checklist Generator</span> on the left to initialize your methodology.
                    </div>
                  </div>
                ) : (
                  todos.map((t, idx) => (
                    <div
                      key={t.todo_id || idx}
                      className={`px-4 py-3.5 transition-all hover:bg-slate-800/20 flex items-start gap-3 ${
                        t.status === 'done' ? 'bg-slate-950/40 opacity-70' : ''
                      }`}
                    >
                      <button
                        onClick={() => handleToggleTodoStatus(t)}
                        className={`shrink-0 mt-0.5 transition-colors ${
                          t.status === 'done' ? 'text-emerald-400' : 'text-slate-600 hover:text-slate-300'
                        }`}
                        title={t.status === 'done' ? 'Mark Pending' : 'Mark Done'}
                      >
                        {t.status === 'done' ? <CheckCircle2 className="w-4 h-4" /> : <Square className="w-4 h-4" />}
                      </button>

                      <div className="flex-1 min-w-0">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className={`text-xs font-semibold ${t.status === 'done' ? 'line-through text-slate-500' : 'text-white'}`}>
                            {t.title}
                          </span>
                          <span className={`px-1.5 py-0.5 rounded text-[8px] font-mono font-bold uppercase border ${getPriorityBadge(t.priority)}`}>
                            {t.priority}
                          </span>
                        </div>
                        {t.description && (
                          <p className="text-[11px] text-slate-400 mt-1 whitespace-pre-line leading-relaxed font-sans">
                            {t.description}
                          </p>
                        )}
                      </div>

                      <button
                        onClick={() => handleDeleteTodo(t.todo_id)}
                        className="text-slate-600 hover:text-red-400 p-1 transition-colors"
                        title="Delete Task"
                      >
                        <X className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
