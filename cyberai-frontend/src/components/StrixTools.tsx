import React, { useState, useCallback, useEffect } from 'react';
import { Activity, Send, Repeat, List, Layers, Search, Trash2, Plus, CheckCircle2, RotateCcw, X, Code, Terminal, BookOpen, CheckSquare, Square, AlertCircle } from 'lucide-react';
import {
  strixProxyListRequests, strixProxyViewRequest, strixProxySendRequest,
  strixProxyRepeatRequest, strixProxyClearRequests, strixProxySitemap,
  strixPythonCreateSession, strixPythonExecute, strixPythonCloseSession, strixPythonListSessions,
  strixTodoCreate, strixTodoList, strixTodoUpdate, strixTodoMarkDone, strixTodoMarkPending, strixTodoDelete,
} from '../services/api';

type StrixTab = 'proxy' | 'python' | 'todos';

export default function StrixTools({ backendOnline }: { backendOnline: boolean }) {
  const [tab, setTab] = useState<StrixTab>('proxy');
  const [busy, setBusy] = useState(false);
  const [output, setOutput] = useState('');

  const [requests, setRequests] = useState<any[]>([]);
  const [selectedReq, setSelectedReq] = useState<any>(null);
  const [reqDetail, setReqDetail] = useState<any>(null);
  const [filterStr, setFilterStr] = useState('');

  const [sendMethod, setSendMethod] = useState('GET');
  const [sendUrl, setSendUrl] = useState('');
  const [sendHeaders, setSendHeaders] = useState('{}');
  const [sendBody, setSendBody] = useState('');
  const [sendResult, setSendResult] = useState<any>(null);

  const [repeatReqId, setRepeatReqId] = useState('');
  const [repeatMods, setRepeatMods] = useState('{}');

  const [sitemap, setSitemap] = useState<any[]>([]);

  const [pythonCode, setPythonCode] = useState('');
  const [pythonResult, setPythonResult] = useState<any>(null);
  const [pythonSessions, setPythonSessions] = useState<any>({});

  const [todoTitle, setTodoTitle] = useState('');
  const [todoDesc, setTodoDesc] = useState('');
  const [todoPriority, setTodoPriority] = useState('normal');
  const [todos, setTodos] = useState<any[]>([]);
  const [todoSummary, setTodoSummary] = useState<any>({});
  const [todoFilter, setTodoFilter] = useState('');

  const loadRequests = useCallback(async () => {
    try {
      const res = await strixProxyListRequests(filterStr || undefined);
      if (res?.requests) setRequests(res.requests);
    } catch {}
  }, [filterStr]);

  const loadSitemap = useCallback(async () => {
    try {
      const res = await strixProxySitemap();
      if (res?.entries) setSitemap(res.entries);
    } catch {}
  }, []);

  const loadTodos = useCallback(async () => {
    try {
      const res = await strixTodoList(todoFilter || undefined);
      if (res?.todos) setTodos(res.todos);
      if (res?.summary) setTodoSummary(res.summary);
    } catch {}
  }, [todoFilter]);

  useEffect(() => { if (tab === 'proxy') { loadRequests(); loadSitemap(); } }, [tab, loadRequests, loadSitemap]);
  useEffect(() => { if (tab === 'todos') loadTodos(); }, [tab, loadTodos]);

  const doViewRequest = useCallback(async (reqId: string, part = 'request') => {
    setSelectedReq(reqId);
    try {
      const res = await strixProxyViewRequest(reqId, part);
      setReqDetail(res);
    } catch (e: any) { setOutput(`[!] ${e.message}`); }
  }, []);

  const doSendRequest = useCallback(async () => {
    if (!sendUrl) return;
    setBusy(true);
    try {
      let headers = {};
      try { headers = JSON.parse(sendHeaders); } catch {}
      const res = await strixProxySendRequest(sendMethod, sendUrl, headers, sendBody);
      setSendResult(res);
      setOutput(`[+] ${sendMethod} ${sendUrl} → ${res.status_code || 'error'}`);
      loadRequests();
    } catch (e: any) { setOutput(`[!] ${e.message}`); }
    setBusy(false);
  }, [sendMethod, sendUrl, sendHeaders, sendBody, loadRequests]);

  const doRepeatRequest = useCallback(async () => {
    if (!repeatReqId) return;
    setBusy(true);
    try {
      let mods = {};
      try { mods = JSON.parse(repeatMods); } catch {}
      const res = await strixProxyRepeatRequest(repeatReqId, mods);
      setSendResult(res);
      setOutput(`[+] Repeated ${repeatReqId} → ${res.status_code || 'error'}`);
      loadRequests();
    } catch (e: any) { setOutput(`[!] ${e.message}`); }
    setBusy(false);
  }, [repeatReqId, repeatMods, loadRequests]);

  const doClearProxy = useCallback(async () => {
    try {
      await strixProxyClearRequests();
      setRequests([]);
      setSitemap([]);
      setSelectedReq(null);
      setReqDetail(null);
      setOutput('[+] Proxy cleared');
    } catch (e: any) { setOutput(`[!] ${e.message}`); }
  }, []);

  const doPythonExecute = useCallback(async () => {
    if (!pythonCode) return;
    setBusy(true);
    try {
      const res = await strixPythonExecute(pythonCode);
      setPythonResult(res);
      if (res?.session_id) {
        const sessions = await strixPythonListSessions();
        if (sessions?.sessions) setPythonSessions(sessions.sessions);
      }
      setOutput(`[+] Python: ${res?.message || 'executed'}`);
    } catch (e: any) { setOutput(`[!] ${e.message}`); }
    setBusy(false);
  }, [pythonCode]);

  const doPythonCreateSession = useCallback(async () => {
    try {
      const res = await strixPythonCreateSession();
      setOutput(`[+] Session: ${res?.session_id || 'created'}`);
      const sessions = await strixPythonListSessions();
      if (sessions?.sessions) setPythonSessions(sessions.sessions);
    } catch (e: any) { setOutput(`[!] ${e.message}`); }
  }, []);

  const doPythonCloseSession = useCallback(async () => {
    try {
      await strixPythonCloseSession();
      setOutput('[+] Session closed');
      const sessions = await strixPythonListSessions();
      if (sessions?.sessions) setPythonSessions(sessions.sessions);
    } catch (e: any) { setOutput(`[!] ${e.message}`); }
  }, []);

  const doTodoCreate = useCallback(async () => {
    if (!todoTitle) return;
    try {
      const res = await strixTodoCreate(todoTitle, todoDesc, todoPriority);
      setOutput(`[+] Todo created: ${res?.todo_id}`);
      setTodoTitle('');
      setTodoDesc('');
      loadTodos();
    } catch (e: any) { setOutput(`[!] ${e.message}`); }
  }, [todoTitle, todoDesc, todoPriority, loadTodos]);

  const doTodoUpdate = useCallback(async (todoId: string, title: string, status?: string) => {
    try {
      if (status === 'done') await strixTodoMarkDone(todoId);
      else if (status === 'pending') await strixTodoMarkPending(todoId);
      else await strixTodoUpdate(todoId, title);
      loadTodos();
    } catch (e: any) { setOutput(`[!] ${e.message}`); }
  }, [loadTodos]);

  const doTodoDelete = useCallback(async (todoId: string) => {
    try {
      await strixTodoDelete(todoId);
      loadTodos();
    } catch (e: any) { setOutput(`[!] ${e.message}`); }
  }, [loadTodos]);

  const PROXY_STATUS_COLORS: Record<string, string> = {
    '2': 'text-emerald-400',
    '3': 'text-cyan-400',
    '4': 'text-amber-400',
    '5': 'text-red-400',
  };

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      <div className="flex justify-between items-center mb-6">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">Strix Tools</h2>
          <div className="flex items-center gap-2 text-xs text-text-dim">
            <Activity className="w-3 h-3 text-cyan-400" />
            HTTP Proxy, Python REPL & Task Management
          </div>
        </div>
      </div>

      <div className="flex gap-2 mb-4 flex-wrap">
        {([
          { id: 'proxy' as StrixTab, label: 'HTTP Proxy', icon: <Layers className="w-3 h-3" /> },
          { id: 'python' as StrixTab, label: 'Python REPL', icon: <Code className="w-3 h-3" /> },
          { id: 'todos' as StrixTab, label: 'Task Manager', icon: <CheckSquare className="w-3 h-3" /> },
        ]).map(t => (
          <button key={t.id} onClick={() => setTab(t.id)} className={`flex items-center gap-1.5 px-3 py-2 rounded-lg text-[10px] font-bold transition-all ${tab === t.id ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/30' : 'text-slate-500 hover:text-white'}`}>
            {t.icon} {t.label}
          </button>
        ))}
      </div>

      {tab === 'proxy' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
          <div className="xl:col-span-7 space-y-4">
            <div className="bg-black/60 border border-slate-800/80 rounded-2xl overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-800/50 bg-slate-900/40 flex justify-between items-center">
                <span className="text-[10px] font-black text-white uppercase tracking-widest flex items-center gap-2"><List className="w-3 h-3 text-cyan-400" /> Captured Requests ({requests.length})</span>
                <div className="flex items-center gap-2">
                  <input className="bg-ink/50 border border-slate-800 text-white px-2 py-1 rounded-lg text-[9px] w-28 font-mono" value={filterStr} onChange={e => setFilterStr(e.target.value)} placeholder="Filter..." />
                  <button onClick={loadRequests} className="text-[9px] px-2 py-1 bg-slate-800/60 rounded-lg text-slate-400"><Search className="w-2.5 h-2.5" /></button>
                  <button onClick={doClearProxy} className="text-[9px] px-2 py-1 bg-red-500/20 rounded-lg text-red-400"><Trash2 className="w-2.5 h-2.5" /></button>
                </div>
              </div>
              <div className="divide-y divide-slate-800/50 max-h-80 overflow-y-auto custom-scrollbar">
                {requests.length === 0 && <div className="p-8 text-center text-slate-600 text-xs italic">No requests captured. Send one below.</div>}
                {requests.map((r, i) => (
                  <div key={r.id || i} onClick={() => doViewRequest(r.id)} className={`px-4 py-2.5 cursor-pointer transition-all hover:bg-slate-800/20 text-[10px] flex items-center gap-3 ${selectedReq === r.id ? 'bg-cyan-900/10 border-l-2 border-cyan-400' : ''}`}>
                    <span className={`font-mono font-bold w-12 ${r.method === 'GET' ? 'text-emerald-400' : r.method === 'POST' ? 'text-amber-400' : r.method === 'DELETE' ? 'text-red-400' : 'text-cyan-400'}`}>{r.method}</span>
                    <span className="text-slate-400 w-4">{r.status_code ? <span className={PROXY_STATUS_COLORS[String(r.status_code)[0]] || 'text-slate-400'}>{r.status_code}</span> : '…'}</span>
                    <span className="text-slate-200 truncate flex-1">{r.url?.substring(0, 100)}</span>
                    <span className="text-slate-600 text-[8px]">{r.timestamp?.substring(11, 19)}</span>
                  </div>
                ))}
              </div>
            </div>

            {reqDetail && (
              <div className="bg-black/60 border border-slate-800/80 rounded-2xl p-4">
                <div className="flex justify-between items-center mb-3">
                  <span className="text-[10px] font-bold text-cyan-400 uppercase tracking-widest">Request Detail</span>
                  <div className="flex gap-1">
                    <button onClick={() => doViewRequest(selectedReq, 'request')} className={`px-2 py-1 text-[8px] rounded ${reqDetail?.method ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-600'}`}>Request</button>
                    <button onClick={() => doViewRequest(selectedReq, 'response')} className={`px-2 py-1 text-[8px] rounded ${!reqDetail?.method ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-600'}`}>Response</button>
                    <button onClick={() => { setRepeatReqId(selectedReq || ''); }} className="px-2 py-1 text-[8px] bg-amber-500/20 rounded text-amber-400"><Repeat className="w-2.5 h-2.5 inline mr-1" />Repeat</button>
                  </div>
                </div>
                <pre className="text-[9px] font-mono text-emerald-300 bg-black/40 p-3 rounded-xl max-h-60 overflow-y-auto whitespace-pre-wrap break-all">{JSON.stringify(reqDetail, null, 2)}</pre>
              </div>
            )}
          </div>

          <div className="xl:col-span-5 space-y-4">
            <div className="bg-black/60 border border-slate-800/80 rounded-2xl p-4">
              <h5 className="text-[10px] font-bold text-amber-400 uppercase tracking-widest mb-3 flex items-center gap-2"><Send className="w-3 h-3" /> Send Request</h5>
              <div className="space-y-2">
                <div className="flex gap-2">
                  <select className="bg-ink/50 border border-slate-800 text-white px-2 py-2 rounded-xl text-[10px] w-20" value={sendMethod} onChange={e => setSendMethod(e.target.value)}>
                    {['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS'].map(m => <option key={m} value={m}>{m}</option>)}
                  </select>
                  <input className="flex-1 bg-ink/50 border border-slate-800 text-white px-3 py-2 rounded-xl text-xs font-mono" value={sendUrl} onChange={e => setSendUrl(e.target.value)} placeholder="https://example.com/api" />
                </div>
                <input className="w-full bg-ink/50 border border-slate-800 text-white px-3 py-2 rounded-xl text-[9px] font-mono" value={sendHeaders} onChange={e => setSendHeaders(e.target.value)} placeholder='{"Content-Type": "application/json"}' />
                <textarea className="w-full bg-ink/50 border border-slate-800 text-white px-3 py-2 rounded-xl text-[9px] font-mono h-16" value={sendBody} onChange={e => setSendBody(e.target.value)} placeholder="Request body..." />
                <button onClick={doSendRequest} disabled={busy || !sendUrl} className="w-full py-2 bg-amber-500/20 border border-amber-500/30 rounded-xl text-[10px] font-bold text-amber-300"><Send className="w-3 h-3 inline mr-1" /> Send</button>
              </div>
            </div>

            <div className="bg-black/60 border border-slate-800/80 rounded-2xl p-4">
              <h5 className="text-[10px] font-bold text-purple-400 uppercase tracking-widest mb-3 flex items-center gap-2"><Repeat className="w-3 h-3" /> Repeat / Modify</h5>
              <div className="space-y-2">
                <input className="w-full bg-ink/50 border border-slate-800 text-white px-3 py-2 rounded-xl text-xs font-mono" value={repeatReqId} onChange={e => setRepeatReqId(e.target.value)} placeholder="Request ID to repeat" />
                <textarea className="w-full bg-ink/50 border border-slate-800 text-white px-3 py-2 rounded-xl text-[9px] font-mono h-16" value={repeatMods} onChange={e => setRepeatMods(e.target.value)} placeholder='{"headers": {"X-Custom": "value"}, "body": "modified"}' />
                <button onClick={doRepeatRequest} disabled={busy || !repeatReqId} className="w-full py-2 bg-purple-500/20 border border-purple-500/30 rounded-xl text-[10px] font-bold text-purple-300"><Repeat className="w-3 h-3 inline mr-1" /> Repeat</button>
              </div>
            </div>

            {sendResult && (
              <div className="bg-black/60 border border-slate-800/80 rounded-2xl p-4">
                <h5 className="text-[10px] font-bold text-emerald-400 uppercase tracking-widest mb-2">Result</h5>
                <pre className="text-[9px] font-mono text-slate-300 bg-black/40 p-2 rounded-xl max-h-40 overflow-y-auto">{JSON.stringify(sendResult, null, 2)}</pre>
              </div>
            )}
          </div>
        </div>
      )}

      {tab === 'python' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
          <div className="xl:col-span-8 space-y-4">
            <div className="bg-black/60 border border-slate-800/80 rounded-2xl p-5">
              <h5 className="text-[10px] font-bold text-emerald-400 uppercase tracking-widest mb-4 flex items-center gap-2"><Code className="w-3 h-3" /> Python REPL</h5>
              <textarea className="w-full bg-ink/50 border border-slate-800 text-white p-4 rounded-xl font-mono text-xs h-40" value={pythonCode} onChange={e => setPythonCode(e.target.value)} placeholder="# Write Python code here\nimport os\nprint('Hello from Strix!')" />
              <div className="flex gap-2 mt-3">
                <button onClick={doPythonExecute} disabled={busy || !pythonCode} className="flex-1 py-3 bg-emerald-500/20 border border-emerald-500/30 rounded-xl text-xs font-bold text-emerald-300"><Terminal className="w-3 h-3 inline mr-1" /> Execute</button>
                <button onClick={doPythonCreateSession} className="px-4 py-3 bg-cyan-500/20 border border-cyan-500/30 rounded-xl text-xs font-bold text-cyan-300">New Session</button>
                <button onClick={doPythonCloseSession} className="px-4 py-3 bg-red-500/20 border border-red-500/30 rounded-xl text-xs font-bold text-red-300">Close</button>
              </div>
            </div>
            {pythonResult && (
              <div className="bg-black/60 border border-slate-800/80 rounded-2xl p-4">
                <h5 className="text-[10px] font-bold text-amber-400 uppercase tracking-widest mb-2">Output</h5>
                <div className="space-y-1">
                  {pythonResult.stdout && <pre className="bg-black/40 p-3 rounded-xl text-[10px] font-mono text-emerald-300 whitespace-pre-wrap">{pythonResult.stdout}</pre>}
                  {pythonResult.stderr && <pre className="bg-black/40 p-3 rounded-xl text-[10px] font-mono text-red-400 whitespace-pre-wrap">{pythonResult.stderr}</pre>}
                  {pythonResult.error && <div className="text-[10px] text-red-400"><AlertCircle className="w-3 h-3 inline mr-1" />{pythonResult.error}</div>}
                  {!pythonResult.stdout && !pythonResult.stderr && !pythonResult.error && <div className="text-[10px] text-slate-500 italic">(no output)</div>}
                </div>
              </div>
            )}
          </div>
          <div className="xl:col-span-4">
            <div className="bg-black/60 border border-slate-800/80 rounded-2xl p-4">
              <h5 className="text-[10px] font-bold text-cyan-400 uppercase tracking-widest mb-3 flex items-center gap-2"><BookOpen className="w-3 h-3" /> Active Sessions</h5>
              {Object.keys(pythonSessions).length === 0 ? (
                <div className="text-slate-600 text-xs italic">No active sessions</div>
              ) : (
                <div className="space-y-2">
                  {Object.entries(pythonSessions).map(([sid, info]: [string, any]) => (
                    <div key={sid} className="p-2 bg-slate-800/40 rounded-lg text-[10px]">
                      <span className="text-white font-mono">{sid}</span>
                      <span className={`ml-2 ${info.is_running ? 'text-emerald-400' : 'text-slate-500'}`}>{info.is_running ? '● running' : '○ idle'}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {tab === 'todos' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
          <div className="xl:col-span-4 space-y-4">
            <div className="bg-black/60 border border-slate-800/80 rounded-2xl p-5">
              <h5 className="text-[10px] font-bold text-pink-400 uppercase tracking-widest mb-4 flex items-center gap-2"><Plus className="w-3 h-3" /> New Task</h5>
              <div className="space-y-3">
                <input className="w-full bg-ink/50 border border-slate-800 text-white px-3 py-2.5 rounded-xl text-xs" value={todoTitle} onChange={e => setTodoTitle(e.target.value)} placeholder="Task title..." />
                <textarea className="w-full bg-ink/50 border border-slate-800 text-white px-3 py-2.5 rounded-xl text-[10px] font-mono h-20" value={todoDesc} onChange={e => setTodoDesc(e.target.value)} placeholder="Description (optional)" />
                <select className="w-full bg-ink/50 border border-slate-800 text-white px-3 py-2.5 rounded-xl text-xs" value={todoPriority} onChange={e => setTodoPriority(e.target.value)}>
                  <option value="low">Low</option>
                  <option value="normal">Normal</option>
                  <option value="high">High</option>
                  <option value="critical">Critical</option>
                </select>
                <button onClick={doTodoCreate} disabled={!todoTitle} className="w-full py-2.5 bg-pink-500/20 border border-pink-500/30 rounded-xl text-xs font-bold text-pink-300"><Plus className="w-3 h-3 inline mr-1" /> Create Task</button>
              </div>
            </div>

            {todoSummary && Object.keys(todoSummary).length > 0 && (
              <div className="bg-black/60 border border-slate-800/80 rounded-2xl p-4">
                <h5 className="text-[10px] font-bold text-slate-300 uppercase tracking-widest mb-2">Summary</h5>
                <div className="grid grid-cols-3 gap-2 text-[9px]">
                  <div className="p-2 bg-slate-800/40 rounded-lg text-center"><span className="text-amber-400 block text-xs font-bold">{todoSummary.pending || 0}</span>Pending</div>
                  <div className="p-2 bg-slate-800/40 rounded-lg text-center"><span className="text-cyan-400 block text-xs font-bold">{todoSummary.in_progress || 0}</span>In Progress</div>
                  <div className="p-2 bg-slate-800/40 rounded-lg text-center"><span className="text-emerald-400 block text-xs font-bold">{todoSummary.done || 0}</span>Done</div>
                </div>
              </div>
            )}
          </div>

          <div className="xl:col-span-8">
            <div className="bg-black/60 border border-slate-800/80 rounded-2xl overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-800/50 bg-slate-900/40 flex justify-between items-center">
                <span className="text-[10px] font-black text-white uppercase tracking-widest flex items-center gap-2"><CheckSquare className="w-3 h-3 text-pink-400" /> Tasks ({todos.length})</span>
                <select className="bg-ink/50 border border-slate-800 text-white px-2 py-1 rounded-lg text-[9px]" value={todoFilter} onChange={e => setTodoFilter(e.target.value)}>
                  <option value="">All</option>
                  <option value="pending">Pending</option>
                  <option value="in_progress">In Progress</option>
                  <option value="done">Done</option>
                </select>
              </div>
              <div className="divide-y divide-slate-800/50 max-h-96 overflow-y-auto custom-scrollbar">
                {todos.length === 0 && <div className="p-8 text-center text-slate-600 text-xs italic">No tasks yet</div>}
                {todos.map((t, i) => (
                  <div key={t.todo_id || i} className="px-4 py-3 transition-all hover:bg-slate-800/20">
                    <div className="flex items-center gap-3">
                      <button onClick={() => doTodoUpdate(t.todo_id, t.title, t.status === 'done' ? 'pending' : 'done')} className={`shrink-0 ${t.status === 'done' ? 'text-emerald-400' : 'text-slate-600 hover:text-slate-400'}`}>
                        {t.status === 'done' ? <CheckCircle2 className="w-4 h-4" /> : <Square className="w-4 h-4" />}
                      </button>
                      <div className="flex-1 min-w-0">
                        <span className={`text-xs ${t.status === 'done' ? 'line-through text-slate-500' : 'text-white'}`}>{t.title}</span>
                        {t.description && <div className="text-[9px] text-slate-500 truncate">{t.description}</div>}
                      </div>
                      <span className={`px-1.5 py-0.5 rounded text-[8px] font-bold ${
                        t.priority === 'critical' ? 'bg-red-500/20 text-red-400' :
                        t.priority === 'high' ? 'bg-orange-500/20 text-orange-400' :
                        t.priority === 'normal' ? 'bg-cyan-500/20 text-cyan-400' :
                        'bg-slate-500/20 text-slate-400'
                      }`}>{t.priority}</span>
                      <button onClick={() => doTodoDelete(t.todo_id)} className="text-slate-600 hover:text-red-400 transition-all"><X className="w-3 h-3" /></button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {output && (
        <div className="bg-black/40 border border-slate-800/50 p-3 rounded-xl max-h-24 overflow-y-auto">
          <pre className="text-[10px] text-slate-400"><code>{output}</code></pre>
        </div>
      )}
    </div>
  );
}
