import React, { useState, useCallback, useEffect } from 'react';
import { Users, Plus, List, Search, Trash2, Edit3, ChevronRight, ChevronDown, Share2, BarChart3, Filter } from 'lucide-react';
import { collabShareFinding, collabGetFindings, collabGetFinding, collabUpdateFinding, collabDeleteFinding, collabStats } from '../services/api';

export default function Collaboration({ backendOnline }: { backendOnline: boolean }) {
  const [findings, setFindings] = useState<any[]>([]);
  const [stats, setStats] = useState<any>(null);
  const [activeView, setActiveView] = useState<'list' | 'share' | 'stats'>('list');
  const [busy, setBusy] = useState(false);
  const [output, setOutput] = useState('');
  const [expandedFinding, setExpandedFinding] = useState<string | null>(null);

  // filters
  const [filterTag, setFilterTag] = useState('');
  const [filterSeverity, setFilterSeverity] = useState('');
  const [filterSource, setFilterSource] = useState('');

  // share form
  const [shareTitle, setShareTitle] = useState('');
  const [shareContent, setShareContent] = useState('');
  const [shareSource, setShareSource] = useState('manual');
  const [shareTags, setShareTags] = useState('');
  const [shareSeverity, setShareSeverity] = useState('info');

  // edit form
  const [editId, setEditId] = useState('');
  const [editTitle, setEditTitle] = useState('');
  const [editContent, setEditContent] = useState('');
  const [editSeverity, setEditSeverity] = useState('');

  useEffect(() => {
    loadFindings();
    loadStats();
  }, []);

  const loadFindings = useCallback(async () => {
    try {
      const res = await collabGetFindings(filterTag, filterSeverity, filterSource);
      if (res?.findings) setFindings(res.findings);
    } catch {}
  }, [filterTag, filterSeverity, filterSource]);

  const loadStats = async () => {
    try {
      const res = await collabStats();
      if (res?.stats) setStats(res.stats);
    } catch {}
  };

  const doShare = useCallback(async () => {
    if (!shareTitle || !shareContent) return;
    setBusy(true);
    try {
      const res = await collabShareFinding(shareTitle, shareContent, shareSource, shareTags, shareSeverity);
      setOutput(`[+] Finding shared: ${shareTitle}`);
      setShareTitle(''); setShareContent(''); setShareTags('');
      await loadFindings();
      await loadStats();
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [shareTitle, shareContent, shareSource, shareTags, shareSeverity, loadFindings]);

  const doDelete = useCallback(async (id: string) => {
    try {
      await collabDeleteFinding(id);
      await loadFindings();
      await loadStats();
    } catch {}
  }, [loadFindings]);

  const doUpdate = useCallback(async () => {
    if (!editId) return;
    setBusy(true);
    try {
      await collabUpdateFinding(editId, editTitle, editContent, editSeverity);
      setOutput(`[+] Finding ${editId} updated.`);
      setEditId(''); setEditTitle(''); setEditContent(''); setEditSeverity('');
      await loadFindings();
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [editId, editTitle, editContent, editSeverity, loadFindings]);

  const startEdit = (f: any) => {
    setEditId(f.id);
    setEditTitle(f.title || '');
    setEditContent(f.content || '');
    setEditSeverity(f.severity || '');
    setActiveView('share');
  };

  const severityColor = (s: string) => {
    switch (s) {
      case 'critical': return 'text-red-400 bg-red-400/10 border-red-400/30';
      case 'high': return 'text-orange-400 bg-orange-400/10 border-orange-400/30';
      case 'medium': return 'text-yellow-400 bg-yellow-400/10 border-yellow-400/30';
      case 'low': return 'text-blue-400 bg-blue-400/10 border-blue-400/30';
      default: return 'text-slate-400 bg-slate-400/10 border-slate-400/30';
    }
  };

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      <div className="flex justify-between items-center mb-6">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">Multi-Agent Collaboration</h2>
          <div className="flex items-center gap-2 text-xs text-text-dim">
            <Users className="w-3 h-3 text-green-400" />
            Cross-Agent Finding Sharing & Persistence
          </div>
        </div>
        <div className="flex gap-2">
          {[
            { id: 'list', label: 'Findings', icon: <List className="w-3 h-3" /> },
            { id: 'share', label: 'Share / Edit', icon: <Share2 className="w-3 h-3" /> },
            { id: 'stats', label: 'Stats', icon: <BarChart3 className="w-3 h-3" /> },
          ].map(v => (
            <button key={v.id} onClick={() => setActiveView(v.id as any)}
              className={`px-4 py-1.5 rounded-lg text-[10px] font-black uppercase tracking-widest transition-all flex items-center gap-1 ${activeView === v.id ? 'bg-green-400/20 text-white border border-green-400/40' : 'bg-slate-900 text-slate-500 border border-slate-800'}`}>
              {v.icon} {v.label}
            </button>
          ))}
        </div>
      </div>

      {activeView === 'list' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
          <div className="xl:col-span-3 space-y-4">
            <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-5 rounded-2xl shadow-xl">
              <h4 className="text-[10px] font-black text-white uppercase tracking-[0.2em] mb-4 flex items-center gap-2">
                <Filter className="w-3.5 h-3.5 text-green-400" /> Filters
              </h4>
              <div className="space-y-3">
                <input className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono"
                  placeholder="Tag" value={filterTag} onChange={e => setFilterTag(e.target.value)} />
                <select className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs"
                  value={filterSeverity} onChange={e => setFilterSeverity(e.target.value)}>
                  <option value="">All Severities</option>
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                  <option value="info">Info</option>
                </select>
                <input className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono"
                  placeholder="Source" value={filterSource} onChange={e => setFilterSource(e.target.value)} />
                <button onClick={loadFindings} className="w-full py-2.5 bg-green-500/20 border border-green-500/30 rounded-xl text-[10px] font-bold text-green-300 uppercase tracking-widest">
                  Apply Filters
                </button>
              </div>
            </div>
          </div>

          <div className="xl:col-span-9">
            <div className="bg-black/60 border border-slate-800/80 rounded-2xl min-h-[400px] flex flex-col shadow-2xl overflow-hidden">
              <div className="p-4 border-b border-slate-800/50 bg-slate-900/40">
                <span className="text-[10px] font-black text-white uppercase tracking-widest">Findings ({findings.length})</span>
              </div>
              <div className="flex-1 p-4 overflow-y-auto custom-scrollbar">
                {findings.length === 0 ? (
                  <div className="flex flex-col items-center justify-center h-64 opacity-30 italic space-y-4">
                    <List className="w-12 h-12" />
                    <p className="tracking-[0.2em] uppercase font-black text-xs">No shared findings</p>
                  </div>
                ) : (
                  <div className="space-y-2">
                    {findings.map((f, i) => (
                      <div key={f.id || i} className="border border-slate-800/50 rounded-xl overflow-hidden">
                        <div onClick={() => setExpandedFinding(expandedFinding === f.id ? null : f.id)}
                          className="flex items-center gap-2 px-4 py-2.5 bg-slate-800/30 hover:bg-slate-800/50 cursor-pointer">
                          {expandedFinding === f.id ? <ChevronDown className="w-3 h-3 text-nexus-blue" /> : <ChevronRight className="w-3 h-3 text-slate-600" />}
                          <span className={`px-1.5 py-0.5 rounded text-[8px] font-bold border ${severityColor(f.severity)}`}>{f.severity || 'info'}</span>
                          <span className="text-[10px] font-bold text-white truncate">{f.title}</span>
                          <span className="text-[8px] text-slate-600 ml-auto">{f.source} {f.tags?.length ? `[${f.tags.join(', ')}]` : ''}</span>
                        </div>
                        {expandedFinding === f.id && (
                          <div className="p-3 space-y-2 text-[10px]">
                            <div className="text-slate-400">{f.content}</div>
                            <div className="flex gap-2 mt-2">
                              <button onClick={() => startEdit(f)} className="text-nexus-blue hover:underline flex items-center gap-1"><Edit3 className="w-3 h-3" /> Edit</button>
                              <button onClick={() => doDelete(f.id)} className="text-red-400 hover:underline flex items-center gap-1"><Trash2 className="w-3 h-3" /> Delete</button>
                            </div>
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {activeView === 'share' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
          <div className="xl:col-span-4 space-y-4">
            <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-5 rounded-2xl shadow-xl">
              <h4 className="text-[10px] font-black text-white uppercase tracking-[0.2em] mb-4 flex items-center gap-2">
                {editId ? <Edit3 className="w-3.5 h-3.5 text-cyan-400" /> : <Plus className="w-3.5 h-3.5 text-green-400" />}
                {editId ? 'Edit Finding' : 'Share Finding'}
              </h4>
              <div className="space-y-3">
                <input className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono"
                  placeholder="Title" value={editId ? editTitle : shareTitle}
                  onChange={e => editId ? setEditTitle(e.target.value) : setShareTitle(e.target.value)} />
                <textarea className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono h-24 resize-none"
                  placeholder="Content" value={editId ? editContent : shareContent}
                  onChange={e => editId ? setEditContent(e.target.value) : setShareContent(e.target.value)} />
                {!editId && (
                  <>
                    <input className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono"
                      placeholder="Source" value={shareSource} onChange={e => setShareSource(e.target.value)} />
                    <input className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono"
                      placeholder="Tags (comma-separated)" value={shareTags} onChange={e => setShareTags(e.target.value)} />
                    <select className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs"
                      value={shareSeverity} onChange={e => setShareSeverity(e.target.value)}>
                      <option value="info">Info</option>
                      <option value="low">Low</option>
                      <option value="medium">Medium</option>
                      <option value="high">High</option>
                      <option value="critical">Critical</option>
                    </select>
                  </>
                )}
                {editId && (
                  <select className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs"
                    value={editSeverity} onChange={e => setEditSeverity(e.target.value)}>
                    <option value="">Keep current</option>
                    <option value="info">Info</option>
                    <option value="low">Low</option>
                    <option value="medium">Medium</option>
                    <option value="high">High</option>
                    <option value="critical">Critical</option>
                  </select>
                )}
                <button onClick={editId ? doUpdate : doShare}
                  disabled={busy || !backendOnline}
                  className="w-full py-3 bg-green-500/20 border border-green-500/30 rounded-xl text-[10px] font-bold text-green-300 uppercase tracking-widest">
                  {editId ? 'Update Finding' : 'Share Finding'}
                </button>
                {editId && (
                  <button onClick={() => { setEditId(''); setEditTitle(''); setEditContent(''); setEditSeverity(''); }}
                    className="w-full py-2 bg-slate-800 rounded-xl text-[10px] text-slate-400">Cancel Edit</button>
                )}
              </div>
            </div>
          </div>

          <div className="xl:col-span-8">
            <div className="bg-black/60 border border-slate-800/80 rounded-2xl min-h-[400px] flex-1 flex flex-col shadow-2xl overflow-hidden">
              <div className="p-4 border-b border-slate-800/50 bg-slate-900/40">
                <span className="text-[10px] font-black text-white uppercase tracking-widest">Preview</span>
              </div>
              <div className="flex-1 p-4 font-mono text-[11px] text-slate-300 overflow-y-auto custom-scrollbar">
                <pre className="whitespace-pre-wrap">{editId ? `Editing: ${editTitle || '(no title)'}` : `Sharing: ${shareTitle || '(no title)'}`}</pre>
              </div>
            </div>
          </div>
        </div>
      )}

      {activeView === 'stats' && (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-6 rounded-2xl">
            <h4 className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-4">Severity Breakdown</h4>
            <div className="space-y-3">
              {['critical', 'high', 'medium', 'low', 'info'].map(s => (
                <div key={s} className="flex items-center justify-between">
                  <span className={`text-[10px] font-bold uppercase ${severityColor(s).split(' ')[0]}`}>{s}</span>
                  <span className="text-[12px] font-bold text-white">{stats?.severity?.[s] || 0}</span>
                </div>
              ))}
              <div className="pt-2 border-t border-slate-700/50 flex justify-between">
                <span className="text-[10px] font-bold text-white uppercase">Total</span>
                <span className="text-[12px] font-bold text-white">{stats?.total || findings.length || 0}</span>
              </div>
            </div>
          </div>

          <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-6 rounded-2xl">
            <h4 className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-4">Source Breakdown</h4>
            <div className="space-y-3">
              {stats?.sources ? Object.entries(stats.sources).map(([src, count]: [string, any]) => (
                <div key={src} className="flex items-center justify-between">
                  <span className="text-[10px] text-slate-300">{src}</span>
                  <span className="text-[12px] font-bold text-white">{count}</span>
                </div>
              )) : <div className="text-[10px] text-slate-500 italic">No data</div>}
            </div>
          </div>

          <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-6 rounded-2xl">
            <h4 className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-4">Activity</h4>
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-[10px] text-slate-300">Last Updated</span>
                <span className="text-[10px] text-slate-400">{stats?.updated ? new Date(stats.updated).toLocaleString() : 'N/A'}</span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-[10px] text-slate-300">Total Findings</span>
                <span className="text-[12px] font-bold text-white">{stats?.total || findings.length || 0}</span>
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
