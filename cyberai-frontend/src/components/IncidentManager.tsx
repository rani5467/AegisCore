import React, { useState, useEffect } from 'react';
import { Activity, Shield, Plus, ChevronRight, Clock, User, MessageSquare, Link, X, Radio } from 'lucide-react';

interface IncidentManagerProps {
  call?: (url: string, method?: string, body?: any) => Promise<any>;
  onAsk?: (msg: string) => void;
}

const STATUS_FLOW = ['open', 'investigating', 'contained', 'eradicated', 'recovered', 'closed'];
const STATUS_COLORS = {
  open: 'text-alert-red bg-alert-red/10 border-alert-red/30',
  investigating: 'text-yellow-400 bg-yellow-500/10 border-yellow-500/30',
  contained: 'text-orange-400 bg-orange-500/10 border-orange-500/30',
  eradicated: 'text-nexus-blue bg-nexus-blue/10 border-nexus-blue/30',
  recovered: 'text-cyber-lime bg-cyber-lime/10 border-cyber-lime/30',
  closed: 'text-slate-500 bg-slate-900/50 border-slate-700/50',
};

export default function IncidentManager({ call, onAsk }: IncidentManagerProps) {
  const [incidents, setIncidents] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [selectedIncident, setSelectedIncident] = useState(null);
  const [showCreate, setShowCreate] = useState(false);
  const [createForm, setCreateForm] = useState({ title: '', description: '', severity: 'medium', alertIds: [] });
  const [noteText, setNoteText] = useState('');
  const [statusFilter, setStatusFilter] = useState('');

  useEffect(() => {
    fetchAll();
  }, []);

  const fetchAll = async () => {
    setLoading(true);
    try {
      const [incRes, alertRes] = await Promise.all([
        call('/api/v1/soc/incidents', 'GET'),
        call('/api/v1/soc/alerts', 'GET'),
      ]);
      if (incRes?.incidents) setIncidents(incRes.incidents);
      if (alertRes?.alerts) setAlerts(alertRes.alerts);
    } catch {}
    setLoading(false);
  };

  const createIncident = async () => {
    if (!createForm.title.trim()) return;
    try {
      const res = await call('/api/v1/soc/incidents', 'POST', createForm);
      if (res) {
        setShowCreate(false);
        setCreateForm({ title: '', description: '', severity: 'medium', alertIds: [] });
        fetchAll();
      }
    } catch (e) { alert('Failed to create incident'); }
  };

  const updateStatus = async (incidentId, status) => {
    try {
      await call(`/api/v1/soc/incidents/${incidentId}/status`, 'PUT', { status });
      fetchAll();
    } catch {}
  };

  const addNote = async () => {
    if (!noteText.trim() || !selectedIncident) return;
    try {
      await call(`/api/v1/soc/incidents/${selectedIncident.id}/notes`, 'POST', {
        author: 'analyst', text: noteText,
      });
      setNoteText('');
      const res = await call(`/api/v1/soc/incidents/${selectedIncident.id}`, 'GET');
      if (res) setSelectedIncident(res);
    } catch {}
  };

  const linkAlerts = async (incidentId, alertIds) => {
    try {
      await call(`/api/v1/soc/incidents/${incidentId}/link-alerts`, 'POST', { alert_ids: alertIds });
      fetchAll();
      const res = await call(`/api/v1/soc/incidents/${incidentId}`, 'GET');
      if (res) setSelectedIncident(res);
    } catch {}
  };

  const filteredIncidents = statusFilter
    ? incidents.filter((i) => i.status === statusFilter)
    : incidents;

  const unassignedAlerts = alerts.filter((a) => a.status === 'new');

  if (loading && incidents.length === 0) {
    return <div className="flex items-center justify-center h-64"><Activity className="w-8 h-8 text-nexus-blue animate-pulse" /></div>;
  }

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      <div className="flex justify-between items-center">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">Incident Management</h2>
          <p className="text-sm text-text-dim flex items-center gap-2">
            <Radio className="w-3 h-3 text-cyber-lime" />
            Full incident lifecycle: triage → investigate → contain → eradicate → recover
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button onClick={() => setShowCreate(!showCreate)} className="px-4 py-2.5 bg-nexus-blue/20 hover:bg-nexus-blue text-nexus-blue hover:text-white border border-nexus-blue/30 rounded-xl text-[10px] font-black uppercase tracking-widest transition-all flex items-center gap-2">
            <Plus className="w-3.5 h-3.5" /> New Incident
          </button>
          <button onClick={fetchAll} className="p-2.5 bg-panel/30 border border-slate-800 rounded-xl hover:bg-panel/50 text-slate-400 hover:text-white transition-all">
            <Activity className="w-4 h-4" />
          </button>
        </div>
      </div>

      {showCreate && (
        <div className="bg-panel/30 backdrop-blur-md border border-nexus-blue/30 rounded-2xl p-6 animate-in slide-in-from-top-2 duration-300">
          <h3 className="text-sm font-black text-white uppercase tracking-widest mb-4">Create New Incident</h3>
          <div className="space-y-3">
            <input
              value={createForm.title}
              onChange={(e) => setCreateForm({ ...createForm, title: e.target.value })}
              placeholder="Incident title..."
              className="w-full bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none text-sm"
            />
            <textarea
              value={createForm.description}
              onChange={(e) => setCreateForm({ ...createForm, description: e.target.value })}
              placeholder="Description..."
              rows={2}
              className="w-full bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none text-sm"
            />
            <div className="flex items-center gap-3">
              <select
                value={createForm.severity}
                onChange={(e) => setCreateForm({ ...createForm, severity: e.target.value })}
                className="bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none text-sm"
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
              {unassignedAlerts.length > 0 && (
                <div className="flex-1">
                  <div className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-1">Link alerts ({unassignedAlerts.length} available)</div>
                  <select
                    multiple
                    value={createForm.alertIds}
                    onChange={(e) => setCreateForm({ ...createForm, alertIds: Array.from(e.target.selectedOptions, (o) => o.value) })}
                    className="w-full bg-ink/50 border border-slate-800 text-white p-2 rounded-xl text-[11px] h-20"
                  >
                    {unassignedAlerts.map((a) => (
                      <option key={a.id} value={a.id}>[{a.severity}] {a.description?.slice(0, 60)}</option>
                    ))}
                  </select>
                </div>
              )}
            </div>
            <div className="flex gap-2">
              <button onClick={createIncident} className="px-6 py-2.5 bg-nexus-blue hover:bg-blue-700 text-white rounded-xl text-[10px] font-black uppercase tracking-widest transition-all">
                Create Incident
              </button>
              <button onClick={() => setShowCreate(false)} className="px-4 py-2.5 bg-slate-800 hover:bg-slate-700 text-white rounded-xl text-[10px] font-black uppercase tracking-widest transition-all">
                Cancel
              </button>
            </div>
          </div>
        </div>
      )}

      <div className="flex gap-2 mb-2">
        <button onClick={() => setStatusFilter('')} className={`text-[10px] font-bold px-3 py-1.5 rounded-xl uppercase tracking-widest transition-all ${!statusFilter ? 'bg-nexus-blue/20 text-nexus-blue border border-nexus-blue/30' : 'bg-slate-900/50 text-slate-500 border border-slate-800/50'}`}>All</button>
        {STATUS_FLOW.map((s) => (
          <button key={s} onClick={() => setStatusFilter(s)} className={`text-[10px] font-bold px-3 py-1.5 rounded-xl uppercase tracking-widest transition-all ${statusFilter === s ? 'bg-nexus-blue/20 text-nexus-blue border border-nexus-blue/30' : 'bg-slate-900/50 text-slate-500 border border-slate-800/50'}`}>{s}</button>
        ))}
      </div>

      <div className="grid grid-cols-1 gap-3">
        {filteredIncidents.length === 0 && (
          <div className="py-16 bg-panel/10 border-2 border-dashed border-slate-800/50 rounded-3xl flex flex-col items-center justify-center text-text-dim">
            <Shield className="w-12 h-12 mb-4 opacity-10" />
            <p className="text-sm font-medium">No incidents found</p>
          </div>
        )}
        {filteredIncidents.map((inc) => (
          <div
            key={inc.id}
            className={`bg-panel/20 backdrop-blur-md border border-slate-800/50 rounded-2xl p-5 hover:bg-panel/30 transition-all cursor-pointer ${
              selectedIncident?.id === inc.id ? 'ring-2 ring-nexus-blue' : ''
            }`}
            onClick={() => {
              if (selectedIncident?.id === inc.id) { setSelectedIncident(null); return; }
              call(`/api/v1/soc/incidents/${inc.id}`, 'GET').then((res) => {
                if (res) setSelectedIncident(res);
              });
            }}
          >
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center gap-3">
                <span className={`text-[9px] font-black px-2.5 py-1 rounded-full uppercase tracking-widest border ${STATUS_COLORS[inc.status] || STATUS_COLORS.open}`}>
                  {inc.status}
                </span>
                <span className="text-[10px] font-bold text-white bg-slate-900/60 px-2 py-0.5 rounded font-mono">{inc.severity?.toUpperCase()}</span>
              </div>
              <div className="flex items-center gap-3 text-[10px] text-slate-500">
                <span className="flex items-center gap-1"><Clock className="w-3 h-3" /> {new Date(inc.created_at).toLocaleString()}</span>
                {inc.assignee && <span className="flex items-center gap-1"><User className="w-3 h-3" /> {inc.assignee}</span>}
              </div>
            </div>
            <h4 className="text-base font-bold text-white mb-1">{inc.title}</h4>
            <p className="text-xs text-text-dim mb-2">{inc.description}</p>
            <div className="flex items-center gap-3 text-[10px] text-slate-600">
              <span className="flex items-center gap-1"><Link className="w-3 h-3" /> {(inc.related_alert_ids || []).length} alerts</span>
              <span className="flex items-center gap-1"><MessageSquare className="w-3 h-3" /> {(inc.notes || []).length} notes</span>
            </div>
          </div>
        ))}
      </div>

      {selectedIncident && (
        <div className="bg-panel/30 backdrop-blur-md border border-nexus-blue/30 rounded-2xl p-6 animate-in slide-in-from-bottom-2 duration-300">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-lg font-black text-white uppercase tracking-widest">{selectedIncident.title}</h3>
            <button onClick={() => setSelectedIncident(null)} className="text-slate-500 hover:text-white transition-colors">
              <X className="w-4 h-4" />
            </button>
          </div>

          <div className="flex items-center gap-2 mb-4">
            {STATUS_FLOW.map((s, i) => {
              const currentIdx = STATUS_FLOW.indexOf(selectedIncident.status);
              const isActive = i <= currentIdx;
              const isCurrent = selectedIncident.status === s;
              return (
                <React.Fragment key={s}>
                  <button
                    onClick={() => updateStatus(selectedIncident.id, s)}
                    disabled={s === 'closed' && currentIdx < 4}
                    className={`text-[8px] font-black px-2 py-1 rounded uppercase tracking-widest border transition-all ${
                      isCurrent
                        ? 'bg-nexus-blue/20 text-nexus-blue border-nexus-blue/30 ring-1 ring-nexus-blue'
                        : isActive
                          ? 'bg-slate-800/50 text-slate-400 border-slate-700/50'
                          : 'bg-slate-900/30 text-slate-700 border-slate-800/30 cursor-not-allowed'
                    }`}
                  >
                    {s}
                  </button>
                  {i < STATUS_FLOW.length - 1 && <ChevronRight className="w-3 h-3 text-slate-700" />}
                </React.Fragment>
              );
            })}
          </div>

          <div className="grid grid-cols-2 gap-6">
            <div>
              <h4 className="text-[10px] font-black text-white uppercase tracking-widest mb-3">Timeline</h4>
              <div className="space-y-2 max-h-48 overflow-y-auto custom-scrollbar">
                {(selectedIncident.timeline || []).slice(-10).reverse().map((entry, i) => (
                  <div key={i} className="bg-black/20 border border-slate-800/50 rounded-lg p-2">
                    <div className="text-[10px] text-text-dim">{entry.action}</div>
                    <div className="text-[9px] text-slate-600 flex items-center gap-2 mt-1">
                      <span>{entry.by}</span>
                      <span>{new Date(entry.timestamp).toLocaleString()}</span>
                    </div>
                  </div>
                ))}
                {(selectedIncident.timeline || []).length === 0 && (
                  <div className="text-[11px] text-slate-600">No timeline entries</div>
                )}
              </div>

              <h4 className="text-[10px] font-black text-white uppercase tracking-widest mb-3 mt-4">Linked Alerts</h4>
              <div className="space-y-2 max-h-32 overflow-y-auto custom-scrollbar">
                {(selectedIncident.related_alert_ids || []).length === 0 && (
                  <div className="text-[11px] text-slate-600">No linked alerts</div>
                )}
                {(selectedIncident.related_alert_ids || []).map((alertId) => {
                  const a = alerts.find((al) => al.id === alertId);
                  return (
                    <div key={alertId} className="bg-black/20 border border-slate-800/50 rounded-lg p-2 flex items-center justify-between">
                      <span className="text-[11px] text-white font-mono">{a?.description || alertId}</span>
                      <span className="text-[9px] text-text-dim">{a?.severity}</span>
                    </div>
                  );
                })}
              </div>

              <div className="flex items-center gap-2 mt-3">
                <select
                  className="flex-1 bg-ink/50 border border-slate-800 text-white p-2 rounded-xl text-[11px]"
                  value=""
                  onChange={(e) => {
                    if (e.target.value) {
                      linkAlerts(selectedIncident.id, [...(selectedIncident.related_alert_ids || []), e.target.value]);
                      e.target.value = '';
                    }
                  }}
                >
                  <option value="">Link additional alert...</option>
                  {unassignedAlerts.map((a) => (
                    <option key={a.id} value={a.id}>[{a.severity}] {a.description?.slice(0, 60)}</option>
                  ))}
                </select>
              </div>
            </div>

            <div>
              <h4 className="text-[10px] font-black text-white uppercase tracking-widest mb-3">Investigation Notes</h4>
              <div className="space-y-2 max-h-48 overflow-y-auto custom-scrollbar mb-3">
                {(selectedIncident.notes || []).slice(-10).reverse().map((note, i) => (
                  <div key={i} className="bg-black/20 border border-slate-800/50 rounded-lg p-3">
                    <div className="text-[11px] text-white mb-1">{note.text}</div>
                    <div className="text-[9px] text-slate-600 flex items-center gap-2">
                      <span>{note.author}</span>
                      <span>{new Date(note.timestamp).toLocaleString()}</span>
                    </div>
                  </div>
                ))}
                {(selectedIncident.notes || []).length === 0 && (
                  <div className="text-[11px] text-slate-600">No notes yet</div>
                )}
              </div>
              <div className="flex gap-2">
                <input
                  value={noteText}
                  onChange={(e) => setNoteText(e.target.value)}
                  placeholder="Add investigation note..."
                  className="flex-1 bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none text-sm"
                  onKeyDown={(e) => e.key === 'Enter' && addNote()}
                />
                <button onClick={addNote} className="px-4 py-2.5 bg-nexus-blue/20 hover:bg-nexus-blue text-nexus-blue hover:text-white border border-nexus-blue/30 rounded-xl text-[10px] font-black uppercase tracking-widest transition-all">
                  Add
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
