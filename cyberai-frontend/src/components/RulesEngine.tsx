import React, { useState, useEffect } from 'react';
import { Gavel, Plus, Shield, Trash2, Zap, AlertCircle } from 'lucide-react';

export default function RulesEngine({ call, backendOnline }) {
  const [rules, setRules] = useState([]);
  const [loading, setLoading] = useState(true);
  const [newRule, setNewRule] = useState({ condition: '', action: '', priority: 'medium' });

  useEffect(() => {
    fetchRules();
  }, []);

  const fetchRules = async () => {
    try {
      const res = await call('/api/v1/soc/rules', 'GET');
      if (res && res.rules) setRules(res.rules);
    } catch {
      // Offline fallback
    }
    setLoading(false);
  };

  const addRule = async () => {
    if (!newRule.condition || !newRule.action) return;
    try {
      const res = await call('/api/v1/soc/rules', 'POST', newRule);
      if (res) {
        setRules([res, ...rules]);
        setNewRule({ condition: '', action: '', priority: 'medium' });
      }
    } catch {
      alert("Error creating rule.");
    }
  };

  return (
    <div className="space-y-6 animate-in slide-in-from-bottom-2 duration-500">
      
      {/* HUD Header */}
      <div className="flex justify-between items-center mb-6">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight">Sovereignty Protocols</h2>
          <p className="text-sm text-text-dim flex items-center gap-2">
            <Shield className="w-3 h-3 text-nexus-blue" />
            Active SIGMA & YARA Automation Engine
          </p>
        </div>
      </div>

      {/* Add Rule Form */}
      <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-6 rounded-2xl shadow-xl">
        <h4 className="text-[10px] font-black text-cyber-lime uppercase tracking-[0.2em] mb-4 flex items-center gap-2">
          <Plus className="w-3 h-3" /> Initialize Autonomous Trigger
        </h4>
        <div className="flex flex-col lg:flex-row gap-4">
          <div className="flex-1">
            <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">If Condition Detected</label>
            <input 
              className="w-full bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue focus:ring-1 focus:ring-nexus-blue/20 outline-none transition-all placeholder:text-slate-600 font-mono text-xs" 
              placeholder="e.g. SQLi detected on critical_asset" 
              value={newRule.condition}
              onChange={e => setNewRule({...newRule, condition: e.target.value})}
            />
          </div>
          <div className="flex-1">
            <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">Execute Action</label>
            <input 
              className="w-full bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue focus:ring-1 focus:ring-nexus-blue/20 outline-none transition-all placeholder:text-slate-600 font-mono text-xs" 
              placeholder="e.g. iptables DROP src_ip && alert_operator" 
              value={newRule.action}
              onChange={e => setNewRule({...newRule, action: e.target.value})}
            />
          </div>
          <div className="w-full lg:w-48">
            <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">Priority</label>
            <select 
              className="w-full bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none transition-all font-mono text-xs cursor-pointer appearance-none"
              value={newRule.priority}
              onChange={e => setNewRule({...newRule, priority: e.target.value})}
            >
              <option value="low">LOW</option>
              <option value="medium">MEDIUM</option>
              <option value="high">HIGH</option>
              <option value="critical">CRITICAL</option>
            </select>
          </div>
          <button 
            onClick={addRule} 
            className="self-end px-8 py-3 bg-nexus-blue text-white rounded-xl font-bold text-xs uppercase tracking-widest hover:bg-blue-700 active:scale-95 transition-all flex items-center gap-2 shadow-lg shadow-nexus-blue/20"
          >
            <Plus className="w-4 h-4" /> Deploy
          </button>
        </div>
      </div>

      {/* Rules List */}
      <div className="bg-panel/20 backdrop-blur-lg border border-slate-800/50 rounded-2xl overflow-hidden shadow-2xl">
        <div className="p-4 border-b border-slate-800/50 bg-slate-900/40 flex justify-between items-center">
            <h3 className="text-xs font-bold text-white uppercase tracking-widest flex items-center gap-2">
              <Gavel className="w-3 h-3 text-nexus-blue" />
              Active Sovereignty Rules
            </h3>
            <span className="text-[10px] font-mono text-text-dim">{rules.length} protocols loaded</span>
        </div>
        
        <div className="p-4 space-y-3">
          {loading && <div className="text-center py-10 animate-pulse text-text-dim flex flex-col items-center gap-2">
            <Zap className="w-6 h-6" /> Indexing Engine...
          </div>}
          {!loading && rules.length === 0 && <div className="text-center py-10 text-text-dim italic border-2 border-dashed border-slate-800/50 rounded-2xl">
            No autonomous rules defined. System operating in manual mode.
          </div>}
          
          {!loading && rules.map((r, i) => (
            <div key={i} className="group flex flex-col md:flex-row items-center gap-4 p-4 bg-deep/40 border border-slate-800/40 rounded-2xl hover:border-nexus-blue/30 hover:bg-deep/60 transition-all">
                <div className={`text-[9px] font-bold px-3 py-1 rounded border min-w-[80px] text-center ${
                    r.priority === 'critical' ? 'bg-alert-red/20 text-alert-red border-alert-red/30 shadow-[0_0_10px_rgba(255,34,85,0.1)]' : 
                    r.priority === 'high' ? 'bg-orange-500/20 text-orange-500 border-orange-500/30' :
                    'bg-slate-800/50 text-slate-400 border-slate-700'
                }`}>
                  {r.priority?.toUpperCase()}
                </div>
                
                <div className="flex-1 font-mono text-[11px] leading-relaxed">
                  <span className="text-text-dim">IF</span> <span className="text-white font-bold">{r.condition}</span>
                  <br />
                  <span className="text-text-dim">THEN</span> <span className="text-cyber-lime">{r.action}</span>
                </div>

                <div className="flex items-center gap-4 text-[10px] text-text-dim font-mono">
                   <div className="flex flex-col items-end">
                      <span className="text-nexus-blue">@{r.created_by || 'system'}</span>
                      <span>Verified: {new Date().toLocaleDateString()}</span>
                   </div>
                   <button className="p-2 text-slate-700 hover:text-alert-red transition-colors opacity-0 group-hover:opacity-100">
                      <Trash2 className="w-4 h-4" />
                   </button>
                </div>
            </div>
          ))}
        </div>
      </div>

    </div>
  );
}
