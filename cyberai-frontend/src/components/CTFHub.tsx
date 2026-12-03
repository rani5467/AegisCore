import React, { useState, useEffect, useCallback } from 'react';
import {
  Flag, Trophy, Target, Shield, Zap, CheckCircle2, AlertCircle,
  Clipboard, Clock, BookOpen, Download, Trash2, RefreshCw,
  Check, Copy, Search, Award, Key
} from 'lucide-react';
import {
  getLootList, getLootStats, submitCaptureFlag,
  verifyLootProof, deleteLootItem, exportLootData,
  LootItem, LootStats
} from '../services/api';
import { notifyFeedback, getApiErrorMessage } from '../utils/apiError';

const PLATFORMS = [
  { id: 'htb', label: 'HackTheBox', match: /htb|hackthebox/i, color: 'text-emerald-400', bg: 'bg-emerald-400/10', border: 'border-emerald-400/30' },
  { id: 'thm', label: 'TryHackMe', match: /thm|tryhackme/i, color: 'text-red-400', bg: 'bg-red-400/10', border: 'border-red-400/30' },
  { id: 'rootme', label: 'Root-Me', match: /root-?me/i, color: 'text-blue-400', bg: 'bg-blue-400/10', border: 'border-blue-400/30' },
  { id: 'offsec', label: 'OffSec / PG', match: /pg|proving|offsec|oscp/i, color: 'text-amber-400', bg: 'bg-amber-400/10', border: 'border-amber-400/30' },
  { id: 'vulnhub', label: 'VulnHub', match: /vulnhub/i, color: 'text-purple-400', bg: 'bg-purple-400/10', border: 'border-purple-400/30' },
  { id: 'lab', label: 'Internal Lab', match: /internal|lab|local|192\.|10\.|172\./i, color: 'text-cyan-400', bg: 'bg-cyan-400/10', border: 'border-cyan-400/30' },
];

interface CTFHubProps {
  call?: (endpoint: string, method?: string, data?: any) => Promise<any>;
  backendOnline?: boolean;
}

export default function CTFHub({ call, backendOnline = true }: CTFHubProps) {
  const [flags, setFlags] = useState<LootItem[]>([]);
  const [stats, setStats] = useState<LootStats | null>(null);
  const [input, setInput] = useState({ target: '', user: 'user', flag: '' });
  const [loading, setLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [copiedProof, setCopiedProof] = useState<string | null>(null);
  const [searchFilter, setSearchFilter] = useState('');
  const [typeFilter, setTypeFilter] = useState<'all' | 'user' | 'root' | 'proof'>('all');
  const [verifyingId, setVerifyingId] = useState<number | null>(null);
  const [verifyStatus, setVerifyStatus] = useState<Record<number, { valid: boolean; message: string }>>({});

  const showToast = (message: string, type: 'success' | 'error' | 'info' = 'info') => {
    notifyFeedback(type, message, 'Capture Loot');
  };

  const loadData = useCallback(async () => {
    try {
      setLoading(true);
      const [lootData, statsData] = await Promise.allSettled([
        getLootList(),
        getLootStats()
      ]);

      if (lootData.status === 'fulfilled' && Array.isArray(lootData.value)) {
        setFlags(lootData.value);
      }
      if (statsData.status === 'fulfilled' && statsData.value) {
        setStats(statsData.value);
      }
    } catch (e: any) {
      console.error('CTF load error:', e);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (backendOnline) loadData();
    const interval = setInterval(() => {
      if (backendOnline) loadData();
    }, 8000);
    return () => clearInterval(interval);
  }, [backendOnline, loadData]);

  useEffect(() => {
    const handler = (e: any) => {
      if (e?.detail?.flag) {
        setInput(prev => ({ ...prev, flag: e.detail.flag }));
        showToast(`Auto-populated flag from offensive tool: ${e.detail.flag.substring(0, 15)}...`, 'info');
      }
    };
    window.addEventListener('cyberai:flag_found', handler);
    return () => window.removeEventListener('cyberai:flag_found', handler);
  }, []);

  const detectPlatformFromTarget = (target: string) => {
    if (!target) return null;
    return PLATFORMS.find(p => p.match.test(target)) || null;
  };

  const pasteFromClipboard = async () => {
    try {
      const text = await navigator.clipboard.readText();
      const flagMatch = text.match(/(?:flag|thm|htb|picoctf|cyberai|ctf)\{[^}]+\}/i);
      const ipMatch = text.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
      let updated = false;

      if (flagMatch) {
        setInput(prev => ({ ...prev, flag: flagMatch[0] }));
        updated = true;
      }
      if (ipMatch && !input.target) {
        setInput(prev => ({ ...prev, target: ipMatch[0] }));
        updated = true;
      }
      if (updated) {
        showToast('Extracted flag/target data from clipboard', 'success');
      } else {
        showToast('No flag pattern found in clipboard text', 'info');
      }
    } catch (err) {
      showToast('Clipboard read access was blocked', 'error');
    }
  };

  const submitFlag = async () => {
    if (!input.flag.trim()) {
      showToast('Flag string cannot be empty', 'error');
      return;
    }
    setSubmitting(true);
    try {
      const payload = {
        target: input.target.trim() || 'target-system',
        user: input.user,
        flag: input.flag.trim()
      };
      const res = await submitCaptureFlag(payload);
      showToast(`Flag registered! Proof token: ${res?.proof ? res.proof.substring(0, 12) + '...' : 'Generated'} (+${res?.points || 0} PTS)`, 'success');
      setInput(prev => ({ ...prev, flag: '' }));
      await loadData();
    } catch (e: any) {
      showToast(getApiErrorMessage(e, 'Capture registration failed'), 'error');
    } finally {
      setSubmitting(false);
    }
  };

  const handleVerify = async (loot: LootItem) => {
    setVerifyingId(loot.id);
    try {
      const res = await verifyLootProof({
        loot_id: loot.id,
        proof: loot.proof,
        target: loot.target
      });
      setVerifyStatus(prev => ({
        ...prev,
        [loot.id]: { valid: res.valid, message: res.message }
      }));
      if (res.valid) {
        showToast(`Cryptographic proof for #${loot.id} is verified authentic!`, 'success');
      } else {
        showToast(`Verification failed: ${res.message}`, 'error');
      }
    } catch (e: any) {
      showToast(getApiErrorMessage(e, 'Proof verification request failed'), 'error');
    } finally {
      setVerifyingId(null);
    }
  };

  const handleDelete = async (lootId: number) => {
    try {
      await deleteLootItem(lootId);
      showToast(`Loot entry #${lootId} removed`, 'info');
      setFlags(prev => prev.filter(f => f.id !== lootId));
      if (stats) {
        setStats(prev => prev ? { ...prev, total_loot: Math.max(0, prev.total_loot - 1) } : null);
      }
    } catch (e: any) {
      showToast(getApiErrorMessage(e, 'Failed to delete loot item'), 'error');
    }
  };

  const copyToClipboard = (text: string, label: string) => {
    navigator.clipboard.writeText(text);
    setCopiedProof(text);
    setTimeout(() => setCopiedProof(null), 2500);
    showToast(`Copied ${label} to clipboard`, 'success');
  };

  const handleExport = async (format: 'json' | 'markdown') => {
    try {
      const data = await exportLootData(format);
      const blob = new Blob([typeof data === 'string' ? data : JSON.stringify(data, null, 2)], {
        type: format === 'markdown' ? 'text/markdown' : 'application/json'
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `aegiscore-loot-report-${new Date().toISOString().split('T')[0]}.${format === 'markdown' ? 'md' : 'json'}`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      showToast(`Exported loot report in ${format.toUpperCase()} format`, 'success');
    } catch (e: any) {
      showToast(getApiErrorMessage(e, 'Export failed'), 'error');
    }
  };

  const uniqueTargets = stats?.unique_targets || [...new Set(flags.map(f => f.target).filter(Boolean))];
  const userCount = stats?.user_flags ?? flags.filter(f => f.flag_type === 'user').length;
  const rootCount = stats?.root_flags ?? flags.filter(f => f.flag_type === 'root').length;
  const proofCount = stats?.proof_trophies ?? flags.filter(f => f.flag_type === 'proof').length;
  const totalPts = stats?.total_points ?? flags.reduce((acc, f) => acc + (f.points || 0), 0);
  const operatorRank = stats?.rank || (flags.length >= 10 ? 'Apex Dominator' : flags.length >= 5 ? 'Senior Exploiter' : flags.length >= 1 ? 'Field Operator' : 'Novice Scout');

  const filteredFlags = flags.filter(f => {
    if (typeFilter !== 'all' && f.flag_type !== typeFilter) return false;
    if (searchFilter) {
      const q = searchFilter.toLowerCase();
      const matchTarget = (f.target || '').toLowerCase().includes(q);
      const matchProof = (f.proof || '').toLowerCase().includes(q);
      const matchUser = (f.captured_by || '').toLowerCase().includes(q);
      const matchType = (f.flag_type || '').toLowerCase().includes(q);
      return matchTarget || matchProof || matchUser || matchType;
    }
    return true;
  });

  return (
    <div className="space-y-6 animate-in fade-in zoom-in-95 duration-500">
      {/* HUD Header & Actions */}
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 border-b border-slate-800/60 pb-5">
        <div>
          <div className="flex items-center gap-3">
            <h2 className="text-3xl font-black text-white uppercase tracking-tight italic flex items-center gap-2">
              <Trophy className="w-7 h-7 text-amber-400 inline" />
              Capture Loot & Flag Hub
            </h2>
            <span className="px-2.5 py-1 rounded-full text-[10px] font-black uppercase tracking-wider bg-amber-400/10 text-amber-400 border border-amber-400/30 flex items-center gap-1.5 shadow-sm">
              <Award className="w-3 h-3" /> {operatorRank}
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-1 flex items-center gap-2">
            Vulnerability Exploitation Trophy Registry & Cryptographic HMAC Verification
            {flags.length > 0 && <span className="text-slate-500 font-mono">| {uniqueTargets.length} unique target{uniqueTargets.length !== 1 ? 's' : ''}</span>}
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() => loadData()}
            disabled={loading}
            className="p-2.5 rounded-xl bg-slate-900 border border-slate-700/60 text-slate-300 hover:text-white hover:border-slate-500 transition-all"
            title="Refresh Loot Data"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin text-amber-400' : ''}`} />
          </button>
          <button
            onClick={() => handleExport('markdown')}
            className="px-3.5 py-2 rounded-xl bg-slate-900/90 border border-slate-700 text-xs text-slate-200 hover:bg-slate-800 hover:border-cyan-500/50 flex items-center gap-2 font-mono transition-all"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" /> Export MD
          </button>
          <button
            onClick={() => handleExport('json')}
            className="px-3.5 py-2 rounded-xl bg-slate-900/90 border border-slate-700 text-xs text-slate-200 hover:bg-slate-800 hover:border-amber-500/50 flex items-center gap-2 font-mono transition-all"
          >
            <Download className="w-3.5 h-3.5 text-amber-400" /> Export JSON
          </button>
        </div>
      </div>

      {/* Flag Metrics Dashboard */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        {[
          { label: 'User Flags', value: userCount, color: 'text-amber-400', bg: 'bg-amber-400/5', border: 'border-amber-400/20', icon: <Target className="w-5 h-5 text-amber-400" />, sub: '+20 PTS each' },
          { label: 'Root Dominance', value: rootCount, color: 'text-rose-400', bg: 'bg-rose-400/5', border: 'border-rose-400/20', icon: <Trophy className="w-5 h-5 text-rose-400" />, sub: '+50 PTS each' },
          { label: 'Proof Trophies', value: proofCount, color: 'text-blue-400', bg: 'bg-blue-400/5', border: 'border-blue-400/20', icon: <Shield className="w-5 h-5 text-blue-400" />, sub: '+100 PTS each' },
          { label: 'Dominance Score', value: `${totalPts} PTS`, color: 'text-emerald-400', bg: 'bg-emerald-400/5', border: 'border-emerald-400/20', icon: <Award className="w-5 h-5 text-emerald-400" />, sub: `${flags.length} Captures` }
        ].map((m, i) => (
          <div key={i} className={`${m.bg} ${m.border} border p-5 rounded-2xl flex items-center justify-between group hover:border-slate-600 transition-all`}>
            <div>
              <span className="text-[10px] font-bold text-slate-400 uppercase tracking-widest block mb-1">{m.label}</span>
              <span className={`text-2xl lg:text-3xl font-black ${m.color} tracking-tight`}>{m.value}</span>
              <span className="text-[9px] text-slate-500 font-mono block mt-1">{m.sub}</span>
            </div>
            <div className={`p-3 rounded-xl ${m.bg} border ${m.border}`}>
              {m.icon}
            </div>
          </div>
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">

        {/* Loot Submission Panel */}
        <div className="lg:col-span-1 bg-slate-900/40 backdrop-blur-md border border-slate-800 rounded-2xl overflow-hidden shadow-2xl flex flex-col justify-between">
          <div>
            <div className="p-4 border-b border-slate-800/80 bg-slate-900/60 flex items-center justify-between">
              <h3 className="text-xs font-bold text-white uppercase tracking-widest flex items-center gap-2">
                <Flag className="w-3.5 h-3.5 text-amber-400" /> Submit Field Loot
              </h3>
              <span className="text-[10px] font-mono text-slate-400">HMAC-SHA256 Signed</span>
            </div>
            <div className="p-5 space-y-4">
              <div>
                <label className="text-[10px] font-bold text-slate-400 uppercase tracking-widest block mb-2">Target Asset Identifier</label>
                <div className="relative">
                  <input
                    className="w-full bg-slate-950/80 border border-slate-800 text-white p-3 rounded-xl focus:border-amber-400 outline-none transition-all font-mono text-xs"
                    value={input.target}
                    onChange={e => setInput({...input, target: e.target.value})}
                    placeholder="e.g. 10.10.11.23 or victim.lab"
                  />
                  {detectPlatformFromTarget(input.target) && (
                    <span className={`absolute right-3 top-2.5 px-2 py-0.5 rounded text-[9px] font-black uppercase tracking-wider ${detectPlatformFromTarget(input.target)!.bg} ${detectPlatformFromTarget(input.target)!.color} ${detectPlatformFromTarget(input.target)!.border} border`}>
                      {detectPlatformFromTarget(input.target)!.label}
                    </span>
                  )}
                </div>
              </div>

              <div>
                <label className="text-[10px] font-bold text-slate-400 uppercase tracking-widest block mb-2">Privilege Escalation Tier</label>
                <select
                  className="w-full bg-slate-950/80 border border-slate-800 text-white p-3 rounded-xl focus:border-amber-400 outline-none transition-all font-mono text-xs cursor-pointer"
                  value={input.user}
                  onChange={e => setInput({...input, user: e.target.value})}
                >
                  <option value="user">USER / INITIAL ACCESS (+20 PTS)</option>
                  <option value="root">ROOT / SYSTEM DOMINANCE (+50 PTS)</option>
                  <option value="proof">PROOF / CAMPAIGN COMPLETION (+100 PTS)</option>
                </select>
              </div>

              <div>
                <div className="flex justify-between items-center mb-2">
                  <label className="text-[10px] font-bold text-slate-400 uppercase tracking-widest">Extracted Flag Token</label>
                  <button onClick={pasteFromClipboard} className="text-[10px] text-cyan-400 hover:text-cyan-300 flex items-center gap-1 font-mono">
                    <Clipboard className="w-3 h-3" /> Auto-paste
                  </button>
                </div>
                <div className="relative">
                  <input
                    className="w-full bg-slate-950/80 border border-slate-800 text-emerald-400 p-3 rounded-xl focus:border-emerald-400 outline-none transition-all font-mono text-xs pr-10"
                    value={input.flag}
                    onChange={e => setInput({...input, flag: e.target.value})}
                    placeholder="HTB{...}, THM{...}, or FLAG{...}"
                  />
                </div>
              </div>

              <div className="p-3 bg-slate-950/60 rounded-xl border border-slate-800/80 text-[10px] text-slate-400 space-y-1 font-mono">
                <div className="flex justify-between">
                  <span>Cryptographic Proof:</span>
                  <span className="text-amber-400">HMAC-SHA256 Token</span>
                </div>
                <div className="flex justify-between">
                  <span>Tamper Detection:</span>
                  <span className="text-emerald-400">Active Nonce Verification</span>
                </div>
              </div>
            </div>
          </div>

          <div className="p-5 border-t border-slate-800/80 bg-slate-900/20">
            <button
              disabled={submitting}
              className="w-full py-3.5 bg-amber-400 hover:bg-amber-500 disabled:opacity-50 text-slate-950 font-black rounded-xl text-xs uppercase tracking-wider shadow-lg shadow-amber-400/20 transition-all active:scale-95 flex items-center justify-center gap-2"
              onClick={submitFlag}
            >
              {submitting ? (
                <>
                  <RefreshCw className="w-4 h-4 animate-spin text-slate-950" />
                  Registering...
                </>
              ) : (
                <>
                  <Zap className="w-4 h-4 fill-slate-950" /> Register Loot Capture
                </>
              )}
            </button>
          </div>
        </div>

        {/* Evidence Registry & Proof Verification */}
        <div className="lg:col-span-2 space-y-4">
          <div className="bg-slate-900/40 backdrop-blur-md border border-slate-800 rounded-2xl overflow-hidden shadow-2xl">

            {/* Table Filters Header */}
            <div className="p-4 border-b border-slate-800 bg-slate-900/60 flex flex-col sm:flex-row justify-between items-start sm:items-center gap-3">
              <div className="flex items-center gap-2">
                <BookOpen className="w-4 h-4 text-cyan-400" />
                <h3 className="text-xs font-bold text-white uppercase tracking-widest">Evidence Registry</h3>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-slate-800 text-slate-300">
                  {filteredFlags.length} records
                </span>
              </div>

              <div className="flex items-center gap-2 w-full sm:w-auto">
                <div className="relative flex-1 sm:w-48">
                  <Search className="w-3 h-3 absolute left-2.5 top-2.5 text-slate-500" />
                  <input
                    type="text"
                    value={searchFilter}
                    onChange={e => setSearchFilter(e.target.value)}
                    placeholder="Search flags..."
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-8 pr-2 py-1.5 text-xs text-white placeholder-slate-500 focus:border-cyan-400 outline-none font-mono"
                  />
                </div>

                <div className="flex bg-slate-950 p-0.5 rounded-lg border border-slate-800 text-[10px] font-mono">
                  {(['all', 'user', 'root', 'proof'] as const).map(tier => (
                    <button
                      key={tier}
                      onClick={() => setTypeFilter(tier)}
                      className={`px-2.5 py-1 rounded-md uppercase font-bold transition-all ${
                        typeFilter === tier
                          ? 'bg-amber-400 text-slate-950 shadow-sm'
                          : 'text-slate-400 hover:text-white'
                      }`}
                    >
                      {tier}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            {/* List of Captured Flags */}
            <div className="p-4 space-y-3 max-h-[520px] overflow-y-auto custom-scrollbar">
              {filteredFlags.length === 0 ? (
                <div className="text-center py-14 text-slate-500 italic text-xs font-mono">
                  No captured loot matching query. Register captured flags using the submission console.
                </div>
              ) : (
                filteredFlags.map(f => {
                  const verified = verifyStatus[f.id];
                  const isCurrentVerifying = verifyingId === f.id;
                  const isCopied = copiedProof === f.proof;

                  return (
                    <div
                      key={f.id}
                      className="bg-slate-950/60 border border-slate-800/80 p-4 rounded-xl flex flex-col md:flex-row md:items-center justify-between gap-3 group hover:border-amber-400/40 transition-all"
                    >
                      <div className="flex items-start sm:items-center gap-3">
                        <div className={`p-2.5 rounded-xl border ${
                          f.flag_type === 'root' ? 'bg-rose-500/10 border-rose-500/30 text-rose-400' :
                          f.flag_type === 'proof' ? 'bg-blue-500/10 border-blue-500/30 text-blue-400' :
                          'bg-amber-500/10 border-amber-500/30 text-amber-400'
                        }`}>
                          <Flag className="w-4 h-4" />
                        </div>
                        <div>
                          <div className="flex items-center gap-2">
                            <span className="text-xs font-black text-white uppercase tracking-tight">
                              {f.flag_type} ACCESS
                            </span>
                            <span className="text-[10px] font-mono text-cyan-400 bg-cyan-950/50 border border-cyan-800/40 px-1.5 py-0.5 rounded">
                              {f.target}
                            </span>
                            {f.captured_by && (
                              <span className="text-[9px] text-slate-500 font-mono">
                                by @{f.captured_by}
                              </span>
                            )}
                          </div>

                          <div className="mt-1 flex flex-wrap items-center gap-2 text-[10px] text-slate-400 font-mono">
                            <span className="text-slate-500">Proof:</span>
                            <code className="text-slate-300 bg-slate-900 px-1.5 py-0.5 rounded text-[9px] max-w-[200px] truncate">
                              {f.proof}
                            </code>
                            <button
                              onClick={() => copyToClipboard(f.proof, 'proof token')}
                              className="text-slate-400 hover:text-white p-0.5"
                              title="Copy Proof Hash"
                            >
                              {isCopied ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                            </button>
                            {f.captured_at && (
                              <span className="text-slate-500 flex items-center gap-1 text-[9px]">
                                <Clock className="w-2.5 h-2.5" />
                                {new Date(f.captured_at).toLocaleDateString()} {new Date(f.captured_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                              </span>
                            )}
                          </div>

                          {verified && (
                            <div className={`mt-1.5 text-[9px] font-mono flex items-center gap-1.5 ${
                              verified.valid ? 'text-emerald-400' : 'text-red-400'
                            }`}>
                              {verified.valid ? <CheckCircle2 className="w-3 h-3" /> : <AlertCircle className="w-3 h-3" />}
                              <span>{verified.message}</span>
                            </div>
                          )}
                        </div>
                      </div>

                      <div className="flex items-center justify-between md:justify-end gap-3 pt-2 md:pt-0 border-t md:border-t-0 border-slate-800">
                        <div className="text-right">
                          <span className={`text-xs font-black ${
                            f.flag_type === 'root' ? 'text-rose-400' :
                            f.flag_type === 'proof' ? 'text-blue-400' :
                            'text-amber-400'
                          }`}>
                            +{f.points} PTS
                          </span>
                        </div>

                        <div className="flex items-center gap-1.5">
                          <button
                            onClick={() => handleVerify(f)}
                            disabled={isCurrentVerifying}
                            className="px-2.5 py-1.5 bg-slate-900 hover:bg-slate-800 border border-slate-700 hover:border-cyan-500/50 rounded-lg text-[10px] font-mono text-slate-300 hover:text-white flex items-center gap-1 transition-all"
                            title="Cryptographically verify HMAC proof"
                          >
                            <Key className={`w-3 h-3 text-cyan-400 ${isCurrentVerifying ? 'animate-spin' : ''}`} />
                            Verify
                          </button>

                          <button
                            onClick={() => handleDelete(f.id)}
                            className="p-1.5 bg-slate-900 hover:bg-red-950/60 border border-slate-800 hover:border-red-500/50 rounded-lg text-slate-500 hover:text-red-400 transition-all"
                            title="Remove Loot Record"
                          >
                            <Trash2 className="w-3 h-3" />
                          </button>
                        </div>
                      </div>
                    </div>
                  );
                })
              )}
            </div>

          </div>
        </div>

      </div>

    </div>
  );
}
