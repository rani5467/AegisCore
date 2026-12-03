import React, { useState, useEffect, useRef } from 'react';
import { FileText, X, Brain, Target, ChevronDown, Download, Clock, MessageSquare, Shield, Zap, AlertTriangle } from 'lucide-react';
import { getApiErrorMessage } from '../utils/apiError';

const REPORT_TYPES = [
  { 
    id: 'pentest', 
    label: 'Penetration Test Summary', 
    icon: <Target className="w-4 h-4 text-red-400" />,
    description: 'Full offensive assessment with discovered vulnerabilities, exploits attempted, and risk scoring.',
    color: 'red'
  },
  { 
    id: 'compliance', 
    label: 'Compliance Audit', 
    icon: <Shield className="w-4 h-4 text-blue-400" />,
    description: 'Regulatory alignment check against digital sovereignty policies and security baselines.',
    color: 'blue'
  },
  { 
    id: 'incident', 
    label: 'Incident Response', 
    icon: <AlertTriangle className="w-4 h-4 text-orange-400" />,
    description: 'Timeline-based incident analysis with containment actions, indicators of compromise, and remediation.',
    color: 'orange'
  },
];

const HISTORY_OPTIONS = [
  { id: 'last5', label: 'Last 5 Prompts', value: 5 },
  { id: 'last10', label: 'Last 10 Prompts', value: 10 },
  { id: 'last24h', label: 'Last 24 Hours', value: 'day' },
  { id: 'none', label: 'No History', value: 0 },
];

interface ReportModalProps {
  open: boolean;
  onClose: () => void;
  onGenerate: (config: any) => Promise<void> | void;
  chatMessages?: any[];
}

export default function ReportModal({ open, onClose, onGenerate, chatMessages }: ReportModalProps) {
  const [reportType, setReportType] = useState('pentest');
  const [target, setTarget] = useState('');
  const [includeHistory, setIncludeHistory] = useState(true);
  const [historyScope, setHistoryScope] = useState('last5');
  const [generating, setGenerating] = useState(false);
  const [showTypeDropdown, setShowTypeDropdown] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const generatingRef = useRef(false);

  useEffect(() => {
    generatingRef.current = false;
    setGenerating(false);
    setError(null);
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !generating) {
        const elements = document.querySelectorAll<HTMLElement>('[data-modal-priority]');
        for (const el of Array.from(elements)) {
          if (el.style.display === 'none') continue;
          const prio = parseInt(el.getAttribute('data-modal-priority') || '0', 10);
          if (prio > 60) return;
        }
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [open, generating, onClose]);

  if (!open) return null;

  const selectedType = REPORT_TYPES.find(t => t.id === reportType);
  const selectedHistory = HISTORY_OPTIONS.find(h => h.id === historyScope);

  const getFilteredHistory = () => {
    if (!includeHistory || !chatMessages || chatMessages.length === 0) return [];
    
    const scope = (selectedHistory as any)?.value;
    
    if (scope === 0) return [];
    
    if (scope === 'day') {
      const oneDayAgo = Date.now() - (24 * 60 * 60 * 1000);
      // Since messages don't have timestamps, we return all (best effort)
      return chatMessages.slice(-20).map((m: any) => ({
        role: m.role,
        text: m.text?.substring(0, 500) || ''
      }));
    }
    
    // Return last N messages
    const n = typeof scope === 'number' ? scope : 5;
    return chatMessages.slice(-n * 2).map((m: any) => ({
      role: m.role,
      text: m.text?.substring(0, 500) || ''
    }));
  };

  const handleGenerate = async () => {
    if (generatingRef.current || generating) return;
    generatingRef.current = true;
    setGenerating(true);
    setError(null);
    const history = getFilteredHistory();
    try {
      await onGenerate({
        type: reportType,
        target: target || '127.0.0.1',
        chat_history: history,
        include_history: includeHistory,
      });
    } catch (e) {
      console.error('Report generation failed:', e);
      setError(getApiErrorMessage(e, 'Report generation failed'));
    } finally {
      generatingRef.current = false;
      setGenerating(false);
    }
  };

  const previewCount = includeHistory ? getFilteredHistory().length : 0;

  return (
    <div
      data-modal-priority="60"
      className="fixed inset-0 z-[60] flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-in fade-in duration-300"
      onClick={(e) => {
        if (e.target === e.currentTarget && !generating) onClose();
      }}
    >
      <div
        className="w-full max-w-2xl bg-slate-900 border border-purple-500/30 rounded-2xl shadow-[0_0_60px_rgba(139,92,246,0.15)] overflow-hidden animate-in zoom-in-95 duration-300"
        onClick={(e) => e.stopPropagation()}
      >
        
        {/* Header */}
        <div className="bg-gradient-to-r from-purple-600 to-indigo-600 p-5 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="p-2 bg-white/10 rounded-xl backdrop-blur-sm">
              <FileText className="w-5 h-5 text-white" />
            </div>
            <div>
              <h2 className="text-sm font-black text-white uppercase tracking-[0.15em]">Generate Intelligence Report</h2>
              <p className="text-[10px] text-purple-200 font-medium mt-0.5">Configure report parameters for PDF export</p>
            </div>
          </div>
          <button
            type="button"
            disabled={generating}
            onClick={() => {
              if (!generating) onClose();
            }}
            className="p-2 hover:bg-white/10 rounded-lg transition-colors disabled:opacity-30 disabled:cursor-not-allowed"
          >
            <X className="w-5 h-5 text-white/70" />
          </button>
        </div>

        {/* Content */}
        <div className="p-6 space-y-6">
          
          {/* Report Type Selection */}
          <div className="space-y-2">
            <label className="text-[10px] font-black text-slate-400 uppercase tracking-widest flex items-center gap-2">
              <Zap className="w-3 h-3" /> Report Focus
            </label>
            <div className="grid grid-cols-3 gap-3">
              {REPORT_TYPES.map(type => (
                <button
                  key={type.id}
                  onClick={() => setReportType(type.id)}
                  className={`relative p-4 rounded-xl border-2 transition-all text-left group ${
                    reportType === type.id 
                      ? `border-${type.color}-500/60 bg-${type.color}-500/10 shadow-lg` 
                      : 'border-slate-800 hover:border-slate-700 bg-slate-900/50'
                  }`}
                  style={reportType === type.id ? {
                    borderColor: type.color === 'red' ? 'rgba(239,68,68,0.6)' : type.color === 'blue' ? 'rgba(59,130,246,0.6)' : 'rgba(249,115,22,0.6)',
                    backgroundColor: type.color === 'red' ? 'rgba(239,68,68,0.1)' : type.color === 'blue' ? 'rgba(59,130,246,0.1)' : 'rgba(249,115,22,0.1)',
                  } : {}}
                >
                  {reportType === type.id && (
                    <div className="absolute top-2 right-2 w-2 h-2 rounded-full animate-pulse"
                      style={{ backgroundColor: type.color === 'red' ? '#ef4444' : type.color === 'blue' ? '#3b82f6' : '#f97316' }}
                    />
                  )}
                  <div className="mb-2">{type.icon}</div>
                  <div className="text-[11px] font-bold text-white leading-tight">{type.label}</div>
                  <div className="text-[9px] text-slate-500 mt-1 leading-relaxed">{type.description}</div>
                </button>
              ))}
            </div>
          </div>

          {/* Target Input */}
          <div className="space-y-2">
            <label className="text-[10px] font-black text-slate-400 uppercase tracking-widest flex items-center gap-2">
              <Target className="w-3 h-3" /> Target / Scope
            </label>
            <input
              type="text"
              value={target}
              disabled={generating}
              onChange={e => setTarget(e.target.value)}
              onKeyDown={e => {
                if (e.key === 'Enter') {
                  e.preventDefault();
                  void handleGenerate();
                }
              }}
              placeholder="e.g. 192.168.1.0/24, example.com, or leave blank for localhost"
              className="w-full bg-black/50 border border-slate-800 rounded-xl px-4 py-3 text-sm text-white placeholder-slate-600 focus:border-purple-500/50 focus:ring-1 focus:ring-purple-500/20 outline-none transition-all font-mono disabled:opacity-50 disabled:cursor-not-allowed"
            />
          </div>

          {/* Neural History Toggle */}
          <div className="bg-slate-800/30 border border-slate-800 rounded-xl p-4 space-y-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-3">
                <Brain className="w-4 h-4 text-purple-400" />
                <div>
                  <div className="text-[11px] font-bold text-white">Include Neural History</div>
                  <div className="text-[9px] text-slate-500">Attach recent AI chat context to the report</div>
                </div>
              </div>
              <button
                onClick={() => setIncludeHistory(!includeHistory)}
                className={`relative w-12 h-6 rounded-full transition-all ${
                  includeHistory ? 'bg-purple-600 shadow-[0_0_12px_rgba(139,92,246,0.4)]' : 'bg-slate-700'
                }`}
              >
                <div className={`absolute top-0.5 w-5 h-5 bg-white rounded-full transition-all shadow-md ${
                  includeHistory ? 'left-[26px]' : 'left-0.5'
                }`} />
              </button>
            </div>

            {includeHistory && (
              <div className="space-y-3 animate-in slide-in-from-top duration-200">
                <div className="flex gap-2">
                  {HISTORY_OPTIONS.filter(h => h.id !== 'none').map(opt => (
                    <button
                      key={opt.id}
                      onClick={() => setHistoryScope(opt.id)}
                      className={`px-3 py-1.5 rounded-lg text-[10px] font-bold transition-all ${
                        historyScope === opt.id 
                          ? 'bg-purple-600 text-white shadow-md' 
                          : 'bg-slate-800 text-slate-400 hover:text-white hover:bg-slate-700'
                      }`}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
                
                {/* Preview */}
                <div className="bg-black/30 border border-slate-800/50 rounded-lg p-3">
                  <div className="flex items-center gap-2 mb-2">
                    <MessageSquare className="w-3 h-3 text-slate-500" />
                    <span className="text-[9px] font-bold text-slate-500 uppercase tracking-widest">
                      Preview: {previewCount} messages will be included
                    </span>
                  </div>
                  <div className="space-y-1 max-h-24 overflow-y-auto custom-scrollbar">
                    {getFilteredHistory().slice(-4).map((msg, i) => (
                      <div key={i} className={`text-[9px] font-mono truncate ${
                        msg.role === 'user' ? 'text-purple-400' : 'text-slate-500'
                      }`}>
                        <span className="font-bold">{msg.role === 'user' ? 'YOU' : 'AI'}:</span>{' '}
                        {msg.text?.substring(0, 80)}...
                      </div>
                    ))}
                    {previewCount === 0 && (
                      <div className="text-[9px] text-slate-600 italic">No chat history available</div>
                    )}
                  </div>
                </div>
              </div>
            )}
          </div>

          {error && (
            <div className="p-3 rounded-xl bg-alert-red/10 border border-alert-red/40 text-alert-red text-xs font-mono">
              {error}
            </div>
          )}
        </div>

        {/* Actions */}
        <div className="p-6 bg-slate-900/50 border-t border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-2 text-[9px] text-slate-600 font-mono">
            <Clock className="w-3 h-3" />
            Report generated in real-time via NEXUS Engine
          </div>
          <div className="flex gap-3">
            <button 
              type="button"
              disabled={generating}
              onClick={() => {
                if (!generating) onClose();
              }}
              className="px-5 py-3 border border-slate-700 hover:bg-slate-800 text-slate-400 hover:text-white rounded-xl transition-all text-[11px] font-bold disabled:opacity-40 disabled:cursor-not-allowed"
            >
              Cancel
            </button>
            <button 
              onClick={handleGenerate}
              disabled={generating}
              className="px-8 py-3 bg-gradient-to-r from-purple-600 to-indigo-600 hover:from-purple-500 hover:to-indigo-500 text-white font-black rounded-xl transition-all active:scale-95 flex items-center gap-2 shadow-lg shadow-purple-500/20 disabled:opacity-50 disabled:cursor-not-allowed text-[11px] uppercase tracking-wider"
            >
              {generating ? (
                <>
                  <div className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" />
                  Generating...
                </>
              ) : (
                <>
                  <Download className="w-4 h-4" />
                  Generate PDF
                </>
              )}
            </button>
          </div>
        </div>

        <div className="bg-black/40 p-2 text-center">
           <span className="text-[8px] font-black text-slate-700 uppercase tracking-[0.5em]">AegisCore Intelligence Report Engine v4.0</span>
        </div>
      </div>
    </div>
  );
}
