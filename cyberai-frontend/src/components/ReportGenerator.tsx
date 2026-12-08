import React, { useState, useCallback, useEffect } from 'react';
import { FileText, List, Download, ChevronRight, ChevronDown, Copy, Zap, ExternalLink } from 'lucide-react';
import {
  downloadReportFile,
  genEvidenceReport,
  generatePdfReport,
  genReport,
  listReports,
} from '../services/api';

export default function ReportGenerator({ backendOnline }: { backendOnline: boolean }) {
  const [findingsJson, setFindingsJson] = useState('[]');
  const [title, setTitle] = useState('Security Assessment Report');
  const [fmt, setFmt] = useState('md');
  const [reports, setReports] = useState<string[]>([]);
  const [activeView, setActiveView] = useState<'generate' | 'list'>('generate');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<any>(null);
  const [output, setOutput] = useState('');
  const [expandedReport, setExpandedReport] = useState<number | null>(null);

  useEffect(() => {
    if (activeView === 'list') {
      (async () => {
        try {
          const res = await listReports();
          if (res?.reports) setReports(res.reports);
        } catch {}
      })();
    }
  }, [activeView]);

  const doGenerate = useCallback(async () => {
    setBusy(true);
    setOutput(`[~] Generating ${fmt.toUpperCase()} report...`);
    try {
      const res = await genReport(findingsJson, title, fmt);
      setResult(res);
      setOutput(`[+] Report generated.`);
      const reportsRes = await listReports();
      if (reportsRes?.reports) setReports(reportsRes.reports);
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [findingsJson, title, fmt]);

  const doEvidence = useCallback(async () => {
    setBusy(true);
    setOutput('[~] Generating evidence report...');
    try {
      const res = await genEvidenceReport();
      setResult(res);
      setOutput(`[+] Evidence report generated.`);
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, []);

  const triggerDownload = (blob: Blob, filename: string) => {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  };

  const doPdfDownload = useCallback(async () => {
    setBusy(true);
    setOutput('[~] Rendering PDF executive report...');
    try {
      let parsed: any[] = [];
      try {
        const j = JSON.parse(findingsJson);
        if (Array.isArray(j)) parsed = j;
      } catch { /* ignore */ }
      const blob = await generatePdfReport('pentest', title || 'Assessment', parsed, []);
      triggerDownload(blob, `aegiscore-report-${new Date().toISOString().slice(0, 10)}.pdf`);
      setOutput('[+] PDF report downloaded.');
    } catch (e: any) {
      setOutput(`[!] PDF Error: ${e.message}`);
    }
    setBusy(false);
  }, [findingsJson, title]);

  const doDownloadSaved = useCallback(async (filename: string) => {
    try {
      const blob = await downloadReportFile(filename);
      triggerDownload(blob, filename);
    } catch (e: any) {
      setOutput(`[!] Download Error: ${e.message}`);
    }
  }, []);

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      <div className="flex justify-between items-center mb-6">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">Report Generator</h2>
          <div className="flex items-center gap-2 text-xs text-text-dim">
            <FileText className="w-3 h-3 text-cyan-400" />
            Markdown & HTML Security Assessment Reports
          </div>
        </div>
        <div className="flex gap-2">
          <button onClick={() => setActiveView('generate')}
            className={`px-4 py-1.5 rounded-lg text-[10px] font-black uppercase tracking-widest transition-all ${activeView === 'generate' ? 'bg-cyan-400/20 text-white border border-cyan-400/40' : 'bg-slate-900 text-slate-500 border border-slate-800'}`}>
            Generate
          </button>
          <button onClick={() => setActiveView('list')}
            className={`px-4 py-1.5 rounded-lg text-[10px] font-black uppercase tracking-widest transition-all ${activeView === 'list' ? 'bg-cyan-400/20 text-white border border-cyan-400/40' : 'bg-slate-900 text-slate-500 border border-slate-800'}`}>
            Reports ({reports.length})
          </button>
        </div>
      </div>

      {activeView === 'generate' ? (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
          <div className="xl:col-span-4 space-y-4">
            <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-5 rounded-2xl shadow-xl">
              <h4 className="text-[10px] font-black text-white uppercase tracking-[0.2em] mb-4">Configuration</h4>
              <div className="space-y-3">
                <div>
                  <label className="text-[8px] font-bold text-text-dim uppercase tracking-widest block mb-1">Title</label>
                  <input className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono"
                    value={title} onChange={e => setTitle(e.target.value)} />
                </div>
                <div>
                  <label className="text-[8px] font-bold text-text-dim uppercase tracking-widest block mb-1">Format</label>
                  <select className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs"
                    value={fmt} onChange={e => setFmt(e.target.value)}>
                    <option value="md">Markdown</option>
                    <option value="html">HTML</option>
                  </select>
                </div>
                <div>
                  <label className="text-[8px] font-bold text-text-dim uppercase tracking-widest block mb-1">Findings JSON</label>
                  <textarea className="w-full bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono h-32 resize-none"
                    value={findingsJson} onChange={e => setFindingsJson(e.target.value)}
                    placeholder='[{"title":"Example","severity":"high"}]' />
                </div>
                <button onClick={doGenerate} disabled={busy || !backendOnline}
                  className="w-full py-3 bg-cyan-500/20 border border-cyan-500/30 rounded-xl text-[10px] font-bold text-cyan-300 uppercase tracking-widest">
                  {busy ? 'GENERATING...' : 'Generate Report'}
                </button>
                <button onClick={doEvidence} disabled={busy || !backendOnline}
                  className="w-full py-2.5 bg-purple-500/20 border border-purple-500/30 rounded-xl text-[10px] font-bold text-purple-300 uppercase tracking-widest">
                  Evidence Report
                </button>
                <button onClick={() => void doPdfDownload()} disabled={busy || !backendOnline}
                  className="w-full py-2.5 bg-emerald-500/15 border border-emerald-500/30 rounded-xl text-[10px] font-bold text-emerald-200 uppercase tracking-widest flex items-center justify-center gap-1.5">
                  <Download className="w-3.5 h-3.5" /> Export PDF Report
                </button>
              </div>
            </div>
          </div>

          <div className="xl:col-span-8">
            <div className="bg-black/60 border border-slate-800/80 rounded-2xl min-h-[400px] flex flex-col shadow-2xl overflow-hidden">
              <div className="p-4 border-b border-slate-800/50 bg-slate-900/40">
                <span className="text-[10px] font-black text-white uppercase tracking-widest">Output</span>
              </div>
              <div className="flex-1 p-4 font-mono text-[11px] text-slate-300 overflow-y-auto custom-scrollbar">
                {!result ? (
                  <div className="flex flex-col items-center justify-center h-64 opacity-30 italic space-y-4">
                    <FileText className="w-12 h-12" />
                    <p className="tracking-[0.2em] uppercase font-black text-xs">Configure and generate a report</p>
                  </div>
                ) : (
                  <pre className="whitespace-pre-wrap"><code>{JSON.stringify(result, null, 2)}</code></pre>
                )}
              </div>
            </div>
          </div>
        </div>
      ) : (
        <div className="bg-black/60 border border-slate-800/80 rounded-2xl min-h-[400px] flex flex-col shadow-2xl overflow-hidden">
          <div className="p-4 border-b border-slate-800/50 bg-slate-900/40">
            <span className="text-[10px] font-black text-white uppercase tracking-widest">Generated Reports</span>
          </div>
          <div className="flex-1 p-4 overflow-y-auto custom-scrollbar">
            {reports.length === 0 ? (
              <div className="flex flex-col items-center justify-center h-64 opacity-30 italic space-y-4">
                <FileText className="w-12 h-12" />
                <p className="tracking-[0.2em] uppercase font-black text-xs">No reports generated yet</p>
              </div>
            ) : (
              <div className="space-y-2">
                {reports.map((r, i) => (
                  <div key={i} className="flex items-center justify-between p-3 bg-slate-800/40 rounded-xl border border-slate-700/50">
                    <div className="flex items-center gap-2">
                      <FileText className="w-4 h-4 text-cyan-400" />
                      <span className="text-[11px] text-slate-300 font-mono">{r}</span>
                    </div>
                    <button
                      type="button"
                      onClick={() => void doDownloadSaved(r)}
                      aria-label={`Download ${r}`}
                      className="px-2 py-1 rounded bg-cyan-500/10 hover:bg-cyan-500/20 border border-cyan-500/30 text-cyan-300 text-[10px] font-mono flex items-center gap-1"
                    >
                      <Download className="w-3 h-3" /> Download
                    </button>
                  </div>
                ))}
              </div>
            )}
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
