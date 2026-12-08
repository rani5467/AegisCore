import React, { useState, useCallback, useEffect } from 'react';
import { Upload, FileCode, AlertTriangle, List, Shield, ChevronRight, ChevronDown, Copy, CheckCircle2, Zap, Download, RefreshCw } from 'lucide-react';
import {
  downloadUploadedFile,
  fileUploadBypasses,
  fileUploadPrepare,
  fileUploadShells,
  fileUploadTest,
  listUploadedFiles,
} from '../services/api';

export default function FileUploadTest({ backendOnline }: { backendOnline: boolean }) {
  const [targetUrl, setTargetUrl] = useState('');
  const [fieldName, setFieldName] = useState('file');
  const [bypasses, setBypasses] = useState<any[]>([]);
  const [shells, setShells] = useState<Record<string, string>>({});
  const [uploadedFiles, setUploadedFiles] = useState<any[]>([]);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<any>(null);
  const [output, setOutput] = useState('');
  const [expandedBypass, setExpandedBypass] = useState<string | null>(null);

  const loadUploads = useCallback(async () => {
    try {
      const res = await listUploadedFiles();
      if (Array.isArray(res?.files)) setUploadedFiles(res.files);
    } catch {}
  }, []);

  useEffect(() => {
    (async () => {
      try {
        const [bRes, sRes] = await Promise.all([fileUploadBypasses(), fileUploadShells()]);
        if (bRes?.bypasses) setBypasses(bRes.bypasses);
        if (sRes?.shells) setShells(sRes.shells);
      } catch {}
    })();
    void loadUploads();
  }, [loadUploads]);

  const handleDownloadUpload = useCallback(async (filename: string) => {
    try {
      const blob = await downloadUploadedFile(filename);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(() => URL.revokeObjectURL(url), 10000);
    } catch (e: any) {
      setOutput(`[!] Download error: ${e.message}`);
    }
  }, []);

  const doTest = useCallback(async () => {
    if (!targetUrl) return;
    setBusy(true);
    setOutput(`[~] Testing file upload on ${targetUrl}...`);
    try {
      const res = await fileUploadTest(targetUrl, fieldName);
      setResult(res);
      setOutput(`[+] Upload test complete.`);
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [targetUrl, fieldName]);

  const doPrepare = useCallback(async () => {
    setBusy(true);
    try {
      const res = await fileUploadPrepare();
      setOutput(res?.result || '[+] Payloads prepared.');
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, []);

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      <div className="flex justify-between items-center mb-6">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">File Upload Testing</h2>
          <div className="flex items-center gap-2 text-xs text-text-dim">
            <Upload className="w-3 h-3 text-amber-400" />
            Unrestricted Upload Vulnerability Assessment
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        <div className="xl:col-span-3 space-y-4">
          <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-5 rounded-2xl shadow-xl">
            <h4 className="text-[10px] font-black text-white uppercase tracking-[0.2em] mb-4 flex items-center gap-2">
              <Upload className="w-3.5 h-3.5 text-amber-400" /> Test Config
            </h4>
            <div className="space-y-3">
              <div>
                <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">Target URL</label>
                <input className="w-full bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none transition-all font-mono text-xs"
                  value={targetUrl} onChange={e => setTargetUrl(e.target.value)} placeholder="https://target.com/upload" />
              </div>
              <div>
                <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">Form Field Name</label>
                <input className="w-full bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none transition-all font-mono text-xs"
                  value={fieldName} onChange={e => setFieldName(e.target.value)} placeholder="file" />
              </div>
              <button onClick={doTest} disabled={busy || !backendOnline || !targetUrl}
                className="w-full py-3 bg-amber-500/20 hover:bg-amber-500/30 text-amber-300 font-black rounded-xl text-xs uppercase tracking-[0.2em] transition-all border border-amber-500/30">
                {busy ? 'TESTING...' : 'Run Upload Test'}
              </button>
              <button onClick={doPrepare} disabled={busy || !backendOnline}
                className="w-full py-2.5 bg-cyan-400/20 border border-cyan-400/30 rounded-xl text-[10px] font-bold text-cyan-300 uppercase tracking-widest">
                Prepare Test Files
              </button>
            </div>
          </div>
        </div>

        <div className="xl:col-span-9 flex flex-col space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 p-4 rounded-2xl">
              <h4 className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-3 flex items-center gap-2">
                <AlertTriangle className="w-3 h-3 text-amber-400" /> Bypass Techniques ({bypasses.length})
              </h4>
              <div className="space-y-2">
                {bypasses.map((b, i) => (
                  <div key={i} className="border border-slate-800/50 rounded-lg overflow-hidden">
                    <div onClick={() => setExpandedBypass(expandedBypass === b.name ? null : b.name)}
                      className="flex items-center gap-2 px-3 py-2 bg-slate-800/30 hover:bg-slate-800/50 cursor-pointer transition-all">
                      {expandedBypass === b.name ? <ChevronDown className="w-3 h-3 text-nexus-blue" /> : <ChevronRight className="w-3 h-3 text-slate-600" />}
                      <span className="text-[9px] font-bold uppercase tracking-widest text-amber-300">{b.name.replace(/_/g, ' ')}</span>
                    </div>
                    {expandedBypass === b.name && (
                      <div className="p-3 space-y-1 text-[10px]">
                        <div className="text-slate-400">{b.description}</div>
                        <div className="flex items-center gap-2 mt-1">
                          <span className="text-nexus-blue">Payload:</span>
                          <code className="text-cyber-lime bg-black/40 px-2 py-0.5 rounded">{b.payload}</code>
                        </div>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>

            <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 p-4 rounded-2xl">
              <h4 className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-3 flex items-center gap-2">
                <FileCode className="w-3 h-3 text-cyan-400" /> Web Shells ({Object.keys(shells).length})
              </h4>
              <div className="space-y-2">
                {Object.entries(shells).map(([name, code]) => (
                  <div key={name} className="p-2 bg-black/40 border border-slate-800/50 rounded-lg">
                    <div className="flex items-center justify-between mb-1">
                      <span className="text-[9px] font-bold text-cyan-300 uppercase tracking-widest">{name.replace(/_/g, ' ')}</span>
                      <button onClick={() => navigator.clipboard.writeText(code)}
                        className="text-slate-600 hover:text-cyber-lime transition-colors">
                        <Copy className="w-3 h-3" />
                      </button>
                    </div>
                    <pre className="text-[8px] text-slate-400 whitespace-pre-wrap truncate">{code}</pre>
                  </div>
                ))}
              </div>
            </div>
          </div>

          <div className="bg-black/60 border border-slate-800/80 rounded-2xl flex-1 flex flex-col shadow-2xl overflow-hidden min-h-[250px]">
            <div className="p-4 border-b border-slate-800/50 bg-slate-900/40 flex justify-between items-center">
              <span className="text-[10px] font-black text-white uppercase tracking-widest">Test Output</span>
              {output && <button onClick={() => { setResult(null); setOutput(''); }} className="text-[10px] font-bold text-slate-600 hover:text-white">CLEAR</button>}
            </div>
            <div className="flex-1 p-4 font-mono text-[11px] text-slate-300 overflow-y-auto custom-scrollbar">
              {!result ? (
                <div className="flex flex-col items-center justify-center h-48 opacity-30 italic space-y-4">
                  <Upload className="w-12 h-12" />
                  <p className="tracking-[0.2em] uppercase font-black text-xs">Configure and run upload test</p>
                </div>
              ) : (
                <pre className="whitespace-pre-wrap"><code>{JSON.stringify(result, null, 2)}</code></pre>
              )}
            </div>
          </div>

          {output && (
            <div className="bg-black/40 border border-slate-800/50 p-3 rounded-xl max-h-24 overflow-y-auto">
              <pre className="text-[10px] text-slate-400"><code>{output}</code></pre>
            </div>
          )}

          {/* Stored Uploaded Artifacts */}
          <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 p-4 rounded-2xl space-y-3">
            <div className="flex items-center justify-between">
              <h4 className="text-[10px] font-bold text-text-dim uppercase tracking-widest flex items-center gap-2">
                <List className="w-3.5 h-3.5 text-cyan-400" /> Stored Artifacts ({uploadedFiles.length})
              </h4>
              <button
                type="button"
                onClick={() => void loadUploads()}
                className="px-2 py-1 rounded bg-ink/60 border border-slate-800 text-[10px] font-mono text-slate-300 hover:text-white flex items-center gap-1"
              >
                <RefreshCw className="w-3 h-3" /> Refresh
              </button>
            </div>
            {uploadedFiles.length === 0 ? (
              <div className="text-[11px] font-mono text-slate-500">No uploaded files stored yet.</div>
            ) : (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 max-h-40 overflow-y-auto custom-scrollbar">
                {uploadedFiles.map((f: any, idx: number) => {
                  const fname = typeof f === 'string' ? f : f?.stored_name || f?.filename || `artifact-${idx}`;
                  return (
                    <div key={fname} className="flex items-center justify-between p-2 rounded-lg bg-black/40 border border-slate-800/60 text-[11px] font-mono">
                      <span className="truncate text-slate-200">{fname}</span>
                      <button
                        type="button"
                        onClick={() => void handleDownloadUpload(fname)}
                        className="px-2 py-0.5 rounded bg-cyan-500/10 hover:bg-cyan-500/20 border border-cyan-500/30 text-cyan-300 text-[10px] flex items-center gap-1 shrink-0"
                      >
                        <Download className="w-3 h-3" /> Get
                      </button>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
