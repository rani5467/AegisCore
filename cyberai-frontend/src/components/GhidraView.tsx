import React, { useState, useCallback, useEffect } from 'react';
import {
  FileCode, List, Search, Crosshair, Edit3, MessageSquare, Cpu, Shield,
  Upload, Copy, ChevronRight, ChevronDown, Database, CheckCircle2, AlertCircle,
  RefreshCw, Play, Sparkles, Terminal as TermIcon
} from 'lucide-react';
import {
  ghidraGetStatus,
  ghidraAnalyze, ghidraListFunctions, ghidraListStrings, ghidraListSegments,
  ghidraListImports, ghidraListExports, ghidraDecompile, ghidraXrefs,
  ghidraRenameFunction, ghidraSetComment, ghidraRenameVariable,
  ghidraSetVariableType, ghidraSetPrototype, ghidraSearchFunctions,
  ghidraDisassemble, ghidraListClasses, ghidraListDataItems,
  ghidraRenameData, ghidraDecompileByAddress, ghidraFunctionByAddress,
  ghidraListStringsFiltered,
  uploadFile,
} from '../services/api';
import SkeletonLoader from './SkeletonLoader';

type TabId = 'browser' | 'decompile' | 'xrefs' | 'strings' | 'segments' | 'imports' | 'tools' | 'disassembly' | 'classes-data';

export default function GhidraView({ backendOnline }: { backendOnline: boolean }) {
  const [binaryPath, setBinaryPath] = useState('');
  const [activeTab, setActiveTab] = useState<TabId>('browser');
  const [functions, setFunctions] = useState<any[]>([]);
  const [strings, setStrings] = useState<any[]>([]);
  const [segments, setSegments] = useState<any[]>([]);
  const [imports, setImports] = useState<any[]>([]);
  const [exports, setExports] = useState<any[]>([]);
  const [decompiled, setDecompiled] = useState('');
  const [xrefData, setXrefData] = useState<any>(null);
  const [disassembly, setDisassembly] = useState<any[]>([]);
  const [classes, setClasses] = useState<any[]>([]);
  const [dataItems, setDataItems] = useState<any[]>([]);
  const [output, setOutput] = useState('');
  const [busy, setBusy] = useState(false);
  const [expandedFunc, setExpandedFunc] = useState<string | null>(null);
  const [searchPattern, setSearchPattern] = useState('');
  const [stringFilter, setStringFilter] = useState('');
  const [funcFilter, setFuncFilter] = useState('');
  const [expandedClass, setExpandedClass] = useState<string | null>(null);
  const [engineStatus, setEngineStatus] = useState<any>(null);
  const [statusLoading, setStatusLoading] = useState(false);
  const [dragActive, setDragActive] = useState(false);
  const [uploadingBinary, setUploadingBinary] = useState(false);

  const [toolMode, setToolMode] = useState<'rename-func' | 'set-comment' | 'rename-var' | 'set-var-type' | 'set-proto' | 'decompile-addr' | 'func-by-addr' | 'rename-data'>('rename-func');
  const [toolForm, setToolForm] = useState({
    oldName: '', newName: '', address: '', comment: '', commentType: 'plate',
    functionName: '', varName: '', typeStr: '', returnType: '', paramsJson: '[]',
  });

  const loadStatus = useCallback(async () => {
    setStatusLoading(true);
    try {
      const res = await ghidraGetStatus();
      setEngineStatus(res);
      if (res?.sample_target && !binaryPath) {
        setBinaryPath(res.sample_target);
      }
    } catch (e: any) {
      console.warn('Failed to load Ghidra status:', e);
    }
    setStatusLoading(false);
  }, [binaryPath]);

  useEffect(() => {
    if (backendOnline) {
      loadStatus();
    }
  }, [backendOnline, loadStatus]);

  const handleBinaryUpload = useCallback(async (file: File) => {
    if (!file || !backendOnline) return;
    setUploadingBinary(true);
    setOutput(`[~] Uploading ${file.name} (${file.size} bytes) to tenant RE sandbox...`);
    try {
      const res = await uploadFile(file, 'binary');
      if (res?.filepath) {
        setBinaryPath(res.filepath);
        setOutput(`[+] Uploaded ${res.filename} (SHA-256: ${String(res.sha256 || '').slice(0, 16)}...) -> ${res.filepath}`);
        const funcs = await ghidraListFunctions(res.filepath);
        if (Array.isArray(funcs)) {
          setFunctions(funcs);
          setActiveTab('browser');
        }
      }
    } catch (e: any) {
      setOutput(`[!] Upload failed: ${e?.message || 'Unknown error'}`);
    } finally {
      setUploadingBinary(false);
      setDragActive(false);
    }
  }, [backendOnline]);

  const loadFunctions = useCallback(async () => {
    if (!binaryPath) return;
    setBusy(true);
    try {
      const res = await ghidraListFunctions(binaryPath);
      if (Array.isArray(res)) {
        setFunctions(res);
        setOutput(`[+] Loaded ${res.length} functions`);
      } else {
        setFunctions([]);
        setOutput(`[!] ${res?.error || 'Failed to load functions'}`);
      }
    } catch (e: any) {
      setFunctions([]);
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [binaryPath]);

  const loadStrings = useCallback(async () => {
    if (!binaryPath) return;
    setBusy(true);
    try {
      const res = stringFilter ? await ghidraListStringsFiltered(binaryPath, stringFilter) : await ghidraListStrings(binaryPath);
      if (Array.isArray(res)) {
        setStrings(res);
        setOutput(`[+] Loaded ${res.length} strings${stringFilter ? ` (filter: "${stringFilter}")` : ''}`);
      } else {
        setStrings([]);
        setOutput(`[!] ${res?.error || 'Failed to load strings'}`);
      }
    } catch (e: any) {
      setStrings([]);
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [binaryPath, stringFilter]);

  const loadSegments = useCallback(async () => {
    if (!binaryPath) return;
    setBusy(true);
    try {
      const res = await ghidraListSegments(binaryPath);
      if (Array.isArray(res)) {
        setSegments(res);
        setOutput(`[+] Loaded ${res.length} segments`);
      } else {
        setSegments([]);
        setOutput(`[!] ${res?.error || 'Failed to load segments'}`);
      }
    } catch (e: any) {
      setSegments([]);
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [binaryPath]);

  const loadImports = useCallback(async () => {
    if (!binaryPath) return;
    setBusy(true);
    try {
      const res = await ghidraListImports(binaryPath);
      if (Array.isArray(res)) {
        setImports(res);
        setOutput(`[+] Loaded ${res.length} imports`);
      } else {
        setImports([]);
        setOutput(`[!] ${res?.error || 'Failed to load imports'}`);
      }
    } catch (e: any) {
      setImports([]);
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [binaryPath]);

  const loadExports = useCallback(async () => {
    if (!binaryPath) return;
    setBusy(true);
    try {
      const res = await ghidraListExports(binaryPath);
      if (Array.isArray(res)) {
        setExports(res);
        setOutput(`[+] Loaded ${res.length} exports`);
      } else {
        setExports([]);
        setOutput(`[!] ${res?.error || 'Failed to load exports'}`);
      }
    } catch (e: any) {
      setExports([]);
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [binaryPath]);

  const doAnalyze = useCallback(async () => {
    if (!binaryPath) return;
    setBusy(true);
    try {
      const res = await ghidraAnalyze(binaryPath);
      setOutput(JSON.stringify(res, null, 2));
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [binaryPath]);

  const doDecompile = useCallback(async (funcName: string) => {
    if (!binaryPath) return;
    setBusy(true);
    try {
      const res = await ghidraDecompile(binaryPath, funcName);
      setActiveTab('decompile');
      setDecompiled(typeof res === 'string' ? res : (res.error || JSON.stringify(res, null, 2)));
      setOutput(`[+] Decompiled: ${funcName}`);
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [binaryPath]);

  const doXrefs = useCallback(async (address: string) => {
    if (!binaryPath) return;
    setBusy(true);
    try {
      const res = await ghidraXrefs(binaryPath, address);
      setActiveTab('xrefs');
      setXrefData(res);
      setOutput(`[+] Xrefs for ${address}`);
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [binaryPath]);

  const doSearch = useCallback(async () => {
    if (!binaryPath || !searchPattern) return;
    setBusy(true);
    try {
      const res = await ghidraSearchFunctions(binaryPath, searchPattern);
      if (Array.isArray(res)) {
        setFunctions(res);
        setActiveTab('browser');
        setOutput(`[+] Found ${res.length} functions matching "${searchPattern}"`);
      } else {
        setFunctions([]);
        setOutput(`[!] ${res?.error || 'Search failed'}`);
      }
    } catch (e: any) {
      setFunctions([]);
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [binaryPath, searchPattern]);

  const loadDisassembly = useCallback(async (funcName?: string) => {
    if (!binaryPath) return;
    const name = funcName || toolForm.functionName;
    if (!name) { setOutput('[!] Provide a function name'); return; }
    setBusy(true);
    try {
      const res = await ghidraDisassemble(binaryPath, name);
      if (Array.isArray(res)) {
        setDisassembly(res);
        setActiveTab('disassembly');
        setOutput(`[+] Disassembled: ${name} (${res.length} instructions)`);
      } else {
        setDisassembly([]);
        setOutput(`[!] ${res?.error || 'Disassembly failed'}`);
      }
    } catch (e: any) {
      setDisassembly([]);
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [binaryPath, toolForm.functionName]);

  const loadClasses = useCallback(async () => {
    if (!binaryPath) return;
    setBusy(true);
    try {
      const res = await ghidraListClasses(binaryPath);
      if (Array.isArray(res)) {
        setClasses(res);
        setActiveTab('classes-data');
        setOutput(`[+] Loaded ${res.length} classes/namespaces`);
      } else {
        setClasses([]);
        setOutput(`[!] ${res?.error || 'Failed to load classes'}`);
      }
    } catch (e: any) {
      setClasses([]);
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [binaryPath]);

  const loadDataItems = useCallback(async () => {
    if (!binaryPath) return;
    setBusy(true);
    try {
      const res = await ghidraListDataItems(binaryPath);
      if (Array.isArray(res)) {
        setDataItems(res);
        setActiveTab('classes-data');
        setOutput(`[+] Loaded ${res.length} data items`);
      } else {
        setDataItems([]);
        setOutput(`[!] ${res?.error || 'Failed to load data items'}`);
      }
    } catch (e: any) {
      setDataItems([]);
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [binaryPath]);

  const doDecompileByAddress = useCallback(async () => {
    if (!binaryPath || !toolForm.address) return;
    setBusy(true);
    try {
      const res = await ghidraDecompileByAddress(binaryPath, toolForm.address);
      setActiveTab('decompile');
      setDecompiled(typeof res === 'string' ? res : (res.decompiled || res.error || JSON.stringify(res, null, 2)));
      setOutput(`[+] Decompiled by address: ${toolForm.address}`);
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [binaryPath, toolForm.address]);

  const doFunctionByAddress = useCallback(async () => {
    if (!binaryPath || !toolForm.address) return;
    setBusy(true);
    try {
      const res = await ghidraFunctionByAddress(binaryPath, toolForm.address);
      setOutput(JSON.stringify(res, null, 2));
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [binaryPath, toolForm.address]);

  const doRenameData = useCallback(async () => {
    if (!binaryPath || !toolForm.address || !toolForm.newName) return;
    setBusy(true);
    try {
      const res = await ghidraRenameData(binaryPath, toolForm.address, toolForm.newName);
      setOutput(JSON.stringify(res, null, 2));
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [binaryPath, toolForm]);

  const doRenameFunction = useCallback(async () => {
    if (!binaryPath || !toolForm.oldName || !toolForm.newName) return;
    setBusy(true);
    try {
      const res = await ghidraRenameFunction(binaryPath, toolForm.oldName, toolForm.newName);
      setOutput(JSON.stringify(res, null, 2));
      await loadFunctions();
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [binaryPath, toolForm, loadFunctions]);

  const doSetComment = useCallback(async () => {
    if (!binaryPath || !toolForm.address) return;
    setBusy(true);
    try {
      const res = await ghidraSetComment(binaryPath, toolForm.address, toolForm.comment, toolForm.commentType);
      setOutput(JSON.stringify(res, null, 2));
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [binaryPath, toolForm]);

  const doRenameVariable = useCallback(async () => {
    if (!binaryPath || !toolForm.functionName || !toolForm.oldName || !toolForm.newName) return;
    setBusy(true);
    try {
      const res = await ghidraRenameVariable(binaryPath, toolForm.functionName, toolForm.oldName, toolForm.newName);
      setOutput(JSON.stringify(res, null, 2));
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [binaryPath, toolForm]);

  const doSetVariableType = useCallback(async () => {
    if (!binaryPath || !toolForm.functionName || !toolForm.varName || !toolForm.typeStr) return;
    setBusy(true);
    try {
      const res = await ghidraSetVariableType(binaryPath, toolForm.functionName, toolForm.varName, toolForm.typeStr);
      setOutput(JSON.stringify(res, null, 2));
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [binaryPath, toolForm]);

  const doSetPrototype = useCallback(async () => {
    if (!binaryPath || !toolForm.functionName || !toolForm.returnType) return;
    setBusy(true);
    try {
      const res = await ghidraSetPrototype(binaryPath, toolForm.functionName, toolForm.returnType, toolForm.paramsJson);
      setOutput(JSON.stringify(res, null, 2));
    } catch (e: any) {
      setOutput(`[!] Error: ${e.message}`);
    }
    setBusy(false);
  }, [binaryPath, toolForm]);

  const navTabs: { id: TabId; label: string; icon: React.ReactNode }[] = [
    { id: 'browser', label: 'Function Browser', icon: <List className="w-3 h-3" /> },
    { id: 'disassembly', label: 'Disassembly', icon: <Cpu className="w-3 h-3" /> },
    { id: 'decompile', label: 'Decompile', icon: <FileCode className="w-3 h-3" /> },
    { id: 'xrefs', label: 'Xrefs', icon: <Crosshair className="w-3 h-3" /> },
    { id: 'strings', label: 'Strings', icon: <MessageSquare className="w-3 h-3" /> },
    { id: 'segments', label: 'Segments', icon: <Shield className="w-3 h-3" /> },
    { id: 'imports', label: 'Imports/Exports', icon: <Upload className="w-3 h-3" /> },
    { id: 'classes-data', label: 'Classes/Data', icon: <Database className="w-3 h-3" /> },
    { id: 'tools', label: 'RE Tools', icon: <Edit3 className="w-3 h-3" /> },
  ];

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      <div className="flex justify-between items-center mb-6">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">Ghidra RE Lab</h2>
          <div className="flex items-center gap-2 text-xs text-text-dim">
            <Cpu className="w-3 h-3 text-nexus-blue" />
            Headless Decompiler & Reverse Engineering Pipeline
          </div>
        </div>
      </div>

      {/* Engine Status HUD Banner */}
      <div className="bg-panel/30 backdrop-blur-md border border-slate-800/80 rounded-2xl p-4 flex flex-col md:flex-row md:items-center justify-between gap-4 shadow-xl">
        <div className="flex items-center gap-3">
          <div className={`w-10 h-10 rounded-xl flex items-center justify-center shrink-0 border ${
            engineStatus?.engine === 'ghidra'
              ? 'bg-purple-500/10 border-purple-500/30 text-purple-400'
              : 'bg-cyan-500/10 border-cyan-500/30 text-cyan-400'
          }`}>
            <Cpu className="w-5 h-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="text-xs font-black uppercase tracking-wider text-white">
                Engine: {engineStatus?.engine === 'ghidra' ? 'Ghidra Headless AST' : 'Linux Binutils RE Hybrid'}
              </span>
              <span className={`px-2 py-0.5 rounded text-[9px] font-mono uppercase tracking-widest border ${
                engineStatus?.status === 'ready'
                  ? 'bg-cyber-lime/10 border-cyber-lime/30 text-cyber-lime'
                  : 'bg-amber-500/10 border-amber-500/30 text-amber-300'
              }`}>
                {engineStatus?.status || 'INITIALIZING'}
              </span>
            </div>
            <p className="text-[11px] text-text-dim mt-0.5">
              {engineStatus?.engine === 'ghidra'
                ? 'Full AST decompilation & Java headless daemon active.'
                : 'Native binutils pipeline active (objdump, readelf, nm, strings) with disassembly & cross-references.'}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          {engineStatus?.tools && Object.entries(engineStatus.tools).map(([tool, ok]) => (
            <span
              key={tool}
              className={`px-2 py-0.5 rounded-lg text-[10px] font-mono flex items-center gap-1 border ${
                ok
                  ? 'bg-emerald-500/10 border-emerald-500/20 text-emerald-400'
                  : 'bg-slate-800/50 border-slate-700 text-slate-500'
              }`}
            >
              {ok ? <CheckCircle2 className="w-2.5 h-2.5" /> : <AlertCircle className="w-2.5 h-2.5" />}
              {tool}
            </span>
          ))}
          <button
            onClick={loadStatus}
            disabled={statusLoading}
            className="p-1.5 rounded-lg bg-slate-800/60 hover:bg-slate-700/60 text-slate-400 hover:text-white border border-slate-700/50 transition-all text-xs"
            title="Refresh engine status"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${statusLoading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        <div className="xl:col-span-3 space-y-4">
          <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-5 rounded-2xl shadow-xl">
            <h4 className="text-[10px] font-black text-white uppercase tracking-[0.2em] mb-4 flex items-center gap-2">
              <Upload className="w-3.5 h-3.5 text-nexus-blue" /> Binary Target
            </h4>
            <div className="space-y-3">
              <label
                onDragOver={(e) => { e.preventDefault(); setDragActive(true); }}
                onDragLeave={() => setDragActive(false)}
                onDrop={(e) => {
                  e.preventDefault();
                  setDragActive(false);
                  const f = e.dataTransfer?.files?.[0];
                  if (f) void handleBinaryUpload(f);
                }}
                className={`block border-2 border-dashed rounded-xl p-4 text-center cursor-pointer transition-all ${
                  dragActive
                    ? 'border-cyan-400 bg-cyan-500/10'
                    : 'border-slate-700/80 hover:border-nexus-blue/60 bg-ink/40'
                }`}
              >
                <input
                  type="file"
                  className="hidden"
                  disabled={!backendOnline || uploadingBinary}
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    if (f) void handleBinaryUpload(f);
                    e.target.value = '';
                  }}
                />
                <Upload className="w-5 h-5 mx-auto mb-1.5 text-cyan-400" />
                <div className="text-xs font-semibold text-white">
                  {uploadingBinary ? 'Uploading binary...' : 'Drop ELF / Binary or Click to Upload'}
                </div>
                <div className="text-[10px] text-slate-400 font-mono mt-0.5">
                  Stored cleanly inside isolated tenant workspace partition
                </div>
              </label>

              <div>
                <label className="text-[10px] font-bold text-slate-300 uppercase tracking-widest block mb-2">Binary Path</label>
                <input
                  className="w-full bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none transition-all font-mono text-xs"
                  value={binaryPath}
                  onChange={e => setBinaryPath(e.target.value)}
                  placeholder="/path/to/binary"
                />
              </div>

              {engineStatus?.sample_target && (
                <button
                  type="button"
                  onClick={() => {
                    setBinaryPath(engineStatus.sample_target);
                    setTimeout(() => {
                      ghidraListFunctions(engineStatus.sample_target).then(res => {
                        if (Array.isArray(res)) setFunctions(res);
                      });
                    }, 100);
                  }}
                  className="w-full py-2 px-3 bg-purple-500/10 hover:bg-purple-500/20 border border-purple-500/30 text-purple-300 rounded-xl text-[10px] font-bold flex items-center justify-center gap-2 transition-all"
                >
                  <Sparkles className="w-3 h-3 text-purple-400" />
                  Load Sample Crackme ({engineStatus.sample_target})
                </button>
              )}

              <button
                onClick={doAnalyze}
                disabled={busy || !backendOnline || !binaryPath}
                className="w-full py-3 bg-nexus-blue/20 hover:bg-nexus-blue/30 text-white font-black rounded-xl text-xs uppercase tracking-[0.2em] transition-all border border-nexus-blue/30"
              >
                {busy ? 'ANALYZING...' : 'Full Analysis'}
              </button>
            </div>
          </div>

          <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 p-4 rounded-2xl">
            <h4 className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-3 flex items-center gap-2">
              <Search className="w-3 h-3" /> Quick Actions
            </h4>
            <div className="space-y-2">
              <button onClick={loadFunctions} disabled={busy || !binaryPath} className="w-full text-left text-[10px] font-bold text-slate-400 hover:text-white px-3 py-2 rounded-lg bg-ink/40 hover:bg-ink/60 transition-all">📋 List Functions</button>
              <button onClick={loadClasses} disabled={busy || !binaryPath} className="w-full text-left text-[10px] font-bold text-slate-400 hover:text-white px-3 py-2 rounded-lg bg-ink/40 hover:bg-ink/60 transition-all">🏛️ List Classes</button>
              <button onClick={loadDataItems} disabled={busy || !binaryPath} className="w-full text-left text-[10px] font-bold text-slate-400 hover:text-white px-3 py-2 rounded-lg bg-ink/40 hover:bg-ink/60 transition-all">📊 List Data Items</button>
              <button onClick={loadStrings} disabled={busy || !binaryPath} className="w-full text-left text-[10px] font-bold text-slate-400 hover:text-white px-3 py-2 rounded-lg bg-ink/40 hover:bg-ink/60 transition-all">🔤 List Strings</button>
              <button onClick={loadSegments} disabled={busy || !binaryPath} className="w-full text-left text-[10px] font-bold text-slate-400 hover:text-white px-3 py-2 rounded-lg bg-ink/40 hover:bg-ink/60 transition-all">🧩 List Segments</button>
              <button onClick={loadImports} disabled={busy || !binaryPath} className="w-full text-left text-[10px] font-bold text-slate-400 hover:text-white px-3 py-2 rounded-lg bg-ink/40 hover:bg-ink/60 transition-all">📦 List Imports</button>
              <button onClick={loadExports} disabled={busy || !binaryPath} className="w-full text-left text-[10px] font-bold text-slate-400 hover:text-white px-3 py-2 rounded-lg bg-ink/40 hover:bg-ink/60 transition-all">📤 List Exports</button>
            </div>
          </div>

          <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 p-4 rounded-2xl">
            <h4 className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-3 flex items-center gap-2">
              <Search className="w-3 h-3" /> Search Functions
            </h4>
            <div className="flex gap-2">
              <input
                className="flex-1 bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl focus:border-nexus-blue outline-none transition-all font-mono text-xs"
                value={searchPattern}
                onChange={e => setSearchPattern(e.target.value)}
                placeholder="pattern..."
                onKeyDown={e => e.key === 'Enter' && doSearch()}
              />
              <button onClick={doSearch} disabled={busy || !binaryPath} className="px-3 py-2 bg-cyber-lime/20 text-cyber-lime rounded-xl border border-cyber-lime/30 text-xs font-bold hover:bg-cyber-lime/30 transition-all">
                Go
              </button>
            </div>
          </div>
        </div>

        <div className="xl:col-span-9 flex flex-col space-y-4">
          <div className="flex gap-1 flex-wrap">
            {navTabs.map(t => (
              <button
                key={t.id}
                onClick={() => setActiveTab(t.id)}
                className={`px-3 py-1.5 rounded-lg text-[10px] font-black uppercase tracking-widest transition-all flex items-center gap-1.5 ${
                  activeTab === t.id
                    ? 'bg-nexus-blue/20 text-white border border-nexus-blue/40'
                    : 'bg-slate-900 text-slate-500 border border-slate-800 hover:text-white'
                }`}
              >
                {t.icon} {t.label}
              </button>
            ))}
          </div>

          <div className="bg-black/60 border border-slate-800/80 rounded-2xl flex-1 flex flex-col shadow-2xl overflow-hidden min-h-[400px]">
            <div className="p-4 border-b border-slate-800/50 bg-slate-900/40 flex justify-between items-center">
              <span className="text-[10px] font-black text-white uppercase tracking-widest flex items-center gap-2">
                {navTabs.find(t => t.id === activeTab)?.icon}
                {navTabs.find(t => t.id === activeTab)?.label}
              </span>
              {output && (
                <div className="flex gap-3">
                  <button onClick={() => setOutput('')} className="text-[10px] font-bold text-slate-600 hover:text-white transition-all">CLEAR</button>
                </div>
              )}
            </div>

            <div className="flex-1 p-4 font-mono text-[11px] leading-relaxed text-slate-300 overflow-y-auto custom-scrollbar">
              {activeTab === 'browser' && (
                <div className="space-y-3">
                  {functions.length > 0 && (
                    <div className="flex gap-2 items-center pb-2 border-b border-slate-800/40">
                      <Search className="w-3.5 h-3.5 text-text-dim" />
                      <input
                        className="bg-transparent text-white placeholder:text-slate-600 outline-none text-xs w-full font-mono"
                        placeholder="Filter displayed functions by name or address..."
                        value={funcFilter}
                        onChange={e => setFuncFilter(e.target.value)}
                      />
                      {funcFilter && (
                        <button onClick={() => setFuncFilter('')} className="text-[10px] text-slate-500 hover:text-white">CLEAR</button>
                      )}
                    </div>
                  )}
                  {busy && functions.length === 0 ? (
                    <SkeletonLoader lines={5} className="my-2 p-2" />
                  ) : functions.length === 0 ? (
                    <div className="flex flex-col items-center justify-center h-64 text-slate-400 italic space-y-3">
                      <List className="w-10 h-10 text-slate-500" />
                      <p className="tracking-widest uppercase font-bold text-xs">Drop an ELF binary or load the sample crackme to begin</p>
                    </div>
                  ) : (
                    functions
                      .filter(f => !funcFilter || f.name.toLowerCase().includes(funcFilter.toLowerCase()) || f.address.toLowerCase().includes(funcFilter.toLowerCase()))
                      .map((f, i) => (
                      <div key={i} className="border border-slate-800/30 rounded-lg p-1.5 hover:border-slate-700/60 transition-all bg-slate-900/20">
                        <div className="flex items-center justify-between gap-2">
                          <div
                            onClick={() => setExpandedFunc(expandedFunc === f.name ? null : f.name)}
                            className="flex items-center gap-2 cursor-pointer flex-1"
                          >
                            {expandedFunc === f.name ? <ChevronDown className="w-3 h-3 text-nexus-blue" /> : <ChevronRight className="w-3 h-3 text-slate-600" />}
                            <span className="text-nexus-blue font-bold">{f.name}</span>
                            <span className="text-slate-500 text-[10px]">{f.address}</span>
                          </div>
                          <div className="flex items-center gap-1.5 shrink-0">
                            <button
                              onClick={() => doDecompile(f.name)}
                              className="px-2 py-0.5 rounded text-[10px] bg-cyber-lime/10 text-cyber-lime hover:bg-cyber-lime/20 border border-cyber-lime/30 transition-all"
                            >
                              Decompile
                            </button>
                            <button
                              onClick={() => loadDisassembly(f.name)}
                              className="px-2 py-0.5 rounded text-[10px] bg-amber-500/10 text-amber-300 hover:bg-amber-500/20 border border-amber-500/30 transition-all"
                            >
                              Disassemble
                            </button>
                            <button
                              onClick={() => doXrefs(f.address)}
                              className="px-2 py-0.5 rounded text-[10px] bg-purple-500/10 text-purple-300 hover:bg-purple-500/20 border border-purple-500/30 transition-all"
                            >
                              Xrefs
                            </button>
                          </div>
                        </div>
                      </div>
                    ))
                  )}
                </div>
              )}

              {activeTab === 'disassembly' && (
                disassembly.length > 0 ? (
                  <div className="space-y-0">
                    {disassembly.map((instr, i) => (
                      <div key={i} className="flex gap-3 px-2 py-0.5 hover:bg-slate-800/30 rounded text-[11px] font-mono">
                        <span className="text-slate-600 w-28 shrink-0">{instr.address}</span>
                        <span className="text-nexus-blue w-24 shrink-0">{instr.mnemonic}</span>
                        <span className="text-emerald-300 flex-1">{instr.operands}</span>
                        {instr.bytes && <span className="text-slate-600 w-32 text-right text-[9px]">{instr.bytes}</span>}
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="flex flex-col items-center justify-center h-64 opacity-30 italic space-y-4">
                    <Cpu className="w-12 h-12" />
                    <p className="tracking-[0.2em] uppercase font-black text-xs">Load a function to disassemble</p>
                  </div>
                )
              )}

              {activeTab === 'decompile' && (
                decompiled ? (
                  <pre className="whitespace-pre-wrap text-[11px] text-emerald-300"><code>{decompiled}</code></pre>
                ) : (
                  <div className="flex flex-col items-center justify-center h-64 opacity-30 italic space-y-4">
                    <FileCode className="w-12 h-12" />
                    <p className="tracking-[0.2em] uppercase font-black text-xs">Click a function to decompile</p>
                  </div>
                )
              )}

              {activeTab === 'xrefs' && (
                xrefData ? (
                  <div className="space-y-4">
                    <div>
                      <h5 className="text-[10px] font-bold text-cyber-lime uppercase tracking-widest mb-2">References To ({xrefData.references_to?.length || 0})</h5>
                      {(xrefData.references_to || []).map((r: any, i: number) => (
                        <div key={i} className="flex gap-4 px-2 py-1 hover:bg-slate-800/40 rounded">
                          <span className="text-nexus-blue">{r.from_address}</span>
                          <span className="text-slate-500">{r.reference_type}</span>
                        </div>
                      ))}
                    </div>
                    <div>
                      <h5 className="text-[10px] font-bold text-purple-400 uppercase tracking-widest mb-2">References From ({xrefData.references_from?.length || 0})</h5>
                      {(xrefData.references_from || []).map((r: any, i: number) => (
                        <div key={i} className="flex gap-4 px-2 py-1 hover:bg-slate-800/40 rounded">
                          <span className="text-nexus-blue">{r.to_address}</span>
                          <span className="text-slate-500">{r.reference_type}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                ) : (
                  <div className="flex flex-col items-center justify-center h-64 opacity-30 italic space-y-4">
                    <Crosshair className="w-12 h-12" />
                    <p className="tracking-[0.2em] uppercase font-black text-xs">Click a function address to view xrefs</p>
                  </div>
                )
              )}

              {activeTab === 'strings' && (
                <div className="space-y-3">
                  <div className="flex gap-2 items-center">
                    <input
                      className="flex-1 bg-ink/50 border border-slate-800 text-white p-2 rounded-lg focus:border-nexus-blue outline-none transition-all font-mono text-xs"
                      value={stringFilter}
                      onChange={e => setStringFilter(e.target.value)}
                      placeholder="Filter strings..."
                      onKeyDown={e => e.key === 'Enter' && loadStrings()}
                    />
                    <button onClick={loadStrings} disabled={busy || !binaryPath} className="px-3 py-2 bg-nexus-blue/20 text-nexus-blue rounded-lg border border-nexus-blue/30 text-xs font-bold hover:bg-nexus-blue/30 transition-all">Filter</button>
                  </div>
                  {strings.length === 0 ? (
                    <div className="flex flex-col items-center justify-center h-64 opacity-30 italic space-y-4">
                      <MessageSquare className="w-12 h-12" />
                      <p className="tracking-[0.2em] uppercase font-black text-xs">Load strings to begin</p>
                    </div>
                  ) : (
                    <div className="space-y-1">
                      {strings.map((s, i) => (
                        <div key={i} className="flex gap-4 px-2 py-0.5 hover:bg-slate-800/30 rounded text-[10px]">
                          <span className="text-slate-600 w-24 shrink-0">{s.address}</span>
                          <span className="text-emerald-300 truncate">{s.value}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {activeTab === 'segments' && (
                segments.length === 0 ? (
                  <div className="flex flex-col items-center justify-center h-64 opacity-30 italic space-y-4">
                    <Shield className="w-12 h-12" />
                    <p className="tracking-[0.2em] uppercase font-black text-xs">Load segments to begin</p>
                  </div>
                ) : (
                  <table className="w-full text-[11px]">
                    <thead>
                      <tr className="text-slate-500 text-[9px] uppercase tracking-widest">
                        <th className="text-left px-2 py-1">Name</th>
                        <th className="text-left px-2 py-1">Start</th>
                        <th className="text-left px-2 py-1">End</th>
                        <th className="text-left px-2 py-1">Size</th>
                        <th className="text-left px-2 py-1">Perms</th>
                      </tr>
                    </thead>
                    <tbody>
                      {segments.map((s, i) => (
                        <tr key={i} className="hover:bg-slate-800/30">
                          <td className="px-2 py-1 text-nexus-blue font-bold">{s.name}</td>
                          <td className="px-2 py-1 text-slate-400">{s.start}</td>
                          <td className="px-2 py-1 text-slate-400">{s.end}</td>
                          <td className="px-2 py-1 text-slate-400">{s.size}</td>
                          <td className="px-2 py-1 text-cyber-lime">{s.permissions}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )
              )}

              {activeTab === 'imports' && (
                <div className="space-y-4">
                  <div>
                    <h5 className="text-[10px] font-bold text-cyber-lime uppercase tracking-widest mb-2">Imports ({imports.length})</h5>
                    {imports.slice(0, 100).map((imp, i) => (
                      <div key={i} className="flex gap-4 px-2 py-0.5 hover:bg-slate-800/30 rounded text-[10px]">
                        <span className="text-slate-600 w-24 shrink-0">{imp.address}</span>
                        <span className="text-nexus-blue">{imp.name}</span>
                      </div>
                    ))}
                  </div>
                  <div>
                    <h5 className="text-[10px] font-bold text-purple-400 uppercase tracking-widest mb-2">Exports ({exports.length})</h5>
                    {exports.slice(0, 100).map((exp, i) => (
                      <div key={i} className="flex gap-4 px-2 py-0.5 hover:bg-slate-800/30 rounded text-[10px]">
                        <span className="text-slate-600 w-24 shrink-0">{exp.address}</span>
                        <span className="text-purple-300">{exp.name}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {activeTab === 'classes-data' && (
                <div className="space-y-6">
                  <div>
                    <h5 className="text-[10px] font-bold text-amber-400 uppercase tracking-widest mb-3">Classes / Namespaces ({classes.length})</h5>
                    {classes.length === 0 ? (
                      <div className="text-slate-500 text-[10px] italic">No classes found. Load with Quick Actions.</div>
                    ) : (
                      <div className="space-y-1">
                        {classes.map((c, i) => (
                          <div key={i}>
                            <div
                              onClick={() => setExpandedClass(expandedClass === c.name ? null : c.name)}
                              className="flex items-center gap-2 px-3 py-1.5 rounded-lg hover:bg-slate-800/50 cursor-pointer transition-all"
                            >
                              {expandedClass === c.name ? <ChevronDown className="w-3 h-3 text-amber-400" /> : <ChevronRight className="w-3 h-3 text-slate-600" />}
                              <span className="text-amber-400 font-bold">{c.name}</span>
                              <span className="text-slate-600 text-[10px]">({c.symbol_count} symbols)</span>
                            </div>
                            {expandedClass === c.name && c.methods?.length > 0 && (
                              <div className="ml-6 mb-1 space-y-0.5">
                                {c.methods.map((m: string, j: number) => (
                                  <div key={j} className="text-[10px] text-slate-400 px-2 py-0.5">▸ {m}</div>
                                ))}
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                  <div>
                    <h5 className="text-[10px] font-bold text-cyan-400 uppercase tracking-widest mb-3">Data Items ({dataItems.length})</h5>
                    {dataItems.length === 0 ? (
                      <div className="text-slate-500 text-[10px] italic">No data items loaded. Use Quick Actions.</div>
                    ) : (
                      <div className="space-y-1">
                        {dataItems.map((d, i) => (
                          <div key={i} className="flex gap-3 px-2 py-0.5 hover:bg-slate-800/30 rounded text-[10px]">
                            <span className="text-slate-600 w-24 shrink-0">{d.address}</span>
                            <span className="text-cyan-300 w-28 shrink-0">{d.name || '(unnamed)'}</span>
                            <span className="text-slate-400 w-16 shrink-0">{d.type}</span>
                            <span className="text-emerald-300 truncate">{d.value}</span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              )}

              {activeTab === 'tools' && (
                <div className="space-y-6 p-2">
                  <div className="flex flex-wrap gap-2">
                    {(['rename-func', 'set-comment', 'rename-var', 'set-var-type', 'set-proto', 'decompile-addr', 'func-by-addr', 'rename-data'] as const).map(m => (
                      <button
                        key={m}
                        onClick={() => setToolMode(m)}
                        className={`px-3 py-1.5 rounded-lg text-[9px] font-black uppercase tracking-widest transition-all ${
                          toolMode === m ? 'bg-nexus-blue/20 text-white border border-nexus-blue/40' : 'bg-slate-900 text-slate-500 border border-slate-800'
                        }`}
                      >
                        {m.replace(/-/g, ' ')}
                      </button>
                    ))}
                  </div>

                  {toolMode === 'rename-func' && (
                    <div className="grid grid-cols-2 gap-3 max-w-lg">
                      <input className="bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono" placeholder="Old name" value={toolForm.oldName} onChange={e => setToolForm(p => ({ ...p, oldName: e.target.value }))} />
                      <input className="bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono" placeholder="New name" value={toolForm.newName} onChange={e => setToolForm(p => ({ ...p, newName: e.target.value }))} />
                      <button onClick={doRenameFunction} className="col-span-2 py-2 bg-nexus-blue/20 border border-nexus-blue/30 rounded-xl text-xs font-bold text-white hover:bg-nexus-blue/30">Rename Function</button>
                    </div>
                  )}

                  {toolMode === 'set-comment' && (
                    <div className="grid grid-cols-2 gap-3 max-w-lg">
                      <input className="bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono" placeholder="Address" value={toolForm.address} onChange={e => setToolForm(p => ({ ...p, address: e.target.value }))} />
                      <select className="bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs" value={toolForm.commentType} onChange={e => setToolForm(p => ({ ...p, commentType: e.target.value }))}>
                        <option value="plate">Plate</option>
                        <option value="pre">Pre</option>
                        <option value="post">Post</option>
                        <option value="eol">EOL</option>
                        <option value="repeatable">Repeatable</option>
                      </select>
                      <textarea className="col-span-2 bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono h-20" placeholder="Comment text" value={toolForm.comment} onChange={e => setToolForm(p => ({ ...p, comment: e.target.value }))} />
                      <button onClick={doSetComment} className="col-span-2 py-2 bg-nexus-blue/20 border border-nexus-blue/30 rounded-xl text-xs font-bold text-white hover:bg-nexus-blue/30">Set Comment</button>
                    </div>
                  )}

                  {toolMode === 'rename-var' && (
                    <div className="grid grid-cols-2 gap-3 max-w-lg">
                      <input className="bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono" placeholder="Function name" value={toolForm.functionName} onChange={e => setToolForm(p => ({ ...p, functionName: e.target.value }))} />
                      <input className="bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono" placeholder="Old var name" value={toolForm.oldName} onChange={e => setToolForm(p => ({ ...p, oldName: e.target.value }))} />
                      <input className="bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono" placeholder="New var name" value={toolForm.newName} onChange={e => setToolForm(p => ({ ...p, newName: e.target.value }))} />
                      <button onClick={doRenameVariable} className="col-span-2 py-2 bg-nexus-blue/20 border border-nexus-blue/30 rounded-xl text-xs font-bold text-white hover:bg-nexus-blue/30">Rename Variable</button>
                    </div>
                  )}

                  {toolMode === 'set-var-type' && (
                    <div className="grid grid-cols-2 gap-3 max-w-lg">
                      <input className="bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono" placeholder="Function name" value={toolForm.functionName} onChange={e => setToolForm(p => ({ ...p, functionName: e.target.value }))} />
                      <input className="bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono" placeholder="Var name" value={toolForm.varName} onChange={e => setToolForm(p => ({ ...p, varName: e.target.value }))} />
                      <input className="bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono" placeholder="Type (e.g. int, char*)" value={toolForm.typeStr} onChange={e => setToolForm(p => ({ ...p, typeStr: e.target.value }))} />
                      <button onClick={doSetVariableType} className="col-span-2 py-2 bg-nexus-blue/20 border border-nexus-blue/30 rounded-xl text-xs font-bold text-white hover:bg-nexus-blue/30">Set Variable Type</button>
                    </div>
                  )}

                  {toolMode === 'set-proto' && (
                    <div className="grid grid-cols-2 gap-3 max-w-lg">
                      <input className="bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono" placeholder="Function name" value={toolForm.functionName} onChange={e => setToolForm(p => ({ ...p, functionName: e.target.value }))} />
                      <input className="bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono" placeholder="Return type" value={toolForm.returnType} onChange={e => setToolForm(p => ({ ...p, returnType: e.target.value }))} />
                      <textarea className="col-span-2 bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono h-16" placeholder='Params JSON: [{"name":"a","type":"int"}]' value={toolForm.paramsJson} onChange={e => setToolForm(p => ({ ...p, paramsJson: e.target.value }))} />
                      <button onClick={doSetPrototype} className="col-span-2 py-2 bg-nexus-blue/20 border border-nexus-blue/30 rounded-xl text-xs font-bold text-white hover:bg-nexus-blue/30">Set Prototype</button>
                    </div>
                  )}

                  {toolMode === 'decompile-addr' && (
                    <div className="grid grid-cols-2 gap-3 max-w-lg">
                      <input className="col-span-2 bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono" placeholder="Address" value={toolForm.address} onChange={e => setToolForm(p => ({ ...p, address: e.target.value }))} />
                      <button onClick={doDecompileByAddress} className="col-span-2 py-2 bg-cyber-lime/20 border border-cyber-lime/30 rounded-xl text-xs font-bold text-white hover:bg-cyber-lime/30">Decompile by Address</button>
                    </div>
                  )}

                  {toolMode === 'func-by-addr' && (
                    <div className="grid grid-cols-2 gap-3 max-w-lg">
                      <input className="col-span-2 bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono" placeholder="Address" value={toolForm.address} onChange={e => setToolForm(p => ({ ...p, address: e.target.value }))} />
                      <button onClick={doFunctionByAddress} className="col-span-2 py-2 bg-purple-600/20 border border-purple-600/30 rounded-xl text-xs font-bold text-white hover:bg-purple-600/30">Get Function by Address</button>
                    </div>
                  )}

                  {toolMode === 'rename-data' && (
                    <div className="grid grid-cols-2 gap-3 max-w-lg">
                      <input className="bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono" placeholder="Address" value={toolForm.address} onChange={e => setToolForm(p => ({ ...p, address: e.target.value }))} />
                      <input className="bg-ink/50 border border-slate-800 text-white p-2.5 rounded-xl text-xs font-mono" placeholder="New name" value={toolForm.newName} onChange={e => setToolForm(p => ({ ...p, newName: e.target.value }))} />
                      <button onClick={doRenameData} className="col-span-2 py-2 bg-amber-600/20 border border-amber-600/30 rounded-xl text-xs font-bold text-white hover:bg-amber-600/30">Rename Data</button>
                    </div>
                  )}
                </div>
              )}

              {output && activeTab !== 'browser' && activeTab !== 'disassembly' && activeTab !== 'decompile' && activeTab !== 'xrefs' && activeTab !== 'strings' && activeTab !== 'segments' && activeTab !== 'imports' && activeTab !== 'classes-data' && activeTab !== 'tools' && (
                <pre className="text-[10px]"><code>{output}</code></pre>
              )}
            </div>
          </div>

          {output && (
            <div className="bg-black/40 border border-slate-800/50 p-3 rounded-xl max-h-32 overflow-y-auto">
              <pre className="text-[10px] text-slate-400"><code>{output}</code></pre>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
