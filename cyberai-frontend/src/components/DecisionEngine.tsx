import React, { useState, useEffect, useCallback } from 'react';
import {
  Brain, Target, Crosshair, BarChart3, ChevronRight, ChevronDown,
  Shield, Zap, Cpu, AlertTriangle, CheckCircle2, Wrench, Search,
  FileText, Download, Copy, Check, Terminal, Layers, ArrowRight,
  ShieldAlert, RefreshCw, Sparkles, HelpCircle, Code, Award
} from 'lucide-react';
import {
  decisionProfile, decisionRecommendations, decisionComplexity,
  decisionDetectTech, decisionTechSignatures, decisionOptimizeParams,
  decisionParamPresets, decisionBuildChain, decisionChains,
  decisionProfileFromScan, decisionAvailableTypes, decisionStatus,
  decisionExport, decisionEvaluate,
} from '../services/api';
import { notifyFeedback, getApiErrorMessage } from '../utils/apiError';

const TYPE_COLORS: Record<string, { badge: string; border: string; bg: string; text: string }> = {
  web_server: { badge: 'text-emerald-400 border-emerald-400/40 bg-emerald-500/10', border: 'border-emerald-500/30', bg: 'bg-emerald-500/10', text: 'text-emerald-400' },
  api: { badge: 'text-blue-400 border-blue-400/40 bg-blue-500/10', border: 'border-blue-500/30', bg: 'bg-blue-500/10', text: 'text-blue-400' },
  database: { badge: 'text-purple-400 border-purple-400/40 bg-purple-500/10', border: 'border-purple-500/30', bg: 'bg-purple-500/10', text: 'text-purple-400' },
  linux_host: { badge: 'text-cyan-400 border-cyan-400/40 bg-cyan-500/10', border: 'border-cyan-500/30', bg: 'bg-cyan-500/10', text: 'text-cyan-400' },
  windows_host: { badge: 'text-sky-300 border-sky-400/40 bg-sky-500/10', border: 'border-sky-500/30', bg: 'bg-sky-500/10', text: 'text-sky-300' },
  network_device: { badge: 'text-amber-400 border-amber-400/40 bg-amber-500/10', border: 'border-amber-500/30', bg: 'bg-amber-500/10', text: 'text-amber-400' },
  mobile_app: { badge: 'text-pink-400 border-pink-400/40 bg-pink-500/10', border: 'border-pink-500/30', bg: 'bg-pink-500/10', text: 'text-pink-400' },
  cloud_service: { badge: 'text-indigo-400 border-indigo-400/40 bg-indigo-500/10', border: 'border-indigo-500/30', bg: 'bg-indigo-500/10', text: 'text-indigo-400' },
  container: { badge: 'text-teal-400 border-teal-400/40 bg-teal-500/10', border: 'border-teal-500/30', bg: 'bg-teal-500/10', text: 'text-teal-400' },
  firmware: { badge: 'text-orange-400 border-orange-400/40 bg-orange-500/10', border: 'border-orange-500/30', bg: 'bg-orange-500/10', text: 'text-orange-400' },
  ctf_challenge: { badge: 'text-red-400 border-red-400/40 bg-red-500/10', border: 'border-red-500/30', bg: 'bg-red-500/10', text: 'text-red-400' },
  unknown: { badge: 'text-slate-400 border-slate-600/40 bg-slate-700/20', border: 'border-slate-700/40', bg: 'bg-slate-800/20', text: 'text-slate-400' },
};

const RISK_BADGES: Record<string, { badge: string; text: string }> = {
  CRITICAL: { badge: 'border-red-500/50 bg-red-500/20 text-red-300', text: 'text-red-400' },
  HIGH: { badge: 'border-orange-500/50 bg-orange-500/20 text-orange-300', text: 'text-orange-400' },
  MEDIUM: { badge: 'border-amber-500/50 bg-amber-500/20 text-amber-300', text: 'text-amber-400' },
  LOW: { badge: 'border-emerald-500/50 bg-emerald-500/20 text-emerald-300', text: 'text-emerald-400' },
};

interface TargetPreset {
  name: string;
  category: string;
  goal: string;
  target: string;
}

const TARGET_PRESETS: TargetPreset[] = [
  {
    name: 'E-Commerce Web Portal',
    category: 'Web App',
    goal: 'Identify and exploit web application vulnerabilities on Apache PHP backend with MySQL database',
    target: 'https://shop.target.corp',
  },
  {
    name: 'Active Directory Controller',
    category: 'Active Directory',
    goal: 'Assess Windows Active Directory Domain Controller for Kerberos roasting, SMB access, and credential harvesting',
    target: '10.10.10.150',
  },
  {
    name: 'Microservices REST & GraphQL',
    category: 'API Service',
    goal: 'Audit RESTful and GraphQL API endpoints for JWT auth bypass, schema exposure, and parameter injection',
    target: 'https://api.internal.lab/v1',
  },
  {
    name: 'Hardened Linux Infrastructure',
    category: 'Linux Host',
    goal: 'Enumerate open SSH services, kernel exploits, SUID binaries, and cron privilege escalation vectors',
    target: '192.168.1.45',
  },
  {
    name: 'CTF Binary Exploit Lab',
    category: 'CTF / Reverse',
    goal: 'Reverse engineer ELF64 challenge binary, analyze stack canary protections, and craft ROP chain exploit',
    target: 'challenge_pwn_x64',
  },
];

const SAMPLE_HEADERS = [
  {
    label: 'Nginx + PHP',
    text: `HTTP/1.1 200 OK\nServer: nginx/1.18.0 (Ubuntu)\nDate: Wed, 05 Oct 2026 14:10:00 GMT\nContent-Type: text/html; charset=UTF-8\nX-Powered-By: PHP/8.1.2\nSet-Cookie: PHPSESSID=9a8b7c6d5e4f3a2b1c; path=/`,
  },
  {
    label: 'Apache + WordPress + MySQL',
    text: `HTTP/1.1 200 OK\nServer: Apache/2.4.52 (Unix) OpenSSL/1.1.1\nLink: <https://target.corp/wp-json/>; rel="https://api.w.org/"\nX-Powered-By: PHP/7.4.30\nContent-Type: text/html\nwp-content/themes/twentytwentythree/style.css`,
  },
  {
    label: 'Windows IIS + ASP.NET',
    text: `HTTP/1.1 200 OK\nServer: Microsoft-IIS/10.0\nX-Powered-By: ASP.NET\nX-AspNet-Version: 4.0.30319\nSet-Cookie: ASP.NET_SessionId=k2v8z1; path=/; HttpOnly`,
  },
  {
    label: 'AWS Cloudflare WAF',
    text: `HTTP/1.1 403 Forbidden\nServer: cloudflare\nCF-RAY: 82a5c9f1e012-ORD\nContent-Type: text/html\nx-amz-cf-id: vW5r6bZ0==\nServer: AmazonS3`,
  },
];

const SAMPLE_SCANS = [
  {
    label: 'Nmap Web & DB Scan',
    text: `Starting Nmap 7.94 ( https://nmap.org )\nNmap scan report for web.target.lab (10.10.10.20)\nPORT     STATE SERVICE VERSION\n80/tcp   open  http    Apache httpd 2.4.41 ((Ubuntu))\n443/tcp  open  ssl/http Apache httpd 2.4.41\n3306/tcp open  mysql   MySQL 8.0.28-0ubuntu0.20.04.3\nService Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel`,
  },
  {
    label: 'Nmap Windows AD Scan',
    text: `Starting Nmap 7.94\nNmap scan report for dc01.corp.local (10.10.10.50)\nPORT     STATE SERVICE       VERSION\n88/tcp   open  kerberos-sec  Microsoft Windows Kerberos\n135/tcp  open  msrpc         Microsoft Windows RPC\n389/tcp  open  ldap          Microsoft Windows Active Directory LDAP\n445/tcp  open  microsoft-ds  Windows Server 2022 Standard 20348 microsoft-ds\n3389/tcp open  ms-wbt-server Microsoft Terminal Services\nService Info: OS: Windows; CPE: cpe:/o:microsoft:windows`,
  },
  {
    label: 'Nmap Docker Host Scan',
    text: `Starting Nmap 7.94\nNmap scan report for node-01.k8s.local (10.10.10.88)\nPORT     STATE SERVICE VERSION\n22/tcp   open  ssh     OpenSSH 8.9p1 Ubuntu\n2375/tcp open  docker  Docker daemon 24.0.5\n6443/tcp open  ssl/k8s Kubernetes API server\nService Info: OS: Linux`,
  },
];

type ActiveTab = 'profile' | 'tech-detect' | 'param-opt' | 'attack-chain' | 'scan-profile';

export default function DecisionEngine({ backendOnline }: { backendOnline: boolean }) {
  const [goal, setGoal] = useState('Identify and exploit web application vulnerabilities on Apache PHP backend with MySQL database');
  const [target, setTarget] = useState('https://shop.target.corp');
  const [profile, setProfile] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const [engineStatus, setEngineStatus] = useState<any>(null);
  const [activeTab, setActiveTab] = useState<ActiveTab>('profile');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Pro features state
  const [techText, setTechText] = useState(SAMPLE_HEADERS[0].text);
  const [techResults, setTechResults] = useState<any[]>([]);
  const [allSignatures, setAllSignatures] = useState<any[]>([]);
  const [showSignaturesModal, setShowSignaturesModal] = useState(false);

  const [optTool, setOptTool] = useState('nmap');
  const [optTargetType, setOptTargetType] = useState('web_server');
  const [optResult, setOptResult] = useState('');
  const [allPresets, setAllPresets] = useState<Record<string, string[]>>({});

  const [chainType, setChainType] = useState('web_server');
  const [chainData, setChainData] = useState<any[]>([]);

  const [scanText, setScanText] = useState(SAMPLE_SCANS[0].text);
  const [scanResult, setScanResult] = useState<any>(null);

  const showToast = (message: string, type: 'success' | 'error' | 'info' = 'info') => {
    notifyFeedback(type, message, 'Decision Engine');
  };

  const copyToClipboard = (text: string, key: string, label = 'Copied') => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    showToast(`${label} to clipboard`, 'success');
    setTimeout(() => setCopiedKey(null), 2000);
  };

  // Load initial engine status and presets
  const loadEngineStatus = useCallback(async () => {
    try {
      const status = await decisionStatus();
      setEngineStatus(status);
    } catch {
      // Non-critical fallback
    }
    try {
      const presets = await decisionParamPresets();
      if (presets?.presets) setAllPresets(presets.presets);
    } catch {
      // Ignored
    }
  }, []);

  useEffect(() => {
    if (backendOnline) {
      loadEngineStatus();
    }
  }, [backendOnline, loadEngineStatus]);

  // Main profiling action
  const doProfile = useCallback(async (customGoal?: string, customTarget?: string) => {
    const activeGoal = customGoal || goal;
    const activeTarget = customTarget !== undefined ? customTarget : target;
    if (!activeGoal.trim()) {
      showToast('Please specify an operational goal or objective', 'error');
      return;
    }
    setBusy(true);
    try {
      const res = await decisionProfile(activeGoal, activeTarget);
      setProfile(res);
      setActiveTab('profile');
      showToast(`Target classified as ${res?.target_type_label || res?.target_type || 'Custom Surface'}`, 'success');
    } catch (e: any) {
      showToast(getApiErrorMessage(e, 'Profiling failed'), 'error');
    }
    setBusy(false);
  }, [goal, target]);

  // Tech detection
  const doTechDetect = useCallback(async (customText?: string) => {
    const textToAnalyze = customText || techText;
    if (!textToAnalyze.trim()) {
      showToast('Please provide text or HTTP headers to analyze', 'error');
      return;
    }
    setBusy(true);
    try {
      const res = await decisionDetectTech(textToAnalyze);
      const techs = res?.technologies || [];
      setTechResults(techs);
      showToast(`Detected ${techs.length} technology signature${techs.length === 1 ? '' : 's'}`, 'success');
    } catch (e: any) {
      showToast(getApiErrorMessage(e, 'Detection error'), 'error');
    }
    setBusy(false);
  }, [techText]);

  // View all signatures
  const loadAllSignatures = async () => {
    try {
      const res = await decisionTechSignatures();
      setAllSignatures(res?.signatures || []);
      setShowSignaturesModal(true);
    } catch (e: any) {
      showToast(getApiErrorMessage(e, 'Failed loading signatures'), 'error');
    }
  };

  // Optimize tool parameters
  const doOptimize = useCallback(async (toolOverride?: string, typeOverride?: string) => {
    const t = toolOverride || optTool;
    const tgt = typeOverride || optTargetType;
    setBusy(true);
    try {
      const res = await decisionOptimizeParams(t, tgt);
      setOptResult(res?.optimized_params || '');
      showToast(`Optimized parameters for ${t} (${tgt})`, 'success');
    } catch (e: any) {
      showToast(getApiErrorMessage(e, 'Optimization error'), 'error');
    }
    setBusy(false);
  }, [optTool, optTargetType]);

  // Build attack chain
  const doBuildChain = useCallback(async (typeOverride?: string) => {
    const tgt = typeOverride || chainType;
    setBusy(true);
    try {
      const res = await decisionBuildChain(tgt);
      const chain = res?.chain || [];
      setChainData(chain);
      showToast(`Built ${chain.length}-phase attack chain for ${tgt}`, 'success');
    } catch (e: any) {
      showToast(getApiErrorMessage(e, 'Chain builder error'), 'error');
    }
    setBusy(false);
  }, [chainType]);

  // Profile from scan output
  const doScanProfile = useCallback(async (customScan?: string) => {
    const rawScan = customScan || scanText;
    if (!rawScan.trim()) {
      showToast('Please paste scan output to analyze', 'error');
      return;
    }
    setBusy(true);
    try {
      const res = await decisionProfileFromScan(rawScan, target);
      const scanProf = res?.profile || res;
      setScanResult(scanProf);
      showToast(`Scan classified target as ${scanProf?.classified_type || 'Unknown'}`, 'success');
    } catch (e: any) {
      showToast(getApiErrorMessage(e, 'Scan profiling error'), 'error');
    }
    setBusy(false);
  }, [scanText, target]);

  // Export report
  const handleExport = async (format: 'markdown' | 'json') => {
    const activeData = profile || {
      goal,
      target,
      target_type: 'custom_assessment',
      target_type_label: 'Target Security Assessment',
      complexity_score: 50,
      risk_level: { level: 'MEDIUM', impact: 'General reconnaissance and audit profile' },
      strategy: 'Discovery → Vulnerability Scanning → Exploitation',
      tools: ['nmap', 'nuclei', 'curl'],
      attack_chain: chainData.length > 0 ? chainData : [
        { phase: 'Reconnaissance', tool: 'nmap', description: 'Port scanning and service detection' },
        { phase: 'Vulnerability Scan', tool: 'nuclei', description: 'Template-based vulnerability audit' },
      ],
      detected_technologies: techResults,
    };

    try {
      const result = await decisionExport(activeData, format);
      const filename = `AegisCore_Decision_Report_${Date.now()}.${format === 'markdown' ? 'md' : 'json'}`;
      const content = format === 'markdown' ? result : JSON.stringify(result, null, 2);
      const blob = new Blob([content], { type: format === 'markdown' ? 'text/markdown' : 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      showToast(`Exported ${format.toUpperCase()} assessment report`, 'success');
    } catch (e: any) {
      showToast(getApiErrorMessage(e, 'Export error'), 'error');
    }
  };

  const applyPreset = (preset: TargetPreset) => {
    setGoal(preset.goal);
    setTarget(preset.target);
    doProfile(preset.goal, preset.target);
  };

  const currentTypeTheme = profile
    ? TYPE_COLORS[profile.target_type] || TYPE_COLORS.unknown
    : TYPE_COLORS.unknown;

  const riskInfo = profile?.risk_level || { level: 'MEDIUM', score: profile?.complexity_score || 50, impact: 'Standard baseline testing' };
  const riskBadgeStyle = RISK_BADGES[riskInfo.level] || RISK_BADGES.MEDIUM;

  return (
    <div className="space-y-6 animate-in fade-in duration-500 max-w-[1600px] mx-auto pb-12">
      {/* Header HUD */}
      <div className="flex flex-col lg:flex-row justify-between items-start lg:items-center gap-4 bg-gradient-to-r from-panel/60 via-panel/40 to-panel/20 backdrop-blur-md border border-slate-800/80 p-5 rounded-2xl shadow-2xl">
        <div>
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-xl bg-purple-500/10 border border-purple-500/30 shadow-inner">
              <Brain className="w-6 h-6 text-purple-400 animate-pulse" />
            </div>
            <div>
              <h2 className="text-2xl font-black text-white uppercase tracking-tight flex items-center gap-2">
                AI Decision Engine
                <span className="text-[10px] px-2 py-0.5 rounded-full font-mono bg-purple-500/20 text-purple-300 border border-purple-500/30">
                  v2.4 Enterprise
                </span>
              </h2>
              <p className="text-xs text-slate-400">
                Strategic Target Profiling, MITRE ATT&CK Mapping & Autonomous Attack Killchains
              </p>
            </div>
          </div>
        </div>

        {/* Engine Operational Stats */}
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="flex items-center gap-2 px-3 py-1.5 rounded-xl bg-ink/40 border border-slate-800 text-[11px] font-mono">
            <span className="w-2 h-2 rounded-full bg-emerald-400 animate-ping" />
            <span className="text-slate-400">Engine:</span>
            <span className="text-emerald-400 font-bold">READY</span>
          </div>

          <div className="flex items-center gap-2 px-3 py-1.5 rounded-xl bg-ink/40 border border-slate-800 text-[11px] font-mono">
            <span className="text-slate-400">Signatures:</span>
            <span className="text-amber-400 font-bold">{engineStatus?.signatures_count ?? 29}</span>
          </div>

          <div className="flex items-center gap-2 px-3 py-1.5 rounded-xl bg-ink/40 border border-slate-800 text-[11px] font-mono">
            <span className="text-slate-400">Tool Presets:</span>
            <span className="text-nexus-blue font-bold">{engineStatus?.parameter_presets_count ?? 14}</span>
          </div>

          {profile && (
            <div className={`px-3 py-1.5 rounded-xl border text-[11px] font-mono font-bold uppercase tracking-wider ${currentTypeTheme.badge}`}>
              {profile.target_type_label || profile.target_type}
            </div>
          )}

          {/* Export Dropdown / Buttons */}
          <div className="flex items-center gap-1.5 ml-1">
            <button
              onClick={() => handleExport('markdown')}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-purple-500/10 hover:bg-purple-500/20 border border-purple-500/30 text-purple-300 text-xs font-semibold transition-all shadow-sm"
              title="Export Markdown Report"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Report.md</span>
            </button>
            <button
              onClick={() => handleExport('json')}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-slate-800/80 hover:bg-slate-700 border border-slate-700 text-slate-300 text-xs font-semibold transition-all shadow-sm"
              title="Export JSON Playbook"
            >
              <Code className="w-3.5 h-3.5" />
              <span>Playbook.json</span>
            </button>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        {/* Left Control Column (Target Setup & Mode Selector) */}
        <div className="xl:col-span-4 space-y-4">
          {/* Target Assessment Box */}
          <div className="bg-panel/40 backdrop-blur-md border border-slate-800/80 p-5 rounded-2xl shadow-xl space-y-4">
            <div className="flex justify-between items-center">
              <h4 className="text-xs font-black text-white uppercase tracking-[0.2em] flex items-center gap-2">
                <Target className="w-4 h-4 text-purple-400" />
                Target Assessment
              </h4>
              <button
                onClick={loadEngineStatus}
                className="text-slate-500 hover:text-slate-300 transition-colors p-1"
                title="Refresh Status"
              >
                <RefreshCw className="w-3.5 h-3.5" />
              </button>
            </div>

            {/* Tactical Presets Selector */}
            <div>
              <label className="text-[10px] font-bold text-slate-400 uppercase tracking-widest block mb-1.5 flex items-center gap-1.5">
                <Sparkles className="w-3 h-3 text-amber-400" />
                Tactical Target Presets
              </label>
              <div className="grid grid-cols-1 gap-1.5">
                {TARGET_PRESETS.map((p, idx) => (
                  <button
                    key={idx}
                    onClick={() => applyPreset(p)}
                    className="flex items-center justify-between text-left p-2 rounded-xl bg-ink/40 hover:bg-purple-500/10 border border-slate-800/80 hover:border-purple-500/30 transition-all text-xs group"
                  >
                    <div className="truncate">
                      <span className="font-semibold text-slate-200 group-hover:text-purple-300 block">{p.name}</span>
                      <span className="text-[10px] font-mono text-slate-500 truncate block">{p.target}</span>
                    </div>
                    <span className="text-[9px] px-2 py-0.5 rounded bg-slate-800 text-slate-400 group-hover:bg-purple-950 group-hover:text-purple-300 border border-slate-700/50 shrink-0 ml-2">
                      {p.category}
                    </span>
                  </button>
                ))}
              </div>
            </div>

            {/* Custom Input Form */}
            <div className="space-y-3 pt-2 border-t border-slate-800/60">
              <div>
                <label className="text-[10px] font-bold text-slate-400 uppercase tracking-widest block mb-1">
                  Operational Goal / Objective
                </label>
                <textarea
                  className="w-full bg-ink/70 border border-slate-800 text-white p-3 rounded-xl focus:border-purple-500 focus:ring-1 focus:ring-purple-500 outline-none transition-all font-mono text-xs h-20 placeholder:text-slate-600 resize-none"
                  value={goal}
                  onChange={e => setGoal(e.target.value)}
                  placeholder="e.g. Enumerate SQL database and test auth bypass vectors"
                />
              </div>

              <div>
                <label className="text-[10px] font-bold text-slate-400 uppercase tracking-widest block mb-1">
                  Target Host, URL or Binary
                </label>
                <input
                  className="w-full bg-ink/70 border border-slate-800 text-white px-3 py-2.5 rounded-xl focus:border-purple-500 focus:ring-1 focus:ring-purple-500 outline-none transition-all font-mono text-xs placeholder:text-slate-600"
                  value={target}
                  onChange={e => setTarget(e.target.value)}
                  placeholder="e.g. https://target.lab or 10.10.10.25"
                />
              </div>

              <button
                onClick={() => doProfile()}
                disabled={busy || !backendOnline || !goal.trim()}
                className="w-full py-3 bg-gradient-to-r from-purple-600/30 hover:from-purple-600/40 to-blue-600/30 hover:to-blue-600/40 text-purple-200 font-black rounded-xl text-xs uppercase tracking-[0.2em] transition-all border border-purple-500/40 shadow-lg flex items-center justify-center gap-2 group"
              >
                {busy ? (
                  <>
                    <RefreshCw className="w-4 h-4 animate-spin text-purple-400" />
                    <span>Analyzing Target...</span>
                  </>
                ) : (
                  <>
                    <Zap className="w-4 h-4 text-purple-400 group-hover:scale-110 transition-transform" />
                    <span>Profile & Plan Attack</span>
                  </>
                )}
              </button>
            </div>
          </div>

          {/* Navigation Mode Pill Tabs */}
          <div className="bg-panel/30 backdrop-blur-md border border-slate-800/80 p-3 rounded-2xl shadow-xl space-y-1">
            <span className="text-[10px] font-black text-slate-500 uppercase tracking-widest px-2 pb-1 block">
              Analysis Engines
            </span>

            {[
              { id: 'profile' as ActiveTab, label: 'Tactical Decision Profile', icon: <Target className="w-3.5 h-3.5" />, color: 'text-purple-400' },
              { id: 'tech-detect' as ActiveTab, label: 'Technology Detection', icon: <Search className="w-3.5 h-3.5" />, color: 'text-amber-400' },
              { id: 'param-opt' as ActiveTab, label: 'Parameter Optimizer', icon: <Wrench className="w-3.5 h-3.5" />, color: 'text-cyan-400' },
              { id: 'attack-chain' as ActiveTab, label: 'Attack Chain Builder', icon: <Crosshair className="w-3.5 h-3.5" />, color: 'text-red-400' },
              { id: 'scan-profile' as ActiveTab, label: 'Profile from Scan', icon: <FileText className="w-3.5 h-3.5" />, color: 'text-emerald-400' },
            ].map(tab => {
              const active = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  onClick={() => setActiveTab(tab.id)}
                  className={`w-full flex items-center justify-between px-3 py-2.5 rounded-xl text-xs font-medium transition-all ${
                    active
                      ? 'bg-purple-500/20 text-white border border-purple-500/40 shadow-md font-bold'
                      : 'text-slate-400 hover:text-slate-200 hover:bg-ink/30 border border-transparent'
                  }`}
                >
                  <div className="flex items-center gap-2.5">
                    <span className={active ? 'text-white' : tab.color}>{tab.icon}</span>
                    <span>{tab.label}</span>
                  </div>
                  {active && <ChevronRight className="w-3.5 h-3.5 text-purple-400" />}
                </button>
              );
            })}
          </div>

          {/* Quick Signatures Reference Trigger */}
          <div className="p-3 bg-panel/20 border border-slate-800/60 rounded-xl flex items-center justify-between">
            <div className="text-[11px] text-slate-400">
              <span className="font-bold text-slate-300">29 Signatures Database</span>
              <p className="text-[10px] text-slate-500">Heuristics & framework patterns</p>
            </div>
            <button
              onClick={loadAllSignatures}
              className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-[10px] font-mono border border-slate-700"
            >
              Browse
            </button>
          </div>
        </div>

        {/* Right Main Content Display */}
        <div className="xl:col-span-8 space-y-4">
          {/* TAB 1: TACTICAL DECISION PROFILE */}
          {activeTab === 'profile' && (
            <div className="space-y-4">
              {profile ? (
                <>
                  {/* Top Key Metrics Row */}
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                    {/* Classification Card */}
                    <div className="bg-panel/40 border border-slate-800/80 p-4 rounded-2xl flex flex-col justify-between">
                      <div className="flex items-center justify-between">
                        <span className="text-[10px] font-mono uppercase tracking-widest text-slate-400">Classification</span>
                        <Target className="w-4 h-4 text-purple-400" />
                      </div>
                      <div className="my-2">
                        <div className="text-lg font-bold text-white leading-tight">
                          {profile.target_type_label || profile.target_type}
                        </div>
                        <span className="text-[10px] font-mono text-slate-400 truncate block mt-0.5">
                          {profile.target || 'General Architecture'}
                        </span>
                      </div>
                      <div className={`inline-flex px-2 py-0.5 rounded text-[10px] font-mono font-bold uppercase w-fit ${currentTypeTheme.badge}`}>
                        {profile.target_type}
                      </div>
                    </div>

                    {/* Complexity Gauge */}
                    <div className="bg-panel/40 border border-slate-800/80 p-4 rounded-2xl flex flex-col justify-between">
                      <div className="flex items-center justify-between">
                        <span className="text-[10px] font-mono uppercase tracking-widest text-slate-400">Target Complexity</span>
                        <Cpu className="w-4 h-4 text-cyan-400" />
                      </div>
                      <div className="my-2">
                        <div className="flex items-baseline gap-2">
                          <span className="text-3xl font-black text-white">{profile.complexity_score}</span>
                          <span className="text-xs text-slate-500 font-mono">/ 100</span>
                        </div>
                        <div className="w-full h-2 bg-slate-800 rounded-full mt-2 overflow-hidden">
                          <div
                            className="h-full rounded-full transition-all duration-700"
                            style={{
                              width: `${Math.min(profile.complexity_score, 100)}%`,
                              background: profile.complexity_score >= 75 ? '#ef4444' : profile.complexity_score >= 50 ? '#f59e0b' : '#10b981',
                            }}
                          />
                        </div>
                      </div>
                      <span className="text-[10px] font-mono text-slate-400">
                        {profile.complexity_score >= 75 ? 'Multi-hop / Exploit heavy' : profile.complexity_score >= 50 ? 'Standard attack surface' : 'Direct reconnaissance'}
                      </span>
                    </div>

                    {/* Operational Risk Card */}
                    <div className="bg-panel/40 border border-slate-800/80 p-4 rounded-2xl flex flex-col justify-between">
                      <div className="flex items-center justify-between">
                        <span className="text-[10px] font-mono uppercase tracking-widest text-slate-400">Assessed Risk</span>
                        <ShieldAlert className="w-4 h-4 text-amber-400" />
                      </div>
                      <div className="my-2">
                        <span className={`px-2.5 py-1 rounded-lg text-xs font-mono font-black border uppercase tracking-wider ${riskBadgeStyle.badge}`}>
                          {riskInfo.level} RISK
                        </span>
                        <p className="text-[10px] text-slate-400 mt-2 line-clamp-2">
                          {riskInfo.impact}
                        </p>
                      </div>
                      <span className="text-[10px] font-mono text-slate-500">Impact Assessment</span>
                    </div>
                  </div>

                  {/* Strategic Doctrine Banner */}
                  <div className="bg-panel/40 border border-slate-800/80 p-4 rounded-2xl space-y-2">
                    <span className="text-[10px] font-mono uppercase tracking-widest text-slate-400 flex items-center gap-1.5">
                      <Zap className="w-3.5 h-3.5 text-amber-400" />
                      Strategic Doctrine & Pipeline
                    </span>
                    <div className="flex flex-wrap items-center gap-2 pt-1">
                      {(profile.strategy || '').split('→').map((stage: string, idx: number, arr: any[]) => (
                        <React.Fragment key={idx}>
                          <div className="px-3 py-1.5 rounded-xl bg-ink/60 border border-slate-800 text-xs font-mono text-slate-200 font-semibold shadow-inner">
                            {stage.trim()}
                          </div>
                          {idx < arr.length - 1 && (
                            <ArrowRight className="w-3.5 h-3.5 text-purple-400 shrink-0" />
                          )}
                        </React.Fragment>
                      ))}
                    </div>
                  </div>

                  {/* MITRE ATT&CK Matrix Card */}
                  {profile.mitre_techniques && profile.mitre_techniques.length > 0 && (
                    <div className="bg-panel/40 border border-slate-800/80 p-5 rounded-2xl space-y-3">
                      <div className="flex items-center justify-between">
                        <h4 className="text-xs font-black text-white uppercase tracking-[0.2em] flex items-center gap-2">
                          <Shield className="w-4 h-4 text-nexus-blue" />
                          MITRE ATT&CK Framework Mapping
                        </h4>
                        <span className="text-[10px] font-mono text-slate-400">
                          {profile.mitre_techniques.length} Techniques Mapped
                        </span>
                      </div>
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                        {profile.mitre_techniques.map((m: any, idx: number) => (
                          <div
                            key={idx}
                            className="p-3 rounded-xl bg-ink/50 border border-slate-800/80 hover:border-slate-700 transition-all space-y-1"
                          >
                            <div className="flex items-center justify-between">
                              <span className="text-xs font-bold text-white flex items-center gap-1.5">
                                <span className="font-mono text-nexus-blue">{m.id}</span>
                                <span>{m.name}</span>
                              </span>
                              <span className="text-[9px] px-2 py-0.5 rounded bg-blue-500/10 border border-blue-500/30 text-blue-300 font-mono">
                                {m.tactic}
                              </span>
                            </div>
                            <p className="text-[10px] text-slate-400 line-clamp-2">
                              {m.desc}
                            </p>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Recommended Toolset with Effectiveness Rating */}
                  <div className="bg-panel/40 border border-slate-800/80 p-5 rounded-2xl space-y-3">
                    <div className="flex items-center justify-between">
                      <h4 className="text-xs font-black text-white uppercase tracking-[0.2em] flex items-center gap-2">
                        <Wrench className="w-4 h-4 text-emerald-400" />
                        Recommended Tactical Toolset
                      </h4>
                      <span className="text-[10px] font-mono text-slate-400">Effectiveness Ratings</span>
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-2.5">
                      {(profile.tool_details || (profile.tools || []).map((t: string) => ({ name: t, effectiveness: 75 }))).map((td: any, idx: number) => (
                        <div
                          key={idx}
                          className="p-3 rounded-xl bg-ink/50 border border-slate-800 flex flex-col justify-between hover:border-emerald-500/30 transition-all group"
                        >
                          <div className="flex items-center justify-between mb-2">
                            <span className="text-xs font-mono font-bold text-slate-200 group-hover:text-emerald-300">
                              {td.name}
                            </span>
                            <span className="text-[10px] font-mono font-bold text-emerald-400">
                              {td.effectiveness}%
                            </span>
                          </div>
                          <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
                            <div
                              className="h-full rounded-full bg-gradient-to-r from-emerald-500 to-teal-400"
                              style={{ width: `${td.effectiveness}%` }}
                            />
                          </div>
                          <button
                            onClick={() => {
                              setOptTool(td.name);
                              setOptTargetType(profile.target_type);
                              setActiveTab('param-opt');
                              doOptimize(td.name, profile.target_type);
                            }}
                            className="mt-2 text-[9px] text-slate-500 hover:text-emerald-300 flex items-center justify-end gap-1 font-mono"
                          >
                            <span>Optimize</span>
                            <ChevronRight className="w-3 h-3" />
                          </button>
                        </div>
                      ))}
                    </div>
                  </div>

                  {/* Tactical Attack Chain Timeline */}
                  {profile.attack_chain && profile.attack_chain.length > 0 && (
                    <div className="bg-panel/40 border border-slate-800/80 p-5 rounded-2xl space-y-3">
                      <div className="flex items-center justify-between">
                        <h4 className="text-xs font-black text-white uppercase tracking-[0.2em] flex items-center gap-2">
                          <Crosshair className="w-4 h-4 text-red-400" />
                          Execution Attack Chain
                        </h4>
                        <span className="text-[10px] font-mono text-slate-400">
                          {profile.attack_chain.length} Sequential Phases
                        </span>
                      </div>
                      <div className="space-y-2">
                        {profile.attack_chain.map((step: any, idx: number) => {
                          const toolList = Array.isArray(step.tools) ? step.tools : [step.tool || 'nmap'];
                          return (
                            <div
                              key={idx}
                              className="p-3 rounded-xl bg-ink/50 border border-slate-800/80 flex flex-col md:flex-row md:items-center justify-between gap-3 hover:border-slate-700 transition-all"
                            >
                              <div className="flex items-center gap-3">
                                <span className="w-6 h-6 rounded-lg bg-red-500/10 border border-red-500/30 text-red-400 flex items-center justify-center text-xs font-bold font-mono">
                                  {idx + 1}
                                </span>
                                <div>
                                  <span className="text-xs font-bold text-white block">{step.phase}</span>
                                  <span className="text-[10px] text-slate-400 block">{step.description}</span>
                                </div>
                              </div>
                              <div className="flex items-center gap-1.5 ml-9 md:ml-0 shrink-0">
                                {toolList.map((t: string, tidx: number) => (
                                  <span
                                    key={tidx}
                                    className="px-2 py-0.5 rounded bg-slate-800 border border-slate-700 text-[10px] font-mono text-cyan-300"
                                  >
                                    {t}
                                  </span>
                                ))}
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  )}
                </>
              ) : (
                /* Empty Prompt State */
                <div className="bg-panel/20 border border-slate-800/60 rounded-2xl p-12 text-center flex flex-col items-center justify-center space-y-4">
                  <div className="p-4 rounded-2xl bg-purple-500/10 border border-purple-500/30 text-purple-400">
                    <Brain className="w-12 h-12 animate-pulse" />
                  </div>
                  <div>
                    <h3 className="text-base font-bold text-white mb-1">Target Surface Not Yet Profiled</h3>
                    <p className="text-xs text-slate-400 max-w-md mx-auto">
                      Select a tactical preset from the sidebar or input a target objective to analyze attack paths, MITRE ATT&CK techniques, and tool effectiveness.
                    </p>
                  </div>
                  <div className="flex flex-wrap gap-2 pt-2">
                    {TARGET_PRESETS.slice(0, 3).map((p, idx) => (
                      <button
                        key={idx}
                        onClick={() => applyPreset(p)}
                        className="px-3 py-1.5 rounded-xl bg-purple-500/10 hover:bg-purple-500/20 border border-purple-500/30 text-purple-300 text-xs font-semibold transition-all"
                      >
                        Try: {p.name}
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* TAB 2: TECHNOLOGY DETECTION */}
          {activeTab === 'tech-detect' && (
            <div className="space-y-4">
              <div className="bg-panel/40 border border-slate-800/80 p-5 rounded-2xl space-y-3">
                <div className="flex items-center justify-between">
                  <h4 className="text-xs font-black text-white uppercase tracking-[0.2em] flex items-center gap-2">
                    <Search className="w-4 h-4 text-amber-400" />
                    Technology Stack & Signature Detection
                  </h4>
                  <div className="flex items-center gap-1.5">
                    {SAMPLE_HEADERS.map((sample, idx) => (
                      <button
                        key={idx}
                        onClick={() => {
                          setTechText(sample.text);
                          doTechDetect(sample.text);
                        }}
                        className="px-2 py-1 rounded-lg bg-ink/60 hover:bg-amber-500/20 border border-slate-800 hover:border-amber-500/40 text-[10px] font-mono text-slate-300 transition-all"
                      >
                        {sample.label}
                      </button>
                    ))}
                  </div>
                </div>

                <div>
                  <label className="text-[10px] font-bold text-slate-400 uppercase tracking-widest block mb-1">
                    HTTP Response Headers / Service Banner Output
                  </label>
                  <textarea
                    className="w-full bg-ink/70 border border-slate-800 text-amber-300 p-3 rounded-xl focus:border-amber-500 focus:ring-1 focus:ring-amber-500 outline-none transition-all font-mono text-xs h-32 resize-none"
                    value={techText}
                    onChange={e => setTechText(e.target.value)}
                    placeholder="Paste raw HTTP headers, curl responses, or banner text..."
                  />
                </div>

                <div className="flex justify-between items-center pt-2">
                  <span className="text-[10px] font-mono text-slate-500">
                    Matches against 29 technology signatures across web servers, CMS, databases, and frameworks
                  </span>
                  <button
                    onClick={() => doTechDetect()}
                    disabled={busy || !techText.trim()}
                    className="px-4 py-2 bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/40 text-amber-300 rounded-xl text-xs font-bold transition-all flex items-center gap-2"
                  >
                    <Search className="w-3.5 h-3.5" />
                    <span>Detect Technologies</span>
                  </button>
                </div>
              </div>

              {/* Detection Results */}
              {techResults.length > 0 ? (
                <div className="bg-panel/40 border border-slate-800/80 p-5 rounded-2xl space-y-3">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-bold text-white flex items-center gap-2">
                      <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                      Detected Signatures ({techResults.length})
                    </span>
                    <button
                      onClick={() => setTechResults([])}
                      className="text-[10px] font-mono text-slate-500 hover:text-slate-300"
                    >
                      Clear
                    </button>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-2.5">
                    {techResults.map((t, idx) => (
                      <div
                        key={idx}
                        className="p-3 rounded-xl bg-ink/50 border border-slate-800/80 flex items-center justify-between"
                      >
                        <div className="flex items-center gap-2">
                          <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                          <span className="text-xs font-bold text-amber-300">{t.name}</span>
                        </div>
                        <span className="text-[9px] px-2 py-0.5 rounded bg-slate-800 text-slate-400 border border-slate-700 uppercase tracking-wider font-mono">
                          {t.category}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              ) : (
                <div className="p-8 border border-dashed border-slate-800 rounded-2xl text-center text-xs text-slate-500 font-mono">
                  No technologies detected yet. Paste HTTP headers above and click "Detect Technologies".
                </div>
              )}
            </div>
          )}

          {/* TAB 3: PARAMETER OPTIMIZER */}
          {activeTab === 'param-opt' && (
            <div className="space-y-4">
              <div className="bg-panel/40 border border-slate-800/80 p-5 rounded-2xl space-y-4">
                <div className="flex items-center justify-between">
                  <h4 className="text-xs font-black text-white uppercase tracking-[0.2em] flex items-center gap-2">
                    <Wrench className="w-4 h-4 text-cyan-400" />
                    Tool Parameter Optimizer
                  </h4>
                  <span className="text-[10px] font-mono text-slate-400">Contextual Command Synthesis</span>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <div>
                    <label className="text-[10px] font-bold text-slate-400 uppercase tracking-widest block mb-1">
                      Offensive Tool
                    </label>
                    <select
                      className="w-full bg-ink/70 border border-slate-800 text-white px-3 py-2.5 rounded-xl font-mono text-xs focus:border-cyan-500 outline-none"
                      value={optTool}
                      onChange={e => {
                        setOptTool(e.target.value);
                        doOptimize(e.target.value, optTargetType);
                      }}
                    >
                      {['nmap', 'gobuster', 'ffuf', 'nuclei', 'sqlmap', 'hydra', 'nikto', 'wpscan', 'enum4linux', 'netexec', 'searchsploit', 'metasploit', 'whatweb', 'katana'].map(t => (
                        <option key={t} value={t}>{t}</option>
                      ))}
                    </select>
                  </div>

                  <div>
                    <label className="text-[10px] font-bold text-slate-400 uppercase tracking-widest block mb-1">
                      Target Surface Context
                    </label>
                    <select
                      className="w-full bg-ink/70 border border-slate-800 text-white px-3 py-2.5 rounded-xl font-mono text-xs focus:border-cyan-500 outline-none"
                      value={optTargetType}
                      onChange={e => {
                        setOptTargetType(e.target.value);
                        doOptimize(optTool, e.target.value);
                      }}
                    >
                      {['default', 'web_server', 'api', 'network', 'windows', 'linux', 'cloud', 'ctf', 'stealth', 'quick'].map(t => (
                        <option key={t} value={t}>{t.replace('_', ' ').toUpperCase()}</option>
                      ))}
                    </select>
                  </div>
                </div>

                <button
                  onClick={() => doOptimize()}
                  disabled={busy}
                  className="w-full py-2.5 bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/40 text-cyan-300 rounded-xl text-xs font-bold transition-all flex items-center justify-center gap-2"
                >
                  <Wrench className="w-3.5 h-3.5" />
                  <span>Synthesize Parameters</span>
                </button>
              </div>

              {/* Optimized Command Output */}
              {optResult && (
                <div className="bg-panel/40 border border-cyan-500/30 p-5 rounded-2xl space-y-3 shadow-xl">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <Terminal className="w-4 h-4 text-cyan-400" />
                      <span className="text-xs font-bold text-white font-mono">
                        {optTool} ({optTargetType})
                      </span>
                    </div>
                    <button
                      onClick={() => copyToClipboard(`${optTool} ${optResult}`, 'opt-cmd', 'Command copied')}
                      className="flex items-center gap-1.5 px-3 py-1 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/40 text-cyan-200 text-xs font-mono transition-all"
                    >
                      {copiedKey === 'opt-cmd' ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                      <span>{copiedKey === 'opt-cmd' ? 'COPIED' : 'COPY'}</span>
                    </button>
                  </div>
                  <div className="p-3.5 rounded-xl bg-black/60 border border-slate-800 font-mono text-xs text-emerald-300 break-all select-all">
                    <span className="text-slate-500">$ </span>
                    <span className="text-cyan-400 font-bold">{optTool} </span>
                    <span>{optResult}</span>
                  </div>
                  <span className="text-[10px] text-slate-400 block">
                    Replace placeholders like <code className="text-cyan-300">&lt;target&gt;</code> with your target URL or IP address.
                  </span>
                </div>
              )}
            </div>
          )}

          {/* TAB 4: ATTACK CHAIN BUILDER */}
          {activeTab === 'attack-chain' && (
            <div className="space-y-4">
              <div className="bg-panel/40 border border-slate-800/80 p-5 rounded-2xl space-y-4">
                <div className="flex items-center justify-between">
                  <h4 className="text-xs font-black text-white uppercase tracking-[0.2em] flex items-center gap-2">
                    <Crosshair className="w-4 h-4 text-red-400" />
                    Autonomous Attack Chain Builder
                  </h4>
                  <span className="text-[10px] font-mono text-slate-400">Probabilistic Killchain Planner</span>
                </div>

                <div className="flex flex-col sm:flex-row items-center gap-3">
                  <div className="w-full sm:flex-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase tracking-widest block mb-1">
                      Architecture / Killchain Class
                    </label>
                    <select
                      className="w-full bg-ink/70 border border-slate-800 text-white px-3 py-2.5 rounded-xl font-mono text-xs focus:border-red-500 outline-none"
                      value={chainType}
                      onChange={e => {
                        setChainType(e.target.value);
                        doBuildChain(e.target.value);
                      }}
                    >
                      <option value="web_server">Web Server Application</option>
                      <option value="api">REST / GraphQL API Service</option>
                      <option value="windows_host">Windows Host / Active Directory</option>
                      <option value="linux_host">Linux Host Infrastructure</option>
                      <option value="ctf_challenge">CTF Competition Challenge</option>
                      <option value="cloud_service">Cloud Service (AWS/Azure/GCP)</option>
                      <option value="container">Container / Kubernetes</option>
                    </select>
                  </div>
                  <button
                    onClick={() => doBuildChain()}
                    disabled={busy}
                    className="w-full sm:w-auto mt-auto px-5 py-2.5 bg-red-500/20 hover:bg-red-500/30 border border-red-500/40 text-red-300 rounded-xl text-xs font-bold transition-all flex items-center justify-center gap-2"
                  >
                    <Crosshair className="w-3.5 h-3.5" />
                    <span>Generate Chain</span>
                  </button>
                </div>
              </div>

              {/* Chain Steps Display */}
              {chainData.length > 0 ? (
                <div className="space-y-3">
                  {chainData.map((step, idx) => (
                    <div
                      key={idx}
                      className="bg-panel/40 border border-slate-800/80 rounded-2xl overflow-hidden hover:border-slate-700 transition-all"
                    >
                      <div className="flex items-center justify-between px-4 py-3 bg-slate-900/60 border-b border-slate-800/60">
                        <div className="flex items-center gap-2.5">
                          <span className="w-6 h-6 rounded-lg bg-red-500/20 border border-red-500/40 text-red-400 flex items-center justify-center text-xs font-mono font-bold">
                            {idx + 1}
                          </span>
                          <span className="text-xs font-bold text-white">{step.phase}</span>
                          <span className="px-2 py-0.5 rounded bg-nexus-blue/10 border border-nexus-blue/30 text-nexus-blue text-[10px] font-mono">
                            {step.tool}
                          </span>
                        </div>
                        <div className="flex items-center gap-3">
                          <div className="w-20 h-1.5 bg-slate-800 rounded-full overflow-hidden">
                            <div
                              className="h-full rounded-full"
                              style={{
                                width: `${step.step_probability * 100}%`,
                                background: step.step_probability >= 0.8 ? '#10b981' : step.step_probability >= 0.6 ? '#f59e0b' : '#ef4444',
                              }}
                            />
                          </div>
                          <span className="text-[10px] font-mono text-slate-400 w-8 text-right">
                            {Math.round(step.step_probability * 100)}%
                          </span>
                        </div>
                      </div>
                      <div className="p-4 space-y-2">
                        <p className="text-xs text-slate-300">{step.description}</p>
                        {step.depends_on && step.depends_on.length > 0 && (
                          <div className="flex items-center gap-1.5 text-[10px] text-slate-500 font-mono">
                            <span>Requires:</span>
                            {step.depends_on.map((dep: string, didx: number) => (
                              <span key={didx} className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-400">
                                {dep}
                              </span>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>
                  ))}

                  {/* Cumulative Success Bar */}
                  <div className="p-4 bg-panel/30 border border-slate-800 rounded-2xl flex items-center justify-between text-xs">
                    <span className="text-slate-400 font-mono">Cumulative Killchain Success Likelihood:</span>
                    <span className="text-base font-mono font-black text-white">
                      {Math.round((chainData[chainData.length - 1]?.cumulative_probability || 0.5) * 100)}%
                    </span>
                  </div>
                </div>
              ) : (
                <div className="p-8 border border-dashed border-slate-800 rounded-2xl text-center text-xs text-slate-500 font-mono">
                  Select a killchain class above and click "Generate Chain".
                </div>
              )}
            </div>
          )}

          {/* TAB 5: PROFILE FROM SCAN */}
          {activeTab === 'scan-profile' && (
            <div className="space-y-4">
              <div className="bg-panel/40 border border-slate-800/80 p-5 rounded-2xl space-y-3">
                <div className="flex items-center justify-between">
                  <h4 className="text-xs font-black text-white uppercase tracking-[0.2em] flex items-center gap-2">
                    <FileText className="w-4 h-4 text-emerald-400" />
                    Scan Output Profiler & Classifier
                  </h4>
                  <div className="flex items-center gap-1.5">
                    {SAMPLE_SCANS.map((sample, idx) => (
                      <button
                        key={idx}
                        onClick={() => {
                          setScanText(sample.text);
                          doScanProfile(sample.text);
                        }}
                        className="px-2 py-1 rounded-lg bg-ink/60 hover:bg-emerald-500/20 border border-slate-800 hover:border-emerald-500/40 text-[10px] font-mono text-slate-300 transition-all"
                      >
                        {sample.label}
                      </button>
                    ))}
                  </div>
                </div>

                <div>
                  <label className="text-[10px] font-bold text-slate-400 uppercase tracking-widest block mb-1">
                    Raw Port Scan / Vulnerability Scan Output
                  </label>
                  <textarea
                    className="w-full bg-ink/70 border border-slate-800 text-emerald-300 p-3 rounded-xl focus:border-emerald-500 focus:ring-1 focus:ring-emerald-500 outline-none transition-all font-mono text-xs h-32 resize-none"
                    value={scanText}
                    onChange={e => setScanText(e.target.value)}
                    placeholder="Paste Nmap, WhatWeb, or Nikto console scan output..."
                  />
                </div>

                <div className="flex justify-between items-center pt-2">
                  <span className="text-[10px] font-mono text-slate-500">
                    Calculates multi-dimensional weighted scores across 8 architecture types
                  </span>
                  <button
                    onClick={() => doScanProfile()}
                    disabled={busy || !scanText.trim()}
                    className="px-4 py-2 bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-500/40 text-emerald-300 rounded-xl text-xs font-bold transition-all flex items-center gap-2"
                  >
                    <Target className="w-3.5 h-3.5" />
                    <span>Analyze & Classify</span>
                  </button>
                </div>
              </div>

              {/* Scan Results Display */}
              {scanResult && (
                <div className="bg-panel/40 border border-slate-800/80 p-5 rounded-2xl space-y-4">
                  <div className="flex items-center justify-between pb-3 border-b border-slate-800/60">
                    <div className="flex items-center gap-2.5">
                      <Target className="w-5 h-5 text-emerald-400" />
                      <div>
                        <span className="text-xs font-bold text-white block">Classification Result</span>
                        <span className="text-[10px] text-slate-400 font-mono">
                          Target: {scanResult.target || 'General Scan'}
                        </span>
                      </div>
                    </div>
                    <span className={`px-3 py-1 rounded-xl text-xs font-mono font-bold uppercase tracking-wider ${
                      TYPE_COLORS[scanResult.classified_type]?.badge || TYPE_COLORS.unknown.badge
                    }`}>
                      {scanResult.classified_type?.replace(/_/g, ' ')}
                    </span>
                  </div>

                  {/* Detected Technologies */}
                  {scanResult.detected_technologies && scanResult.detected_technologies.length > 0 && (
                    <div>
                      <span className="text-[10px] font-bold text-amber-400 uppercase tracking-widest block mb-2">
                        Detected Technologies ({scanResult.technology_count})
                      </span>
                      <div className="flex flex-wrap gap-2">
                        {scanResult.detected_technologies.map((t: any, idx: number) => (
                          <div
                            key={idx}
                            className="px-2.5 py-1 rounded-lg bg-ink/60 border border-slate-800 text-xs font-mono text-slate-300 flex items-center gap-1.5"
                          >
                            <span className="text-amber-300 font-bold">{t.name}</span>
                            <span className="text-[9px] text-slate-500">({t.category})</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Multi-type Score Distribution */}
                  {scanResult.type_scores && (
                    <div>
                      <span className="text-[10px] font-bold text-cyan-400 uppercase tracking-widest block mb-2">
                        Architecture Confidence Scores
                      </span>
                      <div className="space-y-1.5">
                        {Object.entries(scanResult.type_scores)
                          .sort(([, a]: any, [, b]: any) => b - a)
                          .map(([archType, score]: [string, any]) => (
                            <div key={archType} className="flex items-center gap-3">
                              <span className="text-[11px] font-mono text-slate-400 w-32 truncate">
                                {archType.replace(/_/g, ' ')}
                              </span>
                              <div className="flex-1 h-2 bg-slate-800 rounded-full overflow-hidden">
                                <div
                                  className="h-full rounded-full bg-gradient-to-r from-cyan-500 to-blue-500 transition-all duration-500"
                                  style={{ width: `${Math.min((score as number) * 20, 100)}%` }}
                                />
                              </div>
                              <span className="text-xs font-mono font-bold text-slate-300 w-6 text-right">
                                {score as number}
                              </span>
                            </div>
                          ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Technology Signatures Modal */}
      {showSignaturesModal && (
        <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4 animate-in fade-in duration-200">
          <div className="bg-panel border border-slate-800 rounded-2xl w-full max-w-2xl max-h-[80vh] flex flex-col shadow-2xl">
            <div className="p-4 border-b border-slate-800 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Search className="w-4 h-4 text-amber-400" />
                <h3 className="text-sm font-bold text-white uppercase tracking-wider">
                  Technology Signatures Database ({allSignatures.length})
                </h3>
              </div>
              <button
                onClick={() => setShowSignaturesModal(false)}
                className="text-xs text-slate-400 hover:text-white px-2 py-1 rounded-lg bg-slate-800"
              >
                Close
              </button>
            </div>
            <div className="p-4 overflow-y-auto space-y-2 flex-1 font-mono text-xs">
              {allSignatures.map((sig, idx) => (
                <div key={idx} className="p-2.5 rounded-xl bg-ink/50 border border-slate-800 flex items-center justify-between">
                  <div>
                    <span className="text-amber-300 font-bold mr-2">{sig.name}</span>
                    <span className="text-slate-500 text-[10px]">
                      Patterns: {sig.patterns.join(', ')}
                    </span>
                  </div>
                  <span className="text-[9px] px-2 py-0.5 rounded bg-slate-800 text-slate-400 border border-slate-700 uppercase">
                    {sig.category}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
