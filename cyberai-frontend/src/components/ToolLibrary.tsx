import React, { useState, useEffect } from 'react';
import { checkRedTool, getSystemCapabilities, getToolsStatus } from '../services/api';
import { Search, Star, Terminal as TermIcon, Wrench, Shield, Globe, Eye, Key, Activity, Zap, ChevronDown, ChevronRight, CheckCircle2, XCircle, Copy, Check, ExternalLink, Brain, Filter, Sparkles } from 'lucide-react';

const CATEGORIES = [
  {
    id: 'recon', name: 'Reconnaissance',
    icon: <Search className="w-3.5 h-3.5" />, color: 'text-nexus-blue', border: 'border-nexus-blue/20', bg: 'bg-nexus-blue/5', dot: 'bg-nexus-blue',
    tools: [
      { name: 'Nmap', binary: 'nmap', desc: 'Port scanning, service detection & OS fingerprinting', tags: ['scan', 'network'], cmd: 'nmap -sV -sC -O <target>' },
      { name: 'Masscan', binary: 'masscan', desc: 'High-speed asynchronous TCP port scanner', tags: ['scan', 'fast'], cmd: 'masscan <target> -p1-65535 --rate=1000' },
      { name: 'RustScan', binary: 'rustscan', desc: 'Modern port scanner with scripting support', tags: ['scan', 'fast'], cmd: 'rustscan -a <target> -- -sV' },
      { name: 'AutoRecon', binary: 'autorecon', desc: 'Multi-tool automated reconnaissance', tags: ['scan', 'automated'], cmd: 'autorecon <target>' },
      { name: 'NetDiscover', binary: 'netdiscover', desc: 'ARP-based live host discovery', tags: ['discovery', 'layer2'], cmd: 'netdiscover -r <target>/24' },
      { name: 'arp-scan', binary: 'arp-scan', desc: 'Layer 2 host discovery via ARP requests', tags: ['discovery', 'layer2'], cmd: 'arp-scan --local' },
      { name: 'Fierce', binary: 'fierce', desc: 'DNS subdomain brute-force scanner', tags: ['dns', 'enum'], cmd: 'fierce --domain <domain>' },
      { name: 'dnsenum', binary: 'dnsenum', desc: 'DNS enumeration with zone transfer', tags: ['dns', 'enum'], cmd: 'dnsenum <domain>' },
      { name: 'dnsrecon', binary: 'dnsrecon', desc: 'Advanced DNS reconnaissance tool', tags: ['dns', 'enum'], cmd: 'dnsrecon -d <domain>' },
    ]
  },
  {
    id: 'web', name: 'Web Application',
    icon: <Globe className="w-3.5 h-3.5" />, color: 'text-cyber-lime', border: 'border-cyber-lime/20', bg: 'bg-cyber-lime/5', dot: 'bg-cyber-lime',
    tools: [
      { name: 'Nikto', binary: 'nikto', desc: 'Web server vulnerability scanner', tags: ['web', 'vuln'], cmd: 'nikto -h <target>' },
      { name: 'Gobuster', binary: 'gobuster', desc: 'Directory/file & DNS subdomain brute-force', tags: ['web', 'fuzz'], cmd: 'gobuster dir -u <target> -w /usr/share/wordlists/common.txt' },
      { name: 'FFUF', binary: 'ffuf', desc: 'Fast web fuzzer for directories & parameters', tags: ['web', 'fuzz'], cmd: 'ffuf -u <target>/FUZZ -w /usr/share/wordlists/common.txt' },
      { name: 'Dirb', binary: 'dirb', desc: 'Web content scanner for hidden paths', tags: ['web', 'fuzz'], cmd: 'dirb <target>' },
      { name: 'WFuzz', binary: 'wfuzz', desc: 'Web application fuzzer for all inputs', tags: ['web', 'fuzz'], cmd: 'wfuzz -c -z file,/usr/share/wordlists/common.txt <target>/FUZZ' },
      { name: 'Nuclei', binary: 'nuclei', desc: 'Template-based vulnerability scanner', tags: ['web', 'vuln'], cmd: 'nuclei -u <target>' },
      { name: 'WPScan', binary: 'wpscan', desc: 'WordPress vulnerability scanner', tags: ['web', 'cms'], cmd: 'wpscan --url <target>' },
      { name: 'WhatWeb', binary: 'whatweb', desc: 'Website technology fingerprinting', tags: ['web', 'fingerprint'], cmd: 'whatweb <target>' },
      { name: 'SQLMap', binary: 'sqlmap', desc: 'SQL injection detection & exploitation', tags: ['web', 'inject'], cmd: 'sqlmap -u <target> --batch' },
      { name: 'Dalfox', binary: 'dalfox', desc: 'XSS scanning & parameter analysis', tags: ['web', 'xss'], cmd: 'dalfox url <target>' },
      { name: 'FeroxBuster', binary: 'feroxbuster', desc: 'Recursive content discovery tool', tags: ['web', 'fuzz'], cmd: 'feroxbuster -u <target>' },
      { name: 'wafw00f', binary: 'wafw00f', desc: 'Web application firewall detection', tags: ['web', 'waf'], cmd: 'wafw00f <target>' },
    ]
  },
  {
    id: 'exploit', name: 'Exploitation',
    icon: <Zap className="w-3.5 h-3.5" />, color: 'text-alert-red', border: 'border-alert-red/20', bg: 'bg-alert-red/5', dot: 'bg-alert-red',
    tools: [
      { name: 'SearchSploit', binary: 'searchsploit', desc: 'Local Exploit-DB search engine', tags: ['search', 'cve'], cmd: 'searchsploit <query>' },
      { name: 'MSFVenom', binary: 'msfvenom', desc: 'Metasploit payload generator', tags: ['payload', 'shell'], cmd: 'msfvenom -p linux/x64/shell_reverse_tcp LHOST=<ip> LPORT=<port> -f elf -o shell.elf' },
      { name: 'Metasploit', binary: 'msfconsole', desc: 'Full exploitation framework', tags: ['framework', 'exploit'], cmd: 'msfconsole -q' },
      { name: 'Hydra', binary: 'hydra', desc: 'Online password brute-forcing', tags: ['auth', 'brute'], cmd: 'hydra -l admin -P /usr/share/wordlists/rockyou.txt <target> ssh' },
      { name: 'Medusa', binary: 'medusa', desc: 'Parallel network login brute-forcer', tags: ['auth', 'brute'], cmd: 'medusa -h <target> -u admin -P /usr/share/wordlists/rockyou.txt -M ssh' },
    ]
  },
  {
    id: 'postexploit', name: 'Post-Exploitation',
    icon: <Shield className="w-3.5 h-3.5" />, color: 'text-orange-400', border: 'border-orange-400/20', bg: 'bg-orange-400/5', dot: 'bg-orange-400',
    tools: [
      { name: 'enum4linux', binary: 'enum4linux', desc: 'SMB/CIFS enumeration for Windows targets', tags: ['smb', 'windows'], cmd: 'enum4linux -a <target>' },
      { name: 'smbmap', binary: 'smbmap', desc: 'SMB share enumeration & management', tags: ['smb', 'share'], cmd: 'smbmap -H <target>' },
      { name: 'netexec', binary: 'netexec', desc: 'Network service exploitation toolkit', tags: ['smb', 'windows'], cmd: 'netexec smb <target>' },
      { name: 'rpcclient', binary: 'rpcclient', desc: 'MS-RPC client for Windows domain ops', tags: ['rpc', 'windows'], cmd: 'rpcclient -U "" <target>' },
      { name: 'Responder', binary: 'responder', desc: 'LLMNR/NBT-NS/mDNS poisoning', tags: ['poison', 'spoof'], cmd: 'responder -I eth0' },
    ]
  },
  {
    id: 'forensics', name: 'Forensics & RE',
    icon: <Eye className="w-3.5 h-3.5" />, color: 'text-purple-400', border: 'border-purple-400/20', bg: 'bg-purple-400/5', dot: 'bg-purple-400',
    tools: [
      { name: 'strings', binary: 'strings', desc: 'Extract printable strings from binaries', tags: ['binary', 're'], cmd: 'strings <file>' },
      { name: 'binwalk', binary: 'binwalk', desc: 'Firmware analysis & file extraction', tags: ['firmware', 'extract'], cmd: 'binwalk <file>' },
      { name: 'exiftool', binary: 'exiftool', desc: 'File metadata extraction & analysis', tags: ['metadata', 'forensics'], cmd: 'exiftool <file>' },
      { name: 'Volatility', binary: 'volatility', desc: 'Memory forensics analysis framework', tags: ['memory', 'dump'], cmd: 'volatility -f <dumpfile> imageinfo' },
      { name: 'foremost', binary: 'foremost', desc: 'File carving from raw disk images', tags: ['carve', 'recover'], cmd: 'foremost -i <file>' },
      { name: 'objdump', binary: 'objdump', desc: 'Binary object code analysis & disassembly', tags: ['binary', 'disasm'], cmd: 'objdump -d <file>' },
      { name: 'GDB', binary: 'gdb', desc: 'GNU debugger for dynamic binary analysis', tags: ['debug', 'binary'], cmd: 'gdb <file>' },
      { name: 'radare2', binary: 'r2', desc: 'Reverse engineering framework', tags: ['framework', 'disasm'], cmd: 'r2 <file>' },
      { name: 'ROPgadget', binary: 'ROPgadget', desc: 'Find ROP gadgets in ELF/PE binaries', tags: ['rop', 'exploit'], cmd: 'ROPgadget --binary <file>' },
    ]
  },
  {
    id: 'osint', name: 'OSINT',
    icon: <Activity className="w-3.5 h-3.5" />, color: 'text-cyan-400', border: 'border-cyan-400/20', bg: 'bg-cyan-400/5', dot: 'bg-cyan-400',
    tools: [
      { name: 'theHarvester', binary: 'theHarvester', desc: 'Email, subdomain & name OSINT gathering', tags: ['email', 'domain'], cmd: 'theHarvester -d <domain> -b google' },
      { name: 'recon-ng', binary: 'recon-ng', desc: 'Web reconnaissance framework', tags: ['framework', 'osint'], cmd: 'recon-ng' },
      { name: 'subfinder', binary: 'subfinder', desc: 'Passive subdomain discovery tool', tags: ['subdomain', 'passive'], cmd: 'subfinder -d <domain>' },
      { name: 'Amass', binary: 'amass', desc: 'Network mapping & attack surface enumeration', tags: ['subdomain', 'enum'], cmd: 'amass enum -d <domain>' },
      { name: 'httpx', binary: 'httpx', desc: 'HTTP probing & response analysis', tags: ['web', 'probe'], cmd: 'httpx -l targets.txt' },
      { name: 'katana', binary: 'katana', desc: 'Web crawling & endpoint discovery', tags: ['crawl', 'endpoint'], cmd: 'katana -u <target>' },
    ]
  },
  {
    id: 'password', name: 'Password Attacks',
    icon: <Key className="w-3.5 h-3.5" />, color: 'text-yellow-400', border: 'border-yellow-400/20', bg: 'bg-yellow-400/5', dot: 'bg-yellow-400',
    tools: [
      { name: 'John', binary: 'john', desc: 'John the Ripper password cracker', tags: ['crack', 'hash'], cmd: 'john --wordlist=/usr/share/wordlists/rockyou.txt <hashfile>' },
      { name: 'Hashcat', binary: 'hashcat', desc: 'GPU-accelerated password cracking', tags: ['crack', 'gpu'], cmd: 'hashcat -m 0 -a 0 <hashfile> /usr/share/wordlists/rockyou.txt' },
      { name: 'Crunch', binary: 'crunch', desc: 'Custom wordlist generator', tags: ['wordlist', 'generate'], cmd: 'crunch 8 10 abcdef123 -o wordlist.txt' },
    ]
  },
  {
    id: 'utility', name: 'Network Utility',
    icon: <Wrench className="w-3.5 h-3.5" />, color: 'text-slate-400', border: 'border-slate-400/20', bg: 'bg-slate-400/5', dot: 'bg-slate-400',
    tools: [
      { name: 'curl', binary: 'curl', desc: 'HTTP/S data transfer & API testing tool', tags: ['http', 'client'], cmd: 'curl -v <target>' },
      { name: 'socat', binary: 'socat', desc: 'Multipurpose relay for bidirectional data', tags: ['relay', 'proxy'], cmd: 'socat TCP-LISTEN:4444,fork TCP:<target>:80' },
      { name: 'ncat', binary: 'ncat', desc: 'Network connection & debugging utility', tags: ['net', 'debug'], cmd: 'ncat -v <target> <port>' },
      { name: 'proxychains', binary: 'proxychains4', desc: 'Force TCP traffic through proxy chains', tags: ['proxy', 'anon'], cmd: 'proxychains nmap -sT <target>' },
      { name: 'tcpdump', binary: 'tcpdump', desc: 'Command-line packet capture & analysis', tags: ['packet', 'capture'], cmd: 'tcpdump -i eth0 host <target>' },
    ]
  }
];

interface ToolLibraryProps {
  call?: (url: string, method?: string, body?: any) => Promise<any>;
  backendOnline?: boolean;
  onAsk?: (msg: string) => void;
}

export default function ToolLibrary({ call, backendOnline, onAsk }: ToolLibraryProps) {
  const [search, setSearch] = useState('');
  const [selectedCategory, setSelectedCategory] = useState('all');
  const [availabilityFilter, setAvailabilityFilter] = useState<'all' | 'installed' | 'missing'>('all');
  const [favorites, setFavorites] = useState<string[]>(() => {
    try { return JSON.parse(localStorage.getItem('cyberai_fav_tools') || '[]'); } catch { return []; }
  });
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>({});
  const [toolStatus, setToolStatus] = useState<Record<string, { available: boolean; path?: string }>>({});
  const [toolStats, setToolStats] = useState({ total: 0, available: 0 });
  const [sysCaps, setSysCaps] = useState<any>(null);
  const [probeBinary, setProbeBinary] = useState('');
  const [probeResult, setProbeResult] = useState<any>(null);
  const [probing, setProbing] = useState(false);
  const [activeCustomizer, setActiveCustomizer] = useState<any>(null);
  const [customParam, setCustomParam] = useState('');
  const [copiedName, setCopiedName] = useState<string | null>(null);

  useEffect(() => {
    localStorage.setItem('cyberai_fav_tools', JSON.stringify(favorites));
  }, [favorites]);

  // Fetch live tool installation status & system capabilities
  useEffect(() => {
    if (backendOnline) {
      getToolsStatus(call).then(res => {
        if (res?.tools) {
          setToolStatus(res.tools);
          setToolStats({ total: res.total || 0, available: res.available_count || 0 });
        }
      }).catch(() => {});
      getSystemCapabilities().then(res => {
        if (res) setSysCaps(res);
      }).catch(() => {});
    }
  }, [backendOnline, call]);

  const handleProbeBinary = async () => {
    const bin = probeBinary.trim();
    if (!bin) return;
    setProbing(true);
    try {
      const res = await checkRedTool(bin);
      setProbeResult(res);
    } catch (e: any) {
      setProbeResult({ tool: bin, available: false, error: e?.message || 'Check failed' });
    } finally {
      setProbing(false);
    }
  };

  const allTools = CATEGORIES.flatMap(c => c.tools);

  const getToolAvail = (t: any) => {
    const key = (t.binary || t.name).toLowerCase();
    const s = toolStatus[key] || toolStatus[t.name.toLowerCase()];
    return s?.available ?? null;
  };

  const toggleFav = (name: string) => {
    setFavorites(prev =>
      prev.includes(name) ? prev.filter(n => n !== name) : [...prev, name]
    );
  };

  const runInTerminal = (cmd: string) => {
    window.dispatchEvent(new CustomEvent('cyberai:nav', { detail: { tab: 'terminal' } }));
    setTimeout(() => {
      window.dispatchEvent(new CustomEvent('cyberai:exec', { detail: cmd }));
    }, 150);
  };

  const copyCommand = (cmd: string, name: string) => {
    navigator.clipboard.writeText(cmd);
    setCopiedName(name);
    setTimeout(() => setCopiedName(null), 2000);
  };

  // Filter tools based on category, search, and availability
  const filterTools = (tools: any[]) => {
    return tools.filter(t => {
      // Search
      const matchesSearch = !search.trim() ||
        t.name.toLowerCase().includes(search.toLowerCase()) ||
        t.desc.toLowerCase().includes(search.toLowerCase()) ||
        t.tags.some((tag: string) => tag.includes(search.toLowerCase()));

      // Availability filter
      const avail = getToolAvail(t);
      const matchesAvail =
        availabilityFilter === 'all' ? true :
        availabilityFilter === 'installed' ? avail === true :
        availabilityFilter === 'missing' ? avail === false : true;

      return matchesSearch && matchesAvail;
    });
  };

  const filteredCategories = CATEGORIES
    .filter(cat => selectedCategory === 'all' || cat.id === selectedCategory)
    .map(cat => ({
      ...cat,
      tools: filterTools(cat.tools)
    }))
    .filter(cat => cat.tools.length > 0);

  // Compute finalized command with replaced parameter
  const getCustomizedCmd = (t: any) => {
    if (!t) return '';
    let cmd = t.cmd;
    if (customParam.trim()) {
      cmd = cmd.replace(/<target>|<domain>|<ip>|<query>|<file>|<hashfile>/g, customParam.trim());
    }
    return cmd;
  };

  return (
    <div className="space-y-6 animate-in fade-in duration-500">

      {/* Header with live host statistics */}
      <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4 mb-6">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">Tool Library</h2>
          <p className="text-sm text-text-dim flex items-center gap-2">
            <Wrench className="w-3.5 h-3.5 text-nexus-blue" />
            Kali Linux Arsenal &mdash; {allTools.length} Registered Security Tools
          </p>
        </div>
        {toolStats.total > 0 && (
          <div className="flex items-center gap-3 bg-panel/30 border border-slate-800 px-4 py-2 rounded-xl backdrop-blur-md">
            <div className="flex items-center gap-1.5 text-xs font-mono">
              <span className="w-2 h-2 rounded-full bg-cyber-lime animate-pulse" />
              <span className="text-white font-bold">{toolStats.available}</span>
              <span className="text-slate-500">/ {toolStats.total} Installed</span>
            </div>
            <div className="h-3 w-[1px] bg-slate-800" />
            <span className="text-[10px] font-mono text-cyan-400 font-bold">
              {Math.round((toolStats.available / toolStats.total) * 100)}% Host Ready
            </span>
          </div>
        )}
      </div>

      {/* Live Binary Check & System Capabilities Probe */}
      <div className="bg-panel/25 border border-slate-800/60 p-4 rounded-2xl flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-300">
          <Shield className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
          <span>Check any ExecGate binary on host:</span>
          {sysCaps?.platform && (
            <span className="px-2 py-0.5 rounded bg-ink/80 border border-slate-700 text-[10px] text-slate-400">
              {String(sysCaps.platform)}
            </span>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <input
            type="text"
            aria-label="Probe binary name"
            value={probeBinary}
            onChange={(e) => setProbeBinary(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && void handleProbeBinary()}
            placeholder="e.g. trivy, prowler, nuclei, gobuster..."
            className="px-3 py-1.5 rounded-xl bg-ink/70 border border-slate-800 text-xs font-mono text-white outline-none focus:border-cyan-500/50"
          />
          <button
            type="button"
            disabled={!backendOnline || probing || !probeBinary.trim()}
            onClick={() => void handleProbeBinary()}
            className="px-3 py-1.5 rounded-xl bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/30 text-cyan-200 text-[10px] font-black uppercase tracking-wider disabled:opacity-40"
          >
            {probing ? 'Checking...' : 'Check Binary'}
          </button>
          {probeResult && (
            <div className="flex items-center gap-2 text-[11px] font-mono">
              <span className={probeResult.available ? 'text-cyber-lime' : 'text-amber-300'}>
                {probeResult.binary || probeResult.tool}: {probeResult.available ? (probeResult.path || 'INSTALLED') : (probeResult.error || 'Not installed')}
              </span>
              {probeResult.available && (
                <button
                  type="button"
                  onClick={() => runInTerminal(`${probeResult.binary || probeResult.tool} --help`)}
                  className="px-2 py-0.5 rounded bg-nexus-blue/20 border border-nexus-blue/40 text-nexus-blue text-[10px] font-bold uppercase"
                >
                  Open in Console
                </button>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Search & Quick Filters Bar */}
      <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-4 rounded-2xl shadow-xl space-y-3">
        <div className="relative group">
          <Search className="absolute left-4 top-3.5 w-5 h-5 text-slate-500 group-focus-within:text-nexus-blue transition-colors" />
          <input
            type="text"
            placeholder="Search tools by name, description, capability, or tag..."
            className="w-full bg-ink/60 border border-slate-800 text-white p-3.5 pl-12 rounded-xl focus:border-nexus-blue focus:ring-1 focus:ring-nexus-blue/20 outline-none transition-all placeholder:text-slate-600 font-medium text-sm"
            value={search}
            onChange={e => setSearch(e.target.value)}
          />
        </div>

        {/* Category Pills & Availability Filters */}
        <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-slate-800/40">
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              onClick={() => setSelectedCategory('all')}
              className={`px-3 py-1.5 rounded-lg text-[10px] font-bold uppercase tracking-wider transition-all ${
                selectedCategory === 'all'
                  ? 'bg-nexus-blue text-white shadow-md shadow-nexus-blue/20'
                  : 'bg-ink/60 text-slate-400 hover:text-white border border-slate-800'
              }`}
            >
              All Categories
            </button>
            {CATEGORIES.map(cat => (
              <button
                key={cat.id}
                onClick={() => setSelectedCategory(cat.id)}
                className={`px-3 py-1.5 rounded-lg text-[10px] font-bold uppercase tracking-wider transition-all flex items-center gap-1.5 ${
                  selectedCategory === cat.id
                    ? `${cat.bg} ${cat.color} border ${cat.border} shadow-sm`
                    : 'bg-ink/60 text-slate-400 hover:text-white border border-slate-800'
                }`}
              >
                {cat.icon}
                {cat.name}
              </button>
            ))}
          </div>

          <div className="flex items-center bg-ink/80 border border-slate-800 rounded-lg p-0.5">
            {(['all', 'installed', 'missing'] as const).map(f => (
              <button
                key={f}
                onClick={() => setAvailabilityFilter(f)}
                className={`px-2.5 py-1 rounded text-[9px] font-bold uppercase tracking-wider transition-all ${
                  availabilityFilter === f
                    ? 'bg-slate-700 text-white shadow-sm'
                    : 'text-slate-500 hover:text-slate-300'
                }`}
              >
                {f === 'all' ? 'All' : f === 'installed' ? 'Installed' : 'Missing'}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Favorites Quick Access */}
      {favorites.length > 0 && !search.trim() && (
        <div className="bg-panel/20 backdrop-blur-md border border-yellow-500/20 p-4 rounded-2xl">
          <div className="flex items-center gap-2 text-[10px] font-black text-yellow-400 uppercase tracking-widest mb-3">
            <Star className="w-3 h-3 fill-yellow-400" /> Operator Favorites ({favorites.length})
          </div>
          <div className="flex flex-wrap gap-2">
            {favorites.map(name => {
              const tool = allTools.find(t => t.name === name);
              if (!tool) return null;
              return (
                <div key={name} className="flex items-center gap-1 bg-yellow-400/10 border border-yellow-400/30 rounded-full px-3 py-1">
                  <span className="text-[10px] text-yellow-300 font-bold">{name}</span>
                  <button
                    onClick={() => runInTerminal(tool.cmd)}
                    className="p-1 hover:text-white text-yellow-400 transition-colors"
                    title="Run in Console"
                  >
                    <TermIcon className="w-3 h-3" />
                  </button>
                  <button
                    onClick={() => toggleFav(name)}
                    className="p-0.5 text-yellow-400/50 hover:text-yellow-400 transition-colors"
                    title="Remove favorite"
                  >
                    <XCircle className="w-3 h-3" />
                  </button>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Interactive Command Inspector Modal / Drawer */}
      {activeCustomizer && (
        <div className="bg-deep/90 border border-nexus-blue/40 rounded-2xl p-5 shadow-2xl backdrop-blur-md animate-in slide-in-from-top-2 duration-300">
          <div className="flex items-start justify-between mb-4">
            <div className="flex items-center gap-3">
              <div className="p-2 rounded-xl bg-nexus-blue/20 text-nexus-blue border border-nexus-blue/30">
                <Wrench className="w-5 h-5" />
              </div>
              <div>
                <div className="flex items-center gap-2">
                  <h3 className="text-sm font-black text-white uppercase tracking-wider">{activeCustomizer.name}</h3>
                  <span className={`text-[8px] font-bold px-2 py-0.5 rounded border uppercase ${
                    getToolAvail(activeCustomizer)
                      ? 'bg-cyber-lime/10 text-cyber-lime border-cyber-lime/30'
                      : 'bg-slate-800 text-slate-500 border-slate-700'
                  }`}>
                    {getToolAvail(activeCustomizer) ? 'INSTALLED ON HOST' : 'NOT FOUND IN PATH'}
                  </span>
                </div>
                <p className="text-xs text-text-dim mt-0.5">{activeCustomizer.desc}</p>
              </div>
            </div>
            <button
              onClick={() => { setActiveCustomizer(null); setCustomParam(''); }}
              className="p-1.5 hover:bg-slate-800 text-slate-400 hover:text-white rounded-lg transition-colors"
            >
              <XCircle className="w-5 h-5" />
            </button>
          </div>

          <div className="space-y-3">
            <div>
              <label className="text-[10px] font-bold text-text-dim uppercase tracking-wider block mb-1">
                Customize Parameter (Target / Domain / File):
              </label>
              <input
                type="text"
                placeholder="e.g. 192.168.1.1, victim.local, wordlist.txt"
                className="w-full bg-ink/70 border border-slate-800 text-white p-2.5 rounded-xl font-mono text-xs focus:border-nexus-blue outline-none transition-all"
                value={customParam}
                onChange={e => setCustomParam(e.target.value)}
              />
            </div>

            <div>
              <label className="text-[10px] font-bold text-text-dim uppercase tracking-wider block mb-1">Command Preview:</label>
              <div className="p-3 bg-black/60 border border-slate-800 rounded-xl font-mono text-xs text-cyber-lime flex items-center justify-between gap-3">
                <span className="break-all">{getCustomizedCmd(activeCustomizer)}</span>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    onClick={() => copyCommand(getCustomizedCmd(activeCustomizer), activeCustomizer.name)}
                    className="p-2 hover:bg-slate-800 text-slate-400 hover:text-white rounded-lg transition-colors flex items-center gap-1 text-[10px] font-bold uppercase"
                  >
                    {copiedName === activeCustomizer.name ? <Check className="w-3.5 h-3.5 text-cyber-lime" /> : <Copy className="w-3.5 h-3.5" />}
                    <span>{copiedName === activeCustomizer.name ? 'Copied' : 'Copy'}</span>
                  </button>
                  <button
                    onClick={() => runInTerminal(getCustomizedCmd(activeCustomizer))}
                    className="px-3 py-1.5 bg-nexus-blue hover:bg-blue-600 text-white rounded-lg text-[10px] font-bold uppercase tracking-wider transition-all flex items-center gap-1.5 shadow-md shadow-nexus-blue/20"
                  >
                    <TermIcon className="w-3.5 h-3.5" />
                    <span>Run in Console</span>
                  </button>
                  {onAsk && (
                    <button
                      onClick={() => onAsk(`Explain tactical usage and top options for the tool '${activeCustomizer.name}'. Command syntax: ${activeCustomizer.cmd}`)}
                      className="px-3 py-1.5 bg-purple-600/20 hover:bg-purple-600/30 text-purple-400 border border-purple-500/30 rounded-lg text-[10px] font-bold uppercase tracking-wider transition-all flex items-center gap-1.5"
                    >
                      <Brain className="w-3.5 h-3.5" />
                      <span>Ask AI</span>
                    </button>
                  )}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Categorized Tool Cards Grid */}
      {filteredCategories.length === 0 ? (
        <div className="p-16 border-2 border-dashed border-slate-800 rounded-2xl text-center">
          <Wrench className="w-12 h-12 text-slate-700 mx-auto mb-3" />
          <p className="text-sm text-slate-400 font-bold uppercase tracking-wider">No matching tools found</p>
          <p className="text-xs text-slate-600 mt-1">Try adjusting your search query or availability filter</p>
        </div>
      ) : (
        filteredCategories.map(cat => {
          const isCol = collapsed[cat.id];
          return (
            <div key={cat.id} className={`${cat.bg} backdrop-blur-sm border ${cat.border} rounded-2xl overflow-hidden transition-all shadow-lg`}>
              <button
                onClick={() => setCollapsed(prev => ({ ...prev, [cat.id]: !prev[cat.id] }))}
                className="w-full flex items-center justify-between p-4 bg-deep/40 hover:bg-deep/60 transition-colors"
              >
                <div className="flex items-center gap-3">
                  <div className={`p-2 rounded-lg ${cat.bg} border ${cat.border}`}>
                    {cat.icon}
                  </div>
                  <div>
                    <h3 className={`text-xs font-black uppercase tracking-widest ${cat.color}`}>{cat.name}</h3>
                    <span className="text-[9px] text-slate-500 font-mono">{cat.tools.length} Tools Available</span>
                  </div>
                </div>
                {isCol ? <ChevronRight className="w-4 h-4 text-slate-500" /> : <ChevronDown className="w-4 h-4 text-slate-500" />}
              </button>

              {!isCol && (
                <div className="p-4 grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-3">
                  {cat.tools.map((tool: any) => {
                    const isFav = favorites.includes(tool.name);
                    const isAvail = getToolAvail(tool);
                    const isSelected = activeCustomizer?.name === tool.name;

                    return (
                      <div
                        key={tool.name}
                        onClick={() => {
                          setActiveCustomizer(tool);
                          setCustomParam('');
                        }}
                        className={`bg-deep/60 border ${
                          isSelected ? 'border-nexus-blue shadow-lg shadow-nexus-blue/10 bg-deep/90' : 'border-slate-800/50 hover:border-slate-700'
                        } rounded-xl p-4 transition-all group hover:bg-deep/80 cursor-pointer flex flex-col justify-between`}
                      >
                        <div>
                          <div className="flex items-start justify-between mb-2">
                            <div className="flex items-center gap-2">
                              <div className={`w-1.5 h-1.5 rounded-full ${
                                isAvail ? 'bg-cyber-lime shadow-[0_0_6px_#00f0c8]' : 'bg-slate-700'
                              }`} />
                              <h4 className="text-xs font-bold text-white group-hover:text-nexus-blue transition-colors">{tool.name}</h4>
                              <span className={`text-[7px] font-bold px-1.5 py-0.5 rounded uppercase font-mono ${
                                isAvail
                                  ? 'bg-cyber-lime/10 text-cyber-lime border border-cyber-lime/20'
                                  : 'bg-slate-800 text-slate-500'
                              }`}>
                                {isAvail ? 'INSTALLED' : 'NOT IN PATH'}
                              </span>
                            </div>
                            <button
                              onClick={(e) => {
                                e.stopPropagation();
                                toggleFav(tool.name);
                              }}
                              className={`p-1 rounded transition-all shrink-0 ${isFav ? 'text-yellow-400' : 'text-slate-700 hover:text-slate-500'}`}
                            >
                              <Star className={`w-3.5 h-3.5 ${isFav ? 'fill-yellow-400' : ''}`} />
                            </button>
                          </div>
                          <p className="text-[10px] text-text-dim leading-relaxed mb-3">{tool.desc}</p>
                        </div>

                        <div>
                          <div className="p-2 bg-black/40 rounded-lg border border-slate-800/60 font-mono text-[9px] text-slate-400 truncate mb-3">
                            {tool.cmd}
                          </div>

                          <div className="flex items-center justify-between pt-2 border-t border-slate-800/40">
                            <div className="flex gap-1 flex-wrap">
                              {tool.tags.map((tag: string) => (
                                <span key={tag} className={`text-[7px] font-bold uppercase tracking-widest px-1.5 py-0.5 rounded border ${cat.border} ${cat.color}`}>
                                  {tag}
                                </span>
                              ))}
                            </div>
                            <div className="flex items-center gap-1">
                              <button
                                onClick={(e) => {
                                  e.stopPropagation();
                                  copyCommand(tool.cmd, tool.name);
                                }}
                                className="p-1.5 rounded-lg hover:bg-slate-800 text-slate-500 hover:text-white transition-colors"
                                title="Copy Command"
                              >
                                {copiedName === tool.name ? <Check className="w-3.5 h-3.5 text-cyber-lime" /> : <Copy className="w-3.5 h-3.5" />}
                              </button>
                              <button
                                onClick={(e) => {
                                  e.stopPropagation();
                                  runInTerminal(tool.cmd);
                                }}
                                className="p-1.5 rounded-lg bg-nexus-blue/10 hover:bg-nexus-blue/20 border border-nexus-blue/20 text-nexus-blue transition-all"
                                title="Run in Kali Console"
                              >
                                <TermIcon className="w-3.5 h-3.5" />
                              </button>
                            </div>
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          );
        })
      )}
    </div>
  );
}
