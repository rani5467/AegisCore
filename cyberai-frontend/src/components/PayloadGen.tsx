import React, { useState } from 'react';
import { Target, Sword, Zap, Shield, Cpu, Activity, Download, Terminal as TermIcon, FileCode, CheckCircle2, Copy, History, Clipboard } from 'lucide-react';

const PAYLOAD_TEMPLATES = [
  { label: 'Windows x64 Meterpreter', val: 'windows/x64/meterpreter/reverse_tcp', format: 'exe', arch: 'x64' },
  { label: 'Linux x64 Shell', val: 'linux/x64/shell_reverse_tcp', format: 'elf', arch: 'x64' },
  { label: 'Python Reverse Shell', val: 'python/meterpreter/reverse_tcp', format: 'py', arch: 'python' },
  { label: 'PHP Web Shell', val: 'php/meterpreter/reverse_tcp', format: 'php', arch: 'php' },
  { label: 'Android APK Meterpreter', val: 'android/meterpreter/reverse_tcp', format: 'apk', arch: 'android' },
  { label: 'macOS x64 Shell', val: 'osx/x64/shell_reverse_tcp', format: 'macho', arch: 'x64' },
  { label: 'ASP Meterpreter', val: 'windows/meterpreter/reverse_tcp', format: 'asp', arch: 'windows' },
  { label: 'WAR Java Shell', val: 'java/jsp_shell_reverse_tcp', format: 'war', arch: 'java' },
];

const SCRIPT_TEMPLATES = [
  { 
    label: 'Python Port Scanner', 
    code: `import socket\n\nfor port in range(1, 1025):\n    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n    res = sock.connect_ex(('127.0.0.1', port))\n    if res == 0:\n        print(f"Port {port}: OPEN")\n    sock.close()` 
  },
  { 
    label: 'Bash Host Discovery', 
    code: `#!/bin/bash\nfor ip in {1..254}; do\n  ping -c 1 192.168.1.$ip | grep "64 bytes" & \ndone` 
  },
  { 
    label: 'PowerShell AD Audit', 
    code: `Get-ADUser -Filter * -Properties LastLogonDate | Select-Object Name, LastLogonDate` 
  }
];

const IP_REGEX = /^(\d{1,3}\.){3}\d{1,3}$/;
const PORT_REGEX = /^\d{1,5}$/;

export default function PayloadGen({ call, backendOnline }) {
  const [mode, setMode] = useState('msf');
  const [form, setForm] = useState({ 
    payload_type: 'windows/x64/meterpreter/reverse_tcp', 
    lhost: '192.168.1.5', 
    lport: '4444', 
    format: 'exe',
    encoder: 'x64/shikata_ga_nai',
    iterations: '3'
  });
  const [busy, setBusy] = useState(false);
  const [output, setOutput] = useState('');
  const [history, setHistory] = useState(() => {
    try { return JSON.parse(localStorage.getItem('cyberai_payload_history') || '[]'); } catch { return []; }
  });
  const [validationErrors, setValidationErrors] = useState({});

  React.useEffect(() => {
    localStorage.setItem('cyberai_payload_history', JSON.stringify(history.slice(-20)));
  }, [history]);

  React.useEffect(() => {
    const handler = (e) => {
      const { title, id, platform } = e.detail;
      let matchedTemplate = PAYLOAD_TEMPLATES.find(t => 
        title.toLowerCase().includes(t.arch) || platform.toLowerCase().includes(t.arch)
      );
      
      setForm(prev => ({
        ...prev,
        payload_type: matchedTemplate ? matchedTemplate.val : prev.payload_type,
        format: matchedTemplate ? matchedTemplate.format : prev.format,
        custom_target: id
      }));
      
      setMode('msf');
      setOutput(`[!] TACTICAL DATA INJECTED\n[*] TARGET CVE: ${id}\n[*] TARGET TITLE: ${title}\n[*] PLATFORM: ${platform}\n\nAdjust LHOST/LPORT and click FORGE.`);
    };
    window.addEventListener('cyberai:forge', handler);
    return () => window.removeEventListener('cyberai:forge', handler);
  }, []);

  const validate = () => {
    const errors = {};
    if (form.lhost && !IP_REGEX.test(form.lhost)) errors.lhost = 'Invalid IP format';
    if (form.lport && (!PORT_REGEX.test(form.lport) || parseInt(form.lport) < 1 || parseInt(form.lport) > 65535)) errors.lport = 'Port must be 1-65535';
    setValidationErrors(errors);
    return Object.keys(errors).length === 0;
  };

  const generate = async () => {
    if (!validate()) return;
    setBusy(true);
    setOutput(`[~] FORGING EXPLOIT: ${form.payload_type}\n[*] ARCHITECTURE: ${form.format.toUpperCase()}\n[*] ENCODING: ${form.encoder} (x${form.iterations})\n\n[PROCESSING...]`);
    try {
      const res = await call('/api/v1/red/msfvenom', 'POST', form);
      if (res && res.command) {
        const out = `[+] EXPLOIT FORGED SUCCESSFULLY\n\nCOMMAND USED:\n${res.command}\n\nDATABASE LOGS:\n${res.output || 'Payload generated and archived for mission use.'}`;
        setOutput(out);
        setHistory(prev => [{ payload: form.payload_type, format: form.format, lhost: form.lhost, lport: form.lport, timestamp: new Date().toISOString(), command: res.command }, ...prev].slice(0, 20));
      }
    } catch {
      setOutput('[!] FORGE ERROR: Failed to interface with msfvenom. Ensure Kali MCP is active.');
    }
    setBusy(false);
  };

  const copyToClipboard = () => {
    navigator.clipboard.writeText(output);
  };

  const runInTerminal = () => {
    const cmdMatch = output.match(/COMMAND USED:\n(.+)/);
    if (cmdMatch) {
      window.dispatchEvent(new CustomEvent('cyberai:nav', { detail: { tab: 'terminal' } }));
      setTimeout(() => window.dispatchEvent(new CustomEvent('cyberai:exec', { detail: cmdMatch[1] })), 100);
    }
  };

  const pasteFromClipboard = async () => {
    try {
      const text = await navigator.clipboard.readText();
      const ipMatch = text.match(/\b(\d{1,3}\.){3}\d{1,3}\b/);
      const portMatch = text.match(/\b(\d{4,5})\b/);
      if (ipMatch) setForm(prev => ({ ...prev, lhost: ipMatch[0] }));
      if (portMatch) setForm(prev => ({ ...prev, lport: portMatch[0] }));
    } catch {}
  };

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      
      {/* HUD Header */}
      <div className="flex justify-between items-center mb-6">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">Tactical Forge</h2>
          <div className="flex items-center gap-3">
             <button 
                onClick={() => setMode('msf')} 
                className={`px-4 py-1.5 rounded-lg text-[10px] font-black uppercase tracking-widest transition-all ${mode === 'msf' ? 'bg-alert-red text-black shadow-lg shadow-alert-red/20' : 'bg-slate-900 text-slate-500 border border-slate-800'}`}
             >Payload Forge</button>
             <button 
                onClick={() => setMode('script')} 
                className={`px-4 py-1.5 rounded-lg text-[10px] font-black uppercase tracking-widest transition-all ${mode === 'script' ? 'bg-nexus-blue text-white shadow-lg shadow-nexus-blue/20' : 'bg-slate-900 text-slate-500 border border-slate-800'}`}
             >Script Forge</button>
          </div>
        </div>
        <p className="text-sm text-text-dim flex items-center gap-2">
           <Zap className="w-3 h-3 text-cyber-lime animate-pulse" />
           Sovereign Forge Status: <span className="text-cyber-lime font-bold">READY</span>
        </p>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        
        {/* Configuration Panel */}
        <div className="xl:col-span-4 space-y-6">
           {mode === 'msf' ? (
              <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-6 rounded-2xl shadow-xl animate-in zoom-in-95 duration-300">
                 <h4 className="text-[10px] font-black text-white uppercase tracking-[0.2em] mb-6 flex items-center gap-2">
                    <FileCode className="w-3.5 h-3.5 text-nexus-blue" /> Payload Configuration
                 </h4>

                 <div className="space-y-4">
                    <div>
                      <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">Tactical Template</label>
                      <select 
                        className="w-full bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none transition-all font-mono text-xs cursor-pointer"
                        value={form.payload_type} 
                        onChange={e => {
                          const template = PAYLOAD_TEMPLATES.find(t => t.val === e.target.value);
                          setForm({...form, payload_type: e.target.value, format: template ? template.format : form.format});
                        }}
                      >
                        <option value="">-- SELECT PAYLOAD --</option>
                        {PAYLOAD_TEMPLATES.map(t => <option key={t.val} value={t.val}>{t.label}</option>)}
                      </select>
                    </div>

                    <div className="grid grid-cols-2 gap-4">
                       <div>
                         <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">LHOST</label>
                         <div className="relative">
                           <input
                             className={`w-full bg-ink/50 border ${validationErrors.lhost ? 'border-alert-red' : 'border-slate-800'} text-white p-3 rounded-xl focus:border-nexus-blue outline-none transition-all font-mono text-xs`}
                             value={form.lhost}
                             onChange={e => { setForm({...form, lhost: e.target.value}); setValidationErrors(prev => ({ ...prev, lhost: '' })); }}
                           />
                           <button onClick={pasteFromClipboard} className="absolute right-2 top-2.5 p-1 text-slate-600 hover:text-nexus-blue transition-colors" title="Paste IP from clipboard">
                             <Clipboard className="w-3 h-3" />
                           </button>
                         </div>
                         {validationErrors.lhost && <span className="text-[8px] text-alert-red mt-1 block">{validationErrors.lhost}</span>}
                       </div>
                       <div>
                         <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">LPORT</label>
                         <input className={`w-full bg-ink/50 border ${validationErrors.lport ? 'border-alert-red' : 'border-slate-800'} text-white p-3 rounded-xl focus:border-nexus-blue outline-none transition-all font-mono text-xs`}
                           value={form.lport}
                           onChange={e => { setForm({...form, lport: e.target.value}); setValidationErrors(prev => ({ ...prev, lport: '' })); }}
                         />
                         {validationErrors.lport && <span className="text-[8px] text-alert-red mt-1 block">{validationErrors.lport}</span>}
                       </div>
                    </div>

                    <button 
                      onClick={generate} 
                      disabled={busy || !backendOnline} 
                      className="w-full py-4 mt-4 bg-alert-red hover:bg-red-700 text-black font-black rounded-xl text-xs uppercase tracking-[0.2em] transition-all active:scale-95"
                    >
                      {busy ? 'FORGING...' : 'Forging Payload'}
                    </button>
                 </div>
              </div>
           ) : (
              <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-6 rounded-2xl shadow-xl animate-in zoom-in-95 duration-300">
                 <h4 className="text-[10px] font-black text-white uppercase tracking-[0.2em] mb-6 flex items-center gap-2">
                    <TermIcon className="w-3.5 h-3.5 text-cyber-lime" /> Tactical Script Forge
                 </h4>
                 <div className="space-y-4">
                    {SCRIPT_TEMPLATES.map((t, i) => (
                       <button 
                          key={i} 
                          onClick={() => setOutput(`[+] SCRIPT FORGED: ${t.label}\n\n${t.code}`)}
                          className="w-full p-4 bg-ink/40 border border-slate-800 hover:border-nexus-blue/50 rounded-xl text-left transition-all group"
                       >
                          <div className="text-[10px] font-black text-white uppercase tracking-widest mb-1 group-hover:text-nexus-blue transition-colors">{t.label}</div>
                          <div className="text-[9px] text-slate-500 font-mono italic">Tactical Automation Library</div>
                       </button>
                    ))}
                 </div>
              </div>
           )}

           {/* Forge Integrity + History */}
           <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 p-6 rounded-2xl">
              <h4 className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-4 flex items-center gap-2">
                 <CheckCircle2 className="w-3.5 h-3.5" /> Forge Integrity
              </h4>
              <div className="space-y-3">
                 <div className="flex justify-between text-[11px]">
                    <span className="text-slate-500">Security Policy</span>
                    <span className="text-cyber-lime">ENFORCED</span>
                 </div>
                 <div className="flex justify-between text-[11px]">
                    <span className="text-slate-500">Local Cache</span>
                    <span className="text-white">SYNCHRONIZED</span>
                 </div>
              </div>
           </div>

           {history.length > 0 && (
             <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 p-4 rounded-2xl">
               <h4 className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-3 flex items-center gap-2">
                 <History className="w-3 h-3" /> Recent Payloads
               </h4>
               <div className="space-y-2 max-h-[200px] overflow-y-auto custom-scrollbar">
                 {history.slice(0, 10).map((h, i) => (
                   <div key={i} className="text-[9px] font-mono text-slate-500 p-2 bg-deep/40 rounded-lg border border-slate-800/30">
                     <div className="text-white font-bold truncate">{h.payload}</div>
                     <div className="flex justify-between mt-1">
                       <span>{h.lhost}:{h.lport}</span>
                       <span className="text-slate-600">{new Date(h.timestamp).toLocaleTimeString()}</span>
                     </div>
                   </div>
                 ))}
               </div>
             </div>
           )}
        </div>

        {/* Console Viewport */}
        <div className="xl:col-span-8 flex flex-col">
          <div className="bg-black/60 border border-slate-800/80 rounded-2xl flex-1 flex flex-col shadow-2xl overflow-hidden relative min-h-[500px]">
             <div className="absolute inset-0 pointer-events-none opacity-[0.05]" style={{ backgroundImage: 'linear-gradient(rgba(18, 16, 16, 0) 50%, rgba(0, 0, 0, 0.25) 50%), linear-gradient(90deg, rgba(255, 0, 0, 0.06), rgba(0, 255, 0, 0.02), rgba(0, 0, 255, 0.06))', backgroundSize: '100% 2px, 3px 100%' }}></div>
             
             <div className="p-4 border-b border-slate-800/50 bg-slate-900/40 flex justify-between items-center z-10">
                <div className="flex items-center gap-3">
                   <FileCode className="w-3.5 h-3.5 text-nexus-blue" />
                   <span className="text-[10px] font-black text-white uppercase tracking-widest">Forge Output Interface</span>
                </div>
                {output && (
                   <div className="flex gap-3">
                      <button onClick={copyToClipboard} className="text-[10px] font-black text-cyber-lime hover:underline uppercase tracking-widest flex items-center gap-1">
                         <Copy className="w-3 h-3" /> Copy
                      </button>
                      <button onClick={runInTerminal} className="text-[10px] font-black text-nexus-blue hover:underline uppercase tracking-widest flex items-center gap-1">
                         <TermIcon className="w-3 h-3" /> Run in Terminal
                      </button>
                      <button onClick={() => setOutput('')} className="text-[10px] font-bold text-slate-600 hover:text-white transition-colors">CLEAR</button>
                   </div>
                )}
             </div>

             <div className="flex-1 p-8 font-mono text-[12px] leading-relaxed text-slate-300 overflow-y-auto custom-scrollbar">
                {output ? (
                  <pre className="animate-in fade-in duration-300">
                     <code>{output}</code>
                  </pre>
                ) : (
                  <div className="h-full flex flex-col items-center justify-center opacity-20 italic space-y-6">
                     <Cpu className="w-16 h-16 animate-pulse" />
                     <p className="tracking-[0.3em] uppercase font-black">Awaiting Forge Sequence Initiation...</p>
                  </div>
                )}
             </div>
          </div>
        </div>

      </div>
    </div>
  );
}
