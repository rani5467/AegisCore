import React, { useState } from 'react';
import { Target, Sword, Zap, Shield, Cpu, Activity, Download, Terminal as TermIcon, FileCode, CheckCircle2 } from 'lucide-react';

const PAYLOAD_TEMPLATES = [
  { label: 'Windows x64 Meterpreter', val: 'windows/x64/meterpreter/reverse_tcp', format: 'exe', arch: 'x64' },
  { label: 'Linux x64 Shell', val: 'linux/x64/shell_reverse_tcp', format: 'elf', arch: 'x64' },
  { label: 'Python Reverse Shell', val: 'python/meterpreter/reverse_tcp', format: 'py', arch: 'python' },
  { label: 'PHP Web Shell', val: 'php/meterpreter/reverse_tcp', format: 'php', arch: 'php' },
];

export default function PayloadGen({ call, backendOnline }) {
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

  const generate = async () => {
    setBusy(true);
    setOutput(`[~] FORGING EXPLOIT: ${form.payload_type}\n[*] ARCHITECTURE: ${form.format.toUpperCase()}\n[*] ENCODING: ${form.encoder} (x${form.iterations})\n\n[PROCESSING...]`);
    try {
      const res = await call('/api/red/msfvenom', 'POST', form);
      if (res && res.command) {
        setOutput(`[+] EXPLOIT FORGED SUCCESSFULLY\n\nCOMMAND USED:\n${res.command}\n\nDATABASE LOGS:\n${res.output || 'Payload generated and archived for mission use.'}`);
      }
    } catch {
      setOutput('[!] FORGE ERROR: Failed to interface with msfvenom. Ensure Kali MCP is active.');
    }
    setBusy(false);
  };

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      
      {/* HUD Header */}
      <div className="flex justify-between items-center mb-6">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">Exploit Forge</h2>
          <p className="text-sm text-text-dim flex items-center gap-2">
            <Sword className="w-3 h-3 text-alert-red" />
            MSFvenom Artifact Generation System | 
            <span className="text-cyber-lime font-bold">Forge Status: Ready</span>
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        
        {/* Configuration Panel */}
        <div className="xl:col-span-4 space-y-6">
          <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-6 rounded-2xl shadow-xl">
             <h4 className="text-[10px] font-black text-white uppercase tracking-[0.2em] mb-6 flex items-center gap-2">
                <FileCode className="w-3.5 h-3.5 text-nexus-blue" /> Payload Configuration
             </h4>

             <div className="space-y-4">
                <div>
                  <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">Tactical Template</label>
                  <select 
                    className="w-full bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none transition-all font-mono text-xs cursor-pointer appearance-none"
                    value={form.payload_type} 
                    onChange={e => {
                      const template = PAYLOAD_TEMPLATES.find(t => t.val === e.target.value);
                      setForm({...form, payload_type: e.target.value, format: template ? template.format : form.format});
                    }}
                  >
                    <option value="">-- SELECT PAYLOAD --</option>
                    {PAYLOAD_TEMPLATES.map(t => <option key={t.val} value={t.val}>{t.label}</option>)}
                    <option value="custom">-- CUSTOM PAYLOAD --</option>
                  </select>
                </div>

                <div className="grid grid-cols-2 gap-4">
                   <div>
                     <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">LHOST</label>
                     <input className="w-full bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none transition-all font-mono text-xs" value={form.lhost} onChange={e => setForm({...form, lhost: e.target.value})} placeholder="Host IP" />
                   </div>
                   <div>
                     <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">LPORT</label>
                     <input className="w-full bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none transition-all font-mono text-xs" value={form.lport} onChange={e => setForm({...form, lport: e.target.value})} placeholder="Port" />
                   </div>
                </div>

                <div className="grid grid-cols-2 gap-4">
                   <div>
                     <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">Format</label>
                     <select className="w-full bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none transition-all font-mono text-xs appearance-none" value={form.format} onChange={e => setForm({...form, format: e.target.value})}>
                        <option value="exe">EXE (Windows)</option>
                        <option value="elf">ELF (Linux)</option>
                        <option value="ps1">PS1 (PowerShell)</option>
                        <option value="py">PY (Python)</option>
                     </select>
                   </div>
                   <div>
                     <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">Encoder</label>
                     <select className="w-full bg-ink/50 border border-slate-800 text-white p-3 rounded-xl focus:border-nexus-blue outline-none transition-all font-mono text-xs appearance-none" value={form.encoder} onChange={e => setForm({...form, encoder: e.target.value})}>
                        <option value="x64/shikata_ga_nai">SHIKATA_GA_NAI</option>
                        <option value="x64/xor">XOR ENGINE</option>
                        <option value="none">ENCODING: NONE</option>
                     </select>
                   </div>
                </div>

                <button 
                  onClick={generate} 
                  disabled={busy || !backendOnline} 
                  className={`w-full py-4 mt-4 bg-alert-red hover:bg-red-700 text-black font-black rounded-xl text-xs uppercase tracking-[0.2em] shadow-lg shadow-alert-red/20 transition-all active:scale-95 disabled:opacity-50 flex items-center justify-center gap-2 group`}
                >
                  {busy ? <Cpu className="w-4 h-4 animate-spin" /> : <Zap className="w-4 h-4 group-hover:scale-125 transition-transform" />}
                  {busy ? 'FORGING...' : 'Forging Autonomous Artifact'}
                </button>
             </div>
          </div>

          <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 p-6 rounded-2xl">
             <h4 className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-4 flex items-center gap-2">
                <CheckCircle2 className="w-3.5 h-3.5" /> Forge Status
             </h4>
             <div className="space-y-3">
                <div className="flex justify-between text-[11px]">
                   <span className="text-slate-500 font-medium">Link Integration</span>
                   <span className={backendOnline ? 'text-cyber-lime' : 'text-alert-red'}>{backendOnline ? 'SECURE' : 'OFFLINE'}</span>
                </div>
                <div className="flex justify-between text-[11px]">
                   <span className="text-slate-500 font-medium">Encoder Signature</span>
                   <span className="text-white">{form.encoder.split('/')[1]?.toUpperCase() || 'RAW'}</span>
                </div>
             </div>
          </div>
        </div>

        {/* Console Viewport */}
        <div className="xl:col-span-8 flex flex-col">
          <div className="bg-black/60 border border-slate-800/80 rounded-2xl flex-1 flex flex-col shadow-2xl overflow-hidden relative">
             <div className="absolute inset-0 pointer-events-none opacity-[0.05]" style={{ backgroundImage: 'linear-gradient(rgba(18, 16, 16, 0) 50%, rgba(0, 0, 0, 0.25) 50%), linear-gradient(90deg, rgba(255, 0, 0, 0.06), rgba(0, 255, 0, 0.02), rgba(0, 0, 255, 0.06))', backgroundSize: '100% 2px, 3px 100%' }}></div>
             
             <div className="p-4 border-b border-slate-800/50 bg-slate-900/40 flex justify-between items-center z-10">
                <div className="flex items-center gap-3">
                   <TermIcon className="w-3.5 h-3.5 text-nexus-blue" />
                   <span className="text-[10px] font-black text-white uppercase tracking-widest">Forge Console Output</span>
                </div>
                {output && (
                  <button onClick={() => setOutput('')} className="text-[10px] font-bold text-slate-600 hover:text-white transition-colors">CLEAR</button>
                )}
             </div>

             <div className="flex-1 p-6 font-mono text-[11px] leading-relaxed text-slate-400 overflow-y-auto custom-scrollbar">
                {output ? (
                  <div className="animate-in fade-in duration-300">
                     {output.split('\n').map((line, i) => (
                       <div key={i} className={line.startsWith('[+]') ? 'text-cyber-lime font-bold' : line.startsWith('[!]') ? 'text-alert-red' : ''}>
                         {line}
                       </div>
                     ))}
                  </div>
                ) : (
                  <div className="h-full flex flex-col items-center justify-center opacity-20 italic space-y-4">
                     <Cpu className="w-12 h-12" />
                     <p>AWAITING FORGE SEQUENCING PARAMETERS...</p>
                  </div>
                )}
             </div>
          </div>
        </div>

      </div>
    </div>
  );
}
