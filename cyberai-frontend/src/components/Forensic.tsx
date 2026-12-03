import React, { useState } from 'react';
import { Microscope, Search, Zap, Shield, Cpu, Activity, FileText, Globe, Terminal, History } from 'lucide-react';
import { getApiErrorMessage } from '../utils/apiError';
import { forensicAnalysis } from '../services/api';

interface ForensicProps {
  call?: (url: string, method?: string, body?: any) => Promise<any>;
  backendOnline?: boolean;
}

export default function Forensic({ call, backendOnline }: ForensicProps) {
  const [filepath, setFilepath] = useState('/etc/os-release');
  const [busy, setBusy] = useState(false);
  const [output, setOutput] = useState('');

  const analyze = async () => {
    if (!backendOnline) { setOutput('[!] INTERFACE OFFLINE: Local artifact analysis requires a backend bridge.'); return; }
    setBusy(true);
    setOutput(`[~] LOADING EVIDENCE: ${filepath} ...\n[*] INITIALIZING METADATA EXTRACTION ENGINE (EXIFTOOL)`);
    try {
      const res = await forensicAnalysis(filepath, call);
      setOutput(res?.output || '[!] NULL SIGNAL: Target identifier returned no metadata or file access was restricted.');
    } catch (e) {
      setOutput(`[!] EXCEPTION: ${getApiErrorMessage(e, 'Forensic core failed to parse the specified artifact')}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6 animate-in fade-in duration-500">
      
      {/* HUD Header */}
      <div className="flex justify-between items-center mb-6">
        <div>
          <h2 className="text-3xl font-bold text-white mb-1 uppercase tracking-tight italic">Forensic Evidence Lab</h2>
          <p className="text-sm text-text-dim flex items-center gap-2">
            <Microscope className="w-3 h-3 text-nexus-blue" />
            Deep Packet & Metadata Extraction (Exiftool Bridge) | 
            <span className="text-cyber-lime font-bold">Lab: Active</span>
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        
        {/* Lab Controls Panel */}
        <div className="xl:col-span-4 space-y-6">
           <div className="bg-panel/30 backdrop-blur-md border border-slate-800/50 p-6 rounded-2xl shadow-xl">
              <h4 className="text-[10px] font-black text-white uppercase tracking-[0.2em] mb-6 flex items-center gap-2">
                 <FileText className="w-3.5 h-3.5 text-nexus-blue" /> Artifact Identifier
              </h4>

              <div className="space-y-4">
                 <div>
                    <label className="text-[10px] font-bold text-text-dim uppercase tracking-widest block mb-2">Absolute Path</label>
                    <input 
                       className="w-full bg-ink/50 border border-slate-800 text-white p-3.5 rounded-xl focus:border-nexus-blue focus:ring-1 focus:ring-nexus-blue/20 outline-none transition-all font-mono text-sm placeholder:text-slate-700"
                       placeholder="/var/log/syslog or ./evidence.bin"
                       value={filepath}
                       onChange={e => setFilepath(e.target.value)}
                    />
                 </div>

                 <button 
                    onClick={analyze} 
                    disabled={busy || !backendOnline}
                    className="w-full py-4 bg-nexus-blue hover:bg-blue-700 text-white font-black rounded-xl text-xs uppercase tracking-[0.2em] shadow-lg shadow-nexus-blue/20 transition-all active:scale-95 disabled:opacity-50 flex items-center justify-center gap-2 group"
                 >
                   {busy ? <Cpu className="w-4 h-4 animate-spin" /> : <Microscope className="w-4 h-4 group-hover:scale-125 transition-transform" />}
                   {busy ? 'EXTRACTING...' : 'Begin Deep Extraction'}
                 </button>
              </div>
           </div>

           <div className="bg-panel/20 backdrop-blur-md border border-slate-800/50 p-6 rounded-2xl">
              <h4 className="text-[10px] font-bold text-text-dim uppercase tracking-widest mb-4 flex items-center gap-2">
                 <Activity className="w-3.5 h-3.5" /> Lab Telemetry
              </h4>
              <div className="space-y-3">
                 <div className="flex justify-between text-[11px]">
                    <span className="text-slate-500 font-medium">Extraction Engine</span>
                    <span className="text-white font-mono lowercase italic">exiftool V12+</span>
                 </div>
                 <div className="flex justify-between text-[11px]">
                    <span className="text-slate-500 font-medium">Database Bridge</span>
                    <span className="text-cyber-lime font-black uppercase">Local MCP</span>
                 </div>
                 <div className="flex justify-between text-[11px]">
                    <span className="text-slate-500 font-medium">Forensic Mode</span>
                    <span className="text-nexus-blue font-bold tracking-widest uppercase">Deep Search</span>
                 </div>
              </div>
           </div>
        </div>

        {/* Evidence Console */}
        <div className="xl:col-span-8 flex flex-col">
          <div className="bg-black/60 border border-slate-800/80 rounded-2xl flex-1 flex flex-col shadow-2xl overflow-hidden relative h-[650px]">
             {/* CRT Scanline Overlay */}
             <div className="absolute inset-0 pointer-events-none opacity-[0.05] z-10" style={{ backgroundImage: 'linear-gradient(rgba(18, 16, 16, 0) 50%, rgba(0, 0, 0, 0.25) 50%), linear-gradient(90deg, rgba(255, 0, 0, 0.06), rgba(0, 255, 0, 0.02), rgba(0, 0, 255, 0.06))', backgroundSize: '100% 2px, 3px 100%' }}></div>
             
             <div className="p-4 border-b border-slate-800/50 bg-slate-900/40 flex justify-between items-center z-20">
                <div className="flex items-center gap-3">
                   <Terminal className="w-3.5 h-3.5 text-nexus-blue" />
                   <span className="text-[10px] font-black text-white uppercase tracking-widest">Metadata Artifact Report</span>
                </div>
                <div className="text-[9px] font-bold text-slate-500 uppercase">Analysis Output</div>
             </div>

             <div className="flex-1 p-6 font-mono text-[11px] leading-relaxed text-slate-400 overflow-y-auto custom-scrollbar bg-black/40 z-0">
                {output ? (
                   <div className="animate-in fade-in duration-300">
                      {output.split('\n').map((line, i) => (
                         <div key={i} className={line.startsWith('[~]') ? 'text-nexus-blue font-bold' : line.startsWith('[!]') ? 'text-alert-red' : ''}>
                            {line}
                         </div>
                      ))}
                   </div>
                ) : (
                  <div className="h-full flex flex-col items-center justify-center opacity-20 italic space-y-4 text-center">
                     <Microscope className="w-12 h-12" />
                     <p className="max-w-xs">ENTER A LOCAL FILEPATH TO EXTRACT DEEP METADATA AND FORENSIC FINGERPRINTS.</p>
                  </div>
                )}
             </div>
          </div>
        </div>

      </div>
    </div>
  );
}
