import React, { useState, useCallback } from 'react';
import { Shield, Terminal, Wifi, Bluetooth, Cpu, Search, Activity, Copy, Check } from 'lucide-react';
import { wirelessWifiScan, wirelessBtScan, wirelessFirmwareAnalysis, wirelessTools, wirelessFirmwareTools } from '../services/api';

export default function WirelessIoT({ backendOnline }: { backendOnline: boolean }) {
  const [interface_, setInterface] = useState('wlan0');
  const [filepath, setFilepath] = useState('');
  const [output, setOutput] = useState('');
  const [loading, setLoading] = useState(false);
  const [activeMode, setActiveMode] = useState<'wifi' | 'bt' | 'firmware'>('wifi');
  const [showTools, setShowTools] = useState(false);
  const [showFwTools, setShowFwTools] = useState(false);
  const [tools, setTools] = useState<Record<string, any>>({});
  const [fwTools, setFwTools] = useState<Record<string, any>>({});

  const handleWifi = useCallback(async () => {
    if (!backendOnline) return;
    setLoading(true);
    setOutput('');
    try {
      const r = await wirelessWifiScan(interface_);
      setOutput(r?.result || JSON.stringify(r, null, 2));
    } catch (e: any) { setOutput('Error: ' + e.message); }
    setLoading(false);
  }, [backendOnline, interface_]);

  const handleBt = useCallback(async () => {
    if (!backendOnline) return;
    setLoading(true);
    setOutput('');
    try {
      const r = await wirelessBtScan();
      setOutput(r?.result || JSON.stringify(r, null, 2));
    } catch (e: any) { setOutput('Error: ' + e.message); }
    setLoading(false);
  }, [backendOnline]);

  const handleFirmware = useCallback(async () => {
    if (!backendOnline) return;
    if (!filepath) { setOutput('Provide a firmware file path'); return; }
    setLoading(true);
    setOutput('');
    try {
      const r = await wirelessFirmwareAnalysis(filepath);
      setOutput(r?.result || JSON.stringify(r, null, 2));
    } catch (e: any) { setOutput('Error: ' + e.message); }
    setLoading(false);
  }, [backendOnline, filepath]);

  const loadTools = useCallback(async () => {
    if (!backendOnline) return;
    try {
      const r = await wirelessTools();
      if (r?.tools?.wifi) setTools(r.tools.wifi);
    } catch {}
    setShowTools(!showTools);
  }, [backendOnline, showTools]);

  const loadFwTools = useCallback(async () => {
    if (!backendOnline) return;
    try {
      const r = await wirelessFirmwareTools();
      if (r?.tools) setFwTools(r.tools);
    } catch {}
    setShowFwTools(!showFwTools);
  }, [backendOnline, showFwTools]);

  const runMode = () => {
    if (activeMode === 'wifi') handleWifi();
    else if (activeMode === 'bt') handleBt();
    else handleFirmware();
  };

  return (
    <div className="flex h-full bg-deep text-white font-mono text-xs">
      <div className="w-80 border-r border-slate-800/50 p-4 space-y-4 overflow-y-auto flex-shrink-0">
        <h2 className="text-sm font-bold tracking-wider flex items-center gap-2"><Wifi className="w-4 h-4 text-emerald-400" />Wireless / IoT</h2>

        <div className="flex gap-1 bg-ink rounded-lg p-1 border border-slate-800">
          {(['wifi', 'bt', 'firmware'] as const).map(mode => (
            <button key={mode} onClick={() => setActiveMode(mode)} className={`flex-1 px-3 py-2 rounded text-[10px] font-bold uppercase tracking-wider transition ${activeMode === mode ? 'bg-emerald-600 text-white' : 'text-slate-500 hover:text-white'}`}>
              {mode === 'wifi' ? 'WiFi' : mode === 'bt' ? 'Bluetooth' : 'Firmware'}
            </button>
          ))}
        </div>

        {activeMode === 'wifi' && (
          <div className="space-y-2">
            <label className="text-[10px] text-slate-500 uppercase tracking-widest">Interface</label>
            <input className="w-full bg-ink border border-slate-700 rounded px-3 py-2 text-white text-xs" value={interface_} onChange={e => setInterface(e.target.value)} placeholder="wlan0" />
          </div>
        )}

        {activeMode === 'firmware' && (
          <div className="space-y-2">
            <label className="text-[10px] text-slate-500 uppercase tracking-widest">Firmware File Path</label>
            <input className="w-full bg-ink border border-slate-700 rounded px-3 py-2 text-white text-xs" value={filepath} onChange={e => setFilepath(e.target.value)} placeholder="/path/to/firmware.bin" />
          </div>
        )}

        <button onClick={runMode} disabled={loading || !backendOnline} className="w-full flex items-center justify-center gap-2 px-4 py-3 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 rounded text-xs font-bold transition">
          <Activity className="w-3 h-3" />{loading ? 'Scanning...' : `Run ${activeMode === 'wifi' ? 'WiFi Scan' : activeMode === 'bt' ? 'BT Scan' : 'Firmware Analysis'}`}
        </button>

        <div className="space-y-1">
          <button onClick={loadTools} className="w-full flex items-center gap-2 px-3 py-2 hover:bg-slate-800/50 rounded text-left">
            <Wifi className="w-3 h-3 text-emerald-400" />
            <span className="text-[11px]">{showTools ? 'Hide' : 'Show'} Wireless Tools</span>
          </button>
          {showTools && Object.entries(tools).map(([k, v]: [string, any]) => (
            <div key={k} className="flex items-center gap-2 px-4 py-1">
              <div className={`w-1.5 h-1.5 rounded-full ${v ? 'bg-green-400' : 'bg-red-400'}`} />
              <span className="text-[10px] text-slate-400">{k}</span>
            </div>
          ))}
        </div>

        <div className="space-y-1">
          <button onClick={loadFwTools} className="w-full flex items-center gap-2 px-3 py-2 hover:bg-slate-800/50 rounded text-left">
            <Cpu className="w-3 h-3 text-amber-400" />
            <span className="text-[11px]">{showFwTools ? 'Hide' : 'Show'} Firmware Tools</span>
          </button>
          {showFwTools && Object.entries(fwTools).map(([k, v]: [string, any]) => (
            <div key={k} className="px-4 py-2 border border-slate-800 rounded">
              <div className="text-[11px] text-amber-400">{k}</div>
              <div className="text-[10px] text-slate-500">{v.description}</div>
            </div>
          ))}
        </div>
      </div>

      <div className="flex-1 p-4 overflow-y-auto">
        <div className="flex items-center gap-2 mb-3">
          <Terminal className="w-4 h-4 text-slate-500" />
          <span className="text-[10px] text-slate-500 uppercase tracking-widest">Output</span>
          {output && <button onClick={() => setOutput('')} className="ml-auto text-[10px] text-slate-600 hover:text-white transition">Clear</button>}
        </div>
        <pre className="bg-ink border border-slate-800 rounded-lg p-4 text-[11px] text-slate-300 overflow-auto whitespace-pre-wrap max-h-full">{output || 'Select a scan mode and run...'}</pre>
      </div>
    </div>
  );
}
