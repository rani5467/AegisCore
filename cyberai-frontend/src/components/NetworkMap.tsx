import React, { useState } from 'react';

export default function NetworkMap({ call, backendOnline }) {
  const [target, setTarget] = useState('192.168.1.0/24');
  const [busy, setBusy] = useState(false);
  const [output, setOutput] = useState('');

  const runSweep = async () => {
    if (!backendOnline) {
      setOutput('[!] Backend offline. Cannot scan.');
      return;
    }
    setBusy(true);
    setOutput(`[~] Running: nmap -sn ${target}\nPlease wait...`);
    try {
      const res = await call('/api/v1/blue/network-scan', 'POST', { target });
      setOutput(res.output || '[!] No output returned.');
    } catch {
      setOutput('[!] Connection error with SOC backend.');
    }
    setBusy(false);
  };

  return (
    <div className="panel" style={{ height: '100%', margin: 0 }}>
      <div className="panel-header" style={{ color: 'var(--orange)' }}>🌐 NETWORK MAP — ARP/ICMP SWEEP</div>
      <div className="panel-body">
        <div style={{ display: 'flex', gap: '10px', marginBottom: '15px' }}>
          <input 
            value={target} onChange={e => setTarget(e.target.value)} 
            style={{flex: 1, padding: '8px', background: '#111', color: '#fff', border: '1px solid #333'}}
          />
          <button 
            onClick={runSweep} disabled={busy}
            style={{ padding: '8px 20px', background: 'var(--orange)', color: '#000', border: 'none', fontWeight: 'bold', cursor: 'pointer' }}
          >
            {busy ? 'SCANNING...' : 'DISCOVER HOSTS'}
          </button>
        </div>
        <div className="recon-terminal" style={{ height: 'calc(100vh - 220px)', whiteSpace: 'pre-wrap', fontFamily: 'monospace' }}>
          {output || 'Lancez un scan Nmap (ping sweep) pour cartographier le réseau.'}
        </div>
      </div>
    </div>
  );
}
