import React from 'react';

interface QuickCommandsProps {
  onSend: (msg: string) => void;
  disabled?: boolean;
}

const QUICK_CMDS = [
  { label: '🔍 Scan Network', msg: 'Perform a comprehensive Nmap -A -sV scan on 192.168.1.0/24 and identify exploitable vulnerabilities', red: true },
  { label: '💥 Critical CVEs', msg: 'Analyze critical CVEs from 2024, list available Kali exploits and Metasploit commands', red: true },
  { label: '🚨 Analyze Alerts', msg: "Analyze active SOC alerts, classify by MITRE ATT&CK, and provide an IR plan with commands" },
  { label: '🛡️ Linux Hardening', msg: 'Complete Linux hardening guide: iptables, fail2ban, secure SSH, Lynis audit, Suricata IDS' },
];

export default function QuickCommands({ onSend, disabled = false }: QuickCommandsProps) {
  return (
    <div className="p-4 border-t border-slate-800/50 bg-slate-900/30">
      <div className="text-[9px] font-bold text-slate-500 uppercase tracking-[0.2em] mb-3">Tactical Presets</div>
      <div className="grid grid-cols-2 gap-2">
        {QUICK_CMDS.map((qc, i) => (
          <button
            key={i}
            type="button"
            disabled={disabled}
            onClick={() => onSend(qc.msg)}
            className="text-[10px] text-left p-2 bg-panel/40 border border-slate-800/50 rounded-lg text-text-dim hover:text-white hover:border-nexus-blue/40 transition-all truncate disabled:opacity-40 disabled:cursor-not-allowed"
          >
            {qc.label}
          </button>
        ))}
      </div>
    </div>
  );
}
